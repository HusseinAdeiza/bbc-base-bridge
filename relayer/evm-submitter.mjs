// EVM claim submitter: collects 2-of-3 operator EIP-712 signatures, simulates,
// enforces gas caps, serializes nonces, handles stuck-tx replacement, and verifies receipts.
// Default: disabled unless SUBMIT_CLAIMS=1 and DRY_RUN=0.
import { getAddress, recoverTypedDataAddress, parseAbi } from 'viem';

export const WRAPPED_BBC_ABI = parseAbi([
  'function claim(bytes32 bbcTxId, uint32 bbcEventIndex, uint64 lockNonce, address to, uint256 amount, bytes[] sigs)',
  'function isClaimed(bytes32 bbcTxId, uint32 bbcEventIndex) view returns (bool)',
  'function isOperator(address op) view returns (bool)',
  'function threshold() view returns (uint256)',
  'function paused() view returns (bool)',
  'event Claimed(bytes32 indexed claimId, bytes32 indexed bbcTxId, uint32 bbcEventIndex, uint64 lockNonce, address indexed to, uint256 amount)',
  'event Burned(uint256 indexed burnNonce, bytes32 indexed burnId, address indexed from, bytes32 bbcTo, uint256 amount)',
]);

export const EIP712_TYPES = {
  Claim: [
    { name: 'bbcChainId', type: 'uint32' },
    { name: 'bbcVault', type: 'bytes32' },
    { name: 'bbcTxId', type: 'bytes32' },
    { name: 'bbcEventIndex', type: 'uint32' },
    { name: 'lockNonce', type: 'uint64' },
    { name: 'to', type: 'address' },
    { name: 'amount', type: 'uint256' },
  ],
};

export function claimDomain(evmChainId, tokenAddress) {
  return {
    name: 'WrappedBBC',
    version: '1',
    chainId: Number(evmChainId),
    verifyingContract: getAddress(tokenAddress),
  };
}

export function claimMessage(bbcChainId, bbcVault, claim) {
  return {
    bbcChainId: Number(bbcChainId),
    bbcVault,
    bbcTxId: claim.bbcTxId,
    bbcEventIndex: Number(claim.bbcEventIndex),
    lockNonce: BigInt(claim.lockNonce),
    to: getAddress(claim.to),
    amount: BigInt(claim.amount),
  };
}

/**
 * Verifies candidate operator signatures against the EIP-712 Claim digest and on-chain
 * isOperator allowlist, deduplicates by signer, and returns signatures sorted by strictly
 * ascending signer address.
 */
export async function collectVerifiedSignatures({
  publicClient,
  tokenAddress,
  evmChainId,
  bbcChainId,
  bbcVault,
  claim,
  candidates,
}) {
  const domain = claimDomain(evmChainId, tokenAddress);
  const message = claimMessage(bbcChainId, bbcVault, claim);
  const bySigner = new Map();

  for (const sig of candidates) {
    if (typeof sig !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(sig)) continue;
    let recovered;
    try {
      recovered = await recoverTypedDataAddress({
        domain,
        types: EIP712_TYPES,
        primaryType: 'Claim',
        message,
        signature: sig,
      });
    } catch {
      continue;
    }
    const addr = getAddress(recovered);
    if (bySigner.has(addr)) continue;
    const ok = await publicClient.readContract({
      address: tokenAddress,
      abi: WRAPPED_BBC_ABI,
      functionName: 'isOperator',
      args: [addr],
    });
    if (ok) bySigner.set(addr, sig);
  }

  return [...bySigner.entries()]
    .sort((a, b) => (BigInt(a[0]) < BigInt(b[0]) ? -1 : 1))
    .map(([, sig]) => sig);
}

/**
 * Submits a single claim on Base with full pre-flight checks, gas cap enforcement,
 * serialized nonce management, stuck-tx replacement (+15% fee bump), and receipt verification.
 *
 * pending is a mutable record persisted in relayer state:
 *   { txHash, nonce, maxFeePerGas, maxPriorityFeePerGas, sentAt, status }
 */
export async function submitClaimTx({
  publicClient,
  walletClient,
  submitterAddress,
  tokenAddress,
  evmChainId,
  bbcChainId,
  bbcVault,
  claim,
  signatures,
  pending,
  maxGasWei = 5_000_000_000_000_000n,
  gasFloor = 180_000n,
  stuckMs = 120_000,
  dryRun = true,
  nowMs = Date.now,
  persist = async () => {},
}) {
  // 1. Idempotency: check on-chain claimed status first.
  const already = await publicClient.readContract({
    address: tokenAddress,
    abi: WRAPPED_BBC_ABI,
    functionName: 'isClaimed',
    args: [claim.bbcTxId, Number(claim.bbcEventIndex)],
  });
  if (already) {
    return { status: 'already_claimed', txHash: pending?.txHash ?? null };
  }

  // 1b. A persisted intent without a tx hash means we crashed between persisting and
  //     learning the hash (BR1-9). Resolve it without ever sending a new nonce blindly.
  if (pending && !pending.txHash && pending.nonce != null) {
    const [latest, pend] = await Promise.all([
      publicClient.getTransactionCount({ address: submitterAddress, blockTag: 'latest' }),
      publicClient.getTransactionCount({ address: submitterAddress, blockTag: 'pending' }),
    ]);
    if (latest > Number(pending.nonce)) {
      // Something with that nonce was mined. Not claimed (checked above), so it reverted.
      await persist(null);
      return { status: 'reverted', txHash: null, nonce: pending.nonce };
    }
    if (pend > Number(pending.nonce)) {
      return { status: 'pending', txHash: null, nonce: pending.nonce };
    }
    // Nonce unused: the tx never reached the network. Drop the intent and rebuild below.
    pending = null;
  }

  // 2. If a previous tx is tracked, check its receipt before EVER sending again.
  if (pending?.txHash) {
    let receipt = null;
    try {
      receipt = await publicClient.getTransactionReceipt({ hash: pending.txHash });
    } catch (e) {
      // BR1-9: only "receipt not found" means not mined. Any other lookup error is
      // unknown: never replace or resend on an unknown state.
      if (e?.name !== 'TransactionReceiptNotFoundError') {
        return { status: 'unknown', txHash: pending.txHash, nonce: pending.nonce, reason: 'receipt lookup failed' };
      }
      receipt = null;
    }
    if (receipt) {
      if (receipt.status === 'success') {
        const verified = await publicClient.readContract({
          address: tokenAddress,
          abi: WRAPPED_BBC_ABI,
          functionName: 'isClaimed',
          args: [claim.bbcTxId, Number(claim.bbcEventIndex)],
        });
        if (!verified) throw new Error('receipt succeeded but isClaimed is still false');
        return { status: 'confirmed', txHash: pending.txHash, blockNumber: Number(receipt.blockNumber) };
      }
      // Reverted receipt: the nonce is consumed. Clear the record and let the next
      // pass evaluate a fresh nonce if the claim is still valid.
      await persist(null);
      return { status: 'reverted', txHash: pending.txHash, nonce: pending.nonce };
    } else {
      const age = nowMs() - Number(pending.sentAt || 0);
      if (age < stuckMs) {
        return { status: 'pending', txHash: pending.txHash, nonce: pending.nonce };
      }
      // Stuck past threshold: will replace using the SAME nonce with >=15% fee bump below.
    }
  }

  // 3. Check pause and threshold.
  const [isPaused, needed] = await Promise.all([
    publicClient.readContract({ address: tokenAddress, abi: WRAPPED_BBC_ABI, functionName: 'paused' }),
    publicClient.readContract({ address: tokenAddress, abi: WRAPPED_BBC_ABI, functionName: 'threshold' }),
  ]);
  if (isPaused) return { status: 'paused' };

  const sortedSigs = await collectVerifiedSignatures({
    publicClient,
    tokenAddress,
    evmChainId,
    bbcChainId,
    bbcVault,
    claim,
    candidates: signatures,
  });
  if (BigInt(sortedSigs.length) < needed) {
    return { status: 'waiting_signatures', have: sortedSigs.length, need: Number(needed) };
  }
  // BR1-1: claim() requires exactly `threshold` signatures. When all 3 operators have
  // signed, keep only the first `threshold` after sorting.
  const claimSigs = sortedSigs.slice(0, Number(needed));

  const args = [
    claim.bbcTxId,
    Number(claim.bbcEventIndex),
    BigInt(claim.lockNonce),
    getAddress(claim.to),
    BigInt(claim.amount),
    claimSigs,
  ];

  // 4. Pre-flight simulate.
  await publicClient.simulateContract({
    address: tokenAddress,
    abi: WRAPPED_BBC_ABI,
    functionName: 'claim',
    args,
    account: submitterAddress,
  });

  // 5. Estimate gas + 25% buffer (with floor) and enforce worst-case gas cap.
  const estGas = await publicClient.estimateContractGas({
    address: tokenAddress,
    abi: WRAPPED_BBC_ABI,
    functionName: 'claim',
    args,
    account: submitterAddress,
  });
  const buffered = (estGas * 125n) / 100n;
  const gas = buffered > gasFloor ? buffered : gasFloor;

  const fees = await publicClient.estimateFeesPerGas();
  let maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? 1_000_000n;
  let maxFeePerGas = fees.maxFeePerGas ?? (maxPriorityFeePerGas * 2n);

  // If replacing a stuck tx, reuse its exact nonce and bump fees by +15%.
  let nonce;
  if (pending?.txHash != null && pending.nonce != null) {
    nonce = Number(pending.nonce);
    const bumpedMax = (BigInt(pending.maxFeePerGas) * 115n + 99n) / 100n;
    const bumpedTip = (BigInt(pending.maxPriorityFeePerGas) * 115n + 99n) / 100n;
    if (bumpedMax > maxFeePerGas) maxFeePerGas = bumpedMax;
    if (bumpedTip > maxPriorityFeePerGas) maxPriorityFeePerGas = bumpedTip;
  } else {
    nonce = await publicClient.getTransactionCount({
      address: submitterAddress,
      blockTag: 'pending',
    });
  }

  const worstCaseWei = gas * maxFeePerGas;
  if (worstCaseWei > BigInt(maxGasWei)) {
    throw new Error('gas cap exceeded: ' + worstCaseWei + ' > ' + maxGasWei);
  }

  if (dryRun) {
    return {
      sigCount: claimSigs.length,
      status: 'dry_run',
      nonce,
      gas: String(gas),
      maxFeePerGas: String(maxFeePerGas),
      maxPriorityFeePerGas: String(maxPriorityFeePerGas),
      worstCaseWei: String(worstCaseWei),
    };
  }

  // BR1-9: persist the intent (nonce) BEFORE broadcasting, so a crash between send and
  // save cannot lead to a second send with a new nonce. A record without txHash is
  // resolved on the next pass by comparing nonces and isClaimed.
  await persist({
    status: 'sending',
    txHash: null,
    nonce,
    maxFeePerGas: String(maxFeePerGas),
    maxPriorityFeePerGas: String(maxPriorityFeePerGas),
    sentAt: nowMs(),
  });

  const txHash = await walletClient.writeContract({
    address: tokenAddress,
    abi: WRAPPED_BBC_ABI,
    functionName: 'claim',
    args,
    gas,
    nonce,
    maxFeePerGas,
    maxPriorityFeePerGas,
  });

  return {
    status: pending?.txHash ? 'replaced' : 'submitted',
    txHash,
    nonce,
    maxFeePerGas: String(maxFeePerGas),
    maxPriorityFeePerGas: String(maxPriorityFeePerGas),
    sentAt: nowMs(),
  };
}
