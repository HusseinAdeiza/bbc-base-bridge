# Base Sepolia (84532) End-to-End Test Plan & Runbook

> **GATE — DO NOT RUN YET:** Do **not** deploy even to Base Sepolia until Head of Security signs off on `review-requests/base-side-r1.md` **and** the user gives explicit approval.
> **No Base Mainnet (`8453`) and no real funds.** `DeployWrappedBBC.s.sol` fails closed on chain ID `8453` unless `ALLOW_BASE_MAINNET=1` is set.

---

## 1. Local Offline Rehearsal (Safe to Run Anytime)

Verify the full deploy + TimelockController governance + 2-of-3 EIP-712 claim + burn + guardian pause + timelocked rotation flow locally:

```bash
cd /workspace/bbc-base-bridge-base/evm
forge build --no-lint --deny warnings
forge test -vv
forge test --match-contract WrappedBBCInvariantTest --fuzz-runs 512
```

Optional Anvil Base Sepolia fork test (read-only, no broadcast):
```bash
forge test --match-contract WrappedBBCForkTest --fork-url https://sepolia.base.org -vv
```

---

## 2. One-Command Base Sepolia Deploy (After HoS PASS + User OK)

Export throwaway Base Sepolia test addresses (never commit real keys):
```bash
export BASE_SEPOLIA_RPC="https://sepolia.base.org"
export BBC_CHAIN_ID=3149922307            # 0xBBC00003 for BBC regtest (3149922305 for mainnet)
export BBC_VAULT_HEX="0x..."              # 32-byte decoded regtest/testnet vault address
export OP1="0x..."                        # Operator 1 test EVM address
export OP2="0x..."                        # Operator 2 test EVM address
export OP3="0x..."                        # Operator 3 test EVM address
export THRESHOLD=2
export ADMIN="0x..."                      # Test Safe multisig (or test admin)
export GUARDIAN="0x..."                   # Test guardian address
export DEPLOY_TIMELOCK=true
export TIMELOCK_DELAY=60                  # 60s on Sepolia; 172800 (48h) on Mainnet
```

Deploy in **one command** using an encrypted Foundry keystore (key never on argv):
```bash
cd evm && forge script script/DeployWrappedBBC.s.sol:DeployWrappedBBC \
  --rpc-url "$BASE_SEPOLIA_RPC" \
  --keystore "$DEPLOYER_KEYSTORE" \
  --password-file "$DEPLOYER_PASSWORD_FILE" \
  --broadcast --verify
```

The script automatically asserts post-deploy: `decimals == 18`, `bbcChainId`, `bbcVault`, `threshold`, `operatorCount == 3`, all 3 `isOperator`, `DEFAULT_ADMIN_ROLE == timelock`, `PAUSER_ROLE == guardian`, and `!paused()`.

---

## 3. End-to-End Verification Checklist on Base Sepolia

1. **Lock -> Claim (BBC regtest -> Base Sepolia):**
   - Lock `1 BBC` on BBC regtest vault targeting `TEST_RECIPIENT`.
   - Wait for regtest confirmations; confirm all 3 relayers sign the identical EIP-712 `claimId = keccak256(abi.encode(bbcTxId, bbcEventIndex))` and serve it on `/claims/:addr`.
   - Submit `WrappedBBC.claim(...)` via `web/index.html` or `TestClaimAndBurn.s.sol`.
   - Verify `balanceOf(TEST_RECIPIENT) == 1 ether`, `totalSupply() == 1 ether`, `isClaimed(bbcTxId, eventIndex) == true`, and replay reverts with `AlreadyClaimed`.
2. **Burn -> Release (Base Sepolia -> BBC regtest):**
   - Call `WrappedBBC.burnToBBC(bbcTo, 1 ether)` using a bech32m-decoded BBC address in `web/index.html`.
   - Verify `Burned` event emits `burnId`, `totalSupply() == 0`, `totalBurned() == 1 ether`.
   - Wait for Base Sepolia `finalized` block tag (~15–20 min); confirm relayers pick up `Burned` and `bbc-bridge-signer` releases `1 BBC` on regtest after 2-of-3 votes.
3. **Negative & Governance Checks:**
   - Verify `burnToBBC(bbcVault, 1 ether)` reverts with `InvalidRecipient`.
   - Verify 1-of-3 operator or guardian `pause()` blocks `claim` and `burnToBBC`, and neither guardian nor operator can `unpause()`.
   - Verify timelocked admin `rotateOperator(op3, op4)` permanently revokes `op3` (`addOperator(op3)` reverts with `OperatorPermanentlyRevoked`) and `unpause()` restores operations.
