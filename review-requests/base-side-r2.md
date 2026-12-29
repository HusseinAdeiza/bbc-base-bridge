# Security Review Request: Base (EVM) Side, Round 2 (`base-side`)

> **Status:** Beta · AI security-reviewed, not yet independently audited.
> **Branch:** `base-side`, worktree `/workspace/bbc-base-bridge-base`
> **Previous review:** Head of Security "Base-side r1" of `00e27d7` (Conditional PASS for Base Sepolia, mainnet FAIL)
> **Delta:** `00e27d7..HEAD` on `base-side`

## Commits since r1

| Commit | Summary |
|---|---|
| `3e6a918` | `forge build --deny warnings` passes: operator events emitted directly after `isOperator` writes; bounded revert-in-loop allowed with inline lint comments |
| `52aad60` | Relayer: BR1-1, BR1-2, BR1-4, BR1-5, BR1-6, BR1-7, BR1-9, L-6, H-1 `RELEASE_CMD` gate, L-5 directory fsync; 21 relayer tests |
| `4393d7a` | Web: BR1-3 bech32m-only burn addresses; BR1-6 prefix must match the BBC chain id |
| `20f21ef` | Deploy: explicit `BBC_CHAIN_ID` required, `DEPLOY_TIMELOCK=true` default, post-deploy `bbcChainId()` and timelock checks |
| `5432316` | BR1-8 adversarial invariant handler actions |
| `93138b8` | Docs/config: Sepolia conditions baked into `.env.example`, `docs/BASE-SEPOLIA-E2E.md`, `docs/OPERATORS-EVM.md` |

## Finding disposition

| ID | Fix | Where |
|---|---|---|
| BR1-1 (Medium) | After sorting, `claimSigs = sortedSigs.slice(0, Number(needed))`, so exactly `threshold` signatures are passed. Test with 3 operator signatures and threshold 2 asserts 2 are simulated. | `relayer/evm-submitter.mjs` |
| BR1-2 | `BBC_CHAIN_ID` and `BBC_GENESIS_ID` are required at startup, with no mainnet default. `BBC_CHAIN_ID` must be one of 3149922305/6/7. Poll fails closed if the node omits `chain_id` or `genesis_id`, or either differs. Deploy script requires `BBC_CHAIN_ID` and checks the allowed set. | `relayer/relayer.mjs`, `evm/script/DeployWrappedBBC.s.sol` |
| BR1-3 | Burn form accepts bech32m only; `0x` + 64 hex is rejected with a message. | `web/index.html` |
| BR1-4 / M-3 | Plaintext `OPERATOR_KEY` refused unless `ALLOW_PLAINTEXT_OPERATOR_KEY=1` (local tests only), removed from `.env.example`. Windows: `icacls` ACL must list only the current user, SYSTEM and Administrators; unreadable ACL fails closed. POSIX `0600` check unchanged. | `relayer/relayer.mjs` |
| BR1-5 | `sign()` writes into a temporary map; merged into `state.claims` only after every log in the range is processed. | `relayer/relayer.mjs` |
| BR1-6 | Chain id to HRP map (mainnet `bbc`, testnet `tbbc`, regtest `rbbc`) enforced at relayer startup and in the web UI. | `relayer/relayer.mjs`, `web/index.html` |
| BR1-7 / M-5 | `readJsonBounded`: rejects `Content-Length` over the cap and counts streamed bytes (4 MiB BBC RPC, 64 KiB peers). Timeouts and status checks from r1 kept. | `relayer/relayer.mjs` |
| BR1-8 (Info) | Handler adds replay, stranger signature, unsorted/duplicate/extra signatures, tampered recipient/amount, non-admin admin calls, rotation (including to a revoked key), re-adding revoked keys, threshold changes and removals. New invariants: minted equals successful claims, no adversarial action succeeded unexpectedly, revoked operators stay revoked. Honest claims now sign with currently active operators. | `evm/test/WrappedBBC.invariant.t.sol` |
| BR1-9 (Info) | Receipt lookup errors other than `TransactionReceiptNotFoundError` return `unknown` and never replace. The intent (nonce, `sending`) is persisted before `writeContract`. A persisted intent without a hash is resolved by nonce: mined but unclaimed means reverted; pending means wait; unused nonce means rebuild. | `relayer/evm-submitter.mjs`, `relayer/relayer.mjs` |
| L-6 (Info) | `pollBurns` ignores `Burned` logs whose amount is not a bigint in `(0, 100 BBC]`. | `relayer/relayer.mjs` |
| L-5 residual | Parent directory fsynced after the state-file rename (POSIX). | `relayer/relayer.mjs` |
| Lint | 7 lint warnings gone; `forge build --deny warnings` passes. | `evm/src/WrappedBBC.sol` |
| H-1 (BBC side) | Base-side guard: `RELEASE_CMD` is not run unless `ENABLE_RELEASE_CMD=1`. | `relayer/relayer.mjs` |

## Sepolia conditions baked in

`SUBMIT_CLAIMS=0` default; explicit `BBC_CHAIN_ID=3149922307` and `BBC_GENESIS_ID`; keystore-only operator keys; `RELEASE_CMD` disabled until the BBC-side H-1 fix passes; `DEPLOY_TIMELOCK=true` by default. See `docs/BASE-SEPOLIA-E2E.md` section 0.

## Test results

- `forge build --deny warnings`: passes, 0 warnings.
- `forge test`: 17/17 unit, 2/2 fuzz, 1/1 fork-style lifecycle, invariant suite 9/9 invariants (256 runs x 500 depth), all adversarial selectors exercised.
- `node --test` in `relayer/`: 21/21.
- Deploy script rehearsed on a local anvil: missing `BBC_CHAIN_ID` fails; `DEPLOY_TIMELOCK=false` without waiver fails; default deploy with regtest id succeeds with a timelock.

## Not changed / still open

- H-1 release confirmation: BBC side (`cw/bbc-side-r1`).
- H-4 operator/RPC isolation, M-2 solvency watcher implementation and reorg-guard policy: mainnet items. The bridge does not go live on mainnet until BBC exits beta at block 86400 (about Jan 12, 2027).
- Windows ACL check is unit-tested through its parser only; not run on a real Windows host.
