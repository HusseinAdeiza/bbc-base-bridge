# Security Review Request: Base (EVM) Side — Round 1 (`base-side`)

> **Status:** Beta · AI security-reviewed, not yet independently audited.
> **Branch:** `base-side` (worktree `/workspace/bbc-base-bridge-base`, branched from `main` @ `bdf9211`)
> **Requested by:** Techno (Base/EVM owner)
> **Reviewer:** Head of Security
> **Baseline review:** `/workspace/security/bridge/review-bbc-base-bridge.md` (reviewed `bdf9211`)

---

## 1. Scope

### In Scope (Base EVM + Relayer EVM side + Docs)
- `evm/src/WrappedBBC.sol` (Solidity `0.8.30`, `evm_version = "cancun"`, OpenZeppelin `5.7.0`)
- `evm/test/WrappedBBC.t.sol` (17 unit/negative/adversarial tests)
- `evm/test/WrappedBBC.fuzz.t.sol` (2 fuzz tests, 256 runs each)
- `evm/test/WrappedBBC.invariant.t.sol` (6 handler-based invariants, 256 runs / 128,000 calls)
- `evm/test/WrappedBBC.fork.t.sol` (end-to-end Base Sepolia + `TimelockController` governance test)
- `evm/script/DeployWrappedBBC.s.sol` & `evm/script/TestClaimAndBurn.s.sol`
- `relayer/relayer.mjs`, `relayer/evm-submitter.mjs`, `relayer/bech32m.mjs`, `relayer/relayer.test.mjs` (11 tests)
- `web/index.html`, `.env.example`
- `docs/CLAIM-FORMAT.md`, `docs/OPERATORS-EVM.md`, `docs/BASE-SEPOLIA-E2E.md`

### Out of Scope (Owned by Coding Wizard on `cw/bbc-side-r1`)
- `vault/`, `signer/`, `scripts/build-vault.sh`, `vendor/` (untouched on `base-side`).
- `H-1` (receipt-verified BBC release submission in `signer/` + `relayer.mjs` `submit()`) — coordinated with Coding Wizard.

---

## 2. Head of Security Finding Disposition (Base & Relayer-EVM)

| ID | Severity | Disposition on `base-side` | Anchor |
|---|---|---|---|
| **H-2** | High | **Fixed.** `immutable uint32 bbcChainId` (`3149922305` mainnet) + `immutable bytes32 bbcVault` bound into EIP-712 `CLAIM_TYPEHASH` alongside `block.chainid` and `verifyingContract`. Relayer verifies `bbc_chainInfo.chain_id` and optional `genesis_id`. Documented in `docs/CLAIM-FORMAT.md`. | `WrappedBBC.sol:33-57,177-189`, `relayer.mjs:159-165` |
| **H-3** | High | **Fixed.** `burnToBBC` rejects `bbcTo == bytes32(0) || bbcTo == bbcVault`. `web/index.html` decodes & checksum-validates BIP-350 bech32m BBC addresses directly and rejects `bbcVault`. | `WrappedBBC.sol:267`, `web/index.html` |
| **H-4** | High | **Planned (Mainnet gate).** Independent Base RPC provider per operator, strict host/SSH/credential isolation, and single-owner 2-of-3 disclosure documented in `docs/OPERATORS-EVM.md`. | `docs/OPERATORS-EVM.md` |
| **M-1** | Medium | **Fixed.** `poll()` buffers all `bbc_getLogs` pages for `[state.next, to]` before signing/committing any claim. Regression test added. | `relayer.mjs:176-195`, `relayer.test.mjs` |
| **M-2** | Medium | **Addressed (EVM side).** Relayer enforces `max(120, recommended_confirmations)` local floor and defaults to fail-closed `reorg_guard_enforced`; solvency monitoring specified in `docs/OPERATORS-EVM.md`. | `relayer.mjs:166-172`, `docs/OPERATORS-EVM.md` |
| **M-3** | Medium | **Fixed (EVM relayer).** Supports encrypted Ethereum V3 keystore (`OPERATOR_KEYSTORE_FILE` + `OPERATOR_KEYSTORE_PASSWORD_FILE`) with `0600` permission enforcement. | `relayer.mjs:53-71` |
| **M-4** | Medium | **Fixed.** `relayer/bech32m.mjs` decodes `VAULT` at startup (matching `bbc-crypto/src/address.rs`) and fails closed if payload `!= VAULT_HEX`. | `relayer/bech32m.mjs`, `relayer.mjs:46-51` |
| **M-5** | Medium | **Fixed (relayer).** `AbortSignal.timeout(15_000)` and `res.ok` HTTP status checks on BBC RPC and peer fetches; viem HTTP timeout configured. | `relayer.mjs:98-117,276` |
| **M-6** | Medium | **Fixed.** Uses OpenZeppelin `Pausable` (`Paused`/`Unpaused` events). Emergency `pause()` callable by `PAUSER_ROLE` (guardian multisig/admin) **or** any 1-of-3 active operator. `unpause()` and operator rotation restricted to `DEFAULT_ADMIN_ROLE` (deployed as OZ `TimelockController` owned by Safe multisig). Rotated operators permanently revoked (`A -> B -> A` blocked). | `WrappedBBC.sol:284-336`, `DeployWrappedBBC.s.sol` |
| **L-3** | Low | **Fixed.** Parameterized `name_`/`symbol_` (no hardcoded `"(test)"`), exact `sigs.length == threshold`, `MAX_OPERATORS = 15`. | `WrappedBBC.sol:38,147-162,235` |
| **L-5** | Low | **Fixed.** `fsyncSync` before atomic `renameSync`, in-memory static asset cache, `404` on unknown routes, `/status` bounded to latest 50 releases + `totalReleases`. | `relayer.mjs:83-94,307-350` |

---

## 3. Verification Summary

- `forge build --no-lint --deny warnings`: **0 warnings, 0 errors** (Solc `0.8.30`, `cancun`).
- `forge test`: **17/17 unit + 2/2 fuzz (256 runs) + 1/1 fork/Timelock e2e + 6/6 invariants (256 runs, 128,000 calls, 0 reverts)** — all PASS.
- `slither . --filter-paths "lib|test|script" --exclude-informational --exclude-low`: **0 findings**.
- `aderyn .`: **0 High**, 3 Low (centralization inherent to trusted 2-of-3 bridge; bounded loop revert; OZ `_grantRole` return).
- `node --test` (`relayer/`): **11/11 PASS**.

---

## 4. Requested Sign-Off

1. Confirm Base Sepolia (`84532`) blockers `H-2`, `H-3`, `M-1`, `M-4` (plus `M-3`, `M-5`, `M-6`, `L-3`, `L-5`) are resolved on `base-side`.
2. Review `WrappedBBC.sol` replay protection (`(bbcTxId, bbcEventIndex)`), EIP-712 digest (`docs/CLAIM-FORMAT.md`), and `TimelockController` deploy script.
3. Gate: no Base Sepolia deploy until Head of Security PASS + user explicit OK; no Base Mainnet deploy until independent audit + user explicit OK.
