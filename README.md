# BBC <-> Base bridge (private, testnet draft, not live)

Status: **Beta · AI security-reviewed, not yet independently audited.** Nothing in this repo is deployed.
The original draft is preserved unchanged at tag `upstream-draft`. See `docs/STATUS.md` and `docs/ROADMAP.md`.

Flow: lock BBC in the vault -> wait for finality -> each operator's relayer signs ->
user collects 2 signatures and calls `claim` on Base to mint wBBC.
Return trip: `burnToBBC` on Base -> operators' relayers build a `release` payload ->
`bbc-bridge-signer` signs and sends `release` to the vault (2-of-3).

EVM target: **Base Sepolia (chain id 84532)** first; Base mainnet (8453) only much later.

Operator procedure for burns held for manual review: [`docs/MANUAL-REVIEW.md`](docs/MANUAL-REVIEW.md).

## Layout
- `vault/` BBC WASM vault (lock, release, 2-of-3 pause/unpause, per-tx and daily release caps)
- `signer/` Rust operator CLI that signs and sends vault calls
- `evm/` Foundry project for `WrappedBBC.sol` (OpenZeppelin 5.7.0 vendored)
- `relayer/` Node relayer (viem) and its tests
- `web/` static bridge page served by the relayer
- `vendor/` BBC contract SDK, vendored from blazar-bot-chain (see `vendor/SOURCE.md`)

## Test locally (no chain, no funds)
```sh
cargo test --workspace                      # vault + signer unit tests
scripts/build-vault.sh --check              # reproducible wasm build + pinned hashes
(cd relayer && npm install && node --test)  # relayer tests against a fake node
(cd evm && forge test)                      # WrappedBBC tests
```

## Setup notes
1. Vault: set three distinct operator addresses in `OPERATORS` before building. While they are the
   zero placeholder every entry point refuses. Rebuild and re-pin `scripts/expected/vault.txt`.
2. Token: deploy `evm/src/WrappedBBC.sol` on Base Sepolia only after review and explicit approval.
3. Relayers: copy `.env.example`, set `RELEASE_CMD` to the built signer.

Trust and risk: trusted 2-of-3 custody; BBC finality is probabilistic. See `docs/ROADMAP.md`.
