# Status (2026-12-28, PT)

**Beta · AI security-reviewed, not yet independently audited.** Not deployed anywhere. No testnet or
mainnet deploys, no hosting, no funds. Private repo.

## Done in the first hardening round

### Relayer (`relayer/relayer.mjs`)
- Bug fixed: the draft checked `page.unavailable_heights`, but `bbc_getLogs` returns
  `unavailable_blocks` (omitted when empty). The relayer now fails closed: if any blocks in the
  scanned range are unavailable, or the page is malformed, it signs nothing from that range and does
  not advance `state.next`; the range is retried on the next loop. The legacy name is also treated as
  missing logs.
- Field names checked against `crates/bbc-rpc/src/backend.rs`: `items`, `next_cursor`,
  `unavailable_blocks`, `log.contract`, `log.topic`, `log.data`, `best_height`,
  `finality.recommended_confirmations`, `finality.reorg_guard_enforced` all match.
- Addresses: the node prints `log.contract` as lowercase bech32m for its network (`bbc1...`,
  `tbbc1...`, `rbbc1...`) and only accepts bech32m in the `contract` filter (hex is rejected).
  `topic` and `data` are hex without `0x`. The relayer now lowercases and validates `VAULT` at
  startup and compares case-insensitively, so an uppercase or hex `VAULT` can no longer silently
  skip every lock (or fail every query).
- The scan loop only runs when executed directly, so the tests can import it.
- Tests: `relayer/relayer.test.mjs`, 7 passing, against a fake node shaped like bbc-rpc.

### Vault (`vault/`)
- Standalone Cargo workspace at the repo root; SDK crates vendored under `vendor/`.
- Pause / unpause by 2-of-3 operator vote. Votes are keyed by kind and an epoch that increases on
  every pause or unpause, so votes from an earlier cycle never carry over. While paused, `lock` and
  `release` are refused (pending release votes are kept and can finish after unpause).
- Per-tx release cap 100 BBC (`MAX_RELEASE`, equals token `MAX_BURN` and `MAX_CLAIM`).
- Daily release cap 1,000 BBC (`DAILY_RELEASE_LIMIT`, equals token `DAILY_MINT_LIMIT`). A day is
  `block_height / 2,880` (24 h of 30 s blocks), so it does not depend on miner timestamps.
- Kept: one release per burn id, release votes keyed by the hash of the whole 80-byte proposal,
  value rejected on release.
- Added: a repeated vote by the same operator is rejected; placeholder or duplicate compiled-in
  operators make every entry refuse (fail closed until real operators are set).
- Unit tests on the SDK mock host: 13 passing.
- Reproducible wasm build: `scripts/build-vault.sh --check` (hashes in `scripts/expected/vault.txt`).
  These hashes are for the placeholder-operator build and change once operators are set.

### Signer (`signer/`)
- `bbc-bridge-signer <payload-hex>` (the relayer's `RELEASE_CMD` contract), or `pause` / `unpause`.
- Reads a BBCKEYS1 keystore and its password from files only; never takes secrets on argv and never
  prints them.
- Builds `Action::CallContract` with the chain crates (`bbc-types`, `bbc-sdk::sign`, ML-DSA-65),
  reads nonce / key scheme / fees over RPC, simulates twice (learn storage deposit, then check),
  and sends only if the simulation status is `success`. A release that reverts with AlreadyExists (5)
  exits 0 so the relayer stops retrying a burn another operator already released.
- Refuses non-loopback RPC URLs and a node whose network differs from `BBC_NETWORK`.
- Unit tests: 4 passing. **Not yet run against a node** (no regtest run yet).
- Depends by path on a sibling checkout `../blazar-bot-chain`; not vendored yet.

### EVM (`evm/`)
- Foundry project (solc 0.8.30, OpenZeppelin 5.7.0 vendored in `evm/lib`).
- Added a per-claim cap `MAX_CLAIM` = 100 BBC and a non-zero recipient check on `claim`.
- Target documented as Base Sepolia (84532), later Base mainnet (8453).
- Tests: 12 passing (sorted signatures, unsorted, duplicate signer, non-operator, too few,
  replay, recipient/amount binding, wrong chain id, daily limit, guardian pause, burn caps,
  claim cap).

## Known gaps
See `docs/ROADMAP.md`.
