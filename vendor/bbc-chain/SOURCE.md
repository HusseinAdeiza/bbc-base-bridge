# Vendored BBC chain crates for `signer/`

- Source: `cannergtfo-commits/blazar-bot-chain` commit `7e67347ac95d44added6d02e1717a46b108e80c5`
- `bbc-sdk/`, `bbc-types/`, `bbc-crypto/`: `Cargo.toml` and `src/` copied from `crates/<name>/`
  (tests and vectors omitted; they are not needed to build the signer).
- Only the `Cargo.toml` files were changed: `*.workspace = true` fields were replaced by the
  literal values from that commit's workspace `Cargo.toml`, and internal path dependencies now
  point at the sibling vendored crates. Sources are unmodified.

This replaces the signer's old unpinned `../../blazar-bot-chain` path dependency (review L-4), so
the signer builds the same way regardless of which branch a sibling checkout is on.

Verify sources: `git -C <chain checkout> archive 7e67347 crates/bbc-sdk/src ...` and diff.
