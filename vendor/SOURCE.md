# Vendored BBC contract SDK

- Source: `cannergtfo-commits/blazar-bot-chain` local checkout commit `7e67347ac95d44added6d02e1717a46b108e80c5`
- `vendor/bbc-contract-sdk/src` copied from `crates/bbc-contract-sdk/src`
- `vendor/bbc-contract-env/src` copied from `contracts/bbc-contract-env/src`
- Only the two `Cargo.toml` files were changed: `*.workspace = true` fields were replaced by
  literal values so the crates build inside this standalone workspace. Sources are unmodified.

To refresh, copy the `src` trees again and re-run the vault tests and the reproducible wasm build.
