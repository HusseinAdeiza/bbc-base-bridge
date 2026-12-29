# Review request: base-side r3

- **Branch:** `base-side` (local only, not pushed)
- **Reviewed fixes:** `fd9f619597ec41ed98a42f026153a3f809841397..a25d40a02a99b730eb41a2ea916e60bc6a9221fb`
- **Code under review:** `a25d40a02a99b730eb41a2ea916e60bc6a9221fb`
- **Previous review:** Head of Security "Base-side r2" in the bridge security review.
- **Deployment:** None. The Base Sepolia deployment was stopped before broadcasting and remains blocked until this review passes.

| ID | Change |
| --- | --- |
| BR2-1 | `e2e/deploy-sepolia.sh` clears inherited deployment parameters, captures the parser output, and exits if parsing fails or returns nothing before evaluating it. It explicitly refuses BBC mainnet 3149922305 and checks again immediately before Forge that the chain id is 3149922307. Vault and operator address formats are validated. `set -euo pipefail` remains enabled. |
| BR2-2 | Genesis must be a non-zero 32-byte value, cannot be the known BBC mainnet genesis, and must match `bbc_chainInfo` from a BBC regtest node (default `http://127.0.0.1:18995/rpc`). Conflicting parameter aliases are rejected. The runbook no longer shows a direct Forge deployment. Deployment, claim and burn scripts require explicit `SUBMIT_CLAIMS=0`, require `RELEASE_CMD` to be unset, and refuse `ENABLE_RELEASE_CMD` unless it is unset or 0. Claim and burn scripts also verify the deployment record, Base chain, token and BBC genesis; burn validates the amount. `node e2e/common.mjs` runs the same preflight for a relayer environment after deployment. Releases on this branch remain disabled unless `ENABLE_RELEASE_CMD=1`, which the e2e refuses; coding wizard's integration merge supplies the BBC release state machine. |
| BR2-3 | All three e2e scripts require the keystore and password file to be regular, non-symlink files with mode exactly 0600, and require an encrypted keystore. Node scripts remove one trailing newline from the password. A separate burn holder must provide both its keystore and password file. |
| BR2-4 | The wrapper refuses a zero or invalid `TIMELOCK_DELAY` and requires explicit, non-zero `ADMIN` and `GUARDIAN`, with no fallback to the deployer. The Forge deploy script also refuses a zero delay before broadcasting and refuses zero admin or guardian addresses. |
| BR2-5 | Legacy relayer endpoints no longer send wildcard CORS. `/status` is same-origin only. `/claims/:addr` echoes only `https://bridge.blazarforce.net` and `https://nft.blazarforce.net`, plus `http://localhost` and `http://127.0.0.1` ports when `RELAYER_DEV_CORS=1` (ignored on mainnet). No credentials are allowed. |

Skipped here at the coordinator's request: BR2-6, because coding wizard handles manual review of out-of-range burns in the integration merge. This branch does not include that merge.

## Commits

```text
eae78ce e2e: fail closed on invalid deploy params and refuse BBC mainnet (BR2-1)
f2654e5 e2e: verify regtest genesis and enforce manual-claim conditions (BR2-2)
e081a92 e2e: require 0600 keystore and password files (BR2-3)
b6f6160 e2e: require positive timelock delay and explicit admin and guardian (BR2-4)
a25d40a relayer: restrict legacy endpoint CORS to allowed origins (BR2-5)
```

## Tests

- `forge build --deny warnings`: passed.
- `forge test`: 22 passed, 0 failed.
- `cd relayer && node --test`: 28 passed, 0 failed.
- Dry run of `e2e/deploy-sepolia.sh` with coding wizard's actual regtest parameters, the live local regtest node and the Base Sepolia RPC: simulation passed. No broadcast.

## Remaining limitations

- The signature board is still specified only; it is not implemented.
- Relayer processes themselves keep `SUBMIT_CLAIMS` and releases off by default. The e2e wrapper and preflight require the explicit values; start relayers with the same environment.
- Mainnet remains out of scope.
