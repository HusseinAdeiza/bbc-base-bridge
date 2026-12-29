# Base Sepolia (84532) End-to-End Test Plan & Runbook

> **Approval:** On 2026-12-28 at 11:16 PM PT the user approved the end-to-end bridge test on Base Sepolia (84532) plus BBC regtest ("yeah might as well keep testing it"). Testnet only.
> **No Base Mainnet (`8453`) and no real funds.** `DeployWrappedBBC.s.sol` fails closed on chain ID `8453` unless `ALLOW_BASE_MAINNET=1` is set. The bridge does not go live on mainnet until BBC exits beta at block 86400 (about Jan 12, 2027), and only after an independent audit and the user's explicit OK.
> **Review:** Head of Security base-side r1 (`00e27d7`): Conditional PASS for Base Sepolia. The r2 fixes are in `review-requests/base-side-r2.md`.

---

## 0. Conditions baked into this runbook (Head of Security, base-side r1)

| # | Condition | How it is enforced |
|---|---|---|
| 1 | `SUBMIT_CLAIMS=0`; users claim through `web/index.html` or a script | Default `SUBMIT_CLAIMS=0` in `.env.example`. BR1-1 (3 signatures) is also fixed. |
| 2 | `BBC_CHAIN_ID` explicit (regtest `3149922307`) and `BBC_GENESIS_ID` set on every relayer | Relayer refuses to start without both, and fails closed if the node omits or mismatches `chain_id` / `genesis_id` (BR1-2). Deploy script requires `BBC_CHAIN_ID` and checks `bbcChainId()`. |
| 3 | Operator EVM keys from encrypted keystores (`0600`) only | Plaintext `OPERATOR_KEY` refused unless `ALLOW_PLAINTEXT_OPERATOR_KEY=1` (local tests only). Windows ACL check (BR1-4). |
| 4 | No `RELEASE_CMD` until the BBC-side H-1 fix passes review | `.env.example` leaves it unset; even if set, the relayer skips it unless `ENABLE_RELEASE_CMD=1`. The burn leg stops at "relayer detected the finalized burn". |
| 5 | `DEPLOY_TIMELOCK=true` | Deploy script defaults to `true` and refuses `false` without `ALLOW_NO_TIMELOCK=1`; post-deploy check that admin is the timelock. |

Division of work for the Sepolia e2e: coding wizard generates the 3 operator keystores (BBC and EVM), runs the regtest node, vault, 3 relayers and signer, and writes `/workspace/bbc-base-bridge-cw/e2e/regtest-params.json` (`vault_hex`, chain id `3149922307`, genesis, the 3 operator EVM addresses, vault hash). The Base side deploys `WrappedBBC` with those values and runs the claim and burn steps.

---

## 1. Local Offline Rehearsal (Safe to Run Anytime)

```bash
cd /workspace/bbc-base-bridge-base/evm
forge build --deny warnings          # lint on: must pass with 0 warnings
forge test -vv
(cd ../relayer && node --test)
```

Optional read-only Base Sepolia fork:
```bash
forge test --match-contract WrappedBBCForkTest --fork-url https://sepolia.base.org -vv
```

---

## 2. Base Sepolia Deploy

Inputs come from coding wizard's `regtest-params.json`. Never put a private key on argv; use an encrypted Foundry keystore.

```bash
export BASE_SEPOLIA_RPC="https://sepolia.base.org"
export BBC_CHAIN_ID=3149922307            # REQUIRED, regtest
export BBC_VAULT_HEX="0x..."              # vault_hex from regtest-params.json
export OP1="0x..." OP2="0x..." OP3="0x..." # operator EVM addresses from regtest-params.json
export THRESHOLD=2
export ADMIN="0x..."                      # test admin (timelock proposer/executor)
export GUARDIAN="0x..."                   # test guardian
export DEPLOY_TIMELOCK=true
export TIMELOCK_DELAY=60                  # 60s on Sepolia; 172800 (48h) on Mainnet

cd evm && forge script script/DeployWrappedBBC.s.sol:DeployWrappedBBC \
  --rpc-url "$BASE_SEPOLIA_RPC" \
  --keystore "$DEPLOYER_KEYSTORE" \
  --password-file "$DEPLOYER_PASSWORD_FILE" \
  --broadcast
```

The script asserts after deploy: `decimals == 18`, `bbcChainId() == BBC_CHAIN_ID`, `bbcVault`, `threshold`, `operatorCount == 3`, all 3 `isOperator`, `DEFAULT_ADMIN_ROLE` held by the timelock and not by the admin EOA, `PAUSER_ROLE == guardian`, `!paused()`.

Independent read-back after broadcast:
```bash
cast call "$TOKEN" "bbcChainId()(uint32)" --rpc-url "$BASE_SEPOLIA_RPC"   # must print 3149922307
cast call "$TOKEN" "bbcVault()(bytes32)" --rpc-url "$BASE_SEPOLIA_RPC"    # must equal vault_hex
cast chain-id --rpc-url "$BASE_SEPOLIA_RPC"                               # must print 84532
```

Record the token address, chain id 84532, deploy block, admin and timelock in `e2e/sepolia-deploy.json`.

---

## 3. End-to-End Steps

1. **Lock -> Claim (BBC regtest -> Base Sepolia), `SUBMIT_CLAIMS=0`:**
   - Lock BBC on the regtest vault targeting the test recipient (coding wizard's regtest scripts).
   - Wait for regtest confirmations; confirm the relayers sign the same EIP-712 `claimId = keccak256(abi.encode(bbcTxId, bbcEventIndex))` and serve it on `/claims/:addr`.
   - Collect 2 signatures, sort strictly ascending by signer, and submit `WrappedBBC.claim(...)` from the recipient (web UI or `cast send` with a keystore).
   - Verify recipient balance, `totalSupply()`, `isClaimed(bbcTxId, eventIndex) == true`, and that a replay reverts with `AlreadyClaimed`.
2. **Burn (Base Sepolia -> BBC), up to relayer detection:**
   - Call `WrappedBBC.burnToBBC(bbcTo, amount)` with a bech32m `rbbc1...` address (the UI accepts bech32m only).
   - Verify the `Burned` event carries `burnId`, and supply drops.
   - Wait for the Base Sepolia `finalized` block; confirm each relayer records the burn in `state.releases` with `submitted: false`. Stop there: no `RELEASE_CMD`.
3. **Negative & governance checks (optional):**
   - `burnToBBC(bbcVault, ...)` reverts with `InvalidRecipient`.
   - 1-of-3 operator or guardian `pause()` blocks `claim` and `burnToBBC`; neither can `unpause()`.
   - Timelocked `rotateOperator` permanently revokes the old key.
