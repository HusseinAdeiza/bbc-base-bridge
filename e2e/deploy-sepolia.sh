#!/usr/bin/env bash
# Deploy WrappedBBC to Base Sepolia (84532) using coding wizard's regtest params.
# Testnet only. Reads the deployer key from an encrypted keystore; never takes a key on argv.
#
# Usage: e2e/deploy-sepolia.sh [--broadcast]
#   Without --broadcast: simulation only (still needs the params file).
#   With --broadcast: sends the deploy transaction on Base Sepolia.
#
# Inputs: PARAMS (default /workspace/bbc-base-bridge-cw/e2e/regtest-params.json)
#   expects: vault_hex, chain id 3149922307 (bbc_chain_id or chain_id), genesis,
#            3 operator EVM addresses (operator_evm_addresses or operators_evm).
# Deployer: DEPLOYER_KEYSTORE / DEPLOYER_PASSWORD_FILE
set -euo pipefail
export PATH="$HOME/.foundry/bin:$PATH"

HERE="$(cd "$(dirname "$0")" && pwd)"
PARAMS="${PARAMS:-/workspace/bbc-base-bridge-cw/e2e/regtest-params.json}"
RPC="${BASE_SEPOLIA_RPC:-https://sepolia.base.org}"
DEPLOYER_KEYSTORE="${DEPLOYER_KEYSTORE:-/home/<USER>/.bbc-bridge-sepolia/deployer.json}"
DEPLOYER_PASSWORD_FILE="${DEPLOYER_PASSWORD_FILE:-/home/<USER>/.bbc-bridge-sepolia/deployer.pass}"
BROADCAST=0
[ "${1:-}" = "--broadcast" ] && BROADCAST=1

[ -f "$PARAMS" ] || { echo "params file not found: $PARAMS" >&2; exit 2; }
[ "$(cast chain-id --rpc-url "$RPC")" = "84532" ] || { echo "RPC is not Base Sepolia (84532)" >&2; exit 2; }

# BR2-1: only values read from PARAMS may reach Forge; never inherit deployment parameters.
unset BBC_VAULT_HEX BBC_CHAIN_ID BBC_GENESIS_ID OP1 OP2 OP3
PARSED="$(python3 - "$PARAMS" <<'EOF'
import json, sys, shlex
d = json.load(open(sys.argv[1]))
if not isinstance(d, dict): sys.exit("params must be a JSON object")
def pick(*ks):
    for k in ks:
        if k in d and d[k] not in (None, ""):
            return d[k]
    return None
vault = pick("vault_hex", "vaultHex", "VAULT_HEX")
cid = pick("bbc_chain_id", "chain_id", "bbcChainId")
gen = pick("genesis", "genesis_id", "bbc_genesis_id")
ops = pick("operator_evm_addresses", "operators_evm", "operator_evm", "evm_operators")
if isinstance(ops, list) and ops and isinstance(ops[0], dict):
    ops = [o.get("evm") or o.get("address") or o.get("evm_address") for o in ops]
missing = [n for n, v in [("vault_hex", vault), ("chain_id", cid), ("genesis", gen), ("operators", ops)] if v is None]
if missing:
    sys.exit("params missing: " + ", ".join(missing) + " (keys present: " + ", ".join(sorted(d)) + ")")
import re
if isinstance(cid, bool) or not isinstance(cid, (int, str)):
    sys.exit("invalid BBC chain id")
if str(cid) == "3149922305": sys.exit("refusing BBC mainnet chain id 3149922305")
if str(cid) != "3149922307": sys.exit("expected BBC regtest chain id 3149922307, got %s" % cid)
if not isinstance(vault, str): sys.exit("vault_hex must be 32 bytes hex")
vault = vault if vault.startswith("0x") else "0x" + vault
if not re.fullmatch(r"0x[0-9a-fA-F]{64}", vault) or int(vault, 16) == 0:
    sys.exit("vault_hex must be non-zero 32 bytes hex")
if not isinstance(ops, list) or len(ops) != 3:
    sys.exit("need 3 distinct operator EVM addresses")
for o in ops:
    if not isinstance(o, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", o) or int(o, 16) == 0:
        sys.exit("invalid operator EVM address")
if len({o.lower() for o in ops}) != 3: sys.exit("need 3 distinct operator EVM addresses")
print("BBC_VAULT_HEX=" + shlex.quote(vault))
print("BBC_CHAIN_ID=3149922307")
print("BBC_GENESIS_ID=" + shlex.quote(str(gen)))
for i, o in enumerate(ops, 1):
    print("OP%d=%s" % (i, shlex.quote(o)))
EOF
)" || { echo "invalid deployment parameters; refusing to deploy" >&2; exit 2; }
[ -n "$PARSED" ] || { echo "parameter parser returned nothing; refusing to deploy" >&2; exit 2; }
eval "$PARSED"
export BBC_VAULT_HEX BBC_CHAIN_ID BBC_GENESIS_ID OP1 OP2 OP3
export THRESHOLD=2
export DEPLOY_TIMELOCK=true
export TIMELOCK_DELAY="${TIMELOCK_DELAY:-60}"
DEPLOYER="$(cast wallet address --keystore "$DEPLOYER_KEYSTORE" --password-file "$DEPLOYER_PASSWORD_FILE")"
export ADMIN="${ADMIN:-$DEPLOYER}"
export GUARDIAN="${GUARDIAN:-$DEPLOYER}"

BAL="$(cast balance "$DEPLOYER" --rpc-url "$RPC")"
echo "deployer $DEPLOYER balance $BAL wei on Base Sepolia"
if [ "$BROADCAST" = 1 ] && [ "$BAL" = "0" ]; then echo "deployer has no Base Sepolia ETH" >&2; exit 3; fi

if [ "${BBC_CHAIN_ID:-}" = "3149922305" ] || [ "${BBC_CHAIN_ID:-}" != "3149922307" ]; then
  echo "refusing deployment: this e2e wrapper accepts only BBC regtest 3149922307" >&2
  exit 2
fi
: "${BBC_VAULT_HEX:?missing vault}" "${BBC_GENESIS_ID:?missing genesis}" "${OP1:?missing OP1}" "${OP2:?missing OP2}" "${OP3:?missing OP3}"

cd "$HERE/../evm"
ARGS=(script script/DeployWrappedBBC.s.sol:DeployWrappedBBC --rpc-url "$RPC" --keystore "$DEPLOYER_KEYSTORE" --password-file "$DEPLOYER_PASSWORD_FILE")
[ "$BROADCAST" = 1 ] && ARGS+=(--broadcast)
OUT="$(nice forge "${ARGS[@]}" 2>&1)" || { echo "$OUT" | tail -20; exit 1; }
echo "$OUT" | grep -E "deployed at|BBC Chain ID|SIMULATION|ONCHAIN" || true

if [ "$BROADCAST" = 1 ]; then
  TOKEN="$(echo "$OUT" | sed -n 's/.*WrappedBBC deployed at: \(0x[0-9a-fA-F]*\).*/\1/p' | tail -1)"
  TL="$(echo "$OUT" | sed -n 's/.*TimelockController deployed at: \(0x[0-9a-fA-F]*\).*/\1/p' | tail -1)"
  [ -n "$TOKEN" ] || { echo "could not find deployed token address" >&2; exit 1; }
  ONCHAIN_CID="$(cast call "$TOKEN" "bbcChainId()(uint32)" --rpc-url "$RPC" | awk '{print $1}')"
  [ "$ONCHAIN_CID" = "3149922307" ] || { echo "bbcChainId() = $ONCHAIN_CID, expected 3149922307" >&2; exit 1; }
  ONCHAIN_VAULT="$(cast call "$TOKEN" "bbcVault()(bytes32)" --rpc-url "$RPC")"
  [ "${ONCHAIN_VAULT,,}" = "${BBC_VAULT_HEX,,}" ] || { echo "bbcVault() mismatch" >&2; exit 1; }
  BLOCK=""
  RUN="broadcast/DeployWrappedBBC.s.sol/84532/run-latest.json"
  if [ -f "$RUN" ]; then
    TX="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(next((t["hash"] for t in d["transactions"] if t.get("contractName")=="WrappedBBC"), ""))' "$RUN")"
    if [ -n "$TX" ]; then BLOCK="$(cast receipt "$TX" blockNumber --rpc-url "$RPC")"; fi
  fi
  [ -n "$BLOCK" ] || { echo "could not determine deploy block" >&2; exit 1; }
  python3 - "$HERE/sepolia-deploy.json" "$TOKEN" "$TL" "$BLOCK" "$ADMIN" "$DEPLOYER" "$BBC_VAULT_HEX" "$BBC_GENESIS_ID" "$OP1" "$OP2" "$OP3" <<'EOF'
import json, sys
p, token, tl, block, admin, deployer, vault, gen, o1, o2, o3 = sys.argv[1:]
json.dump({
  "network": "base-sepolia", "evm_chain_id": 84532,
  "token": token, "timelock": tl or None, "deploy_block": int(block),
  "admin": tl or admin, "timelock_proposer": admin, "deployer": deployer, "threshold": 2,
  "bbc_chain_id": 3149922307, "bbc_genesis_id": gen, "vault_hex": vault,
  "operators_evm": [o1, o2, o3],
  "basescan_token": "https://sepolia.basescan.org/address/" + token,
  "basescan_timelock": ("https://sepolia.basescan.org/address/" + tl) if tl else None,
}, open(p, "w"), indent=2)
print("wrote", p)
EOF
fi
