#!/usr/bin/env bash
# Reproducible wasm build of the bridge vault.
#   scripts/build-vault.sh          build and print sha256 + BBC code hash
#   scripts/build-vault.sh --check  two clean builds must be byte-identical and match scripts/expected/vault.txt
# BBC code hash = SHA3-256(0x14 || "BBC/v1/contract-code" || wasm).
set -euo pipefail
cd "$(dirname "$0")/.."
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_WASM32V1_NONE_RUSTFLAGS CARGO_BUILD_RUSTFLAGS || true
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

hashes() { # $1 = wasm
  python3 - "$1" <<'PY'
import hashlib, sys
b = open(sys.argv[1], 'rb').read()
print(f"sha256 {hashlib.sha256(b).hexdigest()}")
print(f"code_hash {hashlib.sha3_256(bytes([20]) + b'BBC/v1/contract-code' + b).hexdigest()}")
print(f"size {len(b)}")
PY
}

build() { # $1 = target dir
  nice cargo build -q --release --locked --target wasm32v1-none -p bbc-bridge-vault --target-dir "$1"
  echo "$1/wasm32v1-none/release/bbc_bridge_vault.wasm"
}

if [[ "${1:-}" == "--check" ]]; then
  a=$(mktemp -d); b=$(mktemp -d)
  trap 'rm -rf "$a" "$b"' EXIT
  wa=$(build "$a"); wb=$(build "$b")
  cmp "$wa" "$wb" || { echo "builds differ"; exit 1; }
  hashes "$wa" > "$a/h.txt"
  if ! diff -u scripts/expected/vault.txt "$a/h.txt"; then echo "hash mismatch"; exit 1; fi
  echo "reproducible: OK"; cat "$a/h.txt"
else
  w=$(build "${CARGO_TARGET_DIR:-$PWD/target}/vault-wasm")
  hashes "$w"; echo "wasm $w"
fi
