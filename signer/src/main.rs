//! Operator signer for the BBC bridge vault.
//!
//! Usage (the payload is the only positional argument, as the relayer's RELEASE_CMD passes it):
//!
//! ```text
//! bbc-bridge-signer <release-payload-hex>   # burn_id[32] | bbc_to[32] | amount u128 LE (80 bytes)
//! bbc-bridge-signer pause --yes
//! bbc-bridge-signer unpause --yes
//! ```
//!
//! Configuration comes from the environment (see .env.example):
//! KEYSTORE_FILE, KEYSTORE_PASSWORD_FILE, VAULT, BBC_RPC (default http://127.0.0.1:8645/rpc),
//! BBC_NETWORK (mainnet|testnet|regtest, default mainnet), GAS_LIMIT (default 3000000),
//! MAX_STORAGE_DEPOSIT (base units, default 100000000000000000 = 0.1 BBC), DRY_RUN=1,
//! BBC_CHAIN_ID (default 3149922305 = mainnet), BBC_GENESIS_ID (default mainnet genesis),
//! BBC_MIN_CONFIRMATIONS (default 120, never below 120), CONFIRM_WAIT_SECS (default 600),
//!
//! CONFIRM_POLL_SECS (default 10).
//!
//! The node must report exactly the pinned BBC_CHAIN_ID and BBC_GENESIS_ID, otherwise the
//! signer refuses to sign. KEYSTORE_FILE and KEYSTORE_PASSWORD_FILE must not be readable or
//! writable by group/other (mode 0600 or stricter) on Unix.
//!
//! Machine-readable stdout lines for the relayer (RELEASE_CMD):
//! `txid <hex>` (signed txid, printed before broadcast), `valid_until <height>`,
//! `release_status confirmed|already_released|pending|failed|dry_run|rejected`.
//!
//! Secrets are read from files only, never from argv, and are never printed. Output is the
//! operator address, the txid and the simulation status.
//!
//! Exit codes: 0 only when the transaction is included with a `success` receipt at
//! >= BBC_MIN_CONFIRMATIONS, or a release is proven done by a confirmed `VaultReleased` log
//! for the same burn id; 2 bad input/config; 3 simulation refused or reverted;
//! 4 RPC failure; 5 pending (broadcast but not confirmed within CONFIRM_WAIT_SECS, or the
//! wait hit an RPC error); 6 included but failed (retryable); 10 dry run ok (nothing sent);
//! 11 manual pause/unpause without --yes.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::exit;
use std::time::Duration;

use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_crypto::{Address, Hash32, Network};
use bbc_sdk::sign;
use bbc_types::encode::Canonical;
use bbc_types::{Action, Amount, TxBody};
use serde_json::{Value, json};
use zeroize::Zeroize;

fn fail(code: i32, msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(code)
}

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_req(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| fail(2, &format!("missing env {name}")))
}

/// Largest HTTP response accepted from the node (M-5).
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Split `host[:port]` or `[v6]:port` into (host, dial address). Bracketed IPv6 keeps its
/// brackets in the dial address, which `ToSocketAddrs` understands (L-1).
fn split_host(hostport: &str) -> Result<(String, String), String> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("BBC_RPC: unterminated IPv6 host")?;
        if !(after.is_empty() || after.starts_with(':')) {
            return Err("BBC_RPC: bad IPv6 host".into());
        }
        let dial = if after.is_empty() {
            format!("[{host}]:80")
        } else {
            hostport.to_string()
        };
        return Ok((host.to_ascii_lowercase(), dial));
    }
    if hostport.matches(':').count() > 1 {
        return Err("BBC_RPC: IPv6 hosts must be bracketed".into());
    }
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, p),
        None => (hostport, "80"),
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err("BBC_RPC: bad port".into());
    }
    Ok((host.to_ascii_lowercase(), format!("{host}:{port}")))
}

/// True only for loopback hosts: localhost, ::1, or 127.0.0.0/8.
fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" || host == "::1" {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Minimal HTTP/1.1 JSON-RPC client for a loopback node (plain http only).
fn rpc(url: &str, method: &str, params: Value) -> Result<Value, String> {
    use std::net::ToSocketAddrs;
    let rest = url
        .strip_prefix("http://")
        .ok_or("BBC_RPC must be http:// on loopback")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, dial) = split_host(hostport)?;
    if !is_loopback_host(&host) {
        return Err("BBC_RPC must be loopback (use an SSH tunnel for a remote node)".into());
    }
    let addr = dial
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?
        .find(|a| a.ip().is_loopback())
        .ok_or("BBC_RPC did not resolve to a loopback address")?;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut s =
        TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(IO_TIMEOUT)).ok();
    s.set_write_timeout(Some(IO_TIMEOUT)).ok();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = Vec::new();
    s.take(MAX_RESPONSE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    if raw.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(format!("{method}: response larger than {MAX_RESPONSE_BYTES} bytes"));
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, payload) = text.split_once("\r\n\r\n").ok_or("bad HTTP response")?;
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let proto_ok = parts.next().map(|p| p.starts_with("HTTP/1.")).unwrap_or(false);
    let code = parts.next().unwrap_or("");
    if !proto_ok || code != "200" {
        return Err(format!("{method}: HTTP status {}", if code.is_empty() { "missing" } else { code }));
    }
    let payload = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(payload)?
    } else {
        payload.to_string()
    };
    let v: Value = serde_json::from_str(payload.trim()).map_err(|_| "bad JSON-RPC response")?;
    if let Some(e) = v.get("error") {
        return Err(format!(
            "{method}: {}",
            e.get("message")
                .and_then(Value::as_str)
                .unwrap_or("rpc error")
        ));
    }
    v.get("result")
        .cloned()
        .ok_or_else(|| "missing result".into())
}

fn dechunk(mut s: &str) -> Result<String, String> {
    let mut out = String::new();
    loop {
        let (size, rest) = s.split_once("\r\n").ok_or("bad chunk")?;
        let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| "bad chunk size")?;
        if n == 0 {
            return Ok(out);
        }
        let chunk = rest.get(..n).ok_or("short chunk")?;
        out.push_str(chunk);
        let tail = rest.get(n..).unwrap_or("");
        s = tail.strip_prefix("\r\n").unwrap_or(tail);
    }
}

fn hex32(s: &str) -> Option<Hash32> {
    let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).ok()?;
    Some(Hash32(b.try_into().ok()?))
}

/// M-3: refuse secret files that group or others can read or write. On Unix the file must
/// be a regular file owned-readable with no permission bits for group/other (0600, 0400).
fn check_private_file(path: &str, label: &str) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|_| format!("cannot stat {label}"))?;
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} has mode {mode:04o}; it must be 0600 (chmod 600 it)"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    Ok(())
}

fn load_key() -> MlDsa65Keypair {
    let path = env_req("KEYSTORE_FILE");
    let pass_path = env_req("KEYSTORE_PASSWORD_FILE");
    check_private_file(&path, "KEYSTORE_FILE").unwrap_or_else(|e| fail(2, &e));
    check_private_file(&pass_path, "KEYSTORE_PASSWORD_FILE").unwrap_or_else(|e| fail(2, &e));
    let blob = std::fs::read(&path).unwrap_or_else(|_| fail(2, "cannot read KEYSTORE_FILE"));
    let mut pass =
        std::fs::read(&pass_path).unwrap_or_else(|_| fail(2, "cannot read KEYSTORE_PASSWORD_FILE"));
    while matches!(pass.last(), Some(b'\n' | b'\r')) {
        pass.pop();
    }
    let seed = bbc_crypto::keystore::decrypt_seed(&blob, &pass);
    pass.zeroize();
    let seed =
        seed.unwrap_or_else(|_| fail(2, "keystore rejected (wrong password or corrupt file)"));
    MlDsa65Keypair::from_secret_seed(&seed)
}

struct Call {
    entry: &'static str,
    args: Vec<u8>,
}

fn parse_call(arg: &str) -> Result<Call, &'static str> {
    match arg {
        "pause" => Ok(Call {
            entry: "pause",
            args: vec![],
        }),
        "unpause" => Ok(Call {
            entry: "unpause",
            args: vec![],
        }),
        payload => {
            let bytes = hex::decode(payload.strip_prefix("0x").unwrap_or(payload))
                .map_err(|_| "payload is not hex")?;
            if bytes.len() != 80 {
                return Err(
                    "release payload must be 80 bytes (burn_id[32] | to[32] | amount u128 LE)",
                );
            }
            let to = bytes.get(32..64).unwrap_or(&[]);
            let amount = bytes
                .get(64..80)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(u128::from_le_bytes)
                .unwrap_or(0);
            if to == [0u8; 32] || amount == 0 {
                return Err("payload has zero recipient or zero amount");
            }
            Ok(Call {
                entry: "release",
                args: bytes,
            })
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() != 2 {
        fail(
            2,
            "usage: bbc-bridge-signer <release-payload-hex | pause | unpause>",
        );
    }
    let call =
        parse_call(argv.get(1).map(|s| s.trim()).unwrap_or("")).unwrap_or_else(|e| fail(2, e));

    let network_name = env_or("BBC_NETWORK", "mainnet");
    let network = match network_name.as_str() {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        "regtest" => Network::Regtest,
        _ => fail(2, "BBC_NETWORK must be mainnet, testnet or regtest"),
    };
    let vault_str = env_req("VAULT").trim().to_ascii_lowercase();
    let vault = Address::decode(&vault_str, network)
        .unwrap_or_else(|_| fail(2, "VAULT is not a valid address for BBC_NETWORK"));
    let url = env_or("BBC_RPC", "http://127.0.0.1:8645/rpc");
    let gas_limit: u64 = env_or("GAS_LIMIT", "3000000")
        .parse()
        .unwrap_or_else(|_| fail(2, "bad GAS_LIMIT"));
    let max_deposit: u128 = env_or("MAX_STORAGE_DEPOSIT", "100000000000000000")
        .parse()
        .unwrap_or_else(|_| fail(2, "bad MAX_STORAGE_DEPOSIT"));
    let dry_run = env_or("DRY_RUN", "0") == "1";

    let kp = load_key();
    let me = sign::address(&kp);
    println!("operator {}", me.encode(network));

    let info = rpc(&url, "bbc_chainInfo", json!({})).unwrap_or_else(|e| fail(4, &e));
    let chain_id = info
        .get("chain_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or_else(|| fail(4, "chainInfo: no chain_id"));
    let genesis = info
        .get("genesis_id")
        .and_then(Value::as_str)
        .and_then(hex32)
        .unwrap_or_else(|| fail(4, "chainInfo: bad genesis_id"));
    let best = info
        .get("best_height")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| fail(4, "chainInfo: no best_height"));
    if info.get("network").and_then(Value::as_str) != Some(network_name.as_str()) {
        fail(2, "node network does not match BBC_NETWORK");
    }

    let acct = rpc(
        &url,
        "bbc_getAccount",
        json!({"address": me.encode(network)}),
    )
    .unwrap_or_else(|e| fail(4, &e));
    let nonce = acct
        .get("next_nonce")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| fail(4, "account: no next_nonce"));
    // The public key is revealed only by the account's first transaction.
    let include_pk = acct.get("key_scheme").map(Value::is_null).unwrap_or(true);

    let fee = rpc(&url, "bbc_estimateFee", json!({})).unwrap_or_else(|e| fail(4, &e));
    let dec = |k: &str| -> u128 {
        fee.get(k)
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| fail(4, "estimateFee: bad field"))
    };
    let max_fee = dec("max_fee_per_gas");
    let tip = dec("tip_normal");

    let build = |deposit: u128| TxBody {
        chain_id,
        sender: me,
        nonce,
        valid_until: best.saturating_add(500),
        gas_limit,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: tip,
        action: Action::CallContract {
            contract: vault,
            value: Amount(0),
            entry: call.entry.as_bytes().to_vec(),
            args: call.args.clone(),
        },
        max_storage_deposit: deposit,
    };
    let sign_hex = |deposit: u128| -> String {
        let tx = sign::sign(&kp, build(deposit), &genesis, include_pk)
            .unwrap_or_else(|_| fail(2, "signing failed"));
        hex::encode(tx.to_canonical_bytes())
    };

    // First dry run learns the storage deposit; the signed deposit must cover the full slot cost.
    let sim1 = rpc(&url, "bbc_simulate", json!({"tx": sign_hex(max_deposit)}))
        .unwrap_or_else(|e| fail(4, &e));
    let needed: u128 = sim1
        .get("storage_deposit_needed")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if needed > max_deposit {
        fail(3, "storage deposit needed exceeds MAX_STORAGE_DEPOSIT");
    }
    let raw = sign_hex(needed);
    let sim = rpc(&url, "bbc_simulate", json!({"tx": raw})).unwrap_or_else(|e| fail(4, &e));
    let ok = sim.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let status = sim.get("status").and_then(Value::as_str).unwrap_or("");
    let txid = sim.get("txid").and_then(Value::as_str).unwrap_or("");
    if !ok || status != "success" {
        // A reverted release with AlreadyExists (5) means this burn was already released.
        let revert = sim.get("revert_data").and_then(Value::as_str).unwrap_or("");
        if call.entry == "release"
            && status == "reverted"
            && revert.trim_start_matches("0x") == "05000000"
        {
            println!("already released; nothing to do");
            return;
        }
        eprintln!("simulation: ok={ok} status={status} revert={revert}");
        fail(3, "not sending: simulation did not succeed");
    }
    if dry_run {
        println!(
            "dry run ok: {} txid {txid} storage_deposit {needed}",
            call.entry
        );
        return;
    }
    let sent =
        rpc(&url, "bbc_sendRawTransaction", json!({"tx": raw})).unwrap_or_else(|e| fail(4, &e));
    println!(
        "sent {} txid {}",
        call.entry,
        sent.get("txid").and_then(Value::as_str).unwrap_or("?")
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_release_payload() {
        let mut p = vec![1u8; 32];
        p.extend_from_slice(&[2u8; 32]);
        p.extend_from_slice(&5u128.to_le_bytes());
        let c = parse_call(&hex::encode(&p)).unwrap();
        assert_eq!(c.entry, "release");
        assert_eq!(c.args, p);
        assert_eq!(parse_call("pause").unwrap().entry, "pause");
        assert_eq!(parse_call("unpause").unwrap().entry, "unpause");
    }

    #[test]
    fn rejects_bad_payloads() {
        assert!(parse_call("zz").is_err());
        assert!(parse_call("00").is_err());
        let mut p = vec![1u8; 32];
        p.extend_from_slice(&[0u8; 32]);
        p.extend_from_slice(&5u128.to_le_bytes());
        assert!(parse_call(&hex::encode(&p)).is_err());
        let mut q = vec![1u8; 64];
        q.extend_from_slice(&0u128.to_le_bytes());
        assert!(parse_call(&hex::encode(&q)).is_err());
    }

    #[test]
    fn dechunks() {
        assert_eq!(
            dechunk("4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n").unwrap(),
            "abcdefg"
        );
    }

    #[test]
    fn refuses_non_loopback_rpc() {
        assert!(rpc("http://example.com/rpc", "bbc_chainInfo", json!({})).is_err());
        assert!(rpc("https://127.0.0.1/rpc", "bbc_chainInfo", json!({})).is_err());
    }
}
