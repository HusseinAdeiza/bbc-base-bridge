# Signature Board Read API

> **Status:** Specified, **not implemented**. There is no signature board server or board test in this
> repository yet. Aligned with the UI specification in `docs/API.md` on branch `ui-api-r1` @ `e289130`.
> Responses are advisory: the UI must check the claim against the pinned contract and the BBC lock.

One board serves one deployment: one WrappedBBC contract on one Base network and one BBC chain and
vault. The board pins that deployment in its configuration.

## Routes

| Method | Path | Purpose |
| --- | --- | --- |
| GET, HEAD | `/api/claims/:evmAddress` | Public, paginated list of stored claims whose signed `to` is this address |
| GET | `/api/claim/:claimId` | Public read of one claim |
| HEAD | same two read paths | Same status and headers as GET, no body |
| OPTIONS | same two read paths | Browser preflight for the read paths only |
| POST | `/api/sigs` | Operator-to-board upload only. Never returns claim data |

`/api/sigs` accepts only POST. GET, HEAD, OPTIONS and every other method on it return `405` with
`Allow: POST`. Read paths accept only GET, HEAD and OPTIONS.

## Responses

Success responses are UTF-8 JSON with `Content-Type: application/json; charset=utf-8`.
Every field below is always present; `null` means unknown or unavailable.

`GET /api/claim/0x729a52d3615aaf5465e9bc938bf65c128bdf72abd751cbe4c0c1ac724a02d3f2` (test vector
from [CLAIM-FORMAT.md](CLAIM-FORMAT.md)):

```json
{
  "format": "eip712-claim-v1",
  "claimId": "0x729a52d3615aaf5465e9bc938bf65c128bdf72abd751cbe4c0c1ac724a02d3f2",
  "bbcChainId": 3149922305,
  "bbcVault": "0xabababababababababababababababababababababababababababababababab",
  "bbcTxId": "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
  "bbcEventIndex": 0,
  "lockNonce": "42",
  "to": "0x2222222222222222222222222222222222222222",
  "amount": "10000000000000000000",
  "domain": {
    "name": "WrappedBBC",
    "version": "1",
    "chainId": 84532,
    "verifyingContract": "0x1111111111111111111111111111111111111111"
  },
  "signatures": [
    {
      "signer": "0x123ABAF7a75FE084F7F5Bf8dd7e3e6D9E6027B3b",
      "signature": "0x5768dc3f5f699b02177194fd742fd9576d20dc263d43fd6f7c542f74228cf81877199309f0eae6548d550b965d3419d9666990af9427cdd0a7019d386866e33c1c"
    },
    {
      "signer": "0x9B11740EA6d46b9176B1eBB69a1672BE9c2c63d8",
      "signature": "0x9e328ae85f0ea6a540bee4d93d88c5e2e34eacc71f56010dadb404f751e327c830e998e190f5010d9d984c84b57256ad67ac6441674944a8cc7118a9b14dc68e1c"
    }
  ],
  "threshold": 2,
  "status": "ready",
  "confirmations": {
    "current": 120,
    "required": 120
  },
  "claimedTx": null
}
```

`GET /api/claims/0x2222222222222222222222222222222222222222?limit=20`:

```json
{
  "address": "0x2222222222222222222222222222222222222222",
  "items": [],
  "limit": 20,
  "nextCursor": null
}
```

Each element of `items` has exactly the same fields as the single-claim response above. A valid address
with no stored claims returns `200` and an empty `items` array. That does not prove a lock does not
exist: the board stores a claim only after at least one operator uploads a signature. Unsigned locks
are shown by the relayer status API.

### Claim fields

| Field | Type | Meaning |
| --- | --- | --- |
| `format` | string | Always `"eip712-claim-v1"` |
| `claimId` | bytes32 | `keccak256(abi.encode(bbcTxId, bbcEventIndex))`, i.e. abi encoding as `(bytes32,uint32)` |
| `bbcChainId` | integer | BBC chain id, from the board's pinned token |
| `bbcVault` | bytes32 | BBC vault address, from the board's pinned token |
| `bbcTxId` | bytes32 | BBC lock transaction id |
| `bbcEventIndex` | integer | Event index within the BBC transaction, uint32 |
| `lockNonce` | string | Decimal uint64 BBC lock nonce |
| `to` | address | Signed recipient on Base |
| `amount` | string | Decimal base units, no leading zeroes (except `"0"`); 1 BBC = `1000000000000000000` |
| `domain` | object | EIP-712 domain: `name` (`"WrappedBBC"`), `version` (`"1"`), `chainId` (integer, 84532 or 8453), `verifyingContract` (WrappedBBC address) |
| `signatures` | array | `{ "signer": address, "signature": string }`. `signer` is recovered by the board from the signature, never copied from the upload. `signature` is canonical 65-byte low-s `r || s || v` hex with v = 27 or 28 |
| `threshold` | integer | Current `WrappedBBC.threshold()` (2 for the initial deployment) |
| `status` | string | `"pending"`, `"ready"` or `"claimed"` |
| `confirmations` | object | `current` (integer or null) and `required` (integer), BBC confirmations |
| `claimedTx` | string or null | Base transaction hash that emitted the `Claimed` event for this claim, or `null` if unclaimed or not yet indexed |

- Bytes32 values, transaction hashes and signatures are lowercase `0x`-prefixed hex. EVM addresses
  are EIP-55 checksummed. Input addresses are case-insensitive; a mixed-case address with an invalid
  checksum is rejected.
- To rebuild the signed message, use `bbcChainId`, `bbcVault`, `bbcTxId`, `bbcEventIndex`,
  `lockNonce`, `to` and `amount`, with primary type `Claim` as defined in
  [CLAIM-FORMAT.md](CLAIM-FORMAT.md). The UI compares `domain`, `bbcChainId` and `bbcVault` with its
  own pinned values before using the response.
- `signatures` contains only signatures that verify for this exact claim and whose recovered signer
  is currently an active operator, one entry per signer. It returns **all** such signatures (up to the
  operator count), sorted by numeric signer address, strictly ascending. Signatures from removed or
  rotated-out operators are omitted.
- To submit, take the first `threshold` entries:
  `claim(c.bbcTxId, c.bbcEventIndex, BigInt(c.lockNonce), c.to, BigInt(c.amount), c.signatures.slice(0, c.threshold).map(s => s.signature))`.
  The contract rejects any signature count other than `threshold`, so do not send the whole array
  when it has more entries.

### Status and confirmations

Evaluate in this order:

1. `claimed`: `WrappedBBC.isClaimed(bbcTxId, bbcEventIndex)` is true at the latest Base block.
   This takes precedence regardless of signatures.
2. `ready`: not claimed, and at least `threshold` valid active-operator signatures are returned.
3. `pending`: not claimed, and fewer than `threshold` valid signatures are returned.

`ready` means enough signatures exist; a pause or daily cap can still make the transaction revert.
`claimedTx` is found from the token's `Claimed(claimId, ...)` logs starting at the deployment block.
If the claiming transaction is removed by a Base reorg, the board recomputes both fields. `claimedTx`
is always `null` unless `status` is `claimed`.

`confirmations.current = max(0, best_height - lock.height)` and
`confirmations.required = max(120, BBC_MIN_CONFIRMATIONS, bbc_chainInfo.finality.recommended_confirmations or 0)`,
matching the relayer's claim-signing rule. The board reads the lock and chain info from a configured
BBC node and checks that node's chain id and genesis id. If the BBC data is unavailable or the lock
cannot be found, `confirmations.current` is `null`; operators sign only after the required
confirmations, so this does not by itself change `status`.

If Base state needed for `threshold`, active operators or `isClaimed` cannot be read, the board returns
`503 SERVICE_UNAVAILABLE` rather than guessing a status.

### Conflicting records

Operators are expected to sign identical fields for one `claimId`. If stored, still-valid signatures
for the same `claimId` cover different messages, the board keeps separate groups and selects the group
that matches the canonical BBC lock. If it cannot resolve the conflict, the single-claim endpoint
returns `503 DATA_CONFLICT`, and the address listing omits that claim. A claim entry never combines
signatures from different messages.

## Pagination

`GET /api/claims/:evmAddress?limit=<1..100>&cursor=<opaque>&status=<pending|ready|claimed>`

- `limit`: optional integer, default 20, minimum 1, maximum 100.
- `status`: optional; one of `pending`, `ready`, `claimed`. Without it, all statuses are included.
- Order: `lockNonce` numeric descending, then `claimId` lowercase hex ascending as a tie-breaker.
- `nextCursor`: opaque unpadded base64url string, at most 512 characters, or `null` on the last page.
  The server encodes a version, the last returned item's `(lockNonce, claimId)`, and a hash binding
  the cursor to the Base chain id, token, normalized recipient address and status filter. The next page
  starts strictly after that item in the ordering above. The cursor is not a secret or an authorization
  token; tampering is rejected by validation.
- `limit` may change between pages. Changing address or `status` requires starting again without a
  cursor. Pagination is not a snapshot; clients deduplicate by `claimId` and restart from the first
  page to refresh.
- Unknown, repeated or empty query parameters return `400 INVALID_PARAMETER`.
  `GET /api/claim/:claimId` accepts no query parameters.

## Errors

Every error has this shape, matching the UI specification. Messages are fixed text and contain no
internal details.

```json
{"error":{"code":"NOT_FOUND","message":"Claim not found.","requestId":"req_7f3a9c21"}}
```

| HTTP | `code` | Meaning |
| --- | --- | --- |
| 400 | `INVALID_ADDRESS` | Malformed EVM address or invalid mixed-case checksum |
| 400 | `INVALID_PARAMETER` | Malformed `claimId`, invalid limit or status, or unknown, repeated or empty query parameter |
| 400 | `INVALID_CURSOR` | Malformed cursor, or cursor bound to another deployment, address or filter |
| 400 | `INVALID_BODY` | Upload body is not valid JSON or has invalid fields |
| 403 | `FORBIDDEN` | Invalid or unauthorized upload signature, or browser request to the write path |
| 403 | `CORS_ORIGIN_DENIED` | Preflight from a missing or disallowed origin |
| 404 | `NOT_FOUND` | Unknown route, or no stored signature for the requested `claimId` |
| 405 | `METHOD_NOT_ALLOWED` | Unsupported method; includes `Allow` |
| 413 | `PAYLOAD_TOO_LARGE` | Upload body exceeds 1 KiB |
| 414 | `URI_TOO_LONG` | Request URL exceeds 2,048 characters |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | Upload is not `application/json` |
| 429 | `RATE_LIMITED` | Rate limit exceeded; includes `Retry-After` in seconds |
| 500 | `INTERNAL_ERROR` | Unexpected server error |
| 503 | `SERVICE_UNAVAILABLE` | Required Base data unavailable |
| 503 | `DATA_CONFLICT` | Unresolved conflicting signed claims |

## CORS

Only the two read paths may return CORS headers, and only for these origins:

- `https://bridge.blazarforce.net`
- `https://nft.blazarforce.net`
- Development only: `http://localhost:<port>`, with port 1 through 65535, and `http://localhost`
  (default port 80). Enabled by `SIG_BOARD_DEV_CORS=1`; off by default and never set in production.

Match the whole `Origin` header exactly. Never use a prefix match. Do not allow lookalike hosts
(`http://localhost.example.com`), subdomains, trailing paths, `https://localhost`, `127.0.0.1`,
`[::1]` or `null`.

For an allowed origin, echo that exact origin on GET, HEAD, preflight and error responses:

```http
Access-Control-Allow-Origin: https://nft.blazarforce.net
Access-Control-Expose-Headers: Retry-After, Cache-Control
Vary: Origin
```

Never send `Access-Control-Allow-Credentials`, and never use `*`. Browsers should use
`fetch(url, { credentials: "omit" })`. Every read-path response sends `Vary: Origin`; shared caches
must key on origin.

An allowed preflight returns `204` with the headers above plus:

```http
Access-Control-Allow-Methods: GET, HEAD, OPTIONS
Access-Control-Allow-Headers: Accept
Access-Control-Max-Age: 600
```

A preflight for any other method or request header, or from a disallowed origin, returns `403`.
A normal GET from a disallowed origin still receives the public data but no CORS permission headers,
so the browser cannot read it. Requests without `Origin`, such as server-side aggregators, are allowed
subject to rate limits. CORS is not authentication.

Success reads use `Cache-Control: public, max-age=5, must-revalidate`; errors use
`Cache-Control: no-store`. Never cache a claimed response permanently, because Base data can
reorganize before finality.

### Write path is not browser-facing

`POST /api/sigs` is server-to-server from operator relayers. The board and the reverse proxy send no
`Access-Control-*` headers for `/api/sigs`, including on errors and OPTIONS. The board rejects any
request to `/api/sigs` that carries `Origin` or a `Sec-Fetch-*` header with `403 FORBIDDEN`, before
storing anything. It requires `Content-Type: application/json` and a body of at most 1 KiB. It
authenticates the upload by recovering the EIP-712 signer and checking `WrappedBBC.isOperator`, as
described in [OPERATORS-EVM.md](OPERATORS-EVM.md). Header checks only keep browsers out; the signature
is the authentication. The legacy relayer routes `/status` and `/claims/:addr` are separate and must
not be publicly proxied as a substitute for this API.
