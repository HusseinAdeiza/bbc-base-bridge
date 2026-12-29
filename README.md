# BBC bridge framework (testnet only, untested)

Flow: lock BBC in the vault -> wait for finality -> each operator's relayer signs ->
user collects 2 signatures and calls `claim` on the EVM chain to mint wBBC.
Return trip: `burnToBBC` -> operators call `release` on the vault.

Setup
1. Vault: set OPERATORS, copy `vault/` to `contracts/examples/vault`, add it to the workspace, build and deploy.
2. Token: deploy `evm/WrappedBBC.sol` (OpenZeppelin 5) on an EVM testnet such as Sepolia.
3. Relayers: `npm install`, set the env vars listed in `relayer.mjs`, run one per operator.

Not built yet
- A BBC transaction signer. Burns are watched and turned into `release` payloads (see `/status`);
  set RELEASE_CMD to your own program that sends the payload to the vault.
- Contract tests and an end-to-end run.

Web page: start a relayer and open http://localhost:8787. Token deploy now also takes a guardian address (pause).

Trust and risk
- This is a trusted bridge: any 2 operators can mint or release anything. Keep keys on separate machines.
- BBC finality is probabilistic. The node's recommended confirmations (about 120 blocks, roughly an hour
  by default) reduce reorg risk but do not remove it, especially while hashrate is low.
- Token has a guardian pause and a 1,000 per day mint limit; the vault has neither. No upgrade path. Get an audit, and legal advice, before real value moves.
