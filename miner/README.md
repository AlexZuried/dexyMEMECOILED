# APEX testnet miner and node (experimental)

A shared test coin: a browser and Android miner, and one small server that keeps the ledger.
**It has no monetary value.**

## Run the node
Download `apex-node.zip` from the workflow run, unzip, then with Node 20+:

```
node server/server.js        # http://localhost:8080 serves the web miner too
```

`PORT` and `CHAIN_FILE` set the port and ledger file. `server/Dockerfile` is included.
**For other people:** host it with HTTPS (wallets need it in browsers, and the Android app
requires it) and a persistent disk. Back up the chain file: it is the coin.

Set the repository variable `NODE_URL` (Settings, Secrets and variables, Actions, Variables)
to your node's address and rebuild, so the APK connects without typing.

## Rules
- Block: solver clears a synthetic batch, watcher re-checks it, then a hash lottery.
- Reward 50, halving every 100,000 blocks (under 10 million total).
- Difficulty adjusts toward one block per 30 seconds.
- Transfers are Ed25519-signed, with a nonce against replay. No fees.
- `node server/audit.js https://your-node` re-checks the whole history.

## Limits
- **Centralised.** The operator orders transactions and can censor, rewrite or reset the
  ledger. An audit proves a history is valid, not that it was never replaced.
- **Not a new consensus method**: proof of work, not security reviewed. One fast computer can
  out-mine every phone.
- The batches are synthetic, so mining does no useful work.
- Rate limiting is per connection address; behind a proxy all users share one limit.

## Publish
- A push to `mining-testnet` builds `apex-testnet-miner.apk` and `apex-node.zip`.
- Public download: `git tag miner-v0.1.0 && git push origin miner-v0.1.0`.
- The APK is debug-signed with a new key each build: **back up your wallet, then uninstall**
  before updating. Google Play does not allow on-device mining apps.
