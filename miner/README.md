# APEX testnet miner (experimental)

A browser (WebAssembly) and Android miner. **The tokens have no monetary value.**

## How a block is made
1. A batch of 16 synthetic orders is derived from the previous block, miner ID and nonce.
2. **Solver:** clear it with the APEX uniform-price engine.
3. **Watcher:** re-check every fill's limit and that assets balance.
4. Hash the result. With 10 leading zero bits it is a block worth 50 test APEX.

## What this is not
- **Not a new consensus breakthrough.** It is a hash lottery (proof of work) wrapped around
  solver and watcher computation. No security analysis or peer review has been done.
- **Not a shared coin.** There is no networking: each device keeps its own chain.
- **Not useful work yet.** The orders are synthetic.
- No wallets, transfers, difficulty adjustment or supply cap. Anyone can edit their own
  local data; the page re-verifies blocks but that protects nobody else.

## Build and publish
- A push to `mining-testnet` builds the APK and web zip (Actions → run → Artifacts).
- To let anyone download them: `git tag miner-v0.1.0 && git push origin miner-v0.1.0`.
- Browser: unzip and serve over HTTP, e.g. `python3 -m http.server`.
- The APK is debug-signed: each build has a new key, so uninstall before updating.
  Google Play does not allow on-device mining apps.
