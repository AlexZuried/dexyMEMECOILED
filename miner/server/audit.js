#!/usr/bin/env node
// Re-check a node's whole history yourself: node audit.js https://node.example
const path = require("path");
const { Ledger, loadCore } = require("./ledger");

(async () => {
  const ledger = new Ledger(await loadCore(path.join(__dirname, "..", "web", "apex_miner.wasm")));
  const log = await (await fetch(new URL("/log", process.argv[2]))).json();
  for (const entry of log) ledger.apply(entry);
  console.log(`valid: ${ledger.height} blocks, ${log.length} entries, tip ${ledger.tip}`);
})().catch(err => { console.error("INVALID:", err.message); process.exit(1); });
