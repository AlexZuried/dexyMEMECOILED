#!/usr/bin/env node
// One-server shared chain. No dependencies beyond Node 20+.
const http = require("http");
const fs = require("fs");
const path = require("path");
const { Ledger, loadCore } = require("./ledger");

const WEB = path.join(__dirname, "..", "web");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
const MAX_BODY = 1024;
const LIMIT_PER_10S = 100;

async function start({ port = 8080, data = "chain.jsonl", rules } = {}) {
  const ledger = new Ledger(await loadCore(path.join(WEB, "apex_miner.wasm")), rules);
  if (fs.existsSync(data)) {
    // Replay re-checks everything; a corrupted file stops the server.
    for (const line of fs.readFileSync(data, "utf8").split("\n")) {
      if (line) ledger.apply(JSON.parse(line));
    }
  }
  const hits = new Map();
  const timer = setInterval(() => hits.clear(), 10_000);

  const send = (res, code, body) => {
    res.writeHead(code, { "content-type": "application/json", "access-control-allow-origin": "*" });
    res.end(JSON.stringify(body));
  };
  const state = id => ({
    height: ledger.height, tip: ledger.tip, bits: ledger.bits,
    balance: ledger.balance(id), nonce: ledger.nextNonce(id),
  });
  const submit = entry => {
    ledger.apply(entry);
    fs.appendFileSync(data, JSON.stringify(entry) + "\n");
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://node");
    const ip = req.socket.remoteAddress;
    if (req.method === "OPTIONS") {
      res.writeHead(204, { "access-control-allow-origin": "*", "access-control-allow-headers": "content-type" });
      return res.end();
    }
    if (req.method === "GET" && url.pathname === "/state") return send(res, 200, state(url.searchParams.get("id")));
    if (req.method === "GET" && url.pathname === "/log") return send(res, 200, ledger.log);
    if (req.method === "GET") {
      const file = path.join(WEB, path.basename(url.pathname === "/" ? "index.html" : url.pathname));
      if (!TYPES[path.extname(file)] || !fs.existsSync(file)) return send(res, 404, { error: "not found" });
      res.writeHead(200, { "content-type": TYPES[path.extname(file)] });
      return res.end(fs.readFileSync(file));
    }
    if (req.method !== "POST" || !["/block", "/transfer"].includes(url.pathname)) {
      return send(res, 404, { error: "not found" });
    }
    hits.set(ip, (hits.get(ip) || 0) + 1);
    if (hits.get(ip) > LIMIT_PER_10S) return send(res, 429, { error: "slow down" });
    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > MAX_BODY) req.destroy();
    });
    req.on("end", () => {
      try {
        const b = JSON.parse(body);
        submit(url.pathname === "/block"
          ? { type: "block", miner: b.miner, height: b.height, nonce: b.nonce, time: Date.now() }
          : { type: "transfer", from: b.from, to: b.to, amount: b.amount, nonce: b.nonce, sig: b.sig });
        send(res, 200, state(b.miner || b.from));
      } catch (err) {
        send(res, 400, { error: err.message });
      }
    });
  });
  server.on("close", () => clearInterval(timer));
  await new Promise(done => server.listen(port, done));
  return server;
}

module.exports = { start };
if (require.main === module) {
  start({ port: Number(process.env.PORT) || 8080, data: process.env.CHAIN_FILE || "chain.jsonl" })
    .then(s => console.log(`APEX testnet node on port ${s.address().port}`));
}
