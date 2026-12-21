const test = require("node:test");
const assert = require("node:assert");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { Ledger, loadCore, transferBytes } = require("./ledger");
const { start } = require("./server");

const WASM = path.join(__dirname, "..", "web", "apex_miner.wasm");

function wallet() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const id = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const pay = (to, amount, nonce) => {
    const t = { type: "transfer", from: id, to, amount, nonce };
    t.sig = crypto.sign(null, transferBytes(t), privateKey).toString("hex");
    return t;
  };
  return { id, pay };
}

function mine(ledger, miner, time = 0) {
  for (let nonce = 0; ; nonce++) {
    if (ledger.check(ledger.tip, miner, ledger.height + 1, nonce, ledger.bits)) {
      const block = { type: "block", miner, height: ledger.height + 1, nonce, time };
      ledger.apply(block);
      return block;
    }
  }
}

test("blocks pay the miner and cannot be replayed or stolen", async () => {
  const ledger = new Ledger(await loadCore(WASM));
  const [a, b] = [wallet(), wallet()];
  const block = mine(ledger, a.id);
  assert.equal(ledger.balance(a.id), 50);
  assert.throws(() => ledger.apply(block), /stale/);
  assert.throws(() => ledger.apply({ ...block, miner: b.id, height: 2 }), /invalid proof/);
  assert.equal(ledger.balance(b.id), 0);
});

test("transfers need the owner's signature, the next nonce and enough funds", async () => {
  const ledger = new Ledger(await loadCore(WASM));
  const [a, b] = [wallet(), wallet()];
  mine(ledger, a.id);
  const ok = a.pay(b.id, 20, 0);
  assert.throws(() => ledger.apply({ ...ok, amount: 50 }), /signature/);
  assert.throws(() => ledger.apply({ ...b.pay(a.id, 1, 0), from: a.id }), /signature/);
  assert.throws(() => ledger.apply(a.pay(b.id, 51, 0)), /insufficient/);
  assert.throws(() => ledger.apply(a.pay(b.id, -5, 0)), /amount/);
  ledger.apply(ok);
  assert.throws(() => ledger.apply(ok), /nonce/);
  assert.deepEqual([ledger.balance(a.id), ledger.balance(b.id)], [30, 20]);
});

test("difficulty rises when blocks are fast and falls when slow; reward halves", async () => {
  const ledger = new Ledger(await loadCore(WASM), { retargetBlocks: 2, halvingBlocks: 3 });
  const a = wallet();
  for (let i = 0; i < 3; i++) mine(ledger, a.id, i);
  assert.equal(ledger.bits, 11);
  for (let i = 1; i <= 2; i++) mine(ledger, a.id, i * 10_000_000);
  assert.equal(ledger.bits, 10);
  assert.equal(ledger.balance(a.id), 50 * 3 + 25 * 2);
});

test("server shares one chain and restores it after a restart", async () => {
  const data = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "apex-")), "chain.jsonl");
  let server = await start({ port: 0, data });
  const url = () => `http://127.0.0.1:${server.address().port}`;
  const post = async (p, body) => (await fetch(url() + p, { method: "POST", body: JSON.stringify(body) })).status;
  const a = wallet();
  const scratch = new Ledger(await loadCore(WASM));
  const block = mine(scratch, a.id);
  assert.equal(await post("/block", block), 200);
  assert.equal(await post("/block", block), 400);
  server.close();
  server = await start({ port: 0, data });
  const state = await (await fetch(`${url()}/state?id=${a.id}`)).json();
  assert.deepEqual([state.height, state.balance], [1, 50]);
  server.close();
});
