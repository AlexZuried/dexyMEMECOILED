// The shared ledger: an ordered log of blocks and transfers. Every rule lives
// here, so the server and anyone auditing its log reach the same balances.
const crypto = require("crypto");
const fs = require("fs");

const GENESIS = "00".repeat(32);
const RULES = {
  reward: 50,
  halvingBlocks: 100_000, // caps supply just under 10 million
  minBits: 10,
  maxBits: 30,
  retargetBlocks: 10,
  targetMs: 30_000,
};
const HEX64 = /^[0-9a-f]{64}$/;
const isCount = n => Number.isSafeInteger(n) && n >= 0;

// DER prefix that turns a raw 32-byte Ed25519 public key into SPKI.
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const transferBytes = t => Buffer.from(`APEX-TRANSFER:${t.from}:${t.to}:${t.amount}:${t.nonce}`);

function signedBySender(t) {
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([SPKI, Buffer.from(t.from, "hex")]), format: "der", type: "spki",
    });
    return crypto.verify(null, transferBytes(t), key, Buffer.from(t.sig, "hex"));
  } catch {
    return false;
  }
}

async function loadCore(wasmPath) {
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
  const w = instance.exports;
  // Returns the block hash if `nonce` is a valid solution, else null.
  return (prev, miner, height, nonce, bits) => {
    w.input_clear();
    for (const b of Buffer.concat([Buffer.from(prev, "hex"), Buffer.from(miner)])) w.input_push(b);
    if (w.mine(height, nonce, 1, bits) !== nonce) return null;
    return Array.from({ length: 32 }, (_, i) => w.hash_byte(i).toString(16).padStart(2, "0")).join("");
  };
}

class Ledger {
  constructor(check, rules = {}) {
    this.check = check;
    this.rules = { ...RULES, ...rules };
    this.log = [];
    this.height = 0;
    this.tip = GENESIS;
    this.bits = this.rules.minBits;
    this.balances = new Map();
    this.nonces = new Map();
    this.times = [];
  }

  balance(id) { return this.balances.get(id) || 0; }
  nextNonce(id) { return this.nonces.get(id) || 0; }
  reward(height) {
    return Math.floor(this.rules.reward / 2 ** Math.floor((height - 1) / this.rules.halvingBlocks));
  }

  /** Validate and apply one entry. Throws, changing nothing, if it breaks a rule. */
  apply(entry) {
    if (entry?.type === "block") this.#block(entry);
    else if (entry?.type === "transfer") this.#transfer(entry);
    else throw new Error("unknown entry");
    this.log.push(entry);
  }

  #block({ miner, height, nonce, time }) {
    if (!HEX64.test(miner)) throw new Error("bad miner id");
    if (height !== this.height + 1) throw new Error("stale block");
    if (!isCount(nonce) || nonce > 0xffffffff || !isCount(time)) throw new Error("bad block");
    const hash = this.check(this.tip, miner, height, nonce, this.bits);
    if (!hash) throw new Error("invalid proof");
    this.balances.set(miner, this.balance(miner) + this.reward(height));
    this.height = height;
    this.tip = hash;
    this.times.push(time);
    this.#retarget();
  }

  // One bit (2x work) up or down when a window was off by more than 2x.
  #retarget() {
    const { retargetBlocks: n, targetMs, minBits, maxBits } = this.rules;
    if (this.times.length <= n) return;
    const took = this.times[this.times.length - 1] - this.times[0];
    if (took < (n * targetMs) / 2) this.bits = Math.min(maxBits, this.bits + 1);
    else if (took > n * targetMs * 2) this.bits = Math.max(minBits, this.bits - 1);
    this.times = [this.times[this.times.length - 1]];
  }

  #transfer(t) {
    if (!HEX64.test(t.from) || !HEX64.test(t.to)) throw new Error("bad address");
    if (!isCount(t.amount) || t.amount === 0) throw new Error("bad amount");
    if (t.nonce !== this.nextNonce(t.from)) throw new Error("bad nonce");
    if (!signedBySender(t)) throw new Error("bad signature");
    if (this.balance(t.from) < t.amount) throw new Error("insufficient balance");
    this.balances.set(t.from, this.balance(t.from) - t.amount);
    this.balances.set(t.to, this.balance(t.to) + t.amount);
    this.nonces.set(t.from, t.nonce + 1);
  }
}

module.exports = { Ledger, loadCore, transferBytes, RULES, GENESIS };
