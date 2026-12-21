// Runs the WASM core off the UI thread. The same worker verifies and mines.
const STEP = 16; // attempts between progress reports
let wasm, duty = 0.25;

const fromHex = h => h.match(/../g).map(x => parseInt(x, 16));
const GENESIS = "00".repeat(32);

function load(prev, miner) {
  wasm.input_clear();
  for (const b of fromHex(prev)) wasm.input_push(b);
  for (const b of new TextEncoder().encode(miner)) wasm.input_push(b);
}
const winningHash = () =>
  Array.from({ length: 32 }, (_, i) => wasm.hash_byte(i).toString(16).padStart(2, "0")).join("");

// Re-run every stored block: a balance is only shown if the chain checks out.
function verify(miner, nonces) {
  let prev = GENESIS, valid = [];
  for (const nonce of nonces) {
    load(prev, miner);
    if (wasm.mine(valid.length + 1, nonce, 1) !== nonce) break;
    prev = winningHash();
    valid.push(nonce);
  }
  return { valid, prev };
}

async function run(miner, height, prev) {
  let nonce = crypto.getRandomValues(new Uint32Array(1))[0] >>> 1;
  for (;;) {
    const began = performance.now();
    load(prev, miner);
    const found = wasm.mine(height, nonce, STEP);
    const tried = found < 0 ? STEP : found - nonce + 1;
    nonce += tried;
    if (found >= 0) {
      prev = winningHash();
      height += 1;
      postMessage({ type: "block", nonce: found, hash: prev });
    }
    postMessage({ type: "progress", tried });
    const busy = performance.now() - began;
    await new Promise(r => setTimeout(r, busy * (1 - duty) / duty));
  }
}

const ready = fetch("apex_miner.wasm")
  .then(r => r.arrayBuffer())
  .then(b => WebAssembly.instantiate(b, {}))
  .then(r => { wasm = r.instance.exports; });

onmessage = async ({ data }) => {
  await ready;
  if (data.type === "power") duty = data.value;
  if (data.type === "verify") postMessage({ type: "verified", ...verify(data.miner, data.nonces) });
  if (data.type === "start") run(data.miner, data.height, data.prev);
};
