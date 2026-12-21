// Runs the WASM core off the UI thread. The app keeps the job (chain tip) current.
const STEP = 16; // attempts between progress reports
let wasm, job, miner, duty = 0.25, started = false;

const unHex = h => h.match(/../g).map(x => parseInt(x, 16));
const solved = new Set(); // tips already solved, waiting for the node's reply

async function run() {
  let nonce = crypto.getRandomValues(new Uint32Array(1))[0] >>> 1;
  for (;;) {
    if (solved.has(job.tip)) {
      await new Promise(r => setTimeout(r, 100));
      continue;
    }
    const began = performance.now();
    const { tip, height, bits } = job;
    wasm.input_clear();
    for (const b of unHex(tip)) wasm.input_push(b);
    for (const b of new TextEncoder().encode(miner)) wasm.input_push(b);
    const found = wasm.mine(height + 1, nonce, STEP, bits);
    const tried = found < 0 ? STEP : found - nonce + 1;
    nonce += tried;
    if (found >= 0) {
      solved.add(tip);
      postMessage({ type: "block", height: height + 1, nonce: found });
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
  if (data.type === "job") job = data.job;
  if (data.type === "retry") solved.clear();
  if (data.type === "start" && !started) {
    started = true;
    miner = data.miner;
    job = data.job;
    run();
  }
};
