const REWARD = 50; // must match work.rs
const $ = id => document.getElementById(id);

function read() {
  try {
    const s = JSON.parse(localStorage.getItem("apex-testnet"));
    if (s && typeof s.miner === "string" && Array.isArray(s.nonces)) return s;
  } catch {}
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
  return { miner: id, nonces: [] };
}
function save() {
  try { localStorage.setItem("apex-testnet", JSON.stringify(state)); } catch {}
}

const state = read();
let worker, prev, running = false, tried = 0;

function show() {
  $("miner").textContent = state.miner;
  $("blocks").textContent = state.nonces.length;
  $("balance").textContent = state.nonces.length * REWARD;
  $("tip").textContent = state.nonces.length ? prev : "none";
  $("status").textContent = running ? "mining" : "stopped";
  $("toggle").textContent = running ? "Stop mining" : "Start mining";
}

function newWorker() {
  worker = new Worker("worker.js");
  worker.onerror = () => { $("status").textContent = "failed to load the miner"; };
  worker.onmessage = ({ data }) => {
    if (data.type === "verified") {
      state.nonces = data.valid;
      prev = data.prev;
      $("toggle").disabled = false;
      save(); show();
    } else if (data.type === "block") {
      state.nonces.push(data.nonce);
      prev = data.hash;
      save(); show();
    } else if (data.type === "progress") {
      tried += data.tried;
    }
  };
  worker.postMessage({ type: "power", value: $("power").value / 100 });
}

function stop() {
  if (!running) return;
  running = false;
  worker.terminate();
  newWorker();
  show();
}

$("toggle").onclick = () => {
  if (running) return stop();
  running = true;
  worker.postMessage({ type: "start", miner: state.miner, height: state.nonces.length + 1, prev });
  show();
};
$("power").oninput = e => {
  $("pct").textContent = e.target.value;
  worker.postMessage({ type: "power", value: e.target.value / 100 });
};
// Never mine in the background.
document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); });
setInterval(() => { $("rate").textContent = tried; tried = 0; }, 1000);

newWorker();
worker.postMessage({ type: "verify", miner: state.miner, nonces: state.nonces });
