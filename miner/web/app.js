const $ = id => document.getElementById(id);
let wallet, worker, chain, running = false, tried = 0;

// A page served by a node uses that node; the Android app uses the built-in address.
const served = location.hostname !== "appassets.androidplatform.net";
$("node").value = localStorage.getItem("apex-node") || NODE_URL || (served ? location.origin : "");

async function call(path, body) {
  const base = $("node").value.trim().replace(/\/+$/, "");
  if (!base) throw new Error("enter a node address");
  const res = await fetch(base + path, body && { method: "POST", body: JSON.stringify(body) });
  const json = await res.json();
  if (!res.ok) throw new Error(json.error || res.status);
  return json;
}

function show(status) {
  $("status").textContent = status || (running ? "mining" : "connected, not mining");
  $("height").textContent = chain ? chain.height : "–";
  $("bits").textContent = chain ? chain.bits : "–";
  $("balance").textContent = chain ? chain.balance : "–";
  $("toggle").textContent = running ? "Stop mining" : "Start mining";
  $("toggle").disabled = !running && !chain;
}

function update(state) {
  chain = state;
  if (running) worker.postMessage({ type: "job", job: chain });
  show();
}

async function refresh() {
  try {
    update(await call(`/state?id=${wallet.address}`));
  } catch (err) {
    chain = null;
    stop();
    show(`cannot reach node: ${err.message}`);
  }
}

function stop() {
  if (worker) worker.terminate();
  worker = null;
  running = false;
  show();
}

function startMining() {
  running = true;
  worker = new Worker("worker.js");
  worker.onerror = () => { stop(); show("failed to load the miner"); };
  worker.onmessage = async ({ data }) => {
    if (data.type === "progress") tried += data.tried;
    if (data.type !== "block") return;
    try {
      update(await call("/block", { miner: wallet.address, height: data.height, nonce: data.nonce }));
    } catch {
      await refresh(); // someone else got there first, or the node is down
      if (worker) worker.postMessage({ type: "retry" });
    }
  };
  worker.postMessage({ type: "power", value: $("power").value / 100 });
  worker.postMessage({ type: "start", miner: wallet.address, job: chain });
  show();
}

$("toggle").onclick = () => (running ? stop() : startMining());
$("power").oninput = e => {
  $("pct").textContent = e.target.value;
  if (worker) worker.postMessage({ type: "power", value: e.target.value / 100 });
};
$("node").onchange = () => {
  localStorage.setItem("apex-node", $("node").value.trim());
  stop();
  chain = null;
  refresh();
};
$("send").onsubmit = async e => {
  e.preventDefault();
  try {
    await refresh();
    const to = $("to").value, amount = Number($("amount").value);
    update(await call("/transfer", await wallet.transfer(to, amount, chain.nonce)));
    $("sent").textContent = `Sent ${amount}.`;
  } catch (err) {
    $("sent").textContent = `Not sent: ${err.message}`;
  }
};
$("backup").onclick = () => { $("secret").value = wallet.secret; };
$("restore").onclick = async () => {
  try {
    const restored = await openWallet($("secret").value.trim());
    if (!confirm("Replace the wallet on this device? Back up the current one first.")) return;
    storeWallet(restored.secret);
    location.reload();
  } catch {
    show("that is not a valid secret key");
  }
};
// Never mine in the background.
document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); });
setInterval(() => { $("rate").textContent = tried; tried = 0; }, 1000);

loadWallet().then(w => {
  wallet = w;
  $("address").textContent = w.address;
  refresh();
  setInterval(() => { if (!document.hidden) refresh(); }, 3000);
}).catch(() => show("this browser cannot create Ed25519 wallets; please update it"));
