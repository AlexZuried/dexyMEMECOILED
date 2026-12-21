// An Ed25519 key pair. The address is the public key; the secret is stored locally.
const toHex = bytes => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
const unHex = hex => Uint8Array.from(hex.match(/../g) || [], x => parseInt(x, 16));

async function openWallet(secret) {
  const key = await crypto.subtle.importKey("pkcs8", unHex(secret), "Ed25519", true, ["sign"]);
  const { x } = await crypto.subtle.exportKey("jwk", key);
  const raw = Uint8Array.from(atob(x.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const address = toHex(raw);
  return {
    address,
    secret,
    async transfer(to, amount, nonce) {
      const message = new TextEncoder().encode(`APEX-TRANSFER:${address}:${to}:${amount}:${nonce}`);
      const sig = toHex(await crypto.subtle.sign("Ed25519", key, message));
      return { from: address, to, amount, nonce, sig };
    },
  };
}

function storeWallet(secret) {
  localStorage.setItem("apex-wallet", secret);
}

async function loadWallet() {
  const saved = localStorage.getItem("apex-wallet");
  if (saved) return openWallet(saved);
  const pair = await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const secret = toHex(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  storeWallet(secret);
  return openWallet(secret);
}
