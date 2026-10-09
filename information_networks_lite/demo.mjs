// Creates demo users (alice, bob) with the browser's own crypto.js, then proves it interoperates
// with the server: encrypted item round trip + a signed share.   Usage: node demo.mjs [url]
import assert from "node:assert/strict";
import { createRequire } from "node:module";

globalThis.hashwasm = createRequire(import.meta.url)("./frontend/static/vendor/argon2.umd.min.js");
const c = await import("./frontend/static/js/crypto.js");
const BASE = process.argv[2] || "http://127.0.0.1:8000";

// A minimal "browser": remembers the session and CSRF cookies.
async function newBrowser() {
  const jar = {};
  const store = (res) => res.headers.getSetCookie().forEach((l) => {
    const [kv] = l.split(";"); const i = kv.indexOf("="); jar[kv.slice(0, i)] = kv.slice(i + 1);
  });
  const cookies = () => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join("; ");
  store(await fetch(BASE + "/"));
  return async (method, path, body) => {
    const res = await fetch(BASE + "/api" + path, {
      method, headers: { "Content-Type": "application/json", "X-CSRFToken": jar.csrftoken, Cookie: cookies() },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    store(res);
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error(`${method} ${path} -> ${res.status} ${JSON.stringify(data)}`);
    return data;
  };
}

async function signUp(username, password) {
  const api = await newBrowser();
  const made = await c.createAccount(username, password, await api("GET", "/kdf"));
  const user = await api("POST", "/register", made.payload);
  return { api, user, keys: made.session };
}

const run = Date.now().toString(36);
const suffix = process.env.DEMO_PLAIN ? "" : `_${run}`;
const alice = await signUp(`alice${suffix}`, "alice-demo-master-password!");
const bob = await signUp(`bob${suffix}`, "bob-demo-master-password?");
console.log(`created ${alice.user.username} / ${bob.user.username} (passwords: alice-demo-master-password! / bob-demo-master-password?)`);

const item = { title: "Demo: email", username: "alice@example.com", password: "s3cret-demo-pw", url: "https://mail.example.com", notes: "" };
const uid = globalThis.crypto.randomUUID();
const seal = (version, it) => c.sealItem({ vaultKey: alice.keys.vaultKey, signingPrivateKey: alice.keys.signingPrivateKey, userId: alice.user.id, uid, version, item: it });
const stored = await alice.api("POST", "/items", await seal(1, item));
assert.ok(!JSON.stringify(stored).includes("s3cret"), "server must only hold ciphertext");
const [back] = await alice.api("GET", "/items");
const open = (record) => c.openItem({ vaultKey: alice.keys.vaultKey, signingPublicKey: alice.user.signing_public_key, userId: alice.user.id, record });
assert.deepEqual(await open(back), item);
console.log("item: encrypted + signed in JS, stored, fetched, verified, decrypted ✓");
const fresh = await c.sealItem({ vaultKey: alice.keys.vaultKey, signingPrivateKey: alice.keys.signingPrivateKey, userId: alice.user.id, uid: globalThis.crypto.randomUUID(), version: 1, item });
await assert.rejects(alice.api("POST", "/items", { ...fresh, signature: back.signature }), /signature/);
await alice.api("PUT", `/items/${back.id}`, await seal(2, { ...item, notes: "edited" }));
await assert.rejects(alice.api("PUT", `/items/${back.id}`, await seal(2, item)), /conflict/);
console.log("server rejects forged signatures and stale versions ✓");

const bobKeys = await alice.api("GET", `/users/${bob.user.username}/keys`);
assert.equal(await c.fingerprint(bobKeys.encryption_public_key), bobKeys.fingerprint);
await alice.api("POST", "/shares", await c.createShare({
  sender: alice.user.username, recipient: bob.user.username,
  recipientEncryptionPublicKey: bobKeys.encryption_public_key, signingPrivateKey: alice.keys.signingPrivateKey, item,
}));
const [share] = (await bob.api("GET", "/shares")).inbox;
assert.deepEqual(await c.openShare(share, bob.keys.encryptionPrivateKey), item);
console.log("share: JS RSA-PSS signature accepted by the server, bob verified + decrypted it ✓");
