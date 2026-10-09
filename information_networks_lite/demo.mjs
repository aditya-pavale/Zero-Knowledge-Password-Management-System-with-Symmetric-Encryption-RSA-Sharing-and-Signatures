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
const userId = alice.user.id, signingPublicKey = alice.user.signing_public_key;
const mk = { vaultKey: alice.keys.vaultKey, signingPrivateKey: alice.keys.signingPrivateKey, userId };
const manifest = async (seq, entries) => ({ seq, signature: await c.signManifest({ signingPrivateKey: mk.signingPrivateKey, userId, seq, entries: new Map(entries) }) });
const seal = async (id, version, it, seq, entries) => ({ ...(await c.sealItem({ ...mk, uid: id, version, item: it })), manifest: await manifest(seq, entries) });

const stored = await alice.api("POST", "/items", await seal(uid, 1, item, 1, [[uid, 1]]));
assert.ok(!JSON.stringify(stored).includes("s3cret"), "server must only hold ciphertext");
const { items: [back], manifest: m1 } = await alice.api("GET", "/items");
const open = (record) => c.openItem({ vaultKey: mk.vaultKey, signingPublicKey, userId, record });
assert.deepEqual(await open(back), item);
assert.ok(await c.verifyManifest({ signingPublicKey, userId, seq: m1.seq, entries: new Map([[uid, 1]]), signature: m1.signature }));
console.log("item: encrypted + signed in JS, stored, fetched, verified (item + manifest), decrypted ✓");

const fresh = await seal(globalThis.crypto.randomUUID(), 1, item, 2, []);
await assert.rejects(alice.api("POST", "/items", { ...fresh, signature: back.signature }), /signature/);
await alice.api("PUT", `/items/${back.id}`, await seal(uid, 2, { ...item, notes: "edited" }, 2, [[uid, 2]]));
await assert.rejects(alice.api("PUT", `/items/${back.id}`, await seal(uid, 2, item, 3, [[uid, 2]])), /conflict/);
await assert.rejects(alice.api("PUT", `/items/${back.id}`, await seal(uid, 3, item, 2, [[uid, 3]])), /changed on another device/);
await assert.rejects(alice.api("PUT", `/items/${back.id}`, await seal(uid, 3, item, 3, [])), /manifest/);
console.log("server rejects forged signatures, stale versions/sequence numbers and wrong manifests ✓");

const bobKeys = await alice.api("GET", `/users/${bob.user.username}/keys`);
assert.equal(await c.fingerprint(bobKeys.encryption_public_key), bobKeys.fingerprint);
await alice.api("POST", "/shares", await c.createShare({
  sender: alice.user.username, recipient: bob.user.username,
  recipientEncryptionPublicKey: bobKeys.encryption_public_key, signingPrivateKey: alice.keys.signingPrivateKey, item,
}));
const [share] = (await bob.api("GET", "/shares")).inbox;
assert.deepEqual(await c.openShare(share, bob.keys.encryptionPrivateKey), item);
console.log("share: JS RSA-PSS signature accepted by the server, bob verified + decrypted it ✓");
