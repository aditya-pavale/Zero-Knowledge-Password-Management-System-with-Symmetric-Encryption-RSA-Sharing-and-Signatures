// The whole UI. Everything is encrypted/decrypted here; the server only sees ciphertext.
// All user data is rendered via textContent (the h() helper), never innerHTML.
import * as c from "./crypto.js";

const $ = (id) => document.getElementById(id);
let me = null;     // profile from the server
let keys = null;   // unlocked keys, memory only
let tab = "vault";

// ---------------------------------------------------------------- helpers

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null) el.append(kid);
  return el;
}

async function api(method, path, body) {
  const csrf = (document.cookie.match(/csrftoken=([^;]+)/) || [])[1] || "";
  const res = await fetch("/api" + path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error((data && data.detail) || `Request failed (${res.status})`);
  return data;
}

let toastTimer;
function toast(msg, kind = "success") {
  const t = $("toast");
  t.textContent = msg;
  t.className = `toast ${kind}`;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 3500);
}

// Run an async action; show errors as toasts and disable the button meanwhile.
const act = (fn) => async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try { await fn(e); } catch (err) { toast(err.message, "error"); } finally { btn.disabled = false; }
};

function modal(title, ...body) {
  const m = $("modal");
  m.replaceChildren(h("div", { class: "modal-body" }, h("h2", {}, title), ...body));
  m.addEventListener("close", () => m.replaceChildren(), { once: true });  // don't leave plaintext in the DOM
  m.showModal();
  return m;
}

function copy(text) {
  navigator.clipboard.writeText(text);
  toast("Copied - clipboard clears in 30 s");
  setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
}

// A malicious server could answer "prelogin" with weak Argon2 settings to make offline guessing cheap.
function checkKdf(p) {
  if (p.kdf_memory_kib < 19456 || p.kdf_iterations < 2 || p.kdf_parallelism < 1)
    throw new Error("The server sent unsafe key-derivation settings. Refusing to continue.");
  return p;
}

// Trust-on-first-use pinning of other users' key fingerprints (per browser). A server that swaps a
// user's key later is caught here. Returns "new", "same" or "CHANGED".
function pin(username, kind, fingerprint) {
  const key = `pin:${kind}:${username}`;
  try {
    const known = localStorage.getItem(key);
    if (known === null) { localStorage.setItem(key, fingerprint); return "new"; }
    return known === fingerprint ? "same" : "CHANGED";
  } catch { return "new"; }  // storage unavailable: no pinning, fingerprints are still shown
}

const sealMine = (uid, version, item) =>
  c.sealItem({ vaultKey: keys.vaultKey, signingPrivateKey: keys.signingPrivateKey, userId: me.id, uid, version, item });

// Remember (per browser) the newest manifest number and item versions we have seen. A lower one means
// the server replayed an older, validly signed state.
function remember(key, value) {
  try {
    const seen = Number(localStorage.getItem(key) || 0);
    if (value < seen) return false;
    localStorage.setItem(key, String(value));
  } catch { /* storage unavailable: no rollback memory */ }
  return true;
}

// Download the vault and check the signed manifest against it. Throws if anything was hidden,
// removed, replaced or rolled back; edits are refused in that case (we would be signing a bad state).
async function loadVault() {
  const { items: records, manifest } = await api("GET", "/items");
  const entries = new Map(records.map((r) => [r.uid, r.version]));
  const bad = (why) => { throw new Error(`Vault integrity check FAILED: ${why}. Do not trust or edit this vault; the server may have been tampered with.`); };
  if (manifest.seq === 0) {
    if (records.length) bad("items exist but no signed manifest does");
  } else if (!(await c.verifyManifest({ signingPublicKey: keys.signingPublicKey, userId: me.id, seq: manifest.seq, entries, signature: manifest.signature }))) {
    bad("the item list does not match what you last signed (items hidden, removed, replaced or rolled back)");
  }
  if (!remember(`seq:${me.id}`, manifest.seq)) bad("the server returned an older state than this browser has seen");
  return { records, seq: manifest.seq, entries };
}

// Manifest for the vault as it will be after the change (version null = deleted).
async function nextManifest(state, uid, version) {
  const entries = new Map(state.entries);
  if (version === null) entries.delete(uid); else entries.set(uid, version);
  const seq = state.seq + 1;
  return { seq, signature: await c.signManifest({ signingPrivateKey: keys.signingPrivateKey, userId: me.id, seq, entries }) };
}

const written = (manifest) => remember(`seq:${me.id}`, manifest.seq);

async function addItem(item) {
  const state = await loadVault(), uid = crypto.randomUUID();
  const body = { ...(await sealMine(uid, 1, item)), manifest: await nextManifest(state, uid, 1) };
  await api("POST", "/items", body);
  written(body.manifest);
}

async function editItem(it, item) {
  const state = await loadVault();
  const body = { ...(await sealMine(it.uid, it.version + 1, item)), manifest: await nextManifest(state, it.uid, it.version + 1) };
  await api("PUT", `/items/${it.id}`, body);
  written(body.manifest);
}

async function deleteItem(it) {
  const state = await loadVault();
  const body = { manifest: await nextManifest(state, it.uid, null) };
  await api("DELETE", `/items/${it.id}`, body);
  written(body.manifest);
}

// ---------------------------------------------------------------- auto-lock

let lockTimer;
function resetLock() {
  clearTimeout(lockTimer);
  if (keys) lockTimer = setTimeout(logout, 10 * 60 * 1000);
}
for (const ev of ["pointerdown", "keydown"]) addEventListener(ev, resetLock);

async function logout() {
  try { await api("POST", "/logout", {}); } catch { /* already logged out */ }
  me = keys = null;
  render();
}

// ---------------------------------------------------------------- login / register

function authView() {
  let registering = false;
  const card = h("div", { class: "card auth" });
  const draw = () => {
    const user = h("input", { id: "u", autocomplete: "username", required: true });
    const pw = h("input", { id: "p", type: "password", autocomplete: registering ? "new-password" : "current-password", required: true });
    const pw2 = h("input", { type: "password", autocomplete: "new-password" });
    const go = h("button", { type: "submit" }, registering ? "Create account" : "Unlock");
    const form = h("form", {
      onsubmit: act(async (e) => {
        e.preventDefault();
        const [username, password] = [user.value.trim(), pw.value];
        if (registering) {
          const problems = c.masterPasswordProblems(password, username);
          if (problems.length) throw new Error(problems.join(" "));
          if (password !== pw2.value) throw new Error("Passwords don't match.");
          const made = await c.createAccount(username, password, checkKdf(await api("GET", "/kdf")));
          me = await api("POST", "/register", made.payload);
          keys = made.session;
        } else {
          const kdf = checkKdf(await api("POST", "/prelogin", { username }));
          const { authHash, encKey } = await c.deriveLoginSecrets(password, kdf.kdf_salt, kdf);
          me = await api("POST", "/login", { username, auth_hash: authHash });
          try {
            keys = await c.unlockAccount(me, encKey);
          } catch (e) {  // wrong data from the server: don't stay half logged in
            await api("POST", "/logout", {}).catch(() => {});
            me = keys = null;
            throw e;
          }
        }
        resetLock();
        render();
      }),
    },
      h("label", {}, "Username", user),
      h("label", {}, "Master password", pw),
      registering ? h("label", {}, "Repeat master password", pw2) : null,
      registering ? h("p", { class: "notice" }, "There is no recovery: if you forget the master password, your data is gone.") : null,
      go);
    card.replaceChildren(
      h("h1", {}, registering ? "Create account" : "Unlock your vault"), form,
      h("p", { class: "small" }, registering ? "Have an account? " : "New here? ",
        h("a", { href: "#", onclick: (e) => { e.preventDefault(); registering = !registering; draw(); } },
          registering ? "Log in" : "Create one")));
  };
  draw();
  return h("div", { class: "auth-wrap" }, card, h("div", { class: "card explainer" },
    h("h2", {}, "How it works"),
    h("ol", {},
      h("li", {}, "Your master password is stretched with Argon2id in this browser."),
      h("li", {}, "One half of the result logs you in; the other half encrypts your vault key. The server never gets the second half."),
      h("li", {}, "Items are encrypted with AES-256-GCM before upload, titles included."),
      h("li", {}, "Shares use RSA-OAEP + AES, signed with RSA-PSS."))));
}

// ---------------------------------------------------------------- vault

async function vaultView() {
  let state;
  try { state = await loadVault(); }
  catch (e) { return h("div", { class: "card item broken" }, h("h3", {}, "Vault not trusted"), h("p", { class: "error" }, e.message)); }
  const items = await Promise.all(state.records.map(async (r) => {
    try {
      const item = await c.openItem({ vaultKey: keys.vaultKey, signingPublicKey: keys.signingPublicKey, userId: me.id, record: r });
      if (!remember(`ver:${me.id}:${r.uid}`, r.version)) throw new Error("rollback");
      return { id: r.id, uid: r.uid, version: r.version, ...item };
    } catch (e) {
      const why = e.message === "rollback" ? "older version replayed by the server" : "signature invalid or data modified";
      return { id: r.id, title: `(rejected: ${why})`, broken: true };
    }
  }));
  const list = h("div", { class: "grid" });
  const search = h("input", { class: "grow", placeholder: "Search titles..." , oninput: () => draw() });
  function draw() {
    const q = search.value.toLowerCase();
    const shown = items.filter((i) => (i.title || "").toLowerCase().includes(q));
    list.replaceChildren(...shown.map(itemCard));
    if (!shown.length) list.append(h("p", { class: "muted" }, "Nothing here yet."));
  }
  const root = h("div", {}, h("div", { class: "toolbar" }, search,
    h("button", { onclick: () => editDialog() }, "+ New item")), list);
  draw();
  return root;
}

function itemCard(it) {
  const pw = h("code", {}, "••••••••");
  let shown = false;
  return h("div", { class: `card item${it.broken ? " broken" : ""}` },
    h("h3", {}, it.title),
    it.username ? h("p", { class: "muted" }, it.username) : null,
    it.url ? h("p", { class: "small muted" }, it.url) : null,
    it.password ? h("p", {}, pw) : null,
    it.notes ? h("p", { class: "notes small" }, it.notes) : null,
    it.broken ? null : h("div", { class: "actions wrap" },
      h("button", { class: "small secondary", onclick: () => { shown = !shown; pw.textContent = shown ? it.password : "••••••••"; } }, "Show"),
      h("button", { class: "small secondary", onclick: () => copy(it.password) }, "Copy"),
      h("button", { class: "small secondary", onclick: () => editDialog(it) }, "Edit"),
      h("button", { class: "small secondary", onclick: () => shareDialog(it) }, "Share"),
      h("button", { class: "small danger", onclick: act(async () => {
        if (!confirm("Delete this item?")) return;
        await deleteItem(it);
        render();
      }) }, "Delete")));
}

function editDialog(it = {}) {
  const f = {};
  const field = (name, label, el) => { f[name] = el; return h("label", {}, label, el); };
  const m = modal(it.id ? "Edit item" : "New item",
    field("title", "Title", h("input", { required: true, value: it.title || "" })),
    field("username", "Username", h("input", { value: it.username || "" })),
    field("password", "Password", h("input", { value: it.password || "" })),
    h("button", { class: "small secondary", onclick: () => (f.password.value = c.generatePassword(20)) }, "Generate"),
    field("url", "URL", h("input", { value: it.url || "" })),
    field("notes", "Notes", h("textarea", { rows: 3 }, it.notes || "")),
    h("div", { class: "actions" },
      h("button", { class: "secondary", onclick: () => m.close() }, "Cancel"),
      h("button", { onclick: act(async () => {
        const item = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]));
        if (!item.title.trim()) throw new Error("Title is required.");
        await (it.id ? editItem(it, item) : addItem(item));
        m.close();
        render();
      }) }, "Save")));
}

// ---------------------------------------------------------------- sharing

function shareDialog(it) {
  let recipient = null;
  const name = h("input", { placeholder: "recipient username" });
  const info = h("p", { class: "small" });
  const confirmBox = h("input", { type: "checkbox" });
  const send = h("button", { disabled: true, onclick: act(async () => {
    const { title, username, password, url, notes } = it;
    const share = await c.createShare({
      sender: me.username, recipient: recipient.username,
      recipientEncryptionPublicKey: recipient.encryption_public_key,
      signingPrivateKey: keys.signingPrivateKey, item: { title, username, password, url, notes },
    });
    await api("POST", "/shares", share);
    m.close();
    toast(`Shared with ${recipient.username}`);
  }) }, "Send");
  confirmBox.addEventListener("change", () => (send.disabled = !(recipient && confirmBox.checked)));
  const m = modal(`Share "${it.title}"`,
    h("div", { class: "row" }, name, h("button", { class: "secondary", onclick: act(async () => {
      recipient = await api("GET", `/users/${encodeURIComponent(name.value.trim())}/keys`);
      const fp = await c.fingerprint(recipient.encryption_public_key);
      if (fp !== recipient.fingerprint) throw new Error("Fingerprint mismatch - the server sent inconsistent data.");
      const status = pin(recipient.username, "enc", fp);
      info.replaceChildren("Their key fingerprint: ", h("code", {}, fp),
        status === "CHANGED" ? h("p", { class: "notice error" }, "WARNING: this user's key is different from the one you saw before. Do not send unless they confirm they changed it.") : null,
        status === "new" ? h("p", { class: "small muted" }, "First time seeing this key - compare it with them to be sure.") : null);
      confirmBox.checked = false;
      send.disabled = true;
    }) }, "Look up")),
    info,
    h("label", { class: "inline" }, confirmBox, "I compared this fingerprint with the recipient over another channel"),
    h("p", { class: "notice" }, "Sharing sends a copy. The server verifies your signature but can't read the item."),
    h("div", { class: "actions" }, h("button", { class: "secondary", onclick: () => m.close() }, "Cancel"), send));
}

async function sharesView() {
  const { inbox, sent } = await api("GET", "/shares");
  const inboxCards = await Promise.all(inbox.map(async (s) => {
    let item = null, error = null, sigFp = "";
    try {
      sigFp = await c.fingerprint(s.sender_signing_public_key);
      if (pin(s.sender, "sig", sigFp) === "CHANGED")
        throw new Error("The sender's signing key changed since you last saw it. Not opening this share.");
      item = await c.openShare(s, keys.encryptionPrivateKey);
    } catch (e) { error = e.message; }
    return h("div", { class: `card item${error ? " broken" : ""}` },
      h("h3", {}, item ? item.title : "(unreadable share)"),
      h("p", { class: "small muted" }, `From ${s.sender} (signing key `, h("code", {}, sigFp.slice(0, 19)), ")"),
      error ? h("p", { class: "error small" }, error) : h("p", { class: "small" }, `Username: ${item.username || "-"}`),
      h("div", { class: "actions wrap" },
        item ? h("button", { class: "small", onclick: act(async () => {
          await addItem(item);
          await api("DELETE", `/shares/${s.id}`);
          toast("Saved to your vault");
          render();
        }) }, "Save to my vault") : null,
        h("button", { class: "small secondary", onclick: act(async () => { await api("DELETE", `/shares/${s.id}`); render(); }) }, "Dismiss")));
  }));
  return h("div", {}, h("h3", {}, "Received"),
    inboxCards.length ? h("div", { class: "grid" }, inboxCards) : h("p", { class: "muted" }, "Nothing received."),
    h("h3", {}, "Sent"),
    sent.length ? h("div", { class: "grid" }, sent.map((s) => h("div", { class: "card" },
      h("p", {}, `To ${s.recipient}`), h("p", { class: "tiny muted" }, s.created_at),
      h("button", { class: "small danger", onclick: act(async () => { await api("DELETE", `/shares/${s.id}`); render(); }) }, "Revoke"))))
      : h("p", { class: "muted" }, "Nothing sent."));
}

// ---------------------------------------------------------------- activity

async function activityView() {
  const { events, chain } = await api("GET", "/audit");
  return h("div", {},
    h("p", {}, "Tamper-evident log chain: ",
      h("span", { class: `badge ${chain.ok ? "ok" : "bad"}` }, chain.ok ? `intact (${chain.checked} entries)` : `BROKEN at entry ${chain.first_bad_id}`)),
    h("div", { class: "table-wrap" }, h("table", {},
      h("tr", {}, h("th", {}, "Time"), h("th", {}, "Event"), h("th", {}, "Detail")),
      events.map((e) => h("tr", {}, h("td", {}, new Date(e.time).toLocaleString()), h("td", {}, e.event), h("td", {}, JSON.stringify(e.detail)))))));
}

// ---------------------------------------------------------------- settings

async function settingsView() {
  const [encFp, sigFp] = await Promise.all([c.fingerprint(keys.encryptionPublicKey), c.fingerprint(keys.signingPublicKey)]);
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const next = h("input", { type: "password", autocomplete: "new-password", required: true });
  const next2 = h("input", { type: "password", autocomplete: "new-password", required: true });
  return h("div", {},
    h("div", { class: "card" }, h("h3", {}, "Your key fingerprints"),
      h("p", { class: "small muted" }, "Read these to a contact over another channel so they can verify they have your real keys."),
      h("p", {}, "Encryption: ", h("code", {}, encFp)), h("p", {}, "Signing: ", h("code", {}, sigFp))),
    h("form", { class: "card", onsubmit: act(async (e) => {
      e.preventDefault();
      const problems = c.masterPasswordProblems(next.value, me.username);
      if (problems.length) throw new Error(problems.join(" "));
      if (next.value !== next2.value) throw new Error("New passwords don't match.");
      me = await api("POST", "/change-password", await c.rewrapVaultKey(checkKdf(me), cur.value, next.value, checkKdf(await api("GET", "/kdf"))));
      e.target.reset();
      toast("Master password changed. Other sessions were logged out.");
    }) },
      h("h3", {}, "Change master password"),
      h("label", {}, "Current master password", cur), h("label", {}, "New master password", next),
      h("label", {}, "Repeat new master password", next2),
      h("button", { type: "submit" }, "Change password")));
}

// ---------------------------------------------------------------- shell

const TABS = { vault: ["Vault", vaultView], shares: ["Shares", sharesView], activity: ["Activity", activityView], settings: ["Settings", settingsView] };

async function render() {
  $("modal").open && $("modal").close();
  const app = $("app"), nav = $("nav");
  if (!me) { nav.replaceChildren(); app.replaceChildren(authView()); return; }
  nav.replaceChildren(
    ...Object.entries(TABS).map(([id, [label]]) => h("button", { class: `tab${id === tab ? " active" : ""}`, onclick: () => { tab = id; render(); } }, label)),
    h("span", { class: "muted small" }, me.username),
    h("button", { class: "small secondary", onclick: logout }, "Lock"));
  try { app.replaceChildren(await TABS[tab][1]()); } catch (e) { toast(e.message, "error"); }
}

render(); // a reload always shows the login: keys exist only in memory