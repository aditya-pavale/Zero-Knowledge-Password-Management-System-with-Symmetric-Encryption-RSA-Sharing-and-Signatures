// The whole UI. Everything is encrypted/decrypted here; the server only sees ciphertext.
// All user data is rendered via textContent / text nodes (the h() helper), never innerHTML.
import * as c from "./crypto.js";

const $ = (id) => document.getElementById(id);
let me = null;        // profile from the server
let keys = null;      // unlocked keys, memory only
let acct = "";        // stable id of THIS account (hash of its signing key), used for browser-side pins
let tab = "vault";
let notice = "";      // one-off message shown on the sign-in screen (e.g. "session expired")

// ---------------------------------------------------------------- tiny DOM helpers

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

// replaceChildren(null) would insert the text "null": drop empty children first.
const put = (el, ...kids) => el.replaceChildren(...kids.flat().filter((k) => k != null && k !== false));

// Small line icons (24x24 grid). Built with createElementNS: no innerHTML, no inline styles.
const ICONS = {
  shield: "M12 3l8 3v6c0 5-3.4 8.2-8 9-4.6-.8-8-4-8-9V6l8-3z|M9 12l2 2 4-4",
  lock: "M6 11h12v9H6z|M8 11V8a4 4 0 018 0v3",
  key: "M8 11a4 4 0 100 8 4 4 0 000-8z|M11 14l9-9|M16 9l3 3|M14 11l2 2",
  eye: "M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z|M12 9a3 3 0 100 6 3 3 0 000-6z",
  eyeoff: "M3 3l18 18|M10.6 6.1A9.8 9.8 0 0112 6c6.4 0 10 6 10 6a17 17 0 01-3.2 3.9|M6.6 7.6A17 17 0 002 12s3.6 6 10 6a9.7 9.7 0 004-.9",
  copy: "M9 9h11v11H9z|M5 15V5h10",
  edit: "M4 20h4L19 9l-4-4L4 16v4z|M13.5 6.5l4 4",
  share: "M18 8a3 3 0 100-6 3 3 0 000 6z|M6 15a3 3 0 100-6 3 3 0 000 6z|M18 22a3 3 0 100-6 3 3 0 000 6z|M8.6 13.5l6.8 4M15.4 6.5l-6.8 4",
  trash: "M4 7h16|M10 11v6M14 11v6|M6 7l1 13h10l1-13|M9 7V4h6v3",
  plus: "M12 5v14M5 12h14",
  search: "M11 4a7 7 0 100 14 7 7 0 000-14z|M20 20l-4-4",
  check: "M5 12.5l4.5 4.5L19 7.5",
  alert: "M12 3l10 18H2L12 3z|M12 10v5M12 18h.01",
  info: "M12 3a9 9 0 100 18 9 9 0 000-18z|M12 11v5M12 8h.01",
  download: "M12 4v11|M7 11l5 5 5-5|M5 20h14",
  inbox: "M4 13l2-8h12l2 8|M4 13v6h16v-6|M4 13h5l1 2h4l1-2h5",
  clock: "M12 3a9 9 0 100 18 9 9 0 000-18z|M12 7v5l3 2",
  vault: "M4 5h16v14H4z|M12 9.5a2.5 2.5 0 100 5 2.5 2.5 0 000-5z|M8 19v2M16 19v2",
  settings: "M12 9a3 3 0 100 6 3 3 0 000-6z|M19 12a7 7 0 00-.1-1.2l2-1.5-2-3.4-2.3.9a7 7 0 00-2-1.2L14.2 3h-4.4l-.4 2.6a7 7 0 00-2 1.2l-2.3-.9-2 3.4 2 1.5a7 7 0 000 2.4l-2 1.5 2 3.4 2.3-.9c.6.5 1.3.9 2 1.2l.4 2.6h4.4l.4-2.6c.7-.3 1.4-.7 2-1.2l2.3.9 2-3.4-2-1.5c.1-.4.1-.8.1-1.2z",
  user: "M12 12a4 4 0 100-8 4 4 0 000 8z|M4 21a8 8 0 0116 0",
  sparkle: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z",
  refresh: "M20 11a8 8 0 00-14.9-3M4 5v4h4|M4 13a8 8 0 0014.9 3M20 19v-4h-4",
};
function icon(name, extra = "") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", `icon ${extra}`.trim());
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name].split("|")) {
    const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}

const iconBtn = (name, label, onclick, extra = "") =>
  h("button", { type: "button", class: `iconbtn ${extra}`.trim(), title: label, "aria-label": label, onclick }, icon(name));

// ---------------------------------------------------------------- API, errors, busy buttons

class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}
class IntegrityError extends Error {}   // the server's data does not match what we signed
class SessionExpired extends Error {}   // the login session ended while we were working (not an attack)

async function api(method, path, body) {
  const csrf = (document.cookie.match(/csrftoken=([^;]+)/) || [])[1] || "";
  const res = await fetch("/api" + path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRFToken": csrf },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => null);
  if (res.status === 401 && me && keys && path !== "/logout") {
    sessionEnded("Your session expired. Please unlock your vault again.");   // not a tamper alarm
    throw new SessionExpired("Session expired");
  }
  if (!res.ok) throw new ApiError((data && data.detail) || `Request failed (${res.status})`, res.status);
  return data;
}

function sessionEnded(message) {
  me = keys = null;
  acct = "";
  notice = message;
  render();
}

let toastTimer;
function toast(msg, kind = "success") {
  const t = $("toast");
  t.replaceChildren(icon(kind === "error" ? "alert" : kind === "warn" ? "info" : "check"), h("span", {}, msg));
  t.className = `toast ${kind}`;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), kind === "error" ? 6000 : 3500);
}

// Wrap an async click/submit handler: the button that triggered it shows a spinner and cannot be
// clicked twice (important for the slow Argon2 steps); errors become toasts.
const act = (fn) => async (e) => {
  const btn = e.submitter || e.currentTarget;
  if (btn.classList.contains("busy")) { e.preventDefault(); return; }
  btn.classList.add("busy");
  btn.disabled = true;
  try { await fn(e); }
  catch (err) { if (!(err instanceof SessionExpired)) toast(err.message, "error"); }   // expiry already shows the sign-in screen
  finally { btn.classList.remove("busy"); btn.disabled = false; }
};

function modal(title, ...body) {
  const m = $("modal");
  m.replaceChildren(h("div", { class: "modal-body" }, h("h2", {}, title), ...body));
  m.addEventListener("close", () => m.replaceChildren(), { once: true });   // don't leave plaintext in the DOM
  m.showModal();
  return m;
}

function confirmDialog(title, text, okLabel, onOk, danger = true) {
  const m = modal(title,
    h("p", {}, text),
    h("div", { class: "actions" },
      h("button", { class: "btn secondary", onclick: () => m.close() }, "Cancel"),
      h("button", { class: `btn ${danger ? "danger" : ""}`, onclick: act(async () => { await onOk(); m.close(); }) }, okLabel)));
}

async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); }
  catch { toast("The browser blocked copying. Select the text and copy it manually.", "error"); return; }
  toast(`${what} copied - the clipboard is cleared in 30 s`);
  setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000);
}

const ago = (iso) => {
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
};
const avatarClass = (s) => `av-${[...String(s)].reduce((a, ch) => (a * 31 + ch.charCodeAt(0)) >>> 0, 7) % 8}`;
const avatar = (s) => h("span", { class: `avatar ${avatarClass(s)}`, "aria-hidden": "true" }, [...String(s || "?")][0] || "?");

// ---------------------------------------------------------------- safety checks run in the browser

// A malicious server could answer "prelogin" with weak Argon2 settings (cheap offline guessing) or
// absurdly large ones (hang the browser).
function checkKdf(p) {
  if (p.kdf_memory_kib < 19456 || p.kdf_iterations < 2 || p.kdf_parallelism < 1)
    throw new Error("The server sent unsafe key-derivation settings. Refusing to continue.");
  if (p.kdf_memory_kib > 1048576 || p.kdf_iterations > 20 || p.kdf_parallelism > 8)
    throw new Error("The server sent unreasonable key-derivation settings. Refusing to continue.");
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
  } catch { return "new"; }   // storage unavailable: no pinning, fingerprints are still shown
}

// Remember (per browser AND per account) the newest manifest number / item versions seen. A lower one
// means the server replayed an older, validly signed state. Keyed by a hash of the account's signing
// key, so a reset database (same user ids, different keys) can never trigger a false alarm.
function remember(key, value) {
  try {
    const seen = Number(localStorage.getItem(key) || 0);
    if (value < seen) return false;
    localStorage.setItem(key, String(value));
  } catch { /* storage unavailable: no rollback memory */ }
  return true;
}

async function startSession(profile, sessionKeys) {
  me = profile;
  keys = sessionKeys;
  acct = (await c.fingerprint(keys.signingPublicKey)).replaceAll(":", "");
  resetLock();
}

// ---------------------------------------------------------------- signed vault (items + manifest)

const sealMine = (uid, version, item) =>
  c.sealItem({ vaultKey: keys.vaultKey, signingPrivateKey: keys.signingPrivateKey, userId: me.id, uid, version, item });

// Download the vault and check the signed manifest against it. Throws IntegrityError if anything was
// hidden, removed, replaced or rolled back; edits are refused then (we would be signing a bad state).
async function loadVault() {
  const { items: records, manifest } = await api("GET", "/items");
  const entries = new Map(records.map((r) => [r.uid, r.version]));
  const bad = (why) => { throw new IntegrityError(why); };
  if (manifest.seq === 0) {
    if (records.length) bad("items exist but no signed manifest does");
  } else if (!(await c.verifyManifest({ signingPublicKey: keys.signingPublicKey, userId: me.id, seq: manifest.seq, entries, signature: manifest.signature }))) {
    bad("the item list does not match what you last signed (items hidden, removed, replaced or rolled back)");
  }
  if (!remember(`seq:${acct}`, manifest.seq)) bad("the server returned an older state than this browser has already seen");
  return { records, seq: manifest.seq, entries };
}

// Manifest for the vault as it will be after the change (version null = deleted).
async function nextManifest(state, uid, version) {
  const entries = new Map(state.entries);
  if (version === null) entries.delete(uid); else entries.set(uid, version);
  const seq = state.seq + 1;
  return { seq, signature: await c.signManifest({ signingPrivateKey: keys.signingPrivateKey, userId: me.id, seq, entries }) };
}
const written = (manifest) => remember(`seq:${acct}`, manifest.seq);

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
async function openAll(records) {
  return Promise.all(records.map(async (r) => {
    try {
      const item = await c.openItem({ vaultKey: keys.vaultKey, signingPublicKey: keys.signingPublicKey, userId: me.id, record: r });
      if (!remember(`ver:${acct}:${r.uid}`, r.version)) throw new Error("rollback");
      return { id: r.id, uid: r.uid, version: r.version, ...item };
    } catch (e) {
      const why = e.message === "rollback" ? "an older version was replayed by the server" : "the signature is invalid or the data was modified";
      return { id: r.id, title: "Rejected item", broken: true, why };
    }
  }));
}

// ---------------------------------------------------------------- auto-lock

let lockTimer;
function resetLock() {
  clearTimeout(lockTimer);
  if (keys) lockTimer = setTimeout(() => { notice = "Locked after 10 minutes without activity."; logout(); }, 10 * 60 * 1000);
}
for (const ev of ["pointerdown", "keydown"]) addEventListener(ev, resetLock);

async function logout() {
  try { await api("POST", "/logout", {}); } catch { /* already logged out */ }
  me = keys = null;
  acct = "";
  clearTimeout(lockTimer);
  render();
}

// ---------------------------------------------------------------- password strength meter

function strengthMeter(input) {
  const bar = h("div", { class: "bar" });
  const label = h("span", {}, "Use 12+ characters");
  input.addEventListener("input", () => {
    const pw = input.value, bits = c.estimateEntropy(pw);
    const level = !pw ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
    bar.className = `bar l${level}`;
    label.textContent = !pw ? "Use 12+ characters" : ["", "Weak", "Fair", "Good", "Strong"][level] + ` (~${bits} bits)`;
  });
  return h("div", { class: "meter" }, h("div", { class: "track" }, bar), label);
}

function passwordField(labelText, input) {
  let shown = false;
  const toggle = iconBtn("eye", "Show password", () => {
    shown = !shown;
    input.type = shown ? "text" : "password";
    toggle.replaceChildren(icon(shown ? "eyeoff" : "eye"));
    toggle.setAttribute("aria-label", shown ? "Hide password" : "Show password");
  });
  return h("label", {}, labelText, h("div", { class: "field-row" }, input, toggle));
}

// ---------------------------------------------------------------- sign in / create account

function authView() {
  let registering = false;
  const formSide = h("div", { class: "auth-form" });
  const draw = () => {
    const user = h("input", { id: "u", autocomplete: "username", required: true, autocapitalize: "none", spellcheck: "false" });
    const pw = h("input", { id: "p", type: "password", autocomplete: registering ? "new-password" : "current-password", required: true });
    const pw2 = h("input", { type: "password", autocomplete: "new-password", required: true });
    const working = h("div", { class: "working", role: "status" }, h("span", { class: "spinner" }),
      h("span", {}, "Deriving your keys with Argon2id - this takes a few seconds on purpose..."));
    const go = h("button", { type: "submit", class: "btn block" }, registering ? "Create account" : "Unlock");
    const form = h("form", {
      onsubmit: act(async (e) => {
        e.preventDefault();
        const [username, password] = [user.value.trim(), pw.value];
        working.classList.add("on");
        try {
          if (registering) {
            const problems = c.masterPasswordProblems(password, username);
            if (problems.length) throw new Error(problems.join(" "));
            if (password !== pw2.value) throw new Error("The two passwords don't match.");
            const made = await c.createAccount(username, password, checkKdf(await api("GET", "/kdf")));
            await startSession(await api("POST", "/register", made.payload), made.session);
          } else {
            const kdf = checkKdf(await api("POST", "/prelogin", { username }));
            const { authHash, encKey } = await c.deriveLoginSecrets(password, kdf.kdf_salt, kdf);
            const profile = await api("POST", "/login", { username, auth_hash: authHash });
            try {
              await startSession(profile, await c.unlockAccount(profile, encKey));
            } catch (err) {   // wrong data from the server: don't stay half logged in
              await api("POST", "/logout", {}).catch(() => {});
              me = keys = null;
              throw err;
            }
          }
          notice = "";
          render();
        } finally { working.classList.remove("on"); }
      }),
    },
      h("label", {}, "Username", user),
      passwordField("Master password", pw),
      registering ? strengthMeter(pw) : null,
      registering ? passwordField("Repeat master password", pw2) : null,
      registering ? h("div", { class: "notice" }, icon("alert"), h("p", {}, "There is no recovery. If you forget the master password, your data is gone for good.")) : null,
      go, working);
    put(formSide,
      h("h1", {}, registering ? "Create your vault" : "Welcome back"),
      h("p", { class: "lead" }, registering ? "Choose a strong master password. It never leaves this device." : "Enter your master password to unlock your vault."),
      notice ? h("div", { class: "notice" }, icon("info"), h("p", {}, notice)) : null,
      form,
      h("p", { class: "auth-switch" }, registering ? "Already have an account? " : "New here? ",
        h("a", { href: "#", onclick: (e) => { e.preventDefault(); registering = !registering; draw(); } }, registering ? "Unlock" : "Create one")));
  };
  draw();
  const point = (ic, title, text) => h("li", {}, icon(ic), h("div", {}, h("b", {}, title), h("span", {}, text)));
  return h("div", { class: "auth-wrap" },
    h("div", { class: "hero" },
      h("div", { class: "mark" }, icon("shield", "xl")),
      h("h2", {}, "Passwords only you can read."),
      h("p", {}, "Everything is encrypted in your browser before it is uploaded. The server stores ciphertext it cannot open."),
      h("ul", { class: "points" },
        point("key", "Zero-knowledge keys", "Argon2id turns your master password into keys that never leave this device."),
        point("lock", "AES-256-GCM encryption", "Every item, even its title, is encrypted and signed before upload."),
        point("share", "Verified sharing", "RSA-OAEP key wrapping with RSA-PSS signatures you can check."),
        point("check", "Tamper detection", "Hidden, altered or rolled-back items are detected on every load."))),
    formSide);
}

// ---------------------------------------------------------------- vault

const urlOf = (u) => { try { const x = new URL(u); return ["http:", "https:"].includes(x.protocol) ? x : null; } catch { return null; } };

function loadingVault(text) {
  return h("div", {}, h("p", { class: "muted", role: "status" }, text),
    h("div", { class: "skeleton" }, h("div"), h("div"), h("div")));
}

async function vaultView() {
  let state;
  try { state = await loadVault(); }
  catch (e) {
    if (!(e instanceof IntegrityError)) throw e;
    return h("div", { class: "card item broken" },
      h("div", { class: "item-head" }, icon("alert", "lg"), h("h3", {}, "Vault integrity check failed")),
      h("p", {}, "The data the server returned does not match what your keys signed, so this vault is not shown and cannot be edited."),
      h("p", { class: "small" }, e.message + "."),
      h("p", { class: "small muted" }, "Do not enter new passwords. If you just reset or restored the server database, that explains it; otherwise the server may have been tampered with."));
  }
  const items = await openAll(state.records);
  const list = h("div", { class: "grid" });
  const search = h("input", { type: "search", placeholder: "Search titles...", "aria-label": "Search titles", oninput: () => draw() });
  function draw() {
    const q = search.value.toLowerCase().trim();
    const shown = items.filter((i) => i.broken || (i.title || "").toLowerCase().includes(q));
    list.replaceChildren(...shown.map(itemCard));
    if (!shown.length) list.append(emptyState(items.length === 0));
  }
  const root = h("div", {},
    h("div", { class: "page-head" },
      h("div", {}, h("h1", {}, "Your vault ", h("span", { class: "count" }, String(items.length))),
        h("p", { class: "sub" }, "Encrypted and signed on this device before upload.")),
      h("button", { class: "btn", onclick: () => editDialog() }, icon("plus"), "New item")),
    h("div", { class: "toolbar" }, h("div", { class: "search" }, icon("search"), search)), list);
  draw();
  return root;
}

function emptyState(vaultIsEmpty) {
  return h("div", { class: "empty" },
    h("div", { class: "art" }, icon(vaultIsEmpty ? "vault" : "search", "xl")),
    h("h3", {}, vaultIsEmpty ? "Your vault is empty" : "No matches"),
    h("p", {}, vaultIsEmpty ? "Add your first login. It is encrypted here, in your browser, before it is saved." : "Nothing in your vault matches that search."),
    vaultIsEmpty ? h("button", { class: "btn", onclick: () => editDialog() }, icon("plus"), "Add your first item") : null);
}

function itemCard(it) {
  if (it.broken) {
    return h("div", { class: "card item broken" },
      h("div", { class: "item-head" }, icon("alert", "lg"), h("h3", {}, "Rejected item")),
      h("p", { class: "small" }, `Not shown: ${it.why}.`));
  }
  const pw = h("span", { class: "v secret" }, "••••••••");
  let shown = false;
  const eye = iconBtn("eye", "Show", () => {
    shown = !shown;
    pw.textContent = shown ? it.password : "••••••••";
    eye.replaceChildren(icon(shown ? "eyeoff" : "eye"));
    eye.setAttribute("aria-label", shown ? "Hide" : "Show");
    eye.title = shown ? "Hide" : "Show";
  });
  const link = urlOf(it.url || "");
  const row = (k, ...v) => h("div", { class: "kv-row" }, h("span", { class: "k" }, k), ...v);
  return h("article", { class: "card item" },
    h("div", { class: "item-head" }, avatar(it.title),
      h("div", { class: "titles" }, h("h3", {}, it.title),
        it.url ? h("div", { class: "host" }, link ? h("a", { href: link.href, target: "_blank", rel: "noopener noreferrer" }, link.host) : it.url) : null)),
    h("div", { class: "kv" },
      it.username ? row("User", h("span", { class: "v" }, it.username), iconBtn("copy", "Copy username", () => copy(it.username, "Username"))) : null,
      it.password ? row("Password", pw, eye, iconBtn("copy", "Copy", () => copy(it.password, "Password"))) : null),
    it.notes ? h("p", { class: "notes" }, it.notes) : null,
    h("div", { class: "item-foot" },
      iconBtn("edit", "Edit", () => editDialog(it)), iconBtn("share", "Share", () => shareDialog(it)),
      h("span", { class: "spacer" }),
      iconBtn("trash", "Delete", () => confirmDialog("Delete this item?", `"${it.title}" will be removed from your vault. This cannot be undone.`, "Delete",
        async () => { await deleteItem(it); render(); }), "danger")));
}

function editDialog(it = {}) {
  const f = {};
  const input = (name, value, attrs = {}) => (f[name] = h("input", { value: value || "", autocomplete: "off", ...attrs }));
  const title = input("title", it.title, { required: true, maxlength: "200" });
  const password = input("password", it.password, { type: "password", autocomplete: "new-password", spellcheck: "false" });
  f.notes = h("textarea", { rows: 3 }, it.notes || "");
  let shown = false;
  const eye = iconBtn("eye", "Show password", () => {
    shown = !shown;
    password.type = shown ? "text" : "password";
    eye.replaceChildren(icon(shown ? "eyeoff" : "eye"));
    eye.setAttribute("aria-label", shown ? "Hide password" : "Show password");
  });
  const gen = iconBtn("sparkle", "Generate password", () => {
    password.value = c.generatePassword(20);
    password.type = "text"; shown = true; eye.replaceChildren(icon("eyeoff"));
    password.dispatchEvent(new Event("input"));
  });
  const m = modal(it.id ? "Edit item" : "New item",
    h("label", {}, "Title", title),
    h("label", {}, "Username", input("username", it.username)),
    h("label", {}, "Password", h("div", { class: "field-row" }, password, eye, gen)),
    strengthMeter(password),
    h("label", {}, "Website", input("url", it.url, { placeholder: "https://example.com" })),
    h("label", {}, "Notes", f.notes),
    h("div", { class: "actions" },
      h("button", { class: "btn secondary", onclick: () => m.close() }, "Cancel"),
      h("button", { class: "btn", onclick: act(async () => {
        const item = Object.fromEntries(Object.entries(f).map(([k, el]) => [k, el.value]));
        if (!item.title.trim()) throw new Error("A title is required.");
        await (it.id ? editItem(it, item) : addItem(item));
        m.close();
        toast(it.id ? "Item updated" : "Item saved");
        render();
      }) }, "Save")));
  password.dispatchEvent(new Event("input"));
}

// ---------------------------------------------------------------- sharing

function shareDialog(it) {
  let recipient = null;
  const name = h("input", { placeholder: "recipient username", "aria-label": "Recipient username", autocomplete: "off", autocapitalize: "none" });
  const info = h("div", { "aria-live": "polite" });
  const confirmBox = h("input", { type: "checkbox" });
  const send = h("button", { class: "btn", disabled: true, onclick: act(async () => {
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
  const update = () => (send.disabled = !(recipient && confirmBox.checked));
  confirmBox.addEventListener("change", update);
  // editing the name invalidates the previous lookup, so a secret can't go to someone you didn't look up
  name.addEventListener("input", () => { recipient = null; info.replaceChildren(); confirmBox.checked = false; update(); });
  const lookup = h("button", { class: "btn secondary", onclick: act(async () => {
    const found = await api("GET", `/users/${encodeURIComponent(name.value.trim())}/keys`);
    const fp = await c.fingerprint(found.encryption_public_key);
    if (fp !== found.fingerprint) throw new Error("Fingerprint mismatch - the server sent inconsistent data.");
    recipient = found;
    const status = pin(found.username, "enc", fp);
    put(info,
      h("p", {}, "Sending to ", h("b", {}, found.username), ". Their key fingerprint: ", h("code", {}, fp)),
      status === "CHANGED" ? h("div", { class: "notice bad" }, icon("alert"), h("p", {}, "WARNING: this user's key is different from the one you saw before. Do not send unless they confirm they changed it.")) : null,
      status === "new" ? h("p", { class: "small muted" }, "First time seeing this key - compare it with them to be sure.") : null);
    confirmBox.checked = false;
    update();
  }) }, "Look up");
  const m = modal(`Share "${it.title}"`,
    h("div", { class: "row" }, name, lookup), info,
    h("label", { class: "inline" }, confirmBox, "I compared this fingerprint with the recipient over another channel"),
    h("div", { class: "notice" }, icon("info"), h("p", {}, "Sharing sends them a copy. The server verifies your signature but cannot read the item.")),
    h("div", { class: "actions" }, h("button", { class: "btn secondary", onclick: () => m.close() }, "Cancel"), send));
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
    return h("article", { class: `card item${error ? " broken" : ""}` },
      h("div", { class: "item-head" }, avatar(s.sender),
        h("div", { class: "titles" }, h("h3", {}, item ? item.title : "Unreadable share"),
          h("div", { class: "host" }, `from ${s.sender} - ${ago(s.created_at)}`))),
      error
        ? h("div", { class: "notice bad" }, icon("alert"), h("p", {}, error))
        : h("div", {}, h("span", { class: "pill ok" }, icon("check"), "Signature verified"),
            h("p", { class: "small muted" }, "Sender signing key ", h("code", {}, sigFp.slice(0, 19)))),
      item && item.username ? h("div", { class: "kv" }, h("div", { class: "kv-row" }, h("span", { class: "k" }, "User"), h("span", { class: "v" }, item.username))) : null,
      h("div", { class: "item-foot" },
        item ? h("button", { class: "btn small", onclick: act(async () => {
          await addItem(item);
          try { await api("DELETE", `/shares/${s.id}`); toast("Saved to your vault"); }
          catch { toast("Saved to your vault, but the share could not be dismissed - dismiss it manually", "warn"); }
          render();
        }) }, "Save to my vault") : null,
        h("span", { class: "spacer" }),
        h("button", { class: "btn secondary small", onclick: act(async () => { await api("DELETE", `/shares/${s.id}`); render(); }) }, "Dismiss")));
  }));
  const section = (title, count, content) => h("section", { class: "section" }, h("h2", {}, title, h("span", { class: "count" }, String(count))), content);
  const none = (ic, text) => h("div", { class: "empty" }, h("div", { class: "art" }, icon(ic, "xl")), h("p", {}, text));
  return h("div", {},
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Shares"), h("p", { class: "sub" }, "Items sent to you and by you. Every share is signed and checked."))),
    section("Received", inbox.length, inboxCards.length ? h("div", { class: "grid" }, inboxCards) : none("inbox", "Nothing received yet.")),
    section("Sent", sent.length, sent.length
      ? h("div", { class: "grid" }, sent.map((s) => h("article", { class: "card item" },
          h("div", { class: "item-head" }, avatar(s.recipient), h("div", { class: "titles" }, h("h3", {}, `To ${s.recipient}`), h("div", { class: "host" }, ago(s.created_at)))),
          h("p", { class: "small muted" }, "Waiting for them to save it. Revoke to withdraw it."),
          h("div", { class: "item-foot" }, h("span", { class: "spacer" }),
            h("button", { class: "btn ghost-danger small", onclick: act(async () => { await api("DELETE", `/shares/${s.id}`); render(); }) }, "Revoke")))))
      : none("share", "Nothing sent.")));
}

// ---------------------------------------------------------------- activity

const EVENTS = {
  register: ["Account created", "info"], login: ["Signed in", "ok"], logout: ["Signed out", ""], login_failed: ["Failed sign-in", "bad"],
  login_locked: ["Sign-in blocked (too many failures)", "bad"], item_create: ["Item added", "info"], item_update: ["Item edited", "info"],
  item_delete: ["Item deleted", "warn"], item_rejected: ["Item write rejected", "bad"], share_create: ["Item shared", "info"],
  share_delete: ["Share removed", ""], share_bad_signature: ["Share rejected (bad signature)", "bad"], password_change: ["Master password changed", "warn"],
  password_change_failed: ["Wrong password on change attempt", "bad"], account_delete_failed: ["Wrong password on delete attempt", "bad"],
};

async function activityView() {
  const { events, chain_ok } = await api("GET", "/audit");
  return h("div", {},
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Activity"), h("p", { class: "sub" }, "Security events for your account, newest first."))),
    chain_ok
      ? h("div", { class: "notice good" }, icon("check"), h("p", {}, "The tamper-evident log chain is intact: no log entries were edited or removed."))
      : h("div", { class: "notice bad" }, icon("alert"), h("p", {}, "The log chain is BROKEN: someone changed the database directly.")),
    events.length
      ? h("div", { class: "table-wrap" }, h("table", {},
          h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "Event"), h("th", {}, "Detail"))),
          h("tbody", {}, events.map((e) => {
            const [label, tone] = EVENTS[e.event] || [e.event, ""];
            const detail = Object.entries(e.detail).map(([k, v]) => `${k}: ${v}`).join(", ");
            return h("tr", {}, h("td", { title: new Date(e.time).toLocaleString() }, ago(e.time)), h("td", {}, h("span", { class: `pill ${tone}` }, label)), h("td", { class: "detail" }, detail));
          }))))
      : h("div", { class: "empty" }, h("div", { class: "art" }, icon("clock", "xl")), h("p", {}, "No activity yet.")));
}

// ---------------------------------------------------------------- settings

function downloadJson(filename, data) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function settingsView() {
  const [encFp, sigFp] = await Promise.all([c.fingerprint(keys.encryptionPublicKey), c.fingerprint(keys.signingPublicKey)]);
  const cur = h("input", { type: "password", autocomplete: "current-password", required: true });
  const next = h("input", { type: "password", autocomplete: "new-password", required: true });
  const next2 = h("input", { type: "password", autocomplete: "new-password", required: true });
  const fp = (k, v) => h("div", { class: "fp-row" }, h("span", { class: "k" }, k), h("code", {}, v), iconBtn("copy", `Copy ${k.toLowerCase()} fingerprint`, () => copy(v, "Fingerprint")));
  return h("div", {},
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Settings"), h("p", { class: "sub" }, `Signed in as ${me.username}`))),
    h("div", { class: "stack" },
      h("section", { class: "card" }, h("h3", {}, "Your key fingerprints"),
        h("p", { class: "small muted" }, "Read these to a contact over another channel (a call, in person) so they can verify they have your real keys."),
        fp("Encryption", encFp), fp("Signing", sigFp)),
      h("form", { class: "card", onsubmit: act(async (e) => {
        e.preventDefault();
        const problems = c.masterPasswordProblems(next.value, me.username);
        if (problems.length) throw new Error(problems.join(" "));
        if (next.value !== next2.value) throw new Error("The new passwords don't match.");
        me = await api("POST", "/change-password", await c.rewrapVaultKey(checkKdf(me), cur.value, next.value, checkKdf(await api("GET", "/kdf"))));
        e.target.reset();
        toast("Master password changed. Other sessions were signed out.");
      }) },
        h("h3", {}, "Change master password"),
        h("label", {}, "Current master password", cur),
        h("label", {}, "New master password", next), strengthMeter(next),
        h("label", {}, "Repeat new master password", next2),
        h("button", { type: "submit", class: "btn" }, "Change password")),
      h("section", { class: "card" }, h("h3", {}, "Export"),
        h("div", { class: "notice" }, icon("alert"), h("p", {}, "The export is a plain, unencrypted JSON file containing all your passwords. Store it somewhere safe and delete it after use.")),
        h("button", { class: "btn secondary", onclick: act(async () => {
          const state = await loadVault();
          const items = (await openAll(state.records)).filter((i) => !i.broken).map(({ title, username, password, url, notes }) => ({ title, username, password, url, notes }));
          downloadJson(`vault-export-${new Date().toISOString().slice(0, 10)}.json`, { exported: new Date().toISOString(), items });
          toast(`Exported ${items.length} item${items.length === 1 ? "" : "s"}`);
        }) }, icon("download"), "Download plaintext export")),
      h("section", { class: "card danger-zone" }, h("h3", {}, "Delete account"),
        h("p", { class: "small muted" }, "Permanently deletes your account, all items and every share you sent or received. This cannot be undone."),
        h("button", { class: "btn ghost-danger", onclick: () => deleteAccountDialog() }, icon("trash"), "Delete my account"))));
}

function deleteAccountDialog() {
  const pw = h("input", { type: "password", autocomplete: "current-password", required: true });
  const m = modal("Delete your account?",
    h("div", { class: "notice bad" }, icon("alert"), h("p", {}, "Everything is erased immediately and cannot be recovered.")),
    h("label", {}, "Enter your master password to confirm", pw),
    h("div", { class: "actions" }, h("button", { class: "btn secondary", onclick: () => m.close() }, "Cancel"),
      h("button", { class: "btn danger", onclick: act(async () => {
        const { authHash } = await c.deriveLoginSecrets(pw.value, me.kdf_salt, checkKdf(me));
        await api("POST", "/delete-account", { auth_hash: authHash });
        m.close();
        me = keys = null;
        acct = "";
        notice = "Your account was deleted.";
        render();
      }) }, "Delete forever")));
}

// ---------------------------------------------------------------- shell

const TABS = {
  vault: ["Vault", "vault", vaultView, "Decrypting your vault..."],
  shares: ["Shares", "share", sharesView, "Checking signatures..."],
  activity: ["Activity", "clock", activityView, "Loading activity..."],
  settings: ["Settings", "settings", settingsView, ""],
};

let renderToken = 0;
async function render() {
  const token = ++renderToken;                       // a slower, older render must never overwrite a newer one
  if ($("modal").open) $("modal").close();
  const app = $("app"), nav = $("nav"), user = $("userbox");
  if (!me) {
    nav.replaceChildren(); user.replaceChildren();
    app.replaceChildren(authView());
    return;
  }
  nav.replaceChildren(...Object.entries(TABS).map(([id, [label, ic]]) =>
    h("button", { class: "tab", "aria-current": id === tab ? "page" : null, onclick: () => { tab = id; render(); } }, icon(ic), label)));
  user.replaceChildren(
    h("span", { class: "chip" }, avatar(me.username), h("span", {}, me.username)),
    h("button", { class: "btn secondary small", onclick: logout }, icon("lock"), "Lock"));
  const [, , view, loadingText] = TABS[tab];
  if (loadingText) app.replaceChildren(loadingVault(loadingText));
  try {
    const content = await view();
    if (token === renderToken && me) app.replaceChildren(content);
  } catch (e) {
    if (token !== renderToken || !me) return;        // session ended meanwhile: the sign-in screen is already showing
    app.replaceChildren(h("div", { class: "empty" }, h("div", { class: "art" }, icon("alert", "xl")),
      h("h3", {}, "Couldn't load this page"), h("p", {}, e.message),
      h("button", { class: "btn secondary", onclick: () => render() }, icon("refresh"), "Try again")));
  }
}

render();   // a reload always shows the sign-in screen: keys exist only in memory
