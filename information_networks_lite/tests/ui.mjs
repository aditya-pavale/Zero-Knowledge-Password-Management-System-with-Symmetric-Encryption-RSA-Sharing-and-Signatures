// Full browser test: drives the real UI in headless Chrome (register, items, share, password change...).
//   npm i playwright-core            # once, anywhere on your NODE_PATH
//   ./run.sh &                       # server on :8000 with an EMPTY database (rm db.sqlite3 first)
//   BASE=http://127.0.0.1:8000 CHROME=/usr/bin/google-chrome node tests/ui.mjs
//   (optional) TAMPER_CMD / UNTAMPER_CMD: shell commands that corrupt / restore a stored signature
//   (optional) SWAP_CMD / UNSWAP_CMD: shell commands that replace / restore the user's signing public key
//   (optional) HIDE_CMD / UNHIDE_CMD: shell commands that secretly hide / restore an item in the database
// Not part of `./run.sh --test` because it needs a browser and a fresh database.
import { execSync } from "node:child_process";
import { chromium } from "playwright-core";
const BASE = process.env.BASE || "http://127.0.0.1:8000";
const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", headless: true, args: ["--no-sandbox"] });
const problems = [];
const watch = (page, who) => {
  page.on("console", (m) => { if (["error", "warning"].includes(m.type())) problems.push(`${who} console ${m.type()}: ${m.text()}`); });
  page.on("pageerror", (e) => problems.push(`${who} pageerror: ${e.message}`));
};
const step = async (name, fn) => { try { await fn(); console.log("✓", name); } catch (e) { console.log("✗", name, "-", e.message.split("\n")[0]); throw e; } };
const T = { timeout: 90000 };

async function register(page, user, pw) {
  await page.goto(BASE);
  await page.getByRole("link", { name: "Create one" }).click();
  await page.locator("#u").fill(user);
  await page.locator("#p").fill(pw);
  await page.locator('input[autocomplete="new-password"]').nth(1).fill(pw);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByRole("button", { name: "+ New item" }).waitFor(T);
}
async function login(page, user, pw) {
  await page.goto(BASE);
  await page.locator("#u").fill(user);
  await page.locator("#p").fill(pw);
  await page.getByRole("button", { name: "Unlock" }).click();
  await page.getByRole("button", { name: "+ New item" }).waitFor(T);
}

const ctxA = await browser.newContext(); const A = await ctxA.newPage(); watch(A, "alice");
const ctxB = await browser.newContext(); const B = await ctxB.newPage(); watch(B, "bob");
const pwA = "ui-master-passphrase-one!", pwB = "ui-master-passphrase-two?", pwA2 = "NEW-master-passphrase#9-three";
let ok = false;
try {
  await step("alice registers", () => register(A, "alice", pwA));
  await step("alice adds an item (with generated password)", async () => {
    await A.getByRole("button", { name: "+ New item" }).click();
    const dlg = A.locator("dialog");
    await dlg.getByLabel("Title").fill("My Bank");
    await dlg.getByLabel("Username").fill("alice@bank");
    await dlg.getByRole("button", { name: "Generate" }).click();
    const generated = await dlg.getByLabel("Password").inputValue();
    if (generated.length !== 20) throw new Error("generated password length " + generated.length);
    await dlg.getByRole("button", { name: "Save" }).click();
    await A.getByRole("heading", { name: "My Bank" }).waitFor(T);
  });
  await step("item is ciphertext on the server", async () => {
    const raw = await A.evaluate(async () => (await fetch("/api/items")).text());
    if (raw.includes("My Bank") || raw.includes("alice@bank")) throw new Error("plaintext leaked: " + raw);
  });
  await step("search filters items", async () => {
    await A.getByPlaceholder("Search titles...").fill("zzz");
    await A.getByText("Nothing here yet.").waitFor();
    await A.getByPlaceholder("Search titles...").fill("bank");
    await A.getByRole("heading", { name: "My Bank" }).waitFor();
  });
  if (process.env.TAMPER_CMD) await step("database-level tampering is detected and rejected", async () => {
    // TAMPER_CMD runs a shell command that edits a stored ciphertext directly in the database.
    execSync(process.env.TAMPER_CMD);
    await A.getByRole("button", { name: "Activity", exact: true }).click();
    await A.getByRole("button", { name: "Vault", exact: true }).click();
    await A.getByRole("heading", { name: /rejected: signature invalid/ }).waitFor(T);
    execSync(process.env.UNTAMPER_CMD);   // restore, so the rest of the flow continues
  });
  if (process.env.HIDE_CMD) await step("an item secretly hidden by the server is detected", async () => {
    execSync(process.env.HIDE_CMD);
    await A.getByRole("button", { name: "Activity", exact: true }).click();
    await A.getByRole("button", { name: "Vault", exact: true }).click();
    await A.getByText("Vault integrity check FAILED").waitFor(T);
    execSync(process.env.UNHIDE_CMD);
  });
  if (process.env.SWAP_CMD) await step("server swapping the user's signing key is refused at unlock", async () => {
    execSync(process.env.SWAP_CMD);
    await A.getByRole("button", { name: "Lock", exact: true }).click();
    await A.locator("#u").fill("alice"); await A.locator("#p").fill(pwA);
    await A.getByRole("button", { name: "Unlock" }).click();
    await A.locator("#toast.error", { hasText: "don't match your private keys" }).waitFor(T);
    await A.getByRole("button", { name: "+ New item" }).waitFor({ state: "detached", timeout: 3000 });
    execSync(process.env.UNSWAP_CMD);
  });
  await step("reload -> must log in again -> item decrypts", async () => {
    await A.reload();
    await A.locator("#u").waitFor();
    await login(A, "alice", pwA);
    await A.getByRole("heading", { name: "My Bank" }).waitFor(T);
  });
  await step("wrong password rejected", async () => {
    const page = await ctxB.newPage(); watch(page, "bob-wrong");
    await page.goto(BASE);
    await page.locator("#u").fill("alice"); await page.locator("#p").fill("not-the-password-123");
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.locator("#toast.error").waitFor(T);
    await page.close();
  });
  await step("bob registers (second browser)", () => register(B, "bob", pwB));
  await step("alice shares item with bob", async () => {
    await A.getByRole("button", { name: "Share", exact: true }).click();
    const dlg = A.locator("dialog");
    await dlg.getByPlaceholder("recipient username").fill("bob");
    await dlg.getByRole("button", { name: "Look up" }).click();
    await dlg.getByText("Their key fingerprint:").waitFor();
    await dlg.getByRole("checkbox").check();
    await dlg.getByRole("button", { name: "Send" }).click();
    await A.locator("#toast", { hasText: "Shared with bob" }).waitFor();
  });
  await step("alice sees pending share under Sent", async () => {
    await A.getByRole("button", { name: "Shares", exact: true }).click();
    await A.getByText("To bob").waitFor();
    await A.getByRole("button", { name: "Vault", exact: true }).click();
  });
  await step("bob sees signed share and saves it to his vault", async () => {
    await B.getByRole("button", { name: "Shares", exact: true }).click();
    await B.getByRole("heading", { name: "My Bank" }).waitFor(T);
    await B.getByRole("button", { name: "Save to my vault" }).click();
    await B.locator("#toast", { hasText: "Saved to your vault" }).waitFor(T);
    await B.getByRole("button", { name: "Vault", exact: true }).click();
    await B.getByRole("heading", { name: "My Bank" }).waitFor(T);
  });
  await step("saved share leaves alice's Sent list", async () => {
    await A.getByRole("button", { name: "Shares", exact: true }).click();
    await A.getByText("Nothing sent.").waitFor();
  });
  await step("changed recipient key is flagged (key pinning)", async () => {
    await A.getByRole("button", { name: "Vault", exact: true }).click();
    await A.getByRole("button", { name: "Share", exact: true }).click();
    await A.evaluate(() => localStorage.setItem("pin:enc:bob", "0000:0000:0000:0000:0000:0000:0000:0000"));
    const dlg = A.locator("dialog");
    await dlg.getByPlaceholder("recipient username").fill("bob");
    await dlg.getByRole("button", { name: "Look up" }).click();
    await dlg.getByText("WARNING: this user's key is different").waitFor();
    await dlg.getByRole("button", { name: "Cancel" }).click();
    if ((await A.locator("dialog").innerHTML()).length > 0 && (await A.locator("dialog").textContent()).includes("bob")) throw new Error("dialog content not wiped after close");
  });
  await step("alice edits then deletes an item", async () => {
    await A.getByRole("button", { name: "Vault", exact: true }).click();
    await A.getByRole("button", { name: "Edit", exact: true }).click();
    await A.locator("dialog").getByLabel("Title").fill("My Bank v2");
    await A.locator("dialog").getByRole("button", { name: "Save" }).click();
    await A.getByRole("heading", { name: "My Bank v2" }).waitFor(T);
    A.once("dialog", (d) => d.accept());
    await A.getByRole("button", { name: "Delete", exact: true }).click();
    await A.getByText("Nothing here yet.").waitFor();
  });
  await step("alice changes master password, old one stops working", async () => {
    await A.getByRole("button", { name: "Settings", exact: true }).click();
    await A.getByText("Your key fingerprints").waitFor(T);
    await A.getByLabel("Current master password").fill(pwA);
    await A.getByLabel("New master password", { exact: true }).fill(pwA2);
    await A.getByLabel("Repeat new master password").fill(pwA2);
    await A.getByRole("button", { name: "Change password" }).click();
    await A.locator("#toast", { hasText: "Master password changed" }).waitFor(T);
    await A.getByRole("button", { name: "Lock", exact: true }).click();
    await A.locator("#u").waitFor();
    await A.locator("#u").fill("alice"); await A.locator("#p").fill(pwA);
    await A.getByRole("button", { name: "Unlock" }).click();
    await A.locator("#toast.error").waitFor(T);
    await login(A, "alice", pwA2);
  });
  await step("activity tab shows intact audit chain", async () => {
    await A.getByRole("button", { name: "Activity", exact: true }).click();
    await A.locator(".badge.ok", { hasText: "intact" }).waitFor(T);
  });
  ok = true;
} finally {
  console.log("last toast:", await A.locator("#toast").textContent().catch(() => "-"));
  console.log(problems.length ? "BROWSER PROBLEMS:\n" + [...new Set(problems)].join("\n") : "no console errors / CSP violations");
  await browser.close();
}
process.exit(ok ? 0 : 1);
