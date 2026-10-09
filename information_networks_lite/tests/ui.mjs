// Full browser test: drives the real UI in headless Chrome (register, items, share, password change...).
//   npm i playwright-core            # once, anywhere on your NODE_PATH
//   ./run.sh &                       # server on :8000 with an EMPTY database (rm db.sqlite3 first)
//   BASE=http://127.0.0.1:8000 CHROME=/usr/bin/google-chrome node tests/ui.mjs
// Optional hooks (shell commands run against the database to play a malicious server / admin):
//   TAMPER_CMD / UNTAMPER_CMD  corrupt / restore a stored item signature
//   HIDE_CMD / UNHIDE_CMD      secretly hide / restore an item
//   SWAP_CMD / UNSWAP_CMD      replace / restore the user's signing public key
//   RESET_CMD                  wipe the database (ids restart at 1) to prove a reset causes no false alarm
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
const tab = (page, name) => page.getByRole("button", { name, exact: true }).click();
const newItemBtn = (page) => page.getByRole("button", { name: "New item" }).first();

async function register(page, user, pw, { doubleClick = false } = {}) {
  await page.goto(BASE);
  await page.getByRole("link", { name: "Create one" }).click();
  await page.locator("#u").fill(user);
  await page.locator("#p").fill(pw);
  await page.locator('input[autocomplete="new-password"]').nth(1).fill(pw);
  const create = page.getByRole("button", { name: "Create account" });
  if (doubleClick) await create.dblclick(); else await create.click();
  await newItemBtn(page).waitFor(T);
}
async function login(page, user, pw) {
  await page.goto(BASE);
  await page.locator("#u").fill(user);
  await page.locator("#p").fill(pw);
  await page.getByRole("button", { name: "Unlock" }).click();
  await newItemBtn(page).waitFor(T);
}

const ctxA = await browser.newContext({ acceptDownloads: true }); const A = await ctxA.newPage(); watch(A, "alice");
const ctxB = await browser.newContext({ acceptDownloads: true }); const B = await ctxB.newPage(); watch(B, "bob");
const pwA = "ui-master-passphrase-one!", pwB = "ui-master-passphrase-two?", pwA2 = "NEW-master-passphrase#9-three";
let ok = false;
try {
  await step("alice registers (a double click must not create two accounts or show an error)", async () => {
    await register(A, "alice", pwA, { doubleClick: true });
    if (await A.locator("#toast.error").isVisible()) throw new Error("error toast after double click: " + await A.locator("#toast").textContent());
  });
  await step("empty vault shows a friendly empty state", () => A.getByText("Your vault is empty").waitFor());
  await step("alice adds an item (with generated password)", async () => {
    await newItemBtn(A).click();
    const dlg = A.locator("dialog");
    await dlg.getByLabel("Title").fill("My Bank");
    await dlg.getByLabel("Username", { exact: true }).fill("alice@bank");
    await dlg.getByRole("button", { name: "Generate password" }).click();
    const generated = await dlg.getByLabel("Password", { exact: true }).inputValue();
    if (generated.length !== 20) throw new Error("generated password length " + generated.length);
    await dlg.getByLabel("Website").fill("https://bank.example.com/login");
    await dlg.getByRole("button", { name: "Save", exact: true }).click();
    await A.getByRole("heading", { name: "My Bank" }).waitFor(T);
    await A.getByRole("link", { name: "bank.example.com" }).waitFor();
  });
  await step("item is ciphertext on the server", async () => {
    const raw = await A.evaluate(async () => (await fetch("/api/items")).text());
    if (raw.includes("My Bank") || raw.includes("alice@bank")) throw new Error("plaintext leaked: " + raw);
  });
  await step("search filters items, with a no-match state", async () => {
    await A.getByPlaceholder("Search titles...").fill("zzz");
    await A.getByText("No matches").waitFor();
    await A.getByPlaceholder("Search titles...").fill("bank");
    await A.getByRole("heading", { name: "My Bank" }).waitFor();
  });
  if (process.env.TAMPER_CMD) await step("database-level tampering is detected and rejected", async () => {
    execSync(process.env.TAMPER_CMD);
    await tab(A, "Activity"); await tab(A, "Vault");
    await A.getByRole("heading", { name: "Rejected item" }).waitFor(T);
    execSync(process.env.UNTAMPER_CMD);
  });
  if (process.env.HIDE_CMD) await step("an item secretly hidden by the server is detected", async () => {
    execSync(process.env.HIDE_CMD);
    await tab(A, "Activity"); await tab(A, "Vault");
    await A.getByText("Vault integrity check failed").waitFor(T);
    execSync(process.env.UNHIDE_CMD);
  });
  if (process.env.SWAP_CMD) await step("server swapping the user's signing key is refused at unlock", async () => {
    execSync(process.env.SWAP_CMD);
    await A.getByRole("button", { name: "Lock", exact: true }).click();
    await A.locator("#u").fill("alice"); await A.locator("#p").fill(pwA);
    await A.getByRole("button", { name: "Unlock" }).click();
    await A.locator("#toast.error", { hasText: "don't match your private keys" }).waitFor(T);
    await newItemBtn(A).waitFor({ state: "detached", timeout: 3000 });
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
    await dlg.getByText("Their key fingerprint").waitFor();
    await dlg.getByRole("checkbox").check();
    await dlg.getByRole("button", { name: "Send" }).click();
    await A.locator("#toast", { hasText: "Shared with bob" }).waitFor();
  });
  await step("changing the recipient name cancels the previous lookup (no mis-send)", async () => {
    await A.getByRole("button", { name: "Share", exact: true }).click();
    const dlg = A.locator("dialog");
    await dlg.getByPlaceholder("recipient username").fill("bob");
    await dlg.getByRole("button", { name: "Look up" }).click();
    await dlg.getByText("Their key fingerprint").waitFor();
    await dlg.getByRole("checkbox").check();
    if (await dlg.getByRole("button", { name: "Send" }).isDisabled()) throw new Error("Send should be enabled after lookup + confirm");
    await dlg.getByPlaceholder("recipient username").fill("carol");
    if (!(await dlg.getByRole("button", { name: "Send" }).isDisabled())) throw new Error("Send must be disabled after the name changed");
    await dlg.getByRole("button", { name: "Cancel" }).click();
  });
  await step("alice sees pending share under Sent", async () => {
    await tab(A, "Shares");
    await A.getByText("To bob").waitFor();
    await tab(A, "Vault");
  });
  await step("bob sees a verified, signed share and saves it to his vault", async () => {
    await tab(B, "Shares");
    await B.getByRole("heading", { name: "My Bank" }).waitFor(T);
    await B.getByText("Signature verified").waitFor();
    await B.getByRole("button", { name: "Save to my vault" }).click();
    await B.locator("#toast", { hasText: "Saved to your vault" }).waitFor(T);
    await tab(B, "Vault");
    await B.getByRole("heading", { name: "My Bank" }).waitFor(T);
  });
  await step("saved share leaves alice's Sent list", async () => {
    await tab(A, "Shares");
    await A.getByText("Nothing sent.").waitFor();
  });
  await step("changed recipient key is flagged (key pinning)", async () => {
    await tab(A, "Vault");
    await A.getByRole("button", { name: "Share", exact: true }).click();
    await A.evaluate(() => localStorage.setItem("pin:enc:bob", "0000:0000:0000:0000:0000:0000:0000:0000"));
    const dlg = A.locator("dialog");
    await dlg.getByPlaceholder("recipient username").fill("bob");
    await dlg.getByRole("button", { name: "Look up" }).click();
    await dlg.getByText("WARNING: this user's key is different").waitFor();
    await dlg.getByRole("button", { name: "Cancel" }).click();
    await A.waitForTimeout(250);   // the dialog's "close" event (which wipes it) fires asynchronously
    if ((await A.locator("dialog").textContent()).includes("bob")) throw new Error("dialog content not wiped after close");
  });
  await step("alice edits an item, then deletes it through the confirmation dialog", async () => {
    await A.getByRole("button", { name: "Edit", exact: true }).click();
    await A.locator("dialog").getByLabel("Title").fill("My Bank v2");
    await A.locator("dialog").getByRole("button", { name: "Save", exact: true }).click();
    await A.getByRole("heading", { name: "My Bank v2" }).waitFor(T);
    await A.getByRole("button", { name: "Delete", exact: true }).click();
    await A.locator("dialog").getByRole("button", { name: "Delete", exact: true }).click();
    await A.getByText("Your vault is empty").waitFor();
  });
  await step("alice changes master password, old one stops working", async () => {
    await tab(A, "Settings");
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
  await step("activity tab shows an intact audit chain and readable events", async () => {
    await tab(A, "Activity");
    await A.getByText("log chain is intact").waitFor(T);
    await A.getByText("Master password changed").first().waitFor();
  });
  await step("bob exports his vault as JSON", async () => {
    await tab(B, "Settings");
    const [download] = await Promise.all([B.waitForEvent("download"), B.getByRole("button", { name: "Download plaintext export" }).click()]);
    if (!/^vault-export-.*\.json$/.test(download.suggestedFilename())) throw new Error("bad export name " + download.suggestedFilename());
  });
  await step("bob deletes his account (wrong password refused, right one works)", async () => {
    await B.getByRole("button", { name: "Delete my account" }).click();
    const dlg = B.locator("dialog");
    await dlg.getByLabel("Enter your master password to confirm").fill("definitely-not-it-123");
    await dlg.getByRole("button", { name: "Delete forever" }).click();
    await B.locator("#toast.error").waitFor(T);
    await dlg.getByLabel("Enter your master password to confirm").fill(pwB);
    await dlg.getByRole("button", { name: "Delete forever" }).click();
    await B.getByText("Your account was deleted.").waitFor(T);
  });
  await step("an expired session shows a calm 'session expired' message, not a tamper alarm", async () => {
    await ctxA.clearCookies();
    await tab(A, "Vault");
    await A.getByText("Your session expired").waitFor(T);
    if (await A.getByText("integrity").count()) throw new Error("expiry must not be reported as tampering");
  });
  if (process.env.RESET_CMD) await step("resetting the database in the same browser causes no false integrity alarm", async () => {
    await login(A, "alice", pwA2).catch(() => {});   // old session is gone; the account will vanish with the reset
    execSync(process.env.RESET_CMD);
    await register(A, "alice", pwA2);                // same username, same user id 1, same browser storage
    await A.getByText("Vault integrity check failed").waitFor({ state: "detached", timeout: 3000 });
    await A.getByText("Your vault is empty").waitFor(T);
  });
  ok = true;
} finally {
  console.log(problems.length ? "BROWSER PROBLEMS:\n" + [...new Set(problems)].join("\n") : "no console errors / CSP violations");
  await browser.close();
}
process.exit(ok ? 0 : 1);
