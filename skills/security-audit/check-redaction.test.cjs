const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { findSecrets } = require("./check-redaction.cjs");

// Every value is made at run time: no file of this repository holds a text that a secret scanner reports.
const key = () => crypto.randomBytes(32).toString("base64");
const alnum = (n) => Array.from({ length: n }, (_, i) => "aB3dE5gH7jK9mN1pQ"[i % 17]).join("");
const kinds = (text) => findSecrets(text).map((s) => s.kind);

test("a WireGuard private or preshared key is a secret in each syntax; a public key is not", () => {
  for (const name of ["PrivateKey = ", "PresharedKey=", "private_key = \"", "\"preshared_key\": \"", "\\\"private_key\\\": \\\""]) {
    assert.deepEqual(kinds(`${name}${key()}`), ["WireGuard key"], name);
  }
  assert.deepEqual(kinds(`PublicKey = ${key()}\npublic_key: ${key()}\n`), []);
  assert.deepEqual(kinds("PrivateKey = <redacted>\nPrivateKeyFile = /etc/wireguard/key\n"), []);
});

test("known token formats and a PEM block are found, with the line, also inside a JSON string", () => {
  const pem = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  assert.deepEqual(findSecrets(`one\ntwo\n${pem}`), [{ kind: "private key block", line: 3 }]);
  assert.deepEqual(kinds(JSON.stringify({ evidence: `x\n${pem}` })), ["private key block"]);
  assert.deepEqual(kinds(JSON.stringify({ evidence: `a\n${"gh"}p_${alnum(36)}` })), ["GitHub token"]);
  assert.deepEqual(kinds(`${"hv"}s.${alnum(30)}`), ["HashiCorp Vault token"]);
});

test("placeholders, documented examples, and prefixes are not secrets", () => {
  assert.deepEqual(kinds(`AKIA${"X".repeat(16)} AKIAIOSFODNN7EXAMPLE ghp_${"x".repeat(36)} the prefix AKIA and -----BEGIN PRIVATE KEY-----`), []);
});

test("the command names the file, line, and kind, never the value, and fails on a file that it cannot read", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "redaction-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const run = (...args) => spawnSync(process.execPath, [path.join(__dirname, "check-redaction.cjs"), ...args], { encoding: "utf8" });
  const secret = key();
  const bad = path.join(dir, "REPORT.md");
  const good = path.join(dir, "ok.md");
  fs.writeFileSync(bad, `# Report\n\nPrivateKey = ${secret}\n`);
  fs.writeFileSync(good, "# Report\n");
  const r = run(good, bad);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /REPORT\.md.*line 3.*WireGuard key/);
  assert.ok(!(r.stdout + r.stderr).includes(secret));
  assert.equal(run(good).status, 0);
  assert.equal(run(path.join(dir, "absent.md")).status, 1);
  assert.equal(run().status, 1);
  if (process.platform !== "win32") {
    fs.symlinkSync(good, path.join(dir, "link.md"));
    assert.match(run(path.join(dir, "link.md")).stderr, /not checked/);
  }
});
