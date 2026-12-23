#!/usr/bin/env node
"use strict";

/**
 * Checks that the output files of an audit hold no usable secret (part SECRET_RULE of prompt-parts.md is a rule for
 * agents; this script checks the result). It names the file, the line, and the kind, and never prints the value.
 *
 * Usage: node check-redaction.cjs [--unsafe-open] <file> [file...]
 *
 * Exit status: 0 no secret found, 1 a secret found, a file not readable, or bad arguments. A pass is not proof: the
 * check knows only the formats below.
 *
 * The formats and the placeholder rule are from the fork Stratington/security-audit-skill (MIT, Franz Bruckhoff). The
 * WireGuard, Cloudflare, and HashiCorp formats are additions.
 */

const { SafeOpenError } = require("./safe-open.cjs");
const { LIMITS, readFileWithinLimit } = require("./validate-findings.cjs");
const { safeQuote } = require("./validate-coverage-ledger.cjs");

// A token starts after no word character, or after the n, r, or t of an escaped \n, \r, or \t of raw JSON text.
const token = (pattern) => new RegExp(String.raw`(?<![A-Za-z0-9_](?<!\\[nrt]))` + pattern.source, `g${pattern.flags}`);
const SECRET_PATTERNS = Object.freeze([
  ["AWS access key ID", token(/(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Za-z0-9])/)],
  ["AWS secret access key", /secret_?access_?key(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])/gi],
  // A key inside a JSON string has escaped line breaks, and an encrypted PEM key has header lines before its body.
  ["private key block", /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:\s|\\+[nr])*(?:[A-Za-z-]+:[^\r\n\\]*(?:\r?\n|\\+[nr])(?:\s|\\+[nr])*)*([A-Za-z0-9+/=]{40,})/g],
  // A WireGuard public key has the same form as a private key, so only the name of the field tells them apart.
  ["WireGuard key", /(?:private|pre_?shared)_?key(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)/gi],
  ["GitHub token", token(/(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})(?![A-Za-z0-9])/)],
  ["GitLab token", token(/glpat-[A-Za-z0-9_-]{20,}/)],
  ["Slack token", token(/xox[abposr]-[A-Za-z0-9-]{10,}/)],
  ["Slack webhook URL", /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g],
  ["Stripe live key", token(/(?:sk|rk)_live_[A-Za-z0-9]{20,}/)],
  ["Google API key", token(/AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/)],
  ["Anthropic API key", token(/sk-ant-[A-Za-z0-9_-]{20,}/)],
  ["OpenAI API key", token(/sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}/)],
  ["Cloudflare API token", /cloudflare_api_token(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])/gi],
  ["HashiCorp Vault token", token(/hv[sbr]\.[A-Za-z0-9_-]{24,}/)],
  ["Terraform Cloud token", token(/[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}/)],
  ["npm token", token(/npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/)],
  ["PyPI token", token(/pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/)],
]);
// The end of a real secret has many different characters; "xxxx" or "0000" has not.
const TAIL_LENGTH = 16;
const MIN_DISTINCT = 8;

function isPlaceholder(match, keyBody) {
  if (match.includes("EXAMPLE")) return true;
  if (keyBody !== undefined) return new Set(keyBody).size < MIN_DISTINCT;
  return new Set(match.replace(/[-_]+$/, "").slice(-TAIL_LENGTH)).size < MIN_DISTINCT;
}

/** The secrets in a text: [{ kind, line }], in the order of the text. The value is not in the result. */
function findSecrets(text) {
  const found = [];
  for (const [kind, pattern] of SECRET_PATTERNS) {
    for (const match of text.matchAll(pattern)) if (!isPlaceholder(match[0], match[1])) found.push({ kind, index: match.index });
  }
  let line = 1;
  let at = 0;
  return found.sort((a, b) => a.index - b.index).map(({ kind, index }) => {
    for (let next = text.indexOf("\n", at); next !== -1 && next < index; next = text.indexOf("\n", at)) {
      line += 1;
      at = next + 1;
    }
    return { kind, line };
  });
}

function run(argv) {
  const unsafeOpen = argv.includes("--unsafe-open");
  const files = argv.filter((arg) => arg !== "--unsafe-open");
  if (!files.length || files.some((file) => file.startsWith("-"))) {
    console.error("Usage: node check-redaction.cjs [--unsafe-open] <file> [file...]");
    return 1;
  }
  const messages = [];
  for (const file of files) {
    try {
      for (const { kind, line } of findSecrets(readFileWithinLimit(file, unsafeOpen))) messages.push(`${safeQuote(file)}: line ${line} holds what looks like a usable secret (${kind})`);
    } catch (error) {
      messages.push(`${safeQuote(file)}: not checked: ${error instanceof SafeOpenError ? error.message : "the file could not be read safely"}`);
    }
  }
  for (const message of messages.slice(0, LIMITS.validationErrors)) console.error(`ERROR: ${message}`);
  if (messages.length) {
    console.error(`FAIL: ${messages.length} problem(s). Remove each value from the output, and tell the user to rotate a live one.`);
    return 1;
  }
  console.log(`PASS: no known secret format in ${files.length} file(s)`);
  return 0;
}

module.exports = { findSecrets };

if (require.main === module) process.exit(run(process.argv.slice(2)));
