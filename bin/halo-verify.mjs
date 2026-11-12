#!/usr/bin/env node
import { readFileSync } from "node:fs";

function emit(body, code) {
  process.stdout.write(`${JSON.stringify(body)}\n`);
  process.exit(code);
}

function usage(detail) {
  emit({ ok: false, reason: "usage", detail }, 2);
}

let api;
try {
  api = await import("../dist/index.js");
} catch (err) {
  usage(`verifier bundle missing (${err.message}); run npm run build`);
}

const ALLOWED = {
  "verify-evidence": new Set(["--file", "--pubkey", "--allow-development-key"]),
  "verify-receipt": new Set(["--file", "--pubkey", "--allow-development-key"]),
  "verify-hybrid": new Set(["--file"]),
};

function parseArgs(argv) {
  const positional = [];
  const flags = new Map();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") usage("unexpected --");
    if (arg.startsWith("--")) {
      if (arg === "--allow-development-key") {
        flags.set(arg, true);
        continue;
      }
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) usage(`missing value for ${arg}`);
      if (flags.has(arg)) usage(`duplicate flag ${arg}`);
      flags.set(arg, value);
      i++;
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

function readJson(file) {
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch (err) {
    usage(`cannot read ${file}: ${err.message}`);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    emit({ ok: false, reason: "invalid-json", detail: err.message }, 1);
  }
}

const { positional, flags } = parseArgs(process.argv.slice(2));
if (positional.length !== 1 || !Object.hasOwn(ALLOWED, positional[0])) {
  usage("usage: halo-verify <verify-evidence|verify-receipt|verify-hybrid> --file <path> [--pubkey <hex>]");
}
const command = positional[0];
for (const flag of flags.keys()) {
  if (!ALLOWED[command].has(flag)) usage(`unexpected flag ${flag}`);
}
const file = flags.get("--file");
if (typeof file !== "string" || file.length === 0) usage("missing --file");

if (command === "verify-hybrid") {
  const doc = readJson(file);
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    emit({ ok: false, reason: "malformed-input", detail: "hybrid file must be an object" }, 1);
  }
  if (typeof doc.messageHex !== "string") {
    emit({ ok: false, reason: "malformed-input", detail: "messageHex is required" }, 1);
  }
  let message;
  try {
    message = api.fromHex(doc.messageHex);
  } catch (err) {
    emit({ ok: false, reason: "bad-signature-shape", detail: err.message }, 1);
  }
  const result = api.verifyHybridSignature({
    signature: doc.signature,
    identityKey: doc.identityKey,
    message,
    allowDevMockMlDsa: doc.allowDevMockMlDsa === true,
  });
  emit(result, result.ok ? 0 : 1);
}

const pubkey = flags.get("--pubkey");
if (typeof pubkey !== "string" || pubkey.trim().length === 0) usage("missing --pubkey");
const document = readJson(file);
const options = {
  expectedPublicKeyHex: pubkey.trim(),
  allowDevelopmentKey: flags.get("--allow-development-key") === true,
};
const result =
  command === "verify-evidence" ? api.verifyEvidencePack(document, options) : api.verifyAuditReceipt(document, options);
emit(result, result.ok ? 0 : 1);
