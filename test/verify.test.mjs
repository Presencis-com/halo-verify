import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  developmentKeyId,
  evidenceHeaderBytes,
  fromHex,
  recomputeAuditBindingHead,
  recomputeEvidenceChain,
  recomputeResidencyChain,
  toHex,
  verifyAuditReceipt,
  verifyEvidencePack,
  verifyHybridSignature,
  evidenceEnvelopePreimage,
} from "../dist/index.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const ZERO = "0".repeat(64);

function nodeSha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

const prodSeed = new Uint8Array(32);
prodSeed[0] = 1;
const prod = ml_dsa65.keygen(prodSeed);
const prodHex = toHex(prod.publicKey);
const prodId = toHex(sha256(prod.publicKey));

const dev = ml_dsa65.keygen(new Uint8Array(32));
const devHex = toHex(dev.publicKey);

const edSecret = new Uint8Array(32);
edSecret[0] = 9;
const edPublic = ed25519.getPublicKey(edSecret);

function signHead(secretKey, headHex) {
  return `mldsa:${toHex(ml_dsa65.sign(fromHex(headHex), secretKey))}`;
}

function evidenceBase() {
  return {
    schema: "presencis-vigil-evidence-v1",
    version: 1,
    tenant: "example",
    generated_at_ns: "1710000000000000000",
    finding_count: 1,
    approved: ["alpha"],
    findings: [
      {
        intent_id: "intent-1",
        received_at_ns: "1710000000000000001",
        kind: "notice",
        provider: "example",
        confidence: 3,
        status: "open",
        classification: "clear",
        link: ZERO,
      },
    ],
    chain: { algo: "sha-256", genesis: ZERO, head: ZERO },
    signature: {
      algo: "ml-dsa-65",
      context: "fips204-pure-empty",
      key_status: "production",
      key_id: prodId,
      sig: `mldsa:${"ab".repeat(3309)}`,
    },
  };
}

function sealEvidence(pack, keys, keyStatus) {
  const chain = recomputeEvidenceChain(pack);
  pack.chain.genesis = chain.genesis;
  pack.chain.head = chain.head;
  pack.findings.forEach((finding, index) => {
    finding.link = chain.links[index];
  });
  pack.signature.key_status = keyStatus;
  pack.signature.key_id = toHex(sha256(keys.publicKey));
  pack.signature.sig = signHead(keys.secretKey, chain.head);
  return pack;
}

test("development key id matches the all-zero seed", () => {
  assert.equal(developmentKeyId(), "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911");
  assert.equal(developmentKeyId(), toHex(sha256(dev.publicKey)));
});

test("evidence header matches an independent SHA-256", () => {
  const pack = evidenceBase();
  pack.findings = [];
  pack.finding_count = 0;
  pack.approved = [];
  pack.generated_at_ns = "1";
  const header = "presencis-vigil-evidence-v1\nv\t1\ntenant\texample\ngenerated_at_ns\t1\nfinding_count\t0\napproved\t\n";
  assert.equal(toHex(sha256(evidenceHeaderBytes(pack))), nodeSha256(Buffer.from(header, "utf8")));
  const chain = recomputeEvidenceChain(pack);
  assert.equal(chain.genesis, nodeSha256(Buffer.from(header, "utf8")));
  assert.equal(chain.head, chain.genesis);
});

test("evidence pack verifies", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  const result = verifyEvidencePack(pack, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.envelope, "absent");
  assert.equal(result.findingCount, 1);
});

test("altered finding fails closed", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  pack.findings[0].classification = "tampered";
  const result = verifyEvidencePack(pack, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "link-mismatch");
});

test("mismatched pinned pubkey fails", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  const result = verifyEvidencePack(pack, { expectedPublicKeyHex: devHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "key-id-mismatch");
});

test("development key is rejected unless allowed", () => {
  const pack = sealEvidence(evidenceBase(), dev, "development");
  const rejected = verifyEvidencePack(pack, { expectedPublicKeyHex: devHex });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.reason, "development-key");
  const allowed = verifyEvidencePack(pack, { expectedPublicKeyHex: devHex, allowDevelopmentKey: true });
  assert.equal(allowed.ok, true, JSON.stringify(allowed));
});

test("truncated evidence signature fails", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  pack.signature.sig = pack.signature.sig.slice(0, -2);
  const result = verifyEvidencePack(pack, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "malformed-pack");
  assert.match(result.detail, /signature/);
});

test("missing pinned key is not treated as allowed", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  const result = verifyEvidencePack(pack, undefined);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "no-pinned-key");
});

test("NUL tenant and leading-zero timestamp are rejected", () => {
  const nul = sealEvidence(evidenceBase(), prod, "production");
  nul.tenant = "bad\u0000name";
  assert.equal(verifyEvidencePack(nul, { expectedPublicKeyHex: prodHex }).reason, "malformed-pack");
  const lead = evidenceBase();
  lead.findings[0].received_at_ns = "01";
  assert.equal(verifyEvidencePack(lead, { expectedPublicKeyHex: prodHex }).reason, "malformed-pack");
});

test("optional envelope signature covers fields outside the chain", () => {
  const pack = sealEvidence(evidenceBase(), prod, "production");
  pack.skipped = 0;
  pack.truncated = false;
  pack.unit = "event";
  pack.granularity_note = "one row";
  pack.ceilings = { default: { text: "none" } };
  pack.findings[0].observations = 2;
  const preimage = evidenceEnvelopePreimage(pack);
  assert.ok(preimage);
  pack.envelope_scheme = "presencis-evidence-envelope-v1";
  pack.envelope_sig = `mldsa:${toHex(ml_dsa65.sign(sha256(preimage), prod.secretKey))}`;
  const ok = verifyEvidencePack(pack, { expectedPublicKeyHex: prodHex });
  assert.equal(ok.ok, true, JSON.stringify(ok));
  assert.equal(ok.envelope, "valid");
  pack.granularity_note = "changed";
  const bad = verifyEvidencePack(pack, { expectedPublicKeyHex: prodHex });
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, "envelope-invalid");
  assert.equal(bad.chain, "valid");
});

function absent(reason) {
  return { status: "absent", reason };
}

function verdict() {
  return {
    intent_id: "intent-1",
    received_at_ns: "1710000000000000001",
    kind: "notice",
    provider: "example",
    confidence: 3,
    status: "open",
    classification: "clear",
    link: ZERO,
  };
}

function v1Receipt() {
  return {
    schema: "presencis-sovereign-audit-receipt-v1",
    version: 1,
    tenant: "example",
    generated_at_ns: "10",
    code: absent("not-measured"),
    residency: absent("not-measured"),
    merge: absent("not-measured"),
    replay: absent("not-measured"),
    model: absent("not-measured"),
    binding: { algo: "sha-256", head: ZERO },
    signature: {
      algo: "ml-dsa-65",
      context: "fips204-pure-empty",
      key_status: "production",
      key_id: prodId,
      sig: `mldsa:${"ab".repeat(3309)}`,
    },
  };
}

function sealReceipt(receipt, keys, keyStatus) {
  const head = recomputeAuditBindingHead(receipt);
  receipt.binding.head = head;
  receipt.signature.key_status = keyStatus;
  receipt.signature.key_id = toHex(sha256(keys.publicKey));
  receipt.signature.sig = signHead(keys.secretKey, head);
  return receipt;
}

test("v1 receipt preimage matches an independent SHA-256", () => {
  const receipt = v1Receipt();
  const text =
    "presencis-sovereign-audit-receipt-v1\n" +
    "v\t1\n" +
    "tenant\texample\n" +
    "generated_at_ns\t10\n" +
    "code\tabsent\tnot-measured\n" +
    "residency\tabsent\tnot-measured\n" +
    "merge\tabsent\tnot-measured\n" +
    "replay\tabsent\tnot-measured\n" +
    "model\tabsent\tnot-measured\n";
  assert.equal(recomputeAuditBindingHead(receipt), nodeSha256(Buffer.from(text, "utf8")));
});

test("v1 receipt verifies and a flipped tenant does not", () => {
  const receipt = sealReceipt(v1Receipt(), prod, "production");
  assert.equal(verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex }).ok, true);
  receipt.tenant = "other";
  const bad = verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex });
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, "binding-mismatch");
});

function v2Receipt() {
  const row = verdict();
  const chain = recomputeResidencyChain("example", [{ ...row, link: ZERO }]);
  row.link = chain.links[0];
  const slots = [
    { id: "boot", status: "absent", reason: "not-enabled" },
    { id: "code", status: "absent", reason: "not-measured" },
    { id: "merge", status: "absent", reason: "not-measured" },
    { id: "model", status: "absent", reason: "not-present" },
    { id: "model-delta", status: "absent", reason: "no-model-loaded" },
    { id: "replay", status: "absent", reason: "not-measured" },
    {
      id: "residency",
      status: "bound",
      head: chain.head,
      verdict_count: 1,
      verdicts: [row],
    },
  ];
  return {
    schema: "presencis-sovereign-audit-receipt-v2",
    version: 2,
    tenant: "example",
    generated_at_ns: "10",
    slots,
    binding: { algo: "sha-256", head: ZERO },
    signature: {
      algo: "ml-dsa-65",
      context: "fips204-pure-empty",
      key_status: "production",
      key_id: prodId,
      sig: `mldsa:${"ab".repeat(3309)}`,
    },
  };
}

test("v2 receipt verifies", () => {
  const receipt = sealReceipt(v2Receipt(), prod, "production");
  const result = verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.version, 2);
  assert.equal(result.modelDelta.outcome, "no-model-loaded");
  assert.equal(result.slots.residency, "bound");
});

test("model slot and model-delta absence must agree", () => {
  const receipt = v2Receipt();
  receipt.slots[3] = { id: "model", status: "bound", digest: "ab".repeat(32) };
  const result = verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "malformed-receipt");
  assert.match(result.detail, /disagree/);
});

test("reordered v2 slots fail", () => {
  const receipt = sealReceipt(v2Receipt(), prod, "production");
  const boot = receipt.slots[0];
  receipt.slots[0] = receipt.slots[1];
  receipt.slots[1] = boot;
  const result = verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "slot-order");
});

test("altered residency verdict fails", () => {
  const receipt = sealReceipt(v2Receipt(), prod, "production");
  receipt.slots[6].verdicts[0].classification = "tampered";
  const result = verifyAuditReceipt(receipt, { expectedPublicKeyHex: prodHex });
  assert.equal(result.ok, false);
  assert.equal(result.reason, "residency-link-mismatch");
});

test("receipt development key is rejected by default", () => {
  const receipt = sealReceipt(v2Receipt(), dev, "development");
  const rejected = verifyAuditReceipt(receipt, { expectedPublicKeyHex: devHex });
  assert.equal(rejected.reason, "development-key");
  const allowed = verifyAuditReceipt(receipt, { expectedPublicKeyHex: devHex, allowDevelopmentKey: true });
  assert.equal(allowed.ok, true, JSON.stringify(allowed));
});

test("hybrid signature verifies raw bytes and a digest", () => {
  const message = new TextEncoder().encode("evidence-bytes");
  const digest = sha256(message);
  for (const bytes of [message, digest, new Uint8Array()]) {
    const signature = {
      alg: "hybrid-ed25519-mldsa65",
      ed25519SignatureHex: toHex(ed25519.sign(bytes, edSecret)),
      mldsaSignatureHex: toHex(ml_dsa65.sign(bytes, prod.secretKey)),
    };
    const identityKey = { ed25519PubkeyHex: toHex(edPublic), mldsaPubkeyHex: prodHex };
    const ok = verifyHybridSignature({ signature, identityKey, message: bytes });
    assert.equal(ok.ok, true, JSON.stringify(ok));
    const flipped = `${signature.mldsaSignatureHex.slice(0, -2)}${signature.mldsaSignatureHex.endsWith("00") ? "01" : "00"}`;
    const bad = verifyHybridSignature({
      signature: { ...signature, mldsaSignatureHex: flipped },
      identityKey,
      message: bytes,
    });
    assert.equal(bad.ok, false);
    assert.equal(bad.reason, "bad-signature");
  }
});

test("dev-mock-v1 is rejected unless allowDevMockMlDsa is true", () => {
  const message = new Uint8Array([7]);
  const signature = {
    alg: "dev-mock-v1",
    ed25519SignatureHex: toHex(ed25519.sign(message, edSecret)),
    mldsaSignatureHex: "aa",
  };
  const identityKey = { ed25519PubkeyHex: toHex(edPublic), mldsaPubkeyHex: prodHex };
  const rejected = verifyHybridSignature({ signature, identityKey, message });
  assert.equal(rejected.reason, "alg-rejected");
  const allowed = verifyHybridSignature({ signature, identityKey, message, allowDevMockMlDsa: true });
  assert.equal(allowed.ok, true, JSON.stringify(allowed));
  const stringFlag = verifyHybridSignature({ signature, identityKey, message, allowDevMockMlDsa: "true" });
  assert.equal(stringFlag.reason, "alg-rejected");
});

test("truncated hybrid signature fails", () => {
  const message = new Uint8Array([1, 2, 3]);
  const result = verifyHybridSignature({
    signature: {
      alg: "hybrid-ed25519-mldsa65",
      ed25519SignatureHex: toHex(ed25519.sign(message, edSecret)).slice(0, 10),
      mldsaSignatureHex: toHex(ml_dsa65.sign(message, prod.secretKey)),
    },
    identityKey: { ed25519PubkeyHex: toHex(edPublic), mldsaPubkeyHex: prodHex },
    message,
  });
  assert.equal(result.reason, "bad-signature-shape");
});

function runCli(args) {
  return spawnSync(process.execPath, ["bin/halo-verify.mjs", ...args], { cwd: root, encoding: "utf8" });
}

test("CLI rejects invalid JSON and missing arguments", () => {
  const dir = mkdtempSync(join(tmpdir(), "halo-verify-"));
  try {
    const bad = join(dir, "bad.json");
    writeFileSync(bad, "{not json");
    const invalid = runCli(["verify-evidence", "--file", bad, "--pubkey", "aa"]);
    assert.equal(invalid.status, 1);
    assert.equal(JSON.parse(invalid.stdout).reason, "invalid-json");
    const missing = runCli(["verify-evidence", "--file", bad]);
    assert.equal(missing.status, 2);
    assert.equal(JSON.parse(missing.stdout).reason, "usage");
    const absentFile = runCli(["verify-receipt", "--file", join(dir, "nope.json"), "--pubkey", "aa"]);
    assert.equal(absentFile.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI verifies an evidence pack and rejects a tampered one", () => {
  const dir = mkdtempSync(join(tmpdir(), "halo-verify-"));
  try {
    const pack = sealEvidence(evidenceBase(), prod, "production");
    const file = join(dir, "pack.json");
    writeFileSync(file, JSON.stringify(pack));
    const ok = runCli(["verify-evidence", "--file", file, "--pubkey", prodHex]);
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    assert.equal(JSON.parse(ok.stdout).ok, true);
    pack.findings[0].classification = "tampered";
    writeFileSync(file, JSON.stringify(pack));
    const bad = runCli(["verify-evidence", "--file", file, "--pubkey", prodHex]);
    assert.equal(bad.status, 1);
    assert.equal(JSON.parse(bad.stdout).reason, "link-mismatch");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
