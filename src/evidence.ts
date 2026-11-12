import { sha256 } from "@noble/hashes/sha2.js";
import { concat, encodeUtf8, fromHex, isRecord, toHex } from "./hex.js";
import { assessPinnedKey, HASH_BYTES, isMlDsaSigField, verifyMlDsa } from "./trust.js";

export const EVIDENCE_SCHEMA = "presencis-vigil-evidence-v1";
export const ENVELOPE_SCHEME = "presencis-evidence-envelope-v1";

const VERSION = 1;
const MAX_FINDINGS = 64;
const MAX_APPROVED = 32;
const MAX_TENANT_BYTES = 64;
const MAX_APPROVED_ENTRY_BYTES = 128;
const MAX_INTENT_ID_BYTES = 253;
const MAX_KIND_BYTES = 64;
const MAX_PROVIDER_BYTES = 253;
const MAX_STATUS_BYTES = 128;
const MAX_CLASSIFICATION_BYTES = 384;
const U64_MAX_DECIMAL = "18446744073709551615";
const HEX_32 = /^[0-9a-f]{64}$/;

export interface EvidenceFinding {
  intent_id: string;
  received_at_ns: string;
  kind: string;
  provider: string;
  confidence: number;
  status: string;
  classification: string;
  link: string;
  observations?: number;
}

export interface EvidencePack {
  schema: string;
  version: number;
  tenant: string;
  generated_at_ns: string;
  finding_count: number;
  skipped?: number;
  truncated?: boolean;
  approved: string[];
  findings: EvidenceFinding[];
  chain: { algo: string; genesis: string; head: string };
  signature: { algo: string; context: string; key_status: string; key_id: string; sig: string };
  unit?: string;
  granularity_note?: string;
  ceilings?: Record<string, { text?: string }>;
  envelope_scheme?: string;
  envelope_sig?: string;
}

export type EnvelopeStatus = "valid" | "absent" | "INVALID";

export type EvidenceFailReason =
  | "schema-rejected"
  | "malformed-pack"
  | "genesis-mismatch"
  | "link-mismatch"
  | "chain-mismatch"
  | "no-pinned-key"
  | "key-malformed"
  | "key-id-mismatch"
  | "key-status-mismatch"
  | "development-key"
  | "bad-signature-shape"
  | "bad-signature"
  | "envelope-invalid"
  | "envelope-absent";

export type EvidenceResult =
  | { ok: true; keyStatus: string; findingCount: number; chainHead: string; envelope: EnvelopeStatus }
  | { ok: false; reason: EvidenceFailReason; detail: string; chain?: "valid"; envelope?: EnvelopeStatus };

export interface VerifyEvidenceOptions {
  expectedPublicKeyHex: string;
  allowDevelopmentKey?: boolean;
  requireEnvelope?: boolean;
}

export interface RecomputedChain {
  genesis: string;
  links: string[];
  head: string;
}

function fail(
  reason: EvidenceFailReason,
  detail: string,
  extra?: { chain?: "valid"; envelope?: EnvelopeStatus },
): EvidenceResult {
  if (extra?.envelope !== undefined) {
    return { ok: false, reason, detail, chain: extra.chain, envelope: extra.envelope };
  }
  return { ok: false, reason, detail };
}

function isCanonicalU64(value: unknown): value is string {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 20) return false;
  return value.length < 20 || value <= U64_MAX_DECIMAL;
}

function isCanonicalInteger(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max;
}

/** Reject controls, quotes, backslash, and unpaired UTF-16 surrogates. Length is capped in UTF-8 bytes. */
function isSafeField(value: unknown, maxBytes: number, allowEmpty = true): value is string {
  if (typeof value !== "string" || (!allowEmpty && value.length === 0) || value.length > maxBytes) return false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x22 || code === 0x5c) return false;
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return encodeUtf8(value).byteLength <= maxBytes;
}

function envelopeFieldSafe(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x22 || code === 0x5c) return false;
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function asPack(value: unknown): EvidencePack | null {
  return isRecord(value) ? (value as unknown as EvidencePack) : null;
}

function validatePack(pack: EvidencePack): string | null {
  if (pack.version !== VERSION) return `version must be ${VERSION}`;
  if (!isSafeField(pack.tenant, MAX_TENANT_BYTES, false)) return "tenant is not a safe field";
  if (!isCanonicalU64(pack.generated_at_ns)) return "generated_at_ns is not a canonical u64 string";
  if (!Array.isArray(pack.findings) || pack.findings.length > MAX_FINDINGS) {
    return `findings must be an array of at most ${MAX_FINDINGS} entries`;
  }
  if (!Array.isArray(pack.approved) || pack.approved.length > MAX_APPROVED) {
    return `approved must be an array of at most ${MAX_APPROVED} entries`;
  }
  if (!isCanonicalInteger(pack.finding_count, 0, MAX_FINDINGS) || pack.finding_count !== pack.findings.length) {
    return `finding_count ${String(pack.finding_count)} != findings.length ${pack.findings.length}`;
  }
  if (pack.skipped !== undefined && !isCanonicalInteger(pack.skipped, 0, MAX_FINDINGS)) {
    return `skipped must be an integer between 0 and ${MAX_FINDINGS}`;
  }
  if (pack.truncated !== undefined && typeof pack.truncated !== "boolean") return "truncated must be boolean";
  for (let i = 0; i < pack.approved.length; i++) {
    const approved = pack.approved[i];
    if (!isSafeField(approved, MAX_APPROVED_ENTRY_BYTES, false) || approved.includes(",")) {
      return `approved[${i}] is not canonical`;
    }
  }
  for (let i = 0; i < pack.findings.length; i++) {
    const finding = pack.findings[i];
    if (!isRecord(finding)) return `findings[${i}] is not an object`;
    if (!isSafeField(finding.intent_id, MAX_INTENT_ID_BYTES)) return `findings[${i}].intent_id is not canonical`;
    if (!isCanonicalU64(finding.received_at_ns)) return `findings[${i}].received_at_ns is not a canonical u64 string`;
    if (!isSafeField(finding.kind, MAX_KIND_BYTES)) return `findings[${i}].kind is not canonical`;
    if (!isSafeField(finding.provider, MAX_PROVIDER_BYTES)) return `findings[${i}].provider is not canonical`;
    if (!isCanonicalInteger(finding.confidence, 0, 255)) return `findings[${i}].confidence is not a u8`;
    if (!isSafeField(finding.status, MAX_STATUS_BYTES)) return `findings[${i}].status is not canonical`;
    if (!isSafeField(finding.classification, MAX_CLASSIFICATION_BYTES)) {
      return `findings[${i}].classification is not canonical`;
    }
    if (typeof finding.link !== "string" || !HEX_32.test(finding.link)) {
      return `findings[${i}].link is not 32-byte lowercase hex`;
    }
    if (finding.observations !== undefined && !isCanonicalInteger(finding.observations, 0, 0xffff_ffff)) {
      return `findings[${i}].observations is not a u32`;
    }
  }
  if (!isRecord(pack.chain)) return "chain is not an object";
  if (pack.chain.algo !== "sha-256") return "chain.algo must be sha-256";
  if (!HEX_32.test(pack.chain.genesis) || !HEX_32.test(pack.chain.head)) {
    return "chain genesis/head must be 32-byte lowercase hex";
  }
  if (!isRecord(pack.signature)) return "signature is not an object";
  if (pack.signature.algo !== "ml-dsa-65") return "signature.algo must be ml-dsa-65";
  if (pack.signature.context !== "fips204-pure-empty") return "signature.context must be fips204-pure-empty";
  if (pack.signature.key_status !== "development" && pack.signature.key_status !== "production") {
    return "signature.key_status must be development or production";
  }
  if (!HEX_32.test(pack.signature.key_id)) return "signature.key_id is not 32-byte lowercase hex";
  if (!isMlDsaSigField(pack.signature.sig)) return "signature.sig is not a canonical ML-DSA-65 signature";
  return null;
}

/**
 * Canonical header, newline-terminated lines, tab between name and value:
 * schema, v, tenant, generated_at_ns, finding_count, approved (comma-joined).
 */
export function evidenceHeaderBytes(pack: EvidencePack): Uint8Array {
  const text =
    `${EVIDENCE_SCHEMA}\n` +
    `v\t${pack.version}\n` +
    `tenant\t${pack.tenant}\n` +
    `generated_at_ns\t${pack.generated_at_ns}\n` +
    `finding_count\t${pack.findings.length}\n` +
    `approved\t${pack.approved.join(",")}\n`;
  return encodeUtf8(text);
}

/** Canonical finding line. No trailing newline. Seven tab-separated fields. */
export function findingLineBytes(finding: EvidenceFinding): Uint8Array {
  const text =
    `${finding.intent_id}\t${finding.received_at_ns}\t${finding.kind}\t${finding.provider}\t` +
    `${finding.confidence}\t${finding.status}\t${finding.classification}`;
  return encodeUtf8(text);
}

export function recomputeEvidenceChain(pack: EvidencePack): RecomputedChain {
  let prev = sha256(evidenceHeaderBytes(pack));
  const genesis = toHex(prev);
  const links: string[] = [];
  for (const finding of pack.findings) {
    prev = sha256(concat(prev, findingLineBytes(finding)));
    links.push(toHex(prev));
  }
  return { genesis, links, head: toHex(prev) };
}

/**
 * Optional envelope over fields the chain does not cover.
 * Returns null when a covered field is missing or the wrong type.
 */
export function evidenceEnvelopePreimage(pack: EvidencePack): Uint8Array | null {
  if (!isCanonicalInteger(pack.skipped, 0, MAX_FINDINGS)) return null;
  if (typeof pack.truncated !== "boolean") return null;
  if (typeof pack.unit !== "string" || typeof pack.granularity_note !== "string") return null;
  if (!isRecord(pack.ceilings)) return null;
  const ceilings = Object.entries(pack.ceilings);
  if (ceilings.length !== 1) return null;
  const [ceilingId, ceiling] = ceilings[0]!;
  if (!isRecord(ceiling) || typeof ceiling.text !== "string") return null;

  let unsafe = 0;
  let text = `${ENVELOPE_SCHEME}\nhead\t${pack.chain.head}\n`;
  for (const finding of pack.findings) {
    if (!isCanonicalInteger(finding.observations, 0, 0xffff_ffff)) return null;
    if (!envelopeFieldSafe(finding.intent_id)) {
      unsafe++;
      continue;
    }
    text += `finding\t${finding.intent_id}\t${finding.observations}\n`;
  }
  if (envelopeFieldSafe(ceilingId) && envelopeFieldSafe(ceiling.text)) {
    text += `ceilings\t${ceilingId}\t${ceiling.text}\n`;
  } else {
    unsafe++;
  }
  text += `skipped\t${pack.skipped}\ntruncated\t${pack.truncated ? "true" : "false"}\n`;
  for (const [key, value] of [
    ["unit", pack.unit],
    ["granularity_note", pack.granularity_note],
    ["key_status", pack.signature.key_status],
  ] as const) {
    if (!envelopeFieldSafe(value)) {
      unsafe++;
      continue;
    }
    text += `${key}\t${value}\n`;
  }
  text += `unsafe_skipped\t${unsafe}\n`;
  return encodeUtf8(text);
}

function checkEnvelope(pack: EvidencePack, publicKey: Uint8Array): { status: EnvelopeStatus; detail: string } {
  const hasScheme = pack.envelope_scheme !== undefined;
  const hasSig = pack.envelope_sig !== undefined;
  if (!hasScheme && !hasSig) return { status: "absent", detail: "no envelope signature" };
  if (pack.envelope_scheme !== ENVELOPE_SCHEME) {
    return { status: "INVALID", detail: `unknown or missing envelope_scheme: ${String(pack.envelope_scheme)}` };
  }
  if (!isMlDsaSigField(pack.envelope_sig)) {
    return { status: "INVALID", detail: "envelope_sig missing or not a canonical ML-DSA-65 signature" };
  }
  const preimage = evidenceEnvelopePreimage(pack);
  if (!preimage) return { status: "INVALID", detail: "a field the envelope covers is missing or mistyped" };
  const verified = verifyMlDsa(publicKey, sha256(preimage), pack.envelope_sig);
  if (!verified.ok) return { status: "INVALID", detail: verified.detail };
  return { status: "valid", detail: "" };
}

export function verifyEvidencePack(packInput: unknown, opts: VerifyEvidenceOptions | undefined): EvidenceResult {
  const pack = asPack(packInput);
  if (!pack) return fail("malformed-pack", "pack is not an object");
  if (pack.schema !== EVIDENCE_SCHEMA) return fail("schema-rejected", `unexpected schema: ${String(pack.schema)}`);
  const malformed = validatePack(pack);
  if (malformed) return fail("malformed-pack", malformed);

  const chain = recomputeEvidenceChain(pack);
  if (chain.genesis !== pack.chain.genesis) return fail("genesis-mismatch", "recomputed genesis != pack.chain.genesis");
  for (let i = 0; i < pack.findings.length; i++) {
    if (pack.findings[i]!.link !== chain.links[i]) return fail("link-mismatch", `finding ${i} link mismatch`);
  }
  if (chain.head !== pack.chain.head) return fail("chain-mismatch", "recomputed head != pack.chain.head");

  const pinned = assessPinnedKey(opts?.expectedPublicKeyHex);
  if (!pinned.ok) return pinned;
  if (pinned.keyId !== pack.signature.key_id) {
    return fail("key-id-mismatch", "sha256(pinned pubkey) != pack key_id");
  }
  if (pack.signature.key_status !== pinned.keyStatus) {
    return fail(
      "key-status-mismatch",
      `pack labels key ${pack.signature.key_status}; pinned trust anchor is ${pinned.keyStatus}`,
    );
  }
  if (pinned.keyStatus === "development" && opts?.allowDevelopmentKey !== true) {
    return fail("development-key", "pack is signed by the all-zero-seed development key");
  }

  let head: Uint8Array;
  try {
    head = fromHex(pack.chain.head);
  } catch (err) {
    return fail("bad-signature-shape", `hex decode failed: ${(err as Error).message}`);
  }
  if (head.byteLength !== HASH_BYTES) return fail("bad-signature-shape", `head is ${head.byteLength} bytes, expected 32`);
  const verified = verifyMlDsa(pinned.publicKey, head, pack.signature.sig);
  if (!verified.ok) return verified;

  const envelope = checkEnvelope(pack, pinned.publicKey);
  if (envelope.status === "INVALID") {
    return fail("envelope-invalid", envelope.detail, { chain: "valid", envelope: "INVALID" });
  }
  if (envelope.status === "absent" && opts?.requireEnvelope === true) {
    return fail("envelope-absent", "requireEnvelope is set and the pack has no envelope signature", {
      chain: "valid",
      envelope: "absent",
    });
  }
  return {
    ok: true,
    keyStatus: pinned.keyStatus,
    findingCount: pack.findings.length,
    chainHead: chain.head,
    envelope: envelope.status,
  };
}
