import { sha256 } from "@noble/hashes/sha2.js";
import { concat, encodeUtf8, fromHex, isRecord, toHex } from "./hex.js";
import { assessPinnedKey, HASH_BYTES, isMlDsaSigField, verifyMlDsa } from "./trust.js";

export const RECEIPT_SCHEMA_V1 = "presencis-sovereign-audit-receipt-v1";
export const RECEIPT_SCHEMA_V2 = "presencis-sovereign-audit-receipt-v2";
export const RECEIPT_V2_SLOTS = ["boot", "code", "merge", "model", "model-delta", "replay", "residency"] as const;
export type ReceiptSlotId = (typeof RECEIPT_V2_SLOTS)[number];

const MODEL_DELTA_ABSENCE = ["no-consolidation", "no-model-loaded", "lineage-unavailable"] as const;
const RESIDENCY_DOMAIN = "presencis-sovereign-audit-receipt-v1/residency";
const U32_MAX = 4294967295;
const U64_MAX = 18446744073709551615n;
const TENANT_MAX = 64;
const SIGNER_ID_BYTES = 16;
const HEX_32 = /^[0-9a-f]{64}$/;

export interface ReceiptVerdict {
  intent_id: string;
  received_at_ns: string;
  kind: string;
  provider: string;
  confidence: number;
  status: string;
  classification: string;
  link: string;
}

export type ReceiptFailReason =
  | "schema-rejected"
  | "malformed-receipt"
  | "slot-order"
  | "slot-missing"
  | "slot-duplicate"
  | "slot-unsupported"
  | "binding-mismatch"
  | "residency-link-mismatch"
  | "residency-head-mismatch"
  | "version-rejected"
  | "no-pinned-key"
  | "key-malformed"
  | "key-id-mismatch"
  | "key-status-mismatch"
  | "development-key"
  | "bad-signature-shape"
  | "bad-signature";

export type ModelDeltaOutcome =
  | { outcome: "bound-head"; head: string }
  | { outcome: "no-consolidation" }
  | { outcome: "no-model-loaded" }
  | { outcome: "lineage-unavailable" }
  | { outcome: "not-in-schema" };

export type ReceiptResult =
  | {
      ok: true;
      version: 1 | 2;
      keyStatus: string;
      bindingHead: string;
      slots: Record<string, "bound" | "absent">;
      modelDelta: ModelDeltaOutcome;
    }
  | { ok: false; reason: ReceiptFailReason; detail: string };

export interface VerifyReceiptOptions {
  expectedPublicKeyHex: string;
  allowDevelopmentKey?: boolean;
}

type SlotMap = Map<ReceiptSlotId, Record<string, unknown>>;
type Failure = { ok: false; reason: ReceiptFailReason; detail: string };

function fail(reason: ReceiptFailReason, detail: string): Failure {
  return { ok: false, reason, detail };
}

function isLowerHex(value: unknown, byteLen: number): value is string {
  return typeof value === "string" && value.length === byteLen * 2 && /^[0-9a-f]+$/.test(value);
}

function isReasonToken(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && /^[a-z0-9-]+$/.test(value);
}

function isCanonicalU64(value: unknown): value is string {
  return typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= U64_MAX;
}

function isU32(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= U32_MAX && !Object.is(value, -0);
}

function fieldSafe(value: unknown): value is string {
  if (typeof value !== "string") return false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x22 || code === 0x5c || code === 0x7f) return false;
  }
  return true;
}

function tenantSafeV2(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > TENANT_MAX) return false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e || code === 0x22 || code === 0x5c) return false;
  }
  return true;
}

function verdictLineBytes(verdict: ReceiptVerdict): Uint8Array {
  const text =
    `${verdict.intent_id}\t${verdict.received_at_ns}\t${verdict.kind}\t${verdict.provider}\t` +
    `${verdict.confidence}\t${verdict.status}\t${verdict.classification}`;
  return encodeUtf8(text);
}

export function recomputeResidencyChain(tenant: string, verdicts: ReceiptVerdict[]): { genesis: string; links: string[]; head: string } {
  let prev = sha256(encodeUtf8(`${RESIDENCY_DOMAIN}\ntenant\t${tenant}\nverdict_count\t${verdicts.length}\n`));
  const genesis = toHex(prev);
  const links: string[] = [];
  for (const verdict of verdicts) {
    prev = sha256(concat(prev, verdictLineBytes(verdict)));
    links.push(toHex(prev));
  }
  return { genesis, links, head: toHex(prev) };
}

function slotLine(status: unknown, bound: string, absentReason: unknown): string {
  if (status === "bound") return bound;
  if (status === "absent") {
    if (!isReasonToken(absentReason)) throw new Error("absence reason is not a reason token");
    return `absent\t${absentReason}`;
  }
  throw new Error("status is neither bound nor absent");
}

function bindingPreimageV1(receipt: Record<string, unknown>): Uint8Array {
  if (!fieldSafe(receipt.tenant) || receipt.tenant.length === 0) throw new Error("tenant fails field safety");
  if (!isCanonicalU64(receipt.generated_at_ns)) throw new Error("generated_at_ns is not a canonical u64 decimal string");
  const code = recordSlot(receipt.code, "code");
  const residency = recordSlot(receipt.residency, "residency");
  const merge = recordSlot(receipt.merge, "merge");
  const replay = recordSlot(receipt.replay, "replay");
  const model = recordSlot(receipt.model, "model");

  let text =
    `${RECEIPT_SCHEMA_V1}\n` +
    `v\t${receipt.version}\n` +
    `tenant\t${receipt.tenant}\n` +
    `generated_at_ns\t${receipt.generated_at_ns}\n`;

  if (code.status === "bound") {
    if (!isLowerHex(code.digest, HASH_BYTES)) throw new Error("code.digest is not 64-char lowercase hex");
    if (!isLowerHex(code.signer_key_id, SIGNER_ID_BYTES)) throw new Error("code.signer_key_id is not 32-char lowercase hex");
    text += `code\tbound\t${code.digest}\t${code.signer_key_id}\n`;
  } else {
    text += `code\t${slotLine(code.status, "", code.reason)}\n`;
  }

  if (residency.status === "bound") {
    if (!isLowerHex(residency.head, HASH_BYTES)) throw new Error("residency.head is not 64-char lowercase hex");
    if (!isU32(residency.verdict_count)) throw new Error("residency.verdict_count is not a u32");
    text += `residency\tbound\t${residency.head}\t${residency.verdict_count}\n`;
  } else {
    text += `residency\t${slotLine(residency.status, "", residency.reason)}\n`;
  }

  if (merge.status === "bound") {
    if (!isLowerHex(merge.fingerprint, HASH_BYTES)) throw new Error("merge.fingerprint is not 64-char lowercase hex");
    if (!isU32(merge.nodes)) throw new Error("merge.nodes is not a u32");
    if (!isCanonicalU64(merge.round)) throw new Error("merge.round is not a canonical u64 decimal string");
    text += `merge\tbound\t${merge.fingerprint}\t${merge.nodes}\t${merge.round}\n`;
  } else {
    text += `merge\t${slotLine(merge.status, "", merge.reason)}\n`;
  }

  for (const [name, slot, field] of [
    ["replay", replay, "digest"],
    ["model", model, "digest"],
  ] as const) {
    if (slot.status === "bound") {
      if (!isLowerHex(slot[field], HASH_BYTES)) throw new Error(`${name}.${field} is not 64-char lowercase hex`);
      text += `${name}\tbound\t${slot[field]}\n`;
    } else {
      text += `${name}\t${slotLine(slot.status, "", slot.reason)}\n`;
    }
  }
  return encodeUtf8(text);
}

function recordSlot(value: unknown, name: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`${name} is not an object`);
  return value;
}

const V2_ABSENT = ["id", "status", "reason"];
const V2_BOUND: Record<ReceiptSlotId, readonly string[] | null> = {
  boot: null,
  code: ["id", "status", "digest", "signer_key_id"],
  merge: ["id", "status", "fingerprint", "nodes", "round"],
  model: ["id", "status", "digest"],
  "model-delta": ["id", "status", "head"],
  replay: ["id", "status", "digest"],
  residency: ["id", "status", "head", "verdict_count", "verdicts"],
};
const V2_BOUND_OPTIONAL: Partial<Record<ReceiptSlotId, readonly string[]>> = {
  // Per-file rows and their own signature sit beside the bound digest.
  // The outer signature covers the digest and the signer id, not those rows.
  code: ["entries", "signature", "trust"],
  residency: ["skipped", "truncated", "coverage", "provenance_note"],
};

function checkKeys(slot: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): void {
  for (const key of required) {
    if (!(key in slot)) throw new Error(`slot ${String(slot.id)}: missing field ${key}`);
  }
  for (const key of Object.keys(slot)) {
    if (!required.includes(key) && !optional.includes(key)) throw new Error(`slot ${String(slot.id)}: unexpected field ${key}`);
  }
}

function parseV2Slots(raw: unknown): { ok: true; slots: SlotMap } | Failure {
  if (!Array.isArray(raw)) return fail("malformed-receipt", "slots is not an array");
  const slots: SlotMap = new Map();
  for (const item of raw) {
    if (!isRecord(item) || typeof item.id !== "string") return fail("malformed-receipt", "a slot is not an object with a string id");
    if (!(RECEIPT_V2_SLOTS as readonly string[]).includes(item.id)) {
      return fail("slot-unsupported", `unsupported slot id: ${item.id}`);
    }
    const id = item.id as ReceiptSlotId;
    if (slots.has(id)) return fail("slot-duplicate", `duplicate slot id: ${id}`);
    slots.set(id, item);
  }
  for (const id of RECEIPT_V2_SLOTS) {
    if (!slots.has(id)) return fail("slot-missing", `missing slot: ${id}`);
  }
  for (let i = 0; i < RECEIPT_V2_SLOTS.length; i++) {
    const item = raw[i];
    if (!isRecord(item) || item.id !== RECEIPT_V2_SLOTS[i]) {
      return fail("slot-order", `slots are not in ascending order at index ${i}`);
    }
  }
  return { ok: true, slots };
}

function v2Payload(id: ReceiptSlotId, slot: Record<string, unknown>): string {
  if (slot.status === "absent") {
    checkKeys(slot, V2_ABSENT);
    if (!isReasonToken(slot.reason)) throw new Error(`slot ${id}: reason is not a reason token`);
    if (id === "boot" && slot.reason !== "not-enabled") throw new Error("slot boot: only absent/not-enabled is signed");
    if (id === "model-delta" && !(MODEL_DELTA_ABSENCE as readonly string[]).includes(slot.reason)) {
      throw new Error(`slot model-delta: unknown absence statement`);
    }
    return `absent\t${slot.reason}`;
  }
  if (slot.status !== "bound") throw new Error(`slot ${id}: status is neither bound nor absent`);
  const required = V2_BOUND[id];
  if (required === null) throw new Error(`slot ${id}: a bound slot is not signed in this version`);
  checkKeys(slot, required, V2_BOUND_OPTIONAL[id] ?? []);
  const hex32 = (field: string): string => {
    if (!isLowerHex(slot[field], HASH_BYTES)) throw new Error(`slot ${id}: ${field} is not 64-char lowercase hex`);
    return slot[field];
  };
  switch (id) {
    case "code": {
      if (!isLowerHex(slot.signer_key_id, SIGNER_ID_BYTES)) throw new Error("slot code: signer_key_id is not 32-char lowercase hex");
      return `bound\t${hex32("digest")}\t${slot.signer_key_id}`;
    }
    case "merge": {
      if (!isU32(slot.nodes)) throw new Error("slot merge: nodes is not a u32");
      if (!isCanonicalU64(slot.round)) throw new Error("slot merge: round is not a canonical u64 decimal string");
      return `bound\t${hex32("fingerprint")}\t${slot.nodes}\t${slot.round}`;
    }
    case "model":
    case "replay":
      return `bound\t${hex32("digest")}`;
    case "model-delta":
      return `bound\t${hex32("head")}`;
    case "residency": {
      if (!isU32(slot.verdict_count)) throw new Error("slot residency: verdict_count is not a u32");
      return `bound\t${hex32("head")}\t${slot.verdict_count}`;
    }
    default:
      throw new Error(`slot ${id}: no bound grammar`);
  }
}

function bindingPreimageV2(receipt: Record<string, unknown>, slots: SlotMap): Uint8Array {
  if (!tenantSafeV2(receipt.tenant)) throw new Error("tenant fails v2 field safety");
  if (!isCanonicalU64(receipt.generated_at_ns)) throw new Error("generated_at_ns is not a canonical u64 decimal string");
  let text =
    `${RECEIPT_SCHEMA_V2}\n` +
    `v\t2\n` +
    `tenant\t${receipt.tenant}\n` +
    `generated_at_ns\t${receipt.generated_at_ns}\n` +
    `slots\t${RECEIPT_V2_SLOTS.length}\n`;
  for (const id of RECEIPT_V2_SLOTS) text += `${id}\t${v2Payload(id, slots.get(id)!)}\n`;
  const model = slots.get("model")!;
  const delta = slots.get("model-delta")!;
  const deltaNoModel = delta.status === "absent" && delta.reason === "no-model-loaded";
  if ((model.status === "absent") !== deltaNoModel) {
    throw new Error("model and model-delta disagree on whether a model is loaded");
  }
  return encodeUtf8(text);
}

function modelDeltaOutcome(slot: Record<string, unknown>): ModelDeltaOutcome {
  if (slot.status === "bound") return { outcome: "bound-head", head: String(slot.head) };
  if (slot.reason === "no-consolidation") return { outcome: "no-consolidation" };
  if (slot.reason === "no-model-loaded") return { outcome: "no-model-loaded" };
  return { outcome: "lineage-unavailable" };
}

function checkResidency(tenant: string, slot: Record<string, unknown>): Failure | null {
  if (!Array.isArray(slot.verdicts)) return fail("malformed-receipt", "residency.verdicts is not an array");
  if (slot.verdicts.length !== slot.verdict_count) {
    return fail("malformed-receipt", `residency.verdict_count ${String(slot.verdict_count)} != verdicts.length ${slot.verdicts.length}`);
  }
  const verdicts: ReceiptVerdict[] = [];
  for (let i = 0; i < slot.verdicts.length; i++) {
    const verdict = slot.verdicts[i];
    if (!isRecord(verdict)) return fail("malformed-receipt", `residency.verdicts[${i}] is not an object`);
    if (!fieldSafe(verdict.intent_id) || !fieldSafe(verdict.kind) || !fieldSafe(verdict.provider)) {
      return fail("malformed-receipt", `residency.verdicts[${i}] has an unsafe field`);
    }
    if (!fieldSafe(verdict.status) || !fieldSafe(verdict.classification)) {
      return fail("malformed-receipt", `residency.verdicts[${i}] has an unsafe field`);
    }
    if (!isCanonicalU64(verdict.received_at_ns)) return fail("malformed-receipt", `residency.verdicts[${i}].received_at_ns is not a u64`);
    if (!isU32(verdict.confidence) || verdict.confidence > 255) {
      return fail("malformed-receipt", `residency.verdicts[${i}].confidence is not a u8`);
    }
    if (!HEX_32.test(String(verdict.link))) return fail("malformed-receipt", `residency.verdicts[${i}].link is not 32-byte lowercase hex`);
    verdicts.push(verdict as unknown as ReceiptVerdict);
  }
  const chain = recomputeResidencyChain(tenant, verdicts);
  for (let i = 0; i < verdicts.length; i++) {
    if (verdicts[i]!.link !== chain.links[i]) return fail("residency-link-mismatch", `verdict ${i} link mismatch`);
  }
  if (chain.head !== slot.head) return fail("residency-head-mismatch", "recomputed residency head != residency.head");
  return null;
}

function verifyOuter(
  bindingHead: string,
  signature: Record<string, unknown>,
  opts: VerifyReceiptOptions | undefined,
): { ok: true; keyStatus: string } | Failure {
  if (signature.algo !== "ml-dsa-65") return fail("malformed-receipt", "signature.algo must be ml-dsa-65");
  if (signature.context !== "fips204-pure-empty") return fail("malformed-receipt", "signature.context must be fips204-pure-empty");
  if (signature.key_status !== "development" && signature.key_status !== "production") {
    return fail("malformed-receipt", "signature.key_status must be development or production");
  }
  if (!isMlDsaSigField(signature.sig)) return fail("bad-signature-shape", "signature.sig is not a canonical ML-DSA-65 signature");
  const pinned = assessPinnedKey(opts?.expectedPublicKeyHex);
  if (!pinned.ok) return pinned;
  if (pinned.keyId !== signature.key_id) return fail("key-id-mismatch", "sha256(pinned pubkey) != receipt key_id");
  if (signature.key_status !== pinned.keyStatus) {
    return fail("key-status-mismatch", `receipt labels key ${String(signature.key_status)}; pinned trust anchor is ${pinned.keyStatus}`);
  }
  if (pinned.keyStatus === "development" && opts?.allowDevelopmentKey !== true) {
    return fail("development-key", "receipt is signed by the all-zero-seed development key");
  }
  let head: Uint8Array;
  try {
    head = fromHex(bindingHead);
  } catch (err) {
    return fail("bad-signature-shape", `hex decode failed: ${(err as Error).message}`);
  }
  if (head.byteLength !== HASH_BYTES) return fail("bad-signature-shape", `head is ${head.byteLength} bytes, expected 32`);
  const verified = verifyMlDsa(pinned.publicKey, head, signature.sig);
  if (!verified.ok) return verified;
  return { ok: true, keyStatus: pinned.keyStatus };
}

function requireBinding(receipt: Record<string, unknown>): { head: string } | Failure {
  if (!isRecord(receipt.binding) || typeof receipt.binding.head !== "string" || !HEX_32.test(receipt.binding.head)) {
    return fail("malformed-receipt", "binding.head must be 32-byte lowercase hex");
  }
  if (!isRecord(receipt.binding) || receipt.binding.algo !== "sha-256") return fail("malformed-receipt", "binding.algo must be sha-256");
  if (!isRecord(receipt.signature)) return fail("malformed-receipt", "signature is not an object");
  return { head: receipt.binding.head };
}

export function recomputeAuditBindingHead(receiptInput: unknown): string {
  if (!isRecord(receiptInput)) throw new Error("receipt is not an object");
  if (receiptInput.schema === RECEIPT_SCHEMA_V2) {
    const parsed = parseV2Slots(receiptInput.slots);
    if (!parsed.ok) throw new Error(parsed.detail);
    return toHex(sha256(bindingPreimageV2(receiptInput, parsed.slots)));
  }
  return toHex(sha256(bindingPreimageV1(receiptInput)));
}

const V1_ONLY = ["code", "residency", "merge", "replay", "model", "boot", "model-delta"] as const;

export function verifyAuditReceipt(receiptInput: unknown, opts: VerifyReceiptOptions | undefined): ReceiptResult {
  if (!isRecord(receiptInput)) return fail("malformed-receipt", "receipt is not an object");
  const schema = receiptInput.schema;
  const version = receiptInput.version;
  if (schema === RECEIPT_SCHEMA_V1) {
    if (version !== 1) return fail("version-rejected", `schema v1 is not version ${String(version)}`);
    return verifyV1(receiptInput, opts);
  }
  if (schema === RECEIPT_SCHEMA_V2) {
    if (version !== 2) return fail("version-rejected", `schema v2 is not version ${String(version)}`);
    return verifyV2(receiptInput, opts);
  }
  return fail("schema-rejected", `unexpected schema: ${String(schema)}`);
}

function verifyV1(receipt: Record<string, unknown>, opts: VerifyReceiptOptions | undefined): ReceiptResult {
  const binding = requireBinding(receipt);
  if (!("head" in binding)) return binding;
  let preimage: Uint8Array;
  try {
    preimage = bindingPreimageV1(receipt);
  } catch (err) {
    return fail("malformed-receipt", (err as Error).message);
  }
  const head = toHex(sha256(preimage));
  if (head !== binding.head) return fail("binding-mismatch", "recomputed canonical head != binding.head");
  const residency = recordSafe(receipt.residency);
  if (residency && residency.status === "bound") {
    const residencyFail = checkResidency(String(receipt.tenant), residency);
    if (residencyFail) return residencyFail;
  }
  if (!isRecord(receipt.signature)) return fail("malformed-receipt", "signature is not an object");
  const outer = verifyOuter(binding.head, receipt.signature, opts);
  if (!outer.ok) return outer;
  return {
    ok: true,
    version: 1,
    keyStatus: outer.keyStatus,
    bindingHead: head,
    slots: {
      code: statusOf(receipt.code),
      residency: statusOf(receipt.residency),
      merge: statusOf(receipt.merge),
      replay: statusOf(receipt.replay),
      model: statusOf(receipt.model),
    },
    modelDelta: { outcome: "not-in-schema" },
  };
}

function verifyV2(receipt: Record<string, unknown>, opts: VerifyReceiptOptions | undefined): ReceiptResult {
  for (const key of V1_ONLY) {
    if (key in receipt) return fail("malformed-receipt", `v2 receipts carry slots only in slots; found top-level ${key}`);
  }
  const binding = requireBinding(receipt);
  if (!("head" in binding)) return binding;
  const parsed = parseV2Slots(receipt.slots);
  if (!parsed.ok) return parsed;
  let preimage: Uint8Array;
  try {
    preimage = bindingPreimageV2(receipt, parsed.slots);
  } catch (err) {
    return fail("malformed-receipt", (err as Error).message);
  }
  const head = toHex(sha256(preimage));
  if (head !== binding.head) return fail("binding-mismatch", "recomputed canonical head != binding.head");
  const residency = parsed.slots.get("residency")!;
  if (residency.status === "bound") {
    const residencyFail = checkResidency(String(receipt.tenant), residency);
    if (residencyFail) return residencyFail;
  }
  if (!isRecord(receipt.signature)) return fail("malformed-receipt", "signature is not an object");
  const outer = verifyOuter(binding.head, receipt.signature, opts);
  if (!outer.ok) return outer;
  const slots: Record<string, "bound" | "absent"> = {};
  for (const id of RECEIPT_V2_SLOTS) slots[id] = statusOf(parsed.slots.get(id));
  return {
    ok: true,
    version: 2,
    keyStatus: outer.keyStatus,
    bindingHead: head,
    slots,
    modelDelta: modelDeltaOutcome(parsed.slots.get("model-delta")!),
  };
}

function recordSafe(value: unknown): Record<string, unknown> | null {
  return isRecord(value) ? value : null;
}

function statusOf(value: unknown): "bound" | "absent" {
  if (isRecord(value) && value.status === "bound") return "bound";
  return "absent";
}
