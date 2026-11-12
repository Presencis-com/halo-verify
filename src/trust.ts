import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { fromHex, toHex } from "./hex.js";

export const MLDSA_PUBLIC_BYTES = 1952;
export const MLDSA_SIGNATURE_BYTES = 3309;
export const HASH_BYTES = 32;

/**
 * SHA-256 of the ML-DSA-65 public key produced from a 32-byte all-zero seed.
 * That key is deterministic and public. It is not a production trust anchor.
 */
const DEVELOPMENT_KEY_ID = "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911";

let cachedDevelopmentKeyId: string | null = null;

export function developmentKeyId(): string {
  if (cachedDevelopmentKeyId === null) {
    const { publicKey } = ml_dsa65.keygen(new Uint8Array(32));
    cachedDevelopmentKeyId = toHex(sha256(publicKey));
    if (cachedDevelopmentKeyId !== DEVELOPMENT_KEY_ID) {
      throw new Error("ML-DSA-65 all-zero seed did not produce the published development key id");
    }
  }
  return cachedDevelopmentKeyId;
}

export type TrustFailureReason = "no-pinned-key" | "key-malformed" | "bad-signature-shape" | "bad-signature";

export type TrustFailure = { ok: false; reason: TrustFailureReason; detail: string };

export type PinnedKey =
  | { ok: true; publicKey: Uint8Array; keyId: string; keyStatus: "development" | "production" }
  | TrustFailure;

export function assessPinnedKey(expectedPublicKeyHex: unknown): PinnedKey {
  if (typeof expectedPublicKeyHex !== "string" || expectedPublicKeyHex.length === 0) {
    return { ok: false, reason: "no-pinned-key", detail: "expectedPublicKeyHex is required" };
  }
  let publicKey: Uint8Array;
  try {
    publicKey = fromHex(expectedPublicKeyHex);
  } catch (err) {
    return { ok: false, reason: "key-malformed", detail: `pubkey hex decode failed: ${(err as Error).message}` };
  }
  if (publicKey.byteLength !== MLDSA_PUBLIC_BYTES) {
    return {
      ok: false,
      reason: "key-malformed",
      detail: `pubkey is ${publicKey.byteLength} bytes, expected ${MLDSA_PUBLIC_BYTES}`,
    };
  }
  const keyId = toHex(sha256(publicKey));
  const keyStatus = keyId === developmentKeyId() ? "development" : "production";
  return { ok: true, publicKey, keyId, keyStatus };
}

export function verifyMlDsa(publicKey: Uint8Array, message: Uint8Array, sigField: string): { ok: true } | TrustFailure {
  const sigHex = sigField.startsWith("mldsa:") ? sigField.slice("mldsa:".length) : sigField;
  let signature: Uint8Array;
  try {
    signature = fromHex(sigHex);
  } catch (err) {
    return { ok: false, reason: "bad-signature-shape", detail: `hex decode failed: ${(err as Error).message}` };
  }
  if (signature.byteLength !== MLDSA_SIGNATURE_BYTES) {
    return {
      ok: false,
      reason: "bad-signature-shape",
      detail: `signature is ${signature.byteLength} bytes, expected ${MLDSA_SIGNATURE_BYTES}`,
    };
  }
  let valid = false;
  try {
    valid = ml_dsa65.verify(signature, message, publicKey);
  } catch (err) {
    return { ok: false, reason: "bad-signature", detail: `ml-dsa-65 verify threw: ${(err as Error).message}` };
  }
  if (!valid) return { ok: false, reason: "bad-signature", detail: "ml-dsa-65 verify failed" };
  return { ok: true };
}

const SIG_FIELD = /^(?:mldsa:)?[0-9a-f]{6618}$/;

export function isMlDsaSigField(value: unknown): value is string {
  return typeof value === "string" && SIG_FIELD.test(value);
}
