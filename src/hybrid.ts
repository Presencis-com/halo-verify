import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { fromHex, isRecord } from "./hex.js";
import { MLDSA_PUBLIC_BYTES, MLDSA_SIGNATURE_BYTES } from "./trust.js";

const ED_PUBLIC_BYTES = 32;
const ED_SIGNATURE_BYTES = 64;

export type HybridFailReason = "alg-rejected" | "bad-signature-shape" | "bad-signature" | "key-malformed" | "malformed-input";

export type HybridResult = { ok: true } | { ok: false; reason: HybridFailReason; detail: string };

export interface HybridSignature {
  alg: "hybrid-ed25519-mldsa65" | "dev-mock-v1";
  ed25519SignatureHex: string;
  mldsaSignatureHex: string;
}

export interface IdentityKey {
  ed25519PubkeyHex: string;
  mldsaPubkeyHex: string;
}

export interface VerifyHybridInput {
  signature: HybridSignature;
  identityKey: IdentityKey;
  message: Uint8Array;
  allowDevMockMlDsa?: boolean;
}

function fail(reason: HybridFailReason, detail: string): HybridResult {
  return { ok: false, reason, detail };
}

/**
 * Verify an Ed25519 signature and an ML-DSA-65 signature over the same bytes.
 * `message` is those bytes: a document or a digest the caller already computed.
 * `dev-mock-v1` is rejected unless `allowDevMockMlDsa` is exactly true, and then
 * only the Ed25519 signature is checked.
 */
export function verifyHybridSignature(input: VerifyHybridInput | unknown): HybridResult {
  if (!isRecord(input)) return fail("malformed-input", "input is not an object");
  const signature = input.signature;
  const identityKey = input.identityKey;
  const message = input.message;
  const allowDevMockMlDsa = input.allowDevMockMlDsa === true;
  if (!isRecord(signature) || !isRecord(identityKey)) {
    return fail("malformed-input", "signature and identityKey are required");
  }
  if (!(message instanceof Uint8Array)) return fail("malformed-input", "message must be bytes");

  const alg = signature.alg;
  if (alg !== "hybrid-ed25519-mldsa65" && alg !== "dev-mock-v1") {
    return fail("alg-rejected", `unrecognised signature alg: ${String(alg)}`);
  }
  if (alg === "dev-mock-v1" && !allowDevMockMlDsa) {
    return fail("alg-rejected", "dev-mock-v1 signatures are rejected unless allowDevMockMlDsa is set");
  }

  let edPublic: Uint8Array;
  let edSignature: Uint8Array;
  let mlPublic: Uint8Array | null = null;
  let mlSignature: Uint8Array | null = null;
  try {
    if (typeof identityKey.ed25519PubkeyHex !== "string" || typeof signature.ed25519SignatureHex !== "string") {
      throw new Error("ed25519 fields must be lowercase hex strings");
    }
    edPublic = fromHex(identityKey.ed25519PubkeyHex);
    edSignature = fromHex(signature.ed25519SignatureHex);
    if (alg === "hybrid-ed25519-mldsa65") {
      if (typeof identityKey.mldsaPubkeyHex !== "string" || typeof signature.mldsaSignatureHex !== "string") {
        throw new Error("mldsa fields must be lowercase hex strings");
      }
      mlPublic = fromHex(identityKey.mldsaPubkeyHex);
      mlSignature = fromHex(signature.mldsaSignatureHex);
    }
  } catch (err) {
    return fail("bad-signature-shape", `hex decode failed: ${(err as Error).message}`);
  }

  if (edPublic.byteLength !== ED_PUBLIC_BYTES) {
    return fail("key-malformed", `ed25519 pubkey is ${edPublic.byteLength} bytes, expected 32`);
  }
  if (edSignature.byteLength !== ED_SIGNATURE_BYTES) {
    return fail("bad-signature-shape", `ed25519 signature is ${edSignature.byteLength} bytes, expected 64`);
  }
  if (alg === "hybrid-ed25519-mldsa65") {
    if (mlPublic!.byteLength !== MLDSA_PUBLIC_BYTES) {
      return fail("key-malformed", `mldsa pubkey is ${mlPublic!.byteLength} bytes, expected ${MLDSA_PUBLIC_BYTES}`);
    }
    if (mlSignature!.byteLength !== MLDSA_SIGNATURE_BYTES) {
      return fail(
        "bad-signature-shape",
        `mldsa signature is ${mlSignature!.byteLength} bytes, expected ${MLDSA_SIGNATURE_BYTES}`,
      );
    }
  }

  let edOk = false;
  try {
    edOk = ed25519.verify(edSignature, message, edPublic);
  } catch (err) {
    return fail("bad-signature", `ed25519 verify threw: ${(err as Error).message}`);
  }
  if (!edOk) return fail("bad-signature", "ed25519 verify failed");
  if (alg === "dev-mock-v1") return { ok: true };

  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(mlSignature!, message, mlPublic!);
  } catch (err) {
    return fail("bad-signature", `ml-dsa-65 verify threw: ${(err as Error).message}`);
  }
  if (!mlOk) return fail("bad-signature", "ml-dsa-65 verify failed");
  return { ok: true };
}
