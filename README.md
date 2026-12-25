# @presencis/halo-verify

Apache-2.0 offline verifier for hybrid cryptographic signatures, chained evidence packs, and signed audit receipts.

Pure TypeScript. Node.js 22 or later, and browser `import`. No native module is shipped and zero network calls are made. Cryptography uses Ed25519, FIPS 204 ML-DSA-65, and SHA-256 from the audited Noble libraries.

```bash
npm install
npm run build
npm test
```

`dist/` is build output and is gitignored.

## Library

`verifyHybridSignature` checks an Ed25519 signature (32-byte public key, 64-byte signature) and an ML-DSA-65 signature (1952-byte public key, 3309-byte signature) over the same bytes. Pass the document or a digest you already computed. `alg: "dev-mock-v1"` is rejected unless `allowDevMockMlDsa` is `true`, and then only Ed25519 is checked.

`verifyEvidencePack` checks a chained SHA-256 + ML-DSA-65 evidence pack:

- Canonical header, then `link_i = SHA-256(link_{i-1} || canonical finding line)`. Genesis is `SHA-256(canonical header)`.
- `SHA-256(expectedPublicKey)` must equal `signature.key_id`. The public key is an argument, not a field the pack can choose.
- ML-DSA-65 over the 32-byte chain head, pure context.
- The all-zero 32-byte seed key is rejected unless `allowDevelopmentKey` is `true`.
- An optional `presencis-evidence-envelope-v1` signature is checked when present. It is absent on a legacy pack.

`verifyAuditReceipt` checks v1 and v2 signed audit receipts:

- Canonical preimage lines, hashed with SHA-256, must equal `binding.head`.
- v2 slots must appear in ascending order: `boot`, `code`, `merge`, `model`, `model-delta`, `replay`, `residency`.
- A bound residency slot recomputes its SHA-256 sub-chain.
- The same pinned-key and development-key rules as the evidence pack.
- ML-DSA-65 over the 32-byte binding head.

A bound code slot contributes its digest and signer id to that preimage. This package does not recompute the digest from per-file rows.

The development key id is `085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911` (SHA-256 of the ML-DSA-65 public key from 32 zero bytes).

## CLI

```text
halo-verify verify-evidence --file pack.json --pubkey <hex>
halo-verify verify-receipt --file receipt.json --pubkey <hex>
halo-verify verify-hybrid --file hybrid.json
```

`--allow-development-key` opts in to the all-zero-seed key for evidence packs and receipts.

`verify-hybrid` reads JSON: `signature`, `identityKey`, `messageHex`, and optional `allowDevMockMlDsa`.

Exit `0` when the verdict is verified. Exit `1` when the document is invalid, tampered, or not JSON. Exit `2` on a usage error, including a missing file. The verdict is one JSON object on stdout.

## Related Links

- [Offline Browser & WASM Verifier (`@presencis/verify`)](https://presencis.dev/verify/) · [Hugging Face Posture & Receipt Inspector Space](https://huggingface.co/spaces/presencis/posture-receipt-inspector)
- [All 7 SchemaStore `#7009` BOM & Receipt Schemas (`@presencis/bom-schemas`)](https://presencis.dev/schemas/) · [Hugging Face Schema Dataset](https://huggingface.co/datasets/presencis/open-verification-schemas)
- [Verification APIs (26 Families) & Headless MCP (`@presencis/mcp`)](https://presencis.dev/apis/) · [`@presencis/mcp` on npm](https://www.npmjs.com/package/@presencis/mcp)
- [Open Specifications (Living VSBOM 1.0, LIP-MANIFEST 1.0, LIP-COMPUTE 1.0, Metered Receipt 1.0)](https://presencis.dev/specs/)
- [Presencis Research, Development & Engineering](https://presencis.dev/) · [Good Actor Charter](https://presencis.dev/charter/) · [Creative OS](https://presencis.com/)
