# SIGIL Session Receipt v2 Verification Specification

**Version:** 2.0
**Status:** Normative (`crates/sigil-session`)
**Companion documents:** [CONTRACTS.md](./CONTRACTS.md), [RIC-SPEC.md](./RIC-SPEC.md)
**Golden vectors:** `tests/fixtures/session/v2_vectors.json`

---

## 1. Scope and Security Model

This specification defines the language-neutral format, canonicalization, signing, and offline verification algorithm for **SIGIL Session Receipts (v2)**, their **DSSE / in-toto Statement v1** projection, and their **SignedTrustSnapshot** trust bundle.

Key invariants:

1. **Offline, fail-closed verification:** Verifiers accept only a separately provisioned `TrustSnapshot` verified against a `TrustRootPolicy` and monotonic `HighWaterMarkStore`. A verifier MUST NOT trust a public key carried inside a receipt or envelope.
2. **Domain separation:** Session receipts sign in domain `"sigil-session-receipt-v2"`, distinct from representation admission receipts (`"sigil-receipt-v2"`). A signature from one domain MUST NOT verify in the other.
3. **Non-short-circuiting diagnostics:** Verifiers evaluate all hard checks (body schema, algorithm/key-id binding, signature, artifact digest, expected attempt bindings) and all trust-state checks (snapshot freshness, key revocation, key validity window) and emit every applicable rejection code.

---

## 2. Cryptographic Primitives & Key Identifiers

### 2.1 Signature Algorithm and Wire Format

- **Algorithm identifier:** `"ecdsa-p384-sha384"`
- **Curve & hash:** NIST P-384 (`secp384r1`) with SHA-384.
- **Nonces:** Deterministic ECDSA per RFC 6979.
- **Signature representation:** Raw 96-byte `r || s` (48-byte big-endian `r`, followed by 48-byte big-endian `s`).
  - In `SignedSessionReceipt.signature.signature`: 192 lowercase hexadecimal characters.
  - In `DsseEnvelope.signatures[].sig` and `SignedTrustSnapshot.signatures[].sig`: standard padded Base64 (RFC 4648 §4).

### 2.2 Digest Algorithm

- **Algorithm identifier:** `"sha384"`
- Every content digest (`artifact_digest`, `effective_input_digest`, `parent.digest`, `representation_receipt_digest`, `evidence_claims[].result_digest`, and `receipt_digest`) is 96 lowercase hexadecimal characters representing a SHA-384 digest.

### 2.3 Key Identifiers

Both key identifiers are derived deterministically from the verification public key:

- **`key_id` (16 lowercase hex chars):** First 8 bytes (64 bits) of `SHA-256(SEC1_uncompressed_point)`, where `SEC1_uncompressed_point` is the 97-byte encoding `0x04 || X (48 bytes) || Y (48 bytes)`.
- **`spki_key_id` (64 lowercase hex chars):** Full 32-byte `SHA-256(SPKI_DER)`, where `SPKI_DER` is the DER-encoded RFC 5480 `SubjectPublicKeyInfo` (`id-ecPublicKey` `1.2.840.10045.2.1`, parameter `secp384r1` `1.3.132.0.34`, 23-byte header `3076301006072a8648ce3d020106052b81040022036200` followed by the 97-byte uncompressed SEC1 point).

---

## 3. Restricted RFC 8785 JCS Profile

SIGIL v2 canonicalization implements RFC 8785 (JSON Canonicalization Scheme) restricted to the JSON data model used by session receipts and trust snapshots:

1. **Allowed JSON types:** `null`, `boolean`, `string`, `array`, `object`, and integer `number` values whose magnitude satisfies `|n| <= 2^53 - 1` (`9_007_199_254_740_991`, I-JSON RFC 7493 §2.2).
2. **Forbidden numbers:** Non-integer numbers (fractions or exponents yielding non-integers) and integers with `|n| > 2^53 - 1` MUST be rejected rather than formatted via IEEE 754 floating-point rules.
3. **Object member ordering:** Object keys MUST be sorted lexicographically by their **UTF-16 code units** (RFC 8785 §3.2.3), not UTF-8 bytes (e.g., surrogate pair `0xD83D ...` for U+1F600 sorts before `0xE000` for U+E000).
4. **Whitespace & string escaping:** No whitespace outside strings. Strings use `JSON.stringify` / ECMAScript escaping: `\b`, `\f`, `\n`, `\r`, `\t`, `\"`, `\\`, `\u00XX` (lowercase hex) for other `U+0000..=U+001F` control characters, and raw UTF-8 bytes for all other code points.

---

## 4. Direct Session Receipt Format (`SignedSessionReceipt`)

### 4.1 Schema & Validation Rules

`SignedSessionReceipt` is a JSON object with `deny_unknown_fields`:

- `body`: `SessionReceiptBody`
- `signature`: `{ "algorithm": string, "key_id": string, "signature": string }`

`SessionReceiptBody` fields (`deny_unknown_fields`):

| Field | Constraints |
|---|---|
| `receipt_version` | Must equal `2`. |
| `signing_domain` | Must equal `"sigil-session-receipt-v2"`. |
| `digest_algorithm` | Must equal `"sha384"`. |
| `signature_algorithm` | 1..=256 printable ASCII bytes without spaces (`0x21..=0x7E`); must match `signature.algorithm` and trusted key `algorithm`. |
| `key_id` | 1..=128 bytes in `[A-Za-z0-9._:-]`; must match `signature.key_id` and trusted key `key_id`. |
| `spki_key_id` | 64 lowercase hex chars; must match trusted key `spki_key_id`. |
| `caller_identity` | Optional; when present, 1..=256 printable ASCII bytes without spaces (`0x21..=0x7E`). Under mTLS, stamped strictly from verified peer certificate identity. |
| `artifact_digest` | 96 lowercase hex chars (`SHA-384(artifact_bytes)`). |
| `issued_at_unix` | Unsigned integer Unix epoch seconds (`<= 2^53 - 1`). |
| `attempt` | `AttemptOutcome` (`deny_unknown_fields`). |

`AttemptOutcome` constraints:

- `tenant_id`, `session_id`, `turn_id`, `attempt_id`: 1..=128 bytes in `[A-Za-z0-9._:-]`.
- `effective_input_digest`: 96 lowercase hex chars (SHA-384).
- `model_id`, `runtime_id`: 1..=256 bytes, `0x21..=0x7E`.
- `artifact_role`: `"original"` or `"derivative"`.
  - `"derivative"` MUST have `parent = { kind: "artifact", digest }`.
  - `"original"` MUST NOT have `parent.kind == "artifact"` (`parent.kind == "receipt"` or `null` is allowed).
- `terminal_status`: `"completed"`, `"interrupted"`, `"completion_unknown"`, `"failed"`, or `"cancelled"`.
- `parent`: optional `{ kind: "receipt" | "artifact", digest: <96-hex> }`.
- `representation_receipt_digest`: optional 96-hex SHA-384.
- `evidence_claims`: non-empty array (1..=32 items). Each claim has `kind`, `verifier_id` (1..=256 `0x21..=0x7E`), optional `result_digest` (96-hex), and `tier` (`"affirming" | "warning" | "contraindicated" | "none"`). Claims without an implemented verifier (`provider_signature_verified`, `local_runtime_attested`, `watermark_signal_only`) are refused at issuance.

### 4.2 Direct Signing Message

The exact byte sequence signed and hashed for `receipt_digest` is:

```text
signing_message(body) = "sigil-session-receipt-v2" || 0x0A || JCS(body)
```

where `0x0A` is a single ASCII LF byte and `JCS(body)` is the §3 canonical encoding of `body`. `receipt_digest` is `lowercase_hex(SHA-384(signing_message(body)))`.

---

## 5. DSSE / in-toto Statement v1 Projection

A v2 session receipt can be projected into a standard DSSE envelope (`sigil_core::attestation::DsseEnvelope`) wrapping an in-toto Statement v1:

- **DSSE `payloadType`:** `"application/vnd.in-toto+json"`
- **Statement `_type`:** `"https://in-toto.io/Statement/v1"`
- **Statement `predicateType`:** `"https://sigil.dev/session/receipt/v2"`
- **Statement `subject`:** Single entry:
  ```json
  [
    {
      "name": "session-artifact",
      "digest": { "sha384": "<body.artifact_digest>" }
    }
  ]
  ```
- **Statement `predicate`:** Exact `SessionReceiptBody` object.
- **DSSE `payload`:** `Base64(JCS(statement))` (standard padded Base64).
- **DSSE PAE (Pre-Authentication Encoding):**
  ```text
  PAE(payloadType, payloadBytes) =
      "DSSEv1 " || decimal(len(payloadType)) || " " || payloadType || " " || decimal(len(payloadBytes)) || " " || payloadBytes
  ```
  where `len(...)` is the exact UTF-8/byte length formatted in ASCII decimal.
- **Multi-signature append:** Additional signers may sign `PAE(payloadType, Base64Decode(payload))` and append `{ "keyid": signer.key_id(), "sig": Base64(r||s) }` to `signatures`.

---

## 6. Signed Trust Snapshots & High-Water Mark (k-of-n DSSE + HWM)

### 6.1 `SignedTrustSnapshot` Envelope

- **DSSE `payloadType`:** `"application/vnd.sigil.trust-snapshot+json"`
- **Payload:** Base64-encoded JCS-canonicalized `TrustSnapshot` JSON (`snapshot_id`, `version`, `issued_at_unix`, `expires_unix`, `max_age_secs`, `keys[]`).
- **Signature verification against `TrustRootPolicy { threshold, root_keys }`:**
  1. Validate `policy.threshold >= 1 && policy.threshold <= policy.root_keys.len()`, and validate all `root_keys` have unique `key_id` matching their public key.
  2. Require `envelope.payload_type == "application/vnd.sigil.trust-snapshot+json"`.
  3. Base64-decode `payload` and compute `PAE(payloadType, payload_bytes)`.
  4. Verify signatures over `PAE` against `root_keys`, deduplicating verified signers by `key_id` so one compromised root key cannot satisfy `k > 1` by repeating its signature.
  5. Require `verified_distinct_root_keys >= policy.threshold`.
  6. Parse and validate inner `TrustSnapshot`: every `TrustedKey` must have non-empty `algorithm`, `valid_until_unix >= valid_from_unix` (when set), unique `key_id` and `spki_key_id`, and derived `key_id` and `spki_key_id` matching `public_key`.

### 6.2 Rollback Protection (`HighWaterMarkStore`)

1. Signature and schema verification MUST succeed BEFORE consulting or advancing the high-water mark (unverified envelopes must never poison HWM).
2. Enforce `candidate.version >= current_hwm` (when `current_hwm` exists). If `candidate.version < current_hwm`, reject with `RollbackDetected`.
3. For hot-reload (`reload_trust_snapshot`), reject expired snapshots (`now_unix > candidate.expires_unix`) BEFORE advancing HWM.
4. Atomically persist `candidate.version` when `candidate.version > current_hwm` (or initial state).

---

## 7. Language-Neutral Offline Verification Algorithm

Given `(input, artifact_bytes, expected_binding, trust_snapshot, now_unix)`:

1. **Decode & structural validation:**
   - *Direct mode:* Parse `SignedSessionReceipt` (reject unknown fields). Validate `body` per §4.1. Compute `signing_message(body)`.
   - *DSSE mode:* Require `payloadType == "application/vnd.in-toto+json"`. Base64-decode `payload` into `payload_bytes`. Parse `InTotoSessionStatement` (reject unknown fields), check `_type == "https://in-toto.io/Statement/v1"`, `predicateType == "https://sigil.dev/session/receipt/v2"`, `subject` has one element `{ name: "session-artifact", digest: { sha384: body.artifact_digest } }`, and validate `body` per §4.1. Compute `PAE(payloadType, payload_bytes)`.
2. **Key lookup & binding checks:**
   - Look up `trusted = trust_snapshot.keys.find(|k| k.key_id == body.key_id)`.
   - Verify `body.signature_algorithm == signature.algorithm` (direct) and, if `trusted` is found, `body.signature_algorithm == trusted.algorithm`; else record `algorithm_mismatch`.
   - Verify `body.key_id == signature.key_id` (direct) or presence of DSSE signature with `keyid == body.key_id` (DSSE), and if `trusted` is found, `body.spki_key_id == trusted.spki_key_id`; else record `key_id_mismatch`.
3. **Cryptographic verification:**
   - If `trusted` is absent: record `unknown_key`.
   - Otherwise: decode signature (96-byte `r || s`) and verify ECDSA P-384 / SHA-384 against `trusted.public_key` over `signing_message(body)` (direct) or `PAE` (DSSE), confirming the verifying key's derived `key_id` equals `trusted.key_id`. On failure, record `signature_invalid`.
4. **Artifact binding:**
   - Compute `sha384_hex(artifact_bytes)`. If unequal to `body.artifact_digest`, record `artifact_mismatch`.
5. **Expected attempt binding:**
   - For each non-null expected field (`tenant_id`, `session_id`, `turn_id`, `attempt_id`), compare against `body.attempt.<field>`; record `binding_mismatch` for each mismatch.
6. **Snapshot freshness:**
   - If `now_unix > trust_snapshot.expires_unix`: `Expired` → record `trust_expired`.
   - Else if `now_unix < trust_snapshot.issued_at_unix`: `NotYetValid` → record `trust_not_current`.
   - Else if `now_unix - trust_snapshot.issued_at_unix > trust_snapshot.max_age_secs`: `Stale` → record `trust_not_current`.
   - Else: `Current`.
7. **Key status & validity window (when `trusted` is present):**
   - `revocation == "revoked"` → record `key_revoked`.
   - `revocation == "unknown"` → record `trust_not_current` (if not already recorded).
   - `now_unix < trusted.valid_from_unix` → record `key_not_yet_valid`.
   - `trusted.valid_until_unix` is present and `now_unix > trusted.valid_until_unix` → record `key_expired`.
8. **Disposition:**
   - `Accept` if and only if `reasons` is empty (every check passed, `freshness == Current`, `revocation == Good`, and key is within validity window); otherwise `Reject`.

---

## 8. Explicit SCITT Mapping

In IETF SCITT (Supply Chain Integrity, Transparency, and Trust) terminology:

| SCITT Concept | SIGIL Artifact / Mechanism | Semantics |
|---|---|---|
| **Signed Statement** | **SIGIL Session Receipt (v2 / DSSE Envelope)** | An issuer-signed statement (`application/vnd.in-toto+json` DSSE or `sigil-session-receipt-v2`) binding the subject artifact SHA-384 digest, attempt lineage, evidence claims, and issuer `spki_key_id` / `caller_identity`. Created at issuance time by SIGIL without requiring a transparency log. |
| **SCITT Receipt** | **Transparency Inclusion Proof** (e.g., Rekor / SCITT Transparency Service Merkle proof) | A countersigned cryptographic proof issued by a Transparency Service proving that the Signed Statement was registered in an append-only verifiable log at a given tree size and root hash. |

SIGIL does **not** conflate the two: a SIGIL Session Receipt is a **SCITT Signed Statement** (verifiable offline via `TrustSnapshot`), whereas a **SCITT Receipt** (transparency inclusion proof) is an optional, orthogonal registration proof layered on top when log-backed non-equivocation is required.
