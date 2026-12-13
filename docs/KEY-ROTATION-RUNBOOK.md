# SIGIL Session Key Rotation & Trust Operations Runbook

**Scope:** `sigil-session-server` (`crates/sigil-grpc`), `sigil-session`, and `sigil trust` CLI operations.  
**Normative specs:** [SESSION-VERIFICATION-SPEC.md](./SESSION-VERIFICATION-SPEC.md), [ADR-003-p384-crypto-backend.md](./ADR-003-p384-crypto-backend.md).

---

## 1. Planned Zero-Downtime P-384 Key Rotation & `SIGHUP` Reload

Rotate signing keys with a two-phase overlap so in-flight and historical receipts verify without interruption:

1. **Generate the new P-384 keypair** (see §5 for encrypted custody and `tmpfs` unwrapping):
   ```bash
   openssl ecparam -name secp384r1 -genkey -noout -out new-ec.pem
   openssl pkcs8 -topk8 -nocrypt -in new-ec.pem -out /run/sigil/signing-v2.pem
   openssl pkey -in /run/sigil/signing-v2.pem -pubout -out new-pub.pem
   chmod 0400 /run/sigil/signing-v2.pem
   ```
2. **Stage the new public key into a higher-version `TrustSnapshot`** while keeping the active key `good` with a bounded `valid_until_unix` covering the drain window:
   ```bash
   # Start from a copy of the current unsigned snapshot with bumped `version` (v_new > v_old)
   sigil trust add-key \
     --snapshot trust_snapshot_v2.json \
     --key-file new-pub.pem \
     --valid-from <NOW_UNIX> \
     --valid-until <ROTATION_WINDOW_END_UNIX>
   ```
3. **Sign and pre-verify the bundle** against `trust_root.json` (k-of-n root keys):
   ```bash
   sigil trust sign \
     --snapshot trust_snapshot_v2.json \
     --signing-key root-1.pem \
     --signing-key root-2.pem \
     --out trust_snapshot_v2.signed.json

   sigil trust verify \
     --file trust_snapshot_v2.signed.json \
     --trust-root trust_root.json
   ```
4. **Atomically publish `--trust-snapshot` and reload via `SIGHUP`:**
   Write to a temporary file on the same filesystem as `--trust-snapshot` and `mv` into place, then signal the server:
   ```bash
   cp trust_snapshot_v2.signed.json /etc/sigil/.trust_snapshot.tmp
   mv -f /etc/sigil/.trust_snapshot.tmp /etc/sigil/trust_snapshot.signed.json
   kill -HUP <sigil-session-server-pid>
   ```
   `sigil-session-server` handles Unix `SIGHUP` (and optional `--trust-reload-interval-secs`) by re-reading `--trust-snapshot`, `--trust-root`, and `<state-dir>/trust_snapshot_hwm.json` and calling `SessionEvidence::reload_trust_snapshot`. Active RPCs, mTLS listeners, and `IdempotencyCache` stay live. If verification or HWM checks fail, the server emits a `trust_reload` error event and keeps the prior snapshot active.
5. **Roll signers to the new `--signing-key`:**
   Once all verifiers hold `v_new`, restart or replace issuer instances with `--signing-key /run/sigil/signing-v2.pem` and publish a subsequent snapshot retiring the old key (`valid_until_unix` set to the end of its active window, `revocation: "good"`).

---

## 2. Emergency Key Revocation & Automatic `tonic-health` `NOT_SERVING`

When a signing key is suspected compromised:

1. **Mark the key `revoked` and increment `version`:**
   ```bash
   sigil trust revoke \
     --snapshot trust_snapshot_incident.json \
     --key-id <COMPROMISED_KEY_ID> \
     --revoked-at <NOW_UNIX>
   ```
   Ensure `version` is strictly greater than the highest HWM across all verifiers, sign with k-of-n root keys (`sigil trust sign`), and atomically replace `--trust-snapshot` on every host.
2. **Trigger immediate reload across all nodes:**
   ```bash
   kill -HUP <sigil-session-server-pid>
   ```
3. **Automatic `tonic-health` `NOT_SERVING` transition:**
   `SessionEvidence::reload_trust_snapshot` notifies the background `monitor_health` task via `watch::Sender<u64>`, which re-evaluates `SessionEvidence::is_healthy_at`. When the server's active signing key has `revocation != Good` (or is expired/absent, or the snapshot is stale/expired), `monitor_health` immediately sets both `""` and `sigil.session.v1.SessionEvidenceService` on `tonic.health.v1.Health` to `NOT_SERVING` and emits a `health_status_changed` JSONL event (when `--log-json` is enabled). Load balancers probing gRPC health stop routing issuance traffic to the compromised signer immediately, while `VerifySessionReceipt` rejects receipts under that key with `key_revoked`.
4. **Verify operator telemetry:**
   Check `--metrics-snapshot-path` / `sigil_grpc_trust_reload_total{outcome="ok"}` and `trust_reload` JSONL events (`status_code="OK"`, `snapshot_version=<v>`).

---

## 3. `retired` vs `revoked` Historical Verification

| Key State in `TrustSnapshot` | Meaning | Verification at `now_unix` | Historical Evaluation (`issued_at_unix <= valid_until_unix`) |
|---|---|---|---|
| **Retired** (`revocation: "good"`, `valid_until_unix` in the past) | Planned rotation; key was never compromised | `Reject` with `key_expired` when `now_unix > valid_until_unix` | `Accept` only when evaluated at a trusted timestamp inside `[valid_from_unix, valid_until_unix]` |
| **Revoked** (`revocation: "revoked"`, `revoked_at_unix` set) | Compromised or untrusted key | `Reject` with `key_revoked` | `Reject` with `key_revoked` — revoked keys must not be accepted retroactively |

> **Important Limitation (RFC 3161 TSA Not Yet Implemented):**  
> `SignedSessionReceipt.body.issued_at_unix` is asserted by the issuer, not countersigned by an independent time authority. **RFC 3161 Timestamp Authority (TSA) verification (and SCITT transparency inclusion proof verification) is NOT yet implemented** in `sigil-session` / `sigil-grpc`. For post-expiry audits of retired keys, operators cannot rely on `issued_at_unix` alone as cryptographic proof that a receipt was signed before `valid_until_unix` unless an external RFC 3161 TSA token or transparency log proof is verified out-of-band.

---

## 4. HWM Rollback Guard (`<state-dir>/trust_snapshot_hwm.json`) Backup/Restore Hazard

`FileHighWaterMarkStore` persists `{"version": <u64>}` atomically at `<state-dir>/trust_snapshot_hwm.json` and rejects any `SignedTrustSnapshot` where `candidate.version < current` (`TrustError::RollbackDetected` / `error_kind="rollback_detected"`).

- **Stale backup restore hazard:** Restoring an older VM snapshot or `--state-dir` backup resets `trust_snapshot_hwm.json` to an earlier `version`. Until a newer snapshot is loaded, an attacker could replay an older, pre-revocation `SignedTrustSnapshot` whose `expires_unix` has not yet passed.
- **Cross-host HWM skew hazard:** Copying `trust_snapshot_hwm.json` from a node at a higher version onto a node still holding an older `--trust-snapshot` causes startup and reload failures (`RollbackDetected`).
- **Operational rules:**
  1. Never restore stale `--state-dir` backups with older `trust_snapshot_hwm.json` files into an active cluster; after disaster recovery, immediately issue and publish a fresh `SignedTrustSnapshot` with `version` strictly greater than any previously distributed version.
  2. Back up `trust_snapshot_hwm.json` together with (never ahead of) the active `SignedTrustSnapshot`.
  3. Alert on `error_kind="rollback_detected"` in `trust_reload` JSONL logs and `sigil_grpc_trust_reload_total{outcome="error"}`.

---

## 5. Encrypted PKCS#8 PEM Custody

Today, `EcdsaP384Signer::from_pkcs8_pem` in `sigil-core` (used by `sigil-session-server --signing-key`) requires an **unencrypted** PKCS#8 P-384 PEM file. To protect private key material at rest while meeting this constraint:

1. **Store keys encrypted at rest:** Encrypt PKCS#8 private keys on durable storage (e.g., `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA384 -in raw.pem -out signing-key.enc.pem`, `chmod 0400`).
2. **Unwrap only onto RAM-backed `tmpfs`:** Decrypt at service start into a dedicated `tmpfs` mount (for example `/run/sigil/signing-key.pem` via `systemd` `RuntimeDirectory=` / `LoadCredential=`) with strict ownership and `chmod 0400`:
   ```bash
   install -d -m 0700 -o sigil -g sigil /run/sigil
   openssl pkcs8 -in /etc/sigil/signing-key.enc.pem \
     -passin file:/run/sigil/key-passphrase \
     -nocrypt -out /run/sigil/signing-key.pem
   chown sigil:sigil /run/sigil/signing-key.pem
   chmod 0400 /run/sigil/signing-key.pem
   ```
3. **Passphrase custody — never environment variables:** Store any decryption passphrase file on `tmpfs` with `chmod 0400` and pass it by file path (`file:/run/sigil/key-passphrase`). **NEVER** pass passphrases or private keys via environment variables (`env` is readable via `/proc/<pid>/environ`, process inspection, and crash dumps) or CLI arguments.
4. **Clean up on stop:** Unlink the unwrapped `tmpfs` key file in `ExecStopPost` so private key bytes do not linger after service termination.
