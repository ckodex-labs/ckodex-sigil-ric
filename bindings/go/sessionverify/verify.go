package sessionverify

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	maxIDLen          = 128
	maxIdentityLen    = 256
	maxEvidenceClaims = 32
	sha384HexLen      = 96
	sha256HexLen      = 64
)

// ValidateOutcome checks AttemptOutcome structural rules per §4.1.
func ValidateOutcome(outcome *AttemptOutcome) error {
	if outcome == nil {
		return errors.New("attempt outcome is nil")
	}
	if err := checkID("tenant_id", outcome.TenantID); err != nil {
		return err
	}
	if err := checkID("session_id", outcome.SessionID); err != nil {
		return err
	}
	if err := checkID("turn_id", outcome.TurnID); err != nil {
		return err
	}
	if err := checkID("attempt_id", outcome.AttemptID); err != nil {
		return err
	}
	if err := checkSHA384Hex("effective_input_digest", outcome.EffectiveInputDigest); err != nil {
		return err
	}
	if err := checkIdentity("model_id", outcome.ModelID); err != nil {
		return err
	}
	if err := checkIdentity("runtime_id", outcome.RuntimeID); err != nil {
		return err
	}
	if outcome.ArtifactRole != "original" && outcome.ArtifactRole != "derivative" {
		return fmt.Errorf("artifact_role: invalid role %q", outcome.ArtifactRole)
	}
	if !isValidTerminalStatus(outcome.TerminalStatus) {
		return fmt.Errorf("terminal_status: invalid status %q", outcome.TerminalStatus)
	}
	if outcome.Parent != nil {
		if outcome.Parent.Kind != "receipt" && outcome.Parent.Kind != "artifact" {
			return fmt.Errorf("parent.kind: invalid kind %q", outcome.Parent.Kind)
		}
		if err := checkSHA384Hex("parent.digest", outcome.Parent.Digest); err != nil {
			return err
		}
	}
	if outcome.RepresentationReceiptDigest != nil {
		if err := checkSHA384Hex("representation_receipt_digest", *outcome.RepresentationReceiptDigest); err != nil {
			return err
		}
	}
	if err := checkLineage(outcome); err != nil {
		return err
	}
	return checkEvidenceClaims(outcome.EvidenceClaims)
}

// ValidateBody checks SessionReceiptBody structural rules per §4.1.
func ValidateBody(body *SessionReceiptBody) error {
	if body == nil {
		return errors.New("receipt body is nil")
	}
	if body.ReceiptVersion != SessionReceiptVersion {
		return fmt.Errorf("receipt_version: unsupported version %d", body.ReceiptVersion)
	}
	if body.SigningDomain != SessionSigningDomain {
		return fmt.Errorf("signing_domain: unexpected domain %q", body.SigningDomain)
	}
	if body.DigestAlgorithm != DigestAlgorithmSHA384 {
		return fmt.Errorf("digest_algorithm: must be %q", DigestAlgorithmSHA384)
	}
	if err := checkIdentity("signature_algorithm", body.SignatureAlgorithm); err != nil {
		return err
	}
	if err := checkID("key_id", body.KeyID); err != nil {
		return err
	}
	if err := checkSHA256Hex("spki_key_id", body.SPKIKeyID); err != nil {
		return err
	}
	if body.CallerIdentity != nil {
		if err := checkIdentity("caller_identity", *body.CallerIdentity); err != nil {
			return err
		}
	}
	if err := checkSHA384Hex("artifact_digest", body.ArtifactDigest); err != nil {
		return err
	}
	if body.IssuedAtUnix > uint64(MaxSafeInteger) {
		return errors.New("issued_at_unix: exceeds 2^53 - 1")
	}
	return ValidateOutcome(&body.Attempt)
}

// VerifyDirect verifies a direct SignedSessionReceipt JSON payload against
// artifact, expected bindings, and snapshot at nowUnix using non-short-circuiting §7 checks.
func VerifyDirect(
	receiptJSON []byte,
	artifact []byte,
	expected ExpectedBinding,
	snapshot TrustSnapshot,
	nowUnix int64,
) (VerificationReport, error) {
	var receipt SignedSessionReceipt
	if err := DecodeStrict(receiptJSON, &receipt); err != nil {
		return VerificationReport{}, err
	}

	var reasons []string
	if err := ValidateBody(&receipt.Body); err != nil {
		reasons = addReason(reasons, ReasonInvalidBody)
	}

	signingMsg, msgErr := directSigningMessage(&receipt.Body)
	var receiptDigest *string
	if msgErr == nil {
		d := SHA384Hex(signingMsg)
		receiptDigest = &d
	} else {
		reasons = addReason(reasons, ReasonInvalidBody)
	}

	trusted := findTrustedKey(&snapshot, receipt.Body.KeyID)

	algMatches := receipt.Body.SignatureAlgorithm == receipt.Signature.Algorithm &&
		(trusted == nil || receipt.Body.SignatureAlgorithm == trusted.Algorithm)
	if !algMatches {
		reasons = addReason(reasons, ReasonAlgorithmMismatch)
	}

	keyIDMatches := receipt.Body.KeyID == receipt.Signature.KeyID &&
		(trusted == nil || (receipt.Body.KeyID == trusted.KeyID && receipt.Body.SPKIKeyID == trusted.SPKIKeyID))
	if !keyIDMatches {
		reasons = addReason(reasons, ReasonKeyIDMismatch)
	}

	signatureValid := false
	if trusted == nil {
		reasons = addReason(reasons, ReasonUnknownKey)
	} else {
		if msgErr == nil &&
			receipt.Signature.Algorithm == AlgorithmECDSAP384SHA384 &&
			trusted.Algorithm == AlgorithmECDSAP384SHA384 {
			sigBytes, err := hex.DecodeString(receipt.Signature.Signature)
			if err == nil && len(sigBytes) == rawP384SignatureLen {
				if parsed, err := ParsePublicKey(trusted.PublicKey); err == nil && parsed.KeyID == trusted.KeyID {
					signatureValid = VerifyP384Signature(parsed.Key, signingMsg, sigBytes)
				}
			}
		}
		if !signatureValid {
			reasons = addReason(reasons, ReasonSignatureInvalid)
		}
	}

	return finalizeReport(
		receiptDigest,
		&receipt.Body,
		artifact,
		expected,
		&snapshot,
		trusted,
		signatureValid,
		nowUnix,
		reasons,
	), nil
}

// VerifyDSSE verifies a DSSE-wrapped in-toto Statement v1 session receipt
// against artifact, expected bindings, and snapshot at nowUnix using non-short-circuiting §7 checks.
func VerifyDSSE(
	envelopeJSON []byte,
	artifact []byte,
	expected ExpectedBinding,
	snapshot TrustSnapshot,
	nowUnix int64,
) (VerificationReport, error) {
	var envelope DsseEnvelope
	if err := DecodeStrict(envelopeJSON, &envelope); err != nil {
		return VerificationReport{}, err
	}
	if envelope.PayloadType != InTotoPayloadType {
		return VerificationReport{}, fmt.Errorf("unexpected DSSE payloadType %q", envelope.PayloadType)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return VerificationReport{}, fmt.Errorf("invalid base64 payload: %w", err)
	}
	var stmt InTotoSessionStatement
	if err := DecodeStrict(payloadBytes, &stmt); err != nil {
		return VerificationReport{}, err
	}

	var reasons []string
	if !statementEnvelopeValid(&stmt) {
		reasons = addReason(reasons, ReasonInvalidBody)
	}

	body := &stmt.Predicate
	if err := ValidateBody(body); err != nil {
		reasons = addReason(reasons, ReasonInvalidBody)
	}

	signingMsg, msgErr := directSigningMessage(body)
	var receiptDigest *string
	if msgErr == nil {
		d := SHA384Hex(signingMsg)
		receiptDigest = &d
	} else {
		reasons = addReason(reasons, ReasonInvalidBody)
	}

	trusted := findTrustedKey(&snapshot, body.KeyID)
	if trusted != nil {
		if body.SignatureAlgorithm != trusted.Algorithm {
			reasons = addReason(reasons, ReasonAlgorithmMismatch)
		}
		if body.SPKIKeyID != trusted.SPKIKeyID {
			reasons = addReason(reasons, ReasonKeyIDMismatch)
		}
	}

	pae := DSSEPAE(envelope.PayloadType, payloadBytes)
	signatureValid := false
	if trusted == nil {
		reasons = addReason(reasons, ReasonUnknownKey)
	} else {
		sigEntry := findDSSESignature(envelope.Signatures, body.KeyID)
		if sigEntry == nil {
			if len(envelope.Signatures) == 0 {
				reasons = addReason(reasons, ReasonSignatureInvalid)
			} else {
				reasons = addReason(reasons, ReasonKeyIDMismatch)
			}
		} else {
			if body.SignatureAlgorithm == AlgorithmECDSAP384SHA384 &&
				trusted.Algorithm == AlgorithmECDSAP384SHA384 {
				if sigBytes, err := base64.StdEncoding.DecodeString(sigEntry.Sig); err == nil && len(sigBytes) == rawP384SignatureLen {
					if parsed, err := ParsePublicKey(trusted.PublicKey); err == nil && parsed.KeyID == trusted.KeyID {
						signatureValid = VerifyP384Signature(parsed.Key, pae, sigBytes)
					}
				}
			}
			if !signatureValid {
				reasons = addReason(reasons, ReasonSignatureInvalid)
			}
		}
	}

	return finalizeReport(
		receiptDigest,
		body,
		artifact,
		expected,
		&snapshot,
		trusted,
		signatureValid,
		nowUnix,
		reasons,
	), nil
}

// VerifySignedTrustSnapshot verifies a k-of-n DSSE SignedTrustSnapshot against
// policy (deduplicating root signers by key_id) and validates the inner TrustSnapshot.
func VerifySignedTrustSnapshot(envelopeJSON []byte, policy TrustRootPolicy) (TrustSnapshot, error) {
	if err := validateTrustRootPolicy(&policy); err != nil {
		return TrustSnapshot{}, err
	}
	var envelope SignedTrustSnapshot
	if err := DecodeStrict(envelopeJSON, &envelope); err != nil {
		return TrustSnapshot{}, fmt.Errorf("decode signed trust snapshot: %w", err)
	}
	if envelope.PayloadType != TrustSnapshotPayloadType {
		return TrustSnapshot{}, fmt.Errorf("unexpected DSSE payloadType %q", envelope.PayloadType)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return TrustSnapshot{}, fmt.Errorf("decode snapshot base64 payload: %w", err)
	}

	pae := DSSEPAE(envelope.PayloadType, payloadBytes)
	verifiedSigners := make(map[string]struct{})
	for _, entry := range envelope.Signatures {
		if _, already := verifiedSigners[entry.KeyID]; already {
			continue
		}
		rootKey := findRootKey(&policy, entry.KeyID)
		if rootKey == nil || rootKey.Algorithm != AlgorithmECDSAP384SHA384 {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(entry.Sig)
		if err != nil || len(sigBytes) != rawP384SignatureLen {
			continue
		}
		parsed, err := ParsePublicKey(rootKey.PublicKey)
		if err != nil || parsed.KeyID != rootKey.KeyID {
			continue
		}
		if VerifyP384Signature(parsed.Key, pae, sigBytes) {
			verifiedSigners[entry.KeyID] = struct{}{}
		}
	}

	if len(verifiedSigners) < policy.Threshold {
		return TrustSnapshot{}, fmt.Errorf(
			"snapshot signature threshold not met: required %d, verified %d",
			policy.Threshold,
			len(verifiedSigners),
		)
	}

	var snapshot TrustSnapshot
	if err := DecodeStrict(payloadBytes, &snapshot); err != nil {
		return TrustSnapshot{}, fmt.Errorf("decode inner trust snapshot: %w", err)
	}
	if err := validateTrustSnapshot(&snapshot); err != nil {
		return TrustSnapshot{}, err
	}
	return snapshot, nil
}

func finalizeReport(
	receiptDigest *string,
	body *SessionReceiptBody,
	artifact []byte,
	expected ExpectedBinding,
	snapshot *TrustSnapshot,
	trusted *TrustedKey,
	signatureValid bool,
	nowUnix int64,
	reasons []string,
) VerificationReport {
	artifactMatches := SHA384Hex(artifact) == body.ArtifactDigest
	if !artifactMatches {
		reasons = addReason(reasons, ReasonArtifactMismatch)
	}

	bindingMismatches := computeBindingMismatches(&body.Attempt, &expected)
	if len(bindingMismatches) > 0 {
		reasons = addReason(reasons, ReasonBindingMismatch)
	}

	freshness := snapshotFreshness(snapshot, nowUnix)
	switch freshness {
	case FreshnessExpired:
		reasons = addReason(reasons, ReasonTrustExpired)
	case FreshnessStale, FreshnessNotYetValid:
		reasons = addReason(reasons, ReasonTrustNotCurrent)
	}

	var revocation *string
	if trusted != nil {
		rev := trusted.Revocation
		revocation = &rev
		switch trusted.Revocation {
		case RevocationGood:
		case RevocationRevoked:
			reasons = addReason(reasons, ReasonKeyRevoked)
		default:
			reasons = addReason(reasons, ReasonTrustNotCurrent)
		}
		switch keyValidityAt(trusted, nowUnix) {
		case "not_yet_valid":
			reasons = addReason(reasons, ReasonKeyNotYetValid)
		case "expired":
			reasons = addReason(reasons, ReasonKeyExpired)
		}
	}

	disposition := DispositionReject
	if len(reasons) == 0 {
		disposition = DispositionAccept
	}

	return VerificationReport{
		ReceiptDigest:        receiptDigest,
		KeyID:                body.KeyID,
		SPKIKeyID:            body.SPKIKeyID,
		TrustSnapshotID:      snapshot.SnapshotID,
		TrustSnapshotVersion: snapshot.Version,
		SignatureValid:       signatureValid,
		ArtifactMatches:      artifactMatches,
		BindingMismatches:    bindingMismatches,
		Revocation:           revocation,
		Freshness:            freshness,
		Disposition:          disposition,
		Reasons:              reasons,
	}
}

func directSigningMessage(body *SessionReceiptBody) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalizeJSON(raw)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 0, len(SessionSigningDomain)+1+len(canonical))
	msg = append(msg, SessionSigningDomain...)
	msg = append(msg, '\n')
	msg = append(msg, canonical...)
	return msg, nil
}

func statementEnvelopeValid(stmt *InTotoSessionStatement) bool {
	if stmt.Type != InTotoStatementType {
		return false
	}
	if stmt.PredicateType != SessionPredicateTypeV2 {
		return false
	}
	if len(stmt.Subject) != 1 {
		return false
	}
	return stmt.Subject[0].Name == SessionArtifactSubjectName &&
		stmt.Subject[0].Digest.SHA384 == stmt.Predicate.ArtifactDigest
}

func validateTrustRootPolicy(policy *TrustRootPolicy) error {
	if policy.Threshold < 1 || policy.Threshold > len(policy.RootKeys) {
		return fmt.Errorf("invalid trust root policy threshold %d for %d root keys", policy.Threshold, len(policy.RootKeys))
	}
	seen := make(map[string]struct{}, len(policy.RootKeys))
	for _, rk := range policy.RootKeys {
		if strings.TrimSpace(rk.Algorithm) == "" {
			return fmt.Errorf("root key %q has empty algorithm", rk.KeyID)
		}
		parsed, err := ParsePublicKey(rk.PublicKey)
		if err != nil {
			return fmt.Errorf("root key %q invalid public key: %w", rk.KeyID, err)
		}
		if parsed.KeyID != rk.KeyID {
			return fmt.Errorf("root key %q does not match derived key_id %q", rk.KeyID, parsed.KeyID)
		}
		if _, dup := seen[rk.KeyID]; dup {
			return fmt.Errorf("duplicate root key_id %q", rk.KeyID)
		}
		seen[rk.KeyID] = struct{}{}
	}
	return nil
}

func validateTrustSnapshot(snapshot *TrustSnapshot) error {
	if snapshot.Keys == nil {
		return errors.New("trust snapshot keys must be an array")
	}
	seenIDs := make(map[string]struct{}, len(snapshot.Keys))
	seenSPKI := make(map[string]struct{}, len(snapshot.Keys))
	for _, k := range snapshot.Keys {
		if strings.TrimSpace(k.Algorithm) == "" {
			return fmt.Errorf("trusted key %q has empty algorithm", k.KeyID)
		}
		if k.ValidUntilUnix != nil && *k.ValidUntilUnix < k.ValidFromUnix {
			return fmt.Errorf("trusted key %q has valid_until_unix < valid_from_unix", k.KeyID)
		}
		if k.Revocation != RevocationGood && k.Revocation != RevocationRevoked && k.Revocation != RevocationUnknown {
			return fmt.Errorf("trusted key %q has invalid revocation %q", k.KeyID, k.Revocation)
		}
		parsed, err := ParsePublicKey(k.PublicKey)
		if err != nil {
			return fmt.Errorf("trusted key %q invalid public key: %w", k.KeyID, err)
		}
		if parsed.KeyID != k.KeyID {
			return fmt.Errorf("trusted key %q does not match derived key_id %q", k.KeyID, parsed.KeyID)
		}
		if parsed.SPKIKeyID != k.SPKIKeyID {
			return fmt.Errorf("trusted key %q does not match derived spki_key_id %q", k.KeyID, parsed.SPKIKeyID)
		}
		if _, dup := seenIDs[k.KeyID]; dup {
			return fmt.Errorf("duplicate trusted key_id %q", k.KeyID)
		}
		seenIDs[k.KeyID] = struct{}{}
		if _, dup := seenSPKI[k.SPKIKeyID]; dup {
			return fmt.Errorf("duplicate trusted spki_key_id %q", k.SPKIKeyID)
		}
		seenSPKI[k.SPKIKeyID] = struct{}{}
	}
	return nil
}

func findTrustedKey(snapshot *TrustSnapshot, keyID string) *TrustedKey {
	for i := range snapshot.Keys {
		if snapshot.Keys[i].KeyID == keyID {
			return &snapshot.Keys[i]
		}
	}
	return nil
}

func findDSSESignature(sigs []DsseSignature, keyID string) *DsseSignature {
	for i := range sigs {
		if sigs[i].KeyID == keyID {
			return &sigs[i]
		}
	}
	return nil
}

func findRootKey(policy *TrustRootPolicy, keyID string) *RootKey {
	for i := range policy.RootKeys {
		if policy.RootKeys[i].KeyID == keyID {
			return &policy.RootKeys[i]
		}
	}
	return nil
}

func snapshotFreshness(snapshot *TrustSnapshot, nowUnix int64) string {
	if nowUnix < 0 {
		return FreshnessNotYetValid
	}
	now := uint64(nowUnix)
	if now > snapshot.ExpiresUnix {
		return FreshnessExpired
	}
	if now < snapshot.IssuedAtUnix {
		return FreshnessNotYetValid
	}
	if now-snapshot.IssuedAtUnix > snapshot.MaxAgeSecs {
		return FreshnessStale
	}
	return FreshnessCurrent
}

func keyValidityAt(key *TrustedKey, nowUnix int64) string {
	if nowUnix < 0 {
		return "not_yet_valid"
	}
	now := uint64(nowUnix)
	if now < key.ValidFromUnix {
		return "not_yet_valid"
	}
	if key.ValidUntilUnix != nil && now > *key.ValidUntilUnix {
		return "expired"
	}
	return "valid"
}

func computeBindingMismatches(attempt *AttemptOutcome, expected *ExpectedBinding) []string {
	var mismatches []string
	if expected.TenantID != nil && *expected.TenantID != attempt.TenantID {
		mismatches = append(mismatches, "tenant_id")
	}
	if expected.SessionID != nil && *expected.SessionID != attempt.SessionID {
		mismatches = append(mismatches, "session_id")
	}
	if expected.TurnID != nil && *expected.TurnID != attempt.TurnID {
		mismatches = append(mismatches, "turn_id")
	}
	if expected.AttemptID != nil && *expected.AttemptID != attempt.AttemptID {
		mismatches = append(mismatches, "attempt_id")
	}
	return mismatches
}

func addReason(reasons []string, code string) []string {
	if slices.Contains(reasons, code) {
		return reasons
	}
	return append(reasons, code)
}

func checkID(field, val string) error {
	if len(val) == 0 || len(val) > maxIDLen {
		return fmt.Errorf("%s: length must be 1..=128 bytes", field)
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		isAlphaNum := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '_' && b != '.' && b != ':' {
			return fmt.Errorf("%s: invalid character at index %d", field, i)
		}
	}
	return nil
}

func checkIdentity(field, val string) error {
	if len(val) == 0 || len(val) > maxIdentityLen {
		return fmt.Errorf("%s: length must be 1..=256 bytes", field)
	}
	for i := 0; i < len(val); i++ {
		if val[i] < 0x21 || val[i] > 0x7E {
			return fmt.Errorf("%s: printable ASCII without spaces only", field)
		}
	}
	return nil
}

func checkLowerHex(field, val string, expectedLen int) error {
	if len(val) != expectedLen {
		return fmt.Errorf("%s: must be %d lowercase hex characters", field, expectedLen)
	}
	for i := 0; i < len(val); i++ {
		b := val[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return fmt.Errorf("%s: must be lowercase hex", field)
		}
	}
	return nil
}

func checkSHA384Hex(field, val string) error {
	return checkLowerHex(field, val, sha384HexLen)
}

func checkSHA256Hex(field, val string) error {
	return checkLowerHex(field, val, sha256HexLen)
}

func checkLineage(outcome *AttemptOutcome) error {
	switch outcome.ArtifactRole {
	case "derivative":
		if outcome.Parent == nil || outcome.Parent.Kind != "artifact" {
			return errors.New("lineage: derivative must have parent.kind == artifact")
		}
	case "original":
		if outcome.Parent != nil && outcome.Parent.Kind == "artifact" {
			return errors.New("lineage: original artifact cannot have parent.kind == artifact")
		}
	}
	return nil
}

func checkEvidenceClaims(claims []EvidenceClaim) error {
	if len(claims) == 0 {
		return errors.New("evidence_claims: must be non-empty")
	}
	if len(claims) > maxEvidenceClaims {
		return errors.New("evidence_claims: at most 32 claims allowed")
	}
	for _, claim := range claims {
		if !isValidEvidenceKind(claim.Kind) {
			return fmt.Errorf("evidence_claims.kind: invalid kind %q", claim.Kind)
		}
		if err := checkIdentity("evidence_claims.verifier_id", claim.VerifierID); err != nil {
			return err
		}
		if claim.ResultDigest != nil {
			if err := checkSHA384Hex("evidence_claims.result_digest", *claim.ResultDigest); err != nil {
				return err
			}
		}
		if !isValidTrustTier(claim.Tier) {
			return fmt.Errorf("evidence_claims.tier: invalid tier %q", claim.Tier)
		}
	}
	return nil
}

func isValidTerminalStatus(status string) bool {
	switch status {
	case "completed", "interrupted", "completion_unknown", "failed", "cancelled":
		return true
	default:
		return false
	}
}

func isValidEvidenceKind(kind string) bool {
	switch kind {
	case "provider_signature_verified", "gateway_observed", "local_runtime_attested", "watermark_signal_only":
		return true
	default:
		return false
	}
}

func isValidTrustTier(tier string) bool {
	switch tier {
	case "affirming", "warning", "contraindicated", "none":
		return true
	default:
		return false
	}
}
