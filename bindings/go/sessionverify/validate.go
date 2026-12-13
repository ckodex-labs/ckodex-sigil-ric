package sessionverify

import (
	"errors"
	"fmt"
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
