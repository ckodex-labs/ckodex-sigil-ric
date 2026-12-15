package sessionverify

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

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
		if sigLen, ok := expectedSignatureLen(receipt.Signature.Algorithm); ok &&
			msgErr == nil &&
			trusted.Algorithm == receipt.Signature.Algorithm {
			sigBytes, err := hex.DecodeString(receipt.Signature.Signature)
			if err == nil && len(sigBytes) == sigLen {
				if parsed, err := ParsePublicKey(trusted.PublicKey); err == nil && parsed.KeyID == trusted.KeyID {
					signatureValid = verifyParsedSignature(parsed, trusted.Algorithm, signingMsg, sigBytes)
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
	payloadBytes, err := decodeBase64Strict(envelope.Payload)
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
	} else if len(envelope.Signatures) > maxEnvelopeSignatures {
		reasons = addReason(reasons, ReasonSignatureInvalid)
	} else {
		sigEntry := findDSSESignature(envelope.Signatures, body.KeyID)
		if sigEntry == nil {
			if len(envelope.Signatures) == 0 {
				reasons = addReason(reasons, ReasonSignatureInvalid)
			} else {
				reasons = addReason(reasons, ReasonKeyIDMismatch)
			}
		} else {
			if sigLen, ok := expectedSignatureLen(body.SignatureAlgorithm); ok &&
				trusted.Algorithm == body.SignatureAlgorithm {
				if sigBytes, err := decodeBase64Strict(sigEntry.Sig); err == nil && len(sigBytes) == sigLen {
					if parsed, err := ParsePublicKey(trusted.PublicKey); err == nil && parsed.KeyID == trusted.KeyID {
						signatureValid = verifyParsedSignature(parsed, trusted.Algorithm, pae, sigBytes)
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

func findDSSESignature(sigs []DsseSignature, keyID string) *DsseSignature {
	for i := range sigs {
		if sigs[i].KeyID == keyID {
			return &sigs[i]
		}
	}
	return nil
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
