package sessionverify

import (
	"errors"
	"fmt"
	"strings"
)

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
	if len(envelope.Signatures) > maxEnvelopeSignatures {
		return TrustSnapshot{}, fmt.Errorf("too many snapshot signatures: %d > %d", len(envelope.Signatures), maxEnvelopeSignatures)
	}
	payloadBytes, err := decodeBase64Strict(envelope.Payload)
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
		if rootKey == nil || !isSupportedAlgorithm(rootKey.Algorithm) {
			continue
		}
		sigBytes, err := decodeBase64Strict(entry.Sig)
		sigLen, ok := expectedSignatureLen(rootKey.Algorithm)
		if err != nil || !ok || len(sigBytes) != sigLen {
			continue
		}
		parsed, err := ParsePublicKey(rootKey.PublicKey)
		if err != nil || parsed.KeyID != rootKey.KeyID {
			continue
		}
		if verifyParsedSignature(parsed, rootKey.Algorithm, pae, sigBytes) {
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
