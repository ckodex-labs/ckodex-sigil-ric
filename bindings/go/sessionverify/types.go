package sessionverify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const (
	SessionReceiptVersion      uint32 = 2
	SessionSigningDomain              = "sigil-session-receipt-v2"
	DigestAlgorithmSHA384             = "sha384"
	InTotoPayloadType                 = "application/vnd.in-toto+json"
	InTotoStatementType               = "https://in-toto.io/Statement/v1"
	SessionPredicateTypeV2            = "https://sigil.dev/session/receipt/v2"
	TrustSnapshotPayloadType          = "application/vnd.sigil.trust-snapshot+json"
	SessionArtifactSubjectName        = "session-artifact"

	DispositionAccept = "accept"
	DispositionReject = "reject"

	FreshnessCurrent     = "current"
	FreshnessExpired     = "expired"
	FreshnessNotYetValid = "not_yet_valid"
	FreshnessStale       = "stale"

	RevocationGood    = "good"
	RevocationRevoked = "revoked"
	RevocationUnknown = "unknown"

	ReasonInvalidBody       = "invalid_body"
	ReasonAlgorithmMismatch = "algorithm_mismatch"
	ReasonKeyIDMismatch     = "key_id_mismatch"
	ReasonUnknownKey        = "unknown_key"
	ReasonSignatureInvalid  = "signature_invalid"
	ReasonArtifactMismatch  = "artifact_mismatch"
	ReasonBindingMismatch   = "binding_mismatch"
	ReasonTrustExpired      = "trust_expired"
	ReasonTrustNotCurrent   = "trust_not_current"
	ReasonKeyRevoked        = "key_revoked"
	ReasonKeyNotYetValid    = "key_not_yet_valid"
	ReasonKeyExpired        = "key_expired"
)

// SignedSessionReceipt is the direct v2 session receipt container.
type SignedSessionReceipt struct {
	Body      SessionReceiptBody `json:"body"`
	Signature ReceiptSignature   `json:"signature"`
}

// ReceiptSignature carries the detached direct receipt signature.
type ReceiptSignature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// SessionReceiptBody is the canonical signed v2 session receipt payload.
type SessionReceiptBody struct {
	ReceiptVersion     uint32         `json:"receipt_version"`
	SigningDomain      string         `json:"signing_domain"`
	DigestAlgorithm    string         `json:"digest_algorithm"`
	SignatureAlgorithm string         `json:"signature_algorithm"`
	KeyID              string         `json:"key_id"`
	SPKIKeyID          string         `json:"spki_key_id"`
	CallerIdentity     *string        `json:"caller_identity"`
	ArtifactDigest     string         `json:"artifact_digest"`
	IssuedAtUnix       uint64         `json:"issued_at_unix"`
	Attempt            AttemptOutcome `json:"attempt"`
}

// AttemptOutcome describes a single model attempt and its evidence claims.
type AttemptOutcome struct {
	TenantID                    string          `json:"tenant_id"`
	SessionID                   string          `json:"session_id"`
	TurnID                      string          `json:"turn_id"`
	AttemptID                   string          `json:"attempt_id"`
	ArtifactRole                string          `json:"artifact_role"`
	EffectiveInputDigest        string          `json:"effective_input_digest"`
	ModelID                     string          `json:"model_id"`
	RuntimeID                   string          `json:"runtime_id"`
	TerminalStatus              string          `json:"terminal_status"`
	Parent                      *ParentRef      `json:"parent"`
	RepresentationReceiptDigest *string         `json:"representation_receipt_digest"`
	EvidenceClaims              []EvidenceClaim `json:"evidence_claims"`
}

// ParentRef links a receipt to an ancestor receipt or original artifact.
type ParentRef struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

// EvidenceClaim records a typed verification claim for an attempt.
type EvidenceClaim struct {
	Kind         string  `json:"kind"`
	VerifierID   string  `json:"verifier_id"`
	ResultDigest *string `json:"result_digest"`
	Tier         string  `json:"tier"`
}

// DsseEnvelope is a standard DSSE envelope for in-toto statements.
type DsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DsseSignature `json:"signatures"`
}

// DsseSignature is an entry in DsseEnvelope.Signatures.
type DsseSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// InTotoDigest carries the subject digest algorithm mapping.
type InTotoDigest struct {
	SHA384 string `json:"sha384"`
}

// InTotoSubject binds the statement to the retained session artifact.
type InTotoSubject struct {
	Name   string       `json:"name"`
	Digest InTotoDigest `json:"digest"`
}

// InTotoSessionStatement is the in-toto Statement v1 projection of a v2 receipt.
type InTotoSessionStatement struct {
	Type          string             `json:"_type"`
	Subject       []InTotoSubject    `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     SessionReceiptBody `json:"predicate"`
}

// TrustedKey describes a verification key inside a TrustSnapshot.
type TrustedKey struct {
	KeyID          string  `json:"key_id"`
	SPKIKeyID      string  `json:"spki_key_id"`
	Algorithm      string  `json:"algorithm"`
	PublicKey      string  `json:"public_key"`
	Revocation     string  `json:"revocation"`
	ValidFromUnix  uint64  `json:"valid_from_unix"`
	ValidUntilUnix *uint64 `json:"valid_until_unix"`
	RevokedAtUnix  *uint64 `json:"revoked_at_unix"`
}

// TrustSnapshot is a point-in-time set of trusted signing keys.
type TrustSnapshot struct {
	SnapshotID   string       `json:"snapshot_id"`
	Version      uint64       `json:"version"`
	IssuedAtUnix uint64       `json:"issued_at_unix"`
	ExpiresUnix  uint64       `json:"expires_unix"`
	MaxAgeSecs   uint64       `json:"max_age_secs"`
	Keys         []TrustedKey `json:"keys"`
}

// SnapshotSignature is a root signature entry inside SignedTrustSnapshot.
type SnapshotSignature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

// SignedTrustSnapshot is the k-of-n DSSE-signed trust snapshot bundle.
type SignedTrustSnapshot struct {
	PayloadType string              `json:"payloadType"`
	Payload     string              `json:"payload"`
	Signatures  []SnapshotSignature `json:"signatures"`
}

// RootKey identifies an authorized trust-root key in TrustRootPolicy.
type RootKey struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

// TrustRootPolicy specifies the k-of-n threshold and authorized root keys.
type TrustRootPolicy struct {
	Threshold int       `json:"threshold"`
	RootKeys  []RootKey `json:"root_keys"`
}

// ExpectedBinding specifies expected attempt identifiers (nil skips a field).
type ExpectedBinding struct {
	TenantID  *string `json:"tenant_id"`
	SessionID *string `json:"session_id"`
	TurnID    *string `json:"turn_id"`
	AttemptID *string `json:"attempt_id"`
}

// VerificationReport captures non-short-circuiting verification outcomes.
type VerificationReport struct {
	ReceiptDigest        *string  `json:"receipt_digest"`
	KeyID                string   `json:"key_id"`
	SPKIKeyID            string   `json:"spki_key_id"`
	TrustSnapshotID      string   `json:"trust_snapshot_id"`
	TrustSnapshotVersion uint64   `json:"trust_snapshot_version"`
	SignatureValid       bool     `json:"signature_valid"`
	ArtifactMatches      bool     `json:"artifact_matches"`
	BindingMismatches    []string `json:"binding_mismatches"`
	Revocation           *string  `json:"revocation"`
	Freshness            string   `json:"freshness"`
	Disposition          string   `json:"disposition"`
	Reasons              []string `json:"reasons"`
}

// DecodeStrict decodes a single JSON value with DisallowUnknownFields() enabled
// and rejects trailing tokens after the root value.
func DecodeStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8 in JSON input")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}
