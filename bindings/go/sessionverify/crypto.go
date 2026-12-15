package sessionverify

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

const (
	// AlgorithmECDSAP384SHA384 is the signature algorithm identifier for SIGIL v2 receipts.
	AlgorithmECDSAP384SHA384 = "ecdsa-p384-sha384"
	// AlgorithmMLDSA65 is the FIPS 204 ML-DSA-65 signature algorithm identifier.
	AlgorithmMLDSA65 = "ml-dsa-65"
	// AlgorithmMLDSA87 is the FIPS 204 ML-DSA-87 signature algorithm identifier.
	AlgorithmMLDSA87 = "ml-dsa-87"

	uncompressedP384SEC1Len    = 97
	uncompressedP384SEC1HexLen = uncompressedP384SEC1Len * 2
	rawP384SignatureLen        = 96
	mlDsa65PublicKeyLen        = 1952
	mlDsa65SignatureLen        = 3309
	mlDsa87PublicKeyLen        = 2592
	mlDsa87SignatureLen        = 4627
	maxEnvelopeSignatures      = 64
)

var (
	// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (id-ecPublicKey,
	// secp384r1) preceding a 97-byte uncompressed SEC1 point.
	p384SPKIHeader = []byte{
		0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
		0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
	}
	// RFC 9881 SubjectPublicKeyInfo DER headers for ML-DSA-65 and ML-DSA-87.
	mlDsa65SPKIHeader = []byte{
		0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
		0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
	}
	mlDsa87SPKIHeader = []byte{
		0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
		0x01, 0x65, 0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
	}
)

// MLDSAVerifierFunc verifies raw ML-DSA signatures over raw public key bytes.
type MLDSAVerifierFunc func(algorithm string, rawPublicKey, message, signature []byte) bool

var (
	mldsaMu        sync.RWMutex
	mldsaVerifiers = map[string]MLDSAVerifierFunc{}
)

// RegisterMLDSAVerifier registers an ML-DSA signature verifier for algorithm
// (`ml-dsa-65` or `ml-dsa-87`). Passing nil removes the verifier so calls fail closed.
func RegisterMLDSAVerifier(algorithm string, fn MLDSAVerifierFunc) {
	mldsaMu.Lock()
	defer mldsaMu.Unlock()
	if fn == nil {
		delete(mldsaVerifiers, algorithm)
		return
	}
	mldsaVerifiers[algorithm] = fn
}

// VerifyMLDSASignature verifies an ML-DSA signature using a registered verifier,
// failing closed (false) if no verifier is registered for algorithm.
func VerifyMLDSASignature(algorithm string, rawPublicKey, message, signature []byte) bool {
	if _, ok := expectedSignatureLen(algorithm); !ok || algorithm == AlgorithmECDSAP384SHA384 {
		return false
	}
	mldsaMu.RLock()
	fn := mldsaVerifiers[algorithm]
	mldsaMu.RUnlock()
	if fn == nil {
		return false
	}
	return fn(algorithm, rawPublicKey, message, signature)
}

func expectedSignatureLen(algorithm string) (int, bool) {
	switch algorithm {
	case AlgorithmECDSAP384SHA384:
		return rawP384SignatureLen, true
	case AlgorithmMLDSA65:
		return mlDsa65SignatureLen, true
	case AlgorithmMLDSA87:
		return mlDsa87SignatureLen, true
	default:
		return 0, false
	}
}

func isSupportedAlgorithm(algorithm string) bool {
	_, ok := expectedSignatureLen(algorithm)
	return ok
}

// ParsedPublicKey holds a validated P-384 or ML-DSA public key and its
// deterministic SIGIL identifiers.
type ParsedPublicKey struct {
	Algorithm string
	Key       *ecdsa.PublicKey
	SEC1      []byte
	RawKey    []byte
	SPKIDER   []byte
	KeyID     string
	SPKIKeyID string
}

func parseMLDSAFallback(trimmed string) (*ParsedPublicKey, bool, error) {
	if strings.Contains(trimmed, "-----BEGIN PUBLIC KEY-----") {
		block, rest := pem.Decode([]byte(trimmed))
		if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, false, nil
		}
		if len(block.Bytes) == len(mlDsa65SPKIHeader)+mlDsa65PublicKeyLen && bytes.HasPrefix(block.Bytes, mlDsa65SPKIHeader) {
			return buildParsedMLDSA(AlgorithmMLDSA65, block.Bytes[len(mlDsa65SPKIHeader):], block.Bytes), true, nil
		}
		if len(block.Bytes) == len(mlDsa87SPKIHeader)+mlDsa87PublicKeyLen && bytes.HasPrefix(block.Bytes, mlDsa87SPKIHeader) {
			return buildParsedMLDSA(AlgorithmMLDSA87, block.Bytes[len(mlDsa87SPKIHeader):], block.Bytes), true, nil
		}
		return nil, false, nil
	}
	if len(trimmed) == mlDsa65PublicKeyLen*2 {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != mlDsa65PublicKeyLen {
			return nil, true, errors.New("invalid ML-DSA-65 hex public key")
		}
		der := append(append([]byte(nil), mlDsa65SPKIHeader...), raw...)
		return buildParsedMLDSA(AlgorithmMLDSA65, raw, der), true, nil
	}
	if len(trimmed) == mlDsa87PublicKeyLen*2 {
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != mlDsa87PublicKeyLen {
			return nil, true, errors.New("invalid ML-DSA-87 hex public key")
		}
		der := append(append([]byte(nil), mlDsa87SPKIHeader...), raw...)
		return buildParsedMLDSA(AlgorithmMLDSA87, raw, der), true, nil
	}
	return nil, false, nil
}

func buildParsedMLDSA(algorithm string, rawKey, spkiDER []byte) *ParsedPublicKey {
	keyDigest := sha512.Sum384(rawKey)
	spkiDigest := sha256.Sum256(spkiDER)
	return &ParsedPublicKey{
		Algorithm: algorithm,
		RawKey:    bytes.Clone(rawKey),
		SPKIDER:   bytes.Clone(spkiDER),
		KeyID:     hex.EncodeToString(keyDigest[:16]),
		SPKIKeyID: hex.EncodeToString(spkiDigest[:]),
	}
}

func verifyParsedSignature(parsed *ParsedPublicKey, algorithm string, message, sigBytes []byte) bool {
	if parsed == nil || parsed.Algorithm != algorithm {
		return false
	}
	wantLen, ok := expectedSignatureLen(algorithm)
	if !ok || len(sigBytes) != wantLen {
		return false
	}
	switch algorithm {
	case AlgorithmECDSAP384SHA384:
		return VerifyP384Signature(parsed.Key, message, sigBytes)
	case AlgorithmMLDSA65, AlgorithmMLDSA87:
		return VerifyMLDSASignature(algorithm, parsed.RawKey, message, sigBytes)
	default:
		return false
	}
}

// ParsePublicKey parses an ECDSA P-384, ML-DSA-65, or ML-DSA-87 public key
// from either an SPKI PEM block or raw hex encoding.
func ParsePublicKey(publicKey string) (*ParsedPublicKey, error) {
	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" {
		return nil, errors.New("empty public key")
	}
	if parsedMLDSA, handled, err := parseMLDSAFallback(trimmed); handled {
		return parsedMLDSA, err
	}

	var ecdsaPub *ecdsa.PublicKey
	var sec1 []byte

	if strings.Contains(trimmed, "-----BEGIN PUBLIC KEY-----") {
		block, rest := pem.Decode([]byte(trimmed))
		if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("invalid SPKI PEM block")
		}
		pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse SPKI public key: %w", err)
		}
		pub, ok := pubAny.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() {
			return nil, errors.New("public key is not ECDSA P-384")
		}
		ecdhPub, err := pub.ECDH()
		if err != nil {
			return nil, fmt.Errorf("validate P-384 point: %w", err)
		}
		sec1 = ecdhPub.Bytes()
		if len(sec1) != uncompressedP384SEC1Len || sec1[0] != 0x04 {
			return nil, errors.New("unexpected SEC1 encoding length")
		}
		ecdsaPub = pub
	} else {
		if len(trimmed) != uncompressedP384SEC1HexLen {
			return nil, errors.New("SEC1 public key hex must be 194 characters")
		}
		raw, err := hex.DecodeString(trimmed)
		if err != nil || len(raw) != uncompressedP384SEC1Len || raw[0] != 0x04 {
			return nil, errors.New("invalid uncompressed P-384 SEC1 point")
		}
		if _, err := ecdh.P384().NewPublicKey(raw); err != nil {
			return nil, fmt.Errorf("invalid P-384 curve point: %w", err)
		}
		sec1 = raw
		ecdsaPub = &ecdsa.PublicKey{
			Curve: elliptic.P384(),
			X:     new(big.Int).SetBytes(raw[1:49]),
			Y:     new(big.Int).SetBytes(raw[49:97]),
		}
	}

	keyIDSum := sha256.Sum256(sec1)
	keyID := hex.EncodeToString(keyIDSum[:8])

	spkiDER := make([]byte, len(p384SPKIHeader)+len(sec1))
	copy(spkiDER, p384SPKIHeader)
	copy(spkiDER[len(p384SPKIHeader):], sec1)
	spkiSum := sha256.Sum256(spkiDER)
	spkiKeyID := hex.EncodeToString(spkiSum[:])

	return &ParsedPublicKey{
		Algorithm: AlgorithmECDSAP384SHA384,
		Key:       ecdsaPub,
		SEC1:      sec1,
		SPKIDER:   spkiDER,
		KeyID:     keyID,
		SPKIKeyID: spkiKeyID,
	}, nil
}

// DeriveKeyIDs returns the 16-hex key_id and 64-hex spki_key_id derived from publicKey.
func DeriveKeyIDs(publicKey string) (keyID string, spkiKeyID string, err error) {
	parsed, err := ParsePublicKey(publicKey)
	if err != nil {
		return "", "", err
	}
	return parsed.KeyID, parsed.SPKIKeyID, nil
}

// VerifyP384Signature verifies a raw 96-byte (r || s) ECDSA P-384 / SHA-384
// signature over message against pubKey.
func VerifyP384Signature(pubKey *ecdsa.PublicKey, message, rawSig []byte) bool {
	if pubKey == nil || pubKey.Curve != elliptic.P384() || len(rawSig) != rawP384SignatureLen {
		return false
	}
	r := new(big.Int).SetBytes(rawSig[:48])
	s := new(big.Int).SetBytes(rawSig[48:])
	n := elliptic.P384().Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return false
	}
	digest := sha512.Sum384(message)
	return ecdsa.Verify(pubKey, digest[:], r, s)
}

// DSSEPAE computes the DSSE Pre-Authentication Encoding for payloadType and payload.
func DSSEPAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(header)+len(payload))
	out = append(out, header...)
	out = append(out, payload...)
	return out
}

// SHA384Hex computes the lowercase hex SHA-384 digest of data.
func SHA384Hex(data []byte) string {
	sum := sha512.Sum384(data)
	return hex.EncodeToString(sum[:])
}

func decodeBase64Strict(encoded string) ([]byte, error) {
	if strings.ContainsAny(encoded, "\r\n") {
		return nil, errors.New("non-canonical base64 contains newline characters")
	}
	return base64.StdEncoding.Strict().DecodeString(encoded)
}
