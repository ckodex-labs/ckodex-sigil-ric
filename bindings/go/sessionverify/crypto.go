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
)

const (
	// AlgorithmECDSAP384SHA384 is the signature algorithm identifier for SIGIL v2 receipts.
	AlgorithmECDSAP384SHA384 = "ecdsa-p384-sha384"

	uncompressedP384SEC1Len    = 97
	uncompressedP384SEC1HexLen = uncompressedP384SEC1Len * 2
	rawP384SignatureLen        = 96
	maxEnvelopeSignatures      = 64
)

// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (id-ecPublicKey,
// secp384r1) preceding a 97-byte uncompressed SEC1 point.
var p384SPKIHeader = []byte{
	0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
	0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
}

// ParsedPublicKey holds a validated NIST P-384 ECDSA public key and its
// deterministic SIGIL identifiers.
type ParsedPublicKey struct {
	Key       *ecdsa.PublicKey
	SEC1      []byte
	KeyID     string
	SPKIKeyID string
}

// ParsePublicKey parses an ECDSA P-384 public key from either an SPKI PEM block
// or a 194-hex uncompressed SEC1 point (0x04 || X(48) || Y(48)).
func ParsePublicKey(publicKey string) (*ParsedPublicKey, error) {
	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" {
		return nil, errors.New("empty public key")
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
		Key:       ecdsaPub,
		SEC1:      sec1,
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
