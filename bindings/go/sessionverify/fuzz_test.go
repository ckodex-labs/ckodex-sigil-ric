package sessionverify

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func loadFuzzGoldenFixture(tb testing.TB) goldenFixture {
	tb.Helper()
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "session", "v2_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("read golden vectors %s: %v", path, err)
	}
	var fixture goldenFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		tb.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(fixture.Vectors) == 0 {
		tb.Fatal("expected non-empty golden vectors")
	}
	return fixture
}

func deterministicP384Key(tb testing.TB, seedByte byte) *ecdsa.PrivateKey {
	tb.Helper()
	dBytes := bytes.Repeat([]byte{seedByte}, 48)
	ecdhPriv, err := ecdh.P384().NewPrivateKey(dBytes)
	if err != nil {
		tb.Fatalf("NewPrivateKey(%d): %v", seedByte, err)
	}
	pubBytes := ecdhPriv.PublicKey().Bytes()
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P384(),
			X:     new(big.Int).SetBytes(pubBytes[1:49]),
			Y:     new(big.Int).SetBytes(pubBytes[49:97]),
		},
		D: new(big.Int).SetBytes(dBytes),
	}
}

func fuzzKeyMaterial(tb testing.TB, priv *ecdsa.PrivateKey) (string, TrustedKey) {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		tb.Fatalf("marshal PKIX: %v", err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keyID, spkiKeyID, err := DeriveKeyIDs(pemStr)
	if err != nil {
		tb.Fatalf("DeriveKeyIDs: %v", err)
	}
	until := uint64(1700010000)
	return pemStr, TrustedKey{
		KeyID:          keyID,
		SPKIKeyID:      spkiKeyID,
		Algorithm:      AlgorithmECDSAP384SHA384,
		PublicKey:      pemStr,
		Revocation:     RevocationGood,
		ValidFromUnix:  1699999900,
		ValidUntilUnix: &until,
	}
}

func fuzzSignP384Raw(tb testing.TB, priv *ecdsa.PrivateKey, msg []byte) []byte {
	tb.Helper()
	digest := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		tb.Fatalf("ecdsa.Sign: %v", err)
	}
	out := make([]byte, 96)
	fill48(out[:48], r)
	fill48(out[48:], s)
	return out
}

func FuzzCanonicalizeJSON(f *testing.F) {
	fixture := loadFuzzGoldenFixture(f)
	for _, vec := range fixture.Vectors {
		f.Add([]byte(vec.Receipt))
		f.Add([]byte(vec.DSSEEnvelope))
		snapBytes, err := json.Marshal(vec.TrustSnapshot)
		if err == nil {
			f.Add(snapBytes)
		}
	}

	// UTF-16 pairs, surrogate edge cases, floats, large ints, control chars, malformed inputs.
	seeds := [][]byte{
		[]byte(`{"\uE000":1,"\uD83D\uDE00":2,"a":3}`),
		[]byte("{\"\uE000\":1,\"\U0001F600\":2,\"\U00010000\":3,\"\uFFFF\":4}"),
		[]byte(`{"s":"<>&/\"\\\b\f\n\r\t\u0000\u0001\u001f\u007fé"}`),
		[]byte(`[9007199254740991,-9007199254740991,0,-0]`),
		[]byte(`[9007199254740992,-9007199254740992,99999999999999999999]`),
		[]byte(`[1.5,1.0,-0.0,1e2,1E-5]`),
		[]byte(`{"unpaired":"\uD800","pair":"\uD83D\uDE00"}`),
		[]byte(`{} {}`),
		[]byte(`null`),
		[]byte(`true`),
		[]byte(`""`),
		[]byte(`[]`),
		[]byte{'"', 0xff, '"'},
		[]byte(``),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := CanonicalizeJSON(raw)
		if err != nil {
			return
		}
		out2, err2 := CanonicalizeJSON(out)
		if err2 != nil {
			t.Fatalf("CanonicalizeJSON not idempotent (second pass failed): out=%q err=%v", string(out), err2)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("CanonicalizeJSON not idempotent: first=%q second=%q", string(out), string(out2))
		}
	})
}

func FuzzVerifyDirect(f *testing.F) {
	fixture := loadFuzzGoldenFixture(f)
	acceptVec := fixture.Vectors[0]

	for _, vec := range fixture.Vectors {
		f.Add([]byte(vec.Receipt), []byte(vec.ArtifactUTF8))
	}
	f.Add([]byte(`{}`), []byte(``))
	f.Add([]byte(`null`), []byte(`x`))
	f.Add([]byte(`{"body":{},"signature":{}}`), []byte(`artifact`))
	f.Add([]byte(`{"body":{"receipt_version":2},"signature":{},"extra":1}`), []byte(`a`))
	f.Add([]byte(`{} {"trailing":1}`), []byte(`a`))
	f.Add([]byte{0xff, 0xfe, 0xfd}, []byte{0x00})

	emptySnap := acceptVec.TrustSnapshot
	emptySnap.Keys = nil

	f.Fuzz(func(t *testing.T, receiptJSON, artifact []byte) {
		// Empty trusted key set MUST NEVER yield accept.
		emptyReport, emptyErr := VerifyDirect(receiptJSON, artifact, acceptVec.ExpectedBinding, emptySnap, acceptVec.NowUnix)
		if emptyErr == nil && emptyReport.Disposition == DispositionAccept {
			t.Fatalf("VerifyDirect accepted with empty trusted key set: %+v", emptyReport)
		}

		// Golden snapshot verification must never panic and must uphold accept invariants.
		report, err := VerifyDirect(receiptJSON, artifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
		if err != nil {
			return
		}
		if report.Disposition == DispositionAccept {
			if !report.SignatureValid || !report.ArtifactMatches || len(report.Reasons) != 0 {
				t.Fatalf("inconsistent accept report: %+v", report)
			}
			trusted := findTrustedKey(&acceptVec.TrustSnapshot, report.KeyID)
			if trusted == nil || trusted.SPKIKeyID != report.SPKIKeyID {
				t.Fatalf("accepted without matching trusted key: keyID=%q spki=%q", report.KeyID, report.SPKIKeyID)
			}
			tamperedArtifact := append(slices.Clone(artifact), 0x01)
			r2, err2 := VerifyDirect(receiptJSON, tamperedArtifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
			if err2 == nil && r2.Disposition == DispositionAccept {
				t.Fatal("VerifyDirect accepted tampered artifact")
			}
		} else if len(report.Reasons) == 0 {
			t.Fatalf("reject report missing reasons: %+v", report)
		}
	})
}

func FuzzVerifyDSSE(f *testing.F) {
	fixture := loadFuzzGoldenFixture(f)
	acceptVec := fixture.Vectors[0]

	for _, vec := range fixture.Vectors {
		f.Add([]byte(vec.DSSEEnvelope), []byte(vec.ArtifactUTF8))
	}

	var baseEnv DsseEnvelope
	if err := DecodeStrict(acceptVec.DSSEEnvelope, &baseEnv); err != nil {
		f.Fatalf("decode golden DSSE envelope: %v", err)
	}

	// Tampered variants derived from valid golden DSSE envelope.
	wrongType := baseEnv
	wrongType.PayloadType = "application/json"
	if b, err := json.Marshal(wrongType); err == nil {
		f.Add(b, []byte(acceptVec.ArtifactUTF8))
	}

	badB64 := baseEnv
	badB64.Payload = "!!!not-base64!!!"
	if b, err := json.Marshal(badB64); err == nil {
		f.Add(b, []byte(acceptVec.ArtifactUTF8))
	}

	noSigs := baseEnv
	noSigs.Signatures = nil
	if b, err := json.Marshal(noSigs); err == nil {
		f.Add(b, []byte(acceptVec.ArtifactUTF8))
	}

	tamperedSig := baseEnv
	tamperedSig.Signatures = slices.Clone(baseEnv.Signatures)
	if len(tamperedSig.Signatures) > 0 {
		sigRaw, err := base64.StdEncoding.DecodeString(tamperedSig.Signatures[0].Sig)
		if err == nil && len(sigRaw) > 0 {
			sigRaw[0] ^= 0xff
			tamperedSig.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sigRaw)
			if b, err := json.Marshal(tamperedSig); err == nil {
				f.Add(b, []byte(acceptVec.ArtifactUTF8))
			}
		}
	}

	f.Add([]byte(`{}`), []byte(``))
	f.Add([]byte{0xff, 0x00}, []byte(`artifact`))

	emptySnap := acceptVec.TrustSnapshot
	emptySnap.Keys = nil

	f.Fuzz(func(t *testing.T, envelopeJSON, artifact []byte) {
		emptyReport, emptyErr := VerifyDSSE(envelopeJSON, artifact, acceptVec.ExpectedBinding, emptySnap, acceptVec.NowUnix)
		if emptyErr == nil && emptyReport.Disposition == DispositionAccept {
			t.Fatalf("VerifyDSSE accepted with empty trusted key set: %+v", emptyReport)
		}

		report, err := VerifyDSSE(envelopeJSON, artifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
		if err != nil {
			return
		}
		if report.Disposition == DispositionAccept {
			if !report.SignatureValid || !report.ArtifactMatches || len(report.Reasons) != 0 {
				t.Fatalf("inconsistent DSSE accept report: %+v", report)
			}
			if findTrustedKey(&acceptVec.TrustSnapshot, report.KeyID) == nil {
				t.Fatalf("DSSE accepted without matching trusted key: %q", report.KeyID)
			}

			// Fail-closed on artifact mutation.
			tamperedArtifact := append(slices.Clone(artifact), 0xff)
			rArt, errArt := VerifyDSSE(envelopeJSON, tamperedArtifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
			if errArt == nil && rArt.Disposition == DispositionAccept {
				t.Fatal("VerifyDSSE accepted tampered artifact")
			}

			// Fail-closed on stripped signatures and tampered signature bytes.
			var env DsseEnvelope
			if err := DecodeStrict(envelopeJSON, &env); err == nil {
				noSigEnv := env
				noSigEnv.Signatures = nil
				if b, err := json.Marshal(noSigEnv); err == nil {
					rNoSig, errNoSig := VerifyDSSE(b, artifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
					if errNoSig == nil && rNoSig.Disposition == DispositionAccept {
						t.Fatal("VerifyDSSE accepted envelope with stripped signatures")
					}
				}
				if len(env.Signatures) > 0 {
					badSigEnv := env
					badSigEnv.Signatures = slices.Clone(env.Signatures)
					for i := range badSigEnv.Signatures {
						badSigEnv.Signatures[i].Sig = base64.StdEncoding.EncodeToString(make([]byte, rawP384SignatureLen))
					}
					if b, err := json.Marshal(badSigEnv); err == nil {
						rBadSig, errBadSig := VerifyDSSE(b, artifact, acceptVec.ExpectedBinding, acceptVec.TrustSnapshot, acceptVec.NowUnix)
						if errBadSig == nil && rBadSig.Disposition == DispositionAccept {
							t.Fatal("VerifyDSSE accepted envelope with zeroed signatures")
						}
					}
				}
			}
		} else if len(report.Reasons) == 0 {
			t.Fatalf("DSSE reject report missing reasons: %+v", report)
		}
	})
}

func FuzzVerifySignedTrustSnapshot(f *testing.F) {
	k1 := deterministicP384Key(f, 0x11)
	k2 := deterministicP384Key(f, 0x22)
	k3 := deterministicP384Key(f, 0x33)

	pem1, tk1 := fuzzKeyMaterial(f, k1)
	pem2, _ := fuzzKeyMaterial(f, k2)
	pem3, _ := fuzzKeyMaterial(f, k3)

	id1, _, err := DeriveKeyIDs(pem1)
	if err != nil {
		f.Fatal(err)
	}
	id2, _, err := DeriveKeyIDs(pem2)
	if err != nil {
		f.Fatal(err)
	}
	id3, _, err := DeriveKeyIDs(pem3)
	if err != nil {
		f.Fatal(err)
	}

	policy := TrustRootPolicy{
		Threshold: 2,
		RootKeys: []RootKey{
			{KeyID: id1, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem1},
			{KeyID: id2, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem2},
			{KeyID: id3, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem3},
		},
	}

	snap := TrustSnapshot{
		SnapshotID:   "fuzz-snap-1",
		Version:      1,
		IssuedAtUnix: 1700000000,
		ExpiresUnix:  1700010000,
		MaxAgeSecs:   3600,
		Keys:         []TrustedKey{tk1},
	}
	snapRaw, _ := json.Marshal(snap)
	payloadBytes, err := CanonicalizeJSON(snapRaw)
	if err != nil {
		f.Fatalf("canonicalize snapshot: %v", err)
	}
	pae := DSSEPAE(TrustSnapshotPayloadType, payloadBytes)
	payloadB64 := base64.StdEncoding.EncodeToString(payloadBytes)

	sig1 := base64.StdEncoding.EncodeToString(fuzzSignP384Raw(f, k1, pae))
	sig2 := base64.StdEncoding.EncodeToString(fuzzSignP384Raw(f, k2, pae))
	sig3 := base64.StdEncoding.EncodeToString(fuzzSignP384Raw(f, k3, pae))

	valid2of3 := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
			{KeyID: id3, Sig: sig3},
		},
	}
	valid3of3 := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
			{KeyID: id2, Sig: sig2},
			{KeyID: id3, Sig: sig3},
		},
	}
	dupSigner := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
			{KeyID: id1, Sig: sig1},
		},
	}
	insufficient := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
		},
	}
	tamperedSnap := snap
	tamperedSnap.Version = 99
	tamperedRaw, _ := json.Marshal(tamperedSnap)
	tamperedPayload := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(tamperedRaw),
		Signatures:  valid2of3.Signatures,
	}
	wrongType := valid2of3
	wrongType.PayloadType = "application/json"
	badB64 := valid2of3
	badB64.Payload = "***invalid***"

	for _, env := range []SignedTrustSnapshot{
		valid2of3,
		valid3of3,
		dupSigner,
		insufficient,
		tamperedPayload,
		wrongType,
		badB64,
	} {
		if b, err := json.Marshal(env); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte{0xff, 0x00})

	emptyPolicy := TrustRootPolicy{Threshold: 1}

	f.Fuzz(func(t *testing.T, envelopeJSON []byte) {
		if _, err := VerifySignedTrustSnapshot(envelopeJSON, emptyPolicy); err == nil {
			t.Fatal("VerifySignedTrustSnapshot accepted with empty policy")
		}

		got, err := VerifySignedTrustSnapshot(envelopeJSON, policy)
		if err != nil {
			return
		}
		if err := validateTrustSnapshot(&got); err != nil {
			t.Fatalf("VerifySignedTrustSnapshot returned invalid snapshot: %v", err)
		}

		// Fail-closed on fuzz/structural mutations of accepted envelopes.
		var env SignedTrustSnapshot
		if err := DecodeStrict(envelopeJSON, &env); err != nil {
			t.Fatalf("accepted envelope failed DecodeStrict: %v", err)
		}

		// Mutate payload while keeping signatures unchanged.
		mutPayload := env
		rawPayload, err := base64.StdEncoding.DecodeString(env.Payload)
		if err == nil && len(rawPayload) > 0 {
			flipped := slices.Clone(rawPayload)
			flipped[0] ^= 0x01
			mutPayload.Payload = base64.StdEncoding.EncodeToString(flipped)
			if b, err := json.Marshal(mutPayload); err == nil {
				if _, err := VerifySignedTrustSnapshot(b, policy); err == nil {
					t.Fatal("VerifySignedTrustSnapshot accepted mutated payload")
				}
			}
		}

		// Drop below threshold.
		belowThresh := env
		belowThresh.Signatures = env.Signatures[:policy.Threshold-1]
		if b, err := json.Marshal(belowThresh); err == nil {
			if _, err := VerifySignedTrustSnapshot(b, policy); err == nil {
				t.Fatal("VerifySignedTrustSnapshot accepted below-threshold signatures")
			}
		}

		// Zero all signatures.
		zeroed := env
		zeroed.Signatures = slices.Clone(env.Signatures)
		for i := range zeroed.Signatures {
			zeroed.Signatures[i].Sig = base64.StdEncoding.EncodeToString(make([]byte, rawP384SignatureLen))
		}
		if b, err := json.Marshal(zeroed); err == nil {
			if _, err := VerifySignedTrustSnapshot(b, policy); err == nil {
				t.Fatal("VerifySignedTrustSnapshot accepted zeroed signatures")
			}
		}
	})
}
