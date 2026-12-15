package sessionverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type goldenFixture struct {
	IssuedAtUnix  uint64         `json:"issued_at_unix"`
	PredicateType string         `json:"predicate_type"`
	SchemaVersion uint32         `json:"schema_version"`
	SigningDomain string         `json:"signing_domain"`
	Vectors       []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Name                string          `json:"name"`
	ArtifactUTF8        string          `json:"artifact_utf8"`
	Receipt             json.RawMessage `json:"receipt"`
	DSSEEnvelope        json.RawMessage `json:"dsse_envelope"`
	ExpectedBinding     ExpectedBinding `json:"expected_binding"`
	TrustSnapshot       TrustSnapshot   `json:"trust_snapshot"`
	NowUnix             int64           `json:"now_unix"`
	ExpectedDisposition string          `json:"expected_disposition"`
	ExpectedReasons     []string        `json:"expected_reasons"`
}

func loadGoldenFixture(t *testing.T) goldenFixture {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "fixtures", "session", "v2_vectors.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vectors %s: %v", path, err)
	}
	var fixture goldenFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(fixture.Vectors) != 4 {
		t.Fatalf("expected 4 golden vectors, got %d", len(fixture.Vectors))
	}
	return fixture
}

func assertSameReasonSet(t *testing.T, got, want []string) {
	t.Helper()
	g := slices.Clone(got)
	w := slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	if !slices.Equal(g, w) {
		t.Fatalf("reasons mismatch: got %v, want %v", got, want)
	}
}

func TestGoldenVectorsDirectAndDSSE(t *testing.T) {
	fixture := loadGoldenFixture(t)
	wantNames := []string{"accept", "tampered_artifact", "revoked_key", "stale_snapshot"}
	for i, vec := range fixture.Vectors {
		if vec.Name != wantNames[i] {
			t.Fatalf("vector %d name = %q, want %q", i, vec.Name, wantNames[i])
		}
		t.Run(vec.Name+"/direct", func(t *testing.T) {
			report, err := VerifyDirect(
				vec.Receipt,
				[]byte(vec.ArtifactUTF8),
				vec.ExpectedBinding,
				vec.TrustSnapshot,
				vec.NowUnix,
			)
			if err != nil {
				t.Fatalf("VerifyDirect unexpected error: %v", err)
			}
			if report.Disposition != vec.ExpectedDisposition {
				t.Fatalf("disposition = %q, want %q (reasons=%v)", report.Disposition, vec.ExpectedDisposition, report.Reasons)
			}
			assertSameReasonSet(t, report.Reasons, vec.ExpectedReasons)
			if report.ReceiptDigest == nil || len(*report.ReceiptDigest) != 96 {
				t.Fatalf("expected 96-hex receipt_digest, got %v", report.ReceiptDigest)
			}
		})

		t.Run(vec.Name+"/dsse", func(t *testing.T) {
			report, err := VerifyDSSE(
				vec.DSSEEnvelope,
				[]byte(vec.ArtifactUTF8),
				vec.ExpectedBinding,
				vec.TrustSnapshot,
				vec.NowUnix,
			)
			if err != nil {
				t.Fatalf("VerifyDSSE unexpected error: %v", err)
			}
			if report.Disposition != vec.ExpectedDisposition {
				t.Fatalf("disposition = %q, want %q (reasons=%v)", report.Disposition, vec.ExpectedDisposition, report.Reasons)
			}
			assertSameReasonSet(t, report.Reasons, vec.ExpectedReasons)
			if report.ReceiptDigest == nil || len(*report.ReceiptDigest) != 96 {
				t.Fatalf("expected 96-hex receipt_digest, got %v", report.ReceiptDigest)
			}
		})
	}
}

func TestJCSCanonicalizationProfile(t *testing.T) {
	// UTF-16 code unit ordering: U+1F600 (0xD83D 0xDE00) must sort before U+E000 (0xE000).
	utf16Input := []byte("{\"\uE000\":1,\"\U0001F600\":2,\"a\":3}")
	got, err := CanonicalizeJSON(utf16Input)
	if err != nil {
		t.Fatalf("CanonicalizeJSON utf16 order failed: %v", err)
	}
	want := "{\"a\":3,\"\U0001F600\":2,\"\uE000\":1}"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}

	// <, >, & must NOT be escaped, and control chars must use RFC 8785 §3.2.2.2 escaping.
	escapeInput := []byte(`{"s":"<>&/\"\\\b\f\n\r\t\u001f\u007fé"}`)
	got, err = CanonicalizeJSON(escapeInput)
	if err != nil {
		t.Fatalf("CanonicalizeJSON escapes failed: %v", err)
	}
	wantEscaped := "{\"s\":\"<>&/\\\"\\\\\\b\\f\\n\\r\\t\\u001f\x7fé\"}"
	if string(got) != wantEscaped {
		t.Fatalf("got %q, want %q", string(got), wantEscaped)
	}

	// Safe integer boundaries: ±(2^53 - 1) succeed; 2^53, -2^53, floats, and exponents fail.
	if out, err := CanonicalizeJSON([]byte(`[9007199254740991,-9007199254740991,-0]`)); err != nil || string(out) != `[9007199254740991,-9007199254740991,0]` {
		t.Fatalf("safe integer boundary failed: out=%q err=%v", string(out), err)
	}

	for _, bad := range [][]byte{
		[]byte(`1.5`),
		[]byte(`1.0`),
		[]byte(`1e2`),
		[]byte(`9007199254740992`),
		[]byte(`-9007199254740992`),
		[]byte(`{} {}`),
		[]byte{'"', 0xff, '"'},
	} {
		if _, err := CanonicalizeJSON(bad); err == nil {
			t.Fatalf("expected JCS error for %q", string(bad))
		}
	}
}

func TestCryptoKeyParsingAndSignatureBounds(t *testing.T) {
	fixture := loadGoldenFixture(t)
	vec := fixture.Vectors[0]
	tk := vec.TrustSnapshot.Keys[0]

	parsedPEM, err := ParsePublicKey(tk.PublicKey)
	if err != nil {
		t.Fatalf("ParsePublicKey PEM failed: %v", err)
	}
	if parsedPEM.KeyID != tk.KeyID {
		t.Fatalf("derived key_id = %q, want %q", parsedPEM.KeyID, tk.KeyID)
	}
	if parsedPEM.SPKIKeyID != tk.SPKIKeyID {
		t.Fatalf("derived spki_key_id = %q, want %q", parsedPEM.SPKIKeyID, tk.SPKIKeyID)
	}

	sec1Hex := hex.EncodeToString(parsedPEM.SEC1)
	parsedSEC1, err := ParsePublicKey(sec1Hex)
	if err != nil {
		t.Fatalf("ParsePublicKey SEC1 hex failed: %v", err)
	}
	if parsedSEC1.KeyID != tk.KeyID || parsedSEC1.SPKIKeyID != tk.SPKIKeyID {
		t.Fatalf("SEC1 key IDs mismatch: (%q, %q)", parsedSEC1.KeyID, parsedSEC1.SPKIKeyID)
	}

	// Reject off-curve SEC1 point (flip last byte).
	badPoint := slices.Clone(parsedPEM.SEC1)
	badPoint[len(badPoint)-1] ^= 0x01
	if _, err := ParsePublicKey(hex.EncodeToString(badPoint)); err == nil {
		t.Fatal("expected error for off-curve SEC1 point")
	}

	// Reject infinity / wrong length.
	if _, err := ParsePublicKey("00"); err == nil {
		t.Fatal("expected error for short SEC1 hex")
	}

	// Reject P-256 key in PEM.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256: %v", err)
	}
	p256DER, err := x509.MarshalPKIXPublicKey(&p256Key.PublicKey)
	if err != nil {
		t.Fatalf("marshal P-256: %v", err)
	}
	p256PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p256DER}))
	if _, err := ParsePublicKey(p256PEM); err == nil {
		t.Fatal("expected error for P-256 SPKI PEM")
	}

	// Signature length and range checks.
	if VerifyP384Signature(parsedPEM.Key, []byte("msg"), make([]byte, 95)) {
		t.Fatal("expected false for 95-byte signature")
	}
	if VerifyP384Signature(parsedPEM.Key, []byte("msg"), make([]byte, 96)) {
		t.Fatal("expected false for zero r,s signature")
	}
}

func TestDomainSeparationAndUnknownFields(t *testing.T) {
	fixture := loadGoldenFixture(t)
	vec := fixture.Vectors[0]

	var receipt SignedSessionReceipt
	if err := DecodeStrict(vec.Receipt, &receipt); err != nil {
		t.Fatalf("decode golden receipt: %v", err)
	}

	// Mutate signing_domain to representation receipt domain ("sigil-receipt-v2").
	badDomain := receipt
	badDomain.Body.SigningDomain = "sigil-receipt-v2"
	badDomainBytes, err := json.Marshal(badDomain)
	if err != nil {
		t.Fatalf("marshal badDomain: %v", err)
	}
	report, err := VerifyDirect(badDomainBytes, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDirect badDomain err: %v", err)
	}
	if report.Disposition != DispositionReject {
		t.Fatal("expected reject for sigil-receipt-v2 domain")
	}
	if !slices.Contains(report.Reasons, ReasonInvalidBody) || !slices.Contains(report.Reasons, ReasonSignatureInvalid) {
		t.Fatalf("expected invalid_body and signature_invalid, got %v", report.Reasons)
	}

	// Also sign with a fresh key under "sigil-receipt-v2\n" to confirm domain separation rejects even valid crypto over wrong domain.
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384: %v", err)
	}
	pubPEM, snapKey := testKeyMaterial(t, priv)
	_ = pubPEM
	snap := vec.TrustSnapshot
	snap.Keys = []TrustedKey{snapKey}
	wrongDomainReceipt := receipt
	wrongDomainReceipt.Body.KeyID = snapKey.KeyID
	wrongDomainReceipt.Body.SPKIKeyID = snapKey.SPKIKeyID
	wrongDomainReceipt.Body.SigningDomain = "sigil-receipt-v2"
	wrongDomainReceipt.Signature.KeyID = snapKey.KeyID
	bodyJSON, _ := json.Marshal(wrongDomainReceipt.Body)
	canonBody, _ := CanonicalizeJSON(bodyJSON)
	wrongMsg := append([]byte("sigil-receipt-v2\n"), canonBody...)
	wrongDomainReceipt.Signature.Signature = hex.EncodeToString(signP384Raw(t, priv, wrongMsg))
	wrongBytes, _ := json.Marshal(wrongDomainReceipt)
	report, err = VerifyDirect(wrongBytes, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, snap, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDirect wrongDomain err: %v", err)
	}
	if report.Disposition != DispositionReject || !slices.Contains(report.Reasons, ReasonInvalidBody) || !slices.Contains(report.Reasons, ReasonSignatureInvalid) {
		t.Fatalf("expected domain-separated rejection, got disposition=%s reasons=%v", report.Disposition, report.Reasons)
	}

	// Unknown field rejection on Direct, DSSE envelope, and trailing tokens.
	var rawMap map[string]any
	_ = json.Unmarshal(vec.Receipt, &rawMap)
	rawMap["extra_unauthenticated"] = true
	withExtra, _ := json.Marshal(rawMap)
	if _, err := VerifyDirect(withExtra, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix); err == nil {
		t.Fatal("expected unknown field error on direct receipt")
	}

	withTrailing := append(slices.Clone(vec.Receipt), []byte(` {"trailing":1}`)...)
	if _, err := VerifyDirect(withTrailing, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix); err == nil {
		t.Fatal("expected trailing token error on direct receipt")
	}

	var dsseMap map[string]any
	_ = json.Unmarshal(vec.DSSEEnvelope, &dsseMap)
	dsseMap["unknown_field"] = 123
	dsseExtra, _ := json.Marshal(dsseMap)
	if _, err := VerifyDSSE(dsseExtra, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix); err == nil {
		t.Fatal("expected unknown field error on DSSE envelope")
	}
}

func TestSignedTrustSnapshotKofN(t *testing.T) {
	k1, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k3, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pem1, tk1 := testKeyMaterial(t, k1)
	pem2, _ := testKeyMaterial(t, k2)
	pem3, _ := testKeyMaterial(t, k3)

	id1, _, _ := DeriveKeyIDs(pem1)
	id2, _, _ := DeriveKeyIDs(pem2)
	id3, _, _ := DeriveKeyIDs(pem3)

	policy := TrustRootPolicy{
		Threshold: 2,
		RootKeys: []RootKey{
			{KeyID: id1, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem1},
			{KeyID: id2, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem2},
			{KeyID: id3, Algorithm: AlgorithmECDSAP384SHA384, PublicKey: pem3},
		},
	}

	snap := TrustSnapshot{
		SnapshotID:   "snap-kofn-1",
		Version:      42,
		IssuedAtUnix: 1700000000,
		ExpiresUnix:  1700010000,
		MaxAgeSecs:   3600,
		Keys:         []TrustedKey{tk1},
	}
	snapRaw, _ := json.Marshal(snap)
	payloadBytes, err := CanonicalizeJSON(snapRaw)
	if err != nil {
		t.Fatalf("canonicalize snapshot: %v", err)
	}
	pae := DSSEPAE(TrustSnapshotPayloadType, payloadBytes)
	payloadB64 := base64.StdEncoding.EncodeToString(payloadBytes)

	// 2-of-3 passes.
	env2of3 := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: base64.StdEncoding.EncodeToString(signP384Raw(t, k1, pae))},
			{KeyID: id3, Sig: base64.StdEncoding.EncodeToString(signP384Raw(t, k3, pae))},
		},
	}
	envJSON, _ := json.Marshal(env2of3)
	gotSnap, err := VerifySignedTrustSnapshot(envJSON, policy)
	if err != nil {
		t.Fatalf("2-of-3 VerifySignedTrustSnapshot failed: %v", err)
	}
	if gotSnap.Version != 42 || gotSnap.SnapshotID != "snap-kofn-1" {
		t.Fatalf("unexpected snapshot: %+v", gotSnap)
	}

	// Duplicate signer from 1 key MUST NOT satisfy 2-of-3.
	sig1 := base64.StdEncoding.EncodeToString(signP384Raw(t, k1, pae))
	dupEnv := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
			{KeyID: id1, Sig: sig1},
		},
	}
	dupJSON, _ := json.Marshal(dupEnv)
	if _, err := VerifySignedTrustSnapshot(dupJSON, policy); err == nil {
		t.Fatal("expected failure when 1 root key repeats signature for 2-of-3")
	}

	// Insufficient threshold (1 valid sig for threshold 2).
	insufficientEnv := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     payloadB64,
		Signatures: []SnapshotSignature{
			{KeyID: id1, Sig: sig1},
		},
	}
	insufficientJSON, _ := json.Marshal(insufficientEnv)
	if _, err := VerifySignedTrustSnapshot(insufficientJSON, policy); err == nil {
		t.Fatal("expected threshold failure for 1-of-2")
	}

	// Tampered payload fails.
	tamperedBytes := slices.Clone(payloadBytes)
	tamperedBytes[len(tamperedBytes)-2] = '9' // mutate version or similar before final '}'
	tamperedSnap := snap
	tamperedSnap.Version = 43
	tamperedRaw, _ := json.Marshal(tamperedSnap)
	tamperedCanon, _ := CanonicalizeJSON(tamperedRaw)
	tamperedEnv := env2of3
	tamperedEnv.Payload = base64.StdEncoding.EncodeToString(tamperedCanon)
	tamperedJSON, _ := json.Marshal(tamperedEnv)
	if _, err := VerifySignedTrustSnapshot(tamperedJSON, policy); err == nil {
		t.Fatal("expected tampered payload failure")
	}
}

func TestSnapshotAndKeyWindowBoundariesAndNonShortCircuiting(t *testing.T) {
	fixture := loadGoldenFixture(t)
	vec := fixture.Vectors[0]

	// Snapshot issued=1700000000, max_age=3600, expires=1700010000
	// Key valid_from=1699999900, valid_until=1700010000
	cases := []struct {
		name            string
		mutateSnap      func(*TrustSnapshot)
		nowUnix         int64
		wantFreshness   string
		wantDisposition string
		wantReasons     []string
	}{
		{
			name:            "before_snapshot_issued",
			nowUnix:         1699999999,
			wantFreshness:   FreshnessNotYetValid,
			wantDisposition: DispositionReject,
			wantReasons:     []string{ReasonTrustNotCurrent},
		},
		{
			name:            "before_key_valid_from_and_snapshot",
			nowUnix:         1699999899,
			wantFreshness:   FreshnessNotYetValid,
			wantDisposition: DispositionReject,
			wantReasons:     []string{ReasonTrustNotCurrent, ReasonKeyNotYetValid},
		},
		{
			name:            "exact_max_age_boundary_ok",
			nowUnix:         1700003600,
			wantFreshness:   FreshnessCurrent,
			wantDisposition: DispositionAccept,
			wantReasons:     nil,
		},
		{
			name:            "past_snapshot_expires",
			nowUnix:         1700010001,
			wantFreshness:   FreshnessExpired,
			wantDisposition: DispositionReject,
			wantReasons:     []string{ReasonTrustExpired, ReasonKeyExpired},
		},
		{
			name: "key_expired_before_snapshot",
			mutateSnap: func(s *TrustSnapshot) {
				until := uint64(1700000400)
				s.Keys[0].ValidUntilUnix = &until
			},
			nowUnix:         1700000401,
			wantFreshness:   FreshnessCurrent,
			wantDisposition: DispositionReject,
			wantReasons:     []string{ReasonKeyExpired},
		},
		{
			name: "revocation_unknown",
			mutateSnap: func(s *TrustSnapshot) {
				s.Keys[0].Revocation = RevocationUnknown
			},
			nowUnix:         1700000500,
			wantFreshness:   FreshnessCurrent,
			wantDisposition: DispositionReject,
			wantReasons:     []string{ReasonTrustNotCurrent},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := vec.TrustSnapshot
			keysCopy := slices.Clone(snap.Keys)
			snap.Keys = keysCopy
			if tc.mutateSnap != nil {
				tc.mutateSnap(&snap)
			}
			report, err := VerifyDirect(vec.Receipt, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, snap, tc.nowUnix)
			if err != nil {
				t.Fatalf("VerifyDirect err: %v", err)
			}
			if report.Freshness != tc.wantFreshness {
				t.Fatalf("freshness = %q, want %q", report.Freshness, tc.wantFreshness)
			}
			if report.Disposition != tc.wantDisposition {
				t.Fatalf("disposition = %q, want %q (reasons=%v)", report.Disposition, tc.wantDisposition, report.Reasons)
			}
			assertSameReasonSet(t, report.Reasons, tc.wantReasons)
		})
	}

	// Non-short-circuiting: wrong artifact + wrong binding + revoked + stale all reported together.
	badTenant := "wrong-tenant"
	badTurn := "wrong-turn"
	badBinding := ExpectedBinding{TenantID: &badTenant, TurnID: &badTurn}
	snap := vec.TrustSnapshot
	snap.Keys = slices.Clone(vec.TrustSnapshot.Keys)
	snap.Keys[0].Revocation = RevocationRevoked
	report, err := VerifyDSSE(vec.DSSEEnvelope, []byte("wrong artifact"), badBinding, snap, 1700003601)
	if err != nil {
		t.Fatalf("VerifyDSSE err: %v", err)
	}
	assertSameReasonSet(t, report.Reasons, []string{
		ReasonArtifactMismatch,
		ReasonBindingMismatch,
		ReasonTrustNotCurrent,
		ReasonKeyRevoked,
	})
	if len(report.BindingMismatches) != 2 {
		t.Fatalf("expected 2 binding_mismatches, got %v", report.BindingMismatches)
	}
}

func TestStructuralValidationAndKeyBindingMismatches(t *testing.T) {
	fixture := loadGoldenFixture(t)
	vec := fixture.Vectors[0]

	var base SignedSessionReceipt
	if err := DecodeStrict(vec.Receipt, &base); err != nil {
		t.Fatalf("decode golden receipt: %v", err)
	}
	if err := ValidateBody(&base.Body); err != nil {
		t.Fatalf("golden body failed ValidateBody: %v", err)
	}

	// Derivative without parent.kind == "artifact" fails; with parent.kind == "artifact" passes.
	deriv := base.Body
	deriv.Attempt.ArtifactRole = "derivative"
	if err := ValidateBody(&deriv); err == nil {
		t.Fatal("expected derivative without parent to fail")
	}
	deriv.Attempt.Parent = &ParentRef{Kind: "receipt", Digest: base.Body.ArtifactDigest}
	if err := ValidateBody(&deriv); err == nil {
		t.Fatal("expected derivative with receipt parent to fail")
	}
	deriv.Attempt.Parent = &ParentRef{Kind: "artifact", Digest: base.Body.ArtifactDigest}
	if err := ValidateBody(&deriv); err != nil {
		t.Fatalf("derivative with artifact parent failed: %v", err)
	}

	// Original with parent.kind == "artifact" fails, parent.kind == "receipt" passes.
	orig := base.Body
	orig.Attempt.Parent = &ParentRef{Kind: "artifact", Digest: base.Body.ArtifactDigest}
	if err := ValidateBody(&orig); err == nil {
		t.Fatal("expected original with artifact parent to fail")
	}
	orig.Attempt.Parent = &ParentRef{Kind: "receipt", Digest: base.Body.ArtifactDigest}
	if err := ValidateBody(&orig); err != nil {
		t.Fatalf("original with receipt parent failed: %v", err)
	}

	// Evidence claims bounds (0 and 33 fail; 32 passes) and invalid kind/tier/status/chars.
	emptyClaims := base.Body
	emptyClaims.Attempt.EvidenceClaims = nil
	if err := ValidateBody(&emptyClaims); err == nil {
		t.Fatal("expected empty evidence_claims to fail")
	}
	tooMany := base.Body
	tooMany.Attempt.EvidenceClaims = make([]EvidenceClaim, 0, 33)
	for i := 0; i < 33; i++ {
		tooMany.Attempt.EvidenceClaims = append(tooMany.Attempt.EvidenceClaims, base.Body.Attempt.EvidenceClaims[0])
	}
	if err := ValidateBody(&tooMany); err == nil {
		t.Fatal("expected 33 evidence_claims to fail")
	}
	badSpace := base.Body
	badSpace.Attempt.ModelID = "bad model"
	if err := ValidateBody(&badSpace); err == nil {
		t.Fatal("expected space in model_id to fail")
	}
	badIDChar := base.Body
	badIDChar.Attempt.TenantID = "bad/tenant"
	if err := ValidateBody(&badIDChar); err == nil {
		t.Fatal("expected '/' in tenant_id to fail")
	}
	badSPKIHex := base.Body
	badSPKIHex.SPKIKeyID = "ABCD" + base.Body.SPKIKeyID[4:]
	if err := ValidateBody(&badSPKIHex); err == nil {
		t.Fatal("expected uppercase in spki_key_id to fail")
	}
	badTier := base.Body
	badTier.Attempt.EvidenceClaims = []EvidenceClaim{{Kind: "gateway_observed", VerifierID: "v1", Tier: "unknown"}}
	if err := ValidateBody(&badTier); err == nil {
		t.Fatal("expected invalid tier to fail")
	}
	badKind := base.Body
	badKind.Attempt.EvidenceClaims = []EvidenceClaim{{Kind: "other", VerifierID: "v1", Tier: "affirming"}}
	if err := ValidateBody(&badKind); err == nil {
		t.Fatal("expected invalid kind to fail")
	}
	badStatus := base.Body
	badStatus.Attempt.TerminalStatus = "done"
	if err := ValidateBody(&badStatus); err == nil {
		t.Fatal("expected invalid terminal_status to fail")
	}

	// Unknown key, algorithm_mismatch, key_id_mismatch in VerifyDirect.
	emptySnap := vec.TrustSnapshot
	emptySnap.Keys = nil
	report, err := VerifyDirect(vec.Receipt, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, emptySnap, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDirect emptySnap err: %v", err)
	}
	assertSameReasonSet(t, report.Reasons, []string{ReasonUnknownKey})

	mismatchReceipt := base
	mismatchReceipt.Signature.Algorithm = "other-alg"
	mismatchReceipt.Signature.KeyID = "other-key"
	mismatchJSON, _ := json.Marshal(mismatchReceipt)
	report, err = VerifyDirect(mismatchJSON, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDirect mismatch err: %v", err)
	}
	assertSameReasonSet(t, report.Reasons, []string{
		ReasonAlgorithmMismatch,
		ReasonKeyIDMismatch,
		ReasonSignatureInvalid,
	})

	// DSSE wrong payloadType rejects with error; bad subject inside statement rejects via report.
	var dsseEnv DsseEnvelope
	if err := DecodeStrict(vec.DSSEEnvelope, &dsseEnv); err != nil {
		t.Fatalf("decode DSSE: %v", err)
	}
	badTypeEnv := dsseEnv
	badTypeEnv.PayloadType = "application/json"
	badTypeJSON, _ := json.Marshal(badTypeEnv)
	if _, err := VerifyDSSE(badTypeJSON, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix); err == nil {
		t.Fatal("expected error for wrong DSSE payloadType")
	}

	rawStmtBytes, _ := base64.StdEncoding.DecodeString(dsseEnv.Payload)
	var stmt InTotoSessionStatement
	if err := DecodeStrict(rawStmtBytes, &stmt); err != nil {
		t.Fatalf("decode statement: %v", err)
	}
	stmt.Subject[0].Name = "wrong-subject"
	badStmtRaw, _ := json.Marshal(stmt)
	badStmtCanon, _ := CanonicalizeJSON(badStmtRaw)
	badStmtEnv := dsseEnv
	badStmtEnv.Payload = base64.StdEncoding.EncodeToString(badStmtCanon)
	badStmtJSON, _ := json.Marshal(badStmtEnv)
	report, err = VerifyDSSE(badStmtJSON, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDSSE badStmt err: %v", err)
	}
	assertSameReasonSet(t, report.Reasons, []string{ReasonInvalidBody, ReasonSignatureInvalid})
}

func testKeyMaterial(t *testing.T, priv *ecdsa.PrivateKey) (string, TrustedKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal PKIX: %v", err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keyID, spkiKeyID, err := DeriveKeyIDs(pemStr)
	if err != nil {
		t.Fatalf("DeriveKeyIDs: %v", err)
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

func signP384Raw(t *testing.T, priv *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	digest := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	out := make([]byte, 96)
	fill48(out[:48], r)
	fill48(out[48:], s)
	return out
}

func fill48(dst []byte, v *big.Int) {
	b := v.Bytes()
	copy(dst[48-len(b):], b)
}

func TestStrictBase64AndSignatureFloodBounds(t *testing.T) {
	vec := loadGoldenFixture(t).Vectors[0]
	var env DsseEnvelope
	if err := DecodeStrict(vec.DSSEEnvelope, &env); err != nil {
		t.Fatalf("decode DSSE: %v", err)
	}
	newlineEnv := env
	newlineEnv.Payload = env.Payload[:4] + "\n" + env.Payload[4:]
	newlineJSON, _ := json.Marshal(newlineEnv)
	if _, err := VerifyDSSE(newlineJSON, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix); err == nil {
		t.Fatal("expected newline-embedded base64 payload to fail strict decode")
	}

	floodEnv := env
	sig0 := env.Signatures[0]
	floodEnv.Signatures = make([]DsseSignature, 65)
	for i := range floodEnv.Signatures {
		floodEnv.Signatures[i] = sig0
	}
	floodJSON, _ := json.Marshal(floodEnv)
	rep, err := VerifyDSSE(floodJSON, []byte(vec.ArtifactUTF8), vec.ExpectedBinding, vec.TrustSnapshot, vec.NowUnix)
	if err != nil {
		t.Fatalf("VerifyDSSE flood err: %v", err)
	}
	if rep.SignatureValid || rep.Disposition != DispositionReject {
		t.Fatalf("expected signature flood rejection, got %+v", rep)
	}

	snap := vec.TrustSnapshot
	canon, err := CanonicalizeJSON(mustMarshalRaw(t, snap))
	if err != nil {
		t.Fatalf("CanonicalizeJSON: %v", err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemStr, _ := testKeyMaterial(t, priv)
	keyID, _, err := DeriveKeyIDs(pemStr)
	if err != nil {
		t.Fatalf("DeriveKeyIDs: %v", err)
	}
	pae := DSSEPAE(TrustSnapshotPayloadType, canon)
	rawSig := signP384Raw(t, priv, pae)
	snapEnv := SignedTrustSnapshot{
		PayloadType: TrustSnapshotPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(canon),
		Signatures:  make([]SnapshotSignature, 65),
	}
	for i := range snapEnv.Signatures {
		snapEnv.Signatures[i] = SnapshotSignature{
			KeyID: keyID,
			Sig:   base64.StdEncoding.EncodeToString(rawSig),
		}
	}
	policy := TrustRootPolicy{
		Threshold: 1,
		RootKeys: []RootKey{{
			KeyID:     keyID,
			Algorithm: AlgorithmECDSAP384SHA384,
			PublicKey: pemStr,
		}},
	}
	snapJSON, _ := json.Marshal(snapEnv)
	if _, err := VerifySignedTrustSnapshot(snapJSON, policy); err == nil {
		t.Fatal("expected snapshot signature flood to fail")
	}
}

func mustMarshalRaw(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return raw
}

func TestMLDSAParseAndUnregisteredFailClosed(t *testing.T) {
	raw65 := make([]byte, mlDsa65PublicKeyLen)
	raw65[0] = 0x5a
	pem65 := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: append(append([]byte(nil), mlDsa65SPKIHeader...), raw65...),
	}))
	p65, err := ParsePublicKey(pem65)
	if err != nil || p65.Algorithm != AlgorithmMLDSA65 || len(p65.KeyID) != 32 || len(p65.SPKIKeyID) != 64 {
		t.Fatalf("ParsePublicKey(ml-dsa-65) failed: parsed=%+v err=%v", p65, err)
	}
	p65Hex, err := ParsePublicKey(hex.EncodeToString(raw65))
	if err != nil || p65Hex.KeyID != p65.KeyID || p65Hex.SPKIKeyID != p65.SPKIKeyID {
		t.Fatalf("hex parse mismatch for ml-dsa-65: %+v vs %+v (err=%v)", p65Hex, p65, err)
	}

	raw87 := make([]byte, mlDsa87PublicKeyLen)
	raw87[0] = 0xa5
	pem87 := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: append(append([]byte(nil), mlDsa87SPKIHeader...), raw87...),
	}))
	p87, err := ParsePublicKey(pem87)
	if err != nil || p87.Algorithm != AlgorithmMLDSA87 || len(p87.KeyID) != 32 || len(p87.SPKIKeyID) != 64 {
		t.Fatalf("ParsePublicKey(ml-dsa-87) failed: parsed=%+v err=%v", p87, err)
	}

	mldsaMu.RLock()
	prev65 := mldsaVerifiers[AlgorithmMLDSA65]
	mldsaMu.RUnlock()
	RegisterMLDSAVerifier(AlgorithmMLDSA65, nil)
	defer RegisterMLDSAVerifier(AlgorithmMLDSA65, prev65)
	if VerifyMLDSASignature(AlgorithmMLDSA65, raw65, []byte("msg"), make([]byte, mlDsa65SignatureLen)) {
		t.Fatal("expected unregistered ML-DSA-65 verifier to fail closed")
	}

	RegisterMLDSAVerifier(AlgorithmMLDSA65, func(alg string, pk, msg, sig []byte) bool {
		return alg == AlgorithmMLDSA65 && len(pk) == mlDsa65PublicKeyLen && len(msg) == 3 && len(sig) == mlDsa65SignatureLen
	})
	if !VerifyMLDSASignature(AlgorithmMLDSA65, raw65, []byte("msg"), make([]byte, mlDsa65SignatureLen)) {
		t.Fatal("expected registered ML-DSA-65 verifier hook to be invoked")
	}
}
