//go:build go1.27

package sessionverify

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"testing"
)

func TestStdlibMLDSA65AndMLDSA87EndToEnd(t *testing.T) {
	vec := loadGoldenFixture(t).Vectors[0]
	var receipt SignedSessionReceipt
	if err := DecodeStrict(vec.Receipt, &receipt); err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	artifact := []byte(vec.ArtifactUTF8)

	cases := []struct {
		name      string
		alg       string
		params    mldsa.Parameters
		ctx       string
		spkiHdr   []byte
		seedByte  byte
		sigBytes  int
		spkiLen   int
	}{
		{
			name:     "ml-dsa-65",
			alg:      AlgorithmMLDSA65,
			params:   mldsa.MLDSA65(),
			ctx:      mlDsa65Context,
			spkiHdr:  mlDsa65SPKIHeader,
			seedByte: 33,
			sigBytes: mlDsa65SignatureLen,
		},
		{
			name:     "ml-dsa-87",
			alg:      AlgorithmMLDSA87,
			params:   mldsa.MLDSA87(),
			ctx:      mlDsa87Context,
			spkiHdr:  mlDsa87SPKIHeader,
			seedByte: 44,
			sigBytes: mlDsa87SignatureLen,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seed := make([]byte, 32)
			for i := range seed {
				seed[i] = tc.seedByte
			}
			sk, err := mldsa.NewPrivateKey(tc.params, seed)
			if err != nil {
				t.Fatalf("NewPrivateKey: %v", err)
			}
			rawPK := sk.PublicKey().Bytes()
			spkiDER := append(append([]byte(nil), tc.spkiHdr...), rawPK...)
			pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER}))
			keyID, spkiKeyID, err := DeriveKeyIDs(pubPEM)
			if err != nil {
				t.Fatalf("DeriveKeyIDs: %v", err)
			}
			if len(keyID) != 32 || len(spkiKeyID) != 64 {
				t.Fatalf("unexpected keyID lengths: %d / %d", len(keyID), len(spkiKeyID))
			}

			r := receipt
			r.Body.SignatureAlgorithm = tc.alg
			r.Body.KeyID = keyID
			r.Body.SPKIKeyID = spkiKeyID
			msg, err := directSigningMessage(&r.Body)
			if err != nil {
				t.Fatalf("directSigningMessage: %v", err)
			}
			sigBytes, err := sk.SignDeterministic(msg, &mldsa.Options{Context: tc.ctx})
			if err != nil || len(sigBytes) != tc.sigBytes {
				t.Fatalf("SignDeterministic: err=%v len=%d", err, len(sigBytes))
			}
			r.Signature = ReceiptSignature{
				Algorithm: tc.alg,
				KeyID:     keyID,
				Signature: hex.EncodeToString(sigBytes),
			}
			rJSON, _ := json.Marshal(r)

			snap := vec.TrustSnapshot
			snap.Keys = []TrustedKey{{
				KeyID:          keyID,
				SPKIKeyID:      spkiKeyID,
				Algorithm:      tc.alg,
				PublicKey:      pubPEM,
				Revocation:     RevocationGood,
				ValidFromUnix:  snap.IssuedAtUnix - 10,
				ValidUntilUnix: nil,
			}}
			canonSnap, err := CanonicalizeJSON(mustMarshalRaw(t, snap))
			if err != nil {
				t.Fatalf("CanonicalizeJSON: %v", err)
			}
			paeSnap := DSSEPAE(TrustSnapshotPayloadType, canonSnap)
			snapSig, err := sk.SignDeterministic(paeSnap, &mldsa.Options{Context: tc.ctx})
			if err != nil {
				t.Fatalf("sign snapshot: %v", err)
			}
			snapEnvJSON, _ := json.Marshal(SignedTrustSnapshot{
				PayloadType: TrustSnapshotPayloadType,
				Payload:     base64.StdEncoding.EncodeToString(canonSnap),
				Signatures:  []SnapshotSignature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(snapSig)}},
			})
			policy := TrustRootPolicy{
				Threshold: 1,
				RootKeys: []RootKey{{
					KeyID:     keyID,
					Algorithm: tc.alg,
					PublicKey: pubPEM,
				}},
			}
			verifiedSnap, err := VerifySignedTrustSnapshot(snapEnvJSON, policy)
			if err != nil {
				t.Fatalf("VerifySignedTrustSnapshot: %v", err)
			}

			rep, err := VerifyDirect(rJSON, artifact, vec.ExpectedBinding, verifiedSnap, vec.NowUnix)
			if err != nil {
				t.Fatalf("VerifyDirect: %v", err)
			}
			if rep.Disposition != DispositionAccept || !rep.SignatureValid {
				t.Fatalf("expected accept for %s, got disposition=%s reasons=%v", tc.alg, rep.Disposition, rep.Reasons)
			}

			// Fail closed on tampered signature and when unregistered.
			sigBytes[0] ^= 0x01
			r.Signature.Signature = hex.EncodeToString(sigBytes)
			badJSON, _ := json.Marshal(r)
			badRep, err := VerifyDirect(badJSON, artifact, vec.ExpectedBinding, verifiedSnap, vec.NowUnix)
			if err != nil || badRep.SignatureValid || badRep.Disposition != DispositionReject {
				t.Fatalf("expected tampered %s reject, got err=%v rep=%+v", tc.alg, err, badRep)
			}

			RegisterMLDSAVerifier(tc.alg, nil)
			if tc.alg == AlgorithmMLDSA65 {
				defer RegisterMLDSAVerifier(AlgorithmMLDSA65, verifyStdlibMLDSA65)
			} else {
				defer RegisterMLDSAVerifier(AlgorithmMLDSA87, verifyStdlibMLDSA87)
			}
			unregRep, err := VerifyDirect(rJSON, artifact, vec.ExpectedBinding, verifiedSnap, vec.NowUnix)
			if err != nil || unregRep.SignatureValid || unregRep.Disposition != DispositionReject {
				t.Fatalf("expected unregistered %s fail-closed reject, got %+v", tc.alg, unregRep)
			}
		})
	}
}
