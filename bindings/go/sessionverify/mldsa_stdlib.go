//go:build go1.27

package sessionverify

import "crypto/mldsa"

const (
	mlDsa65Context = "sigil:receipt:mldsa65:v1"
	mlDsa87Context = "sigil:receipt:mldsa87:v1"
)

func init() {
	RegisterMLDSAVerifier(AlgorithmMLDSA65, verifyStdlibMLDSA65)
	RegisterMLDSAVerifier(AlgorithmMLDSA87, verifyStdlibMLDSA87)
}

func verifyStdlibMLDSA65(algorithm string, rawPublicKey, message, signature []byte) bool {
	if algorithm != AlgorithmMLDSA65 || len(signature) != mlDsa65SignatureLen {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), rawPublicKey)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: mlDsa65Context}) == nil
}

func verifyStdlibMLDSA87(algorithm string, rawPublicKey, message, signature []byte) bool {
	if algorithm != AlgorithmMLDSA87 || len(signature) != mlDsa87SignatureLen {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), rawPublicKey)
	if err != nil {
		return false
	}
	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: mlDsa87Context}) == nil
}
