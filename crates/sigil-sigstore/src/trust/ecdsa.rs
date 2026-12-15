#[cfg(feature = "legacy-public-sigstore-p256")]
use aws_lc_rs::digest::SHA256;
use aws_lc_rs::digest::{Algorithm as DigestAlgorithm, Digest, SHA384};
#[cfg(feature = "legacy-public-sigstore-p256")]
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED};
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED, EcdsaVerificationAlgorithm, ParsedPublicKey,
    UnparsedPublicKey,
};
use const_oid::ObjectIdentifier;
use der::Decode as _;
use der::asn1::UintRef;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

const ID_EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

struct CurveSpec {
    label: &'static str,
    fixed_sig_len: usize,
    digest_len: usize,
    digest_alg: &'static DigestAlgorithm,
    asn1_alg: &'static EcdsaVerificationAlgorithm,
    fixed_alg: &'static EcdsaVerificationAlgorithm,
}

#[cfg(feature = "legacy-public-sigstore-p256")]
const P256_SPEC: CurveSpec = CurveSpec {
    label: "P-256",
    fixed_sig_len: 64,
    digest_len: 32,
    digest_alg: &SHA256,
    asn1_alg: &ECDSA_P256_SHA256_ASN1,
    fixed_alg: &ECDSA_P256_SHA256_FIXED,
};

const P384_SPEC: CurveSpec = CurveSpec {
    label: "P-384",
    fixed_sig_len: 96,
    digest_len: 48,
    digest_alg: &SHA384,
    asn1_alg: &ECDSA_P384_SHA384_ASN1,
    fixed_alg: &ECDSA_P384_SHA384_FIXED,
};

#[derive(der::Sequence)]
struct EcdsaDerSig<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

fn spki_point_and_curve(key_bytes: &[u8]) -> Result<(Vec<u8>, Option<ObjectIdentifier>), String> {
    if key_bytes.first() != Some(&0x30) {
        return Ok((key_bytes.to_vec(), None));
    }
    let spki =
        SubjectPublicKeyInfoOwned::from_der(key_bytes).map_err(|e| format!("SPKI parse: {e}"))?;
    if spki.algorithm.oid != ID_EC_PUBLIC_KEY_OID {
        return Err(format!("unsupported SPKI algorithm {}", spki.algorithm.oid));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| "SPKI EC key missing curve parameter".to_string())?
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| format!("SPKI curve OID parse: {e}"))?;
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "SPKI public key not octet-aligned".to_string())?
        .to_vec();
    Ok((point, Some(curve_oid)))
}

fn select_curve_spec(
    curve_oid: Option<ObjectIdentifier>,
    point_len: usize,
) -> Result<&'static CurveSpec, String> {
    match (curve_oid, point_len) {
        #[cfg(feature = "legacy-public-sigstore-p256")]
        (None | Some(SECP256R1_OID), 33 | 65) => Ok(&P256_SPEC),
        #[cfg(not(feature = "legacy-public-sigstore-p256"))]
        (None | Some(SECP256R1_OID), 33 | 65) => Err(
            "ECDSA P-256 verification is forbidden in sovereign builds (enable legacy-public-sigstore-p256 only behind an explicit gateway derogation)".to_string(),
        ),
        (None | Some(SECP384R1_OID), 49 | 97) => Ok(&P384_SPEC),
        (Some(oid), len) => Err(format!("SPKI curve {oid} mismatches point length {len}")),
        (None, other) => Err(format!("unsupported ECDSA point length: {other}")),
    }
}

/// Verify an ECDSA P-256 or P-384 signature given either an X.509 SPKI DER key
/// or a raw SEC1 point (compressed or uncompressed), supporting both ASN.1 DER
/// and fixed-width raw signatures.
pub(crate) fn verify_ecdsa_spki_or_sec1(
    key_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    let (point, curve_oid) = spki_point_and_curve(key_bytes)?;
    let spec = select_curve_spec(curve_oid, point.len())?;
    let parsed_asn1 = ParsedPublicKey::new(spec.asn1_alg, &point)
        .map_err(|e| format!("{} key parse: {e:?}", spec.label))?;

    let is_der = EcdsaDerSig::from_der(sig_bytes).is_ok();
    if is_der {
        if parsed_asn1.verify_sig(msg, sig_bytes).is_ok() {
            return Ok(());
        }
        if sig_bytes.len() != spec.fixed_sig_len {
            return Err(format!("{} verify: signature mismatch", spec.label));
        }
    }
    if sig_bytes.len() == spec.fixed_sig_len {
        return UnparsedPublicKey::new(spec.fixed_alg, &point)
            .verify(msg, sig_bytes)
            .map_err(|e| format!("{} verify: {e:?}", spec.label));
    }
    Err(format!("{} signature parse failed", spec.label))
}

/// Verify an ASN.1 DER ECDSA signature over a pre-computed message digest
/// (`32`-byte SHA-256 for P-256; `48`-byte SHA-384 for P-384) against an X.509 SPKI DER key.
pub(crate) fn verify_cert_prehash(
    spki_der: &[u8],
    digest: &[u8],
    sig_der: &[u8],
) -> Result<(), String> {
    let (point, curve_oid) = spki_point_and_curve(spki_der)?;
    let spec = match (curve_oid, point.len()) {
        #[cfg(feature = "legacy-public-sigstore-p256")]
        (Some(SECP256R1_OID), 33 | 65) => &P256_SPEC,
        #[cfg(not(feature = "legacy-public-sigstore-p256"))]
        (Some(SECP256R1_OID), 33 | 65) => {
            return Err("ECDSA P-256 verification is forbidden in sovereign builds".to_string());
        }
        (Some(SECP384R1_OID), 49 | 97) => &P384_SPEC,
        (oid, len) => return Err(format!("unsupported issuer SPKI {oid:?} ({len} bytes)")),
    };
    if digest.len() != spec.digest_len {
        return Err(format!(
            "{} prehash digest length {} != {}",
            spec.label,
            digest.len(),
            spec.digest_len
        ));
    }
    if EcdsaDerSig::from_der(sig_der).is_err() {
        return Err(format!(
            "{} DER sig: invalid ASN.1 ECDSA signature",
            spec.label
        ));
    }
    let parsed = ParsedPublicKey::new(spec.asn1_alg, &point)
        .map_err(|e| format!("{} key parse: {e:?}", spec.label))?;
    let imported = Digest::import_less_safe(digest, spec.digest_alg)
        .map_err(|e| format!("{} digest import: {e:?}", spec.label))?;
    parsed
        .verify_digest_sig(&imported, sig_der)
        .map_err(|e| format!("{} verify: {e:?}", spec.label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::digest::{SHA256, digest};
    use aws_lc_rs::encoding::{AsBigEndian, AsDer, EcPublicKeyCompressedBin, PublicKeyX509Der};
    use aws_lc_rs::rand::SystemRandom;
    #[cfg(feature = "legacy-public-sigstore-p256")]
    use aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair as _,
    };

    fn roundtrip_key_and_sig_formats(
        asn1_alg: &'static EcdsaSigningAlgorithm,
        fixed_alg: &'static EcdsaSigningAlgorithm,
        digest_alg: &'static DigestAlgorithm,
        expected_compressed_len: usize,
    ) {
        let rng = SystemRandom::new();
        let asn1_kp = EcdsaKeyPair::generate(asn1_alg).expect("asn1 keypair");
        let fixed_kp =
            EcdsaKeyPair::from_pkcs8(fixed_alg, asn1_kp.to_pkcs8v1().expect("pkcs8").as_ref())
                .expect("same key as fixed");
        let msg = b"aws-lc-rs ecdsa verification probe";
        let sig_asn1 = asn1_kp.sign(&rng, msg).expect("sign asn1");
        let sig_fixed = fixed_kp.sign(&rng, msg).expect("sign fixed");

        let spki: PublicKeyX509Der<'_> = asn1_kp.public_key().as_der().expect("spki");
        let uncompressed = asn1_kp.public_key().as_ref();
        let compressed: EcPublicKeyCompressedBin<'_> =
            asn1_kp.public_key().as_be_bytes().expect("compressed");
        assert_eq!(compressed.as_ref().len(), expected_compressed_len);
        assert_eq!(uncompressed.len(), expected_compressed_len * 2 - 1);

        for key in [spki.as_ref(), uncompressed, compressed.as_ref()] {
            verify_ecdsa_spki_or_sec1(key, msg, sig_asn1.as_ref()).expect("asn1 sig");
            verify_ecdsa_spki_or_sec1(key, msg, sig_fixed.as_ref()).expect("fixed sig");
            assert!(verify_ecdsa_spki_or_sec1(key, b"tampered", sig_asn1.as_ref()).is_err());
            assert!(verify_ecdsa_spki_or_sec1(key, b"tampered", sig_fixed.as_ref()).is_err());
            assert!(verify_ecdsa_spki_or_sec1(key, msg, b"bad-sig").is_err());
        }

        let d = digest(digest_alg, msg);
        verify_cert_prehash(spki.as_ref(), d.as_ref(), sig_asn1.as_ref()).expect("prehash");
        assert!(verify_cert_prehash(spki.as_ref(), &[0u8; 16], sig_asn1.as_ref()).is_err());
        assert!(verify_cert_prehash(uncompressed, d.as_ref(), sig_asn1.as_ref()).is_err());
        assert!(verify_cert_prehash(compressed.as_ref(), d.as_ref(), sig_asn1.as_ref()).is_err());
    }

    #[cfg(feature = "legacy-public-sigstore-p256")]
    #[test]
    fn p256_spki_uncompressed_compressed_and_prehash() {
        roundtrip_key_and_sig_formats(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &SHA256,
            33,
        );
    }

    #[cfg(not(feature = "legacy-public-sigstore-p256"))]
    #[test]
    fn p256_fails_closed_in_sovereign_mode() {
        let rng = SystemRandom::new();
        let p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("p256");
        let msg = b"forbidden curve probe";
        let sig256 = p256.sign(&rng, msg).expect("sig256");
        let spki256 = p256.public_key().as_der().expect("spki256");
        let uncompressed = p256.public_key().as_ref();
        let comp256: EcPublicKeyCompressedBin<'_> =
            p256.public_key().as_be_bytes().expect("comp256");
        for key in [spki256.as_ref(), uncompressed, comp256.as_ref()] {
            assert!(verify_ecdsa_spki_or_sec1(key, msg, sig256.as_ref()).is_err());
        }
        let d256 = digest(&SHA256, msg);
        assert!(verify_cert_prehash(spki256.as_ref(), d256.as_ref(), sig256.as_ref()).is_err());
    }

    #[test]
    fn p384_spki_uncompressed_compressed_and_prehash() {
        roundtrip_key_and_sig_formats(
            &ECDSA_P384_SHA384_ASN1_SIGNING,
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            &SHA384,
            49,
        );
    }

    #[test]
    fn rejects_wrong_curve_and_wrong_digest_length() {
        let rng = SystemRandom::new();
        let p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("p256");
        let p384 = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).expect("p384");
        let msg = b"cross-curve test";
        let sig256 = p256.sign(&rng, msg).expect("sig256");
        let sig384 = p384.sign(&rng, msg).expect("sig384");
        let spki256 = p256.public_key().as_der().expect("spki256");
        let spki384 = p384.public_key().as_der().expect("spki384");
        let comp256: EcPublicKeyCompressedBin<'_> =
            p256.public_key().as_be_bytes().expect("comp256");
        let comp384: EcPublicKeyCompressedBin<'_> =
            p384.public_key().as_be_bytes().expect("comp384");
        assert_eq!(comp256.as_ref().len(), 33);
        assert_eq!(comp384.as_ref().len(), 49);

        assert!(verify_ecdsa_spki_or_sec1(spki256.as_ref(), msg, sig384.as_ref()).is_err());
        assert!(verify_ecdsa_spki_or_sec1(spki384.as_ref(), msg, sig256.as_ref()).is_err());
        assert!(verify_ecdsa_spki_or_sec1(comp256.as_ref(), msg, sig384.as_ref()).is_err());
        assert!(verify_ecdsa_spki_or_sec1(comp384.as_ref(), msg, sig256.as_ref()).is_err());

        let d256 = digest(&SHA256, msg);
        let d384 = digest(&SHA384, msg);
        assert!(verify_cert_prehash(spki256.as_ref(), d384.as_ref(), sig256.as_ref()).is_err());
        assert!(verify_cert_prehash(spki256.as_ref(), d384.as_ref(), sig384.as_ref()).is_err());
        assert!(verify_cert_prehash(spki384.as_ref(), d256.as_ref(), sig384.as_ref()).is_err());
        assert!(verify_cert_prehash(spki384.as_ref(), d256.as_ref(), sig256.as_ref()).is_err());
        assert!(select_curve_spec(Some(SECP256R1_OID), 49).is_err());
        assert!(select_curve_spec(Some(SECP384R1_OID), 33).is_err());
        assert!(verify_ecdsa_spki_or_sec1(&[0x04; 65], msg, sig256.as_ref()).is_err());
        assert!(verify_ecdsa_spki_or_sec1(&[0x04; 10], msg, sig256.as_ref()).is_err());
    }
}
