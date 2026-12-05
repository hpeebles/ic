//! ML-DSA ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)) public key
//! parsing and signature verification.
//!
//! Signatures are verified with "pure" ML-DSA (not HashML-DSA) and an empty
//! context string. Public keys are DER-encoded SubjectPublicKeyInfo structures
//! as specified in [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), whose
//! subjectPublicKey is the raw FIPS 204 public key encoding.

use crate::KeyBytesContentType;
use ic_crypto_internal_basic_sig_der_utils::{
    PkixAlgorithmIdentifier, subject_public_key_info_der,
};
use ic_types::crypto::{AlgorithmId, CryptoError, CryptoResult};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
    VerifyingKey,
};
use simple_asn1::{OID, oid};

/// The context string with which ML-DSA signatures are verified.
const CONTEXT: &[u8] = &[];

/// Returns the algorithm ID and the content type of a DER-encoded ML-DSA
/// public key with the given algorithm identifier, or `None` if the
/// identifier is not that of an ML-DSA parameter set.
pub(crate) fn algorithm_id_and_content_type(
    pkix_algo_id: &PkixAlgorithmIdentifier,
) -> Option<(AlgorithmId, KeyBytesContentType)> {
    [
        (
            AlgorithmId::MlDsa44,
            KeyBytesContentType::MlDsa44PublicKeyDer,
        ),
        (
            AlgorithmId::MlDsa65,
            KeyBytesContentType::MlDsa65PublicKeyDer,
        ),
        (
            AlgorithmId::MlDsa87,
            KeyBytesContentType::MlDsa87PublicKeyDer,
        ),
    ]
    .into_iter()
    .find(|(algorithm_id, _)| {
        algorithm_oid(*algorithm_id)
            .is_some_and(|oid| *pkix_algo_id == PkixAlgorithmIdentifier::new_with_empty_param(oid))
    })
}

/// The OID of the given ML-DSA parameter set, as assigned by NIST (see
/// [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)).
fn algorithm_oid(algorithm_id: AlgorithmId) -> Option<OID> {
    match algorithm_id {
        AlgorithmId::MlDsa44 => Some(oid!(2, 16, 840, 1, 101, 3, 4, 3, 17)),
        AlgorithmId::MlDsa65 => Some(oid!(2, 16, 840, 1, 101, 3, 4, 3, 18)),
        AlgorithmId::MlDsa87 => Some(oid!(2, 16, 840, 1, 101, 3, 4, 3, 19)),
        _ => None,
    }
}

/// Returns the raw public key contained in `der`, a DER-encoded public key of
/// the ML-DSA parameter set `algorithm_id` whose subjectPublicKey is
/// `public_key`.
///
/// `der` must be the canonical encoding of the key, so that each key has a
/// single DER encoding and hence a single self-authenticating principal.
pub(crate) fn public_key_from_der(
    algorithm_id: AlgorithmId,
    der: &[u8],
    public_key: Vec<u8>,
) -> CryptoResult<Vec<u8>> {
    let malformed = |internal_error: String| CryptoError::MalformedPublicKey {
        algorithm: algorithm_id,
        key_bytes: Some(der.to_vec()),
        internal_error,
    };

    let expected_len = public_key_len(algorithm_id)
        .ok_or_else(|| malformed("Not an ML-DSA algorithm".to_string()))?;
    if public_key.len() != expected_len {
        return Err(malformed(format!(
            "Invalid public key length: expected {expected_len} bytes, got {}",
            public_key.len()
        )));
    }

    let oid = algorithm_oid(algorithm_id)
        .ok_or_else(|| malformed("Not an ML-DSA algorithm".to_string()))?;
    let canonical_der = subject_public_key_info_der(oid, &public_key).map_err(malformed)?;
    if canonical_der != der {
        return Err(malformed(
            "Public key is not canonically DER-encoded".to_string(),
        ));
    }

    Ok(public_key)
}

fn public_key_len(algorithm_id: AlgorithmId) -> Option<usize> {
    match algorithm_id {
        AlgorithmId::MlDsa44 => Some(EncodedVerifyingKey::<MlDsa44>::default().len()),
        AlgorithmId::MlDsa65 => Some(EncodedVerifyingKey::<MlDsa65>::default().len()),
        AlgorithmId::MlDsa87 => Some(EncodedVerifyingKey::<MlDsa87>::default().len()),
        _ => None,
    }
}

/// Verifies the ML-DSA signature `sig` on `msg` under the raw public key
/// `pk`, for the parameter set `algorithm_id`.
pub(crate) fn verify(
    algorithm_id: AlgorithmId,
    msg: &[u8],
    sig: &[u8],
    pk: &[u8],
) -> CryptoResult<()> {
    match algorithm_id {
        AlgorithmId::MlDsa44 => verify_with_params::<MlDsa44>(algorithm_id, msg, sig, pk),
        AlgorithmId::MlDsa65 => verify_with_params::<MlDsa65>(algorithm_id, msg, sig, pk),
        AlgorithmId::MlDsa87 => verify_with_params::<MlDsa87>(algorithm_id, msg, sig, pk),
        algorithm => Err(CryptoError::AlgorithmNotSupported {
            algorithm,
            reason: "Not an ML-DSA algorithm".to_string(),
        }),
    }
}

fn verify_with_params<P: MlDsaParams>(
    algorithm: AlgorithmId,
    msg: &[u8],
    sig: &[u8],
    pk: &[u8],
) -> CryptoResult<()> {
    let encoded_pk =
        EncodedVerifyingKey::<P>::try_from(pk).map_err(|_| CryptoError::MalformedPublicKey {
            algorithm,
            key_bytes: Some(pk.to_vec()),
            internal_error: "Invalid length".to_string(),
        })?;
    let malformed_signature = |internal_error: &str| CryptoError::MalformedSignature {
        algorithm,
        sig_bytes: sig.to_vec(),
        internal_error: internal_error.to_string(),
    };
    let encoded_sig =
        EncodedSignature::<P>::try_from(sig).map_err(|_| malformed_signature("Invalid length"))?;
    let signature = Signature::<P>::decode(&encoded_sig)
        .ok_or_else(|| malformed_signature("Invalid encoding"))?;

    if VerifyingKey::<P>::decode(&encoded_pk).verify_with_context(msg, CONTEXT, &signature) {
        Ok(())
    } else {
        Err(CryptoError::SignatureVerification {
            algorithm,
            public_key_bytes: pk.to_vec(),
            sig_bytes: sig.to_vec(),
            internal_error: "Invalid signature".to_string(),
        })
    }
}
