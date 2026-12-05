use assert_matches::assert_matches;
use ic_crypto_internal_basic_sig_der_utils::subject_public_key_info_der;
use ic_crypto_standalone_sig_verifier::{
    KeyBytesContentType, user_public_key_from_bytes, verify_basic_sig_by_public_key,
};
use ic_crypto_test_utils_reproducible_rng::reproducible_rng;
use ic_types::crypto::{AlgorithmId, CryptoError};
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey};
use rand::Rng;
use simple_asn1::{OID, oid};
use strum::IntoEnumIterator;

#[derive(Clone, Debug)]
struct ParameterSet {
    algorithm_id: AlgorithmId,
    content_type: KeyBytesContentType,
    public_key_len: usize,
    signature_len: usize,
    wycheproof_test_name: wycheproof::mldsa_verify::TestName,
}

const PARAMETER_SETS: [ParameterSet; 3] = [
    ParameterSet {
        algorithm_id: AlgorithmId::MlDsa44,
        content_type: KeyBytesContentType::MlDsa44PublicKeyDer,
        public_key_len: 1312,
        signature_len: 2420,
        wycheproof_test_name: wycheproof::mldsa_verify::TestName::MlDsa44Verify,
    },
    ParameterSet {
        algorithm_id: AlgorithmId::MlDsa65,
        content_type: KeyBytesContentType::MlDsa65PublicKeyDer,
        public_key_len: 1952,
        signature_len: 3309,
        wycheproof_test_name: wycheproof::mldsa_verify::TestName::MlDsa65Verify,
    },
    ParameterSet {
        algorithm_id: AlgorithmId::MlDsa87,
        content_type: KeyBytesContentType::MlDsa87PublicKeyDer,
        public_key_len: 2592,
        signature_len: 4627,
        wycheproof_test_name: wycheproof::mldsa_verify::TestName::MlDsa87Verify,
    },
];

impl ParameterSet {
    fn oid(&self) -> OID {
        match self.algorithm_id {
            AlgorithmId::MlDsa44 => oid!(2, 16, 840, 1, 101, 3, 4, 3, 17),
            AlgorithmId::MlDsa65 => oid!(2, 16, 840, 1, 101, 3, 4, 3, 18),
            AlgorithmId::MlDsa87 => oid!(2, 16, 840, 1, 101, 3, 4, 3, 19),
            _ => unreachable!(),
        }
    }

    /// Returns a DER-encoded public key and a signature on `msg` with the
    /// given context string, made with a fresh key pair.
    fn sign<R: Rng>(&self, msg: &[u8], ctx: &[u8], rng: &mut R) -> (Vec<u8>, Vec<u8>) {
        fn sign_with_params<P: MlDsaParams>(
            seed: [u8; 32],
            msg: &[u8],
            ctx: &[u8],
        ) -> (Vec<u8>, Vec<u8>) {
            let signing_key = SigningKey::<P>::from_seed(&seed.into());
            let signature = signing_key
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .expect("ML-DSA signing failed");
            (
                signing_key.verifying_key().encode().to_vec(),
                signature.encode().to_vec(),
            )
        }

        let mut seed = [0_u8; 32];
        rng.fill_bytes(&mut seed);
        let (public_key, signature) = match self.algorithm_id {
            AlgorithmId::MlDsa44 => sign_with_params::<MlDsa44>(seed, msg, ctx),
            AlgorithmId::MlDsa65 => sign_with_params::<MlDsa65>(seed, msg, ctx),
            AlgorithmId::MlDsa87 => sign_with_params::<MlDsa87>(seed, msg, ctx),
            _ => unreachable!(),
        };
        assert_eq!(public_key.len(), self.public_key_len);
        assert_eq!(signature.len(), self.signature_len);
        let public_key_der =
            subject_public_key_info_der(self.oid(), &public_key).expect("DER encoding failed");
        (public_key_der, signature)
    }
}

#[test]
fn should_pass_wycheproof_test_vectors() {
    for parameter_set in &PARAMETER_SETS {
        let test_set = wycheproof::mldsa_verify::TestSet::load(parameter_set.wycheproof_test_name)
            .expect("Unable to load tests");

        for test_group in test_set.test_groups {
            let public_key = match user_public_key_from_bytes(&test_group.der) {
                Ok((public_key, content_type)) => {
                    assert_eq!(public_key.algorithm_id, parameter_set.algorithm_id);
                    assert_eq!(public_key.key, test_group.pubkey.to_vec());
                    assert_eq!(&content_type, &parameter_set.content_type);
                    public_key
                }
                Err(e) => {
                    assert_matches!(e, CryptoError::MalformedPublicKey { .. });
                    for test in test_group.tests {
                        assert_ne!(
                            test.result,
                            wycheproof::TestResult::Valid,
                            "public key of valid test case {} was rejected",
                            test.tc_id
                        );
                    }
                    continue;
                }
            };

            for test in test_group.tests {
                let accept = verify_basic_sig_by_public_key(
                    parameter_set.algorithm_id,
                    &test.msg,
                    &test.sig,
                    &public_key.key,
                )
                .is_ok();
                let has_empty_context = test.ctx.as_ref().is_none_or(|ctx| ctx.is_empty());

                // Signatures are verified with an empty context string, so a
                // signature made with any other context must be rejected.
                if test.result == wycheproof::TestResult::Valid && has_empty_context {
                    assert!(accept, "test case {} was rejected", test.tc_id);
                } else {
                    assert!(!accept, "test case {} was accepted", test.tc_id);
                }
            }
        }
    }
}

#[test]
fn should_parse_and_verify_signature_with_empty_context() {
    let rng = &mut reproducible_rng();
    let msg = b"\x0Aic-request some request id";

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, signature) = parameter_set.sign(msg, &[], rng);

        let (public_key, content_type) =
            user_public_key_from_bytes(&public_key_der).expect("failed to parse public key");

        assert_eq!(public_key.algorithm_id, parameter_set.algorithm_id);
        assert_eq!(public_key.key.len(), parameter_set.public_key_len);
        assert_eq!(&content_type, &parameter_set.content_type);
        assert_eq!(
            verify_basic_sig_by_public_key(
                parameter_set.algorithm_id,
                msg,
                &signature,
                &public_key.key
            ),
            Ok(())
        );
    }
}

#[test]
fn should_reject_signature_on_other_message() {
    let rng = &mut reproducible_rng();

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, signature) = parameter_set.sign(b"message", &[], rng);
        let (public_key, _) = user_public_key_from_bytes(&public_key_der).unwrap();

        let result = verify_basic_sig_by_public_key(
            parameter_set.algorithm_id,
            b"other message",
            &signature,
            &public_key.key,
        );

        assert_matches!(
            result,
            Err(CryptoError::SignatureVerification { algorithm, .. })
                if algorithm == parameter_set.algorithm_id
        );
    }
}

#[test]
fn should_reject_signature_with_non_empty_context() {
    let rng = &mut reproducible_rng();
    let msg = b"message";

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, signature) = parameter_set.sign(msg, b"context", rng);
        let (public_key, _) = user_public_key_from_bytes(&public_key_der).unwrap();

        let result = verify_basic_sig_by_public_key(
            parameter_set.algorithm_id,
            msg,
            &signature,
            &public_key.key,
        );

        assert_matches!(result, Err(CryptoError::SignatureVerification { .. }));
    }
}

#[test]
fn should_reject_signature_of_wrong_length() {
    let rng = &mut reproducible_rng();
    let msg = b"message";

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, mut signature) = parameter_set.sign(msg, &[], rng);
        let (public_key, _) = user_public_key_from_bytes(&public_key_der).unwrap();
        signature.push(0);

        let result = verify_basic_sig_by_public_key(
            parameter_set.algorithm_id,
            msg,
            &signature,
            &public_key.key,
        );

        assert_matches!(
            result,
            Err(CryptoError::MalformedSignature { algorithm, .. })
                if algorithm == parameter_set.algorithm_id
        );
    }
}

#[test]
fn should_error_on_every_other_algorithm_id() {
    let rng = &mut reproducible_rng();
    let msg = b"message";

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, signature) = parameter_set.sign(msg, &[], rng);
        let (public_key, _) = user_public_key_from_bytes(&public_key_der).unwrap();

        for wrong_algorithm_id in AlgorithmId::iter().filter(|id| *id != parameter_set.algorithm_id)
        {
            let result = verify_basic_sig_by_public_key(
                wrong_algorithm_id,
                msg,
                &signature,
                &public_key.key,
            );

            assert_matches!(
                result,
                Err(CryptoError::AlgorithmNotSupported { algorithm, .. })
                    | Err(CryptoError::SignatureVerification { algorithm, .. })
                    | Err(CryptoError::MalformedPublicKey { algorithm, .. })
                    | Err(CryptoError::MalformedSignature { algorithm, .. })
                    if algorithm == wrong_algorithm_id
            );
        }
    }
}

#[test]
fn should_reject_public_key_of_wrong_length() {
    for parameter_set in &PARAMETER_SETS {
        for len in [
            0,
            parameter_set.public_key_len - 1,
            parameter_set.public_key_len + 1,
        ] {
            let public_key_der = subject_public_key_info_der(parameter_set.oid(), &vec![1; len])
                .expect("DER encoding failed");

            let result = user_public_key_from_bytes(&public_key_der);

            assert_matches!(
                result,
                Err(CryptoError::MalformedPublicKey { algorithm, .. })
                    if algorithm == parameter_set.algorithm_id
            );
        }
    }
}

#[test]
fn should_reject_public_key_that_is_not_canonically_der_encoded() {
    let rng = &mut reproducible_rng();

    for parameter_set in &PARAMETER_SETS {
        let (public_key_der, _) = parameter_set.sign(b"message", &[], rng);
        // SEQUENCE (2-byte long-form length) { SEQUENCE (0x0b) { OID }, ... }
        assert_eq!(&public_key_der[..2], &[0x30, 0x82]);
        assert_eq!(&public_key_der[4..6], &[0x30, 0x0b]);
        let outer_len = u16::from_be_bytes([public_key_der[2], public_key_der[3]]);

        // Encode the length of the AlgorithmIdentifier in long form.
        let mut long_form_length = vec![0x30, 0x82];
        long_form_length.extend_from_slice(&(outer_len + 1).to_be_bytes());
        long_form_length.extend_from_slice(&[0x30, 0x81, 0x0b]);
        long_form_length.extend_from_slice(&public_key_der[6..]);

        // Add a NULL parameter to the AlgorithmIdentifier.
        let mut null_parameter = vec![0x30, 0x82];
        null_parameter.extend_from_slice(&(outer_len + 2).to_be_bytes());
        null_parameter.extend_from_slice(&[0x30, 0x0d]);
        null_parameter.extend_from_slice(&public_key_der[6..17]);
        null_parameter.extend_from_slice(&[0x05, 0x00]);
        null_parameter.extend_from_slice(&public_key_der[17..]);

        // Append trailing data.
        let mut trailing_data = public_key_der.clone();
        trailing_data.push(0);

        for non_canonical_der in [long_form_length, null_parameter, trailing_data] {
            assert_ne!(non_canonical_der, public_key_der);

            let result = user_public_key_from_bytes(&non_canonical_der);

            assert_matches!(result, Err(CryptoError::MalformedPublicKey { .. }));
        }
    }
}
