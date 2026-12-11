mod reshare_tests;
mod test_group;
mod test_support;
mod transcript_vectors;
mod wire_tests;

use golden_core::{GoldenScalar, Polynomial};
use golden_rustcrypto::P256Backend;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use subtle::ConstantTimeEq;

use self::test_support::{idx as index, nested, primitive_fixture as fixture};
use crate::{
    hash,
    vess::{self, Branch},
    wire::WireEncode,
    *,
};

pub(super) fn round_trip<G: VessGroup>() -> Vec<u8> {
    let params = VessParams::Compact;
    let (setup, keys, poly) = fixture::<G>(params);
    let mut rng = ChaCha20Rng::from_seed([31; 32]);
    let dealing = encrypt(&setup, &poly, [5; 32], &mut rng).unwrap();
    assert_eq!(dealing.params(), params);
    assert_eq!(dealing.recipient_count(), keys.len());
    assert!(verify(&setup, &dealing, &[5; 32]).is_ok());
    let bytes = dealing.to_nested_wire_bytes();
    let dealing: VessDealing<G> = nested(&bytes).unwrap();
    assert_eq!(dealing.to_nested_wire_bytes(), bytes);
    let verified = verify(&setup, &dealing, &[5; 32]).unwrap();
    for (&i, key) in &keys {
        let share = decrypt(&verified, i, key).unwrap();
        let expected = poly.evaluate(i).unwrap().value;
        assert_eq!(share.value, expected);
        assert!(bool::from(share.value.ct_eq(&expected)));
    }
    assert!(verify(&setup, &dealing, &[6; 32]).is_err());
    assert!(decrypt(&verified, index(1), &keys[&index(3)]).is_err());
    let mut wrong_params = dealing.clone();
    wrong_params.params = VessParams::Test;
    assert!(verify(&setup, &wrong_params, &[5; 32]).is_err());
    let mut wrong_count = dealing.clone();
    wrong_count.recipient_count += 1;
    assert!(verify(&setup, &wrong_count, &[5; 32]).is_err());
    bytes
}

#[test]
fn k256_production_round_trips() {
    round_trip::<golden_rustcrypto::K256Backend>();
}

#[test]
fn halo2_secp_production_round_trips() {
    round_trip::<golden_halo2curves::golden_group::Secp256k1GoldenGroup>();
}

#[test]
fn jubjub_production_round_trips() {
    round_trip::<golden_bls_jubjub::golden_group::JubjubGoldenGroup>();
}

#[test]
fn setup_rejects_duplicate_indices_identity_keys_and_bad_thresholds() {
    use golden_core::GoldenGroup;
    let key = P256Backend::generator();
    for (threshold, recipients) in [
        (1, vec![(index(1), key), (index(1), key)]),
        (1, vec![(index(1), key), (index(2), key)]),
        (1, vec![(index(1), P256Backend::identity())]),
        (0, vec![(index(1), key)]),
        (2, vec![(index(1), key)]),
    ] {
        assert!(VessSetup::<P256Backend>::new(VessParams::Compact, threshold, recipients).is_err());
    }
}

#[test]
fn production_presets_pin_challenge_sizes() {
    let params = VessParams::Compact;
    let (repetitions, selected) = (250, 30);
    assert_eq!(params.repetitions(), repetitions);
    assert_eq!(params.selected(), selected);
    // Check the challenge entropy independently of branch generation.
    let bits: f64 = (0..selected)
        .map(|k| ((repetitions - k) as f64 / (k + 1) as f64).log2())
        .sum();
    assert!(bits >= 128.0);
}

#[test]
fn challenge_subset_has_exact_cardinality_and_canonical_order() {
    let params = VessParams::Compact;
    for seed in 0..64 {
        let subset = hash::subset([seed; 32], params.repetitions(), params.selected()).unwrap();
        assert_eq!(subset.len(), params.selected());
        assert!(subset.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(subset.iter().all(|&k| k < params.repetitions()));
    }
    assert!(hash::subset([0; 32], 5, 0).is_err());
    assert!(hash::subset([0; 32], 5, 6).is_err());
}

#[test]
fn xof_components_wipe_and_reads_are_independent_of_chunking() {
    use sha3::digest::{
        block_api::{Buffer, CoreProxy, ExtendableOutputCore},
        block_buffer::ReadBuffer,
        consts::U136,
    };
    // digest's XOF wrappers own these four components. Each wipes on drop
    // when sha3/zeroize is enabled, including partially consumed buffers.
    fn wipes<T: zeroize::ZeroizeOnDrop>() {}
    type Core = <sha3::Shake256 as CoreProxy>::Core;
    wipes::<Core>();
    wipes::<Buffer<Core>>();
    wipes::<<Core as ExtendableOutputCore>::ReaderCore>();
    wipes::<ReadBuffer<U136>>();

    let mut whole = [0; 300];
    hash::expand(&[0; 32], 0, &[0; 32]).bytes(&mut whole);
    let mut stream = hash::expand(&[0; 32], 0, &[0; 32]);
    let mut chunked = [0; 300];
    let mut offset = 0;
    for size in [0, 8, 23, 1, 104, 0, 137, 27] {
        stream.bytes(&mut chunked[offset..offset + size]);
        offset += size;
    }
    assert_eq!(whole, chunked);
    // Independently computed with Python hashlib.shake_256 over the framed inputs.
    assert_eq!(
        hex::encode(&whole[..64]),
        concat!(
            "7a7c212c348679b2a12e821bf1a84d6d277aa66f7a202cbd8b443ff3edb86ea15",
            "7f46638903e21d3f39294b35baf765df55d9f957c0f440a8b4aacd06ef31e18",
        )
    );
}

#[test]
#[allow(clippy::panic)]
fn invalid_first_selected_branch_does_not_hide_a_valid_later_branch() {
    let (setup, keys, poly) = fixture::<P256Backend>(VessParams::Test);
    let mut rng = ChaCha20Rng::from_seed([49; 32]);
    let original = encrypt(&setup, &poly, [5; 32], &mut rng).unwrap();
    let selected: Vec<_> = original
        .branches
        .iter()
        .enumerate()
        .filter_map(|(i, b)| matches!(b, Branch::Masked { .. }).then_some(i))
        .collect();
    // With the intentionally tiny challenge space, grind an accepting proof
    // containing one bad ciphertext. This exercises decryption after actual
    // public verification, rather than manufacturing a verified wrapper.
    for attempt in 1u32..1000 {
        let mut bad = original.clone();
        if let Branch::Masked { ciphertext, .. } = &mut bad.branches[selected[0]] {
            for (byte, delta) in ciphertext.shares[..4].iter_mut().zip(attempt.to_be_bytes()) {
                *byte ^= delta;
            }
        }
        recompress(&setup, &mut bad);
        if let Ok(verified) = verify(&setup, &bad, &[5; 32]) {
            let share = decrypt(&verified, index(1), &keys[&index(1)]).unwrap();
            assert_eq!(share.value, poly.evaluate(index(1)).unwrap().value);
            return;
        }
    }
    panic!("fixed toy transcript did not produce the expected accepting challenge");
}

fn recompress<G: VessGroup>(setup: &VessSetup<G>, dealing: &mut VessDealing<G>) {
    let ad = hash::associated_data(&setup.root(), &dealing.context());
    let mut t = hash::transcript(b"compress");
    t.bytes(b"ad", &ad);
    for (k, branch) in dealing.branches.iter().enumerate() {
        match branch {
            Branch::Seed(seed) => {
                let (coefficients, ciphertext) = vess::expand_branch(setup, &ad, k, seed).unwrap();
                vess::append_branch::<G>(&mut t, k, &coefficients, &ciphertext);
            }
            Branch::Masked {
                polynomial,
                ciphertext,
            } => {
                let coefficients: Vec<_> = polynomial
                    .iter()
                    .zip(dealing.commitment.coefficients())
                    .map(|(a, c)| G::sub(&G::mul_generator(a), c))
                    .collect();
                vess::append_branch::<G>(&mut t, k, &coefficients, ciphertext);
            }
        }
    }
    dealing.compressed = t.root();
}

#[test]
fn noncanonical_decrypted_scalars_are_skipped_or_fail_when_all_are_bad() {
    use self::test_group::Group;
    let (setup, keys, poly) = fixture::<Group>(VessParams::Test);
    let mut rng = ChaCha20Rng::from_seed([49; 32]);
    let original = encrypt(&setup, &poly, [5; 32], &mut rng).unwrap();
    let ad = hash::associated_data(&setup.root(), &[5; 32]);
    let selected = original.selected(&ad).unwrap();
    let seed_branch = original
        .branches
        .iter()
        .position(|b| matches!(b, Branch::Seed(_)))
        .unwrap();
    for bad_count in [1, selected.len()] {
        let mut bad = original.clone();
        for &k in &selected[..bad_count] {
            if let Branch::Masked { ciphertext, .. } = &mut bad.branches[k] {
                let plain =
                    crate::mre::decrypt(ciphertext, &ad, k, index(1), 0, &keys[&index(1)]).unwrap();
                ciphertext.shares[0] ^= plain.to_repr()[0] ^ 255;
                // The toy field has order 233, so this forces raw >= q.
                assert!(
                    crate::mre::decrypt(ciphertext, &ad, k, index(1), 0, &keys[&index(1)]).is_err()
                );
            }
        }
        let mut found = false;
        for attempt in 0u32..1024 {
            if let Branch::Seed(seed) = &mut bad.branches[seed_branch] {
                seed[..4].copy_from_slice(&attempt.to_be_bytes());
            }
            recompress(&setup, &mut bad);
            if bad.selected(&ad).unwrap() != selected {
                continue;
            }
            let verified = verify(&setup, &bad, &[5; 32]).unwrap();
            let result = decrypt(&verified, index(1), &keys[&index(1)]);
            if bad_count == 1 {
                assert_eq!(
                    result.unwrap().value,
                    poly.evaluate(index(1)).unwrap().value
                );
            } else {
                assert!(matches!(result, Err(Error::DecryptionFailed)));
            }
            found = true;
            break;
        }
        assert!(found, "fixed small challenge search exhausted");
    }
}

fn real_backend_wipes<G: VessGroup>() {
    use zeroize::Zeroize;
    let mut scalar = G::Scalar::from_u64(42).unwrap();
    let mut scalar_bytes = scalar.to_repr();
    scalar.zeroize();
    scalar_bytes.zeroize();
    assert_eq!(scalar, G::Scalar::zero());
    assert!(scalar_bytes.as_ref().iter().all(|&b| b == 0));
    let mut point = G::generator();
    let mut point_bytes = G::encode_element(&point);
    point.zeroize();
    point_bytes.zeroize();
    assert_eq!(point, G::identity());
    assert!(point_bytes.as_ref().iter().all(|&b| b == 0));
    let key = RecipientKey::<G>::from_secret(G::Scalar::one()).unwrap();
    assert_eq!(format!("{key:?}"), "RecipientKey(<redacted>)");
    assert!(RecipientKey::<G>::from_secret(G::Scalar::zero()).is_err());
}

#[test]
fn secret_owners_redact_and_all_real_backend_buffers_wipe() {
    real_backend_wipes::<golden_rustcrypto::P256Backend>();
    real_backend_wipes::<golden_rustcrypto::K256Backend>();
    real_backend_wipes::<golden_halo2curves::golden_group::Secp256k1GoldenGroup>();
    real_backend_wipes::<golden_bls_jubjub::golden_group::JubjubGoldenGroup>();
}

#[test]
fn encryption_rejects_the_wrong_coefficient_count() {
    let (setup, _, _) = fixture::<P256Backend>(VessParams::Test);
    let polynomial =
        Polynomial::from_coefficients(vec![golden_rustcrypto::P256Scalar::one()]).unwrap();
    let mut rng = ChaCha20Rng::from_seed([49; 32]);
    assert!(matches!(
        encrypt(&setup, &polynomial, [5; 32], &mut rng),
        Err(Error::InvalidConfiguration)
    ));
}

#[test]
fn evaluation_wipes_products_overwritten_accumulators_and_result() {
    use self::test_group::{record_wipes, Scalar};
    let ((), wipes) = record_wipes(|| {
        let value = crate::mre::evaluate_secret(&[Scalar(42), Scalar(19), Scalar(7)], &Scalar(3));
        assert_eq!(*value, Scalar(162));
    });
    assert_eq!(wipes, [0, 0, 7, 21, 40, 120, 162]);
}
