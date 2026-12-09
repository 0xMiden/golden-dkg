//! Golden DKG to EHTDH1 bridge tests.

#![cfg(any(
    feature = "prototype-bridge",
    feature = "halo2curves-secp256k1",
    feature = "vess-bridge"
))]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use golden_core::{
    complete, create_dealing_with_secret, DealerMessage, DkgConfig, DkgDealing, DkgOutput,
    GoldenGroup, GoldenScalar, IdentityKeyProof, ParticipantIndex, ParticipantRegistry, SessionId,
};
use golden_ehtdh1::{
    derive_context_session_id, material_from_dkg_outputs, Combiner, Error, UnsealingShare,
};
use golden_evrf::prototype::ShareOpeningBackend;
use golden_rustcrypto::{P256Backend, P256Scalar};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

type G = P256Backend;

fn idx(value: u32) -> ParticipantIndex {
    ParticipantIndex::new(value).unwrap()
}

fn scalar(value: u64) -> P256Scalar {
    P256Scalar::from_u64(value).unwrap()
}

fn participants() -> [ParticipantIndex; 3] {
    [idx(1), idx(2), idx(3)]
}

fn identity_secret(participant: ParticipantIndex) -> P256Scalar {
    scalar(100 + u64::from(participant.get()))
}

fn config(session_id: SessionId) -> DkgConfig<G> {
    config_with_identity_offset(session_id, 0)
}

fn config_with_identity_offset(session_id: SessionId, offset: u64) -> DkgConfig<G> {
    let registry = ParticipantRegistry::new(
        participants()
            .iter()
            .map(|participant| {
                let identity_secret = scalar(100 + offset + u64::from(participant.get()));
                (
                    *participant,
                    G::mul_generator(&identity_secret),
                    IdentityKeyProof::prove(&identity_secret).unwrap(),
                )
            })
            .collect(),
    )
    .unwrap();
    DkgConfig::new(2, session_id, scalar(77), registry).unwrap()
}

fn dealings(
    config: &DkgConfig<G>,
    rng: &mut ChaCha20Rng,
    secret_for_dealer: impl Fn(ParticipantIndex) -> P256Scalar,
) -> BTreeMap<ParticipantIndex, DkgDealing<G>> {
    config
        .registry
        .indexes()
        .map(|dealer| {
            let dealing = create_dealing_with_secret::<G, ShareOpeningBackend>(
                dealer,
                &identity_secret(dealer),
                secret_for_dealer(dealer),
                config,
                rng,
            )
            .unwrap();
            (dealer, dealing)
        })
        .collect()
}

fn peer_dealings(
    receiver: ParticipantIndex,
    dealings: &BTreeMap<ParticipantIndex, DkgDealing<G>>,
) -> BTreeMap<ParticipantIndex, DealerMessage<G>> {
    dealings
        .iter()
        .filter_map(|(dealer, dealing)| {
            (*dealer != receiver).then_some((*dealer, dealing.message.clone()))
        })
        .collect()
}

fn outputs(
    config: &DkgConfig<G>,
    rng: &mut ChaCha20Rng,
    secret_for_dealer: impl Fn(ParticipantIndex) -> P256Scalar,
) -> BTreeMap<ParticipantIndex, DkgOutput<G>> {
    let dealings = dealings(config, rng, secret_for_dealer);
    config
        .registry
        .indexes()
        .map(|receiver| {
            let output = complete::<G, ShareOpeningBackend>(
                receiver,
                &identity_secret(receiver),
                dealings.get(&receiver).unwrap(),
                &peer_dealings(receiver, &dealings),
                config,
            )
            .unwrap();
            (receiver, output)
        })
        .collect()
}

#[test]
fn golden_outputs_open_ehtdh1_payload() {
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let decryption_config = config(SessionId([42u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(20 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());
    let epoch = [8u8; 32];
    let materials = participants()
        .iter()
        .map(|participant| {
            (
                *participant,
                material_from_dkg_outputs(
                    &decryption_config,
                    decryption_outputs.get(participant).unwrap(),
                    &context_config,
                    context_outputs.get(participant).unwrap(),
                    epoch,
                )
                .unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let first = materials.get(&idx(1)).unwrap();
    let mut seal_rng = ChaCha20Rng::from_seed([2u8; 32]);
    let message = first
        .sealing_key
        .seal_bytes_with_associated_data(&mut seal_rng, b"vault payload", b"ad")
        .unwrap();
    let mut share_rng = ChaCha20Rng::from_seed([3u8; 32]);
    let shares = materials
        .values()
        .map(|material| {
            UnsealingShare::new(material.secret_share.clone())
                .decrypt_share(&mut share_rng, &material.setup_context, &message, b"dc")
                .unwrap()
        })
        .collect::<Vec<_>>();

    let opened = Combiner::new(first.public_key_set.clone(), first.setup_context.clone())
        .unwrap()
        .combine_exact(&message, b"dc", &shares[..2])
        .unwrap();

    assert_eq!(opened, b"vault payload");
}

#[cfg(feature = "vess-bridge")]
#[test]
fn vess_resharing_opens_old_records_with_a_larger_committee() {
    use golden_ehtdh1::{derive_vess_context_transition_id, material_from_vess_outputs};
    use golden_vess::{
        create_reshare_dealing, select_accepted_dealers, CorruptionBounds, OldEpochState,
        RecipientKey, ReshareConfig, SharingKind, VessParams, VessSetup,
    };
    use zeroize::{Zeroize, Zeroizing};

    let mut rng = ChaCha20Rng::from_seed([137; 32]);
    let old_key_config = config(SessionId([151; 32]));
    let old_zero_config = config(derive_context_session_id(old_key_config.session_id));
    let old_keys = outputs(&old_key_config, &mut rng, |i| {
        scalar(20 + u64::from(i.get()))
    });
    let old_zeros = outputs(&old_zero_config, &mut rng, |_| P256Scalar::zero());
    let mut old = BTreeMap::new();
    for i in participants() {
        let material = material_from_dkg_outputs(
            &old_key_config,
            &old_keys[&i],
            &old_zero_config,
            &old_zeros[&i],
            [1; 32],
        )
        .unwrap();
        old.insert(i, Zeroizing::new(material));
    }
    let message = old[&idx(1)]
        .sealing_key
        .seal_bytes_with_associated_data(&mut rng, b"record sealed before resharing", b"record-id")
        .unwrap();

    let new_indices = [2, 3, 5, 6, 7].map(idx);
    let bounds = CorruptionBounds { old: 1, new: 2 };
    let mut transition = [153; 32];
    let mut runs = Vec::new();
    for (kind, old_config, old_outputs) in [
        (SharingKind::Key, &old_key_config, &old_keys),
        (SharingKind::Zero, &old_zero_config, &old_zeros),
    ] {
        let keys: BTreeMap<_, _> = new_indices
            .into_iter()
            .map(|i| (i, RecipientKey::<G>::generate(&mut rng).unwrap()))
            .collect();
        let setup = VessSetup::new(
            VessParams::Compact,
            3,
            keys.iter().map(|(&i, k)| (i, k.public_key())),
        )
        .unwrap();
        let predecessor =
            OldEpochState::from_dkg_output(old_config, &old_outputs[&idx(1)], kind).unwrap();
        let config =
            ReshareConfig::new(transition, [1; 32], [2; 32], predecessor, setup, bounds).unwrap();
        transition = derive_vess_context_transition_id(&config);
        // The second old member is silent in both finalized boards.
        let board: Vec<_> = [idx(1), idx(3)]
            .into_iter()
            .map(|i| {
                create_reshare_dealing(i, &old_outputs[&i].secret_share, &config, &mut rng).unwrap()
            })
            .collect();
        let accepted = select_accepted_dealers(&config, &board).unwrap();
        let outputs: BTreeMap<_, _> = keys
            .into_iter()
            .map(|(i, key)| (i, key.complete_reshare(&accepted, i).unwrap()))
            .collect();
        runs.push((config, outputs));
    }
    let (zero_config, zero_outputs) = runs.pop().unwrap();
    let (key_config, key_outputs) = runs.pop().unwrap();
    let mut new = BTreeMap::new();
    for i in new_indices {
        let material = material_from_vess_outputs(
            &key_config,
            &key_outputs[&i],
            &zero_config,
            &zero_outputs[&i],
        )
        .unwrap();
        new.insert(i, material);
    }
    let first = &new[&idx(2)];
    let context = &first.setup_context;
    // Pin both inputs and the joint-config digest in this complete bridge run.
    // The joint digest was checked separately with Python hashlib.sha256 over
    // the prefix, length-prefixed role and the two length-framed root fields.
    let roots = [key_config.root(), zero_config.root(), context.registry_root].map(|root| {
        root.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    });
    assert_eq!(
        roots,
        [
            "238c5dd659ade69184c166780f62861bea48b1e2558ec4d9e34458def8e462e3",
            "5c691feb320b599e8d91c1fba84d590d3ee40a0d8d8a163587244992ad992c09",
            "ebb36e8cceac492cb7c47df775173bded4e07cb6fb34796f7557c4b42ef11104",
        ]
    );
    assert_eq!(
        golden_ehtdh1::wire::to_wire_bytes(&old[&idx(1)].sealing_key),
        golden_ehtdh1::wire::to_wire_bytes(&first.sealing_key)
    );
    assert_eq!((context.threshold, context.epoch), (3, [2; 32]));
    assert_eq!(context.decryption_session_id, SessionId(key_config.root()));
    assert_eq!(
        context.context_session_id,
        derive_context_session_id(context.decryption_session_id)
    );
    assert_ne!(context.root(), old[&idx(1)].setup_context.root());
    assert!(new
        .values()
        .all(|material| material.setup_context.root() == context.root()));

    let shares: Vec<_> = new
        .values()
        .map(|material| {
            material
                .unsealing_share()
                .decrypt_share(&mut rng, &material.setup_context, &message, b"read-context")
                .unwrap()
        })
        .collect();
    let combiner = Combiner::new(first.public_key_set.clone(), context.clone()).unwrap();
    for quorum in shares.windows(3) {
        assert_eq!(
            combiner
                .combine_exact(&message, b"read-context", quorum)
                .unwrap(),
            b"record sealed before resharing"
        );
    }
    let old_member = &old[&idx(2)];
    let old_share = old_member
        .unsealing_share()
        .decrypt_share(
            &mut rng,
            &old_member.setup_context,
            &message,
            b"read-context",
        )
        .unwrap();
    let mixed = [old_share, shares[1].clone(), shares[2].clone()];
    assert!(combiner
        .combine_exact(&message, b"read-context", &mixed)
        .is_err());
    assert!(combiner
        .combine_exact(&message, b"another-context", &shares[..3])
        .is_err());

    let key = &key_outputs[&idx(2)];
    let zero = &zero_outputs[&idx(2)];
    let assert_error = |kc: &ReshareConfig<G>, ko, zc: &ReshareConfig<G>, zo, expected| {
        assert!(matches!(material_from_vess_outputs(kc,ko,zc,zo),
            Err(Error::InvalidBridge(reason)) if reason == expected));
    };
    assert_error(
        &key_config,
        key,
        &zero_config,
        &zero_outputs[&idx(3)],
        "VESS local participant mismatch",
    );
    assert_error(
        &zero_config,
        zero,
        &key_config,
        key,
        "VESS sharing role mismatch",
    );
    let variant = |config: &ReshareConfig<G>, transition, epoch| {
        ReshareConfig::new(
            transition,
            config.old_epoch(),
            epoch,
            config.predecessor().clone(),
            config.recipients().clone(),
            config.corruption_bounds(),
        )
        .unwrap()
    };
    let sibling = variant(&key_config, [154; 32], [2; 32]);
    let sibling_zero = variant(
        &zero_config,
        derive_vess_context_transition_id(&sibling),
        [2; 32],
    );
    let wrong_zero = variant(&zero_config, [155; 32], [2; 32]);
    let wrong_epoch = variant(&zero_config, zero_config.transition_id(), [3; 32]);
    for (kc, zc, error) in [
        (&sibling, &zero_config, "VESS context transition mismatch"),
        (&key_config, &wrong_zero, "VESS context transition mismatch"),
        (&sibling, &sibling_zero, "VESS output mismatch"),
        (&key_config, &wrong_epoch, "VESS epoch mismatch"),
    ] {
        assert_error(kc, key, zc, zero, error);
    }

    let old = zero_config.predecessor();
    let recipients = zero_config.recipients();
    let old_faults = CorruptionBounds { old: 0, ..bounds };
    let new_faults = CorruptionBounds { new: 1, ..bounds };
    let reused = "VESS encryption key reused across runs";
    for (old_t, old_n, new_t, new_n, faults, reuse, error) in [
        (1, 3, 3, 5, old_faults, 0, "VESS threshold mismatch"),
        (2, 3, 2, 5, new_faults, 0, "VESS threshold mismatch"),
        (2, 2, 3, 5, old_faults, 0, "VESS participant set mismatch"),
        (2, 3, 3, 4, new_faults, 0, "VESS participant set mismatch"),
        (2, 3, 3, 5, old_faults, 0, "VESS corruption bounds mismatch"),
        (2, 3, 3, 5, bounds, 1, reused),
        (2, 3, 3, 5, bounds, 2, reused),
    ] {
        let shares = old
            .public_shares()
            .iter()
            .take(old_n)
            .map(|(&i, point)| (i, if old_t == 1 { G::identity() } else { *point }))
            .collect();
        let registry = if reuse == 0 {
            recipients
        } else {
            key_config.recipients()
        };
        let mut keys: Vec<_> = registry
            .recipients()
            .values()
            .copied()
            .take(new_n)
            .collect();
        if reuse == 2 {
            keys.rotate_left(1);
        }
        let predecessor = OldEpochState::<G>::new(
            old_t,
            G::identity(),
            shares,
            old.completion_root(),
            SharingKind::Zero,
        )
        .unwrap();
        let setup = VessSetup::new(
            VessParams::Compact,
            new_t,
            new_indices.into_iter().zip(keys),
        )
        .unwrap();
        let config = ReshareConfig::new(
            zero_config.transition_id(),
            zero_config.old_epoch(),
            zero_config.new_epoch(),
            predecessor,
            setup,
            faults,
        )
        .unwrap();
        assert_error(&key_config, key, &config, zero, error);
    }

    let mut incomplete_dkg = old_keys[&idx(1)].clone();
    incomplete_dkg.secret_share.zeroize();
    incomplete_dkg.public_key_shares.remove(&idx(3));
    assert!(matches!(
        OldEpochState::from_dkg_output(&old_key_config, &incomplete_dkg, SharingKind::Key),
        Err(golden_vess::Error::InvalidPredecessor)
    ));

    let mut local = first.unsealing_share();
    local.zeroize();
    let erased = local
        .decrypt_share(&mut rng, context, &message, b"read-context")
        .unwrap();
    assert!(combiner
        .combine_exact(
            &message,
            b"read-context",
            &[erased, shares[1].clone(), shares[2].clone()]
        )
        .is_err());
    let mut material = material_from_vess_outputs(&key_config, key, &zero_config, zero).unwrap();
    material.zeroize();
    assert!(bool::from(material.secret_share.decryption.is_zero()));
    assert!(bool::from(material.secret_share.context.is_zero()));
}

#[test]
fn bridge_rejects_nonzero_context_sharing() {
    let mut rng = ChaCha20Rng::from_seed([4u8; 32]);
    let decryption_config = config(SessionId([43u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(30 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| scalar(1));

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [9u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("zero-sharing public key is not identity")
    );
}

#[test]
fn bridge_rejects_identity_decryption_public_key() {
    let mut rng = ChaCha20Rng::from_seed([10u8; 32]);
    let decryption_config = config(SessionId([49u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |_| P256Scalar::zero());
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [15u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("decryption public key is identity")
    );
}

#[test]
fn bridge_requires_derived_context_session() {
    let mut rng = ChaCha20Rng::from_seed([5u8; 32]);
    let decryption_config = config(SessionId([44u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let wrong_context_config = config(SessionId([99u8; 32]));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(40 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &wrong_context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [10u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("context session mismatch")
    );
}

#[test]
fn bridge_rejects_threshold_mismatch() {
    let mut rng = ChaCha20Rng::from_seed([6u8; 32]);
    let decryption_config = config(SessionId([45u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let mut wrong_context_config = context_config.clone();
    wrong_context_config.threshold = 3;
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(50 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &wrong_context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [11u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("threshold mismatch")
    );
}

#[test]
fn bridge_rejects_registry_root_mismatch() {
    let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
    let decryption_config = config(SessionId([46u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let wrong_context_config = config_with_identity_offset(
        derive_context_session_id(decryption_config.session_id),
        1_000,
    );
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(60 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &wrong_context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [12u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("registry root mismatch")
    );
}

#[test]
fn bridge_rejects_local_participant_mismatch() {
    let mut rng = ChaCha20Rng::from_seed([8u8; 32]);
    let decryption_config = config(SessionId([47u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(70 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());

    let result = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &context_config,
        context_outputs.get(&idx(2)).unwrap(),
        [13u8; 32],
    );

    assert_eq!(
        result.unwrap_err(),
        Error::InvalidBridge("local participant mismatch")
    );
}

#[test]
fn dkg_transcript_roots_affect_setup_context_root() {
    let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
    let decryption_config = config(SessionId([48u8; 32]));
    let context_config = config(derive_context_session_id(decryption_config.session_id));
    let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
        scalar(80 + u64::from(dealer.get()))
    });
    let context_outputs = outputs(&context_config, &mut rng, |_| P256Scalar::zero());
    let material = material_from_dkg_outputs(
        &decryption_config,
        decryption_outputs.get(&idx(1)).unwrap(),
        &context_config,
        context_outputs.get(&idx(1)).unwrap(),
        [14u8; 32],
    )
    .unwrap();
    let original = material.setup_context.root();
    let mut changed_decryption = material.setup_context.clone();
    changed_decryption.decryption_transcript_root[0] ^= 1;
    let mut changed_context = material.setup_context.clone();
    changed_context.context_transcript_root[0] ^= 1;

    assert_ne!(changed_decryption.root(), original);
    assert_ne!(changed_context.root(), original);
}

#[cfg(feature = "halo2curves-secp256k1")]
mod secp_secq {
    use std::collections::BTreeMap;

    use golden_core::{
        complete, create_dealing_with_secret, DealerMessage, DkgConfig, DkgDealing, DkgOutput,
        GoldenGroup, GoldenScalar, IdentityKeyProof, ParticipantIndex, ParticipantRegistry,
        SessionId,
    };
    use golden_ehtdh1::{
        derive_context_session_id, material_from_dkg_outputs, Combiner, UnsealingShare,
    };
    use golden_evrf::paper::secp_secq::SecpSecqBackend;
    use golden_halo2curves::golden_group::{Secp256k1GoldenGroup, Secp256k1Scalar};
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    type PaperGroup = Secp256k1GoldenGroup;

    fn idx(value: u32) -> ParticipantIndex {
        ParticipantIndex::new(value).unwrap()
    }

    fn scalar(value: u64) -> Secp256k1Scalar {
        Secp256k1Scalar::from_u64(value).unwrap()
    }

    fn participants() -> [ParticipantIndex; 2] {
        [idx(1), idx(2)]
    }

    fn identity_secret(participant: ParticipantIndex) -> Secp256k1Scalar {
        scalar(100 + u64::from(participant.get()))
    }

    fn config(session_id: SessionId, threshold: usize) -> DkgConfig<PaperGroup> {
        let registry = ParticipantRegistry::new(
            participants()
                .iter()
                .map(|participant| {
                    let identity_secret = identity_secret(*participant);
                    (
                        *participant,
                        PaperGroup::mul_generator(&identity_secret),
                        IdentityKeyProof::prove(&identity_secret).unwrap(),
                    )
                })
                .collect(),
        )
        .unwrap();
        DkgConfig::new(threshold, session_id, scalar(77), registry).unwrap()
    }

    fn dealings(
        config: &DkgConfig<PaperGroup>,
        rng: &mut ChaCha20Rng,
        secret_for_dealer: impl Fn(ParticipantIndex) -> Secp256k1Scalar,
    ) -> BTreeMap<ParticipantIndex, DkgDealing<PaperGroup>> {
        config
            .registry
            .indexes()
            .map(|dealer| {
                let dealing = create_dealing_with_secret::<PaperGroup, SecpSecqBackend>(
                    dealer,
                    &identity_secret(dealer),
                    secret_for_dealer(dealer),
                    config,
                    rng,
                )
                .unwrap();
                (dealer, dealing)
            })
            .collect()
    }

    fn peer_dealings(
        receiver: ParticipantIndex,
        dealings: &BTreeMap<ParticipantIndex, DkgDealing<PaperGroup>>,
    ) -> BTreeMap<ParticipantIndex, DealerMessage<PaperGroup>> {
        dealings
            .iter()
            .filter_map(|(dealer, dealing)| {
                (*dealer != receiver).then_some((*dealer, dealing.message.clone()))
            })
            .collect()
    }

    fn outputs(
        config: &DkgConfig<PaperGroup>,
        rng: &mut ChaCha20Rng,
        secret_for_dealer: impl Fn(ParticipantIndex) -> Secp256k1Scalar,
    ) -> BTreeMap<ParticipantIndex, DkgOutput<PaperGroup>> {
        let dealings = dealings(config, rng, secret_for_dealer);
        config
            .registry
            .indexes()
            .map(|receiver| {
                let output = complete::<PaperGroup, SecpSecqBackend>(
                    receiver,
                    &identity_secret(receiver),
                    dealings.get(&receiver).unwrap(),
                    &peer_dealings(receiver, &dealings),
                    config,
                )
                .unwrap();
                (receiver, output)
            })
            .collect()
    }

    /// Open one sealed payload with every contiguous quorum of `threshold` shares.
    fn assert_paper_backend_outputs_open_ehtdh1_payload(threshold: usize) {
        let mut rng = ChaCha20Rng::from_seed([11u8; 32]);
        let decryption_config = config(SessionId([55u8; 32]), threshold);
        let context_config = config(
            derive_context_session_id(decryption_config.session_id),
            threshold,
        );
        let decryption_outputs = outputs(&decryption_config, &mut rng, |dealer| {
            scalar(60 + u64::from(dealer.get()))
        });
        let context_outputs = outputs(&context_config, &mut rng, |_| Secp256k1Scalar::zero());
        let materials = participants()
            .iter()
            .map(|participant| {
                (
                    *participant,
                    material_from_dkg_outputs(
                        &decryption_config,
                        decryption_outputs.get(participant).unwrap(),
                        &context_config,
                        context_outputs.get(participant).unwrap(),
                        [12u8; 32],
                    )
                    .unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let first = materials.get(&idx(1)).unwrap();
        let mut seal_rng = ChaCha20Rng::from_seed([13u8; 32]);
        let message = first
            .sealing_key
            .seal_bytes(&mut seal_rng, b"paper")
            .unwrap();
        let mut share_rng = ChaCha20Rng::from_seed([14u8; 32]);
        let shares = materials
            .values()
            .map(|material| {
                UnsealingShare::new(material.secret_share.clone())
                    .decrypt_share(&mut share_rng, &material.setup_context, &message, b"dc")
                    .unwrap()
            })
            .collect::<Vec<_>>();

        let combiner =
            Combiner::new(first.public_key_set.clone(), first.setup_context.clone()).unwrap();
        for quorum in shares.windows(threshold) {
            let opened = combiner.combine_exact(&message, b"dc", quorum).unwrap();
            assert_eq!(opened, b"paper");
        }
    }

    #[test]
    #[ignore = "slow: proves paper Secp/Secq eVRF dealings"]
    fn paper_backend_outputs_open_ehtdh1_payload() {
        assert_paper_backend_outputs_open_ehtdh1_payload(2);
    }

    #[test]
    #[ignore = "slow: proves paper Secp/Secq eVRF dealings"]
    fn paper_backend_threshold_one_outputs_open_ehtdh1_payload() {
        assert_paper_backend_outputs_open_ehtdh1_payload(1);
    }
}
