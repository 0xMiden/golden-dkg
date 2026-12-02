use crate::{
    test_group::{Element, Group, Scalar},
    test_support::{board, complete, idx, predecessor, reshare_fixture as fixture},
    vess::Branch,
    SharingKind::{Key, Zero},
    VessParams::{Compact, Test},
    *,
};
use golden_core::{
    reconstruct_secret, FeldmanCommitment, GoldenGroup, GoldenScalar, ParticipantIndex, Polynomial,
    Share,
};
use proptest::prelude::*;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

fn recover<G: VessGroup>(
    accepted: &AcceptedDealings<'_, G>,
    keys: &BTreeMap<ParticipantIndex, RecipientKey<G>>,
) -> Vec<ReshareOutput<G>> {
    keys.iter()
        .map(|(&i, key)| complete(accepted, i, key).unwrap())
        .collect()
}
fn assert_quorums<G: VessGroup>(outputs: &[ReshareOutput<G>], threshold: usize, secret: G::Scalar) {
    for mask in 0usize..1 << outputs.len() {
        if mask.count_ones() as usize == threshold {
            let shares: Vec<_> = outputs
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, o)| o.secret_share().clone())
                .collect();
            assert_eq!(reconstruct_secret(&shares, threshold).unwrap(), secret);
        }
    }
}
// Integer arithmetic gives an oracle independent of the production interpolation.
fn expected_coefficients(
    accepted: &AcceptedDealings<'_, Group>,
    messages: &[ReshareDealing<Group>],
) -> Vec<Element> {
    let xs: Vec<_> = accepted.dealers().map(|i| i64::from(i.get())).collect();
    let mut expected = vec![Group::identity(); accepted.config().recipients().threshold()];
    for &i in &xs {
        let weight = xs.iter().filter(|&&j| j != i).fold(1i64, |w, &j| {
            let denominator = (j - i).rem_euclid(233);
            let inverse = (1..233).find(|&b| denominator * b % 233 == 1).unwrap();
            w * j * inverse % 233
        });
        let message = messages
            .iter()
            .find(|m| i64::from(m.dealer.get()) == i)
            .unwrap();
        for (sum, coefficient) in expected
            .iter_mut()
            .zip(message.dealing.commitment.coefficients())
        {
            *sum = Group::add(sum, &Group::mul(coefficient, &Scalar(weight as u8)));
        }
    }
    expected
}

fn soundness(
    old: &[u32],
    old_t: usize,
    new: &[u32],
    new_t: usize,
    kind: SharingKind,
    order: &[u8],
) {
    let f = fixture::<Group>(old, old_t, new, new_t, Test, kind);
    let messages = board(&f);
    let mut bad = messages[0].clone();
    bad.config_root[0] ^= 1;
    let log: Vec<_> = order
        .iter()
        .map(|&n| {
            if n % 2 == 1 {
                &bad
            } else {
                &messages[n as usize / 2 % messages.len()]
            }
        })
        .chain(&messages)
        .collect();
    let mut seen = BTreeSet::new();
    let expected: Vec<_> = log
        .iter()
        .filter(|m| m.config_root == f.config.root())
        .filter_map(|m| seen.insert(m.dealer).then_some(m.dealer))
        .take(old_t)
        .collect();
    let accepted = select_accepted_dealers(&f.config, log.iter().copied()).unwrap();
    assert_eq!(accepted.dealers().collect::<Vec<_>>(), expected);
    assert_eq!(
        accepted.root(),
        select_accepted_dealers(&f.config, log.iter().copied().chain(&messages))
            .unwrap()
            .root()
    );
    assert!(select_accepted_dealers(
        &f.config,
        std::iter::repeat_n(&messages[0], old_t.saturating_sub(1))
    )
    .is_err());
    let public = aggregate_reshare_public(&accepted).unwrap();
    assert_eq!(
        public.predecessor.public_key(),
        f.config.predecessor().public_key()
    );
    let state = &public.predecessor;
    let checked = OldEpochState::<Group>::new(
        new_t,
        *state.public_key(),
        state.public_shares().clone(),
        state.completion_root(),
        kind,
    )
    .unwrap();
    assert_eq!(state.root(), checked.root());
    let outputs = recover(&accepted, &f.keys);
    let completion = |o: &ReshareOutput<Group>| o.public_output().predecessor.completion_root();
    for output in &outputs {
        assert_eq!(completion(output), state.completion_root());
    }
    let secret = f.old.coefficients()[0];
    let reversed = select_accepted_dealers(&f.config, messages.iter().rev()).unwrap();
    let other = recover(&reversed, &f.keys);
    for (view, outputs) in [(&accepted, &outputs), (&reversed, &other)] {
        let expected = expected_coefficients(view, &messages);
        assert_eq!(
            outputs[0].public_output().commitment.coefficients(),
            expected
        );
        assert_quorums(outputs, new_t, secret);
    }
    if accepted.dealers().ne(reversed.dealers()) {
        assert_ne!(accepted.root(), reversed.root());
    }
    // One changed share in a quorum changes its interpolation at zero.
    // Equal polynomials (including threshold one) cannot produce a split-view failure.
    if let Some(changed) = outputs
        .iter()
        .zip(&other)
        .position(|(a, b)| a.secret_share() != b.secret_share())
    {
        let mut quorum: Vec<_> = std::iter::once(changed)
            .chain((0..outputs.len()).filter(|&i| i != changed))
            .take(new_t)
            .map(|i| outputs[i].secret_share().clone())
            .collect();
        quorum[0] = other[changed].secret_share().clone();
        assert_ne!(reconstruct_secret(&quorum, new_t).unwrap(), secret);
        assert_ne!(completion(&outputs[changed]), completion(&other[changed]));
    }
    // Reuse the completed public state in a second transition with fresh keys.
    let mut rng = ChaCha20Rng::from_seed([83; 32]);
    let keys = test_support::recipient_keys::<Group>(32..32 + new.len().min(3) as u32, &mut rng);
    let next_t = new_t.min(2);
    let setup =
        VessSetup::new(Test, next_t, keys.iter().map(|(&i, k)| (i, k.public_key()))).unwrap();
    let bounds = CorruptionBounds {
        old: f.config.corruption_bounds().new,
        new: (next_t - 1).min(keys.len() - next_t),
    };
    let config = ReshareConfig::new(
        [11; 32],
        [2; 32],
        [3; 32],
        public.predecessor,
        setup,
        bounds,
    )
    .unwrap();
    let next: Vec<_> = outputs
        .iter()
        .map(|o| {
            create_reshare_dealing(
                o.secret_share().participant,
                o.secret_share(),
                &config,
                &mut rng,
            )
            .unwrap()
        })
        .collect();
    let accepted = select_accepted_dealers(&config, &next).unwrap();
    let next_outputs = recover(&accepted, &keys);
    assert_eq!(next_outputs[0].public_output().predecessor.kind(), kind);
    assert_quorums(&next_outputs, next_t, secret);
}

fn check_config(value: &ReshareConfig<Group>) -> Result<ReshareConfig<Group>> {
    let old = &value.predecessor;
    let predecessor = OldEpochState::new(
        old.threshold,
        old.public_key,
        old.public_shares.clone(),
        old.completion_root,
        old.kind,
    )?;
    let new = &value.recipients;
    let recipients = VessSetup::new(new.params, new.threshold, new.recipients.clone())?;
    ReshareConfig::new(
        value.transition_id,
        value.old_epoch,
        value.new_epoch,
        predecessor,
        recipients,
        value.corruption,
    )
}

fn rejection(seed: [u8; 32]) {
    let f = fixture::<Group>(&[1, 2, 3], 2, &[2, 3, 7], 2, Test, Key);
    let c = &f.config;
    let setup = c.recipients();
    let mut rng = ChaCha20Rng::from_seed(seed);
    let dealer = idx(1);
    let share = f.old.evaluate(dealer).unwrap();
    let context = c.dealer_context(dealer);
    let generator = Group::mul_generator(&Scalar(1 + seed[0] % 232));
    let polynomial = Polynomial::from_coefficients(vec![share.value, Scalar(17)]).unwrap();
    let make = |p: &Polynomial<Scalar>, rng: &mut ChaCha20Rng| ReshareDealing {
        dealer,
        config_root: c.root(),
        dealing: encrypt(setup, p, context, rng).unwrap(),
    };
    let a = make(&polynomial, &mut rng);
    let b = make(&polynomial, &mut rng);
    assert_eq!(
        a.dealing.commitment().coefficients(),
        b.dealing.commitment().coefficients()
    );
    assert_ne!(a.dealing.root(), b.dealing.root());
    let rest = board(&f);
    let first = select_accepted_dealers(c, [&a, &rest[1]]).unwrap();
    let second = select_accepted_dealers(c, [&b, &rest[1]]).unwrap();
    assert_ne!(first.root(), second.root());
    let first_public = aggregate_reshare_public(&first).unwrap();
    let second_public = aggregate_reshare_public(&second).unwrap();
    assert_eq!(
        first_public.commitment.coefficients(),
        second_public.commitment.coefficients()
    );
    for field in 0..7 {
        let mut changed = a.clone();
        if field == 6 {
            let mut coefficients = changed.dealing.commitment.coefficients().to_vec();
            coefficients[0] = Group::add(&coefficients[0], &generator);
            changed.dealing.commitment =
                FeldmanCommitment::from_coefficients(coefficients).unwrap();
        } else {
            let branch = changed
                .dealing
                .branches
                .iter_mut()
                .filter(|b| matches!(b, Branch::Seed(_)) == (field == 0))
                .nth(usize::from(seed[2]) % if field == 0 { 3 } else { 2 })
                .unwrap();
            match branch {
                Branch::Seed(bytes) => bytes[0] ^= 1,
                Branch::Masked {
                    polynomial,
                    ciphertext,
                } => match field {
                    1 => polynomial[0] = polynomial[0].add(&Scalar::one()),
                    2 => ciphertext.ephemeral = Group::add(&ciphertext.ephemeral, &generator),
                    3 => ciphertext.shares[0] ^= 1,
                    4 => {
                        ciphertext.shares.pop();
                    }
                    _ => ciphertext.shares.push(0),
                },
            }
        }
        assert_eq!(changed.dealing.compressed, a.dealing.compressed);
        assert_ne!(changed.dealing.root(), a.dealing.root());
        assert!(verify_reshare_dealing(c, &changed).is_err());
        assert!(verify(setup, &changed.dealing, &a.dealing.context()).is_err());
    }
    let wrong_setup = VessSetup::new(Test, 1, setup.recipients().clone()).unwrap();
    assert!(verify(&wrong_setup, &a.dealing, &a.dealing.context()).is_err());
    let mut changed = a.clone();
    changed.config_root[0] ^= 1;
    assert!(verify_reshare_dealing(c, &changed).is_err());
    let mut coefficients = polynomial.coefficients().to_vec();
    coefficients[0] = coefficients[0].add(&Scalar::one());
    let wrong = Polynomial::from_coefficients(coefficients).unwrap();
    changed = make(&wrong, &mut rng);
    assert!(verify(setup, &changed.dealing, &context).is_ok());
    assert!(matches!(
        verify_reshare_dealing(c, &changed),
        Err(Error::PredecessorShareMismatch)
    ));
    let bad_share = Share {
        participant: dealer,
        value: share.value.add(&Scalar::one()),
    };
    let mut before = rng.clone();
    assert!(create_reshare_dealing(dealer, &bad_share, c, &mut rng).is_err());
    assert_eq!(rng.next_u64(), before.next_u64());
    let other = ReshareConfig::new(
        [10; 32],
        [1; 32],
        [2; 32],
        c.predecessor().clone(),
        setup.clone(),
        c.corruption_bounds(),
    )
    .unwrap();
    assert!(verify_reshare_dealing(&other, &a).is_err());
    changed = a.clone();
    changed.config_root = other.root();
    assert!(verify_reshare_dealing(&other, &changed).is_err());
    assert!(complete(&first, idx(2), &f.keys[&idx(3)]).is_err());
    // Threshold-one cases isolate f < t from t <= n - f.
    for old_t in [1, 2] {
        for new_t in [1, 2] {
            let valid = fixture::<Group>(&[1, 2, 3], old_t, &[2, 3, 7], new_t, Compact, Key).config;
            assert_eq!(check_config(&valid).unwrap().root(), valid.root());
            for fault in 0..16 {
                let mut bad = valid.clone();
                match fault {
                    0 => {
                        bad.predecessor.public_key =
                            Group::add(&bad.predecessor.public_key, &generator)
                    }
                    1 => {
                        let point = bad.predecessor.public_shares.get_mut(&idx(3)).unwrap();
                        *point = Group::add(point, &generator);
                    }
                    2 => bad.predecessor.kind = Zero,
                    3 => bad.corruption.old = old_t,
                    4 => bad.corruption.new = new_t,
                    5 => bad.new_epoch = bad.old_epoch,
                    6 => {
                        bad.predecessor.threshold = 3;
                        bad.corruption.old = 1;
                    }
                    7 => {
                        bad.recipients.threshold = 3;
                        bad.corruption.new = 1;
                    }
                    8 => bad.recipients.threshold = usize::MAX,
                    9 => {
                        let key = bad.recipients.recipients[&idx(2)];
                        bad.recipients.recipients.insert(idx(3), key);
                    }
                    10 => {
                        bad.recipients.recipients.insert(idx(3), Group::identity());
                    }
                    11 => {
                        bad.recipients
                            .recipients
                            .insert(idx(233), Group::generator());
                    }
                    12 => bad.recipients.threshold = 0,
                    13 => bad.recipients.recipients.clear(),
                    14 => bad.predecessor.threshold = usize::MAX,
                    _ => bad.corruption.old = usize::MAX,
                }
                assert!(check_config(&bad).is_err(), "fault {fault}");
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn resharing_preserves_the_key_across_topologies_and_board_views(
        old in prop::collection::btree_set(1u32..30, 1..=6), old_size in 0usize..6,
        new in prop::collection::btree_set(1u32..30, 1..=6), new_size in 0usize..6,
        zero in any::<bool>(), order in prop::collection::vec(any::<u8>(), 0..20),
    ) {
        let old_t = 1 + old_size % old.len(); let new_t = 1 + new_size % new.len();
        let old: Vec<_> = old.into_iter().collect();
        let new: Vec<_> = new.into_iter().collect();
        soundness(&old, old_t, &new, new_t, if zero { Zero } else { Key }, &order);
    }

    #[test]
    fn invalid_configs_predecessors_and_proof_responses_are_rejected(seed in any::<[u8; 32]>()) {
        rejection(seed);

    }
}

#[test]
fn topology_edges_preserve_the_key() {
    let cases: &[(&[u32], usize, &[u32], usize)] = &[
        (&[1, 2, 3], 2, &[1, 2, 3], 2),
        (&[1, 2, 3], 2, &[2, 3, 5, 6, 7], 3),
        (&[1, 2, 3, 4, 5], 3, &[8, 9, 10], 2),
        (&[1], 1, &[2, 3, 4], 2),
        (&[1, 2, 3], 2, &[2, 3, 7], 1),
        (&[1, 2, 3], 2, &[1, 2, 3], 3),
    ];
    for &(old, old_t, new, new_t) in cases {
        for kind in [Key, Zero] {
            soundness(old, old_t, new, new_t, kind, &[1, 4, 4, 0]);
        }
    }
}

fn reshare_roundtrip<G: VessGroup>() {
    let fixture = fixture::<G>(&[1, 2, 3], 2, &[2, 3, 7], 2, Compact, Key);
    let config = fixture.config.clone();
    let board = board(&fixture);
    let accepted = select_accepted_dealers(&config, &board).unwrap();
    let outputs = recover(&accepted, &fixture.keys);
    assert_quorums(&outputs, 2, fixture.old.coefficients()[0].clone());
    assert_eq!(
        outputs[0].public_output().predecessor.public_key(),
        fixture.config.predecessor().public_key()
    );
}

#[test]
fn p256_resharing_with_overlap_and_changed_indices() {
    reshare_roundtrip::<golden_rustcrypto::P256Backend>();
}

#[test]
fn little_endian_secp_resharing() {
    type G = golden_halo2curves::golden_group::Secp256k1GoldenGroup;
    assert_eq!(
        <G as GoldenGroup>::Scalar::repr_byte_order(),
        golden_core::FieldByteOrder::LittleEndian
    );
    reshare_roundtrip::<G>();
}

#[test]
fn predecessor_consistency_budget_has_an_exact_boundary() {
    let key = Group::mul_generator(&Scalar(42));
    for (count, accepted) in [(63, true), (64, false), (200, false)] {
        let shares = (1..=count).map(|i| (idx(i), key)).collect();
        let result = OldEpochState::<Group>::new(32, key, shares, [1; 32], Key);
        // 32 * (63 - 32 + 1) = 1024; one extra recipient exceeds the budget.
        assert_eq!(result.is_ok(), accepted);
    }
    assert!(crate::params::validate_predecessor_dimensions(0, 0).is_err());
    assert!(crate::params::validate_predecessor_dimensions(usize::MAX, 3).is_err());
    assert!(crate::params::validate_predecessor_dimensions(1, usize::MAX).is_err());
}

#[test]
fn resharing_target_must_fit_the_next_predecessors_validation_budget() {
    let fixture = fixture::<Group>(&[1, 2, 3], 2, &[1, 2, 3], 2, Test, Key);
    let setup = VessSetup::new(
        Compact,
        32,
        (1..=64).map(|i| (idx(i), Group::mul_generator(&Scalar(i as u8)))),
    )
    .unwrap();
    assert!(matches!(
        ReshareConfig::new(
            [9; 32],
            [1; 32],
            [2; 32],
            fixture.config.predecessor().clone(),
            setup,
            CorruptionBounds { old: 1, new: 31 },
        ),
        Err(Error::InvalidReshareConfiguration)
    ));
}

#[test]
fn expansion_includes_zero_and_backend_buffers_wipe() {
    let mut stream = crate::hash::expand(&[0; 32], 0, &[0; 32]);
    let values: Vec<_> = (0..4096)
        .map(|_| stream.scalar::<Scalar>().unwrap())
        .collect();
    assert!(values.contains(&Scalar::zero()));
    let mut scalar = Scalar(42);
    scalar.zeroize();
    assert_eq!(scalar, Scalar::zero());
    let mut point = Group::generator();
    point.zeroize();
    assert_eq!(point, Group::identity());
}

#[test]
fn predecessor_consistency_accepts_zero_leading_coefficients() {
    // The specification uses degree < t, not degree exactly t-1. Public
    // consistency is separate from the source key generation's security.
    let polynomial =
        Polynomial::from_coefficients(vec![Scalar(42), Scalar(19), Scalar(0)]).unwrap();
    assert_eq!(
        predecessor::<Group>(&polynomial, &[1, 2, 3, 4, 5], Key).threshold(),
        3
    );
}

#[test]
fn worked_polynomial_matches_the_notes_independent_algebra() {
    let old = Polynomial::from_coefficients(vec![Scalar(42), Scalar(19)]).unwrap();
    let predecessor = predecessor::<Group>(&old, &[1, 2, 3, 4], Key);
    assert_eq!(*predecessor.public_key(), Element(100));
    let mut keys = BTreeMap::new();
    for (i, s) in [(2, 31), (3, 57), (5, 89), (6, 113), (7, 149)] {
        let key = RecipientKey::<Group>::from_secret(Scalar(s)).unwrap();
        keys.insert(idx(i), key);
    }
    let setup = VessSetup::new(Test, 3, keys.iter().map(|(&i, k)| (i, k.public_key()))).unwrap();
    let config = ReshareConfig::new(
        [9; 32],
        [1; 32],
        [2; 32],
        predecessor,
        setup,
        CorruptionBounds { old: 1, new: 2 },
    )
    .unwrap();
    let mut rng = ChaCha20Rng::from_seed([89; 32]);
    let mut board = Vec::new();
    for (i, coefficients) in [(1, [61, 101, 202]), (3, [99, 55, 166])] {
        let dealer = idx(i);
        let polynomial = Polynomial::from_coefficients(coefficients.map(Scalar).to_vec()).unwrap();
        let context = config.dealer_context(dealer);
        let dealing = encrypt(config.recipients(), &polynomial, context, &mut rng).unwrap();
        board.push(ReshareDealing {
            dealer,
            config_root: config.root(),
            dealing,
        });
    }
    let accepted = select_accepted_dealers(&config, &board).unwrap();
    let output = aggregate_reshare_public(&accepted).unwrap();
    assert_eq!(
        output.commitment.coefficients(),
        &[Element(100), Element(389), Element(109)]
    );
    for (i, expected) in [(2, 5), (3, 64), (5, 104), (6, 85), (7, 40)] {
        let output = complete(&accepted, idx(i), &keys[&idx(i)]).unwrap();
        assert_eq!(output.secret_share().value, Scalar(expected));
    }
}

#[test]
fn completion_debug_redacts_the_secret_share() {
    let fixture = fixture::<Group>(&[1, 2, 3], 2, &[2, 3, 5], 2, Test, Key);
    let board = board(&fixture);
    let accepted = select_accepted_dealers(&fixture.config, &board).unwrap();
    let output = complete(&accepted, idx(2), &fixture.keys[&idx(2)]).unwrap();
    let debug = format!("{output:?}");
    assert!(debug.ends_with("secret: \"<redacted>\" }"));
    assert!(!debug.contains("Share {"));
}
#[test]
fn setup_recipient_and_branch_work_limits_accept_the_boundary() {
    use golden_rustcrypto::{P256Backend, P256Scalar};
    let entries: Vec<_> = (1..=257)
        .map(|i| {
            let scalar = P256Scalar::from_u64(u64::from(i)).unwrap();
            (idx(i), P256Backend::mul_generator(&scalar))
        })
        .collect();
    assert!(VessSetup::<P256Backend>::new(Compact, 1, entries[..256].iter().copied()).is_ok());
    assert!(VessSetup::<P256Backend>::new(Compact, 1, entries.iter().copied()).is_err());
    // 250 * 250 * 32 = 2,000,000. No preset can express 2,000,001;
    // adding one recipient gives the next case for this threshold, 2,008,000.
    assert!(VessSetup::<P256Backend>::new(Compact, 32, entries[..250].iter().copied()).is_ok());
    assert!(VessSetup::<P256Backend>::new(Compact, 32, entries[..251].iter().copied()).is_err());
}

#[test]
fn secret_owners_wipe_on_drop_and_failed_consuming_completion() {
    use crate::test_group::record_wipes;
    let mut f = fixture::<Group>(&[1], 1, &[2], 1, Test, Key);
    let board = board(&f);
    let accepted = select_accepted_dealers(&f.config, &board).unwrap();
    let recipient = idx(2);
    let key = f.keys.remove(&recipient).unwrap();
    let secret = Scalar(key.secret.to_repr()[0]);
    let output = complete(&accepted, recipient, &key).unwrap();
    assert_eq!(record_wipes(|| drop(key)).1, [secret.0]);
    assert_eq!(record_wipes(|| drop(output)).1, [42]);
    for destination in [recipient, idx(99)] {
        let key = RecipientKey::from_secret(secret).unwrap();
        let (output, wipes) = record_wipes(|| key.complete_reshare(&accepted, destination));
        assert_eq!(output.is_ok(), destination == recipient);
        assert_eq!(wipes.last(), Some(&secret.0));
    }
}
