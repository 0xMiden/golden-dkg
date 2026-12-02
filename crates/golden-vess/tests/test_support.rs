//! Shared deterministic VESS fixtures, compiled only for tests.
use crate::*;
use golden_core::{FeldmanCommitment, GoldenScalar, ParticipantIndex, Polynomial};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) fn idx(i: u32) -> ParticipantIndex {
    ParticipantIndex::new(i).unwrap()
}

pub(crate) fn decode<T: wire::WireMessage>(value: &T) -> Result<T> {
    wire::from_wire_bytes(&wire::to_wire_bytes(value))
}

pub(crate) fn roundtrip<T: wire::WireMessage>(value: &T) -> T {
    let decoded = decode(value).unwrap();
    assert_eq!(wire::to_wire_bytes(&decoded), wire::to_wire_bytes(value));
    decoded
}

pub(crate) fn nested<T: wire::WireDecode>(bytes: &[u8]) -> golden_core::Result<T> {
    let mut reader = golden_core::wire::WireReader::new(bytes);
    let value = T::read_wire(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

pub(crate) fn predecessor<G: VessGroup>(
    polynomial: &Polynomial<G::Scalar>,
    members: &[u32],
    kind: SharingKind,
) -> OldEpochState<G> {
    let commitment = FeldmanCommitment::<G>::commit(polynomial).unwrap();
    let shares = members
        .iter()
        .map(|&i| (idx(i), commitment.public_key_share(idx(i)).unwrap()))
        .collect();
    OldEpochState::new(
        polynomial.coefficients().len(),
        commitment.public_key(),
        shares,
        [1; 32],
        kind,
    )
    .unwrap()
}

#[allow(clippy::type_complexity)]
pub(crate) fn primitive_fixture<G: VessGroup>(
    params: VessParams,
) -> (
    VessSetup<G>,
    BTreeMap<ParticipantIndex, RecipientKey<G>>,
    Zeroizing<Polynomial<G::Scalar>>,
) {
    let mut rng = ChaCha20Rng::from_seed([17; 32]);
    let keys: BTreeMap<_, _> = [1, 3, 7]
        .into_iter()
        .map(|i| (idx(i), RecipientKey::<G>::generate(&mut rng).unwrap()))
        .collect();
    let setup = VessSetup::new(params, 2, keys.iter().map(|(&i, k)| (i, k.public_key()))).unwrap();
    let poly = Zeroizing::new(
        Polynomial::random_with_secret(G::Scalar::from_u64(42).unwrap(), 2, &mut rng).unwrap(),
    );
    (setup, keys, poly)
}

pub(crate) struct Fixture<G: VessGroup> {
    pub(crate) old: Zeroizing<Polynomial<G::Scalar>>,
    pub(crate) keys: BTreeMap<ParticipantIndex, RecipientKey<G>>,
    pub(crate) config: ReshareConfig<G>,
}

pub(crate) fn reshare_fixture<G: VessGroup>(
    old: &[u32],
    old_threshold: usize,
    new: &[u32],
    threshold: usize,
    params: VessParams,
    kind: SharingKind,
) -> Fixture<G> {
    let mut rng = ChaCha20Rng::from_seed([71; 32]);
    let secret = if kind == SharingKind::Zero {
        G::Scalar::zero()
    } else {
        G::Scalar::from_u64(42).unwrap()
    };
    let poly =
        Zeroizing::new(Polynomial::random_with_secret(secret, old_threshold, &mut rng).unwrap());
    let predecessor = predecessor::<G>(&poly, old, kind);
    let keys = recipient_keys::<G>(new.iter().copied(), &mut rng);
    let recipients = VessSetup::new(
        params,
        threshold,
        keys.iter().map(|(&i, k)| (i, k.public_key())),
    )
    .unwrap();
    let bounds = CorruptionBounds {
        old: (old_threshold - 1).min(old.len() - old_threshold),
        new: (threshold - 1).min(new.len() - threshold),
    };
    let config =
        ReshareConfig::new([9; 32], [1; 32], [2; 32], predecessor, recipients, bounds).unwrap();
    Fixture {
        old: poly,
        keys,
        config,
    }
}

pub(crate) fn board<G: VessGroup>(fixture: &Fixture<G>) -> Vec<ReshareDealing<G>> {
    let mut rng = ChaCha20Rng::from_seed([73; 32]);
    fixture
        .config
        .predecessor()
        .public_shares()
        .keys()
        .map(|&i| {
            let share = Zeroizing::new(fixture.old.evaluate(i).unwrap());
            create_reshare_dealing(i, &share, &fixture.config, &mut rng).unwrap()
        })
        .collect()
}

// Simulate separate recipients or board views without reusing a consumed owner.
pub(crate) fn complete<G: VessGroup>(
    accepted: &AcceptedDealings<'_, G>,
    recipient: ParticipantIndex,
    key: &RecipientKey<G>,
) -> Result<ReshareOutput<G>> {
    RecipientKey::from_secret((*key.secret).clone())?.complete_reshare(accepted, recipient)
}

pub(crate) fn recipient_keys<G: VessGroup>(
    indices: impl IntoIterator<Item = u32>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> BTreeMap<ParticipantIndex, RecipientKey<G>> {
    let mut keys: BTreeMap<_, RecipientKey<G>> = BTreeMap::new();
    for i in indices {
        let key = loop {
            let key = RecipientKey::<G>::generate(rng).unwrap();
            if keys
                .values()
                .all(|other| other.public_key() != key.public_key())
            {
                break key;
            }
        };
        keys.insert(idx(i), key);
    }
    keys
}
