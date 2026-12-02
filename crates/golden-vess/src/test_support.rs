//! Shared deterministic VESS fixtures, compiled only for tests.
use crate::*;
use golden_core::{GoldenScalar, ParticipantIndex, Polynomial};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) fn idx(i: u32) -> ParticipantIndex {
    ParticipantIndex::new(i).unwrap()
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
