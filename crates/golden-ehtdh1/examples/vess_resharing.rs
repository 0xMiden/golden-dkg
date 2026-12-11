//! Reshare both EHTDH1 sharings and open a record from the old epoch.
//!
//! This simulation uses generated Shamir shares and one agreed board order.
//! Nodes must authenticate predecessor state and every dealer's message.
//! Fixed RNG seeds make the example repeatable and are unsafe for deployment.

use std::error::Error;

use golden_core::{FeldmanCommitment, GoldenScalar, ParticipantIndex, Polynomial};
use golden_ehtdh1::{
    derive_vess_context_transition_id, material_from_vess_outputs, Combiner, SealingKey,
};
use golden_rustcrypto::{P256Backend as G, P256Scalar};
use golden_vess::{
    create_reshare_dealing, select_accepted_dealers, CorruptionBounds, OldEpochState, RecipientKey,
    ReshareConfig, ReshareOutput, SharingKind, VessParams, VessSetup,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use zeroize::Zeroizing;

type AppResult<T> = Result<T, Box<dyn Error>>;

fn reshare(
    polynomial: &Polynomial<P256Scalar>,
    kind: SharingKind,
    transition: [u8; 32],
    rng: &mut ChaCha20Rng,
) -> AppResult<(ReshareConfig<G>, Vec<ReshareOutput<G>>)> {
    let commitment = FeldmanCommitment::<G>::commit(polynomial)?;
    let shares = (1..=3)
        .map(|i| {
            let i = ParticipantIndex::new(i)?;
            Ok((i, commitment.public_key_share(i)?))
        })
        .collect::<AppResult<_>>()?;
    let old = OldEpochState::new(2, commitment.public_key(), shares, [1; 32], kind)?;
    let keys = (4..=6)
        .map(|i| Ok((ParticipantIndex::new(i)?, RecipientKey::<G>::generate(rng)?)))
        .collect::<AppResult<Vec<_>>>()?;
    let setup = VessSetup::new(
        VessParams::Compact,
        2,
        keys.iter().map(|(i, k)| (*i, k.public_key())),
    )?;
    let bounds = CorruptionBounds { old: 1, new: 1 };
    let config = ReshareConfig::new(transition, [1; 32], [2; 32], old, setup, bounds)?;
    // The third old member is silent. Both active dealers publish on the final board.
    let board = (1..=2)
        .map(|i| {
            let i = ParticipantIndex::new(i)?;
            let share = Zeroizing::new(polynomial.evaluate(i)?);
            Ok(create_reshare_dealing(i, &share, &config, rng)?)
        })
        .collect::<AppResult<Vec<_>>>()?;
    let accepted = select_accepted_dealers(&config, &board)?;
    let outputs = keys
        .into_iter()
        .map(|(i, key)| key.complete_reshare(&accepted, i))
        .collect::<Result<_, _>>()?;
    Ok((config, outputs))
}

fn main() -> AppResult<()> {
    let mut rng = ChaCha20Rng::from_seed([211; 32]);
    let mut polynomial =
        |secret| Polynomial::random_with_secret(secret, 2, &mut rng).map(Zeroizing::new);
    let key_poly = polynomial(P256Scalar::from_u64(42)?)?;
    let zero_poly = polynomial(P256Scalar::zero())?;
    let sealing_key =
        SealingKey::<G>::new(FeldmanCommitment::<G>::commit(&key_poly)?.public_key())?;
    let message = sealing_key.seal_bytes(&mut rng, b"record sealed before resharing")?;

    let (key_config, keys) = reshare(&key_poly, SharingKind::Key, [3; 32], &mut rng)?;
    // The zero sharing uses its own fresh recipient keys and a derived run ID.
    let (zero_config, zeros) = reshare(
        &zero_poly,
        SharingKind::Zero,
        derive_vess_context_transition_id(&key_config),
        &mut rng,
    )?;
    let materials = keys
        .iter()
        .zip(&zeros)
        .map(|(key, zero)| material_from_vess_outputs(&key_config, key, &zero_config, zero))
        .collect::<Result<Vec<_>, _>>()?;
    let mut shares = Vec::new();
    for material in &materials {
        assert_eq!(material.sealing_key, sealing_key);
        shares.push(material.unsealing_share().decrypt_share(
            &mut rng,
            &material.setup_context,
            &message,
            b"read-context",
        )?);
    }
    let common = &materials[0];
    let opened = Combiner::new(common.public_key_set.clone(), common.setup_context.clone())?
        .combine_exact(&message, b"read-context", &shares[..2])?;
    assert_eq!(opened, b"record sealed before resharing");
    Ok(())
}
