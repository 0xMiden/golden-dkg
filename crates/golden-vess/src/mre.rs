//! Section 3 multi-recipient encryption, with branch-associated data.

use golden_core::{GoldenGroup, GoldenScalar, ParticipantIndex, TranscriptBuilder, TranscriptRoot};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    hash::{self, Stream},
    Result, VessGroup,
};

#[derive(Clone, Debug)]
pub(crate) struct Ciphertext<G: GoldenGroup> {
    pub(crate) ephemeral: G::Element,
    pub(crate) shares: Vec<u8>,
}

fn pad<G: VessGroup>(
    ad: &TranscriptRoot,
    k: usize,
    recipient: ParticipantIndex,
    public_key: &G::Element,
    ephemeral: &G::Element,
    dh: &G::Element,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut t = hash::transcript(b"enc");
    t.bytes(b"ad", ad);
    t.usize(b"branch", k);
    t.participant(b"recipient", recipient);
    t.element::<G>(b"key", public_key);
    t.element::<G>(b"ephemeral", ephemeral);
    let encoded = Zeroizing::new(G::encode_element(dh));
    t.bytes(b"dh", encoded.as_ref());
    let mut bytes = Zeroizing::new(vec![0; G::Scalar::REPR_BYTES]);
    Stream::new(t.root()).bytes(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn encrypt<G: VessGroup>(
    setup: &crate::VessSetup<G>,
    ad: &TranscriptRoot,
    k: usize,
    beta: &G::Scalar,
    mask: &golden_core::Polynomial<G::Scalar>,
) -> Result<Ciphertext<G>> {
    let ephemeral = G::mul_generator(beta);
    let mut shares = Vec::with_capacity(setup.recipients.len() * G::Scalar::REPR_BYTES);
    for (&recipient, key) in &setup.recipients {
        let dh = Zeroizing::new(G::mul(key, beta));
        let mut bytes = pad::<G>(ad, k, recipient, key, &ephemeral, &dh)?;
        let coordinate = recipient.to_scalar::<G::Scalar>()?;
        let share = evaluate_secret(mask.coefficients(), &coordinate);
        let repr = Zeroizing::new(share.to_repr());
        for (byte, plain) in bytes.iter_mut().zip(repr.as_ref()) {
            *byte ^= plain;
        }
        shares.extend_from_slice(&bytes);
    }
    Ok(Ciphertext { ephemeral, shares })
}

pub(crate) fn decrypt<G: VessGroup>(
    ciphertext: &Ciphertext<G>,
    ad: &TranscriptRoot,
    k: usize,
    recipient: ParticipantIndex,
    position: usize,
    key: &crate::RecipientKey<G>,
) -> Result<G::Scalar> {
    let dh = Zeroizing::new(G::mul(&ciphertext.ephemeral, &key.secret));
    let mut bytes = pad::<G>(
        ad,
        k,
        recipient,
        &key.public_key(),
        &ciphertext.ephemeral,
        &dh,
    )?;
    let start = position
        .checked_mul(G::Scalar::REPR_BYTES)
        .ok_or(crate::Error::DecryptionFailed)?;
    let end = start
        .checked_add(G::Scalar::REPR_BYTES)
        .ok_or(crate::Error::DecryptionFailed)?;
    let encrypted = ciphertext
        .shares
        .get(start..end)
        .ok_or(crate::Error::DecryptionFailed)?;
    for (byte, encrypted) in bytes.iter_mut().zip(encrypted) {
        *byte ^= encrypted;
    }
    let repr = Zeroizing::new(
        <G::Scalar as GoldenScalar>::Repr::try_from(bytes.as_slice())
            .map_err(|_| crate::Error::DecryptionFailed)?,
    );
    Ok(G::Scalar::from_repr(&repr)?)
}

pub(crate) fn append<G: GoldenGroup>(t: &mut TranscriptBuilder, ciphertext: &Ciphertext<G>) {
    t.element::<G>(b"ephemeral", &ciphertext.ephemeral);
    t.usize(
        b"ciphertexts",
        ciphertext.shares.len() / G::Scalar::REPR_BYTES,
    );
    for share in ciphertext.shares.chunks(G::Scalar::REPR_BYTES) {
        t.bytes(b"ciphertext", share);
    }
}

pub(crate) fn replace_secret<S: Zeroize>(value: &mut Zeroizing<S>, next: S) {
    value.zeroize();
    **value = next;
}

pub(crate) fn evaluate_secret<S: GoldenScalar + Zeroize>(
    coefficients: &[S],
    x: &S,
) -> Zeroizing<S> {
    let mut value = Zeroizing::new(S::zero());
    for coefficient in coefficients.iter().rev() {
        let product = Zeroizing::new(value.mul(x));
        let next = product.add(coefficient);
        replace_secret(&mut value, next);
    }
    value
}
