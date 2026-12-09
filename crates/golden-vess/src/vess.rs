//! Public setup, dealing verification, and local share recovery.

use std::{collections::BTreeMap, fmt};

use golden_core::{
    FeldmanCommitment, GoldenScalar, ParticipantIndex, Polynomial, Share, TranscriptRoot,
};
#[cfg(feature = "parallel")]
use p3_maybe_rayon::prelude::*;
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    hash, mre,
    params::{coordinates, validate_dimensions, MAX_RECIPIENTS},
    Error, Result, VessGroup, VessParams,
};

/// A fresh recipient encryption secret. Generate one for each run.
///
/// The owner wipes its scalar on drop. It deliberately has no `Clone` or
/// secret serialization API. Authentication and cross-run key freshness are
/// caller responsibilities.
pub struct RecipientKey<G: VessGroup> {
    pub(crate) secret: Zeroizing<G::Scalar>,
}

impl<G: VessGroup> fmt::Debug for RecipientKey<G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecipientKey(<redacted>)")
    }
}

impl<G: VessGroup> RecipientKey<G> {
    /// Generate a nonzero encryption key using the caller's secure RNG.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Result<Self> {
        for _ in 0..128 {
            let secret = Zeroizing::new(G::Scalar::random(rng));
            if !bool::from(secret.is_zero()) {
                return Ok(Self { secret });
            }
        }
        Err(Error::SamplingFailed)
    }

    /// Import a fresh nonzero scalar from trusted local key generation.
    pub fn from_secret(secret: G::Scalar) -> Result<Self> {
        let secret = Zeroizing::new(secret);
        if bool::from(secret.is_zero()) {
            return Err(Error::RecipientKeyMismatch);
        }
        Ok(Self { secret })
    }

    /// Public key for authenticated registration.
    pub fn public_key(&self) -> G::Element {
        G::mul_generator(&self.secret)
    }
}

/// Public recipient-key registration, authenticated by the consuming node.
#[derive(Clone, Debug)]
pub struct EpochEncryptionKey<G: VessGroup> {
    pub(crate) run: TranscriptRoot,
    pub(crate) participant: ParticipantIndex,
    pub(crate) key: G::Element,
}

impl<G: VessGroup> EpochEncryptionKey<G> {
    /// Validate a public registration. The node checks its sender and run ID.
    pub fn new(
        run: TranscriptRoot,
        participant: ParticipantIndex,
        key: G::Element,
    ) -> crate::Result<Self> {
        if bool::from(participant.to_scalar::<G::Scalar>()?.is_zero())
            || bool::from(G::is_identity(&key))
        {
            return Err(crate::Error::InvalidConfiguration);
        }
        Ok(Self {
            run,
            participant,
            key,
        })
    }
    /// Run to which this fresh key was registered.
    pub fn run_id(&self) -> TranscriptRoot {
        self.run
    }
    /// New-committee recipient index.
    pub fn participant(&self) -> ParticipantIndex {
        self.participant
    }
    /// Public encryption key. No possession proof is required by Simple VESS.
    pub fn public_key(&self) -> &G::Element {
        &self.key
    }
}

/// Immutable, canonical recipient registry and proof parameters.
#[derive(Clone, Debug)]
pub struct VessSetup<G: VessGroup> {
    pub(crate) params: VessParams,
    pub(crate) threshold: usize,
    pub(crate) recipients: BTreeMap<ParticipantIndex, G::Element>,
    pub(crate) root: TranscriptRoot,
}

impl<G: VessGroup> VessSetup<G> {
    /// Validate distinct coordinates and distinct non-identity recipient keys.
    ///
    /// The caller authenticates the registrations and ensures these are fresh
    /// encryption keys for this run, separate from identity signing keys.
    pub fn new(
        params: VessParams,
        threshold: usize,
        recipients: impl IntoIterator<Item = (ParticipantIndex, G::Element)>,
    ) -> Result<Self> {
        let mut registry = BTreeMap::new();
        for (recipient, key) in recipients {
            if registry.len() >= MAX_RECIPIENTS
                || bool::from(G::is_identity(&key))
                || registry.values().any(|prior| prior == &key)
                || registry.insert(recipient, key).is_some()
            {
                return Err(Error::InvalidConfiguration);
            }
        }
        validate_dimensions(params, threshold, registry.len())?;
        coordinates::<G::Scalar>(registry.keys().copied())?;
        let mut t = hash::transcript(b"setup");
        t.bytes(b"backend", G::BACKEND_ID.as_bytes());
        t.usize(b"repetitions", params.repetitions());
        t.usize(b"selected", params.selected());
        t.usize(b"threshold", threshold);
        t.usize(b"recipients", registry.len());
        for (&recipient, key) in &registry {
            t.participant(b"recipient", recipient);
            t.element::<G>(b"key", key);
        }
        Ok(Self {
            params,
            threshold,
            recipients: registry,
            root: t.root(),
        })
    }

    /// Root binding the backend, parameters, and recipient registrations.
    pub fn root(&self) -> TranscriptRoot {
        self.root
    }
    /// Polynomial coefficient count and reconstruction threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    /// Reviewed proof parameters.
    pub fn params(&self) -> VessParams {
        self.params
    }
    /// Canonical recipient public keys.
    pub fn recipients(&self) -> &BTreeMap<ParticipantIndex, G::Element> {
        &self.recipients
    }

    fn associated_data(&self, context: &TranscriptRoot) -> TranscriptRoot {
        hash::associated_data(&self.root, context)
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Branch<G: VessGroup> {
    Seed([u8; 32]),
    Masked {
        polynomial: Vec<G::Scalar>,
        ciphertext: mre::Ciphertext<G>,
    },
}

/// Public encrypted polynomial with its non-interactive VESS proof.
#[derive(Clone, Debug)]
pub struct VessDealing<G: VessGroup> {
    pub(crate) params: VessParams,
    pub(crate) recipient_count: usize,
    pub(crate) setup_root: TranscriptRoot,
    pub(crate) context: TranscriptRoot,
    pub(crate) commitment: FeldmanCommitment<G>,
    pub(crate) compressed: TranscriptRoot,
    pub(crate) branches: Vec<Branch<G>>,
}

impl<G: VessGroup> VessDealing<G> {
    /// Proof preset encoded with this dealing.
    pub fn params(&self) -> VessParams {
        self.params
    }
    /// Number of recipients encoded with this dealing.
    pub fn recipient_count(&self) -> usize {
        self.recipient_count
    }
    /// Digest of the canonical public wire payload, including proof responses.
    ///
    /// Computes SHA-256 over `golden-vess-v1-dealing-wire`, the backend ID
    /// (prefixed by its big-endian u64 byte length), and the nested wire bytes.
    /// The encoding streams directly into the hasher without an allocation.
    ///
    /// Before verification this is an unverified content digest. It does not
    /// check the claimed setup root against the caller's expected setup or
    /// establish that the proof is valid. Use [`verify`] for those checks.
    pub fn root(&self) -> TranscriptRoot {
        let mut hasher = Sha256::new();
        hasher.update(b"golden-vess-v1-dealing-wire");
        hasher.update((G::BACKEND_ID.len() as u64).to_be_bytes());
        hasher.update(G::BACKEND_ID.as_bytes());
        self.write_public(|bytes| hasher.update(bytes));
        hasher.finalize().into()
    }

    /// Commitment to the encrypted polynomial.
    pub fn commitment(&self) -> &FeldmanCommitment<G> {
        &self.commitment
    }
    /// Caller context bound into all proof hashes.
    pub fn context(&self) -> TranscriptRoot {
        self.context
    }

    pub(crate) fn selected(&self, ad: &TranscriptRoot) -> Result<Vec<usize>> {
        // Simple VESS §4 and §4.1.2 (https://eprint.iacr.org/2025/1175):
        // the simulator samples h, derives H_choose(ad, C, h), then programs
        // H_compress for the constructed branches. Keep these hashes separate.
        // The decoder also needs the challenge before reading branch responses.
        let mut t = hash::transcript(b"choose");
        t.bytes(b"ad", ad);
        hash::append_commitment::<G>(&mut t, self.commitment.coefficients());
        t.bytes(b"compressed", &self.compressed);
        hash::subset(t.root(), self.params.repetitions(), self.params.selected())
    }
}

/// A publicly verified dealing, borrowed with its exact immutable setup.
pub struct VerifiedDealing<'a, G: VessGroup> {
    pub(crate) dealing: &'a VessDealing<G>,
    pub(crate) setup: &'a VessSetup<G>,
    ad: TranscriptRoot,
    selected: Vec<usize>,
}

// The pair is the paper's (beta, masking polynomial), each with its own wipe.
#[allow(clippy::type_complexity)]
fn masking<G: VessGroup>(
    ad: &TranscriptRoot,
    k: usize,
    seed: &[u8; 32],
    threshold: usize,
) -> Result<(Zeroizing<G::Scalar>, Zeroizing<Polynomial<G::Scalar>>)> {
    let mut stream = hash::expand(ad, k, seed);
    let beta = Zeroizing::new(stream.scalar::<G::Scalar>()?);
    let mut coefficients = Zeroizing::new(Vec::with_capacity(threshold));
    for _ in 0..threshold {
        coefficients.push(stream.scalar::<G::Scalar>()?);
    }
    // Transfer ownership without leaving a second coefficient allocation.
    let polynomial = Polynomial::from_coefficients(std::mem::take(&mut *coefficients))?;
    Ok((beta, Zeroizing::new(polynomial)))
}

pub(crate) fn expand_branch<G: VessGroup>(
    setup: &VessSetup<G>,
    ad: &TranscriptRoot,
    k: usize,
    seed: &[u8; 32],
) -> Result<(Vec<G::Element>, mre::Ciphertext<G>)> {
    let (beta, mask) = masking::<G>(ad, k, seed, setup.threshold)?;
    let coefficients = mask.coefficients().iter().map(G::mul_generator).collect();
    let ciphertext = mre::encrypt(setup, ad, k, &beta, &mask)?;
    Ok((coefficients, ciphertext))
}

// Keep hashing in branch order, with only public results crossing workers.
fn map_ordered<T: Sync, R: Send>(
    items: &[T],
    map: impl Fn(usize, &T) -> Result<R> + Sync,
    mut consume: impl FnMut(usize, R),
) -> Result<()> {
    #[cfg(not(feature = "parallel"))]
    for (k, item) in items.iter().enumerate() {
        consume(k, map(k, item)?);
    }
    #[cfg(feature = "parallel")]
    {
        let chunk_size = current_num_threads().max(1);
        for (chunk_index, chunk) in items.chunks(chunk_size).enumerate() {
            let first = chunk_index * chunk_size;
            let results = chunk
                .par_iter()
                .enumerate()
                .map(|(offset, item)| map(first + offset, item))
                .collect::<Result<Vec<_>>>()?;
            for (offset, result) in results.into_iter().enumerate() {
                consume(first + offset, result);
            }
        }
    }
    Ok(())
}

pub(crate) fn append_branch<G: VessGroup>(
    t: &mut golden_core::TranscriptBuilder,
    k: usize,
    coefficients: &[G::Element],
    ciphertext: &mre::Ciphertext<G>,
) {
    t.usize(b"branch", k);
    hash::append_commitment::<G>(t, coefficients);
    mre::append(t, ciphertext);
}

/// Encrypt a polynomial of exactly the configured coefficient count.
///
/// `context` must be unique per authenticated dealer and run. The resharing
/// layer derives it from the frozen configuration and dealer identity.
pub fn encrypt<G: VessGroup>(
    setup: &VessSetup<G>,
    polynomial: &Polynomial<G::Scalar>,
    context: TranscriptRoot,
    rng: &mut impl CryptoRngCore,
) -> Result<VessDealing<G>> {
    if polynomial.coefficients().len() != setup.threshold {
        return Err(Error::InvalidConfiguration);
    }
    let ad = setup.associated_data(&context);
    let mut seeds = Zeroizing::new(vec![[0; 32]; setup.params.repetitions()]);
    for seed in seeds.iter_mut() {
        rng.fill_bytes(seed);
    }
    let mut t = hash::transcript(b"compress");
    t.bytes(b"ad", &ad);
    // Cache public ciphertexts so selected branches need no second MRE.
    let mut ciphertexts = Vec::with_capacity(seeds.len());
    map_ordered(
        &seeds,
        |k, seed| expand_branch(setup, &ad, k, seed),
        |k, (coefficients, ciphertext)| {
            append_branch::<G>(&mut t, k, &coefficients, &ciphertext);
            ciphertexts.push(ciphertext);
        },
    )?;
    let mut dealing = VessDealing {
        params: setup.params,
        recipient_count: setup.recipients.len(),
        setup_root: setup.root,
        context,
        commitment: FeldmanCommitment::commit(polynomial)?,
        compressed: t.root(),
        branches: Vec::new(),
    };
    let selected = dealing.selected(&ad)?;
    dealing.branches = ciphertexts
        .into_iter()
        .zip(seeds.iter())
        .enumerate()
        .map(|(k, (ciphertext, seed))| {
            if selected.binary_search(&k).is_ok() {
                let (_beta, mask) = masking::<G>(&ad, k, seed, setup.threshold)?;
                let polynomial = mask
                    .coefficients()
                    .iter()
                    .zip(polynomial.coefficients())
                    .map(|(a, b)| a.add(b))
                    .collect();
                Ok(Branch::Masked {
                    polynomial,
                    ciphertext,
                })
            } else {
                Ok(Branch::Seed(*seed))
            }
        })
        .collect::<Result<_>>()?;
    Ok(dealing)
}

/// Reconstruct every proof branch and check the compression hash.
pub fn verify<'a, G: VessGroup>(
    setup: &'a VessSetup<G>,
    dealing: &'a VessDealing<G>,
    context: &TranscriptRoot,
) -> Result<VerifiedDealing<'a, G>> {
    if dealing.params != setup.params
        || dealing.recipient_count != setup.recipients.len()
        || dealing.setup_root != setup.root
        || &dealing.context != context
        || dealing.commitment.coefficients().len() != setup.threshold
        || dealing.branches.len() != setup.params.repetitions()
    {
        return Err(Error::InvalidDealing);
    }
    let ad = setup.associated_data(context);
    let selected = dealing.selected(&ad)?;
    let mut t = hash::transcript(b"compress");
    t.bytes(b"ad", &ad);
    map_ordered(
        &dealing.branches,
        |k, branch| match (selected.binary_search(&k).is_ok(), branch) {
            (false, Branch::Seed(seed)) => expand_branch(setup, &ad, k, seed),
            (
                true,
                Branch::Masked {
                    polynomial,
                    ciphertext,
                },
            ) => {
                if polynomial.len() != setup.threshold
                    || ciphertext.shares.len() != setup.recipients.len() * G::Scalar::REPR_BYTES
                {
                    return Err(Error::InvalidDealing);
                }
                let coefficients = polynomial
                    .iter()
                    .zip(dealing.commitment.coefficients())
                    .map(|(a, c)| G::sub(&G::mul_generator(a), c))
                    .collect();
                Ok((coefficients, ciphertext.clone()))
            }
            _ => Err(Error::InvalidDealing),
        },
        |k, (coefficients, ciphertext)| append_branch::<G>(&mut t, k, &coefficients, &ciphertext),
    )?;
    if t.root() != dealing.compressed {
        return Err(Error::InvalidDealing);
    }
    Ok(VerifiedDealing {
        dealing,
        setup,
        ad,
        selected,
    })
}

/// Recover this recipient's share from a publicly verified dealing.
pub fn decrypt<G: VessGroup>(
    verified: &VerifiedDealing<'_, G>,
    recipient: ParticipantIndex,
    key: &RecipientKey<G>,
) -> Result<Zeroizing<Share<G::Scalar>>> {
    let (position, (_, registered)) = verified
        .setup
        .recipients
        .iter()
        .enumerate()
        .find(|(_, (index, _))| **index == recipient)
        .ok_or(Error::RecipientKeyMismatch)?;
    if !bool::from(registered.ct_eq(&key.public_key())) {
        return Err(Error::RecipientKeyMismatch);
    }
    let x = recipient.to_scalar::<G::Scalar>()?;
    let expected = verified.dealing.commitment.public_key_share(recipient)?;
    for &k in &verified.selected {
        if let Branch::Masked {
            polynomial,
            ciphertext,
        } = &verified.dealing.branches[k]
        {
            if let Ok(plain) = mre::decrypt(ciphertext, &verified.ad, k, recipient, position, key) {
                let plain = Zeroizing::new(plain);
                let masked = mre::evaluate_secret(polynomial, &x);
                let share = Zeroizing::new(Share {
                    participant: recipient,
                    value: masked.sub(&plain),
                });
                if bool::from(expected.ct_eq(&G::mul_generator(&share.value))) {
                    return Ok(share);
                }
            }
        }
    }
    Err(Error::DecryptionFailed)
}
