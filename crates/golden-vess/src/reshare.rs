//! Committee resharing using an authenticated, finalized bulletin board.
//!
//! The caller authenticates predecessor state and every board sender. The
//! caller also supplies the same finalized message order to all recipients.
//! These properties cannot be inferred from an iterator of cryptographic
//! messages. Fault counts, key freshness, activation, and durable erasure
//! remain node responsibilities. This is the note's bulletin-board
//! composition of Simple VESS, not a standalone consensus protocol.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use golden_core::{
    lagrange_coefficients_at_zero, DkgConfig, DkgOutput, FeldmanCommitment, GoldenScalar,
    ParticipantIndex, Polynomial, Share, TranscriptRoot,
};
use rand_core::CryptoRngCore;
use zeroize::Zeroizing;

use crate::{
    decrypt, encrypt, hash,
    params::{coordinates, validate_predecessor_dimensions},
    verify, Error, Result, VerifiedDealing, VessDealing, VessGroup, VessSetup,
};

/// Expected joint key for the sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharingKind {
    /// A non-identity decryption key.
    Key,
    /// EHTDH1's sharing of zero, whose joint commitment is the identity.
    Zero,
}

/// Validated public predecessor. Its provenance must be authenticated by the node.
#[derive(Clone, Debug)]
pub struct OldEpochState<G: VessGroup> {
    pub(crate) threshold: usize,
    pub(crate) public_key: G::Element,
    pub(crate) public_shares: BTreeMap<ParticipantIndex, G::Element>,
    pub(crate) completion_root: TranscriptRoot,
    pub(crate) kind: SharingKind,
}

impl<G: VessGroup> OldEpochState<G> {
    /// Validate every public share exactly against the first threshold shares.
    ///
    /// Individual zero shares are valid. `kind` controls whether the joint
    /// key must be non-identity or identity. `completion_root` must identify
    /// the predecessor accepted by the caller's finalized chain state.
    ///
    /// As in the protocol, this checks degree **less than** `threshold`,
    /// including zero leading coefficients. It does not certify the source
    /// sharing's randomness or secrecy. The node must obtain these shares
    /// from an accepted key-generation run with the claimed security bounds.
    /// Work above [`crate::params::MAX_PREDECESSOR_WORK`] is rejected before
    /// checking coordinates or performing any scalar multiplication.
    pub fn new(
        threshold: usize,
        public_key: G::Element,
        public_shares: BTreeMap<ParticipantIndex, G::Element>,
        completion_root: TranscriptRoot,
        kind: SharingKind,
    ) -> Result<Self> {
        validate_predecessor_dimensions(threshold, public_shares.len())?;
        if bool::from(G::is_identity(&public_key)) != (kind == SharingKind::Zero) {
            return Err(Error::InvalidPredecessor);
        }
        let xs = coordinates::<G::Scalar>(public_shares.keys().copied())
            .map_err(|_| Error::InvalidPredecessor)?;
        let basis = &xs[..threshold];
        let values: Vec<_> = public_shares.values().collect();
        for (target, expected) in std::iter::once((G::Scalar::zero(), &public_key)).chain(
            xs.iter()
                .skip(threshold)
                .cloned()
                .zip(values.iter().skip(threshold).copied()),
        ) {
            let shifted: Vec<_> = basis.iter().map(|x| x.sub(&target)).collect();
            let weights = lagrange_coefficients_at_zero(&shifted)?;
            let actual = values
                .iter()
                .take(threshold)
                .zip(weights)
                .fold(G::identity(), |sum, (point, weight)| {
                    G::add(&sum, &G::mul(point, &weight))
                });
            if actual != *expected {
                return Err(Error::InvalidPredecessor);
            }
        }
        Ok(Self {
            threshold,
            public_key,
            public_shares,
            completion_root,
            kind,
        })
    }

    /// Import the public part of a completed Golden DKG run.
    pub fn from_dkg_output(
        config: &DkgConfig<G>,
        output: &DkgOutput<G>,
        kind: SharingKind,
    ) -> Result<Self> {
        if config
            .registry
            .indexes()
            .ne(output.public_key_shares.keys().copied())
        {
            return Err(Error::InvalidPredecessor);
        }
        Self::new(
            config.threshold,
            output.public_key.clone(),
            output.public_key_shares.clone(),
            output.transcript_root,
            kind,
        )
    }

    // Shares derived here have degree < threshold by construction. Keep this
    // private so decoded or caller-supplied share maps always use `new`.
    fn from_commitment(
        commitment: &FeldmanCommitment<G>,
        recipients: &VessSetup<G>,
        completion_root: TranscriptRoot,
        kind: SharingKind,
    ) -> Result<Self> {
        let threshold = recipients.threshold();
        validate_predecessor_dimensions(threshold, recipients.recipients().len())?;
        let public_key = commitment.public_key();
        if commitment.coefficients().len() != threshold
            || bool::from(G::is_identity(&public_key)) != (kind == SharingKind::Zero)
        {
            return Err(Error::InvalidPredecessor);
        }
        let public_shares = recipients
            .recipients()
            .keys()
            .map(|&i| Ok((i, commitment.public_key_share(i)?)))
            .collect::<Result<_>>()?;
        Ok(Self {
            threshold,
            public_key,
            public_shares,
            completion_root,
            kind,
        })
    }

    /// Root binding all public predecessor state and its completion lineage.
    ///
    /// Commits to the full public representation, including the sharing kind
    /// and joint key, even though validated shares determine both values.
    pub fn root(&self) -> TranscriptRoot {
        let mut t = hash::transcript(b"predecessor");
        t.bytes(b"backend", G::BACKEND_ID.as_bytes());
        t.usize(b"threshold", self.threshold);
        t.u32(b"kind", u32::from(self.kind == SharingKind::Zero));
        t.element::<G>(b"key", &self.public_key);
        t.bytes(b"completion", &self.completion_root);
        t.usize(b"participants", self.public_shares.len());
        for (&i, point) in &self.public_shares {
            t.participant(b"participant", i);
            t.element::<G>(b"share", point);
        }
        t.root()
    }
    /// Predecessor reconstruction threshold.
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    /// Preserved joint key.
    pub fn public_key(&self) -> &G::Element {
        &self.public_key
    }
    /// Public shares indexed in the old committee's namespace.
    pub fn public_shares(&self) -> &BTreeMap<ParticipantIndex, G::Element> {
        &self.public_shares
    }
    /// Predecessor completion digest.
    pub fn completion_root(&self) -> TranscriptRoot {
        self.completion_root
    }
    /// Expected joint-key role.
    pub fn kind(&self) -> SharingKind {
        self.kind
    }
}

/// Declared static corruption bounds, enforced against both committees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptionBounds {
    /// Maximum corrupt members of the old committee.
    pub old: usize,
    /// Maximum corrupt members of the new committee.
    pub new: usize,
}

/// Frozen transition configuration. All hashes bind its complete root.
#[derive(Clone, Debug)]
pub struct ReshareConfig<G: VessGroup> {
    pub(crate) transition_id: TranscriptRoot,
    pub(crate) old_epoch: TranscriptRoot,
    pub(crate) new_epoch: TranscriptRoot,
    pub(crate) predecessor: OldEpochState<G>,
    pub(crate) recipients: VessSetup<G>,
    pub(crate) corruption: CorruptionBounds,
    pub(crate) root: TranscriptRoot,
}

impl<G: VessGroup> ReshareConfig<G> {
    /// Freeze a unique transition and authenticated fresh recipient registry.
    ///
    /// Enforces `f_old < t_old <= n_old-f_old` and
    /// `f_new < t_new <= n_new-f_new`. The node must enforce the declared
    /// bounds in its committee selection and authenticate both epoch labels.
    pub fn new(
        transition_id: TranscriptRoot,
        old_epoch: TranscriptRoot,
        new_epoch: TranscriptRoot,
        predecessor: OldEpochState<G>,
        recipients: VessSetup<G>,
        corruption: CorruptionBounds,
    ) -> Result<Self> {
        validate_predecessor_dimensions(recipients.threshold(), recipients.recipients().len())
            .map_err(|_| Error::InvalidReshareConfiguration)?;
        if old_epoch == new_epoch
            || corruption.old >= predecessor.threshold
            || corruption.new >= recipients.threshold()
            || predecessor
                .public_shares
                .len()
                .checked_sub(corruption.old)
                .is_none_or(|honest| predecessor.threshold > honest)
            || recipients
                .recipients()
                .len()
                .checked_sub(corruption.new)
                .is_none_or(|honest| recipients.threshold() > honest)
        {
            return Err(Error::InvalidReshareConfiguration);
        }
        let mut t = hash::transcript(b"reshare-config");
        // Backend-dependent values are bound by the predecessor and setup
        // leaf roots. Composition through these roots preserves that binding.
        t.bytes(b"transition", &transition_id);
        t.bytes(b"old-epoch", &old_epoch);
        t.bytes(b"new-epoch", &new_epoch);
        t.bytes(b"predecessor", &predecessor.root());
        t.bytes(b"recipients", &recipients.root());
        t.usize(b"corrupt-old", corruption.old);
        t.usize(b"corrupt-new", corruption.new);
        Ok(Self {
            transition_id,
            old_epoch,
            new_epoch,
            predecessor,
            recipients,
            corruption,
            root: t.root(),
        })
    }
    /// Root of the full transition configuration.
    pub fn root(&self) -> TranscriptRoot {
        self.root
    }
    /// Unique caller-provided transition identifier.
    pub fn transition_id(&self) -> TranscriptRoot {
        self.transition_id
    }
    /// Finalized predecessor epoch label.
    pub fn old_epoch(&self) -> TranscriptRoot {
        self.old_epoch
    }
    /// Target epoch label.
    pub fn new_epoch(&self) -> TranscriptRoot {
        self.new_epoch
    }
    /// Validated public predecessor.
    pub fn predecessor(&self) -> &OldEpochState<G> {
        &self.predecessor
    }
    /// Fresh encryption registry for the new committee.
    pub fn recipients(&self) -> &VessSetup<G> {
        &self.recipients
    }
    /// Declared static corruption bounds.
    pub fn corruption_bounds(&self) -> CorruptionBounds {
        self.corruption
    }

    pub(crate) fn dealer_context(&self, dealer: ParticipantIndex) -> TranscriptRoot {
        let mut t = hash::transcript(b"reshare-dealer");
        t.bytes(b"config", &self.root);
        t.participant(b"dealer", dealer);
        t.root()
    }
}

/// Public dealing attributed to an authenticated old dealer by the node.
#[derive(Clone, Debug)]
pub struct ReshareDealing<G: VessGroup> {
    /// Claimed old dealer; the node must authenticate this attribution.
    pub dealer: ParticipantIndex,
    /// Configuration to which the proof belongs.
    pub config_root: TranscriptRoot,
    /// Underlying public VESS proof and commitment.
    pub dealing: VessDealing<G>,
}

/// A dealing verified against its exact transition configuration.
pub struct VerifiedReshareDealing<'a, G: VessGroup> {
    dealer: ParticipantIndex,
    verified: VerifiedDealing<'a, G>,
}

/// Create a resharing dealing, checking the old local share before RNG use.
pub fn create_reshare_dealing<G: VessGroup>(
    dealer: ParticipantIndex,
    share: &Share<G::Scalar>,
    config: &ReshareConfig<G>,
    rng: &mut impl CryptoRngCore,
) -> Result<ReshareDealing<G>> {
    if share.participant != dealer
        || config.predecessor.public_shares.get(&dealer) != Some(&G::mul_generator(&share.value))
    {
        return Err(Error::PredecessorShareMismatch);
    }
    let polynomial = Zeroizing::new(Polynomial::random_with_secret(
        share.value.clone(),
        config.recipients.threshold(),
        rng,
    )?);
    let dealing = encrypt(
        &config.recipients,
        &polynomial,
        config.dealer_context(dealer),
        rng,
    )?;
    Ok(ReshareDealing {
        dealer,
        config_root: config.root,
        dealing,
    })
}

/// Check old-share binding before performing full VESS verification.
pub fn verify_reshare_dealing<'a, G: VessGroup>(
    config: &'a ReshareConfig<G>,
    message: &'a ReshareDealing<G>,
) -> Result<VerifiedReshareDealing<'a, G>> {
    if message.config_root != config.root {
        return Err(Error::InvalidDealing);
    }
    if config.predecessor.public_shares.get(&message.dealer)
        != Some(&message.dealing.commitment().public_key())
    {
        return Err(Error::PredecessorShareMismatch);
    }
    let verified = verify(
        &config.recipients,
        &message.dealing,
        &config.dealer_context(message.dealer),
    )?;
    Ok(VerifiedReshareDealing {
        dealer: message.dealer,
        verified,
    })
}

/// First threshold valid distinct dealers from one authenticated finalized log.
///
/// Its private fields prevent completion against a caller-selected unchecked
/// collection. Agreement on the input log remains a node obligation.
pub struct AcceptedDealings<'a, G: VessGroup> {
    config: &'a ReshareConfig<G>,
    dealings: Vec<VerifiedReshareDealing<'a, G>>,
    root: TranscriptRoot,
}

impl<G: VessGroup> AcceptedDealings<'_, G> {
    /// Selected dealer indices in finalized board order.
    pub fn dealers(&self) -> impl Iterator<Item = ParticipantIndex> + '_ {
        self.dealings.iter().map(|d| d.dealer)
    }
    /// Root binding the selected order and every full dealing.
    pub fn root(&self) -> TranscriptRoot {
        self.root
    }
    /// Immutable configuration used to verify the selected dealings.
    pub fn config(&self) -> &ReshareConfig<G> {
        self.config
    }
}

/// Select the first `t_old` valid distinct dealers in finalized board order.
///
/// Authenticate every message's sender before supplying it here. Invalid
/// dealings and repeated dealers are skipped. Later records are ignored once
/// the threshold is met. Never pass a mempool or a locally reordered board.
pub fn select_accepted_dealers<'a, G: VessGroup>(
    config: &'a ReshareConfig<G>,
    board: impl IntoIterator<Item = &'a ReshareDealing<G>>,
) -> Result<AcceptedDealings<'a, G>> {
    let mut seen = BTreeSet::new();
    let mut dealings = Vec::with_capacity(config.predecessor.threshold);
    for message in board {
        if seen.contains(&message.dealer) {
            continue;
        }
        if let Ok(verified) = verify_reshare_dealing(config, message) {
            seen.insert(message.dealer);
            dealings.push(verified);
            if dealings.len() == config.predecessor.threshold {
                break;
            }
        }
    }
    if dealings.len() != config.predecessor.threshold {
        return Err(Error::InsufficientDealers);
    }
    let mut t = hash::transcript(b"accepted-dealers");
    t.bytes(b"config", &config.root);
    t.usize(b"dealers", dealings.len());
    for dealing in &dealings {
        t.participant(b"dealer", dealing.dealer);
        t.bytes(b"dealing", &dealing.verified.dealing.root());
    }
    Ok(AcceptedDealings {
        config,
        dealings,
        root: t.root(),
    })
}

fn weights<G: VessGroup>(accepted: &AcceptedDealings<'_, G>) -> Result<Vec<G::Scalar>> {
    Ok(lagrange_coefficients_at_zero(&coordinates::<G::Scalar>(
        accepted.dealers(),
    )?)?)
}

/// Public completion, usable as the next transition's predecessor.
#[derive(Clone, Debug)]
pub struct ResharePublicOutput<G: VessGroup> {
    /// Validated new public state for later resharing.
    pub predecessor: OldEpochState<G>,
    /// New polynomial commitments, including the preserved joint key.
    pub commitment: FeldmanCommitment<G>,
    /// Configuration to which this result belongs.
    pub config_root: TranscriptRoot,
    /// Selected old dealers in finalized order.
    pub selected: Vec<ParticipantIndex>,
}

/// Local completion. The local share is wiped on drop and omitted from Debug.
pub struct ReshareOutput<G: VessGroup> {
    public: ResharePublicOutput<G>,
    secret: Zeroizing<Share<G::Scalar>>,
}

impl<G: VessGroup> fmt::Debug for ReshareOutput<G> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReshareOutput")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl<G: VessGroup> ReshareOutput<G> {
    /// Public commitment and predecessor state.
    pub fn public_output(&self) -> &ResharePublicOutput<G> {
        &self.public
    }
    /// Borrow the local share. Copies made by callers need their own wiping.
    pub fn secret_share(&self) -> &Share<G::Scalar> {
        &self.secret
    }
}

/// Aggregate commitments using Lagrange weights over the old dealer indices.
///
/// The completion root explicitly binds the configuration, accepted digest,
/// and aggregate commitment. Holders of these public values can recompute it
/// without retaining the full finalized board.
pub fn aggregate_reshare_public<G: VessGroup>(
    accepted: &AcceptedDealings<'_, G>,
) -> Result<ResharePublicOutput<G>> {
    aggregate_with_weights(accepted, &weights(accepted)?)
}

fn aggregate_with_weights<G: VessGroup>(
    accepted: &AcceptedDealings<'_, G>,
    weights: &[G::Scalar],
) -> Result<ResharePublicOutput<G>> {
    let config = accepted.config;
    let mut coefficients = vec![G::identity(); config.recipients.threshold()];
    for (dealing, weight) in accepted.dealings.iter().zip(weights) {
        for (sum, coefficient) in coefficients
            .iter_mut()
            .zip(dealing.verified.dealing.commitment().coefficients())
        {
            *sum = G::add(sum, &G::mul(coefficient, weight));
        }
    }
    let commitment = FeldmanCommitment::<G>::from_coefficients(coefficients)?;
    if commitment.public_key() != config.predecessor.public_key {
        return Err(Error::InvalidReshareOutput);
    }
    let mut t = hash::transcript(b"reshare-completion");
    t.bytes(b"config", &config.root);
    t.bytes(b"accepted", &accepted.root);
    hash::append_commitment::<G>(&mut t, commitment.coefficients());
    let predecessor = OldEpochState::from_commitment(
        &commitment,
        &config.recipients,
        t.root(),
        config.predecessor.kind,
    )?;
    Ok(ResharePublicOutput {
        predecessor,
        commitment,
        config_root: config.root,
        selected: accepted.dealers().collect(),
    })
}

impl<G: VessGroup> crate::RecipientKey<G> {
    /// Recover the local share and wipe this run's encryption key on return.
    /// The key is also wiped when completion fails.
    pub fn complete_reshare(
        self,
        accepted: &AcceptedDealings<'_, G>,
        recipient: ParticipantIndex,
    ) -> Result<ReshareOutput<G>> {
        let weights = weights(accepted)?;
        let public = aggregate_with_weights(accepted, &weights)?;
        let mut value = Zeroizing::new(G::Scalar::zero());
        for (dealing, weight) in accepted.dealings.iter().zip(&weights) {
            let share = decrypt(&dealing.verified, recipient, &self)?;
            let weighted = Zeroizing::new(share.value.mul(weight));
            let next = value.add(&weighted);
            crate::mre::replace_secret(&mut value, next);
        }
        let secret = Zeroizing::new(Share {
            participant: recipient,
            value: (*value).clone(),
        });
        if !public.commitment.verify_share(&secret)? {
            return Err(Error::InvalidReshareOutput);
        }
        Ok(ReshareOutput { public, secret })
    }
}
