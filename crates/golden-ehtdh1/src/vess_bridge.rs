//! EHTDH1 material from paired Simple VESS transitions.
//!
//! The key and zero sharing use separate encryption keys and transition IDs.
//! The node authenticates the old state, agrees on both finalized boards,
//! persists both new shares, activates the new epoch, and erases old shares.
//! It also enforces encryption-key freshness against earlier runs.
//!
//! `SetupContext::registry_root` jointly binds both VESS configurations.
//! `decryption_session_id` holds the key configuration root. The zero run's
//! transition ID is derived from that root using the existing EHTDH1 rule,
//! so `Combiner` and its session checks remain unchanged. Both completion
//! roots bind their full configurations and accepted dealings.
//! The joint registry root authenticates the pair of configurations without
//! requiring either finalized board or its completion proof. Completion roots
//! remain explicit, separate fields of `SetupContext` for the resulting shares.

use std::collections::BTreeMap;

use golden_core::{GoldenHashToGroup, SessionId, TranscriptBuilder, TranscriptRoot};
use golden_vess::{ReshareConfig, ReshareOutput, SharingKind, VessGroup};
use zeroize::Zeroizing;

use crate::{
    derive_context_session_id, Ehtdh1Material, Error, PublicKeySet, PublicShare, SealingKey,
    SecretShare, SetupContext,
};

/// Derive the zero run's transition ID from the full key configuration.
pub fn derive_vess_context_transition_id<G: VessGroup>(
    key_config: &ReshareConfig<G>,
) -> TranscriptRoot {
    derive_context_session_id(SessionId(key_config.root())).0
}

fn check_output<G: VessGroup>(
    config: &ReshareConfig<G>,
    output: &ReshareOutput<G>,
) -> Result<(), Error> {
    let public = output.public_output();
    let state = &public.predecessor;
    if public.config_root != config.root()
        || state.threshold() != config.recipients().threshold()
        || state.kind() != config.predecessor().kind()
        || state.public_key() != config.predecessor().public_key()
        || state
            .public_shares()
            .keys()
            .ne(config.recipients().recipients().keys())
    {
        return Err(Error::InvalidBridge("VESS output mismatch"));
    }
    let local = output.secret_share();
    let expected = state
        .public_shares()
        .get(&local.participant)
        .ok_or(Error::InvalidBridge("unknown VESS local participant"))?;
    if G::mul_generator(&local.value) != *expected {
        return Err(Error::InvalidBridge("VESS local share mismatch"));
    }
    Ok(())
}

/// Build protected EHTDH1 material from key and zero VESS completions.
///
/// Checks the role, epoch, threshold, membership, declared fault bounds,
/// derived context-run ID, output bindings and both local secret shares.
/// The returned owner wipes its secret share on drop. Use
/// [`Ehtdh1Material::unsealing_share`] for a protected local decryption copy.
pub fn material_from_vess_outputs<G>(
    key_config: &ReshareConfig<G>,
    key_output: &ReshareOutput<G>,
    zero_config: &ReshareConfig<G>,
    zero_output: &ReshareOutput<G>,
) -> Result<Zeroizing<Ehtdh1Material<G>>, Error>
where
    G: GoldenHashToGroup + VessGroup,
{
    if key_config.predecessor().kind() != SharingKind::Key
        || zero_config.predecessor().kind() != SharingKind::Zero
    {
        return Err(Error::InvalidBridge("VESS sharing role mismatch"));
    }
    if key_config.old_epoch() != zero_config.old_epoch()
        || key_config.new_epoch() != zero_config.new_epoch()
    {
        return Err(Error::InvalidBridge("VESS epoch mismatch"));
    }
    if key_config.predecessor().threshold() != zero_config.predecessor().threshold()
        || key_config.recipients().threshold() != zero_config.recipients().threshold()
    {
        return Err(Error::InvalidBridge("VESS threshold mismatch"));
    }
    if key_config
        .predecessor()
        .public_shares()
        .keys()
        .ne(zero_config.predecessor().public_shares().keys())
        || key_config
            .recipients()
            .recipients()
            .keys()
            .ne(zero_config.recipients().recipients().keys())
    {
        return Err(Error::InvalidBridge("VESS participant set mismatch"));
    }
    if key_config.corruption_bounds() != zero_config.corruption_bounds() {
        return Err(Error::InvalidBridge("VESS corruption bounds mismatch"));
    }
    if zero_config.transition_id() != derive_vess_context_transition_id(key_config) {
        return Err(Error::InvalidBridge("VESS context transition mismatch"));
    }
    if key_config.recipients().recipients().values().any(|key| {
        zero_config
            .recipients()
            .recipients()
            .values()
            .any(|other| other == key)
    }) {
        return Err(Error::InvalidBridge(
            "VESS encryption key reused across runs",
        ));
    }
    if key_output.secret_share().participant != zero_output.secret_share().participant {
        return Err(Error::InvalidBridge("VESS local participant mismatch"));
    }
    check_output(key_config, key_output)?;
    check_output(zero_config, zero_output)?;

    let key_state = &key_output.public_output().predecessor;
    let zero_state = &zero_output.public_output().predecessor;
    let public_shares: BTreeMap<_, _> = key_state
        .public_shares()
        .iter()
        .map(|(&i, key)| {
            let context = zero_state
                .public_shares()
                .get(&i)
                .ok_or(Error::InvalidBridge("missing VESS context public share"))?;
            Ok((
                i,
                PublicShare {
                    decryption: key.clone(),
                    context: context.clone(),
                },
            ))
        })
        .collect::<Result<_, Error>>()?;
    let public_key_set = PublicKeySet::new(
        key_state.threshold(),
        key_state.public_key().clone(),
        public_shares,
    )?;
    let sealing_key = SealingKey::new(key_state.public_key().clone())?;
    let mut registry = TranscriptBuilder::with_prefix(b"golden-ehtdh1-vess-v1", b"joint-config");
    registry.bytes(b"key-config", &key_config.root());
    registry.bytes(b"zero-config", &zero_config.root());
    let setup_context = SetupContext {
        backend_id: G::BACKEND_ID.to_owned(),
        threshold: key_state.threshold(),
        registry_root: registry.root(),
        participants: key_state.public_shares().keys().copied().collect(),
        decryption_session_id: SessionId(key_config.root()),
        context_session_id: SessionId(zero_config.transition_id()),
        decryption_transcript_root: key_output.public_output().predecessor.completion_root(),
        context_transcript_root: zero_output.public_output().predecessor.completion_root(),
        epoch: key_config.new_epoch(),
    };
    // All fallible public validation precedes copying private scalars into
    // the returned zeroizing owner.
    Ok(Zeroizing::new(Ehtdh1Material {
        sealing_key,
        public_key_set,
        setup_context,
        secret_share: SecretShare {
            participant: key_output.secret_share().participant,
            decryption: key_output.secret_share().value.clone(),
            context: zero_output.secret_share().value.clone(),
        },
    }))
}
