//! Canonical public VESS messages with bounded decoding.
//!
//! Standalone messages have a distinct VESS magic, tag, codec and backend.
//! Counts are big-endian u64 values. Points and scalars use the backend's
//! canonical fixed-width representation. Selected branches appear first in
//! ascending challenge order, followed by complementary 32-byte seeds.
//! All values in this module are public; secret owners have no codec.
//!
//! Decoding validates structure and constructor invariants. It does not
//! authenticate senders or verify VESS proofs. Pass decoded dealings through
//! public verification or the finalized-board selector before completion.

use std::collections::BTreeMap;

use golden_core::{
    wire::{
        read_element_from_slice as read_point, read_scalar_from_slice as read_scalar,
        write_element, write_len, write_u32, WireReader,
    },
    Error as CoreError, FeldmanCommitment, GoldenScalar, ParticipantIndex, Result as CoreResult,
};

use crate::{
    hash,
    mre::Ciphertext,
    params::{validate_dimensions, MAX_RECIPIENTS},
    vess::Branch,
    CorruptionBounds, EpochEncryptionKey, OldEpochState, ReshareConfig, ReshareDealing,
    SharingKind, VessDealing, VessGroup, VessParams, VessSetup,
};

pub use golden_core::wire::{to_wire_bytes, WireDecode, WireEncode, WireMessage};

#[cfg(any(feature = "serde", feature = "miden-serde"))]
mod adapters;

/// Standalone VESS envelope, separate from all existing DKG encodings.
pub const MAGIC: &[u8] = b"golden-vess-wire-v1";
/// Maximum standalone public message size and adapter allocation length.
pub const MAX_WIRE_BYTES: usize = 2 * 1024 * 1024;

/// Decode a bounded standalone value and reject trailing bytes.
pub fn from_wire_bytes<T: WireMessage>(bytes: &[u8]) -> crate::Result<T> {
    Ok(golden_core::wire::from_wire_bytes(bytes)?)
}

fn params_tag(params: VessParams) -> u8 {
    match params {
        VessParams::Compact => 0,
        #[cfg(test)]
        VessParams::Test => 255,
    }
}

fn read_params(reader: &mut WireReader<'_>) -> CoreResult<VessParams> {
    match reader.read_u8()? {
        0 => Ok(VessParams::Compact),
        _ => Err(CoreError::InvalidEncoding),
    }
}

fn read_registry<G: VessGroup>(
    reader: &mut WireReader<'_>,
    count: usize,
) -> CoreResult<BTreeMap<ParticipantIndex, G::Element>> {
    if count == 0 || count > MAX_RECIPIENTS {
        return Err(CoreError::InvalidEncoding);
    }
    reader.ensure_remaining_items(
        count,
        G::ELEMENT_REPR_BYTES
            .checked_add(4)
            .ok_or(CoreError::InvalidEncoding)?,
    )?;
    let mut last = None;
    let mut registry = BTreeMap::new();
    for _ in 0..count {
        let i = ParticipantIndex::new(reader.read_u32()?)?;
        if last.is_some_and(|previous| previous >= i) {
            return Err(CoreError::InvalidEncoding);
        }
        registry.insert(i, read_point::<G>(reader)?);
        last = Some(i);
    }
    Ok(registry)
}

fn write_registry<G: VessGroup>(
    out: &mut Vec<u8>,
    registry: &BTreeMap<ParticipantIndex, G::Element>,
) {
    write_len(out, registry.len());
    for (&i, point) in registry {
        write_u32(out, i.get());
        write_element::<G>(out, point);
    }
}

impl<G: VessGroup> WireEncode for EpochEncryptionKey<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.run);
        write_u32(out, self.participant.get());
        write_element::<G>(out, &self.key);
    }
}
impl<G: VessGroup> WireDecode for EpochEncryptionKey<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        Self::new(
            reader.read_array()?,
            ParticipantIndex::new(reader.read_u32()?)?,
            read_point::<G>(reader)?,
        )
        .map_err(|_| CoreError::InvalidEncoding)
    }
}

impl<G: VessGroup> WireEncode for VessSetup<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        out.push(params_tag(self.params));
        write_len(out, self.threshold);
        write_registry::<G>(out, &self.recipients);
    }
}
impl<G: VessGroup> WireDecode for VessSetup<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        let params = read_params(reader)?;
        let threshold = reader.read_len()?;
        let count = reader.read_len()?;
        validate_dimensions(params, threshold, count).map_err(|_| CoreError::InvalidEncoding)?;
        Self::new(params, threshold, read_registry::<G>(reader, count)?)
            .map_err(|_| CoreError::InvalidEncoding)
    }
}

impl<G: VessGroup> WireEncode for OldEpochState<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.kind == SharingKind::Zero));
        write_len(out, self.threshold);
        write_element::<G>(out, &self.public_key);
        out.extend_from_slice(&self.completion_root);
        write_registry::<G>(out, &self.public_shares);
    }
}
impl<G: VessGroup> WireDecode for OldEpochState<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        let kind = match reader.read_u8()? {
            0 => SharingKind::Key,
            1 => SharingKind::Zero,
            _ => return Err(CoreError::InvalidEncoding),
        };
        let threshold = reader.read_len()?;
        let key = read_point::<G>(reader)?;
        let completion = reader.read_array()?;
        let count = reader.read_len()?;
        crate::params::validate_predecessor_dimensions(threshold, count)
            .map_err(|_| CoreError::InvalidEncoding)?;
        Self::new(
            threshold,
            key,
            read_registry::<G>(reader, count)?,
            completion,
            kind,
        )
        .map_err(|_| CoreError::InvalidEncoding)
    }
}

impl<G: VessGroup> WireEncode for ReshareConfig<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.transition_id);
        out.extend_from_slice(&self.old_epoch);
        out.extend_from_slice(&self.new_epoch);
        write_len(out, self.corruption.old);
        write_len(out, self.corruption.new);
        self.predecessor.write_wire(out);
        self.recipients.write_wire(out);
    }
}
impl<G: VessGroup> WireDecode for ReshareConfig<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        let transition = reader.read_array()?;
        let old_epoch = reader.read_array()?;
        let new_epoch = reader.read_array()?;
        let corruption = CorruptionBounds {
            old: reader.read_len()?,
            new: reader.read_len()?,
        };
        let predecessor = OldEpochState::read_wire(reader)?;
        let recipients = VessSetup::read_wire(reader)?;
        Self::new(
            transition,
            old_epoch,
            new_epoch,
            predecessor,
            recipients,
            corruption,
        )
        .map_err(|_| CoreError::InvalidEncoding)
    }
}

impl<G: VessGroup> WireEncode for VessDealing<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        self.write_public(|bytes| out.extend_from_slice(bytes));
    }
}

impl<G: VessGroup> VessDealing<G> {
    // Shared by WireEncode and root(). The header fixes field widths and the
    // challenge fixes response positions, with selected branches encoded first.
    pub(crate) fn write_public(&self, mut write: impl FnMut(&[u8])) {
        write(&[params_tag(self.params)]);
        write(&(self.commitment.coefficients().len() as u64).to_be_bytes());
        write(&(self.recipient_count as u64).to_be_bytes());
        write(&self.setup_root);
        write(&self.context);
        write(&self.compressed);
        for coefficient in self.commitment.coefficients() {
            write(G::encode_element(coefficient).as_ref());
        }
        for branch in &self.branches {
            if let Branch::Masked {
                polynomial,
                ciphertext,
            } = branch
            {
                for scalar in polynomial {
                    write(scalar.to_repr().as_ref());
                }
                write(G::encode_element(&ciphertext.ephemeral).as_ref());
                write(&ciphertext.shares);
            }
        }
        for branch in &self.branches {
            if let Branch::Seed(seed) = branch {
                write(seed);
            }
        }
    }
}
impl<G: VessGroup> WireDecode for VessDealing<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        let params = read_params(reader)?;
        let threshold = reader.read_len()?;
        let recipients = reader.read_len()?;
        validate_dimensions(params, threshold, recipients)
            .map_err(|_| CoreError::InvalidEncoding)?;
        let setup_root = reader.read_array()?;
        let context = reader.read_array()?;
        let compressed = reader.read_array()?;
        reader.ensure_remaining_items(threshold, G::ELEMENT_REPR_BYTES)?;
        let coefficients = (0..threshold)
            .map(|_| read_point::<G>(reader))
            .collect::<CoreResult<_>>()?;
        let commitment = FeldmanCommitment::from_coefficients(coefficients)?;
        let mut dealing = Self {
            params,
            recipient_count: recipients,
            setup_root,
            context,
            compressed,
            commitment,
            branches: Vec::new(),
        };
        let selected = dealing
            .selected(&hash::associated_data(&setup_root, &context))
            .map_err(|_| CoreError::InvalidEncoding)?;
        let scalar_bytes = threshold
            .checked_add(recipients)
            .and_then(|n| n.checked_mul(G::Scalar::REPR_BYTES));
        let opened_bytes = scalar_bytes
            .and_then(|n| n.checked_add(G::ELEMENT_REPR_BYTES))
            .and_then(|n| n.checked_mul(params.selected()));
        let seed_bytes = (params.repetitions() - params.selected()).checked_mul(32);
        let total = opened_bytes
            .zip(seed_bytes)
            .and_then(|(a, b)| a.checked_add(b))
            .ok_or(CoreError::InvalidEncoding)?;
        reader.ensure_remaining_items(total, 1)?;
        let mut branches = vec![Branch::Seed([0; 32]); params.repetitions()];
        for &k in &selected {
            let polynomial = (0..threshold)
                .map(|_| read_scalar::<G>(reader))
                .collect::<CoreResult<_>>()?;
            let ephemeral = read_point::<G>(reader)?;
            let shares = reader
                .read_exact(recipients * G::Scalar::REPR_BYTES)?
                .to_vec();
            branches[k] = Branch::Masked {
                polynomial,
                ciphertext: Ciphertext { ephemeral, shares },
            };
        }
        for (k, branch) in branches.iter_mut().enumerate() {
            if selected.binary_search(&k).is_err() {
                *branch = Branch::Seed(reader.read_array()?);
            }
        }
        dealing.branches = branches;
        Ok(dealing)
    }
}

impl<G: VessGroup> WireEncode for ReshareDealing<G> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        write_u32(out, self.dealer.get());
        out.extend_from_slice(&self.config_root);
        self.dealing.write_wire(out);
    }
}
impl<G: VessGroup> WireDecode for ReshareDealing<G> {
    fn read_wire(reader: &mut WireReader<'_>) -> CoreResult<Self> {
        Ok(Self {
            dealer: ParticipantIndex::new(reader.read_u32()?)?,
            config_root: reader.read_array()?,
            dealing: VessDealing::read_wire(reader)?,
        })
    }
}

macro_rules! public_message {
    ($type:ident,$tag:literal,$codec:literal) => {
        impl<G: VessGroup> WireMessage for $type<G> {
            const MAGIC: &'static [u8] = crate::wire::MAGIC;
            const MAX_WIRE_BYTES: usize = crate::wire::MAX_WIRE_BYTES;
            const TAG: u8 = $tag;
            const CODEC_ID: &'static str = $codec;
            const BACKEND_ID: &'static str = G::BACKEND_ID;
        }
    };
}
public_message!(EpochEncryptionKey, 0x01, "epoch-encryption-key-v1");
public_message!(ReshareConfig, 0x02, "reshare-config-v1");
public_message!(ReshareDealing, 0x03, "reshare-dealing-v1");
