//! Simple VESS over the Golden group traits.
//!
//! Implements sections 3 and 4 of Shoup, *Simple VESS*, June 20, 2025.
//! Recipient registration and associated-data uniqueness require caller
//! authentication. Encryption keys must be fresh for each protocol run.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used))]

pub mod error;
mod hash;
mod mre;
pub mod params;
pub mod reshare;
pub mod vess;
pub mod wire;

#[cfg(test)]
mod reshare_tests;
#[cfg(test)]
mod test_group;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire_tests;

use golden_core::{GoldenGroup, GoldenScalar};
use zeroize::Zeroize;

pub use error::{Error, Result};
pub use params::VessParams;
pub use reshare::{
    aggregate_reshare_public, create_reshare_dealing, select_accepted_dealers,
    verify_reshare_dealing, AcceptedDealings, CorruptionBounds, OldEpochState, ReshareConfig,
    ReshareDealing, ReshareOutput, ResharePublicOutput, SharingKind, VerifiedReshareDealing,
};
pub use vess::EpochEncryptionKey;
pub use vess::VessSetup as EpochEncryptionRegistry;
pub use vess::{decrypt, encrypt, verify, RecipientKey, VerifiedDealing, VessDealing, VessSetup};

/// Golden arithmetic with explicit wiping of secret scalar and DH buffers.
///
/// This bound does not change the existing Golden traits. Concrete backends
/// remain responsible for constant-time arithmetic involving secrets.
pub trait VessGroup:
    GoldenGroup<
        Scalar: GoldenScalar<Repr: Zeroize + for<'a> TryFrom<&'a [u8]>> + Zeroize,
        Element: Zeroize,
        ElementRepr: Zeroize + for<'a> TryFrom<&'a [u8]>,
    > + Send
    + Sync
{
}

impl<G> VessGroup for G
where
    G: GoldenGroup + Send + Sync,
    G::Scalar: Zeroize,
    <G::Scalar as GoldenScalar>::Repr: Zeroize + for<'a> TryFrom<&'a [u8]>,
    G::Element: Zeroize,
    G::ElementRepr: Zeroize + for<'a> TryFrom<&'a [u8]>,
{
}
