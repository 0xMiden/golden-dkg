//! Optional public-value adapters, using the same canonical envelope.

use super::*;

macro_rules! adapters {
    ($type:ident) => {
        #[cfg(feature = "serde")]
        impl<G: VessGroup> serde::Serialize for $type<G> {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                golden_core::wire::serialize_wire(self, s)
            }
        }
        #[cfg(feature = "serde")]
        impl<'de, G: VessGroup> serde::Deserialize<'de> for $type<G> {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                golden_core::wire::deserialize_wire(d)
            }
        }
        #[cfg(feature = "miden-serde")]
        impl<G: VessGroup> miden_serde_utils::Serializable for $type<G> {
            fn write_into<W: miden_serde_utils::ByteWriter>(&self, target: &mut W) {
                golden_core::wire::write_miden_wire(self, target);
            }
            fn get_size_hint(&self) -> usize {
                golden_core::wire::miden_wire_size_hint(self)
            }
        }
        #[cfg(feature = "miden-serde")]
        impl<G: VessGroup> miden_serde_utils::Deserializable for $type<G> {
            fn read_from<R: miden_serde_utils::ByteReader>(
                source: &mut R,
            ) -> Result<Self, miden_serde_utils::DeserializationError> {
                golden_core::wire::read_miden_wire(source)
            }
        }
    };
}
adapters!(EpochEncryptionKey);
adapters!(ReshareConfig);
adapters!(ReshareDealing);
