//! [`Cycle`] implementation for the Ristretto255 group over Curve25519.
//!
//! Ristretto is not part of any curve cycle on its own, but it is the native
//! commitment group of upstream `zkcrypto/bulletproofs`. Wiring it through the
//! same `Cycle` trait as the Secp/Secq cycle proves the abstraction is
//! backend-pluggable rather than halo2curves-specific, and it unlocks
//! byte-for-byte compatibility with upstream proof fixtures for future
//! cross-validation work.
//!
//! The impl lives behind the `ristretto` cargo feature because pulling in
//! `curve25519-dalek` is opt-in: the crate's primary target is the Secp/Secq
//! cycle, and downstream users who never touch Ristretto should not pay for
//! the dalek dependency.

use crate::Cycle;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar as DalekScalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use group::Group;

#[path = "ristretto_compat.rs"]
mod compat;
pub use compat::{Point, Scalar};

/// Concrete [`Cycle`] over Ristretto255.
///
/// `Scalar` wraps Dalek's scalar (the Ristretto scalar field,
/// `l = 2^252 + 27742317777372353535851937790883648493`), and `Point` is the
/// prime-order Ristretto group. The wrappers supply ff/group 0.13 traits;
/// their public fields and `From` conversions expose Dalek 5 values.
/// Compressed points are 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RistrettoCycle;

impl Cycle for RistrettoCycle {
    type Scalar = Scalar;
    type Point = Point;
    type Affine = Point;
    type Compressed = CompressedRistretto;
    const COMPRESSED_BYTES: usize = 32;

    fn scalar_from_wide(bytes: &[u8; 64]) -> Self::Scalar {
        Scalar(DalekScalar::from_bytes_mod_order_wide(bytes))
    }

    fn scalar_from_canonical(bytes: &[u8; 32]) -> Option<Self::Scalar> {
        // dalek's from_canonical_bytes returns CtOption<Scalar>; the
        // Cycle trait wants Option<Scalar>. subtle's blanket From impl
        // does the conversion in constant time.
        Option::from(DalekScalar::from_canonical_bytes(*bytes).map(Scalar))
    }

    fn scalar_to_canonical(scalar: &Self::Scalar) -> [u8; 32] {
        scalar.0.to_bytes()
    }

    fn scalar_invert(scalar: &Self::Scalar) -> Self::Scalar {
        // Dalek's inherent invert returns Scalar directly (0 for 0), so the
        // Cycle trait's "Field::ZERO for non-invertible inputs" contract is
        // satisfied without a CtOption unwrap.
        Scalar(scalar.0.invert())
    }

    fn scalar_batch_invert(items: &mut [Self::Scalar]) -> Self::Scalar {
        let mut raw = zeroize::Zeroizing::new(items.iter().map(|s| s.0).collect::<Vec<_>>());
        let product = DalekScalar::invert_batch_alloc(&mut raw);
        for (item, inverse) in items.iter_mut().zip(raw.iter()) {
            item.0 = *inverse;
        }
        Scalar(product)
    }

    fn point_compress(point: &Self::Point) -> Self::Compressed {
        point.0.compress()
    }

    fn compressed_decompress(compressed: &Self::Compressed) -> Option<Self::Point> {
        compressed.decompress().map(Point)
    }

    fn compressed_identity() -> Self::Compressed {
        Point::identity().0.compress()
    }

    fn compressed_is_identity(compressed: &Self::Compressed) -> bool {
        compressed.as_bytes() == Self::compressed_identity().as_bytes()
    }

    fn compressed_from_bytes(bytes: &[u8]) -> Self::Compressed {
        // Precondition: bytes.len() >= COMPRESSED_BYTES. See Cycle::compressed_from_bytes.
        // CompressedRistretto is a public tuple struct around [u8; 32], so
        // constructing directly avoids the Result-returning from_slice path.
        let mut buf = [0u8; 32];
        buf.copy_from_slice(&bytes[..Self::COMPRESSED_BYTES]);
        CompressedRistretto(buf)
    }

    fn compressed_as_bytes(compressed: &Self::Compressed) -> &[u8] {
        compressed.as_bytes()
    }

    fn point_hash_from_uniform(bytes: &[u8; 64]) -> Self::Point {
        Point(RistrettoPoint::from_uniform_bytes(bytes))
    }

    fn point_to_affine(point: &Self::Point) -> Self::Affine {
        *point
    }

    fn affine_to_point(point: &Self::Affine) -> Self::Point {
        *point
    }

    fn batch_normalize(points: &[Self::Point]) -> Vec<Self::Affine> {
        points.to_vec()
    }

    fn affine_compress(point: &Self::Affine) -> Self::Compressed {
        point.0.compress()
    }

    fn vartime_msm(scalars: &[Self::Scalar], points: &[Self::Point]) -> Self::Point {
        // Pass the wrapped Dalek values through iterators.
        Point(RistrettoPoint::vartime_multiscalar_mul(
            scalars.iter().map(|s| s.0),
            points.iter().map(|p| p.0),
        ))
    }

    fn vartime_msm_affine(scalars: &[Self::Scalar], points: &[Self::Affine]) -> Self::Point {
        Self::vartime_msm(scalars, points)
    }

    fn vartime_msm_optional(
        scalars: &[Self::Scalar],
        points: &[Option<Self::Point>],
    ) -> Option<Self::Point> {
        let mut acc = Point::identity();
        for (s, p) in scalars.iter().zip(points.iter()) {
            let p = (*p)?;
            acc += p * *s;
        }
        Some(acc)
    }
}
