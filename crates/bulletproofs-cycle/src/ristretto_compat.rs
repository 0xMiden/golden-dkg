//! Adapt Dalek 5 arithmetic to the workspace's ff/group 0.13 traits.

use core::{
    iter::{Product, Sum},
    ops::*,
};
use curve25519_dalek::{
    ristretto::RistrettoPoint, scalar::Scalar as DalekScalar, traits::Identity,
};
use ff::{Field, PrimeField};
use rand_core::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

/// Dalek scalar with the field traits used by [`crate::Cycle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct Scalar(#[doc = "Underlying Dalek scalar."] pub DalekScalar);

/// Dalek point with the group traits used by [`crate::Cycle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct Point(#[doc = "Underlying Dalek point."] pub RistrettoPoint);

macro_rules! value_traits {
    ($wrapper:ident, $raw:ty) => {
        impl From<$raw> for $wrapper {
            fn from(value: $raw) -> Self {
                Self(value)
            }
        }
        impl From<$wrapper> for $raw {
            fn from(value: $wrapper) -> Self {
                value.0
            }
        }
        impl ConstantTimeEq for $wrapper {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }
        impl ConditionallySelectable for $wrapper {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self(<$raw>::conditional_select(&a.0, &b.0, choice))
            }
        }
        impl Zeroize for $wrapper {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }
        impl Neg for $wrapper {
            type Output = Self;
            fn neg(self) -> Self {
                Self(-self.0)
            }
        }
        impl Neg for &$wrapper {
            type Output = $wrapper;
            fn neg(self) -> $wrapper {
                -(*self)
            }
        }
        impl Sum for $wrapper {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                Self(iter.map(|v| v.0).sum())
            }
        }
        impl<'a> Sum<&'a Self> for $wrapper {
            fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.copied().sum()
            }
        }
    };
}
value_traits!(Scalar, DalekScalar);
value_traits!(Point, RistrettoPoint);

macro_rules! binary_op {
    ($lhs:ident, $rhs:ident, $trait:ident, $method:ident, $assign:ident, $assign_method:ident, $op:tt) => {
        impl $trait<$rhs> for $lhs {
            type Output = $lhs;
            fn $method(self, rhs: $rhs) -> $lhs { $lhs(self.0 $op rhs.0) }
        }
        impl $trait<&$rhs> for $lhs {
            type Output = $lhs;
            fn $method(self, rhs: &$rhs) -> $lhs { self $op *rhs }
        }
        impl $trait<$rhs> for &$lhs {
            type Output = $lhs;
            fn $method(self, rhs: $rhs) -> $lhs { *self $op rhs }
        }
        impl $trait<&$rhs> for &$lhs {
            type Output = $lhs;
            fn $method(self, rhs: &$rhs) -> $lhs { *self $op *rhs }
        }
        impl $assign<$rhs> for $lhs {
            fn $assign_method(&mut self, rhs: $rhs) { *self = *self $op rhs; }
        }
        impl $assign<&$rhs> for $lhs {
            fn $assign_method(&mut self, rhs: &$rhs) { *self = *self $op *rhs; }
        }
    };
}
binary_op!(Scalar, Scalar, Add, add, AddAssign, add_assign, +);
binary_op!(Scalar, Scalar, Sub, sub, SubAssign, sub_assign, -);
binary_op!(Scalar, Scalar, Mul, mul, MulAssign, mul_assign, *);
binary_op!(Point, Point, Add, add, AddAssign, add_assign, +);
binary_op!(Point, Point, Sub, sub, SubAssign, sub_assign, -);
binary_op!(Point, Scalar, Mul, mul, MulAssign, mul_assign, *);

impl Product for Scalar {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        Self(iter.map(|v| v.0).product())
    }
}
impl<'a> Product<&'a Self> for Scalar {
    fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.copied().product()
    }
}
impl From<u64> for Scalar {
    fn from(value: u64) -> Self {
        Self(DalekScalar::from(value))
    }
}

impl Field for Scalar {
    const ZERO: Self = Self(DalekScalar::ZERO);
    const ONE: Self = Self(DalekScalar::ONE);
    fn random(mut rng: impl RngCore) -> Self {
        // Keep the original 64-byte draw so seeded proof fixtures remain stable.
        let mut bytes = zeroize::Zeroizing::new([0; 64]);
        rng.fill_bytes(bytes.as_mut());
        Self(DalekScalar::from_bytes_mod_order_wide(&bytes))
    }
    fn square(&self) -> Self {
        Self(ff_14::Field::square(&self.0))
    }
    fn double(&self) -> Self {
        Self(ff_14::Field::double(&self.0))
    }
    fn invert(&self) -> CtOption<Self> {
        ff_14::Field::invert(&self.0).map(Self)
    }
    fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
        let (choice, value) = <DalekScalar as ff_14::Field>::sqrt_ratio(&num.0, &div.0);
        (choice, Self(value))
    }
}

impl PrimeField for Scalar {
    type Repr = [u8; 32];
    fn from_repr(repr: Self::Repr) -> CtOption<Self> {
        DalekScalar::from_canonical_bytes(repr).map(Self)
    }
    fn to_repr(&self) -> Self::Repr {
        self.0.to_bytes()
    }
    fn is_odd(&self) -> Choice {
        ff_14::PrimeField::is_odd(&self.0)
    }
    const MODULUS: &'static str = <DalekScalar as ff_14::PrimeField>::MODULUS;
    const NUM_BITS: u32 = <DalekScalar as ff_14::PrimeField>::NUM_BITS;
    const CAPACITY: u32 = <DalekScalar as ff_14::PrimeField>::CAPACITY;
    const TWO_INV: Self = Self(<DalekScalar as ff_14::PrimeField>::TWO_INV);
    const MULTIPLICATIVE_GENERATOR: Self =
        Self(<DalekScalar as ff_14::PrimeField>::MULTIPLICATIVE_GENERATOR);
    const S: u32 = <DalekScalar as ff_14::PrimeField>::S;
    const ROOT_OF_UNITY: Self = Self(<DalekScalar as ff_14::PrimeField>::ROOT_OF_UNITY);
    const ROOT_OF_UNITY_INV: Self = Self(<DalekScalar as ff_14::PrimeField>::ROOT_OF_UNITY_INV);
    const DELTA: Self = Self(<DalekScalar as ff_14::PrimeField>::DELTA);
}

impl group::Group for Point {
    type Scalar = Scalar;
    fn random(mut rng: impl RngCore) -> Self {
        let mut bytes = [0; 64];
        rng.fill_bytes(&mut bytes);
        Self(RistrettoPoint::from_uniform_bytes(&bytes))
    }
    fn identity() -> Self {
        Self(RistrettoPoint::identity())
    }
    fn generator() -> Self {
        Self(curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT)
    }
    fn is_identity(&self) -> Choice {
        self.ct_eq(&Self::identity())
    }
    fn double(&self) -> Self {
        *self + *self
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{ristretto_cycle::RistrettoCycle, Cycle};
    use group::Group;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    #[test]
    fn field_constants_canonical_values_and_batch_inversion() {
        assert!(bool::from(Scalar::from_repr([255; 32]).is_none()));
        assert!(bool::from(Scalar::ZERO.invert().is_none()));
        assert_eq!(Scalar::from(2) * Scalar::TWO_INV, Scalar::ONE);
        assert_eq!(Scalar::ROOT_OF_UNITY.pow_vartime([4]), Scalar::ONE);
        assert_ne!(Scalar::ROOT_OF_UNITY.square(), Scalar::ONE);
        assert_eq!(
            Scalar::ROOT_OF_UNITY * Scalar::ROOT_OF_UNITY_INV,
            Scalar::ONE
        );
        let mut rng = ChaCha20Rng::from_seed([91; 32]);
        let values: Vec<_> = (0..32).map(|_| Scalar::random(&mut rng)).collect();
        for value in &values {
            assert_eq!(Scalar::from_repr(value.to_repr()).unwrap(), *value);
            assert_eq!(*value * value.invert().unwrap(), Scalar::ONE);
            let (square, root) = Scalar::sqrt_ratio(&value.square(), &Scalar::ONE);
            assert!(bool::from(square));
            assert_eq!(root.square(), value.square());
        }
        let mut inverses = values.clone();
        let product = RistrettoCycle::scalar_batch_invert(&mut inverses);
        for (value, inverse) in values.iter().zip(&inverses) {
            assert_eq!(*value * inverse, Scalar::ONE);
        }
        assert_eq!(product, inverses.iter().product());
        assert_eq!(RistrettoCycle::scalar_batch_invert(&mut []), Scalar::ONE);
    }

    #[test]
    fn group_identity_and_explicit_wiping() {
        let mut scalar = Scalar::from(7);
        let mut point = Point::generator() * scalar;
        assert_eq!(point + Point::identity(), point);
        assert_eq!(point - point, Point::identity());
        assert_eq!(Point::generator() * Scalar::ZERO, Point::identity());
        scalar.zeroize();
        point.zeroize();
        assert_eq!(scalar.to_repr(), [0; 32]);
        assert_eq!(point, Point::identity());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_preserves_the_dalek_encoding() {
        let scalar = Scalar::from(17);
        let point = Point::generator() * scalar;
        let bytes = postcard::to_allocvec(&scalar).unwrap();
        assert_eq!(bytes, postcard::to_allocvec(&scalar.0).unwrap());
        assert_eq!(postcard::from_bytes::<Scalar>(&bytes).unwrap(), scalar);
        let bytes = postcard::to_allocvec(&point).unwrap();
        assert_eq!(bytes, postcard::to_allocvec(&point.0).unwrap());
        assert_eq!(postcard::from_bytes::<Point>(&bytes).unwrap(), point);
    }
}
