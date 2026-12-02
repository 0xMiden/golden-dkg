//! The note's order-233 subgroup of the integers modulo 467, for tests only.

use golden_core::{Error, FieldByteOrder, GoldenGroup, GoldenScalar, Result};
use rand_core::CryptoRngCore;
use subtle::{Choice, ConstantTimeEq};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Scalar(pub(crate) u8);
thread_local! { static WIPES: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) }; }
impl zeroize::Zeroize for Scalar {
    fn zeroize(&mut self) {
        WIPES.with_borrow_mut(|log| {
            if let Some(log) = log {
                log.push(self.0);
            }
        });
        self.0.zeroize();
    }
}
pub(crate) fn record_wipes<T>(f: impl FnOnce() -> T) -> (T, Vec<u8>) {
    assert!(WIPES.replace(Some(Vec::new())).is_none());
    let result = f();
    (result, WIPES.take().unwrap())
}
impl ConstantTimeEq for Scalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}
impl GoldenScalar for Scalar {
    type Repr = [u8; 1];
    const REPR_BYTES: usize = 1;
    fn zero() -> Self {
        Self(0)
    }
    fn one() -> Self {
        Self(1)
    }
    fn random(rng: &mut impl CryptoRngCore) -> Self {
        loop {
            let byte = (rng.next_u32() & 255) as u8;
            if byte < 233 {
                return Self(byte);
            }
        }
    }
    fn from_u64(value: u64) -> Result<Self> {
        if value < 233 {
            Ok(Self(value as u8))
        } else {
            Err(Error::InvalidEncoding)
        }
    }
    fn add(&self, rhs: &Self) -> Self {
        Self(((u16::from(self.0) + u16::from(rhs.0)) % 233) as u8)
    }
    fn sub(&self, rhs: &Self) -> Self {
        Self(((233 + u16::from(self.0) - u16::from(rhs.0)) % 233) as u8)
    }
    fn mul(&self, rhs: &Self) -> Self {
        Self(((u16::from(self.0) * u16::from(rhs.0)) % 233) as u8)
    }
    fn invert(&self) -> Option<Self> {
        (1..233)
            .map(Self)
            .find(|candidate| self.mul(candidate) == Self::one())
    }
    fn to_repr(&self) -> Self::Repr {
        [self.0]
    }
    fn from_repr(repr: &Self::Repr) -> Result<Self> {
        Self::from_u64(u64::from(repr[0]))
    }
    fn modulus() -> Self::Repr {
        [233]
    }
    fn repr_byte_order() -> FieldByteOrder {
        FieldByteOrder::BigEndian
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Element(pub(crate) u16);
impl Default for Element {
    fn default() -> Self {
        Self(1)
    }
}
impl zeroize::DefaultIsZeroes for Element {}
impl ConstantTimeEq for Element {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

fn power(mut base: u16, mut exponent: u16) -> u16 {
    let mut result = 1;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = ((u32::from(result) * u32::from(base)) % 467) as u16;
        }
        base = ((u32::from(base) * u32::from(base)) % 467) as u16;
        exponent >>= 1;
    }
    result
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Group {}
impl GoldenGroup for Group {
    type Scalar = Scalar;
    type Element = Element;
    type ElementRepr = [u8; 2];
    const ELEMENT_REPR_BYTES: usize = 2;
    const BACKEND_ID: &'static str = "test-mod467-order233";
    fn generator() -> Element {
        Element(4)
    }
    fn identity() -> Element {
        Element(1)
    }
    fn add(a: &Element, b: &Element) -> Element {
        Element(((u32::from(a.0) * u32::from(b.0)) % 467) as u16)
    }
    fn sub(a: &Element, b: &Element) -> Element {
        Self::add(a, &Element(power(b.0, 232)))
    }
    fn mul(point: &Element, scalar: &Scalar) -> Element {
        Element(power(point.0, u16::from(scalar.0)))
    }
    fn is_identity(point: &Element) -> Choice {
        point.ct_eq(&Self::identity())
    }
    fn encode_element(point: &Element) -> Self::ElementRepr {
        point.0.to_be_bytes()
    }
    fn decode_element(repr: &Self::ElementRepr) -> Result<Element> {
        let value = u16::from_be_bytes(*repr);
        if value == 0 || value >= 467 || power(value, 233) != 1 {
            return Err(Error::InvalidEncoding);
        }
        Ok(Element(value))
    }
}
