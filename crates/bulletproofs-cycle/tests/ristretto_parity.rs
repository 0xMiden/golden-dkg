//! Fixed outputs from zkcrypto/bulletproofs 5.0.0 on Dalek 4.1.3.
//! See fixtures/README.md for the upstream inputs and verification steps.

#![allow(non_snake_case)]
#![allow(clippy::unwrap_used)]

use bulletproofs_cycle::{
    generators::{BulletproofGens, PedersenGens},
    ristretto_cycle::{Point, RistrettoCycle, Scalar},
    util::inner_product,
    Cycle, LinearProof,
};
use curve25519_dalek::ristretto::RistrettoPoint;
use ff::Field;
use merlin::Transcript;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use sha3::{Digest, Sha3_512};

const GENERATORS: &[u8] = include_bytes!("fixtures/ristretto-generators.bin");

#[test]
fn generators_match_upstream() {
    let ours: Vec<u8> = BulletproofGens::<RistrettoCycle>::new(16, 1)
        .share(0)
        .G(16)
        .flat_map(|p| p.0.compress().to_bytes())
        .collect();
    assert_eq!(ours, GENERATORS);
    let pedersen = PedersenGens::<RistrettoCycle>::default();
    let encoded = [
        pedersen.B.0.compress().as_bytes().as_slice(),
        pedersen.B_blinding.0.compress().as_bytes().as_slice(),
    ]
    .concat();
    assert_eq!(encoded, include_bytes!("fixtures/ristretto-pedersen.bin"));
}

#[test]
fn linear_proofs_match_and_verify_upstream_fixtures() {
    let points: Vec<Point> = GENERATORS
        .as_chunks::<32>()
        .0
        .iter()
        .map(|bytes| {
            RistrettoCycle::compressed_decompress(&RistrettoCycle::compressed_from_bytes(bytes))
                .unwrap()
        })
        .collect();
    let f = Point(RistrettoPoint::from_uniform_bytes(
        &Sha3_512::digest(b"F").into(),
    ));
    let b = Point(RistrettoPoint::from_uniform_bytes(
        &Sha3_512::digest(b"B").into(),
    ));
    for (n, expected) in [
        (
            1,
            include_bytes!("fixtures/ristretto-linear-1.bin").as_slice(),
        ),
        (
            2,
            include_bytes!("fixtures/ristretto-linear-2.bin").as_slice(),
        ),
        (
            4,
            include_bytes!("fixtures/ristretto-linear-4.bin").as_slice(),
        ),
        (
            8,
            include_bytes!("fixtures/ristretto-linear-8.bin").as_slice(),
        ),
        (
            16,
            include_bytes!("fixtures/ristretto-linear-16.bin").as_slice(),
        ),
    ] {
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        let a: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let coefficients: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let r = Scalar::random(&mut rng);
        let c = inner_product(&a, &coefficients);
        let mut scalars = a.clone();
        scalars.extend([r, c]);
        let mut bases = points[..n].to_vec();
        bases.extend([b, f]);
        let commitment =
            RistrettoCycle::point_compress(&RistrettoCycle::vartime_msm(&scalars, &bases));
        let proof = LinearProof::<RistrettoCycle>::create(
            &mut Transcript::new(b"linearprooftest"),
            &mut rng,
            &commitment,
            r,
            a,
            coefficients.clone(),
            points[..n].to_vec(),
            &f,
            &b,
        )
        .unwrap();
        assert_eq!(
            proof.to_bytes(),
            expected,
            "upstream proof diverged at n={n}"
        );
        let upstream = LinearProof::<RistrettoCycle>::from_bytes(expected).unwrap();
        upstream
            .verify(
                &mut Transcript::new(b"linearprooftest"),
                &commitment,
                &points[..n],
                &f,
                &b,
                coefficients,
            )
            .unwrap();
    }
}
