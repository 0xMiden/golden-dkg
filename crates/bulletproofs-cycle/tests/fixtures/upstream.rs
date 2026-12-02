use bulletproofs::{BulletproofGens, LinearProof};
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar, traits::VartimeMultiscalarMul};
use merlin::Transcript;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use sha3::Sha3_512;
use std::path::PathBuf;

fn main() {
    let destination = PathBuf::from(std::env::args_os().nth(1).unwrap());
    std::fs::create_dir_all(&destination).unwrap();
    let points: Vec<_> = BulletproofGens::new(16, 1)
        .share(0)
        .G(16)
        .copied()
        .collect();
    let generators: Vec<_> = points
        .iter()
        .flat_map(|p| p.compress().to_bytes())
        .collect();
    std::fs::write(destination.join("ristretto-generators.bin"), generators).unwrap();
    let pedersen = bulletproofs::PedersenGens::default();
    std::fs::write(
        destination.join("ristretto-pedersen.bin"),
        [
            pedersen.B.compress().as_bytes().as_slice(),
            pedersen.B_blinding.compress().as_bytes().as_slice(),
        ]
        .concat(),
    )
    .unwrap();
    let f = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"F");
    let b = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"B");
    for n in [1, 2, 4, 8, 16] {
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        let a: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let coefficients: Vec<_> = (0..n).map(|_| Scalar::random(&mut rng)).collect();
        let r = Scalar::random(&mut rng);
        let c: Scalar = a.iter().zip(&coefficients).map(|(x, y)| x * y).sum();
        let commitment = RistrettoPoint::vartime_multiscalar_mul(
            a.iter().copied().chain([r, c]),
            points[..n].iter().copied().chain([b, f]),
        )
        .compress();
        let proof = LinearProof::create(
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
        let bytes = proof.to_bytes();
        LinearProof::from_bytes(&bytes)
            .unwrap()
            .verify(
                &mut Transcript::new(b"linearprooftest"),
                &commitment,
                &points[..n],
                &f,
                &b,
                coefficients,
            )
            .unwrap();
        std::fs::write(destination.join(format!("ristretto-linear-{n}.bin")), bytes).unwrap();
    }
}
