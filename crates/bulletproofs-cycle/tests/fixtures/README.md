# Ristretto parity fixtures

These files were generated and verified by Bulletproofs 5.0.0 using Dalek 4.1.3
on stable Rust. The workspace uses Dalek 5.1 and does not depend on that upstream
crate. The tests compare new proof bytes with these files and verify each saved
proof with the current verifier.

`ristretto-generators.bin` contains the first 16 compressed G generators for
party zero. Each point is 32 bytes. `ristretto-pedersen.bin` contains B followed
by the blinding base from upstream's default generators. The proof files cover vector lengths 1, 2,
4, 8 and 16.

Each proof uses `ChaCha20Rng::from_seed([11; 32])`, reset for each vector length.
The inputs are the first n random scalars for a, the next n for b, and one
more for the blinding scalar. F and B use upstream's SHA3-512 hash-to-Ristretto
mapping on the bytes `F` and `B`. The transcript label is `linearprooftest`.

To reproduce the files, copy `upstream.rs` into a separate Rust 2021 crate as
`src/main.rs`. Use these dependencies:

```toml
[dependencies]
bulletproofs = "=5.0.0"
curve25519-dalek = { version = "=4.1.3", features = ["digest", "rand_core"] }
merlin = "3"
rand_chacha = "0.3"
sha3 = "0.10"
```

Run `cargo +stable run -- OUTPUT_DIRECTORY`. The generator verifies each proof
with upstream before writing it. Stable Rust avoids the affected AVX-512 backend
in this old Dalek release. See
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620).
