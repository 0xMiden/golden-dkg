# bulletproofs-cycle

Bulletproofs R1CS over configurable curve cycles.

This crate is part of [Golden DKG](https://github.com/0xMiden/golden-dkg). It
provides the R1CS and inner product proof layer used by the paper backed Golden
eVRF.

The `ristretto` feature uses Dalek 5.1 through `ristretto_cycle::Scalar` and
`ristretto_cycle::Point`. These wrappers keep the ff/group 0.13 traits used by
the other curves. Use `From` conversions or the public `.0` field to pass
values to Dalek APIs. Scalar and point encodings are unchanged.

The `bulletproofs-compat` tests compare against fixed outputs from upstream
Bulletproofs 5.0.0. The [fixture notes](tests/fixtures/README.md) describe their
inputs and generation. This avoids retaining upstream's Dalek 4 dependency.
