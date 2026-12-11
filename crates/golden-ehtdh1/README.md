# golden-ehtdh1

Context bound threshold encryption for Golden distributed key generation.

This crate implements EHTDH1 from
[ePrint 2025/279](https://eprint.iacr.org/2025/279). It converts two completed
Golden DKG runs into a public sealing key, public verification shares, and one
secret share for each participant. The first DKG run shares the decryption
secret. The second shares zero so that each decryption share is bound to one
decryption context.

The crate provides:

* Writers can encrypt data with the public sealing key.
* Participants can produce shares for one decryption context.
* Combiners can use an exact threshold set or search a larger quorum.
* Applications can store and exchange values with the canonical wire encoding.
* Optional adapters expose the same bytes through Serde or
  `miden-serde-utils`.

## Threshold record example

The `threshold_records` example shows how to protect large stored records. It
uses authenticated symmetric encryption for each record value and uses EHTDH1
only for the 32 byte content key. It also shows setup, wire encoding, quorum
recovery, and rejection of shares made for different contexts.

Run it with:

```console
cargo run -p golden-ehtdh1 --example threshold_records --features prototype-bridge
```

## Features

The crate has no default features.

* `serde` provides Serde adapters that use the canonical wire encoding.
* `miden-serde` provides `miden-serde-utils` adapters that use the same bytes.
* `prototype-bridge` enables the fast Golden DKG bridge example and tests.
* `vess-bridge` builds EHTDH1 material from paired Simple VESS transitions.
* `halo2curves-secp256k1` enables the ignored integration test for the
  Secp256k1 and Secq256k1 proof backend.

## Committee resharing

With `vess-bridge`, `material_from_vess_outputs` accepts completed key and zero
resharings. Give each run fresh encryption keys and use
`derive_vess_context_transition_id` to set the zero run's ID. Both runs must
use the same old and new committees, thresholds and epochs. The bridge binds
both configs and completion roots into the new setup.

The public sealing key and ciphertext bytes stay unchanged. New members can
decrypt records sealed before the change. Returned material wipes its secrets
on drop. Use `material.unsealing_share()` for a local copy that also wipes on drop.

Run `make example-vess` from the workspace root for a 2-of-3 refresh that opens
an old record. The [example](examples/vess_resharing.rs) starts from generated
Shamir shares in one process. Production nodes import authenticated DKG outputs.
See [golden-vess](../golden-vess/README.md) for node duties and measured costs.

## Security scope

Callers must:

* Protect participant secret shares.
* Authenticate requests for decryption shares.
* Supply the intended setup, associated data, and decryption context.

This crate does not encrypt record values. Nodes handle authorization,
networking, replay prevention and secret custody. During resharing, nodes agree
on final board order and save both new shares before activating the new epoch.
After saving the new shares, nodes erase the run's encryption keys. They erase
old shares once the change is final.

See the [crate documentation](https://docs.rs/golden-ehtdh1) for the protocol
mapping, caller obligations, and API examples. See the
[Golden DKG repository](https://github.com/0xMiden/golden-dkg) for the full
workspace.

## License

This crate is available under the MIT License or the Apache License, Version
2.0, at your option.
