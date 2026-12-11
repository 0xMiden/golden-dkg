# Golden VESS

Golden VESS encrypts Shamir shares and lets anyone check them without seeing their values. It can change a key's committee and threshold while keeping the public key unchanged. The code follows [Simple VESS](https://eprint.iacr.org/2025/1175.pdf), sections 3 and 4, and [section 4 of the resharing note](https://hackmd.io/kEyO-fpnT6C1Nf45i3HqHA?view=).

## Committee change

Each new member needs a fresh `RecipientKey`. Create a `VessSetup` from the public encryption keys and new threshold. Import the accepted old sharing with `OldEpochState::from_dkg_output`, or use `OldEpochState::new` for an existing public share map. The old-state check proves consistency with a polynomial of degree less than the threshold. Nodes must trust the source sharing's generation and final acceptance.

A `ReshareConfig` binds the old state and both epochs to the new setup. Give each run a unique transition ID. For each committee, the fault bound `f`, threshold `t` and size `n` must satisfy `f < t <= n - f`.

Old members call `create_reshare_dealing` with their local shares. Nodes authenticate senders and supply one final board order to `select_accepted_dealers`. It checks the proofs and old public shares, then takes the first old threshold of valid distinct dealers.

New members call `RecipientKey::complete_reshare` with the accepted board. It consumes and wipes the encryption key on return, including errors. It combines shares with weights from the old dealer indices and checks the local result. `aggregate_reshare_public` gives the public result alone. Its `predecessor` can start the next resharing run.

The [EHTDH1 example](../golden-ehtdh1/examples/vess_resharing.rs) reshares both the key and zero shares, then opens an old record. It simulates generated Shamir shares and final boards in one process. Run it from the workspace root.

```console
make example-vess
```

## Proof settings and byte formats

The production `Compact` preset uses 250 branches and opens 30, for 128.65 bits of challenge entropy. The committee threshold is a separate setting.

The paper's bad-proof bound includes `Q_choose / binomial(N, M)`, where `Q_choose` counts attacker hash queries. Challenge entropy alone is not a security bound. The scheme also needs the paper's prime order group, random oracle and Diffie-Hellman assumptions.

`wire::to_wire_bytes` and `wire::from_wire_bytes` use `golden-vess-wire-v1`. Decoding checks structure and sizes. Proof verification and sender authentication remain separate steps. Secret keys and local outputs have no wire format.

Features `serde` and `miden-serde` wrap the same canonical public bytes. Feature `parallel` runs branch work on Rayon workers. Seeds are drawn before worker tasks, and results are hashed in branch order. The serial and parallel builds share fixed proof byte tests. Encryption keeps each branch's public ciphertext until it chooses the proof openings, so it encrypts each branch once.

Setups allow at most 256 recipients and `N * recipients * threshold <= 2,000,000`. Public messages are limited to 2 MiB. Supported groups are RustCrypto P-256 and K-256, Halo2curves Secp256k1, and Jubjub.

Public predecessor states also require `threshold * (recipients - threshold + 1) <= 1,024`. Decoding rejects larger consistency checks before reading the share registry or interpolating its shares. Resharing targets must fit the same bound so outputs can be decoded and used in later runs. The consistency check remains exact.

For a threshold of half the members rounded up, the limit is 63 members. Checking a 32-of-63 predecessor state takes exactly 1,024 group multiplications. A 32-of-64 state would need 1,056 and is rejected. The 256-member limit still allows larger committees with lower thresholds.

Standalone messages are key registrations, resharing configs and resharing dealings. VESS dealings are nested in resharing dealings. Setups and predecessor states are nested fields of each config. All public codecs start at v1, and registries reject repeated public keys.

## Transcript roots

Public roots use SHA-256. Setup and predecessor roots bind the backend where public keys and shares enter the transcript. Configuration roots compose those bindings. Associated data always binds the setup and context so standalone VESS and resharing use the same verification and decoding path.

The dealing root hashes the canonical nested wire bytes with a domain separator and backend ID. It includes the complete proof responses. Before verification it identifies unverified content, and the caller must still check the claimed setup against the expected setup. The predecessor root commits explicitly to the sharing kind and joint key as well as its public shares.

The completion root binds the configuration, accepted digest and aggregate commitment. These values suffice to recompute it without the full board. EHTDH1's joint registry root binds the pair of configurations, while its setup context carries the two completion roots separately.

`H_expand` and `H_enc` use SHAKE256 directly over their framed inputs. Challenge sampling consumes a continuous SHAKE256 stream seeded by `H_choose`. The `sha3` dependency enables zeroization of the sponge state and its input and output buffers. `H_compress` and `H_choose` remain separate as required by the simulator in section 4.1.2 of Simple VESS.

The fixed roots in `tests/transcript_roots.txt` cover expansion, encryption pads and the complete resharing root chain. They use the small order-233 test group and the production challenge sizes. An independent Python implementation computes the same vector using only the standard library. Run these checks from the workspace root.

```console
python3 crates/golden-vess/tests/reference_transcripts.py --check
cargo nextest run -p golden-vess -E 'test(full_transcript_chain)'
```

## Node duties

Nodes must agree on the old state and final board order. Encryption keys must be fresh for each run and separate from signing keys. EHTDH1 needs separate encryption keys for its key and zero runs.

Save both new shares before activating the new epoch, then drop the run's recipient encryption keys. Erase old shares after final acceptance, and keep them when a run fails. Nodes must also handle stored copies, backups and retained RNG state. Faulty members in both committees count against both fault bounds. Stake weights need a separate rule for assigning shares.

Secret owners wipe their buffers on drop and hide secrets in debug output. Caller copies and compiler temporaries need separate care. The pinned backends use constant-time multiplication for secret scalars. Source inspection and tests do not prove timing behavior on every compiler or CPU. Repeated resharing and its EHTDH1 use still need cryptographic review.
