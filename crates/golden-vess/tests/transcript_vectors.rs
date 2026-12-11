//! Pinned roots computed independently by reference_transcripts.py.

use std::fmt::Write;

use golden_core::{GoldenGroup, Polynomial};
use rand_core::{CryptoRng, RngCore};

use super::{
    test_group::{Group, Scalar},
    test_support::{complete, idx, predecessor},
};
use crate::{hash, mre, *};

// Each branch gets 32 copies of a counter byte. These fixed values are only
// inputs to this test vector, and must never be used as protocol randomness.
struct SeedRng(u8);
impl RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(self.0);
        self.0 = self.0.wrapping_add(1);
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for SeedRng {}

#[test]
fn full_transcript_chain_matches_independent_vector() {
    let old = Polynomial::from_coefficients(vec![Scalar(42), Scalar(19)]).unwrap();
    let predecessor = predecessor::<Group>(&old, &[1, 2, 3], SharingKind::Key);
    let keys: std::collections::BTreeMap<_, _> = [(2, 17), (3, 23), (7, 31)]
        .into_iter()
        .map(|(i, secret)| {
            (
                idx(i),
                RecipientKey::<Group>::from_secret(Scalar(secret)).unwrap(),
            )
        })
        .collect();
    let setup = VessSetup::new(
        VessParams::Compact,
        2,
        keys.iter().map(|(&i, key)| (i, key.public_key())),
    )
    .unwrap();
    let config = ReshareConfig::new(
        [9; 32],
        [1; 32],
        [2; 32],
        predecessor,
        setup,
        CorruptionBounds { old: 1, new: 1 },
    )
    .unwrap();
    let mut actual = String::new();
    fn record(out: &mut String, name: &str, bytes: &[u8]) {
        writeln!(out, "{name} {}", hex::encode(bytes)).unwrap();
    }
    record(&mut actual, "setup", &config.recipients().root());
    record(&mut actual, "predecessor", &config.predecessor().root());
    record(&mut actual, "config", &config.root());
    let mut board = Vec::new();
    for dealer in [1, 2] {
        let context = config.dealer_context(idx(dealer));
        let ad = hash::associated_data(&config.recipients().root(), &context);
        let seed = [(10 * dealer) as u8; 32];
        let mut expanded = [0; 32];
        hash::expand(&ad, 0, &seed).bytes(&mut expanded);
        let beta = hash::expand(&ad, 0, &seed).scalar::<Scalar>().unwrap();
        let zero = Polynomial::from_coefficients(vec![Scalar(0); 2]).unwrap();
        let pads = mre::encrypt(config.recipients(), &ad, 0, &beta, &zero).unwrap();
        let polynomial = Polynomial::from_coefficients(vec![
            old.evaluate(idx(dealer)).unwrap().value,
            Scalar((11 + dealer) as u8),
        ])
        .unwrap();
        let dealing = encrypt(
            config.recipients(),
            &polynomial,
            context,
            &mut SeedRng(seed[0]),
        )
        .unwrap();
        let mut choose = hash::transcript(b"choose");
        choose.bytes(b"ad", &ad);
        choose.elements::<Group>(b"coefficients", dealing.commitment().coefficients());
        choose.bytes(b"compressed", &dealing.compressed);
        for (name, bytes) in [
            ("context", context.as_slice()),
            ("ad", ad.as_slice()),
            ("expand", expanded.as_slice()),
            ("pad", &pads.shares[..1]),
            ("compress", dealing.compressed.as_slice()),
            ("choose", choose.root().as_slice()),
        ] {
            record(&mut actual, &format!("{name}_{dealer}"), bytes);
        }
        let selected = dealing.selected(&ad).unwrap();
        let subset = selected
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        writeln!(actual, "subset_{dealer} {subset}").unwrap();
        record(&mut actual, &format!("dealing_{dealer}"), &dealing.root());
        board.push(ReshareDealing {
            dealer: idx(dealer),
            config_root: config.root(),
            dealing,
        });
    }
    let accepted = select_accepted_dealers(&config, &board).unwrap();
    let public = aggregate_reshare_public(&accepted).unwrap();
    record(&mut actual, "accepted", &accepted.root());
    let aggregate: Vec<_> = public
        .commitment
        .coefficients()
        .iter()
        .flat_map(Group::encode_element)
        .collect();
    record(&mut actual, "aggregate", &aggregate);
    record(
        &mut actual,
        "completion",
        &public.predecessor.completion_root(),
    );
    assert_eq!(actual, include_str!("transcript_roots.txt"));
    for (&recipient, key) in &keys {
        let output = complete(&accepted, recipient, key).unwrap();
        assert!(public
            .commitment
            .verify_share(output.secret_share())
            .unwrap());
    }
}
