use super::{
    test_group::{self, Group, Scalar},
    test_support::{self, board, complete, decode, idx, nested, reshare_fixture, roundtrip},
};
use crate::{
    wire::{self, WireEncode, WireMessage},
    *,
};
use golden_core::GoldenGroup;
use proptest::prelude::*;
use std::sync::OnceLock;

fn fixture(params: VessParams) -> (test_support::Fixture<Group>, Vec<ReshareDealing<Group>>) {
    let f = reshare_fixture::<Group>(&[1, 2, 3], 2, &[2, 3, 7], 2, params, SharingKind::Key);
    let messages = board(&f);
    (f, messages)
}
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
fn frames() -> &'static [Vec<u8>] {
    static FRAMES: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    FRAMES.get_or_init(|| {
        let (f, board) = fixture(VessParams::Compact);
        let key = EpochEncryptionKey::<Group>::new([9; 32], idx(2), f.keys[&idx(2)].public_key())
            .unwrap();
        vec![
            wire::to_wire_bytes(&key),
            wire::to_wire_bytes(&f.config),
            wire::to_wire_bytes(&board[0]),
            f.config.recipients().to_nested_wire_bytes(),
            f.config.predecessor().to_nested_wire_bytes(),
            board[0].dealing.to_nested_wire_bytes(),
        ]
    })
}
fn canonical(kind: usize, bytes: &[u8]) -> Result<Vec<u8>> {
    match kind {
        0 => wire::from_wire_bytes::<EpochEncryptionKey<Group>>(bytes)
            .map(|v| wire::to_wire_bytes(&v)),
        1 => wire::from_wire_bytes::<ReshareConfig<Group>>(bytes).map(|v| wire::to_wire_bytes(&v)),
        2 => wire::from_wire_bytes::<ReshareDealing<Group>>(bytes).map(|v| wire::to_wire_bytes(&v)),
        3 => nested::<VessSetup<Group>>(bytes)
            .map(|v| v.to_nested_wire_bytes())
            .map_err(Into::into),
        4 => nested::<OldEpochState<Group>>(bytes)
            .map(|v| v.to_nested_wire_bytes())
            .map_err(Into::into),
        _ => nested::<VessDealing<Group>>(bytes)
            .map(|v| v.to_nested_wire_bytes())
            .map_err(Into::into),
    }
}
proptest! {
    #![proptest_config(ProptestConfig { cases: 192, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn decoders_reject_invalid_frames_or_preserve_canonical_bytes(
        mode in 0u8..5, offset in any::<usize>(), delta in 1u8..=255,
        arbitrary in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        for (kind, frame) in frames().iter().enumerate() {
            prop_assert_eq!(canonical(kind, frame).unwrap(), frame.as_slice());
            let mut bytes = frame.clone();
            match mode {
                0 => bytes = arbitrary.clone(),
                1 => bytes.truncate(offset % frame.len()),
                2 => bytes[offset % frame.len()] ^= delta,
                3 => { bytes.push(delta); bytes.extend_from_slice(&arbitrary); },
                _ => {},
            }
            let decoded = canonical(kind, &bytes);
            if mode == 1 || mode == 3 { prop_assert!(decoded.is_err()); }
            if let Ok(encoded) = decoded { prop_assert_eq!(encoded, bytes); }
        }
    }
}

#[test]
fn decoded_messages_complete_resharing() {
    let (f, board) = fixture(VessParams::Compact);
    let config = roundtrip(&f.config);
    assert_eq!(config.root(), f.config.root());
    let messages: Vec<_> = board.iter().map(roundtrip).collect();
    let accepted = select_accepted_dealers(&config, &messages).unwrap();
    for (&i, key) in &f.keys {
        assert!(complete(&accepted, i, key).is_ok());
    }
    let (f, board) = fixture(VessParams::Test);
    assert!(decode(&f.config).is_err());
    assert!(decode(&board[0]).is_err());
}

#[test]
fn nested_constructor_invariants_are_rechecked() {
    let (f, messages) = fixture(VessParams::Compact);
    for fault in 0..2 {
        let mut bad = messages[0].clone();
        for branch in &mut bad.dealing.branches {
            if let crate::vess::Branch::Masked {
                polynomial,
                ciphertext,
            } = branch
            {
                if fault == 0 {
                    polynomial[0] = Scalar(255);
                } else {
                    ciphertext.ephemeral = test_group::Element(0);
                }
                break;
            }
        }
        assert!(decode(&bad).is_err());
    }
    // Explicit malformed registry order and zero indices, without byte offsets.
    for indices in [[0u32, 3, 7], [2, 2, 7], [7, 3, 2]] {
        let mut bytes = vec![0];
        for count in [2u64, 3] {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        for (i, point) in indices
            .into_iter()
            .zip(f.config.recipients().recipients().values())
        {
            bytes.extend_from_slice(&i.to_be_bytes());
            bytes.extend_from_slice(&Group::encode_element(point));
        }
        assert!(nested::<VessSetup<Group>>(&bytes).is_err());
    }
    let zero = reshare_fixture::<Group>(
        &[1, 2, 3],
        2,
        &[2, 3, 7],
        2,
        VessParams::Compact,
        SharingKind::Zero,
    );
    let bytes = zero.config.predecessor().to_nested_wire_bytes();
    assert_eq!(
        nested::<OldEpochState<Group>>(&bytes).unwrap().kind(),
        SharingKind::Zero
    );
    for kind in 2..=255 {
        let mut bad = bytes.clone();
        bad[0] = kind;
        assert!(nested::<OldEpochState<Group>>(&bad).is_err());
    }
    assert!(EpochEncryptionKey::<Group>::new([7; 32], idx(1), Group::identity()).is_err());
}

#[test]
fn compact_layout_and_challenge_positions_match_independent_vectors() {
    // Literal field encodings with the bulk transcript framing.
    let mut bytes = vec![0];
    for count in [2u64, 3] {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    for root in [6, 7, 8] {
        bytes.extend_from_slice(&[root; 32]);
    }
    bytes.extend_from_slice(&[0, 100, 0, 59]);
    for r in 0..30 {
        bytes.extend_from_slice(&[17 + r, 83 + r, 0, 4, 31 + r, 101 + r, 171 + r]);
    }
    for r in 0..220 {
        bytes.extend_from_slice(&[r; 32]);
    }
    let dealing: VessDealing<Group> = nested(&bytes).unwrap();
    assert_eq!(
        hex::encode(dealing.root()),
        "87392c0ebc0c79b6fde2c428346dd33e5082b8c255cfc22dcf6af932e903ae58"
    );
    assert_eq!(dealing.to_nested_wire_bytes(), bytes);
    let message = ReshareDealing {
        dealer: idx(1),
        config_root: [5; 32],
        dealing,
    };
    assert_eq!(wire::to_wire_bytes(&message).len(), 7477);
    let _ = roundtrip(&message);
}

#[test]
fn compact_proof_matches_serial_bytes() {
    let bytes = crate::tests::round_trip::<golden_rustcrypto::P256Backend>();
    // Pin the new transcript under the fixture's fixed legacy envelope.
    let mut legacy = b"golden-vess-wire-v1\x02\0\0\0\0\0\0\0\x0fvess-dealing-v1\0\0\0\0\0\0\0\x12rustcrypto-p256-v1".to_vec();
    legacy.extend_from_slice(&bytes);
    assert_eq!(
        digest(&legacy),
        "74299b70c2c1e485847bc38ff7b0598c7770d8c9dfefe9b972bb3ff9a32a39d6"
    );
}

#[test]
fn dealing_root_hashes_wire_bytes_without_verifying_the_claimed_setup() {
    use sha2::{Digest, Sha256};
    let (f, messages) = fixture(VessParams::Test);
    let original = &messages[0].dealing;
    for change in 0..5 {
        let mut dealing = original.clone();
        match change {
            0 => {}
            1 => dealing.setup_root[0] ^= 1,
            2 => dealing.recipient_count += 1,
            3 => dealing.params = VessParams::Compact,
            _ => dealing.compressed[0] ^= 1,
        }
        let mut bytes = b"golden-vess-v1-dealing-wire".to_vec();
        bytes.extend_from_slice(&(Group::BACKEND_ID.len() as u64).to_be_bytes());
        bytes.extend_from_slice(Group::BACKEND_ID.as_bytes());
        bytes.extend_from_slice(&dealing.to_nested_wire_bytes());
        assert_eq!(dealing.root().as_slice(), Sha256::digest(&bytes).as_slice());
        assert_eq!(
            verify(f.config.recipients(), &dealing, &original.context()).is_ok(),
            change == 0,
        );
        if change != 0 {
            assert_ne!(dealing.root(), original.root());
        }
    }
}

#[test]
fn literal_config_layout_pins_nested_predecessor_and_setup() {
    let bytes = hex::decode(concat!(
        "676f6c64656e2d766573732d776972652d7631020000000000000011726573686172652d636f6e6669672d7631000000",
        "0000000014746573742d6d6f643436372d6f726465723233330909090909090909090909090909090909090909090909",
        "090909090909090909010101010101010101010101010101010101010101010101010101010101010102020202020202",
        "020202020202020202020202020202020202020202020202020000000000000000000000000000000100000000000000",
        "000200640404040404040404040404040404040404040404040404040404040404040404000000000000000300000001",
        "01280000000200b90000000300ae00000000000000000200000000000000030000000200d100000003016e0000000700",
        "5b",
    )).unwrap();
    let config = wire::from_wire_bytes::<ReshareConfig<Group>>(&bytes).unwrap();
    assert_eq!(
        hex::encode(config.root()),
        "13925411c0a493c0f0e002138e75e9d13ea6caf2e95545d38ccfccb42c879d62"
    );
    assert_eq!(wire::to_wire_bytes(&config), bytes);
}

#[test]
fn registration_has_a_fixed_independent_byte_example() {
    let key = EpochEncryptionKey::<Group>::new([9; 32], idx(2), test_group::Element(209)).unwrap();
    // 4^31 = 209 in the note's group. All envelope bytes are literal here.
    let expected = hex::decode(concat!(
        "676f6c64656e2d766573732d776972652d763101000000000000001765706f63682d656e6372797074696f6e2d",
        "6b65792d76310000000000000014746573742d6d6f643436372d6f726465723233330909090909090909090909",
        "0909090909090909090909090909090909090909090000000200d1",
    )).unwrap();
    assert_eq!(wire::to_wire_bytes(&key), expected);
    assert_eq!(expected.len(), 117);
    let decoded = roundtrip(&key);
    assert_eq!(decoded.run_id(), [9; 32]);
    assert_eq!(decoded.participant(), idx(2));
    assert_eq!(decoded.public_key(), key.public_key());
}

#[test]
fn predecessor_decode_rejects_excessive_consistency_work() {
    // This is a consistent constant polynomial, but its claimed threshold
    // would require 10,100 variable-base multiplications during decoding.
    let mut untrusted: OldEpochState<Group> = nested(&frames()[4]).unwrap();
    untrusted.threshold = 100;
    let key = untrusted.public_key;
    untrusted.public_shares = (1..=200).map(|i| (idx(i), key)).collect();
    let bytes = untrusted.to_nested_wire_bytes();
    assert!(nested::<OldEpochState<Group>>(&bytes).is_err());
}

#[cfg(feature = "serde")]
#[test]
fn serde_uses_canonical_bytes_and_bounds_sequence_input() {
    let (f, _) = fixture(VessParams::Compact);
    let bytes = postcard::to_allocvec(&f.config).unwrap();
    let decoded: ReshareConfig<Group> = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(
        wire::to_wire_bytes(&decoded),
        wire::to_wire_bytes(&f.config)
    );
    let sequence = serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(
        std::iter::repeat_n(0u8, wire::MAX_WIRE_BYTES + 1),
    );
    let result = <ReshareConfig<Group> as serde::Deserialize>::deserialize(sequence);
    assert_eq!(
        result.unwrap_err().to_string(),
        "wire payload exceeds byte limit"
    );
}

#[cfg(feature = "miden-serde")]
#[test]
fn miden_uses_canonical_bytes_and_rejects_unbounded_frames() {
    use miden_serde_utils::{ByteWriter, Deserializable, Serializable};
    let (f, _) = fixture(VessParams::Compact);
    let bytes = f.config.to_bytes();
    assert_eq!(bytes.len(), f.config.get_size_hint());
    let decoded = ReshareConfig::<Group>::read_from_bytes(&bytes).unwrap();
    assert_eq!(
        wire::to_wire_bytes(&decoded),
        wire::to_wire_bytes(&f.config)
    );
    let mut bad = Vec::new();
    bad.write_usize(wire::MAX_WIRE_BYTES + 1);
    let err = ReshareConfig::<Group>::read_from_bytes(&bad).unwrap_err();
    assert!(
        matches!(err, miden_serde_utils::DeserializationError::InvalidValue(message)
        if message == "wire payload exceeds byte limit")
    );
    let mut bytes = Vec::new();
    bytes.write_usize(3);
    bytes.extend_from_slice(&[1, 2, 3]);
    let error = ReshareConfig::<Group>::read_from_bytes(&bytes).unwrap_err();
    assert!(
        matches!(error, miden_serde_utils::DeserializationError::InvalidValue(message)
        if message == "invalid encoding")
    );
}

#[cfg(feature = "serde")]
impl PartialEq for EpochEncryptionKey<Group> {
    fn eq(&self, other: &Self) -> bool {
        wire::to_wire_bytes(self) == wire::to_wire_bytes(other)
    }
}

#[cfg(feature = "serde")]
#[test]
fn serde_accepts_owned_bytes_and_sequences_and_describes_bad_input() {
    use serde::Deserialize;
    use serde_test::{assert_de_tokens, assert_de_tokens_error, Token};
    let value = EpochEncryptionKey::<Group>::new([9; 32], idx(2), Group::generator()).unwrap();
    let bytes: &'static [u8] = Box::leak(wire::to_wire_bytes(&value).into_boxed_slice());
    assert_de_tokens(&value, &[Token::ByteBuf(bytes)]);
    let mut sequence = vec![Token::Seq {
        len: Some(bytes.len()),
    }];
    sequence.extend(bytes.iter().copied().map(Token::U8));
    sequence.push(Token::SeqEnd);
    assert_de_tokens(&value, &sequence);
    assert_de_tokens_error::<EpochEncryptionKey<Group>>(
        &[Token::U32(7)],
        "invalid type: integer `7`, expected canonical Golden wire bytes",
    );
    let no_hint = (0..)
        .take_while(|&i| i <= wire::MAX_WIRE_BYTES)
        .map(|_| 0u8);
    assert_eq!(no_hint.size_hint().1, None);
    let sequence = serde::de::value::SeqDeserializer::<_, serde::de::value::Error>::new(no_hint);
    let error = EpochEncryptionKey::<Group>::deserialize(sequence).unwrap_err();
    assert_eq!(error.to_string(), "wire payload exceeds byte limit");
}

thread_local! { static DECODER_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

struct DecodeProbe<T>(T);
impl<T: WireMessage> wire::WireEncode for DecodeProbe<T> {
    fn write_wire(&self, out: &mut Vec<u8>) {
        self.0.write_wire(out);
    }
}
impl<T: WireMessage> wire::WireDecode for DecodeProbe<T> {
    fn read_wire(reader: &mut golden_core::wire::WireReader<'_>) -> golden_core::Result<Self> {
        DECODER_ENTRIES.set(DECODER_ENTRIES.get() + 1);
        T::read_wire(reader).map(Self)
    }
}
impl<T: WireMessage> WireMessage for DecodeProbe<T> {
    const MAGIC: &'static [u8] = T::MAGIC;
    const TAG: u8 = T::TAG;
    const CODEC_ID: &'static str = T::CODEC_ID;
    const BACKEND_ID: &'static str = T::BACKEND_ID;
    const MAX_WIRE_BYTES: usize = T::MAX_WIRE_BYTES;
}

fn rejects_before_decoding<T: WireMessage>(valid: &[u8]) {
    DECODER_ENTRIES.set(0);
    let control = wire::from_wire_bytes::<DecodeProbe<T>>(valid).unwrap();
    assert_eq!(wire::to_wire_bytes(&control), valid);
    assert_eq!(DECODER_ENTRIES.get(), 1);
    for offset in [
        0,
        T::MAGIC.len(),
        T::MAGIC.len() + 1 + 8 + T::CODEC_ID.len() + 8,
    ] {
        let mut bad = valid.to_vec();
        bad[offset] ^= 1;
        assert!(wire::from_wire_bytes::<DecodeProbe<T>>(&bad).is_err());
    }
    let mut oversized = valid.to_vec();
    oversized.resize(wire::MAX_WIRE_BYTES + 1, 0);
    DECODER_ENTRIES.set(0);
    assert!(wire::from_wire_bytes::<DecodeProbe<T>>(&oversized).is_err());
    assert_eq!(DECODER_ENTRIES.get(), 0);
}

#[test]
fn all_public_decoders_reject_oversized_input_before_decoding() {
    let frames = frames();
    rejects_before_decoding::<EpochEncryptionKey<Group>>(&frames[0]);
    rejects_before_decoding::<ReshareConfig<Group>>(&frames[1]);
    rejects_before_decoding::<ReshareDealing<Group>>(&frames[2]);
}
