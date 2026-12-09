//! Domain-separated hashes and unbiased sampling.

use golden_core::{GoldenGroup, GoldenScalar, TranscriptBuilder, TranscriptRoot};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256, Shake256Reader,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub(crate) fn transcript(role: &'static [u8]) -> TranscriptBuilder {
    TranscriptBuilder::with_prefix(b"golden-vess-v1", role)
}

// Standalone VESS and resharing use H(setup, context) so verification and wire
// decoding derive the same challenge without a mode-dependent branch layout.
pub(crate) fn associated_data(setup: &TranscriptRoot, context: &TranscriptRoot) -> TranscriptRoot {
    let mut t = transcript(b"associated-data");
    t.bytes(b"setup", setup);
    t.bytes(b"context", context);
    t.root()
}

/// SHAKE256 with the same field framing as the public SHA-256 transcripts.
pub(crate) struct XofTranscript {
    hasher: Shake256,
}

impl XofTranscript {
    pub(crate) fn new(role: &'static [u8]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(b"golden-vess-v1");
        hasher.update(&(role.len() as u64).to_be_bytes());
        hasher.update(role);
        Self { hasher }
    }

    pub(crate) fn bytes(&mut self, label: &'static [u8], bytes: &[u8]) {
        self.hasher.update(&(label.len() as u64).to_be_bytes());
        self.hasher.update(label);
        self.hasher.update(&(bytes.len() as u64).to_be_bytes());
        self.hasher.update(bytes);
    }

    pub(crate) fn usize(&mut self, label: &'static [u8], value: usize) {
        self.bytes(label, &(value as u64).to_be_bytes());
    }

    pub(crate) fn stream(self) -> Stream {
        Stream {
            reader: self.hasher.finalize_xof(),
        }
    }
}

/// Continuous SHAKE256 output. Reading in chunks preserves every output byte.
/// With sha3's `zeroize` feature, the reader core and its output buffer wipe
/// on drop; the absorbing core and input buffer also wipe on finalization.
pub(crate) struct Stream {
    reader: Shake256Reader,
}

impl Stream {
    pub(crate) fn bytes(&mut self, output: &mut [u8]) {
        self.reader.read(output);
    }

    pub(crate) fn scalar<S>(&mut self) -> Result<S>
    where
        S: GoldenScalar,
        S::Repr: Zeroize + for<'a> TryFrom<&'a [u8]>,
    {
        // A finite bound handles broken/custom field implementations without
        // an unbounded loop. Existing workspace fields accept at least 1/32
        // of uniformly random canonical-width strings.
        let mut bytes = Zeroizing::new(vec![0; S::REPR_BYTES]);
        for _ in 0..4096 {
            self.bytes(&mut bytes);
            let repr = Zeroizing::new(
                S::Repr::try_from(bytes.as_slice()).map_err(|_| Error::SamplingFailed)?,
            );
            if let Ok(value) = S::from_repr(&repr) {
                return Ok(value);
            }
        }
        Err(Error::SamplingFailed)
    }

    fn below(&mut self, bound: usize) -> Result<usize> {
        let bound = u64::try_from(bound).map_err(|_| Error::SamplingFailed)?;
        if bound == 0 {
            return Err(Error::SamplingFailed);
        }
        let cutoff = bound.wrapping_neg() % bound;
        for _ in 0..4096 {
            let mut bytes = [0; 8];
            self.bytes(&mut bytes);
            let value = u64::from_be_bytes(bytes);
            if value >= cutoff {
                return usize::try_from(value % bound).map_err(|_| Error::SamplingFailed);
            }
        }
        Err(Error::SamplingFailed)
    }
}

pub(crate) fn expand(ad: &TranscriptRoot, k: usize, seed: &[u8; 32]) -> Stream {
    let mut t = XofTranscript::new(b"expand");
    t.bytes(b"ad", ad);
    t.usize(b"branch", k);
    t.bytes(b"seed", seed);
    t.stream()
}

pub(crate) fn subset(seed: TranscriptRoot, n: usize, m: usize) -> Result<Vec<usize>> {
    if m == 0 || m > n {
        return Err(Error::InvalidConfiguration);
    }
    let mut t = XofTranscript::new(b"subset");
    t.bytes(b"seed", &seed);
    let mut stream = t.stream();
    let mut indices: Vec<_> = (0..n).collect();
    for i in 0..m {
        let j = i + stream.below(n - i)?;
        indices.swap(i, j);
    }
    indices.truncate(m);
    indices.sort_unstable();
    Ok(indices)
}

pub(crate) fn append_commitment<G: GoldenGroup>(
    t: &mut TranscriptBuilder,
    coefficients: &[G::Element],
) {
    t.elements::<G>(b"coefficients", coefficients);
}
