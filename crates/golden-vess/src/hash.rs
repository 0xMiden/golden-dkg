//! Domain-separated hashes and unbiased sampling.

use golden_core::{GoldenGroup, GoldenScalar, TranscriptBuilder, TranscriptRoot};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub(crate) fn transcript(role: &'static [u8]) -> TranscriptBuilder {
    TranscriptBuilder::with_prefix(b"golden-vess-v1", role)
}

pub(crate) fn associated_data(setup: &TranscriptRoot, context: &TranscriptRoot) -> TranscriptRoot {
    let mut t = transcript(b"associated-data");
    t.bytes(b"setup", setup);
    t.bytes(b"context", context);
    t.root()
}

/// Counter-mode SHA-256 expansion. The seed may be secret.
pub(crate) struct Stream {
    seed: Zeroizing<[u8; 32]>,
    counter: u64,
}

impl Stream {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            counter: 0,
        }
    }

    pub(crate) fn bytes(&mut self, output: &mut [u8]) -> Result<()> {
        for chunk in output.chunks_mut(32) {
            let mut hash = Sha256::new();
            hash.update(b"golden-vess-v1-stream");
            hash.update(self.seed.as_ref());
            hash.update(self.counter.to_be_bytes());
            self.counter = self.counter.checked_add(1).ok_or(Error::SamplingFailed)?;
            let mut block = hash.finalize();
            chunk.copy_from_slice(&block[..chunk.len()]);
            block[..].zeroize();
        }
        Ok(())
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
            self.bytes(&mut bytes)?;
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
            self.bytes(&mut bytes)?;
            let value = u64::from_be_bytes(bytes);
            if value >= cutoff {
                return usize::try_from(value % bound).map_err(|_| Error::SamplingFailed);
            }
        }
        Err(Error::SamplingFailed)
    }
}

pub(crate) fn expand(ad: &TranscriptRoot, k: usize, seed: &[u8; 32]) -> Stream {
    let mut t = transcript(b"expand");
    t.bytes(b"ad", ad);
    t.usize(b"branch", k);
    t.bytes(b"seed", seed);
    Stream::new(t.root())
}

pub(crate) fn subset(seed: TranscriptRoot, n: usize, m: usize) -> Result<Vec<usize>> {
    if m == 0 || m > n {
        return Err(Error::InvalidConfiguration);
    }
    let mut stream = Stream::new(seed);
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
    t.usize(b"coefficients", coefficients.len());
    for coefficient in coefficients {
        t.element::<G>(b"coefficient", coefficient);
    }
}
