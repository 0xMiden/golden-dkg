//! Errors returned by VESS and resharing.

/// A VESS operation failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// A core arithmetic or encoding operation failed.
    #[error(transparent)]
    Core(#[from] golden_core::Error),
    /// A configuration is invalid or exceeds the supported work limit.
    #[error("invalid VESS configuration")]
    InvalidConfiguration,
    /// The dealing does not match the setup or proof transcript.
    #[error("invalid VESS dealing")]
    InvalidDealing,
    /// A recipient is missing or its local key does not match.
    #[error("recipient key mismatch")]
    RecipientKeyMismatch,
    /// No selected branch yielded a share matching its commitment.
    #[error("VESS decryption failed")]
    DecryptionFailed,
    /// The bounded rejection sampler exhausted its counter.
    #[error("VESS sampling failed")]
    SamplingFailed,
    /// The predecessor shares do not describe the claimed sharing.
    #[error("invalid resharing predecessor")]
    InvalidPredecessor,
    /// The old and new committees do not satisfy the declared fault bounds.
    #[error("invalid resharing configuration")]
    InvalidReshareConfiguration,
    /// A dealer's local secret or constant commitment differs from its old share.
    #[error("resharing predecessor share mismatch")]
    PredecessorShareMismatch,
    /// The finalized board has too few valid distinct old dealers.
    #[error("insufficient valid resharing dealers")]
    InsufficientDealers,
    /// Aggregation failed the preserved-key or local-share invariant.
    #[error("resharing output does not match its public commitment")]
    InvalidReshareOutput,
}

/// Result of a VESS operation.
pub type Result<T> = core::result::Result<T, Error>;
