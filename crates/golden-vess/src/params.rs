//! Reviewed proof presets and public resource limits.

/// Maximum number of recipients in one setup.
pub const MAX_RECIPIENTS: usize = 256;
/// Maximum branch work, measured as `N * recipients * threshold`.
pub const MAX_BRANCH_WORK: usize = 2_000_000;
/// Maximum variable-base multiplications for exact predecessor consistency.
/// The cost is `threshold * (recipients - threshold + 1)`.
pub const MAX_PREDECESSOR_WORK: usize = 1_024;

pub(crate) fn validate_predecessor_dimensions(
    threshold: usize,
    recipients: usize,
) -> crate::Result<()> {
    let work = recipients
        .checked_sub(threshold)
        .and_then(|remaining| remaining.checked_add(1))
        .and_then(|checks| threshold.checked_mul(checks));
    if threshold == 0
        || recipients > MAX_RECIPIENTS
        || work.is_none_or(|n| n > MAX_PREDECESSOR_WORK)
    {
        return Err(crate::Error::InvalidPredecessor);
    }
    Ok(())
}

/// Fixed-size challenge-subset parameters.
///
/// Soundness is approximately `Q_choose / binomial(N, M)`, in addition to
/// the other terms in section 4.1.1. The preset does not promise an attacker
/// advantage of `2^-128` independently of its hash-query budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VessParams {
    /// 250 branches, 30 selected; about 128.65 bits of challenge entropy.
    #[default]
    Compact,
    /// Small challenge space for internal adversarial proof tests only.
    #[cfg(test)]
    Test,
}

impl VessParams {
    /// Total number of branches.
    pub fn repetitions(self) -> usize {
        match self {
            Self::Compact => 250,
            #[cfg(test)]
            Self::Test => 5,
        }
    }

    /// Number of branches opened with a masked polynomial and ciphertext.
    pub fn selected(self) -> usize {
        match self {
            Self::Compact => 30,
            #[cfg(test)]
            Self::Test => 2,
        }
    }
}

pub(crate) fn validate_dimensions(
    params: VessParams,
    threshold: usize,
    recipients: usize,
) -> crate::Result<()> {
    let work = params
        .repetitions()
        .checked_mul(recipients)
        .and_then(|n| n.checked_mul(threshold));
    if threshold == 0
        || threshold > recipients
        || recipients > MAX_RECIPIENTS
        || work.is_none_or(|n| n > MAX_BRANCH_WORK)
    {
        return Err(crate::Error::InvalidConfiguration);
    }
    Ok(())
}

pub(crate) fn coordinates<S: golden_core::GoldenScalar>(
    participants: impl IntoIterator<Item = golden_core::ParticipantIndex>,
) -> crate::Result<Vec<S>> {
    let mut result = Vec::new();
    for participant in participants {
        let x = participant.to_scalar::<S>()?;
        if bool::from(x.is_zero()) || result.contains(&x) {
            return Err(crate::Error::InvalidConfiguration);
        }
        result.push(x);
    }
    Ok(result)
}
