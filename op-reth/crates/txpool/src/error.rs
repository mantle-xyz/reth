use crate::interop_filter::InteropTxValidatorError;
use reth_transaction_pool::error::PoolTransactionError;
use std::any::Any;

/// Wrapper for [`InteropTxValidatorError`] to implement [`PoolTransactionError`] for it.
#[derive(thiserror::Error, Debug)]
pub enum InvalidCrossTx {
    /// Errors produced by interop filter validation.
    #[error(transparent)]
    ValidationError(#[from] InteropTxValidatorError),
    /// Error caused by a cross chain tx before the Lagoon hardfork (interop activation) is active
    #[error("cross chain tx is invalid before interop")]
    CrossChainTxPreInterop,
    /// Rejected because failsafe mode is active — all interop txs are blocked.
    #[error("interop failsafe is active")]
    FailsafeEnabled,
}

impl InvalidCrossTx {
    /// Whether a validation verdict means the tx is definitively invalid and must be evicted.
    ///
    /// Distinct from [`is_bad_transaction`](Self::is_bad_transaction), which decides peer
    /// penalization. Only a decisive invalid verdict is evicted; transient or non-decisive results
    /// (quorum miss, timeout, data-unavailable, disagreement) are retained so an unreachable
    /// interop filter cannot drain the pool. Failsafe is handled by the whole-pool eviction.
    pub const fn is_definitive_invalid(&self) -> bool {
        match self {
            Self::CrossChainTxPreInterop => true,
            Self::ValidationError(err) => err.is_definitive_invalid(),
            Self::FailsafeEnabled => false,
        }
    }
}

impl PoolTransactionError for InvalidCrossTx {
    fn is_bad_transaction(&self) -> bool {
        match self {
            Self::CrossChainTxPreInterop => true,
            Self::ValidationError(_) | Self::FailsafeEnabled => false,
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The transaction's Jovian DA footprint (`estimated_da_size × daFootprintGasScalar`) exceeds the
/// gas limit of the blocks this node builds. That is the block gas limit, or `miner_setGasLimit` if
/// that is lower.
///
/// See <https://specs.optimism.io/protocol/jovian/exec-engine.html#da-footprint-block-limit>.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("transaction DA footprint {footprint} exceeds gas limit {gas_limit}")]
pub struct DaFootprintExceedsGasLimit {
    /// The transaction's DA footprint.
    pub footprint: u64,
    /// The gas limit it was checked against.
    pub gas_limit: u64,
}

impl PoolTransactionError for DaFootprintExceedsGasLimit {
    /// The limit may be this node's own `miner_setGasLimit`, which other nodes don't share, so a
    /// peer relaying the transaction isn't necessarily misbehaving. Don't penalize it.
    fn is_bad_transaction(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interop_filter::InteropTxValidatorError;
    use op_alloy_rpc_types::SuperchainDAError;
    use rstest::rstest;

    #[rstest]
    #[case::invalid_entry(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::InvalidEntry(
            SuperchainDAError::ConflictingData,
        )),
        true,
        false
    )]
    #[case::rejected(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::Rejected {
            code: -32602,
            message: "failed to parse access entry".to_string(),
        }),
        true,
        false
    )]
    #[case::pre_interop(InvalidCrossTx::CrossChainTxPreInterop, true, true)]
    #[case::outer_failsafe(InvalidCrossTx::FailsafeEnabled, false, false)]
    #[case::quorum_not_reached(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::QuorumNotReached {
            received: 1,
            required: 2,
        }),
        false,
        false
    )]
    #[case::data_unavailable(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::DataUnavailable { code: -321401 }),
        false,
        false
    )]
    #[case::timeout(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::Timeout(2)),
        false,
        false
    )]
    #[case::disagreement(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::Disagreement {
            valid: 1,
            invalid: 1,
        }),
        false,
        false
    )]
    #[case::inner_failsafe(
        InvalidCrossTx::ValidationError(InteropTxValidatorError::FailsafeEnabled),
        false,
        false
    )]
    fn invalid_cross_tx_predicates(
        #[case] err: InvalidCrossTx,
        #[case] expected_definitive_invalid: bool,
        #[case] expected_bad_transaction: bool,
    ) {
        assert_eq!(err.is_definitive_invalid(), expected_definitive_invalid);
        assert_eq!(err.is_bad_transaction(), expected_bad_transaction);
    }
}

/// [MANTLE] Reasons a native AA (EIP-8430) transaction is refused by the pool.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum Eip8430PoolError {
    /// The native AA fork is not active at the pool's head.
    #[error("native AA transactions are not active")]
    NotActive,
    /// Parallel lanes and nonce-free transactions need the lane pool, which is not available yet.
    #[error("native AA nonce lanes are not supported by the pool")]
    LaneNotSupported,
    /// The pool transaction does not carry its native AA body.
    #[error("native AA body is unavailable")]
    MissingBody,
    /// A signature does not authenticate the sender or payer.
    #[error(transparent)]
    Authorization(#[from] op_alloy_consensus::transaction::eip8430::AuthorizationError),
    /// The authenticated sender differs from the sender the pool recovered.
    #[error("native AA sender does not match the recovered signer")]
    SenderMismatch,
    /// Chain binding, nonce fields or gas budget violate the protocol.
    #[error(transparent)]
    Protocol(#[from] op_alloy_consensus::transaction::eip8430::ProtocolError),
    /// Fee fields violate the protocol or pool policy.
    #[error(transparent)]
    Fee(#[from] op_alloy_consensus::transaction::eip8430::PoolFeeError),
    /// The validity window excludes the pool's head time.
    #[error("native AA validity window excludes the current time")]
    OutsideValidityWindow,
}

impl PoolTransactionError for Eip8430PoolError {
    fn is_bad_transaction(&self) -> bool {
        // Malformed or forged transactions penalize the peer. Activation, window and lane
        // support depend on this node's state and configuration, so they do not.
        matches!(
            self,
            Self::Authorization(_) | Self::SenderMismatch | Self::Protocol(_) | Self::Fee(_)
        )
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}
