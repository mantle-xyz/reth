//! Errors the Mantle pool reports for transactions it refuses.

use reth_transaction_pool::error::PoolTransactionError;
use std::any::Any;

/// Reasons a native AA (EIP-8430) transaction is refused by the pool.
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
