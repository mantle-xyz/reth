//! RPC errors specific to OP.

use alloy_json_rpc::ErrorPayload;
use alloy_op_evm::OpTxError;
use alloy_primitives::Bytes;
use alloy_rpc_types_eth::{BlockError, error::EthRpcErrorCode};
use alloy_transport::{RpcError, TransportErrorKind};
use jsonrpsee_types::error::{INTERNAL_ERROR_CODE, INVALID_PARAMS_CODE};
use op_alloy_consensus::PostExecPayloadValidationError;
use op_revm::OpHaltReason;
use reth_evm::execute::ProviderError;
use reth_optimism_evm::OpBlockExecutionError;
use reth_rpc_eth_api::{AsEthApiError, EthTxEnvError, TransactionConversionError};
use reth_rpc_eth_types::{
    EthApiError,
    error::api::{FromEvmHalt, FromRevert},
};
use reth_rpc_server_types::result::{internal_rpc_err, rpc_err};
use revm::context_interface::result::{EVMError, InvalidTransaction};
use std::{convert::Infallible, fmt::Display};

/// Optimism specific errors, that extend [`EthApiError`].
#[derive(Debug, thiserror::Error)]
pub enum OpEthApiError {
    /// L1 ethereum error.
    #[error(transparent)]
    Eth(#[from] EthApiError),
    /// EVM error originating from invalid optimism data.
    #[error(transparent)]
    Evm(#[from] OpBlockExecutionError),
    /// Thrown when calculating L1 gas fee.
    #[error("failed to calculate l1 gas fee")]
    L1BlockFeeError,
    /// Thrown when calculating L1 gas used
    #[error("failed to calculate l1 gas used")]
    L1BlockGasError,
    /// Wrapper for [`revm_primitives::InvalidTransaction`](InvalidTransaction).
    #[error(transparent)]
    InvalidTransaction(#[from] OpInvalidTransactionError),
    /// Invalid post-exec payload or post-exec transaction placement.
    #[error(transparent)]
    InvalidPostExecPayload(#[from] PostExecPayloadValidationError),
    /// Sequencer client error.
    #[error(transparent)]
    Sequencer(#[from] SequencerClientError),
    /// [MANTLE] A send method (`eth_sendRawTransaction*`) received a native AA (EIP-8430, type
    /// `0x79`) transaction before the fork is active at the latest block.
    #[error("native AA transactions are not active")]
    NativeAaNotActiveAtLatest,
}

impl AsEthApiError for OpEthApiError {
    fn as_err(&self) -> Option<&EthApiError> {
        match self {
            Self::Eth(err) => Some(err),
            _ => None,
        }
    }
}

impl From<OpEthApiError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: OpEthApiError) -> Self {
        match err {
            OpEthApiError::Eth(err) => err.into(),
            OpEthApiError::InvalidTransaction(err) => err.into(),
            OpEthApiError::Evm(_) |
            OpEthApiError::L1BlockFeeError |
            OpEthApiError::L1BlockGasError |
            OpEthApiError::InvalidPostExecPayload(_) => internal_rpc_err(err.to_string()),
            OpEthApiError::Sequencer(err) => err.into(),
            // [MANTLE] Same code as Base's send-time fork gate (`TxBaseNotAccepted`).
            OpEthApiError::NativeAaNotActiveAtLatest => {
                rpc_err(EthRpcErrorCode::TransactionRejected.code(), err.to_string(), None)
            }
        }
    }
}

/// Optimism specific invalid transaction errors
#[derive(thiserror::Error, Debug)]
pub enum OpInvalidTransactionError {
    /// A deposit transaction was submitted as a system transaction post-regolith.
    #[error("no system transactions allowed after regolith")]
    DepositSystemTxPostRegolith,
    /// A deposit transaction halted post-regolith
    #[error("deposit transaction halted after regolith")]
    HaltedDepositPostRegolith,
    /// Native AA is not enabled at this fork.
    #[error("native AA is not active")]
    NativeAaNotActive,
    /// [MANTLE] The EIP-8430 input is not bound to the execution environment.
    #[error("{0}")]
    Eip8430InvalidBinding(String),
    /// [MANTLE] An EIP-8430 signed field breaks a protocol rule (chain ID, nonce, fee or gas).
    #[error("{0}")]
    Eip8430ProtocolRule(String),
    /// [MANTLE] EIP-8430 sender or payer authentication failed.
    #[error("{0}")]
    Eip8430Unauthorized(String),
    /// [MANTLE] The block time is outside the EIP-8430 validity window.
    #[error("outside the EIP-8430 validity window")]
    Eip8430OutsideValidityWindow,
    /// [MANTLE] An EIP-8430 account change breaks a delegation rule.
    #[error("{0}")]
    Eip8430DelegationRule(String),
    /// [MANTLE] EIP-8430 nonce-free replay protection rejects the transaction.
    #[error("{0}")]
    Eip8430ReplayRejected(String),
    /// [MANTLE] An EIP-8430 execution invariant failed.
    #[error("{0}")]
    Eip8430Internal(String),
    /// The encoded transaction was missing during evm execution.
    #[error("missing enveloped transaction bytes")]
    MissingEnvelopedTx,
    /// [MANTLE] BVM ETH transfer value exceeds sender's `BVM_ETH` balance.
    /// Aligned with op-geth `ErrEthTxValueTooLarge`.
    #[error("eth tx value is too large")]
    BvmEthValueTooLarge,
    /// [MANTLE] BVM ETH operation error (nonce overflow, DB error, etc.).
    #[error("BVM ETH error: {0}")]
    BvmEthError(String),
    /// [MANTLE] L1 cost cannot be represented in u64 gas arithmetic.
    #[error("tx l1 cost is out of range for u64 gas arithmetic")]
    TxL1CostOutOfRange,
    /// Transaction conditional errors.
    #[error(transparent)]
    TxConditionalErr(#[from] TxConditionalErr),
}

impl From<OpInvalidTransactionError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: OpInvalidTransactionError) -> Self {
        match err {
            // [MANTLE] The EIP-8430 variants are only built from EVM errors
            // (`TryFrom<OpTxError>`), which reach RPC from simulation and read methods (`eth_call`,
            // `eth_estimateGas`, `eth_simulateV1`, tracing): send methods never run the EVM. Those
            // methods answer with invalid params, as decided for Mantle; Base answers its EVM
            // rejections with `-32003` on every path. Internal failures are internal errors.
            OpInvalidTransactionError::Eip8430Internal(_) => internal_rpc_err(err.to_string()),
            OpInvalidTransactionError::NativeAaNotActive |
            OpInvalidTransactionError::Eip8430InvalidBinding(_) |
            OpInvalidTransactionError::Eip8430ProtocolRule(_) |
            OpInvalidTransactionError::Eip8430Unauthorized(_) |
            OpInvalidTransactionError::Eip8430OutsideValidityWindow |
            OpInvalidTransactionError::Eip8430DelegationRule(_) |
            OpInvalidTransactionError::Eip8430ReplayRejected(_) => {
                rpc_err(INVALID_PARAMS_CODE, err.to_string(), None)
            }
            OpInvalidTransactionError::DepositSystemTxPostRegolith |
            OpInvalidTransactionError::HaltedDepositPostRegolith |
            OpInvalidTransactionError::MissingEnvelopedTx |
            OpInvalidTransactionError::BvmEthValueTooLarge |
            OpInvalidTransactionError::BvmEthError(_) |
            OpInvalidTransactionError::TxL1CostOutOfRange => {
                rpc_err(EthRpcErrorCode::TransactionRejected.code(), err.to_string(), None)
            }
            OpInvalidTransactionError::TxConditionalErr(_) => err.into(),
        }
    }
}

impl TryFrom<OpTxError> for OpInvalidTransactionError {
    type Error = InvalidTransaction;

    fn try_from(err: OpTxError) -> Result<Self, Self::Error> {
        use op_revm::OpTransactionError;
        match err.0 {
            OpTransactionError::DepositSystemTxPostRegolith => {
                Ok(Self::DepositSystemTxPostRegolith)
            }
            OpTransactionError::HaltedDepositPostRegolith => Ok(Self::HaltedDepositPostRegolith),
            OpTransactionError::Eip8430InvalidBinding(reason) => {
                Ok(Self::Eip8430InvalidBinding(reason))
            }
            OpTransactionError::Eip8430ProtocolRule(reason) => {
                Ok(Self::Eip8430ProtocolRule(reason))
            }
            OpTransactionError::Eip8430Unauthorized(reason) => {
                Ok(Self::Eip8430Unauthorized(reason))
            }
            OpTransactionError::Eip8430OutsideValidityWindow => {
                Ok(Self::Eip8430OutsideValidityWindow)
            }
            OpTransactionError::Eip8430DelegationRule(reason) => {
                Ok(Self::Eip8430DelegationRule(reason))
            }
            OpTransactionError::Eip8430ReplayRejected(reason) => {
                Ok(Self::Eip8430ReplayRejected(reason))
            }
            OpTransactionError::Eip8430Internal(reason) => Ok(Self::Eip8430Internal(reason)),
            OpTransactionError::NativeAaNotActive => Ok(Self::NativeAaNotActive),
            OpTransactionError::MissingEnvelopedTx => Ok(Self::MissingEnvelopedTx),
            OpTransactionError::Base(err) => Err(err),
            // [MANTLE] Map BvmEth variants to specific error types aligned with op-geth.
            OpTransactionError::BvmEth(bvm_err) => {
                use op_revm::transaction::error::BvmEthError;
                match bvm_err {
                    BvmEthError::InsufficientFunds | BvmEthError::EthTxValueTooLarge => {
                        Ok(Self::BvmEthValueTooLarge)
                    }
                    other => Ok(Self::BvmEthError(other.to_string())),
                }
            }
            OpTransactionError::TxL1CostOutOfRange => Ok(Self::TxL1CostOutOfRange),
        }
    }
}

/// Transaction conditional related errors.
#[derive(Debug, thiserror::Error)]
pub enum TxConditionalErr {
    /// Transaction conditional cost exceeded maximum allowed
    #[error("conditional cost exceeded maximum allowed")]
    ConditionalCostExceeded,
    /// Invalid conditional parameters
    #[error("invalid conditional parameters")]
    InvalidCondition,
    /// Internal error
    #[error("internal error: {0}")]
    Internal(String),
    /// Thrown if the conditional's storage value doesn't match the latest state's.
    #[error("storage value mismatch")]
    StorageValueMismatch,
    /// Thrown when the conditional's storage root doesn't match the latest state's root.
    #[error("storage root mismatch")]
    StorageRootMismatch,
}

impl TxConditionalErr {
    /// Creates an internal error variant
    pub fn internal<E: Display>(err: E) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<TxConditionalErr> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: TxConditionalErr) -> Self {
        let code = match &err {
            TxConditionalErr::Internal(_) => INTERNAL_ERROR_CODE,
            _ => INVALID_PARAMS_CODE,
        };

        jsonrpsee_types::error::ErrorObject::owned(code, err.to_string(), None::<String>)
    }
}

/// Error type when interacting with the Sequencer
#[derive(Debug, thiserror::Error)]
pub enum SequencerClientError {
    /// Wrapper around an [`RpcError<TransportErrorKind>`].
    #[error(transparent)]
    HttpError(#[from] RpcError<TransportErrorKind>),
}

impl From<SequencerClientError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: SequencerClientError) -> Self {
        match err {
            SequencerClientError::HttpError(RpcError::ErrorResp(ErrorPayload {
                code,
                message,
                data,
            })) => jsonrpsee_types::error::ErrorObject::owned(code as i32, message, data),
            err => jsonrpsee_types::error::ErrorObject::owned(
                INTERNAL_ERROR_CODE,
                err.to_string(),
                None::<String>,
            ),
        }
    }
}

impl<T> From<EVMError<T, OpTxError>> for OpEthApiError
where
    T: Into<EthApiError>,
{
    fn from(error: EVMError<T, OpTxError>) -> Self {
        match error {
            EVMError::Transaction(err) => match err.try_into() {
                Ok(err) => Self::InvalidTransaction(err),
                Err(err) => {
                    let err: InvalidTransaction = err;
                    Self::Eth(EthApiError::InvalidTransaction(err.into()))
                }
            },
            EVMError::Database(err) => Self::Eth(err.into()),
            EVMError::Header(err) => Self::Eth(err.into()),
            EVMError::Custom(err) => Self::Eth(EthApiError::EvmCustom(err)),
            EVMError::CustomAny(err) => Self::Eth(EthApiError::EvmCustom(format!("{err:?}"))),
        }
    }
}

impl FromEvmHalt<OpHaltReason> for OpEthApiError {
    fn from_evm_halt(halt: OpHaltReason, gas_limit: u64) -> Self {
        match halt {
            OpHaltReason::FailedDeposit => {
                OpInvalidTransactionError::HaltedDepositPostRegolith.into()
            }
            OpHaltReason::Base(halt) => EthApiError::from_evm_halt(halt, gas_limit).into(),
        }
    }
}

impl FromRevert for OpEthApiError {
    fn from_revert(output: Bytes) -> Self {
        Self::Eth(EthApiError::from_revert(output))
    }
}

impl From<TransactionConversionError> for OpEthApiError {
    fn from(value: TransactionConversionError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<reth_optimism_evm::tx::OpTxEnvError> for OpEthApiError {
    fn from(error: reth_optimism_evm::tx::OpTxEnvError) -> Self {
        use reth_optimism_evm::tx::OpTxEnvError;
        match error {
            OpTxEnvError::Ethereum(error) => error.into(),
            OpTxEnvError::NativeAaNotActive => EthApiError::InvalidParams(error.to_string()).into(),
        }
    }
}

impl From<EthTxEnvError> for OpEthApiError {
    fn from(value: EthTxEnvError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<ProviderError> for OpEthApiError {
    fn from(value: ProviderError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<BlockError> for OpEthApiError {
    fn from(value: BlockError) -> Self {
        Self::Eth(EthApiError::from(value))
    }
}

impl From<Infallible> for OpEthApiError {
    fn from(value: Infallible) -> Self {
        match value {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee_types::error::ErrorObject;
    use op_alloy_consensus::transaction::eip8430::ProtocolError;
    use op_revm::OpTransactionError;
    use reth_optimism_txpool::Eip8430PoolError;
    use reth_rpc_eth_types::error::RpcPoolError;
    use reth_transaction_pool::error::{InvalidPoolTransactionError, PoolError};

    /// Every op-revm EIP-8430 variant reaches simulation and read methods as its own variant,
    /// with the op-revm message: invalid params, or internal error for an invariant failure.
    #[test]
    fn evm_eip8430_errors_use_simulation_codes() {
        let reason = || "reason".to_string();
        for (revm, code) in [
            (OpTransactionError::NativeAaNotActive, -32602),
            (OpTransactionError::Eip8430InvalidBinding(reason()), -32602),
            (OpTransactionError::Eip8430ProtocolRule(reason()), -32602),
            (OpTransactionError::Eip8430Unauthorized(reason()), -32602),
            (OpTransactionError::Eip8430OutsideValidityWindow, -32602),
            (OpTransactionError::Eip8430DelegationRule(reason()), -32602),
            (OpTransactionError::Eip8430ReplayRejected(reason()), -32602),
            (OpTransactionError::Eip8430Internal(reason()), -32603),
        ] {
            let message = match &revm {
                OpTransactionError::NativeAaNotActive => "native AA is not active".to_string(),
                other => other.to_string(),
            };
            let err = OpInvalidTransactionError::try_from(OpTxError(revm.clone())).unwrap();
            let object: ErrorObject<'static> = OpEthApiError::InvalidTransaction(err).into();
            assert_eq!(object.code(), code, "{revm:?}");
            assert_eq!(object.message(), message, "{revm:?}");
        }
    }

    #[test]
    fn other_evm_errors_keep_transaction_rejected() {
        let object: ErrorObject<'static> = OpInvalidTransactionError::MissingEnvelopedTx.into();
        assert_eq!(object.code(), -32003);
    }

    #[test]
    fn send_gate_rejects_with_transaction_rejected() {
        let object: ErrorObject<'static> = OpEthApiError::NativeAaNotActiveAtLatest.into();
        assert_eq!(object.code(), -32003);
        assert_eq!(object.message(), "native AA transactions are not active");
    }

    /// As on Base, the pool's native AA refusals keep reth's generic pool mapping on send methods.
    #[test]
    fn pool_eip8430_errors_keep_the_generic_mapping() {
        for pool in [
            Eip8430PoolError::NotActive,
            Eip8430PoolError::OutsideValidityWindow,
            Eip8430PoolError::Protocol(ProtocolError::ChainId),
        ] {
            let message = pool.to_string();
            let err = PoolError::new(Default::default(), InvalidPoolTransactionError::other(pool));
            let object: ErrorObject<'static> =
                OpEthApiError::Eth(EthApiError::PoolError(RpcPoolError::from(err))).into();
            assert_eq!(object.code(), -32000);
            assert_eq!(object.message(), message);
        }
    }
}
