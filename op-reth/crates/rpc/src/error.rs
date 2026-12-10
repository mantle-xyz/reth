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
use reth_optimism_txpool::Eip8430PoolError;
use reth_rpc_eth_api::{AsEthApiError, EthTxEnvError, TransactionConversionError};
use reth_rpc_eth_types::{
    EthApiError,
    error::api::{FromEvmHalt, FromRevert},
};
use reth_rpc_server_types::result::{internal_rpc_err, rpc_err};
use reth_transaction_pool::error::{InvalidPoolTransactionError, PoolError, PoolErrorKind};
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
    /// [MANTLE] A native AA (EIP-8430, type `0x79`) transaction rejected on a send path.
    #[error(transparent)]
    Eip8430Send(#[from] Eip8430SendError),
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
            OpEthApiError::Eip8430Send(err) => err.into(),
        }
    }
}

impl OpEthApiError {
    /// [MANTLE] Converts a pool rejection on a send path (`eth_sendRawTransaction*`).
    ///
    /// The pool reports native AA refusals as [`Eip8430PoolError`] behind
    /// [`InvalidPoolTransactionError::Other`], which the generic pool mapping turns into
    /// `-32000`. Send methods answer them with the send-path code instead (see
    /// [`Eip8430RejectionKind::rpc_code`]). Every other pool error keeps the generic mapping.
    pub fn from_send_pool_error(err: PoolError) -> Self {
        if let PoolErrorKind::InvalidTransaction(InvalidPoolTransactionError::Other(inner)) =
            &err.kind &&
            let Some(err) = inner.as_any().downcast_ref::<Eip8430PoolError>()
        {
            return Eip8430SendError::from(err).into();
        }
        Self::Eth(EthApiError::PoolError(err.into()))
    }
}

/// [MANTLE] Category of an EIP-8430 (`0x79`) rejection.
///
/// The categories follow `op_revm::OpTransactionError`'s EIP-8430 variants. The same category
/// answers with a different JSON-RPC code depending on the path that surfaced it, as on Base:
/// see [`Self::rpc_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eip8430RejectionKind {
    /// The native AA fork is not active.
    NotActive,
    /// The encoding is not bound to the execution environment.
    InvalidBinding,
    /// A signed field breaks a protocol rule (chain ID, nonce, fee or gas).
    ProtocolRule,
    /// Sender or payer authentication failed.
    Unauthorized,
    /// The block time is outside the signed validity window.
    OutsideValidityWindow,
    /// An account change breaks a delegation rule.
    DelegationRule,
    /// Nonce-free replay protection rejects the transaction.
    ReplayRejected,
    /// An internal invariant failed; not caused by the request.
    Internal,
}

/// [MANTLE] The kind of RPC method that surfaced an EIP-8430 rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eip8430RpcPath {
    /// `eth_sendRawTransaction*`: the transaction pool or the send-time fork gate.
    Send,
    /// `eth_call`, `eth_estimateGas`, `eth_simulateV1`, tracing calls and other reads that
    /// execute the transaction in the EVM.
    Simulation,
}

impl Eip8430RejectionKind {
    /// The JSON-RPC error code for this rejection on `path`.
    ///
    /// Send methods reject with `-32003` (transaction rejected), simulation and read methods
    /// with `-32602` (invalid params), and internal failures with `-32603` on both.
    pub const fn rpc_code(self, path: Eip8430RpcPath) -> i32 {
        match (self, path) {
            (Self::Internal, _) => INTERNAL_ERROR_CODE,
            (_, Eip8430RpcPath::Send) => EthRpcErrorCode::TransactionRejected.code(),
            (_, Eip8430RpcPath::Simulation) => INVALID_PARAMS_CODE,
        }
    }
}

/// [MANTLE] A native AA (`0x79`) transaction rejected on a send path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Eip8430SendError {
    /// Rejection category, which picks the error code.
    pub kind: Eip8430RejectionKind,
    /// Message returned to the caller.
    pub message: String,
}

impl Eip8430SendError {
    /// The send-time fork gate: the native AA fork is not active at the latest block.
    pub fn not_active() -> Self {
        (&Eip8430PoolError::NotActive).into()
    }
}

impl From<&Eip8430PoolError> for Eip8430SendError {
    fn from(err: &Eip8430PoolError) -> Self {
        use op_alloy_consensus::transaction::eip8430::ProtocolError;
        let kind = match err {
            Eip8430PoolError::NotActive => Eip8430RejectionKind::NotActive,
            // Parallel lanes and nonce-free transactions are a nonce-mode restriction.
            Eip8430PoolError::LaneNotSupported |
            Eip8430PoolError::Fee(_) |
            Eip8430PoolError::Protocol(_) => Eip8430RejectionKind::ProtocolRule,
            Eip8430PoolError::MissingBody => Eip8430RejectionKind::Internal,
            Eip8430PoolError::Authorization(_) | Eip8430PoolError::SenderMismatch => {
                Eip8430RejectionKind::Unauthorized
            }
            Eip8430PoolError::OutsideValidityWindow => Eip8430RejectionKind::OutsideValidityWindow,
        };
        // Same split as `op_revm::OpTransactionError::from(ProtocolError)`.
        let kind = match err {
            Eip8430PoolError::Protocol(ProtocolError::DelegationNonce) => {
                Eip8430RejectionKind::DelegationRule
            }
            _ => kind,
        };
        Self { kind, message: err.to_string() }
    }
}

impl From<Eip8430SendError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: Eip8430SendError) -> Self {
        rpc_err(err.kind.rpc_code(Eip8430RpcPath::Send), err.message, None)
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

impl OpInvalidTransactionError {
    /// [MANTLE] The EIP-8430 rejection category, if this is a native AA error.
    pub const fn eip8430_kind(&self) -> Option<Eip8430RejectionKind> {
        Some(match self {
            Self::NativeAaNotActive => Eip8430RejectionKind::NotActive,
            Self::Eip8430InvalidBinding(_) => Eip8430RejectionKind::InvalidBinding,
            Self::Eip8430ProtocolRule(_) => Eip8430RejectionKind::ProtocolRule,
            Self::Eip8430Unauthorized(_) => Eip8430RejectionKind::Unauthorized,
            Self::Eip8430OutsideValidityWindow => Eip8430RejectionKind::OutsideValidityWindow,
            Self::Eip8430DelegationRule(_) => Eip8430RejectionKind::DelegationRule,
            Self::Eip8430ReplayRejected(_) => Eip8430RejectionKind::ReplayRejected,
            Self::Eip8430Internal(_) => Eip8430RejectionKind::Internal,
            _ => return None,
        })
    }
}

impl From<OpInvalidTransactionError> for jsonrpsee_types::error::ErrorObject<'static> {
    fn from(err: OpInvalidTransactionError) -> Self {
        match err {
            // [MANTLE] This type is only built from EVM errors (`TryFrom<OpTxError>`). Send
            // methods never run the EVM, so a native AA error here comes from a simulation or
            // read method. Send methods use `Eip8430SendError`.
            OpInvalidTransactionError::NativeAaNotActive |
            OpInvalidTransactionError::Eip8430InvalidBinding(_) |
            OpInvalidTransactionError::Eip8430ProtocolRule(_) |
            OpInvalidTransactionError::Eip8430Unauthorized(_) |
            OpInvalidTransactionError::Eip8430OutsideValidityWindow |
            OpInvalidTransactionError::Eip8430DelegationRule(_) |
            OpInvalidTransactionError::Eip8430ReplayRejected(_) |
            OpInvalidTransactionError::Eip8430Internal(_) => {
                let code = err
                    .eip8430_kind()
                    .map_or(INTERNAL_ERROR_CODE, |kind| kind.rpc_code(Eip8430RpcPath::Simulation));
                rpc_err(code, err.to_string(), None)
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
    use op_alloy_consensus::transaction::eip8430::{
        AuthorizationError, PoolFeeError, ProtocolError,
    };
    use op_revm::OpTransactionError;

    const SEND: i32 = -32003;
    const SIMULATION: i32 = -32602;
    const INTERNAL: i32 = -32603;

    #[test]
    fn eip8430_kind_codes_per_path() {
        use Eip8430RejectionKind::*;
        for kind in [
            NotActive,
            InvalidBinding,
            ProtocolRule,
            Unauthorized,
            OutsideValidityWindow,
            DelegationRule,
            ReplayRejected,
        ] {
            assert_eq!(kind.rpc_code(Eip8430RpcPath::Send), SEND, "{kind:?}");
            assert_eq!(kind.rpc_code(Eip8430RpcPath::Simulation), SIMULATION, "{kind:?}");
        }
        assert_eq!(Internal.rpc_code(Eip8430RpcPath::Send), INTERNAL);
        assert_eq!(Internal.rpc_code(Eip8430RpcPath::Simulation), INTERNAL);
    }

    /// Every op-revm EIP-8430 variant reaches the simulation path as its own variant and code,
    /// with the op-revm message.
    #[test]
    fn evm_eip8430_errors_use_simulation_codes() {
        let reason = || "reason".to_string();
        for (revm, kind, code) in [
            (OpTransactionError::NativeAaNotActive, Eip8430RejectionKind::NotActive, SIMULATION),
            (
                OpTransactionError::Eip8430InvalidBinding(reason()),
                Eip8430RejectionKind::InvalidBinding,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430ProtocolRule(reason()),
                Eip8430RejectionKind::ProtocolRule,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430Unauthorized(reason()),
                Eip8430RejectionKind::Unauthorized,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430OutsideValidityWindow,
                Eip8430RejectionKind::OutsideValidityWindow,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430DelegationRule(reason()),
                Eip8430RejectionKind::DelegationRule,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430ReplayRejected(reason()),
                Eip8430RejectionKind::ReplayRejected,
                SIMULATION,
            ),
            (
                OpTransactionError::Eip8430Internal(reason()),
                Eip8430RejectionKind::Internal,
                INTERNAL,
            ),
        ] {
            let message = match &revm {
                OpTransactionError::NativeAaNotActive => "native AA is not active".to_string(),
                other => other.to_string(),
            };
            let err = OpInvalidTransactionError::try_from(OpTxError(revm)).unwrap();
            assert_eq!(err.eip8430_kind(), Some(kind));
            let object: ErrorObject<'static> = OpEthApiError::InvalidTransaction(err).into();
            assert_eq!(object.code(), code, "{kind:?}");
            assert_eq!(object.message(), message, "{kind:?}");
        }
    }

    #[test]
    fn other_evm_errors_keep_transaction_rejected() {
        let err = OpInvalidTransactionError::MissingEnvelopedTx;
        assert_eq!(err.eip8430_kind(), None);
        let object: ErrorObject<'static> = err.into();
        assert_eq!(object.code(), SEND);
    }

    /// Every pool refusal of a native AA transaction answers a send method with the send code,
    /// except the internal one.
    #[test]
    fn pool_eip8430_errors_use_send_codes() {
        for (pool, kind) in [
            (Eip8430PoolError::NotActive, Eip8430RejectionKind::NotActive),
            (Eip8430PoolError::LaneNotSupported, Eip8430RejectionKind::ProtocolRule),
            (Eip8430PoolError::MissingBody, Eip8430RejectionKind::Internal),
            (
                Eip8430PoolError::Authorization(AuthorizationError::Signature),
                Eip8430RejectionKind::Unauthorized,
            ),
            (Eip8430PoolError::SenderMismatch, Eip8430RejectionKind::Unauthorized),
            (
                Eip8430PoolError::Protocol(ProtocolError::ChainId),
                Eip8430RejectionKind::ProtocolRule,
            ),
            (
                Eip8430PoolError::Protocol(ProtocolError::DelegationNonce),
                Eip8430RejectionKind::DelegationRule,
            ),
            (Eip8430PoolError::Fee(PoolFeeError::ZeroMaxFee), Eip8430RejectionKind::ProtocolRule),
            (Eip8430PoolError::OutsideValidityWindow, Eip8430RejectionKind::OutsideValidityWindow),
        ] {
            let message = pool.to_string();
            let pool_error = PoolError::new(
                Default::default(),
                InvalidPoolTransactionError::other(pool.clone()),
            );
            let err = OpEthApiError::from_send_pool_error(pool_error);
            let OpEthApiError::Eip8430Send(send) = &err else { panic!("{pool:?}: {err:?}") };
            assert_eq!(send.kind, kind, "{pool:?}");
            let object: ErrorObject<'static> = err.into();
            let code = if kind == Eip8430RejectionKind::Internal { INTERNAL } else { SEND };
            assert_eq!(object.code(), code, "{pool:?}");
            assert_eq!(object.message(), message, "{pool:?}");
        }
    }

    #[test]
    fn send_gate_rejects_with_transaction_rejected() {
        let object: ErrorObject<'static> =
            OpEthApiError::from(Eip8430SendError::not_active()).into();
        assert_eq!(object.code(), SEND);
        assert_eq!(object.message(), "native AA transactions are not active");
    }

    #[test]
    fn other_pool_errors_keep_the_generic_mapping() {
        let pool_error =
            PoolError::new(Default::default(), InvalidPoolTransactionError::Underpriced);
        let err = OpEthApiError::from_send_pool_error(pool_error);
        assert!(matches!(err, OpEthApiError::Eth(EthApiError::PoolError(_))), "{err:?}");
        let object: ErrorObject<'static> = err.into();
        assert_eq!(object.code(), -32000);
    }
}
