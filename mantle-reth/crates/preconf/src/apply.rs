//! Builder apply interface.
//!
//! [`apply_preconf_tx`] is a thin wrapper around reth's
//! [`BlockBuilder::execute_transaction_with_result_closure`] that captures the
//! EVM execution result and converts it into a [`PreconfReceipt`] suitable
//! for delivery to the RPC client.
//!
//! The receipt is assembled from three sources, each with its own pure
//! function: [`exec_outcome`] for what only the EVM result knows (revert
//! reason, status), [`block_position`] for everything the executor's own
//! receipt carries, and the caller-supplied transaction facts ([`TxFacts`])
//! for the rest.
//!
//! [`BlockBuilder::execute_transaction_with_result_closure`]: reth_evm::execute::BlockBuilder::execute_transaction_with_result_closure

use crate::types::{PreconfError, PreconfReceipt};
use alloy_consensus::TxReceipt;
use alloy_primitives::{Address, Bloom, Bytes, Log, TxHash, U256};
use alloy_sol_types::{Revert, SolError};
use evm2::{TxResultExt, interpreter::InstrStop, registry::HandlerError};
use reth_evm::{
    EvmEnv as _,
    execute::{
        BlockBuilder, BlockExecutionError, BlockExecutor, BlockTransactionResult as _,
        BlockValidationError, ExecutorTx, GasOutput, InvalidTxError,
    },
};
use reth_optimism_evm::{OpBlockExecutor, OpEvmEnv};
use reth_optimism_primitives::OpPrimitives;
use reth_payload_builder_primitives::PayloadBuilderError;

/// The block builder of a preconf build: op-reth's own.
pub trait OpBlockBuilder<'a>:
    BlockBuilder<Primitives = OpPrimitives, Executor = OpBlockExecutor<'a>, EvmEnv = OpEvmEnv>
{
}

impl<'a, B> OpBlockBuilder<'a> for B where
    B: BlockBuilder<Primitives = OpPrimitives, Executor = OpBlockExecutor<'a>, EvmEnv = OpEvmEnv>
{
}

/// Outcome of a failed preconf apply, classified so the caller can decide
/// between rejecting a single commitment and aborting the whole build.
///
/// This split is the whole point of routing the raw [`BlockExecutionError`]
/// (rather than a stringified message) out of [`apply_preconf_tx`]: the
/// preconf arm must treat a genuinely-invalid tx differently from a fatal
/// execution-environment error, exactly as the pool arm does
/// (`payload_builder::apply_one_best_tx`).
#[derive(Debug)]
pub enum ApplyError {
    /// The transaction itself is invalid — `Validation(InvalidTx)` from the
    /// executor (bad signature / nonce / balance / etc.). Builder state is
    /// left unchanged. The caller ends **just this commitment**
    /// (`complete_failure`) and keeps building.
    Rejected(BuilderRejected),
    /// A fatal, non-tx-specific execution error — anything that is **not**
    /// `Validation(InvalidTx)` (DB / header / fatal precompile, or the
    /// executor closure was never invoked). The execution environment has
    /// proven untrustworthy, so the caller aborts the **entire build**
    /// (mirroring the pool arm) and leaves the commitment `Waiting` for a
    /// retry on the next build cycle rather than reneging on it.
    Fatal(PayloadBuilderError),
}

/// Why the EVM refused a transaction, as fields rather than a message.
///
/// Two of the EVM's refusals have a name of their own in [`PreconfError`]:
/// insufficient funds and a fee cap under the base fee. Rendering them to a
/// string here would hand the client prose for a fact the API already names.
/// Everything else the EVM can refuse has no named counterpart and stays a
/// message.
///
/// The classification is on the error's own variant, never on its text —
/// `Display` output is not an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuilderRejected {
    /// The sender cannot pay for the transaction against the state this build
    /// has reached — which is the balance that decides, not the canonical one
    /// admission saw.
    InsufficientFunds {
        /// The sender's balance, as the EVM read it.
        balance: U256,
        /// What paying for this transaction would have required.
        required: U256,
    },
    /// The fee cap is under the base fee of the block being built.
    BaseFeeTooLow {
        /// The transaction's `max_fee_per_gas`.
        tx_max_fee: u128,
        /// Base fee of the block being built.
        base_fee: u64,
    },
    /// Any other refusal — kept as the error's own message.
    Other(String),
}

impl From<BuilderRejected> for PreconfError {
    fn from(rejected: BuilderRejected) -> Self {
        match rejected {
            BuilderRejected::InsufficientFunds { balance, required } => {
                Self::InsufficientFunds { balance, required }
            }
            BuilderRejected::BaseFeeTooLow { tx_max_fee, base_fee } => {
                Self::BaseFeeTooLow { tx_max_fee, base_fee }
            }
            BuilderRejected::Other(msg) => Self::BuilderRejected(msg),
        }
    }
}

/// What the transaction itself says, read before the apply consumes it.
#[derive(Debug, Clone, Copy)]
pub struct TxFacts {
    /// EIP-2718 transaction type byte.
    pub tx_type: u8,
    /// Sender.
    pub from: Address,
    /// Recipient — `None` for a creation.
    pub to: Option<Address>,
    /// The nonce this transaction was signed for.
    pub nonce: u64,
    /// Fee cap.
    pub max_fee_per_gas: u128,
    /// Priority fee cap — `None` for pre-1559 transaction types.
    pub max_priority_fee_per_gas: Option<u128>,
}

impl TxFacts {
    /// What this transaction actually pays per unit of gas against the given
    /// base fee.
    pub fn effective_gas_price(&self, base_fee: u64) -> u128 {
        match self.max_priority_fee_per_gas {
            Some(tip) => self.max_fee_per_gas.min(u128::from(base_fee).saturating_add(tip)),
            None => self.max_fee_per_gas,
        }
    }

    /// The address a creation deploys to, or `None` for a call.
    pub fn contract_address(&self) -> Option<Address> {
        self.to.is_none().then(|| self.from.create(self.nonce))
    }
}

/// Classify an EVM transaction refusal — see [`BuilderRejected`].
///
/// The figures are the ones the EVM refused on, read off its own error.
fn classify(error: &dyn InvalidTxError) -> BuilderRejected {
    match error.as_any().downcast_ref() {
        Some(HandlerError::InsufficientFunds { fee, balance }) => {
            BuilderRejected::InsufficientFunds { balance: *balance, required: *fee }
        }
        Some(HandlerError::FeeCapLessThanBaseFee { max_fee_per_gas, base_fee }) => {
            BuilderRejected::BaseFeeTooLow {
                tx_max_fee: max_fee_per_gas.saturating_to(),
                base_fee: base_fee.saturating_to(),
            }
        }
        _ => BuilderRejected::Other(error.to_string()),
    }
}

/// Apply a single transaction via the supplied [`BlockBuilder`] and produce a
/// [`PreconfReceipt`] from the EVM execution result.
///
/// The supplied transaction is committed to the builder's running state on
/// success (`BlockBuilder::execute_transaction_with_result_closure` always
/// commits — see reth-evm `crates/evm/evm/src/execute.rs`).
///
/// Errors ([`ApplyError`]):
/// - [`ApplyError::Rejected`] — the EVM rejected the transaction as invalid
///   (`Validation(InvalidTx)`: signature / nonce / balance / etc.). State is left unchanged; the
///   caller rejects just this commitment and keeps building.
/// - [`ApplyError::Fatal`] — a non-tx-specific execution error (DB / header / fatal precompile), or
///   the closure was somehow never invoked. The trait signature does not guarantee single-shot
///   invocation, so we defensively surface the missing-closure case as `Fatal` rather than
///   `panic!`. Either way the execution environment is untrustworthy, so the caller aborts the
///   whole build (mirroring the pool arm) and leaves the commitment for retry.
///
/// `gas_used` is the **canonical** figure the executor hands back — the one the
/// sealed receipt's cumulative total is built from, and the one
/// `eth_getTransactionReceipt` reports.
///
/// The second return value is the **pre-refund (EVM) gas** — real compute, before
/// any SDM refund is subtracted. It is what the block gas limit is enforced
/// against (`ExecutionInfo::is_tx_over_limits` reads `cumulative_evm_gas_used`
/// and nothing else), so the caller has to fold it in separately; it equals
/// `gas_used` whenever SDM refunds are off.
pub fn apply_preconf_tx<'a, B: OpBlockBuilder<'a>>(
    builder: &mut B,
    tx: impl ExecutorTx<OpBlockExecutor<'a>>,
    tx_hash: TxHash,
    block_height: u64,
    facts: TxFacts,
) -> Result<(PreconfReceipt, u64), ApplyError> {
    // Read off the block being built rather than from the caller: it is the
    // floor the EVM judges against, so the two cannot disagree.
    let base_fee = builder.evm_env().block_base_fee();

    let mut captured: Option<ExecOutcome> = None;
    // Pre-refund gas has to come off the result here: the `GasOutput` the
    // executor returns carries only the canonical figure, and by the time the
    // receipt exists the refund has already been folded in.
    let mut evm_gas_used = 0u64;
    let exec_result = builder.execute_transaction_with_result_closure(tx, |res| {
        captured = Some(exec_outcome(&res.result().result));
        evm_gas_used = res.evm_gas_used();
    });
    // Route the raw `BlockExecutionError` (variant intact) into the
    // classifier — stringifying here would erase both the InvalidTx-vs-fatal
    // distinction and the refusal's own reason.
    let (gas, outcome) = interpret_apply_result(exec_result, captured)?;

    // The executor pushed this transaction's receipt before returning, so the
    // last entry is ours. Nothing may await between the apply and this read.
    let pos = block_position(builder.executor().receipts());

    Ok((
        PreconfReceipt {
            tx_hash,
            block_height,
            status: outcome.status,
            logs: pos.logs,
            gas_used: gas.tx_gas_used(),
            reason: outcome.reason,
            revert_data: outcome.revert_data,
            tx_index: pos.tx_index,
            cumulative_gas_used: pos.cumulative_gas_used,
            logs_bloom: pos.logs_bloom,
            log_index_base: pos.log_index_base,
            tx_type: facts.tx_type,
            from: facts.from,
            to: facts.to,
            contract_address: facts.contract_address(),
            effective_gas_price: facts.effective_gas_price(base_fee),
            // Overwritten by `apply_preconf_with_da`, which holds `limits.timestamp`
            // and the per-block `L1FeeCtx` this function does not have.
            block_timestamp: 0,
            l1_fields: Default::default(),
        },
        evm_gas_used,
    ))
}

/// Pure interpretation of the `(execute_result, captured_outcome)` pair —
/// the untestable-directly `apply_preconf_tx` wrapper's decision matrix
/// extracted so all outcomes get unit coverage without a full
/// `BlockBuilder` mock.
///
/// | execute result                       | captured  | outcome                                     |
/// |--------------------------------------|-----------|---------------------------------------------|
/// | `Ok(gas)`                            | `Some(o)` | `Ok((gas, o))` — happy path                 |
/// | `Ok(gas)`                            | `None`    | `Err(Fatal)` — upstream trait contract bug  |
/// | `Err(Validation(InvalidTx))`         | anything  | `Err(Rejected)` — tx invalid, reject it     |
/// | `Err(_ /* DB/header/precompile */)`  | anything  | `Err(Fatal)` — abort the build              |
///
/// The `Validation(InvalidTx)`-vs-everything-else split mirrors the pool
/// arm (`payload_builder::apply_one_best_tx`): only a genuinely-invalid tx
/// is a per-tx rejection; any other executor error is a fatal, non-tx
/// fault that must abort the build rather than silently drop a commitment.
fn interpret_apply_result(
    exec_result: Result<GasOutput, BlockExecutionError>,
    captured: Option<ExecOutcome>,
) -> Result<(GasOutput, ExecOutcome), ApplyError> {
    match exec_result {
        Ok(gas) => captured.map(|outcome| (gas, outcome)).ok_or_else(|| {
            // Executor returned Ok but never ran the closure → we have no
            // outcome yet the tx may have been committed. State is now
            // inconsistent; treat as fatal (abort) rather than reject.
            ApplyError::Fatal(BlockExecutionError::msg("BlockBuilder closure not invoked").into())
        }),
        Err(BlockExecutionError::Validation(BlockValidationError::InvalidTx { error, .. })) => {
            Err(ApplyError::Rejected(classify(error.as_ref())))
        }
        // DB / header / fatal precompile / any other executor error — the
        // execution environment is untrustworthy. Surface as fatal so the
        // caller aborts the build (and leaves the commitment Waiting).
        Err(other) => Err(ApplyError::Fatal(PayloadBuilderError::from(other))),
    }
}

/// What only the EVM's own execution result can answer.
///
/// Everything the consensus receipt carries is read from the receipt instead
/// (see [`block_position`]) — this covers the two things that never reach a
/// block: whether/why a transaction reverted, and the revert data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    /// Whether execution succeeded.
    pub status: bool,
    /// Revert / halt reason — empty on success.
    pub reason: String,
    /// Raw revert return data.
    pub revert_data: Bytes,
}

/// Read [`ExecOutcome`] off the EVM's result.
///
/// Pure function — no side effects. A halt is mapped to op-geth-compatible text via
/// [`GethHaltReason`] (e.g. out-of-gas → "out of gas").
pub fn exec_outcome<E>(result: &TxResultExt<E>) -> ExecOutcome {
    if result.status {
        return ExecOutcome { status: true, reason: String::new(), revert_data: Bytes::new() };
    }
    if !result.stop.is_revert() {
        let reason = result.stop.geth_halt_reason();
        return ExecOutcome { status: false, reason, revert_data: Bytes::new() };
    }
    // Decode `Error(string)` → "execution reverted: <msg>", matching
    // op-geth's `abi.UnpackRevert`. Panic/custom/raw reverts miss the
    // selector → `Err` → bare "execution reverted".
    let reason = match Revert::abi_decode(result.output.as_ref()) {
        Ok(r) => format!("execution reverted: {}", r.reason),
        Err(_) => "execution reverted".to_string(),
    };
    ExecOutcome { status: false, reason, revert_data: result.output.clone() }
}

/// Where this transaction sits in the block, read off the receipts the
/// executor has accumulated so far.
///
/// The last entry is this transaction's receipt — the same object that gets
/// sealed — so every field here is what the block will say, not a parallel
/// reconstruction of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlockPosition {
    /// Index of this transaction in the block.
    pub tx_index: u64,
    /// Block gas used through this transaction, inclusive.
    pub cumulative_gas_used: u64,
    /// Bloom over this transaction's logs.
    pub logs_bloom: Bloom,
    /// Logs the block emitted before this transaction — the `logIndex` its
    /// first log carries.
    pub log_index_base: u64,
    /// This transaction's own logs.
    pub logs: Vec<Log>,
}

/// Read [`BlockPosition`] off the executor's receipts.
///
/// An empty slice yields zeros. That cannot happen after a successful apply —
/// the executor pushes a receipt before returning — but returning zeros rather
/// than panicking keeps a defensive caller safe, and lets the function be
/// unit-tested from an empty start.
pub fn block_position<R>(receipts: &[R]) -> BlockPosition
where
    R: TxReceipt<Log = Log>,
{
    let Some((last, earlier)) = receipts.split_last() else { return BlockPosition::default() };
    BlockPosition {
        tx_index: earlier.len() as u64,
        cumulative_gas_used: last.cumulative_gas_used(),
        logs_bloom: last.bloom(),
        log_index_base: earlier.iter().map(|r| r.logs().len() as u64).sum(),
        logs: last.logs().to_vec(),
    }
}

/// Renders a halt reason as an op-geth-compatible `reason` string.
///
/// The text of op-geth's `vm.Err*` messages, so a preconf `reason` for e.g. an out-of-gas halt is
/// "out of gas". A variant without a text here is rendered by its `Debug` name. The table is the
/// one of revm-inspectors' callTracer, which clients already see; evm2-inspectors' callTracer has a
/// text for more variants (`StackUnderflow`: "stack underflow").
pub trait GethHaltReason {
    /// The op-geth-style reason string for this halt.
    fn geth_halt_reason(&self) -> String;
}

impl GethHaltReason for InstrStop {
    fn geth_halt_reason(&self) -> String {
        match self {
            Self::OutOfGas | Self::PrecompileOOG => "out of gas",
            Self::MemoryOOG => "out of gas: out of memory",
            Self::MemoryLimitOOG => "out of gas: reach memory limit",
            Self::InvalidOperandOOG => "out of gas: invalid operand",
            Self::ReentrancySentryOOG => "out of gas: not enough gas for reentrancy sentry",
            Self::OpcodeNotFound => "invalid opcode",
            Self::InvalidFEOpcode => "invalid opcode: INVALID",
            Self::InvalidJump => "invalid jump destination",
            Self::StackOverflow => "Out of stack",
            Self::PrecompileError => "precompiled failed",
            Self::OutOfFunds => "insufficient balance for transfer",
            other => return format!("{other:?}"),
        }
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, Bytes, Log, LogData, address, b256, hex};
    use evm2::{
        AnyError, DatabaseError,
        block::{
            InternalBlockExecutionError, ethereum::execution::map_transaction_error,
            map_database_error,
        },
    };
    use std::any::Any;

    /// The result of a transaction that ended with `stop`.
    fn result(stop: InstrStop, output: Bytes) -> TxResultExt {
        TxResultExt { status: stop.is_success(), stop, output, ..Default::default() }
    }

    /// A refusal as the block executor reports it. evm2 does not export its own
    /// type; `tests/evm_build.rs` covers that one.
    #[derive(Debug, thiserror::Error)]
    #[error(transparent)]
    struct Refusal(HandlerError);

    impl InvalidTxError for Refusal {
        fn as_any(&self) -> &(dyn Any + 'static) {
            &self.0
        }
    }

    /// The block executor's error for a transaction that the EVM refused.
    fn refused(error: HandlerError) -> BlockExecutionError {
        BlockValidationError::InvalidTx { hash: B256::ZERO, error: Box::new(Refusal(error)) }.into()
    }

    fn sample_log() -> Log {
        Log {
            address: address!("00000000000000000000000000000000000000aa"),
            data: LogData::new_unchecked(
                vec![b256!("0000000000000000000000000000000000000000000000000000000000000001")],
                Bytes::from_static(b"hello"),
            ),
        }
    }

    fn receipt_with(cumulative_gas_used: u64, log_count: usize) -> op_alloy_consensus::OpReceipt {
        let logs = (0..log_count)
            .map(|i| Log {
                address: address!("0000000000000000000000000000000000000001"),
                data: LogData::new_unchecked(vec![B256::from([i as u8; 32])], Bytes::new()),
            })
            .collect();
        op_alloy_consensus::OpReceipt::Eip1559(alloy_consensus::Receipt {
            status: alloy_consensus::Eip658Value::Eip658(true),
            cumulative_gas_used,
            logs,
        })
    }

    #[test]
    fn block_position_empty_receipts_is_all_zero() {
        let pos = block_position::<op_alloy_consensus::OpReceipt>(&[]);
        assert_eq!(pos, BlockPosition::default());
    }

    #[test]
    fn block_position_first_tx_starts_at_zero() {
        let receipts = [receipt_with(21_000, 2)];
        let pos = block_position(&receipts);
        assert_eq!(pos.tx_index, 0);
        assert_eq!(pos.cumulative_gas_used, 21_000);
        assert_eq!(pos.log_index_base, 0);
        assert_eq!(pos.logs.len(), 2);
    }

    /// `log_index_base` counts **logs**, not receipts — a block whose earlier
    /// transactions emitted 5 logs between them puts this one's first log at 5,
    /// regardless of how many transactions that took.
    #[test]
    fn block_position_log_index_base_counts_logs_not_receipts() {
        let receipts = [
            receipt_with(21_000, 0), // deposit-shaped: no logs
            receipt_with(50_000, 3),
            receipt_with(80_000, 2),
            receipt_with(95_000, 1),
        ];
        let pos = block_position(&receipts);
        assert_eq!(pos.tx_index, 3);
        assert_eq!(pos.cumulative_gas_used, 95_000);
        assert_eq!(pos.log_index_base, 5);
        assert_eq!(pos.logs.len(), 1);
    }

    /// The bloom is derived from the receipt's own logs, never stored, so it
    /// cannot disagree with `logs`.
    #[test]
    fn block_position_bloom_matches_its_own_logs() {
        let receipts = [receipt_with(21_000, 0), receipt_with(50_000, 2)];
        let pos = block_position(&receipts);
        assert_eq!(pos.logs_bloom, receipts[1].bloom());
        assert_ne!(pos.logs_bloom, Bloom::ZERO);
    }

    // The "revert carries no logs" and "tx_hash / block_height survive" cases
    // are covered end to end by
    // `integration-tests/tests/preconf/full_receipt.rs`.

    #[test]
    fn exec_outcome_success_has_status_true() {
        let result = TxResultExt {
            logs: vec![sample_log()],
            ..result(InstrStop::Return, Bytes::from_static(b"output"))
        };
        let o = exec_outcome(&result);
        assert!(o.status);
        assert!(o.reason.is_empty());
        assert!(o.revert_data.is_empty());
    }

    #[test]
    fn exec_outcome_revert_carries_revert_data_and_status_false() {
        let revert_payload = Bytes::from_static(&hex!("08c379a0"));
        let o = exec_outcome(&result(InstrStop::Revert, revert_payload.clone()));
        assert!(!o.status);
        // Bare `Error(string)` selector with no body is NOT decodable →
        // reason falls back to the plain string (matches op-geth's behavior
        // for reverts it can't unpack).
        assert_eq!(o.reason, "execution reverted");
        assert_eq!(o.revert_data, revert_payload);
    }

    #[test]
    fn exec_outcome_revert_decodes_error_string_reason() {
        // A well-formed `Error(string)` payload (as emitted by
        // `require(false, "…")`) must surface as `execution reverted: <msg>`,
        // byte-for-byte matching op-geth's `abi.UnpackRevert` output.
        let payload = Bytes::from(Revert { reason: "allowance insufficient".into() }.abi_encode());
        let o = exec_outcome(&result(InstrStop::Revert, payload.clone()));
        assert!(!o.status);
        assert_eq!(o.reason, "execution reverted: allowance insufficient");
        // Raw ABI bytes are still preserved verbatim for downstream consumers.
        assert_eq!(o.revert_data, payload);
    }

    #[test]
    fn exec_outcome_halt_formats_reason_and_status_false() {
        let o = exec_outcome(&result(InstrStop::OutOfGas, Bytes::new()));
        assert!(!o.status);
        // OOG halt reason is mapped to op-geth's text.
        assert_eq!(o.reason, "out of gas");
        assert!(o.revert_data.is_empty());
    }

    #[test]
    fn geth_halt_reason_maps_variants_like_op_geth() {
        for (stop, reason) in [
            (InstrStop::OutOfGas, "out of gas"),
            (InstrStop::PrecompileOOG, "out of gas"),
            (InstrStop::MemoryOOG, "out of gas: out of memory"),
            (InstrStop::MemoryLimitOOG, "out of gas: reach memory limit"),
            (InstrStop::InvalidOperandOOG, "out of gas: invalid operand"),
            (InstrStop::ReentrancySentryOOG, "out of gas: not enough gas for reentrancy sentry"),
            (InstrStop::OpcodeNotFound, "invalid opcode"),
            (InstrStop::InvalidFEOpcode, "invalid opcode: INVALID"),
            (InstrStop::InvalidJump, "invalid jump destination"),
            (InstrStop::StackOverflow, "Out of stack"),
            (InstrStop::PrecompileError, "precompiled failed"),
            (InstrStop::OutOfFunds, "insufficient balance for transfer"),
            // The rest are rendered by name.
            (InstrStop::StackUnderflow, "StackUnderflow"),
            (InstrStop::NotActivated, "NotActivated"),
            (InstrStop::CreateContractSizeLimit, "CreateContractSizeLimit"),
        ] {
            assert_eq!(stop.geth_halt_reason(), reason);
        }
    }

    fn sample_outcome() -> ExecOutcome {
        ExecOutcome { status: true, reason: String::new(), revert_data: Bytes::new() }
    }

    /// Happy path: `execute_transaction_with_result_closure` returned `Ok`
    /// AND the closure ran (captured is Some) → interpret returns the
    /// gas/outcome pair verbatim.
    #[test]
    fn interpret_apply_result_ok_with_captured_returns_receipt() {
        let outcome = sample_outcome();
        let out = interpret_apply_result(Ok(GasOutput::new(21_000, 0)), Some(outcome.clone()));
        let (gas, got) = out.expect("ok path returns the captured outcome");
        assert_eq!(gas.tx_gas_used(), 21_000);
        assert_eq!(got, outcome);
    }

    /// Upstream trait bug: reth returned `Ok` but never invoked the closure.
    /// We have no outcome yet the tx may have committed → state is
    /// inconsistent, so interpret must surface this as `Fatal` (abort the
    /// build) rather than a per-tx rejection based on our own bug.
    #[test]
    fn interpret_apply_result_ok_without_captured_returns_fatal() {
        match interpret_apply_result(Ok(GasOutput::new(21_000, 0)), None) {
            Err(ApplyError::Fatal(_)) => {}
            other => panic!("expected Fatal, got {other:?}"),
        }
    }

    /// A genuine tx-validation failure (`Validation(InvalidTx)`, e.g. nonce
    /// too low / insufficient balance) maps to a per-tx
    /// `Rejected(BuilderRejected)` — the build keeps going and the concrete
    /// cause is carried to the client.
    #[test]
    fn interpret_apply_result_invalid_tx_is_rejected_with_message() {
        let err = refused(HandlerError::InvalidNonce { expected: 2, got: 1 });
        match interpret_apply_result(Err(err), None) {
            Err(ApplyError::Rejected(BuilderRejected::Other(msg))) => {
                assert_eq!(msg, "invalid nonce: expected 2, got 1");
            }
            other => panic!("expected Rejected(Other), got {other:?}"),
        }
    }

    /// The EVM already knows both figures for a balance refusal, so they are read
    /// off the error rather than recomputed — a second computation here could
    /// disagree with the one that actually refused the transaction.
    #[test]
    fn a_balance_refusal_carries_the_evms_own_figures() {
        let err = refused(HandlerError::InsufficientFunds {
            fee: U256::from(150u64),
            balance: U256::from(100u64),
        });

        match interpret_apply_result(Err(err), None) {
            Err(ApplyError::Rejected(BuilderRejected::InsufficientFunds { balance, required })) => {
                assert_eq!(balance, U256::from(100u64));
                assert_eq!(required, U256::from(150u64));
            }
            other => panic!("expected InsufficientFunds, got {other:?}"),
        }
    }

    /// The same for a fee cap under the base fee.
    #[test]
    fn a_base_fee_refusal_carries_the_evms_own_figures() {
        let err = refused(HandlerError::FeeCapLessThanBaseFee {
            max_fee_per_gas: U256::from(500_000_000u64),
            base_fee: U256::from(1_000_000_000u64),
        });

        match interpret_apply_result(Err(err), None) {
            Err(ApplyError::Rejected(BuilderRejected::BaseFeeTooLow { tx_max_fee, base_fee })) => {
                assert_eq!(tx_max_fee, 500_000_000);
                assert_eq!(base_fee, 1_000_000_000);
            }
            other => panic!("expected BaseFeeTooLow, got {other:?}"),
        }
    }

    /// The wording is what clients already parse, so a builder refusal has to
    /// reach them as the matching [`PreconfError`] variant, message and all —
    /// the classification exists for exactly this.
    #[test]
    fn the_classified_refusals_reach_the_client_as_their_admission_errors() {
        assert_eq!(
            PreconfError::from(BuilderRejected::InsufficientFunds {
                balance: U256::from(100u64),
                required: U256::from(150u64),
            }),
            PreconfError::InsufficientFunds {
                balance: U256::from(100u64),
                required: U256::from(150u64)
            },
        );
        assert_eq!(
            PreconfError::from(BuilderRejected::BaseFeeTooLow {
                tx_max_fee: 500_000_000,
                base_fee: 1_000_000_000,
            }),
            PreconfError::BaseFeeTooLow { tx_max_fee: 500_000_000, base_fee: 1_000_000_000 },
        );
    }

    /// And everything the classification does not recognise keeps its message
    /// under the generic name, rather than being forced into one of the two.
    #[test]
    fn an_unclassified_refusal_stays_generic() {
        assert_eq!(
            PreconfError::from(BuilderRejected::Other("nonce too low".to_string())),
            PreconfError::BuilderRejected("nonce too low".to_string()),
        );
    }

    /// The `Err` branch shadows any captured outcome — even if the closure
    /// happened to have written to `captured` before the executor errored
    /// out, we must NOT return that partial outcome as a success. Locks
    /// the precedence of the branches in `interpret_apply_result`.
    #[test]
    fn interpret_apply_result_invalid_tx_takes_precedence_over_captured() {
        let outcome = sample_outcome();
        let err = refused(HandlerError::InvalidNonce { expected: 2, got: 1 });
        let out = interpret_apply_result(Err(err), Some(outcome));
        assert!(
            matches!(out, Err(ApplyError::Rejected(_))),
            "Err path must ignore captured outcome, got {out:?}"
        );
    }

    /// A fatal, non-tx-specific executor error — a failed database read, or a
    /// fatal execution error — must classify as `Fatal` so the caller aborts
    /// the whole build instead of silently dropping the commitment — the same
    /// thing the pool arm does with this class. Collapsing it into
    /// `BuilderRejected` would end the commitment on an error that says nothing
    /// about the transaction.
    #[test]
    fn interpret_apply_result_internal_evm_error_is_fatal() {
        let database = || {
            let error = DatabaseError::new(AnyError::from("db unavailable"), false);
            AnyError::new(HandlerError::Database(error))
        };
        let precompile = AnyError::new(HandlerError::Fatal(AnyError::from("precompile failed")));
        let hash = B256::ZERO;
        for error in [
            BlockExecutionError::from(InternalBlockExecutionError::EVM { hash, error: database() }),
            InternalBlockExecutionError::EVM { hash, error: precompile }.into(),
            // Not every one is an `Internal`: evm2 reports a database error that
            // is not marked as fatal as a `Validation`, but not as an `InvalidTx`.
            BlockValidationError::EVM { hash, error: database() }.into(),
        ] {
            let out = interpret_apply_result(Err(error), None);
            assert!(matches!(out, Err(ApplyError::Fatal(_))), "must be Fatal, got {out:?}");
        }
    }

    /// A non-validation `Internal(Other)` executor error is likewise fatal.
    #[test]
    fn interpret_apply_result_other_internal_error_is_fatal() {
        assert!(
            matches!(
                interpret_apply_result(Err(BlockExecutionError::msg("boom")), None),
                Err(ApplyError::Fatal(_))
            ),
            "Internal(Other) executor error must be Fatal"
        );
    }

    /// `revert_data`'s first 4 bytes are the ABI selector. The
    /// canonical `Error(string)` selector is `0x08c379a0` (see solc
    /// docs / EIP-838). SDKs downstream (op-geth compat) unpack via
    /// this selector; ensuring `exec_outcome` preserves the selector
    /// prefix intact is a byte-level contract, not a doc.
    #[test]
    fn exec_outcome_revert_data_preserves_error_selector() {
        // Full `Error("boom")` ABI-encoded payload:
        //   selector (4)   = 0x08c379a0
        //   offset  (32)   = 0x00..20
        //   length  (32)   = 4
        //   data    (32)   = "boom" padded
        let payload = Bytes::from_static(&hex!(
            "08c379a0\
             0000000000000000000000000000000000000000000000000000000000000020\
             0000000000000000000000000000000000000000000000000000000000000004\
             626f6f6d00000000000000000000000000000000000000000000000000000000"
        ));
        let o = exec_outcome(&result(InstrStop::Revert, payload.clone()));

        // Full payload preserved (structural check, not just length).
        assert_eq!(o.revert_data, payload);

        // 4-byte selector at the head is exactly Error(string).
        let selector = &o.revert_data[..4];
        assert_eq!(
            selector,
            &[0x08, 0xc3, 0x79, 0xa0],
            "revert_data must preserve the `Error(string)` selector prefix"
        );
    }

    /// A failed frame that keeps its gas (`OutOfFunds`, `CallTooDeep`) is not a
    /// `REVERT` either: its reason names the stop, and it has no revert data.
    #[test]
    fn exec_outcome_halt_reason_covers_common_variants() {
        for stop in [
            InstrStop::OpcodeNotFound,
            InstrStop::InvalidJump,
            InstrStop::StackOverflow,
            InstrStop::StackUnderflow,
            InstrStop::PrecompileError,
            InstrStop::OutOfFunds,
            InstrStop::CallTooDeep,
            // The third frame failure that keeps its gas. `is_frame_revert` counts all three
            // as reverts; the transaction result does not, and neither does op-geth.
            InstrStop::NonceOverflow,
        ] {
            let o = exec_outcome(&result(stop, Bytes::from_static(b"output")));
            assert!(!o.status, "halt ⇒ status false");
            assert_eq!(o.reason, stop.geth_halt_reason());
            assert!(o.revert_data.is_empty(), "halt has no revert data");
        }
    }

    /// The production result type, the one `apply_preconf_tx` hands to `exec_outcome`, is
    /// `TxResultExt<op_evm2::OpTxResultExt>`. Building one here keeps `exec_outcome` generic
    /// over it: a rename or a new bound on the OP extension fails this test at compile time
    /// rather than on a devnet.
    #[test]
    fn exec_outcome_reads_an_op_evm2_result() {
        let halted: TxResultExt<op_evm2::OpTxResultExt> = TxResultExt {
            status: false,
            stop: InstrStop::OutOfGas,
            output: Bytes::from_static(b"ignored"),
            ..Default::default()
        };
        assert_eq!(
            exec_outcome(&halted),
            ExecOutcome {
                status: false,
                reason: "out of gas".to_string(),
                revert_data: Bytes::new()
            }
        );
        let succeeded: TxResultExt<op_evm2::OpTxResultExt> =
            TxResultExt { status: true, stop: InstrStop::Stop, ..Default::default() };
        assert!(exec_outcome(&succeeded).status);
    }

    /// Every stop reason has the text the preconf `reason` field carried before evm2: op-geth's
    /// `vm.Err*` message where it has one, otherwise the variant's name. This table is the one
    /// source of the expected texts. `PrecompileError` is one text for every precompile
    /// failure; the old EVM also had a variant with context, rendered by its `Debug` form.
    #[test]
    fn every_halt_maps_to_the_rc2_text() {
        for (stop, reason) in [
            (InstrStop::OutOfGas, "out of gas"),
            (InstrStop::PrecompileOOG, "out of gas"),
            (InstrStop::MemoryOOG, "out of gas: out of memory"),
            (InstrStop::MemoryLimitOOG, "out of gas: reach memory limit"),
            (InstrStop::InvalidOperandOOG, "out of gas: invalid operand"),
            (InstrStop::ReentrancySentryOOG, "out of gas: not enough gas for reentrancy sentry"),
            (InstrStop::OpcodeNotFound, "invalid opcode"),
            (InstrStop::InvalidFEOpcode, "invalid opcode: INVALID"),
            (InstrStop::InvalidJump, "invalid jump destination"),
            (InstrStop::StackOverflow, "Out of stack"),
            (InstrStop::PrecompileError, "precompiled failed"),
            (InstrStop::OutOfFunds, "insufficient balance for transfer"),
            // No op-geth text: rendered by name, as before.
            (InstrStop::StackUnderflow, "StackUnderflow"),
            (InstrStop::NotActivated, "NotActivated"),
            (InstrStop::OutOfOffset, "OutOfOffset"),
            (InstrStop::CreateCollision, "CreateCollision"),
            (InstrStop::NonceOverflow, "NonceOverflow"),
            (InstrStop::CreateContractSizeLimit, "CreateContractSizeLimit"),
            (InstrStop::CreateContractStartingWithEF, "CreateContractStartingWithEF"),
            (InstrStop::CreateInitCodeSizeLimit, "CreateInitCodeSizeLimit"),
            (InstrStop::StateChangeDuringStaticCall, "StateChangeDuringStaticCall"),
            (InstrStop::CallNotAllowedInsideStatic, "CallNotAllowedInsideStatic"),
            (InstrStop::CallTooDeep, "CallTooDeep"),
            // evm2 only; the old EVM had no counterpart.
            (InstrStop::InvalidImmediateEncoding, "InvalidImmediateEncoding"),
            (InstrStop::FatalExternalError, "FatalExternalError"),
        ] {
            assert_eq!(stop.geth_halt_reason(), reason, "{stop:?}");
        }
    }

    /// A successful transaction has no reason and no revert data, whichever way it stopped and
    /// whatever it returned.
    #[test]
    fn a_success_never_carries_a_reason() {
        for stop in [InstrStop::Stop, InstrStop::Return, InstrStop::SelfDestruct] {
            let o = exec_outcome(&TxResultExt::<()> {
                status: true,
                stop,
                output: Bytes::from_static(b"returned"),
                ..Default::default()
            });
            assert!(o.status, "{stop:?}");
            assert_eq!(o.reason, "", "{stop:?}");
            assert!(o.revert_data.is_empty(), "{stop:?}");
        }
    }

    /// How a refusal of the EVM is expected to end up.
    #[derive(Debug, PartialEq, Eq)]
    enum Expected {
        /// Ends this commitment with the named admission error.
        InsufficientFunds,
        /// Same, for a fee cap under the base fee.
        BaseFeeTooLow,
        /// Ends this commitment with the EVM's own message.
        Other,
        /// Aborts the build.
        Fatal,
    }

    /// The expected outcome for every `HandlerError`. Exhaustive on purpose: `HandlerError` is
    /// not `#[non_exhaustive]`, so an evm2 upgrade that adds a variant stops compiling here
    /// until someone decides how preconf treats it.
    fn expected(error: &HandlerError) -> Expected {
        match error {
            HandlerError::InsufficientFunds { .. } => Expected::InsufficientFunds,
            HandlerError::FeeCapLessThanBaseFee { .. } => Expected::BaseFeeTooLow,
            HandlerError::External(_) |
            HandlerError::UnsupportedTransactionType(_) |
            HandlerError::InvalidNonce { .. } |
            HandlerError::InvalidChainId { .. } |
            HandlerError::MissingChainId |
            HandlerError::IntrinsicGasTooLow { .. } |
            HandlerError::GasLimitBelowFloor { .. } |
            HandlerError::IntrinsicGasGreaterThanCap { .. } |
            HandlerError::RejectCallerWithCode |
            HandlerError::NonceOverflow |
            HandlerError::GasLimitMoreThanBlock { .. } |
            HandlerError::TxGasLimitGreaterThanCap { .. } |
            HandlerError::CreateInitCodeSizeLimit { .. } |
            HandlerError::EmptyAuthorizationList |
            HandlerError::BlobFeeCapLessThanBlobBaseFee { .. } |
            HandlerError::EmptyBlobs |
            HandlerError::TooManyBlobs { .. } |
            HandlerError::BlobVersionNotSupported |
            HandlerError::PriorityFeeGreaterThanMaxFee => Expected::Other,
            HandlerError::Database(_) |
            HandlerError::Fatal(_) |
            HandlerError::WrongTransactionType { .. } => Expected::Fatal,
        }
    }

    /// What `interpret_apply_result` made of a failed execution.
    fn outcome_of(error: BlockExecutionError) -> Expected {
        match interpret_apply_result(Err(error), None) {
            Err(ApplyError::Rejected(BuilderRejected::InsufficientFunds { .. })) => {
                Expected::InsufficientFunds
            }
            Err(ApplyError::Rejected(BuilderRejected::BaseFeeTooLow { .. })) => {
                Expected::BaseFeeTooLow
            }
            Err(ApplyError::Rejected(BuilderRejected::Other(_))) => Expected::Other,
            Err(ApplyError::Fatal(_)) => Expected::Fatal,
            Ok(_) => panic!("a failed execution was taken as a success"),
        }
    }

    /// Each EVM error that the block executor reports as an invalid transaction ends just that
    /// commitment, and only the two the admission API names get their own name. The errors go
    /// through `map_transaction_error`, the wrapping the op-evm2 block executor applies.
    #[test]
    fn every_transaction_validation_error_is_rejected() {
        let u = U256::from;
        for error in [
            HandlerError::InvalidNonce { expected: 2, got: 1 },
            HandlerError::InvalidChainId { expected: 5000, got: 1 },
            HandlerError::MissingChainId,
            HandlerError::IntrinsicGasTooLow { required: 21_000, got: 1 },
            HandlerError::GasLimitBelowFloor { required: 21_000, got: 1 },
            HandlerError::IntrinsicGasGreaterThanCap { required: 2, cap: 1 },
            HandlerError::InsufficientFunds { fee: u(2), balance: u(1) },
            HandlerError::RejectCallerWithCode,
            HandlerError::NonceOverflow,
            HandlerError::GasLimitMoreThanBlock { gas_limit: 2, block_gas_limit: u(1) },
            HandlerError::TxGasLimitGreaterThanCap { gas_limit: 2, cap: 1 },
            HandlerError::CreateInitCodeSizeLimit { limit: 1, got: 2 },
            HandlerError::FeeCapLessThanBaseFee { max_fee_per_gas: u(1), base_fee: u(2) },
            HandlerError::EmptyAuthorizationList,
            HandlerError::BlobFeeCapLessThanBlobBaseFee {
                max_fee_per_blob_gas: u(1),
                blob_base_fee: u(2),
            },
            HandlerError::EmptyBlobs,
            HandlerError::TooManyBlobs { have: 7, max: 6 },
            HandlerError::BlobVersionNotSupported,
            HandlerError::PriorityFeeGreaterThanMaxFee,
            HandlerError::UnsupportedTransactionType(0x03),
            HandlerError::external(op_evm2::PaymentOverflow),
        ] {
            let mapped = map_transaction_error(error.clone(), B256::ZERO);
            assert!(
                matches!(
                    mapped,
                    BlockExecutionError::Validation(BlockValidationError::InvalidTx { .. })
                ),
                "{error:?} is an invalid transaction"
            );
            let want = expected(&error);
            assert_ne!(want, Expected::Fatal, "{error:?}");
            assert_eq!(outcome_of(mapped), want, "{error:?}");
        }
    }

    /// The EVM errors that say nothing about the transaction abort the build. A database error
    /// that is not marked fatal is a `Validation` error, but not an `InvalidTx`, and is fatal
    /// all the same.
    #[test]
    fn non_validation_evm_errors_are_fatal() {
        let database =
            |fatal| HandlerError::Database(DatabaseError::new(AnyError::from("db"), fatal));
        for error in [
            HandlerError::Fatal(AnyError::from("precompile failed")),
            database(true),
            database(false),
            HandlerError::WrongTransactionType { expected: 0x02 },
        ] {
            assert_eq!(expected(&error), Expected::Fatal, "{error:?}");
            let mapped = map_transaction_error(error.clone(), B256::ZERO);
            assert!(
                !matches!(
                    mapped,
                    BlockExecutionError::Validation(BlockValidationError::InvalidTx { .. })
                ),
                "{error:?}"
            );
            assert_eq!(outcome_of(mapped), Expected::Fatal, "{error:?}");
        }
    }

    /// The block executor's own errors abort the build too. The non-fatal database read is
    /// the one most easily mistaken for a refusal: it is a `Validation` error, just not an
    /// `InvalidTx`.
    #[test]
    fn block_executor_errors_are_fatal() {
        use op_evm2::{
            block::{MantlePreArsiaBlock, OpBlockExecutionError},
            post_exec::RevertToCheckpointError,
        };
        let database = |fatal| DatabaseError::new(AnyError::from("db"), fatal);
        let errors: Vec<BlockExecutionError> = vec![
            BlockValidationError::TransactionGasLimitMoreThanAvailableBlockGas {
                transaction_gas_limit: 2,
                block_available_gas: 1,
            }
            .into(),
            BlockValidationError::TransactionBlobGasMoreThanAvailableBlockBlobGas {
                transaction_blob_gas: 2,
                block_available_blob_gas: 1,
            }
            .into(),
            BlockValidationError::BlockGasExceeded.into(),
            OpBlockExecutionError::TransactionDaFootprintAboveGasLimit {
                transaction_da_footprint: 2,
                available_block_da_footprint: 1,
            }
            .into(),
            OpBlockExecutionError::UnexpectedNonDepositTxInForkActivationBlock.into(),
            OpBlockExecutionError::InvalidPostExecPayload("bad".into()).into(),
            OpBlockExecutionError::PostExecSettlementUnderflow {
                address: Address::ZERO,
                delta: U256::from(1),
            }
            .into(),
            MantlePreArsiaBlock::new(0).into(),
            BlockExecutionError::other(RevertToCheckpointError::new("checkpoint")),
            map_database_error(database(true)),
            map_database_error(database(false)),
        ];
        assert!(matches!(
            errors.last(),
            Some(BlockExecutionError::Validation(BlockValidationError::Other(_)))
        ));
        for error in errors {
            let shown = error.to_string();
            assert_eq!(outcome_of(error), Expected::Fatal, "{shown}");
        }
    }

    fn facts(to: Option<Address>, max_fee: u128, tip: Option<u128>) -> TxFacts {
        TxFacts {
            tx_type: 2,
            from: address!("00000000000000000000000000000000000000aa"),
            to,
            nonce: 7,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: tip,
        }
    }

    /// Legacy and 2930 transactions carry no priority fee; what they bid is
    /// what they pay.
    #[test]
    fn effective_gas_price_without_tip_is_the_bid() {
        assert_eq!(facts(None, 1_000, None).effective_gas_price(300), 1_000);
    }

    #[test]
    fn effective_gas_price_is_base_fee_plus_tip_when_under_the_cap() {
        assert_eq!(facts(None, 1_000, Some(200)).effective_gas_price(300), 500);
    }

    /// The fee cap wins when base fee plus tip would exceed it.
    #[test]
    fn effective_gas_price_is_capped_by_max_fee() {
        assert_eq!(facts(None, 400, Some(200)).effective_gas_price(300), 400);
    }

    /// A creation has no recipient, so the address it deploys to is derived
    /// from the sender and the nonce it used.
    #[test]
    fn contract_address_is_set_only_for_creations() {
        let sender = address!("00000000000000000000000000000000000000aa");
        assert_eq!(facts(None, 0, None).contract_address(), Some(sender.create(7)));
        assert_eq!(facts(Some(Address::ZERO), 0, None).contract_address(), None);
    }
}
