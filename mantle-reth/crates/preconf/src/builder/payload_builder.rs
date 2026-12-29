//! `PreconfPayloadBuilder` — mantle's preconf-aware OP payload builder.
//!
//! Forked from `reth_optimism_payload_builder::OpPayloadBuilder`. A
//! fork (rather than a wrapper) is required so preconf txs and
//! sequencer txs execute against the same in-flight state; that
//! is what makes the RPC-returned receipt byte-equal to the sealed
//! block's receipt.
//!
//! Reuses the upstream [`OpPayloadBuilderCtx`] verbatim — mantle does
//! **not** add fields to ctx. The preconf-specific state
//! (`PreconfConfig`, `PreconfTxSet`) lives on this struct and is
//! threaded into the build loop body.
//!
//! [`OpPayloadBuilderCtx`]: reth_optimism_payload_builder::builder::OpPayloadBuilderCtx

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use alloy_consensus::{
    BlockHeader, Sealable, Transaction, TxEnvelope, TxReceipt, Typed2718, transaction::Recovered,
};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Sealed, TxHash, U256};
use alloy_rlp::Encodable;
use mantle_reth_block_size::{BLOCK_SIZE_PACKING_TARGET, BlockSizeBudget, RawSizeAdmission};
use mantle_reth_flashblocks_types::FlashblockId;
use op_alloy_consensus::{SDMGasEntry, TxPostExec, build_post_exec_tx};
use op_alloy_rpc_types_engine::OpFlashblockPayloadBase;
use op_evm2::{
    L1BlockInfo,
    constants::{GAS_ORACLE_CONTRACT, L1_BLOCK_CONTRACT, TOKEN_RATIO_SLOT},
};
use reth_basic_payload_builder::BuildArguments;
use reth_chainspec::EthereumHardforks;
use reth_evm::{
    BundleState, Evm as _, EvmEnv as _,
    database::StateProviderDatabase,
    execute::{
        BlockAssembler as _, BlockBuilder as _, BlockBuilderOutcome, BlockExecutionError,
        BlockExecutor as _, BlockTransactionResult as _, BlockValidationError,
    },
};
use reth_execution_types::{BlockExecutionOutput, BlockExecutionResult, ChangedAccount};
use reth_optimism_evm::{ConfigurePostExecEvm, OpNextBlockEnvAttributes, PostExecMode};
use reth_optimism_forks::OpHardforks;
use reth_optimism_node::OpBuiltPayload;
use reth_optimism_payload_builder::{
    OpPayloadBuilderAttributes, builder::OpPayloadBuilderCtx, config::OpBuilderConfig,
    error::OpPayloadBuilderError,
};
use reth_optimism_primitives::{OpBlock, OpPrimitives, OpTransaction, OpTransactionSigned};
use reth_optimism_txpool::{
    OpPooledTx,
    estimated_da_size::DataAvailabilitySized,
    interop::{MaybeInteropTransaction, is_valid_interop},
};
use reth_payload_builder_primitives::PayloadBuilderError;
use reth_payload_primitives::{BuildNextEnv, BuiltPayloadExecutedBlock};
use reth_payload_util::{BestPayloadTransactions, PayloadTransactions};
use reth_primitives_traits::{
    Block as _, BlockBody as _, SealedBlock, SignedTransaction, WithEncoded,
};
use reth_storage_api::StateProvider as _;
use reth_tasks::CancelOnDrop;
use reth_transaction_pool::{BestTransactions, PoolTransaction};
use tokio::sync::broadcast;
use tracing::{debug, error, warn};

use crate::{
    ClaimKind, PreconfClassifier, PreconfConfig, PreconfTxSet,
    apply::{ApplyError, BuilderRejected, OpBlockBuilder, TxFacts, apply_preconf_tx},
    builder::{
        ExecutionInfo,
        best_tx_lead::BestTxLead,
        cancel::{AbandonedBeforeStart, CancelReason, JobCancel},
        dispatch,
        execution_info::{carries_its_senders_nonce, record_executed},
        pacing::{AdmissionPacer, allowances_due, derive_pool_quota_schedule},
    },
    classifier::Whitelist,
    flashblocks::{
        BlockInvariants, FlashblocksProducer, SealedSliceLink, SenderBalances, SliceHeader,
        SliceLimits, build_flashblock, derive_slice_schedule, maintain_pool_at_slice_boundary,
    },
    journal::{JournalEntry, PreconfJournal},
    types::{PreconfError, PreconfReceipt, PreconfSource, PreconfStatus},
    whitelist::{WHITELIST_UPDATED_TOPIC0, WhitelistDelta, decode_whitelist_update},
};

/// Stage 2 — the sequencer transactions (deposits, L1 info, system txs), plus
/// the whitelist updates any of them carried.
///
/// **Replicated from `OpPayloadBuilderCtx::execute_sequencer_transactions`**
/// (`op-reth/crates/payload/src/builder.rs` as of this fork), with
/// `execute_transaction` → `execute_transaction_with_result_closure` so the
/// per-transaction `ExecutionResult` becomes visible. Upstream changes to that
/// function will **not** reach this copy.
///
/// The result is needed because a governance whitelist update arrives as a
/// deposit addressed straight at the whitelist contract (see
/// [`crate::whitelist`]), and it has to be recognised here to bind *this*
/// block's preconf transactions. Calldata alone would be wrong: it says nothing
/// about whether the contract's `onlyL1Gov` gate passed, and a deposit whose L2
/// execution reverted still sits in the block looking exactly like one that
/// succeeded. The emitted [`WHITELIST_UPDATED_TOPIC0`] answers that, since the
/// contract only reaches the `emit` after authorisation passed and every rule
/// applied — so the log decides *whether*, and the calldata is decoded
/// afterwards to learn *what*.
///
/// An invalid transaction is left out of a block this node sequences, but fails
/// a `derived` build (`no_tx_pool=true`), as upstream: that block has to be
/// reproduced exactly.
///
/// Returns the deltas in block order; applying them out of order would let an
/// add-then-remove of the same rule resolve backwards.
fn execute_sequencer_transactions_watching_whitelist<'a, B>(
    sequencer_txs: &[WithEncoded<OpTransactionSigned>],
    builder: &mut B,
    fifo: &PreconfTxSet,
    whitelist_contract: Option<Address>,
    block_size: BlockSizeBudget,
    derived: bool,
) -> Result<(ExecutionInfo<OpTransactionSigned>, Vec<WhitelistDelta>), PayloadBuilderError>
where
    B: OpBlockBuilder<'a>,
{
    // Not `ExecutionInfo::default()`: that leaves the block-size budget
    // disabled, so every admission check downstream would silently pass.
    let mut info = ExecutionInfo::with_block_size(block_size);
    let mut deltas = Vec::new();

    for sequencer_tx in sequencer_txs {
        // A sequencer's block should never contain blob transactions.
        if sequencer_tx.value().is_eip4844() {
            return Err(PayloadBuilderError::other(OpPayloadBuilderError::BlobTransactionRejected));
        }

        // Deposit transactions have no signature, so this pulls in `from`
        // rather than recovering it.
        let recovered = sequencer_tx.value().try_clone_into_recovered().map_err(|_| {
            PayloadBuilderError::other(OpPayloadBuilderError::TransactionEcRecoverFailed)
        })?;

        let mut emitted_whitelist_update = false;
        let gas_used =
            match builder.execute_transaction_with_result_closure(recovered.clone(), |res| {
                let Some(contract) = whitelist_contract else { return };
                let result = &res.result().result;
                // A reverted or halted transaction wrote nothing, and its logs
                // are discarded on chain — so neither is trusted here.
                if !result.status {
                    return;
                }
                emitted_whitelist_update = result.logs.iter().any(|log| {
                    log.address == contract &&
                        log.topics().first() == Some(&WHITELIST_UPDATED_TOPIC0)
                });
            }) {
                Ok(gas_used) => gas_used,
                Err(BlockExecutionError::Validation(BlockValidationError::InvalidTx {
                    error,
                    ..
                })) if !derived => {
                    debug!(
                        target: "mantle::preconf::payload_builder",
                        %error, ?recovered,
                        "error in sequencer transaction, skipping"
                    );
                    continue;
                }
                Err(err) => return Err(PayloadBuilderError::EvmExecutionError(Box::new(err))),
            };

        if emitted_whitelist_update && let Some(contract) = whitelist_contract {
            let tx = sequencer_tx.value();
            match decode_whitelist_update(tx.to(), tx.input(), contract) {
                Some(delta) if !delta.is_empty() => {
                    debug!(
                        target: "mantle::preconf::payload_builder",
                        add = delta.add.len(), remove = delta.remove.len(),
                        "whitelist update in this block; applying to the build-scoped allowlist"
                    );
                    deltas.push(delta);
                }
                // The contract emitted, so an update certainly happened — we
                // just could not read it. Loud, because the effect is that this
                // block judges its preconf transactions against the pre-update
                // policy while the chain has already moved on. Not fatal: the
                // canonical watcher re-reads the real lists once the block
                // lands, so the divergence lasts one block.
                _ => warn!(
                    target: "mantle::preconf::payload_builder",
                    %contract,
                    "whitelist update emitted but its calldata did not decode; \
                     this block keeps the previous allowlist"
                ),
            }
        }

        // Sequencer txs (deposits/system txs) are never SDM-refunded, so the
        // pre-refund (EVM) total equals the canonical total. Both counters have
        // to move: the pool arm's pre-refund check starts from this total.
        let tx_gas_used = gas_used.tx_gas_used();
        info.accumulate_gas(tx_gas_used, tx_gas_used);
        // Count the sequencer tx towards the block's uncompressed size, so the
        // EIP-7934 size check starts from the right total rather than zero.
        info.cumulative_uncompressed_bytes += recovered.encode_2718_len() as u64;
        // Mandatory: recorded but never admitted, and allowed to exceed the
        // optional packing target. `carries_its_senders_nonce` doubles as the
        // SDM refund gate — deposits and the post-exec transaction are neither
        // nonce-carrying nor refundable. Must precede `record_executed`, which
        // moves `recovered`.
        info.block_size
            .record_transaction(recovered.length(), carries_its_senders_nonce(recovered.inner()));
        // Deposits dominate here, and the account view only counts those. On a
        // derivation build (`no_tx_pool=true`) the batched user transactions
        // arrive this way too, and those it reads outright — which is why this
        // stage is on the funnel at all.
        record_executed(&mut info, fifo, recovered);
    }

    Ok((info, deltas))
}

// Replicated from upstream private helper
// `reth_optimism_payload_builder::builder::try_include_post_exec_tx`.
// Replays the SDM refund entries as a synthetic post-exec transaction
// inside the in-flight block. Returns `Ok(true)` if a tx was included,
// `Ok(false)` if `entries` was empty. Failure is fatal for the payload
// build because a replaying verifier would expect to see this tx.
fn try_include_post_exec_tx<Tx, Err>(
    block_number: u64,
    entries: Vec<SDMGasEntry>,
    execute: impl FnOnce(Recovered<Tx>) -> Result<u64, Err>,
) -> Result<bool, PayloadBuilderError>
where
    Tx: From<Sealed<TxPostExec>>,
    Err: core::error::Error + Send + Sync + 'static,
{
    if entries.is_empty() {
        return Ok(false);
    }
    let sealed = build_post_exec_tx(block_number, entries).seal_slow();
    let recovered = Recovered::new_unchecked(Tx::from(sealed), Address::ZERO);
    execute(recovered).map_err(|err| {
        warn!(
            target: "mantle::preconf::payload_builder",
            %err,
            "post-exec tx execution failed, aborting payload"
        );
        PayloadBuilderError::evm(err)
    })?;
    debug!(
        target: "mantle::preconf::payload_builder",
        "post-exec tx included in block"
    );
    Ok(true)
}

/// Mantle's preconf-aware OP payload builder.
///
/// Construction is via [`PreconfPayloadBuilder::new`]. The driving
/// loop lives in [`Self::build_payload`], invoked once per payload
/// job by the matching `PreconfPayloadJobGenerator`.
///
/// Type parameters:
/// - `Pool` — reth transaction pool (yields the best-txs iterator)
/// - `Client` — state provider factory + chain-spec provider
/// - `Evm` — [`reth_evm::ConfigureEvm`] impl (production: `OpEvmConfig`)
#[derive(Debug, Clone)]
pub struct PreconfPayloadBuilder<Pool, Client, Evm> {
    pool: Pool,
    client: Client,
    evm_config: Evm,
    /// Forwarded to [`OpPayloadBuilderCtx::builder_config`] on every
    /// [`Self::build_payload`] call. Carries OP-specific DA / gas-limit
    /// / SDM-enable settings.
    builder_config: OpBuilderConfig,
    cfg: Arc<PreconfConfig>,
    /// The allowlists, and which nonces owed commitments hold. Read
    /// synchronously from the pool best-tx step (`apply_one_best_tx`), which is
    /// why it cannot be the (async) fifo.
    classifier: Arc<PreconfClassifier>,
    fifo: Arc<PreconfTxSet>,
    /// Commitment journal. `None` only on the disabled path, which builds no
    /// preconf transactions and so has nothing to persist — `node.rs` skips
    /// opening a file there because the default config leaves its path unset.
    journal: Option<Arc<PreconfJournal>>,
    /// Slice publishing, when it is switched on. `None` stops slicing and
    /// publishing, but executed pool transactions are still staged in the fifo
    /// and claim their `(sender, nonce)` (see `apply_one_best_tx`), so it is
    /// not a rollback to the loop as it was before slicing existed.
    flashblocks: Option<FlashblocksProducer>,
}

impl<Pool, Client, Evm> PreconfPayloadBuilder<Pool, Client, Evm> {
    /// Wrap a pool / client / EVM config with shared preconf handles
    /// and OP builder config.
    ///
    /// Cloning the resulting builder is cheap — `cfg` / `fifo` are
    /// `Arc`s, pool / client / `evm_config` are typically `Arc`-backed
    /// too, and [`OpBuilderConfig`] is a small `Clone` struct.
    pub const fn new(
        pool: Pool,
        client: Client,
        evm_config: Evm,
        builder_config: OpBuilderConfig,
        cfg: Arc<PreconfConfig>,
        classifier: Arc<PreconfClassifier>,
        fifo: Arc<PreconfTxSet>,
    ) -> Self {
        Self {
            pool,
            client,
            evm_config,
            builder_config,
            cfg,
            classifier,
            fifo,
            journal: None,
            flashblocks: None,
        }
    }

    /// Persist preconf commitments and, with slicing on, the pool transactions
    /// a slice carries.
    ///
    /// Absent only on the disabled path, which builds no preconf transactions
    /// and so has nothing to persist — `node.rs` skips opening a file there
    /// because the default config leaves its path unset.
    pub fn with_journal(mut self, journal: Arc<PreconfJournal>) -> Self {
        self.journal = Some(journal);
        self
    }

    /// Publish a slice of the block being built on every tick.
    pub fn with_flashblocks(mut self, producer: FlashblocksProducer) -> Self {
        self.flashblocks = Some(producer);
        self
    }

    /// Borrow the underlying transaction pool.
    pub const fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Borrow the underlying state-provider client.
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// Borrow the EVM configuration.
    pub const fn evm_config(&self) -> &Evm {
        &self.evm_config
    }

    /// Borrow the OP builder config.
    pub const fn builder_config(&self) -> &OpBuilderConfig {
        &self.builder_config
    }

    /// Borrow the shared preconf config handle.
    pub const fn cfg(&self) -> &Arc<PreconfConfig> {
        &self.cfg
    }

    /// Borrow the shared classifier handle.
    pub const fn classifier(&self) -> &Arc<PreconfClassifier> {
        &self.classifier
    }

    /// Borrow the shared preconf fifo handle.
    pub const fn fifo(&self) -> &Arc<PreconfTxSet> {
        &self.fifo
    }
}

/// Convert an `Arc<TxEnvelope>` to the pipeline's `OpTransactionSigned` and
/// recover its signer, then apply against the in-flight builder.
///
/// Shared helper used both by the carryover preamble and the `fifo_rx`
/// arm of the select! loop; the callers wrap this in a thin closure
/// that captures `&mut builder`, which is required so
/// `dispatch::apply_one_preconf`'s `apply_fn` callback signature
/// (`FnMut(Arc<TxEnvelope>, TxHash, u64) -> ...`) stays free of the
/// builder generic.
fn convert_and_apply_preconf<'a, B>(
    builder: &mut B,
    tx: Arc<TxEnvelope>,
    hash: TxHash,
    height: u64,
) -> Result<(PreconfReceipt, Recovered<OpTransactionSigned>, u64), ApplyError>
where
    B: OpBlockBuilder<'a>,
{
    // Conversion / ec-recover failures are per-tx faults (a malformed
    // envelope can never land) → `Rejected`, not `Fatal`.
    // Read off the envelope before it is consumed: the EVM's base-fee refusal
    // does not carry the fee cap that tripped it, and nothing downstream can
    // recover the sender, nonce or type once the executor has taken it.
    let envelope = (*tx).clone();
    let signed: OpTransactionSigned = envelope.try_into().map_err(|_| {
        ApplyError::Rejected(BuilderRejected::Other(
            "TxEnvelope → OpTransactionSigned conversion failed".into(),
        ))
    })?;
    let recovered: Recovered<OpTransactionSigned> = signed.try_into_recovered().map_err(|_| {
        ApplyError::Rejected(BuilderRejected::Other("ec-recover failed for preconf tx".into()))
    })?;
    let facts = TxFacts {
        tx_type: recovered.ty(),
        from: recovered.signer(),
        to: crate::rpc::tx_kind_to_address(alloy_consensus::Transaction::kind(recovered.inner())),
        nonce: alloy_consensus::Transaction::nonce(recovered.inner()),
        max_fee_per_gas: alloy_consensus::Transaction::max_fee_per_gas(recovered.inner()),
        max_priority_fee_per_gas: alloy_consensus::Transaction::max_priority_fee_per_gas(
            recovered.inner(),
        ),
    };
    let (receipt, evm_gas_used) =
        apply_preconf_tx(builder, recovered.clone(), hash, height, facts)?;

    Ok((receipt, recovered, evm_gas_used))
}

/// Immutable per-block gas / DA / fee constraints, snapshotted once at
/// `build_payload` start. Single source of truth shared by both dispatch arms:
/// the preconf admission gate ([`preconf_admission`]) and the pool best-tx path
/// ([`apply_one_best_tx`]).
#[derive(Debug, Clone, Copy)]
struct BuildConstraints {
    /// Block gas hard cap (also the footprint-gas DA bound).
    block_gas_limit: u64,
    /// Max DA bytes for the whole block (`da_config.max_da_block_size`).
    block_da_limit: Option<u64>,
    /// Max DA bytes for a single tx (`da_config.max_da_tx_size`).
    tx_da_limit: Option<u64>,
    /// Post-Jovian footprint-gas scalar; `Some` only when Jovian is active.
    da_footprint_gas_scalar: Option<u16>,
    /// Block base fee.
    base_fee: u64,
    /// `parent + 1` — the height anything executed in this build is claimed at.
    predicted_height: u64,
    /// Payload attributes timestamp (interop-deadline validation).
    timestamp: u64,
    /// Max cumulative uncompressed (EIP-2718) block size; `None` disables the cap.
    /// Keeps a built payload inside the size CL clients assume.
    max_uncompressed_block_size: Option<u64>,
}

/// What computing a preconf transaction's L1 fee fields needs beyond what the
/// build loop already carries.
///
/// `l1_block_info` is fetched once per block rather than read from storage for
/// each transaction. The token ratio is the exception — see
/// `refresh_token_ratio`.
struct L1FeeCtx<'a, ChainSpec> {
    chain_spec: &'a ChainSpec,
    l1_block_info: L1BlockInfo,
}

impl<ChainSpec> L1FeeCtx<'_, ChainSpec> {
    /// Re-read the gas oracle's token ratio into the cached L1 block info.
    ///
    /// Must run before the apply it feeds — see the call site in
    /// `apply_preconf_with_da` for why. Covered end to end by
    /// `preconf::full_receipt::l1_fee_uses_the_token_ratio_in_force_before_the_tx`.
    fn refresh_token_ratio<'a, B: OpBlockBuilder<'a>>(
        &mut self,
        builder: &mut B,
    ) -> Result<(), ApplyError> {
        let ratio = builder
            .evm_mut()
            .state_db_mut()
            .get_storage(&GAS_ORACLE_CONTRACT, &TOKEN_RATIO_SLOT)
            .map_err(|e| {
                ApplyError::Fatal(PayloadBuilderError::other(BlockExecutionError::msg(format!(
                    "reading token ratio for preconf L1 fee: {e:?}"
                ))))
            })?;
        self.l1_block_info.token_ratio = ratio;
        Ok(())
    }
}

/// Estimate a preconf tx's data-availability footprint in bytes.
///
/// Uses the same fastlz-based estimator (`op_alloy_flz::tx_estimated_size_fjord_bytes`
/// over the EIP-2718 encoding) that `OpPooledTransaction::estimated_da_size`
/// uses, so the preconf and pool paths produce byte-identical estimates and
/// share one consistent block DA budget.
fn estimated_tx_da_size(tx: &TxEnvelope) -> u64 {
    op_alloy_flz::tx_estimated_size_fjord_bytes(&tx.encoded_2718())
}

/// Outcome of the pre-dispatch block-capacity admission check for a preconf
/// tx. Decided **before** the hash is dispatched to
/// [`dispatch::apply_one_preconf`], which either applies the entry or ends it.
/// Keeps admission policy (can this tx enter the current block?) separate from
/// the execution result (did it succeed once admitted?).
#[derive(Debug)]
enum Admission {
    /// The tx fits the current in-flight block's remaining RLP, DA, gas and uncompressed size
    /// → dispatch.
    Admit,
    /// The tx fits an *empty* block but not the current one (transient
    /// capacity). Only returned for [`PreconfSource::Replay`]: the entry is
    /// left `Waiting` and retried next slot. Never ends the commitment.
    Defer,
    /// The tx cannot enter a block: it exceeds a per-tx/per-block limit even
    /// in an empty block (permanent), or it is transient-over but RPC-sourced
    /// (RPC does not defer). A server pre-apply rejection — the tx never
    /// reaches the builder, and the commitment ends here.
    Reject(PreconfError),
    /// RLP packing capacity rejected the tx; the RPC error is unchanged.
    RejectRlp(PreconfError),
    /// The block's uncompressed-size cap rejected the tx; see
    /// [`with_uncompressed_cap`].
    RejectUncompressed(PreconfError),
}

impl Admission {
    /// Record the capacity rejection selected by admission, once before dispatch.
    fn record_rejection_metrics(&self) {
        match self {
            Self::Reject(PreconfError::DaLimitExceeded { .. }) => {
                metrics::counter!("preconf.fifo.da_rejected_total").increment(1);
            }
            // The non-DA rejections in preconf_admission are actual block gas limits.
            Self::Reject(_) => {
                metrics::counter!("preconf.fifo.block_gas_rejected_total").increment(1);
            }
            Self::RejectRlp(_) => {
                metrics::counter!("preconf.fifo.block_rlp_rejected_total").increment(1);
            }
            Self::RejectUncompressed(_) => {
                metrics::counter!("preconf.fifo.block_uncompressed_rejected_total").increment(1);
            }
            Self::Admit | Self::Defer => {}
        }
    }
}

/// Block-capacity admission for a preconf tx — the unified DA + real-block-gas
/// gate run **before** dispatch. Pure function over the tx footprint, the
/// in-flight block's cumulative usage, the configured limits, and the source.
///
/// Classification rule = *"does this tx fit an empty block?"*:
/// - **Permanent** (exceeds a per-tx / per-block bound even alone) → `Reject`.
/// - **Fits** the current block's remaining headroom → `Admit`.
/// - **Transient** (fits an empty block, but the current block is too full) → `Defer` for `Replay`,
///   `Reject` for `Rpc`.
fn preconf_admission(
    tx_da: u64,
    tx_gas_limit: u64,
    da_used: u64,
    gas_used: u64,
    limits: BuildConstraints,
    source: PreconfSource,
) -> Admission {
    // ── Permanent: does the tx fit an *empty* block (da_used = gas_used = 0)? ──
    // A tx that alone exceeds a per-tx / per-block bound can never be included
    // in any block → hard reject regardless of source.
    if let Some(limit) = limits.tx_da_limit &&
        tx_da > limit
    {
        return Admission::Reject(PreconfError::DaLimitExceeded { used: da_used, tx_da, limit });
    }
    if let Some(limit) = limits.block_da_limit &&
        tx_da > limit
    {
        return Admission::Reject(PreconfError::DaLimitExceeded { used: da_used, tx_da, limit });
    }
    if let Some(scalar) = limits.da_footprint_gas_scalar &&
        tx_da.saturating_mul(scalar as u64) > limits.block_gas_limit
    {
        return Admission::Reject(PreconfError::DaLimitExceeded {
            used: da_used,
            tx_da,
            limit: limits.block_gas_limit,
        });
    }
    if tx_gas_limit > limits.block_gas_limit {
        return Admission::Reject(PreconfError::BuilderRejected(format!(
            "tx gas limit {tx_gas_limit} exceeds block gas limit {}",
            limits.block_gas_limit
        )));
    }

    // ── tx fits an empty block. Does it fit the *current* block's remainder? ──
    let da_total = da_used.saturating_add(tx_da);
    let over_block_da = limits.block_da_limit.is_some_and(|l| da_total > l);
    let over_footprint = limits
        .da_footprint_gas_scalar
        .is_some_and(|s| da_total.saturating_mul(s as u64) > limits.block_gas_limit);
    let over_gas = gas_used.saturating_add(tx_gas_limit) > limits.block_gas_limit;

    if over_block_da || over_footprint || over_gas {
        // Transient: fits an empty block, but the current block is too full.
        return match source {
            // Replay's receipt has gone out and the node makes a best
            // effort to land it — keep it Waiting and retry
            // next slot (fresh block DA/gas budget). Handled by the caller as
            // "do not dispatch"; the commitment is never ended.
            PreconfSource::Replay => Admission::Defer,
            // RPC does not defer (client is waiting); reject so it can resubmit.
            PreconfSource::Rpc => {
                let reason = if over_gas && !over_block_da && !over_footprint {
                    PreconfError::BuilderRejected(format!(
                        "block gas headroom exhausted: used {gas_used}, need {tx_gas_limit}, \
                         block limit {}",
                        limits.block_gas_limit
                    ))
                } else {
                    PreconfError::DaLimitExceeded {
                        used: da_used,
                        tx_da,
                        limit: limits.block_da_limit.unwrap_or(limits.block_gas_limit),
                    }
                };
                Admission::Reject(reason)
            }
        };
    }

    Admission::Admit
}

/// The block gas the preconf admission gate counts as already used: the
/// pre-refund total (`cumulative_evm_gas_used`), not the canonical one.
///
/// The block executor checks each transaction's gas limit against the gas the
/// EVM actually burned (`TransactionGasLimitMoreThanAvailableBlockGas`), and
/// the pool arm's `is_tx_over_limits` reads the same counter. Gating preconf
/// transactions on the post-refund total would let one through that the
/// executor then fails as fatal. With no post-execution refund (Mantle today)
/// the two totals are equal.
fn block_gas_used_for_admission<T>(info: &ExecutionInfo<T>) -> u64 {
    info.cumulative_evm_gas_used
}

/// The block-capacity verdict for one preconf transaction, read from the
/// block's running totals in `info`: [`preconf_admission`] (DA and gas, the gas
/// counted by [`block_gas_used_for_admission`]), the RLP budget, then
/// [`with_uncompressed_cap`].
fn block_capacity_admission<T>(
    info: &ExecutionInfo<T>,
    tx_da: u64,
    tx_gas: u64,
    tx_rlp_length: usize,
    tx_uncompressed: u64,
    limits: BuildConstraints,
    source: PreconfSource,
) -> Admission {
    let da_used = info.cumulative_da_bytes_used;
    let gas_used = block_gas_used_for_admission(info);
    let admission = combined_preconf_admission(
        preconf_admission(tx_da, tx_gas, da_used, gas_used, limits, source),
        // Constant `true` for the SDM refund flag, for the same reason the
        // matching `record_transaction` in `apply_preconf_with_da` uses one: a
        // preconf transaction is an `alloy_consensus::TxEnvelope`, which has no
        // deposit and no post-exec variant.
        info.block_size.admission(tx_rlp_length, true),
        tx_rlp_length,
        source,
    );
    with_uncompressed_cap(
        admission,
        tx_uncompressed,
        info.cumulative_uncompressed_bytes,
        limits.max_uncompressed_block_size,
        source,
    )
}

/// Compose the existing DA/gas verdict with the shared RLP budget before dispatch.
fn combined_preconf_admission(
    da_gas_admission: Admission,
    raw_size_admission: RawSizeAdmission,
    tx_rlp_length: usize,
    source: PreconfSource,
) -> Admission {
    // An existing DA/gas rejection must survive a transient RLP capacity shortage.
    if matches!(&da_gas_admission, Admission::Reject(_) | Admission::RejectRlp(_)) {
        return da_gas_admission;
    }
    match raw_size_admission {
        RawSizeAdmission::Fits => da_gas_admission,
        RawSizeAdmission::BlockFull if source == PreconfSource::Replay => Admission::Defer,
        RawSizeAdmission::BlockFull => {
            Admission::RejectRlp(PreconfError::BuilderRejected(format!(
                "block RLP size headroom exhausted: need {tx_rlp_length} bytes, packing limit {BLOCK_SIZE_PACKING_TARGET}"
            )))
        }
        RawSizeAdmission::TooLarge => Admission::RejectRlp(PreconfError::BuilderRejected(format!(
            "transaction RLP size {tx_rlp_length} exceeds block packing limit {BLOCK_SIZE_PACKING_TARGET}"
        ))),
    }
}

/// Apply the block's uncompressed-size cap (`max_uncompressed_block_size`) on
/// top of an admission verdict. The pool arm already checks it
/// (`is_tx_over_limits`); without the same check here, preconf transactions
/// could push the block past the cap and leave the pool arm refusing everything
/// after them.
///
/// Same classification as the other capacity checks: a transaction over the
/// cap on its own is rejected; one that only overflows the current block is
/// deferred if `Replay`, rejected if `Rpc`. An earlier rejection stands.
fn with_uncompressed_cap(
    admission: Admission,
    tx_size: u64,
    used: u64,
    limit: Option<u64>,
    source: PreconfSource,
) -> Admission {
    let Some(limit) = limit else { return admission };
    if !matches!(admission, Admission::Admit | Admission::Defer) {
        return admission;
    }
    if tx_size > limit {
        return Admission::RejectUncompressed(PreconfError::BuilderRejected(format!(
            "transaction uncompressed size {tx_size} exceeds block limit {limit}"
        )));
    }
    if used.saturating_add(tx_size) > limit {
        return match source {
            PreconfSource::Replay => Admission::Defer,
            PreconfSource::Rpc => {
                Admission::RejectUncompressed(PreconfError::BuilderRejected(format!(
                    "block uncompressed size headroom exhausted: used {used}, need {tx_size}, \
                     block limit {limit}"
                )))
            }
        };
    }
    admission
}

/// The transaction has executed but its receipt's L1 fee fields cannot be
/// computed: abort the build rather than end the commitment, since the failure
/// says nothing about the transaction. The commitment stays `Waiting` for the
/// next build.
fn receipt_l1_fields_failed<E>(error: E) -> ApplyError
where
    E: core::error::Error + Send + Sync + 'static,
{
    ApplyError::Fatal(PayloadBuilderError::other(error))
}

/// Apply a preconf tx and fold its gas, DA footprint, uncompressed size **and
/// priority fee** into `info` so the pool best-tx arm (which reads
/// `info.cumulative_evm_gas_used` / `info.cumulative_da_bytes_used` /
/// `info.cumulative_uncompressed_bytes` via [`ExecutionInfo::is_tx_over_limits`])
/// sees the true running block totals — preconf and pool share one block DA + gas
/// budget — and the sealed payload's block value (`total_fees`) includes preconf
/// revenue, same as pool txs.
///
/// No capacity gate here: [`preconf_admission`] and [`with_uncompressed_cap`]
/// already enforce the DA, footprint and uncompressed-size bounds against the
/// same `info` totals (unchanged in the single-task window between admission
/// and apply), and only `Admit` dispatches. A gate here would be dead code.
#[allow(clippy::too_many_arguments)]
fn apply_preconf_with_da<'a, B, ChainSpec>(
    builder: &mut B,
    info: &mut ExecutionInfo<OpTransactionSigned>,
    fifo: &PreconfTxSet,
    limits: BuildConstraints,
    l1_ctx: &mut L1FeeCtx<'_, ChainSpec>,
    tx: Arc<TxEnvelope>,
    tx_rlp_length: usize,
    hash: TxHash,
    height: u64,
) -> Result<PreconfReceipt, ApplyError>
where
    B: OpBlockBuilder<'a>,
    ChainSpec: reth_optimism_forks::OpHardforks + reth_chainspec::EthChainSpec,
{
    let tx_da = estimated_tx_da_size(&tx);
    // Miner tip is independent of gas used — capture it before `tx` is consumed
    // by apply, then fold `tip × gas_used` into the block value below.
    let miner_tip = tx.effective_tip_per_gas(limits.base_fee).unwrap_or_default();

    // The token ratio is read per transaction, not per block: a transaction
    // earlier in this block may have emitted `TokenRatioUpdated`, and the
    // figure that decides this transaction's L1 fee is the one in force before
    // it runs. This mirrors what `eth_getTransactionReceipt` reports, which is
    // what a client will reconcile against.
    //
    // Must happen before the apply, or this transaction's own update would
    // contaminate its own fee.
    l1_ctx.refresh_token_ratio(builder)?;

    let (mut receipt, recovered, evm_gas_used) =
        convert_and_apply_preconf(builder, tx, hash, height)?;

    receipt.block_timestamp = limits.timestamp;
    receipt.l1_fields =
        reth_optimism_rpc::eth::OpReceiptFieldsBuilder::new(limits.timestamp, height)
            .l1_block_info(l1_ctx.chain_spec, recovered.inner(), &mut l1_ctx.l1_block_info)
            .map_err(receipt_l1_fields_failed)?
            // `opGasRefund` is left unset here. The pre-refund figure is now in
            // hand (`evm_gas_used` above), so this is a deliberate omission and
            // not a missing input — populating the field belongs with the rest
            // of the SDM receipt work.
            .build();

    info.cumulative_da_bytes_used = info.cumulative_da_bytes_used.saturating_add(tx_da);
    // Both gas counters have to move. `is_tx_over_limits` enforces the block gas
    // limit against `cumulative_evm_gas_used` alone, so a preconf tx that only
    // advanced the canonical total would be invisible to every later admission
    // check on this block.
    info.accumulate_gas(receipt.gas_used, evm_gas_used);
    // Likewise for the uncompressed-size checks — the pool arm's and
    // `with_uncompressed_cap` — which read `cumulative_uncompressed_bytes` and
    // would otherwise miss every preconf tx.
    info.cumulative_uncompressed_bytes += recovered.encode_2718_len() as u64;
    // The block's RLP budget, measured in block-body item lengths rather than
    // the 2718 payload the line above counts. `tx_rlp_length` is the same value
    // the admission check used, so the reservation and the record agree. A false
    // receipt status still means the transaction was included by the executor.
    //
    // The refund flag is a constant `true` here where the other arms call
    // `carries_its_senders_nonce`: a queued commitment is an
    // `alloy_consensus::TxEnvelope`, which has no deposit and no post-exec
    // variant, so that predicate could only ever return `true` for one.
    info.block_size.record_transaction(tx_rlp_length, true);
    record_executed(info, fifo, recovered);
    // Count the preconf tx's priority fee toward `total_fees` (the payload block
    // value), mirroring the pool best-tx path. Without this, `engine_getPayload`'s
    // `blockValue` and `is_better_payload` ignore preconf-sourced revenue.
    info.total_fees += U256::from(miner_tip) * U256::from(receipt.gas_used);
    Ok(receipt)
}

/// Whether the allowlist in force for this block bars `from -> to` from the
/// preconf path.
///
/// Asked of **every** entry, against the allowlist pinned when this block's
/// build began plus whatever governance update the block itself carried —
/// policy may have moved at any point between admission and build, not only
/// inside this block. The commitment record cannot answer it: that records
/// eligibility as of admission, not whether policy still authorizes the tx.
///
/// `all_preconfs` must be checked **ahead of** the lists: that mode never reads
/// the contract (`whitelist::wants_whitelist` returns `None`), so all three sets
/// stay empty and consulting them would bar every transaction on the node.
///
/// Only revocations can bind a block, structurally rather than by omission: a
/// newly-authorized sender's transaction was refused at the RPC door and never
/// entered the fifo, so there is nothing here for the new policy to admit.
///
/// [`PreconfSource::Replay`] is exempt — its receipt has already gone out, and a
/// commitment already acknowledged to a client is owed whatever governance later
/// decides.
fn barred_by_allowlist(
    cfg: &PreconfConfig,
    whitelist: &Whitelist,
    source: PreconfSource,
    from: &Address,
    to: Option<&Address>,
) -> bool {
    !cfg.all_preconfs && source != PreconfSource::Replay && !whitelist.is_eligible(from, to)
}

/// Admission gates have work only for a live entry that this build has not
/// already applied. The gates mutate `blocked_senders`, so running them for a
/// settled hash can incorrectly block its same-sender successors.
fn needs_admission(loop_state: &dispatch::LoopState, hash: &TxHash, status: PreconfStatus) -> bool {
    status == PreconfStatus::Waiting && !loop_state.is_committed(hash)
}

/// How long a build that replays waits for the canon handler to finish with
/// its parent's notification before giving up on replaying. Well under a slot:
/// the handler takes milliseconds per notification.
const CANON_CATCHUP_CAP: std::time::Duration = std::time::Duration::from_millis(250);

/// Whether a build that may take transactions should: replay its carryover,
/// run the pool and preconf arms, and record its block for `note_sealed`.
///
/// No when its parent is not the canonical head. A forkchoice update onto an
/// ancestor with attributes builds on that ancestor while the head stays where
/// it was until the rebuilt block is inserted; nothing the reorg reverts has
/// been requeued yet, so a replay there can miss its nonce, and a replay that
/// misses ends the transaction for good.
///
/// Also no when the parent is not the block the last build sealed and the
/// canon handler has not finished with the parent's notification within
/// `cap`: the reorg that made it the head may be reverting transactions the
/// carryover's successors need.
///
/// A build told no carries only its attributes' transactions, and leaves the
/// queue for the next build on the head.
async fn replay_ready(
    fifo: &PreconfTxSet,
    client: &impl reth_storage_api::BlockNumReader,
    parent_hash: B256,
    parent_is_ours: bool,
    cap: std::time::Duration,
) -> bool {
    match client.chain_info() {
        Ok(info) if info.best_hash == parent_hash => {}
        Ok(info) => {
            metrics::counter!("preconf.build.parent_not_canonical_head_total").increment(1);
            warn!(
                target: "mantle::preconf::payload_builder",
                ?parent_hash, head = ?info.best_hash,
                "build parent is not the canonical head; this block replays nothing \
                 and takes no pool or preconf transactions",
            );
            return false;
        }
        Err(err) => {
            metrics::counter!("preconf.build.canonical_chain_unreadable_total").increment(1);
            warn!(
                target: "mantle::preconf::payload_builder",
                ?parent_hash, ?err,
                "canonical chain unreadable; this block replays nothing \
                 and takes no pool or preconf transactions",
            );
            return false;
        }
    }
    // Our own block cannot have been reorged into place: nothing to wait for.
    if parent_is_ours {
        return true;
    }
    let started = std::time::Instant::now();
    let caught_up = fifo.wait_canon_processed(parent_hash, cap).await;
    metrics::histogram!("preconf.build.canon_catchup_wait_ms")
        .record(started.elapsed().as_secs_f64() * 1000.0);
    if !caught_up {
        metrics::counter!("preconf.build.canon_catchup_timeout_total").increment(1);
        warn!(
            target: "mantle::preconf::payload_builder",
            ?parent_hash,
            "canon handler has not processed the parent; this block replays nothing \
             and takes no pool or preconf transactions",
        );
    }
    caught_up
}

/// Whether this build may still execute a [`PreconfSource::Replay`] entry: only
/// while its parent is on the canonical chain.
///
/// A replayed commitment was promised on some earlier block. If this build's
/// parent is a block a reorg has taken back, that block may already hold it,
/// and executing it again fails nonce-too-low and ends the commitment as
/// broken. A build on a parent off the canonical chain will not be adopted, so
/// the check abandons it and leaves the entry for a build on the new chain.
///
/// A build replays only when its parent is the canonical head as it starts
/// (see [`replay_ready`]); this per-entry check covers a head that
/// moves while the build runs.
///
/// Asked after the entry is read from the queue, never before. The engine
/// updates its in-memory canonical chain before it sends the canonical-state
/// notification, and the canon handler requeues from that notification, so a
/// build that has read a requeued entry always sees the chain that reverted
/// its parent. Asked earlier, the requeue could land between the check and the
/// read. The lookup must read that in-memory chain (`BlockHashReader` on the
/// blockchain provider does); a persisted-only view would lag it.
pub(crate) struct ReplayParentCheck<'a> {
    parent: B256,
    canonical_at_parent_height:
        &'a dyn Fn() -> reth_storage_api::errors::provider::ProviderResult<Option<B256>>,
    cancel: &'a JobCancel,
}

impl<'a> ReplayParentCheck<'a> {
    pub(crate) fn new(
        parent: B256,
        canonical_at_parent_height: &'a dyn Fn()
            -> reth_storage_api::errors::provider::ProviderResult<Option<B256>>,
        cancel: &'a JobCancel,
    ) -> Self {
        Self { parent, canonical_at_parent_height, cancel }
    }

    /// `true` if the entry may run. A parent off the canonical chain abandons
    /// the build; an unreadable chain only holds this entry back.
    fn allows_replay(&self, hash: &TxHash) -> bool {
        match (self.canonical_at_parent_height)() {
            Ok(Some(canonical)) if canonical == self.parent => true,
            Ok(canonical) => {
                metrics::counter!("preconf.build.stale_parent_abandoned_total").increment(1);
                warn!(
                    target: "mantle::preconf::dispatch",
                    ?hash, parent = ?self.parent, ?canonical,
                    "build parent is no longer on the canonical chain; abandoning the build \
                     before it replays a commitment"
                );
                self.cancel.abandon();
                false
            }
            Err(err) => {
                metrics::counter!("preconf.build.canonical_chain_unreadable_total").increment(1);
                warn!(
                    target: "mantle::preconf::dispatch",
                    ?hash, ?err,
                    "canonical chain unreadable; holding the replayed commitment for a later build"
                );
                false
            }
        }
    }
}

/// Block-capacity admission + same-sender cascade for a single preconf hash,
/// run **before** dispatching to [`dispatch::apply_one_preconf`] (which drives
/// the [`PreconfTxSet`] entry status machine). This is the one funnel all
/// dispatch paths (carryover, `fifo_rx`, lagged reconcile) go through, so
/// admission policy is applied uniformly and `apply_one_preconf` stays purely
/// "execute an admitted tx + record result".
///
/// Three gates in order — [`barred_by_allowlist`], the same-sender cascade
/// (Replay only), then block capacity: [`preconf_admission`] (DA and gas), the
/// RLP budget, and [`with_uncompressed_cap`]. Each is documented on its own
/// branch in the body.
///
/// The `info` cumulative reads happen *before* the `&mut info` apply closure
/// is constructed (the values are `u64` copies), so there is no borrow clash.
#[allow(clippy::too_many_arguments)]
async fn admit_and_dispatch<'a, B, ChainSpec>(
    fifo: &PreconfTxSet,
    cfg: &PreconfConfig,
    journal: Option<&PreconfJournal>,
    hash: TxHash,
    loop_state: &mut dispatch::LoopState,
    builder: &mut B,
    info: &mut ExecutionInfo<OpTransactionSigned>,
    limits: BuildConstraints,
    whitelist: &Whitelist,
    l1_ctx: &mut L1FeeCtx<'_, ChainSpec>,
    replay_parent: &ReplayParentCheck<'_>,
) -> Result<(), PayloadBuilderError>
where
    B: OpBlockBuilder<'a>,
    ChainSpec: reth_optimism_forks::OpHardforks + reth_chainspec::EthChainSpec,
{
    let Some(entry) = fifo.find_by_hash(&hash).await else { return Ok(()) };
    let (source, sender, nonce) = (entry.source, entry.from, entry.nonce);
    let status = entry.status;
    let to = crate::rpc::tx_kind_to_address(entry.tx.kind());
    let tx_da = estimated_tx_da_size(&entry.tx);
    let tx_gas = entry.tx.gas_limit();
    let tx_rlp_length = entry.tx.as_ref().length();
    // The size `apply_preconf_with_da` adds to `cumulative_uncompressed_bytes`.
    let tx_uncompressed = entry.tx.encode_2718_len() as u64;
    drop(entry);

    if !needs_admission(loop_state, &hash, status) {
        return Ok(());
    }

    // (0) A replayed commitment runs only on the canonical chain — see
    // `ReplayParentCheck`. The entry stays `Waiting` for the next build.
    if source == PreconfSource::Replay && !replay_parent.allows_replay(&hash) {
        return Ok(());
    }

    // (1) Policy no longer authorizes this sender.
    if barred_by_allowlist(cfg, whitelist, source, &sender, to.as_ref()) {
        metrics::counter!("preconf.whitelist.revoked_total").increment(1);
        debug!(
            target: "mantle::preconf::dispatch",
            ?hash, ?sender, ?to,
            "allowlist no longer authorizes this sender; rejecting before the commitment is applied"
        );
        // The builder never saw it, which is the same shape as the capacity
        // rejection below: the commitment ends and the client is told why.
        let _ = fifo.complete_failure(&hash, PreconfError::NotPreconfEligible).await;
        return Ok(());
    }

    // (2) Same-sender cascade — Replay entries only. A successor inherits the
    // predecessor's non-admission outcome; it cannot execute before the
    // predecessor lands.
    if source == PreconfSource::Replay &&
        let Some(kind) = loop_state.sender_blocked_at(&sender, nonce)
    {
        match kind {
            dispatch::BlockKind::Defer => {
                metrics::counter!("preconf.fifo.replay_deferred_total").increment(1);
                debug!(
                    target: "mantle::preconf::dispatch",
                    ?hash, ?sender, nonce,
                    "replay tx cascade-deferred (predecessor deferred)"
                );
                return Ok(());
            }
            dispatch::BlockKind::Reject => {
                // The predecessor is over a bound no block can clear, so this
                // successor never reaches its nonce. Only a claim a client was
                // handed counts as broken (see `ClaimKind`).
                if fifo.claims().was_promised(&hash) {
                    error!(
                        target: "mantle::preconf::dispatch",
                        ?hash, ?sender, nonce,
                        "COMMITMENT BROKEN: a permanently rejected predecessor leaves this \
                         replayed commitment unable to reach its nonce"
                    );
                    metrics::counter!("preconf.tx.commitment_broken_total").increment(1);
                } else {
                    warn!(
                        target: "mantle::preconf::dispatch",
                        ?hash, ?sender, nonce,
                        "a permanently rejected predecessor leaves this announced transaction \
                         unable to reach its nonce"
                    );
                    metrics::counter!("preconf.tx.announced_dropped_total").increment(1);
                }
                let _ = fifo.complete_failure(&hash, PreconfError::CommitmentBroken).await;
                return Ok(());
            }
        }
    }

    // (3) Block-capacity admission. It returns an owned verdict, so the
    // immutable borrow of `*info` ends before the `&mut info` closure below.
    let admission = block_capacity_admission(
        info,
        tx_da,
        tx_gas,
        tx_rlp_length,
        tx_uncompressed,
        limits,
        source,
    );
    admission.record_rejection_metrics();
    match admission {
        Admission::Admit => {
            let mut apply_fn = |tx, h, height| {
                apply_preconf_with_da::<_, _>(
                    builder,
                    info,
                    fifo,
                    limits,
                    l1_ctx,
                    tx,
                    tx_rlp_length,
                    h,
                    height,
                )
            };
            // Propagate a fatal apply error to abort the whole build; a
            // per-tx rejection resolves inside `apply_one_preconf` and
            // returns `Ok(())`.
            dispatch::apply_one_preconf(fifo, cfg, journal, hash, loop_state, &mut apply_fn)
                .await?;
        }
        Admission::Defer => {
            loop_state.block_sender(sender, nonce, dispatch::BlockKind::Defer);
            metrics::counter!("preconf.fifo.replay_deferred_total").increment(1);
            debug!(
                target: "mantle::preconf::dispatch",
                ?hash, ?sender, nonce,
                "replay tx deferred (transient block capacity); keeping Waiting for next slot"
            );
        }
        Admission::Reject(e) | Admission::RejectRlp(e) | Admission::RejectUncompressed(e) => {
            loop_state.block_sender(sender, nonce, dispatch::BlockKind::Reject);
            // Replay carries an earlier public claim. Inspect it before
            // complete_failure releases the claim and its nonce slot.
            if source == PreconfSource::Replay {
                if fifo.claims().was_promised(&hash) {
                    error!(
                        target: "mantle::preconf::dispatch",
                        ?hash, ?sender, nonce, reason = ?e,
                        "COMMITMENT BROKEN: block capacity permanently rejects a replayed \
                         transaction whose receipt was returned to the client"
                    );
                    metrics::counter!("preconf.tx.commitment_broken_total").increment(1);
                } else {
                    warn!(
                        target: "mantle::preconf::dispatch",
                        ?hash, ?sender, nonce, reason = ?e,
                        "block capacity permanently rejects an announced transaction during replay"
                    );
                    metrics::counter!("preconf.tx.announced_dropped_total").increment(1);
                }
            }
            // Server pre-apply capacity rejection (DA / real block gas) — the
            // tx never reaches the builder, and the commitment ends here.
            let _ = fifo.complete_failure(&hash, e).await;
        }
    }
    Ok(())
}

/// Synchronous canon-forward — drops fifo entries whose nonce has
/// already been sealed as of the parent block. Called at
/// `build_payload` start, **before** [`replay_fifo_carryover`]; the
/// pair runs inside the job rather than off a canonical-state
/// notification, because FCU for slot N+1 fires before / during / after
/// `PreconfCanonHandler`'s notification handler for slot N — a sweep
/// driven from there lets a new build observe stale `Success` entries
/// and replay them via `reset_success_to_waiting`.
///
/// Reads the senders holding entries, asks the parent-block state for each of
/// their nonces, and drops everything those nonces have passed in one sweep.
/// Idempotent — a sender with no entries, or none below its on-chain nonce,
/// costs nothing.
///
/// Both halves are deliberately whole-fifo rather than per-sender. Asking for
/// the senders alone avoids cloning a view of every entry, and one sweep avoids
/// re-reading every entry once per sender — quadratic at the volumes
/// [`PreconfTxSet::forward_all`] describes.
///
/// A sender whose nonce cannot be read is left out, so its entries stay until
/// a later build can read it.
async fn sync_fifo_forward_to_head<S>(fifo: &PreconfTxSet, state_provider: &S)
where
    S: reth_storage_api::StateProvider + ?Sized,
{
    let heads =
        readable_nonces(fifo.senders().await, |sender| state_provider.account_nonce(sender));
    fifo.forward_all(&heads).await;
}

/// Each sender's nonce as `nonce_of` reads it, leaving out any sender whose
/// read fails rather than treating the failure as nonce 0.
fn readable_nonces(
    senders: impl IntoIterator<Item = Address>,
    nonce_of: impl Fn(&Address) -> reth_storage_api::errors::provider::ProviderResult<Option<u64>>,
) -> HashMap<Address, u64> {
    senders
        .into_iter()
        .filter_map(|sender| match nonce_of(&sender) {
            // No account state reads as nonce 0.
            Ok(nonce) => Some((sender, nonce.unwrap_or(0))),
            Err(err) => {
                metrics::counter!("preconf.build.forward_nonce_unreadable_total").increment(1);
                warn!(
                    target: "mantle::preconf::payload_builder",
                    %sender, ?err,
                    "chain nonce unreadable; keeping this sender's queue entries for the next build",
                );
                None
            }
        })
        .collect()
}

/// Preamble that walks the fifo snapshot and returns the hashes to
/// (re)dispatch for this build, in the order [`ordered_for_dispatch`] gives.
///
/// Despite the name, this is not only about leftovers: it takes **every**
/// `Waiting` entry in the snapshot, including one an RPC push queued a moment
/// ago. That is the structural guarantee that a queued preconfirmation is not
/// overtaken by the pool arm — the caller runs this before any arm of the
/// loop.
///
/// The two statuses it can see:
///
/// - **`Waiting`** — anything not yet applied: journal-restored, carried over from a discarded job,
///   or freshly pushed. Returned with the original `source` intact so genuinely stale `Rpc` entries
///   get timed out by the deadline gate.
/// - **`Success`** — stale in-flight from a discarded prior job. A canon'd entry would have been
///   removed by the immediately-preceding [`sync_fifo_forward_to_head`], so any Success reaching
///   here is an un-canon'd in-flight (client already got a receipt; the node makes a best effort to
///   land it). `reset_success_to_waiting` promotes the source to `Replay` so gates bypass and the
///   previously-returned receipt is honored; then the hash is returned for dispatch.
///
/// There is no third case: a commitment that ended is not in the queue to be carried over.
///
/// What the ordering actually buys is precedence over pushes that arrive
/// **after** this snapshot — those reach the build through the loop's arms.
/// A hash in the snapshot whose broadcast also lands is handled twice over;
/// `apply_one_preconf`'s dedup gate is what makes that harmless. Returning a
/// plan (rather than applying inline) keeps this helper free of EVM/builder
/// types and unit-testable.
async fn replay_fifo_carryover(fifo: &PreconfTxSet) -> Vec<TxHash> {
    use crate::types::PreconfStatus;
    let mut carryover: Vec<TxHash> = Vec::new();
    for view in fifo.entries().await {
        match view.status {
            PreconfStatus::Waiting => carryover.push(view.hash),
            PreconfStatus::Success => {
                if fifo.reset_success_to_waiting(&view.hash).await.is_ok() {
                    carryover.push(view.hash);
                }
            }
        }
    }
    ordered_for_dispatch(&carryover, &fifo.executed_order().await)
}

/// How many slices were published for a block the seal then failed to produce.
///
/// Zero on a healthy chain. Non-zero says subscribers were shown a prefix of
/// a block that does not exist — recoverable (the rebuild replaces their
/// overlay) but worth knowing the rate of, since nothing downstream
/// distinguishes it from an ordinary rebuild.
fn count_slices_outliving_their_block(slices: Option<&SliceState>) {
    let published = slices.map_or(0, SliceState::published_count);
    if published > 0 {
        metrics::counter!("flashblocks.slices_outliving_their_block_total").increment(published);
    }
}

/// Carried-over entries in dispatch order: those that executed before, in
/// `executed_order`; then those that never ran, in queue order.
///
/// Execution order keeps every dependency between executed entries, across
/// senders too, which a sort by sender and nonce can break. An entry that
/// never ran is relied on by nothing that did, but may rely on them, so it
/// goes last.
fn ordered_for_dispatch(carryover: &[TxHash], executed_order: &[TxHash]) -> Vec<TxHash> {
    let carried: HashSet<&TxHash> = carryover.iter().collect();
    let executed: HashSet<&TxHash> = executed_order.iter().collect();
    executed_order
        .iter()
        .filter(|hash| carried.contains(hash))
        .chain(carryover.iter().filter(|hash| !executed.contains(hash)))
        .copied()
        .collect()
}

/// Outcome of one iteration of the pool best-tx step inside the
/// select! loop.
enum BestTxStep {
    /// Iterator still has candidates; the caller should keep polling.
    Continue,
    /// Iterator exhausted (or the current tx would over-fill the block
    /// and marking-invalid drained descendants). Caller should disable
    /// the best-tx branch.
    Done,
}

/// One iteration of the pool best-tx loop: pulls the next candidate,
/// applies limits / filtering, executes against the in-flight builder,
/// updates `info`. Ported from `OpPayloadBuilderCtx::execute_best_transactions`
/// but factored out so each call handles exactly one tx — lets the
/// unified select! loop interleave best-tx application with preconf
/// commitment application.
async fn apply_one_best_tx<'a, Builder>(
    best_txs: &mut impl PayloadTransactions<
        Transaction: PoolTransaction<Consensus = OpTransactionSigned> + OpPooledTx,
    >,
    builder: &mut Builder,
    info: &mut ExecutionInfo<OpTransactionSigned>,
    fifo: &PreconfTxSet,
    journal: Option<&PreconfJournal>,
    constraints: &BuildConstraints,
    pacer: &mut AdmissionPacer,
) -> Result<BestTxStep, PayloadBuilderError>
where
    Builder: OpBlockBuilder<'a>,
    // For staging what executed into the fifo. Named so the compiler can find
    // the conversion, same as the pool builder does.
{
    let Some(tx) = best_txs.next(()) else {
        return Ok(BestTxStep::Done);
    };
    // The fifo already holds this hash, for one of two reasons that call for
    // opposite treatment of the sender's later transactions.
    match fifo.status_of(tx.hash()).await {
        // Applied already, so the nonce is spent and the descendants this
        // snapshot carries are the ones that can run now. Skip this one alone —
        // the same rule the nonce-too-low branch applies after execution.
        Some(PreconfStatus::Success) => {
            metrics::counter!("preconf.build.pool_tx_already_applied_total").increment(1);
            return Ok(BestTxStep::Continue);
        }
        // Still owed: the preconf arm must be the one to apply it, or the
        // client never gets its receipt. Skipping does not drop it, and the
        // unspent nonce blocks the descendants.
        //
        // The suite stays green without this guard — the biased `select!`
        // usually lets the preconf arm get there first anyway.
        Some(PreconfStatus::Waiting) => {
            best_txs.mark_invalid(tx.sender(), tx.nonce());
            return Ok(BestTxStep::Continue);
        }
        None => {}
    }

    // A *different* transaction on a nonce an owed claim holds. The hash check
    // above cannot see it, and neither can the pool — nothing on its admission
    // path consults the slot index.
    //
    // Reachable while a claim is still owed but its nonce is not yet spent on
    // chain: a claim deferred for block capacity, or a reorg notification that
    // has not reached the fifo yet.
    //
    // Claims are all this gate checks, and all it needs to. A queued entry
    // that has not applied holds no claim and needs none: the carryover
    // preamble dispatches every `Waiting` entry before this arm runs. What is
    // left is a preconf admitted mid-build against a pool transaction already
    // in flight on its nonce, and execution order settles that one on purpose
    // — a preconfirmation does not preempt an ordinary transaction.
    //
    // Same rule as `Commitments::slot_conflict`: the slot's own transaction
    // resubmitted is not a conflict.
    if let Some(owner) = fifo.claims().slot_owner(&tx.sender(), tx.nonce()) &&
        owner != *tx.hash()
    {
        metrics::counter!("preconf.build.pool_tx_on_committed_nonce_total").increment(1);
        debug!(
            target: "mantle::preconf::payload_builder",
            candidate = ?tx.hash(), ?owner, sender = ?tx.sender(), nonce = tx.nonce(),
            "pool transaction claims a nonce an owed commitment holds; skipping it"
        );
        best_txs.mark_invalid(tx.sender(), tx.nonce());
        return Ok(BestTxStep::Continue);
    }

    let interop = tx.interop_deadline();
    let tx_da_size = tx.estimated_da_size();
    let tx_hash = *tx.hash();
    // Pool wrappers may override the tip, so read it before unwrapping.
    //
    // `None` means that the fee cap is below the block's base fee. The pool
    // should not hand out such a transaction. If it does, it is skipped with its
    // descendants, as any other transaction that cannot be included.
    let Some(miner_fee) = tx.effective_tip_per_gas(constraints.base_fee) else {
        metrics::counter!("preconf.build.pool_tx_below_base_fee_total").increment(1);
        warn!(
            target: "mantle::preconf::payload_builder",
            candidate = ?tx_hash, sender = ?tx.sender(), nonce = tx.nonce(),
            max_fee_per_gas = tx.max_fee_per_gas(), base_fee = constraints.base_fee,
            "pool transaction's fee cap is below the block's base fee; skipping it and its descendants"
        );
        best_txs.mark_invalid(tx.sender(), tx.nonce());
        return Ok(BestTxStep::Continue);
    };
    let tx = tx.into_consensus();
    let tx_uncompressed_size = tx.encode_2718_len() as u64;

    // The block's RLP budget, which is not `tx_uncompressed_size`: that one is
    // the 2718 payload feeding `max_uncompressed_block_size` below, while this
    // is the block-body item length the sealed block's RLP is measured in.
    // `carries_its_senders_nonce` doubles as the SDM refund gate.
    let sdm_refund_possible = carries_its_senders_nonce(tx.inner());
    let tx_rlp_length = tx.length();
    let rlp_admission = info.pool_rlp_admission(tx_hash, tx_rlp_length, sdm_refund_possible);
    if rlp_admission != RawSizeAdmission::Fits {
        best_txs.mark_invalid(tx.signer(), tx.nonce());
        return Ok(BestTxStep::Continue);
    }

    if info.is_tx_over_limits(
        tx_da_size,
        constraints.block_gas_limit,
        constraints.tx_da_limit,
        constraints.block_da_limit,
        tx.gas_limit(),
        constraints.da_footprint_gas_scalar,
        tx_uncompressed_size,
        constraints.max_uncompressed_block_size,
    ) {
        // The block's own ceilings, not a slice's — this one says the block is
        // full, where the allowance rejection below says only that this slice is.
        metrics::counter!("preconf.build.tx_over_block_limits_total").increment(1);
        best_txs.mark_invalid(tx.signer(), tx.nonce());
        return Ok(BestTxStep::Continue);
    }

    if tx.is_eip4844() || tx.is_deposit() {
        best_txs.mark_invalid(tx.signer(), tx.nonce());
        return Ok(BestTxStep::Continue);
    }

    if let Some(interop) = interop &&
        !is_valid_interop(interop, constraints.timestamp)
    {
        best_txs.mark_invalid(tx.signer(), tx.nonce());
        return Ok(BestTxStep::Continue);
    }

    // Charged before running, at the gas the transaction declares, because
    // what it actually burns is not known until it has. Whatever it does not
    // use comes back on settle.
    let Some(ticket) = pacer.reserve(tx.gas_limit(), tx_da_size) else {
        // Too big for what is left of this slice's allowance. Skipped rather
        // than treated as the end of the arm: stopping here would hold back
        // every smaller transaction behind it for the rest of the tick. The
        // iterator is rebuilt at the next boundary, so this transaction gets
        // another chance against a larger allowance. One declaring more than a
        // whole slice's share is not skipped for that alone: the pacer lets it
        // borrow ahead of later slices, since otherwise every cheaper
        // transaction would spend the allowance first and could keep it out of
        // a block that had room for it. Once this slice has skipped anything,
        // nothing after it may borrow, so a lower-tip transaction cannot jump
        // the one skipped here.
        //
        // The one rejection slicing introduces, and the one to watch: a rate
        // that climbs means the per-slice allowance is holding transactions
        // back that the block itself had room for.
        metrics::counter!("flashblocks.slice_allowance_exhausted_total").increment(1);
        best_txs.mark_invalid(tx.signer(), tx.nonce());
        return Ok(BestTxStep::Continue);
    };
    if ticket.borrowed() {
        // Admitted past this slice's allowance. Watch it alongside the
        // declared gas of what lands: a rate that climbs with declarations
        // just above one slice's share means senders are inflating gas limits
        // to jump the slice.
        metrics::counter!("flashblocks.slice_borrow_total").increment(1);
    }

    let recovered = tx.clone();
    let mut evm_gas_used = 0u64;
    let gas_used = match builder.execute_transaction_with_result_closure(tx.clone(), |res| {
        evm_gas_used = res.evm_gas_used()
    }) {
        Ok(g) => g,
        Err(BlockExecutionError::Validation(BlockValidationError::InvalidTx { error, .. })) => {
            pacer.cancel(ticket);
            // A nonce already used is the pool being behind the block, which
            // the next boundary corrects; anything else is the transaction.
            if error.is_nonce_too_low() {
                metrics::counter!("preconf.build.tx_nonce_already_used_total").increment(1);
            } else {
                metrics::counter!("preconf.build.tx_rejected_by_evm_total").increment(1);
                best_txs.mark_invalid(tx.signer(), tx.nonce());
            }
            return Ok(BestTxStep::Continue);
        }
        Err(err) => {
            pacer.cancel(ticket);
            return Err(PayloadBuilderError::EvmExecutionError(Box::new(err)));
        }
    };
    let tx_gas_used = gas_used.tx_gas_used();
    // Settled against the **pre-refund** figure, for the same reason the block
    // gas limit is: the pacer's budget stands in for the work a slice has to
    // seal and serialise, and an SDM refund gives none of that work back. The
    // canonical total can fall to zero while the EVM burnt a whole block, so
    // settling with it would hand the budget back gas that was really spent
    // and let the grid over-admit.
    pacer.settle(ticket, evm_gas_used);
    // The pre-refund (EVM) total is the one the block gas limit is enforced
    // against: `is_tx_over_limits` reads `cumulative_evm_gas_used` and never
    // the canonical total, so advancing only the latter would leave the gas
    // gate reading a counter that never moves.
    info.accumulate_gas(tx_gas_used, evm_gas_used);
    info.cumulative_da_bytes_used += tx_da_size;
    // Feeds the EIP-7934 uncompressed-size branch of the same check.
    info.cumulative_uncompressed_bytes += tx_uncompressed_size;
    // Recorded only now: a transaction the executor refused contributes no
    // bytes, while a revert or halt still occupies its RLP item in the block.
    info.block_size.record_transaction(tx_rlp_length, sdm_refund_possible);
    info.total_fees += U256::from(miner_fee) * U256::from(tx_gas_used);
    // The one class of transaction nothing else brings back after a restart.
    // Held, not written: the next write — a commitment's, a slice boundary's,
    // or the next build's before it replays anything — carries it ahead of
    // itself, so the file keeps execution order and a commitment that executed
    // after it finds it first.
    if let Some(journal) = journal {
        journal.hold(&JournalEntry::for_executed(
            tx_hash,
            recovered.inner(),
            constraints.predicted_height,
            ClaimKind::Announced,
        ));
    }
    // Staged like a commitment, because by the next slice it is one: executed,
    // announced, and pruned from the pool half a slot before the block could be
    // canonical. `Replay` because no client is waiting; `Announced` because
    // none was told. See `ClaimKind`.
    //
    // Staged with slicing off too, where nothing was announced or pruned. Then
    // a block that is not taken replays it before the pool, and the claim
    // makes the pool arm skip any other transaction on its `(sender, nonce)`
    // until the claim is released.
    let signer = recovered.signer();
    let nonce = recovered.nonce();
    let staged: Option<TxEnvelope> =
        crate::admission::op_envelope_to_alloy(recovered.inner().clone());
    record_executed(info, fifo, recovered);
    if let Some(envelope) = staged {
        let hash = *envelope.tx_hash();
        fifo.stage_executed(Arc::new(envelope), signer).await;
        if let Err(owner) =
            fifo.claims().record_announced(hash, &signer, nonce, constraints.predicted_height)
        {
            debug!(
                target: "mantle::preconf::payload_builder",
                ?hash, ?owner, sender = ?signer, nonce,
                "the nonce this executed on is recorded against another claim"
            );
        }
    }
    Ok(BestTxStep::Continue)
}

/// Assemble and seal the block as it stands, so a slice's header fields come
/// from the same code that seals the final one.
///
/// Reuses the node's own block assembler rather than reassembling a header by
/// hand: every field then comes from the code that seals blocks, so a slice
/// cannot drift from the block it is a prefix of. The state root is left at
/// zero — computing it per slice is the one cost slicing deliberately does not
/// pay — which means the hash identifies the slice's contents rather than the
/// block that will eventually be sealed.
///
/// The block is a throwaway: nothing here touches the executor, so it can be
/// called as often as a slice is published.
fn seal_block_so_far<'a, Evm, B>(
    ctx: &OpPayloadBuilderCtx<Evm>,
    builder: &mut B,
    info: &ExecutionInfo<OpTransactionSigned>,
    state_provider: &dyn reth_storage_api::StateProvider,
    da_footprint_gas_scalar: Option<u16>,
) -> Result<SealedBlock<OpBlock>, PayloadBuilderError>
where
    Evm:
        ConfigurePostExecEvm<Primitives = OpPrimitives, NextBlockEnvCtx = OpNextBlockEnvAttributes>,
    B: OpBlockBuilder<'a>,
{
    let next_env_ctx = Evm::NextBlockEnvCtx::build_next_env(
        ctx.attributes(),
        ctx.parent(),
        ctx.chain_spec.as_ref(),
    )
    .map_err(PayloadBuilderError::other)?;
    let evm_env = ctx
        .evm_config
        .next_evm_env(ctx.parent(), &next_env_ctx)
        .map_err(PayloadBuilderError::other)?;
    let execution_ctx = ctx
        .evm_config
        .context_for_next_block(ctx.parent(), next_env_ctx)
        .map_err(PayloadBuilderError::other)?;

    let receipts = builder.executor().receipts().to_vec();
    // The executor stamps its running gas into every receipt, so the last one
    // holds its current total — the same number the sealed header will carry.
    // Read from there rather than from `info`, whose tally depends on every
    // execution site remembering to fold its gas in.
    let gas_used = receipts.last().map_or(0, |receipt| receipt.cumulative_gas_used());

    let output = BlockExecutionResult {
        receipts,
        requests: Default::default(),
        gas_used,
        // Post-Jovian the assembler puts this in the header as the block's DA
        // footprint. The executor accumulates the same figure and hands it to
        // no one, so it is recomputed here from what the build already tracks
        // for its own limit checks — the same two numbers, multiplied the same
        // way, as the executor's per-transaction estimates summed: the scalar
        // is a per-block constant, and multiplication distributes over the sum.
        // Deposits are excluded on both sides, which is what keeps the two
        // totals the same rather than merely close.
        //
        // Before Jovian the assembler ignores whatever is passed here.
        blob_gas_used: da_footprint_gas_scalar
            .map_or(0, |scalar| info.cumulative_da_bytes_used.saturating_mul(u64::from(scalar))),
    };
    // One clone of the block's transactions per slice: the assembler takes them
    // owned. Bounded by the assembler's signature rather than by choice, and
    // the reason `flashblocks.publish_interval_ms` is worth watching on full
    // blocks.
    let transactions = info.executed().iter().map(|tx| tx.inner().clone()).collect::<Vec<_>>();

    let block = ctx
        .evm_config
        .block_assembler()
        .assemble_block(reth_evm::execute::BlockAssemblerInput::new(
            evm_env,
            execution_ctx,
            ctx.parent(),
            transactions,
            &output,
            // Empty, so post-Isthmus the slice header reports the *parent's*
            // `L2ToL1MessagePasser` root — wrong on any block containing a
            // withdrawal. The builder hands its state out only when it
            // finishes the block, so a slice has no live one to pass.
            //
            // Not left open: the figure is not worth having. A slice
            // is a prefix, and this root only means something once the block
            // is sealed — too early for an L1 proof, redundant against the
            // transactions the slice already carries, and not to be believed
            // without a replay that would compute it anyway. The consumer
            // zeroes the field for that reason (`BlockAssembler`), which is
            // also what keeps a stale-looking root off `eth_getBlockByNumber`.
            //
            // The wire value follows the same rule, and is zeroed where it is
            // read out of the assembled header — see `block_invariants`.
            // Everything else in the slice header is exact.
            &BundleState::default(),
            state_provider,
            B256::ZERO,
            // EIP-7928 block access list hash; the slice header does not carry one.
            None,
        ))
        .map_err(PayloadBuilderError::other)?;

    Ok(block.seal_slow())
}

/// The header fields that change from one slice to the next.
fn slice_header<B: reth_primitives_traits::Block>(sealed: &SealedBlock<B>) -> SliceHeader {
    let header = sealed.header();
    SliceHeader {
        gas_used: header.gas_used(),
        receipts_root: header.receipts_root(),
        logs_bloom: header.logs_bloom(),
        block_hash: sealed.hash(),
        blob_gas_used: header.blob_gas_used(),
    }
}

/// The header fields that hold for the whole block.
///
/// Taken from the assembled header rather than gathered from the build context:
/// every field then means exactly what it will mean in the sealed block, and
/// there is no second place to keep in step. Read once per block and reused —
/// re-deriving them per slice would make "these do not change" a coincidence
/// rather than a guarantee, and pays for a predeploy storage read every tick.
fn block_invariants<B: reth_primitives_traits::Block>(sealed: &SealedBlock<B>) -> BlockInvariants {
    let header = sealed.header();
    BlockInvariants {
        base: OpFlashblockPayloadBase {
            parent_beacon_block_root: header.parent_beacon_block_root().unwrap_or_default(),
            parent_hash: header.parent_hash(),
            fee_recipient: header.beneficiary(),
            prev_randao: header.mix_hash().unwrap_or_default(),
            block_number: header.number(),
            gas_limit: header.gas_limit(),
            timestamp: header.timestamp(),
            extra_data: header.extra_data().clone(),
            base_fee_per_gas: U256::from(header.base_fee_per_gas().unwrap_or_default()),
        },
        withdrawals: sealed.body().withdrawals().cloned().unwrap_or_default().into_inner(),
        // Not `header.withdrawals_root()`: the assembler derives that from the
        // empty bundle above, so it is the *parent's* root — well-formed,
        // stale on any block containing a withdrawal, and indistinguishable
        // from a correct answer. A slice is a prefix of a block and this root
        // only means something once the block is sealed, so the wire says so
        // the same way `state_root` does. `EMPTY_ROOT_HASH` is `0x56e81f17…`,
        // so zero is not a root any state can produce.
        withdrawals_root: B256::ZERO,
    }
}

/// Sender balances for pool maintenance, read from the parent state.
///
/// The live mid-block balances are not reachable from here — the block builder
/// holds the state for the whole build — so every balance is the parent's. A
/// sender who has spent in this block reads higher than they now are, which is
/// a cost rather than a hazard: the pool admits a transaction that execution
/// then refuses. A sender who has received in this block reads lower, and the
/// pool parks a transaction that would succeed until this block is canonical.
///
/// Measured: of three transfers spending a third of a balance each, the last
/// falls short by the gas the first two burned, and the pool — told the parent
/// balance at every boundary — keeps it pending. The arm executes it, is
/// refused, returns the allowance it reserved, counts
/// `preconf.build.tx_rejected_by_evm_total`, and carries on. It takes a slice
/// boundary between them to happen at all; within one slice the pool iterator
/// tracks the spending itself.
///
/// Both ways to close it cost more than that one wasted execution: reaching
/// the executor's mid-block state means restructuring who holds state for the
/// build, and tallying spending here means a second copy of the EVM's fee
/// rules, which would drift.
struct ProviderBalances<'a, P: ?Sized>(&'a P);

impl<P: reth_storage_api::AccountReader + ?Sized> SenderBalances for ProviderBalances<'_, P> {
    fn balance_of(&self, address: Address) -> Option<U256> {
        self.0.basic_account(&address).ok().flatten().map(|account| account.balance)
    }
}

/// Everything slicing carries from one tick to the next.
///
/// Held for the life of one block: the block-level fields a subscriber needs
/// are established once, and the index and the predecessor's position and
/// content hash are what let a subscriber tell whether a slice extends what it
/// holds.
struct SliceState {
    producer: FlashblocksProducer,
    /// Post-Jovian DA footprint scalar, or `None` before Jovian.
    ///
    /// A per-block constant read once by the build loop, carried here rather
    /// than re-read per slice: it turns the DA bytes the build has accumulated
    /// into the footprint a Jovian header reports.
    da_footprint_gas_scalar: Option<u16>,
    /// When this block's build began, for the first slice's offset.
    opened_at: std::time::Instant,
    /// When the previous slice went out, for the gap to the next.
    last_published: Option<std::time::Instant>,
    /// Established by the first slice of this block, then reused.
    invariants: Option<BlockInvariants>,
    next_index: u64,
    previous: FlashblockId,
    /// Content hash of the slice `previous` names; zero when none.
    previous_hash: B256,
    /// Position and content hash of the last slice that went out.
    last_sent: Option<(FlashblockId, B256)>,
    /// Whether the closing slice went out. Only then does the next block name
    /// this one: without it the sealed block holds transactions no slice
    /// described.
    closing_sent: bool,
}

impl SliceState {
    /// Slices published for this block so far.
    ///
    /// `next_index` is the index the next slice will carry, and it only
    /// advances on a successful publish — so it is also the count of the ones
    /// that went out.
    const fn published_count(&self) -> u64 {
        self.next_index
    }

    fn new(
        producer: &FlashblocksProducer,
        parent_hash: B256,
        da_footprint_gas_scalar: Option<u16>,
    ) -> Self {
        // The first slice names the closing slice of the build that sealed the
        // parent. A parent this node did not seal, or whose closing slice never
        // went out, gets `NO_PREV` and a zero hash.
        let (previous, previous_hash) = producer
            .sealed_links
            .predecessor_of(parent_hash)
            .unwrap_or((FlashblockId::NO_PREV, B256::ZERO));

        Self {
            producer: producer.clone(),
            da_footprint_gas_scalar,
            opened_at: std::time::Instant::now(),
            last_published: None,
            invariants: None,
            next_index: 0,
            previous,
            previous_hash,
            last_sent: None,
            closing_sent: false,
        }
    }

    /// The link the next block names, when this block's closing slice went out.
    fn sealed_link(&self, block_hash: B256) -> Option<SealedSliceLink> {
        let (last_slice, last_slice_hash) = self.last_sent?;
        self.closing_sent.then_some(SealedSliceLink { block_hash, last_slice, last_slice_hash })
    }

    /// Write this slice's transactions to the journal, then publish it.
    ///
    /// Writing first lets a restart replay what subscribers were shown. For an
    /// ordinary transaction that is best-effort recovery, not a promise to land
    /// it: it is written as `ClaimKind::Announced`, and one that cannot be
    /// replayed is dropped and counted in `preconf.tx.announced_dropped_total`,
    /// not reported as a broken commitment.
    ///
    /// The write stays outside the cancel gate because it cannot go inside:
    /// [`JobCancel::unless_abandoned`] takes a synchronous closure. The cost is
    /// that a slice dropped by that guard is already journaled — harmless,
    /// since its transactions belong in this block either way, and a restart
    /// finds them already on chain once it seals.
    ///
    /// A failed write does not stop the slice going out. The journal is a
    /// best-effort recovery substrate, and the alternative — withholding a
    /// slice because a disk write failed — trades a subscriber's whole view of
    /// the block for a durability guarantee it never had (this is `flush`, not
    /// `sync_all`).
    #[allow(clippy::too_many_arguments)]
    async fn journal_and_publish<'a, Evm, B, P>(
        &mut self,
        ctx: &OpPayloadBuilderCtx<Evm>,
        builder: &mut B,
        info: &mut ExecutionInfo<OpTransactionSigned>,
        state_provider: &P,
        cancel: &JobCancel,
        journal: Option<&PreconfJournal>,
    ) where
        Evm: ConfigurePostExecEvm<
                Primitives = OpPrimitives,
                NextBlockEnvCtx = OpNextBlockEnvAttributes,
            >,
        B: OpBlockBuilder<'a>,
        P: reth_storage_api::StateProvider,
    {
        // Before the publish below, always. See this function's docs.
        if let Some(journal) = journal {
            // The pool arm holds each transaction's record as it executes, so
            // what is left here is the disk write, which is allowed to fail and
            // retry. The one part of a slice that touches the disk, and the one
            // that could put a tick over its interval.
            let started = std::time::Instant::now();
            let write = journal.flush().await;
            metrics::histogram!("flashblocks.journal_write_duration_ms")
                .record(started.elapsed().as_secs_f64() * 1000.0);
            if let Err(err) = write {
                warn!(
                    target: "mantle::preconf::flashblocks",
                    %err,
                    index = self.next_index,
                    "slice journal write failed; the records are held for the next write",
                );
            }
        }

        self.publish(ctx, builder, info, state_provider, cancel);
    }

    /// Assemble and publish everything executed since the last slice.
    ///
    /// **Reached through [`Self::journal_and_publish`], and not otherwise.** A
    /// slice's records go to the journal first so that nothing is announced
    /// that has not already been written down; announcing first leaves a window
    /// in which a crash costs subscribers transactions they were shown. Calling
    /// this directly skips that, and nothing in the type system says so — the
    /// order is two statements in one function, and this note is what keeps
    /// them in it.
    ///
    /// Never fails the build. Publishing a slice is a side channel: a state read
    /// that fell over, or an encoding that did not, costs a slice and leaves its
    /// transactions pending for the next one — whereas failing here would cost
    /// the slot its block. A subscriber that ends up short is told by the
    /// predecessor link (`prev_flashblock_id`, `prev_flashblock_hash`) and
    /// fills the gap from the canonical chain.
    fn publish<'a, Evm, B, P>(
        &mut self,
        ctx: &OpPayloadBuilderCtx<Evm>,
        builder: &mut B,
        info: &mut ExecutionInfo<OpTransactionSigned>,
        state_provider: &P,
        cancel: &JobCancel,
    ) where
        Evm: ConfigurePostExecEvm<
                Primitives = OpPrimitives,
                NextBlockEnvCtx = OpNextBlockEnvAttributes,
            >,
        B: OpBlockBuilder<'a>,
        P: reth_storage_api::StateProvider,
    {
        // Assembling means rooting every transaction in the block, which is not
        // cheap, and a block that was thrown away has nothing worth saying
        // about it. A resolved one does: it is being sealed with exactly what
        // this slice describes.
        if cancel.reason() == Some(CancelReason::Abandoned) {
            // Same event as `dropped_after_abandon_total` below, caught one
            // step earlier — counted on the same series so that counter stops
            // under-reporting the thing it is named for.
            metrics::counter!("flashblocks.dropped_after_abandon_total").increment(1);
            debug!(
                target: "mantle::preconf::flashblocks",
                index = self.next_index,
                "build abandoned; skipping the slice",
            );
            return;
        }

        // Timed separately from `flashblocks.publish_interval_ms`, which
        // measures wall-clock between slices and so folds seal, publish and
        // idle waiting into one number. This is the only series that can tell
        // "slices are slow because the chain is busy" apart from "slices are
        // slow because sealing is quadratic" — `seal_block_so_far` copies the
        // whole block twice per slice, so its cost grows with the prefix.
        let seal_started = std::time::Instant::now();
        let sealed = match seal_block_so_far(
            ctx,
            builder,
            info,
            state_provider,
            self.da_footprint_gas_scalar,
        ) {
            Ok(sealed) => sealed,
            Err(err) => {
                // The cursor does not advance here, so the next slice carries
                // these transactions and the index chain stays unbroken: a
                // subscriber sees *fewer* slices, not a gap. A block whose
                // every tick fails therefore publishes nothing and still seals
                // normally; the counter and the WARN are what says so.
                metrics::counter!("flashblocks.slice_assembly_failed_total").increment(1);
                warn!(
                    target: "mantle::preconf::flashblocks",
                    %err,
                    index = self.next_index,
                    "failed to assemble a slice; skipping it",
                );
                return;
            }
        };
        metrics::histogram!("flashblocks.slice_seal_duration_ms")
            .record(seal_started.elapsed().as_secs_f64() * 1000.0);
        let invariants = self.invariants.get_or_insert_with(|| block_invariants(&sealed));
        let payload = build_flashblock(
            invariants,
            slice_header(&sealed),
            info.pending_slice(),
            ctx.payload_id(),
            self.next_index,
            self.previous,
            self.previous_hash,
        );
        let block_number = invariants.base.block_number;

        // Checked again after assembling, and this time inseparably from the
        // send: a payload resolved while this slice was being put together is
        // already being sealed, and a subscriber told about transactions the
        // sealed block will not contain has no way to unsee them. Checking and
        // then sending as two steps would leave a window for the resolve to
        // land in between — which is the very thing being guarded against.
        let sent = cancel.unless_abandoned(|| self.producer.publisher.publish(&payload));

        match sent {
            None => {
                // The build was thrown away while this slice was being put
                // together. Its transactions go back to the pool below, so
                // announcing them would name a block that will never exist.
                metrics::counter!("flashblocks.dropped_after_abandon_total").increment(1);
                debug!(
                    target: "mantle::preconf::flashblocks",
                    index = self.next_index,
                    "build abandoned while the slice was assembled; dropping it",
                );
                return;
            }
            Some(Err(err)) => {
                // Invisible downstream for the same reason as the assembly
                // failure above.
                metrics::counter!("flashblocks.slice_serialize_failed_total").increment(1);
                warn!(
                    target: "mantle::preconf::flashblocks",
                    %err,
                    index = self.next_index,
                    "failed to serialize a slice; skipping it",
                );
                return;
            }
            Some(Ok(_)) => {}
        }

        // How far apart subscribers actually see slices — the tick interval is
        // what was asked for, this is what happened. The first slice of a block
        // has no predecessor to measure against and is reported separately.
        let now = std::time::Instant::now();
        match self.last_published {
            Some(previous) => metrics::histogram!("flashblocks.publish_interval_ms")
                .record(now.duration_since(previous).as_secs_f64() * 1000.0),
            None => metrics::histogram!("flashblocks.first_slice_offset_ms")
                .record(now.duration_since(self.opened_at).as_secs_f64() * 1000.0),
        }
        self.last_published = Some(now);

        // Only now, and only on the path where the slice actually went out.
        // Settling a slice that was dropped would leave its transactions in no
        // slice at all while the index chain still looked unbroken, so a
        // subscriber would have no way to notice the hole.
        info.advance_publish_cursor();

        let hash = payload.diff.block_hash;
        let sent_id = FlashblockId { block_number, index: self.next_index };
        self.last_sent = Some((sent_id, hash));
        self.previous = sent_id;
        self.previous_hash = hash;
        self.next_index += 1;
    }
}

// ─── build_payload (async) ──────────────────────────────────────────────────

// Forked from `reth_optimism_payload_builder::builder::OpBuilder::build`.
// The sync upstream is converted into `async fn` so the preconf-tx
// select! arm can be interleaved without restructuring the signature.
// Generic bounds are copied verbatim from upstream.
impl<Pool, Client, Evm> PreconfPayloadBuilder<Pool, Client, Evm> {
    /// Drive a single payload job to completion. Returns the final
    /// [`OpBuiltPayload`] on success; `cancel` cuts the build short
    /// and seals whatever has been applied so far.
    ///
    /// ## Execution stages
    ///
    /// 1. **Prelude** — upstream [`OpPayloadBuilderCtx`], parent-block state provider fetched twice
    ///    (owned, to keep the async future `Send`).
    /// 2. **Stage 1** — `apply_pre_execution_changes`, then the build lock
    ///    ([`PreconfTxSet::lock_for_build`]). A job abandoned while it waited for the lock returns
    ///    [`AbandonedBeforeStart`] there, having touched nothing shared.
    /// 3. **Stage 2** — `execute_sequencer_transactions_watching_whitelist` (deposits + L1 info +
    ///    system txs, snapshotting any `WhitelistUpdated` delta they emit).
    /// 4. **Stage 3** — unified `select!` loop with four `biased` branches, **in this order**:
    ///    - `cancel.wait()` — exits the loop.
    ///    - `flashblock_ticker.tick()` — publishes the slice, opens the next allowance, brings the
    ///      pool up to date and takes a fresh best-tx iterator. Ahead of the pool arm because that
    ///      arm is always ready: behind it the ticker would never be polled, and a slice would go
    ///      out when gas ran out rather than when its window closed.
    ///    - `fifo_rx.recv()` — preconf-tx dispatch (`admit_and_dispatch` per hash on `Ok`; on
    ///      `Lagged` re-scan the fifo snapshot through the same gate; break on `Closed`).
    ///    - **Level-triggered pool arm** (`ready(()) if AdmissionPacer::has_headroom()`) — each
    ///      fire admits exactly one pool best-tx, then returns to `select!`. Unbounded readiness,
    ///      so it goes last; cancel, the ticker and preconf all get a preempt chance between every
    ///      pool tx via biased priority.
    ///
    ///    Before the loop, in order: a sweep of what the last build announced and the chain has
    ///    not taken (which also puts those senders' pool nonces back where the chain has them);
    ///    the **index 0 slice** (deposits and system txs only); then the **carryover preamble** —
    ///    stale in-flight / journal-restored commitments, commitments a reorg requeued, and the
    ///    unlanded pool transactions the sweep handed to the fifo, all dispatched through
    ///    [`admit_and_dispatch`]. They bypass the broadcast queue and the pool arm, so they land
    ///    ahead of concurrently-queued RPC pushes and fresh pool traffic.
    ///
    ///    On every path, a [`PreconfSource::Replay`] entry runs only while this build's parent is
    ///    on the canonical chain; otherwise the build abandons itself (`ReplayParentCheck`).
    /// 5. **Stage 4** — SDM post-exec refund tx (only when `post_exec_mode` is `Produce`; the mode
    ///    is read once, at Stage 1, and shared with the block-size budget).
    /// 6. **Stage 5** — `builder.finish` → seal + wrap into `OpBuiltPayload`.
    ///
    /// Both preconf-tx and best-tx apply into the same in-flight state,
    /// which is what makes the RPC-returned receipt byte-equal to the sealed
    /// block's receipt.
    ///
    /// `N` and `Attrs` are bound on the method, not the `impl`: this is an
    /// inherent async method rather than a
    /// [`reth_basic_payload_builder::PayloadBuilder`] impl, whose sync
    /// `try_build` cannot host the async select! loop. No struct field depends
    /// on them, so this keeps `PhantomData<(N, Attrs)>` off the struct.
    ///
    /// [`OpPayloadBuilderCtx`]: reth_optimism_payload_builder::builder::OpPayloadBuilderCtx
    #[allow(clippy::unused_async)]
    pub async fn build_payload(
        self,
        args: BuildArguments<OpPayloadBuilderAttributes, OpBuiltPayload>,
        cancel: JobCancel,
    ) -> Result<OpBuiltPayload, PayloadBuilderError>
    where
        Pool: reth_transaction_pool::TransactionPoolExt<
                Transaction: reth_optimism_txpool::OpPooledTx<Consensus = OpTransactionSigned>,
            >,
        Client: reth_storage_api::StateProviderFactory
            + reth_storage_api::BlockHashReader
            + reth_storage_api::BlockNumReader
            + reth_chainspec::ChainSpecProvider<ChainSpec = reth_optimism_chainspec::OpChainSpec>,
        Evm: ConfigurePostExecEvm<
                Primitives = OpPrimitives,
                NextBlockEnvCtx = OpNextBlockEnvAttributes,
            >,
    {
        // ── Destructure upstream BuildArguments ────────────────────────
        //
        // The fork reads the parent state afresh on every call, so
        // upstream's `CachedReads` reuse optimization is not wired here
        // — the field is accepted for signature compatibility with
        // `BuildArguments` and deliberately ignored.
        let BuildArguments { cached_reads: _cached_reads, config, best_payload, .. } = args;

        // ── Construct upstream OpPayloadBuilderCtx ─────────────────────
        let chain_spec = self.client.chain_spec();
        let parent_hash = config.parent_header.hash();
        // `cancel: CancelOnDrop::default()` — a fresh sync flag that is
        // never flipped. Our job-level async cancel (`JobCancel`) drives
        // teardown via the select! loop instead. Consequence: upstream's
        // best-tx scan does not observe job cancellation and runs to
        // completion (bounded by block gas limit) before the loop starts.
        let ctx = OpPayloadBuilderCtx {
            evm_config: self.evm_config.clone(),
            builder_config: self.builder_config.clone(),
            chain_spec,
            config,
            cancel: CancelOnDrop::default(),
            best_payload,
        };

        debug!(
            target: "mantle::preconf::payload_builder",
            id = %ctx.payload_id(),
            parent_header = ?parent_hash,
            parent_number = ctx.parent().number(),
            "building new preconf-aware payload"
        );

        // ── Fetch latest state ─────────────────────────────────────────
        // Double fetch is deliberate: one goes into `StateProviderDatabase`
        // (owned by the block builder), the other passes to
        // `builder.finish(...)` for state-root computation. Owned rather
        // than borrowed because `&Box<dyn StateProvider + Send>` held
        // across async `.await` points would break `Send`.
        let state_provider_for_finish = self.client.state_by_block_hash(parent_hash)?;
        let state_provider_for_db = self.client.state_by_block_hash(parent_hash)?;
        let state_db = StateProviderDatabase::new(state_provider_for_db.into_evm_state_provider());
        // ── Stage 1: pre-execution changes ─────────────────────────────
        // Snapshot the post-exec mode once for the whole build. The operator opt-in behind
        // `sdm_production_enabled` can change at runtime (admin RPC); reading it again for the
        // size budget or for the Stage 4 append could disagree with the mode the EVM was built
        // in, leaving a block whose refunded state has no matching post-exec transaction (or
        // the other way round). `Verify` (a derivation build re-executing the post-exec
        // transaction the attributes carry) and `Disabled` both mean "do not produce".
        let post_exec_mode = ctx.post_exec_mode()?;
        let produce_post_exec = matches!(post_exec_mode, PostExecMode::Produce);
        let mut builder = ctx.block_builder_with_mode(state_db, post_exec_mode)?;
        builder.apply_pre_execution_changes().map_err(|err| {
            warn!(
                target: "mantle::preconf::payload_builder",
                %err,
                "failed to apply pre-execution changes"
            );
            PayloadBuilderError::Internal(err.into())
        })?;

        // Read here rather than with the other per-block constants below,
        // because Stage 2 borrows the builder mutably. One read, one value:
        // `constraints` reuses it.
        let base_fee = builder.evm_env().block_base_fee();

        // ── The queue's one writer, from here to the end of the loop ───
        //
        // Everything below reads and rewrites state shared with the build
        // before it, which may still be running. Derivation builds
        // (`no_tx_pool=true`) take it too: they execute no preconf transaction
        // but still clear the account view and sweep the queue. The seal is
        // deliberately outside — see `PreconfTxSet::lock_for_build`.
        let wait_started = std::time::Instant::now();
        let build_guard = self.fifo.lock_for_build().await;
        metrics::histogram!("preconf.build.lock_wait_ms")
            .record(wait_started.elapsed().as_secs_f64() * 1000.0);

        // A job abandoned while it waited for the queue stops here, before it
        // touches anything the next build relies on. Its parent may be a block a
        // reorg has just taken back: running on, `drop_landed_claims` would drop
        // entries as landed in that block, and the forward sweep would judge
        // nonces against it. Its payload is never asked for.
        if cancel.is_abandoned() {
            drop(build_guard);
            metrics::counter!("preconf.build.abandoned_before_start_total").increment(1);
            return Err(PayloadBuilderError::other(AbandonedBeforeStart));
        }

        // The previous build's account view ends here. Cleared rather than
        // re-seeded: a build that is cancelled or never sealed must not leave
        // a sender pinned at a nonce the chain will never reach, and a sender
        // the view has forgotten simply falls back to chain state.
        //
        // Must precede the block's first transaction, and Stage 2 is that
        // transaction.
        //
        // Unconditional, including derivation builds (`no_tx_pool=true`), for
        // the same reason `sync_fifo_forward_to_head` is: it reads nothing
        // into the block, and those builds execute the batched user
        // transactions the admission path most needs to know about.
        self.fifo.reset_accounts();

        // ── Stage 2: sequencer transactions (deposits + system txs) ────
        //
        // Not `ctx.execute_sequencer_transactions` — see the replicated
        // function for why the per-transaction execution result is needed here.
        let (mut info, whitelist_deltas) = execute_sequencer_transactions_watching_whitelist::<_>(
            &ctx.attributes().transactions,
            &mut builder,
            &self.fifo,
            crate::whitelist::wants_whitelist(&self.cfg),
            BlockSizeBudget::new(
                ctx.chain_spec.is_mantle(),
                ctx.chain_spec.is_osaka_active_at_timestamp(ctx.attributes().timestamp()),
                ctx.parent().number().saturating_add(1),
                produce_post_exec,
            ),
            ctx.attributes().no_tx_pool,
        )?;

        // The allowlist this block is judged against — see `barred_by_allowlist`
        // for why every entry is checked against it. Pinned rather than read
        // live per transaction: `update_whitelist` swaps the shared `Arc`
        // wholesale, so a watcher landing mid-build would otherwise judge two
        // transactions in one block against different policies. The snapshot is
        // a refcount bump.
        //
        // A governance update carried by *this* block is layered on top (the
        // only case that pays for a copy) and deliberately never written back:
        // the watcher reloads from the chain (`whitelist::should_reload`), so a
        // build that is superseded or never sealed must not leave its delta
        // visible to the RPC admission path.
        let mut whitelist = self.classifier.whitelist_snapshot();
        // The shared allowlist may not have caught up with the parent yet: the
        // watcher refreshes it from the same forkchoice update that started this
        // build. `listsHash` at the parent says whether it has; if not, the
        // parent's lists are read here, for this build only. A derivation build
        // executes no preconf entries and skips this.
        if !ctx.attributes().no_tx_pool &&
            let Some(contract) = crate::whitelist::wants_whitelist(&self.cfg)
        {
            whitelist = crate::whitelist::whitelist_for_build(
                &state_provider_for_finish,
                contract,
                whitelist,
                parent_hash,
            );
        }
        if !whitelist_deltas.is_empty() {
            let mut updated = (*whitelist).clone();
            for delta in &whitelist_deltas {
                crate::whitelist::apply_delta(&mut updated, delta);
            }
            whitelist = Arc::new(updated);
        }

        // ── Stage 3: unified select! loop (see method rustdoc) ────────

        // Pool iterator — one-shot snapshot at build start.
        let best_txs_iter_opt = (!ctx.attributes().no_tx_pool).then(|| {
            let attrs = ctx.best_transaction_attributes(builder.evm_env());
            BestPayloadTransactions::new(
                self.pool.best_transactions_with_attributes(attrs).without_updates(),
            )
        });

        // Snapshot per-block limits (constant across the build).
        let mut block_gas_limit = builder.evm_env().block_env().gas_limit.saturating_to();
        if let Some(cfg_limit) = self.builder_config.gas_limit_config.gas_limit() {
            block_gas_limit = cfg_limit.min(block_gas_limit);
        }
        let block_da_limit = self.builder_config.da_config.max_da_block_size();
        let tx_da_limit = self.builder_config.da_config.max_da_tx_size();
        let attrs_timestamp = ctx.attributes().timestamp();
        // Post-Jovian DA footprint scalar is a per-block constant set by
        // the Stage 2 L1 info tx — read once, reuse across all admissions.
        let da_footprint_gas_scalar =
            self.client.chain_spec().is_jovian_active_at_timestamp(attrs_timestamp).then(|| {
                L1BlockInfo::fetch_da_footprint_gas_scalar(|slot| {
                    builder.evm_mut().state_db_mut().get_storage(&L1_BLOCK_CONTRACT, &slot)
                })
                .expect("DA footprint should always be available from the database post jovian")
            });

        // Immutable per-block constraints — snapshotted once, constant across
        // the build. Shared by the preconf admission gate and the pool best-tx
        // arm so both paths enforce one block gas + DA budget.
        let predicted_height = ctx.parent().number() + 1;
        let constraints = BuildConstraints {
            block_gas_limit,
            block_da_limit,
            tx_da_limit,
            da_footprint_gas_scalar,
            base_fee,
            predicted_height,
            timestamp: attrs_timestamp,
            max_uncompressed_block_size: self.builder_config.max_uncompressed_block_size,
        };

        // Pool snapshots route through the lead so a refresh can be held back
        // by whole boundaries. A lead of zero reduces to a single snapshot.
        let mut best_txs = BestTxLead::new(
            self.flashblocks.as_ref().map_or(0, |producer| producer.cfg.best_tx_lead_slices),
            best_txs_iter_opt,
        );
        let mut fifo_rx = self.fifo.subscribe();

        // L1 fee parameters for this block. `try_fetch` is the same call the
        // block executor makes for its own operator-fee charge, so both read
        // the same L1Block contract state.
        let mut l1_ctx = L1FeeCtx {
            chain_spec: ctx.chain_spec.as_ref(),
            l1_block_info: L1BlockInfo::try_fetch(
                |slot| builder.evm_mut().state_db_mut().get_storage(&L1_BLOCK_CONTRACT, &slot),
                U256::from(predicted_height),
                reth_optimism_evm::spec_by_timestamp_after_bedrock(
                    ctx.chain_spec.as_ref(),
                    attrs_timestamp,
                ),
            )
            .map_err(PayloadBuilderError::other)?,
        };

        let mut loop_state = dispatch::LoopState::new(predicted_height);

        let parent_number = ctx.parent().number();
        let canonical_at_parent_height =
            || reth_storage_api::BlockHashReader::block_hash(&self.client, parent_number);
        let replay_parent =
            ReplayParentCheck::new(parent_hash, &canonical_at_parent_height, &cancel);

        // Adaptive-N pool quota schedule — see `derive_pool_quota_schedule`.
        // SystemTime is read only here for the initial offset; the tokio
        // ticker itself is monotonic.
        let slot_deadline =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(attrs_timestamp);
        // With slicing on, the tick is what publishes, so its cadence is the
        // slice interval. With it off the cadence is what preconf always used.
        let flashblock_cfg = self.flashblocks.as_ref().map(|producer| producer.cfg.as_ref());
        let tick_interval =
            crate::flashblocks::tick_interval(flashblock_cfg, self.cfg.sweep_interval);

        // Measured once and handed to both schedules unreduced; each subtracts
        // the leeway it holds back itself. Reducing it here and adding it back
        // for the other caller is a round trip that does not survive saturation.
        let remaining = slot_deadline.duration_since(std::time::SystemTime::now());
        let deadline_already_passed = remaining.is_err();
        let time_to_deadline = remaining.unwrap_or(tick_interval);

        // Divides the block across the slices still expected to fit. Also owns
        // the tick grid when slicing is on: the ticker and the budget have to
        // agree on where the tick boundaries are, and the way to guarantee that
        // is to read both from one schedule.
        let slice_schedule = flashblock_cfg.map(|cfg| {
            derive_slice_schedule(
                time_to_deadline,
                cfg.leeway_time,
                tick_interval,
                self.cfg.slot_duration,
                SliceLimits { block_gas_limit, block_da_limit, da_footprint_gas_scalar },
            )
        });

        if let Some(schedule) = slice_schedule.as_ref() &&
            (deadline_already_passed || schedule.drift.as_millis() == 0)
        {
            // Preserve the fallback schedule, but do not let it conceal an
            // expired deadline. Count once even when leeway also exhausts it.
            metrics::counter!("flashblocks.deadline_already_passed_total").increment(1);
            warn!(
                target: "mantle::preconf::payload_builder",
                deadline_timestamp = attrs_timestamp,
                deadline_already_passed,
                ?time_to_deadline,
                "flashblock build deadline already passed or leeway exhausted; using single-tick budget"
            );
        }

        let schedule = derive_pool_quota_schedule(
            time_to_deadline,
            tick_interval,
            self.cfg.slot_duration,
            block_gas_limit,
        );
        if schedule.build_delay_ms > 100 {
            debug!(
                target: "mantle::preconf::payload_builder",
                build_delay_ms = schedule.build_delay_ms,
                time_drift_ms = schedule.time_drift.as_millis() as u64,
                ticks_remaining = schedule.ticks_remaining,
                gas_per_batch = schedule.gas_per_batch,
                "delayed build start; adapting pool quota to remaining slot"
            );
        }

        let first_offset =
            slice_schedule.map_or(schedule.first_offset, |schedule| schedule.first_offset);
        // The grid every tick is measured against. Kept as one instant so a
        // skipped tick can be told apart from a late one.
        let tick_grid_start = tokio::time::Instant::now() + first_offset;
        let mut flashblock_ticker = tokio::time::interval_at(tick_grid_start, tick_interval);
        // A tick that arrives late has missed the window it was going to
        // publish; firing the backlog immediately afterwards would send a burst
        // of near-empty slices rather than catch anything up. Only with slicing
        // on: with it off the tick only raises a ceiling, nothing is missed by
        // firing late, and the default is what preconf has always run.
        if flashblock_cfg.is_some() {
            flashblock_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        }
        let mut pool_pacer = match slice_schedule {
            Some(schedule) => AdmissionPacer::slicing(&schedule),
            // Starts with a drained quota (0) — the pool arm cannot admit
            // until the first sweep tick raises the ceiling by
            // `gas_per_batch`; its `has_headroom()` guard is a level trigger
            // that self-disables once the current allocation is drained.
            None => AdmissionPacer::sweeping(schedule.gas_per_batch, block_gas_limit),
        };
        // Skipping a tick would otherwise skip the allowance it carried, so the
        // budget is opened by where the clock is rather than by how many ticks
        // were delivered: one allowance per grid point already passed. Slicing
        // only — with it off tokio delivers every missed tick itself, and
        // counting them again here would open the same allowance twice.
        let catch_up_budget = flashblock_cfg.is_some();
        let tick_interval_ms = tick_interval.as_millis().max(1);
        let mut allowances_opened: u128 = 0;

        // `no_tx_pool=true` on the payload attrs signals a
        // **deterministic derivation build**: the block must exactly
        // reproduce what other nodes derive from L1 data (deposits +
        // sequencer-batched txs only). Injecting any preconf tx here —
        // whether a fresh RPC push, a Waiting carryover, or a
        // Replay-sourced journal entry — would diverge the block hash
        // from the network consensus and cause a safe-head fork. Gate
        // the entire preconf pipeline on this flag; fifo entries stay
        // put and get dispatched on the next `no_tx_pool=false` build
        // (they land later, on a best-effort basis, NOT by being forced
        // into the derivation block).
        //
        // A build `replay_ready` turns down takes the same path. Off, the
        // block also skips `note_sealed`, so the next build does not drop as
        // landed the entries this one left alone.
        let parent_is_ours = build_guard.parent_is_ours(parent_hash);
        let allow_preconf = !ctx.attributes().no_tx_pool &&
            replay_ready(
                &self.fifo,
                &self.client,
                parent_hash,
                parent_is_ours,
                CANON_CATCHUP_CAP,
            )
            .await;

        // Every queue change publishes the gauges; this covers a node with nothing queued yet.
        self.fifo.publish_pending_gauge().await;

        // Did the block the last build produced become this one's parent?
        // Yes: everything it executed is on chain — drop those entries in one
        // pass. No: it may be in no block at all — put back the sender nonces
        // the slice boundaries advanced on its behalf.
        if parent_is_ours {
            let released = self.fifo.drop_landed_claims().await;
            if released > 0 {
                debug!(
                    target: "mantle::preconf::payload_builder",
                    released,
                    "the sealed block took everything staged against it",
                );
            }
        } else {
            // Only the pool needs repairing: the entries are in the fifo
            // already, and the sweep below drops the ones the chain took.
            let staged = self.fifo.senders_with_landed_claims().await;
            if !staged.is_empty() {
                metrics::counter!("flashblocks.unlanded_sweep_slow_total").increment(1);
                let balances = ProviderBalances(state_provider_for_finish.as_ref());
                let mut changed: Vec<ChangedAccount> = Vec::with_capacity(staged.len());
                for sender in staged {
                    let nonce = match state_provider_for_finish.account_nonce(&sender) {
                        // An account with no state is a reading, not a failure:
                        // it sits at nonce 0, which is what the pool should be
                        // told.
                        Ok(nonce) => nonce.unwrap_or(0),
                        // A failed read is not a nonce. Telling the pool a
                        // sender at 30 is back at 0 parks everything they hold.
                        // Skipping is free: the sweep below keeps any entry it
                        // got no nonce for, and asks again next build.
                        Err(err) => {
                            metrics::counter!("flashblocks.unlanded_nonce_unreadable_total")
                                .increment(1);
                            warn!(
                                target: "mantle::preconf::flashblocks",
                                %sender, ?err,
                                "chain nonce unreadable; leaving this sender's pool record as it stands",
                            );
                            continue;
                        }
                    };
                    // Back to where the chain has it: the pool discards rather
                    // than parks anything below the nonce it holds.
                    //
                    // Balance is guessed downwards, as pool maintenance guesses
                    // it — zero parks the sender for a block, guessing upwards
                    // would admit an unfunded transaction.
                    changed.push(ChangedAccount {
                        address: sender,
                        nonce,
                        balance: balances.balance_of(sender).unwrap_or(U256::ZERO),
                    });
                }
                self.pool.update_accounts(changed);
            }
        }

        // Drops whatever the chain has moved past — the landed entries in the
        // slow arm above, and any stale `Waiting` entry in either. Runs on
        // derivation builds too: it prunes without applying anything, so it
        // keeps the fifo aligned with chain state either way.
        sync_fifo_forward_to_head(&self.fifo, state_provider_for_finish.as_ref()).await;

        // ── Slice publishing state ────────────────────────────────────
        //
        // Gated on `allow_preconf`: a derivation build has to reproduce what
        // other nodes derive from L1 data, and a subscriber watching a block
        // that is being replayed rather than built has nothing to gain from
        // seeing it in pieces.
        let mut slices = self
            .flashblocks
            .as_ref()
            .filter(|_| allow_preconf)
            .map(|producer| SliceState::new(producer, parent_hash, da_footprint_gas_scalar));

        // The first slice goes out before any preconf or pool transaction has
        // been applied, so it carries exactly the deposits and system
        // transactions that are fixed for this block, plus the block-level
        // fields a subscriber needs to reconstruct a header. Publishing it
        // after the carryover preamble would fold replayed commitments into it
        // and break that guarantee.
        if let Some(state) = slices.as_mut() {
            state
                .journal_and_publish(
                    &ctx,
                    &mut builder,
                    &mut info,
                    &state_provider_for_finish,
                    &cancel,
                    self.journal.as_deref(),
                )
                .await;
        }

        // Whatever earlier builds executed and nobody has written yet goes to
        // the file before this one replays any of it. With slicing on the
        // first slice above has done it already; with slicing off nothing else
        // would until a commitment arrived.
        if let Some(journal) = self.journal.as_deref() &&
            let Err(err) = journal.flush().await
        {
            warn!(
                target: "mantle::preconf::payload_builder",
                %err,
                "journal write before replay failed; the records are held for the next write",
            );
        }

        // Carryover replay preamble — apply stale in-flight / journal-
        // restored entries directly (see `replay_fifo_carryover`), including
        // the unlanded pool transactions the sweep above just handed over. The
        // block scope drops `apply_fn` so its `&mut builder` borrow is released
        // before the select! loop's arms.
        //
        // Skipped entirely when `!allow_preconf` — the fifo entries (including
        // Replay-sourced ones, whose receipts have gone out) remain in the fifo and get
        // dispatched on the next normal-slot build. That is also what keeps a
        // derivation build from replaying anything: it has to execute exactly
        // what its attributes name, or the block it derives will not match the
        // sequencer's.
        //
        // The cancel check is here because this runs before the loop's own
        // arm, and `replay_fifo_carryover` resets every `Success` entry before
        // it returns anything.
        if allow_preconf && !cancel.is_abandoned() {
            // Dispatch every `Waiting` entry through the admission gate before
            // the select! loop's arms, so a queued preconf is not overtaken by
            // the pool arm. `admit_and_dispatch` builds the apply closure
            // (which folds gas/DA into `info`) internally per hash.
            for hash in replay_fifo_carryover(&self.fifo).await {
                if cancel.is_abandoned() {
                    break;
                }
                admit_and_dispatch(
                    &self.fifo,
                    &self.cfg,
                    self.journal.as_deref(),
                    hash,
                    &mut loop_state,
                    &mut builder,
                    &mut info,
                    constraints,
                    &whitelist,
                    &mut l1_ctx,
                    &replay_parent,
                )
                .await?;
            }
        }

        // no_tx_pool builds have no dispatch work: both arms are gated.
        // Skip straight to seal — mirrors upstream `OpBuilder::build`
        // returning right after Stage 2 in this case.
        loop {
            if !allow_preconf {
                break;
            }
            tokio::select! {
                biased;
                () = cancel.wait() => break,
                // Publishes what has been executed since the last tick, then
                // opens the next slice's budget and refreshes the pool's view
                // of the block. The order matters: publishing first is what
                // makes a slice the delta since the previous one.
                _ = flashblock_ticker.tick() => {
                    if let Some(state) = slices.as_mut() {
                        // The loop polls neither the preconf queue nor
                        // cancellation until this arm returns.
                        let boundary_started = std::time::Instant::now();
                        state.journal_and_publish(
                            &ctx,
                            &mut builder,
                            &mut info,
                            &state_provider_for_finish,
                            &cancel,
                            self.journal.as_deref(),
                        ).await;

                        // Tell the pool what ran, then take a fresh iterator.
                        // Both have to happen here and in this order: the
                        // correction only survives until the next arrival
                        // overwrites it, so anything between it and the new
                        // iterator is wasted.
                        maintain_pool_at_slice_boundary(
                            &self.pool,
                            &ProviderBalances(state_provider_for_finish.as_ref()),
                            &mut info,
                        );
                        let refresh_started = std::time::Instant::now();
                        let attrs = ctx.best_transaction_attributes(builder.evm_env());
                        best_txs.refresh(BestPayloadTransactions::new(
                            self.pool.best_transactions_with_attributes(attrs).without_updates(),
                        ));
                        metrics::histogram!("flashblocks.best_txs_refresh_duration_ms")
                            .record(refresh_started.elapsed().as_secs_f64() * 1000.0);
                        metrics::histogram!("flashblocks.slice_boundary_duration_ms")
                            .record(boundary_started.elapsed().as_secs_f64() * 1000.0);
                    }

                    if catch_up_budget {
                        let elapsed = tokio::time::Instant::now()
                            .saturating_duration_since(tick_grid_start);
                        let due = allowances_due(elapsed, tick_interval_ms);
                        for _ in allowances_opened..due {
                            pool_pacer.tick();
                        }
                        allowances_opened = due;
                    } else {
                        pool_pacer.tick();
                    }
                }
                recv = fifo_rx.recv() => {
                    match recv {
                        Ok(hash) => {
                            admit_and_dispatch(
                                &self.fifo, &self.cfg, self.journal.as_deref(), hash,
                                &mut loop_state,
                                &mut builder, &mut info, constraints,
                                &whitelist,
                                &mut l1_ctx,
                                &replay_parent,
                            )
                            .await?;
                        }
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            // Broadcast overflow — re-scan the fifo snapshot and
                            // run every hash through the admission gate. Dedup
                            // (loop_state) inside `apply_one_preconf` skips any
                            // already settled or committed in this build.
                            warn!(
                                target: "mantle::preconf::dispatch",
                                skipped = n,
                                "fifo broadcast lagged; reconciling via snapshot"
                            );
                            for hash in self.fifo.snapshot().await {
                                // Same reason as the carryover loop: the check
                                // below can abandon the build mid-scan.
                                if cancel.is_abandoned() {
                                    break;
                                }
                                admit_and_dispatch(
                                    &self.fifo, &self.cfg, self.journal.as_deref(), hash,
                                &mut loop_state,
                                    &mut builder, &mut info, constraints,
                                    &whitelist,
                                    &mut l1_ctx,
                                    &replay_parent,
                                )
                                .await?;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            debug!(
                                target: "mantle::preconf::payload_builder",
                                "fifo broadcast closed; exiting preconf select!"
                            );
                            break;
                        }
                    }
                }
                // Admits ONE pool tx per fire, then returns to select! so
                // biased cancel / preconf can preempt between every tx.
                _ = std::future::ready(()), if best_txs.is_serving()
                    && pool_pacer.has_headroom() =>
                {
                    let iter = best_txs.active_mut().expect("guard verified Some");
                    match apply_one_best_tx::<_>(
                        iter,
                        &mut builder,
                        &mut info,
                        &self.fifo,
                        self.journal.as_deref(),
                        &constraints,
                        &mut pool_pacer,
                    )
                    .await?
                    {
                        // The iterator has advanced either way; the next
                        // select! iteration re-fires this arm.
                        BestTxStep::Continue => {}
                        BestTxStep::Done => best_txs.drain_active(),
                    }
                }
            }
        }

        if let Some(state) = slices.as_ref() {
            // What the budget divided the block into is `tick_count`; this is
            // what the block actually produced. They part company when a build
            // starts early or late, which the budget allows for by design — a
            // distribution that stops matching the configured interval is the
            // signal, not any single block.
            metrics::histogram!("flashblocks.slices_per_block").record(state.next_index as f64);
        }

        // No hand-back stage here, deliberately. How a build ended is not
        // evidence about where its transactions went: `Resolved` only says the
        // consensus layer took the payload, not that it used it. What the index
        // records is settled at the start of the next build, against the one
        // thing that can answer — the chain.

        // ── Done executing: hand the queue on ─────────────────────────
        //
        // Explicit, because everything below is this build's own arithmetic
        // and the next one should not wait on it. Dropping also clears the
        // sealed-block hash, which the seal below re-establishes — see
        // `BuildGuard`. The generation is what lets that seal be refused if
        // a later build has sealed in the meantime.
        let build_generation = build_guard.generation();
        drop(build_guard);

        // ── Stage 4: SDM post-exec refund tx ───────────────────────────
        // `take_post_exec_entries` collects entries from ALL prior applies
        // uniformly (sequencer / pool / preconf) — preconf-tx contributions
        // are automatically included, no special handling needed.
        if produce_post_exec {
            let block_number = builder.evm_env().block_env().number.saturating_to();
            let entries = builder.executor_mut().take_post_exec_entries();
            try_include_post_exec_tx::<OpTransactionSigned, _>(block_number, entries, |tx| {
                let recorded = tx.clone();
                // Taken before `execute_transaction` consumes the transaction.
                let tx_rlp_length = tx.length();
                builder.execute_transaction(tx).map(|gas| {
                    let tx_gas_used = gas.tx_gas_used();
                    // Both counters, for the same reason as every other arm —
                    // though for this transaction the executor reports zero on
                    // both: its post-exec branch returns `canonical_gas_used: 0`
                    // and `evm_gas_used: 0` without ever reaching the EVM. The
                    // add is kept so the shape matches the arms where it counts,
                    // not because it moves the totals.
                    //
                    // `cumulative_uncompressed_bytes` is deliberately left alone:
                    // nothing is admitted after this stage, so no running total
                    // is read again. For the same reason the RLP budget below is
                    // recorded for shape-consistency with the other arms rather
                    // than for any later check to consume — the sealed block's
                    // real length is validated directly at finalize.
                    info.accumulate_gas(tx_gas_used, tx_gas_used);
                    // Swaps the virtual per-transaction reserve for the real
                    // item. The post-exec transaction is never itself refundable.
                    info.block_size.record_post_exec(tx_rlp_length);
                    // The closing slice is published after this stage, so leaving
                    // the transaction out would make the published slices stop
                    // one short of the sealed block.
                    record_executed(&mut info, &self.fifo, recorded);
                    tx_gas_used
                })
            })?;
        }

        // ── Stage 4b: the closing slice ───────────────────────────────
        // The loop has no end of its own — it runs until `getPayload` cancels
        // it — so whatever executed since the last tick, the SDM refund among
        // it, is in the block and in no slice. A block whose transactions
        // arrive late is otherwise one a subscriber sees nothing of until it
        // seals.
        //
        // The reference implementation needs no such slice: its loop stops on
        // its own once the budgeted count is reached, so it has published
        // everything by the time it finalizes. A difference in shape, not in
        // policy.
        //
        // Nothing may execute between this slice and `finish`: the next block
        // names this slice as the sealed block's content.
        if let Some(state) = slices.as_mut() &&
            cancel.reason() == Some(CancelReason::Resolved)
        {
            let before = state.published_count();
            state
                .journal_and_publish(
                    &ctx,
                    &mut builder,
                    &mut info,
                    &state_provider_for_finish,
                    &cancel,
                    self.journal.as_deref(),
                )
                .await;
            state.closing_sent = state.published_count() > before;
        }

        // ── Stage 5: finalize ─────────────────────────────────────────
        let BlockBuilderOutcome {
            execution_result,
            execution_state,
            hashed_state,
            trie_updates,
            block,
            // EIP-7928 block access list; the preconf builder does not produce one.
            block_access_list: _,
        } = builder.finish(state_provider_for_finish, None).inspect_err(|_| {
            count_slices_outliving_their_block(slices.as_ref());
        })?;

        // Slices for this block are already out — every one of them, not just
        // the closing one: a slice is published as it is assembled, and the
        // block does not exist until the line above. A failure here therefore
        // leaves subscribers holding an overlay for a block that never sealed.
        //
        // Not fixed by moving the closing slice after `finish`: that would
        // cover the last slice of N and nothing else, and it would mean
        // rebuilding it from `BlockBuilderOutcome.block` because `finish`
        // consumes the builder `seal_block_so_far` needs. Counted instead,
        // because the consumer already recovers on its own — the rebuild
        // arrives from index 0 with a `base`, which it reads as
        // `RebuiltBlock` and uses to replace the overlay.
        info.block_size
            .validate_final_rlp_length(block.rlp_length())
            .inspect_err(|_| count_slices_outliving_their_block(slices.as_ref()))
            .map_err(PayloadBuilderError::other)?;

        let sealed_block = Arc::new(block.sealed_block().clone());
        // The hash the next build compares its parent against. If it matches,
        // everything this build announced is on chain and the whole group goes
        // without a single state read — which is the healthy path, and the
        // reason the sweep costs nothing on a chain that is working.
        // Not gated on the journal any more: the registry exists either way.
        //
        // Gated on `allow_preconf`, because the claim is "this block carries
        // what the queue staged" and a derivation build never staged any of
        // it — it executes exactly what its attributes name. Claiming it
        // anyway would let the next build's fast path drop entries this block
        // never carried, and nothing brings those back: the pool's copy went
        // at the slice boundary, and a block that never sealed leaves the
        // reorg path nothing to re-inject from. Leaving the hash unset costs
        // the next build one slow scan, which reads the chain and is the
        // safe direction by construction.
        if allow_preconf {
            self.fifo.claims().note_sealed(sealed_block.hash(), build_generation);
            if let Some(state) = slices.as_ref() &&
                let Some(link) = state.sealed_link(sealed_block.hash())
            {
                state.producer.sealed_links.record(link);
            }
        }
        debug!(
            target: "mantle::preconf::payload_builder",
            id = %ctx.attributes().payload_id(),
            sealed_block_header = ?sealed_block.header(),
            "sealed preconf-aware built block"
        );

        let execution_outcome =
            BlockExecutionOutput { state: execution_state, result: execution_result };

        let executed: BuiltPayloadExecutedBlock<OpPrimitives> = BuiltPayloadExecutedBlock {
            recovered_block: Arc::new(block),
            execution_output: Arc::new(execution_outcome),
            hashed_state: Arc::new(hashed_state),
            trie_updates: Arc::new(trie_updates),
        };

        Ok(OpBuiltPayload::new(ctx.payload_id(), sealed_block, info.total_fees, Some(executed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PreconfSource, PreconfStatus};
    use alloy_consensus::{Signed, TxLegacy};
    use alloy_primitives::{B256, Signature};

    #[derive(Clone, Debug)]
    struct DummyPool;
    #[derive(Clone, Debug)]
    struct DummyClient;
    #[derive(Clone, Debug)]
    struct DummyEvm;

    #[test]
    fn constructor_threads_shared_handles() {
        let cfg = Arc::new(PreconfConfig::default());
        let classifier = Arc::new(PreconfClassifier::from_config(&cfg));
        let fifo = Arc::new(PreconfTxSet::new(8));
        let builder_config = OpBuilderConfig::default();
        let builder = PreconfPayloadBuilder::new(
            DummyPool,
            DummyClient,
            DummyEvm,
            builder_config,
            cfg.clone(),
            classifier.clone(),
            fifo.clone(),
        );
        assert!(Arc::ptr_eq(builder.cfg(), &cfg));
        assert!(Arc::ptr_eq(builder.classifier(), &classifier));
        assert!(Arc::ptr_eq(builder.fifo(), &fifo));
        // Arc counts: outer + inside builder = 2 each.
        assert_eq!(Arc::strong_count(&cfg), 2);
        assert_eq!(Arc::strong_count(&fifo), 2);
        // Smoke: PreconfStatus is reachable from this module via crate root
        // re-exports, no need to also test accessor traversals here.
        let _ = PreconfStatus::Waiting;
    }

    /// An empty Mantle block shell: an empty transaction list, empty ommers
    /// and empty withdrawals, with no header accounted for. This is what a
    /// *disabled* budget estimates, so it is also what the whole build path
    /// would be measuring against if the budget ever went back to
    /// `ExecutionInfo::default()`.
    const EMPTY_BLOCK_SHELL_RLP_LENGTH: usize = 4;

    /// `ExecutionInfo::default()` leaves the budget disabled, which would make
    /// every size check on this builder a no-op while still compiling and
    /// passing. The replica must take a constructed budget instead.
    ///
    /// An enabled budget seeds `header_rlp_length` with a maximal header; a
    /// disabled one seeds zero. Before any transaction is recorded that header
    /// is the only input that differs between them — and an empty shell is
    /// still a few bytes, so a `> 0` assertion would hold for a disabled
    /// budget too and prove nothing.
    #[test]
    fn an_enabled_budget_accounts_for_the_header() {
        let enabled = BlockSizeBudget::new(true, true, 42, false);
        let disabled = BlockSizeBudget::new(false, true, 42, false);

        let block_length_difference = enabled
            .estimated_block_rlp_length()
            .saturating_sub(disabled.estimated_block_rlp_length());

        // 762 bytes of block-length difference today, of which 760 is the
        // header itself; the other 2 are the outer block list's prefix
        // widening as its payload crosses 55 bytes. The floor leaves room for
        // a field being added or dropped upstream without pinning the exact
        // encoding here.
        assert!(
            block_length_difference >= 512,
            "a maximal header is several hundred bytes; got {block_length_difference}"
        );
    }

    /// The other side of the same pin: a disabled budget accounts for no
    /// header at all. Were `BlockSizeBudget::new` to start returning an
    /// enabled budget off a non-Mantle chain, this is what would catch it.
    #[test]
    fn a_disabled_budget_accounts_for_no_header() {
        let disabled = BlockSizeBudget::new(false, true, 42, false);

        assert_eq!(disabled.estimated_block_rlp_length(), EMPTY_BLOCK_SHELL_RLP_LENGTH);
    }

    fn tx(byte: u8, nonce: u64) -> Arc<TxEnvelope> {
        let inner = TxLegacy { nonce, gas_limit: 21_000, ..Default::default() };
        let sig = Signature::test_signature();
        let hash = B256::from([byte; 32]);
        Arc::new(TxEnvelope::Legacy(Signed::new_unchecked(inner, sig, hash)))
    }

    #[test]
    fn admission_is_needed_only_for_a_waiting_uncommitted_entry() {
        let hash = B256::from([1u8; 32]);
        let mut state = dispatch::LoopState::new(1);

        assert!(needs_admission(&state, &hash, PreconfStatus::Waiting));
        assert!(
            !needs_admission(&state, &hash, PreconfStatus::Success),
            "an applied entry is settled",
        );

        state.record_committed(hash);
        assert!(!needs_admission(&state, &hash, PreconfStatus::Waiting));
    }

    /// `replay_fifo_carryover` returns `Waiting` + `Success` hashes (each a
    /// carryover source), executed entries first. `Success` entries are promoted
    /// back to `Waiting` with source `Replay`; `Waiting` entries are left
    /// untouched. Dispatch (admission + apply) is done by the caller.
    #[tokio::test]
    async fn replay_fifo_carryover_plans_waiting_and_success_only() {
        let fifo = PreconfTxSet::new(16);
        let t_wait = tx(0xa1, 0);
        let t_succ = tx(0xa2, 0);
        fifo.push_if_absent(t_wait.clone(), Address::from([1; 20]), PreconfSource::Rpc).await;
        fifo.push_if_absent(t_succ.clone(), Address::from([2; 20]), PreconfSource::Rpc).await;
        fifo.mark_succeeded(t_succ.tx_hash()).await.unwrap();

        let planned = replay_fifo_carryover(&fifo).await;

        // Both; the executed one first.
        assert_eq!(planned, vec![*t_succ.tx_hash(), *t_wait.tx_hash()]);
        // Waiting entry untouched.
        assert_eq!(
            fifo.find_by_hash(t_wait.tx_hash()).await.unwrap().status,
            PreconfStatus::Waiting,
        );
        // Success entry promoted to Waiting + Replay.
        let succ = fifo.find_by_hash(t_succ.tx_hash()).await.unwrap();
        assert_eq!(succ.status, PreconfStatus::Waiting);
        assert_eq!(succ.source, PreconfSource::Replay);
    }

    /// Waiting entries keep their original `source` — the helper only
    /// upgrades source on the `Success → Waiting` reset path, not on entries
    /// that were already `Waiting`. Intentional: Rpc-sourced Waiting entries
    /// must still respect the deadline gate downstream.
    #[tokio::test]
    async fn replay_fifo_carryover_preserves_waiting_source() {
        let fifo = PreconfTxSet::new(16);
        let t_rpc = tx(0xb0, 0);
        let t_journal = tx(0xb1, 0);
        fifo.push_if_absent(t_rpc.clone(), Address::from([1; 20]), PreconfSource::Rpc).await;
        fifo.push_if_absent(t_journal.clone(), Address::from([2; 20]), PreconfSource::Replay).await;

        let planned = replay_fifo_carryover(&fifo).await;

        assert_eq!(planned, vec![*t_journal.tx_hash(), *t_rpc.tx_hash()]);
        assert_eq!(fifo.find_by_hash(t_rpc.tx_hash()).await.unwrap().source, PreconfSource::Rpc,);
        assert_eq!(
            fifo.find_by_hash(t_journal.tx_hash()).await.unwrap().source,
            PreconfSource::Replay,
        );
    }

    /// Executed entries replay in the order they executed: another sender's
    /// transaction between two of one sender's stays between them. Gathering
    /// each sender's entries by nonce would put `S1 n1` ahead of the transfer
    /// that funds it.
    #[tokio::test]
    async fn carryover_keeps_executed_entries_in_execution_order() {
        let fifo = PreconfTxSet::new(16);
        let s1 = Address::from([1; 20]);
        let s2 = Address::from([2; 20]);
        let s1_n0 = tx(0xd0, 0);
        let funds_s1 = tx(0xd1, 0);
        let s1_n1 = tx(0xd2, 1);
        fifo.push_if_absent(s1_n0.clone(), s1, PreconfSource::Replay).await;
        fifo.push_if_absent(funds_s1.clone(), s2, PreconfSource::Replay).await;
        fifo.push_if_absent(s1_n1.clone(), s1, PreconfSource::Replay).await;

        let carryover = replay_fifo_carryover(&fifo).await;

        assert_eq!(
            carryover,
            vec![*s1_n0.tx_hash(), *funds_s1.tx_hash(), *s1_n1.tx_hash()],
            "the transfer S1's nonce 1 relies on must still run before it",
        );
    }

    /// `Rpc` entries still waiting go after every executed entry, whatever their
    /// place in the queue, and keep their own order among themselves.
    ///
    /// A reorg puts the same sender's lower nonce back as `Replay`; dispatched
    /// behind the higher one, the higher one fails.
    #[tokio::test]
    async fn carryover_puts_entries_that_never_ran_after_those_that_did() {
        let fifo = PreconfTxSet::new(16);
        let x = Address::from([1; 20]);
        let y = Address::from([2; 20]);
        let x_n6 = tx(0xe0, 6);
        let y_n0 = tx(0xe1, 0);
        let x_n5 = tx(0xe2, 5);
        let staged = tx(0xe3, 0);
        fifo.push_if_absent(x_n6.clone(), x, PreconfSource::Rpc).await;
        fifo.push_if_absent(y_n0.clone(), y, PreconfSource::Rpc).await;
        fifo.push_if_absent(x_n5.clone(), x, PreconfSource::Replay).await;
        // Executed in the build that was dropped, as an `Rpc` entry: what
        // counts is that it ran, not where it came from.
        fifo.push_if_absent(staged.clone(), Address::from([3; 20]), PreconfSource::Rpc).await;
        fifo.mark_succeeded(staged.tx_hash()).await.unwrap();

        let carryover = replay_fifo_carryover(&fifo).await;

        assert_eq!(
            carryover,
            vec![*x_n5.tx_hash(), *staged.tx_hash(), *x_n6.tx_hash(), *y_n0.tx_hash()],
        );
    }

    /// Carryover returns executed entries in the order they executed.
    #[tokio::test]
    async fn replay_fifo_carryover_preserves_execution_order() {
        let fifo = PreconfTxSet::new(16);
        let mut expected = Vec::new();
        for i in 0..3u8 {
            let t = tx(0xc0 + i, 0);
            expected.push(*t.tx_hash());
            fifo.push_if_absent(t, Address::from([i + 1; 20]), PreconfSource::Rpc).await;
            fifo.mark_succeeded(&expected[i as usize]).await.unwrap();
        }

        let planned = replay_fifo_carryover(&fifo).await;
        assert_eq!(planned, expected, "carryover must respect execution order");
    }

    /// Stale `Success` entries are promoted to `Waiting` + `Replay` so the
    /// downstream dispatch bypasses the RPC-only deadline / gas gates and the
    /// previously-returned receipt is honored where it can be.
    #[tokio::test]
    async fn replay_fifo_carryover_promotes_success_to_replay() {
        let fifo = PreconfTxSet::new(16);
        let t = tx(0xd0, 0);
        let hash = *t.tx_hash();
        fifo.push_if_absent(t, Address::from([1; 20]), PreconfSource::Rpc).await;
        fifo.mark_succeeded(&hash).await.unwrap();

        let planned = replay_fifo_carryover(&fifo).await;

        assert_eq!(planned, vec![hash]);
        let entry = fifo.find_by_hash(&hash).await.unwrap();
        assert_eq!(entry.status, PreconfStatus::Waiting);
        assert_eq!(entry.source, PreconfSource::Replay);
    }

    fn chain_with_head(head: B256) -> reth_provider::test_utils::MockEthProvider {
        let provider = reth_provider::test_utils::MockEthProvider::default();
        provider.add_header(
            B256::repeat_byte(0xa0),
            alloy_consensus::Header { number: 4, ..Default::default() },
        );
        provider.add_header(head, alloy_consensus::Header { number: 5, ..Default::default() });
        provider
    }

    const LONG: std::time::Duration = std::time::Duration::from_secs(10);
    const SHORT: std::time::Duration = std::time::Duration::from_millis(20);

    /// A build on an ancestor of the head replays nothing, and does not wait
    /// to find that out.
    #[tokio::test]
    async fn a_build_below_the_head_replays_nothing() {
        let head = B256::repeat_byte(5);
        let fifo = PreconfTxSet::new(8);
        fifo.note_canon_processed(head);
        let started = std::time::Instant::now();

        let ready =
            replay_ready(&fifo, &chain_with_head(head), B256::repeat_byte(0xa0), false, LONG).await;

        assert!(!ready);
        assert!(started.elapsed() < LONG / 2, "turned down without waiting");
    }

    /// The healthy path: on the block this node just sealed, nothing to wait for.
    #[tokio::test]
    async fn a_build_on_our_own_head_replays_without_waiting() {
        let head = B256::repeat_byte(5);
        // Unseeded: a wait here would run out the cap and say no.
        let fifo = PreconfTxSet::new(8);

        assert!(replay_ready(&fifo, &chain_with_head(head), head, true, SHORT).await);
    }

    /// A head someone else put there replays once the canon handler has
    /// finished with it, and not before.
    #[tokio::test]
    async fn a_build_on_a_head_it_did_not_seal_waits_for_the_canon_handler() {
        let head = B256::repeat_byte(5);
        let chain = chain_with_head(head);
        let fifo = PreconfTxSet::new(8);
        fifo.note_canon_processed(B256::repeat_byte(0xa0));

        assert!(!replay_ready(&fifo, &chain, head, false, SHORT).await, "handler behind");

        fifo.note_canon_processed(head);
        assert!(replay_ready(&fifo, &chain, head, false, SHORT).await, "handler caught up");
    }

    /// Not knowing where the head is, the build replays nothing.
    #[tokio::test]
    async fn an_unreadable_head_replays_nothing() {
        let fifo = PreconfTxSet::new(8);
        let empty = reth_provider::test_utils::MockEthProvider::default();

        assert!(!replay_ready(&fifo, &empty, B256::repeat_byte(5), true, SHORT).await);
    }

    /// Empty fifo — helper returns an empty list, no error.
    #[tokio::test]
    async fn replay_fifo_carryover_on_empty_fifo_is_noop() {
        let fifo = PreconfTxSet::new(16);
        assert!(replay_fifo_carryover(&fifo).await.is_empty());
    }

    /// A parent below the head passes this check; `replay_ready` is what keeps
    /// a build on it from replaying.
    #[test]
    fn a_replay_runs_while_the_parent_is_on_the_canonical_chain() {
        let parent = B256::repeat_byte(1);
        let cancel = JobCancel::new();
        let canonical = || Ok(Some(parent));

        let allowed =
            ReplayParentCheck::new(parent, &canonical, &cancel).allows_replay(&B256::ZERO);

        assert!(allowed);
        assert_eq!(cancel.reason(), None, "and the build carries on");
    }

    /// A parent a reorg replaced, or one above a chain that got shorter, will
    /// not be adopted: the build stops, and the entry is left for a build on
    /// the new chain.
    #[test]
    fn a_parent_off_the_canonical_chain_abandons_the_build_instead_of_replaying() {
        for canonical_at_height in [Some(B256::repeat_byte(2)), None] {
            let cancel = JobCancel::new();
            let canonical = || Ok(canonical_at_height);

            let allowed = ReplayParentCheck::new(B256::repeat_byte(1), &canonical, &cancel)
                .allows_replay(&B256::ZERO);

            assert!(!allowed, "{canonical_at_height:?}");
            assert!(cancel.is_abandoned(), "{canonical_at_height:?}");
        }
    }

    /// Not knowing the chain is not evidence the build is stale: the entry is
    /// held back, the build goes on.
    #[test]
    fn an_unreadable_chain_holds_the_replay_back_without_abandoning() {
        let cancel = JobCancel::new();
        let canonical =
            || Err(reth_storage_api::errors::provider::ProviderError::BestBlockNotFound);

        let allowed = ReplayParentCheck::new(B256::repeat_byte(1), &canonical, &cancel)
            .allows_replay(&B256::ZERO);

        assert!(!allowed);
        assert_eq!(cancel.reason(), None);
    }

    /// A sender whose nonce cannot be read is left out of the forward sweep,
    /// instead of being swept as if its nonce were 0; a missing account is
    /// still nonce 0.
    #[test]
    fn an_unreadable_nonce_leaves_its_sender_out_of_the_sweep() {
        let readable = Address::from([1; 20]);
        let missing = Address::from([2; 20]);
        let unreadable = Address::from([3; 20]);

        let heads = readable_nonces([readable, missing, unreadable], |sender| {
            if *sender == readable {
                Ok(Some(7))
            } else if *sender == missing {
                Ok(None)
            } else {
                Err(reth_storage_api::errors::provider::ProviderError::BestBlockNotFound)
            }
        });

        assert_eq!(heads.get(&readable), Some(&7));
        assert_eq!(heads.get(&missing), Some(&0));
        assert!(!heads.contains_key(&unreadable), "no reading, so no nonce: {heads:?}");
    }

    // ============ try_include_post_exec_tx ============
    //
    // Tests exercise the helper's three branches via a fake `Tx` /
    // `execute` closure, without spinning up a real BlockBuilder — the
    // helper is upstream-shaped and doesn't depend on EVM state.

    /// A minimal `Tx` stand-in that satisfies `From<Sealed<TxPostExec>>`
    /// so `try_include_post_exec_tx` can construct it. The body is
    /// irrelevant — the `execute` closure treats it as an opaque token.
    struct FakePostExecTx;
    impl From<alloy_primitives::Sealed<op_alloy_consensus::TxPostExec>> for FakePostExecTx {
        fn from(_: alloy_primitives::Sealed<op_alloy_consensus::TxPostExec>) -> Self {
            Self
        }
    }

    /// Empty `entries` short-circuits to `Ok(false)` and the `execute`
    /// closure is never invoked. Locks the "no-op signal" contract.
    #[test]
    fn try_include_post_exec_tx_empty_entries_returns_ok_false_without_invoking_execute() {
        use std::cell::Cell;
        let invoked = Cell::new(false);
        let result =
            try_include_post_exec_tx::<FakePostExecTx, std::io::Error>(42, Vec::new(), |_| {
                invoked.set(true);
                Ok(0)
            });
        assert!(matches!(result, Ok(false)));
        assert!(!invoked.get(), "execute closure must not be called on empty entries");
    }

    /// Non-empty entries + `execute` returns Ok: helper returns
    /// `Ok(true)` and invokes `execute` exactly once with a
    /// `Recovered<Tx>` synthesised from the built post-exec tx.
    #[test]
    fn try_include_post_exec_tx_non_empty_ok_path_invokes_execute_once() {
        use std::cell::Cell;
        let call_count = Cell::new(0u32);
        let entries = vec![SDMGasEntry::default()];
        let result =
            try_include_post_exec_tx::<FakePostExecTx, std::io::Error>(42, entries, |_recovered| {
                call_count.set(call_count.get() + 1);
                Ok(21_000)
            });
        assert!(matches!(result, Ok(true)));
        assert_eq!(call_count.get(), 1, "execute must be invoked exactly once");
    }

    /// `execute` Err path: helper wraps the closure error in
    /// `PayloadBuilderError::evm(..)` (fatal for the payload build).
    #[test]
    fn try_include_post_exec_tx_execute_err_wraps_into_payload_builder_error() {
        let entries = vec![SDMGasEntry::default()];
        let err = try_include_post_exec_tx::<FakePostExecTx, std::io::Error>(42, entries, |_| {
            Err(std::io::Error::other("synthetic execute failure"))
        })
        .expect_err("execute Err must surface as PayloadBuilderError");
        // Only sanity-check that the error chain reaches down to our
        // synthetic message — the wrapping variant `evm(..)` is an
        // internal detail of `PayloadBuilderError`.
        let chain = format!("{err:#}");
        assert!(chain.contains("synthetic execute failure"), "unexpected error chain: {chain}");
    }

    // ============ preconf_admission (block-capacity gate) ============
    //
    // Pure-function tests for the pre-dispatch admission gate. Classifies a tx as
    // Admit / Defer / Reject via the "fits an empty block?" rule. This is the
    // single DA + block-gas gate — the former `preconf_da_check` was a dead
    // subset of it (see `apply_preconf_with_da`), so its DA bounds are exercised
    // here too.

    const BLOCK_GAS: u64 = 30_000_000;

    fn da_limits(block: Option<u64>, per_tx: Option<u64>, scalar: Option<u16>) -> BuildConstraints {
        BuildConstraints {
            block_gas_limit: BLOCK_GAS,
            block_da_limit: block,
            tx_da_limit: per_tx,
            da_footprint_gas_scalar: scalar,
            predicted_height: 1,
            base_fee: 0,
            timestamp: 0,
            // These tests exercise the DA limits, not the block-size cap.
            max_uncompressed_block_size: None,
        }
    }

    /// A tx well within all DA + gas headroom → `Admit`, both sources.
    #[test]
    fn preconf_admission_within_headroom_admits() {
        let limits = da_limits(Some(10_000), Some(1_000), None);
        for src in [PreconfSource::Replay, PreconfSource::Rpc] {
            assert!(
                matches!(preconf_admission(100, 21_000, 0, 0, limits, src), Admission::Admit),
                "src={src:?}"
            );
        }
    }

    /// Per-tx DA over-limit is permanent (empty block can't hold it) →
    /// `Reject` for both sources, never `Defer`.
    #[test]
    fn preconf_admission_per_tx_da_over_is_permanent_reject() {
        let limits = da_limits(Some(10_000), Some(1_000), None);
        for src in [PreconfSource::Replay, PreconfSource::Rpc] {
            match preconf_admission(1_001, 21_000, 0, 0, limits, src) {
                Admission::Reject(PreconfError::DaLimitExceeded { limit, .. }) => {
                    assert_eq!(limit, 1_000);
                }
                other => panic!("src={src:?}: expected Reject(DaLimitExceeded), got {other:?}"),
            }
        }
    }

    /// tx gas limit above the real block gas limit is permanent → `Reject`
    /// for both sources.
    #[test]
    fn preconf_admission_gas_over_block_limit_is_permanent_reject() {
        let limits = da_limits(None, None, None); // BLOCK_GAS = 30_000_000
        for src in [PreconfSource::Replay, PreconfSource::Rpc] {
            match preconf_admission(100, BLOCK_GAS + 1, 0, 0, limits, src) {
                Admission::Reject(PreconfError::BuilderRejected(_)) => {}
                other => panic!("src={src:?}: expected Reject(BuilderRejected), got {other:?}"),
            }
        }
    }

    /// Transient DA (tx fits an empty block, but cumulative overflows the
    /// per-block limit): `Replay` → `Defer`, `Rpc` → `Reject`.
    #[test]
    fn preconf_admission_transient_da_defers_replay_rejects_rpc() {
        let limits = da_limits(Some(1_000), Some(1_000), None);
        // tx_da 200 ≤ per-tx & block limits (fits empty block), but
        // da_used 900 + 200 = 1100 > 1000 block limit (current block full).
        assert!(matches!(
            preconf_admission(200, 21_000, 900, 0, limits, PreconfSource::Replay),
            Admission::Defer
        ));
        assert!(matches!(
            preconf_admission(200, 21_000, 900, 0, limits, PreconfSource::Rpc),
            Admission::Reject(_)
        ));
    }

    /// Transient gas (tx fits an empty block, but cumulative overflows the
    /// real block gas limit): `Replay` → `Defer`, `Rpc` → `Reject`.
    #[test]
    fn preconf_admission_transient_gas_defers_replay_rejects_rpc() {
        let limits = da_limits(None, None, None); // BLOCK_GAS = 30_000_000
        let tx_gas = 2_000_000; // ≤ block gas (fits empty block)
        let gas_used = BLOCK_GAS - 1_000_000; // remaining 1M < 2M needed
        assert!(matches!(
            preconf_admission(100, tx_gas, 0, gas_used, limits, PreconfSource::Replay),
            Admission::Defer
        ));
        assert!(matches!(
            preconf_admission(100, tx_gas, 0, gas_used, limits, PreconfSource::Rpc),
            Admission::Reject(_)
        ));
    }

    /// No uncompressed-size cap configured: the verdict passes through.
    #[test]
    fn without_an_uncompressed_cap_the_verdict_stands() {
        let out = with_uncompressed_cap(Admission::Admit, 10_000, 10_000, None, PreconfSource::Rpc);
        assert!(matches!(out, Admission::Admit));
    }

    /// A transaction over the cap on its own fits no block: rejected whatever
    /// its source, even if the other checks only deferred it.
    #[test]
    fn a_transaction_over_the_uncompressed_cap_alone_is_rejected() {
        for (verdict, source) in
            [(Admission::Admit, PreconfSource::Rpc), (Admission::Defer, PreconfSource::Replay)]
        {
            let out = with_uncompressed_cap(verdict, 1_001, 0, Some(1_000), source);
            assert!(matches!(out, Admission::RejectUncompressed(_)), "{source:?}: {out:?}");
        }
    }

    /// Fits an empty block but not this one: `Replay` defers, `Rpc` is refused.
    /// Exactly at the cap still fits, as in the pool arm's check.
    #[test]
    fn overflowing_the_uncompressed_cap_defers_replay_and_rejects_rpc() {
        let cap = Some(1_000);
        assert!(matches!(
            with_uncompressed_cap(Admission::Admit, 200, 900, cap, PreconfSource::Replay),
            Admission::Defer
        ));
        assert!(matches!(
            with_uncompressed_cap(Admission::Admit, 200, 900, cap, PreconfSource::Rpc),
            Admission::RejectUncompressed(_)
        ));
        assert!(matches!(
            with_uncompressed_cap(Admission::Admit, 100, 900, cap, PreconfSource::Rpc),
            Admission::Admit
        ));
    }

    /// An earlier rejection is not replaced.
    #[test]
    fn an_earlier_rejection_survives_the_uncompressed_cap() {
        let out = with_uncompressed_cap(
            Admission::RejectRlp(PreconfError::BuilderRejected("rlp".into())),
            1_001,
            0,
            Some(1_000),
            PreconfSource::Rpc,
        );
        assert!(matches!(out, Admission::RejectRlp(_)), "{out:?}");
    }

    /// Boundary: cumulative exactly at the block limit still `Admit`s (gate
    /// uses strict `>` for over-limit).
    #[test]
    fn preconf_admission_cumulative_boundary_admits() {
        let limits = da_limits(Some(1_000), Some(1_000), None);
        // 900 + 100 == 1000 block limit → fits.
        assert!(matches!(
            preconf_admission(100, 21_000, 900, 0, limits, PreconfSource::Replay),
            Admission::Admit
        ));
    }

    #[test]
    fn combined_permanent_da_reject_precedes_raw_full() {
        for limits in [
            da_limits(Some(10_000), Some(1_000), None),
            da_limits(Some(1_000), None, None),
            da_limits(None, None, Some(u16::MAX)),
        ] {
            let admission = preconf_admission(1_001, 21_000, 0, 0, limits, PreconfSource::Replay);
            assert!(matches!(admission, Admission::Reject(PreconfError::DaLimitExceeded { .. })));
            assert!(
                matches!(
                    combined_preconf_admission(
                        admission,
                        RawSizeAdmission::BlockFull,
                        100,
                        PreconfSource::Replay
                    ),
                    Admission::Reject(PreconfError::DaLimitExceeded { .. })
                ),
                "permanent DA rejection must not become a transient raw-size defer"
            );
        }
    }

    #[test]
    fn combined_permanent_gas_reject_precedes_raw_full() {
        let admission = preconf_admission(
            100,
            BLOCK_GAS + 1,
            0,
            0,
            da_limits(None, None, None),
            PreconfSource::Replay,
        );
        assert!(matches!(admission, Admission::Reject(_)));
        assert!(
            matches!(
                combined_preconf_admission(
                    admission,
                    RawSizeAdmission::BlockFull,
                    100,
                    PreconfSource::Replay
                ),
                Admission::Reject(_)
            ),
            "permanent gas rejection must not become a transient raw-size defer"
        );
    }

    #[test]
    fn combined_raw_too_large_rejects_transient_da_deferral() {
        let admission = preconf_admission(
            200,
            21_000,
            900,
            0,
            da_limits(Some(1_000), Some(1_000), None),
            PreconfSource::Replay,
        );
        assert!(matches!(admission, Admission::Defer));
        assert!(
            matches!(
                combined_preconf_admission(
                    admission,
                    RawSizeAdmission::TooLarge,
                    BLOCK_SIZE_PACKING_TARGET,
                    PreconfSource::Replay
                ),
                Admission::RejectRlp(_)
            ),
            "permanent raw-size rejection must not become a transient DA defer"
        );
    }

    #[test]
    fn combined_raw_too_large_rejects_transient_gas_deferral() {
        let admission = preconf_admission(
            100,
            2_000_000,
            0,
            BLOCK_GAS - 1_000_000,
            da_limits(None, None, None),
            PreconfSource::Replay,
        );
        assert!(matches!(admission, Admission::Defer));
        assert!(matches!(
            combined_preconf_admission(
                admission,
                RawSizeAdmission::TooLarge,
                BLOCK_SIZE_PACKING_TARGET,
                PreconfSource::Replay
            ),
            Admission::RejectRlp(_)
        ));
    }

    #[test]
    fn capacity_rejection_metrics_distinguish_rlp_da_and_gas() {
        use metrics_exporter_prometheus::PrometheusBuilder;
        let recorder = PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            for (raw, source) in [
                (RawSizeAdmission::BlockFull, PreconfSource::Rpc),
                (RawSizeAdmission::TooLarge, PreconfSource::Replay),
            ] {
                combined_preconf_admission(Admission::Admit, raw, 100, source)
                    .record_rejection_metrics();
            }
            preconf_admission(
                1_001,
                21_000,
                0,
                0,
                da_limits(Some(1_000), None, None),
                PreconfSource::Rpc,
            )
            .record_rejection_metrics();
            preconf_admission(
                100,
                BLOCK_GAS + 1,
                0,
                0,
                da_limits(None, None, None),
                PreconfSource::Rpc,
            )
            .record_rejection_metrics();
            combined_preconf_admission(
                Admission::Admit,
                RawSizeAdmission::BlockFull,
                100,
                PreconfSource::Replay,
            )
            .record_rejection_metrics();
            Admission::Admit.record_rejection_metrics();
            let rendered = metrics.render();
            for (name, count) in [
                ("preconf_fifo_block_rlp_rejected_total", 2),
                ("preconf_fifo_da_rejected_total", 1),
                ("preconf_fifo_block_gas_rejected_total", 1),
            ] {
                assert!(
                    rendered.lines().any(|l| l == format!("{name} {count}")),
                    "expected {name} = {count}; got:\n{rendered}"
                );
            }
        });
    }

    #[test]
    fn combined_raw_full_preserves_source_policy() {
        assert!(matches!(
            combined_preconf_admission(
                Admission::Admit,
                RawSizeAdmission::BlockFull,
                100,
                PreconfSource::Replay
            ),
            Admission::Defer
        ));
        assert!(matches!(
            combined_preconf_admission(
                Admission::Admit,
                RawSizeAdmission::BlockFull,
                100,
                PreconfSource::Rpc
            ),
            Admission::RejectRlp(_)
        ));
    }

    // ============ dispatch-time allowlist gate ============

    mod allowlist_gate {
        use super::*;
        use alloy_primitives::map::foldhash::HashSet;

        fn a(byte: u8) -> Address {
            Address::from([byte; 20])
        }

        /// Allowlist holding exactly the pair `(1, 2)`.
        fn only_pair_1_2() -> Whitelist {
            Whitelist {
                pairs: HashSet::from_iter([(a(1), a(2))]),
                from_wildcards: HashSet::default(),
                to_wildcards: HashSet::default(),
                lists_hash: B256::ZERO,
            }
        }

        /// On-chain allowlist mode — the configuration the gate is written for.
        fn cfg() -> PreconfConfig {
            PreconfConfig { enabled: true, ..Default::default() }
        }

        #[test]
        fn a_sender_the_allowlist_still_authorizes_passes() {
            let wl = only_pair_1_2();
            assert!(!barred_by_allowlist(&cfg(), &wl, PreconfSource::Rpc, &a(1), Some(&a(2))));
        }

        /// The gate is unconditional: an entry admitted under an earlier policy
        /// is barred as soon as the allowlist in force stops authorizing it,
        /// whether that update landed in this block or several blocks ago.
        #[test]
        fn a_sender_the_allowlist_no_longer_authorizes_is_barred() {
            let wl = only_pair_1_2();
            assert!(barred_by_allowlist(&cfg(), &wl, PreconfSource::Rpc, &a(3), Some(&a(4))));
        }

        /// The exemption that keeps a published commitment honoured: a receipt
        /// for this hash already reached its client, so policy no longer gets a
        /// say. Same sender/recipient as the barred case above.
        #[test]
        fn a_replayed_commitment_is_exempt() {
            let wl = only_pair_1_2();
            assert!(!barred_by_allowlist(&cfg(), &wl, PreconfSource::Replay, &a(3), Some(&a(4))));
        }

        /// `--preconf.all` bypasses the lists, and must be checked *before*
        /// them — see `barred_by_allowlist` for why.
        #[test]
        fn all_preconfs_bypasses_the_lists() {
            let c = PreconfConfig { all_preconfs: true, ..cfg() };
            let empty = Whitelist::default();
            assert!(!barred_by_allowlist(&c, &empty, PreconfSource::Rpc, &a(9), Some(&a(9))));
        }

        /// A creation has no recipient, so only a from-wildcard can authorize
        /// it — this pins that the gate asks the allowlist the same `to: None`
        /// question the RPC entry does.
        #[test]
        fn a_creation_falls_back_to_the_from_wildcard() {
            let barred = only_pair_1_2();
            assert!(barred_by_allowlist(&cfg(), &barred, PreconfSource::Rpc, &a(1), None));

            let allowed =
                Whitelist { from_wildcards: HashSet::from_iter([a(1)]), ..only_pair_1_2() };
            assert!(!barred_by_allowlist(&cfg(), &allowed, PreconfSource::Rpc, &a(1), None));
        }

        /// An empty allowlist bars everything — the contract accepts that state
        /// (see `whitelist::apply_whitelist`), so the gate must not read "empty"
        /// as "no policy". Distinct from `all_preconfs`, which is empty *and*
        /// authorizes everything.
        #[test]
        fn an_empty_allowlist_bars_every_non_replay_entry() {
            let wl = Whitelist::default();
            assert!(barred_by_allowlist(&cfg(), &wl, PreconfSource::Rpc, &a(1), Some(&a(2))));
        }
    }

    // ============ per-block allowlist pinning ============

    /// The snapshot must not follow a later `update_whitelist`: every
    /// transaction in one block is judged against the policy in force when that
    /// block's build began, even if governance lands mid-build.
    #[test]
    fn a_whitelist_snapshot_is_pinned_against_a_mid_build_refresh() {
        use alloy_primitives::map::foldhash::HashSet;

        let c = PreconfClassifier::new(false);
        let sender = Address::from([1u8; 20]);
        let to = Address::from([2u8; 20]);
        c.update_whitelist(
            HashSet::from_iter([(sender, to)]),
            HashSet::default(),
            HashSet::default(),
        );

        let pinned = c.whitelist_snapshot();
        assert!(pinned.is_eligible(&sender, Some(&to)));

        // Governance revokes while the build is still running.
        c.update_whitelist(HashSet::default(), HashSet::default(), HashSet::default());

        assert!(pinned.is_eligible(&sender, Some(&to)), "the pinned view keeps its lists");
        assert!(
            !c.whitelist_snapshot().is_eligible(&sender, Some(&to)),
            "while a fresh snapshot sees the revocation"
        );
    }

    /// A block whose closing slice did not go out leaves no link for the next block.
    #[tokio::test]
    async fn a_block_whose_closing_slice_did_not_go_out_leaves_no_link() {
        use crate::flashblocks::{FlashblocksProducerHandles, config::FlashblockProducerConfig};

        let cfg = FlashblockProducerConfig {
            addr: std::net::Ipv4Addr::LOCALHOST.into(),
            port: 0,
            ..Default::default()
        };
        let handles = FlashblocksProducerHandles::bind(cfg).expect("binds");
        let mut state = SliceState::new(handles.producer(), B256::repeat_byte(1), None);
        let hash = B256::repeat_byte(9);
        let last = FlashblockId { block_number: 1, index: 3 };
        let last_hash = B256::repeat_byte(7);

        state.last_sent = Some((last, last_hash));
        state.closing_sent = false;
        assert_eq!(state.sealed_link(hash), None);

        state.closing_sent = true;
        assert_eq!(
            state.sealed_link(hash),
            Some(SealedSliceLink {
                block_hash: hash,
                last_slice: last,
                last_slice_hash: last_hash
            })
        );

        state.last_sent = None;
        assert_eq!(state.sealed_link(hash), None);
    }

    /// The pool arm tells a nonce that is already used from other refusals by
    /// `is_nonce_too_low` (it does not mark such a transaction invalid in the
    /// pool). The executor's invalid-transaction error has to answer it: only
    /// for a nonce below the sender's.
    #[test]
    fn a_nonce_already_used_is_told_apart_from_other_refusals() {
        use evm2::{block::ethereum::execution::map_transaction_error, registry::HandlerError};
        let is_nonce_too_low = |expected, got| match map_transaction_error(
            HandlerError::InvalidNonce { expected, got },
            B256::ZERO,
        ) {
            BlockExecutionError::Validation(BlockValidationError::InvalidTx { error, .. }) => {
                error.is_nonce_too_low()
            }
            other => panic!("not an invalid transaction: {other:?}"),
        };
        assert!(is_nonce_too_low(2, 1));
        assert!(!is_nonce_too_low(2, 3));
    }

    /// A transaction that burned 100,000 gas and was refunded 50,000 after
    /// execution, in a block whose limit is 150,000. There is no
    /// post-execution refund on Mantle, so the refund is set up in the
    /// counters rather than by a transaction.
    fn refunded_block() -> (ExecutionInfo<OpTransactionSigned>, BuildConstraints) {
        let mut info = ExecutionInfo::<OpTransactionSigned>::default();
        info.accumulate_gas(50_000, 100_000);
        let limits = BuildConstraints { block_gas_limit: 150_000, ..da_limits(None, None, None) };
        (info, limits)
    }

    /// The preconf admission gate counts the gas the block has burned before
    /// refunds, as the block executor does. Counting the refunded total
    /// (50,000 + 60,000 ≤ 150,000) would let the transaction through and the
    /// executor would then fail the build. Goes through
    /// `block_capacity_admission`, the function `admit_and_dispatch` calls, so
    /// it fails if that reads the wrong counter.
    #[test]
    fn the_admission_gate_counts_gas_before_the_refund() {
        let (info, limits) = refunded_block();
        assert_eq!(block_gas_used_for_admission(&info), 100_000);
        let admission =
            |source| block_capacity_admission(&info, 0, 60_000, 100, 100, limits, source);
        match admission(PreconfSource::Rpc) {
            Admission::Reject(PreconfError::BuilderRejected(reason)) => {
                assert_eq!(
                    reason,
                    "block gas headroom exhausted: used 100000, need 60000, block limit 150000"
                );
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
        assert!(matches!(admission(PreconfSource::Replay), Admission::Defer));
        // The same transaction fits once the block has burned 50,000 less.
        let mut fits = ExecutionInfo::<OpTransactionSigned>::default();
        fits.accumulate_gas(50_000, 50_000);
        assert!(matches!(
            block_capacity_admission(&fits, 0, 60_000, 100, 100, limits, PreconfSource::Rpc),
            Admission::Admit
        ));
    }

    /// The pool arm's gate, upstream's `is_tx_over_limits`, counts the same
    /// way. Pinned here because the preconf gate is meant to agree with it.
    #[test]
    fn the_pool_gate_counts_gas_before_the_refund() {
        let (info, limits) = refunded_block();
        assert!(info.is_tx_over_limits(
            0,
            limits.block_gas_limit,
            None,
            None,
            60_000,
            None,
            0,
            None
        ));
        assert!(!info.is_tx_over_limits(
            0,
            limits.block_gas_limit,
            None,
            None,
            50_000,
            None,
            0,
            None
        ));
    }

    /// A preconf apply against the real op-evm2 block executor on Mantle
    /// mainnet after Arsia.
    mod on_mantle {
        use super::*;
        use alloy_consensus::{Header, SignableTransaction, TxEip1559, TxEip4844};
        use alloy_eips::eip1559::BaseFeeParams;
        use alloy_primitives::{B64, TxKind};
        use alloy_signer::SignerSync;
        use alloy_signer_local::PrivateKeySigner;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use op_alloy_consensus::encode_jovian_extra_data;
        use reth_basic_payload_builder::PayloadConfig;
        use reth_optimism_chainspec::OpChainSpec;
        use reth_optimism_evm::OpEvmConfig;
        use reth_optimism_payload_builder::OpPayloadBuilderAttributes;
        use reth_primitives_traits::SealedHeader;
        use reth_provider::{
            ProviderResult,
            test_utils::{ExtendedAccount, MockEthProvider},
        };
        use reth_storage_api::EvmStateProvider;

        const TIMESTAMP: u64 = 1_779_097_608;
        const BASE_FEE: u64 = 20_000_000;
        const GAS_LIMIT: u64 = 60_000_000;

        fn ctx() -> OpPayloadBuilderCtx<OpEvmConfig> {
            let parent = SealedHeader::seal_slow(Header {
                number: 95_483_647,
                timestamp: TIMESTAMP - 2,
                gas_limit: GAS_LIMIT,
                base_fee_per_gas: Some(BASE_FEE),
                excess_blob_gas: Some(0),
                blob_gas_used: Some(0),
                parent_beacon_block_root: Some(B256::ZERO),
                extra_data: encode_jovian_extra_data(
                    B64::ZERO,
                    BaseFeeParams::optimism(),
                    BASE_FEE,
                )
                .expect("valid parameters"),
                ..Default::default()
            });
            let attributes = OpPayloadBuilderAttributes {
                timestamp: TIMESTAMP,
                gas_limit: Some(GAS_LIMIT),
                eip_1559_params: Some(B64::ZERO),
                min_base_fee: Some(BASE_FEE),
                parent_beacon_block_root: Some(B256::ZERO),
                ..Default::default()
            };
            OpPayloadBuilderCtx {
                evm_config: OpEvmConfig::optimism(MANTLE_MAINNET.clone()),
                builder_config: OpBuilderConfig::default(),
                chain_spec: MANTLE_MAINNET.clone(),
                config: PayloadConfig {
                    parent_header: Arc::new(parent),
                    parent_block_info: None,
                    payload_id: attributes.id,
                    attributes,
                },
                cancel: Default::default(),
                best_payload: None,
            }
        }

        fn alice() -> PrivateKeySigner {
            PrivateKeySigner::from_bytes(&B256::repeat_byte(1)).expect("a valid key")
        }

        fn state() -> MockEthProvider<OpPrimitives, OpChainSpec> {
            let state = MockEthProvider::<OpPrimitives>::new()
                .with_chain_spec(MANTLE_MAINNET.as_ref().clone());
            state.add_account(
                alice().address(),
                ExtendedAccount::new(0, U256::from(10u128.pow(21))),
            );
            state
        }

        fn transfer() -> TxEip1559 {
            TxEip1559 {
                chain_id: MANTLE_MAINNET.chain.id(),
                gas_limit: 21_000,
                max_fee_per_gas: u128::from(BASE_FEE) * 10,
                max_priority_fee_per_gas: 1_000,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                value: U256::from(1),
                ..Default::default()
            }
        }

        fn signed(tx: TxEip1559) -> TxEnvelope {
            let signature = alice().sign_hash_sync(&tx.signature_hash()).expect("signs");
            tx.into_signed(signature).into()
        }

        fn limits() -> BuildConstraints {
            BuildConstraints {
                block_gas_limit: GAS_LIMIT,
                block_da_limit: None,
                tx_da_limit: None,
                da_footprint_gas_scalar: None,
                base_fee: BASE_FEE,
                predicted_height: 95_483_648,
                timestamp: TIMESTAMP,
                max_uncompressed_block_size: None,
            }
        }

        /// `apply_preconf_with_da` on `tx`, against a block builder over `db`.
        fn apply<DB: reth_evm::Database>(
            db: DB,
            tx: TxEnvelope,
        ) -> (Result<PreconfReceipt, ApplyError>, ExecutionInfo<OpTransactionSigned>, usize)
        {
            let ctx = ctx();
            let mut builder = ctx.block_builder(db).expect("block builder can be created");
            let mut info = ExecutionInfo::<OpTransactionSigned>::default();
            let mut l1_ctx =
                L1FeeCtx { chain_spec: MANTLE_MAINNET.as_ref(), l1_block_info: Default::default() };
            let hash = *tx.tx_hash();
            let rlp_length = tx.length();
            let result = apply_preconf_with_da(
                &mut builder,
                &mut info,
                &PreconfTxSet::new(8),
                limits(),
                &mut l1_ctx,
                Arc::new(tx),
                rlp_length,
                hash,
                limits().predicted_height,
            );
            let receipts = builder.executor().receipts().len();
            (result, info, receipts)
        }

        /// Both gas counters move by what the transaction used: the canonical
        /// one the receipts are built from, and the pre-refund one the block
        /// gas limit is enforced against. Without a post-execution refund they
        /// are equal.
        #[test]
        fn apply_folds_both_gas_figures() {
            let state = state();
            let db = StateProviderDatabase::new((&state).into_evm_state_provider());
            let (result, info, receipts) = apply(db, signed(transfer()));
            let receipt = result.expect("the transfer applies");
            assert_eq!(receipt.gas_used, 21_000);
            assert_eq!(receipts, 1);
            assert_eq!(info.cumulative_gas_used, 21_000);
            assert_eq!(info.cumulative_evm_gas_used, 21_000);
        }

        /// A pool transaction whose fee cap is below the block's base fee is
        /// skipped, and the build goes on to the next one.
        #[tokio::test]
        async fn a_pool_transaction_below_the_base_fee_is_skipped() {
            use reth_optimism_txpool::OpPooledTransaction;
            use reth_payload_util::PayloadTransactionsFixed;

            let pooled = |tx: TxEip1559, signer| {
                let tx = OpTransactionSigned::from(
                    tx.into_signed(alloy_primitives::Signature::test_signature()),
                );
                let length = tx.encode_2718_len();
                OpPooledTransaction::new(Recovered::new_unchecked(tx, signer), length)
            };
            let underpriced = TxEip1559 {
                max_fee_per_gas: u128::from(BASE_FEE) - 1,
                max_priority_fee_per_gas: 0,
                ..transfer()
            };
            let mut best_txs = PayloadTransactionsFixed::new(vec![
                pooled(underpriced, Address::repeat_byte(0x33)),
                pooled(transfer(), alice().address()),
            ]);

            let (ctx, state) = (ctx(), state());
            let db = StateProviderDatabase::new((&state).into_evm_state_provider());
            let mut builder = ctx.block_builder(db).expect("block builder can be created");
            let mut info = ExecutionInfo::<OpTransactionSigned>::default();
            let mut pacer = AdmissionPacer::sweeping(GAS_LIMIT, GAS_LIMIT);
            for gas_used in [0, 21_000] {
                let step = apply_one_best_tx(
                    &mut best_txs,
                    &mut builder,
                    &mut info,
                    &PreconfTxSet::new(8),
                    None,
                    &limits(),
                    &mut pacer,
                )
                .await
                .expect("the build goes on");
                assert!(matches!(step, BestTxStep::Continue));
                assert_eq!(info.cumulative_gas_used, gas_used);
            }
            assert_eq!(builder.executor().receipts().len(), 1);
        }

        /// A queued envelope that cannot become a block transaction, or whose
        /// signer cannot be recovered, can never land: it ends its commitment,
        /// and the executor never sees it.
        #[test]
        fn an_envelope_that_cannot_be_converted_is_rejected() {
            let blob: TxEnvelope = TxEip4844 {
                chain_id: MANTLE_MAINNET.chain.id(),
                gas_limit: 21_000,
                max_fee_per_gas: u128::from(BASE_FEE) * 10,
                ..Default::default()
            }
            .into_signed(alloy_primitives::Signature::test_signature())
            .into();
            let unsigned: TxEnvelope = transfer()
                .into_signed(alloy_primitives::Signature::new(U256::ZERO, U256::ZERO, false))
                .into();
            for (tx, reason) in [
                (blob, "TxEnvelope → OpTransactionSigned conversion failed"),
                (unsigned, "ec-recover failed for preconf tx"),
            ] {
                let state = state();
                let db = StateProviderDatabase::new((&state).into_evm_state_provider());
                let (result, info, receipts) = apply(db, tx);
                match result {
                    Err(ApplyError::Rejected(BuilderRejected::Other(message))) => {
                        assert_eq!(message, reason);
                    }
                    other => panic!("expected a rejection, got {other:?}"),
                }
                assert_eq!(receipts, 0);
                assert_eq!(info.cumulative_gas_used, 0);
            }
        }

        /// The state of [`state`], except that reading the gas oracle's storage
        /// fails as a node's database can.
        struct UnreadableGasOracle<P>(P);

        impl<P: EvmStateProvider> EvmStateProvider for UnreadableGasOracle<P> {
            fn basic_account(
                &self,
                address: &Address,
            ) -> ProviderResult<Option<reth_primitives_traits::Account>> {
                self.0.basic_account(address)
            }

            fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
                self.0.block_hash(number)
            }

            fn bytecode_by_hash(
                &self,
                code_hash: &B256,
            ) -> ProviderResult<Option<reth_primitives_traits::Bytecode>> {
                self.0.bytecode_by_hash(code_hash)
            }

            fn storage(&self, account: Address, key: B256) -> ProviderResult<Option<U256>> {
                if account == GAS_ORACLE_CONTRACT {
                    return Err(reth_provider::ProviderError::StateAtBlockPruned(0));
                }
                self.0.storage(account, key)
            }
        }

        /// The token ratio is read before every preconf transaction. A failed
        /// read says nothing about the transaction, so it aborts the build and
        /// the commitment waits for the next one; nothing is executed.
        #[test]
        fn a_token_ratio_read_failure_is_fatal() {
            let state = state();
            let db =
                StateProviderDatabase::new(UnreadableGasOracle((&state).into_evm_state_provider()));
            let (result, info, receipts) = apply(db, signed(transfer()));
            match result {
                Err(ApplyError::Fatal(error)) => {
                    assert!(error.to_string().contains("reading token ratio"), "{error}");
                }
                other => panic!("expected a fatal error, got {other:?}"),
            }
            assert_eq!(receipts, 0);
            assert_eq!(info.cumulative_gas_used, 0);
        }

        /// The L1 fee fields of a receipt cannot fail to compute with op-evm2's
        /// `L1BlockInfo`, so the mapping of such a failure is tested on its own:
        /// it aborts the build rather than ending the commitment.
        #[test]
        fn a_receipt_l1_field_failure_is_fatal() {
            use reth_optimism_rpc::error::OpEthApiError;
            for error in [OpEthApiError::L1BlockFeeError, OpEthApiError::L1BlockGasError] {
                let shown = error.to_string();
                match receipt_l1_fields_failed(error) {
                    ApplyError::Fatal(fatal) => assert!(fatal.to_string().contains(&shown)),
                    ApplyError::Rejected(rejected) => panic!("rejected: {rejected:?}"),
                }
            }
        }
    }

    /// The miner fee a pool transaction contributes to `total_fees` comes from
    /// the pool wrapper, not from the consensus transaction it unwraps to.
    mod miner_fee {
        use super::*;
        use alloy_consensus::{Header, SignableTransaction, TxEip1559};
        use alloy_eips::{eip2930::AccessList, eip7702::SignedAuthorization};
        use alloy_primitives::{Bytes, Signature, TxKind};
        use alloy_rpc_types_eth::erc4337::TransactionConditional;
        use reth_basic_payload_builder::PayloadConfig;
        use reth_optimism_chainspec::OpChainSpecBuilder;
        use reth_optimism_evm::OpEvmConfig;
        use reth_optimism_payload_builder::OpPayloadBuilderAttributes;
        use reth_optimism_primitives::OpTransactionSigned;
        use reth_optimism_txpool::{OpPooledTransaction, conditional::MaybeConditionalTransaction};
        use reth_payload_util::PayloadTransactionsFixed;
        use reth_primitives_traits::{InMemorySize, SealedHeader};
        use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
        use std::borrow::Cow;

        /// Reports a forced priority fee (and so a forced default
        /// `effective_tip_per_gas`) while `into_consensus()` still hands back
        /// the unmodified inner transaction — the shape of a wrapper that
        /// converts a non-native fee denomination into a native-wei tip.
        #[derive(Debug, Clone)]
        struct ForcedTipPooledTx {
            inner: OpPooledTransaction,
            forced_priority_fee: u128,
        }

        impl Typed2718 for ForcedTipPooledTx {
            fn ty(&self) -> u8 {
                self.inner.ty()
            }
        }

        impl InMemorySize for ForcedTipPooledTx {
            fn size(&self) -> usize {
                self.inner.size()
            }
        }

        impl Transaction for ForcedTipPooledTx {
            fn chain_id(&self) -> Option<u64> {
                self.inner.chain_id()
            }
            fn nonce(&self) -> u64 {
                self.inner.nonce()
            }
            fn gas_limit(&self) -> u64 {
                self.inner.gas_limit()
            }
            fn gas_price(&self) -> Option<u128> {
                self.inner.gas_price()
            }
            fn max_fee_per_gas(&self) -> u128 {
                // High enough that the default `effective_tip_per_gas` does not
                // cap `forced_priority_fee` at `max_fee_per_gas - base_fee`.
                u128::MAX
            }
            fn max_priority_fee_per_gas(&self) -> Option<u128> {
                Some(self.forced_priority_fee)
            }
            fn max_fee_per_blob_gas(&self) -> Option<u128> {
                self.inner.max_fee_per_blob_gas()
            }
            fn priority_fee_or_price(&self) -> u128 {
                self.inner.priority_fee_or_price()
            }
            fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
                self.inner.effective_gas_price(base_fee)
            }
            fn is_dynamic_fee(&self) -> bool {
                self.inner.is_dynamic_fee()
            }
            fn kind(&self) -> TxKind {
                self.inner.kind()
            }
            fn is_create(&self) -> bool {
                self.inner.is_create()
            }
            fn value(&self) -> U256 {
                self.inner.value()
            }
            fn input(&self) -> &Bytes {
                self.inner.input()
            }
            fn access_list(&self) -> Option<&AccessList> {
                self.inner.access_list()
            }
            fn blob_versioned_hashes(&self) -> Option<&[B256]> {
                self.inner.blob_versioned_hashes()
            }
            fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
                self.inner.authorization_list()
            }
        }

        impl MaybeConditionalTransaction for ForcedTipPooledTx {
            fn set_conditional(&mut self, conditional: TransactionConditional) {
                self.inner.set_conditional(conditional);
            }
            fn conditional(&self) -> Option<&TransactionConditional> {
                self.inner.conditional()
            }
        }

        impl MaybeInteropTransaction for ForcedTipPooledTx {
            fn set_interop_deadline(&self, deadline: u64) {
                self.inner.set_interop_deadline(deadline);
            }
            fn interop_deadline(&self) -> Option<u64> {
                self.inner.interop_deadline()
            }
        }

        impl DataAvailabilitySized for ForcedTipPooledTx {
            fn estimated_da_size(&self) -> u64 {
                self.inner.estimated_da_size()
            }
        }

        impl PoolTransaction for ForcedTipPooledTx {
            type TryFromConsensusError =
                <OpPooledTransaction as PoolTransaction>::TryFromConsensusError;
            type Consensus = <OpPooledTransaction as PoolTransaction>::Consensus;
            type Pooled = <OpPooledTransaction as PoolTransaction>::Pooled;

            fn clone_into_consensus(&self) -> Recovered<Self::Consensus> {
                self.inner.clone_into_consensus()
            }
            fn consensus_ref(&self) -> Recovered<&Self::Consensus> {
                self.inner.consensus_ref()
            }
            fn into_consensus(self) -> Recovered<Self::Consensus> {
                self.inner.into_consensus()
            }
            fn into_consensus_with2718(self) -> WithEncoded<Recovered<Self::Consensus>> {
                self.inner.into_consensus_with2718()
            }
            fn from_pooled(_pooled: Recovered<Self::Pooled>) -> Self {
                unreachable!("the build loop never calls from_pooled on the wrapper")
            }
            fn hash(&self) -> &TxHash {
                self.inner.hash()
            }
            fn sender(&self) -> Address {
                self.inner.sender()
            }
            fn sender_ref(&self) -> &Address {
                self.inner.sender_ref()
            }
            fn cost(&self) -> &U256 {
                self.inner.cost()
            }
            fn encoded_length(&self) -> usize {
                self.inner.encoded_length()
            }
        }

        impl OpPooledTx for ForcedTipPooledTx {
            fn encoded_2718(&self) -> Cow<'_, alloy_primitives::Bytes> {
                OpPooledTx::encoded_2718(&self.inner)
            }
            fn set_op_fee_reservation(&mut self, cost: U256) {
                self.inner.set_op_fee_reservation(cost);
            }
        }

        type TestCtx = OpPayloadBuilderCtx<OpEvmConfig>;

        fn payload_builder_ctx(gas_limit: u64) -> TestCtx {
            let chain_spec =
                Arc::new(OpChainSpecBuilder::optimism_mainnet().regolith_activated().build());
            let parent = SealedHeader::seal_slow(Header { gas_limit, ..Default::default() });
            let attributes = OpPayloadBuilderAttributes {
                timestamp: 1,
                gas_limit: Some(gas_limit),
                ..Default::default()
            };
            OpPayloadBuilderCtx {
                evm_config: OpEvmConfig::optimism(chain_spec.clone()),
                builder_config: OpBuilderConfig::default(),
                chain_spec,
                config: PayloadConfig {
                    parent_header: Arc::new(parent),
                    parent_block_info: None,
                    payload_id: attributes.id,
                    attributes,
                },
                cancel: Default::default(),
                best_payload: None,
            }
        }

        /// A plain transfer whose own tip is `natural_priority_fee` wei/gas.
        fn transfer(signer: Address, natural_priority_fee: u128) -> OpPooledTransaction {
            let tx: OpTransactionSigned = TxEip1559 {
                chain_id: 10,
                nonce: 0,
                gas_limit: 21_000,
                max_fee_per_gas: natural_priority_fee,
                max_priority_fee_per_gas: natural_priority_fee,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                ..Default::default()
            }
            .into_signed(Signature::test_signature())
            .into();
            let encoded_len = tx.encode_2718_len();
            OpPooledTransaction::new(Recovered::new_unchecked(tx, signer), encoded_len)
        }

        #[tokio::test]
        async fn miner_fee_uses_pool_wrapper_tip() {
            let gas_limit = 1_000_000;
            let signer = Address::repeat_byte(0x11);
            let natural_priority_fee: u128 = 1;
            let forced_priority_fee: u128 = 1_000_000;

            let ctx = payload_builder_ctx(gas_limit);
            let state = MockEthProvider::<OpPrimitives>::new();
            state.add_account(signer, ExtendedAccount::new(0, U256::MAX));
            let db = StateProviderDatabase::new((&state).into_evm_state_provider());
            let mut builder = ctx.block_builder(db).expect("block builder can be created");
            let base_fee = builder.evm_env().block_base_fee();

            let tx = ForcedTipPooledTx {
                inner: transfer(signer, natural_priority_fee),
                forced_priority_fee,
            };
            let mut best_txs = PayloadTransactionsFixed::new(vec![tx]);
            let mut info = ExecutionInfo::<OpTransactionSigned>::default();
            let fifo = PreconfTxSet::new(8);
            let constraints = BuildConstraints {
                block_gas_limit: gas_limit,
                block_da_limit: None,
                tx_da_limit: None,
                da_footprint_gas_scalar: None,
                base_fee,
                predicted_height: 1,
                timestamp: 1,
                max_uncompressed_block_size: None,
            };
            let mut pacer = AdmissionPacer::sweeping(gas_limit, gas_limit);

            let step = apply_one_best_tx(
                &mut best_txs,
                &mut builder,
                &mut info,
                &fifo,
                None,
                &constraints,
                &mut pacer,
            )
            .await
            .expect("the transfer executes");
            assert!(matches!(step, BestTxStep::Continue));
            assert_eq!(info.cumulative_gas_used, 21_000, "the transfer was included");

            let gas_used = U256::from(info.cumulative_gas_used);
            let expected_fees = U256::from(forced_priority_fee) * gas_used;
            let natural_fees = U256::from(natural_priority_fee) * gas_used;
            // Both sides: reading the tip after `into_consensus()` would land on
            // `natural_fees`.
            assert_eq!(info.total_fees, expected_fees);
            assert_ne!(info.total_fees, natural_fees);
        }
    }
}
