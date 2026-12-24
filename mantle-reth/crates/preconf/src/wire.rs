//! Response types of `eth_sendRawTransactionWithPreconf`, and the interface the RPC layer calls the
//! local handler through.
//!
//! `mantle-reth-rpc-ext` owns the RPC method and re-exports everything here; use it from there
//! outside this crate. The definitions sit in this crate so that it builds without
//! `mantle-reth-rpc-ext`, which needs `mantle-reth-flashblocks`.

use alloy_primitives::{Address, B256, Bloom, Bytes};
use async_trait::async_trait;
use jsonrpsee::core::RpcResult;

/// Preconfirmation transaction event returned by `eth_sendRawTransactionWithPreconf`.
///
/// # What a preconfirmation does and does not promise
///
/// This event is produced the moment the sequencer applies the transaction to the
/// block it is **currently building** — before that block is sealed, and long
/// before it is canonical. So it is a prediction, not a record:
///
/// - **`tx_hash` is binding.** The sequencer makes a best effort to land *this* transaction, and
///   holds the `(sender, nonce)` it occupies against any other transaction for as long as the
///   commitment stands. The one exception is a breach: if the transaction later proves un-appliable
///   (its nonce was consumed elsewhere, its balance spent), the sequencer releases the nonce so the
///   sender is not wedged, and logs `COMMITMENT BROKEN` / `preconf.tx.commitment_broken_total`. The
///   client is not told: re-submitting the same hash is handled as a new request. Whether the
///   transaction landed is answered by its receipt or the sender's nonce.
/// - **A preconfirmation does not preempt an ordinary transaction.** Whichever of the two the
///   builder executes first takes the `(sender, nonce)`. The hold above begins when this event is
///   produced; before that, queueing is only queueing and reserves no nonce.
/// - **Everything else is a prediction of one particular build.** If that in-flight block is
///   discarded (a competing block takes the height, the payload job is superseded, the process
///   restarts), the sequencer re-applies the transaction to another block — a rebuild at the same
///   height or a later one — against different state. `block_height`, `status` and `receipt.logs`
///   are all recomputed then, and the client is **not** sent a corrected event: the response to
///   this call has already been delivered.
/// - The fields added to `receipt` are all **positions and figures from one particular build**.
///   `transactionIndex`, `cumulativeGasUsed` and each log's `logIndex` say where this transaction
///   sat in the block that was being built; a replay puts it somewhere else, and no corrected event
///   is sent. `gasUsed`, `logsBloom`, `status`, `effectiveGasPrice` and the L1 fee fields are all
///   recomputed on replay too.
/// - `blockHash` is absent and always will be: the block is not sealed when this event is produced,
///   so its header does not exist yet.
/// - Fields being absent altogether means the sequencer did not send them — an op-geth sequencer
///   sends only `logs`.
///
/// Consequently, **do not reconcile on the fields of this event**. Treat it as
/// "accepted, will land", and read the authoritative outcome from
/// `eth_getTransactionReceipt` once the transaction is on chain. In particular a
/// `Success` here can be followed by a failed on-chain receipt if the
/// transaction reverts when replayed against later state.
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreconfTxEvent {
    /// Transaction hash. The one field that is binding — see the type docs.
    pub tx_hash: B256,
    /// Preconfirmation status, as evaluated against the in-flight block.
    ///
    /// **May differ from the eventual on-chain receipt.** A cross-block replay
    /// re-executes against different state, so a `Success` here can end up as a
    /// reverted on-chain receipt (and vice versa). Not a reconciliation source.
    pub status: PreconfStatus,
    /// Optional failure message
    pub reason: String,
    /// **Predicted** L2 block number (hex-encoded quantity).
    ///
    /// Computed as `parent_number + 1` for the block being built when this
    /// preconfirmation was issued. If that block is discarded the transaction
    /// lands in another block, at the same height or a later one, and this
    /// value is never corrected. Use `eth_getTransactionReceipt` for the
    /// authoritative height.
    #[serde(with = "alloy_serde::quantity")]
    pub block_height: u64,
    /// Preconfirmation transaction receipt
    pub receipt: PreconfTxReceipt,
}

/// Preconfirmation status.
///
/// Matches op-geth's 4-variant `PreconfStatus` for cross-client SDK
/// compatibility.
///
/// **Two different things wear this name, and only one of them is this enum.**
/// The queue's own entry status is `Waiting` or `Success` and nothing else —
/// a commitment that ends is removed rather than parked in a terminal state.
/// The wire status here is derived separately, from the EVM execution outcome:
/// `impl From<PreconfReceipt> for PreconfTxEvent` in `mantle_reth_preconf::rpc`
/// maps `receipt.status` to `Success` / `Failed`, and the handler's deadline
/// arm builds `Timeout`. So `Failed` has no queue counterpart to map from, but
/// it is still a status clients see.
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum PreconfStatus {
    /// EVM apply succeeded in the build that issued this event. Like every
    /// field but `tx_hash`, a prediction of that one build rather than
    /// canonical inclusion — see the notes on this type.
    #[serde(rename = "success")]
    Success,
    /// EVM apply reverted or halted in the build that issued this event: the
    /// transaction executed and produced a receipt, so this is an outcome
    /// rather than a refusal. Carries the same build-scoped caveat as
    /// `Success`.
    ///
    /// **Narrower than op-geth's `failed`, deliberately.** The two agree
    /// everywhere else: an admission refusal (base fee, funds, tx type) is a
    /// JSON-RPC error on both, a revert is `Failed` on both, an expired
    /// deadline is `Timeout` on both. They differ once the builder has the
    /// transaction and cannot fit it: op-geth reports that as `failed` with
    /// `ErrPreconfBlockFull` in the reason, while this node answers the
    /// JSON-RPC call with an error — `PreconfError::BlockGasBudgetExceeded` and
    /// its DA counterparts leave through the handler's `Some(Ok(Err(err)))`
    /// arm, which sends no event at all.
    ///
    /// So `Failed` from this node always means the transaction executed and is
    /// on chain. From op-geth it may also mean it never ran.
    #[serde(rename = "failed")]
    Failed,
    /// Client-side deadline elapsed (`preconf_timeout`); tx NOT on chain.
    #[serde(rename = "timeout")]
    Timeout,
    /// Preconfirmation is still waiting on the builder.
    ///
    /// **Never sent by this node.** `eth_sendRawTransactionWithPreconf` only
    /// answers once the commitment has ended, so the client sees one of the
    /// three above. Carried for op-geth wire compatibility, and so a client
    /// deserialising another implementation's event does not fail on it.
    #[serde(rename = "waiting")]
    Waiting,
}

/// Preconfirmation transaction receipt.
///
/// `logs` is `Option` rather than a plain `Vec` so absence semantics
/// can be expressed on the wire: `null` when no EVM apply happened,
/// `[]` when apply happened but emitted no logs. SDKs treat both as
/// "no logs" but the wire shape preserves the distinction.
///
/// This node sends `null` only on `Timeout`; it answers a builder refusal with
/// a JSON-RPC error rather than an event (see [`PreconfStatus::Failed`]). An
/// event deserialised from an op-geth sequencer can carry `null` on `failed`
/// as well.
///
/// Apart from `logs`, every scalar field is `Option` and omitted when absent;
/// `l1_fields` is a flattened struct whose own fields are each `Option` and
/// each omitted individually. An absent field means the sequencer did not send
/// one — an op-geth sequencer sends only `logs` — so a forwarding reth node
/// reproduces its response byte for byte. A zero would be a number this node
/// invented; absence is the honest answer.
#[derive(Debug, Clone, Eq, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreconfTxReceipt {
    /// Event logs, echoed verbatim from the sequencer.
    ///
    /// Modeled as `Option` so the sequencer's exact JSON shape round-trips. An op-geth sequencer
    /// emits `"logs": null` for a reverted tx (Go nil slice) and `"logs": []` / `[..]` otherwise.
    /// A plain `Vec<PreconfLog>` with `#[serde(default)]` both rejected an explicit `null` on the
    /// wire (`invalid type: null, expected a sequence`) *and* would re-serialize an empty result
    /// as `[]`, diverging from geth. `Option<Vec<_>>` deserializes null→None and re-serializes
    /// None→null, so a forwarding reth node returns byte-identical shape to the geth sequencer.
    /// The `null` / `[]` distinction is the one described on the type above.
    ///
    /// Like every other field of [`PreconfTxEvent`] except `tx_hash`, these are
    /// the logs of one particular in-flight execution. A cross-block replay
    /// re-executes against different state and can emit different logs, with no
    /// corrected event sent. Read `eth_getTransactionReceipt` to reconcile.
    #[serde(default)]
    pub logs: Option<Vec<PreconfLog>>,

    /// EVM status — `0x1` on success, `0x0` on revert or halt.
    ///
    /// Not to be confused with [`PreconfTxEvent::status`], which is the
    /// preconfirmation's own four-state outcome.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub status: Option<u64>,
    /// Gas this transaction alone used, after the post-exec refund — the same
    /// figure `eth_getTransactionReceipt` reports.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub gas_used: Option<u64>,
    /// Block gas used through this transaction, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub cumulative_gas_used: Option<u64>,
    /// This transaction's index in the block being built.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub transaction_index: Option<u64>,
    /// Bloom over this transaction's logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs_bloom: Option<Bloom>,
    /// EIP-2718 transaction type byte.
    #[serde(
        default,
        rename = "type",
        skip_serializing_if = "Option::is_none",
        with = "alloy_serde::quantity::opt"
    )]
    pub tx_type: Option<u64>,
    /// Sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<Address>,
    /// Recipient — absent for a creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<Address>,
    /// Address a creation deployed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_address: Option<Address>,
    /// What this transaction paid per unit of gas.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub effective_gas_price: Option<u128>,
    /// The eleven L1 fee fields, flattened so their shape matches
    /// `eth_getTransactionReceipt` exactly. Every field inside is `Option` and
    /// omitted when the fork that introduced it is not active, so an op-geth
    /// sequencer's response is unaffected.
    ///
    /// The type also carries `opGasRefund`, `depositNonce` and
    /// `depositReceiptVersion`. None of the three is ever set here — a preconf
    /// transaction can never be a deposit, and `opGasRefund` is left unset for
    /// the reason given at its `OpReceiptFieldsBuilder` call site in
    /// `apply_preconf_with_da` — so all three stay absent from the wire.
    #[serde(flatten)]
    pub l1_fields: op_alloy_rpc_types::OpTransactionReceiptFields,
}

/// Preconfirmation log entry
#[derive(Debug, Clone, Eq, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreconfLog {
    /// Log address
    pub address: Address,
    /// Log topics
    pub topics: Vec<B256>,
    /// Log data
    pub data: Bytes,
    /// Number of the block being built when this log was emitted.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub block_number: Option<u64>,
    /// Timestamp of the block being built.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub block_timestamp: Option<u64>,
    /// Hash of the transaction that emitted this log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_hash: Option<B256>,
    /// Index of that transaction in the block being built.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub transaction_index: Option<u64>,
    /// This log's index across the whole block being built.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "alloy_serde::quantity::opt")]
    pub log_index: Option<u64>,
    /// Geth compatibility field — always `false` here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

// ─── Preconf handler indirection ─────────────────────────────────────────────

/// Dyn-safe entry point for the local preconf handler.
///
/// The concrete implementation in `mantle-reth-preconf::rpc::PreconfRpcHandler`
/// is generic over the pool and the state provider; this trait erases those
/// generics so `MantleRpcExt` can hold an `Option<Arc<dyn DynPreconfHandler>>`
/// without becoming generic itself.
///
/// Returning a `PreconfTxEvent` (the existing wire type) keeps the RPC trait
/// signature unchanged — clients see the same response shape regardless of
/// whether the node is acting as a sequencer (local handler) or a follower
/// (forwarding to an upstream sequencer).
#[async_trait]
pub trait DynPreconfHandler: Send + Sync + std::fmt::Debug {
    /// Process a raw transaction submission and return the preconf event.
    async fn handle(&self, bytes: Bytes) -> RpcResult<PreconfTxEvent>;
}
