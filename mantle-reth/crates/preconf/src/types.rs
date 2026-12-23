//! Common types shared across preconf modules.

use alloy_primitives::{Address, Bloom, Bytes, Log, TxHash, U256};
use op_alloy_rpc_types::OpTransactionReceiptFields;
use serde::{Deserialize, Serialize};

/// Preconfirmation status — matches the wire-layer `PreconfStatus` exposed
/// by `mantle-reth-rpc-ext`.
///
/// A queued entry is in exactly one of two states, and the only transition is
/// `Waiting → Success` (a CAS on `status == Waiting`; from anything else
/// `PreconfTxSet::mark_succeeded` returns `MarkError::IllegalTransition`).
/// `reset_success_to_waiting` is the one move back.
///
/// ```text
/// [push] → Waiting ──→ Success   (applied to an in-flight builder; EVM
///                                 revert / halt lands here too, carrying
///                                 `status = false`, matching op-geth)
/// ```
///
/// **There is no failure state.** A commitment that cannot be honoured is
/// removed and its client told why, in one operation
/// (`PreconfTxSet::complete_failure`). An entry's presence means it is live;
/// the reason it ended lives in the `PreconfError` the client received.
///
/// **`Success` is not terminal either**: an entry still in the fifo means
/// "applied to an in-flight builder whose block was never canon'd" — the
/// `PayloadJob` prologue's canon-forward (`sync_fifo_forward_to_head` →
/// `PreconfTxSet::forward_all`) drops it once the sender's nonce moves past. Stale
/// `Success` entries are reset to `Waiting` and replayed against the new
/// builder: a receipt has gone out, and the node makes a best effort to land it. The
/// presence of the entry is the "in-flight, not canon" flag; no separate
/// variant is needed.
///
/// **Not the wire-layer `Failed`** — `mantle-reth-rpc-ext::PreconfStatus` also
/// has a `Failed`, meaning `receipt.status == false` (revert / halt), where the
/// tx **is** on chain. The RPC handler derives it from `PreconfReceipt.status`,
/// not from this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PreconfStatus {
    /// Awaiting builder apply.
    #[serde(rename = "waiting")]
    Waiting,
    /// Builder apply succeeded; receipt available.
    #[serde(rename = "success")]
    Success,
}

/// Origin of a preconf entry in the fifo. Determines which pre-apply
/// gates apply during dispatch.
///
/// - `Rpc` — pushed by the RPC handler on behalf of an active client session. Subject to the
///   deadline and per-block gas budget gates so the client's SLA and server budget are both
///   honored.
/// - `Replay` — pushed to fulfill a commitment the sequencer has already promised to a client.
///   Covers two triggers:
///     - **Startup journal replay** (`restore_preconf_state`) — commitments persisted before a
///       crash.
///     - **Reorg reinject** — the canonical-state handler puts back every commitment the reverted
///       chain carried. Only a build on the canonical chain executes it (`ReplayParentCheck` in
///       `builder::payload_builder`). Whether a hash is one is asked of the claim registry
///       (`Commitments::is_tracked`, i.e. "a `Success` receipt for this hash already went out")
///       rather than of the journal: the journal's notion of a finished commitment is "canonical
///       once", which is exactly what a reorg undoes.
///
///   In both cases a receipt has gone out, and the node makes a best effort to land the
///   transaction, so these entries **bypass** the deadline and per-block gas budget gates. They
///   remain subject to the status / dedup gates and the underlying block gas limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreconfSource {
    /// Live RPC submission — subject to all pre-apply gates.
    Rpc,
    /// Replay of a previously-promised commitment (startup journal
    /// restore or pool reorg reinject). Bypasses deadline and
    /// gas-budget gates, which would otherwise end a promised tx.
    Replay,
}

/// Receipt produced by builder apply; mirrored to the wire-layer
/// `PreconfTxReceipt` exposed by `mantle-reth-rpc-ext`.
///
/// Conversion to the public wire format happens at the RPC handler boundary
/// to keep this crate free of jsonrpsee dependencies.
///
/// **This is a snapshot of one particular in-flight build, not a record of what
/// landed.** `block_height` is the *predicted* height (`parent + 1`, computed at
/// build start), and `status` / `gas_used` / `logs` come from executing against
/// that build's state. If the block is discarded, the replay path re-executes
/// the tx against a later block — every field except `tx_hash` can differ, and
/// no corrected receipt reaches the client because the responder is single-use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreconfReceipt {
    /// Transaction hash.
    pub tx_hash: TxHash,
    /// Predicted L2 block number — set by builder when applying.
    pub block_height: u64,
    /// Whether execution succeeded (status == 1).
    pub status: bool,
    /// Logs, read off the receipt the executor built for this transaction —
    /// the same object that gets sealed into the block.
    pub logs: Vec<Log>,
    /// Gas this transaction alone used, after the post-exec refund. The same
    /// figure the sealed receipt's cumulative total is built from, and the
    /// same one `eth_getTransactionReceipt` reports.
    pub gas_used: u64,
    /// Optional revert / halt reason — empty on success.
    pub reason: String,
    /// Raw revert return data — used by RPC handler to abi-decode the revert
    /// reason matching op-geth's `abi.UnpackRevert` behavior.
    pub revert_data: Bytes,
    /// This transaction's index in the block being built.
    pub tx_index: u64,
    /// Block gas used through this transaction, inclusive.
    pub cumulative_gas_used: u64,
    /// Bloom over this transaction's logs.
    pub logs_bloom: Bloom,
    /// How many logs the block emitted before this transaction — the
    /// `logIndex` its first log carries.
    pub log_index_base: u64,
    /// EIP-2718 transaction type byte.
    pub tx_type: u8,
    /// Sender.
    pub from: Address,
    /// Recipient — `None` for a creation.
    pub to: Option<Address>,
    /// Address a creation deployed to, `None` otherwise.
    pub contract_address: Option<Address>,
    /// What this transaction paid per unit of gas.
    pub effective_gas_price: u128,
    /// Timestamp of the block being built — what this transaction's logs
    /// report as their `blockTimestamp`.
    pub block_timestamp: u64,
    /// L1 fee fields, built by the same `OpReceiptFieldsBuilder` that backs
    /// `eth_getTransactionReceipt`.
    pub l1_fields: OpTransactionReceiptFields,
}

/// Result of [`crate::preconf_tx_set::PreconfTxSet::push_if_absent`].
///
/// `push_if_absent` is the single source of truth for fifo membership
/// invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushResult {
    /// New entry created and broadcast notified.
    Inserted,
    /// Same hash already present — idempotent no-op. Every entry in the queue
    /// is live, so there is never one to reopen.
    AlreadyExists,
    /// Different hash but same (sender, nonce), and the incumbent is still
    /// live — blocks the replacement attempt (carrying the existing hash so
    /// callers can inspect / log it).
    ConflictActive(TxHash),
}

/// Errors returned by the `Waiting`-source transitions —
/// `PreconfTxSet::mark_succeeded` / `complete_failure` — and by
/// `reset_success_to_waiting`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MarkError {
    /// Entry no longer present — safe to ignore: whatever ended the commitment
    /// answered its client on the way out.
    #[error("entry not found")]
    NotFound,
    /// The entry is not in the status this transition requires as its source.
    /// Typical race: the RPC handler's deadline fires the same instant the
    /// builder commits. Whichever loses gets this error; the caller logs but
    /// does not panic.
    #[error("illegal transition from {0:?}")]
    IllegalTransition(PreconfStatus),
}

/// Top-level preconf error returned to RPC clients.
///
/// Maps to `PreconfTxEvent.status + reason` at the wire layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreconfError {
    /// Whitelist check failed — tx (from, to) does not match preconf eligibility.
    #[error("transaction is not preconf eligible (whitelist miss)")]
    NotPreconfEligible,
    /// Nonce gap — tx nonce > pool's pending nonce for sender.
    ///
    /// **Client-visible behavioral choice**: when a client submits a tx
    /// whose nonce skips ahead of the pool's pending nonce, the RPC
    /// handler rejects synchronously with this error rather than
    /// admitting the tx into the pool's queued sub-pool. Clients are
    /// expected to resend in nonce order after observing this code.
    ///
    /// Rationale: admitting the tx and letting later promotions silently
    /// lift it into a preconf commitment hides the failure from the
    /// client — they would see a generic timeout while the tx still
    /// lands on chain, defeating the preconf contract. Surfacing the
    /// gap immediately keeps the client's view and the chain's view in
    /// sync, at the cost of requiring SDKs to handle this error code
    /// explicitly.
    #[error("nonce gap: tx nonce {tx_nonce} > pending nonce {pending_nonce}")]
    NonceGap {
        /// Sender's tx nonce.
        tx_nonce: u64,
        /// Pool's reported pending nonce for the sender.
        pending_nonce: u64,
    },
    /// The sender cannot pay for the transaction.
    ///
    /// Raised by the builder, from the EVM's own refusal — see
    /// [`crate::apply::BuilderRejected`]. The queue does not pre-empt it: what
    /// a sender can afford depends on what the block being built has already
    /// done to its balance, and summing queued costs against canonical state
    /// reads low when that block has spent and high when it has credited.
    /// A journal-replayed entry carries no cost figure to sum in the first
    /// place.
    ///
    /// The message still names a cumulative cost. That is the wording clients
    /// already parse, kept verbatim so the same fact reads the same way
    /// whichever stage reports it.
    #[error(
        "insufficient funds: sender balance {balance} < required {required} \
         (cumulative cost across the sender's pending txs)"
    )]
    InsufficientFunds {
        /// The sender's balance as the block being built had left it.
        balance: U256,
        /// What paying for this transaction would have required.
        required: U256,
    },
    /// Pool rejected the transaction (validator error / underpriced / etc.).
    #[error("pool rejected: {0}")]
    PoolRejected(String),
    /// The EVM refused the transaction for a reason with no name of its own
    /// here — see [`crate::apply::BuilderRejected`]. The refusals that *do*
    /// have one (funds, base fee) arrive as those variants instead, so a
    /// client is told the same thing whichever stage caught it.
    #[error("builder rejected: {0}")]
    BuilderRejected(String),
    /// A commitment whose receipt was already returned could not be landed: the
    /// apply was rejected by the EVM, so the `(sender, nonce)` was released.
    ///
    /// Distinct from [`Self::BuilderRejected`], which reports the same class of
    /// apply failure on a live RPC submission — one the client is still waiting
    /// on and can simply retry. This one says a promise already made cannot be
    /// kept. There is no retry, and only capacity is checked before apply; an
    /// EVM rejection that could clear in a later block (base fee, balance,
    /// nonce ahead of the chain) also ends here. See
    /// `builder::dispatch::apply_one_preconf`.
    ///
    /// Never sent to a client: only a replayed entry ends this way, and nobody
    /// is waiting on it. The `COMMITMENT BROKEN` log and
    /// `preconf.tx.commitment_broken_total` are what record the breach.
    #[error(
        "preconf commitment cannot be honored: apply was rejected after the receipt was returned"
    )]
    CommitmentBroken,
    /// Cumulative preconf gas budget for the current block has been
    /// exhausted — caller may retry once the next block opens.
    #[error(
        "preconf block gas budget exhausted: used {used} of preconf_max_gas_per_block {max}; \
         tx gas limit {limit}"
    )]
    BlockGasBudgetExceeded {
        /// Configured `preconf_max_gas_per_block`.
        max: u64,
        /// Gas already committed to the preconf path in the current block.
        used: u64,
        /// Tx's gas limit that would have pushed `used` past `max`.
        limit: u64,
    },
    /// The preconf tx's estimated data-availability (DA) footprint would
    /// push the in-flight block past a DA limit (per-tx, per-block, or the
    /// post-Jovian footprint-gas bound). Rejected **before** touching the
    /// builder, so the tx is never applied to a block that limit forbids.
    ///
    /// The per-tx and per-block byte limits are runtime sequencer policy
    /// (`OpDAConfig`, adjustable with `miner_setMaxDASize`): a block over them
    /// is still valid. Only the post-Jovian footprint bound is a consensus
    /// rule, past which the sealed block fails validation. Unlike
    /// [`Self::BlockGasBudgetExceeded`] (an operator-hardening budget bypassed
    /// by `Replay`-sourced entries), every DA limit is enforced for **all**
    /// sources. The commitment ends here; a resubmit in a later slot (with DA
    /// headroom) is a fresh one.
    #[error("preconf tx exceeds DA limit: tx DA {tx_da} bytes, {used} already used, limit {limit}")]
    DaLimitExceeded {
        /// DA bytes already committed to the in-flight block.
        used: u64,
        /// This tx's estimated DA footprint.
        tx_da: u64,
        /// The DA bound that would be exceeded (per-tx / per-block bytes,
        /// or the post-Jovian footprint-gas bound, whichever fired).
        limit: u64,
    },
    /// The sender's nonce has moved past this transaction, so it can never be
    /// applied.
    ///
    /// The queue drops an entry once the chain shows its sender at a higher
    /// nonce. Not the same as "this transaction landed" — a *different*
    /// transaction taking the nonce drops it just the same, and the queue
    /// cannot tell which. Either way nothing is left to wait for, and saying so
    /// beats a closed channel, which is indistinguishable from a bug.
    #[error("sender nonce has advanced past {tx_nonce}; this transaction can no longer be applied")]
    NonceSuperseded {
        /// The nonce this transaction was signed for.
        tx_nonce: u64,
    },
    /// The same hash is already in the queue with someone waiting on it.
    #[error("a preconf request is already in progress for this hash")]
    AlreadyInProgress,
    /// A *different* transaction holds this `(sender, nonce)`, and it is past
    /// the point where it can be replaced.
    ///
    /// Distinct from [`Self::AlreadyInProgress`], which is the same hash
    /// arriving twice. The `pool rejected:` prefix is carried on purpose: the
    /// wording is what clients already parse.
    #[error("pool rejected: cannot replace active preconf commitment for the same (sender, nonce)")]
    ReplaceActiveCommitment,
    /// An **ordinary** transaction already took this `(sender, nonce)` in the
    /// block being built — no preconfirmation is involved.
    ///
    /// Split out from [`Self::ReplaceActiveCommitment`] because that wording
    /// names a commitment. The way to reach this one is the sender's own pool
    /// transaction: the builder's pool arm executes it, stages it in the queue
    /// and records an `Announced` claim, which is a commitment record in the
    /// bookkeeping sense only — no client is parked on it and none was told.
    /// The older message sent whoever read it hunting for a preconfirmation
    /// that does not exist.
    ///
    /// Keeps the `pool rejected:` prefix for the same reason the variant above
    /// does.
    #[error(
        "pool rejected: (sender, nonce) already used by a transaction in the block being built"
    )]
    NonceUsedByExecutedTx,
    /// The transaction's own `gas_limit` exceeds `preconf_max_gas_per_tx`, the
    /// operator's per-transaction ceiling for the preconf fast path.
    ///
    /// Applied before anything is recorded, so no transaction is ever both
    /// `Eligible` and over the cap.
    #[error(
        "preconf gas limit exceeded: tx gas limit {gas_limit} exceeds preconf_max_gas_per_tx {max}"
    )]
    PreconfGasLimitExceeded {
        /// Configured `preconf_max_gas_per_tx`.
        max: u64,
        /// The transaction's own gas limit.
        gas_limit: u64,
    },
    /// The transaction's type is not accepted on the preconf path.
    ///
    /// Only `Legacy` (0x00), `EIP-2930` (0x01) and `EIP-1559` (0x02) are. The
    /// three refusals differ in why:
    ///
    /// * **EIP-7702 (0x04)** — a *delegation-setting* transaction. Refusing it keeps every
    ///   authorization list off this path, which is what lets the preconf queue skip the pool's
    ///   `AuthorityReserved` accounting entirely (that rule needs to see an authority's in-flight
    ///   transactions, which live in the pool this path deliberately never reads). **Using** an
    ///   already-delegated account is untouched: calling one, and sending an ordinary transaction
    ///   from one, are both plain 0x02 transactions.
    /// * **EIP-4844 (0x03)** — blob transactions are not part of the OP stack's user surface; the
    ///   pool validator refuses them too. Stating it here moves the refusal earlier and gives it a
    ///   name.
    /// * **Deposit (0x7E) / `PostExec` (0x7D)** — system transactions, never user-submitted. They
    ///   cannot in fact be decoded from an RPC submission, so this arm is unreachable for them; it
    ///   exists so the accepted set is stated positively rather than inferred from what happens not
    ///   to decode.
    ///
    /// Pinned by `preconf_error_display_wording_is_stable`.
    #[error("unsupported transaction type for preconf: 0x{ty:02x}")]
    UnsupportedTxType {
        /// EIP-2718 type byte of the refused transaction.
        ty: u8,
    },
    /// The preconf queue is at its configured entry or byte ceiling.
    ///
    /// Both ceilings are the transaction pool's own — see
    /// [`capacity_from_pool_config`](crate::admission::capacity_from_pool_config).
    ///
    /// **Refused rather than evicted**, unlike the pool: every entry in this
    /// queue is a commitment awaiting settlement, so there is no "worst" one to
    /// discard. Callers should back off and retry.
    ///
    /// Worded as the pool words a full pool, so "no room" reads the same
    /// whichever channel the client used. Which ceiling fired is in the fields,
    /// for logs and tests.
    #[error("txpool is full")]
    QueueFull {
        /// Current occupancy in `unit`.
        in_use: u64,
        /// Configured ceiling in `unit`.
        capacity: u64,
        /// Which ceiling fired — `"entries"`, `"bytes"` or `"gas"`.
        unit: &'static str,
    },
    /// The sender already holds its maximum number of in-flight preconf
    /// entries (`PoolConfig::max_account_slots`).
    ///
    /// Per-sender rather than global, so one sender cannot crowd out the queue.
    ///
    /// The pool answers its own per-sender ceiling with `txpool is full` as
    /// well; matching it keeps the two channels indistinguishable to a client.
    #[error("txpool is full")]
    AccountSlotsFull {
        /// `Waiting` entries this sender currently holds.
        in_use: u64,
        /// Configured per-sender ceiling.
        max: u64,
    },
    /// The transaction's fee cap is below the base fee of the block being built,
    /// so it cannot execute in it.
    ///
    /// Raised by the builder, from the EVM's own refusal — see
    /// [`crate::apply::BuilderRejected`]. The queue does not pre-empt it,
    /// because only the EVM knows which block the transaction is being measured
    /// against: between payload jobs the newest base fee the queue has seen
    /// belongs to the block already sealed, and the two differ by up to a full
    /// EIP-1559 adjustment — 12.5% at Mantle's denominator of 8, enough to
    /// refuse a transaction that would have executed perfectly well.
    ///
    /// The transaction pool would park such a transaction in its `BaseFee`
    /// sub-pool and promote it if the base fee later fell. This path has no
    /// parking: the client is told, so it can raise its cap rather than wait
    /// out `preconf_timeout` for a transaction that was never a candidate.
    #[error("max fee per gas {tx_max_fee} is below the block base fee {base_fee}")]
    BaseFeeTooLow {
        /// The transaction's `max_fee_per_gas`.
        tx_max_fee: u128,
        /// Base fee of the block being built.
        base_fee: u64,
    },
    /// The sender's account carries an EIP-7702 delegation, and it already holds
    /// its maximum number of in-flight preconf entries for a delegated account.
    ///
    /// Distinct from [`Self::AccountSlotsFull`] and much tighter (one, by
    /// default): a delegated account can re-delegate, which changes what every
    /// queued transaction of its own would execute. Bounding how many can be
    /// in flight bounds the blast radius. Mirrors the transaction pool's
    /// `check_delegation_limit`, using the same `max_inflight_delegated_slot_limit`
    /// — down to the wording it refuses with.
    #[error("in-flight transaction limit reached for delegated accounts")]
    DelegatedInflightLimit {
        /// `Waiting` entries this sender currently holds.
        in_use: u64,
        /// Configured ceiling for delegated accounts.
        max: u64,
    },
    /// Server-side timeout — receipt did not arrive within `preconf_timeout`.
    #[error("preconf timeout after {timeout_ms}ms")]
    Timeout {
        /// Configured timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Catch-all for unexpected internal errors.
    #[error("internal: {0}")]
    Internal(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression guard: the serde tag names for `PreconfStatus` are the wire
    /// format seen by RPC clients. Any accidental case / spelling change
    /// silently breaks SDKs — pin the exact strings here.
    #[test]
    fn preconf_status_serde_wire_format() {
        for (status, expected) in
            [(PreconfStatus::Waiting, "\"waiting\""), (PreconfStatus::Success, "\"success\"")]
        {
            let s = serde_json::to_string(&status).unwrap();
            assert_eq!(s, expected, "wire format for {status:?} changed");
            let round: PreconfStatus = serde_json::from_str(&s).unwrap();
            assert_eq!(round, status);
        }
    }

    /// The Display strings for user-facing error variants are part of the
    /// public wire contract — SDKs may parse them (e.g. the exact
    /// "nonce gap: tx nonce N > pending nonce M" wording). Pin them to catch
    /// accidental rewording.
    ///
    /// Where `eth_sendRawTransaction` refuses the same condition, the wording
    /// here is **its** wording, so a client sees one answer whichever channel it
    /// used. The exceptions are the conditions that path does not refuse at all
    /// — it parks the transaction and the client waits — which have no wording
    /// to borrow. Those are marked below.
    #[test]
    fn preconf_error_display_wording_is_stable() {
        // --- conditions only this path has ---------------------------------
        assert_eq!(
            PreconfError::Timeout { timeout_ms: 200 }.to_string(),
            "preconf timeout after 200ms",
        );
        assert_eq!(
            PreconfError::BlockGasBudgetExceeded {
                max: 6_000_000,
                used: 5_500_000,
                limit: 800_000,
            }
            .to_string(),
            "preconf block gas budget exhausted: used 5500000 of preconf_max_gas_per_block \
             6000000; tx gas limit 800000",
        );
        assert_eq!(
            PreconfError::NotPreconfEligible.to_string(),
            "transaction is not preconf eligible (whitelist miss)",
        );
        assert_eq!(
            PreconfError::DaLimitExceeded { used: 1_000, tx_da: 500, limit: 1_200 }.to_string(),
            "preconf tx exceeds DA limit: tx DA 500 bytes, 1000 already used, limit 1200",
        );
        assert_eq!(
            PreconfError::UnsupportedTxType { ty: 0x04 }.to_string(),
            "unsupported transaction type for preconf: 0x04",
        );
        assert_eq!(
            PreconfError::ReplaceActiveCommitment.to_string(),
            "pool rejected: cannot replace active preconf commitment for the same (sender, nonce)",
        );
        // The same refusal when no preconfirmation is involved — the sender's
        // own pool transaction already executed on the nonce. Both keep the
        // `pool rejected:` prefix clients parse; only the clause after it says
        // which situation this is.
        assert_eq!(
            PreconfError::NonceUsedByExecutedTx.to_string(),
            "pool rejected: (sender, nonce) already used by a transaction in the block being built",
        );

        // --- borrowed from `eth_sendRawTransaction` ------------------------
        //
        // Three conditions, one string, exactly as on the ordinary path: it
        // answers a full pool, a full per-sender quota and a full byte budget
        // with the same sentence. The fields say which fired; the wire does
        // not, and did not before either.
        for full in [
            PreconfError::QueueFull { in_use: 10_000, capacity: 10_000, unit: "entries" },
            PreconfError::QueueFull { in_use: 1 << 20, capacity: 1 << 20, unit: "bytes" },
            PreconfError::AccountSlotsFull { in_use: 16, max: 16 },
        ] {
            assert_eq!(full.to_string(), "txpool is full", "{full:?}");
        }
        assert_eq!(
            PreconfError::DelegatedInflightLimit { in_use: 1, max: 1 }.to_string(),
            "in-flight transaction limit reached for delegated accounts",
        );

        // --- no wording to borrow ------------------------------------------
        //
        // The ordinary path parks these rather than refusing them, so there is
        // no ordinary answer to match. Preconf refuses because it cannot park:
        // a commitment it cannot honour now is one the client would otherwise
        // wait out the whole timeout for.
        assert_eq!(
            PreconfError::BaseFeeTooLow { tx_max_fee: 500_000_000, base_fee: 1_000_000_000 }
                .to_string(),
            "max fee per gas 500000000 is below the block base fee 1000000000",
        );
        assert_eq!(
            PreconfError::NonceGap { tx_nonce: 85, pending_nonce: 75 }.to_string(),
            "nonce gap: tx nonce 85 > pending nonce 75",
        );
        assert_eq!(
            PreconfError::InsufficientFunds { balance: U256::from(100), required: U256::from(150) }
                .to_string(),
            "insufficient funds: sender balance 100 < required 150 \
             (cumulative cost across the sender's pending txs)",
        );
    }

    /// `PreconfReceipt`'s `PartialEq` is byte-equal at the field
    /// level, not derived semantically. This test locks the field set
    /// so a future field addition without updating the wire mapper
    /// surfaces as a compile error (missing field literal below), and
    /// each field participates in equality (a differing value on any
    /// one field must make the two receipts distinct).
    #[test]
    fn preconf_receipt_field_level_diff_participates_in_partialeq() {
        use alloy_primitives::{Address, B256, Bloom, Bytes, Log, LogData};

        // Reference construction — every field explicitly named so a
        // struct-shape change (new / removed field) forces update.
        let base = PreconfReceipt {
            tx_hash: B256::from([1; 32]),
            block_height: 100,
            status: true,
            logs: vec![Log {
                address: Address::from([2; 20]),
                data: LogData::new_unchecked(vec![B256::from([3; 32])], Bytes::from(vec![4, 5, 6])),
            }],
            gas_used: 21_000,
            reason: String::new(),
            revert_data: Bytes::new(),
            tx_index: 3,
            cumulative_gas_used: 95_000,
            logs_bloom: Bloom::with_last_byte(1),
            log_index_base: 5,
            tx_type: 2,
            from: Address::from([7; 20]),
            to: Some(Address::from([8; 20])),
            contract_address: None,
            effective_gas_price: 1_500,
            block_timestamp: 1_700_000_000,
            l1_fields: OpTransactionReceiptFields::default(),
        };
        assert_eq!(base, base.clone(), "identical clone equals base");

        // Each field diverging in isolation makes the receipt unequal.
        let mut r = base.clone();
        r.tx_hash = B256::ZERO;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.block_height = 101;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.status = false;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.logs.clear();
        assert_ne!(r, base);

        let mut r = base.clone();
        r.gas_used = 22_000;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.reason = "revert".to_string();
        assert_ne!(r, base);

        let mut r = base.clone();
        r.revert_data = Bytes::from(vec![0xff]);
        assert_ne!(r, base);

        let mut r = base.clone();
        r.tx_index = 4;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.cumulative_gas_used = 96_000;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.logs_bloom = Bloom::ZERO;
        assert_ne!(r, base);

        let mut r = base.clone();
        r.log_index_base = 6;
        assert_ne!(r, base);
    }
}
