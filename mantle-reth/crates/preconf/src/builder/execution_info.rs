//! What the build loop has executed so far, and how much of it has been
//! accounted for.

use std::{
    collections::{HashMap, HashSet},
    ops::{Deref, DerefMut},
};

use alloy_consensus::transaction::Recovered;
use alloy_primitives::{Address, TxHash};
use mantle_reth_block_size::{BlockSizeBudget, RawSizeAdmission};
use reth_optimism_payload_builder::builder::ExecutionInfo as OpExecutionInfo;
use reth_optimism_primitives::OpTransaction;
use reth_primitives_traits::SignedTransaction;

use crate::preconf_tx_set::PreconfTxSet;

/// Whether this transaction's nonce field is its sender's account nonce.
///
/// Deposits and the post-execution transaction are not. Both advance the
/// sender's account nonce when they execute, but neither carries the
/// resulting value: `TxDeposit::nonce()` returns a hard `0`, and the
/// post-execution transaction is synthesised with `Address::ZERO` as its
/// signer. They are counted rather than read — recording the `0` they report
/// would put a sender sitting at nonce 50 down as next-at-1.
pub(crate) fn carries_its_senders_nonce<T: OpTransaction>(tx: &T) -> bool {
    !tx.is_deposit() && tx.as_post_exec().is_none()
}

/// Record a transaction the block executor has committed: into the block's
/// running tally, and into the account view the admission path reads.
///
/// Both together, because an account view that lags the block by one
/// transaction is a nonce gap refused to a transaction that was in order.
/// Every execution goes through here for that reason; nothing in the type
/// system enforces it.
pub(crate) fn record_executed<T: SignedTransaction + OpTransaction>(
    info: &mut ExecutionInfo<T>,
    fifo: &PreconfTxSet,
    tx: Recovered<T>,
) {
    let signer = tx.signer();
    if carries_its_senders_nonce(tx.inner()) {
        fifo.observe_executed(signer, tx.nonce());
    } else {
        fifo.observe_nonceless(signer);
    }

    info.record(tx);
}

/// The upstream execution counters, plus what slicing a block needs on top.
///
/// Transactions are kept whole rather than as encodings: assembling a slice
/// header reuses the same block assembler the final seal does, and that roots
/// consensus transactions. The wire encoding is taken from them on demand.
///
/// Receipts are not kept here at all. The block executor already accumulates
/// them and hands them out through `BlockExecutor::receipts`, so a second copy
/// would only be a pair that can fall out of step.
#[derive(Debug)]
pub struct ExecutionInfo<T> {
    /// The upstream counters. The one place block totals live — do not shadow
    /// gas or DA with a second tally here.
    pub inner: OpExecutionInfo,

    executed: Vec<Recovered<T>>,
    executed_sender_nonces: HashMap<Address, u64>,
    published_upto: usize,
    pruned_upto: usize,
    /// Distinct pool hashes skipped for RLP headroom in this build, across snapshots.
    block_rlp_full_skipped: HashSet<TxHash>,
}

impl<T> Default for ExecutionInfo<T> {
    fn default() -> Self {
        Self {
            inner: OpExecutionInfo::default(),
            executed: Vec::new(),
            executed_sender_nonces: HashMap::new(),
            published_upto: 0,
            pruned_upto: 0,
            block_rlp_full_skipped: HashSet::new(),
        }
    }
}

impl<T> ExecutionInfo<T> {
    /// Build with a constructed block-size budget.
    ///
    /// `Default` leaves the budget disabled, which is correct for a pre-Osaka
    /// or non-Mantle chain but silently removes the size bound everywhere
    /// else. Callers on the build path must go through here.
    pub fn with_block_size(block_size: BlockSizeBudget) -> Self {
        Self { inner: OpExecutionInfo { block_size, ..OpExecutionInfo::new() }, ..Self::default() }
    }
}

impl<T> ExecutionInfo<T> {
    /// Check the pool candidate against this block's RLP budget and record skips.
    ///
    /// A too-large transaction cannot fit any block. A full block can clear
    /// next slot; count each skipped hash once here even when slice snapshots
    /// repeatedly offer it. The admission verdict itself is never cached.
    pub(crate) fn pool_rlp_admission(
        &mut self,
        hash: TxHash,
        tx_rlp_length: usize,
        sdm_refund_possible: bool,
    ) -> RawSizeAdmission {
        let admission = self.block_size.admission(tx_rlp_length, sdm_refund_possible);
        match admission {
            RawSizeAdmission::TooLarge => {
                metrics::counter!("preconf.build.tx_exceeds_block_rlp_total").increment(1);
            }
            RawSizeAdmission::BlockFull if self.block_rlp_full_skipped.insert(hash) => {
                metrics::counter!("preconf.build.block_rlp_full_skipped_total").increment(1);
            }
            RawSizeAdmission::BlockFull | RawSizeAdmission::Fits => {}
        }
        admission
    }
}

impl<T> Deref for ExecutionInfo<T> {
    type Target = OpExecutionInfo;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T> DerefMut for ExecutionInfo<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<T: SignedTransaction + OpTransaction> ExecutionInfo<T> {
    /// Record a transaction the block executor has committed.
    ///
    /// A transaction whose nonce field is not its sender's nonce (see
    /// `carries_its_senders_nonce`) is executed but leaves no entry in
    /// [`Self::executed_sender_nonces`].
    pub fn record(&mut self, tx: Recovered<T>) {
        if carries_its_senders_nonce(tx.inner()) {
            let nonce = tx.nonce();
            self.executed_sender_nonces
                .entry(tx.signer())
                .and_modify(|highest| *highest = (*highest).max(nonce))
                .or_insert(nonce);
        }
        self.executed.push(tx);
    }
}

impl<T: SignedTransaction> ExecutionInfo<T> {
    /// Everything executed this block, in execution order.
    pub fn executed(&self) -> &[Recovered<T>] {
        &self.executed
    }

    /// The highest nonce executed this block per sender.
    pub const fn executed_sender_nonces(&self) -> &HashMap<Address, u64> {
        &self.executed_sender_nonces
    }

    /// What has been executed since the last slice was published.
    pub fn pending_slice(&self) -> &[Recovered<T>] {
        &self.executed[self.published_upto..]
    }

    /// Mark everything executed so far as published.
    pub fn advance_publish_cursor(&mut self) {
        self.published_upto = self.executed.len();
    }

    /// How much of the block has already been published.
    pub const fn published_upto(&self) -> usize {
        self.published_upto
    }

    /// What has been executed but not yet accounted for to the pool.
    ///
    /// Tracked separately from publishing: a slice can be assembled and then
    /// dropped, but the transactions in it were executed either way and the
    /// pool still has to be told.
    pub fn pending_prune(&self) -> &[Recovered<T>] {
        &self.executed[self.pruned_upto..]
    }

    /// Mark everything executed so far as accounted for to the pool.
    pub fn advance_prune_cursor(&mut self) {
        self.pruned_upto = self.executed.len();
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Signed, Transaction as _, TxLegacy, transaction::Recovered};
    use alloy_primitives::{Address, B256, Sealable, Signature, TxKind, U256};
    use op_alloy_consensus::{OpTxEnvelope, TxDeposit};

    use super::{BlockSizeBudget, ExecutionInfo, OpExecutionInfo};

    type Info = ExecutionInfo<OpTxEnvelope>;
    #[test]
    fn rlp_full_skips_count_each_hash_once_per_build() {
        use alloy_primitives::B256;
        use mantle_reth_block_size::{BLOCK_SIZE_PACKING_TARGET, RawSizeAdmission};
        use metrics_exporter_prometheus::PrometheusBuilder;
        let recorder = PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            let mut info = Info::with_block_size(BlockSizeBudget::new(true, true, 42, false));
            let a = B256::repeat_byte(1);
            let b = B256::repeat_byte(2);
            assert_eq!(info.pool_rlp_admission(a, 100, false), RawSizeAdmission::Fits);
            info.block_size.record_transaction(BLOCK_SIZE_PACKING_TARGET, false);
            for _slice in 0..4 {
                assert_eq!(info.pool_rlp_admission(a, 100, false), RawSizeAdmission::BlockFull);
                assert_eq!(info.pool_rlp_admission(b, 100, false), RawSizeAdmission::BlockFull);
            }
            assert!(
                metrics
                    .render()
                    .lines()
                    .any(|l| l == "preconf_build_block_rlp_full_skipped_total 2"),
                "repeated snapshots must count two distinct hashes"
            );
            let mut next = Info::with_block_size(BlockSizeBudget::new(true, true, 43, false));
            assert_eq!(next.pool_rlp_admission(a, 100, false), RawSizeAdmission::Fits);
            next.block_size.record_transaction(BLOCK_SIZE_PACKING_TARGET, false);
            assert_eq!(next.pool_rlp_admission(a, 100, false), RawSizeAdmission::BlockFull);
            assert!(
                metrics
                    .render()
                    .lines()
                    .any(|l| l == "preconf_build_block_rlp_full_skipped_total 3"),
                "a new build must count the hash again"
            );
        });
    }

    fn sender(byte: u8) -> Address {
        Address::repeat_byte(byte)
    }

    /// A legacy transaction is enough: nothing here reads more than the nonce
    /// and the recovered signer.
    fn tx(sender: Address, nonce: u64) -> Recovered<OpTxEnvelope> {
        let inner = TxLegacy {
            chain_id: Some(1),
            nonce,
            gas_price: 1,
            gas_limit: 21_000,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Default::default(),
        };
        let signature = Signature::new(U256::from(1), U256::from(1), false);
        let envelope = OpTxEnvelope::Legacy(Signed::new_unhashed(inner, signature));
        Recovered::new_unchecked(envelope, sender)
    }

    /// `Default` yields a disabled budget, so a build path that constructs its
    /// `ExecutionInfo` that way has no size bound at all while still compiling
    /// and passing its tests. `with_block_size` is the way past that, and it
    /// has to carry the budget it was handed rather than deciding on one
    /// itself — so both directions are pinned. Dropping the argument fails the
    /// enabled case; substituting a budget of its own making fails whichever
    /// of the two it did not pick.
    #[test]
    fn with_block_size_carries_the_budget_it_was_handed() {
        let enabled = BlockSizeBudget::new(true, true, 42, false);
        let disabled = BlockSizeBudget::new(false, true, 42, false);
        let (enabled_length, disabled_length) =
            (enabled.estimated_block_rlp_length(), disabled.estimated_block_rlp_length());

        let info = Info::with_block_size(enabled);

        assert_eq!(info.block_size.estimated_block_rlp_length(), enabled_length);
        assert_eq!(
            Info::with_block_size(disabled).block_size.estimated_block_rlp_length(),
            disabled_length,
            "a disabled budget is carried through just as faithfully",
        );
        assert_eq!(info.cumulative_gas_used, 0, "and nothing else comes along with it");
        assert!(info.executed().is_empty());
    }

    /// What the build's Stage 4 does to the budget when it appends an SDM
    /// post-exec refund transaction: the per-transaction reserve the earlier
    /// arms set aside is dropped and the real item takes its place, leaving the
    /// budget holding exactly the block's transactions.
    ///
    /// Covered here rather than against a real build because the node gives
    /// its EVM configuration no refund observer (`op_evm2::RefundObserver`):
    /// Stage 4 accumulates no entries and appends no transaction, so the
    /// shipped node never reaches the swap. One that does refund exists in the
    /// tree — `FixedRefundPolicy` in `op-reth/crates/node/src/sdm_test_policy.rs`
    /// — but it is test-only, and is installed for the stock payload service
    /// rather than for this builder.
    ///
    /// The integration suite pins that premise
    /// (`sdm_production_appends_no_post_exec_transaction_under_the_shipped_refund_policy`);
    /// this pins what the swap must do once a refund policy makes it reachable.
    #[test]
    fn the_post_exec_swap_leaves_the_budget_holding_the_real_block() {
        use alloy_rlp::Encodable as _;
        use op_alloy_consensus::{SDMGasEntry, build_post_exec_tx};

        // The real item, so the comparison against the reserve is the one the
        // build makes rather than a stand-in for it.
        let post_exec: OpTxEnvelope =
            build_post_exec_tx(42, vec![SDMGasEntry { index: 1, gas_refund: 1 }])
                .seal_slow()
                .into();
        let post_exec_item = post_exec.length();

        let mut info = Info::with_block_size(BlockSizeBudget::new(true, true, 42, true));
        info.block_size.record_transaction(200, true);
        info.block_size.record_transaction(100, true);
        let reserved = info.block_size.estimated_block_rlp_length();

        info.block_size.record_post_exec(post_exec_item);

        // The same three items with no reserve anywhere — which is what the
        // sealed block is. Skipping the swap leaves the reserve in place and
        // the post-exec bytes out, and lands on neither side of this.
        let mut sealed = BlockSizeBudget::new(true, true, 42, false);
        for item in [200, 100, post_exec_item] {
            sealed.record_transaction(item, false);
        }
        assert_eq!(
            info.block_size.estimated_block_rlp_length(),
            sealed.estimated_block_rlp_length()
        );
        assert!(
            info.block_size.estimated_block_rlp_length() < reserved,
            "a maximum-width reserve is wider than the refund that replaces it"
        );
    }

    #[test]
    fn transactions_are_recorded_in_execution_order() {
        let mut info = Info::default();

        info.record(tx(sender(0xaa), 5));
        info.record(tx(sender(0xbb), 0));

        assert_eq!(info.executed().len(), 2);
        assert_eq!(info.executed()[1].signer(), sender(0xbb));
    }

    #[test]
    fn the_pending_slice_holds_only_what_followed_the_cursor() {
        let mut info = Info::default();
        for nonce in 0..3 {
            info.record(tx(sender(0xaa), nonce));
        }
        info.advance_publish_cursor();
        info.record(tx(sender(0xaa), 3));
        info.record(tx(sender(0xaa), 4));

        let pending = info.pending_slice();

        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].nonce(), 3);
    }

    /// Publishing a slice twice must not republish its transactions; the
    /// cursor is what prevents it.
    #[test]
    fn advancing_the_cursor_without_new_work_yields_an_empty_slice() {
        let mut info = Info::default();
        info.record(tx(sender(0xaa), 0));
        info.advance_publish_cursor();

        info.advance_publish_cursor();

        assert!(info.pending_slice().is_empty());
    }

    /// Publishing and pool accounting advance independently: a slice that is
    /// assembled and then dropped still executed its transactions.
    #[test]
    fn the_publish_and_prune_cursors_move_independently() {
        let mut info = Info::default();
        info.record(tx(sender(0xaa), 0));

        info.advance_publish_cursor();

        assert!(info.pending_slice().is_empty(), "published");
        assert_eq!(info.pending_prune().len(), 1, "but the pool has not been told yet");

        info.advance_prune_cursor();
        assert!(info.pending_prune().is_empty());
    }

    #[test]
    fn a_fresh_info_has_nothing_pending() {
        let info = Info::default();

        assert!(info.pending_slice().is_empty());
        assert_eq!(info.published_upto(), 0);
    }

    /// The pool is told a sender's nonce has moved on. Only the highest one
    /// executed this block is meaningful, and transactions do not have to
    /// arrive in nonce order.
    #[test]
    fn a_sender_keeps_the_highest_nonce_executed_this_block() {
        let mut info = Info::default();
        let alice = sender(0xaa);

        info.record(tx(alice, 5));
        info.record(tx(alice, 7));
        info.record(tx(alice, 6));

        assert_eq!(info.executed_sender_nonces().get(&alice), Some(&7));
    }

    #[test]
    fn senders_are_tracked_independently() {
        let mut info = Info::default();

        info.record(tx(sender(0xaa), 5));
        info.record(tx(sender(0xbb), 2));

        assert_eq!(info.executed_sender_nonces().get(&sender(0xaa)), Some(&5));
        assert_eq!(info.executed_sender_nonces().get(&sender(0xbb)), Some(&2));
    }

    /// The ordinary case: the nonce field means what it says.
    #[test]
    fn an_ordinary_transaction_carries_its_senders_nonce() {
        assert!(super::carries_its_senders_nonce(tx(sender(0xaa), 5).inner()));
    }

    /// A deposit reports `0` however far along its sender actually is, so the
    /// account view must count it rather than read it. Were this to return
    /// `true`, a sender at nonce 50 receiving a deposit would be recorded as
    /// next-at-1 and every transaction it sent would read as a nonce gap.
    #[test]
    fn a_deposit_does_not_carry_its_senders_nonce() {
        let deposit = OpTxEnvelope::Deposit(
            TxDeposit {
                source_hash: B256::repeat_byte(0x11),
                from: sender(0xaa),
                to: TxKind::Call(Address::ZERO),
                mint: U256::ZERO,
                value: U256::ZERO,
                gas_limit: 21_000,
                is_system_transaction: false,
                input: Default::default(),
                eth_value: U256::ZERO,
                eth_tx_value: None,
            }
            .seal_slow(),
        );

        assert_eq!(deposit.nonce(), 0, "the premise: it reports zero, not the real value");
        assert!(!super::carries_its_senders_nonce(&deposit));
    }

    /// The slice-boundary pool update reads this map, so a deposit's `0`
    /// landing in it is what sets its depositor to next-at-1 in the pool. The
    /// post-execution transaction would do the same to `Address::ZERO`.
    /// Both still count as executed.
    #[test]
    fn transactions_without_their_senders_nonce_leave_no_executed_nonce() {
        use op_alloy_consensus::{SDMGasEntry, build_post_exec_tx};

        let depositor = sender(0xaa);
        let deposit = OpTxEnvelope::Deposit(
            TxDeposit {
                source_hash: B256::repeat_byte(0x11),
                from: depositor,
                to: TxKind::Call(Address::ZERO),
                mint: U256::ZERO,
                value: U256::ZERO,
                gas_limit: 21_000,
                is_system_transaction: false,
                input: Default::default(),
                eth_value: U256::ZERO,
                eth_tx_value: None,
            }
            .seal_slow(),
        );
        let post_exec: OpTxEnvelope =
            build_post_exec_tx(42, vec![SDMGasEntry { index: 1, gas_refund: 1 }])
                .seal_slow()
                .into();
        let mut info = Info::default();

        info.record(Recovered::new_unchecked(deposit, depositor));
        info.record(Recovered::new_unchecked(post_exec, Address::ZERO));

        assert!(info.executed_sender_nonces().is_empty(), "{:?}", info.executed_sender_nonces());
        assert_eq!(info.executed().len(), 2, "both still executed");
    }

    /// The upstream counters stay the one place block totals live, reachable
    /// without a second name for them.
    #[test]
    fn the_upstream_counters_are_reachable_through_the_wrapper() {
        let mut info = Info {
            inner: OpExecutionInfo {
                cumulative_gas_used: 21_000,
                cumulative_da_bytes_used: 128,
                ..Default::default()
            },
            ..Default::default()
        };

        assert_eq!(info.cumulative_gas_used, 21_000, "readable without naming `inner`");
        info.cumulative_gas_used += 21_000;
        assert_eq!(info.inner.cumulative_gas_used, 42_000, "and writes land on the one tally");
    }

    /// The block's RLP packing target is a strict bound: a transaction that
    /// leaves the estimate just under it is admitted, one byte more is a full
    /// block. Searched rather than computed by hand, because the list
    /// prefixes widen as lengths cross encoding thresholds.
    #[test]
    fn the_last_transaction_that_fits_the_packing_target_is_admitted_and_one_byte_more_is_not() {
        use mantle_reth_block_size::{BLOCK_SIZE_PACKING_TARGET, RawSizeAdmission};

        let mut info = Info::with_block_size(BlockSizeBudget::new(true, true, 42, false));
        info.block_size.record_transaction(200, false);
        let hash = B256::repeat_byte(1);
        let fits = |info: &mut Info, length| {
            info.pool_rlp_admission(hash, length, false) == RawSizeAdmission::Fits
        };

        // The largest length that still fits: `low` fits, `high` does not.
        let (mut low, mut high) = (1, BLOCK_SIZE_PACKING_TARGET);
        assert!(fits(&mut info, low));
        assert!(!fits(&mut info, high));
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if fits(&mut info, mid) {
                low = mid;
            } else {
                high = mid;
            }
        }
        assert_eq!(high, low + 1);
        assert_eq!(info.pool_rlp_admission(hash, low + 1, false), RawSizeAdmission::BlockFull);

        info.block_size.record_transaction(low, false);
        assert!(info.block_size.estimated_block_rlp_length() < BLOCK_SIZE_PACKING_TARGET);
    }

    /// The protocol cap (EIP-7934) on the sealed block is not a packing
    /// target: a block may reach it exactly, and only a byte more is an error.
    /// The packing target sits a reserve below it so that the transactions the
    /// build must include whatever happens (deposits, the post-execution
    /// transaction) still fit.
    #[test]
    fn the_sealed_block_may_reach_the_protocol_cap_exactly() {
        use mantle_reth_block_size::{BLOCK_SIZE_PACKING_TARGET, BLOCK_SIZE_RESERVE};

        let max_rlp_block_size = BLOCK_SIZE_PACKING_TARGET + BLOCK_SIZE_RESERVE;
        let info = Info::with_block_size(BlockSizeBudget::new(true, true, 42, false));
        assert!(info.block_size.validate_final_rlp_length(max_rlp_block_size).is_ok());
        let error = info.block_size.validate_final_rlp_length(max_rlp_block_size + 1).unwrap_err();
        assert_eq!(error.rlp_length, max_rlp_block_size + 1);
    }

    /// One op-evm2 block executor carries a preconf block across its slices.
    /// evm2 has no way to persist the block mid-way: a snapshot of the block
    /// state is a clone, and the execution output is produced once, by
    /// `finish`. These tests pin that, and that slices must not be stitched
    /// together by extending one bundle per slice.
    mod slice_state_invariants {
        use alloy_consensus::{Header, SignableTransaction, TxEip1559};
        use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256};
        use evm2::{
            block::{
                BlockExecutor as _, BundleSource, BundleState, bundle_state::AccountInfoRevert,
            },
            evm::{AccountInfo, CacheDB, DynDatabase, InMemoryDB},
        };
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use op_alloy_consensus::OpTxEnvelope;
        use op_evm2::{
            OpBlockExecutionCtx, OpBlockExecutor, OpEvmEnv, PostExecMode,
            constants::L1_BLOCK_CONTRACT, op_precompiles,
        };

        const SENDER: Address = Address::repeat_byte(0x10);
        const RECEIVER: Address = Address::repeat_byte(0x20);
        /// Writes its calldata into slot 0. Slot 0 starts at 1, slot 1 at 7.
        const STORE: Address = Address::repeat_byte(0x30);
        /// `PUSH0 CALLDATALOAD PUSH0 SSTORE STOP`
        const STORE_CODE: Bytes = alloy_primitives::bytes!("5f355f5500");
        const BASE_FEE: u64 = 1_000_000;
        /// Mantle mainnet, after Arsia.
        const TIMESTAMP: u64 = 1_779_097_608;

        fn parent_state() -> InMemoryDB {
            let mut db = InMemoryDB::default();
            let mut l1_block = AccountInfo::empty();
            l1_block.nonce = 1;
            db.insert_account_info(&L1_BLOCK_CONTRACT, l1_block);
            let mut sender = AccountInfo::empty();
            sender.balance = U256::from(10u128.pow(21));
            db.insert_account_info(&SENDER, sender);
            let mut store = AccountInfo::empty();
            store.nonce = 1;
            store.code_hash = alloy_primitives::keccak256(&STORE_CODE);
            store.code = Some(evm2::bytecode::Bytecode::new_legacy(STORE_CODE));
            db.insert_account_info(&STORE, store);
            db.insert_account_storage(&STORE, &U256::ZERO, &U256::from(1));
            db.insert_account_storage(&STORE, &U256::from(1), &U256::from(7));
            db
        }

        fn tx(nonce: u64, to: Address, value: u64, slot_0: Option<u64>) -> Recovered {
            let input = slot_0.map_or_else(Bytes::new, |value| {
                Bytes::from(B256::from(U256::from(value)).to_vec())
            });
            let tx = TxEip1559 {
                chain_id: MANTLE_MAINNET.chain.id(),
                nonce,
                gas_limit: 100_000,
                max_fee_per_gas: 2 * u128::from(BASE_FEE),
                to: TxKind::Call(to),
                value: U256::from(value),
                input,
                ..Default::default()
            };
            let signed = tx.into_signed(Signature::test_signature());
            alloy_consensus::transaction::Recovered::new_unchecked(
                OpTxEnvelope::Eip1559(signed),
                SENDER,
            )
        }

        type Recovered = alloy_consensus::transaction::Recovered<OpTxEnvelope>;

        /// Three slices of one block. The sender's balance and nonce move in
        /// every slice, and `STORE`'s slot 0 goes 1 → 2 → 3 → 4.
        fn slices() -> Vec<Vec<Recovered>> {
            vec![
                vec![tx(0, STORE, 0, Some(2)), tx(1, RECEIVER, 10, None)],
                vec![tx(2, STORE, 0, Some(3)), tx(3, RECEIVER, 20, None)],
                vec![tx(4, STORE, 0, Some(4))],
            ]
        }

        fn executor<'a>(db: impl DynDatabase + 'a) -> OpBlockExecutor<'a> {
            let header = Header {
                number: 95_483_648,
                timestamp: TIMESTAMP,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(BASE_FEE),
                ..Default::default()
            };
            let chain = MANTLE_MAINNET.clone();
            let env = OpEvmEnv::for_block(header, chain.clone(), chain.chain.id());
            let ctx = OpBlockExecutionCtx {
                parent_hash: B256::repeat_byte(0xaa),
                no_user_tx_activation_block: false,
                parent_beacon_block_root: Some(B256::repeat_byte(0xbb)),
                extra_data: Bytes::new(),
                post_exec_mode: PostExecMode::Disabled,
            };
            OpBlockExecutor::new(env.into_evm(db, op_precompiles), ctx, chain)
        }

        /// The reference: one executor, every transaction, nothing read in
        /// between.
        fn in_one_go() -> BundleState {
            let mut executor = executor(CacheDB::new(parent_state()));
            executor.apply_pre_execution_changes().expect("pre-execution changes apply");
            for tx in slices().iter().flatten() {
                executor.execute_transaction(tx).expect("executes");
            }
            executor.finish().expect("finishes").state
        }

        /// The accounts a bundle's single revert block restores, in address
        /// order: the revert vector is not sorted.
        fn reverted_accounts(bundle: &BundleState) -> Vec<Address> {
            let [block] = &bundle.reverts[..] else {
                panic!("{} revert blocks", bundle.reverts.len())
            };
            let mut accounts: Vec<_> = block.iter().map(|(address, _)| *address).collect();
            accounts.sort();
            accounts
        }

        /// Where a bundle's single revert block fails to restore the parent
        /// state, one line per mismatch. Every account must go back to its
        /// parent balance, nonce and code hash, or be deleted if the parent
        /// had none; every slot must go back to its parent value. A revert
        /// block taken at a slice boundary would restore that slice's values
        /// instead.
        fn reverts_not_to_parent(bundle: &BundleState) -> Vec<String> {
            let [block] = &bundle.reverts[..] else {
                panic!("{} revert blocks", bundle.reverts.len())
            };
            let mut parent = parent_state();
            let mut mismatches = Vec::new();
            for (address, revert) in block {
                let before = parent.get_account(address).expect("in-memory read");
                let same = |info: &AccountInfo, before: &AccountInfo| {
                    (info.balance, info.nonce, info.code_hash) ==
                        (before.balance, before.nonce, before.code_hash)
                };
                let restored = match (&revert.account, &before) {
                    (AccountInfoRevert::DeleteIt, None) => true,
                    (AccountInfoRevert::RevertTo(info), Some(before)) => same(info, before),
                    // Unchanged in the block: what it ends with is the parent's.
                    (AccountInfoRevert::DoNothing, Some(before)) => bundle
                        .state
                        .get(address)
                        .and_then(|account| account.info.as_ref())
                        .is_some_and(|info| same(info, before)),
                    _ => false,
                };
                if !restored {
                    mismatches.push(format!("{address}: {:?}, parent {before:?}", revert.account));
                }
                for (slot, value) in &revert.storage {
                    let before = parent.get_storage(address, slot).expect("in-memory read");
                    if value.to_previous_value() != before {
                        mismatches
                            .push(format!("{address} slot {slot}: {value:?}, parent {before}"));
                    }
                }
            }
            mismatches
        }

        /// What the build does at every slice boundary — read the receipts to
        /// assemble the slice header — and three snapshots of the block on top
        /// leave no trace: each snapshot holds one revert block, and the block
        /// that finishes is the one that was never read. The old EVM could
        /// persist a block mid-way and gain a revert block per merge; this
        /// stands in for the test that pinned that.
        #[test]
        fn reading_the_block_mid_way_leaves_no_trace() {
            let mut executor = executor(CacheDB::new(parent_state()));
            executor.apply_pre_execution_changes().expect("pre-execution changes apply");
            let mut executed = 0;
            for slice in slices() {
                for tx in &slice {
                    executor.execute_transaction(tx).expect("executes");
                }
                executed += slice.len();
                assert_eq!(executor.receipts().len(), executed);
                for _ in 0..3 {
                    let snapshot = executor.block_state().clone().into_bundle();
                    assert_eq!(snapshot.reverts.len(), 1);
                }
            }
            assert_eq!(executor.finish().expect("finishes").state, in_one_go());
        }

        /// A block built in slices, its receipts read at every boundary as the
        /// build does, persists one revert block, and that block restores the
        /// parent state — checked against the parent itself, not against
        /// another execution: the sender's balance and nonce from before the
        /// first slice, `STORE`'s slot 0 back to 1 rather than a slice's 2 or
        /// 3, `RECEIVER` deleted. It covers every account the block changed.
        /// Stands in for the old test that showed a lost revert block could
        /// not be recovered.
        #[test]
        fn a_block_built_in_slices_persists_exactly_one_revert_block() {
            let mut executor = executor(CacheDB::new(parent_state()));
            executor.apply_pre_execution_changes().expect("pre-execution changes apply");
            let mut executed = 0;
            for slice in slices() {
                for tx in &slice {
                    executor.execute_transaction(tx).expect("executes");
                }
                executed += slice.len();
                assert_eq!(executor.receipts().len(), executed);
            }
            let sliced = executor.finish().expect("finishes").state;

            assert_eq!(reverts_not_to_parent(&sliced), Vec::<String>::new());
            let mut changed: Vec<_> = sliced.state.keys().copied().collect();
            changed.sort();
            assert_eq!(reverted_accounts(&sliced), changed);
            for account in [SENDER, RECEIVER, STORE] {
                assert!(changed.contains(&account), "{account}");
            }
            let reference = in_one_go();
            assert_eq!(sliced.state, reference.state);
            assert_eq!(sliced.contracts, reference.contracts);
        }

        /// The counter-example: upstream flashblocks' way of carrying state
        /// from slice to slice — a fresh executor per slice over the bundle so
        /// far, and the slice's bundle appended with `BundleState::extend` —
        /// ends with a revert block per slice, which is not what one execution
        /// persists. A preconf block must not be accumulated this way.
        #[test]
        fn extending_per_slice_bundles_appends_a_revert_block_per_slice() {
            let mut accumulated: Option<BundleState> = None;
            let mut done = 0u64;
            for slice in slices() {
                let mut db = CacheDB::new(parent_state());
                if let Some(prefix) = &accumulated {
                    db.commit_source(&BundleSource(prefix));
                }
                let mut executor = executor(&mut db);
                if done == 0 {
                    executor.apply_pre_execution_changes().expect("pre-execution changes apply");
                } else {
                    executor.resume_at_tx_index(done).expect("resumes");
                }
                for tx in &slice {
                    executor.execute_transaction(tx).expect("executes");
                }
                done += slice.len() as u64;
                let output = executor.finish().expect("finishes").state;
                accumulated = Some(match accumulated {
                    None => output,
                    Some(mut prefix) => {
                        prefix.extend(output);
                        prefix
                    }
                });
            }
            let extended = accumulated.expect("three slices");
            let reference = in_one_go();

            assert_eq!(extended.reverts.len(), 3);
            assert_eq!(reference.reverts.len(), 1);
            assert_ne!(extended, reference);
            // Keeping only the last slice's revert block does not help: it
            // restores the state the slice started from, not the parent's.
            let mut last = extended.clone();
            last.reverts.drain(..2);
            assert!(!reverts_not_to_parent(&last).is_empty());
        }
    }
}
