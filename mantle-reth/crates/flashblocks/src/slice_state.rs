//! The state carried from one slice to the next.
//!
//! rc2 kept one live revm `State` between slices: a read / write cache over the
//! canonical parent plus the transitions of the pending blocks. evm2 splits that
//! in two, a [`CacheDB`] and a [`BlockState`], and neither the op-evm2 EVM nor its
//! block executor is `Send`, so they cannot be kept between slices. Each slice
//! therefore builds a fresh EVM over [`SliceState::db`], commits every
//! transaction into it and into [`SliceState::block`], and hands the EVM's
//! accepted writes back with [`SliceState::merge`].
//!
//! [`SliceState::snapshot`] clones rather than merges, so taking one mid-block
//! leaves no trace: the bundle of a block built in slices equals the bundle of
//! one execution, a single revert block included. Stitching per-slice bundles
//! together with [`BundleState::extend`] would instead append one revert block
//! per slice; do not accumulate that way.

use evm2::{
    block::{BlockState, BundleState},
    evm::{Cache, CacheDB, Db, DynDatabase},
};
use reth_evm::{
    BlockExecutor, BlockExecutorFactory, ConfigureEvm, database::StateProviderDatabase,
};
use reth_optimism_evm::{OpBlockExecutionCtx, OpEvmConfig, OpEvmEnv};
use reth_storage_api::{EvmStateProviderAdapter, StateProviderBox};

use crate::{ExecutionError, Result};

/// The read / write cache over the canonical parent state the pending blocks execute on.
pub(crate) type PendingExecutionDb =
    CacheDB<Db<StateProviderDatabase<EvmStateProviderAdapter<StateProviderBox>>>>;

/// What rc2 kept as one live revm `State`, split the evm2 way. Every field is
/// `Send`, so it can sit in the processor's live state between slices.
#[derive(Debug)]
pub(crate) struct SliceState<DB = PendingExecutionDb> {
    /// The parent state plus every write of the pending blocks so far.
    pub(crate) db: DB,
    /// The transitions of the pending block being built, pre-execution changes included.
    pub(crate) block: BlockState,
    /// The pending blocks before it, one revert block each.
    earlier_blocks: BundleState,
}

impl<ExtDB> SliceState<CacheDB<ExtDB>>
where
    ExtDB: DynDatabase + 'static,
{
    /// Starts from the canonical parent state.
    pub(crate) fn new(db: CacheDB<ExtDB>) -> Self {
        Self { db, block: BlockState::default(), earlier_blocks: BundleState::default() }
    }

    /// Runs a new block's pre-execution changes (EIP-2935, EIP-4788 and whatever else
    /// op-evm2's executor does there) on an executor that lives only for this call:
    /// the executor is not `Send`, and the per-transaction route needs it nowhere else.
    ///
    /// The block state starts from what the executor wrote, so this must come first in
    /// the block. Returns those writes alone, for
    /// [`PendingStateBuilder::write_pre_execution_overrides`].
    ///
    /// [`PendingStateBuilder::write_pre_execution_overrides`]: crate::PendingStateBuilder::write_pre_execution_overrides
    pub(crate) fn apply_pre_execution_changes(
        &mut self,
        evm_config: &OpEvmConfig,
        evm_env: OpEvmEnv,
        ctx: OpBlockExecutionCtx,
    ) -> Result<BundleState> {
        let factory = evm_config.block_executor_factory();
        let evm = evm_config.evm_with_env(&mut self.db, evm_env);
        let mut executor = factory.create_executor(evm, ctx);
        executor
            .apply_pre_execution_changes()
            .map_err(|e| ExecutionError::EvmEnv(e.to_string()))?;
        let block = executor.block_state().clone();
        let cache = reth_evm::Evm::take_state_cache(executor.evm_mut());
        drop(executor);
        self.block = block;
        self.merge(cache);
        Ok(self.block.clone().into_bundle())
    }

    /// Folds the accepted writes of a slice's EVM into the carried cache.
    pub(crate) fn merge(&mut self, cache: Cache) {
        self.db.cache.merge(cache);
    }

    /// The bundle `PendingBlocks` serves. Never changes the carried state.
    pub(crate) fn snapshot(&self) -> BundleState {
        let mut bundle = self.earlier_blocks.clone();
        bundle.extend(self.block.clone().into_bundle());
        bundle
    }

    /// Closes the current pending block before executing the next one on top of it.
    pub(crate) fn next_block(&mut self) {
        let block = std::mem::take(&mut self.block).into_bundle();
        self.earlier_blocks.extend(block);
    }
}

/// Cross-slice accumulation (R4 acceptance 4): the scenario of
/// [`crate::test_utils`], run slice by slice through `PendingStateBuilder` and read back
/// through `PendingBlocks`' lookups, which fall back to the parent state on `None`.
#[cfg(test)]
mod tests {
    use alloy_consensus::TxReceipt;
    use alloy_primitives::{Address, B256, Bytes, U256};
    use evm2::{
        block::{BlockExecutor, BundleSource, BundleState},
        evm::{CacheDB, DynDatabase},
    };

    use crate::test_utils::*;

    fn slot(value: u64) -> B256 {
        B256::from(U256::from(value))
    }

    /// The bundle's balance for `address`; the scenario only asks about accounts it changed.
    fn balance(bundle: &BundleState, address: Address) -> U256 {
        bundle
            .account(&address)
            .and_then(|account| account.info.as_ref())
            .map(|info| info.balance)
            .unwrap_or_else(|| panic!("{address} is not in the bundle"))
    }

    #[test]
    fn a_balance_and_slot_changed_in_two_slices_read_their_final_values() {
        let mut runner = SliceRunner::new(None);
        let slices = slices();
        let parent = base_db().cache.accounts[&SENDER].as_ref().unwrap().balance;
        let mut last_balance = parent;
        for (slice, (nonce, slot_0)) in slices.iter().zip([(4, Some(2)), (8, Some(3)), (9, None)]) {
            runner.run_slice(slice);
            let snapshot = runner.slice.snapshot();
            let pending = pending_with(snapshot.clone());
            assert_eq!(pending.get_nonce(SENDER), Some(nonce));
            let sender_balance = balance(&snapshot, SENDER);
            assert!(sender_balance < last_balance, "the sender pays in every slice");
            last_balance = sender_balance;
            // Slice 3 writes slot 0 back to its parent value: the block no longer changes STORE,
            // and the read falls back to the parent's 1.
            assert_eq!(pending.get_storage_at(STORE, slot(0)), slot_0.map(slot));
            assert_eq!(pending.get_storage_at(STORE, slot(1)), None, "untouched: parent's 7");
        }
        assert!(runner.slice.snapshot().account(&STORE).is_none());
        let mut parent_db = base_db();
        assert_eq!(parent_db.get_storage(&STORE, &U256::ZERO).unwrap(), U256::from(1));
        assert_eq!(parent_db.get_storage(&STORE, &U256::from(1)).unwrap(), U256::from(7));
    }

    #[test]
    fn an_address_funded_in_one_slice_and_created_and_destroyed_in_the_next_reads_as_absent() {
        let slices = slices();
        let mut runner = SliceRunner::new(None);
        runner.run_slice(&slices[0]);
        assert_eq!(balance(&runner.slice.snapshot(), x()), U256::from(1_000));
        let factory_before = base_db().cache.accounts[&FACTORY_A].as_ref().unwrap().balance;

        runner.run_slice(&slices[1]);
        let snapshot = runner.slice.snapshot();
        assert!(snapshot.account(&x()).is_none(), "X was absent before the block and after it");
        let pending = pending_with(snapshot.clone());
        let mut parent_db = base_db();
        // Every read falls back to the parent state, where X does not exist.
        assert_eq!(pending.get_nonce(x()), None);
        assert_eq!(pending.get_code(x()), None);
        assert_eq!(pending.get_storage_at(x(), slot(0)), None);
        assert_eq!(parent_db.get_account(&x()).unwrap(), None);
        assert_eq!(parent_db.get_storage(&x(), &U256::ZERO).unwrap(), U256::ZERO);
        // The 1,000 wei went to the factory, the destruction's beneficiary.
        assert_eq!(balance(&snapshot, FACTORY_A), factory_before + U256::from(1_000));

        let entry = &runner.overrides[&x()];
        assert_eq!(entry.balance, Some(U256::ZERO));
        assert_eq!(entry.nonce, Some(0));
        assert_eq!(entry.code, Some(Bytes::new()));
        assert_eq!(entry.state, Some(Default::default()));
        assert_eq!(entry.state_diff, None);
    }

    #[test]
    fn a_contract_selfdestructed_in_a_later_slice_keeps_code_nonce_and_storage() {
        let slices = slices();
        let mut runner = SliceRunner::new(None);
        runner.run_slice(&slices[0]);
        assert_eq!(balance(&runner.slice.snapshot(), y()), U256::from(500));
        runner.run_slice(&slices[1]);

        let snapshot = runner.slice.snapshot();
        let account = snapshot.account(&y()).expect("Y is part of the block");
        let info = account.info.as_ref().expect("EIP-6780: Y still exists");
        assert_eq!(info.balance, U256::ZERO);
        let pending = pending_with(snapshot.clone());
        assert_eq!(pending.get_nonce(y()), Some(1));
        assert_eq!(pending.get_code(y()).map(|code| code.len()), Some(2));
        assert_eq!(pending.get_storage_at(y(), slot(0)), Some(slot(Y_SLOT_0)), "storage stays");

        // Transaction 6 calls Y's `SELFDESTRUCT`, which pays Y's 500 wei to the caller.
        let selfdestruct = &runner.executed[6];
        let changes = selfdestruct
            .state
            .account_changes()
            .find(|changes| changes.address == SENDER)
            .expect("the caller changed");
        let (before, after) = (changes.original.unwrap().balance, changes.current.unwrap().balance);
        let gas = U256::from(selfdestruct.receipt.inner.gas_used);
        assert_eq!(after + gas * U256::from(BASE_FEE), before + U256::from(500));
        let y_changes = selfdestruct
            .state
            .account_changes()
            .find(|changes| changes.address == y())
            .expect("Y changed");
        assert!(y_changes.code.is_none(), "the destruction does not change Y's code");

        // The override carries what the block did to Y: deployed in slice 1 (code, nonce and
        // slot 0 from the deployment), emptied in slice 2.
        let entry = &runner.overrides[&y()];
        assert_eq!(entry.balance, Some(U256::ZERO));
        assert_eq!(entry.nonce, Some(1));
        assert_eq!(entry.code.as_ref().map(|code| code.len()), Some(2));
        assert_eq!(entry.state, None);
        assert_eq!(entry.state_diff.as_ref().unwrap()[&slot(0)], slot(Y_SLOT_0));
    }

    #[test]
    fn the_slice_snapshot_equals_one_execution_including_reverts() {
        let reference = normalized(one_shot());
        assert_eq!(reference.reverts.len(), 1);

        let mut one_slice = SliceRunner::new(None);
        one_slice.run_slice(&slices().concat());
        let in_three = SliceRunner::run_all(None);
        for bundle in [one_slice.slice.snapshot(), in_three.slice.snapshot()] {
            let bundle = normalized(bundle);
            assert_eq!(bundle.state, reference.state);
            assert_eq!(bundle.contracts, reference.contracts);
            assert_eq!(bundle.reverts, reference.reverts);
            assert_eq!(bundle.reverts.len(), 1);
        }
    }

    #[test]
    fn a_cached_replay_equals_fresh_execution() {
        let fresh = SliceRunner::run_all(None);
        // A rebuild finds the first five transactions (slice 1 and the first of slice 2) in the
        // previous preview and commits their cached state instead of executing them.
        let replayed = SliceRunner::run_all(Some(cache_of(&fresh.executed[..5])));
        for (fresh, replayed) in fresh.executed.iter().zip(&replayed.executed).take(5) {
            assert_eq!(replayed.receipt, fresh.receipt, "cached receipts are reused");
        }

        assert_eq!(normalized(replayed.slice.snapshot()), normalized(fresh.slice.snapshot()));
        assert_eq!(fresh.executed.len(), replayed.executed.len());
        for (fresh, replayed) in fresh.executed.iter().zip(&replayed.executed) {
            assert_eq!(
                replayed.receipt.inner.inner.cumulative_gas_used(),
                fresh.receipt.inner.inner.cumulative_gas_used()
            );
            assert_eq!(replayed.receipt.inner.gas_used, fresh.receipt.inner.gas_used);
            let log_indices = |receipt: &op_alloy_rpc_types::OpTransactionReceipt| {
                receipt.inner.logs().iter().map(|log| log.log_index).collect::<Vec<_>>()
            };
            assert_eq!(log_indices(&replayed.receipt), log_indices(&fresh.receipt));
        }
    }

    #[test]
    fn taking_snapshots_mid_block_leaves_no_trace() {
        let reference = normalized(one_shot());
        // One slice per transaction, three snapshots after each.
        let mut runner = SliceRunner::new(None);
        for tx in slices().concat() {
            runner.run_slice(std::slice::from_ref(&tx));
            for _ in 0..3 {
                assert_eq!(runner.slice.snapshot().reverts.len(), 1);
            }
        }
        assert_eq!(normalized(runner.slice.snapshot()), reference);
    }

    /// The counter-example: stitching per-slice bundles with `BundleState::extend` (upstream
    /// op-reth's flashblocks worker) appends one revert block per slice. Flashblocks must not
    /// accumulate this way.
    #[test]
    fn extending_per_slice_bundles_appends_a_revert_block_per_slice() {
        let reference = normalized(one_shot());
        let mut accumulated: Option<BundleState> = None;
        let mut executed = 0u64;
        for slice in slices() {
            let mut db = CacheDB::new(base_db());
            if let Some(prefix) = &accumulated {
                db.commit_source(&BundleSource(prefix));
            }
            let mut ex = executor(&mut db, header());
            if executed == 0 {
                ex.apply_pre_execution_changes().unwrap();
            } else {
                ex.resume_at_tx_index(executed).unwrap();
            }
            for tx in &slice {
                ex.execute_transaction(tx).unwrap();
            }
            executed += slice.len() as u64;
            let out = ex.finish().unwrap().state;
            accumulated = Some(match accumulated {
                None => out,
                Some(mut prefix) => {
                    prefix.extend(out);
                    prefix
                }
            });
        }
        let accumulated = normalized(accumulated.unwrap());
        assert_eq!(accumulated.reverts.len(), 3, "one revert block per slice");
        assert_ne!(accumulated, reference);
    }

    #[test]
    fn the_next_pending_block_reads_the_previous_block_s_writes() {
        let mut runner = SliceRunner::run_all(None);
        let mut next = header();
        next.number += 1;
        next.timestamp += 2;
        runner.next_block(next);
        runner.run_slice(&[tx(9, STORE, 0, word(9))]);

        let snapshot = runner.slice.snapshot();
        assert_eq!(snapshot.reverts.len(), 2, "one revert block per pending block");
        let pending = pending_with(snapshot.clone());
        assert_eq!(pending.get_storage_at(STORE, slot(0)), Some(slot(9)));
        assert_eq!(pending.get_nonce(SENDER), Some(10));
        assert!(snapshot.account(&x()).is_none(), "the first block's deletion holds");
        assert_eq!(pending.get_code(x()), None);
    }
}
