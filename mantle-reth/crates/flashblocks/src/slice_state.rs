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
