//! Flashblocks state processor.

use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    panic::AssertUnwindSafe,
    sync::{
        Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_consensus::{
    Block, BlockBody, Header,
    transaction::{Recovered, SignerRecoverable},
};
use alloy_eips::{BlockNumberOrTag, Decodable2718};
use alloy_network::TransactionResponse;
use alloy_primitives::{Address, B256, BlockNumber, U256};
use alloy_rpc_types_engine::PayloadId;
use alloy_rpc_types_eth::state::StateOverride;
use arc_swap::ArcSwapOption;
use evm2::evm::{CacheDB, Db};
use futures::FutureExt;
use mantle_reth_flashblocks_types::{FlashblockId, MantleFlashblockPayload};
use op_alloy_consensus::OpTxEnvelope;
use op_alloy_rpc_types_engine::OpFlashblockPayloadBase;
use rayon::prelude::*;
use reth_chainspec::{ChainSpecProvider, EthChainSpec};
use reth_evm::{ConfigureEvm, EvmEnv as _, database::StateProviderDatabase};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::{
    OpBlockExecutionCtx, OpEvmConfig, OpEvmEnv, OpNextBlockEnvAttributes, OpRethEvmTypes, OpTxEnv,
    PostExecMode,
};
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::OpBlock;
use reth_primitives_traits::RecoveredBlock;
use reth_provider::{BlockReaderIdExt, StateProviderFactory};
use reth_storage_api::StateProvider as _;
use tokio::sync::{Mutex, broadcast::Sender, mpsc::UnboundedReceiver, oneshot};
use tracing::{debug, error, info, instrument, warn};

use crate::{
    AssembledBlock, BlockAssembler, ExecutionError, FlashblockCache, PendingBlocks,
    PendingBlocksBuilder, PendingStateBuilder, ProtocolError, ProviderError, Result,
    StateProcessorError,
    canonical::panic_message,
    metrics::Metrics,
    slice_state::SliceState,
    validation::{
        CanonicalBlockReconciler, FlashblockSequenceValidator, IncomingBuild,
        ReconciliationStrategy, ReorgDetector, SequenceValidationResult, base_links_to_overlay,
        slice_follows_by_content,
    },
};

#[derive(Debug)]
struct LivePendingState {
    slice: SliceState,
    state_overrides: StateOverride,
}

/// How long the processor waits after a panic before taking updates again.
pub const PROCESSOR_RESTART_DELAY: Duration = Duration::from_secs(2);

/// Runs `run` until it returns, running it again after each panic.
///
/// A panic awaits `on_restart` with the panic's message, then waits `delay`. There is no cap on
/// restarts. The panicked future is dropped before `on_restart` runs, so any lock it held
/// is already released.
pub(crate) async fn supervise<F, Fut, R, RFut>(mut run: F, mut on_restart: R, delay: Duration)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
    R: FnMut(String) -> RFut,
    RFut: Future<Output = ()>,
{
    loop {
        match AssertUnwindSafe(run()).catch_unwind().await {
            Ok(()) => return,
            Err(panic) => on_restart(panic_message(&*panic).to_owned()).await,
        }
        tokio::time::sleep(delay).await;
    }
}

/// Messages consumed by the state processor.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum StateUpdate {
    /// New canonical block to reconcile against pending state.
    ///
    /// The optional acknowledgement fires once reconciliation and any cached
    /// replay finish. Tests use it to sequence delivery without sleeping.
    Canonical(RecoveredBlock<OpBlock>, Option<oneshot::Sender<()>>),
    /// Incoming flashblock payload to extend pending state.
    ///
    /// The optional acknowledgement fires once processing finishes, whatever the
    /// outcome. Tests use it to sequence injections without sleeping.
    Flashblock(MantleFlashblockPayload, Option<oneshot::Sender<()>>),
}

/// The consuming end of the update queue, paired with the depth counters its
/// producers keep (all updates, and slices alone).
///
/// They travel together: taking an update is what makes the counters drop, so an
/// owner that held only the receiver could not keep them honest.
#[derive(Debug)]
pub struct QueueConsumer {
    rx: Arc<Mutex<UnboundedReceiver<StateUpdate>>>,
    depth: Arc<AtomicUsize>,
    slice_depth: Arc<AtomicUsize>,
}

impl QueueConsumer {
    /// Pairs a receiver with the counters its senders increment: all updates, and
    /// slices alone.
    pub const fn new(
        rx: Arc<Mutex<UnboundedReceiver<StateUpdate>>>,
        depth: Arc<AtomicUsize>,
        slice_depth: Arc<AtomicUsize>,
    ) -> Self {
        Self { rx, depth, slice_depth }
    }

    /// Takes the next update, reporting how many remain queued behind it.
    async fn recv(&self) -> Option<(StateUpdate, usize)> {
        let update = self.rx.lock().await.recv().await?;
        if matches!(update, StateUpdate::Flashblock(..)) {
            self.slice_depth.fetch_sub(1, Ordering::Relaxed);
        }
        let waiting = self.depth.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
        Some((update, waiting))
    }
}

/// Processes flashblocks and canonical blocks to keep pending state updated.
#[derive(Debug)]
pub struct StateProcessor<Client> {
    queue: QueueConsumer,
    pending_blocks: Arc<ArcSwapOption<PendingBlocks>>,
    max_trailing_depth: u64,
    max_leading_depth: u64,
    client: Client,
    sender: Sender<Arc<PendingBlocks>>,
    cache: Arc<Mutex<FlashblockCache>>,
    live_state: StdMutex<Option<LivePendingState>>,
    base_fee_mismatches: ReportedBaseFeeMismatches,
}

impl<Client> StateProcessor<Client>
where
    Client: StateProviderFactory
        + ChainSpecProvider<ChainSpec = OpChainSpec>
        + BlockReaderIdExt<Header = Header>
        + Clone
        + 'static,
{
    fn lock_live_state(&self) -> StdMutexGuard<'_, Option<LivePendingState>> {
        self.live_state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn clear_live_state(&self) {
        *self.lock_live_state() = None;
    }

    fn set_live_state(&self, slice: SliceState, state_overrides: StateOverride) {
        *self.lock_live_state() = Some(LivePendingState { slice, state_overrides });
    }

    fn publish_pending_blocks(
        &self,
        mut pending_blocks_builder: PendingBlocksBuilder,
        slice: SliceState,
        state_overrides: StateOverride,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        // Every slice freezes a copy so the live database can keep mutating. The cost
        // grows with the overlay, so it is worth watching rather than assuming.
        let clone_started = Instant::now();
        let bundle_state = slice.snapshot();
        Metrics::bundle_state_clone_duration().record(clone_started.elapsed());
        Metrics::bundle_state_clone_size().record(bundle_state.size_hint() as f64);

        pending_blocks_builder.with_bundle_state(bundle_state);
        pending_blocks_builder.with_state_overrides(state_overrides.clone());

        let pending_blocks = Arc::new(pending_blocks_builder.build()?);

        // Deliberately read here rather than taking the loop's value: this guard
        // exists for the window between that read and now, so a fresher tip is the
        // whole point.
        let tip_at_publish = self.canonical_tip();
        if !self.extends_canonical_tip(&pending_blocks, tip_at_publish) {
            debug!(
                message = "built snapshot no longer leads the canonical tip, discarding",
                canonical_tip = ?tip_at_publish,
                latest_pending_block = pending_blocks.latest_block_number(),
            );
            Metrics::pending_drop_not_ahead().increment(1);
            self.clear_live_state();
            return Ok(None);
        }

        if !self.base_is_canonical(&pending_blocks) {
            Metrics::pending_drop_base_mismatch().increment(1);
            self.clear_live_state();
            return Ok(None);
        }

        self.set_live_state(slice, state_overrides);

        Ok(Some(pending_blocks))
    }

    /// Creates a new state processor wired to the provided channels and state.
    pub fn new(
        client: Client,
        pending_blocks: Arc<ArcSwapOption<PendingBlocks>>,
        max_trailing_depth: u64,
        max_leading_depth: u64,
        max_cache_ahead_blocks: u64,
        queue: QueueConsumer,
        sender: Sender<Arc<PendingBlocks>>,
    ) -> Self {
        let best = client.best_block_number().unwrap_or(0);
        let cache = FlashblockCache::new(best, max_cache_ahead_blocks);

        Self {
            pending_blocks,
            client,
            max_trailing_depth,
            max_leading_depth,
            queue,
            sender,
            cache: Arc::new(Mutex::new(cache)),
            live_state: StdMutex::new(None),
            base_fee_mismatches: ReportedBaseFeeMismatches::default(),
        }
    }

    /// Forgets everything a panicked run may have left half-applied: the
    /// served preview, the live execution state and the cached slices.
    ///
    /// The update being processed when the panic hit is lost; the rest of the
    /// queue is untouched.
    pub async fn reset_after_panic(&self, panic: &str) {
        self.pending_blocks.swap(None);
        self.clear_live_state();
        self.cache.lock().await.clear();
        Metrics::processor_restarts().increment(1);
        error!(
            message = "flashblocks state processor panicked; cleared the preview and the slice cache, restarting",
            panic = %panic,
            restart_in = ?PROCESSOR_RESTART_DELAY,
        );
    }

    /// Processes updates from the queue until the channel closes.
    pub async fn start(&self) {
        while let Some((update, waiting)) = self.queue.recv().await {
            Metrics::queue_depth().set(waiting as f64);

            // Read once per update and threaded down to every guard below it:
            // re-reading would let them disagree within one iteration, which shows up
            // as self-contradicting logs rather than as a wrong decision.
            let tip = self.canonical_tip();
            let prev_pending_blocks = self.load_pending_or_drop_stranded(tip);
            match update {
                StateUpdate::Canonical(block, ack) => {
                    debug!(message = "processing canonical block", block_number = block.number);
                    let next = match self.process_canonical_block(prev_pending_blocks, &block, tip)
                    {
                        Ok(pending) => pending,
                        Err(
                            e @ StateProcessorError::Protocol(ProtocolError::ParentHashMismatch {
                                ..
                            }),
                        ) => {
                            self.drop_on_parent_hash_mismatch(&e);
                            None
                        }
                        Err(e) => {
                            Metrics::canonical_reconcile_error().increment(1);
                            error!(
                                message = "could not process canonical block; dropping the preview",
                                error = %e,
                            );
                            None
                        }
                    };
                    if next.is_none() {
                        // An empty preview has no live state behind it.
                        self.clear_live_state();
                    }
                    self.pending_blocks.swap(next);
                    self.finish_canonical(block.number, tip).await;
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                }
                StateUpdate::Flashblock(flashblock, ack) => {
                    debug!(
                        message = "processing flashblock",
                        block_number = flashblock.metadata.block_number,
                        flashblock_index = flashblock.index
                    );
                    self.apply_flashblock(prev_pending_blocks, flashblock, tip).await;
                    if let Some(ack) = ack {
                        let _ = ack.send(());
                    }
                }
            }
        }
    }

    /// Advances the cache to canonical `block_number` and replays the heights
    /// after it, whether or not reconciliation succeeded. A height is replayed
    /// once the overlay ends at the one before it: stopping at `block_number + 1`
    /// strands later heights, and the next live slice then drops the overlay.
    ///
    /// A height the overlay already holds is not replayed: it got there live,
    /// after these slices were cached, so they are an earlier build or slices it
    /// already has.
    async fn finish_canonical(&self, block_number: BlockNumber, tip: Option<BlockNumber>) {
        self.cache.lock().await.update_canonical(block_number);

        let mut next = block_number + 1;
        loop {
            // `apply_flashblock` takes this lock again and it is not reentrant.
            let cached = self.cache.lock().await.drain(next);
            if cached.is_empty() {
                return;
            }
            let held = self.pending_blocks.load().as_ref().is_some_and(|pb| {
                (pb.earliest_block_number()..=pb.latest_block_number()).contains(&next)
            });
            if held {
                debug!(
                    message = "dropping cached flashblocks for a block the overlay already holds",
                    canonical_block = block_number,
                    dropped_block = next,
                    cached_count = cached.len(),
                );
            } else {
                debug!(
                    message = "replaying cached flashblocks after canonical block",
                    canonical_block = block_number,
                    replayed_block = next,
                    cached_count = cached.len(),
                );
                for flashblock in cached {
                    let prev = self.load_pending_or_drop_stranded(tip);
                    self.apply_flashblock(prev, flashblock, tip).await;
                }
            }
            if self.pending_blocks.load().as_ref().is_none_or(|pb| pb.latest_block_number() != next)
            {
                return;
            }
            next += 1;
        }
    }

    /// Rejects a flashblock that would push the overlay too far ahead of canonical.
    ///
    /// Placed on the flashblock path rather than in `reconcile`: a stalled canonical
    /// produces no `StateUpdate::Canonical`, so a check there would never run.
    fn exceeds_leading_depth(
        &self,
        flashblock: &MantleFlashblockPayload,
        tip: Option<BlockNumber>,
    ) -> bool {
        // An unknown tip admits the slice: refusing work we cannot justify refusing
        // would stall the overlay on a transient provider error.
        let Some(tip) = tip else { return false };
        let leading = flashblock.metadata.block_number.saturating_sub(tip);
        leading > self.max_leading_depth
    }

    /// The node's canonical tip, or `None` when the provider cannot answer.
    ///
    /// Callers decide what `None` means for them: admitting a slice is the safe
    /// default on the flashblock path, keeping the snapshot is the safe default on
    /// the guard paths. Nothing here chooses for them.
    fn canonical_tip(&self) -> Option<BlockNumber> {
        match self.client.best_block_number() {
            Ok(tip) => Some(tip),
            Err(e) => {
                warn!(message = "could not read the canonical tip", error = %e);
                None
            }
        }
    }

    /// Returns `true` when the chain has already canonicalised this slice's block.
    ///
    /// Executing it cannot produce a publishable snapshot, and doing the work anyway
    /// is what lets a backlog sustain itself: superseded payloads occupy the single
    /// consumer while fresh ones wait behind them.
    fn is_superseded(
        &self,
        flashblock: &MantleFlashblockPayload,
        tip: Option<BlockNumber>,
    ) -> bool {
        tip.is_some_and(|tip| flashblock.metadata.block_number <= tip)
    }

    /// Returns `true` when the snapshot still extends past the chain tip.
    ///
    /// A snapshot whose latest block is already canonical holds nothing pending, so
    /// publishing it would serve `pending` from a base the chain has passed.
    ///
    /// Only a race reaches this: every reconciliation branch that rebuilds has
    /// already established `latest > tip`, but the chain can move while the rebuild
    /// runs. An unknown tip keeps the snapshot.
    fn extends_canonical_tip(
        &self,
        pending_blocks: &PendingBlocks,
        tip: Option<BlockNumber>,
    ) -> bool {
        tip.is_none_or(|tip| pending_blocks.leads(tip))
    }

    /// Fails when the chain has the parent height under a different hash.
    ///
    /// Earlier than `base_is_canonical` and per block: executing on the wrong
    /// parent is never useful, and only the overlay's earliest block is checked at
    /// publish. A parent the chain does not have yet, or a provider error, is left
    /// to the other guards.
    fn ensure_canonical_parent(&self, block_number: BlockNumber, declared: B256) -> Result<()> {
        let Some(parent_number) = block_number.checked_sub(1) else { return Ok(()) };
        match self.client.block_hash(parent_number) {
            Ok(Some(canonical)) if canonical != declared => {
                Err(ProtocolError::ParentHashMismatch { block_number, declared, canonical }.into())
            }
            _ => Ok(()),
        }
    }

    /// Drops the overlay after a base payload named a non-canonical parent.
    fn drop_on_parent_hash_mismatch(&self, error: &StateProcessorError) {
        Metrics::parent_hash_mismatch().increment(1);
        warn!(message = "base payload is not built on the canonical parent, dropping the overlay", %error);
        self.clear_live_state();
        self.pending_blocks.swap(None);
    }

    /// Returns `true` when the snapshot's base block is still the canonical block
    /// at that height.
    ///
    /// The parent-hash and predecessor checks judge a block before it runs; this
    /// one catches a snapshot whose base the chain replaced after it was built —
    /// a reorg or a failover putting a different block at the same height.
    ///
    /// Read on every publish rather than driven by canonical notifications: a head
    /// rollback whose target has left the engine's in-memory tree emits none, and a
    /// guard waiting to be told would never run for that shape.
    ///
    /// Fails closed — a base that cannot be confirmed is treated as a bad one. This
    /// is a publish-time check, not a continuous invariant: a snapshot that already
    /// published and is later invalidated keeps being served until the next publish
    /// attempt runs this check again.
    fn base_is_canonical(&self, pending_blocks: &PendingBlocks) -> bool {
        // Saturating to 0 would compare against genesis and always mismatch, logging
        // a reorg that did not happen. There is no flashblock for block 0, so this is
        // unreachable; the assert catches a violation instead of misdiagnosing it.
        debug_assert!(
            pending_blocks.earliest_block_number() >= 1,
            "pending overlay's earliest block cannot be genesis"
        );
        let base_number = pending_blocks.earliest_block_number().saturating_sub(1);
        let declared = pending_blocks.parent_hash();

        match self.client.block_hash(base_number) {
            Ok(Some(canonical)) if canonical == declared => true,
            Ok(Some(canonical)) => {
                warn!(
                    message = "pending snapshot is anchored to a block that is no longer canonical",
                    base_number,
                    declared = %declared,
                    canonical = %canonical,
                );
                false
            }
            Ok(None) => {
                warn!(
                    message = "pending snapshot is anchored to a height the chain no longer has",
                    base_number,
                    declared = %declared,
                );
                false
            }
            Err(err) => {
                warn!(
                    message = "could not confirm the pending snapshot's base block",
                    base_number,
                    declared = %declared,
                    %err,
                );
                false
            }
        }
    }

    /// Returns `true` when the snapshot has fallen too far behind to be worth keeping.
    ///
    /// Measured from `latest`, not `earliest`: `PendingBlocksBuilder::from_previous`
    /// carries the earliest header forward unchanged, so `tip - earliest` is the
    /// snapshot's width, which the trailing-depth limit already governs.
    ///
    /// Reuses `max_trailing_depth` deliberately. Since `earliest <= latest`, this
    /// bound is strictly weaker than the one `DepthLimitExceeded` applies, so it can
    /// only fire where reconciliation would already have rebuilt — it just does not
    /// wait for a notification that may never come.
    fn is_stranded_behind_tip(
        &self,
        pending_blocks: &PendingBlocks,
        tip: Option<BlockNumber>,
    ) -> bool {
        tip.is_some_and(|tip| {
            tip.saturating_sub(pending_blocks.latest_block_number()) > self.max_trailing_depth
        })
    }

    /// Loads the published snapshot, dropping it first if it is stranded behind the tip.
    ///
    /// Every other staleness guard runs inside `process_canonical_block`, so a stream
    /// that delivers slices but no canonical notifications would otherwise leave the
    /// overlay anchored wherever it was, indefinitely.
    fn load_pending_or_drop_stranded(
        &self,
        tip: Option<BlockNumber>,
    ) -> Option<Arc<PendingBlocks>> {
        let pending_blocks = self.pending_blocks.load_full()?;

        if !self.is_stranded_behind_tip(&pending_blocks, tip) {
            return Some(pending_blocks);
        }

        debug!(
            message = "pending snapshot stranded behind the canonical tip, dropping",
            canonical_tip = ?tip,
            latest_pending_block = pending_blocks.latest_block_number(),
            max_trailing_depth = self.max_trailing_depth,
        );
        Metrics::pending_drop_stranded().increment(1);
        self.clear_live_state();
        self.pending_blocks.store(None);

        None
    }

    /// Canonical height to reconcile a notification against.
    ///
    /// Canonical notifications and slices share one queue, so under backlog the
    /// notification being handled can sit far below the chain. Reconciling against it
    /// alone evaluates every guard in a stale frame: the overlay keeps trailing the
    /// real tip while `CatchUp` and the depth limit both read as satisfied. Taking the
    /// larger of the two keeps the guards anchored to the chain. Falls back to the
    /// notification when the provider cannot answer, which is what the pre-tip
    /// behaviour was.
    fn effective_canonical_number(notified: BlockNumber, tip: Option<BlockNumber>) -> BlockNumber {
        tip.map_or(notified, |tip| notified.max(tip))
    }

    async fn apply_flashblock(
        &self,
        prev_pending_blocks: Option<Arc<PendingBlocks>>,
        flashblock: MantleFlashblockPayload,
        tip: Option<BlockNumber>,
    ) {
        if self.is_superseded(&flashblock, tip) {
            debug!(
                message = "flashblock is for an already canonical block, skipping",
                block_number = flashblock.metadata.block_number,
                flashblock_index = flashblock.index,
                canonical_tip = ?tip,
            );
            Metrics::flashblock_superseded().increment(1);
            return;
        }

        if self.exceeds_leading_depth(&flashblock, tip) {
            // Leading depth bounds published previews, not the early-arrival
            // cache. Preserve restartable slices within its independent window.
            let block_number = flashblock.metadata.block_number;
            let index = flashblock.index;
            let mut cache = self.cache.lock().await;
            if cache.is_cacheable(block_number) && cache.insert_resumable(flashblock) {
                debug!(
                    message = "cached flashblock beyond the overlay leading depth",
                    block_number, index,
                );
                return;
            }
            Metrics::leading_depth_exceeded().increment(1);
            warn!(
                message = "flashblock leads canonical beyond the configured depth, dropping",
                block_number,
                flashblock_index = index,
                max_leading_depth = self.max_leading_depth,
            );
            return;
        }

        let start_time = Instant::now();
        // Kept to tell "the overlay moved" from "the slice was ignored": the
        // `Duplicate` arm hands the previous snapshot straight back, and
        // re-broadcasting it makes subscribers replay a batch of transactions
        // they have already seen. The published value is a *delta* —
        // `get_latest_flashblock_logs` skips the first
        // `latest_flashblock_tx_start`, a field frozen when the snapshot was
        // built — so sending the same `Arc` twice recomputes the same
        // non-empty slice rather than an empty one.
        let previous = prev_pending_blocks.clone();
        match self.process_flashblock(prev_pending_blocks, &flashblock) {
            Ok(new_pending_blocks) => {
                if let Some(ref pb) = new_pending_blocks &&
                    !previous.as_ref().is_some_and(|old| Arc::ptr_eq(old, pb))
                {
                    _ = self.sender.send(Arc::clone(pb));
                }
                self.pending_blocks.swap(new_pending_blocks);
                Metrics::block_processing_duration().record(start_time.elapsed());
            }
            Err(e) => {
                match e {
                    StateProcessorError::Protocol(ProtocolError::StalePredecessor) => {
                        Metrics::stale_predecessor().increment(1);
                        warn!(
                            message = "base slice does not link to the overlay; restarting from the canonical parent",
                            block = %flashblock.metadata.block_number,
                        );
                        // Fail closed: the overlay this slice refused to extend is not served.
                        self.clear_live_state();
                        self.pending_blocks.swap(None);
                        // The same path as a fresh start, cached if the parent has not landed.
                        match self.process_flashblock(None, &flashblock) {
                            Ok(new_pending_blocks) => {
                                if let Some(ref pb) = new_pending_blocks {
                                    _ = self.sender.send(Arc::clone(pb));
                                }
                                self.pending_blocks.swap(new_pending_blocks);
                                Metrics::block_processing_duration().record(start_time.elapsed());
                            }
                            Err(StateProcessorError::Provider(
                                ProviderError::MissingCanonicalHeader { .. },
                            )) => {
                                self.cache_or_drop(flashblock, "pending canonical parent").await;
                            }
                            Err(
                                e @ StateProcessorError::Protocol(
                                    ProtocolError::ParentHashMismatch { .. },
                                ),
                            ) => self.drop_on_parent_hash_mismatch(&e),
                            Err(e) => {
                                error!(
                                    message = "could not process flashblock from the canonical parent",
                                    error = %e,
                                );
                                Metrics::block_processing_error().increment(1);
                            }
                        }
                        return;
                    }
                    StateProcessorError::Protocol(ProtocolError::ParentHashMismatch { .. }) => {
                        // Fail closed and do not cache: the parent is canonical already,
                        // so a replay would hit the same mismatch.
                        self.drop_on_parent_hash_mismatch(&e);
                        return;
                    }
                    StateProcessorError::Provider(ProviderError::MissingCanonicalHeader {
                        ..
                    }) => {
                        if previous.is_some() {
                            // With a preview held, only its own anchor can be missing, so
                            // the preview must not be served any longer.
                            warn!(
                                message = "canonical anchor of the overlay is gone, dropping the overlay",
                                error = %e,
                            );
                            Metrics::block_processing_error().increment(1);
                            self.clear_live_state();
                            self.pending_blocks.swap(None);
                            self.cache_or_drop(flashblock, "pending canonical block").await;
                            return;
                        }
                        let inserted = self.cache.lock().await.insert_resumable(flashblock);
                        if inserted {
                            debug!(message = "cached flashblock pending canonical block", error = %e);
                            return;
                        }
                    }
                    StateProcessorError::MissingFirstFlashblock |
                    StateProcessorError::NonConsecutiveBlock { .. } => {
                        // A slice that cannot extend the current overlay is still a
                        // valid restart point when it carries a base payload, so cache
                        // it instead of dropping it; higher indices are only useful
                        // once their predecessor is cached.
                        self.cache_or_drop(flashblock, "pending its predecessor").await;
                        return;
                    }
                    _ => {}
                }

                // Fail closed: an overlay that could not take this slice is stale.
                self.clear_live_state();
                self.pending_blocks.swap(None);
                error!(message = "could not process flashblock, dropping the overlay", error = %e);
                Metrics::block_processing_error().increment(1);
            }
        }
    }

    /// Caches `flashblock` as a restart point, or, when it cannot be one,
    /// drops it with a warning and a count rather than without a trace.
    ///
    /// Only index 0, or a slice whose predecessor is cached, can be resumed
    /// from; anything else is lost, along with the preview of its block until
    /// the canonical chain or a later base slice catches up.
    async fn cache_or_drop(&self, flashblock: MantleFlashblockPayload, waiting_for: &str) {
        let block_number = flashblock.metadata.block_number;
        let index = flashblock.index;
        if self.cache.lock().await.insert_resumable(flashblock) {
            debug!(message = "cached flashblock", waiting_for, block_number, index);
            return;
        }
        Metrics::uncached_slice_dropped().increment(1);
        warn!(
            message = "flashblock can neither extend the overlay nor be cached, dropping",
            waiting_for, block_number, index,
        );
    }

    #[instrument(level = "debug", skip_all, fields(block_number = block.number))]
    fn process_canonical_block(
        &self,
        prev_pending_blocks: Option<Arc<PendingBlocks>>,
        block: &RecoveredBlock<OpBlock>,
        tip: Option<BlockNumber>,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        let pending_blocks = match &prev_pending_blocks {
            Some(pb) => pb,
            None => {
                debug!(message = "no pending state to update with canonical block, skipping");
                self.clear_live_state();
                return Ok(None);
            }
        };

        let mut flashblocks = pending_blocks.get_flashblocks();
        let num_flashblocks_for_canon =
            flashblocks.iter().filter(|fb| fb.metadata.block_number == block.number).count();
        Metrics::flashblocks_in_block().record(num_flashblocks_for_canon as f64);
        Metrics::pending_snapshot_height().set(pending_blocks.latest_block_number() as f64);

        let tracked_txns = pending_blocks.get_transactions_for_block(block.number);
        let tracked_txn_hashes: Vec<_> = tracked_txns.map(|tx| tx.tx_hash()).collect();
        let block_txn_hashes: Vec<_> =
            block.body().transactions.iter().map(|tx| *tx.hash()).collect();

        let reorg_result = ReorgDetector::detect(&tracked_txn_hashes, &block_txn_hashes);
        let reorg_detected = reorg_result.is_reorg();

        let strategy = CanonicalBlockReconciler::reconcile(
            Some(pending_blocks.earliest_block_number()),
            Some(pending_blocks.latest_block_number()),
            Self::effective_canonical_number(block.number, tip),
            self.max_trailing_depth,
            reorg_detected,
        );

        match strategy {
            ReconciliationStrategy::CatchUp => {
                debug!(
                    message = "pending snapshot cleared because canonical caught up",
                    latest_pending_block = pending_blocks.latest_block_number(),
                    canonical_block = block.number,
                );
                Metrics::pending_clear_catchup().increment(1);
                Metrics::pending_snapshot_fb_index()
                    .set(pending_blocks.latest_flashblock_index() as f64);
                self.clear_live_state();
                Ok(None)
            }
            ReconciliationStrategy::HandleReorg => {
                warn!(
                    message = "reorg detected, recomputing pending flashblocks going ahead of reorg",
                    tracked_txn_hashes = ?tracked_txn_hashes,
                    block_txn_hashes = ?block_txn_hashes,
                );
                Metrics::pending_clear_reorg().increment(1);

                flashblocks.retain(|flashblock| flashblock.metadata.block_number > block.number);
                self.build_pending_state(None, &flashblocks, false)
            }
            ReconciliationStrategy::DepthLimitExceeded { depth, max_depth } => {
                debug!(
                    message = "pending blocks depth exceeds max depth, resetting pending blocks",
                    pending_blocks_depth = depth,
                    max_depth = max_depth,
                );

                flashblocks.retain(|flashblock| flashblock.metadata.block_number > block.number);
                self.build_pending_state(None, &flashblocks, false)
            }
            ReconciliationStrategy::Continue => {
                debug!(
                    message = "canonical block behind latest pending block, continuing with existing pending state",
                    latest_pending_block = pending_blocks.latest_block_number(),
                    earliest_pending_block = pending_blocks.earliest_block_number(),
                    canonical_block = block.number,
                    pending_txns_for_block = ?tracked_txn_hashes.len(),
                    canonical_txns_for_block = ?block_txn_hashes.len(),
                );
                // Deliberately not retained: dropping older flashblocks would lose
                // the `earliest` block number that the trailing-depth guard measures.
                self.build_pending_state(prev_pending_blocks, &flashblocks, false)
            }
            ReconciliationStrategy::NoPendingState => {
                debug!(message = "no pending state to update with canonical block, skipping");
                Ok(None)
            }
        }
    }

    fn process_flashblock(
        &self,
        prev_pending_blocks: Option<Arc<PendingBlocks>>,
        flashblock: &MantleFlashblockPayload,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        let pending_blocks = match &prev_pending_blocks {
            Some(pb) => pb,
            None => {
                if flashblock.index == 0 {
                    return self.build_pending_state(None, std::slice::from_ref(flashblock), true);
                }

                return Err(StateProcessorError::MissingFirstFlashblock);
            }
        };

        // A base slice whose parent block is in the overlay extends it only when it
        // names that block's last slice by position and content. Anything else goes
        // to the canonical parent instead.
        if flashblock.index == 0 &&
            let Some(parent_number) = flashblock.metadata.block_number.checked_sub(1) &&
            let Some(parent_last) = pending_blocks.last_flashblock_of(parent_number) &&
            !base_links_to_overlay(
                (
                    FlashblockId { block_number: parent_number, index: parent_last.index },
                    parent_last.diff.block_hash,
                ),
                flashblock.metadata.prev_flashblock_id,
                flashblock.metadata.prev_flashblock_hash,
            )
        {
            return Err(ProtocolError::StalePredecessor.into());
        }

        // The next slice of the tracked build must follow the overlay's latest slice by
        // content. Only the next one: a duplicate names the slice before the latest,
        // and gaps and other builds are the validator's to judge.
        if flashblock.index > 0 &&
            flashblock.payload_id == pending_blocks.payload_id() &&
            flashblock.metadata.block_number == pending_blocks.latest_block_number() &&
            flashblock.index == pending_blocks.latest_flashblock_index().saturating_add(1) &&
            let Some(latest) =
                pending_blocks.last_flashblock_of(pending_blocks.latest_block_number()) &&
            !slice_follows_by_content(
                latest.diff.block_hash,
                flashblock.metadata.prev_flashblock_hash,
            )
        {
            Metrics::slice_content_mismatch().increment(1);
            warn!(
                message = "slice does not follow the overlay's latest slice by content; dropping the overlay",
                block = %flashblock.metadata.block_number,
                index = %flashblock.index,
            );
            self.clear_live_state();
            return Ok(None);
        }

        let incoming_build = if flashblock.payload_id == pending_blocks.payload_id() {
            IncomingBuild::Same
        } else if flashblock.base.is_some() {
            IncomingBuild::OtherWithBase
        } else {
            IncomingBuild::OtherWithoutBase
        };

        let validation_result = FlashblockSequenceValidator::validate(
            pending_blocks.latest_block_number(),
            pending_blocks.latest_flashblock_index(),
            flashblock.metadata.block_number,
            flashblock.index,
            flashblock.metadata.prev_flashblock_id,
            incoming_build,
        );

        match validation_result {
            SequenceValidationResult::NextInSequence => {
                self.build_pending_state_for_same_block(pending_blocks, flashblock)
            }
            SequenceValidationResult::FirstOfNextBlock => {
                self.build_pending_state_for_next_block(pending_blocks, flashblock)
            }
            SequenceValidationResult::Duplicate => {
                Metrics::unexpected_block_order().increment(1);
                warn!(
                    message = "received duplicate flashblock for current block, ignoring",
                    curr_block = %pending_blocks.latest_block_number(),
                    flashblock_index = %flashblock.index,
                );
                Ok(prev_pending_blocks)
            }
            SequenceValidationResult::RebuiltBlock => {
                // Not `unexpected_block_order`: a second build of a height is
                // something the sequencer does on purpose, and counting it
                // there would drown the stream faults that counter is read for.
                Metrics::rebuilt_block().increment(1);
                info!(
                    message = "the sequencer started this block again; rebuilding from its new base slice",
                    curr_block = %pending_blocks.latest_block_number(),
                    curr_flashblock_index = %pending_blocks.latest_flashblock_index(),
                );
                // The overlay is replaced rather than extended, so the live
                // state it was carrying belongs to the abandoned attempt.
                self.clear_live_state();
                // Only the rebuilt block is dropped. The blocks under it are
                // usually not canonical yet — the overlay is what runs ahead of
                // the chain — so rebuilding from canonical state alone could
                // not reach the rebuilt block's parent.
                let mut flashblocks = pending_blocks.get_flashblocks();
                flashblocks
                    .retain(|fb| fb.metadata.block_number < flashblock.metadata.block_number);
                flashblocks.push(flashblock.clone());
                self.build_pending_state(None, &flashblocks, true)
            }
            SequenceValidationResult::ForeignBuild => {
                // Its own counter, not `unexpected_block_order`: the stream is
                // not faulty, it is a correct stream of a build this node never
                // saw the start of. What it reports is that a resume handed
                // over a replacement's continuation without its base — the one
                // signal that situation otherwise leaves.
                Metrics::foreign_build_slice().increment(1);
                warn!(
                    message = "received a slice from another build of the tracked block; dropping the overlay rather than splicing",
                    block = %flashblock.metadata.block_number,
                    new_flashblock_index = %flashblock.index,
                    curr_flashblock_index = %pending_blocks.latest_flashblock_index(),
                );
                self.clear_live_state();
                Ok(None)
            }
            SequenceValidationResult::InvalidNewBlockIndex { block_number, index } => {
                Metrics::unexpected_block_order().increment(1);
                // The slice is not applicable to this overlay, but it invalidates
                // nothing either: leaving both the snapshot and the live state
                // alone keeps them paired, so a slice that does continue the
                // tracked sequence still executes incrementally.
                warn!(
                    message = "received flashblock for a non-consecutive block, leaving pending state untouched",
                    curr_block = %pending_blocks.latest_block_number(),
                    new_block = %block_number,
                    new_flashblock_index = %index,
                );
                Err(StateProcessorError::NonConsecutiveBlock {
                    block_number,
                    index,
                    tracked_block_number: pending_blocks.latest_block_number(),
                })
            }
            SequenceValidationResult::NonSequentialGap { expected, actual } => {
                Metrics::unexpected_block_order().increment(1);
                error!(
                    curr_block = %pending_blocks.latest_block_number(),
                    expected_flashblock_index = %expected,
                    actual_flashblock_index = %actual,
                    "received non-sequential flashblock index for current block"
                );
                self.clear_live_state();
                Ok(None)
            }
            // A later block's base naming a slice this overlay never saw: a block
            // was missed. Unlike a base with no predecessor, the link says the
            // stream and the overlay disagree, so the overlay is dropped; the
            // `StalePredecessor` path then keeps the slice as a restart point.
            SequenceValidationResult::NonSequentialPredecessor { .. }
                if flashblock.base.is_some() &&
                    flashblock.metadata.block_number > pending_blocks.latest_block_number() =>
            {
                Err(ProtocolError::StalePredecessor.into())
            }
            SequenceValidationResult::NonSequentialPredecessor { expected, actual } => {
                Metrics::unexpected_block_order().increment(1);
                error!(
                    curr_block = %pending_blocks.latest_block_number(),
                    curr_flashblock_index = %pending_blocks.latest_flashblock_index(),
                    new_block = %flashblock.metadata.block_number,
                    new_flashblock_index = %flashblock.index,
                    expected_prev_block = %expected.block_number,
                    expected_prev_index = %expected.index,
                    actual_prev_block = %actual.block_number,
                    actual_prev_index = %actual.index,
                    "received flashblock with non-sequential predecessor link"
                );
                self.clear_live_state();
                Ok(None)
            }
        }
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            block_number = flashblock.metadata.block_number,
            flashblock_index = flashblock.index
        )
    )]
    fn build_pending_state_for_same_block(
        &self,
        prev_pending_blocks: &Arc<PendingBlocks>,
        flashblock: &MantleFlashblockPayload,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        let latest_block_base = prev_pending_blocks.latest_block_base().clone();
        let latest_block_l1_block_info = prev_pending_blocks.latest_block_l1_block_info().clone();
        let latest_flashblock_tx_start = prev_pending_blocks.pending_transaction_count();

        // Taken through a temporary guard: the rebuild in the fallback below writes the
        // live state back, so holding the guard across it deadlocks this thread.
        //
        // On every failure below the `db` is **not put back**: it may hold half a
        // transaction's writes. The caller drops the overlay on failure, so nothing
        // would read it anyway.
        let live_state = self.lock_live_state().take();
        let Some(LivePendingState { mut slice, state_overrides }) = live_state else {
            warn!(
                message = "live pending state unavailable, falling back to full rebuild",
                block_number = flashblock.metadata.block_number,
                flashblock_index = flashblock.index,
                path = "same_block"
            );
            let mut flashblocks = prev_pending_blocks.get_flashblocks();
            flashblocks.push(flashblock.clone());
            return self.build_pending_state(
                Some(Arc::clone(prev_pending_blocks)),
                &flashblocks,
                true,
            );
        };

        let latest_header = prev_pending_blocks.latest_header();
        let mut latest_block_flashblocks = prev_pending_blocks.latest_block_flashblocks();
        latest_block_flashblocks.push(flashblock.clone());
        let latest_block_header =
            BlockAssembler::refresh_same_block_header(&latest_header, &latest_block_flashblocks)?;

        slice
            .db
            .cache
            .block_hashes
            .insert(U256::from(latest_block_base.block_number - 1), latest_block_base.parent_hash);

        let evm_config = OpEvmConfig::optimism(self.client.chain_spec());
        let evm_env = evm_config
            .evm_env(&latest_header)
            .map_err(|e| ExecutionError::EvmEnv(e.to_string()))?;
        let block_state = std::mem::take(&mut slice.block);
        let evm = evm_config.evm_with_env(&mut slice.db, evm_env);

        let previous_block_transaction_count = prev_pending_blocks.latest_block_transaction_count();
        let pending_block = Block {
            header: Header {
                parent_hash: latest_block_base.parent_hash,
                number: latest_block_base.block_number,
                timestamp: latest_block_base.timestamp,
                gas_limit: latest_block_base.gas_limit,
                base_fee_per_gas: Some(latest_block_base.base_fee_per_gas.saturating_to()),
                ..Default::default()
            },
            body: BlockBody {
                transactions: flashblock
                    .diff
                    .transactions
                    .iter()
                    .map(|tx| OpTxEnvelope::decode_2718_exact(tx.as_ref()))
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|e| ExecutionError::BlockConversion(e.to_string()))?,
                ..Default::default()
            },
        };
        let latest_block_transaction_count =
            previous_block_transaction_count + pending_block.body.transactions.len();
        let recovery_start = Instant::now();
        let txs_with_senders: Vec<(OpTxEnvelope, Address)> = pending_block
            .body
            .transactions
            .par_iter()
            .cloned()
            .map(|tx| -> Result<(OpTxEnvelope, Address)> {
                let sender = tx.recover_signer()?;
                Ok((tx, sender))
            })
            .collect::<Result<_>>()?;
        Metrics::sender_recovery_duration().record(recovery_start.elapsed());

        let mut pending_blocks_builder = PendingBlocksBuilder::from_previous(prev_pending_blocks);
        pending_blocks_builder.with_flashblocks([flashblock.clone()]);
        pending_blocks_builder.replace_latest_header(latest_block_header);

        let mut pending_state_builder = PendingStateBuilder::new(
            self.client.chain_spec(),
            evm,
            block_state,
            pending_block,
            None,
            latest_block_l1_block_info.clone(),
            state_overrides,
        );
        pending_state_builder.set_execution_offsets(
            prev_pending_blocks.latest_block_cumulative_gas_used(),
            prev_pending_blocks.latest_block_next_log_index(),
        );

        for (offset, (transaction, sender)) in txs_with_senders.into_iter().enumerate() {
            let tx_hash = transaction.tx_hash();
            let idx = previous_block_transaction_count + offset;
            Self::execute_into_builder(
                &mut pending_state_builder,
                &mut pending_blocks_builder,
                idx,
                tx_hash,
                transaction,
                sender,
            )?;
        }

        let latest_block_cumulative_gas_used = pending_state_builder.cumulative_gas_used();
        check_execution_gas(
            flashblock.metadata.block_number,
            flashblock.index,
            latest_block_cumulative_gas_used,
            flashblock.diff.gas_used,
        );
        let latest_block_next_log_index = pending_state_builder.next_log_index();
        let (cache, block_state, state_overrides) = pending_state_builder.finish();
        slice.merge(cache);
        slice.block = block_state;
        pending_blocks_builder.with_latest_block_context(
            latest_flashblock_tx_start,
            latest_block_base,
            latest_block_l1_block_info,
            latest_block_transaction_count,
            latest_block_cumulative_gas_used,
            latest_block_next_log_index,
        );
        self.publish_pending_blocks(pending_blocks_builder, slice, state_overrides)
    }

    #[instrument(
        level = "debug",
        skip_all,
        fields(
            block_number = flashblock.metadata.block_number,
            flashblock_index = flashblock.index
        )
    )]
    fn build_pending_state_for_next_block(
        &self,
        prev_pending_blocks: &Arc<PendingBlocks>,
        flashblock: &MantleFlashblockPayload,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        let Some(base) = flashblock.base.clone() else {
            return Err(StateProcessorError::MissingFirstFlashblock);
        };
        self.ensure_canonical_parent(base.block_number, base.parent_hash)?;

        // Taken through a temporary guard: the rebuild in the fallback below writes the
        // live state back, so holding the guard across it deadlocks this thread.
        //
        // On every failure below the `db` is **not put back**: it may hold half a
        // transaction's writes. The caller drops the overlay on failure, so nothing
        // would read it anyway.
        let live_state = self.lock_live_state().take();
        let Some(LivePendingState { mut slice, state_overrides }) = live_state else {
            warn!(
                message = "live pending state unavailable, falling back to full rebuild",
                block_number = flashblock.metadata.block_number,
                flashblock_index = flashblock.index,
                path = "next_block"
            );
            let mut flashblocks = prev_pending_blocks.get_flashblocks();
            flashblocks.push(flashblock.clone());
            return self.build_pending_state(
                Some(Arc::clone(prev_pending_blocks)),
                &flashblocks,
                true,
            );
        };

        let previous_header = prev_pending_blocks.latest_header();
        let current_block = BlockAssembler::assemble(std::slice::from_ref(flashblock))?;
        let l1_block_info = current_block.l1_block_info()?;
        let AssembledBlock { block: assembled_block, header: assembled_header, .. } = current_block;
        let pending_block = Block {
            header: Header {
                parent_hash: base.parent_hash,
                number: base.block_number,
                timestamp: base.timestamp,
                gas_limit: base.gas_limit,
                base_fee_per_gas: Some(base.base_fee_per_gas.saturating_to()),
                ..Default::default()
            },
            body: assembled_block.body,
        };

        slice.db.cache.block_hashes.insert(U256::from(base.block_number - 1), base.parent_hash);

        let evm_config = OpEvmConfig::optimism(self.client.chain_spec());
        let evm_env = next_block_evm_env(
            &evm_config,
            &previous_header,
            &base,
            flashblock.payload_id,
            &self.base_fee_mismatches,
        )?;
        slice.next_block();
        let pre = slice.apply_pre_execution_changes(
            &evm_config,
            evm_env,
            next_block_execution_ctx(&evm_config, &previous_header, &base),
        )?;
        let block_state = std::mem::take(&mut slice.block);
        let evm = evm_config.evm_with_env(&mut slice.db, evm_env);

        let recovery_start = Instant::now();
        let txs_with_senders: Vec<(OpTxEnvelope, Address)> = pending_block
            .body
            .transactions
            .par_iter()
            .cloned()
            .map(|tx| -> Result<(OpTxEnvelope, Address)> {
                let sender = tx.recover_signer()?;
                Ok((tx, sender))
            })
            .collect::<Result<_>>()?;
        Metrics::sender_recovery_duration().record(recovery_start.elapsed());

        let mut pending_blocks_builder = PendingBlocksBuilder::from_previous(prev_pending_blocks);
        pending_blocks_builder.with_flashblocks([flashblock.clone()]);
        pending_blocks_builder.with_header(assembled_header);

        let mut pending_state_builder = PendingStateBuilder::new(
            self.client.chain_spec(),
            evm,
            block_state,
            pending_block,
            None,
            l1_block_info.clone(),
            state_overrides,
        );
        pending_state_builder.write_pre_execution_overrides(&pre)?;

        for (idx, (transaction, sender)) in txs_with_senders.into_iter().enumerate() {
            let tx_hash = transaction.tx_hash();
            Self::execute_into_builder(
                &mut pending_state_builder,
                &mut pending_blocks_builder,
                idx,
                tx_hash,
                transaction,
                sender,
            )?;
        }

        let latest_block_cumulative_gas_used = pending_state_builder.cumulative_gas_used();
        check_execution_gas(
            flashblock.metadata.block_number,
            flashblock.index,
            latest_block_cumulative_gas_used,
            flashblock.diff.gas_used,
        );
        let latest_block_next_log_index = pending_state_builder.next_log_index();
        let (cache, block_state, state_overrides) = pending_state_builder.finish();
        slice.merge(cache);
        slice.block = block_state;
        pending_blocks_builder.with_latest_block_context(
            prev_pending_blocks.pending_transaction_count(),
            base,
            l1_block_info,
            flashblock.diff.transactions.len(),
            latest_block_cumulative_gas_used,
            latest_block_next_log_index,
        );

        self.publish_pending_blocks(pending_blocks_builder, slice, state_overrides)
    }

    #[instrument(level = "debug", skip_all, fields(num_flashblocks = flashblocks.len()))]
    fn build_pending_state(
        &self,
        prev_pending_blocks: Option<Arc<PendingBlocks>>,
        flashblocks: &[MantleFlashblockPayload],
        compare_reported_gas: bool,
    ) -> Result<Option<Arc<PendingBlocks>>> {
        let mut flashblocks_per_block =
            BTreeMap::<BlockNumber, Vec<MantleFlashblockPayload>>::new();
        for flashblock in flashblocks {
            flashblocks_per_block
                .entry(flashblock.metadata.block_number)
                .or_default()
                .push(flashblock.clone());
        }

        let Some(&earliest_block_number) = flashblocks_per_block.keys().min() else {
            return Ok(None);
        };
        let canonical_block =
            earliest_block_number.checked_sub(1).ok_or(ProtocolError::GenesisFlashblock)?;
        let mut last_block_header = self
            .client
            .header_by_number(canonical_block)
            .map_err(|e| ProviderError::StateProvider(e.to_string()))?
            .ok_or(ProviderError::MissingCanonicalHeader { block_number: canonical_block })?;

        let evm_config = OpEvmConfig::optimism(self.client.chain_spec());
        let state_provider = self
            .client
            .state_by_block_number_or_tag(BlockNumberOrTag::Number(canonical_block))
            .map_err(|e| ProviderError::StateProvider(e.to_string()))?;
        let state_provider_db =
            StateProviderDatabase::new(state_provider.into_evm_state_provider());
        let mut pending_blocks_builder = PendingBlocksBuilder::new();

        let mut slice = SliceState::new(CacheDB::new(Db::new(state_provider_db)));
        let mut first_block = true;

        let mut state_overrides =
            prev_pending_blocks.as_ref().map_or_else(StateOverride::default, |pending_blocks| {
                pending_blocks.get_state_overrides().unwrap_or_default()
            });

        let last_block_number =
            *flashblocks_per_block.keys().next_back().unwrap_or(&earliest_block_number);
        let mut total_transaction_count = 0usize;
        for (block_number, flashblocks) in flashblocks_per_block {
            let assembled = BlockAssembler::assemble(&flashblocks)?;
            self.ensure_canonical_parent(assembled.base.block_number, assembled.base.parent_hash)?;
            let latest_flashblock_tx_count =
                flashblocks.last().map(|latest| latest.diff.transactions.len()).unwrap_or_default();
            let latest_block_base = assembled.base.clone();

            pending_blocks_builder.with_flashblocks(assembled.flashblocks.clone());
            pending_blocks_builder.with_header(assembled.header.clone());

            let l1_block_info = assembled.l1_block_info()?;
            let latest_block_l1_block_info = l1_block_info.clone();
            let latest_block_transaction_count = assembled.block.body.transactions.len();

            slice.db.cache.block_hashes.insert(
                U256::from(latest_block_base.block_number - 1),
                latest_block_base.parent_hash,
            );

            let evm_env = next_block_evm_env(
                &evm_config,
                &last_block_header,
                &assembled.base,
                flashblocks[0].payload_id,
                &self.base_fee_mismatches,
            )?;
            if !first_block {
                slice.next_block();
            }
            first_block = false;
            let pre = slice.apply_pre_execution_changes(
                &evm_config,
                evm_env,
                next_block_execution_ctx(&evm_config, &last_block_header, &assembled.base),
            )?;
            let block_state = std::mem::take(&mut slice.block);
            let evm = evm_config.evm_with_env(&mut slice.db, evm_env);

            let recovery_start = Instant::now();
            let txs_with_senders: Vec<(OpTxEnvelope, Address)> = assembled
                .block
                .body
                .transactions
                .par_iter()
                .cloned()
                .map(|tx| -> Result<(OpTxEnvelope, Address)> {
                    let tx_hash = tx.tx_hash();
                    let sender = match prev_pending_blocks
                        .as_ref()
                        .and_then(|p| p.get_transaction_sender(&tx_hash))
                    {
                        Some(cached) => cached,
                        None => tx.recover_signer()?,
                    };
                    Ok((tx, sender))
                })
                .collect::<Result<_>>()?;
            Metrics::sender_recovery_duration().record(recovery_start.elapsed());

            let block_header = assembled.block.header.clone();

            let mut pending_state_builder = PendingStateBuilder::new(
                self.client.chain_spec(),
                evm,
                block_state,
                assembled.block,
                prev_pending_blocks.clone(),
                l1_block_info,
                state_overrides,
            );

            pending_state_builder.write_pre_execution_overrides(&pre)?;

            for (idx, (transaction, sender)) in txs_with_senders.into_iter().enumerate() {
                let tx_hash = transaction.tx_hash();
                Self::execute_into_builder(
                    &mut pending_state_builder,
                    &mut pending_blocks_builder,
                    idx,
                    tx_hash,
                    transaction,
                    sender,
                )?;
            }

            if compare_reported_gas &&
                block_number == last_block_number &&
                let Some(last) = flashblocks.last()
            {
                check_execution_gas(
                    block_number,
                    last.index,
                    pending_state_builder.cumulative_gas_used(),
                    last.diff.gas_used,
                );
            }

            let latest_flashblock_tx_start = total_transaction_count
                .saturating_add(latest_block_transaction_count)
                .saturating_sub(latest_flashblock_tx_count);
            pending_blocks_builder.with_latest_block_context(
                latest_flashblock_tx_start,
                latest_block_base,
                latest_block_l1_block_info,
                latest_block_transaction_count,
                pending_state_builder.cumulative_gas_used(),
                pending_state_builder.next_log_index(),
            );
            total_transaction_count += latest_block_transaction_count;

            let (cache, block_state, overrides) = pending_state_builder.finish();
            slice.merge(cache);
            slice.block = block_state;
            state_overrides = overrides;
            last_block_header = block_header;
        }

        self.publish_pending_blocks(pending_blocks_builder, slice, state_overrides)
    }
}

/// Counts and warns when the gas the overlay executed for a block differs from
/// the block-cumulative `gas_used` the slice reported. Never drops the overlay:
/// it serves the local execution either way.
fn check_execution_gas(block_number: BlockNumber, index: u64, local: u64, reported: u64) {
    if local != reported {
        Metrics::execution_gas_mismatch().increment(1);
        warn!(
            message = "executed block gas differs from the gas the slice reported",
            block = %block_number,
            index = %index,
            local_gas_used = local,
            reported_gas_used = reported,
        );
    }
}

/// Base slices whose basefee mismatch has already been reported.
///
/// The overlay executes a block again on every rebuild, so counting each
/// execution would multiply one mismatch by the blocks the overlay spans. A
/// rebuild of the same height under a new payload id is a new base slice and is
/// reported again. Holds more entries than an overlay has blocks.
#[derive(Debug, Default)]
struct ReportedBaseFeeMismatches(StdMutex<VecDeque<(BlockNumber, PayloadId)>>);

impl ReportedBaseFeeMismatches {
    const CAPACITY: usize = 16;

    /// `true` the first time the base slice `(block, payload_id)` is seen.
    fn first_report(&self, block: BlockNumber, payload_id: PayloadId) -> bool {
        let mut seen = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if seen.contains(&(block, payload_id)) {
            return false;
        }
        if seen.len() == Self::CAPACITY {
            seen.pop_front();
        }
        seen.push_back((block, payload_id));
        true
    }
}

/// The EVM environment for the block `base` opens, on `parent`. The basefee is
/// the producer's: it is what the sealed header carries, and deriving it from
/// a parent the overlay assembled would follow any gap in that parent.
fn next_block_evm_env(
    evm_config: &OpEvmConfig,
    parent: &Header,
    base: &OpFlashblockPayloadBase,
    payload_id: PayloadId,
    reported: &ReportedBaseFeeMismatches,
) -> Result<OpEvmEnv> {
    let mut evm_env = evm_config
        .next_evm_env(parent, &OpNextBlockEnvAttributes::from(base.clone()))
        .map_err(|e| ExecutionError::EvmEnv(e.to_string()))?;
    let declared: u64 = base.base_fee_per_gas.saturating_to();
    if evm_env.block_env().basefee != U256::from(declared) {
        if reported.first_report(base.block_number, payload_id) {
            Metrics::base_fee_mismatch().increment(1);
            warn!(
                message = "derived basefee differs from the base slice; using the base slice's",
                block = %base.block_number,
                derived = %evm_env.block_env().basefee,
                declared,
            );
        }
        evm_env.block_env_mut().basefee = U256::from(declared);
    }
    Ok(evm_env)
}

/// The op-evm2 execution context of the block `base` opens on `parent`: what
/// `OpEvmConfig::context_for_next_block_with_post_exec_mode` builds, from an unsealed parent.
/// SDM stays off, as everywhere on this path.
fn next_block_execution_ctx(
    evm_config: &OpEvmConfig,
    parent: &Header,
    base: &OpFlashblockPayloadBase,
) -> OpBlockExecutionCtx {
    OpBlockExecutionCtx {
        parent_hash: base.parent_hash,
        no_user_tx_activation_block: evm_config
            .chain_spec()
            .is_no_user_tx_activation_block(parent.timestamp, base.timestamp),
        parent_beacon_block_root: Some(base.parent_beacon_block_root),
        extra_data: base.extra_data.clone(),
        post_exec_mode: PostExecMode::Disabled,
    }
}

impl<Client> StateProcessor<Client> {
    fn execute_into_builder<E, ChainSpec>(
        pending_state_builder: &mut PendingStateBuilder<E, ChainSpec>,
        pending_blocks_builder: &mut PendingBlocksBuilder,
        idx: usize,
        tx_hash: alloy_primitives::B256,
        transaction: OpTxEnvelope,
        sender: Address,
    ) -> Result<()>
    where
        E: reth_evm::Evm<EvmTypes = OpRethEvmTypes, Transaction = OpTxEnv>,
        ChainSpec: OpHardforks + EthChainSpec + Clone,
    {
        pending_blocks_builder.with_transaction_sender(tx_hash, sender);

        let executed_transaction = pending_state_builder
            .execute_transaction(idx, Recovered::new_unchecked(transaction, sender))?;

        if let Some(time_us) = executed_transaction.execution_time_us {
            pending_blocks_builder.with_execution_time(tx_hash, time_us);
        }

        // Every account the transaction loaded, not only the touched ones: each figure
        // is that account's real balance after the transaction, so recording a
        // read-only account cannot answer wrongly, and correctness does not hang on
        // evm2's `touched` matching revm's for fee recipients and beneficiaries.
        // A deleted account reads as zero, as after a revm selfdestruct.
        for changes in executed_transaction.state.account_changes() {
            pending_blocks_builder.with_account_balance(
                changes.address,
                changes.current.map_or(U256::ZERO, |info| info.balance),
            );
        }

        pending_blocks_builder.with_transaction(executed_transaction.rpc_transaction);
        pending_blocks_builder.with_receipt(tx_hash, executed_transaction.receipt);
        pending_blocks_builder.with_transaction_state(tx_hash, executed_transaction.state);
        pending_blocks_builder.with_transaction_result(tx_hash, executed_transaction.result);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use metrics_exporter_prometheus::PrometheusBuilder;

    use super::*;

    const SERIES: &str = "flashblocks_consumer_execution_gas_mismatch_total";

    fn mismatch_count(run: impl FnOnce()) -> Option<String> {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, run);
        handle.render().lines().find(|l| l.starts_with(SERIES)).map(str::to_owned)
    }

    /// A block the overlay executes again is not reported again; a rebuild of
    /// the same height under a new payload id is.
    #[test]
    fn a_base_fee_mismatch_is_reported_once_per_base_slice() {
        let reported = ReportedBaseFeeMismatches::default();
        let (first, rebuild) = (PayloadId::new([1; 8]), PayloadId::new([2; 8]));

        assert!(reported.first_report(7, first));
        assert!(!reported.first_report(7, first), "re-executed by a rebuild");
        assert!(!reported.first_report(7, first), "and again");
        assert!(reported.first_report(7, rebuild), "a new build of the same height");
        assert!(reported.first_report(8, first), "the next block");
    }

    /// Bounded: the oldest base slice is forgotten first.
    #[test]
    fn reported_base_fee_mismatches_forget_the_oldest() {
        let reported = ReportedBaseFeeMismatches::default();
        let id = PayloadId::new([1; 8]);
        for block in 0..ReportedBaseFeeMismatches::CAPACITY as u64 {
            assert!(reported.first_report(block, id));
        }

        assert!(reported.first_report(100, id));
        assert!(reported.first_report(0, id), "evicted");
        assert!(!reported.first_report(100, id), "still held");
    }

    #[test]
    fn equal_gas_is_not_counted() {
        assert_eq!(mismatch_count(|| check_execution_gas(7, 2, 21_000, 21_000)), None);
    }

    #[test]
    fn differing_gas_is_counted_once() {
        let line = mismatch_count(|| check_execution_gas(7, 2, 21_000, 42_000));
        assert_eq!(line.as_deref(), Some(&*format!("{SERIES} 1")));
    }

    #[tokio::test]
    async fn supervise_restarts_after_a_panic_and_stops_on_return() {
        let runs = AtomicUsize::new(0);
        let restarts = AtomicUsize::new(0);

        supervise(
            || {
                let run = runs.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(run != 0, "first run panics");
                }
            },
            |panic| {
                restarts.fetch_add(1, Ordering::SeqCst);
                assert_eq!(panic, "first run panics");
                async {}
            },
            Duration::ZERO,
        )
        .await;

        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
    }

    /// `eth_getBalance` on `pending` answers from what `execute_into_builder` records: the
    /// post-transaction balance of every account the transaction loaded, the fee recipients
    /// included. A read-only account may be recorded or not; if it is, with its real balance.
    #[test]
    fn every_changed_account_s_balance_is_recorded() {
        use alloy_consensus::{SignableTransaction, TxEip1559};
        use alloy_primitives::{Sealed, Signature, TxKind};
        use evm2::{
            block::BlockState,
            bytecode::Bytecode,
            evm::{AccountInfo, DynDatabase},
        };
        use op_evm2::L1BlockInfo;

        use crate::test_utils::{SENDER, base_db, chain_spec, flashblock, header};

        let beneficiary = Address::repeat_byte(0xbe);
        let base_fee_vault =
            alloy_primitives::address!("0x4200000000000000000000000000000000000019");
        let reader = Address::repeat_byte(0xc0);
        let watched = Address::repeat_byte(0x77);
        let mut db = base_db();
        // PUSH20 watched BALANCE POP STOP
        let mut code = vec![0x73];
        code.extend_from_slice(watched.as_slice());
        code.extend([0x31, 0x50, 0x00]);
        db.insert_account_info(
            &reader,
            AccountInfo::default().with_code(Bytecode::new_raw(code.into())),
        );
        db.insert_account_info(&watched, AccountInfo::default().with_balance(U256::from(777)));
        let sender_before = db.account_info(&SENDER).unwrap().balance;

        let mut header = header();
        header.beneficiary = beneficiary;
        let envelope = OpTxEnvelope::Eip1559(
            TxEip1559 {
                chain_id: 5000,
                nonce: 0,
                gas_limit: 100_000,
                max_fee_per_gas: 10_000_000,
                max_priority_fee_per_gas: 1_000_000,
                to: TxKind::Call(reader),
                value: U256::from(5),
                ..Default::default()
            }
            .into_signed(Signature::test_signature()),
        );
        let tx_hash = envelope.tx_hash();

        let evm_config = OpEvmConfig::optimism(chain_spec());
        let evm_env = evm_config.evm_env(&header).expect("evm env");
        let mut builder = PendingStateBuilder::new(
            chain_spec(),
            evm_config.evm_with_env(&mut db, evm_env),
            BlockState::default(),
            Block { header: header.clone(), body: BlockBody::<OpTxEnvelope>::default() },
            None,
            L1BlockInfo::default(),
            StateOverride::default(),
        );
        let mut pending = PendingBlocksBuilder::new();
        pending.with_header(Sealed::new_unchecked(header.clone(), B256::ZERO));
        pending.with_flashblocks([flashblock(&header)]);
        StateProcessor::<()>::execute_into_builder(
            &mut builder,
            &mut pending,
            0,
            tx_hash,
            envelope,
            SENDER,
        )
        .expect("execution");
        let (cache, _, _) = builder.finish();
        db.cache.merge(cache);
        let pending = pending.build().expect("a preview");

        let balance_after = |db: &mut evm2::evm::InMemoryDB, address: Address| {
            db.get_account(&address).unwrap().map_or(U256::ZERO, |info| info.balance)
        };
        for address in [SENDER, reader, beneficiary, base_fee_vault] {
            assert_eq!(
                pending.get_balance(address),
                Some(balance_after(&mut db, address)),
                "{address}"
            );
        }
        assert!(pending.get_balance(SENDER).unwrap() < sender_before);
        assert_eq!(pending.get_balance(reader), Some(U256::from(5)));
        assert!(pending.get_balance(beneficiary).unwrap() > U256::ZERO, "the tip");
        assert!(pending.get_balance(base_fee_vault).unwrap() > U256::ZERO, "the base fee");
        if let Some(balance) = pending.get_balance(watched) {
            assert_eq!(balance, U256::from(777));
        }
    }
}
