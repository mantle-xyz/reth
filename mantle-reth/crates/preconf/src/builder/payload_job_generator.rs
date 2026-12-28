//! `PreconfPayloadJobGenerator` — implements reth's [`PayloadJobGenerator`]
//! trait, spawning one [`PreconfPayloadBuilder::build_payload`] async
//! task per payload job on the ambient tokio runtime.
//!
//! ## Lifecycle (per slot)
//!
//! 1. CL hits `engine_forkchoiceUpdatedVx`. The payload service calls
//!    [`PayloadJobGenerator::new_payload_job`] with the new [`BuildNewPayload<Attrs>`].
//! 2. The generator looks up the parent header via [`HeaderProvider::sealed_header_by_hash`] and
//!    assembles a [`BuildArguments`] in the upstream shape (so we can reuse the fork's
//!    `build_payload` signature verbatim).
//! 3. A fresh [`JobCancel`] and a `watch::channel(None)` are created. A tokio task is spawned that
//!    drives [`PreconfPayloadBuilder::build_payload`] to completion, then sends the final
//!    `Option<OpBuiltPayload>` into the watch sender. On error the sender is dropped (without
//!    sending); a job abandoned while it waited for the build lock ends this way too, but is logged
//!    at `debug!` and not counted as a failed build. A panic inside the build is caught
//!    (`catch_unwind`), logged at `error!`, counted via `preconf.build.panic_total`, and then
//!    degrades the same way (sender dropped → `MissingPayload`) rather than being silently
//!    swallowed by the never-awaited join handle.
//! 4. The [`PreconfPayloadJob`] returned to the payload service holds the watch receiver + cancel
//!    handle + join handle. Subsequent `best_payload()` / `resolve_kind()` calls read through
//!    those.
//!
//! ## `ensure_only_one_payload`
//!
//! [`PayloadJobGenerator::new_payload_job`] signal-cancels the previously spawned build, keeping
//! **at most one live**. Otherwise a build that is never resolved (`getPayload`) nor evicted (reorg
//! `Drop`) would linger forever — still subscribed to the shared [`PreconfTxSet`] broadcast — and
//! could apply preconf txs into a block that never commits, stealing them from the job that will.
//! It is a no-op in steady state (the previous job was already cancelled by its own
//! `resolve_kind`); it only matters for abandoned / superseded jobs. Upstream
//! [`BasicPayloadJobGenerator`] instead bounds job lifetime with a per-job deadline, which we avoid
//! — it would cut a slow build short and abandon commitments whose receipts have gone out.
//!
//! A derived payload with user transactions is built in front of this service and never reaches the
//! generator. [`LiveBuild`] is told about those and abandons the build in progress in the same way.
//!
//! ## What this generator does NOT do (yet)
//!
//! - **`on_new_state`**: no cached-reads pre-warming. Default no-op trait impl in place; the
//!   cached-reads optimisation is a follow-up if pool-side cache misses dominate slot latency.
//!
//! [`PreconfTxSet`]: crate::preconf_tx_set::PreconfTxSet
//! [`BasicPayloadJobGenerator`]: reth_basic_payload_builder::BasicPayloadJobGenerator
//!
//! [`PayloadJobGenerator`]: reth_payload_builder::PayloadJobGenerator
//! [`PreconfPayloadBuilder::build_payload`]: crate::builder::payload_builder::PreconfPayloadBuilder::build_payload
//! [`HeaderProvider::sealed_header_by_hash`]: reth_storage_api::HeaderProvider::sealed_header_by_hash

use std::{
    marker::PhantomData,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

use alloy_primitives::B256;
use reth_basic_payload_builder::{BuildArguments, PayloadConfig};
use reth_optimism_evm::{ConfigurePostExecEvm, OpNextBlockEnvAttributes};
use reth_optimism_node::{DerivedRequestListener, OpBuiltPayload};
use reth_optimism_payload_builder::{OpPayloadAttrs, OpPayloadBuilderAttributes};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_payload_builder::{BuildNewPayload, PayloadId, PayloadJobGenerator};
use reth_payload_builder_primitives::PayloadBuilderError;
use reth_storage_api::BlockReaderIdExt;
use reth_tasks::CancelOnDrop;
use tokio::sync::watch;
use tracing::{error, warn};

use crate::builder::{
    cancel::{AbandonedBeforeStart, CancelReason, JobCancel},
    payload_builder::PreconfPayloadBuilder,
    payload_job::PreconfPayloadJob,
};

/// A build's cancel handle paired with the block it produced.
///
/// The block is filled in once, by the build itself, and read by the job that
/// comes after it.
type SpawnedBuild = (JobCancel, Arc<OnceLock<B256>>);

/// The most recently spawned build, `None` before the first. Clones share it.
///
/// Abandons that build when a derived payload is requested. The derived block
/// replaces the build's parent or takes its place, so whatever the build
/// executes from then on, and answers a client for, may never be on chain.
#[derive(Debug, Clone, Default)]
pub struct LiveBuild(Arc<Mutex<Option<SpawnedBuild>>>);

impl LiveBuild {
    fn lock(&self) -> MutexGuard<'_, Option<SpawnedBuild>> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl DerivedRequestListener for LiveBuild {
    fn derived_payload_requested(&self) {
        let live = self.lock();
        let Some((cancel, _)) = live.as_ref().filter(|(cancel, _)| cancel.reason().is_none())
        else {
            return;
        };
        cancel.abandon();
        metrics::counter!("preconf.build.derived_superseded_total").increment(1);
        warn!(
            target: "mantle::preconf::payload_job_generator",
            "derived payload requested; abandoning the preconf build in progress"
        );
    }
}

/// `PayloadJobGenerator` impl that spawns the mantle preconf-aware
/// build loop on each new payload request.
///
/// **OP-stack specific**: hardcodes
/// [`OpPayloadAttrs`] (RPC variant) as the job's exposed payload
/// attributes and [`OpPayloadBuilderAttributes<OpTransactionSigned>`] (builder
/// variant) for internal block building. This mirrors upstream's
/// `OpPayloadBuilder::try_build` / `convert_build_args` split — see
/// `op-reth/crates/payload/src/builder.rs`. A generic `Attrs`
/// parameter cannot express the wrapper-unwrap step
/// (`OpPayloadAttrs.0 → OpPayloadAttributes → from_rpc_attrs`)
/// through the trait system cleanly; going OP-specific is the path
/// upstream itself takes.
///
/// `N` is bound on the type so the associated `Job` type can name
/// `OpBuiltPayload` concretely. For mantle's OP-stack target, pick
/// `N = OpPrimitives`.
pub struct PreconfPayloadJobGenerator<Pool, Client, Evm, N> {
    /// Template builder — cloned per job. Carries the shared
    /// `Arc<PreconfConfig>` / `Arc<PreconfTxSet>` and the OP builder
    /// config (DA / gas / SDM-enable).
    builder: PreconfPayloadBuilder<Pool, Client, Evm>,
    /// `ensure_only_one_payload`: cancel handle of the most-recently spawned
    /// build, signalled when the next job is created so at most one build task
    /// is ever live — see [`Self::new_payload_job`] — paired with the block that
    /// build produced.
    ///
    /// That block is what tells one the consensus layer built on from one it
    /// took and discarded: the next job's parent is the former and not the
    /// latter. A bare `OnceLock` rather than the payload channel because
    /// `OpBuiltPayload` would force `N: NodePrimitives` onto this struct,
    /// which it deliberately does not constrain.
    live_build: LiveBuild,
    /// `fn() -> N` marker so the struct is `Send + Sync` without
    /// constraining `N` itself.
    _pd: PhantomData<fn() -> N>,
}

impl<Pool, Client, Evm, N> PreconfPayloadJobGenerator<Pool, Client, Evm, N> {
    /// Wrap a template builder so each `new_payload_job` call clones it.
    /// `live_build` follows the builds it spawns.
    pub const fn new(
        builder: PreconfPayloadBuilder<Pool, Client, Evm>,
        live_build: LiveBuild,
    ) -> Self {
        Self { builder, live_build, _pd: PhantomData }
    }

    /// Borrow the inner template builder. Useful in tests / assertions.
    pub const fn builder(&self) -> &PreconfPayloadBuilder<Pool, Client, Evm> {
        &self.builder
    }
}

impl<Pool, Client, Evm, N> std::fmt::Debug for PreconfPayloadJobGenerator<Pool, Client, Evm, N>
where
    PreconfPayloadBuilder<Pool, Client, Evm>: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreconfPayloadJobGenerator")
            .field("builder", &self.builder)
            .finish_non_exhaustive()
    }
}

impl<Pool, Client, Evm> PayloadJobGenerator
    for PreconfPayloadJobGenerator<Pool, Client, Evm, OpPrimitives>
where
    // Builder must be Clone + Send + 'static so we can move a clone
    // into the spawned tokio task.
    PreconfPayloadBuilder<Pool, Client, Evm>: Clone + Send + 'static,
    // Pool / Client / Evm constraints needed by build_payload's where
    // clause. Repeated here because the trait impl is a fresh
    // generics scope.
    Pool: reth_transaction_pool::TransactionPoolExt<
            Transaction: reth_optimism_txpool::OpPooledTx<Consensus = OpTransactionSigned>,
        > + Clone
        + Send
        + 'static,
    Client: reth_storage_api::StateProviderFactory
        + reth_chainspec::ChainSpecProvider<ChainSpec = reth_optimism_chainspec::OpChainSpec>
        + BlockReaderIdExt<Header = alloy_consensus::Header>
        + Clone
        + Send
        + 'static,
    Evm: ConfigurePostExecEvm<Primitives = OpPrimitives, NextBlockEnvCtx = OpNextBlockEnvAttributes>
        + Clone
        + Send
        + 'static,
{
    type Job = PreconfPayloadJob<OpPayloadAttrs, OpBuiltPayload>;

    fn new_payload_job(
        &self,
        input: BuildNewPayload<<Self::Job as reth_payload_builder::PayloadJob>::PayloadAttributes>,
        id: PayloadId,
    ) -> Result<Self::Job, PayloadBuilderError> {
        let BuildNewPayload { attributes: rpc_attrs, parent_hash, mut resources } = input;
        let cache = resources.take_execution_cache();
        let state_root_handle = resources.take_state_root_handle();
        // The build runs detached from the job, so it holds the engine's leases until it exits.
        let leases = resources.take_leases();

        // Look up parent header — mirrors Base's pattern. A missing parent
        // (including the genesis edge case, parent_hash zero) surfaces as
        // MissingParentBlock: the payload service counts a failed job and
        // returns the error to the forkchoiceUpdated caller. There is no
        // empty-payload fallback.
        let parent_header = self
            .builder
            .client()
            .sealed_header_by_hash(parent_hash)
            .map_err(PayloadBuilderError::from)?
            .ok_or(PayloadBuilderError::MissingParentBlock(parent_hash))?;

        // The job exposes the RPC-variant attributes (`OpPayloadAttrs`,
        // the newtype wrapper the engine sends). Internally
        // `build_payload` consumes the builder-variant
        // (`OpPayloadBuilderAttributes<OpTransactionSigned>`), so we unwrap
        // `rpc_attrs.0 → OpPayloadAttributes` and feed it through
        // `from_rpc_attrs` — same shape as upstream's private
        // `convert_build_args` (op-reth `payload/src/builder.rs`).
        let attributes_for_job = rpc_attrs.clone();
        let builder_attrs =
            OpPayloadBuilderAttributes::from_rpc_attrs(parent_hash, id, rpc_attrs.0)
                .map_err(PayloadBuilderError::invalid_attributes)?;

        let config = PayloadConfig::new(Arc::new(parent_header), builder_attrs, id);
        let args: BuildArguments<OpPayloadBuilderAttributes, OpBuiltPayload> = BuildArguments::new(
            // No cached-reads yet — a follow-up may wire this in via
            // `on_new_state` if pool-side cache misses become
            // significant.
            Default::default(),
            cache,
            state_root_handle,
            config,
            // The CancelOnDrop in BuildArguments is consumed by the
            // upstream OpPayloadBuilderCtx. Our async cancel signal is
            // separate (see build_payload's body) — this fresh handle
            // is never flipped from the outside.
            CancelOnDrop::default(),
            None,
        );

        // Wire up the (cancel, payload-result) channels shared with
        // the spawned build task.
        let cancel = JobCancel::new();

        // `ensure_only_one_payload`: cancel the previously spawned build so at
        // most one is ever live (rationale in the module docs). Idempotent in
        // steady state — the previous job was already cancelled by `resolve_kind`.
        // Filled by the spawned build below, read by the *next* job.
        let built_block: Arc<OnceLock<B256>> = Arc::new(OnceLock::new());

        if let Some((prev, prev_built)) =
            self.live_build.lock().replace((cancel.clone(), Arc::clone(&built_block)))
        {
            // Only this job's parent can say whether the last payload was used:
            // if the consensus layer built on what it was given, that parent is
            // the block we produced. A second attempt at the same height and a
            // switch to another chain both fail that test, and both mean a
            // block's worth of transactions went nowhere with nothing else to
            // report it.
            if resolved_payload_went_nowhere(prev.reason(), prev_built.get().copied(), parent_hash)
            {
                metrics::counter!("preconf.build.resolved_payload_superseded_total").increment(1);
            }
            // The previous job's work is being thrown away — a later job for
            // the same height supersedes it. Idempotent in steady state: if the
            // consensus layer already asked for that payload, its reason is
            // recorded and this changes nothing.
            prev.abandon();
        }

        let cancel_for_build = cancel.clone();
        let (payload_tx, payload_rx) = watch::channel::<Option<OpBuiltPayload>>(None);
        let built_block_for_build = Arc::clone(&built_block);

        let builder_clone = self.builder.clone();

        // The build future is `!Send` (it holds upstream's block builder, and
        // with it the EVM, across the select! `.await`), so
        // `tokio::spawn` rejects it. Instead run it to completion on a local
        // `current_thread` runtime inside `spawn_blocking`, where it never
        // crosses threads and `Send` is not required.
        //
        // Cost: one blocking-pool thread per active job (pool default 512, far
        // above our concurrent-jobs worst case); a bounded owned pool is a
        // follow-up if ever needed.
        let handle = tokio::task::spawn_blocking(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(err) => {
                    warn!(
                        target: "mantle::preconf::payload_job_generator",
                        ?err,
                        "failed to construct current_thread runtime for payload build"
                    );
                    // Drop `payload_tx` without sending → resolve future
                    // surfaces `MissingPayload`.
                    drop(payload_tx);
                    return;
                }
            };
            // The join handle is never awaited (`PreconfPayloadJob::_join_handle`
            // is RAII-only), so a `build_payload` panic would be swallowed
            // silently; catch it here to log + count + degrade to `MissingPayload`.
            let build_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                rt.block_on(builder_clone.build_payload(args, cancel_for_build))
            }));
            drop(leases);

            match build_result {
                Ok(Ok(payload)) => {
                    // Recorded before the send, so the next job cannot read an
                    // empty cell for a build that did deliver.
                    let _ = built_block_for_build.set(payload.block().hash());
                    // `send` only fails when the receiver has been dropped,
                    // which means the job was torn down before we finished.
                    // Nothing we can do — log and exit.
                    if payload_tx.send(Some(payload)).is_err() {
                        tracing::trace!(
                            target: "mantle::preconf::payload_job_generator",
                            "payload receiver dropped before build completed"
                        );
                    }
                }
                // Abandoned while waiting for the build lock: nothing was
                // built, and nobody will ask for the payload. Not a failure.
                Ok(Err(PayloadBuilderError::Other(err)))
                    if err.downcast_ref::<AbandonedBeforeStart>().is_some() =>
                {
                    tracing::debug!(
                        target: "mantle::preconf::payload_job_generator",
                        %id,
                        "preconf payload job abandoned before it started building"
                    );
                    drop(payload_tx);
                }
                Ok(Err(err)) => {
                    // The panic arm below has always been counted; this one was
                    // not, which made "the build failed" invisible to anything
                    // reading metrics — and a build that returns an error is the
                    // more likely of the two.
                    metrics::counter!("preconf.build.failed_total").increment(1);
                    warn!(
                        target: "mantle::preconf::payload_job_generator",
                        ?err,
                        %id,
                        "preconf payload build failed"
                    );
                    // Drop `payload_tx` without sending → the watch
                    // receiver's `changed()` returns Err, which
                    // `ResolvePayloadFuture` surfaces as `MissingPayload`.
                    drop(payload_tx);
                }
                Err(panic) => {
                    // Panic payloads are `&str` (from `expect`) or `String`.
                    let panic_msg = panic
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "<non-string panic payload>".to_string());
                    metrics::counter!("preconf.build.panic_total").increment(1);
                    error!(
                        target: "mantle::preconf::payload_job_generator",
                        %id,
                        panic = %panic_msg,
                        "preconf payload build panicked; degrading to MissingPayload"
                    );
                    // Drop the sender → `MissingPayload`, same as the error arm.
                    drop(payload_tx);
                }
            }
        });

        // CL-stall backstop: if nothing (getPayload / Drop / next FCU) ends this
        // job within 3× slot, cancel it so the parked build releases its thread.
        // Runs concurrently with the build; already-applied preconf txs replay.
        let watchdog_window = self.builder.cfg().slot_duration.saturating_mul(STALL_WATCHDOG_SLOTS);
        let watchdog_cancel = cancel.clone();
        tokio::spawn(async move {
            if run_stall_watchdog(watchdog_cancel, watchdog_window).await {
                metrics::counter!("preconf.build.watchdog_cancel_total").increment(1);
                warn!(
                    target: "mantle::preconf::payload_job_generator",
                    %id,
                    window_ms = watchdog_window.as_millis() as u64,
                    "preconf build unresolved within stall watchdog window; cancelling (CL stall?)"
                );
            }
        });

        Ok(PreconfPayloadJob::new(attributes_for_job, payload_rx, cancel, handle))
    }

    // `on_new_state`: keep the default no-op impl. Cached-reads
    // pre-warming via canonical-state notifications is deferred to a
    // follow-up step (Base does this; mantle can copy if/when we
    // observe pool-side cache misses dominating slot latency).
}

/// Stall-watchdog window = this × `slot_duration`. 3× clears a single missed
/// slot so it only fires on a genuine CL stall.
const STALL_WATCHDOG_SLOTS: u32 = 3;

/// Cancel `cancel` if `window` elapses first; returns whether it fired.
/// `cancel.wait()` resolves the instant a normal terminator signals, so the
/// common case returns `false` at once.
async fn run_stall_watchdog(cancel: JobCancel, window: std::time::Duration) -> bool {
    if tokio::time::timeout(window, cancel.wait()).await.is_err() {
        cancel.abandon();
        true
    } else {
        false
    }
}

/// Whether the payload the consensus layer asked for went nowhere.
///
/// A build the consensus layer never asked for hands its transactions back at
/// the end of its own build; one that *was* asked for does not, because the
/// block it produced is expected to land. When it does not land, those
/// transactions are in no block and no pool, and this is the only sign of it.
///
/// The test is the next job's parent: if the consensus layer built on what it
/// was given, that parent is our block. Anything else — the same height again,
/// or a different chain entirely — means what we handed over was not used.
fn resolved_payload_went_nowhere(
    reason: Option<CancelReason>,
    resolved_block: Option<B256>,
    next_parent: B256,
) -> bool {
    reason == Some(CancelReason::Resolved) && resolved_block != Some(next_parent)
}

#[cfg(test)]
mod went_nowhere_tests {
    use alloy_primitives::B256;

    use super::{CancelReason, resolved_payload_went_nowhere};

    fn hash(byte: u8) -> B256 {
        B256::from([byte; 32])
    }

    /// The healthy case: the consensus layer built on what it was given, so the
    /// next job's parent *is* that payload's block.
    #[test]
    fn a_payload_the_next_block_builds_on_is_not_counted() {
        assert!(!resolved_payload_went_nowhere(
            Some(CancelReason::Resolved),
            Some(hash(1)),
            hash(1),
        ));
    }

    /// A second attempt at the same height: the next job's parent is the parent
    /// the abandoned payload was built on, not the payload itself.
    #[test]
    fn a_second_attempt_at_the_same_height_is_counted() {
        let parent = hash(9);
        assert!(resolved_payload_went_nowhere(
            Some(CancelReason::Resolved),
            Some(hash(1)), // the block we handed over, a child of `parent`
            parent,
        ));
    }

    /// The case the parent-equality rule could not see: the consensus layer took
    /// the payload and then moved to a different chain, so the next job's parent
    /// is neither our block nor the height we were building on.
    #[test]
    fn a_payload_left_behind_by_a_chain_switch_is_counted() {
        assert!(resolved_payload_went_nowhere(
            Some(CancelReason::Resolved),
            Some(hash(1)),
            hash(42),
        ));
    }

    /// A job nobody asked for hands its transactions back at the end of its own
    /// build, so counting it here would double-report.
    #[test]
    fn a_job_nobody_asked_for_is_not_counted() {
        assert!(!resolved_payload_went_nowhere(Some(CancelReason::Abandoned), None, hash(1)));
        assert!(!resolved_payload_went_nowhere(None, None, hash(1)));
    }

    /// Asked for and never produced. Its slices still pruned their transactions,
    /// so they went nowhere just the same.
    #[test]
    fn a_resolved_job_that_produced_no_payload_is_counted() {
        assert!(resolved_payload_went_nowhere(Some(CancelReason::Resolved), None, hash(1)));
    }
}

#[cfg(test)]
mod tests {
    //! Generator-level tests require a full reth provider stack
    //! (`StateProviderFactory` + `ChainSpecProvider` + `BlockReaderIdExt`
    //! impls), which is too heavy for a unit-test mod. Integration
    //! coverage is deferred to the e2e test suite (where reth's
    //! `MockEthProvider` or similar is plumbed up).
    //!
    //! Compile-time check: the constructor is callable with concrete
    //! types. Just instantiating `PreconfPayloadJobGenerator::new(...)`
    //! would require a real `PreconfPayloadBuilder` which itself needs
    //! Pool/Client/Evm — also heavy. We rely on `cargo check` /
    //! downstream cli build to catch type-plumbing regressions until
    //! the e2e suite lands.

    use super::*;
    use std::{marker::PhantomData, time::Duration};

    // Compile-time witness that the generator can name its types.
    #[allow(dead_code)]
    fn _witness_name<Pool, Client, Evm, N>(_: &PreconfPayloadJobGenerator<Pool, Client, Evm, N>) {
        let _phantom: PhantomData<N> = PhantomData;
    }

    // Time is paused so the timeout elapses in test time without a real wait.
    #[tokio::test(start_paused = true)]
    async fn stall_watchdog_fires_and_cancels_when_never_resolved() {
        let cancel = JobCancel::new();
        let fired = run_stall_watchdog(cancel.clone(), Duration::from_secs(6)).await;
        assert!(fired, "window elapsed with no cancel ⇒ watchdog fires");
        assert!(cancel.reason().is_some(), "watchdog must signal cancel on fire");
    }

    #[tokio::test(start_paused = true)]
    async fn stall_watchdog_does_not_fire_when_cancelled_early() {
        let cancel = JobCancel::new();
        cancel.abandon(); // normal terminator (getPayload / Drop / next FCU)
        let fired = run_stall_watchdog(cancel.clone(), Duration::from_secs(6)).await;
        assert!(!fired, "cancel before the window ⇒ watchdog is a no-op");
    }
}
