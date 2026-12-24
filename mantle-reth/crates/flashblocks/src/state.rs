//! Shared flashblock state and update queue.
//!
//! # The processing loop runs on a thread of its own
//!
//! [`FlashblocksState::start`] runs the [`StateProcessor`] loop on a blocking-pool
//! thread with its own single-threaded runtime, not on the node's async workers
//! (devops-issue #121). Executing a slice is synchronous EVM work with no `.await`
//! in it: on an async worker a large transaction stalled every other task of that
//! worker, `eth_blockNumber` and `engine_forkchoiceUpdated` included, for as long
//! as it ran. Keep it this way: do not spawn the loop with `tokio::spawn` again,
//! and do not make `process_*` async with the EVM executing inside it.

use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use alloy_consensus::Header;
use arc_swap::{ArcSwapOption, Guard};
use mantle_reth_flashblocks_types::MantleFlashblockPayload;
use reth_chainspec::ChainSpecProvider;
use reth_optimism_primitives::OpBlock;
use reth_primitives_traits::RecoveredBlock;
use reth_provider::{BlockReaderIdExt, StateProviderFactory};
use tokio::sync::{
    Mutex,
    broadcast::{self, Sender},
    mpsc,
};
use tracing::{debug, error, info, warn};

use crate::{
    FlashblocksAPI, FlashblocksReceiver, Metrics, PendingBlocks,
    canonical::panic_message,
    processor::{PROCESSOR_RESTART_DELAY, QueueConsumer, StateProcessor, StateUpdate, supervise},
};

/// Roughly four seconds of flashblocks.
const BUFFER_SIZE: usize = 20;

/// Most slices that may wait in the update queue; further slices are dropped.
pub const MAX_QUEUED_SLICES: usize = 256;

/// Holds the pending flashblock state and queues incoming updates for the
/// [`StateProcessor`] that [`FlashblocksState::start`] spawns; the processing
/// itself happens there, not here.
#[derive(Debug)]
pub struct FlashblocksState {
    pending_blocks: Arc<ArcSwapOption<PendingBlocks>>,
    queue: mpsc::UnboundedSender<StateUpdate>,
    rx: Arc<Mutex<mpsc::UnboundedReceiver<StateUpdate>>>,
    queue_depth: Arc<AtomicUsize>,
    slice_depth: Arc<AtomicUsize>,
    flashblock_sender: Sender<Arc<PendingBlocks>>,
    max_trailing_depth: u64,
    max_leading_depth: u64,
    max_cache_ahead_blocks: u64,
    /// Runs the started processor's `reset_after_panic`; set by `start`.
    reset_processor: StdMutex<Option<ResetProcessor>>,
}

type ResetFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

#[derive(Clone)]
struct ResetProcessor(Arc<dyn Fn(String) -> ResetFuture + Send + Sync>);

impl std::fmt::Debug for ResetProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResetProcessor")
    }
}

impl FlashblocksState {
    /// Creates a new flashblocks state manager.
    ///
    /// Call [`start`](Self::start) with a client to spawn the state processor once the
    /// node is launched.
    pub fn new(
        max_trailing_depth: u64,
        max_leading_depth: u64,
        max_cache_ahead_blocks: u64,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel::<StateUpdate>();
        let pending_blocks: Arc<ArcSwapOption<PendingBlocks>> = Arc::new(ArcSwapOption::new(None));
        let (flashblock_sender, _) = broadcast::channel(BUFFER_SIZE);

        Self {
            pending_blocks,
            queue: tx,
            rx: Arc::new(Mutex::new(rx)),
            queue_depth: Arc::new(AtomicUsize::new(0)),
            slice_depth: Arc::new(AtomicUsize::new(0)),
            flashblock_sender,
            max_trailing_depth,
            max_leading_depth,
            max_cache_ahead_blocks,
            reset_processor: StdMutex::new(None),
        }
    }

    /// Starts the flashblocks state processor with the given client.
    ///
    /// After a panic the processor clears the preview and its slice cache, waits
    /// [`PROCESSOR_RESTART_DELAY`] and takes updates again, with no cap on restarts.
    ///
    /// The processing loop runs on a dedicated thread, never on an async worker of the
    /// calling runtime: `process_*` execute the EVM synchronously (devops-issue #121; see
    /// the module documentation). Must be called from within a tokio runtime, which also
    /// bounds the thread: it exits once that runtime shuts down.
    pub fn start<Client>(&self, client: Client)
    where
        Client: StateProviderFactory
            + ChainSpecProvider<ChainSpec = reth_optimism_chainspec::OpChainSpec>
            + BlockReaderIdExt<Header = Header>
            + Clone
            + 'static,
    {
        let state_processor = Arc::new(StateProcessor::new(
            client,
            Arc::clone(&self.pending_blocks),
            self.max_trailing_depth,
            self.max_leading_depth,
            self.max_cache_ahead_blocks,
            QueueConsumer::new(
                Arc::clone(&self.rx),
                Arc::clone(&self.queue_depth),
                Arc::clone(&self.slice_depth),
            ),
            self.flashblock_sender.clone(),
        ));

        let resetting = Arc::clone(&state_processor);
        *self.reset_processor.lock().unwrap() = Some(ResetProcessor(Arc::new(move |panic| {
            let processor = Arc::clone(&resetting);
            Box::pin(async move { processor.reset_after_panic(&panic).await })
        })));
        let restarting = Arc::clone(&state_processor);
        spawn_processor_thread(move || {
            supervise(
                move || {
                    let processor = Arc::clone(&state_processor);
                    async move { processor.start().await }
                },
                move |panic: String| {
                    let processor = Arc::clone(&restarting);
                    async move { processor.reset_after_panic(&panic).await }
                },
                PROCESSOR_RESTART_DELAY,
            )
        });
    }

    /// Updates queued but not yet taken by the processor.
    ///
    /// The queue carries both canonical notifications and slices, so a processor
    /// falling behind shows up here before it shows up anywhere else. Only slices are
    /// capped, at [`MAX_QUEUED_SLICES`]; canonical notifications are always queued.
    pub fn queued_updates(&self) -> usize {
        self.queue_depth.load(Ordering::Relaxed)
    }

    /// Queues an update, keeping both depth counters in step.
    ///
    /// Counted before the send so neither reads low while a value is in flight,
    /// and rolled back if the send fails. Does not check [`MAX_QUEUED_SLICES`].
    fn enqueue(&self, update: StateUpdate) -> Result<(), mpsc::error::SendError<StateUpdate>> {
        let is_slice = matches!(update, StateUpdate::Flashblock(..));
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
        if is_slice {
            self.slice_depth.fetch_add(1, Ordering::Relaxed);
        }
        self.queue.send(update).inspect_err(|_| {
            self.queue_depth.fetch_sub(1, Ordering::Relaxed);
            if is_slice {
                self.slice_depth.fetch_sub(1, Ordering::Relaxed);
            }
        })
    }

    /// Handles a canonical block being received.
    pub fn on_canonical_block_received(&self, block: RecoveredBlock<OpBlock>) {
        let block_number = block.number;
        match self.enqueue(StateUpdate::Canonical(block, None)) {
            Ok(_) => {
                info!(message = "added canonical block to processing queue", block_number)
            }
            Err(e) => {
                error!(message = "could not add canonical block to processing queue", block_number, error = %e);
            }
        }
    }

    /// Sets the pending blocks directly, bypassing the processing pipeline.
    pub fn set_pending_blocks_for_testing(&self, pending_blocks: Option<PendingBlocks>) {
        self.pending_blocks.store(pending_blocks.map(Arc::new));
    }

    /// Runs the started processor's post-panic reset, as the supervisor does.
    ///
    /// Panics if [`start`](Self::start) has not been called.
    pub async fn reset_processor_after_panic_for_testing(&self, panic: &str) {
        let reset = self
            .reset_processor
            .lock()
            .unwrap()
            .clone()
            .expect("the processor must be started before it can be reset");
        (reset.0)(panic.to_owned()).await;
    }

    /// Queues a canonical block and resolves once the processor has reconciled it.
    ///
    /// Lets tests sequence delivery without sleeping. Errors if the processor
    /// panics while handling it; never resolves if [`start`](Self::start) was not called.
    pub async fn process_canonical_block_for_testing(
        &self,
        block: RecoveredBlock<OpBlock>,
    ) -> Result<(), &'static str> {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        self.enqueue(StateUpdate::Canonical(block, Some(ack_tx)))
            .map_err(|_| "flashblocks processing queue closed")?;
        ack_rx.await.map_err(|_| "flashblocks processor dropped the acknowledgement")
    }

    /// Queues a flashblock and resolves once the processor has handled it.
    ///
    /// Lets tests sequence injections without sleeping. Errors if the processor
    /// panics while handling it; never resolves if [`start`](Self::start) was not called.
    /// Not subject to [`MAX_QUEUED_SLICES`].
    pub async fn process_flashblock_for_testing(
        &self,
        flashblock: MantleFlashblockPayload,
    ) -> Result<(), &'static str> {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        self.enqueue(StateUpdate::Flashblock(flashblock, Some(ack_tx)))
            .map_err(|_| "flashblocks processing queue closed")?;
        ack_rx.await.map_err(|_| "flashblocks processor dropped the acknowledgement")
    }
}

/// Runs the processing loop on a blocking-pool thread of its own, so slice execution never
/// occupies an async worker (devops-issue #121). The same shape as preconf's payload job
/// (`payload_job_generator.rs`): `spawn_blocking`, a current-thread runtime inside it, and
/// `catch_unwind` around it.
///
/// The loop's future is built on the thread and never leaves it, so it need not be `Send`.
/// The thread stops when the runtime that called this shuts down: a task on that runtime holds
/// the sending half of a stop channel and drops it then, which ends the loop at its next
/// `.await` (at most one slice's execution late). Without it reth's shutdown would wait out
/// its blocking-task timeout, and an in-process test node would keep its thread and state
/// provider after the test.
fn spawn_processor_thread<F, Fut>(make_loop: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let parent = tokio::runtime::Handle::current();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    parent.spawn(async move {
        let _stop_tx = stop_tx;
        std::future::pending::<()>().await
    });
    let handle = parent.clone();
    tokio::task::spawn_blocking(move || {
        let run = async move {
            tokio::select! {
                () = make_loop() => {}
                _ = stop_rx => {
                    debug!(message = "runtime shutting down, flashblocks processing thread exits");
                }
            }
        };
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime.block_on(run),
                Err(err) => {
                    // Still off the async workers; giving up would end the preview for good.
                    warn!(
                        message = "could not build the flashblocks processing runtime; driving the loop with the node runtime on this thread",
                        error = %err,
                    );
                    handle.block_on(run)
                }
            }
        }));
        if let Err(panic) = outcome {
            error!(
                message = "flashblocks processing thread exited on a panic; slices are no longer processed",
                panic = %panic_message(&*panic),
            );
        }
    });
}

impl FlashblocksReceiver for FlashblocksState {
    fn on_flashblock_received(&self, flashblock: MantleFlashblockPayload) {
        let flashblock_index = flashblock.index;
        let block_number = flashblock.metadata.block_number;
        if self.slice_depth.load(Ordering::Relaxed) >= MAX_QUEUED_SLICES {
            Metrics::queue_dropped_slices().increment(1);
            warn!(
                message = "dropped flashblock: processing queue is full",
                block_number,
                flashblock_index,
                limit = MAX_QUEUED_SLICES,
            );
            return;
        }
        match self.enqueue(StateUpdate::Flashblock(flashblock, None)) {
            Ok(_) => {
                debug!(
                    message = "added flashblock to processing queue",
                    block_number, flashblock_index,
                );
            }
            Err(e) => {
                error!(message = "could not add flashblock to processing queue", block_number, flashblock_index, error = %e);
            }
        }
    }
}

impl FlashblocksAPI for FlashblocksState {
    fn get_pending_blocks(&self) -> Guard<Option<Arc<PendingBlocks>>> {
        self.pending_blocks.load()
    }

    fn subscribe_to_flashblocks(&self) -> broadcast::Receiver<Arc<PendingBlocks>> {
        self.flashblock_sender.subscribe()
    }
}
