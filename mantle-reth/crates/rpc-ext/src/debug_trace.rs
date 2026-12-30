//! `debug_traceBlock*` with the JS tracer timeout applied to every transaction.
//!
//! reth v2.12.1 applies a JS tracer's `timeout` (geth's default of 5 seconds without one) to
//! `debug_traceTransaction` and `debug_traceCall`, through its private `JsTraceInterrupt`, but not
//! to the block traces: `DebugApi::trace_block_with` attaches no interrupt. A JS tracer whose
//! `step` keeps working could then hold a blocking thread and a tracing permit
//! (`--rpc.max-tracing-requests`) for as long as the block's gas lasts. Upstream PRs reth#28393
//! and reth#28410 were closed unmerged, and evm2-inspectors 1.0.0 has no deadline of its own, only
//! the cooperative [`JsInspectorInterrupt`].
//!
//! [`MantleDebugTrace`] overrides `debug_traceBlock`, `debug_traceBlockByHash` and
//! `debug_traceBlockByNumber`:
//!
//! - when the request runs a JS tracer (a `tracer` script, or a `muxTracer` holding one at any
//!   depth, as the inspector decides: an empty name is the default struct logger and
//!   `keccak256PreimageTracer` a built-in tracer, though both parse as a script), the block is
//!   traced here, one transaction at a time, with a fresh [`JsInspectorInterrupt`] per transaction
//!   that a tokio timer trips once the timeout expires. As geth's `traceBlock` and mantle-v1.7.1,
//!   each transaction gets the full timeout, which covers every step that runs the tracer's JS:
//!   building the inspector (the script and its `setup`) for the first transaction, `fuse()` (the
//!   script and `setup` again) for the others, the EVM hooks and `result`. A transaction that runs
//!   out of it fails the whole call with [`EthApiError::ExecutionTimedOut`] (`execution aborted
//!   (timeout = ..)`), as upstream's `debug_traceTransaction` and mantle-v1.8.0-rc2's block trace
//!   do;
//! - every other request (built-in tracers, the default struct logger, even with an empty `tracer`)
//!   goes to upstream's [`DebugApi`] unchanged.
//!
//! Everything else follows upstream's `trace_block_with`: the block's pre-execution changes, the
//! block executor (so Mantle's execution rules apply), `fuse()` and the committed state between
//! transactions, log indexes across the block, the `is_cancelled()` check before each
//! transaction, the first failing trace failing the whole call, and for `debug_traceBlock` the
//! header checks and the 30 second bound of a caller-supplied block.
//!
//! # Limits
//!
//! - The traces are kept until the whole block is traced, so a failing or timed-out trace fails the
//!   call with a JSON-RPC error rather than cutting off a streamed response. Their JSON is measured
//!   as each transaction is traced: once the array exceeds `--rpc.max-response-size`, the trace
//!   stops there with the error the RPC server gives any oversized response (code `-32008`, message
//!   `Response is too big`, data `Exceeded max limit of ..`), as upstream's stream stops at the
//!   first trace that doesn't fit. A JS tracer records nothing upstream's response budget counts,
//!   so without this the block would be traced to its end only to be refused.
//! - The interrupt is checked between EVM instructions and before tracer hooks, and Boa, the JS
//!   engine, has no way to interrupt a script that is running. Boa's loop limit
//!   (`LOOP_ITERATION_LIMIT`, 200,000 iterations) counts the loops of one function call, not those
//!   of the functions it calls, so a hook that keeps calling a looping function can run for as long
//!   as it likes. The client still gets `execution aborted (timeout = ..)` at the timeout, as from
//!   upstream's `debug_traceTransaction`, but the blocking thread only ends once that hook returns,
//!   and holds the tracing permit until then. The same holds for `setup` and the script itself,
//!   which run while the inspector is built and on every `fuse()`.
//! - The tracing permit comes from a [`BlockingTaskGuard`] of this override's own, sized from the
//!   same `--rpc.max-tracing-requests`: upstream's `blocking_pool_guard` is private to its RPC
//!   registry and can't be shared. JS block traces and upstream's tracing methods therefore don't
//!   count against each other, and together may run up to 2 × `--rpc.max-tracing-requests` blocking
//!   traces at once. To bound the total strictly, set the flag to half the intended limit.
//! - With a JS tracer, `debug_traceBlockByHash` and `debug_traceBlockByNumber` write the whole
//!   block's traces at once after the last transaction is traced, instead of streaming them as
//!   upstream does (first point above), so a failure is always a JSON-RPC error.

use alloy_consensus::{BlockHeader, Sealable, TxReceipt, transaction::TxHashRef};
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{B256, Bytes};
use alloy_rlp::Decodable;
use alloy_rpc_types_eth::BlockError;
use alloy_rpc_types_trace::{
    common::TraceResult,
    geth::{
        GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
        GethDebugTracingOptions,
    },
};
use evm2_inspectors::tracing::{
    DebugInspector, DebugTrace, KECCAK256_PREIMAGE_TRACER, StructLogMode, TransactionContext,
    js::JsInspectorInterrupt,
};
use jiff::fmt::friendly::SpanParser;
use jsonrpsee::{
    ResponseStream,
    core::RpcResult,
    proc_macros::rpc,
    types::{ErrorCode, ErrorObject, ErrorObjectOwned, error::reject_too_big_response},
};
use reth_chainspec::{ChainSpecProvider, EthereumHardforks};
use reth_consensus::ConsensusError;
use reth_errors::RethError;
use reth_evm::{
    ConfigureEvm, Evm, EvmEnv, EvmEnvFor,
    execute::{BlockExecutor, BlockTransactionResult},
};
use reth_primitives_traits::{
    Block as _, BlockBody, RecoveredBlock, constants::GAS_LIMIT_BOUND_DIVISOR,
};
use reth_rpc::DebugApi;
use reth_rpc_eth_api::{
    FromEthApiError, FromEvmError, RpcNodeCore,
    helpers::{Call, LoadBlock, LoadState, Trace, TraceExt},
};
use reth_rpc_eth_types::{EthApiError, error::ToRpcError};
use reth_storage_api::{HeaderProvider, ProviderBlock, ProviderHeader};
use reth_tasks::{cancel::is_cancelled, pool::BlockingTaskGuard};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, OwnedSemaphorePermit, watch};

/// Default timeout of a JS tracer, matching geth and upstream's `DEFAULT_JS_TRACER_TIMEOUT`.
const DEFAULT_JS_TRACER_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout of tracing a block supplied by the caller, as upstream's `RAW_BLOCK_TRACE_TIMEOUT`.
const RAW_BLOCK_TRACE_TIMEOUT: Duration = Duration::from_secs(30);

/// The block traces of one request, in block order.
type BlockTraces = Vec<TraceResult<DebugTrace, String>>;

/// The `debug_traceBlock*` methods overridden by [`MantleDebugTrace`], with upstream's
/// signatures (`reth_rpc_api::DebugApiServer`).
#[rpc(server, namespace = "debug")]
pub trait MantleDebugTraceApi {
    /// Traces each transaction of an RLP-encoded block.
    #[method(name = "traceBlock")]
    async fn debug_trace_block(
        &self,
        rlp_block: Bytes,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<BlockTraces>;

    /// Traces each transaction of the block with the given hash.
    #[method(name = "traceBlockByHash", streaming)]
    async fn debug_trace_block_by_hash(
        &self,
        block: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<ResponseStream>;

    /// Traces each transaction of the block with the given number.
    #[method(name = "traceBlockByNumber", streaming)]
    async fn debug_trace_block_by_number(
        &self,
        block: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<ResponseStream>;
}

/// Overrides the `debug_traceBlock*` methods; see the module docs.
pub struct MantleDebugTrace<Eth: RpcNodeCore> {
    /// Serves every request that doesn't run a JS tracer.
    upstream: DebugApi<Eth>,
    /// Bounds the concurrent block traces run here. Upstream's guard is private to its RPC
    /// registry, so this is a separate one sized from the same `--rpc.max-tracing-requests`.
    tracing_guard: BlockingTaskGuard,
}

impl<Eth: RpcNodeCore> std::fmt::Debug for MantleDebugTrace<Eth> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MantleDebugTrace").finish_non_exhaustive()
    }
}

impl<Eth: RpcNodeCore> MantleDebugTrace<Eth> {
    /// Creates the overrides on top of upstream's `DebugApi`, with `max_tracing_requests`
    /// concurrent block traces of JS tracers.
    pub fn new(upstream: DebugApi<Eth>, max_tracing_requests: usize) -> Self {
        Self { upstream, tracing_guard: BlockingTaskGuard::new(max_tracing_requests) }
    }
}

impl<Eth> MantleDebugTrace<Eth>
where
    Eth: TraceExt + 'static,
{
    fn eth_api(&self) -> &Eth {
        self.upstream.eth_api()
    }

    /// Acquires a permit to run a block trace, as upstream's `acquire_trace_permit`.
    async fn acquire_trace_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.tracing_guard.clone().acquire_owned().await.ok()
    }

    /// Upstream's `debug_trace_block_stream` for a JS tracer: traces the block with the given id
    /// and sends the traces as one part.
    ///
    /// The whole block is traced before the response starts, so a trace that fails or times out
    /// fails the call with a JSON-RPC error rather than cutting off a streamed response. The traces
    /// are measured as they are traced, so one that takes the response over the size limit stops
    /// the trace there (see [`ResponseSize`]).
    async fn trace_block_js(
        &self,
        block_id: BlockId,
        opts: GethDebugTracingOptions,
        timeout: Duration,
    ) -> Result<ResponseStream, Eth::Error> {
        let permit = self.acquire_trace_permit().await;
        let (block, evm_env) = self.block_to_trace(block_id).await?;
        let traces = self.trace_each_transaction(block, evm_env, opts, timeout, permit).await?;
        Ok(ResponseStream::new(move |sink| async move {
            // If the response was dropped or exceeds the size limit, the client gets that instead
            // of this error.
            sink.send_json(b"", &traces)
                .map_err(|_| ErrorObjectOwned::from(ErrorCode::InternalError))
        }))
    }

    /// Upstream's `debug_trace_raw_block` for a JS tracer.
    ///
    /// The block is supplied by the caller, so its replay is bounded by a timeout of 30 seconds
    /// besides the timeout of each transaction.
    async fn trace_raw_block_js(
        &self,
        rlp_block: Bytes,
        opts: GethDebugTracingOptions,
        timeout: Duration,
    ) -> Result<BlockTraces, Eth::Error> {
        let permit = self
            .acquire_trace_permit()
            .await
            .ok_or_else(|| Eth::Error::from_eth_err(EthApiError::InternalEthError))?;
        let block: ProviderBlock<Eth::Provider> = Decodable::decode(&mut rlp_block.as_ref())
            .map_err(BlockError::RlpDecodeRawBlock)
            .map_err(Eth::Error::from_eth_err)?;
        // A stored header already passed consensus, which may allow gas limit changes the check
        // doesn't, such as the London elasticity doubling.
        if self
            .upstream
            .provider()
            .header(block.header().hash_slow())
            .map_err(Eth::Error::from_eth_err)?
            .is_none()
        {
            self.ensure_header_extends_parent(block.header())?;
        }

        let evm_env = self
            .eth_api()
            .evm_config()
            .evm_env(block.header())
            .map_err(RethError::other)
            .map_err(Eth::Error::from_eth_err)?;

        // Depending on EIP-2 the transactions are recovered differently.
        let senders = if self
            .upstream
            .provider()
            .chain_spec()
            .is_homestead_active_at_block(block.header().number())
        {
            block.body().recover_signers()
        } else {
            block.body().recover_signers_unchecked()
        }
        .map_err(Eth::Error::from_eth_err)?;

        tokio::time::timeout(
            RAW_BLOCK_TRACE_TIMEOUT,
            self.trace_each_transaction(
                Arc::new(block.into_recovered_with_signers(senders)),
                evm_env,
                opts,
                timeout,
                Some(permit),
            ),
        )
        .await
        .map_err(|_| {
            Eth::Error::from_eth_err(EthApiError::ExecutionTimedOut(RAW_BLOCK_TRACE_TIMEOUT))
        })?
    }

    /// Upstream's `ensure_header_extends_parent`: a header consensus has not validated must have
    /// the next block number, a timestamp no earlier than its parent's, and a gas limit within
    /// the parent's bound or the RPC gas cap.
    fn ensure_header_extends_parent(
        &self,
        header: &ProviderHeader<Eth::Provider>,
    ) -> Result<(), Eth::Error> {
        let parent = self
            .upstream
            .provider()
            .header(header.parent_hash())
            .map_err(Eth::Error::from_eth_err)?
            .ok_or_else(|| EthApiError::HeaderNotFound(header.parent_hash().into()))?;
        let max_gas_limit = parent
            .gas_limit()
            .saturating_add(parent.gas_limit() / GAS_LIMIT_BOUND_DIVISOR)
            .max(Call::call_gas_limit(self.eth_api()));

        let err = if parent.number().checked_add(1) != Some(header.number()) {
            ConsensusError::ParentBlockNumberMismatch {
                parent_block_number: parent.number(),
                block_number: header.number(),
            }
        } else if header.timestamp() < parent.timestamp() {
            ConsensusError::TimestampIsInPast {
                parent_timestamp: parent.timestamp(),
                timestamp: header.timestamp(),
            }
        } else if header.gas_limit() > max_gas_limit {
            ConsensusError::GasLimitInvalidIncrease {
                parent_gas_limit: parent.gas_limit(),
                child_gas_limit: header.gas_limit(),
            }
        } else {
            return Ok(());
        };
        Err(EthApiError::InvalidParams(err.to_string()).into())
    }

    /// Upstream's `block_to_trace`: the block to replay and the EVM environment to replay it in.
    async fn block_to_trace(
        &self,
        block_id: BlockId,
    ) -> Result<(Arc<RecoveredBlock<ProviderBlock<Eth::Provider>>>, EvmEnvFor<Eth::Evm>), Eth::Error>
    {
        let block = LoadBlock::recovered_block(self.eth_api(), block_id)
            .await?
            .ok_or(EthApiError::TracingBlockNotFound(block_id))?;
        // Tracing requires the parent state, which does not exist for the genesis block.
        if block.number() == 0 {
            return Err(EthApiError::GenesisNotTraceable.into());
        }
        let evm_env =
            LoadState::evm_env_for_header(self.eth_api(), block.sealed_block().sealed_header())?;
        Ok((block, evm_env))
    }

    /// Upstream's `trace_block_with`, with a fresh JS tracer interrupt per transaction that trips
    /// once `timeout` expires.
    ///
    /// Upstream's response budget only bounds the default struct logger, which a request traced
    /// here never runs; the JSON of the traces is measured against the response size limit instead
    /// ([`ResponseSize`]).
    ///
    /// Once a transaction times out this returns [`EthApiError::ExecutionTimedOut`] without waiting
    /// for the blocking thread, which stops only when the JS call it is in returns (see the module
    /// docs). The tracing permit stays with that thread, as upstream's.
    async fn trace_each_transaction(
        &self,
        block: Arc<RecoveredBlock<ProviderBlock<Eth::Provider>>>,
        evm_env: EvmEnvFor<Eth::Evm>,
        opts: GethDebugTracingOptions,
        timeout: Duration,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Result<BlockTraces, Eth::Error> {
        // Dropped with this future, which interrupts the transaction being traced: the
        // `is_cancelled()` check only stops the trace before the next one.
        let (_request_alive, request_dropped) = watch::channel(());
        let timed_out = Arc::new(Notify::new());
        let deadlines = TxDeadlines {
            // The timers run on this runtime; the trace itself runs on a blocking thread.
            runtime: tokio::runtime::Handle::current(),
            timeout,
            request_dropped,
            timed_out: Arc::clone(&timed_out),
        };
        let trace = self.eth_api().spawn_with_state_at_block(
            block.parent_hash(),
            move |eth_api, mut db| {
                let _permit = permit;

                Trace::apply_pre_execution_changes(&eth_api, &block, &mut db)?;

                let block_env = *evm_env.block_env();

                let mut results = Vec::with_capacity(block.body().transactions().len());
                let mut response_size =
                    ResponseSize::new(eth_api.eth_api_settings().max_response_size);
                let mut transactions = block.transactions_recovered().enumerate().peekable();
                let trace_limits = eth_api.trace_limits();
                // Built before the first deadline is armed, so it fails with its own error and the
                // deadline only ever ends in `finish`. It runs no JS, and doesn't depend on the
                // inspector built after it, which upstream builds first.
                let mut executor = eth_api.block_executor(&block, &mut db, evm_env)?;
                // Every step that runs the tracer's JS is inside the deadline of a transaction.
                // The first one's also covers building the inspector, which evaluates the script
                // and calls its `setup`.
                let mut first_deadline = Some(deadlines.arm());
                let mut inspector =
                    match DebugInspector::new_with_struct_log_mode(opts, StructLogMode::Raw) {
                        Ok(inspector) => inspector.with_limits(trace_limits),
                        Err(err) => {
                            if let Some(deadline) = first_deadline.take() {
                                deadline.finish().map_err(Eth::Error::from_eth_err)?;
                            }
                            return Err(Eth::Error::from_eth_err(err));
                        }
                    };
                while let Some((index, tx)) = transactions.next() {
                    if is_cancelled() {
                        return Err(EthApiError::InternalEthError.into());
                    }
                    let tx_hash = *tx.tx_hash();
                    let tx_env = eth_api.evm_config().tx_env(tx.cloned());

                    // Armed for this transaction alone: `finish` consumes it.
                    let deadline = match first_deadline.take() {
                        Some(deadline) => deadline,
                        None => {
                            let deadline = deadlines.arm();
                            // Evaluates the tracer script again and calls its `setup`; the
                            // previous transaction's interrupt is checked first.
                            if let Err(err) = inspector.fuse() {
                                deadline.finish().map_err(Eth::Error::from_eth_err)?;
                                return Err(Eth::Error::from_eth_err(err));
                            }
                            inspector.set_limits(trace_limits);
                            inspector.set_next_log_index(
                                executor
                                    .receipts()
                                    .iter()
                                    .map(|receipt| receipt.logs().len())
                                    .sum(),
                            );
                            deadline
                        }
                    };
                    inspector.set_js_interrupt(&deadline.interrupt);
                    let traced = match executor.inspect_transaction_without_commit(tx, inspector) {
                        Ok((mut next_inspector, output)) => {
                            let trace = next_inspector.get_trace(
                                Some(TransactionContext {
                                    block_hash: Some(block.hash()),
                                    tx_hash: Some(tx_hash),
                                    tx_index: Some(index),
                                }),
                                &tx_env,
                                &block_env,
                                output.result(),
                                executor.evm_mut().state_db_mut(),
                            );
                            Ok((next_inspector, output, trace))
                        }
                        Err(err) => Err(err),
                    };
                    // A transaction stopped by its deadline reports the timeout, whatever the
                    // stopped EVM or tracer returned.
                    deadline.finish().map_err(Eth::Error::from_eth_err)?;
                    let (next_inspector, output, trace) =
                        traced.map_err(Eth::Error::from_evm_err)?;
                    inspector = next_inspector;
                    let result = trace.map_err(Eth::Error::from_eth_err)?;

                    let result = TraceResult::Success { result, tx_hash: Some(tx_hash) };
                    response_size.add(&result).map_err(Eth::Error::from_eth_err)?;
                    results.push(result);
                    if transactions.peek().is_some() {
                        // The next transaction executes on top of this one's state.
                        executor.commit_transaction(output).map_err(Eth::Error::from_evm_err)?;
                    }
                }
                // A block without transactions still built the inspector.
                if let Some(deadline) = first_deadline {
                    deadline.finish().map_err(Eth::Error::from_eth_err)?;
                }

                Ok(results)
            },
        );
        tokio::select! {
            biased;
            traced = trace => traced,
            // A JS call that never returns would otherwise keep the client waiting with it.
            () = timed_out.notified() => {
                Err(Eth::Error::from_eth_err(EthApiError::ExecutionTimedOut(timeout)))
            }
        }
    }
}

/// The size of the JSON array of a block's traces, against the RPC server's response size limit
/// (`--rpc.max-response-size`, upstream's `EthApiSettings::max_response_size`).
///
/// Counts the array: its brackets, the commas and each trace as the response serializes it. Not
/// the JSON-RPC envelope around it, whose size depends on the request id: a response just over
/// the limit is then refused by the server, with the same error.
#[derive(Debug)]
struct ResponseSize {
    /// The response size limit, `None` without one.
    limit: Option<usize>,
    /// The bytes of the array so far, with its closing bracket.
    size: usize,
}

impl ResponseSize {
    const fn new(limit: Option<usize>) -> Self {
        // The closing bracket.
        Self { limit, size: 1 }
    }

    /// Adds `trace` to the array, after its `[` or `,`, failing once the array exceeds the limit.
    ///
    /// The trace is only counted, not kept, and its serialization stops once it exceeds the limit.
    fn add(&mut self, trace: &TraceResult<DebugTrace, String>) -> Result<(), EthApiError> {
        let Some(limit) = self.limit else { return Ok(()) };
        let too_big = || EthApiError::other(ResponseTooBig { limit });
        let mut counter = ByteCounter { written: 0, left: limit.saturating_sub(self.size + 1) };
        serde_json::to_writer(&mut counter, trace)
            .map_err(|err| if err.is_io() { too_big() } else { EthApiError::InternalEthError })?;
        self.size += 1 + counter.written;
        Ok(())
    }
}

/// Counts the bytes written to it, failing once they exceed `left`.
struct ByteCounter {
    written: usize,
    left: usize,
}

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.left = self.left.checked_sub(buf.len()).ok_or(io::ErrorKind::FileTooLarge)?;
        self.written += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A block's traces exceed the response size limit of `limit` bytes.
///
/// Answered with the error the RPC server gives any oversized response, jsonrpsee's
/// `reject_too_big_response`: `-32008`, `Response is too big`, `Exceeded max limit of {limit}`.
#[derive(Debug)]
struct ResponseTooBig {
    limit: usize,
}

impl std::fmt::Display for ResponseTooBig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Response is too big: Exceeded max limit of {}", self.limit)
    }
}

impl std::error::Error for ResponseTooBig {}

impl ToRpcError for ResponseTooBig {
    fn to_rpc_error(&self) -> ErrorObject<'static> {
        reject_too_big_response(self.limit)
    }
}

/// What the deadlines of one request's transactions share.
#[derive(Debug)]
struct TxDeadlines {
    /// Runs the timers.
    runtime: tokio::runtime::Handle,
    /// The time each transaction gets.
    timeout: Duration,
    /// Resolves once the request is dropped.
    request_dropped: watch::Receiver<()>,
    /// Woken by the timer that interrupts a transaction, so the request answers then.
    timed_out: Arc<Notify>,
}

impl TxDeadlines {
    /// Starts the timer of a transaction about to be traced, with the full timeout from now.
    fn arm(&self) -> TxDeadline {
        TxDeadline::arm(
            &self.runtime,
            self.timeout,
            self.request_dropped.clone(),
            Arc::clone(&self.timed_out),
        )
    }
}

/// The deadline of one traced transaction: a timer that trips [`Self::interrupt`] once the
/// timeout expires or the request is dropped.
///
/// The timer and [`Self::finish`] race on one state, so exactly one of them wins: a transaction
/// that finished first is never interrupted afterwards, and one that was interrupted always
/// reports why.
#[derive(Debug)]
struct TxDeadline {
    /// Attached to the tracer for this transaction only; an interrupt can't be reset.
    interrupt: JsInspectorInterrupt,
    state: Arc<AtomicU8>,
    timeout: Duration,
    timer: tokio::task::JoinHandle<()>,
}

impl TxDeadline {
    const RUNNING: u8 = 0;
    const FINISHED: u8 = 1;
    const TIMED_OUT: u8 = 2;
    const REQUEST_DROPPED: u8 = 3;

    /// Starts the timer of a transaction about to be traced. A timeout wakes `timed_out` once the
    /// transaction is interrupted.
    fn arm(
        runtime: &tokio::runtime::Handle,
        timeout: Duration,
        mut request_dropped: watch::Receiver<()>,
        timed_out: Arc<Notify>,
    ) -> Self {
        let interrupt = JsInspectorInterrupt::new();
        let state = Arc::new(AtomicU8::new(Self::RUNNING));
        let timer = runtime.spawn({
            let interrupt = interrupt.clone();
            let state = Arc::clone(&state);
            async move {
                let reason = tokio::select! {
                    () = tokio::time::sleep(timeout) => Self::TIMED_OUT,
                    // Nothing is ever sent: this only resolves once the sender is dropped.
                    _ = request_dropped.changed() => Self::REQUEST_DROPPED,
                };
                if state
                    .compare_exchange(Self::RUNNING, reason, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    interrupt.interrupt();
                    if reason == Self::TIMED_OUT {
                        // Kept until the request waits for it, if it doesn't yet.
                        timed_out.notify_one();
                    }
                }
            }
        });
        Self { interrupt, state, timeout, timer }
    }

    /// Stops the timer once the transaction is traced, failing if it interrupted the trace.
    fn finish(self) -> Result<(), EthApiError> {
        self.timer.abort();
        match self.state.compare_exchange(
            Self::RUNNING,
            Self::FINISHED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => Ok(()),
            Err(Self::TIMED_OUT) => Err(EthApiError::ExecutionTimedOut(self.timeout)),
            // Nobody waits for the answer any more.
            Err(_) => Err(EthApiError::InternalEthError),
        }
    }
}

impl Drop for TxDeadline {
    fn drop(&mut self) {
        self.timer.abort();
    }
}

/// Whether `tracer` is a JS tracer or a mux tracer that holds one, at any depth: upstream's
/// `runs_js_tracer`, but deciding as [`DebugInspector::new_with_struct_log_mode`] does.
///
/// `GethDebugTracerType` is untagged, so any name that isn't a built-in tracer parses as a script,
/// but the inspector runs an empty one as the default struct logger and
/// [`KECCAK256_PREIMAGE_TRACER`] as a built-in tracer, in a mux tracer too. Those requests go to
/// upstream, which bounds the struct logger by the response size and applies no timeout.
fn runs_js_tracer(tracer: &GethDebugTracerType, config: &GethDebugTracerConfig) -> bool {
    match tracer {
        GethDebugTracerType::JsTracer(code) => {
            !code.is_empty() && code != KECCAK256_PREIMAGE_TRACER
        }
        GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer) => {
            config.clone().into_mux_config().is_ok_and(|mux| {
                mux.0.iter().any(|(tracer, config)| {
                    runs_js_tracer(tracer, &config.clone().unwrap_or_default())
                })
            })
        }
        GethDebugTracerType::BuiltInTracer(_) => false,
    }
}

/// The timeout of each transaction if `opts` runs a JS tracer: its `timeout`, parsed as upstream's
/// `JsTraceInterrupt::new` parses it, or geth's default. `None` for every other tracer.
fn js_tracer_timeout(opts: &GethDebugTracingOptions) -> Result<Option<Duration>, EthApiError> {
    let Some(tracer) = &opts.tracer else { return Ok(None) };
    if !runs_js_tracer(tracer, &opts.tracer_config) {
        return Ok(None);
    }
    let timeout = match &opts.timeout {
        Some(timeout) => SpanParser::new().parse_unsigned_duration(timeout).map_err(|err| {
            EthApiError::InvalidParams(format!("invalid tracer timeout {timeout:?}: {err}"))
        })?,
        None => DEFAULT_JS_TRACER_TIMEOUT,
    };
    Ok(Some(timeout))
}

impl<Eth> MantleDebugTraceApiServer for MantleDebugTrace<Eth>
where
    Eth: TraceExt + 'static,
{
    async fn debug_trace_block(
        &self,
        rlp_block: Bytes,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<BlockTraces> {
        let opts = opts.unwrap_or_default();
        match js_tracer_timeout(&opts).map_err(ErrorObjectOwned::from)? {
            Some(timeout) => self.trace_raw_block_js(rlp_block, opts, timeout).await,
            None => self.upstream.debug_trace_raw_block(rlp_block, opts).await,
        }
        .map_err(Into::into)
    }

    async fn debug_trace_block_by_hash(
        &self,
        block: B256,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<ResponseStream> {
        let opts = opts.unwrap_or_default();
        match js_tracer_timeout(&opts).map_err(ErrorObjectOwned::from)? {
            Some(timeout) => self.trace_block_js(block.into(), opts, timeout).await,
            None => self.upstream.debug_trace_block_stream(block.into(), opts).await,
        }
        .map_err(Into::into)
    }

    async fn debug_trace_block_by_number(
        &self,
        block: BlockNumberOrTag,
        opts: Option<GethDebugTracingOptions>,
    ) -> RpcResult<ResponseStream> {
        let opts = opts.unwrap_or_default();
        match js_tracer_timeout(&opts).map_err(ErrorObjectOwned::from)? {
            Some(timeout) => self.trace_block_js(block.into(), opts, timeout).await,
            None => self.upstream.debug_trace_block_stream(block.into(), opts).await,
        }
        .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rpc_types_trace::geth::{GethDebugTracerConfig, mux::MuxConfig};

    fn opts(tracer: Option<GethDebugTracerType>, timeout: Option<&str>) -> GethDebugTracingOptions {
        GethDebugTracingOptions { tracer, timeout: timeout.map(Into::into), ..Default::default() }
    }

    fn js() -> Option<GethDebugTracerType> {
        Some(GethDebugTracerType::JsTracer("{}".into()))
    }

    #[test]
    fn only_js_tracers_get_a_timeout() {
        assert_eq!(js_tracer_timeout(&opts(js(), None)).unwrap(), Some(DEFAULT_JS_TRACER_TIMEOUT));
        assert_eq!(
            js_tracer_timeout(&opts(js(), Some("10ms"))).unwrap(),
            Some(Duration::from_millis(10))
        );
        assert!(matches!(
            js_tracer_timeout(&opts(js(), Some("soon"))),
            Err(EthApiError::InvalidParams(_))
        ));

        // Built-in tracers and the default struct logger go to upstream, whatever their timeout.
        assert_eq!(js_tracer_timeout(&opts(None, Some("soon"))).unwrap(), None);
        // These two parse as scripts, but the inspector runs the default struct logger and a
        // built-in tracer for them.
        for name in ["", KECCAK256_PREIMAGE_TRACER] {
            let tracer = Some(GethDebugTracerType::JsTracer(name.into()));
            assert_eq!(js_tracer_timeout(&opts(tracer.clone(), Some("soon"))).unwrap(), None);
            assert_eq!(js_tracer_timeout(&opts(tracer, Some("1ns"))).unwrap(), None);
        }
        let call = Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::CallTracer));
        assert_eq!(js_tracer_timeout(&opts(call, Some("10ms"))).unwrap(), None);
    }

    #[test]
    fn a_mux_tracer_holding_a_js_tracer_gets_a_timeout() {
        let mux = |inner: GethDebugTracerType| {
            let config = MuxConfig([(inner, None)].into_iter().collect());
            GethDebugTracingOptions {
                tracer: Some(GethDebugTracerType::BuiltInTracer(
                    GethDebugBuiltInTracerType::MuxTracer,
                )),
                tracer_config: GethDebugTracerConfig(serde_json::to_value(config).unwrap()),
                ..Default::default()
            }
        };
        assert_eq!(
            js_tracer_timeout(&mux(GethDebugTracerType::JsTracer("{}".into()))).unwrap(),
            Some(DEFAULT_JS_TRACER_TIMEOUT)
        );
        assert_eq!(
            js_tracer_timeout(&mux(GethDebugTracerType::BuiltInTracer(
                GethDebugBuiltInTracerType::FourByteTracer
            )))
            .unwrap(),
            None
        );
        // A mux tracer holding a mux tracer that holds a JS tracer.
        let nested = mux(GethDebugTracerType::JsTracer("{}".into()));
        let outer = MuxConfig(
            [(nested.tracer.clone().unwrap(), Some(nested.tracer_config.clone()))]
                .into_iter()
                .collect(),
        );
        let outer = GethDebugTracingOptions {
            tracer_config: GethDebugTracerConfig(serde_json::to_value(outer).unwrap()),
            ..nested
        };
        assert_eq!(js_tracer_timeout(&outer).unwrap(), Some(DEFAULT_JS_TRACER_TIMEOUT));
        // A child with a config of its own.
        let config = MuxConfig(
            [(
                GethDebugTracerType::JsTracer("{}".into()),
                Some(GethDebugTracerConfig(serde_json::json!({ "depth": 1 }))),
            )]
            .into_iter()
            .collect(),
        );
        let with_config = GethDebugTracingOptions {
            tracer: Some(GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::MuxTracer)),
            tracer_config: GethDebugTracerConfig(serde_json::to_value(config).unwrap()),
            timeout: Some("10ms".into()),
            ..Default::default()
        };
        assert_eq!(js_tracer_timeout(&with_config).unwrap(), Some(Duration::from_millis(10)));

        for name in ["", KECCAK256_PREIMAGE_TRACER] {
            assert_eq!(
                js_tracer_timeout(&mux(GethDebugTracerType::JsTracer(name.into()))).unwrap(),
                None,
                "{name:?} in a mux tracer"
            );
        }
    }

    /// The deadlines of a request whose transactions get `timeout` each, with the sender that keeps
    /// the request alive and the notification of a timeout.
    fn deadlines(timeout: Duration) -> (TxDeadlines, watch::Sender<()>, Arc<Notify>) {
        let (alive, request_dropped) = watch::channel(());
        let timed_out = Arc::new(Notify::new());
        let deadlines = TxDeadlines {
            runtime: tokio::runtime::Handle::current(),
            timeout,
            request_dropped,
            timed_out: Arc::clone(&timed_out),
        };
        (deadlines, alive, timed_out)
    }

    /// Whether `timed_out` was woken, without waiting.
    async fn woken(timed_out: &Notify) -> bool {
        tokio::time::timeout(Duration::ZERO, timed_out.notified()).await.is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_that_expires_interrupts_reports_and_wakes_the_request() {
        let (deadlines, _alive, timed_out) = deadlines(Duration::from_millis(10));
        let deadline = deadlines.arm();
        let interrupt = deadline.interrupt.clone();
        tokio::time::sleep(Duration::from_millis(11)).await;
        assert!(interrupt.is_interrupted());
        // The request answers now, whether or not the trace ever returns.
        assert!(woken(&timed_out).await);
        assert!(matches!(
            deadline.finish(),
            Err(EthApiError::ExecutionTimedOut(timeout)) if timeout == Duration::from_millis(10)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_finished_in_time_never_interrupts() {
        let (deadlines, _alive, timed_out) = deadlines(Duration::from_millis(10));
        let deadline = deadlines.arm();
        let interrupt = deadline.interrupt.clone();
        deadline.finish().unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!interrupt.is_interrupted());
        assert!(!woken(&timed_out).await);
    }

    /// Each transaction gets the full timeout from the moment its deadline is armed: two that take
    /// 0.6 of it each, 1.2 of it together, both finish. A timer for the whole block, as rc2's,
    /// would interrupt the second.
    #[tokio::test(start_paused = true)]
    async fn each_transaction_gets_the_full_timeout() {
        let timeout = Duration::from_secs(10);
        let (deadlines, _alive, timed_out) = deadlines(timeout);
        let mut interrupts = Vec::new();
        for _ in 0..2 {
            let deadline = deadlines.arm();
            assert!(!deadline.interrupt.is_interrupted(), "a fresh interrupt");
            interrupts.push(deadline.interrupt.clone());
            tokio::time::sleep(timeout.mul_f64(0.6)).await;
            deadline.finish().expect("a transaction within its own timeout");
        }
        assert!(interrupts.iter().all(|interrupt| !interrupt.is_interrupted()));
        assert!(!woken(&timed_out).await);

        // The second deadline still expires once its own full timeout has passed.
        let deadline = deadlines.arm();
        tokio::time::sleep(timeout.mul_f64(0.6)).await;
        assert!(!deadline.interrupt.is_interrupted(), "0.6 of the timeout since it was armed");
        tokio::time::sleep(timeout.mul_f64(0.5)).await;
        assert!(deadline.interrupt.is_interrupted(), "1.1 of the timeout since it was armed");
        assert!(woken(&timed_out).await);
        assert!(
            matches!(deadline.finish(), Err(EthApiError::ExecutionTimedOut(t)) if t == timeout)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_request_interrupts_the_running_transaction() {
        let (deadlines, alive, timed_out) = deadlines(Duration::from_secs(60));
        let deadline = deadlines.arm();
        drop(alive);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(deadline.interrupt.is_interrupted());
        // Nobody waits for an answer.
        assert!(!woken(&timed_out).await);
        assert!(matches!(deadline.finish(), Err(EthApiError::InternalEthError)));
    }

    fn trace(result: &str) -> TraceResult<DebugTrace, String> {
        TraceResult::Success {
            result: DebugTrace::Geth(alloy_rpc_types_trace::geth::GethTrace::JS(result.into())),
            tx_hash: Some(B256::ZERO),
        }
    }

    /// The size counted is the JSON array of the traces: the client's response holds exactly as
    /// many bytes, besides the JSON-RPC envelope.
    #[test]
    fn the_response_size_is_that_of_the_traces_array() {
        let traces = [trace("a"), trace(&"b".repeat(100)), trace("c")];
        let json = serde_json::to_vec(&traces).unwrap();

        let mut fits = ResponseSize::new(Some(json.len()));
        for trace in &traces {
            fits.add(trace).unwrap();
        }
        assert_eq!(fits.size, json.len());

        // One byte less, and the last trace no longer fits.
        let mut over = ResponseSize::new(Some(json.len() - 1));
        over.add(&traces[0]).unwrap();
        over.add(&traces[1]).unwrap();
        let err = over.add(&traces[2]).unwrap_err();
        let err = ErrorObjectOwned::from(err);
        assert_eq!(err, reject_too_big_response(json.len() - 1));
        assert_eq!(err.code(), -32008);
        assert_eq!(err.message(), "Response is too big");

        // Without a limit nothing is counted.
        let mut unlimited = ResponseSize::new(None);
        unlimited.add(&traces[1]).unwrap();
    }
}
