//! The node keeps answering RPC and Engine API calls while a large slice executes.
//!
//! mantle-xyz/devops-issue#121: the consumer executed slices on a tokio worker
//! thread, so a slice with a large transaction held the thread for as long as
//! the EVM ran, and `eth_blockNumber` / `engine_forkchoiceUpdated` waited that
//! long. The processing loop now runs on its own thread.
//!
//! The test runs the node on a single tokio worker thread, the one the old loop
//! would occupy, and queries it from a separate OS thread with its own runtime,
//! so the client keeps its own pace and measures the server's delay even when
//! the server is stuck.

use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

use alloy_consensus::TxReceipt;
use alloy_primitives::{B256, keccak256};
use mantle_reth_integration_tests::RpcClient;

use crate::consumer_helpers::{
    FlashblockBuilder, HASH_LOOP, LARGE_CALL_GAS, LARGE_GAS_LIMIT, base_slice_builder,
    large_gas_payload_attributes, large_gas_test_chain_spec, launch_flashblocks_consumer,
    mine_canonical_block, signed_call_with_gas,
};

/// The response time the node must stay under while the slice executes.
const LIMIT: Duration = Duration::from_millis(50);

/// The pace of `eth_blockNumber` calls.
const TICK: Duration = Duration::from_millis(10);

/// The shortest execution that can show a stall: a stuck worker thread would
/// delay a call by up to this long, far above [`LIMIT`].
const MIN_EXECUTION_US: u128 = 200_000;

/// One call: when it was sent and how long it took.
#[derive(Debug, Clone, Copy)]
struct Sample {
    sent: Instant,
    took: Duration,
    ok: bool,
}

/// What the query thread measured.
#[derive(Debug)]
struct Measurements {
    block_number: Vec<Sample>,
    forkchoice: Option<(Sample, Option<String>)>,
}

/// Runs on its own OS thread: calls `eth_blockNumber` every [`TICK`], each
/// call spawned on its own so that a slow answer delays no later call, and
/// once `t0` arrives, sends one `engine_forkchoiceUpdatedV3` 20 ms later, also
/// on its own. Reports readiness after five answered calls and returns
/// everything it measured once told to stop.
fn query_thread(
    rpc: RpcClient,
    engine: RpcClient,
    head: B256,
    ready: mpsc::Sender<()>,
    start: mpsc::Receiver<Instant>,
    stop: mpsc::Receiver<()>,
) -> Measurements {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        // Warm up the connection so its setup is not counted during the slice.
        for _ in 0..5 {
            let _: alloy_primitives::U64 =
                rpc.request("eth_blockNumber", ()).await.expect("eth_blockNumber before the slice");
        }
        ready.send(()).unwrap();

        let mut calls = Vec::new();
        let mut forkchoice = None;
        let mut interval = tokio::time::interval(TICK);
        let mut t0 = None;
        loop {
            interval.tick().await;
            if stop.try_recv().is_ok() {
                break;
            }
            if t0.is_none() {
                t0 = start.try_recv().ok();
            }
            if forkchoice.is_none() &&
                let Some(t0) = t0 &&
                t0.elapsed() >= Duration::from_millis(20)
            {
                let engine = engine.clone();
                let state = serde_json::json!({
                    "headBlockHash": head,
                    "safeBlockHash": head,
                    "finalizedBlockHash": head,
                });
                // Recorded before the spawn, so a call that never returns is
                // still placed at the moment it was sent.
                let sent = Instant::now();
                forkchoice = Some((
                    sent,
                    tokio::spawn(async move {
                        let result: Result<serde_json::Value, _> = engine
                            .request("engine_forkchoiceUpdatedV3", (state, serde_json::Value::Null))
                            .await;
                        let took = sent.elapsed();
                        let status = result
                            .as_ref()
                            .ok()
                            .and_then(|r| r["payloadStatus"]["status"].as_str().map(str::to_owned));
                        (Sample { sent, took, ok: result.is_ok() }, status)
                    }),
                ));
            }
            let rpc = rpc.clone();
            let sent = Instant::now();
            calls.push((
                sent,
                tokio::spawn(async move {
                    let result: Result<alloy_primitives::U64, _> =
                        rpc.request("eth_blockNumber", ()).await;
                    Sample { sent, took: sent.elapsed(), ok: result.is_ok() }
                }),
            ));
        }

        // A call still pending 5 s after it was sent is recorded as failed,
        // with the time it has been pending so far, at its real send time.
        let deadline =
            |sent: Instant| tokio::time::Instant::from_std(sent + Duration::from_secs(5));
        let unanswered = |sent: Instant| Sample { sent, took: sent.elapsed(), ok: false };
        let mut block_number = Vec::with_capacity(calls.len());
        for (sent, call) in calls {
            block_number.push(
                tokio::time::timeout_at(deadline(sent), call)
                    .await
                    .map(|joined| joined.expect("eth_blockNumber task"))
                    .unwrap_or_else(|_| unanswered(sent)),
            );
        }
        let forkchoice = match forkchoice {
            Some((sent, call)) => Some(
                tokio::time::timeout_at(deadline(sent), call)
                    .await
                    .map(|joined| joined.expect("forkchoice task"))
                    .unwrap_or_else(|_| (unanswered(sent), None)),
            ),
            None => None,
        };
        Measurements { block_number, forkchoice }
    })
}

/// `eth_blockNumber` and `engine_forkchoiceUpdatedV3` both answer within 50 ms
/// while a slice with a `LARGE_CALL_GAS` hashing call executes for at least
/// 200 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn eth_block_number_and_forkchoice_stay_fast_while_a_large_slice_executes() {
    let (harness, mut node) = launch_flashblocks_consumer!(
        3,
        3,
        large_gas_test_chain_spec(),
        persist_each_block = false,
        payload_attributes = large_gas_payload_attributes
    );
    // Block 1 went through `engine_newPayload` and is the forkchoice head, so
    // the forkchoice update below changes nothing and should answer at once.
    let block_1 = mine_canonical_block!(node);
    let head = block_1.hash();
    harness.send_canonical(block_1).await;

    let rpc = node.inner.rpc_server_handle().http_client().expect("HTTP RPC is enabled");
    let engine = node.inner.auth_server_handle().http_client();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (start_tx, start_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let queries =
        std::thread::spawn(move || query_thread(rpc, engine, head, ready_tx, start_rx, stop_rx));
    ready_rx.recv_timeout(Duration::from_secs(10)).expect("the query thread is ready");

    harness.send(base_slice_builder(2).gas_limit(LARGE_GAS_LIMIT).build()).await;
    let raw = signed_call_with_gas(0, HASH_LOOP, LARGE_CALL_GAS).await;
    let tx_hash = keccak256(&raw);
    let large = FlashblockBuilder::new(2, 1)
        .prev(2, 0)
        .gas_limit(LARGE_GAS_LIMIT)
        .transactions(vec![raw])
        .build();

    let t0 = Instant::now();
    start_tx.send(t0).unwrap();
    harness.send(large).await;
    let t1 = Instant::now();
    stop_tx.send(()).unwrap();
    let measured = queries.join().expect("query thread");

    // 1. The slice really executed for long enough to show a stall.
    let pending = harness.pending().expect("the large slice extends the preview");
    let receipt = pending.get_receipt(tx_hash).expect("the large call has a receipt");
    assert!(receipt.inner.inner.status(), "the hashing call succeeds");
    assert!(
        receipt.inner.gas_used >= LARGE_CALL_GAS - 1_000_000,
        "the hashing loop must run to the end: used {} of {LARGE_CALL_GAS}",
        receipt.inner.gas_used,
    );
    let execution_us = pending.get_execution_time(&tx_hash).expect("execution time recorded");
    println!(
        "large call: {} gas, {execution_us} us execution, slice processed in {} ms",
        receipt.inner.gas_used,
        (t1 - t0).as_millis()
    );
    assert!(
        execution_us >= MIN_EXECUTION_US,
        "the call executed for {execution_us} us, under 200 ms: it cannot show a stall; raise \
         LARGE_CALL_GAS / LARGE_GAS_LIMIT",
    );

    // 2. The calls were sent while the slice executed.
    let (forkchoice, status) = measured.forkchoice.expect("engine_forkchoiceUpdatedV3 was sent");
    let at = |instant: Instant| instant.saturating_duration_since(t0).as_millis();
    assert!(
        t0 < forkchoice.sent && forkchoice.sent < t1,
        "engine_forkchoiceUpdatedV3 sent at t0+{} ms, outside the slice (t0..t0+{} ms)",
        at(forkchoice.sent),
        at(t1),
    );
    let during: Vec<_> =
        measured.block_number.iter().filter(|s| t0 <= s.sent && s.sent < t1).copied().collect();
    let expected = ((t1 - t0).as_millis() / TICK.as_millis()) as usize;
    assert!(
        during.len() * 2 >= expected,
        "only {} eth_blockNumber calls were sent during the {} ms slice (expected about {expected})",
        during.len(),
        at(t1),
    );

    // 3. Every one of them answered within the limit.
    for sample in &during {
        assert!(
            sample.ok && sample.took < LIMIT,
            "eth_blockNumber sent at t0+{} ms took {} ms (limit {} ms){}",
            at(sample.sent),
            sample.took.as_millis(),
            LIMIT.as_millis(),
            if sample.ok { "" } else { " and failed" },
        );
    }
    assert!(
        forkchoice.ok && forkchoice.took < LIMIT,
        "engine_forkchoiceUpdatedV3 took {} ms (limit {} ms){}",
        forkchoice.took.as_millis(),
        LIMIT.as_millis(),
        if forkchoice.ok { "" } else { " and failed" },
    );
    assert_eq!(status.as_deref(), Some("VALID"), "engine_forkchoiceUpdatedV3 payload status");
    let slowest = during.iter().map(|s| s.took).max().unwrap_or_default();
    println!(
        "{} eth_blockNumber calls during the slice, slowest {} ms; forkchoice {} ms",
        during.len(),
        slowest.as_millis(),
        forkchoice.took.as_millis()
    );
}
