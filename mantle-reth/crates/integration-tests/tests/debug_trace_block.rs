//! `debug_traceBlock*` behaves as upstream reth v2.12.1's (provisional decision of 2026-12-23: RPC
//! behaviour follows upstream). A transaction whose trace fails fails the whole call, where rc2 and
//! op-geth reported `{"error": …}` for that transaction alone; callTracer log indexes run across
//! the block (reth#28592).
//!
//! The one difference: a JS tracer's `timeout` (5 seconds without one) applies to each transaction,
//! as in geth and mantle-v1.7.1. Upstream applies none to block traces, so Mantle traces blocks
//! with a JS tracer itself (`mantle_reth_rpc_ext::debug_trace`); other tracers are upstream's.
//! Those block traces answer at the timeout even while a JS hook keeps running, and stop at the
//! response size limit, as upstream's streamed block traces do.

use crate::helpers::{
    mantle_payload_attributes, mantle_test_chain_spec, with_configured_mantle_node_rpc_opts,
    with_mantle_node,
};
use alloy_json_rpc::RpcError;
use alloy_network::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use mantle_reth_cli::node::MantleNode;
use mantle_reth_integration_tests::{RpcClient, TransportError};
use op_alloy_consensus::TxDeposit;
use reth_chainspec::EthChainSpec;
use reth_e2e_test_utils::{NodeHelperType, transaction::TransactionTestContext, wallet::Wallet};
use reth_node_api::TreeConfig;
use reth_node_core::args::RpcServerArgs;
use serde_json::{Value, json};

/// The transfer whose trace the tracer below makes fail.
const FAILING_TO: Address = address!("00000000000000000000000000000000000000aa");
/// A transfer mined after the failing one.
const LATER_TO: Address = address!("00000000000000000000000000000000000000bb");

/// Init code of a contract whose runtime code is `PUSH1 0 PUSH1 0 LOG0 STOP`: every call emits
/// one empty log.
const LOGGER_INIT_CODE: [u8; 15] = alloy_primitives::hex!("6560006000a0006000526006601af3");

/// A deposit that mints and transfers `BVM_ETH`, then logs. Its receipt has the `Mint` and the
/// `Transfer` the protocol emits before the creation, then the empty log of the init code,
/// `PUSH1 0 PUSH1 0 LOG0 STOP`.
fn minting_deposit() -> TxDeposit {
    TxDeposit {
        source_hash: B256::with_last_byte(2),
        from: LATER_TO,
        to: TxKind::Create,
        gas_limit: 100_000,
        eth_value: U256::from(2),
        eth_tx_value: Some(U256::from(1)),
        input: alloy_primitives::hex!("60006000a000").into(),
        ..Default::default()
    }
}

/// `mantle_payload_attributes` plus an Arsia L1-attributes deposit (all fee
/// parameters zero) and [`minting_deposit`] as the first transactions of every block.
///
/// The receipt RPCs derive each receipt's L1 fee fields from the block's
/// L1-attributes transaction and refuse a block without one, so the block whose
/// log indexes are checked against `eth_getBlockReceipts` needs it.
fn attrs_with_deposits(timestamp: u64) -> reth_optimism_node::payload::OpPayloadAttrs {
    const L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
    let mut calldata = vec![0u8; 178];
    calldata[0..4].copy_from_slice(&alloy_primitives::hex!("49e72383")); // setL1BlockValuesArsia
    let l1_info = TxDeposit {
        source_hash: B256::with_last_byte(1),
        from: Address::ZERO,
        to: TxKind::Call(L1_BLOCK),
        gas_limit: 1_000_000,
        is_system_transaction: true,
        input: calldata.into(),
        ..Default::default()
    };
    let mut attrs = mantle_payload_attributes(timestamp);
    attrs.0.transactions =
        Some(vec![l1_info.encoded_2718().into(), minting_deposit().encoded_2718().into()]);
    attrs
}

/// A node serving the debug namespace over HTTP, which the block-tracing methods need.
fn debug_rpc() -> RpcServerArgs {
    RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("eth,net,web3,debug".parse().unwrap())
}

async fn signed(wallet: &Wallet, request: TransactionRequest) -> Bytes {
    TransactionTestContext::sign_tx(wallet.inner.clone(), request).await.encoded_2718().into()
}

fn request(chain_id: u64, nonce: u64, to: TxKind, gas: u64) -> TransactionRequest {
    TransactionRequest {
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        to: Some(to),
        gas: Some(gas),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(20e9 as u128),
        ..Default::default()
    }
}

async fn signed_transfer(chain_id: u64, wallet: &Wallet, nonce: u64, to: Address) -> Bytes {
    let request = TransactionRequest {
        value: Some(U256::from(1_000)),
        input: TransactionInput::default(),
        ..request(chain_id, nonce, TxKind::Call(to), 21_000)
    };
    signed(wallet, request).await
}

/// The three block-tracing methods with `options`: by number, by hash and on the raw RLP block.
async fn trace_block_three_ways(
    client: &RpcClient,
    number: u64,
    hash: B256,
    rlp: Bytes,
    options: Value,
) -> [(&'static str, Result<Vec<Value>, TransportError>); 3] {
    [
        (
            "debug_traceBlockByNumber",
            client
                .request("debug_traceBlockByNumber", (format!("{number:#x}"), options.clone()))
                .await,
        ),
        (
            "debug_traceBlockByHash",
            client.request("debug_traceBlockByHash", (hash, options.clone())).await,
        ),
        ("debug_traceBlock", client.request("debug_traceBlock", (rlp, options)).await),
    ]
}

fn entry(traces: &[Value], hash: B256) -> &Value {
    let hash = format!("{hash:#x}");
    traces.iter().find(|t| t["txHash"] == hash).expect("every transaction has an entry")
}

/// A JS tracer that fails one transaction's trace fails the whole block trace, by every method.
/// Upstream's `trace_block_with` returns the first trace error (`get_trace(..)?` in
/// `crates/rpc/rpc/src/debug.rs`); rc2 reported `{"error": …}` for that transaction alone.
#[tokio::test]
async fn trace_block_fails_the_whole_call_when_one_trace_fails() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        debug_rpc(),
        move |node, client| async move {
            let mut node = node;
            let failing = node
                .rpc
                .inject_tx(signed_transfer(chain_id, &wallet, 0, FAILING_TO).await)
                .await
                .expect("first transfer admitted");
            let later = node
                .rpc
                .inject_tx(signed_transfer(chain_id, &wallet, 1, LATER_TO).await)
                .await
                .expect("second transfer admitted");
            let block = node.advance_block().await.expect("mine both transfers");
            node.sync_to(block.block().hash()).await.expect("settle block");
            let number = block.block().header().number;
            let hash = block.block().hash();
            let transactions = block.block().body().transactions.len();
            let rlp: Bytes = alloy_rlp::encode(block.block().clone_block()).into();

            // Each transaction reports the sender's balance after it ran; the throwing variant
            // fails the trace of the transfer to `FAILING_TO`.
            let reporting = "{step:function(){},fault:function(){},\
                result:function(ctx,db){return db.getBalance(ctx.from).toString()}}";
            let throwing = "{step:function(){},fault:function(){},\
                result:function(ctx,db){if(toHex(ctx.to)=='0x00000000000000000000000000000000000000aa')\
                throw new Error('boom');return db.getBalance(ctx.from).toString()}}";

            // Without a failing trace, every method traces every transaction.
            let options = json!({ "tracer": reporting });
            for (method, result) in
                trace_block_three_ways(&client, number, hash, rlp.clone(), options).await
            {
                let traces = result.unwrap_or_else(|err| panic!("{method} must succeed: {err}"));
                assert_eq!(traces.len(), transactions, "{method}: one entry per transaction");
                for tx in [failing, later] {
                    assert!(entry(&traces, tx)["result"].is_string(), "{method} traces {tx}");
                }
            }

            // One failing trace fails the whole call, with the tracer's error.
            let options = json!({ "tracer": throwing });
            for (method, result) in trace_block_three_ways(&client, number, hash, rlp, options).await
            {
                let err = result.expect_err("one failing trace fails the whole call");
                assert!(matches!(&err, RpcError::ErrorResp(_)), "{method}: a JSON-RPC error: {err:?}");
                assert!(err.to_string().contains("boom"), "{method}: the tracer's error: {err}");
            }
        },
    )
    .await;
}

/// Without the debug namespace on a transport, the block-tracing methods are not served there.
#[tokio::test]
async fn trace_block_needs_the_debug_namespace() {
    with_mantle_node(
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        |node, client| async move {
            // Keep the node, and with it the RPC server, alive for the requests.
            let _node = node;
            for method in ["debug_traceBlockByNumber", "debug_traceBlockByHash", "debug_traceBlock"]
            {
                let error = client.request::<_, Value>(method, ()).await.expect_err("must fail");
                assert!(
                    matches!(&error, RpcError::ErrorResp(error) if error.code == -32601),
                    "{method} must not be registered: {error:?}"
                );
            }
        },
    )
    .await;
}

/// A JSON-RPC quantity: a hex string, or a number.
fn quantity(value: &Value) -> u64 {
    match value {
        Value::String(hex) => u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok(),
        other => other.as_u64(),
    }
    .unwrap_or_else(|| panic!("not a quantity: {value}"))
}

/// The `index` of every log in a callTracer frame and its subcalls.
fn log_indexes(frame: &Value) -> Vec<u64> {
    let logs = frame["logs"].as_array().into_iter().flatten().map(|log| quantity(&log["index"]));
    let calls = frame["calls"].as_array().into_iter().flatten().flat_map(log_indexes);
    logs.chain(calls).collect()
}

/// `debug_traceBlockByNumber` with callTracer returns one entry per transaction, with its hash,
/// whose result is `debug_traceTransaction`'s for the same transaction (R11). Both number logs
/// across the block, as the receipts' `logIndex` does (reth#28592), counting the logs the protocol
/// emits for a deposit's `BVM_ETH`: no call emitted those, so the traces don't list them.
#[tokio::test]
async fn trace_block_call_tracer_matches_per_transaction_traces() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);
    let logger = wallet.inner.address().create(0);

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        attrs_with_deposits,
        TreeConfig::default(),
        None,
        debug_rpc(),
        move |node, client| async move {
            let mut node = node;
            // A deployment without logs, then two calls that log once each.
            let deploy = TransactionRequest {
                input: TransactionInput::new(LOGGER_INIT_CODE.into()),
                ..request(chain_id, 0, TxKind::Create, 200_000)
            };
            let mut hashes =
                vec![node.rpc.inject_tx(signed(&wallet, deploy).await).await.expect("deploy")];
            for nonce in [1, 2] {
                let call = request(chain_id, nonce, TxKind::Call(logger), 100_000);
                hashes.push(node.rpc.inject_tx(signed(&wallet, call).await).await.expect("call"));
            }
            let block = node.advance_block().await.expect("mine the three transactions");
            node.sync_to(block.block().hash()).await.expect("settle block");
            let number = block.block().header().number;

            let options = json!({ "tracer": "callTracer", "tracerConfig": { "withLog": true } });
            let traces: Vec<Value> = client
                .request("debug_traceBlockByNumber", (format!("{number:#x}"), options.clone()))
                .await
                .expect("debug_traceBlockByNumber");
            assert_eq!(
                traces.len(),
                block.block().body().transactions.len(),
                "one per transaction"
            );

            // Each transaction's `logIndex`es, from its receipt.
            let receipts: Vec<Value> = client
                .request("eth_getBlockReceipts", (format!("{number:#x}"),))
                .await
                .expect("eth_getBlockReceipts");
            let receipt_log_indexes = |hash: B256| -> Vec<u64> {
                let hash = format!("{hash:#x}");
                let receipt = receipts
                    .iter()
                    .find(|receipt| receipt["transactionHash"] == hash)
                    .expect("every transaction has a receipt");
                receipt["logs"]
                    .as_array()
                    .expect("receipt logs")
                    .iter()
                    .map(|log| quantity(&log["logIndex"]))
                    .collect()
            };

            // Each transaction's `logIndex`es and the log indexes its traces list.
            let expected: [(B256, &[u64], &[u64]); 4] = [
                (minting_deposit().tx_hash(), &[0, 1, 2], &[2]),
                (hashes[0], &[], &[]),
                (hashes[1], &[3], &[3]),
                (hashes[2], &[4], &[4]),
            ];
            for (hash, in_receipt, in_traces) in expected {
                let in_block = &entry(&traces, hash)["result"];
                let alone: Value = client
                    .request("debug_traceTransaction", (hash, options.clone()))
                    .await
                    .expect("debug_traceTransaction");
                assert_eq!(in_block, &alone, "the block trace of {hash} is its own trace");
                assert_eq!(receipt_log_indexes(hash), in_receipt, "`logIndex`es of {hash}");
                assert_eq!(log_indexes(in_block), in_traces, "log indexes in the traces of {hash}");
            }
        },
    )
    .await;
}

/// A block with a transaction whose trace runs until its gas runs out: the deployment of
/// `JUMPDEST PUSH1 0 JUMP`, then a call to it with 25M gas. Returns the block's number, hash and
/// RLP.
async fn mine_endless_loop(
    node: &mut NodeHelperType<MantleNode>,
    chain_id: u64,
    wallet: &Wallet,
) -> (u64, B256, Bytes) {
    let sender = wallet.inner.address();
    let deploy = TransactionRequest {
        input: TransactionInput::new(alloy_primitives::hex!("635b6000566000526004601cf3").into()),
        ..request(chain_id, 0, TxKind::Create, 200_000)
    };
    let call = request(chain_id, 1, TxKind::Call(sender.create(0)), 25_000_000);
    for request in [deploy, call] {
        node.rpc.inject_tx(signed(wallet, request).await).await.expect("transaction admitted");
    }
    let block = node.advance_block().await.expect("mine both transactions");
    node.sync_to(block.block().hash()).await.expect("settle block");
    let rlp: Bytes = alloy_rlp::encode(block.block().clone_block()).into();
    (block.block().header().number, block.block().hash(), rlp)
}

/// A JS tracer's `timeout` bounds each transaction of a block trace, by every method: the call
/// fails as `debug_traceTransaction` does when its tracer times out, with
/// `execution aborted (timeout = 10ms)`, instead of running the loop to the end of its gas.
/// Upstream reth v2.12.1 applies no timeout here; mantle-v1.8.0-rc2 did (one for the whole block).
#[tokio::test]
async fn trace_block_honours_the_tracer_timeout() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        debug_rpc(),
        move |node, client| async move {
            let mut node = node;
            let (number, hash, rlp) = mine_endless_loop(&mut node, chain_id, &wallet).await;

            // Some work per step, so the loop outlasts the timeout by a wide margin.
            let tracer = "{n:0,step:function(){for(var i=0;i<20;i++){this.n+=i}},\
                fault:function(){},result:function(){return this.n}}";
            let options = json!({ "tracer": tracer, "timeout": "10ms" });
            for (method, result) in
                trace_block_three_ways(&client, number, hash, rlp.clone(), options.clone()).await
            {
                let err = result.expect_err("the trace times out");
                assert!(
                    matches!(&err, RpcError::ErrorResp(_)),
                    "{method}: a JSON-RPC error: {err:?}"
                );
                assert!(
                    err.to_string().contains("execution aborted (timeout = 10ms)"),
                    "{method}: a timeout error: {err}"
                );
            }
            // Each method on its own answers well before the loop could end: traced without a
            // timeout, it ran for about 40 seconds here.
            let started = std::time::Instant::now();
            let result: Result<Vec<Value>, TransportError> =
                client.request("debug_traceBlockByNumber", (format!("{number:#x}"), options)).await;
            assert!(result.is_err(), "the trace times out");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{:?}",
                started.elapsed()
            );

            // A timeout that isn't a duration is refused with `debug_traceTransaction`'s error,
            // code and message alike, by every method.
            let options = json!({ "tracer": tracer, "timeout": "soon" });
            let block: Value = client
                .request("eth_getBlockByNumber", (format!("{number:#x}"), false))
                .await
                .expect("eth_getBlockByNumber");
            let tx_hash = block["transactions"][0].clone();
            let expected = client
                .request::<_, Value>("debug_traceTransaction", (tx_hash, options.clone()))
                .await
                .expect_err("an invalid timeout");
            let RpcError::ErrorResp(expected) = expected else {
                panic!("debug_traceTransaction: a JSON-RPC error: {expected:?}")
            };
            assert!(expected.message.contains("invalid tracer timeout"), "{expected:?}");
            for (method, result) in
                trace_block_three_ways(&client, number, hash, rlp, options).await
            {
                let err = result.expect_err("an invalid timeout");
                let RpcError::ErrorResp(err) = err else {
                    panic!("{method}: a JSON-RPC error: {err:?}")
                };
                assert_eq!(err.code, expected.code, "{method}");
                assert_eq!(err.message, expected.message, "{method}");
                assert_eq!(
                    err.data.as_ref().map(|data| data.get()),
                    expected.data.as_ref().map(|data| data.get()),
                    "{method}"
                );
            }
        },
    )
    .await;
}

/// Requests without a JS tracer are upstream's: no tracer timeout applies to them (a built-in
/// tracer runs to the end, so upstream ignores `timeout` in block traces, even one that isn't a
/// duration), and every method returns what it returns without one.
#[tokio::test]
async fn trace_block_other_tracers_are_upstream() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        debug_rpc(),
        move |node, client| async move {
            let mut node = node;
            for (nonce, to) in [(0, FAILING_TO), (1, LATER_TO)] {
                node.rpc
                    .inject_tx(signed_transfer(chain_id, &wallet, nonce, to).await)
                    .await
                    .expect("transfer admitted");
            }
            let block = node.advance_block().await.expect("mine both transfers");
            node.sync_to(block.block().hash()).await.expect("settle block");
            let number = block.block().header().number;
            let hash = block.block().hash();
            let transactions = block.block().body().transactions.len();
            let rlp: Bytes = alloy_rlp::encode(block.block().clone_block()).into();

            // An empty name and `keccak256PreimageTracer` parse as scripts, but the inspector
            // runs the default struct logger and a built-in tracer for them.
            for tracer in [
                json!({}),
                json!({ "tracer": "" }),
                json!({ "tracer": "keccak256PreimageTracer" }),
                json!({ "tracer": "callTracer" }),
                json!({ "tracer": "prestateTracer" }),
            ] {
                let reference =
                    trace_block_three_ways(&client, number, hash, rlp.clone(), tracer.clone())
                        .await;
                for timeout in ["1ns", "soon"] {
                    let mut options = tracer.clone();
                    options["timeout"] = json!(timeout);
                    let traced =
                        trace_block_three_ways(&client, number, hash, rlp.clone(), options).await;
                    for ((method, expected), (_, result)) in reference.iter().zip(traced) {
                        let expected = expected
                            .as_ref()
                            .unwrap_or_else(|err| panic!("{method} {tracer}: {err}"));
                        let traces = result.unwrap_or_else(|err| {
                            panic!("{method} {tracer} with timeout {timeout}: {err}")
                        });
                        assert_eq!(traces.len(), transactions, "{method} {tracer}");
                        assert_eq!(&traces, expected, "{method} {tracer} with timeout {timeout}");
                    }
                }
            }
        },
    )
    .await;
}

/// The traces of a JS tracer are measured against `--rpc.max-response-size` as each transaction
/// is traced: the first trace that takes the response over the limit fails the call there, with
/// the error the RPC server gives any oversized response, instead of tracing the rest of the block
/// first. A JS tracer records nothing upstream's response budget counts.
///
/// Each trace below is a 600 KB string against a 1 MiB limit, so the second one goes over; the
/// third transaction's trace would fail with `boom`, which the call never reaches. With short
/// traces it does reach it.
#[tokio::test]
async fn trace_block_stops_at_the_response_size_limit() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);
    let mut rpc = debug_rpc();
    rpc.rpc_max_response_size = 1.into();

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        rpc,
        move |node, client| async move {
            let mut node = node;
            for (nonce, to) in [(0, LATER_TO), (1, LATER_TO), (2, FAILING_TO)] {
                node.rpc
                    .inject_tx(signed_transfer(chain_id, &wallet, nonce, to).await)
                    .await
                    .expect("transfer admitted");
            }
            let block = node.advance_block().await.expect("mine the three transfers");
            node.sync_to(block.block().hash()).await.expect("settle block");
            let number = block.block().header().number;
            let hash = block.block().hash();
            let rlp: Bytes = alloy_rlp::encode(block.block().clone_block()).into();

            // Built by doubling: `repeat` counts against the loop limit of a JS call.
            let tracer = |len: usize| {
                format!(
                    "{{step:function(){{}},fault:function(){{}},result:function(ctx){{\
                    if(toHex(ctx.to)=='0x00000000000000000000000000000000000000aa')\
                    throw new Error('boom');var s='x';while(s.length<{len})s+=s;\
                    return s.substring(0,{len})}}}}"
                )
            };

            // Short traces fit, so the trace reaches the third transfer.
            let options = json!({ "tracer": tracer(100) });
            for (method, result) in
                trace_block_three_ways(&client, number, hash, rlp.clone(), options).await
            {
                let err = result.expect_err("the third trace fails");
                assert!(err.to_string().contains("boom"), "{method}: the tracer's error: {err}");
            }

            // Two long ones don't: the trace stops at the second transfer.
            let options = json!({ "tracer": tracer(600_000) });
            for (method, result) in
                trace_block_three_ways(&client, number, hash, rlp, options).await
            {
                let err = result.expect_err("the traces exceed the response size limit");
                let RpcError::ErrorResp(err) = &err else {
                    panic!("{method}: a JSON-RPC error: {err:?}")
                };
                assert_eq!(err.code, -32008, "{method}: {err:?}");
                assert_eq!(err.message, "Response is too big", "{method}: {err:?}");
                assert_eq!(
                    err.data.as_ref().map(|data| data.get()),
                    Some(r#""Exceeded max limit of 1048576""#),
                    "{method}: {err:?}"
                );
            }
        },
    )
    .await;
}

/// The time a tracer below keeps one JS call running for, by the clock, calling a function of
/// 100,000 loop iterations over and over: Boa's loop limit counts the loops of one call, not those
/// of the functions it calls. Each request must answer within [`ANSWER_WITHIN`].
const SPIN_MS: u64 = 6_000;
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);

/// JS that runs for [`SPIN_MS`].
fn spin() -> String {
    format!(
        "var started=Date.now();var spin=function(){{for(var j=0;j<1e5;j++){{}}}};\
        while(Date.now()-started<{SPIN_MS})spin();"
    )
}

/// Mines [`mine_endless_loop`]'s block on a node with `tracing_permits`, then runs `test` with its
/// number, hash and RLP.
///
/// On a runtime of its own, dropped without waiting for the blocking threads a spinning tracer
/// keeps busy, so neither this test nor any other waits for them: they end on their own after
/// [`SPIN_MS`]. Upstream's `debug_traceTransaction` leaves its thread running the same way.
fn with_spinning_tracer_block<F, Fut>(tracing_permits: usize, test: F)
where
    F: FnOnce(RpcClient, u64, B256, Bytes) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let mut rpc = debug_rpc();
    // One for each blocking thread left in a JS call, so no request waits for a permit.
    rpc.rpc_max_tracing_requests = tracing_permits;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let chain_spec = mantle_test_chain_spec();
        let chain_id = chain_spec.chain().id();
        let wallet = Wallet::default().with_chain_id(chain_id);

        with_configured_mantle_node_rpc_opts(
            MantleNode::default(),
            chain_spec,
            mantle_payload_attributes,
            TreeConfig::default(),
            None,
            rpc,
            move |node, client| async move {
                let mut node = node;
                let (number, hash, rlp) = mine_endless_loop(&mut node, chain_id, &wallet).await;
                test(client, number, hash, rlp).await;
                drop(node);
            },
        )
        .await;
    });
    runtime.shutdown_background();
}

/// Sends `method` with `params` and checks it fails with `execution aborted (timeout = 100ms)`
/// within [`ANSWER_WITHIN`].
async fn assert_answers_with_the_timeout(client: &RpcClient, method: &'static str, params: Value) {
    let started = std::time::Instant::now();
    let err =
        client.request::<_, Vec<Value>>(method, params).await.expect_err("the trace times out");
    let elapsed = started.elapsed();
    let RpcError::ErrorResp(err) = &err else { panic!("{method}: a JSON-RPC error: {err:?}") };
    assert_eq!(err.code, -32000, "{method}: {err:?}");
    assert_eq!(err.message, "execution aborted (timeout = 100ms)", "{method}");
    assert!(elapsed < ANSWER_WITHIN, "{method}: {elapsed:?}");
}

/// A JS call that doesn't return can't be interrupted: Boa has no way to stop a running script.
/// The client still gets `execution aborted (timeout = 100ms)` at the timeout, as from upstream's
/// `debug_traceTransaction`; the blocking thread runs on until that call returns. Here the first
/// `step` call spins. The three methods share this path, and
/// `trace_block_honours_the_tracer_timeout` checks each of them with a tracer the interrupt stops,
/// so one blocking thread is left busy.
#[test]
fn trace_block_answers_at_the_timeout_while_a_js_call_runs_on() {
    with_spinning_tracer_block(1, |client, number, _hash, _rlp| async move {
        let tracer = format!(
            "{{called:false,step:function(){{if(this.called)return;this.called=true;{}}},\
            fault:function(){{}},result:function(){{return 0}}}}",
            spin()
        );
        let options = json!({ "tracer": tracer, "timeout": "100ms" });
        assert_answers_with_the_timeout(
            &client,
            "debug_traceBlockByNumber",
            json!([format!("{number:#x}"), options]),
        )
        .await;
    });
}

/// A tracer's `setup` and its script run within a transaction's timeout too: for the first
/// transaction while the inspector is built, for the others on every `fuse()`. Each case below
/// spins in one of them, and the client gets `execution aborted (timeout = 100ms)` at the timeout
/// instead of after the spin (or the raw block's 30 second bound). `setup` counts its calls in a
/// global, which outlives `fuse()`: the first call is the inspector's, the second the second
/// transaction's.
#[test]
fn trace_block_times_out_in_the_tracer_setup() {
    with_spinning_tracer_block(2, |client, _number, hash, rlp| async move {
        let tracer = |spinning_call: u8| {
            format!(
                "{{setup:function(){{calls=(typeof calls=='undefined'?0:calls)+1;\
                if(calls=={spinning_call}){{{}}}}},\
                step:function(){{}},fault:function(){{}},result:function(){{return 0}}}}",
                spin()
            )
        };
        // While the inspector is built, before the first transaction.
        let options = json!({ "tracer": tracer(1), "timeout": "100ms" });
        assert_answers_with_the_timeout(&client, "debug_traceBlockByHash", json!([hash, options]))
            .await;
        // On `fuse()`, before the second transaction.
        let options = json!({ "tracer": tracer(2), "timeout": "100ms" });
        assert_answers_with_the_timeout(&client, "debug_traceBlock", json!([rlp, options])).await;
    });
}
