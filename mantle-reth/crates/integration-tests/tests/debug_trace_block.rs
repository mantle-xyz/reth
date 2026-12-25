//! `debug_traceBlock*` is upstream reth v2.12.1's (provisional decision of 2026-12-23: RPC
//! behaviour follows upstream). A transaction whose trace fails fails the whole call, where rc2 and
//! op-geth reported `{"error": …}` for that transaction alone; block traces have no JS tracer
//! timeout; callTracer log indexes run across the block (reth#28592).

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
use reth_chainspec::EthChainSpec;
use reth_e2e_test_utils::{transaction::TransactionTestContext, wallet::Wallet};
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

/// `mantle_payload_attributes` plus an Arsia L1-attributes deposit (all fee
/// parameters zero) as the first transaction of every block.
///
/// The receipt RPCs derive each receipt's L1 fee fields from the block's
/// L1-attributes transaction and refuse a block without one, so the block whose
/// log indexes are checked against `eth_getBlockReceipts` needs it.
fn attrs_with_l1_info(timestamp: u64) -> reth_optimism_node::payload::OpPayloadAttrs {
    const L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
    let mut calldata = vec![0u8; 178];
    calldata[0..4].copy_from_slice(&alloy_primitives::hex!("49e72383")); // setL1BlockValuesArsia
    let deposit = op_alloy_consensus::TxDeposit {
        source_hash: B256::with_last_byte(1),
        from: Address::ZERO,
        to: TxKind::Call(L1_BLOCK),
        gas_limit: 1_000_000,
        is_system_transaction: true,
        input: calldata.into(),
        ..Default::default()
    };
    let mut attrs = mantle_payload_attributes(timestamp);
    attrs.0.transactions = Some(vec![deposit.encoded_2718().into()]);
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

/// Removes the `index` of every log in a callTracer frame and its subcalls, returning the removed
/// indexes in order.
fn take_log_indexes(frame: &mut Value) -> Vec<u64> {
    let mut indexes = Vec::new();
    if let Some(logs) = frame.get_mut("logs").and_then(Value::as_array_mut) {
        for log in logs {
            if let Some(index) = log.as_object_mut().and_then(|log| log.remove("index")) {
                indexes.push(quantity(&index));
            }
        }
    }
    if let Some(calls) = frame.get_mut("calls").and_then(Value::as_array_mut) {
        for call in calls {
            indexes.extend(take_log_indexes(call));
        }
    }
    indexes
}

/// `debug_traceBlockByNumber` with callTracer returns one entry per transaction, with its hash,
/// whose result is `debug_traceTransaction`'s for the same transaction (R11). The one difference
/// is that log indexes run across the block (reth#28592, `set_next_log_index` in upstream's
/// `trace_block_with`), so they are compared separately, against the receipts' `logIndex`: the
/// block's system transactions come first and may log too.
#[tokio::test]
async fn trace_block_call_tracer_matches_per_transaction_traces() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);
    let logger = wallet.inner.address().create(0);

    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        attrs_with_l1_info,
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

            // Each transaction's `logIndex`es, numbered across the block, from its receipt.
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

            let mut call_logs = 0;
            for hash in &hashes {
                let mut in_block = entry(&traces, *hash)["result"].clone();
                let mut alone: Value = client
                    .request("debug_traceTransaction", (*hash, options.clone()))
                    .await
                    .expect("debug_traceTransaction");

                let block_indexes = take_log_indexes(&mut in_block);
                take_log_indexes(&mut alone);
                assert_eq!(in_block, alone, "the block trace of {hash} is its own trace");

                // The block trace numbers logs across the block, as the receipts do.
                let expected = receipt_log_indexes(*hash);
                assert_eq!(block_indexes, expected, "log indexes of {hash} in the block trace");
                call_logs += block_indexes.len();
            }
            // The deployment does not log and each call logs once, so the index check above
            // compared two indexes, the second call's one above the first's.
            assert_eq!(call_logs, 2, "each call logs once");
        },
    )
    .await;
}
