//! `debug_traceBlock*` reports a transaction whose trace fails as `{"error": …}` for that
//! transaction alone and traces the rest of the block, as op-geth does. Upstream reth fails the
//! whole call instead.

use crate::helpers::{
    mantle_payload_attributes, mantle_test_chain_spec, with_configured_mantle_node_rpc_opts,
    with_mantle_node,
};
use alloy_network::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use jsonrpsee::{
    core::client::{ClientT, Error as ClientError},
    http_client::HttpClient,
    rpc_params,
};
use mantle_reth_cli::node::MantleNode;
use reth_chainspec::EthChainSpec;
use reth_e2e_test_utils::{transaction::TransactionTestContext, wallet::Wallet};
use reth_node_api::TreeConfig;
use reth_node_core::args::RpcServerArgs;
use serde_json::{Value, json};

/// The transfer whose trace the tracer below makes fail.
const FAILING_TO: Address = address!("00000000000000000000000000000000000000aa");
/// A transfer mined after the failing one, to check the block goes on from the right state.
const LATER_TO: Address = address!("00000000000000000000000000000000000000bb");

async fn signed_transfer(chain_id: u64, wallet: &Wallet, nonce: u64, to: Address) -> Bytes {
    let request = TransactionRequest {
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        to: Some(TxKind::Call(to)),
        gas: Some(21_000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(20e9 as u128),
        value: Some(U256::from(1_000)),
        input: TransactionInput::default(),
        ..Default::default()
    };
    TransactionTestContext::sign_tx(wallet.inner.clone(), request).await.encoded_2718().into()
}

/// `debug_traceBlockByNumber` with `tracer`.
async fn trace_block(client: &HttpClient, number: u64, tracer: &str) -> Vec<Value> {
    client
        .request(
            "debug_traceBlockByNumber",
            rpc_params![format!("{number:#x}"), json!({ "tracer": tracer })],
        )
        .await
        .expect("debug_traceBlockByNumber must not fail the whole call")
}

/// `debug_traceBlockByHash` and `debug_traceBlock` (raw RLP) with `tracer`.
async fn trace_block_other_ways(
    client: &HttpClient,
    hash: B256,
    rlp: Bytes,
    tracer: &str,
) -> [Vec<Value>; 2] {
    let by_hash = client
        .request("debug_traceBlockByHash", rpc_params![hash, json!({ "tracer": tracer })])
        .await
        .expect("debug_traceBlockByHash must not fail the whole call");
    let raw = client
        .request("debug_traceBlock", rpc_params![rlp, json!({ "tracer": tracer })])
        .await
        .expect("debug_traceBlock must not fail the whole call");
    [by_hash, raw]
}

fn entry(traces: &[Value], hash: B256) -> &Value {
    let hash = format!("{hash:#x}");
    traces.iter().find(|t| t["txHash"] == hash).expect("every transaction has an entry")
}

#[tokio::test]
async fn trace_block_reports_a_failed_transaction_trace_per_transaction() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);

    // The block-tracing methods are only served where the debug namespace is enabled.
    let rpc = RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("eth,net,web3,debug".parse().unwrap());
    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        rpc,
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
            let rlp: Bytes = alloy_rlp::encode(block.block().clone_block()).into();

            // Each transaction reports the sender's balance after it ran; the throwing variant
            // fails the trace of the transfer to `FAILING_TO`.
            let reporting = "{step:function(){},fault:function(){},\
                result:function(ctx,db){return db.getBalance(ctx.from).toString()}}";
            let throwing = "{step:function(){},fault:function(){},\
                result:function(ctx,db){if(toHex(ctx.to)=='0x00000000000000000000000000000000000000aa')\
                throw new Error('boom');return db.getBalance(ctx.from).toString()}}";

            let reference = trace_block(&client, number, reporting).await;
            let traces = trace_block(&client, number, throwing).await;

            assert_eq!(traces.len(), reference.len(), "one entry per transaction");
            let failed = entry(&traces, failing);
            assert!(failed.get("result").is_none(), "the failed trace has no result: {failed}");
            let error = failed["error"].as_str().expect("the failed trace has an error");
            assert!(error.contains("boom"), "the error is the tracer's: {error}");

            // Every other transaction, the later transfer included, traces as if nothing failed:
            // the block went on from the state the failed transaction actually left.
            for trace in traces.iter().filter(|t| t["txHash"] != format!("{failing:#x}")) {
                let hash: B256 = serde_json::from_value(trace["txHash"].clone()).unwrap();
                assert_eq!(trace, entry(&reference, hash), "trace of {hash} is unaffected");
            }
            assert!(entry(&traces, later)["result"].is_string(), "the later transfer is traced");

            // The other two block-tracing methods behave the same.
            for other in trace_block_other_ways(&client, block.block().hash(), rlp, throwing).await
            {
                assert_eq!(other, traces);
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
                let error =
                    client.request::<Value, _>(method, rpc_params![]).await.expect_err("must fail");
                assert!(
                    matches!(&error, ClientError::Call(error) if error.code() == -32601),
                    "{method} must not be registered: {error:?}"
                );
            }
        },
    )
    .await;
}

/// A JS tracer timeout also bounds the per-transaction fallback. The upstream path times out on the
/// endless loop below and fails, which sends the block through the fallback; without the same
/// interrupt there the retrace would run the loop to the end of its gas with no limit.
#[tokio::test]
async fn trace_block_fallback_honours_the_tracer_timeout() {
    let chain_spec = mantle_test_chain_spec();
    let chain_id = chain_spec.chain().id();
    let wallet = Wallet::default().with_chain_id(chain_id);
    let sender = wallet.inner.address();

    let rpc = RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("eth,net,web3,debug".parse().unwrap());
    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        chain_spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        rpc,
        move |node, client| async move {
            let mut node = node;
            // Deploys `JUMPDEST PUSH1 0 JUMP`, a loop that runs until it is out of gas.
            let deploy = TransactionRequest {
                chain_id: Some(chain_id),
                nonce: Some(0),
                to: Some(TxKind::Create),
                gas: Some(200_000),
                max_fee_per_gas: Some(20e9 as u128),
                max_priority_fee_per_gas: Some(20e9 as u128),
                input: TransactionInput::new(
                    alloy_primitives::hex!("635b6000566000526004601cf3").into(),
                ),
                ..Default::default()
            };
            let call = TransactionRequest {
                chain_id: Some(chain_id),
                nonce: Some(1),
                to: Some(TxKind::Call(sender.create(0))),
                gas: Some(25_000_000),
                max_fee_per_gas: Some(20e9 as u128),
                max_priority_fee_per_gas: Some(20e9 as u128),
                ..Default::default()
            };
            for request in [deploy, call] {
                let raw: Bytes = TransactionTestContext::sign_tx(wallet.inner.clone(), request)
                    .await
                    .encoded_2718()
                    .into();
                node.rpc.inject_tx(raw).await.expect("transaction admitted");
            }
            let block = node.advance_block().await.expect("mine both transactions");
            node.sync_to(block.block().hash()).await.expect("settle block");
            let number = block.block().header().number;

            // Some work per step, so the loop outlasts the timeout by a wide margin.
            let tracer = "{n:0,step:function(){for(var i=0;i<20;i++){this.n+=i}},\
                fault:function(){},result:function(){return this.n}}";
            let started = std::time::Instant::now();
            let result: Result<Vec<Value>, ClientError> = client
                .request(
                    "debug_traceBlockByNumber",
                    rpc_params![
                        format!("{number:#x}"),
                        json!({ "tracer": tracer, "timeout": "100ms" })
                    ],
                )
                .await;
            let err = result.expect_err("the trace times out");
            assert!(err.to_string().contains("timeout"), "a timeout error: {err}");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "{:?}",
                started.elapsed()
            );
        },
    )
    .await;
}
