//! Mainnet cutoff routing through a real Mantle node over HTTP and WS.

use crate::helpers::{mantle_payload_attributes, with_configured_mantle_node_rpc_opts};
use alloy_genesis::Genesis;
use alloy_json_rpc::RpcError;
use alloy_rlp::Encodable;
use jsonrpsee::{
    server::{RpcModule, Server, ServerHandle},
    types::ErrorObjectOwned,
};
use mantle_reth_cli::node::MantleNode;
use mantle_reth_integration_tests::RpcClient;
use reth_e2e_test_utils::{transaction::TransactionTestContext, wallet::Wallet};
use reth_node_api::TreeConfig;
use reth_node_core::args::RpcServerArgs;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::args::RollupArgs;
use reth_transaction_pool::TransactionPool;
use serde_json::{Value, json, value::RawValue};
use std::sync::{Arc, Mutex};

const HISTORY_RESULT: &str = r#"{"source":"history","gasUsedRatio":[0.0015845666666666667]}"#;
const HISTORY_FILTER: &str = "0xf11e7";
const OLD_BLOCK: &str = "0x59fbff3"; // C - 1
const LOCAL_BLOCK: &str = "0x59fbff4"; // C = 94,355,444, the first Arsia block
const NEXT_BLOCK: &str = "0x59fbff5"; // C + 1
const ADDRESS: &str = "0x4200000000000000000000000000000000000015";
type Requests = Arc<Mutex<Vec<Vec<Value>>>>;

/// Starts a history endpoint that records the params of every call it answers.
async fn start_history(requests: &Requests) -> (ServerHandle, String) {
    let server = Server::builder().build("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let mut module = RpcModule::new(requests.clone());
    let mut answer = |method, result: Value| {
        module
            .register_method(method, move |params, requests| {
                requests.lock().unwrap().push(params.parse::<Vec<Value>>()?);
                Ok::<_, ErrorObjectOwned>(result.clone())
            })
            .unwrap();
    };
    answer("eth_getBlockByNumber", json!({"number":OLD_BLOCK,"tokenRatio":"0xf73"}));
    // Every transaction hash is unknown to history; raw lookups answer with empty bytes.
    answer("eth_getTransactionByHash", Value::Null);
    answer("eth_getTransactionReceipt", Value::Null);
    answer("eth_getRawTransactionByHash", json!("0x"));
    answer("debug_getRawTransaction", json!("0x"));
    answer("eth_newFilter", json!(HISTORY_FILTER));
    answer("eth_uninstallFilter", json!(true));
    for method in [
        "eth_getLogs",
        "eth_feeHistory",
        "eth_getFilterLogs",
        "eth_getFilterChanges",
        "eth_simulateV1",
        "debug_getRawHeader",
        "debug_getRawBlock",
        "debug_getRawReceipts",
    ] {
        module
            .register_method(method, |params, requests| {
                requests.lock().unwrap().push(params.parse::<Vec<Value>>()?);
                Ok::<_, ErrorObjectOwned>(RawValue::from_string(HISTORY_RESULT.to_owned()).unwrap())
            })
            .unwrap();
    }
    (server.start(module), url)
}

/// A Mantle mainnet chain whose genesis is block C, so C exists locally and C - 1 does not.
fn mainnet_from_cutoff() -> Arc<OpChainSpec> {
    let mut genesis: Value = serde_json::from_str(include_str!("assets/genesis.json")).unwrap();
    genesis["number"] = json!(LOCAL_BLOCK);
    genesis["extraData"] = json!("0x0100000008000000020000000000000000");
    let genesis: Genesis = serde_json::from_value(genesis).unwrap();
    Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis))
}

/// HTTP and WS with the debug namespace, so raw block reads have a local handler.
fn rpc_with_debug() -> RpcServerArgs {
    RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("eth,net,web3,debug".parse().unwrap())
        .with_ws()
        .with_ws_api("eth,net,web3,debug".parse().unwrap())
}

async fn check_routes(client: &RpcClient, requests: &Requests) {
    requests.lock().unwrap().clear();
    let historical: Value =
        client.request("eth_getBlockByNumber", (OLD_BLOCK, true)).await.unwrap();
    assert_eq!(historical, json!({"number":OLD_BLOCK,"tokenRatio":"0xf73"}));
    assert_eq!(*requests.lock().unwrap(), vec![vec![json!(OLD_BLOCK), json!(true)]]);

    let local: Value = client.request("eth_getBlockByNumber", (LOCAL_BLOCK, false)).await.unwrap();
    assert_eq!(local["number"], LOCAL_BLOCK);
    let future: Value = client.request("eth_getBlockByNumber", (NEXT_BLOCK, false)).await.unwrap();
    assert!(future.is_null());

    let error = client
        .request::<_, Value>("eth_getBlockRange", (OLD_BLOCK, LOCAL_BLOCK, false))
        .await
        .unwrap_err();
    assert!(matches!(error, RpcError::ErrorResp(error) if error.code == -32601));
    assert_eq!(requests.lock().unwrap().len(), 1);

    for (method, params, forwarded) in [
        ("eth_getLogs", json!([{ "fromBlock": OLD_BLOCK, "toBlock": OLD_BLOCK }]), true),
        ("eth_getLogs", json!([{ "fromBlock": OLD_BLOCK, "toBlock": LOCAL_BLOCK }]), true),
        ("eth_getLogs", json!([{ "fromBlock": OLD_BLOCK, "toBlock": "latest" }]), true),
        ("eth_getLogs", json!([{ "fromBlock": "earliest", "toBlock": OLD_BLOCK }]), true),
        ("eth_getLogs", json!([{ "fromBlock": LOCAL_BLOCK, "toBlock": LOCAL_BLOCK }]), false),
        ("eth_getLogs", json!([{}]), false),
        ("eth_getLogs", json!([{ "blockHash": alloy_primitives::B256::ZERO }]), true),
        ("eth_feeHistory", json!(["0x1", OLD_BLOCK, [50]]), true),
        ("eth_feeHistory", json!(["0x2", LOCAL_BLOCK, [50]]), true),
        ("eth_feeHistory", json!(["0x2", "latest"]), true),
        ("eth_feeHistory", json!(["0x2", "pending"]), true),
        ("eth_feeHistory", json!(["0x1", LOCAL_BLOCK, [50]]), false),
        ("eth_feeHistory", json!(["0x1", "latest"]), false),
        ("eth_feeHistory", json!(["0x1", "pending"]), false),
        ("eth_feeHistory", json!(["0x0", OLD_BLOCK]), false),
        ("debug_getRawHeader", json!([OLD_BLOCK]), true),
        ("debug_getRawBlock", json!([OLD_BLOCK]), true),
        ("debug_getRawReceipts", json!([OLD_BLOCK]), true),
        ("debug_getRawHeader", json!([LOCAL_BLOCK]), false),
        ("debug_getRawBlock", json!([LOCAL_BLOCK]), false),
        ("debug_getRawReceipts", json!([LOCAL_BLOCK]), false),
        ("eth_simulateV1", json!([{ "blockStateCalls": [] }, OLD_BLOCK]), true),
    ] {
        requests.lock().unwrap().clear();
        let values: Vec<Value> = serde_json::from_value(params).unwrap();
        let result = client.request::<_, Box<RawValue>>(method, values.clone()).await;
        let recorded = requests.lock().unwrap();
        if forwarded {
            assert_eq!(result.unwrap().get(), HISTORY_RESULT, "{method}: {values:?}");
            assert_eq!(*recorded, vec![values]);
        } else {
            assert!(result.is_ok(), "{method}: {values:?}: {result:?}");
            assert!(recorded.is_empty(), "{method}: {values:?}");
        }
    }
}

/// A filter whose range starts before the cutoff lives on the history endpoint: polling and
/// removing it go there too, until it is removed.
async fn check_filters(client: &RpcClient, requests: &Requests) {
    requests.lock().unwrap().clear();
    let range = json!({ "fromBlock": OLD_BLOCK, "toBlock": OLD_BLOCK });
    let id: String = client.request("eth_newFilter", (range.clone(),)).await.unwrap();
    assert_eq!(id, HISTORY_FILTER);
    for method in ["eth_getFilterLogs", "eth_getFilterChanges"] {
        let result: Box<RawValue> = client.request(method, (&id,)).await.unwrap();
        assert_eq!(result.get(), HISTORY_RESULT, "{method}");
    }
    let removed: bool = client.request("eth_uninstallFilter", (&id,)).await.unwrap();
    assert!(removed);
    let id_param = vec![json!(id)];
    assert_eq!(
        *requests.lock().unwrap(),
        vec![vec![range], id_param.clone(), id_param.clone(), id_param]
    );

    // Removed, so the id is now unknown everywhere this node looks.
    let error = client.request::<_, Value>("eth_getFilterChanges", (&id,)).await.unwrap_err();
    assert!(matches!(error, RpcError::ErrorResp(_)), "{error:?}");

    let local: String =
        client.request("eth_newFilter", (json!({ "fromBlock": LOCAL_BLOCK }),)).await.unwrap();
    assert_ne!(local, HISTORY_FILTER);
    let logs: Vec<Value> = client.request("eth_getFilterLogs", (&local,)).await.unwrap();
    assert!(logs.is_empty());
    let removed: bool = client.request("eth_uninstallFilter", (&local,)).await.unwrap();
    assert!(removed);
    assert_eq!(requests.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn historical_rpc_cutoff_http_and_ws() {
    let requests = Requests::default();
    let (history, history_url) = start_history(&requests).await;

    // Start at C so its block exists locally; C - 1 must come from the backend.
    let node =
        MantleNode::new(RollupArgs { historical_rpc: Some(history_url), ..Default::default() });
    with_configured_mantle_node_rpc_opts(
        node,
        mainnet_from_cutoff(),
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        rpc_with_debug(),
        move |node, http| async move {
            check_routes(&http, &requests).await;
            let ws = node.inner.rpc_server_handle().ws_client().await.unwrap();
            check_routes(&ws, &requests).await;
            check_filters(&http, &requests).await;
            check_filters(&ws, &requests).await;

            let raw =
                TransactionTestContext::transfer_tx_bytes(5000, Wallet::default().inner).await;
            let hash = node.rpc.inject_tx(raw.clone()).await.unwrap();
            assert!(node.inner.pool.get(&hash).is_some());
            requests.lock().unwrap().clear();
            let pending: Value = http.request("eth_getTransactionByHash", (hash,)).await.unwrap();
            assert_eq!(pending["hash"], json!(hash));
            assert!(pending["blockHash"].is_null());
            let pending_ws: Value = ws.request("eth_getTransactionByHash", (hash,)).await.unwrap();
            assert_eq!(pending_ws, pending);
            for (method, expected) in [
                ("eth_getRawTransactionByHash", json!(raw)),
                ("debug_getRawTransaction", json!(raw)),
                ("eth_getTransactionReceipt", Value::Null),
            ] {
                let result: Value = http.request(method, (hash,)).await.unwrap();
                assert_eq!(result, expected);
                let result: Value = ws.request(method, (hash,)).await.unwrap();
                assert_eq!(result, expected);
            }
            // History was asked once; after its miss the hash is served locally.
            assert_eq!(*requests.lock().unwrap(), vec![vec![json!(hash)]]);

            let unknown = alloy_primitives::B256::ZERO;
            for _ in 0..2 {
                let result: Value =
                    http.request("eth_getTransactionByHash", (unknown,)).await.unwrap();
                assert!(result.is_null());
            }
            assert_eq!(requests.lock().unwrap().len(), 2);
        },
    )
    .await;
    history.stop().unwrap();
    history.stopped().await;
}

/// Requests are forwarded only from a transport that serves their method: HTTP enables `eth` and
/// `debug`, WS only the namespaces of each case.
#[tokio::test]
async fn historical_rpc_follows_the_transport_s_namespaces() {
    let hash = alloy_primitives::B256::ZERO;
    let mut old_block = Vec::new();
    alloy_consensus::Block::<alloy_consensus::TxEnvelope>::new(
        alloy_consensus::Header { number: 1, ..Default::default() },
        Default::default(),
    )
    .encode(&mut old_block);
    let old_block = alloy_primitives::Bytes::from(old_block);
    let calls = [
        ("eth_getBlockByNumber", json!([OLD_BLOCK, false])),
        ("eth_getBlockByHash", json!([hash, false])),
        ("eth_getBlockReceipts", json!([OLD_BLOCK])),
        ("eth_getHeaderByNumber", json!([OLD_BLOCK])),
        ("eth_getHeaderByHash", json!([hash])),
        ("eth_getBlockTransactionCountByNumber", json!([OLD_BLOCK])),
        ("eth_getBlockTransactionCountByHash", json!([hash])),
        ("eth_getUncleCountByBlockNumber", json!([OLD_BLOCK])),
        ("eth_getUncleCountByBlockHash", json!([hash])),
        ("eth_getUncleByBlockNumberAndIndex", json!([OLD_BLOCK, "0x0"])),
        ("eth_getUncleByBlockHashAndIndex", json!([hash, "0x0"])),
        ("eth_getTransactionByBlockNumberAndIndex", json!([OLD_BLOCK, "0x0"])),
        ("eth_getTransactionByBlockHashAndIndex", json!([hash, "0x0"])),
        ("eth_getRawTransactionByBlockNumberAndIndex", json!([OLD_BLOCK, "0x0"])),
        ("eth_getRawTransactionByBlockHashAndIndex", json!([hash, "0x0"])),
        ("eth_getTransactionByHash", json!([hash])),
        ("eth_getTransactionReceipt", json!([hash])),
        ("eth_getRawTransactionByHash", json!([hash])),
        ("eth_getBalance", json!([ADDRESS, OLD_BLOCK])),
        ("eth_getCode", json!([ADDRESS, OLD_BLOCK])),
        ("eth_getTransactionCount", json!([ADDRESS, OLD_BLOCK])),
        ("eth_call", json!([{}, OLD_BLOCK])),
        ("eth_estimateGas", json!([{}, OLD_BLOCK])),
        ("eth_createAccessList", json!([{}, OLD_BLOCK])),
        ("eth_simulateV1", json!([{ "blockStateCalls": [] }, OLD_BLOCK])),
        ("eth_getStorageAt", json!([ADDRESS, "0x0", OLD_BLOCK])),
        ("eth_getProof", json!([ADDRESS, [], OLD_BLOCK])),
        ("eth_getStorageValues", json!([{}, OLD_BLOCK])),
        ("eth_estimateTotalFee", json!([{}, OLD_BLOCK])),
        ("eth_feeHistory", json!(["0x1", OLD_BLOCK, []])),
        ("eth_getLogs", json!([{ "fromBlock": OLD_BLOCK, "toBlock": OLD_BLOCK }])),
        ("eth_newFilter", json!([{ "fromBlock": OLD_BLOCK }])),
        ("debug_traceTransaction", json!([hash])),
        ("debug_getRawTransaction", json!([hash])),
        ("debug_traceBlockByNumber", json!([OLD_BLOCK])),
        ("debug_traceBlockByHash", json!([hash])),
        ("debug_traceBlock", json!([old_block])),
        ("debug_traceCall", json!([{}, OLD_BLOCK])),
        ("debug_getRawHeader", json!([OLD_BLOCK])),
        ("debug_getRawBlock", json!([OLD_BLOCK])),
        ("debug_getRawReceipts", json!([OLD_BLOCK])),
        ("debug_storageRangeAt", json!([hash, 0, ADDRESS, "0x", 1])),
        ("debug_intermediateRoots", json!([hash])),
        ("debug_getModifiedAccountsByHash", json!([hash])),
        ("debug_getModifiedAccountsByNumber", json!([1])),
        ("debug_printBlock", json!([1])),
        ("debug_dumpBlock", json!([OLD_BLOCK])),
        ("debug_accountRange", json!([OLD_BLOCK, "0x", 1, true, true, true])),
        ("debug_executionWitness", json!([OLD_BLOCK])),
    ];
    // One of the two namespaces, and neither.
    for ws_api in ["eth", "web3"] {
        let requests = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let server = Server::builder().build("127.0.0.1:0").await.unwrap();
        let history_url = format!("http://{}", server.local_addr().unwrap());
        let mut module = RpcModule::new(requests.clone());
        for (method, _) in &calls {
            let method = *method;
            module
                .register_method(method, move |_, requests| {
                    requests.lock().unwrap().push(method);
                    HISTORY_FILTER
                })
                .unwrap();
        }
        let history = server.start(module);
        let calls = calls.clone();
        let mut rpc = rpc_with_debug().with_ws_api(ws_api.parse().unwrap());
        // Port 0 for both counts as one shared port, which cannot serve different namespaces.
        rpc.ws_port =
            std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let node =
            MantleNode::new(RollupArgs { historical_rpc: Some(history_url), ..Default::default() });
        with_configured_mantle_node_rpc_opts(
            node,
            mainnet_from_cutoff(),
            mantle_payload_attributes,
            TreeConfig::default(),
            None,
            rpc,
            move |node, http| async move {
                let ws = node.inner.rpc_server_handle().ws_client().await.unwrap();
                for (method, params) in calls {
                    let on_ws = method.split('_').next() == Some(ws_api);
                    for (client, transport, served) in [(&http, "http", true), (&ws, "ws", on_ws)] {
                        requests.lock().unwrap().clear();
                        let result = client.request::<_, Value>(method, params.clone()).await;
                        let recorded = std::mem::take(&mut *requests.lock().unwrap());
                        if served {
                            assert_eq!(result.unwrap(), HISTORY_FILTER, "{transport} {method}");
                            assert_eq!(recorded, [method], "{transport}");
                        } else {
                            let error = result.unwrap_err();
                            assert!(
                                matches!(&error, RpcError::ErrorResp(error) if error.code == -32601),
                                "{transport} {method}: {error:?}"
                            );
                            assert!(recorded.is_empty(), "{transport} {method}");
                        }
                    }
                }
            },
        )
        .await;
        history.stop().unwrap();
        history.stopped().await;
    }
}

/// An explicit cutoff replaces the Mantle mainnet default.
#[tokio::test]
async fn historical_rpc_configured_cutoff() {
    let requests = Requests::default();
    let (history, history_url) = start_history(&requests).await;

    let node = MantleNode::new(RollupArgs {
        historical_rpc: Some(history_url),
        historical_rpc_cutoff: Some(u64::from_str_radix(&NEXT_BLOCK[2..], 16).unwrap()),
        ..Default::default()
    });
    with_configured_mantle_node_rpc_opts(
        node,
        mainnet_from_cutoff(),
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        RpcServerArgs::default().with_unused_ports().with_http(),
        move |node, http| async move {
            // Keeps the node, and so its RPC server, alive while the requests run.
            let _node = node;
            let historical: Value =
                http.request("eth_getBlockByNumber", (LOCAL_BLOCK, false)).await.unwrap();
            assert_eq!(historical, json!({"number":OLD_BLOCK,"tokenRatio":"0xf73"}));
            let future: Value =
                http.request("eth_getBlockByNumber", (NEXT_BLOCK, false)).await.unwrap();
            assert!(future.is_null());
            assert_eq!(*requests.lock().unwrap(), vec![vec![json!(LOCAL_BLOCK), json!(false)]]);
        },
    )
    .await;
    history.stop().unwrap();
    history.stopped().await;
}

/// The node's own `--rpc.max-logs-per-response` and `--rpc.max-response-size` apply to answers of
/// the history endpoint.
#[tokio::test]
async fn historical_rpc_follows_the_node_s_limits() {
    let server = Server::builder().build("127.0.0.1:0").await.unwrap();
    let history_url = format!("http://{}", server.local_addr().unwrap());
    let mut module = RpcModule::new(());
    module
        .register_method(
            "eth_getLogs",
            |_, _| json!([{ "blockNumber": "0x1" }, { "blockNumber": "0x2" }]),
        )
        .unwrap();
    // Over the 1 MB limit below, and far under the default.
    module.register_method("eth_getBlockByNumber", |_, _| "a".repeat(2 << 20)).unwrap();
    let history = server.start(module);

    let node =
        MantleNode::new(RollupArgs { historical_rpc: Some(history_url), ..Default::default() });
    let mut rpc = RpcServerArgs::default().with_unused_ports().with_http();
    rpc.rpc_max_logs_per_response = 1.into();
    rpc.rpc_max_response_size = 1.into();
    with_configured_mantle_node_rpc_opts(
        node,
        mainnet_from_cutoff(),
        mantle_payload_attributes,
        TreeConfig::default(),
        None,
        rpc,
        move |node, http| async move {
            // Keeps the node, and so its RPC server, alive while the requests run.
            let _node = node;
            for (method, params, code, message) in [
                (
                    "eth_getLogs",
                    json!([{ "fromBlock": "0x1", "toBlock": OLD_BLOCK }]),
                    -32602,
                    "query exceeds max results 1, retry with the range 1-1",
                ),
                ("eth_getBlockByNumber", json!([OLD_BLOCK, true]), -32008, "Response is too big"),
            ] {
                let params: Vec<Value> = serde_json::from_value(params).unwrap();
                let error = http.request::<_, Value>(method, params).await.unwrap_err();
                let RpcError::ErrorResp(error) = error else { panic!("{method}: {error:?}") };
                assert_eq!((error.code, error.message.as_ref()), (code, message), "{method}");
            }
        },
    )
    .await;
    history.stop().unwrap();
    history.stopped().await;
}
