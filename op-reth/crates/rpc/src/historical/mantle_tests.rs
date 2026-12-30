//! `[MANTLE]` Which requests historical forwarding sends to the endpoint, with Mantle mainnet's
//! cutoff. The cases from before the raw `debug_traceBlock`, `eth_estimateTotalFee` and debug
//! state routes also run over HTTP and WS in `mantle-reth-integration-tests`'s
//! `historical_rpc.rs`; the newer ones are covered only here.

use super::{
    HistoricalRpc, HistoricalRpcClient, HistoricalRpcClientInner, HistoricalRpcInner,
    HistoricalRpcLimits, MAX_CONCURRENT_HISTORICAL_REQUESTS, decode_block_number,
};
use alloy_consensus::{Block, BlockBody, Header, SignableTransaction, TxLegacy};
use alloy_primitives::{Address, B256, Bytes, Signature};
use alloy_rlp::Encodable;
use alloy_rpc_client::RpcClient;
use alloy_transport::mock::Asserter;
use jsonrpsee::{ResponseStream, RpcModule, server::Server};
use jsonrpsee_core::{middleware::RpcServiceBuilder, server::MethodResponse};
use jsonrpsee_types::{Id, Request, error::*};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_provider::test_utils::MockEthProvider;
use serde_json::{Value, json, value::RawValue};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};

/// The first block served locally.
const CUTOFF: u64 = 94_355_444;
const OLD: &str = "0x59fbff3"; // CUTOFF - 1
const LOCAL: &str = "0x59fbff4"; // CUTOFF

type Historical = HistoricalRpcInner<MockEthProvider<OpPrimitives>>;

fn tx(nonce: u64) -> OpTransactionSigned {
    TxLegacy { nonce, ..Default::default() }.into_signed(Signature::test_signature()).into()
}

/// A node whose head is the cutoff block. It holds the block before the cutoff too, as a database
/// with partial history does.
fn historical(asserter: Asserter) -> Historical {
    historical_with(HistoricalRpcClient::with_client(RpcClient::mocked(asserter)))
}

fn historical_with(client: HistoricalRpcClient) -> Historical {
    let provider = MockEthProvider::<OpPrimitives>::new();
    for number in [CUTOFF - 1, CUTOFF] {
        let block = Block {
            header: Header { number, ..Default::default() },
            body: BlockBody { transactions: vec![tx(number)], ..Default::default() },
        };
        provider.add_block(block.header.hash_slow(), block);
    }
    HistoricalRpcInner::new(provider, client, CUTOFF)
}

fn request(method: &str, params: &Value) -> Request<'static> {
    let params = RawValue::from_string(params.to_string()).unwrap();
    Request::owned(method.to_string(), Some(params), Id::Number(1))
}

/// The `result` of `response`, as the endpoint wrote it.
fn raw_result(response: &MethodResponse) -> String {
    #[derive(serde::Deserialize)]
    struct Response {
        result: Box<RawValue>,
    }
    serde_json::from_str::<Response>(&response.to_json()).unwrap().result.get().to_string()
}

#[test]
fn routes_by_the_earliest_block_of_the_request() {
    let historical = historical(Asserter::new());
    let old_hash = Header { number: CUTOFF - 1, ..Default::default() }.hash_slow();
    let local_hash = Header { number: CUTOFF, ..Default::default() }.hash_slow();
    for (method, params, forwarded) in [
        ("eth_getBlockByNumber", json!([OLD, true]), true),
        ("eth_getBlockByNumber", json!([LOCAL, true]), false),
        ("eth_getBlockByNumber", json!(["latest", true]), false),
        ("eth_getLogs", json!([{ "fromBlock": OLD, "toBlock": OLD }]), true),
        ("eth_getLogs", json!([{ "fromBlock": OLD, "toBlock": LOCAL }]), true),
        ("eth_getLogs", json!([{ "fromBlock": OLD, "toBlock": "latest" }]), true),
        ("eth_getLogs", json!([{ "fromBlock": LOCAL, "toBlock": LOCAL }]), false),
        ("eth_getLogs", json!([{}]), false),
        ("eth_getLogs", json!([{ "blockHash": old_hash }]), true),
        ("eth_getLogs", json!([{ "blockHash": local_hash }]), false),
        ("eth_getLogs", json!([{ "blockHash": B256::ZERO }]), true),
        ("eth_newFilter", json!([{ "fromBlock": OLD }]), true),
        ("eth_newFilter", json!([{ "fromBlock": LOCAL }]), false),
        ("eth_feeHistory", json!(["0x1", OLD, [50]]), true),
        ("eth_feeHistory", json!(["0x2", LOCAL, [50]]), true),
        ("eth_feeHistory", json!(["0x2", "latest"]), true),
        ("eth_feeHistory", json!(["0x2", "pending"]), true),
        ("eth_feeHistory", json!(["0x1", LOCAL, [50]]), false),
        ("eth_feeHistory", json!(["0x1", "latest"]), false),
        ("eth_feeHistory", json!(["0x1", "pending"]), false),
        ("eth_feeHistory", json!(["0x0", OLD]), false),
        ("debug_getRawHeader", json!([OLD]), true),
        ("debug_getRawBlock", json!([OLD]), true),
        ("debug_getRawReceipts", json!([OLD]), true),
        ("debug_getRawHeader", json!([LOCAL]), false),
        ("debug_getRawBlock", json!([LOCAL]), false),
        ("debug_getRawReceipts", json!([LOCAL]), false),
        ("eth_simulateV1", json!([{ "blockStateCalls": [] }, OLD]), true),
        ("eth_simulateV1", json!([{ "blockStateCalls": [] }, LOCAL]), false),
        ("eth_simulateV1", json!([{ "blockStateCalls": [] }]), false),
    ] {
        let request = request(method, &params);
        assert_eq!(historical.should_forward_request(&request), forwarded, "{method} {params}");
    }
}

/// A method the transport does not serve is not forwarded, alone or in a batch. The check does not
/// execute the methods it does serve.
#[tokio::test]
async fn forwards_only_methods_the_transport_serves() {
    let executed = Arc::new(AtomicUsize::new(0));
    let mut local = RpcModule::new(executed.clone());
    local
        .register_method("eth_getBlockByNumber", |params, executed| {
            params.parse::<Vec<Value>>()?;
            executed.fetch_add(1, Ordering::SeqCst);
            Ok::<_, ErrorObjectOwned>("local")
        })
        .unwrap();
    // One answer per forwarded call; a call forwarded by mistake would take one.
    let asserter = Asserter::new();
    asserter.push_success(&"history");
    asserter.push_success(&"history");
    let forwarding = HistoricalRpc { inner: Arc::new(historical(asserter.clone())) };
    let server = Server::builder()
        .set_rpc_middleware(RpcServiceBuilder::new().layer(forwarding))
        .build("127.0.0.1:0")
        .await
        .unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let _handle = server.start(local);

    let call = |id: u64, method: &str, params: Value| json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let send = |body: Value| {
        let request = reqwest::Client::new()
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string());
        async move {
            let answer = request.send().await.unwrap().text().await.unwrap();
            serde_json::from_str::<Value>(&answer).unwrap()
        }
    };
    let served = call(1, "eth_getBlockByNumber", json!([OLD, false]));
    let not_served = call(2, "debug_getRawBlock", json!([OLD]));
    let unknown_hash = call(3, "debug_traceTransaction", json!([B256::ZERO]));

    for request in [&not_served, &unknown_hash] {
        let answer = send(request.clone()).await;
        assert_eq!(answer["error"]["code"], json!(METHOD_NOT_FOUND_CODE), "{request}");
        assert_eq!(answer["id"], request["id"]);
    }
    assert_eq!(send(served.clone()).await["result"], json!("history"));

    let answers = send(json!([not_served, served, unknown_hash])).await;
    assert_eq!(answers[0]["error"]["code"], json!(METHOD_NOT_FOUND_CODE));
    assert_eq!(answers[1]["result"], json!("history"));
    assert_eq!(answers[2]["error"]["code"], json!(METHOD_NOT_FOUND_CODE));

    assert!(asserter.read_q().is_empty());
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}

#[test]
fn routes_transactions_by_their_block() {
    let historical = historical(Asserter::new());
    for method in [
        "eth_getTransactionByHash",
        "eth_getTransactionReceipt",
        "eth_getRawTransactionByHash",
        "debug_getRawTransaction",
        "debug_traceTransaction",
    ] {
        for (hash, forwarded) in [
            (tx(CUTOFF - 1).tx_hash(), true),
            (tx(CUTOFF).tx_hash(), false),
            // Unknown here, so the endpoint may have it.
            (B256::ZERO, true),
        ] {
            let request = request(method, &json!([hash]));
            assert_eq!(historical.should_forward_request(&request), forwarded, "{method} {hash}");
        }
    }
}

/// The trace and Otterscan methods that take a transaction hash stay local because the endpoint
/// does not serve them. Only a hash unknown locally would fall back to the local answer on the
/// endpoint's error; a known transaction before the cutoff would get its "method not found"
/// (-32601) back if these were forwarded.
#[test]
fn keeps_trace_and_otterscan_transaction_methods_local() {
    let historical = historical(Asserter::new());
    for method in [
        "trace_transaction",
        "trace_get",
        "trace_replayTransaction",
        "trace_transactionOpcodeGas",
        "ots_traceTransaction",
        "ots_getTransactionError",
        "ots_getInternalOperations",
    ] {
        for hash in [tx(CUTOFF - 1).tx_hash(), tx(CUTOFF).tx_hash(), B256::ZERO] {
            let request = request(method, &json!([hash]));
            assert!(!historical.should_forward_request(&request), "{method} {hash}");
        }
    }
}

/// `eth_estimateTotalFee` is routed by its optional block, which defaults to the latest.
#[test]
fn routes_estimate_total_fee_by_its_block() {
    let historical = historical(Asserter::new());
    let old_hash = Header { number: CUTOFF - 1, ..Default::default() }.hash_slow();
    let call = json!({ "to": Address::ZERO });
    for (block, forwarded) in [
        (Some(json!(OLD)), true),
        (Some(json!(old_hash)), true),
        // Unknown here, so the endpoint may have it.
        (Some(json!(B256::ZERO)), true),
        (Some(json!(LOCAL)), false),
        (Some(json!("latest")), false),
        (Some(Value::Null), false),
        (None, false),
    ] {
        let mut params = vec![call.clone()];
        params.extend(block);
        let params = Value::Array(params);
        let request = request("eth_estimateTotalFee", &params);
        assert_eq!(historical.should_forward_request(&request), forwarded, "{params}");
    }
}

/// Methods op-geth does not serve stay local even for a block before the cutoff: the endpoint
/// could only answer "method not found".
#[test]
fn keeps_methods_the_endpoint_does_not_serve_local() {
    let historical = historical(Asserter::new());
    let old_hash = Header { number: CUTOFF - 1, ..Default::default() }.hash_slow();
    let call = json!({ "to": Address::ZERO });
    let bundles = json!([{ "transactions": [call.clone()] }]);
    for (method, params) in [
        ("trace_block", json!([OLD])),
        ("trace_block", json!([old_hash])),
        ("trace_replayBlockTransactions", json!([OLD, ["trace"]])),
        ("trace_blockOpcodeGas", json!([OLD])),
        ("trace_call", json!([call, ["trace"], OLD])),
        ("trace_callMany", json!([[[call, ["trace"]]], OLD])),
        ("trace_rawTransaction", json!(["0x00", ["trace"], OLD])),
        ("trace_filter", json!([{ "fromBlock": OLD, "toBlock": OLD }])),
        ("trace_filter", json!([{ "blockHash": old_hash }])),
        ("debug_traceCallMany", json!([bundles, { "blockNumber": OLD }])),
        ("eth_callMany", json!([bundles, { "blockNumber": OLD }])),
        ("ots_getBlockDetails", json!([OLD])),
        ("ots_getBlockDetailsByHash", json!([old_hash])),
        ("ots_getHeaderByNumber", json!([OLD])),
        ("erigon_getHeaderByNumber", json!([OLD])),
        ("ots_getBlockTransactions", json!([OLD, 0, 25])),
        ("ots_hasCode", json!([Address::ZERO, OLD])),
    ] {
        let request = request(method, &params);
        assert!(!historical.should_forward_request(&request), "{method} {params}");
    }
}

/// The debug methods that read an old block or its state, and `eth_getStorageValues`, are routed
/// by their block, given as the type both reth and op-geth accept.
#[test]
fn routes_debug_state_methods_by_their_block() {
    let historical = historical(Asserter::new());
    let old_hash = Header { number: CUTOFF - 1, ..Default::default() }.hash_slow();
    let local_hash = Header { number: CUTOFF, ..Default::default() }.hash_slow();
    let mut cases = Vec::new();
    // By block hash; a hash unknown here may be known to the endpoint.
    for (method, rest) in [
        ("debug_storageRangeAt", json!([0, Address::ZERO, B256::ZERO, 10])),
        ("debug_intermediateRoots", json!([])),
        ("debug_intermediateRoots", json!([{ "tracer": "callTracer" }])),
        ("debug_getModifiedAccountsByHash", json!([])),
        ("debug_getModifiedAccountsByHash", json!([local_hash])),
    ] {
        for (block, forwarded) in [
            (json!(old_hash), true),
            (json!(B256::ZERO), true),
            (json!(local_hash), false),
            // Not a hash, which reth rejects.
            (json!(OLD), false),
            (json!("latest"), false),
        ] {
            let mut params = vec![block];
            params.extend(rest.as_array().unwrap().iter().cloned());
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    // By block number, as a JSON number.
    for (method, rest) in [
        ("debug_getModifiedAccountsByNumber", json!([])),
        ("debug_getModifiedAccountsByNumber", json!([CUTOFF + 1])),
        ("debug_printBlock", json!([])),
    ] {
        for (block, forwarded) in [
            (json!(CUTOFF - 1), true),
            (json!(0), true),
            (json!(CUTOFF), false),
            // A quantity, which reth rejects.
            (json!(OLD), false),
            (json!("latest"), false),
        ] {
            let mut params = vec![block];
            params.extend(rest.as_array().unwrap().iter().cloned());
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    // By block number or tag, not hash.
    for (method, rest) in [
        ("debug_dumpBlock", json!([])),
        ("debug_accountRange", json!(["0x", 10, true, true, false])),
    ] {
        for (block, forwarded) in [
            (json!(OLD), true),
            // op-geth reads `earliest` as block -5 here and cannot answer it.
            (json!("earliest"), false),
            (json!(LOCAL), false),
            (json!("latest"), false),
            (json!(old_hash), false),
        ] {
            let mut params = vec![block];
            params.extend(rest.as_array().unwrap().iter().cloned());
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    // By block number, tag or hash.
    cases.extend([
        ("debug_executionWitness", json!([OLD]), true),
        ("debug_executionWitness", json!([old_hash]), true),
        ("debug_executionWitness", json!([B256::ZERO]), true),
        ("debug_executionWitness", json!([LOCAL]), false),
        ("debug_executionWitness", json!([local_hash]), false),
        ("debug_executionWitness", json!(["latest"]), false),
    ]);
    // By the optional block after the storage requests; a missing block means the latest.
    let slots = json!({ Address::ZERO.to_string(): [B256::ZERO] });
    cases.extend([
        ("eth_getStorageValues", json!([slots, OLD]), true),
        ("eth_getStorageValues", json!([slots, old_hash]), true),
        ("eth_getStorageValues", json!([slots, B256::ZERO]), true),
        ("eth_getStorageValues", json!([slots, { "blockNumber": OLD }]), true),
        ("eth_getStorageValues", json!([slots, LOCAL]), false),
        ("eth_getStorageValues", json!([slots, local_hash]), false),
        ("eth_getStorageValues", json!([slots, "latest"]), false),
        ("eth_getStorageValues", json!([slots, null]), false),
        ("eth_getStorageValues", json!([slots]), false),
    ]);
    // A missing block parameter is left to the local handler to reject.
    for method in [
        "debug_storageRangeAt",
        "debug_intermediateRoots",
        "debug_getModifiedAccountsByHash",
        "debug_getModifiedAccountsByNumber",
        "debug_printBlock",
        "debug_dumpBlock",
        "debug_accountRange",
        "debug_executionWitness",
    ] {
        cases.push((method, json!([]), false));
    }
    for (method, params, forwarded) in cases {
        let request = request(method, &params);
        assert_eq!(historical.should_forward_request(&request), forwarded, "{method} {params}");
    }
}

/// For a block hash unknown here, an endpoint error falls back to the local answer.
#[tokio::test]
async fn unknown_block_hashes_fall_back_on_endpoint_errors() {
    let asserter = Asserter::new();
    asserter.push_failure(alloy_json_rpc::ErrorPayload {
        code: -32000,
        message: "block not found".into(),
        data: None,
    });
    let request = request("debug_intermediateRoots", &json!([B256::ZERO]));
    assert!(historical(asserter).maybe_forward_request(&request).await.is_none());
}

/// `debug_traceBlock` takes the block as RLP, so its number comes from the decoded header.
#[test]
fn routes_raw_blocks_by_their_header() {
    let historical = historical(Asserter::new());
    let rlp_block = |number: u64| {
        let block = Block {
            header: Header { number, ..Default::default() },
            body: BlockBody { transactions: vec![tx(number)], ..Default::default() },
        };
        let mut rlp = Vec::new();
        block.encode(&mut rlp);
        Bytes::from(rlp)
    };
    let header_only = {
        let mut rlp = Vec::new();
        Header { number: CUTOFF - 1, ..Default::default() }.encode(&mut rlp);
        Bytes::from(rlp)
    };
    let truncated = rlp_block(CUTOFF - 1).slice(..40);
    for (params, forwarded) in [
        (json!([rlp_block(CUTOFF - 1)]), true),
        (json!([rlp_block(CUTOFF - 1), { "tracer": "callTracer" }]), true),
        (json!([rlp_block(0)]), true),
        (json!([rlp_block(CUTOFF)]), false),
        (json!([rlp_block(CUTOFF + 1)]), false),
        // Malformed blocks are left to the local handler to reject.
        (json!([truncated]), false),
        (json!([header_only]), false),
        (json!([Bytes::new()]), false),
        (json!(["0x80"]), false),
        (json!(["not hex"]), false),
        (json!([]), false),
    ] {
        let request = request("debug_traceBlock", &params);
        assert_eq!(historical.should_forward_request(&request), forwarded, "{params}");
    }
    assert_eq!(decode_block_number(&rlp_block(CUTOFF - 1)), Some(CUTOFF - 1));
}

/// An error from the endpoint reaches the caller as is, e.g. op-geth refusing
/// `eth_estimateTotalFee` before Arsia.
#[tokio::test]
async fn endpoint_errors_reach_the_caller() {
    let message = "eth_estimateTotalFee is not supported for pre-Arsia blocks";
    let asserter = Asserter::new();
    asserter.push_failure(alloy_json_rpc::ErrorPayload {
        code: -32000,
        message: message.into(),
        data: None,
    });
    let request = request("eth_estimateTotalFee", &json!([{ "to": Address::ZERO }, OLD]));
    let response = historical(asserter).maybe_forward_request(&request).await.unwrap();
    let response: Value = serde_json::from_str(&response.to_json()).unwrap();
    assert_eq!(response["error"]["code"], -32000);
    assert_eq!(response["error"]["message"], message);
}

/// Fee ratios keep every digit the endpoint wrote.
#[tokio::test]
async fn results_pass_through_verbatim() {
    let written = r#"{"gasUsedRatio":[0.0015845666666666667,1e-7]}"#;
    let asserter = Asserter::new();
    asserter.push_success(&RawValue::from_string(written.to_string()).unwrap());
    let request = request("eth_feeHistory", &json!(["0x1", OLD, [50]]));
    let response = historical(asserter).maybe_forward_request(&request).await.unwrap();
    assert_eq!(raw_result(&response), written);
}

/// The code and message of an error response.
fn error(response: &MethodResponse) -> (i32, String) {
    let response: Value = serde_json::from_str(&response.to_json()).unwrap();
    let error = &response["error"];
    (error["code"].as_i64().unwrap() as i32, error["message"].as_str().unwrap().to_string())
}

/// Starts a JSON-RPC server with `module` and returns its URL. It runs until the test ends.
async fn serve<Context: Send + Sync + 'static>(module: RpcModule<Context>) -> String {
    let server = Server::builder().build("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.start(module).stopped());
    url
}

/// A forwarded query over several blocks with more logs than `--rpc.max-logs-per-response` fails
/// with the error of a local one. A single block, a block hash and an answer within the limit pass.
#[tokio::test]
async fn forwarded_logs_follow_the_log_limit() {
    let logs = |blocks: &[&str]| -> Value {
        blocks.iter().map(|block| json!({ "blockNumber": block })).collect()
    };
    let three_blocks = logs(&["0x1", "0x2", "0x3"]);
    for (method, params, answer, limit, retry) in [
        ("eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x5" }]), &three_blocks, 2, "1-2"),
        // The limit is crossed in the first block, so the range to retry is that block.
        (
            "eth_getLogs",
            json!([{ "fromBlock": "0x3", "toBlock": "0x5" }]),
            &logs(&["0x3", "0x3", "0x3"]),
            2,
            "3-3",
        ),
        // The range of a filter is only known to the endpoint: it is taken from the logs.
        ("eth_getFilterLogs", json!(["0x1"]), &three_blocks, 2, "1-2"),
        ("eth_getFilterLogs", json!(["0x1"]), &logs(&["0x3", "0x3", "0x3"]), 2, ""),
        ("eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x1" }]), &three_blocks, 2, ""),
        ("eth_getLogs", json!([{ "blockHash": B256::ZERO }]), &three_blocks, 2, ""),
        ("eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x5" }]), &three_blocks, 3, ""),
        // Zero is no limit on the command line.
        ("eth_getLogs", json!([{ "fromBlock": "0x1", "toBlock": "0x5" }]), &three_blocks, 0, ""),
    ] {
        let asserter = Asserter::new();
        asserter.push_success(answer);
        let limits = HistoricalRpcLimits {
            max_logs_per_response: Some(limit).filter(|limit| *limit > 0),
            ..Default::default()
        };
        let historical = historical_with(HistoricalRpcClient {
            inner: Arc::new(HistoricalRpcClientInner {
                historical_endpoint: String::new(),
                client: RpcClient::mocked(asserter),
                limits,
            }),
        });
        let response = historical.forward_to_historical(&request(method, &params)).await.unwrap();
        if retry.is_empty() {
            assert_eq!(raw_result(&response), answer.to_string(), "{method} {params} {limit}");
        } else {
            let message =
                format!("query exceeds max results {limit}, retry with the range {retry}");
            assert_eq!(error(&response), (INVALID_PARAMS_CODE, message), "{method} {params}");
        }
    }
}

/// An answer larger than `--rpc.max-response-size` is given up while it is read and reported as a
/// local answer of that size.
#[tokio::test]
async fn an_answer_over_the_size_limit_is_rejected() {
    let mut module = RpcModule::new(());
    module.register_method("eth_getBlockByNumber", |_, _| "a".repeat(4096)).unwrap();
    let url = serve(module).await;
    let request = request("eth_getBlockByNumber", &json!([OLD, false]));
    for (max_response_bytes, fits) in [(1024, false), (8192, true)] {
        let limits = HistoricalRpcLimits { max_response_bytes, ..Default::default() };
        let historical = historical_with(HistoricalRpcClient::with_limits(&url, limits).unwrap());
        let response = historical.maybe_forward_request(&request).await.unwrap();
        if fits {
            assert_eq!(raw_result(&response), json!("a".repeat(4096)).to_string());
        } else {
            let too_big = (OVERSIZED_RESPONSE_CODE, OVERSIZED_RESPONSE_MSG.to_string());
            assert_eq!(error(&response), too_big);
        }
    }
}

/// An endpoint that accepts the connection and never answers fails the request.
#[tokio::test]
async fn a_silent_endpoint_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut connections = Vec::new();
        while let Ok((connection, _)) = listener.accept().await {
            connections.push(connection);
        }
    });
    let client = HistoricalRpcClient::with_request_timeout(
        &url,
        HistoricalRpcLimits::default(),
        Duration::from_millis(200),
    );
    let historical = historical_with(client.unwrap());
    let request = request("eth_getBlockByNumber", &json!([OLD, false]));
    let response = timeout(Duration::from_secs(5), historical.maybe_forward_request(&request));
    let response = response.await.expect("the request times out by itself").unwrap();
    assert_eq!(response.as_error_code(), Some(INTERNAL_ERROR_CODE));
}

/// With every forwarding slot taken by log queries, a wallet polling for the receipt of the
/// transaction it just sent is still answered. Other requests wait for a slot.
#[tokio::test]
async fn transaction_polls_do_not_wait_for_a_slot() {
    struct Queries {
        started: AtomicUsize,
        finish: Semaphore,
    }
    let queries = Arc::new(Queries { started: AtomicUsize::new(0), finish: Semaphore::new(0) });
    let mut module = RpcModule::new(queries.clone());
    module
        .register_async_method("eth_getLogs", |_, queries| async move {
            queries.started.fetch_add(1, Ordering::SeqCst);
            let _ = queries.finish.acquire().await;
            json!([])
        })
        .unwrap();
    for method in ["eth_getTransactionReceipt", "eth_getTransactionByHash", "eth_getBlockByNumber"]
    {
        module.register_method(method, |_, _| Value::Null).unwrap();
    }
    let client = HistoricalRpcClient::new(&serve(module).await).unwrap();
    let historical = Arc::new(historical_with(client));

    let forward = |method: &'static str, params: Value| {
        let historical = historical.clone();
        async move { historical.maybe_forward_request(&request(method, &params)).await }
    };
    let logs = json!([{ "fromBlock": OLD, "toBlock": OLD }]);
    let log_queries: Vec<_> = (0..MAX_CONCURRENT_HISTORICAL_REQUESTS)
        .map(|_| tokio::spawn(forward("eth_getLogs", logs.clone())))
        .collect();
    let all_started = async {
        while queries.started.load(Ordering::SeqCst) < MAX_CONCURRENT_HISTORICAL_REQUESTS {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(5), all_started).await.expect("every slot is taken");

    let mut block = tokio::spawn(forward("eth_getBlockByNumber", json!([OLD, false])));
    assert!(timeout(Duration::from_millis(300), &mut block).await.is_err(), "it has to wait");
    for (method, hash) in [("eth_getTransactionReceipt", 1), ("eth_getTransactionByHash", 2)] {
        let answer = forward(method, json!([B256::with_last_byte(hash)]));
        let answer = timeout(Duration::from_secs(5), answer).await.expect("it does not wait");
        assert!(answer.is_none(), "{method}: missing there, so looked up locally");
    }

    queries.finish.add_permits(MAX_CONCURRENT_HISTORICAL_REQUESTS);
    for query in log_queries {
        assert!(query.await.unwrap().unwrap().is_success());
    }
    assert!(block.await.unwrap().unwrap().is_success());
}

/// A batch with a forwarded call is bounded as a whole, like a local one, and a local answer that
/// jsonrpsee streams is in it whole.
#[tokio::test]
async fn batches_with_a_forwarded_call_are_joined_as_local_ones() {
    const MIB: usize = 1024 * 1024;
    let mut history = RpcModule::new(());
    history.register_method("eth_getBlockByNumber", |_, _| "a".repeat(MIB)).unwrap();
    let limits = HistoricalRpcLimits { max_response_bytes: 4 * MIB, ..Default::default() };
    let client = HistoricalRpcClient::with_limits(&serve(history).await, limits).unwrap();

    // The local node, with a block trace of 2 MiB: over 1 MiB the server streams it.
    let mut local = RpcModule::new(());
    // Only methods served here are forwarded.
    local.register_method("eth_getBlockByNumber", |_, _| "local").unwrap();
    local
        .register_streaming_method("debug_traceBlockByNumber", |_, _| async {
            Ok(ResponseStream::new(|sink| async move {
                for part in ["\"", &"b".repeat(MIB), &"b".repeat(MIB), "\""] {
                    let _ = sink.send(part.to_string().into());
                }
                Ok::<_, jsonrpsee_types::ErrorObjectOwned>(())
            }))
        })
        .unwrap();
    let forwarding = HistoricalRpc { inner: Arc::new(historical_with(client)) };
    let server = Server::builder()
        .set_rpc_middleware(RpcServiceBuilder::new().layer(forwarding))
        .build("127.0.0.1:0")
        .await
        .unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.start(local).stopped());

    let call = |method: &str, params: Value| json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let forwarded = call("eth_getBlockByNumber", json!([OLD, false]));
    let streamed = call("debug_traceBlockByNumber", json!([LOCAL]));
    let send = |batch: Value| {
        let request = reqwest::Client::new()
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(batch.to_string());
        async move {
            let answer = request.send().await.unwrap().text().await.unwrap();
            serde_json::from_str::<Value>(&answer).expect("the batch answer is JSON")
        }
    };

    let answers = send(json!([forwarded, streamed])).await;
    assert_eq!(answers[0]["result"], json!("a".repeat(MIB)));
    assert_eq!(answers[1]["result"], json!("b".repeat(2 * MIB)));

    // Each answer fits by itself.
    let answer = send(json!([forwarded, forwarded, forwarded, forwarded])).await;
    assert_eq!(answer["error"]["code"], json!(TOO_BIG_BATCH_RESPONSE_CODE));
}
