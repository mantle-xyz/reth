//! `[MANTLE]` Which requests historical forwarding sends to the endpoint, with Mantle mainnet's
//! cutoff. The cases from before the `trace_*`, `*_callMany`, raw `debug_traceBlock` and `ots_*`
//! routes also run over HTTP and WS in `mantle-reth-integration-tests`'s `historical_rpc.rs`; the
//! newer ones are covered only here.

use super::{HistoricalRpcClient, HistoricalRpcInner, decode_block_number};
use alloy_consensus::{Block, BlockBody, Header, SignableTransaction, TxLegacy};
use alloy_primitives::{Address, B256, Bytes, Signature};
use alloy_rlp::Encodable;
use alloy_rpc_client::RpcClient;
use alloy_transport::mock::Asserter;
use jsonrpsee_core::server::MethodResponse;
use jsonrpsee_types::{Id, Request};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_provider::test_utils::MockEthProvider;
use serde_json::{Value, json, value::RawValue};

/// The first block served locally.
const CUTOFF: u64 = 87_370_343;
const OLD: &str = "0x5352a66"; // CUTOFF - 1
const LOCAL: &str = "0x5352a67"; // CUTOFF

type Historical = HistoricalRpcInner<MockEthProvider<OpPrimitives>>;

fn tx(nonce: u64) -> OpTransactionSigned {
    TxLegacy { nonce, ..Default::default() }.into_signed(Signature::test_signature()).into()
}

/// A node whose head is the cutoff block. It holds the block before the cutoff too, as a database
/// with partial history does.
fn historical(asserter: Asserter) -> Historical {
    let provider = MockEthProvider::<OpPrimitives>::new();
    for number in [CUTOFF - 1, CUTOFF] {
        let block = Block {
            header: Header { number, ..Default::default() },
            body: BlockBody { transactions: vec![tx(number)], ..Default::default() },
        };
        provider.add_block(block.header.hash_slow(), block);
    }
    let client = HistoricalRpcClient::with_client(RpcClient::mocked(asserter));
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

/// The trace and Otterscan methods that take a transaction hash stay local: the endpoint does
/// not serve them, and its error would fall back to the local answer anyway.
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

/// The block of a trace, call bundle, raw block or Otterscan request decides where it goes,
/// whether or not the historical endpoint serves the method.
#[test]
fn routes_other_block_methods_by_their_block() {
    let historical = historical(Asserter::new());
    let old_hash = Header { number: CUTOFF - 1, ..Default::default() }.hash_slow();
    let local_hash = Header { number: CUTOFF, ..Default::default() }.hash_slow();
    let call = json!({ "to": Address::ZERO });
    let raw_tx = "0x00";
    let mut cases = vec![
        ("trace_filter", json!([{ "fromBlock": OLD, "toBlock": OLD }]), true),
        ("trace_filter", json!([{ "fromBlock": OLD, "toBlock": LOCAL }]), true),
        ("trace_filter", json!([{ "fromBlock": OLD }]), true),
        ("trace_filter", json!([{ "fromBlock": LOCAL, "toBlock": LOCAL }]), false),
        ("trace_filter", json!([{ "toBlock": OLD }]), false),
        ("trace_filter", json!([{}]), false),
        ("trace_filter", json!([{ "blockHash": old_hash }]), true),
        ("trace_filter", json!([{ "blockHash": local_hash }]), false),
        ("trace_filter", json!([{ "blockHash": B256::ZERO }]), true),
        // Rejected locally as invalid, so not forwarded either.
        ("trace_filter", json!([{ "fromBlock": OLD, "unknown": 1 }]), false),
        ("trace_filter", json!([{ "fromBlock": OLD, "blockHash": old_hash }]), false),
        ("trace_filter", json!([{ "toBlock": OLD, "blockHash": old_hash }]), false),
    ];
    for method in ["trace_block", "trace_replayBlockTransactions", "trace_blockOpcodeGas"] {
        let rest =
            if method == "trace_replayBlockTransactions" { json!(["trace"]) } else { json!([]) };
        for (block, forwarded) in
            [(json!(OLD), true), (json!(LOCAL), false), (json!("latest"), false)]
        {
            let mut params = vec![block];
            params.extend(rest.as_array().unwrap().iter().cloned());
            cases.push((method, Value::Array(params), forwarded));
        }
        cases.push((method, json!([old_hash]), true));
        cases.push((method, json!([local_hash]), false));
    }
    // The block is optional and defaults to the latest.
    for (method, leading) in [
        ("trace_call", vec![call.clone(), json!(["trace"])]),
        ("trace_callMany", vec![json!([[call.clone(), ["trace"]]])]),
        ("trace_rawTransaction", vec![json!(raw_tx), json!(["trace"])]),
        ("eth_estimateTotalFee", vec![call.clone()]),
        ("ots_hasCode", vec![json!(Address::ZERO)]),
    ] {
        for (block, forwarded) in [
            (Some(json!(OLD)), true),
            (Some(json!(old_hash)), true),
            (Some(json!(LOCAL)), false),
            (Some(json!("latest")), false),
            (Some(Value::Null), false),
            (None, false),
        ] {
            let mut params = leading.clone();
            params.extend(block);
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    // The block is in the state context, which is optional and defaults to the latest.
    for method in ["debug_traceCallMany", "eth_callMany"] {
        let bundles = json!([{ "transactions": [call.clone()] }]);
        for (context, forwarded) in [
            (Some(json!({ "blockNumber": OLD })), true),
            (Some(json!({ "blockNumber": OLD, "transactionIndex": 1 })), true),
            (Some(json!({ "blockNumber": old_hash })), true),
            (Some(json!({ "blockNumber": LOCAL })), false),
            (Some(json!({ "blockNumber": "latest" })), false),
            (Some(json!({})), false),
            (Some(Value::Null), false),
            (None, false),
        ] {
            let mut params = vec![bundles.clone()];
            params.extend(context);
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    // Otterscan takes block numbers as quantities or decimals.
    for method in [
        "ots_getBlockDetails",
        "ots_getHeaderByNumber",
        "erigon_getHeaderByNumber",
        "ots_getBlockTransactions",
    ] {
        let rest = if method == "ots_getBlockTransactions" { json!([0, 25]) } else { json!([]) };
        for (block, forwarded) in [
            (json!(OLD), true),
            (json!(CUTOFF - 1), true),
            (json!((CUTOFF - 1).to_string()), true),
            (json!(LOCAL), false),
            (json!(CUTOFF), false),
            (json!("latest"), false),
        ] {
            let mut params = vec![block];
            params.extend(rest.as_array().unwrap().iter().cloned());
            cases.push((method, Value::Array(params), forwarded));
        }
    }
    cases.extend([
        ("ots_getBlockDetailsByHash", json!([old_hash]), true),
        ("ots_getBlockDetailsByHash", json!([local_hash]), false),
        ("ots_getBlockDetailsByHash", json!([B256::ZERO]), true),
    ]);
    for (method, params, forwarded) in cases {
        let request = request(method, &params);
        assert_eq!(historical.should_forward_request(&request), forwarded, "{method} {params}");
    }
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

/// An endpoint without the method answers "method not found", which reaches the caller as is.
#[tokio::test]
async fn unsupported_methods_return_the_endpoint_error() {
    let asserter = Asserter::new();
    asserter.push_failure(alloy_json_rpc::ErrorPayload {
        code: -32601,
        message: "the method trace_block does not exist/is not available".into(),
        data: None,
    });
    let request = request("trace_block", &json!([OLD]));
    let response = historical(asserter).maybe_forward_request(&request).await.unwrap();
    let response: Value = serde_json::from_str(&response.to_json()).unwrap();
    assert_eq!(response["error"]["code"], -32601);
    assert_eq!(
        response["error"]["message"],
        "the method trace_block does not exist/is not available"
    );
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
