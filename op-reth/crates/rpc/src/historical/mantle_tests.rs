//! `[MANTLE]` Which requests historical forwarding sends to the endpoint, with Mantle mainnet's
//! cutoff. The cases from before the raw `debug_traceBlock` and `eth_estimateTotalFee` routes also
//! run over HTTP and WS in `mantle-reth-integration-tests`'s `historical_rpc.rs`; the newer ones
//! are covered only here.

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
