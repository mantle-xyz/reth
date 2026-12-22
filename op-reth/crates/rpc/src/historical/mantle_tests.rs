//! `[MANTLE]` Which requests historical forwarding sends to the endpoint, with Mantle mainnet's
//! cutoff. The same cases run over HTTP and WS in `mantle-reth-integration-tests`'s
//! `historical_rpc.rs`.

use super::{HistoricalRpcClient, HistoricalRpcInner};
use alloy_consensus::{Block, BlockBody, Header, SignableTransaction, TxLegacy};
use alloy_primitives::{B256, Signature};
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
