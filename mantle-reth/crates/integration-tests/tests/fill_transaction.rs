//! Tests for `eth_fillTransaction` (see `op-reth/crates/rpc/src/eth/transaction.rs`).
//!
//! `fill_transaction` populates the defaults on an unsigned request: value, nonce,
//! chain id, gas limit (via `estimateGas`), and the EIP-1559 fee fields. These tests
//! drive the real RPC endpoint against a freshly launched node and assert the filled
//! response is structurally complete and internally consistent.

use crate::helpers::{mantle_payload_attributes, mantle_test_chain_spec};
use mantle_reth_cli::node::MantleNode;
use reth_chainspec::EthChainSpec;
use reth_db::test_utils::create_test_rw_db_with_path;
use reth_e2e_test_utils::node::NodeTestContext;
use reth_node_builder::{EngineNodeLauncher, Node, NodeBuilder, NodeConfig};
use reth_node_core::args::{DatadirArgs, RpcServerArgs};
use reth_provider::providers::BlockchainProvider;
use reth_tasks::Runtime;
use serde_json::Value;
use std::future::Future;

/// Pre-funded Hardhat account from `assets/genesis.json` (nonce 0 at genesis).
const FROM: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const TO: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/// Launches a Mantle node with HTTP RPC enabled, hands the test body an HTTP client, then
/// tears the node down.
///
/// The full `NodeTestContext` type is hard to name in a return position, so the node is
/// kept alive as a local for the duration of `body` instead of being returned.
async fn with_rpc_client<F, Fut>(body: F)
where
    F: FnOnce(mantle_reth_integration_tests::RpcClient) -> Fut,
    Fut: Future<Output = ()>,
{
    reth_tracing::init_test_tracing();

    let chain_spec = mantle_test_chain_spec();

    let mut config: NodeConfig<reth_optimism_chainspec::OpChainSpec> = NodeConfig::new(chain_spec)
        .with_unused_ports()
        .with_datadir_args(DatadirArgs {
            datadir: reth_db::test_utils::tempdir_path().into(),
            ..Default::default()
        })
        .with_rpc(RpcServerArgs::default().with_unused_ports().with_http());
    config.network.discovery.discv5_port = Some(0);
    config.network.discovery.discv5_port_ipv6 = Some(0);
    // Off for the reason `launch_mantle_node!` spells out: building the DNS
    // resolver can fail on the host's nameserver list and sink the launch.
    config.network.discovery.disable_dns_discovery = true;

    let db = create_test_rw_db_with_path(
        config
            .datadir
            .datadir
            .unwrap_or_chain_default(config.chain.chain(), config.datadir.clone())
            .db(),
    );
    let runtime = Runtime::test();
    let node_handle = NodeBuilder::new(config)
        .with_database(db)
        .with_types_and_provider::<MantleNode, BlockchainProvider<_>>()
        .with_components(MantleNode::default().components())
        .with_add_ons(MantleNode::default().add_ons())
        .launch_with_fn(|builder| {
            let launcher = EngineNodeLauncher::new(
                runtime.clone(),
                builder.config.datadir(),
                Default::default(),
            );
            builder.launch_with(launcher)
        })
        .await
        .expect("MantleNode failed to launch");

    let node = NodeTestContext::new(node_handle.node, mantle_payload_attributes).await.unwrap();
    let client = node.inner.rpc_server_handle().http_client().expect("HTTP RPC enabled");
    body(client).await;
}

fn hex_u128(v: &Value, key: &str) -> u128 {
    let s = v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("missing field `{key}`"));
    u128::from_str_radix(s.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("field `{key}` is not hex: {s}"))
}

/// Reads `baseFeePerGas` of the latest block.
///
/// `fill_transaction` derives `maxFeePerGas` from `latest_header()` (see
/// `transaction.rs`), so the latest block — not `pending` — is the value to compare
/// against. With London active at genesis and no `baseFeePerGas` in the genesis JSON,
/// the genesis block (the latest, since these tests don't mine) carries the non-zero
/// `INITIAL_BASE_FEE`, which makes the `* 2` factor observable.
async fn latest_base_fee(client: &mantle_reth_integration_tests::RpcClient) -> u128 {
    let block: Value = client
        .request(
            "eth_getBlockByNumber",
            vec![serde_json::json!("latest"), serde_json::json!(false)],
        )
        .await
        .expect("eth_getBlockByNumber latest should succeed");
    hex_u128(&block, "baseFeePerGas")
}

/// A minimal request (only `from`/`to`) gets every default populated, and `raw` is non-empty.
#[tokio::test]
async fn fill_transaction_populates_all_defaults() {
    with_rpc_client(|client| async move {
        let resp: Value = client
            .request("eth_fillTransaction", vec![serde_json::json!({ "from": FROM, "to": TO })])
            .await
            .expect("eth_fillTransaction should succeed");

        // RLP-encoded unsigned tx is present and non-trivial.
        let raw = resp.get("raw").and_then(Value::as_str).expect("raw present");
        assert!(raw.starts_with("0x") && raw.len() > 2, "raw should be non-empty: {raw}");

        let tx = resp.get("tx").expect("tx present");

        // chain id matches the test chain (5000).
        let chain_spec = mantle_test_chain_spec();
        assert_eq!(hex_u128(tx, "chainId") as u64, chain_spec.chain().id(), "chainId filled");

        // nonce defaults to the next available (0 at genesis for the funded account).
        assert_eq!(hex_u128(tx, "nonce"), 0, "nonce filled to next available");

        // value defaults to zero when omitted.
        assert_eq!(hex_u128(tx, "value"), 0, "value defaults to 0");

        // gas estimated to at least the intrinsic cost of a transfer.
        assert!(hex_u128(tx, "gas") >= 21_000, "gas estimated >= 21000");

        // EIP-1559 fees: maxPriorityFeePerGas defaults to the suggested tip, and
        // maxFeePerGas must be exactly base_fee * 2 + tip (the formula under test).
        let base_fee = latest_base_fee(&client).await;
        assert_ne!(base_fee, 0, "base_fee must be non-zero so the *2 factor is observable");
        let tip = hex_u128(tx, "maxPriorityFeePerGas");
        assert_eq!(
            hex_u128(tx, "maxFeePerGas"),
            base_fee * 2 + tip,
            "maxFeePerGas should equal base_fee*2 + tip (base_fee={base_fee}, tip={tip})"
        );
    })
    .await;
}

/// An explicitly supplied nonce is respected, not overwritten by the next-available lookup.
#[tokio::test]
async fn fill_transaction_respects_supplied_nonce() {
    with_rpc_client(|client| async move {
        let resp: Value = client
            .request(
                "eth_fillTransaction",
                vec![serde_json::json!({ "from": FROM, "to": TO, "nonce": "0x7" })],
            )
            .await
            .expect("eth_fillTransaction should succeed");

        let tx = resp.get("tx").expect("tx present");
        assert_eq!(hex_u128(tx, "nonce"), 7, "supplied nonce preserved");
    })
    .await;
}

/// When only the priority fee is given, `maxFeePerGas` is derived as exactly
/// `base_fee` * 2 + tip.
#[tokio::test]
async fn fill_transaction_derives_max_fee_from_priority_fee() {
    with_rpc_client(|client| async move {
        let tip: u128 = 1_000_000_000; // 1 gwei
        let resp: Value = client
            .request(
                "eth_fillTransaction",
                vec![serde_json::json!({
                    "from": FROM,
                    "to": TO,
                    "maxPriorityFeePerGas": format!("0x{tip:x}"),
                })],
            )
            .await
            .expect("eth_fillTransaction should succeed");

        let tx = resp.get("tx").expect("tx present");
        assert_eq!(hex_u128(tx, "maxPriorityFeePerGas"), tip, "supplied tip preserved");

        // maxFeePerGas must be exactly base_fee * 2 + tip. The old `base_fee + tip`
        // behavior would fail this assertion because base_fee is non-zero.
        let base_fee = latest_base_fee(&client).await;
        assert_ne!(base_fee, 0, "base_fee must be non-zero so the *2 factor is observable");
        assert_eq!(
            hex_u128(tx, "maxFeePerGas"),
            base_fee * 2 + tip,
            "maxFeePerGas should equal base_fee*2 + tip (base_fee={base_fee}, tip={tip})"
        );

        // Sanity: the value default still applies alongside fee filling.
        assert_eq!(hex_u128(tx, "value"), 0, "value defaults to 0");
    })
    .await;
}

/// The gas limit is estimated with `eth_estimateGas`'s funds checks: a caller that cannot pay
/// for 21,000 gas at its `maxFeePerGas` gets op-geth's `gas required exceeds allowance`, as
/// from `eth_estimateGas` on the same block, rather than a transaction it cannot pay for.
/// Without the checks, a transfer is filled with 21,000 gas whatever the balance.
#[tokio::test]
async fn fill_transaction_estimate_runs_the_funds_checks() {
    with_rpc_client(|client| async move {
        // `FROM` holds 1e24 wei: at a fee cap of 1e20 it can pay for 10,000 gas. Upstream's
        // estimate divides by the effective price instead, far below the cap.
        let request = serde_json::json!({
            "from": FROM,
            "to": TO,
            "maxFeePerGas": "0x56bc75e2d63100000",
            "maxPriorityFeePerGas": "0x1",
        });

        let estimate: Result<Value, _> = client
            .request("eth_estimateGas", vec![request.clone(), serde_json::json!("pending")])
            .await;
        let estimate =
            estimate.expect_err("eth_estimateGas must reject a caller that cannot pay for the gas");
        let fill: Result<Value, _> = client.request("eth_fillTransaction", vec![request]).await;
        let fill =
            fill.expect_err("eth_fillTransaction must reject a caller that cannot pay for the gas");

        let estimate = estimate.to_string();
        assert!(
            estimate.contains("gas required exceeds allowance"),
            "unexpected eth_estimateGas error: {estimate}"
        );
        assert_eq!(fill.to_string(), estimate, "eth_fillTransaction and eth_estimateGas differ");
    })
    .await;
}
