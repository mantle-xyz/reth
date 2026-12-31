//! Requests at a block before Mantle's Arsia, on a node whose whole chain is before it: the node
//! cannot execute those blocks (op-evm2 has only Arsia's Mantle rules), so requests that would run
//! the EVM there are refused with `-32000`, `this method is not supported for pre-Arsia blocks`.

use crate::helpers::{mantle_payload_attributes, with_mantle_node};
use alloy_consensus::{Header, SignableTransaction, TxLegacy};
use alloy_eips::eip2718::Encodable2718;
use alloy_genesis::Genesis;
use alloy_json_rpc::RpcError;
use alloy_primitives::{Address, Signature, TxKind};
use alloy_rpc_types_eth::{BlockOverrides, state::StateOverride};
use jsonrpsee::types::ErrorObjectOwned;
use mantle_reth_flashblocks::rpc::{PendingEthApi, PendingExecutionContext};
use mantle_reth_integration_tests::RpcClient;
use op_evm2::L1BlockInfo;
use reth_node_api::TreeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_primitives::OpTransactionSigned;
use reth_optimism_rpc::error::{MANTLE_PRE_ARSIA_UNSUPPORTED_CODE, MantlePreArsiaUnsupported};
use reth_primitives_traits::SealedHeader;
use reth_rpc_eth_api::helpers::{LoadPendingBlock, LoadState};
use serde_json::{Value, json};
use std::sync::Arc;

/// Far after the genesis (timestamp 0) and any block the test could see.
const ARSIA: u64 = 4_000_000_000;
/// Funded in the test genesis.
const FUNDED: &str = "0x14dc79964da2c08b23698b3d3cc7ca32193d9955";
/// Has no account.
const EMPTY: &str = "0x2222222222222222222222222222222222222222";

/// The test chain (Mantle mainnet's chain id 5000) with Arsia at [`ARSIA`].
fn pre_arsia_chain_spec() -> Arc<OpChainSpec> {
    let mut genesis: Value = serde_json::from_str(include_str!("assets/genesis.json")).unwrap();
    genesis["config"]["mantleArsiaTime"] = json!(ARSIA);
    let genesis: Genesis = serde_json::from_value(genesis).unwrap();
    Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis))
}

fn assert_pre_arsia(error: RpcError<impl std::fmt::Debug>, method: &str) {
    let RpcError::ErrorResp(error) = error else { panic!("{method}: {error:?}") };
    assert_eq!(error.code, i64::from(MANTLE_PRE_ARSIA_UNSUPPORTED_CODE), "{method}: {error:?}");
    assert_eq!(error.message, MantlePreArsiaUnsupported.to_string(), "{method}");
}

async fn refused(client: &RpcClient, method: &'static str, params: Value) {
    let error = client.request::<_, Value>(method, params).await.unwrap_err();
    assert_pre_arsia(error, method);
}

#[tokio::test]
async fn requests_before_arsia_are_refused_via_rpc() {
    with_mantle_node(
        pre_arsia_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        |node, client| async move {
            let call = json!({ "from": FUNDED, "to": EMPTY, "value": "0x1" });
            refused(&client, "eth_call", json!([call, "latest"])).await;
            refused(&client, "eth_createAccessList", json!([call, "latest"])).await;
            refused(&client, "eth_callMany", json!([[{ "transactions": [call] }], {}])).await;
            // `EMPTY` cannot pay: the refusal comes before `eth_estimateGas`'s funds checks.
            let unfunded =
                json!({ "from": EMPTY, "to": FUNDED, "value": "0x1", "maxFeePerGas": "0x3b9aca00" });
            refused(&client, "eth_estimateGas", json!([unfunded, "latest"])).await;
            // `eth_fillTransaction` estimates its gas limit on `pending` with `eth_estimateGas`'s
            // checks, so it fails as `eth_estimateGas` on `pending`. `pending` skips the pre-Arsia
            // refusal: its environment assumes, as in production, that the node's own next block is
            // after Arsia. This chain never reaches Arsia, so this only checks the two errors match.
            let estimate =
                client.request::<_, Value>("eth_estimateGas", json!([unfunded, "pending"])).await;
            let fill = client.request::<_, Value>("eth_fillTransaction", json!([unfunded])).await;
            assert_eq!(fill.unwrap_err().to_string(), estimate.unwrap_err().to_string());

            // No crossing, so not the override's op-geth message, nor op-evm2's internal error.
            let simulate = json!({ "blockStateCalls": [{ "calls": [call] }] });
            refused(&client, "eth_simulateV1", json!([simulate, "latest"])).await;

            let tx = TxLegacy {
                chain_id: Some(5000),
                gas_limit: 21_000,
                to: TxKind::Call(Address::repeat_byte(0x22)),
                ..Default::default()
            };
            let raw = OpTransactionSigned::from(tx.into_signed(Signature::test_signature()))
                .encoded_2718();
            let bundle = json!({
                "txs": [alloy_primitives::hex::encode_prefixed(raw)],
                "blockNumber": "0x1",
                "stateBlockNumber": "latest",
                "baseFee": "0x0",
            });
            refused(&client, "eth_callBundle", json!([bundle])).await;

            // `mantle-reth-flashblocks`' `PendingEthApi` takes the wrapped API's environment.
            let eth_api = node.rpc.inner.eth_api().clone();
            let genesis = node.inner.chain_spec().genesis_header().clone();
            let pending = PendingEthApi::new(
                eth_api,
                PendingExecutionContext {
                    base_block: node.inner.chain_spec().genesis_hash().into(),
                    header: SealedHeader::seal_slow(genesis.clone()),
                    state: StateOverride::default(),
                    l1_block_info: L1BlockInfo::default(),
                    block_hashes: Default::default(),
                },
            );
            let genesis = SealedHeader::seal_slow(genesis);
            let error = pending.evm_env_for_header(&genesis).unwrap_err();
            let error = ErrorObjectOwned::from(error);
            assert_eq!(error.code(), MANTLE_PRE_ARSIA_UNSUPPORTED_CODE);
            assert_eq!(error.message(), MantlePreArsiaUnsupported.to_string());
            let after = Header { timestamp: ARSIA, ..Default::default() };
            assert!(pending.evm_env_for_header(&SealedHeader::seal_slow(after)).is_ok());

            // Its next block's environment too, though nothing calls it on `PendingEthApi` yet:
            // two seconds after genesis is before Arsia, a block dated at Arsia is not.
            let error = pending.next_evm_env_with_overrides(&genesis, None).unwrap_err();
            let error = ErrorObjectOwned::from(error);
            assert_eq!(error.code(), MANTLE_PRE_ARSIA_UNSUPPORTED_CODE);
            assert_eq!(error.message(), MantlePreArsiaUnsupported.to_string());
            let at_arsia = BlockOverrides { time: Some(ARSIA), ..Default::default() };
            assert!(pending.next_evm_env_with_overrides(&genesis, Some(&at_arsia)).is_ok());
        },
    )
    .await;
}
