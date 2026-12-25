//! `eth_` overrides answering from the pending overlay.
//!
//! The override module is built over the launched node's own `EthApi` and the
//! test's [`FlashblocksState`], the same pair `MantleNode::add_ons` wires up, and
//! its methods are called directly rather than over JSON-RPC.

use alloy_primitives::{Address, B256, Bytes, U256, bytes, keccak256};
use alloy_rpc_types_eth::{BlockNumberOrTag, BlockOverrides, Filter, Log};
use mantle_reth_flashblocks::EthApiOverrideServer;

use crate::consumer_helpers::{
    DEPLOY_INIT_CODE, DEPLOYED_RUNTIME, FlashblockBuilder, LOGGER, SETTER, SETTER_SLOT,
    SETTER_UNWRITTEN_SLOT, SETTER_UNWRITTEN_VALUE, SETTER_VALUE, base_slice, l1_info_deposit,
    launch_flashblocks_consumer, second_signer, signed_authorization, signed_call, signed_deploy,
    signed_set_code, test_sender, test_signer,
};

/// Value the overlay's user transaction moves into [`LOGGER`].
const VALUE: U256 = U256::from_limbs([7_000_000_000_000_000_000, 0, 0, 0]);

/// The override module bound to the node's `EthApi` and the harness's state.
macro_rules! eth_api {
    ($node:expr, $harness:expr) => {
        mantle_reth_flashblocks::EthApiExt::new(
            $node.rpc.inner.eth_api().clone(),
            $node.rpc.inner.eth_handlers().filter.clone(),
            std::sync::Arc::clone($harness.state()),
            Some(reth_rpc_eth_types::EthConfig::default().max_logs_per_response),
        )
    };
}

/// `"pending"` as the override trait's block tag.
fn pending_tag() -> mantle_reth_flashblocks::BlockNumberOrTagExt {
    serde_json::from_value(serde_json::json!("pending")).expect("pending is a valid tag")
}

/// Opens an overlay at block 1 holding the L1-attributes deposit and one call to
/// [`LOGGER`] carrying [`VALUE`]; returns the call's hash.
macro_rules! overlay_with_user_call {
    ($harness:expr) => {{
        let raw = signed_call(0, LOGGER, VALUE).await;
        let tx_hash = keccak256(&raw);
        $harness
            .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
            .await;
        assert!($harness.pending().is_some(), "the slice should open an overlay");
        tx_hash
    }};
}

/// Installs a small EVM probe without changing the canonical test contracts.
fn probe_override(code: &str) -> alloy_rpc_types_eth::state::StateOverride {
    serde_json::from_value(serde_json::json!({
        format!("{LOGGER:#x}"): { "code": code }
    }))
    .expect("valid probe bytecode")
}

/// A consumer answers pending nonce from its own overlay; transactions the
/// sequencer accepted but has not yet sliced are not visible to it.
#[tokio::test(flavor = "multi_thread")]
async fn consumer_pending_nonce_reads_only_the_local_overlay() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    node.rpc.inject_tx(signed_call(0, LOGGER, U256::ZERO).await).await.unwrap();
    assert_eq!(
        api.get_transaction_count(test_sender(), Some(BlockNumberOrTag::Pending.into()))
            .await
            .unwrap(),
        U256::ZERO,
        "without an overlay, pending is the canonical nonce"
    );
    overlay_with_user_call!(harness);
    assert_eq!(
        api.get_transaction_count(test_sender(), Some(BlockNumberOrTag::Pending.into()))
            .await
            .unwrap(),
        U256::from(1)
    );
}

/// Receipt fees use the token ratio immediately before each transaction.
#[tokio::test(flavor = "multi_thread")]
async fn pending_receipt_fees_follow_token_ratio_changes_across_slices() {
    use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};
    use reth_chainspec::EthChainSpec;
    let base = crate::consumer_helpers::flashblocks_test_chain_spec();
    let mut genesis = base.genesis().clone();
    genesis.alloc.insert(
        GAS_ORACLE_CONTRACT,
        alloy_genesis::GenesisAccount {
            // Update the ratio and emit TokenRatioUpdated(uint256,uint256), as the
            // canonical receipt converter uses its logs to track mid-block changes.
            code: Some(
                format!(
                    "0x6102bc7f{TOKEN_RATIO_SLOT:064x}556102bc6101f47f{:x}60006000a300",
                    keccak256("TokenRatioUpdated(uint256,uint256)"),
                )
                .parse()
                .unwrap(),
            ),
            storage: Some([(B256::from(TOKEN_RATIO_SLOT), B256::from(U256::from(500)))].into()),
            ..Default::default()
        },
    );
    let spec = std::sync::Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis));
    let (harness, mut node) = launch_flashblocks_consumer!(3, 3, spec);
    let api = eth_api!(node, harness);
    let first = signed_call(0, LOGGER, U256::ZERO).await;
    let update = signed_call(1, GAS_ORACLE_CONTRACT, U256::ZERO).await;
    let after = signed_call(2, LOGGER, U256::ZERO).await;
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), first.clone(), update.clone()])
                .build(),
        )
        .await;
    harness
        .send(FlashblockBuilder::new(1, 1).prev(1, 0).transactions(vec![after.clone()]).build())
        .await;
    let mut fees = vec![];
    let mut previews = vec![];
    for (raw, ratio) in [(&first, 500), (&update, 500), (&after, 700)] {
        let receipt = api.get_transaction_receipt(keccak256(raw)).await.unwrap().unwrap();
        assert_eq!(receipt["tokenRatio"], format!("{ratio:#x}"));
        let fee: U256 = serde_json::from_value(receipt["l1Fee"].clone()).unwrap();
        assert!(fee > U256::ZERO, "a nonzero L1 fee must not disappear in preview receipts");
        fees.push(fee);
        previews.push(receipt);
    }
    assert!(fees[2] > fees[0], "the same call with a higher ratio costs more");
    for raw in [&first, &update, &after] {
        node.rpc.inject_tx(raw.clone()).await.unwrap();
    }
    crate::consumer_helpers::mine_canonical_block!(node);
    for (raw, preview) in [&first, &update, &after].into_iter().zip(previews) {
        let canonical = api.get_transaction_receipt(keccak256(raw)).await.unwrap().unwrap();
        for field in [
            "l1Fee",
            "l1GasUsed",
            "l1GasPrice",
            "l1BaseFeeScalar",
            "l1BlobBaseFeeScalar",
            "tokenRatio",
        ] {
            assert_eq!(preview[field], canonical[field], "receipt field {field}");
        }
    }
}

/// State and EVM block fields must describe the same pending snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn pending_execution_uses_the_overlay_block_environment() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    let mut slice = FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1)]).build();
    let base = slice.base.as_mut().unwrap();
    base.fee_recipient = Address::repeat_byte(0x11);
    base.prev_randao = B256::repeat_byte(0x22);
    base.base_fee_per_gas = U256::from(123);
    harness.send(slice).await;
    let header = harness.pending().expect("overlay").latest_header();
    // NUMBER, TIMESTAMP, GASLIMIT, COINBASE, PREVRANDAO, BASEFEE, BLOCKHASH(number-1).
    let state = probe_override(
        "0x43600052426020524560405241606052446080524860a052600143034060c05260e06000f3",
    );
    // A nonzero legacy gas price keeps BASEFEE; it may not be below the base fee (123).
    let request = serde_json::json!({ "from": test_sender(), "to": LOGGER, "gasPrice": "0x7b" });
    let result = api
        .call(request.clone(), Some(BlockNumberOrTag::Pending.into()), Some(state.clone()), None)
        .await
        .expect("probe call");
    let words: Vec<_> =
        result.as_chunks::<32>().0.iter().map(|w| U256::from_be_bytes(*w)).collect();
    assert_eq!(
        words,
        vec![
            U256::from(header.number),
            U256::from(header.timestamp),
            U256::from(header.gas_limit),
            U256::from_be_slice(header.beneficiary.as_slice()),
            U256::from_be_slice(header.mix_hash.as_slice()),
            U256::from(123),
            U256::from_be_slice(header.parent_hash.as_slice()),
        ]
    );
    let user = BlockOverrides {
        number: Some(U256::from(99)),
        time: Some(header.timestamp + 10),
        ..Default::default()
    };
    let result = api
        .call(request, Some(BlockNumberOrTag::Pending.into()), Some(state), Some(Box::new(user)))
        .await
        .expect("user block overrides");
    assert_eq!(U256::from_be_slice(&result[..32]), U256::from(99));
    assert_eq!(U256::from_be_slice(&result[32..64]), U256::from(header.timestamp + 10));
}

/// Gas estimation must follow the pending contract's NUMBER-dependent branch.
#[tokio::test(flavor = "multi_thread")]
async fn pending_estimation_uses_the_overlay_block_number() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    overlay_with_user_call!(harness);
    // Revert unless NUMBER == 1.
    let state = probe_override("0x43600114600c5760006000fd5b00");
    let request = serde_json::json!({ "to": LOGGER });
    let gas = api
        .estimate_gas(
            request.clone(),
            Some(BlockNumberOrTag::Pending.into()),
            Some(state.clone()),
            None,
        )
        .await
        .expect("pending NUMBER is 1");
    assert!(gas >= U256::from(21_000));
    assert!(
        api.estimate_gas(request, Some(BlockNumberOrTag::Latest.into()), Some(state), None)
            .await
            .is_err()
    );
}

/// Pending total-fee estimates work with no consumer snapshot or pending provider block.
#[tokio::test(flavor = "multi_thread")]
async fn pending_total_fee_falls_back_without_a_preview() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};
    use reth_chainspec::EthChainSpec;
    let mut genesis = crate::consumer_helpers::flashblocks_test_chain_spec().genesis().clone();
    genesis.alloc.insert(
        GAS_ORACLE_CONTRACT,
        alloy_genesis::GenesisAccount {
            storage: Some([(B256::from(TOKEN_RATIO_SLOT), B256::from(U256::from(500)))].into()),
            ..Default::default()
        },
    );
    let spec = std::sync::Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis));
    let (harness, mut node) = launch_flashblocks_consumer!(3, 3, spec);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let request = serde_json::json!({
        "from": test_sender(), "to": Address::repeat_byte(0x77), "gasPrice": "0x1"
    });
    let latest = api
        .estimate_total_fee(
            serde_json::from_value(request.clone()).unwrap(),
            Some(BlockNumberOrTag::Latest.into()),
        )
        .await
        .unwrap();
    assert_eq!(latest, U256::from(21_000));
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(request.clone()).unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("pending without a consumer snapshot"),
        latest
    );
    // The node's registered Mantle RPC has no attached consumer overlay either.
    let total: U256 = node
        .inner
        .rpc_server_handle()
        .http_client()
        .unwrap()
        .request("eth_estimateTotalFee", (request.clone(), "pending"))
        .await
        .expect("registered RPC without a consumer overlay");
    assert_eq!(total, latest);
    crate::consumer_helpers::mine_canonical_block!(node);
    let latest = api
        .estimate_total_fee(
            serde_json::from_value(request.clone()).unwrap(),
            Some(BlockNumberOrTag::Latest.into()),
        )
        .await
        .unwrap();
    assert!(latest > U256::from(21_000), "the canonical L1 fee must be nonzero");
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(request).unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("fallback with canonical L1 fee parameters"),
        latest
    );
}

/// A provider pending block remains usable when local pending construction is disabled.
#[tokio::test(flavor = "multi_thread")]
async fn pending_total_fee_uses_actual_pending_when_local_pending_is_disabled() {
    use reth_provider::BlockReader;
    let (mut node, client, _, _) = mantle_reth_integration_tests::launch_mantle_node!(
        crate::consumer_helpers::flashblocks_test_chain_spec(),
        mantle_reth_cli::node::MantleNode::default(),
        crate::consumer_helpers::flashblocks_payload_attributes,
        persist_each_block = false,
        rpc_pending_block = "none".parse().unwrap()
    )
    .await;
    let init = "600e600c600039600e6000f343600114600c5760006000fd5b00".parse().unwrap();
    node.rpc.inject_tx(signed_deploy(0, init).await).await.unwrap();
    // Built, not submitted: the node hands its own build to the engine, which is
    // what sets the provider's pending block. A `newPayload` from the test would
    // race that hand-off, and the engine skips a block it already holds.
    node.new_payload().await.expect("build without canonicalizing");
    let mut pending = None;
    for _ in 0..100 {
        pending = node.inner.provider.pending_block().unwrap();
        if pending.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(pending.expect("real provider pending").header().number, 1);
    let request = serde_json::json!({
        "from": test_sender(), "to": test_sender().create(0), "gasPrice": "0x1"
    });
    let pending: U256 = client
        .request("eth_estimateTotalFee", (request.clone(), "pending"))
        .await
        .expect("estimate against the actual pending deployment and NUMBER");
    assert!(pending > U256::from(21_000), "pending contract must execute");
    let latest: U256 = client.request("eth_estimateTotalFee", (request, "latest")).await.unwrap();
    assert_eq!(latest, U256::from(21_000), "deployment is not canonical");
}

/// Deployed preview code must execute using its own block's NUMBER.
#[tokio::test(flavor = "multi_thread")]
async fn pending_total_fee_uses_preview_code_and_block_environment() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    // Runtime reverts unless NUMBER == 1. This contract exists only in the preview.
    let init = "600e600c600039600e6000f343600114600c5760006000fd5b00".parse().unwrap();
    let mut slice = FlashblockBuilder::new(1, 0)
        .transactions(vec![l1_info_deposit(1), signed_deploy(0, init).await])
        .build();
    slice.base.as_mut().unwrap().base_fee_per_gas = U256::from(123);
    harness.send(slice).await;
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let request = serde_json::json!({
        "from": test_sender(), "to": test_sender().create(0), "gasPrice": "0x1"
    });
    // A legacy gas price may not be below the preview's base fee (123).
    let pending_request = serde_json::json!({
        "from": test_sender(), "to": test_sender().create(0), "gasPrice": "0x7b"
    });
    let gas = eth_api!(node, harness)
        .estimate_gas(pending_request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
        .await
        .expect("existing pending gas estimator");
    assert!(gas > U256::from(21_000), "the deployed contract must actually run");
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(pending_request).unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("total fee at preview state and NUMBER"),
        gas * U256::from(123)
    );
    let dynamic_fee = serde_json::json!({
        "from": test_sender(), "to": test_sender().create(0),
        "maxFeePerGas": "0x3e8", "maxPriorityFeePerGas": "0x0"
    });
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(dynamic_fee).unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("preview base fee"),
        gas * U256::from(123)
    );
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(request).unwrap(),
            Some(BlockNumberOrTag::Latest.into()),
        )
        .await
        .unwrap(),
        U256::from(21_000),
        "latest still sees an undeployed address"
    );
}

/// L1 attributes come from the preview tip and tokenRatio from its post-state.
#[tokio::test(flavor = "multi_thread")]
async fn pending_total_fee_tracks_ratio_and_fee_parameters_across_slices() {
    use alloy_network::eip2718::{Decodable2718, Encodable2718};
    use mantle_reth_flashblocks::{PendingExecutionContext, PendingStateOverrides};
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};
    use reth_chainspec::EthChainSpec;
    use reth_provider::BlockNumReader;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug)]
    struct AdvancingPreview {
        first: PendingExecutionContext,
        next: PendingExecutionContext,
        reads: AtomicUsize,
    }
    impl PendingStateOverrides for AdvancingPreview {
        fn pending_execution_context(
            &self,
            _canonical_head: &dyn Fn() -> Option<(
                alloy_primitives::BlockNumber,
                alloy_primitives::B256,
            )>,
        ) -> Option<PendingExecutionContext> {
            Some(if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                self.first.clone()
            } else {
                self.next.clone()
            })
        }
    }

    fn fee_deposit(origin: u64, scalar: u32, constant: u64, l1_base_fee: u64) -> Bytes {
        let raw = l1_info_deposit(origin);
        let op_alloy_consensus::OpTxEnvelope::Deposit(tx) =
            op_alloy_consensus::OpTxEnvelope::decode_2718(&mut raw.as_ref()).unwrap()
        else {
            panic!("L1 attributes must be a deposit")
        };
        let mut tx = tx.inner().clone();
        let mut input = tx.input.to_vec();
        input[36..68].copy_from_slice(&U256::from(l1_base_fee).to_be_bytes::<32>());
        input[164..168].copy_from_slice(&scalar.to_be_bytes());
        input[168..176].copy_from_slice(&constant.to_be_bytes());
        tx.input = input.into();
        tx.encoded_2718().into()
    }

    let mut genesis = crate::consumer_helpers::flashblocks_test_chain_spec().genesis().clone();
    genesis.alloc.insert(
        GAS_ORACLE_CONTRACT,
        alloy_genesis::GenesisAccount {
            code: Some("0x6102bc60005500".parse().unwrap()), // slot 0 = 700
            storage: Some([(B256::from(TOKEN_RATIO_SLOT), B256::from(U256::from(500)))].into()),
            ..Default::default()
        },
    );
    let poor_sender = Address::repeat_byte(0x66);
    genesis.alloc.insert(
        poor_sender,
        alloy_genesis::GenesisAccount { balance: U256::from(1_000_000), ..Default::default() },
    );
    let spec = std::sync::Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis));
    let (harness, node) = launch_flashblocks_consumer!(3, 3, spec);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let request = serde_json::json!({ "from": test_sender(), "to": Address::repeat_byte(0x77), "gasPrice": "0x1" });
    let estimate = || {
        api.estimate_total_fee(
            serde_json::from_value(request.clone()).unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
    };
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![fee_deposit(1, 2, 7, 1_000_000_000)])
                .build(),
        )
        .await;
    let first = estimate().await.expect("first preview fee");
    let captured = harness
        .state()
        .pending_execution_context(&|| {
            node.inner.provider.chain_info().ok().map(|head| (head.best_number, head.best_hash))
        })
        .unwrap();
    // Transfer costs exactly 21,000 gas; operator fee = 21,000 * 2 * 100 + 7.
    let fixed = U256::from(21_000 + 4_200_007);
    assert!(first > fixed, "nonzero L1 fee must be included");
    let error = api
        .estimate_total_fee(
            serde_json::from_value(serde_json::json!({
                "from": poor_sender, "to": Address::repeat_byte(0x77), "gasPrice": "0x1"
            }))
            .unwrap(),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect_err("L2 gas alone is affordable, but operator fee is not");
    assert!(error.message().contains("insufficient funds"), "{error}");
    harness
        .send(
            FlashblockBuilder::new(1, 1)
                .prev(1, 0)
                .transactions(vec![signed_call(0, GAS_ORACLE_CONTRACT, U256::ZERO).await])
                .build(),
        )
        .await;
    let updated = estimate().await.expect("updated preview ratio");
    assert_eq!(
        (first - fixed) * U256::from(700),
        (updated - fixed) * U256::from(500),
        "L1 fee must follow the preview's updated tokenRatio"
    );
    assert!(updated > first);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 1)
                .transactions(vec![fee_deposit(2, 3, 11, 2_000_000_000)])
                .build(),
        )
        .await;
    let next = estimate().await.expect("next preview block's fee parameters");
    assert_eq!(
        next - U256::from(21_000 + 6_300_011),
        (updated - fixed) * U256::from(2),
        "latest preview L1 base fee and operator parameters must replace the preceding block's"
    );
    // The source offers a different real snapshot on the second read. A request
    // must retain its first capture for both gas estimation and fee parameters.
    let advancing = Arc::new(AdvancingPreview {
        first: captured,
        next: harness
            .state()
            .pending_execution_context(&|| {
                node.inner.provider.chain_info().ok().map(|head| (head.best_number, head.best_hash))
            })
            .unwrap(),
        reads: AtomicUsize::new(0),
    });
    let captured_api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(advancing.clone()));
    assert_eq!(
        captured_api
            .estimate_total_fee(
                serde_json::from_value(request.clone()).unwrap(),
                Some(BlockNumberOrTag::Pending.into()),
            )
            .await
            .expect("captured snapshot after newer slices"),
        first
    );
    assert_eq!(advancing.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        api.estimate_total_fee(
            serde_json::from_value(request).unwrap(),
            Some(BlockNumberOrTag::Latest.into()),
        )
        .await
        .unwrap(),
        U256::from(21_000),
        "preview must not affect canonical estimates"
    );
}

/// Without a provider pending block, the simulator must use the consumer snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn pending_simulation_starts_after_the_overlay_tip() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    overlay_with_user_call!(harness);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    // Return NUMBER, TIMESTAMP and the overlay-funded LOGGER balance.
    let state = probe_override("0x43600052426020524760405260606000f3");
    let result = api
        .simulate_v1(
            serde_json::json!({
                "blockStateCalls": [{ "stateOverrides": state, "calls": [{ "to": LOGGER }] }]
            }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("pending simulation");
    assert_eq!(result[0]["number"], "0x2");
    let output: Bytes =
        serde_json::from_value(result[0]["calls"][0]["returnData"].clone()).expect("return data");
    assert_eq!(U256::from_be_slice(&output[..32]), U256::from(2));
    assert_eq!(
        U256::from_be_slice(&output[32..64]),
        U256::from(crate::consumer_helpers::l2_ts(1) + 12),
        "a simulated block steps 12s from the preview, as op-geth steps it"
    );
    assert_eq!(
        U256::from_be_slice(&output[64..96]),
        VALUE,
        "overriding code must preserve the preview balance"
    );
    // A request without overrides sees the same preview balance.
    let balances = api
        .simulate_v1(
            serde_json::json!({
                "blockStateCalls": [{ "calls": [{ "to": LOGGER }] }]
            }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("pending balance simulation");
    let output: Bytes =
        serde_json::from_value(balances[0]["calls"][0]["returnData"].clone()).expect("balance");
    assert_eq!(U256::from_be_slice(&output), VALUE);
    let balances = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{
        "stateOverrides": { format!("{LOGGER:#x}"): { "balance": "0xff" } },
        "calls": [{ "to": LOGGER }]
    }] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("user state overrides");
    let output: Bytes =
        serde_json::from_value(balances[0]["calls"][0]["returnData"].clone()).unwrap();
    assert_eq!(U256::from_be_slice(&output), U256::from(255));
    let canonical = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{
        "calls": [{ "to": LOGGER }]
    }] }),
            Some(BlockNumberOrTag::Latest.into()),
        )
        .await
        .expect("canonical simulation");
    assert_eq!(canonical[0]["number"], "0x1");
    let output: Bytes =
        serde_json::from_value(canonical[0]["calls"][0]["returnData"].clone()).unwrap();
    assert_eq!(U256::from_be_slice(&output), U256::ZERO);
}

/// Pending simulation also works before the first slice and preserves simulated writes.
#[tokio::test(flavor = "multi_thread")]
async fn pending_simulation_falls_back_and_preserves_writes_between_blocks() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let result = api
        .simulate_v1(
            serde_json::json!({
                "blockStateCalls": [{ "calls": [{ "to": LOGGER }] }]
            }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("fallback without a slice");
    assert_eq!(result[0]["number"], "0x1");
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), signed_call(0, SETTER, U256::ZERO).await])
                .build(),
        )
        .await;
    // Write calldata to slot 1 when nonempty; otherwise just read the slot.
    let code = "0x3615600b576000356001555b60015460005260206000f3";
    let user = serde_json::json!({ format!("{SETTER:#x}"): { "code": code } });
    let result = api.simulate_v1(serde_json::json!({ "blockStateCalls": [
        { "stateOverrides": user, "calls": [{ "to": SETTER, "data": format!("{:#066x}", U256::from(9)) }] },
        { "stateOverrides": user, "calls": [{ "to": SETTER }] }
    ] }), Some(BlockNumberOrTag::Pending.into())).await.expect("sequential simulation");
    for block in result.as_array().unwrap() {
        assert_eq!(block["calls"][0]["status"], "0x1");
        let output: Bytes =
            serde_json::from_value(block["calls"][0]["returnData"].clone()).unwrap();
        assert_eq!(
            U256::from_be_slice(&output),
            U256::from(9),
            "the next block must retain simulated storage"
        );
    }
}

/// A two-block preview remains anchored to genesis while executing at its latest header.
#[tokio::test(flavor = "multi_thread")]
async fn pending_execution_and_simulation_follow_a_multi_block_overlay() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    overlay_with_user_call!(harness);
    let published_parent = B256::repeat_byte(0x77);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .parent_hash(published_parent)
                .transactions(vec![l1_info_deposit(2)])
                .build(),
        )
        .await;
    let pending = harness.pending().expect("two-block overlay");
    assert_eq!(pending.earliest_block_number(), 1);
    assert_eq!(pending.latest_block_number(), 2);
    let api = eth_api!(node, harness);
    let result = api
        .call(
            serde_json::json!({ "to": LOGGER }),
            Some(BlockNumberOrTag::Pending.into()),
            Some(probe_override("0x4360005260014060205260406000f3")),
            None,
        )
        .await
        .expect("multi-block call");
    assert_eq!(U256::from_be_slice(&result[..32]), U256::from(2));
    assert_eq!(&result[32..], published_parent.as_slice());
    let user_hash = B256::repeat_byte(0x88);
    let result = api
        .call(
            serde_json::json!({ "to": LOGGER }),
            Some(BlockNumberOrTag::Pending.into()),
            Some(probe_override("0x60014060005260206000f3")),
            Some(Box::new(BlockOverrides {
                block_hash: Some([(1, user_hash)].into()),
                ..Default::default()
            })),
        )
        .await
        .expect("user block hash override");
    assert_eq!(result.as_ref(), user_hash.as_slice());
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let result = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{
        "calls": [{ "to": LOGGER }]
    }] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("multi-block simulation");
    assert_eq!(
        result.as_array().unwrap().len(),
        1,
        "preview blocks are not simulated again as fillers"
    );
    assert_eq!(result[0]["number"], "0x3");
    let output: Bytes =
        serde_json::from_value(result[0]["calls"][0]["returnData"].clone()).unwrap();
    assert_eq!(U256::from_be_slice(&output), VALUE);
}

/// A request can retain its snapshot while canonicalization advances. BLOCKHASH
/// must continue describing that captured preview, including its unsealed tip.
#[tokio::test(flavor = "multi_thread")]
async fn pending_simulation_keeps_captured_block_hashes_after_canonical_advances() {
    use crate::consumer_helpers::mine_canonical_block;
    use mantle_reth_flashblocks::{PendingExecutionContext, PendingStateOverrides};
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    use reth_provider::{BlockHashReader, BlockNumReader, StateProviderFactory};
    #[derive(Debug)]
    struct Captured(PendingExecutionContext);
    impl PendingStateOverrides for Captured {
        fn pending_execution_context(
            &self,
            _canonical_head: &dyn Fn() -> Option<(
                alloy_primitives::BlockNumber,
                alloy_primitives::B256,
            )>,
        ) -> Option<PendingExecutionContext> {
            Some(self.0.clone())
        }
    }
    let (harness, mut node) = launch_flashblocks_consumer!(
        3,
        3,
        crate::consumer_helpers::flashblocks_test_chain_spec(),
        persist_each_block = true
    );
    overlay_with_user_call!(harness);
    let captured = harness
        .state()
        .pending_execution_context(&|| {
            node.inner.provider.chain_info().ok().map(|head| (head.best_number, head.best_hash))
        })
        .expect("captured preview");
    assert_eq!(captured.header.hash(), B256::ZERO, "the preview tip is not sealed");
    let canonical = mine_canonical_block!(node);
    assert_ne!(canonical.hash(), B256::ZERO);
    // Let the engine persist its own block. Writing static files here would
    // race its shutdown flush and append the same header twice.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let persisted = node
                .inner
                .provider
                .state_by_block_hash(captured.base_block.as_block_hash().unwrap())
                .unwrap()
                .block_hash(1)
                .unwrap();
            if persisted == Some(canonical.hash()) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("canonical header persisted by the engine");
    assert_eq!(
        node.inner
            .provider
            .state_by_block_hash(captured.base_block.as_block_hash().unwrap())
            .unwrap()
            .block_hash(1)
            .unwrap(),
        Some(canonical.hash()),
        "the historical provider must expose the persisted canonical hash"
    );
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(std::sync::Arc::new(Captured(captured))));
    let result = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{
        "stateOverrides": probe_override("0x60014060005260206000f3"),
        "calls": [{ "to": LOGGER }]
    }] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("captured simulation");
    let output: Bytes =
        serde_json::from_value(result[0]["calls"][0]["returnData"].clone()).unwrap();
    assert_eq!(
        output.as_ref(),
        B256::ZERO.as_slice(),
        "BLOCKHASH(1) must not change to the newly canonical hash"
    );
    let user_hash = B256::repeat_byte(0x55);
    let result = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{
                "blockOverrides": { "blockHash": { "1": user_hash } },
                "stateOverrides": probe_override("0x60014060005260206000f3"),
                "calls": [{ "to": LOGGER }]
            }] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("user block hash override");
    let output: Bytes =
        serde_json::from_value(result[0]["calls"][0]["returnData"].clone()).unwrap();
    assert_eq!(output.as_ref(), user_hash.as_slice());
}

/// Simulated blocks step 12s from the preview, as they do from a canonical
/// parent, and the empty blocks inserted for a number gap step the same way.
///
/// This used to activate Arsia at block 20 and check that a simulation crossing
/// the activation is rejected. op-evm2 does not execute pre-Arsia blocks, so a
/// pre-Arsia preview cannot be built any more; the rejection is covered by
/// `mantle-reth-rpc-ext`'s `detects_first_and_later_arsia_crossings` and
/// `allows_simulation_without_an_arsia_transition`.
#[tokio::test(flavor = "multi_thread")]
async fn pending_simulation_steps_twelve_seconds_from_the_preview() {
    use crate::consumer_helpers::l2_ts;
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    harness.send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1)]).build()).await;
    assert!(harness.pending().is_some(), "premise: a preview at block 1");
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let result = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [{ "calls": [] }] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("simulate on the preview");
    assert_eq!(result[0]["number"], "0x2");
    assert_eq!(result[0]["timestamp"], format!("{:#x}", l2_ts(13)));
    // Preview 1, fillers 2/3 at +12/+24, requested block 4 at +36.
    let result = api
        .simulate_v1(
            serde_json::json!({ "blockStateCalls": [
                { "blockOverrides": { "number": "0x4" }, "calls": [] }
            ] }),
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect("simulate across a number gap");
    let blocks = result.as_array().expect("simulated blocks");
    let last = blocks.last().expect("at least the requested block");
    assert_eq!(last["number"], "0x4");
    assert_eq!(last["timestamp"], format!("{:#x}", l2_ts(37)));
}

/// Switching to a preview EVM must retain Mantle's additional operator-fee funds check.
#[tokio::test(flavor = "multi_thread")]
async fn pending_estimation_retains_the_arsia_funds_check() {
    use alloy_network::eip2718::{Decodable2718, Encodable2718};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let raw = l1_info_deposit(1);
    let op_alloy_consensus::OpTxEnvelope::Deposit(deposit) =
        op_alloy_consensus::OpTxEnvelope::decode_2718(&mut raw.as_ref()).unwrap()
    else {
        panic!("deposit")
    };
    let mut deposit = deposit.inner().clone();
    let mut data = deposit.input.to_vec();
    data[168..176].copy_from_slice(&1_000_000_000_000u64.to_be_bytes());
    deposit.input = data.into();
    harness
        .send(
            FlashblockBuilder::new(1, 0).transactions(vec![deposit.encoded_2718().into()]).build(),
        )
        .await;
    let api = eth_api!(node, harness);
    let request =
        serde_json::json!({ "from": test_sender(), "to": Address::ZERO, "gasPrice": "0x1" });
    let balance = |value: &str| {
        serde_json::from_value(serde_json::json!({
            format!("{:#x}", test_sender()): { "balance": value }
        }))
        .unwrap()
    };
    let error = api
        .estimate_gas(
            request.clone(),
            Some(BlockNumberOrTag::Pending.into()),
            Some(balance("0xf4240")),
            None,
        )
        .await
        .expect_err("L2 gas is affordable, the operator fee is not");
    assert!(error.message().contains("insufficient funds"), "{error}");
    api.estimate_gas(
        request,
        Some(BlockNumberOrTag::Pending.into()),
        Some(balance("0xde0b6b3a7640000")),
        None,
    )
    .await
    .expect("the user balance override funds all fees");
}

/// `eth_getBlockByNumber("pending")` serves the overlay, and passes `pending`
/// through to the standard implementation when there is none.
#[tokio::test(flavor = "multi_thread")]
async fn get_block_by_number_serves_the_overlay_and_passes_pending_through() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let fallback = api
        .block_by_number(pending_tag(), false)
        .await
        .expect("query succeeds")
        .expect("the standard implementation resolves the tag");
    assert_eq!(
        fallback["number"], "0x0",
        "without an overlay, op-reth resolves `pending` to latest, as op-geth does"
    );

    let tx_hash = overlay_with_user_call!(harness);

    let block = api
        .block_by_number(pending_tag(), false)
        .await
        .expect("query succeeds")
        .expect("the overlay is served");
    assert_eq!(block["number"], "0x1");
    let hashes = block["transactions"].as_array().expect("transaction hashes");
    assert_eq!(hashes.len(), 2, "the L1-attributes deposit and the user call");
    assert_eq!(hashes[1].as_str().expect("hash"), format!("{tx_hash:#x}"));
}

/// `eth_getBlockTransactionCountByNumber("pending")` counts the overlay's tip block.
#[tokio::test(flavor = "multi_thread")]
async fn get_block_transaction_count_counts_the_overlay_tip() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let count = api
        .get_block_transaction_count_by_number(BlockNumberOrTag::Pending)
        .await
        .expect("query succeeds")
        .expect("the overlay is served");
    assert_eq!(count, U256::from(2));
}

/// A transaction that exists only in the overlay is served by hash, with a receipt.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_in_the_overlay_is_served_by_hash_and_has_a_receipt() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let tx_hash = overlay_with_user_call!(harness);

    let transaction = api
        .transaction_by_hash(tx_hash)
        .await
        .expect("query succeeds")
        .expect("the overlay holds the transaction");
    assert_eq!(transaction["hash"].as_str().expect("hash"), format!("{tx_hash:#x}"));
    assert_eq!(transaction["from"].as_str().expect("sender"), format!("{:#x}", test_sender()));

    let receipt = api
        .get_transaction_receipt(tx_hash)
        .await
        .expect("query succeeds")
        .expect("the overlay holds the receipt");
    assert_eq!(receipt["status"], "0x1", "the call must have succeeded");
}

/// A preview transaction the canonical tip has already passed is not served by
/// hash; one in a block still ahead of the tip is.
#[tokio::test(flavor = "multi_thread")]
async fn by_hash_lookups_skip_preview_transactions_the_tip_has_passed() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let first = overlay_with_user_call!(harness);
    let raw = signed_call(1, LOGGER, VALUE).await;
    let second = keccak256(&raw);
    // Block 2 names the block 1 the chain will take, as the sequencer that
    // sealed it would.
    let canonical_one = submit_uncommitted_block!(node);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .parent_hash(canonical_one)
                .transactions(vec![l1_info_deposit(2), raw])
                .build(),
        )
        .await;

    // Canonical block 1 holds only the deposit; the preview still ends at block 2.
    assert_eq!(commit_submitted_block!(node, canonical_one).number, 1);

    assert!(api.transaction_by_hash(first).await.unwrap().is_none());
    assert!(api.get_transaction_receipt(first).await.unwrap().is_none());

    let transaction = api.transaction_by_hash(second).await.unwrap().expect("ahead of the tip");
    assert_eq!(transaction["blockNumber"], "0x2");
    let receipt = api.get_transaction_receipt(second).await.unwrap().expect("ahead of the tip");
    assert_eq!(receipt["blockNumber"], "0x2");
}

/// `eth_getBalance` sees the overlay's transfer under `pending` only.
#[tokio::test(flavor = "multi_thread")]
async fn get_balance_sees_the_overlay_only_under_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let pending =
        api.get_balance(LOGGER, Some(BlockNumberOrTag::Pending.into())).await.expect("query");
    assert_eq!(pending, VALUE);

    let latest =
        api.get_balance(LOGGER, Some(BlockNumberOrTag::Latest.into())).await.expect("query");
    assert_eq!(latest, U256::ZERO, "canonical state is untouched");
}

/// `eth_getTransactionCount` at `pending` reads the overlay's absolute nonce.
#[tokio::test(flavor = "multi_thread")]
async fn get_transaction_count_reads_the_overlay_nonce() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let pending = api
        .get_transaction_count(test_sender(), Some(BlockNumberOrTag::Pending.into()))
        .await
        .expect("query");
    assert_eq!(pending, U256::from(1));

    let latest = api
        .get_transaction_count(test_sender(), Some(BlockNumberOrTag::Latest.into()))
        .await
        .expect("query");
    assert_eq!(latest, U256::ZERO, "canonical state is untouched");
}

/// The pending nonce of a contract the preview created is its absolute nonce,
/// whichever block of the preview wrote it.
#[tokio::test(flavor = "multi_thread")]
async fn pending_nonce_counts_a_created_contract_across_every_block_of_the_preview() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), signed_deploy(0, DEPLOY_INIT_CODE).await])
                .build(),
        )
        .await;
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .transactions(vec![l1_info_deposit(2), signed_call(1, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    let preview = harness.pending().expect("the slices open a preview");
    assert_eq!((preview.earliest_block_number(), preview.latest_block_number()), (1, 2));

    let pending = || Some(BlockNumberOrTag::Pending.into());
    let contract = test_sender().create(0);
    // EIP-161: a new contract starts at 1. It was written in block 1 only.
    assert_eq!(api.get_transaction_count(contract, pending()).await.unwrap(), U256::from(1));
    assert_eq!(api.get_transaction_count(test_sender(), pending()).await.unwrap(), U256::from(2));
    assert_eq!(
        api.get_transaction_count(contract, Some(BlockNumberOrTag::Latest.into())).await.unwrap(),
        U256::ZERO,
    );
}

/// A contract that CREATEs bumps its own nonce, which only the overlay knows.
#[tokio::test(flavor = "multi_thread")]
async fn pending_nonce_counts_creates_made_by_a_contract() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_deploy(0, FACTORY_INIT_CODE).await;
    let tx_hash = keccak256(&raw);
    harness
        .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
        .await;

    let receipt = api.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    assert_eq!(receipt["status"], "0x1");
    let pending = || Some(BlockNumberOrTag::Pending.into());
    let factory = test_sender().create(0);
    // Created at 1, then one CREATE of its own.
    assert_eq!(api.get_transaction_count(factory, pending()).await.unwrap(), U256::from(2));
    // The child is created and destroyed in one transaction, so revm keeps no
    // bundle entry for it: this read takes the canonical fallback, not the
    // destroyed-account branch.
    let child = factory.create(1);
    assert_eq!(api.get_transaction_count(child, pending()).await.unwrap(), U256::ZERO);
}

/// The authority of an EIP-7702 authorization is not the sender, yet its nonce
/// moves.
#[tokio::test(flavor = "multi_thread")]
async fn pending_nonce_bumps_an_eip7702_authority() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let authority = second_signer();
    let auth = signed_authorization(&authority, SETTER, 0);
    let raw = signed_set_code(0, vec![auth]).await;
    let tx_hash = keccak256(&raw);
    harness
        .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
        .await;

    let receipt = api.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    assert_eq!(receipt["status"], "0x1");
    let pending = || Some(BlockNumberOrTag::Pending.into());
    let marker = Bytes::from([&[0xef, 0x01, 0x00][..], SETTER.as_slice()].concat());
    assert_eq!(
        api.get_code(authority.address(), pending()).await.unwrap(),
        marker,
        "the authorization must have taken effect"
    );

    assert_eq!(
        api.get_transaction_count(authority.address(), pending()).await.unwrap(),
        U256::from(1),
    );
    assert_eq!(
        api.get_transaction_count(authority.address(), Some(BlockNumberOrTag::Latest.into()))
            .await
            .unwrap(),
        U256::ZERO,
    );
    assert_eq!(api.get_transaction_count(test_sender(), pending()).await.unwrap(), U256::from(1));
}

/// A sender that authorizes itself is bumped twice: once for the transaction,
/// once for the authorization.
#[tokio::test(flavor = "multi_thread")]
async fn pending_nonce_counts_both_bumps_of_a_self_paid_eip7702_transaction() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let sender = test_signer();
    // The transaction's own nonce bump comes first, so the authorization is
    // checked against nonce 1.
    let auth = signed_authorization(&sender, SETTER, 1);
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), signed_set_code(0, vec![auth]).await])
                .build(),
        )
        .await;

    let pending = || Some(BlockNumberOrTag::Pending.into());
    let marker = Bytes::from([&[0xef, 0x01, 0x00][..], SETTER.as_slice()].concat());
    assert_eq!(
        api.get_code(test_sender(), pending()).await.unwrap(),
        marker,
        "the authorization must have taken effect"
    );
    assert_eq!(api.get_transaction_count(test_sender(), pending()).await.unwrap(), U256::from(2));
}

/// An account the preview never touched keeps its canonical nonce.
#[tokio::test(flavor = "multi_thread")]
async fn pending_nonce_of_an_account_the_preview_never_touched_is_canonical() {
    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    node.rpc.inject_tx(signed_call(0, LOGGER, U256::ZERO).await).await.unwrap();
    crate::consumer_helpers::mine_canonical_block!(node);

    harness.send(base_slice(2)).await;
    let preview = harness.pending().expect("the slice opens a preview");
    assert_eq!(preview.latest_block_number(), 2);
    assert_eq!(preview.get_nonce(test_sender()), None);

    assert_eq!(
        api.get_transaction_count(test_sender(), Some(BlockNumberOrTag::Pending.into()))
            .await
            .unwrap(),
        U256::from(1),
    );
}

/// `eth_getLogs` appends the overlay's logs when the range ends at `pending`.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_appends_the_overlay_when_the_range_ends_at_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let pending_filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Earliest)
        .to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(pending_filter).await.expect("query");
    assert_eq!(logs.len(), 1, "the overlay's call emits one log");
    assert_eq!(logs[0].address(), LOGGER);

    let canonical_filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Earliest)
        .to_block(BlockNumberOrTag::Latest);
    assert!(
        api.get_logs(canonical_filter).await.expect("query").is_empty(),
        "canonical state has no logs"
    );
}

/// `fromBlock: pending` with no `toBlock` ends at `pending`, as in reth: it
/// returns the overlay's logs, the same as an explicit `toBlock: pending`.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_from_pending_without_an_end_ends_at_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    overlay_with_user_call!(harness);

    let filter = Filter::new().address(LOGGER).from_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("query");
    assert_eq!(logs.len(), 1, "the overlay's call emits one log");
    assert_eq!(logs[0].block_number, Some(1));
}

/// A log range starting beyond the preview must not return older logs.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_excludes_the_overlay_before_a_future_start_block() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    overlay_with_user_call!(harness);

    for start in [2, 101] {
        let filter =
            Filter::new().address(LOGGER).from_block(start).to_block(BlockNumberOrTag::Pending);
        assert!(api.get_logs(filter).await.expect("query").is_empty());
    }
    let filter = Filter::new().address(LOGGER).from_block(1).to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("inclusive preview boundary");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].block_number, Some(1));
}

/// A multi-block overlay must respect numeric and `pending` start boundaries.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_filters_older_blocks_from_a_multi_block_overlay() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    overlay_with_user_call!(harness);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .transactions(vec![l1_info_deposit(2), signed_call(1, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    assert_eq!(harness.pending().expect("overlay").latest_block_number(), 2);

    for start in [BlockNumberOrTag::Number(2), BlockNumberOrTag::Pending] {
        let filter =
            Filter::new().address(LOGGER).from_block(start).to_block(BlockNumberOrTag::Pending);
        let logs = api.get_logs(filter).await.expect("query");
        assert_eq!(logs.len(), 1, "only block 2 belongs to this range");
        assert_eq!(logs[0].block_number, Some(2));
    }
    let filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Earliest)
        .to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("full range");
    assert_eq!(logs.iter().map(|log| log.block_number).collect::<Vec<_>>(), vec![Some(1), Some(2)]);
}

/// Resolved start tags apply to retained preview history as well as canonical logs;
/// blocks at or below the tip come from the canonical chain, the rest from the preview.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_resolves_latest_and_takes_settled_blocks_from_canonical() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    for number in 1..=3 {
        let raw = signed_call(number - 1, LOGGER, VALUE).await;
        harness
            .send(
                FlashblockBuilder::new(number, 0)
                    .prev(number - 1, 0)
                    .transactions(vec![l1_info_deposit(number), raw.clone()])
                    .build(),
            )
            .await;
        if number < 3 {
            node.rpc.inject_tx(raw).await.expect("canonical call");
            let block = mine_canonical_block!(node);
            assert_eq!(block.number, number);
        }
    }
    let pending = harness.pending().expect("three-block overlay");
    assert_eq!((pending.earliest_block_number(), pending.latest_block_number()), (1, 3));

    for start in [None, Some(BlockNumberOrTag::Latest), Some(BlockNumberOrTag::Number(2))] {
        let mut filter = Filter::new().address(LOGGER).to_block(BlockNumberOrTag::Pending);
        if let Some(start) = start {
            filter = filter.from_block(start);
        }
        let logs = api.get_logs(filter).await.expect("mixed range");
        assert_eq!(
            logs.iter().map(|log| log.block_number).collect::<Vec<_>>(),
            vec![Some(2), Some(3)],
            "block 1 is below the start and canonical block 2 must appear only once"
        );
    }
    let filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Earliest)
        .to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("complete mixed range");
    assert_eq!(
        logs.iter().map(|log| log.block_number).collect::<Vec<_>>(),
        vec![Some(1), Some(2), Some(3)]
    );
}

/// The response limit covers canonical and preview logs together.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_limits_the_combined_canonical_and_pending_response() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let eth = node.rpc.inner.eth_api().clone();
    let filter = reth_rpc::eth::EthFilter::new(
        eth.clone(),
        reth_rpc_eth_types::EthFilterConfig::default().max_logs_per_response(2),
        reth_tasks::Runtime::test(),
    );
    let api = mantle_reth_flashblocks::EthApiExt::new(
        eth,
        filter,
        std::sync::Arc::clone(harness.state()),
        Some(2),
    );
    for number in 1..=3 {
        let raw = signed_call(number - 1, LOGGER, VALUE).await;
        harness
            .send(
                FlashblockBuilder::new(number, 0)
                    .prev(number - 1, 0)
                    .transactions(vec![l1_info_deposit(number), raw.clone()])
                    .build(),
            )
            .await;
        if number < 3 {
            node.rpc.inject_tx(raw).await.expect("canonical call");
            let block = mine_canonical_block!(node);
            assert_eq!(block.number, number);
        }
    }

    let query = Filter::new().address(LOGGER).from_block(1).to_block(BlockNumberOrTag::Pending);
    let error = api.get_logs(query.clone()).await.expect_err("three logs exceed the limit of two");
    assert_eq!(error.code(), -32602);
    assert!(error.message().contains("range 1-2"), "{error}");
    let logs = api
        .get_logs(query.clone().from_block(2))
        .await
        .expect("combined response exactly at the limit");
    assert_eq!(logs.len(), 2);
    let logs = api.get_logs(query.to_block(2)).await.expect("suggested range fits");
    assert_eq!(logs.len(), 2);
}

/// Preview-only ranges obey the limit while single-block queries remain complete.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_limits_preview_ranges_but_preserves_the_single_block_exception() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), signed_call(0, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .transactions(vec![
                    l1_info_deposit(2),
                    signed_call(1, LOGGER, VALUE).await,
                    signed_call(2, LOGGER, VALUE).await,
                ])
                .build(),
        )
        .await;
    assert_eq!(harness.pending().expect("two-block overlay").latest_block_number(), 2);

    let query = Filter::new().address(LOGGER).from_block(1).to_block(BlockNumberOrTag::Pending);
    for limit in [Some(1), Some(2), Some(3), None] {
        let eth = node.rpc.inner.eth_api().clone();
        let filter = reth_rpc::eth::EthFilter::new(
            eth.clone(),
            reth_rpc_eth_types::EthFilterConfig {
                max_logs_per_response: limit,
                ..Default::default()
            },
            reth_tasks::Runtime::test(),
        );
        let api = mantle_reth_flashblocks::EthApiExt::new(
            eth,
            filter,
            std::sync::Arc::clone(harness.state()),
            limit,
        );
        let result = api.get_logs(query.clone()).await;
        if matches!(limit, Some(1 | 2)) {
            let error = result.expect_err("three logs exceed the limit");
            assert_eq!(error.code(), -32602);
            assert!(error.message().contains("canonical confirmation"), "{error}");
        } else {
            assert_eq!(result.expect("at or below the limit").len(), 3);
        }
        let filtered = api.get_logs(query.clone().address(SETTER)).await.expect("no matching logs");
        assert!(filtered.is_empty());

        let logs = api
            .get_logs(query.clone().from_block(BlockNumberOrTag::Pending))
            .await
            .expect("one preview block is always returned in full");
        assert_eq!(logs.len(), 2);
    }
}

/// A preview the chain has passed no longer shapes `eth_getLogs`: the range is
/// answered from the canonical chain alone.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_with_a_stale_preview_returns_the_latest_canonical_logs() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw0 = signed_call(0, LOGGER, VALUE).await;
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), raw0.clone()])
                .build(),
        )
        .await;
    node.rpc.inject_tx(raw0).await.expect("canonical call");
    assert_eq!(mine_canonical_block!(node).number, 1);
    node.rpc.inject_tx(signed_call(1, LOGGER, VALUE).await).await.expect("canonical call");
    assert_eq!(mine_canonical_block!(node).number, 2);
    assert_eq!(harness.pending().expect("stale preview").latest_block_number(), 1);

    let blocks = |logs: Vec<Log>| logs.iter().map(|log| log.block_number).collect::<Vec<_>>();
    let filter = Filter::new().address(LOGGER).to_block(BlockNumberOrTag::Pending);
    let latest = api.get_logs(filter.clone().from_block(BlockNumberOrTag::Latest)).await.unwrap();
    assert_eq!(blocks(latest), vec![Some(2)]);
    let from_pending = api.get_logs(filter.clone().from_block(BlockNumberOrTag::Pending)).await;
    assert_eq!(
        blocks(from_pending.unwrap()),
        vec![Some(2)],
        "answered by the standard implementation, not the stale preview"
    );
    let earliest = api.get_logs(filter.from_block(BlockNumberOrTag::Earliest)).await.unwrap();
    assert_eq!(blocks(earliest), vec![Some(1), Some(2)]);
}

/// Preview blocks at or below the tip are never returned from the preview, even
/// when the canonical block holds different transactions.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_takes_blocks_at_or_below_the_tip_from_canonical_only() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);
    // Block 2 names the block 1 the chain will take, as the sequencer that
    // sealed it would.
    let canonical_one = submit_uncommitted_block!(node);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .parent_hash(canonical_one)
                .transactions(vec![l1_info_deposit(2), signed_call(1, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    // Canonical block 1 holds only the deposit; the preview still ends at block 2.
    assert_eq!(commit_submitted_block!(node, canonical_one).number, 1);

    let filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Earliest)
        .to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("query");
    assert_eq!(logs.iter().map(|log| log.block_number).collect::<Vec<_>>(), vec![Some(2)]);
}

/// A code-less account touched by the overlay must not gain code in the overrides.
///
/// REVM pads bytecode for jump-destination analysis, so the execution-time form of
/// empty code is a trailing `STOP`. Serialising that into the pending override makes
/// `EXTCODESIZE` report 1 for a plain wallet, which flips every `isContract()` guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_touched_account_without_code_stays_without_code_in_the_overrides() {
    let (harness, _node) = launch_flashblocks_consumer!(3, 3);

    overlay_with_user_call!(harness);

    let overrides = harness
        .pending()
        .expect("overlay")
        .get_state_overrides()
        .expect("the overlay publishes state overrides");
    let sender = overrides.get(&test_sender()).expect("the sender was touched by the call");

    assert!(
        sender.code.as_ref().is_none_or(|code| code.is_empty()),
        "a wallet must not gain code, got {:?}",
        sender.code,
    );
}

/// `eth_getLogs` at `pending` falls through to the standard implementation with no overlay.
///
/// Without an overlay the override must not answer from an empty snapshot: op-reth
/// resolves `pending` to latest, so the canonical block's logs are the right answer.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_at_pending_without_an_overlay_passes_through() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    node.rpc.inject_tx(raw).await.expect("the pool takes the call");
    mine_canonical_block!(node);

    assert!(harness.pending().is_none(), "no slice was sent, so there is no overlay");

    let filter = Filter::new()
        .address(LOGGER)
        .from_block(BlockNumberOrTag::Pending)
        .to_block(BlockNumberOrTag::Pending);
    let logs = api.get_logs(filter).await.expect("query");

    assert_eq!(logs.len(), 1, "the standard implementation resolves `pending` to latest");
    assert_eq!(logs[0].address(), LOGGER);
}

/// `eth_call` at `pending` executes against the overlay's state overrides.
#[tokio::test(flavor = "multi_thread")]
async fn call_at_pending_executes_against_the_overlay_state() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    // The overlay left `LOGGER`'s code alone, so the call runs canonical code.
    let overrides = harness.pending().expect("overlay").get_state_overrides().expect("overrides");
    assert_eq!(overrides[&LOGGER].code, None, "unchanged code must not ride in the overrides");

    // `LOGGER` returns its own balance, which only the overlay has credited.
    let request = serde_json::json!({ "to": format!("{LOGGER:#x}") });

    let pending = api
        .call(request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
        .await
        .expect("call succeeds");
    assert_eq!(U256::from_be_slice(&pending), VALUE);

    let latest = api
        .call(request, Some(BlockNumberOrTag::Latest.into()), None, None)
        .await
        .expect("call succeeds");
    assert_eq!(U256::from_be_slice(&latest), U256::ZERO);
}

/// A pending call reads the beacon root the pending block's system call wrote.
#[tokio::test(flavor = "multi_thread")]
async fn pending_calls_see_the_beacon_root_of_the_pending_block() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let root = B256::repeat_byte(0xbe);
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .parent_beacon_block_root(root)
                .transactions(vec![l1_info_deposit(1)])
                .build(),
        )
        .await;
    assert!(harness.pending().is_some(), "the slice should open an overlay");

    let timestamp = crate::consumer_helpers::l2_ts(1);
    let request = serde_json::json!({
        "to": format!("{:#x}", alloy_eips::eip4788::BEACON_ROOTS_ADDRESS),
        "data": format!("{:#x}", B256::from(U256::from(timestamp))),
    });

    let pending = api
        .call(request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
        .await
        .expect("the beacon roots contract answers at pending");
    assert_eq!(B256::from_slice(&pending), root);

    // The contract reverts on a timestamp it holds no root for.
    let latest = api.call(request, Some(BlockNumberOrTag::Latest.into()), None, None).await;
    assert!(
        !latest.is_ok_and(|out| out.as_ref() == root.as_slice()),
        "latest must not carry the pending block's root"
    );
}

/// `eth_estimateGas` at `pending` resolves against the overlay, so a sender
/// funded only there can be estimated for.
#[tokio::test(flavor = "multi_thread")]
async fn estimate_gas_at_pending_sees_the_overlay_balance() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let request = serde_json::json!({
        "from": format!("{LOGGER:#x}"),
        "to": format!("{:#x}", Address::ZERO),
        "value": format!("{VALUE:#x}"),
    });

    let gas = api
        .estimate_gas(request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
        .await
        .expect("the overlay funds the sender");
    assert!(gas >= U256::from(21_000), "a plain transfer costs at least the intrinsic gas");

    assert!(
        api.estimate_gas(request, Some(BlockNumberOrTag::Latest.into()), None, None).await.is_err(),
        "canonically the sender cannot cover the transfer"
    );
}

/// The override version of `eth_estimateGas` has to honour `blockOverrides`.
///
/// It once declared three parameters where upstream takes four, so a caller's
/// fourth argument never reached the estimate — no error, just an answer
/// computed against the unmodified block. Pinned with a block gas limit below
/// the intrinsic cost of a transfer, which can only change the outcome if the
/// override arrived.
#[tokio::test(flavor = "multi_thread")]
async fn estimate_gas_honours_a_block_override() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let request = serde_json::json!({
        "from": format!("{LOGGER:#x}"),
        "to": format!("{:#x}", Address::ZERO),
        "value": format!("{VALUE:#x}"),
    });

    // Sanity: without the override the estimate succeeds, so a failure below
    // is the override and not the request.
    api.estimate_gas(request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
        .await
        .expect("premise: the overlay funds this transfer");

    let starved = BlockOverrides { gas_limit: Some(20_000), ..Default::default() };
    assert!(
        api.estimate_gas(
            request,
            Some(BlockNumberOrTag::Pending.into()),
            None,
            Some(Box::new(starved)),
        )
        .await
        .is_err(),
        "a block gas limit under the 21000 intrinsic cost must make the estimate fail; \
         succeeding means the override was dropped on the way in",
    );
}

/// `eth_sendRawTransactionSync` cuts a timeout above the configured one down to
/// it rather than refusing the call.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_accepts_an_overlong_timeout() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    let tx_hash = keccak256(&raw);
    let slice =
        FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw.clone()]).build();

    let announce = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        harness.send(slice).await;
    };
    let (receipt, ()) =
        tokio::join!(api.send_raw_transaction_sync(raw, Some(10 * 60 * 1_000)), announce);

    let receipt = receipt.expect("an overlong timeout is clamped, not refused");
    assert_eq!(receipt["transactionHash"].as_str().expect("hash"), format!("{tx_hash:#x}"));
}

/// `eth_sendRawTransactionSync` returns once the transaction shows up in a slice.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_returns_the_flashblock_receipt() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    let tx_hash = keccak256(&raw);
    let slice =
        FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw.clone()]).build();

    let announce = async {
        // Lands after the call's own lookup, so the broadcast is what answers.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        harness.send(slice).await;
    };
    let (receipt, ()) = tokio::join!(api.send_raw_transaction_sync(raw, None), announce);

    let receipt = receipt.expect("the slice carries the transaction");
    assert_eq!(receipt["transactionHash"].as_str().expect("hash"), format!("{tx_hash:#x}"));
    assert_eq!(receipt["status"], "0x1");
}

/// A transaction the preview already holds when it is sent is answered at
/// once: the preview broadcast has no replay, so waiting for a later slice
/// would time out.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_returns_at_once_when_the_preview_already_holds_it() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    let tx_hash = keccak256(&raw);
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), raw.clone()])
                .build(),
        )
        .await;

    let receipt = api
        .send_raw_transaction_sync(raw, Some(2_000))
        .await
        .expect("the preview already holds it");
    assert_eq!(receipt["transactionHash"].as_str().expect("hash"), format!("{tx_hash:#x}"));
    assert_eq!(receipt["status"], "0x1");
}

/// The lookup right after sending skips a preview receipt in a block the
/// canonical tip has already reached, even while the preview as a whole still
/// leads the tip.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_ignores_a_preview_receipt_the_tip_has_passed() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), raw.clone()])
                .build(),
        )
        .await;
    harness
        .send(
            FlashblockBuilder::new(2, 0).prev(1, 0).transactions(vec![l1_info_deposit(2)]).build(),
        )
        .await;

    // Canonical block 1 holds only the deposit, so the pool still takes nonce 0.
    // The consumer is not told about it, so the preview keeps its block 1 and
    // still leads the tip: only the RPC's block-number filter is under test.
    assert_eq!(mine_canonical_block!(node).number, 1);
    let pending = harness.pending().expect("the consumer was not told about canonical block 1");
    assert_eq!(pending.latest_block_number(), 2);

    let error = api
        .send_raw_transaction_sync(raw, Some(500))
        .await
        .expect_err("the preview's block 1 is behind the tip");
    assert!(error.message().contains("wasn't confirmed"), "unexpected error: {error}");
}

/// A preview broadcast while `eth_sendRawTransactionSync` waits is held to the
/// same rule as the lookup right after sending: a receipt in a block the
/// canonical tip has reached is not an answer, even though the new preview
/// still leads the tip.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_waiting_ignores_a_preview_receipt_the_tip_has_passed() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_call(0, LOGGER, VALUE).await;
    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![l1_info_deposit(1), raw.clone()])
                .build(),
        )
        .await;
    harness
        .send(
            FlashblockBuilder::new(2, 0).prev(1, 0).transactions(vec![l1_info_deposit(2)]).build(),
        )
        .await;

    // Canonical block 1 holds only the deposit; the consumer is not told about it.
    assert_eq!(mine_canonical_block!(node).number, 1);

    let announce = async {
        // Assumed to land after the call's own post-send lookup, so the broadcast is
        // what is judged. If it landed first, the lookup alone would reject the receipt
        // and this test would pass without reaching the waiting branch.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        harness.send(FlashblockBuilder::new(2, 1).prev(2, 0).build()).await;
        let pending = harness.pending().expect("the slice extends the preview");
        assert_eq!((pending.earliest_block_number(), pending.latest_block_number()), (1, 2));
        assert!(pending.get_receipt(keccak256(&raw)).is_some(), "the preview still holds block 1");
    };
    let (result, ()) =
        tokio::join!(api.send_raw_transaction_sync(raw.clone(), Some(1_000)), announce);

    let error = result.expect_err("the broadcast preview's block 1 is behind the tip");
    assert!(error.message().contains("wasn't confirmed"), "unexpected error: {error}");
}

/// Opens an overlay at block 1 whose user transaction calls [`SETTER`], so the
/// overlay — and only the overlay — holds [`SETTER_SLOT`].
macro_rules! overlay_with_storage_write {
    ($harness:expr) => {{
        let raw = signed_call(0, SETTER, U256::ZERO).await;
        $harness
            .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
            .await;
        assert!($harness.pending().is_some(), "the slice should open an overlay");
    }};
}

/// A user code override must retain preview storage for calls and gas estimation.
#[tokio::test(flavor = "multi_thread")]
async fn pending_partial_account_overrides_preserve_preview_storage() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    overlay_with_storage_write!(harness);
    // Read slot 1, revert unless it is 7, then return the value.
    let user: alloy_rpc_types_eth::state::StateOverride =
        serde_json::from_value(serde_json::json!({
            format!("{SETTER:#x}"): { "code": "0x60015480600714600d575f5ffd5b5f5260205ff3" }
        }))
        .unwrap();
    let request = serde_json::json!({ "to": SETTER });
    let result = api
        .call(request.clone(), Some(BlockNumberOrTag::Pending.into()), Some(user.clone()), None)
        .await
        .expect("code overrides must retain the preview storage write");
    assert_eq!(U256::from_be_slice(&result), U256::from(7));
    let gas = api
        .estimate_gas(
            request.clone(),
            Some(BlockNumberOrTag::Pending.into()),
            Some(user.clone()),
            None,
        )
        .await
        .expect("estimation must retain the preview storage write");
    assert!(gas > U256::from(21_000));
    assert!(
        api.call(request, Some(BlockNumberOrTag::Latest.into()), Some(user), None,).await.is_err(),
        "the canonical slot is still zero"
    );
}

/// A user code override in `eth_simulateV1` must retain preview storage.
#[tokio::test(flavor = "multi_thread")]
async fn pending_simulation_partial_account_overrides_preserve_preview_storage() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    overlay_with_storage_write!(harness);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    // Read slot 1, revert unless it is 7, then return the value.
    let request = serde_json::json!({ "blockStateCalls": [{
        "stateOverrides": { format!("{SETTER:#x}"): {
            "code": "0x60015480600714600d575f5ffd5b5f5260205ff3"
        } },
        "calls": [{ "from": test_sender(), "to": SETTER }]
    }] });
    let pending = api
        .simulate_v1(request.clone(), Some(BlockNumberOrTag::Pending.into()))
        .await
        .expect("pending simulation");
    assert_eq!(pending[0]["calls"][0]["status"], "0x1");
    let output: Bytes =
        serde_json::from_value(pending[0]["calls"][0]["returnData"].clone()).expect("return data");
    assert_eq!(U256::from_be_slice(&output), U256::from(SETTER_VALUE));
    let latest = api
        .simulate_v1(request, Some(BlockNumberOrTag::Latest.into()))
        .await
        .expect("latest simulation");
    assert_eq!(latest[0]["calls"][0]["status"], "0x0", "the canonical slot is still zero");
}

/// `eth_getStorageAt` sees the overlay's write under `pending` only.
#[tokio::test(flavor = "multi_thread")]
async fn get_storage_at_sees_the_overlay_only_under_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_storage_write!(harness);

    let pending = api
        .storage_at(SETTER, SETTER_SLOT.into(), Some(BlockNumberOrTag::Pending.into()))
        .await
        .expect("query");
    assert_eq!(pending, B256::with_last_byte(SETTER_VALUE));

    let latest = api
        .storage_at(SETTER, SETTER_SLOT.into(), Some(BlockNumberOrTag::Latest.into()))
        .await
        .expect("query");
    assert_eq!(latest, B256::ZERO, "canonical state is untouched");
}

/// A slot the overlay never wrote falls back to canonical rather than reading
/// `0` off an absent entry — the account is in the overlay, the slot is not.
///
/// Guards the wrong-answer case, not the wiring: canonical holds the same
/// value, so this stays green with the override removed entirely. The wiring
/// proof is `get_storage_at_sees_the_overlay_only_under_pending`.
#[tokio::test(flavor = "multi_thread")]
async fn an_unwritten_slot_of_a_touched_account_falls_back_to_canonical() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_storage_write!(harness);

    let pending = api
        .storage_at(SETTER, SETTER_UNWRITTEN_SLOT.into(), Some(BlockNumberOrTag::Pending.into()))
        .await
        .expect("query");

    assert_eq!(
        pending,
        B256::with_last_byte(SETTER_UNWRITTEN_VALUE),
        "the overlay never wrote this slot, so canonical's value stands",
    );
}

/// `eth_getCode` at `pending` serves a contract that exists only in the overlay.
#[tokio::test(flavor = "multi_thread")]
async fn get_code_serves_a_contract_the_overlay_deployed() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_deploy(0, DEPLOY_INIT_CODE).await;
    harness
        .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
        .await;
    assert!(harness.pending().is_some(), "the slice should open an overlay");

    let deployed = test_sender().create(0);

    let pending =
        api.get_code(deployed, Some(BlockNumberOrTag::Pending.into())).await.expect("query");
    assert_eq!(pending, DEPLOYED_RUNTIME);

    let latest =
        api.get_code(deployed, Some(BlockNumberOrTag::Latest.into())).await.expect("query");
    assert_eq!(latest, Bytes::new(), "canonical state has no such contract");
}

/// Init code of a factory: CREATEs a child, then CALLs it. The child writes
/// slot 1 and deploys `ADDRESS SELFDESTRUCT`, so it destroys itself in the
/// transaction that created it.
const FACTORY_INIT_CODE: Bytes = bytes!(
    "6f60076001556130ff6000526002601ef3600052601060106000f060006000600060006000855af1505000"
);

/// A contract destroyed in its creating transaction is an empty account in the
/// pending view, and a later transaction touching the address leaves it usable
/// by `eth_call` (a storage replacement never sits beside a storage diff).
#[tokio::test(flavor = "multi_thread")]
async fn a_contract_destroyed_in_its_creating_transaction_is_empty_at_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let raw = signed_deploy(0, FACTORY_INIT_CODE).await;
    let tx_hash = keccak256(&raw);
    harness
        .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
        .await;
    let receipt = api.get_transaction_receipt(tx_hash).await.unwrap().unwrap();
    assert_eq!(receipt["status"], "0x1");

    let child = test_sender().create(0).create(1);
    // PUSH20 child EXTCODEHASH PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let probe =
        probe_override(&format!("0x73{}3f60005260206000f3", alloy_primitives::hex::encode(child)));
    let hash = api
        .call(
            serde_json::json!({ "to": LOGGER }),
            Some(BlockNumberOrTag::Pending.into()),
            Some(probe.clone()),
            None,
        )
        .await
        .expect("probe call");
    assert_eq!(B256::from_slice(&hash), B256::ZERO, "a destroyed account is empty");

    harness
        .send(
            FlashblockBuilder::new(1, 1)
                .prev(1, 0)
                .transactions(vec![signed_call(1, child, U256::from(1)).await])
                .build(),
        )
        .await;
    let hash = api
        .call(
            serde_json::json!({ "to": LOGGER }),
            Some(BlockNumberOrTag::Pending.into()),
            Some(probe),
            None,
        )
        .await
        .expect("the overrides must still be accepted by the evm");
    assert_eq!(B256::from_slice(&hash), keccak256([]), "funded, no code");
}

/// A wallet the overlay touched must still report no code.
///
/// Guards the same REVM-padding trap as
/// `a_touched_account_without_code_stays_without_code_in_the_overrides`, one
/// layer further out: there the padding would be written into the override,
/// here it would be served straight to a client by `eth_getCode`. Canonical
/// agrees with the overlay here, so this cannot fail on a missing override —
/// only on a wrong one.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_touched_by_the_overlay_still_has_no_code_at_pending() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    overlay_with_user_call!(harness);

    let pending =
        api.get_code(test_sender(), Some(BlockNumberOrTag::Pending.into())).await.expect("query");
    assert_eq!(pending, Bytes::new());
}

/// Reads a hex-quantity field off a JSON-RPC object.
fn hex_u64(value: &serde_json::Value) -> u64 {
    let text = value.as_str().expect("a hex quantity");
    u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("a hex quantity")
}

/// A gap mid-block tears the overlay down whole: nothing it held is served any
/// more, and `pending` goes back to meaning `latest`.
///
/// The consumer cannot tell what the missing slices did, so a receipt or a
/// transaction from the torn overlay would be an answer with nothing behind it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gap_mid_block_leaves_no_orphan_receipt_and_pending_falls_back_to_latest() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let tx_hash = overlay_with_user_call!(harness);
    api.get_transaction_receipt(tx_hash)
        .await
        .expect("query succeeds")
        .expect("premise: the overlay serves the receipt before the gap");

    // Index 3 straight after index 0: the slices in between never arrived.
    harness.send(FlashblockBuilder::new(1, 3).prev(1, 0).build()).await;
    assert!(harness.pending().is_none(), "a skipped index clears the overlay");

    assert!(
        api.get_transaction_receipt(tx_hash).await.expect("query succeeds").is_none(),
        "a receipt from the torn overlay must not survive it",
    );
    assert!(
        api.transaction_by_hash(tx_hash).await.expect("query succeeds").is_none(),
        "nor the transaction",
    );
    let block = api
        .block_by_number(pending_tag(), false)
        .await
        .expect("query succeeds")
        .expect("the standard implementation resolves the tag");
    assert_eq!(block["number"], "0x0", "with the overlay gone, `pending` is `latest` again");
}

/// A transaction that reverts is still a transaction the block holds: its
/// receipt reports status 0 and its nonce is spent.
///
/// Only an invalid transaction fails a slice; a revert is an outcome the EVM
/// produced and the sequencer sealed.
#[tokio::test(flavor = "multi_thread")]
async fn a_reverted_transaction_in_the_overlay_has_a_status_zero_receipt() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    // Init code `PUSH0 PUSH0 REVERT`: the deployment reverts at once.
    let raw = signed_deploy(0, Bytes::from_static(&[0x5f, 0x5f, 0xfd])).await;
    let tx_hash = keccak256(&raw);
    harness
        .send(FlashblockBuilder::new(1, 0).transactions(vec![l1_info_deposit(1), raw]).build())
        .await;
    assert!(harness.pending().is_some(), "a revert must not fail the slice");

    let receipt = api
        .get_transaction_receipt(tx_hash)
        .await
        .expect("query succeeds")
        .expect("a reverted transaction still has a receipt");
    assert_eq!(receipt["status"], "0x0", "the revert must be reported, not papered over");
    assert!(hex_u64(&receipt["gasUsed"]) > 0, "a revert still burns gas");

    let block = api
        .block_by_number(pending_tag(), false)
        .await
        .expect("query succeeds")
        .expect("the overlay is served");
    let hashes = block["transactions"].as_array().expect("transaction hashes");
    assert_eq!(hashes.len(), 2, "the deposit and the reverted deployment are both in the block");
    assert_eq!(hashes[1].as_str().expect("hash"), format!("{tx_hash:#x}"));

    let nonce = api
        .get_transaction_count(test_sender(), Some(BlockNumberOrTag::Pending.into()))
        .await
        .expect("query");
    assert_eq!(nonce, U256::from(1), "a reverted transaction still spends its nonce");
}

/// Receipt positions are block-global, so a transaction in a later slice
/// continues from where the earlier slices left off: its index, its
/// cumulative gas and its logs' indices all carry the earlier slices' totals.
///
/// Each slice executes on its own, so the offsets have to be handed across
/// explicitly; without that, every slice would report positions from zero.
#[tokio::test(flavor = "multi_thread")]
async fn receipt_positions_continue_across_slices() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);

    let first_hash = overlay_with_user_call!(harness);
    let second = signed_call(1, LOGGER, VALUE).await;
    let second_hash = keccak256(&second);
    harness.send(FlashblockBuilder::new(1, 1).prev(1, 0).transactions(vec![second]).build()).await;
    assert!(harness.pending().is_some(), "the second slice extends the overlay");

    let receipt = |hash| {
        let api = &api;
        async move {
            api.get_transaction_receipt(hash)
                .await
                .expect("query succeeds")
                .expect("the overlay holds the receipt")
        }
    };
    let first = receipt(first_hash).await;
    let second = receipt(second_hash).await;

    assert_eq!(first["blockNumber"], "0x1");
    assert_eq!(second["blockNumber"], "0x1");
    // The L1-attributes deposit is index 0, so the first user call is 1.
    assert_eq!(hex_u64(&first["transactionIndex"]), 1);
    assert_eq!(
        hex_u64(&second["transactionIndex"]),
        2,
        "the second slice's transaction follows the first slice's, not index 0 again",
    );
    assert_eq!(
        hex_u64(&second["cumulativeGasUsed"]),
        hex_u64(&first["cumulativeGasUsed"]) + hex_u64(&second["gasUsed"]),
        "cumulative gas carries the earlier slice's total",
    );
    let log_index = |receipt: &serde_json::Value| {
        let logs = receipt["logs"].as_array().expect("logs");
        assert_eq!(logs.len(), 1, "each call to LOGGER emits one log");
        hex_u64(&logs[0]["logIndex"])
    };
    assert_eq!(log_index(&first), 0);
    assert_eq!(log_index(&second), 1, "log indices are block-global too");
}

/// Once the canonical tip has caught up with the preview, every pending read
/// answers from `latest` instead of the stale preview.
///
/// The harness never delivers the canonical notification, so the preview stays
/// published, which is the window a real node has between a block landing and
/// the consumer noticing.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_preview_answers_pending_reads_from_latest() {
    use crate::consumer_helpers::mine_canonical_block;

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    let pending = || Some(BlockNumberOrTag::Pending.into());

    harness
        .send(
            FlashblockBuilder::new(1, 0)
                .transactions(vec![
                    l1_info_deposit(1),
                    signed_deploy(0, DEPLOY_INIT_CODE).await,
                    signed_call(1, SETTER, U256::ZERO).await,
                    signed_call(2, LOGGER, VALUE).await,
                ])
                .build(),
        )
        .await;
    assert_eq!(api.get_balance(LOGGER, pending()).await.unwrap(), VALUE);
    assert_eq!(
        api.get_block_transaction_count_by_number(BlockNumberOrTag::Pending).await.unwrap(),
        Some(U256::from(4))
    );

    let request = serde_json::json!({
        "from": format!("{LOGGER:#x}"),
        "to": format!("{:#x}", Address::ZERO),
        "value": format!("{VALUE:#x}"),
    });
    let called = api
        .call(serde_json::json!({ "to": format!("{LOGGER:#x}") }), pending(), None, None)
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&called), VALUE, "call on the live preview");
    api.estimate_gas(request.clone(), pending(), None, None)
        .await
        .expect("estimate_gas on the live preview");

    let canonical = mine_canonical_block!(node);
    assert_eq!(canonical.number, 1);
    assert!(harness.pending().is_some(), "the preview is still published");

    let block = api.block_by_number(pending_tag(), false).await.unwrap().expect("a block");
    assert_eq!(block["hash"], format!("{:#x}", canonical.hash()), "block_by_number");
    assert_eq!(
        api.get_block_transaction_count_by_number(BlockNumberOrTag::Pending).await.unwrap(),
        Some(U256::from(1)),
        "get_block_transaction_count_by_number"
    );
    assert_eq!(api.get_balance(LOGGER, pending()).await.unwrap(), U256::ZERO, "get_balance");
    assert_eq!(
        api.get_code(test_sender().create(0), pending()).await.unwrap(),
        Bytes::new(),
        "get_code"
    );
    assert_eq!(
        api.storage_at(SETTER, SETTER_SLOT.into(), pending()).await.unwrap(),
        B256::ZERO,
        "storage_at"
    );
    assert_eq!(
        api.get_transaction_count(test_sender(), pending()).await.unwrap(),
        U256::ZERO,
        "get_transaction_count"
    );
    let called = api
        .call(serde_json::json!({ "to": format!("{LOGGER:#x}") }), pending(), None, None)
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&called), U256::ZERO, "call");
    let err = api
        .estimate_gas(request, pending(), None, None)
        .await
        .expect_err("estimate_gas: canonically the sender cannot cover the transfer");
    let message = err.message().to_lowercase();
    assert!(
        message.contains("outoffunds") || message.contains("insufficient funds"),
        "estimate_gas: unexpected error: {err}"
    );
}

/// A preview whose first block is already canonical but whose last block is
/// still ahead of the tip keeps serving `pending`.
#[tokio::test(flavor = "multi_thread")]
async fn a_preview_that_still_leads_keeps_serving_after_its_first_block_is_canonical() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    let pending = || Some(BlockNumberOrTag::Pending.into());

    overlay_with_user_call!(harness);
    // Block 2 names the block 1 the chain will take, as the sequencer that
    // sealed it would.
    node.rpc.inject_tx(signed_call(0, LOGGER, VALUE).await).await.expect("canonical call");
    let canonical_one = submit_uncommitted_block!(node);
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 0)
                .parent_hash(canonical_one)
                .transactions(vec![l1_info_deposit(2), signed_call(1, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    let preview = harness.pending().expect("two-block preview");
    assert_eq!((preview.earliest_block_number(), preview.latest_block_number()), (1, 2));

    assert_eq!(commit_submitted_block!(node, canonical_one).number, 1);

    assert_eq!(api.get_balance(LOGGER, pending()).await.unwrap(), VALUE * U256::from(2), "balance");
    let block = api.block_by_number(pending_tag(), false).await.unwrap().expect("a block");
    assert_eq!(block["number"], "0x2", "block number");
    assert_eq!(
        api.get_transaction_count(test_sender(), pending()).await.unwrap(),
        U256::from(2),
        "nonce"
    );
}

/// A preview built on a block the chain has since replaced at the same height
/// is stale, though it still leads the tip by number.
///
/// The harness never delivers the canonical notifications, so the preview stays
/// published across the reorg — the window a real node has before the consumer
/// processes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_preview_on_a_replaced_parent_answers_pending_reads_from_latest() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let api = eth_api!(node, harness);
    let pending = || Some(BlockNumberOrTag::Pending.into());

    // Two blocks at height 1; the preview is built on the first.
    let built_on = submit_uncommitted_block!(node);
    let replacement = submit_uncommitted_block!(node);
    assert_ne!(built_on, replacement);
    commit_submitted_block!(node, built_on);

    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .transactions(vec![l1_info_deposit(2), signed_call(0, LOGGER, VALUE).await])
                .build(),
        )
        .await;
    let preview = harness.pending().expect("a preview on block 1");
    assert_eq!(preview.parent_hash(), built_on, "premise: built on the first block 1");
    assert_eq!(api.get_balance(LOGGER, pending()).await.unwrap(), VALUE, "premise: served");

    // The chain switches to the other block 1; the consumer is not told.
    let head = commit_submitted_block!(node, replacement);
    assert_eq!(head.number, 1);
    assert!(harness.pending().is_some(), "the preview is still published");

    let block = api.block_by_number(pending_tag(), false).await.unwrap().expect("a block");
    assert_eq!(block["hash"], format!("{replacement:#x}"), "block_by_number");
    assert_eq!(api.get_balance(LOGGER, pending()).await.unwrap(), U256::ZERO, "get_balance");
    let called = api
        .call(serde_json::json!({ "to": format!("{LOGGER:#x}") }), pending(), None, None)
        .await
        .unwrap();
    assert_eq!(U256::from_be_slice(&called), U256::ZERO, "call");
}

/// Once the canonical tip has caught up with the preview, the Mantle RPC
/// extension answers pending simulation and fee estimates from `latest`.
#[tokio::test(flavor = "multi_thread")]
async fn mantle_pending_reads_fall_back_to_latest_when_the_preview_is_stale() {
    use crate::consumer_helpers::mine_canonical_block;
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    overlay_with_storage_write!(harness);
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));

    let request = serde_json::json!({ "from": test_sender(), "to": SETTER, "gasPrice": "0x1" });
    let fee = |tag: BlockNumberOrTag| {
        let api = &api;
        let request = request.clone();
        async move {
            api.estimate_total_fee(serde_json::from_value(request).unwrap(), Some(tag.into()))
                .await
                .expect("total fee")
        }
    };
    let simulated_gas = |tag: BlockNumberOrTag| {
        let api = &api;
        async move {
            let result = api
                .simulate_v1(
                    serde_json::json!({ "blockStateCalls": [{
                        "calls": [{ "from": test_sender(), "to": SETTER }]
                    }] }),
                    Some(tag.into()),
                )
                .await
                .expect("simulation");
            result[0]["calls"][0]["gasUsed"].clone()
        }
    };

    // Premise: the preview's storage write makes the two answers differ.
    assert_ne!(fee(BlockNumberOrTag::Pending).await, fee(BlockNumberOrTag::Latest).await);
    assert_ne!(
        simulated_gas(BlockNumberOrTag::Pending).await,
        simulated_gas(BlockNumberOrTag::Latest).await
    );

    // The tip reaches the preview's block; the consumer is not told.
    mine_canonical_block!(node);
    assert!(harness.pending().is_some(), "the preview is still published");

    assert_eq!(fee(BlockNumberOrTag::Pending).await, fee(BlockNumberOrTag::Latest).await);
    assert_eq!(
        simulated_gas(BlockNumberOrTag::Pending).await,
        simulated_gas(BlockNumberOrTag::Latest).await
    );
}

/// Pause the historical half of a mixed log query while canonical history changes.
#[tokio::test(flavor = "multi_thread")]
async fn get_logs_rejects_a_reorg_during_history_lookup_but_allows_chain_growth() {
    use crate::consumer_helpers::{
        commit_submitted_block, mine_canonical_block, submit_uncommitted_block,
    };
    use mantle_reth_flashblocks::rpc::CanonicalChainReorgDetected;

    struct QueryRuntime(Option<tokio::runtime::Runtime>);
    impl Drop for QueryRuntime {
        fn drop(&mut self) {
            if let Some(runtime) = self.0.take() {
                runtime.shutdown_background();
            }
        }
    }

    for reorg in [false, true] {
        let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
        let original = submit_uncommitted_block!(node);
        let replacement = submit_uncommitted_block!(node);
        commit_submitted_block!(node, original);
        harness
            .send(
                FlashblockBuilder::new(2, 0)
                    .transactions(vec![l1_info_deposit(2), signed_call(0, LOGGER, VALUE).await])
                    .build(),
            )
            .await;

        // A separate one-thread blocking pool lets the test pause only the log lookup.
        let runtime = QueryRuntime(Some(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap(),
        ));
        let handle = runtime.0.as_ref().unwrap().handle().clone();
        let spawner = {
            let _entered = handle.enter();
            reth_tasks::Runtime::test()
        };
        let (release, blocked) = std::sync::mpsc::channel();
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let blocker = handle.spawn_blocking(move || {
            let _ = ready.send(());
            let _ = blocked.recv();
        });
        waiting.await.unwrap();
        let eth = node.rpc.inner.eth_api().clone();
        let filter = reth_rpc::eth::EthFilter::new(eth.clone(), Default::default(), spawner);
        let api = mantle_reth_flashblocks::EthApiExt::new(
            eth,
            filter,
            std::sync::Arc::clone(harness.state()),
            None,
        );
        let request = Filter::new()
            .address(LOGGER)
            .from_block(BlockNumberOrTag::Earliest)
            .to_block(BlockNumberOrTag::Pending);
        let query = api.get_logs(request);
        tokio::pin!(query);
        assert!(futures::poll!(&mut query).is_pending(), "history lookup must be paused");

        if reorg {
            commit_submitted_block!(node, replacement);
        } else {
            mine_canonical_block!(node);
        }
        release.send(()).unwrap();
        blocker.await.unwrap();
        let result = query.await;
        if reorg {
            let error = result.expect_err("old preview and replacement history cannot be merged");
            assert_eq!(error.message(), CanonicalChainReorgDetected.to_string());
            assert_eq!(error.data().unwrap().get(), r#"{"kind":"CanonicalChainReorgDetected"}"#);
        } else {
            assert_eq!(
                result.expect("new blocks do not invalidate the captured boundary").len(),
                1
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_total_fee_rejects_a_reorg_after_capturing_the_preview() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};
    use mantle_reth_flashblocks::{
        PendingExecutionContext, PendingStateOverrides, rpc::CanonicalChainReorgDetected,
    };
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    use reth_provider::BlockNumReader;
    use std::sync::{Arc, Mutex};

    struct ReorganizingPreview {
        context: PendingExecutionContext,
        reorg: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl std::fmt::Debug for ReorganizingPreview {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ReorganizingPreview").finish_non_exhaustive()
        }
    }
    impl PendingStateOverrides for ReorganizingPreview {
        fn pending_execution_context(
            &self,
            _: &dyn Fn() -> Option<(u64, B256)>,
        ) -> Option<PendingExecutionContext> {
            if let Some(reorg) = self.reorg.lock().unwrap().take() {
                reorg();
            }
            Some(self.context.clone())
        }
    }
    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let original = submit_uncommitted_block!(node);
    let replacement = submit_uncommitted_block!(node);
    commit_submitted_block!(node, original);
    harness.send(FlashblockBuilder::new(2, 0).transactions(vec![l1_info_deposit(2)]).build()).await;
    let context = harness
        .state()
        .pending_execution_context(&|| {
            node.inner.provider.chain_info().ok().map(|head| (head.best_number, head.best_hash))
        })
        .unwrap();
    let provider = node.inner.provider.clone();
    let eth = Arc::new(node.rpc.inner.eth_api().clone());
    let node = Arc::new(tokio::sync::Mutex::new(node));
    let reorg_node = Arc::clone(&node);
    let preview = ReorganizingPreview {
        context,
        reorg: Mutex::new(Some(Box::new(move || {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    reorg_node.lock().await.sync_to(replacement).await.unwrap();
                })
            });
        }))),
    };
    let api = MantleRpcExt::new(provider, eth, None, None)
        .with_pending_overrides(Some(Arc::new(preview)));
    let error = api
        .estimate_total_fee(
            alloy_rpc_types_eth::TransactionRequest {
                to: Some(LOGGER.into()),
                ..Default::default()
            },
            Some(BlockNumberOrTag::Pending.into()),
        )
        .await
        .expect_err("the captured preview's canonical parent was replaced");
    assert_eq!(error.message(), CanonicalChainReorgDetected.to_string());
}

/// Commits the transaction between the initial canonical lookup and preview resolution.
async fn assert_canonical_recheck_after_preview_lookup(receipt: bool) {
    use crate::consumer_helpers::submit_uncommitted_block;
    use mantle_reth_flashblocks::{FlashblocksAPI, FlashblocksState, PendingBlocks};
    use reth_transaction_pool::TransactionPool;
    use std::sync::{Arc, Mutex};

    struct CommittingPreview {
        state: Arc<FlashblocksState>,
        with_preview: bool,
        commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl FlashblocksAPI for CommittingPreview {
        fn get_pending_blocks(&self) -> arc_swap::Guard<Option<Arc<PendingBlocks>>> {
            if let Some(commit) = self.commit.lock().unwrap().take() {
                commit();
            }
            if self.with_preview {
                self.state.get_pending_blocks()
            } else {
                arc_swap::Guard::from_inner(None)
            }
        }
        fn subscribe_to_flashblocks(&self) -> tokio::sync::broadcast::Receiver<Arc<PendingBlocks>> {
            self.state.subscribe_to_flashblocks()
        }
    }

    for with_preview in [false, true] {
        let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
        let raw = signed_call(0, LOGGER, VALUE).await;
        let hash = keccak256(&raw);
        if with_preview {
            harness
                .send(
                    FlashblockBuilder::new(1, 0)
                        .transactions(vec![l1_info_deposit(1), raw.clone()])
                        .build(),
                )
                .await;
        }
        node.rpc.inject_tx(raw).await.unwrap();
        let block_hash = submit_uncommitted_block!(node);
        // Keep eth_getTransactionByHash from finding the transaction in the pool.
        node.inner.pool.remove_transactions(vec![hash]);
        assert!(node.inner.pool.get(&hash).is_none());
        let eth = node.rpc.inner.eth_api().clone();
        let filter = node.rpc.inner.eth_handlers().filter.clone();
        let node = Arc::new(tokio::sync::Mutex::new(node));
        let commit_node = Arc::clone(&node);
        let preview = Arc::new(CommittingPreview {
            state: Arc::clone(harness.state()),
            with_preview,
            commit: Mutex::new(Some(Box::new(move || {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        commit_node.lock().await.sync_to(block_hash).await.unwrap();
                    })
                });
            }))),
        });
        let api = mantle_reth_flashblocks::EthApiExt::new(eth, filter, Arc::clone(&preview), None);
        let result = if receipt {
            api.get_transaction_receipt(hash).await
        } else {
            api.transaction_by_hash(hash).await
        };
        assert!(preview.commit.lock().unwrap().is_none(), "the first canonical lookup must miss");
        let result =
            result.unwrap().expect("the second canonical lookup must find the transaction");
        assert_eq!(result["blockHash"], format!("{block_hash:#x}"));
        assert_eq!(result["blockNumber"], "0x1");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn receipt_lookup_rechecks_canonical_after_the_preview_becomes_unavailable() {
    assert_canonical_recheck_after_preview_lookup(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn transaction_lookup_rechecks_canonical_after_the_preview_becomes_unavailable() {
    assert_canonical_recheck_after_preview_lookup(false).await;
}

/// A receipt queued before a same-height reorg must not confirm a transaction
/// whose preview still names the replaced canonical parent.
#[tokio::test(flavor = "multi_thread")]
async fn send_raw_transaction_sync_rejects_a_queued_preview_on_a_replaced_parent() {
    use crate::consumer_helpers::{commit_submitted_block, submit_uncommitted_block};
    use mantle_reth_flashblocks::{FlashblocksAPI, PendingBlocks};
    use std::sync::{Arc, Mutex};
    use tokio::sync::broadcast;

    struct QueuedPreview {
        updates: broadcast::Sender<Arc<PendingBlocks>>,
        before_wait: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl FlashblocksAPI for QueuedPreview {
        fn get_pending_blocks(&self) -> arc_swap::Guard<Option<Arc<PendingBlocks>>> {
            if let Some(before_wait) = self.before_wait.lock().unwrap().take() {
                before_wait();
            }
            // Force the post-send lookup to miss so only the queued notification
            // can return the old-fork receipt.
            arc_swap::Guard::from_inner(None)
        }

        fn subscribe_to_flashblocks(&self) -> broadcast::Receiver<Arc<PendingBlocks>> {
            self.updates.subscribe()
        }
    }

    let (harness, mut node) = launch_flashblocks_consumer!(3, 3);
    let built_on = submit_uncommitted_block!(node);
    let replacement = submit_uncommitted_block!(node);
    assert_ne!(built_on, replacement);
    commit_submitted_block!(node, built_on);

    let raw = signed_call(0, LOGGER, VALUE).await;
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .transactions(vec![l1_info_deposit(2), raw.clone()])
                .build(),
        )
        .await;
    let old_preview = harness.pending().expect("preview on the original block 1");
    assert_eq!(old_preview.parent_hash(), built_on);
    assert!(old_preview.get_receipt(keccak256(&raw)).is_some());

    let eth = node.rpc.inner.eth_api().clone();
    let filter = node.rpc.inner.eth_handlers().filter.clone();
    let node = Arc::new(tokio::sync::Mutex::new(node));
    let (updates, _) = broadcast::channel(2);
    let queued = updates.clone();
    let preview = Arc::new(QueuedPreview {
        updates,
        before_wait: Mutex::new(Some(Box::new(move || {
            queued.send(old_preview).expect("sync call subscribed before sending");
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    node.lock().await.sync_to(replacement).await.unwrap();
                })
            });
        }))),
    });
    let api = mantle_reth_flashblocks::EthApiExt::new(eth, filter, Arc::clone(&preview), None);
    let result = api.send_raw_transaction_sync(raw, Some(500)).await;
    assert!(preview.before_wait.lock().unwrap().is_none(), "the post-send lookup was reached");
    let error = result.expect_err("a queued receipt built on the replaced parent cannot confirm");
    assert!(error.message().contains("wasn't confirmed"), "unexpected error: {error}");
}

/// A consumer whose node allows a single blocking-IO permit.
///
/// The pending estimate takes a permit around each state read and releases it
/// before the next one; holding one for the whole estimate while the estimator
/// asks for another would deadlock with a single permit.
macro_rules! launch_with_one_blocking_io_permit {
    () => {
        launch_flashblocks_consumer!(
            3,
            3,
            crate::consumer_helpers::flashblocks_test_chain_spec(),
            persist_each_block = false,
            rpc = {
                let mut rpc =
                    reth_node_core::args::RpcServerArgs::default().with_unused_ports().with_http();
                rpc.rpc_max_blocking_io_requests = 1;
                rpc
            }
        )
    };
}

/// `eth_estimateGas` at `pending` and `latest` returns with one blocking-IO permit.
#[tokio::test(flavor = "multi_thread")]
async fn pending_estimation_completes_with_one_blocking_io_permit() {
    let (harness, node) = launch_with_one_blocking_io_permit!();
    let api = eth_api!(node, harness);
    overlay_with_user_call!(harness);

    let request = serde_json::json!({
        "from": test_sender(), "to": Address::repeat_byte(0x77), "gasPrice": "0x3b9aca00"
    });
    for tag in [BlockNumberOrTag::Pending, BlockNumberOrTag::Latest] {
        let gas = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            api.estimate_gas(request.clone(), Some(tag.into()), None, None),
        )
        .await
        .unwrap_or_else(|_| panic!("eth_estimateGas at {tag} must not hang on one permit"))
        .expect("a funded transfer estimates");
        assert_eq!(gas, U256::from(21_000), "eth_estimateGas at {tag}");
    }
}

/// `eth_estimateTotalFee` at `latest` and `pending` returns with one
/// blocking-IO permit, with the same result as on a node with the default
/// number of permits fed the same slice.
#[tokio::test(flavor = "multi_thread")]
async fn estimate_total_fee_completes_with_one_blocking_io_permit() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let request = serde_json::json!({
        "from": test_sender(), "to": Address::repeat_byte(0x77), "gasPrice": "0x3b9aca00"
    });

    let mut results = Vec::new();
    for one_permit in [true, false] {
        let (harness, node) = if one_permit {
            launch_with_one_blocking_io_permit!()
        } else {
            launch_flashblocks_consumer!(3, 3)
        };
        overlay_with_user_call!(harness);
        let api = MantleRpcExt::new(
            node.inner.provider.clone(),
            node.rpc.inner.eth_api().clone().into(),
            None,
            None,
        )
        .with_pending_overrides(Some(harness.state().clone()));
        let mut fees = Vec::new();
        for tag in [BlockNumberOrTag::Latest, BlockNumberOrTag::Pending] {
            let fee = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                api.estimate_total_fee(
                    serde_json::from_value(request.clone()).unwrap(),
                    Some(tag.into()),
                ),
            )
            .await
            .unwrap_or_else(|_| panic!("eth_estimateTotalFee at {tag} must not hang on one permit"))
            .expect("a funded transfer has a total fee");
            fees.push(fee);
        }
        results.push(fees);
    }
    assert_eq!(results[0], results[1], "one permit returns what the default does");
}

/// The fixture of the `pending` / `latest` comparisons below.
mod same_request {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_network::eip2718::Encodable2718;
    use alloy_primitives::{Signature, TxKind, address};
    use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};

    /// The gas price every priced request uses: 1 gwei, above the base fee of
    /// blocks 1 and 2.
    pub(super) const P: u128 = 1_000_000_000;

    /// Burns about 99k gas and returns: a 3000-round countdown,
    /// `PUSH2 3000 JUMPDEST PUSH1 1 SWAP1 SUB DUP1 PUSH1 3 JUMPI STOP`.
    pub(super) const BURNER: Address = address!("00000000000000000000000000000000000b0b00");

    /// Calls [`BURNER`] with all its gas and reverts when that call fails.
    pub(super) const CALLER: Address = address!("00000000000000000000000000000000000ca110");

    /// Holds `P * 60_000`: enough to buy 60k gas, less than [`CALLER`] needs.
    pub(super) const PARTIAL: Address = address!("5555555555555555555555555555555555555555");

    /// The recipient of the plain transfers.
    pub(super) const RECIPIENT: Address = address!("7777777777777777777777777777777777777777");

    /// The token ratio in the gas oracle, so the L1 data fee is not zero.
    const TOKEN_RATIO: u64 = 1;

    fn caller_code() -> Bytes {
        let mut code = hex::decode("60006000600060006000").unwrap();
        code.push(0x73);
        code.extend_from_slice(BURNER.as_slice());
        code.extend(hex::decode("5af1602957600060 00fd5b00".replace(' ', "")).unwrap());
        code.into()
    }

    use alloy_primitives::hex;

    /// The flashblocks test chain with the contracts and balances above.
    pub(super) fn chain_spec() -> std::sync::Arc<reth_optimism_chainspec::OpChainSpec> {
        let mut genesis = crate::consumer_helpers::flashblocks_test_chain_spec().genesis().clone();
        let code =
            |code: Bytes| alloy_genesis::GenesisAccount { code: Some(code), ..Default::default() };
        genesis.alloc.insert(BURNER, code(bytes!("610bb85b600190038060035700")));
        genesis.alloc.insert(CALLER, code(caller_code()));
        let funded = |balance: u128| alloy_genesis::GenesisAccount {
            balance: U256::from(balance),
            ..Default::default()
        };
        genesis.alloc.insert(PARTIAL, funded(P * 60_000));
        // The zero address can buy 21000 gas at `P` and not much more.
        genesis.alloc.insert(Address::ZERO, funded(P * 21_000));
        genesis.alloc.insert(
            GAS_ORACLE_CONTRACT,
            alloy_genesis::GenesisAccount {
                storage: Some(
                    [(B256::from(TOKEN_RATIO_SLOT), B256::from(U256::from(TOKEN_RATIO)))].into(),
                ),
                ..Default::default()
            },
        );
        std::sync::Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis))
    }

    /// The bytes `Funds::check_estimate` prices for a request with gas price
    /// `price` and no value or input: `priced_envelope` in
    /// `op-reth/crates/rpc/src/eth/call/mantle_estimate.rs`.
    pub(super) fn priced_envelope(price: u128) -> Vec<u8> {
        TxEip1559 {
            chain_id: 0,
            nonce: 0,
            gas_limit: 21_000,
            max_fee_per_gas: price,
            max_priority_fee_per_gas: price,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: Default::default(),
            input: Bytes::new(),
        }
        .into_signed(Signature::new(U256::ZERO, U256::ZERO, false))
        .encoded_2718()
    }
}

/// Opens the comparison fixture: canonical block 1 (with its L1-attributes
/// deposit) as `latest`, a preview of block 2 holding only its L1-attributes
/// deposit as `pending`, so both read the same accounts. Checks the
/// preconditions and returns `(harness, node, zero address balance, (c2)
/// gas price, the L1 data fee + operator fee of the (c2) request)`.
macro_rules! same_request_fixture {
    () => {{
        use same_request::*;
        let spec = chain_spec();
        let (harness, mut node) = launch_flashblocks_consumer!(3, 3, spec.clone());
        let block_1 = crate::consumer_helpers::mine_canonical_block!(node);
        harness.send_canonical(block_1.clone()).await;
        harness
            .send(
                crate::consumer_helpers::base_slice_builder(2).parent_hash(block_1.hash()).build(),
            )
            .await;
        let pending = harness.pending().expect("fixture: a preview of block 2");
        assert_eq!(pending.latest_block_number(), 2, "fixture: the preview is block 2");

        let api = eth_api!(node, harness);
        let block = |tag: BlockNumberOrTag| {
            let api = &api;
            async move {
                let tag: mantle_reth_flashblocks::BlockNumberOrTagExt =
                    serde_json::from_value(serde_json::json!(tag)).expect("block tag");
                api.block_by_number(tag, false).await.expect("block").expect("block exists")
            }
        };
        let (latest_block, pending_block) =
            (block(BlockNumberOrTag::Latest).await, block(BlockNumberOrTag::Pending).await);
        assert_eq!(
            latest_block["gasLimit"], pending_block["gasLimit"],
            "fixture: pending and latest have the same block gas limit"
        );

        let mut latest_info = reth_optimism_evm::extract_l1_info(block_1.body())
            .expect("fixture: block 1 carries L1 info");
        let mut pending_info = pending.latest_block_l1_block_info().clone();
        for info in [&mut latest_info, &mut pending_info] {
            info.l2_block = None;
            info.token_ratio = U256::ZERO;
        }
        assert_eq!(latest_info, pending_info, "fixture: the same L1 fee parameters on both sides");

        let ratio_at = |tag: BlockNumberOrTag| {
            let api = &api;
            async move {
                api.storage_at(
                    op_evm2::constants::GAS_ORACLE_CONTRACT,
                    B256::from(op_evm2::constants::TOKEN_RATIO_SLOT).into(),
                    Some(tag.into()),
                )
                .await
                .expect("token ratio")
            }
        };
        let ratio = ratio_at(BlockNumberOrTag::Latest).await;
        assert_eq!(
            ratio,
            ratio_at(BlockNumberOrTag::Pending).await,
            "fixture: the same token ratio"
        );

        let balance_at = |address: Address, tag: BlockNumberOrTag| {
            let api = &api;
            async move { api.get_balance(address, Some(tag.into())).await.expect("balance") }
        };
        let zero = balance_at(Address::ZERO, BlockNumberOrTag::Latest).await;
        assert_eq!(zero, balance_at(Address::ZERO, BlockNumberOrTag::Pending).await);
        assert_eq!(
            balance_at(PARTIAL, BlockNumberOrTag::Latest).await,
            balance_at(PARTIAL, BlockNumberOrTag::Pending).await
        );

        // (c2): with `Pz2 = Z / 21000` the zero address buys 21000 gas and is
        // left with less than 21000 wei, so the L1 data fee plus the operator
        // fee must exceed 21000 wei for the post-estimate check to refuse.
        let pz2 = (zero / U256::from(21_000)).to::<u128>();
        assert!(pz2 >= P, "fixture does not meet its premise: Pz2 = {pz2} < P = {P}");
        let mut info = pending.latest_block_l1_block_info().clone();
        info.token_ratio = U256::from_be_bytes(ratio.0);
        let spec_id = op_evm2::env::spec_by_timestamp_after_bedrock(
            spec.as_ref(),
            block_1.header().timestamp,
        );
        let l1_fee = info.calculate_tx_l1_cost_for_estimate(&priced_envelope(pz2), spec_id, 0);
        let operator_fee = U256::from(21_000u64) *
            info.operator_fee_scalar.unwrap_or_default() *
            U256::from(100u64) +
            info.operator_fee_constant.unwrap_or_default();
        let extra = l1_fee + operator_fee;
        assert!(
            extra > U256::from(21_000),
            "fixture does not meet its premise: (c2) L1 data fee + operator fee = {extra} wei, \
             not above 21000"
        );
        (harness, node, zero, pz2, extra)
    }};
}

/// The requests compared on `pending` and `latest`, with the case they stand for.
fn same_request_cases(zero: U256, pz2: u128) -> Vec<(&'static str, serde_json::Value)> {
    use same_request::*;
    // (c1): the zero address cannot buy 21000 gas.
    let pz = std::cmp::max(U256::from(P), zero / U256::from(20_000) + U256::from(1));
    vec![
        (
            "(a) partial balance, contract reverts when short of gas",
            serde_json::json!({ "from": PARTIAL, "to": CALLER, "gasPrice": format!("{P:#x}") }),
        ),
        (
            "(b) request gas runs out",
            serde_json::json!({ "from": test_sender(), "to": BURNER, "gas": "0xc350" }),
        ),
        (
            "(c1) no from, zero address cannot buy 21000 gas",
            serde_json::json!({ "to": RECIPIENT, "gasPrice": format!("{pz:#x}") }),
        ),
        (
            "(c2) no from, zero address cannot pay the L1 data and operator fees",
            serde_json::json!({ "to": RECIPIENT, "gasPrice": format!("{pz2:#x}") }),
        ),
        (
            "(d) funded transfer",
            serde_json::json!({ "from": test_sender(), "to": RECIPIENT, "gasPrice": format!("{P:#x}") }),
        ),
    ]
}

/// An RPC outcome reduced to what a client sees.
fn outcome<T: std::fmt::Debug>(
    result: Result<T, jsonrpsee::types::ErrorObjectOwned>,
) -> Result<String, (i32, String)> {
    result.map(|value| format!("{value:?}")).map_err(|e| (e.code(), e.message().to_owned()))
}

/// `eth_estimateGas` returns the same on `pending` as on `latest` when both read
/// the same accounts and block parameters: the same value, or the same error
/// code and text.
#[tokio::test(flavor = "multi_thread")]
async fn pending_and_latest_estimate_gas_agree_on_the_same_request() {
    let (harness, node, zero, pz2, extra) = same_request_fixture!();
    let api = eth_api!(node, harness);
    let need = U256::from(21_000u64) * U256::from(pz2) + extra;

    let expected: Vec<Result<String, (i32, String)>> = vec![
        Err((-32000, "gas required exceeds allowance (60000)".to_owned())),
        Err((-32000, "gas required exceeds allowance (50000)".to_owned())),
        Err((
            -32000,
            format!(
                "gas required exceeds allowance ({})",
                zero / std::cmp::max(
                    U256::from(same_request::P),
                    zero / U256::from(20_000) + U256::from(1)
                )
            ),
        )),
        Err((
            -32602,
            format!(
                "insufficient funds for gas + L1 data fee + operator fee + value: have {zero}, \
                 need {need}"
            ),
        )),
        Ok(format!("{:?}", U256::from(21_000))),
    ];
    for ((case, request), expected) in same_request_cases(zero, pz2).into_iter().zip(expected) {
        let pending = outcome(
            api.estimate_gas(request.clone(), Some(BlockNumberOrTag::Pending.into()), None, None)
                .await,
        );
        let latest = outcome(
            api.estimate_gas(request.clone(), Some(BlockNumberOrTag::Latest.into()), None, None)
                .await,
        );
        assert_eq!(pending, latest, "{case}: pending and latest must agree");
        assert_eq!(latest, expected, "{case}");
    }
}

/// `eth_estimateTotalFee` returns the same on `pending` as on `latest` when both
/// read the same accounts and block parameters.
#[tokio::test(flavor = "multi_thread")]
async fn pending_and_latest_estimate_total_fee_agree_on_the_same_request() {
    use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
    let (harness, node, zero, pz2, extra) = same_request_fixture!();
    let api = MantleRpcExt::new(
        node.inner.provider.clone(),
        node.rpc.inner.eth_api().clone().into(),
        None,
        None,
    )
    .with_pending_overrides(Some(harness.state().clone()));
    let need = U256::from(21_000u64) * U256::from(pz2) + extra;
    let wrap =
        |message: String| Err::<String, _>((-32000, format!("failed to estimate gas: {message}")));

    let pz = std::cmp::max(U256::from(same_request::P), zero / U256::from(20_000) + U256::from(1));
    let expected: Vec<Option<Result<String, (i32, String)>>> = vec![
        Some(wrap("gas required exceeds allowance (60000)".to_owned())),
        Some(wrap("gas required exceeds allowance (50000)".to_owned())),
        Some(wrap(format!("gas required exceeds allowance ({})", zero / pz))),
        Some(wrap(format!(
            "insufficient funds for gas + L1 data fee + operator fee + value: have {zero}, \
             need {need}"
        ))),
        // A success; the totals are compared between the two sides only.
        None,
    ];
    for ((case, request), expected) in same_request_cases(zero, pz2).into_iter().zip(expected) {
        let at = |tag: BlockNumberOrTag| {
            let (api, request) = (&api, request.clone());
            async move {
                outcome(
                    api.estimate_total_fee(
                        serde_json::from_value(request).unwrap(),
                        Some(tag.into()),
                    )
                    .await,
                )
            }
        };
        let (pending, latest) =
            (at(BlockNumberOrTag::Pending).await, at(BlockNumberOrTag::Latest).await);
        assert_eq!(pending, latest, "{case}: pending and latest must agree");
        match expected {
            Some(expected) => assert_eq!(latest, expected, "{case}"),
            None => assert!(latest.is_ok(), "{case}: {latest:?}"),
        }
    }
}
