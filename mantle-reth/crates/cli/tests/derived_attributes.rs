//! Derived (`noTxPool`) payload attributes sent to a [`MantleNode`].
//!
//! `MantleNode` installs its own payload service, which has to be wrapped in
//! `DerivedPayloadServiceBuilder`. `op-reth` has a test of the wrapper, but it only launches
//! `OpNode`.

use alloy_consensus::{Sealable, SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B64, Bytes, Signature, TxKind, U256};
use alloy_rpc_types_engine::ForkchoiceState;
use mantle_reth_chainspec::MANTLE_HOODI;
use mantle_reth_cli::node::MantleNode;
use mantle_reth_preconf::{PreconfConfig, PreconfServiceBuilder};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use reth_node_api::{BeaconForkChoiceUpdateError, PayloadBuilderError, PayloadKind};
use reth_node_builder::{Node, NodeBuilder, NodeConfig};
use reth_optimism_node::utils::optimism_payload_attributes;
use reth_tasks::Runtime;
use std::time::Duration;

/// Attributes that cannot be built are refused by `engine_forkchoiceUpdated` itself, and valid ones
/// are built with every transaction they name. With `preconf`, the request ends the preconf build
/// in progress, even if it is refused.
async fn check(mantle: MantleNode, preconf: bool) -> eyre::Result<()> {
    // Every Mantle fork up to Arsia is active at Hoodi's genesis.
    let chain_spec = MANTLE_HOODI.clone();
    let genesis = ForkchoiceState::same_hash(chain_spec.genesis_hash());
    let timestamp = chain_spec.genesis_header().timestamp + 2;

    let transfer = |nonce| {
        TxEip1559 {
            chain_id: chain_spec.chain.id(),
            nonce,
            gas_limit: 1_000_000,
            max_fee_per_gas: 1_000_000_000_000,
            to: TxKind::Call(Address::with_last_byte(1)),
            ..Default::default()
        }
        .into_signed(Signature::test_signature())
    };
    // Funds the sender of the transfers and raises its nonce to 1.
    let deposit = TxDeposit {
        from: transfer(1).recover_signer()?,
        to: TxKind::Call(Address::with_last_byte(1)),
        mint: U256::from(10).pow(U256::from(20)),
        gas_limit: 1_000_000,
        ..Default::default()
    };
    let deposit: Bytes = OpTxEnvelope::Deposit(deposit.seal_slow()).encoded_2718().into();
    let attributes = |nonce| {
        let mut attributes = optimism_payload_attributes(timestamp);
        attributes.0.no_tx_pool = Some(true);
        attributes.0.eip_1559_params = Some(B64::ZERO);
        attributes.0.min_base_fee = Some(0);
        let transfer = OpTxEnvelope::Eip1559(transfer(nonce)).encoded_2718().into();
        attributes.0.transactions = Some(vec![deposit.clone(), transfer]);
        attributes
    };

    let node =
        NodeBuilder::new(NodeConfig::test().map_chain(chain_spec.clone()).with_unused_ports())
            .testing_node(Runtime::test())
            .with_types::<MantleNode>()
            .with_components(mantle.components())
            .with_add_ons(mantle.add_ons())
            .launch()
            .await?
            .node;
    let engine = &node.add_ons_handle.beacon_engine_handle;

    let mut sequencer = attributes(1);
    sequencer.0.no_tx_pool = Some(false);
    sequencer.0.transactions = Some(vec![deposit.clone()]);
    let open = engine.fork_choice_updated(genesis, Some(sequencer)).await?.payload_id;
    let open = open.expect("valid attributes start a payload job");

    // The engine API turns this error, and no other failed payload job, into `-38003`.
    let refused = engine.fork_choice_updated(genesis, Some(attributes(5))).await;
    assert!(
        matches!(
            refused,
            Err(BeaconForkChoiceUpdateError::PayloadJob(PayloadBuilderError::InvalidAttributes(_)))
        ),
        "{refused:?}"
    );
    if preconf {
        // Well under the three slots after which the stall watchdog would end the build by itself.
        let ended = async {
            while node.payload_builder_handle.payload_timestamp(open).await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(2), ended)
            .await
            .expect("the derived request ends the preconf build");
    }

    let updated = engine.fork_choice_updated(genesis, Some(attributes(1))).await?;
    let id = updated.payload_id.expect("valid attributes start a payload job");
    let payload = node.payload_builder_handle.resolve_kind(id, PayloadKind::Earliest).await;
    let block = payload.expect("the job exists")?.block().clone();
    let built: Vec<Bytes> =
        block.body().transactions.iter().map(|tx| tx.encoded_2718().into()).collect();
    assert_eq!(Some(built), attributes(1).0.transactions);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn derived_attributes_are_built_at_fcu() -> eyre::Result<()> {
    check(MantleNode::default(), false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn derived_attributes_are_built_at_fcu_with_preconf() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = PreconfConfig {
        enabled: true,
        all_preconfs: true,
        journal_path: Some(dir.path().join("preconf.jsonl")),
        ..Default::default()
    };
    let preconf = PreconfServiceBuilder::from_config(config).await?;
    check(MantleNode::default().with_preconf(preconf), true).await
}
