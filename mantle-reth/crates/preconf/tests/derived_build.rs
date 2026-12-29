//! Derived (`noTxPool`) payload attributes on a node with the preconf payload service: while a
//! preconf build is in progress, and handed to the preconf service itself.

use alloy_consensus::{Sealable, SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B64, B256, Bytes, TxKind, U256};
use alloy_rpc_types_engine::{ForkchoiceState, PayloadId};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use mantle_reth_chainspec::MANTLE_HOODI;
use mantle_reth_preconf::{
    MantlePreconfServiceBuilder, PreconfClassifier, PreconfConfig, PreconfReceipt, PreconfTxSet,
    admission::capacity_from_pool_config,
    preconf_tx_set::AdmitRequest,
    types::{PreconfError, PreconfSource, PreconfStatus},
};
use op_alloy_consensus::{OpTxEnvelope, TxDeposit};
use reth_chainspec::EthChainSpec;
use reth_node_api::PayloadKind;
use reth_node_builder::{Node, NodeBuilder, NodeConfig};
use reth_optimism_node::{
    DerivedPayloadServiceBuilder, OpEngineTypes, OpNode, utils::optimism_payload_attributes,
};
use reth_optimism_payload_builder::{OpPayloadAttrs, config::OpBuilderConfig};
use reth_optimism_primitives::OpPrimitives;
use reth_payload_builder::PayloadBuilderHandle;
use reth_tasks::Runtime;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};

/// Well under the three slots after which the stall watchdog would end the build by itself.
const SOON: Duration = Duration::from_secs(2);

/// The preconf payload service, answering the transactions queued in `fifo`.
fn preconf_service(fifo: &Arc<PreconfTxSet>) -> MantlePreconfServiceBuilder<OpPrimitives> {
    let cfg = Arc::new(PreconfConfig {
        enabled: true,
        all_preconfs: true,
        // No client gives up during the test.
        preconf_timeout: Duration::from_secs(60),
        ..Default::default()
    });
    MantlePreconfServiceBuilder::new(
        cfg.clone(),
        Arc::new(PreconfClassifier::from_config(&cfg)),
        fifo.clone(),
        None,
        OpBuilderConfig::default(),
        None,
    )
}

/// Launches op-reth's node with `$payload_service`. A macro, because the type of a launched node
/// cannot be written down.
macro_rules! launch {
    ($payload_service:expr) => {{
        // Every Mantle fork up to Arsia is active at Hoodi's genesis.
        let config = NodeConfig::test().map_chain(MANTLE_HOODI.clone()).with_unused_ports();
        let op_node = OpNode::default();
        NodeBuilder::new(config)
            .testing_node(Runtime::test())
            .with_types::<OpNode>()
            .with_components(op_node.components().payload($payload_service))
            .with_add_ons(op_node.add_ons())
            .launch()
            .await?
            .node
    }};
}

/// Sends `engine_forkchoiceUpdated` for the genesis block and returns the payload id.
macro_rules! start_build {
    ($node:expr, $attributes:expr) => {
        $node
            .add_ons_handle
            .beacon_engine_handle
            .fork_choice_updated(
                ForkchoiceState::same_hash(MANTLE_HOODI.genesis_hash()),
                Some($attributes),
            )
            .await?
            .payload_id
            .expect("valid attributes start a build")
    };
}

/// A queue that has seen the genesis block, as the canon handler would report it.
fn queue() -> Arc<PreconfTxSet> {
    let fifo = Arc::new(PreconfTxSet::new(1024));
    fifo.note_canon_processed(MANTLE_HOODI.genesis_hash());
    fifo
}

fn transfer(signer: &PrivateKeySigner, nonce: u64, value: u64) -> TxEnvelope {
    let tx = TxEip1559 {
        chain_id: MANTLE_HOODI.chain().id(),
        nonce,
        gas_limit: 1_000_000,
        max_fee_per_gas: 1_000_000_000_000,
        to: TxKind::Call(Address::with_last_byte(1)),
        value: U256::from(value),
        ..Default::default()
    };
    let signature = signer.sign_hash_sync(&tx.signature_hash()).expect("sign");
    tx.into_signed(signature).into()
}

/// Funds `signer` and raises its nonce to 1.
fn deposit(signer: &PrivateKeySigner) -> Bytes {
    let deposit = TxDeposit {
        from: signer.address(),
        to: TxKind::Call(Address::with_last_byte(1)),
        mint: U256::from(10).pow(U256::from(20)),
        gas_limit: 1_000_000,
        ..Default::default()
    };
    OpTxEnvelope::Deposit(deposit.seal_slow()).encoded_2718().into()
}

/// Attributes for the first block. `prev_randao` tells two builds of it apart.
fn attributes(no_tx_pool: bool, prev_randao: u8, transactions: Vec<Bytes>) -> OpPayloadAttrs {
    let mut attributes = optimism_payload_attributes(MANTLE_HOODI.genesis_header().timestamp + 2);
    attributes.0.payload_attributes.prev_randao = B256::with_last_byte(prev_randao);
    attributes.0.no_tx_pool = Some(no_tx_pool);
    attributes.0.eip_1559_params = Some(B64::ZERO);
    attributes.0.min_base_fee = Some(0);
    attributes.0.transactions = Some(transactions);
    attributes
}

/// Queues `tx` as the preconf RPC does, and returns what its client waits on.
async fn submit(
    fifo: &PreconfTxSet,
    signer: &PrivateKeySigner,
    tx: TxEnvelope,
) -> oneshot::Receiver<Result<PreconfReceipt, PreconfError>> {
    let (responder, answer) = oneshot::channel();
    let request = AdmitRequest {
        chain_nonce: alloy_consensus::Transaction::nonce(&tx),
        tx: Arc::new(tx),
        from: signer.address(),
        source: PreconfSource::Rpc,
        responder: Some((Instant::now(), responder)),
        bytecode_hash: None,
    };
    let capacity = capacity_from_pool_config(&Default::default(), &PreconfConfig::default());
    fifo.admit(request, capacity).await.expect("the queue admits it");
    answer
}

/// Whether the build `id` ends without anyone asking for its payload.
async fn is_abandoned(payloads: &PayloadBuilderHandle<OpEngineTypes>, id: PayloadId) -> bool {
    timeout(SOON, async {
        while payloads.payload_timestamp(id).await.is_some() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// The derived block replaces the one the preconf build stands on or its sibling, so nothing that
/// build executes from then on can be relied on: it ends, and a new transaction waits for the next
/// sequencer build instead of being answered.
#[tokio::test(flavor = "multi_thread")]
async fn a_derived_build_ends_the_preconf_build_in_progress() -> eyre::Result<()> {
    let signer = PrivateKeySigner::random();
    let fifo = queue();
    let preconf = preconf_service(&fifo);
    let live_build = Arc::new(preconf.live_build());
    // As `MantleNode` assembles it.
    let node =
        launch!(DerivedPayloadServiceBuilder::new(preconf).with_request_listener(live_build));

    let build = start_build!(node, attributes(false, 0, vec![deposit(&signer)]));
    let first = submit(&fifo, &signer, transfer(&signer, 1, 0)).await;
    timeout(SOON, first).await.expect("the build in progress answers")??;

    let derived = transfer(&signer, 1, 1).encoded_2718().into();
    let derived = attributes(true, 0, vec![deposit(&signer), derived]);
    start_build!(node, derived.clone());
    assert!(is_abandoned(&node.payload_builder_handle, build).await);

    let second = transfer(&signer, 2, 0);
    let hash = *second.tx_hash();
    let mut second = submit(&fifo, &signer, second).await;
    sleep(Duration::from_millis(300)).await;
    assert!(second.try_recv().is_err(), "nothing is building, so nobody answers");
    assert_eq!(fifo.status_of(&hash).await, Some(PreconfStatus::Waiting));

    let build = start_build!(node, attributes(false, 1, vec![deposit(&signer)]));
    timeout(SOON, second).await.expect("the next sequencer build answers")??;

    // The consensus layer asks again, and gets the payload that is already built.
    start_build!(node, derived);
    assert!(is_abandoned(&node.payload_builder_handle, build).await, "after a repeated request");
    Ok(())
}

/// `DerivedPayloadServiceBuilder` hands a derived build that failed for a reason of the node's own
/// to the service it wraps. The preconf service must then build the block in full or not at all: it
/// may not leave a transaction out, as it does in a block the node sequences.
#[tokio::test(flavor = "multi_thread")]
async fn a_derived_build_of_the_preconf_service_leaves_no_transaction_out() -> eyre::Result<()> {
    // Not wrapped, so the attributes reach the preconf service directly.
    let node = launch!(preconf_service(&queue()));
    let (signer, unfunded) = (PrivateKeySigner::random(), PrivateKeySigner::random());
    let valid: Bytes = transfer(&signer, 1, 1).encoded_2718().into();
    let invalid: Bytes = transfer(&unfunded, 0, 0).encoded_2718().into();

    let id = start_build!(node, attributes(true, 0, vec![deposit(&signer), valid.clone()]));
    let payload = node.payload_builder_handle.resolve_kind(id, PayloadKind::Earliest).await;
    let payload = payload.expect("the job exists")?;
    assert_eq!(payload.block().body().transactions.len(), 2, "a valid batch is built in full");

    let batch = vec![deposit(&signer), invalid, valid];
    let id = start_build!(node, attributes(true, 1, batch.clone()));
    let payload = node.payload_builder_handle.resolve_kind(id, PayloadKind::Earliest).await;
    let built = payload.expect("the job exists").map(|p| p.block().body().transactions.len());
    assert!(built.is_err(), "built a block with {built:?} of 3 transactions");

    let id = start_build!(node, attributes(false, 2, batch));
    let payload = node.payload_builder_handle.resolve_kind(id, PayloadKind::Earliest).await;
    let payload = payload.expect("the job exists")?;
    assert_eq!(payload.block().body().transactions.len(), 2, "a sequenced block goes without it");
    Ok(())
}
