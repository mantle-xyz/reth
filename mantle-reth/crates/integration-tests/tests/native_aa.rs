//! End-to-end native AA (EIP-8430, type `0x79`) block building: transactions in all three nonce
//! modes enter the pool and are built into blocks, an execution failure skips only its own nonce
//! sequence, and an expired transaction is left out of the block.

use crate::helpers::{mantle_payload_attributes, with_mantle_node};
use alloy_consensus::{BlockHeader, TxReceipt};
use alloy_eips::eip2718::Encodable2718;
use alloy_genesis::{Genesis, GenesisAccount};
use alloy_network::TransactionBuilder;
use alloy_primitives::{Address, B256, Bytes, U256, address};
use alloy_rpc_types_eth::TransactionRequest;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use op_alloy_consensus::{
    OpTxEnvelope,
    transaction::eip8430::{BoundedList, Call, Payer, SignedEip8430, TxEip8430},
};
use reth_chainspec::EthChainSpec;
use reth_e2e_test_utils::transaction::TransactionTestContext;
use reth_node_api::TreeConfig;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedBlock;
use reth_provider::ReceiptProvider;
use reth_transaction_pool::TransactionPool;
use std::sync::Arc;

const MAX_FEE: u128 = 20_000_000_000;
const GAS_LIMIT: u64 = 200_000;
const TARGET: Address = address!("00000000000000000000000000000000000000aa");

fn signer(byte: u8) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::with_last_byte(byte)).unwrap()
}

/// The test genesis with native AA active from genesis and `accounts` funded.
fn chain_spec(accounts: &[(Address, U256)]) -> Arc<OpChainSpec> {
    let mut genesis: Genesis =
        serde_json::from_str(include_str!("assets/genesis.json")).expect("valid genesis JSON");
    genesis.config.extra_fields.insert("mantleEip8430UpgradeTime".into(), 0.into());
    for (address, balance) in accounts {
        genesis.alloc.insert(*address, GenesisAccount { balance: *balance, ..Default::default() });
    }
    Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis).unwrap())
}

fn body(chain_id: u64, tip: u128) -> TxEip8430 {
    TxEip8430 {
        chain_id,
        max_fee_per_gas: MAX_FEE,
        max_priority_fee_per_gas: tip,
        gas_limit: GAS_LIMIT,
        calls: BoundedList::try_from(vec![vec![Call {
            to: TARGET,
            value: U256::ZERO,
            data: Bytes::new(),
        }]])
        .unwrap(),
        ..Default::default()
    }
}

/// Signs `tx` for `sender`, and for `payer` when it names one, and encodes it.
fn encode(tx: TxEip8430, sender: &PrivateKeySigner, payer: Option<&PrivateKeySigner>) -> Bytes {
    let sender_auth = sender.sign_hash_sync(&tx.sender_signature_hash()).unwrap().as_bytes();
    let payer_auth = payer.map_or_else(Vec::new, |payer| {
        // A named payer's authentication starts with its verifier, the k1 one.
        let mut auth = Address::with_last_byte(1).to_vec();
        let digest = tx.payer_signature_hash(sender.address());
        auth.extend(payer.sign_hash_sync(&digest).unwrap().as_bytes());
        auth
    });
    let signed = SignedEip8430::new(tx, sender_auth.to_vec().into(), payer_auth.into());
    OpTxEnvelope::Eip8430(signed).encoded_2718().into()
}

fn hashes_in(block: &SealedBlock<reth_optimism_primitives::OpBlock>) -> Vec<B256> {
    block.body().transactions.iter().map(|tx| tx.tx_hash()).collect()
}

/// An account-nonce, a lane and a nonce-free transaction of one sender share a block, and none of
/// them is left in the pool afterwards.
#[tokio::test]
async fn all_three_nonce_modes_are_built_into_one_block() {
    reth_tracing::init_test_tracing();
    let sender = signer(1);
    let spec = chain_spec(&[(sender.address(), U256::from(10u128.pow(21)))]);
    let chain_id = spec.chain().id();

    with_mantle_node(
        spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        |node, _client| async move {
            let mut node = node;
            let head = node.advance_block_synced().await.unwrap().block().timestamp();

            let account = body(chain_id, 1);
            let lane = TxEip8430 { nonce_key: U256::from(1), ..body(chain_id, 1) };
            let free =
                TxEip8430 { nonce_key: U256::MAX, valid_before: head + 10, ..body(chain_id, 1) };
            let mut hashes = Vec::new();
            for tx in [account, lane, free] {
                hashes.push(node.rpc.inject_tx(encode(tx, &sender, None)).await.unwrap());
            }

            let built = node.advance_block_synced().await.unwrap();
            let included = hashes_in(built.block());
            for hash in &hashes {
                assert!(included.contains(hash), "{hash} missing from the block");
                let receipt = node.inner.provider.receipt_by_hash(*hash).unwrap().expect("receipt");
                assert!(receipt.status(), "{hash} reverted");
            }
            let pool = &node.inner.pool;
            assert!(hashes.iter().all(|hash| pool.get(hash).is_none()), "included txs leave");
        },
    )
    .await;
}

/// A sponsored lane transaction whose payer spent its balance earlier in the block fails. Only the
/// rest of its lane is skipped: the sender's account-nonce transaction and its other lane are
/// still built.
#[tokio::test]
async fn a_failed_lane_transaction_skips_only_its_lane() {
    reth_tracing::init_test_tracing();
    let (sender, payer) = (signer(1), signer(2));
    let reservation = U256::from(GAS_LIMIT + 5_100) * U256::from(MAX_FEE);
    let spec = chain_spec(&[
        (sender.address(), U256::from(10u128.pow(21))),
        (payer.address(), reservation * U256::from(2)),
    ]);
    let chain_id = spec.chain().id();

    with_mantle_node(spec, mantle_payload_attributes, TreeConfig::default(), |node, _client| {
        async move {
            let mut node = node;
            node.advance_block_synced().await.unwrap();

            // The payer moves most of its balance away first: it pays the highest tip.
            let drain = TransactionRequest::default()
                .with_chain_id(chain_id)
                .with_nonce(0)
                .with_to(TARGET)
                .with_value(reservation + reservation / U256::from(2))
                .with_gas_limit(21_000)
                .with_max_fee_per_gas(MAX_FEE)
                .with_max_priority_fee_per_gas(MAX_FEE);
            let drain = TransactionTestContext::sign_tx(payer.clone(), drain).await;
            let drain = node.rpc.inject_tx(drain.encoded_2718().into()).await.unwrap();

            let sponsored = TxEip8430 {
                nonce_key: U256::from(1),
                payer: Payer::named(payer.address()).unwrap(),
                ..body(chain_id, 3)
            };
            let failing =
                node.rpc.inject_tx(encode(sponsored, &sender, Some(&payer))).await.unwrap();
            let next =
                TxEip8430 { nonce_key: U256::from(1), nonce_sequence: 1, ..body(chain_id, 2) };
            let next = node.rpc.inject_tx(encode(next, &sender, None)).await.unwrap();
            let other_lane = TxEip8430 { nonce_key: U256::from(2), ..body(chain_id, 1) };
            let other_lane = node.rpc.inject_tx(encode(other_lane, &sender, None)).await.unwrap();
            let account =
                node.rpc.inject_tx(encode(body(chain_id, 1), &sender, None)).await.unwrap();

            let built = node.advance_block_synced().await.unwrap();
            let included = hashes_in(built.block());
            assert!(included.contains(&drain));
            assert!(!included.contains(&failing), "the payer can no longer pay");
            assert!(!included.contains(&next), "the rest of the failed lane is skipped");
            assert!(included.contains(&other_lane), "another lane of the sender is unaffected");
            assert!(included.contains(&account), "the sender's account nonce is unaffected");
        }
    })
    .await;
}

/// A transaction whose validity window closes before the block being built is left out, and the
/// pool drops it once that block is canonical.
#[tokio::test]
async fn an_expired_transaction_is_left_out_of_the_block() {
    reth_tracing::init_test_tracing();
    let sender = signer(1);
    let spec = chain_spec(&[(sender.address(), U256::from(10u128.pow(21)))]);
    let chain_id = spec.chain().id();

    with_mantle_node(
        spec,
        mantle_payload_attributes,
        TreeConfig::default(),
        |node, _client| async move {
            let mut node = node;
            let head = node.advance_block_synced().await.unwrap().block().timestamp();
            let free =
                TxEip8430 { nonce_key: U256::MAX, valid_before: head + 5, ..body(chain_id, 1) };
            let hash = node.rpc.inject_tx(encode(free, &sender, None)).await.unwrap();

            node.set_next_payload_timestamp(head + 30).unwrap();
            let built = node.advance_block_synced().await.unwrap();
            assert!(!hashes_in(built.block()).contains(&hash));
            assert!(node.inner.pool.get(&hash).is_none());
        },
    )
    .await;
}
