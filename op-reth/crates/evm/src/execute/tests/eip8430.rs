//! Import the signed block built by alloy and compare receipt bytes and trie roots.
use super::*;
use alloy_consensus::{
    TrieAccount,
    proofs::{calculate_receipt_root, state_root_unhashed, storage_root_unhashed},
    transaction::SignerRecoverable,
};
use alloy_eips::{Decodable2718, Encodable2718};
use alloy_op_hardforks::MantleHardfork;
use alloy_primitives::{B256, Bytes};
use reth_chainspec::ForkCondition;

#[test]
fn native_block_matches_alloy_receipts_and_state() {
    let f: serde_json::Value = serde_json::from_str(alloy_op_evm::EIP8430_BLOCK_FIXTURE).unwrap();
    let timestamp = f["timestamp"].as_u64().unwrap();
    let chain = OpChainSpecBuilder::default()
        .chain(f["chainId"].as_u64().unwrap().into())
        .genesis(alloy_genesis::Genesis::default())
        .with_fork(MantleHardfork::Skadi, ForkCondition::Timestamp(0))
        .with_fork(MantleHardfork::MantleEIP8430Upgrade, ForkCondition::Timestamp(timestamp))
        .build();
    let mut db = StateProviderTest::default();
    for row in f["accounts"].as_array().unwrap() {
        let code: Bytes = row["code"].as_str().unwrap().parse().unwrap();
        db.insert_account(
            row["address"].as_str().unwrap().parse().unwrap(),
            Account {
                balance: row["balance"].as_str().unwrap().parse().unwrap(),
                ..Default::default()
            },
            (!code.is_empty()).then_some(code),
            HashMap::default(),
        );
    }
    let rows = f["transactions"].as_array().unwrap();
    let txs: Vec<_> = rows
        .iter()
        .map(|row| {
            let raw: Bytes = row["raw"].as_str().unwrap().parse().unwrap();
            OpTransactionSigned::decode_2718_exact(&raw).unwrap()
        })
        .collect();
    let senders = txs.iter().map(|tx| tx.recover_signer().unwrap()).collect();
    let receipts_root: B256 = f["receiptsRoot"].as_str().unwrap().parse().unwrap();
    let state_root: B256 = f["stateRoot"].as_str().unwrap().parse().unwrap();
    let header = Header {
        number: f["blockNumber"].as_u64().unwrap(),
        timestamp,
        gas_limit: f["gasLimit"].as_u64().unwrap(),
        base_fee_per_gas: f["baseFee"].as_u64(),
        beneficiary: f["beneficiary"].as_str().unwrap().parse().unwrap(),
        receipts_root,
        state_root,
        ..Default::default()
    };
    let out = execute_block(Arc::new(chain), &db, header, txs, senders);
    assert_eq!(out.receipts.len(), rows.len());
    let receipts: Vec<_> =
        out.receipts.iter().map(alloy_consensus::TxReceipt::with_bloom_ref).collect();
    for (receipt, row) in receipts.iter().zip(rows) {
        assert_eq!(
            Bytes::from(receipt.encoded_2718()),
            row["receipt"].as_str().unwrap().parse::<Bytes>().unwrap()
        );
    }
    assert_eq!(calculate_receipt_root(&receipts), receipts_root);
    // All three parent accounts change in this fixture and their initial storage is empty.
    for row in f["accounts"].as_array().unwrap() {
        assert!(
            out.state
                .state
                .contains_key(&row["address"].as_str().unwrap().parse::<Address>().unwrap())
        );
    }
    let root = state_root_unhashed(out.state.state.iter().filter_map(|(address, account)| {
        let info = account.info.as_ref()?;
        let storage_root = storage_root_unhashed(
            account
                .storage
                .iter()
                .filter(|(_, slot)| !slot.present_value.is_zero())
                .map(|(key, slot)| ((*key).into(), slot.present_value)),
        );
        Some((
            *address,
            TrieAccount {
                nonce: info.nonce,
                balance: info.balance,
                code_hash: info.code_hash,
                storage_root,
            },
        ))
    }));
    assert_eq!(root, state_root);
}
