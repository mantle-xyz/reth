//! Mainnet transaction replay tests.
//!
//! Replays real Mantle mainnet transactions on op-evm2, the EVM the node executes blocks with,
//! and compares the gas used, the status and the fees with the on-chain receipts.
//!
//! State is loaded from pre-fetched JSON fixtures (generated via `debug_traceTransaction` +
//! `prestateTracer`), so tests run offline with no RPC dependency. Every fixture is from Arsia or
//! later: op-evm2 executes no earlier Mantle block, and the node forwards queries about those to
//! a historical node.
//!
//! Run with:
//!   cargo test -p mantle-reth-integration-tests --test replay -- --nocapture

use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_eips::Decodable2718;
use alloy_op_hardforks::MANTLE_MAINNET_ARSIA_TIMESTAMP;
use alloy_primitives::{Address, B256, Bytes, U256, hex, keccak256};
use evm2::{AccountInfo, bytecode::Bytecode, env::BlockEnv, evm::InMemoryDB};
use op_alloy_consensus::OpTxEnvelope;
use op_evm2::{
    L1BlockInfo, OpEvmTypes, OpSpecId, OpTx, OpVersion,
    constants::{
        ECOTONE_L1_BLOB_BASE_FEE_SLOT, ECOTONE_L1_FEE_SCALARS_SLOT, GAS_ORACLE_CONTRACT,
        L1_BASE_FEE_SLOT, L1_BLOCK_CONTRACT, OPERATOR_FEE_JOVIAN_MULTIPLIER,
        OPERATOR_FEE_SCALARS_SLOT, TOKEN_RATIO_SLOT,
    },
    op_evm, op_precompiles,
};
use serde_json::Value;
use std::convert::Infallible;

const CHAIN_ID: u64 = 5000;

fn parse_u256(v: &Value) -> U256 {
    v.as_str().expect("hex string").parse().expect("valid U256")
}

fn parse_bytes(v: &Value) -> Bytes {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex").into()
}

/// The transaction as the chain included it, checked against the fixture's hash and sender.
fn load_tx(fixture: &Value) -> Recovered<OpTx> {
    let raw = parse_bytes(&fixture["raw_tx"]);
    let tx = OpTxEnvelope::decode_2718_exact(&raw).expect("valid raw transaction");
    let hash: B256 = fixture["tx_hash"].as_str().unwrap().parse().unwrap();
    assert_eq!(*tx.tx_hash(), hash, "transaction hash");
    let sender = tx.recover_signer().expect("valid signature");
    assert_eq!(sender, fixture["sender"].as_str().unwrap().parse::<Address>().unwrap(), "sender");
    Recovered::new_unchecked(OpTx::from_encoded(tx, raw), sender)
}

/// The state the transaction started from: the accounts and slots it accessed.
fn load_prestate(fixture: &Value) -> InMemoryDB {
    let mut db = InMemoryDB::default();
    for (address, state) in fixture["prestate"].as_object().unwrap() {
        let address: Address = address.parse().expect("valid address");
        let code = state.get("code").map(parse_bytes).unwrap_or_default();
        db.insert_account_info(
            &address,
            AccountInfo {
                balance: state.get("balance").map(parse_u256).unwrap_or_default(),
                nonce: state.get("nonce").and_then(Value::as_u64).unwrap_or_default(),
                code_hash: keccak256(&code),
                code: Some(Bytecode::new_raw(code)),
                ..Default::default()
            },
        );
        for (slot, value) in state.get("storage").and_then(Value::as_object).into_iter().flatten() {
            db.insert_account_storage(&address, &slot.parse().unwrap(), &parse_u256(value));
        }
    }
    db
}

/// The fee parameters of the block, by contract and slot. op-geth reads them outside the EVM, so
/// the prestate does not have them.
fn fee_slots(fixture: &Value) -> [(Address, U256, U256); 5] {
    let l1 = &fixture["l1_block_info"];
    [
        (L1_BLOCK_CONTRACT, L1_BASE_FEE_SLOT, parse_u256(&l1["l1_base_fee"])),
        (L1_BLOCK_CONTRACT, ECOTONE_L1_FEE_SCALARS_SLOT, parse_u256(&l1["ecotone_scalars"])),
        (L1_BLOCK_CONTRACT, ECOTONE_L1_BLOB_BASE_FEE_SLOT, parse_u256(&l1["blob_base_fee"])),
        (L1_BLOCK_CONTRACT, OPERATOR_FEE_SCALARS_SLOT, parse_u256(&l1["operator_fee_packed"])),
        (GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT, parse_u256(&l1["token_ratio"])),
    ]
}

/// Compares the scalars op-evm2 decodes from the `L1Block` contract with those of the receipt.
fn assert_l1_scalars(fixture: &Value, slots: &[(Address, U256, U256)]) {
    let info = L1BlockInfo::try_fetch::<Infallible>(
        |slot| {
            let value = slots.iter().find(|(a, s, _)| *a == L1_BLOCK_CONTRACT && *s == slot);
            Ok(value.unwrap_or_else(|| panic!("no fixture value for L1Block slot {slot}")).2)
        },
        U256::from(fixture["block_number"].as_u64().unwrap()),
        OpSpecId::ARSIA,
    )
    .unwrap();
    let expected = |key: &str| parse_u256(&fixture[key]);
    assert_eq!(info.l1_base_fee_scalar, expected("expected_l1_base_fee_scalar"));
    assert_eq!(info.l1_blob_base_fee_scalar, Some(expected("expected_l1_blob_base_fee_scalar")));
    assert_eq!(info.operator_fee_scalar, Some(expected("expected_operator_fee_scalar")));
    assert_eq!(info.operator_fee_constant, Some(expected("expected_operator_fee_constant")));
    assert_eq!(
        info.da_footprint_gas_scalar.map(u64::from),
        fixture["expected_da_footprint_gas_scalar"].as_u64()
    );
}

fn replay_fixture(fixture_json: &str) {
    let fixture: Value = serde_json::from_str(fixture_json).expect("valid fixture JSON");
    let block_number = fixture["block_number"].as_u64().unwrap();
    let timestamp = fixture["timestamp"].as_u64().unwrap();
    assert!(timestamp >= MANTLE_MAINNET_ARSIA_TIMESTAMP, "op-evm2 executes from Arsia only");

    let tx = load_tx(&fixture);
    let is_deposit = matches!(tx.inner().tx, op_evm2::OpTypedTx::Deposit(_));
    let mut db = load_prestate(&fixture);
    // A deposit pays no fee. The L1 attributes deposit writes these slots itself, so its own
    // prestate has to stay as it is.
    if !is_deposit {
        let slots = fee_slots(&fixture);
        assert_l1_scalars(&fixture, &slots);
        for (contract, slot, value) in slots {
            if !db.cache.accounts.contains_key(&contract) {
                db.insert_account_info(&contract, AccountInfo::default());
            }
            db.insert_account_storage(&contract, &slot, &value);
        }
    }

    let env = &fixture["block_env"];
    let block = BlockEnv::<OpEvmTypes> {
        number: U256::from(block_number),
        beneficiary: env["beneficiary"].as_str().unwrap().parse().unwrap(),
        timestamp: U256::from(timestamp),
        gas_limit: U256::from(env["gas_limit"].as_u64().unwrap()),
        basefee: U256::from(env["base_fee_per_gas"].as_u64().unwrap()),
        prevrandao: env["mix_hash"].as_str().unwrap().parse::<B256>().unwrap().into(),
        ..Default::default()
    };
    let version = OpVersion::new(OpSpecId::ARSIA, CHAIN_ID);
    let mut evm = op_evm(version, block, &mut db, op_precompiles);
    let result =
        evm.transact(&tx).unwrap_or_else(|e| panic!("replay failed: {e:?}")).detach().result;

    let gas_used = result.tx_gas_used();
    println!(
        "TX {}: block={block_number}, gas={gas_used}, status={}, l1_fee={}, operator_fee={}",
        fixture["tx_hash"].as_str().unwrap(),
        result.status,
        result.ext.l1_fee,
        result.ext.operator_fee,
    );
    assert_eq!(result.status, fixture["expected_status"].as_bool().unwrap_or(true), "status");
    assert_eq!(gas_used, fixture["expected_gas_used"].as_u64().unwrap(), "gas used");

    // What the sender was charged, not only what the parameters say.
    let (l1_fee, operator_fee) = if is_deposit {
        (U256::ZERO, U256::ZERO)
    } else {
        let scalar = parse_u256(&fixture["expected_operator_fee_scalar"]);
        let constant = parse_u256(&fixture["expected_operator_fee_constant"]);
        let per_gas = scalar * U256::from(OPERATOR_FEE_JOVIAN_MULTIPLIER);
        (parse_u256(&fixture["expected_l1_fee"]), U256::from(gas_used) * per_gas + constant)
    };
    assert_eq!(result.ext.l1_fee, l1_fee, "L1 fee");
    assert_eq!(result.ext.operator_fee, operator_fee, "operator fee");
}

// ============ Test Cases ============

#[test]
fn replay_arsia_eip1559() {
    replay_fixture(include_str!("fixtures/arsia_eip1559.json"));
}

#[test]
fn replay_arsia_single_user_tx() {
    replay_fixture(include_str!("fixtures/arsia_single.json"));
}

/// Replay an Arsia-era deposit transaction (type 0x7e, the per-block L1-attributes tx).
#[test]
fn replay_arsia_deposit() {
    replay_fixture(include_str!("fixtures/arsia_deposit.json"));
}

/// Replay an Arsia-era reverted transaction (on-chain status=0, gas still consumed).
#[test]
fn replay_arsia_revert() {
    replay_fixture(include_str!("fixtures/arsia_revert.json"));
}

/// Replay an Arsia-era contract deployment (CREATE, to == null).
#[test]
fn replay_arsia_create() {
    replay_fixture(include_str!("fixtures/arsia_create.json"));
}
