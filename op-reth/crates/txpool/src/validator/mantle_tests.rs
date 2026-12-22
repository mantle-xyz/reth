//! `[MANTLE]` The pool's fee reservation and gas limit on Mantle: from Arsia a transaction reserves
//! its L1 data fee, scaled by the token ratio, and its operator fee.

use super::{L1_INFO_GAS_OVERHEAD, operator_fee_addition, token_ratio_or_last};
use crate::{OpPooledTransaction, OpPooledTx, OpTransactionValidator};
use alloy_consensus::{
    Block, BlockBody, Header, SignableTransaction, Transaction, TxEip1559, transaction::Recovered,
};
use alloy_eips::eip2718::Encodable2718;
use alloy_op_hardforks::MANTLE_MAINNET_ARSIA_TIMESTAMP as ARSIA;
use alloy_primitives::{Address, Bytes, Signature, TxKind, U256, hex};
use mantle_reth_chainspec::MANTLE_MAINNET;
use op_alloy_consensus::TxDeposit;
use op_evm2::{
    OpSpecId,
    constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT},
};
use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec};
use reth_optimism_evm::{OpEvmConfig, spec_by_timestamp_after_bedrock};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_primitives_traits::{SealedBlock, transaction::error::InvalidTransactionError};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_storage_api::errors::ProviderError;
use reth_transaction_pool::{
    CoinbaseTipOrdering, Pool, PoolConfig, PoolTransaction, TransactionOrigin, TransactionPool,
    TransactionValidationOutcome, TransactionValidator, blobstore::InMemoryBlobStore,
    error::InvalidPoolTransactionError, validate::EthTransactionValidatorBuilder,
};
use std::sync::Arc;

const SIGNER: Address = Address::with_last_byte(1);
const BLOCK_GAS_LIMIT: u64 = 200_000_000;
const TOKEN_RATIO: u64 = 3_000;
const L1_BASE_FEE: u64 = 1_000_000_000;
const BASE_FEE_SCALAR: u32 = 12_345;
const OPERATOR_FEE_SCALAR: u32 = 7;
const OPERATOR_FEE_CONSTANT: u64 = 11;
const MAX_FEE_PER_GAS: u64 = 1_000_000_000;

type Client = MockEthProvider<OpPrimitives, Arc<OpChainSpec>>;
type Validator = OpTransactionValidator<Client, OpPooledTransaction, OpEvmConfig>;

/// The L1 info deposit of an Arsia block, with a zero blob base fee.
fn l1_info_deposit() -> OpTransactionSigned {
    let mut input = hex!("49e72383").to_vec();
    input.extend(BASE_FEE_SCALAR.to_be_bytes());
    input.extend([0; 4 + 8 * 3]); // blob base fee scalar, sequence number, L1 time and number
    input.extend(U256::from(L1_BASE_FEE).to_be_bytes::<32>());
    input.extend([0; 32 * 3]); // blob base fee, L1 block hash, batcher hash
    input.extend(OPERATOR_FEE_SCALAR.to_be_bytes());
    input.extend(OPERATOR_FEE_CONSTANT.to_be_bytes());
    input.extend(400u16.to_be_bytes()); // DA footprint gas scalar
    TxDeposit { input: Bytes::from(input), ..Default::default() }.into()
}

fn set_token_ratio(client: &Client, ratio: u64) {
    let slot = (TOKEN_RATIO_SLOT.into(), U256::from(ratio));
    client.add_account(
        GAS_ORACLE_CONTRACT,
        ExtendedAccount::new(0, U256::ZERO).extend_storage([slot]),
    );
}

/// Moves `validator` to a new head with `deposit`, as the pool's maintenance does.
fn new_head(validator: &Validator, timestamp: u64, deposit: OpTransactionSigned) {
    validator.on_new_head_block(&SealedBlock::seal_slow(Block {
        header: Header { number: 1, timestamp, gas_limit: BLOCK_GAS_LIMIT, ..Default::default() },
        body: BlockBody { transactions: vec![deposit], ..Default::default() },
    }));
}

/// A validator of `chain_spec` on a head at Arsia, for a [`SIGNER`] with `balance`.
fn validator_on(chain_spec: Arc<OpChainSpec>, balance: U256) -> (Validator, Client) {
    let client = MockEthProvider::<OpPrimitives>::new()
        .with_chain_spec(chain_spec.clone())
        .with_genesis_block();
    client.add_account(SIGNER, ExtendedAccount::new(0, balance));
    set_token_ratio(&client, TOKEN_RATIO);
    let inner =
        EthTransactionValidatorBuilder::new(client.clone(), OpEvmConfig::optimism(chain_spec))
            .build(InMemoryBlobStore::default());
    let validator = OpTransactionValidator::new(inner);
    new_head(&validator, ARSIA, l1_info_deposit());
    (validator, client)
}

fn validator(balance: U256) -> (Validator, Client) {
    validator_on(MANTLE_MAINNET.clone(), balance)
}

fn pooled_tx(chain_id: u64, nonce: u64, gas_limit: u64) -> OpPooledTransaction {
    let tx: OpTransactionSigned = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: MAX_FEE_PER_GAS.into(),
        to: TxKind::Call(Address::with_last_byte(0x42)),
        ..Default::default()
    }
    .into_signed(Signature::test_signature())
    .into();
    let encoded_length = tx.encode_2718_len();
    OpPooledTransaction::new(Recovered::new_unchecked(tx, SIGNER), encoded_length)
}

fn tx(nonce: u64) -> OpPooledTransaction {
    pooled_tx(MANTLE_MAINNET.chain.id(), nonce, 21_000)
}

/// The L1 data fee of `tx` before the token ratio, from the formula: the transaction is shorter
/// than the minimum of 100 bytes, and the blob base fee is zero.
fn l1_fee_in_eth() -> U256 {
    U256::from(100u64 * 16 * L1_BASE_FEE / 1_000_000 * u64::from(BASE_FEE_SCALAR))
}

fn operator_fee(gas_limit: u64) -> U256 {
    U256::from(gas_limit * u64::from(OPERATOR_FEE_SCALAR) * 100 + OPERATOR_FEE_CONSTANT)
}

/// What `tx` costs its sender on Mantle with the token ratio `ratio`.
fn full_cost(tx: &OpPooledTransaction, ratio: u64) -> U256 {
    let gas = tx.gas_limit();
    U256::from(gas * MAX_FEE_PER_GAS) + l1_fee_in_eth() * U256::from(ratio) + operator_fee(gas)
}

async fn validate(
    validator: &Validator,
    tx: OpPooledTransaction,
) -> TransactionValidationOutcome<OpPooledTransaction> {
    validator.validate_one(TransactionOrigin::External, tx).await
}

/// The cost the pool accounts `tx` with.
async fn admitted_cost(validator: &Validator, tx: OpPooledTransaction) -> U256 {
    match validate(validator, tx).await {
        TransactionValidationOutcome::Valid { transaction, .. } => {
            *transaction.transaction().cost()
        }
        outcome => panic!("expected a valid transaction, got {outcome:?}"),
    }
}

#[tokio::test]
async fn reserves_the_scaled_l1_fee_and_the_operator_fee_once() {
    let (validator, _) = validator(U256::MAX);
    assert_eq!(admitted_cost(&validator, tx(0)).await, full_cost(&tx(0), TOKEN_RATIO));

    // Validating a transaction again replaces its reservation.
    let TransactionValidationOutcome::Valid { transaction, .. } = validate(&validator, tx(0)).await
    else {
        panic!("expected a valid transaction")
    };
    let again = admitted_cost(&validator, transaction.into_transaction()).await;
    assert_eq!(again, full_cost(&tx(0), TOKEN_RATIO));
}

/// The reservation equals what op-evm2 charges with the same parameters.
#[tokio::test]
async fn reservation_matches_the_executor() {
    let (validator, _) = validator(U256::MAX);
    let info = validator.block_info.l1_block_info.read().clone();
    let (tx, spec) = (tx(0), OpSpecId::ARSIA);
    let encoded = OpPooledTx::encoded_2718(&tx).into_owned();
    let charged = info.calculate_tx_l1_cost(&encoded, spec) +
        info.operator_fee_charge(&encoded, U256::from(tx.gas_limit()), spec);
    assert_eq!(admitted_cost(&validator, tx.clone()).await, *tx.cost() + charged);
}

#[tokio::test]
async fn balance_must_cover_the_full_cost() {
    let cost = full_cost(&tx(0), TOKEN_RATIO);
    assert_eq!(admitted_cost(&validator(cost).0, tx(0)).await, cost);

    let outcome = validate(&validator(cost - U256::from(1)).0, tx(0)).await;
    assert!(
        matches!(
            &outcome,
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(
                    _
                ))
            )
        ),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_new_head_updates_the_token_ratio() {
    let (validator, client) = validator(U256::MAX);
    set_token_ratio(&client, TOKEN_RATIO + 1);
    assert_eq!(admitted_cost(&validator, tx(0)).await, full_cost(&tx(0), TOKEN_RATIO));

    new_head(&validator, ARSIA + 2, l1_info_deposit());
    assert_eq!(admitted_cost(&validator, tx(0)).await, full_cost(&tx(0), TOKEN_RATIO + 1));
}

#[test]
fn a_failed_read_keeps_the_last_token_ratio() {
    let last = U256::from(TOKEN_RATIO);
    let new = U256::from(TOKEN_RATIO + 1);
    assert_eq!(token_ratio_or_last(Ok(Some(new)), last), new);
    assert_eq!(token_ratio_or_last(Ok(None), last), U256::ZERO);
    assert_eq!(token_ratio_or_last(Err(ProviderError::BestBlockNotFound), last), last);
}

/// `GasOracle`'s slot 0 has another meaning on OP, whose L1 fee is not scaled.
#[tokio::test]
async fn op_chains_ignore_the_token_ratio() {
    let (validator, _) = validator_on(OP_MAINNET.clone(), U256::MAX);
    assert_eq!(validator.block_info.l1_block_info.read().token_ratio, U256::ZERO);

    let tx = pooled_tx(OP_MAINNET.chain.id(), 0, 21_000);
    assert_eq!(admitted_cost(&validator, tx.clone()).await, full_cost(&tx, 1));
}

/// Two transactions that the sender can afford one at a time, but not together: the second is
/// queued, not pending.
#[tokio::test]
async fn consecutive_nonces_cannot_overdraw_the_balance() {
    for (balance, pending) in [
        (full_cost(&tx(0), TOKEN_RATIO) * U256::from(2), vec![0, 1]),
        (full_cost(&tx(0), TOKEN_RATIO) * U256::from(2) - U256::from(1), vec![0]),
    ] {
        let pool = Pool::new(
            validator(balance).0,
            CoinbaseTipOrdering::default(),
            InMemoryBlobStore::default(),
            PoolConfig::default(),
        );
        for nonce in 0..2 {
            pool.add_transaction(TransactionOrigin::External, tx(nonce)).await.unwrap();
        }
        let nonces: Vec<_> =
            pool.get_pending_transactions_by_sender(SIGNER).iter().map(|tx| tx.nonce()).collect();
        assert_eq!(nonces, pending, "balance {balance}");
    }
}

/// Mantle activates Isthmus with Skadi, before it has an operator fee. No fee is reserved then,
/// because the L1 info stays in the Bedrock format, without its parameters, until Arsia.
#[tokio::test]
async fn operator_fee_starts_at_arsia() {
    let (validator, _) = validator(U256::MAX);
    let encoded = OpPooledTx::encoded_2718(&tx(0)).into_owned();
    let reserved = |timestamp| {
        let info = validator.block_info.l1_block_info.read().clone();
        let spec = spec_by_timestamp_after_bedrock(&*MANTLE_MAINNET, timestamp);
        operator_fee_addition(&info, spec, &encoded, 21_000)
    };
    assert_eq!(reserved(ARSIA), operator_fee(21_000));

    let bedrock = [&hex!("015d8eb9")[..], &[0; 256]].concat();
    let deposit = TxDeposit { input: Bytes::from(bedrock), ..Default::default() };
    new_head(&validator, ARSIA - 1, deposit.into());
    assert_eq!(reserved(ARSIA - 1), U256::ZERO);
}

/// The pool leaves room for the L1 info deposit's 1,000,000 gas and, as Mantle has no EIP-7825
/// cap, admits a transaction up to there.
#[tokio::test]
async fn gas_limit_leaves_room_for_the_l1_info_deposit() {
    assert_eq!(L1_INFO_GAS_OVERHEAD, 1_000_000);
    let (validator, _) = validator(U256::MAX);
    let tx = |gas_limit| pooled_tx(MANTLE_MAINNET.chain.id(), 0, gas_limit);
    let max = BLOCK_GAS_LIMIT - 1_000_000;

    assert!(validate(&validator, tx(max)).await.is_valid());
    let outcome = validate(&validator, tx(max + 1)).await;
    assert!(
        matches!(
            &outcome,
            TransactionValidationOutcome::Invalid(_, InvalidPoolTransactionError::ExceedsGasLimit(gas, limit))
                if (*gas, *limit) == (max + 1, max)
        ),
        "{outcome:?}"
    );
}
