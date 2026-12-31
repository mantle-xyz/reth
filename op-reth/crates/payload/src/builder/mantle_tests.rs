//! `[MANTLE]` Builder-level tests of the EIP-7934 block size budget (`mantle-reth-block-size`),
//! whose arithmetic is tested in that crate, and of pool transactions below the base fee.

use super::{ExecutionInfo, OpPayloadBuilderCtx, RethPayloadTransactions};
use crate::{
    OpPayloadBuilderAttributes, config::OpBuilderConfig, is_invalid_derived_payload_error,
};
use alloy_consensus::{
    Header, SignableTransaction, TxEip1559,
    transaction::{Recovered, TxHashRef},
};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B64, B256, Bytes, Signature, TxHash, TxKind, U256};
use mantle_reth_block_size::{BLOCK_SIZE_PACKING_TARGET, BlockSizeBudget, RawSizeAdmission};
use mantle_reth_chainspec::MANTLE_MAINNET;
use reth_basic_payload_builder::PayloadConfig;
use reth_chainspec::EthereumHardforks;
use reth_evm::{database::StateProviderDatabase, execute::BlockBuilder};
use reth_optimism_chainspec::{OpChainSpec, OpChainSpecBuilder};
use reth_optimism_evm::OpEvmConfig;
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_txpool::OpPooledTransaction;
use reth_payload_builder_primitives::PayloadBuilderError;
use reth_payload_util::PayloadTransactionsFixed;
use reth_primitives_traits::SealedHeader;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_storage_api::StateProvider;
use reth_transaction_pool::PoolTransaction;
use std::sync::Arc;

const LIMB: u64 = alloy_op_hardforks::MANTLE_MAINNET_LIMB_TIMESTAMP;

fn ctx(
    chain_spec: Arc<OpChainSpec>,
    timestamp: u64,
    gas_limit: u64,
) -> OpPayloadBuilderCtx<OpEvmConfig> {
    let parent = SealedHeader::seal_slow(Header {
        gas_limit,
        timestamp: timestamp - 1,
        ..Default::default()
    });
    let attributes = OpPayloadBuilderAttributes {
        timestamp,
        gas_limit: Some(gas_limit),
        // Holocene and Jovian attributes, ignored before those forks.
        eip_1559_params: Some(B64::ZERO),
        min_base_fee: Some(0),
        parent_beacon_block_root: Some(B256::ZERO),
        ..Default::default()
    };
    OpPayloadBuilderCtx {
        evm_config: OpEvmConfig::optimism(chain_spec.clone()),
        builder_config: OpBuilderConfig::default(),
        chain_spec,
        config: PayloadConfig {
            parent_header: Arc::new(parent),
            parent_block_info: None,
            payload_id: attributes.id,
            attributes,
        },
        cancel: Default::default(),
        best_payload: None,
    }
}

fn pooled_tx(signer: Address, input_length: usize, gas_limit: u64) -> OpPooledTransaction {
    let tx: OpTransactionSigned = TxEip1559 {
        chain_id: 10,
        gas_limit,
        max_fee_per_gas: 1,
        max_priority_fee_per_gas: 1,
        to: TxKind::Call(Address::repeat_byte(0x22)),
        input: Bytes::from(vec![0; input_length]),
        ..Default::default()
    }
    .into_signed(Signature::test_signature())
    .into();
    let encoded_length = tx.encode_2718_len();
    OpPooledTransaction::new(Recovered::new_unchecked(tx, signer), encoded_length)
}

/// Whether the budget `execute_sequencer_transactions` starts the block with limits its size: a
/// disabled budget admits any transaction.
fn size_is_limited(chain_spec: Arc<OpChainSpec>, timestamp: u64) -> bool {
    let state = MockEthProvider::<OpPrimitives>::new();
    let mut db = StateProviderDatabase::new((&state).into_evm_state_provider());
    let ctx = ctx(chain_spec, timestamp, 30_000_000);
    let mut builder = ctx.block_builder(&mut db).expect("block builder can be created");
    let info = ctx.execute_sequencer_transactions(&mut builder, None).expect("no sequencer txs");
    info.block_size.admission(BLOCK_SIZE_PACKING_TARGET, false) != RawSizeAdmission::Fits
}

#[test]
fn the_builder_enables_the_budget_only_on_mantle_from_osaka() {
    assert!(size_is_limited(MANTLE_MAINNET.clone(), LIMB));
    assert!(!size_is_limited(MANTLE_MAINNET.clone(), LIMB - 1));

    let op_osaka = Arc::new(OpChainSpecBuilder::optimism_mainnet().karst_activated().build());
    assert!(op_osaka.is_osaka_active_at_timestamp(1), "the OP case must be past Osaka");
    assert!(!size_is_limited(op_osaka, 1));
}

/// Runs the pool loop on a funded signer with `budget`, returning the included transactions.
fn included(budget: BlockSizeBudget, txs: Vec<OpPooledTransaction>) -> Vec<TxHash> {
    let chain_spec = Arc::new(OpChainSpecBuilder::optimism_mainnet().regolith_activated().build());
    included_by(ctx(chain_spec, 1, 100_000_000), budget, txs)
}

fn included_by(
    ctx: OpPayloadBuilderCtx<OpEvmConfig>,
    budget: BlockSizeBudget,
    txs: Vec<OpPooledTransaction>,
) -> Vec<TxHash> {
    let state = MockEthProvider::<OpPrimitives>::new();
    for tx in &txs {
        state.add_account(tx.sender(), ExtendedAccount::new(0, U256::MAX));
    }
    let mut db = StateProviderDatabase::new((&state).into_evm_state_provider());
    let mut builder = ctx.block_builder(&mut db).expect("block builder can be created");
    let mut info = ExecutionInfo { block_size: budget, ..ExecutionInfo::new() };

    let outcome = ctx
        .execute_best_transactions(
            &mut info,
            &mut builder,
            RethPayloadTransactions(PayloadTransactionsFixed::new(txs)),
            None,
            None,
        )
        .expect("best transactions execute");
    assert!(outcome.is_none());

    let block = builder
        .finish(&state, Some((B256::ZERO, Default::default())))
        .expect("builder finishes")
        .block;
    block.into_block().body.transactions.iter().map(|tx| *TxHashRef::tx_hash(tx)).collect()
}

/// A derived block over the size limit makes its attributes invalid (`-38003`), so the rollup node
/// derives a deposits-only block, rather than a node-local failure that is retried forever.
#[test]
fn a_block_over_the_size_limit_is_an_invalid_derived_payload() {
    let budget = BlockSizeBudget::new(true, true, 1, false);
    assert!(budget.validate_final_rlp_length(BLOCK_SIZE_PACKING_TARGET).is_ok());

    // As `OpBuilder::build` reports it.
    let err = budget
        .validate_final_rlp_length(usize::MAX)
        .map_err(PayloadBuilderError::other)
        .expect_err("a block over the limit fails");
    assert!(is_invalid_derived_payload_error(&err), "{err:?}");
}

#[test]
fn a_pool_tx_over_the_packing_target_is_skipped_only_when_the_budget_is_enabled() {
    let signer = Address::repeat_byte(0x11);
    // Both at nonce 0: whichever executes first takes the nonce, so the block shows which one the
    // size check let through.
    let oversized = pooled_tx(signer, BLOCK_SIZE_PACKING_TARGET, 40_000_000);
    let small = pooled_tx(signer, 0, 21_000);
    let txs = vec![oversized.clone(), small.clone()];

    let enabled = BlockSizeBudget::new(true, true, 1, false);
    assert_eq!(included(enabled, txs.clone()), vec![*small.hash()]);
    assert_eq!(included(BlockSizeBudget::disabled(), txs), vec![*oversized.hash()]);
}

/// A pool transaction whose fee cap is below the block's base fee is skipped, and the build goes on
/// to the next one.
#[test]
fn a_pool_tx_below_the_base_fee_is_skipped() {
    let base_fee = 1_000_000_000;
    let chain_spec = Arc::new(OpChainSpecBuilder::optimism_mainnet().regolith_activated().build());
    let mut ctx = ctx(chain_spec, 1, 100_000_000);
    ctx.config.parent_header = Arc::new(SealedHeader::seal_slow(Header {
        base_fee_per_gas: Some(base_fee),
        ..ctx.config.parent_header.header().clone()
    }));
    let pooled = |signer, max_fee_per_gas| {
        let tx: OpTransactionSigned = TxEip1559 {
            chain_id: 10,
            gas_limit: 21_000,
            max_fee_per_gas,
            to: TxKind::Call(Address::repeat_byte(0x22)),
            ..Default::default()
        }
        .into_signed(Signature::test_signature())
        .into();
        let encoded_length = tx.encode_2718_len();
        let tx = Recovered::new_unchecked(tx, Address::repeat_byte(signer));
        OpPooledTransaction::new(tx, encoded_length)
    };
    // The block's base fee is within an eighth of its parent's.
    let underpriced = pooled(0x11, u128::from(base_fee / 2));
    let covered = pooled(0x33, u128::from(base_fee * 2));

    let txs = vec![underpriced, covered.clone()];
    assert_eq!(included_by(ctx, BlockSizeBudget::disabled(), txs), vec![*covered.hash()]);
}
