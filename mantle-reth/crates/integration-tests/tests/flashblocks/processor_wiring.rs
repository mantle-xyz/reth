//! State carried by the processor's three ways of building pending state.
//!
//! `StateProcessor` extends the overlay with a later slice of the same block,
//! opens the next block on top of it, or rebuilds every block of the overlay
//! from the canonical parent. Each path has to hand the next transaction the
//! state the previous ones left behind. These tests go through the processor
//! (not a stand-alone slice runner) with a counter contract whose every call
//! reads the value the previous call wrote, so a path that read a stale state
//! shows up as a wrong count and a different gas charge.
//!
//! The first two tests do not tell the extension apart from the processor's
//! fallback for a missing live state (`build_pending_state` from the canonical
//! parent, logged as "live pending state unavailable"): the fallback reaches
//! the same state and reuses the earlier transactions' cached results and
//! execution times, so nothing a test can read differs. Forcing the fallback on
//! both paths leaves these tests passing. In normal operation the live state is
//! present whenever these paths run; the third test covers the rebuild itself.

use std::sync::Arc;

use alloy_consensus::TxReceipt;
use alloy_genesis::GenesisAccount;
use alloy_primitives::{Address, B256, U256, address, bytes, keccak256};
use alloy_rpc_types_engine::PayloadId;
use alloy_rpc_types_eth::BlockNumberOrTag;
use mantle_reth_flashblocks::{EthApiOverrideServer, PendingBlocks};
use op_alloy_rpc_types::OpTransactionReceipt;
use reth_chainspec::EthChainSpec;
use reth_optimism_chainspec::OpChainSpec;

use crate::consumer_helpers::{
    FlashblockBuilder, base_slice_builder, flashblocks_test_chain_spec, l1_info_deposit,
    launch_flashblocks_consumer, signed_call,
};

/// Predeploy that increments slot 0 by one on every call:
/// `PUSH1 0 SLOAD PUSH1 1 ADD PUSH1 0 SSTORE STOP`.
const COUNTER: Address = address!("0000000000000000000000000000000000000c0f");

/// The slot [`COUNTER`] increments.
const COUNTER_SLOT: B256 = B256::ZERO;

/// The flashblocks test chain with [`COUNTER`] in genesis.
fn counter_chain_spec() -> Arc<OpChainSpec> {
    let mut genesis = flashblocks_test_chain_spec().genesis().clone();
    genesis.alloc.insert(
        COUNTER,
        GenesisAccount { code: Some(bytes!("60005460010160005500")), ..Default::default() },
    );
    Arc::new(mantle_reth_chainspec::from_mantle_genesis(genesis))
}

fn job_id(n: u8) -> PayloadId {
    PayloadId::new([n; 8])
}

/// The overlay's value of the counter, read through `eth_getStorageAt`.
macro_rules! counter_at {
    ($node:expr, $harness:expr, $tag:expr) => {{
        let api = mantle_reth_flashblocks::EthApiExt::new(
            $node.rpc.inner.eth_api().clone(),
            $node.rpc.inner.eth_handlers().filter.clone(),
            Arc::clone($harness.state()),
            Some(reth_rpc_eth_types::EthConfig::default().max_logs_per_response),
        );
        let value = api
            .storage_at(COUNTER, COUNTER_SLOT.into(), Some($tag.into()))
            .await
            .expect("eth_getStorageAt");
        U256::from_be_bytes(value.0)
    }};
}

fn receipt(pending: &PendingBlocks, hash: B256) -> OpTransactionReceipt {
    pending.get_receipt(hash).cloned().unwrap_or_else(|| panic!("no receipt for {hash}"))
}

fn gas_used(receipt: &OpTransactionReceipt) -> u64 {
    receipt.inner.gas_used
}

/// A later slice of the same block reads the storage the previous slice wrote.
///
/// Goes through `build_pending_state_for_same_block`: the second call finds the
/// counter at 1, not at the parent's 0, so it ends at 2 and pays the cheaper
/// non-zero-to-non-zero `SSTORE`.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_slice_of_the_same_block_reads_the_previous_slice_s_storage() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3, counter_chain_spec());

    let first = signed_call(0, COUNTER, U256::ZERO).await;
    let second = signed_call(1, COUNTER, U256::ZERO).await;
    let (first_hash, second_hash) = (keccak256(&first), keccak256(&second));

    harness.send(base_slice_builder(1).build()).await;
    harness.send(FlashblockBuilder::new(1, 1).prev(1, 0).transactions(vec![first]).build()).await;
    harness.send(FlashblockBuilder::new(1, 2).prev(1, 1).transactions(vec![second]).build()).await;

    let pending = harness.pending().expect("three slices of block 1");
    assert_eq!(pending.latest_block_number(), 1, "premise: one block");
    assert_eq!(pending.latest_flashblock_index(), 2, "premise: extended in place");

    assert_eq!(
        counter_at!(node, harness, BlockNumberOrTag::Pending),
        U256::from(2),
        "the second slice must read the first slice's write, not the parent's zero",
    );
    assert_eq!(
        counter_at!(node, harness, BlockNumberOrTag::Latest),
        U256::ZERO,
        "canonical state is untouched",
    );
    let (first, second) = (receipt(&pending, first_hash), receipt(&pending, second_hash));
    assert!(
        gas_used(&second) < gas_used(&first),
        "the second call updates a non-zero slot and must pay less than the first \
         ({} vs {})",
        gas_used(&second),
        gas_used(&first),
    );
}

/// The first slice of the next block reads the previous block's state.
///
/// Goes through `build_pending_state_for_next_block`: block 2's call finds the
/// counter block 1 left at 1. The bundle keeps one revert per overlay block.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_slice_of_the_next_block_reads_the_previous_block() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3, counter_chain_spec());

    let first = signed_call(0, COUNTER, U256::ZERO).await;
    let second = signed_call(1, COUNTER, U256::ZERO).await;
    let (first_hash, second_hash) = (keccak256(&first), keccak256(&second));

    harness.send(base_slice_builder(1).build()).await;
    harness.send(FlashblockBuilder::new(1, 1).prev(1, 0).transactions(vec![first]).build()).await;
    harness
        .send(
            FlashblockBuilder::new(2, 0)
                .prev(1, 1)
                .transactions(vec![l1_info_deposit(2), second])
                .build(),
        )
        .await;

    let pending = harness.pending().expect("a two-block overlay");
    assert_eq!(pending.earliest_block_number(), 1, "premise: block 1 kept");
    assert_eq!(pending.latest_block_number(), 2, "premise: block 2 opened");

    assert_eq!(
        counter_at!(node, harness, BlockNumberOrTag::Pending),
        U256::from(2),
        "block 2 must read block 1's write",
    );
    let (first, second) = (receipt(&pending, first_hash), receipt(&pending, second_hash));
    assert!(gas_used(&second) < gas_used(&first), "block 2's call updates a non-zero slot");
    assert_eq!(second.inner.block_number, Some(2));
    assert_eq!(pending.get_bundle_state().reverts.len(), 2, "one revert per overlay block");
}

/// A rebuild of the whole overlay from the canonical parent ends where the
/// slice-by-slice build did.
///
/// A rebuilt block 2 while block 1 is only in the overlay goes through
/// `build_pending_state` over both blocks, stepping from block 1 to block 2 in
/// one run. Every receipt, the counter and the bundle's reverts must match
/// what slice-by-slice processing produced for the same transactions.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_rebuild_across_two_blocks_matches_slice_by_slice() {
    let (harness, node) = launch_flashblocks_consumer!(3, 3, counter_chain_spec());

    let first = signed_call(0, COUNTER, U256::ZERO).await;
    let second = signed_call(1, COUNTER, U256::ZERO).await;
    let (first_hash, second_hash) = (keccak256(&first), keccak256(&second));
    let block_2_base = |id| {
        FlashblockBuilder::new(2, 0)
            .prev(1, 1)
            .payload_id(id)
            .transactions(vec![l1_info_deposit(2), second.clone()])
            .build()
    };

    harness.send(base_slice_builder(1).payload_id(job_id(1)).build()).await;
    harness
        .send(
            FlashblockBuilder::new(1, 1)
                .prev(1, 0)
                .payload_id(job_id(1))
                .transactions(vec![first])
                .build(),
        )
        .await;
    harness.send(block_2_base(job_id(2))).await;

    let sliced = harness.pending().expect("slice-by-slice overlay");
    assert_eq!(sliced.earliest_block_number(), 1, "premise: block 1 only in the overlay");
    assert_eq!(sliced.latest_block_number(), 2);
    let sliced_counter = counter_at!(node, harness, BlockNumberOrTag::Pending);
    assert_eq!(sliced_counter, U256::from(2), "premise: block 2 read block 1's write");

    // The same block 2 built again under a new payload id: the processor drops
    // block 2 and rebuilds blocks 1 and 2 from genesis in one pass.
    harness.send(block_2_base(job_id(0xff))).await;

    let rebuilt = harness.pending().expect("the rebuild must produce an overlay");
    assert_eq!(rebuilt.payload_id(), job_id(0xff), "premise: the rebuild is what is served");
    assert_eq!(rebuilt.earliest_block_number(), 1, "premise: both blocks rebuilt");
    assert_eq!(rebuilt.latest_block_number(), 2);

    assert_eq!(counter_at!(node, harness, BlockNumberOrTag::Pending), sliced_counter);
    for hash in [first_hash, second_hash] {
        let (want, got) = (receipt(&sliced, hash), receipt(&rebuilt, hash));
        assert_eq!(gas_used(&got), gas_used(&want), "gasUsed of {hash}");
        assert_eq!(
            got.inner.inner.cumulative_gas_used(),
            want.inner.inner.cumulative_gas_used(),
            "cumulativeGasUsed of {hash}",
        );
        assert_eq!(got.inner.block_number, want.inner.block_number, "block of {hash}");
        assert_eq!(got.inner.transaction_index, want.inner.transaction_index, "index of {hash}");
        assert_eq!(got.l1_block_info, want.l1_block_info, "L1 fee fields of {hash}");
    }
    assert_eq!(
        rebuilt.get_bundle_state().reverts.len(),
        sliced.get_bundle_state().reverts.len(),
        "the rebuild must keep one revert per block, like the slice-by-slice build",
    );
    assert_eq!(
        rebuilt.get_storage_at(COUNTER, COUNTER_SLOT),
        sliced.get_storage_at(COUNTER, COUNTER_SLOT)
    );
}
