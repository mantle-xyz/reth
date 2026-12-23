//! `[MANTLE]` The parent beacon root of a pending or simulated block.

use super::OpNextBlockEnvAttributes;
use alloy_consensus::Header;
use alloy_primitives::B256;
use alloy_rpc_types_eth::BlockOverrides;
use reth_primitives_traits::SealedHeader;
use reth_rpc_eth_api::helpers::pending_block::BuildPendingEnv;

fn pending_beacon_root(parent: Option<B256>, overridden: Option<B256>) -> Option<B256> {
    let parent =
        SealedHeader::seal_slow(Header { parent_beacon_block_root: parent, ..Default::default() });
    let overrides = BlockOverrides { beacon_root: overridden, ..Default::default() };
    OpNextBlockEnvAttributes::build_pending_env(&parent, Some(&overrides)).parent_beacon_block_root
}

#[test]
fn is_zero_unless_overridden() {
    let (parent, overridden) = (B256::repeat_byte(0x42), B256::repeat_byte(0x43));
    assert_eq!(pending_beacon_root(Some(parent), None), Some(B256::ZERO));
    assert_eq!(pending_beacon_root(Some(parent), Some(overridden)), Some(overridden));
}

/// The field itself exists only from Cancun.
#[test]
fn stays_absent_before_cancun() {
    assert_eq!(pending_beacon_root(None, None), None);
}
