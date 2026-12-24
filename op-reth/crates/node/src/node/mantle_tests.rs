//! `[MANTLE]` Tests of Mantle's changes to the node.

use super::*;

#[test]
fn add_ons_builder_forwards_send_raw_transaction_sync_timeout() {
    let mut node = OpNode::new(RollupArgs::default());
    let timeout = Some(Duration::from_secs(5));
    node.send_raw_transaction_sync_timeout = timeout;
    assert_eq!(node.add_ons_builder().send_raw_transaction_sync_timeout, timeout);
}
