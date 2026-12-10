//! Block-building iteration over both pools.
//!
//! [`MergedBestTransactions`] yields the protocol pool's best transactions and the lane pool's
//! executable runs in one order. [`MantlePayloadTransactions`] hands them to a payload builder and
//! scopes an execution failure to the nonce sequence the failed transaction belongs to.

use crate::{MantlePooledTx, lane_pool::LaneSlot};
use alloy_primitives::{Address, map::AddressSet};
use reth_payload_util::PayloadTransactions;
use reth_transaction_pool::{
    BestTransactions, PoolTransaction, ValidPoolTransaction,
    error::{InvalidPoolTransactionError, PoolTransactionError},
};
use std::{
    any::Any,
    cmp::Reverse,
    collections::{BinaryHeap, VecDeque},
    sync::Arc,
};

type Item<T> = Arc<ValidPoolTransaction<T>>;

/// A transaction that failed while a block was built from it.
#[derive(Debug, thiserror::Error)]
#[error("transaction failed during block building")]
pub struct FailedInBlock;

impl PoolTransactionError for FailedInBlock {
    fn is_bad_transaction(&self) -> bool {
        false
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The best transactions of both pools, highest effective tip first.
///
/// Lane runs are taken from a snapshot of the lane pool; each yields its transactions in sequence
/// order and stops at the first one whose fee cap is below the base fee. Ties go to the protocol
/// pool.
pub struct MergedBestTransactions<T: PoolTransaction> {
    protocol: Box<dyn BestTransactions<Item = Item<T>>>,
    /// The protocol pool's next transaction, taken to compare it with the lanes.
    peeked: Option<Item<T>>,
    /// Lane runs not yet exhausted, each holding its remaining transactions.
    runs: Vec<VecDeque<Item<T>>>,
    /// The head of each run with a transaction left, by effective tip.
    heads: BinaryHeap<(u128, Reverse<usize>)>,
    basefee: u64,
}

impl<T: PoolTransaction> core::fmt::Debug for MergedBestTransactions<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MergedBestTransactions")
            .field("runs", &self.runs.len())
            .field("basefee", &self.basefee)
            .finish_non_exhaustive()
    }
}

impl<T: MantlePooledTx> MergedBestTransactions<T> {
    /// Merges the protocol pool's iterator with the lane pool's executable `runs` at `basefee`.
    pub fn new(
        protocol: Box<dyn BestTransactions<Item = Item<T>>>,
        runs: Vec<Vec<Item<T>>>,
        basefee: u64,
    ) -> Self {
        let mut this = Self {
            protocol,
            peeked: None,
            runs: runs.into_iter().map(VecDeque::from).collect(),
            heads: BinaryHeap::new(),
            basefee,
        };
        for run in 0..this.runs.len() {
            this.push_head(run);
        }
        this
    }

    /// Queues `run`'s next transaction, or retires the run if it has none it can pay for.
    fn push_head(&mut self, run: usize) {
        match self.runs[run].front().map(|tx| tx.transaction.effective_tip_per_gas(self.basefee)) {
            Some(Some(tip)) => self.heads.push((tip, Reverse(run))),
            _ => self.runs[run].clear(),
        }
    }

    fn take_lane(&mut self) -> Option<Item<T>> {
        let (_, Reverse(run)) = self.heads.pop()?;
        let tx = self.runs[run].pop_front().expect("a queued head is in its run");
        self.push_head(run);
        Some(tx)
    }

    /// Drops the rest of the run `tx` heads, if `tx` came from a lane.
    fn skip_lane(&mut self, tx: &Item<T>) {
        let Some(LaneSlot::Lane { sender, key, .. }) = LaneSlot::of(&tx.transaction) else {
            return;
        };
        let same_lane = |next: &Item<T>| {
            matches!(LaneSlot::of(&next.transaction),
                Some(LaneSlot::Lane { sender: s, key: k, .. }) if s == sender && k == key)
        };
        if let Some(run) = self.runs.iter().position(|run| run.front().is_some_and(same_lane)) {
            self.runs[run].clear();
            self.heads.retain(|&(_, Reverse(head))| head != run);
        }
    }
}

impl<T: MantlePooledTx> Iterator for MergedBestTransactions<T> {
    type Item = Item<T>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.peeked.is_none() {
            self.peeked = self.protocol.next();
        }
        let protocol_tip = self
            .peeked
            .as_ref()
            .map(|tx| tx.transaction.effective_tip_per_gas(self.basefee).unwrap_or_default());
        let lane_tip = self.heads.peek().map(|&(tip, _)| tip);
        match (protocol_tip, lane_tip) {
            (Some(protocol), Some(lane)) if lane > protocol => self.take_lane(),
            (Some(_), _) => self.peeked.take(),
            (None, _) => self.take_lane(),
        }
    }
}

impl<T: MantlePooledTx> BestTransactions for MergedBestTransactions<T> {
    /// A lane transaction drops the rest of its lane; a nonce-free one affects nothing else; any
    /// other goes to the protocol pool, which drops its sender's later transactions.
    fn mark_invalid(&mut self, transaction: &Self::Item, kind: InvalidPoolTransactionError) {
        match LaneSlot::of(&transaction.transaction) {
            Some(_) => self.skip_lane(transaction),
            None => {
                if self.peeked.as_ref().is_some_and(|next| next.sender() == transaction.sender()) {
                    self.peeked = None;
                }
                self.protocol.mark_invalid(transaction, kind);
            }
        }
    }

    fn no_updates(&mut self) {
        self.protocol.no_updates();
    }

    fn allow_updates_out_of_order(&mut self) {
        self.protocol.allow_updates_out_of_order();
    }

    fn set_skip_blobs(&mut self, skip_blobs: bool) {
        self.protocol.set_skip_blobs(skip_blobs);
    }
}

/// Payload builder iteration over a [`MantlePool`](crate::MantlePool)'s best transactions.
///
/// A payload builder reports a failed transaction by sender and nonce only, which cannot tell a
/// lane sequence from an account nonce. This remembers the transaction it last returned and scopes
/// the failure by where that transaction came from:
///
/// - an account-nonce transaction skips its sender's later protocol pool transactions, as reth's
///   `BestPayloadTransactions` does; the sender's lane transactions are unaffected
/// - a lane transaction skips the later sequences of its lane only
/// - a nonce-free transaction skips nothing else
pub struct MantlePayloadTransactions<T: PoolTransaction> {
    best: Box<dyn BestTransactions<Item = Item<T>>>,
    /// Senders whose protocol pool transactions are skipped.
    invalid: AddressSet,
    last: Option<Item<T>>,
}

impl<T: PoolTransaction> core::fmt::Debug for MantlePayloadTransactions<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MantlePayloadTransactions")
            .field("invalid", &self.invalid)
            .finish_non_exhaustive()
    }
}

impl<T: MantlePooledTx> MantlePayloadTransactions<T> {
    /// Wraps the pool's best transactions.
    pub fn new(best: Box<dyn BestTransactions<Item = Item<T>>>) -> Self {
        Self { best, invalid: Default::default(), last: None }
    }
}

impl<T: MantlePooledTx> PayloadTransactions for MantlePayloadTransactions<T> {
    type Transaction = T;

    fn next(&mut self, _ctx: ()) -> Option<Self::Transaction> {
        loop {
            let tx = self.best.next()?;
            if LaneSlot::of(&tx.transaction).is_none() && self.invalid.contains(tx.sender_ref()) {
                continue;
            }
            let transaction = tx.transaction.clone();
            self.last = Some(tx);
            return Some(transaction);
        }
    }

    fn mark_invalid(&mut self, sender: Address, nonce: u64) {
        let last =
            self.last.take().filter(|tx| tx.sender() == sender && tx.transaction.nonce() == nonce);
        match last {
            Some(tx) if LaneSlot::of(&tx.transaction).is_some() => {
                let kind = InvalidPoolTransactionError::other(FailedInBlock);
                self.best.mark_invalid(&tx, kind);
            }
            _ => {
                self.invalid.insert(sender);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MantlePooledTransaction,
        test_utils::{lane_tx, nonce_free_tx, unsigned},
    };
    use alloy_consensus::Transaction;
    use alloy_primitives::U256;
    use op_alloy_consensus::transaction::eip8430::{NonceMode, TxEip8430};
    use reth_transaction_pool::{
        TransactionOrigin,
        identifier::{SenderId, TransactionId},
    };
    use std::time::Instant;

    type Tx = MantlePooledTransaction;

    const ALICE: Address = Address::repeat_byte(1);
    const BOB: Address = Address::repeat_byte(2);

    /// A protocol pool iterator over a fixed list that drops a sender's later transactions once
    /// one of them is marked invalid, as reth's does.
    struct FixedBest {
        txs: VecDeque<Item<Tx>>,
        invalid: AddressSet,
    }

    impl Iterator for FixedBest {
        type Item = Item<Tx>;

        fn next(&mut self) -> Option<Self::Item> {
            loop {
                let tx = self.txs.pop_front()?;
                if !self.invalid.contains(&tx.sender()) {
                    return Some(tx);
                }
            }
        }
    }

    impl BestTransactions for FixedBest {
        fn mark_invalid(&mut self, tx: &Self::Item, _: InvalidPoolTransactionError) {
            self.invalid.insert(tx.sender());
        }
        fn no_updates(&mut self) {}
        fn set_skip_blobs(&mut self, _: bool) {}
    }

    fn valid(tx: Tx) -> Item<Tx> {
        let id = TransactionId::new(SenderId::from(0), tx.nonce());
        Arc::new(ValidPoolTransaction {
            transaction: tx,
            transaction_id: id,
            propagate: true,
            timestamp: Instant::now(),
            origin: TransactionOrigin::External,
            authority_ids: None,
        })
    }

    /// An account-nonce transaction, which lives in the protocol pool.
    fn account_tx(sender: Address, nonce: u64, tip: u128) -> Tx {
        let body = TxEip8430 {
            nonce_sequence: nonce,
            max_fee_per_gas: 1_000,
            max_priority_fee_per_gas: tip,
            gas_limit: 100_000,
            ..Default::default()
        };
        unsigned(body, sender, NonceMode::Account, None)
    }

    fn merged(protocol: Vec<Tx>, runs: Vec<Vec<Tx>>) -> MergedBestTransactions<Tx> {
        let protocol = FixedBest {
            txs: protocol.into_iter().map(valid).collect(),
            invalid: Default::default(),
        };
        let runs = runs.into_iter().map(|run| run.into_iter().map(valid).collect()).collect();
        MergedBestTransactions::new(Box::new(protocol), runs, 0)
    }

    fn tips(txs: impl Iterator<Item = Tx>) -> Vec<u128> {
        txs.map(|tx| tx.max_priority_fee_per_gas().unwrap()).collect()
    }

    #[test]
    fn merges_by_tip_and_keeps_each_lane_in_sequence() {
        let best = merged(
            vec![account_tx(ALICE, 0, 50), account_tx(ALICE, 1, 10)],
            vec![
                // A lane whose later sequence pays more still runs in order.
                vec![lane_tx(BOB, 1, 0, 30), lane_tx(BOB, 1, 1, 60)],
                vec![nonce_free_tx(BOB, 1, 40)],
            ],
        );
        assert_eq!(tips(best.map(|tx| tx.transaction.clone())), vec![50, 40, 30, 60, 10]);
    }

    #[test]
    fn a_lane_stops_at_a_fee_cap_below_the_base_fee() {
        let mut cheap = lane_tx(BOB, 1, 1, 5);
        let mut body = cheap.as_eip8430().unwrap().body().clone();
        body.max_fee_per_gas = 1;
        cheap = unsigned(body, BOB, NonceMode::Lane(U256::from(1)), None);
        let protocol = FixedBest { txs: VecDeque::new(), invalid: Default::default() };
        let runs =
            vec![vec![valid(lane_tx(BOB, 1, 0, 5)), valid(cheap), valid(lane_tx(BOB, 1, 2, 5))]];
        let best = MergedBestTransactions::new(Box::new(protocol), runs, 10);
        assert_eq!(best.count(), 1);
    }

    #[test]
    fn a_failure_is_scoped_to_its_nonce_sequence() {
        let best = merged(
            vec![account_tx(ALICE, 0, 90), account_tx(ALICE, 1, 80)],
            vec![
                vec![lane_tx(ALICE, 1, 0, 70), lane_tx(ALICE, 1, 1, 60)],
                vec![lane_tx(ALICE, 2, 0, 50)],
                vec![nonce_free_tx(ALICE, 1, 40)],
            ],
        );
        let mut txs = MantlePayloadTransactions::new(Box::new(best));
        let mut taken = Vec::new();
        while let Some(tx) = txs.next(()) {
            let tip = tx.max_priority_fee_per_gas().unwrap();
            taken.push(tip);
            // Fail the first account-nonce transaction, the head of lane 1 and the nonce-free one.
            if matches!(tip, 90 | 70 | 40) {
                txs.mark_invalid(tx.sender(), tx.nonce());
            }
        }
        // Alice's next account nonce and lane 1's next sequence are skipped; lane 2 still runs.
        assert_eq!(taken, vec![90, 70, 50, 40]);
    }

    #[test]
    fn a_lane_failure_leaves_the_protocol_pool_alone() {
        let best = merged(vec![account_tx(ALICE, 0, 10)], vec![vec![lane_tx(ALICE, 1, 0, 20)]]);
        let mut txs = MantlePayloadTransactions::new(Box::new(best));
        let lane = txs.next(()).unwrap();
        // Lane sequence 0 and account nonce 0 coincide; the failure must not reach the latter.
        txs.mark_invalid(lane.sender(), lane.nonce());
        assert_eq!(txs.next(()).map(|tx| tx.max_priority_fee_per_gas()), Some(Some(10)));
    }
}
