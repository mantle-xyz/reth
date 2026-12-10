//! Lane pool: native AA transactions that do not use the account nonce.
//!
//! The protocol pool identifies a transaction by sender and account nonce. A transaction on a
//! parallel lane carries a lane sequence instead, which can equal an account nonce of the same
//! sender, so lane transactions are kept here: per `(sender, nonce_key)` lane, ordered by sequence,
//! and nonce-free transactions by replay ID.

use crate::MantlePooledTx;
use alloy_primitives::{
    Address, B256, TxHash, U256,
    map::{AddressMap, B256Map, HashMap},
};
use op_alloy_consensus::transaction::eip8430::NonceMode;
use reth_transaction_pool::{
    LocalTransactionConfig, PoolConfig, PoolTransaction, PriceBumpConfig, TransactionOrigin,
    ValidPoolTransaction,
    identifier::{SenderId, TransactionId},
};
use std::{collections::BTreeMap, sync::Arc, time::Instant};

/// Where a lane pool transaction sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaneSlot {
    /// Position `sequence` of `sender`'s lane `key`.
    Lane {
        /// Transaction sender.
        sender: Address,
        /// Nonce key of the lane; never zero.
        key: U256,
        /// Sequence within the lane.
        sequence: u64,
    },
    /// A nonce-free transaction, identified by its replay ID.
    NonceFree(B256),
}

impl LaneSlot {
    /// Returns the slot of a validated native AA transaction, or `None` if it uses the account
    /// nonce, is not native AA, or has not been validated.
    pub fn of<T: MantlePooledTx>(tx: &T) -> Option<Self> {
        let info = tx.eip8430_info()?;
        match info.nonce {
            NonceMode::Account => None,
            NonceMode::Lane(key) => {
                Some(Self::Lane { sender: tx.sender(), key, sequence: tx.nonce() })
            }
            NonceMode::NonceFree => info.replay_id.map(Self::NonceFree),
        }
    }
}

/// Lane pool limits.
#[derive(Debug, Clone)]
pub struct LanePoolConfig {
    /// Most transactions the lane pool holds.
    pub max_txs: usize,
    /// Most transactions a non-local sender may have in the lane pool.
    pub max_account_slots: usize,
    /// Most transactions a non-local delegated sender may have in the lane pool.
    pub max_delegated_slots: usize,
    /// Fee bump a replacement must offer.
    pub price_bumps: PriceBumpConfig,
    /// Which transactions count as local.
    pub local_transactions_config: LocalTransactionConfig,
}

impl LanePoolConfig {
    /// Takes the limits from the protocol pool's configuration, so a sender is held to the same
    /// limits in both pools.
    pub fn from_pool_config(config: &PoolConfig) -> Self {
        Self {
            max_txs: config.pending_limit.max_txs,
            max_account_slots: config.max_account_slots,
            max_delegated_slots: config.max_inflight_delegated_slot_limit,
            price_bumps: config.price_bumps,
            local_transactions_config: config.local_transactions_config.clone(),
        }
    }
}

/// Why the lane pool refused a transaction.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LanePoolError {
    /// The transaction is already in the pool.
    #[error("already known")]
    AlreadyKnown,
    /// The transaction is not a validated lane or nonce-free transaction.
    #[error("not a lane transaction")]
    NotLaneTransaction,
    /// The lane has already moved past the transaction's sequence.
    #[error("lane sequence {sequence} below lane state {state}")]
    SequenceTooLow {
        /// The transaction's sequence.
        sequence: u64,
        /// The lane's on-chain sequence.
        state: u64,
    },
    /// The transaction does not outbid the one in its slot by the required fee bump.
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// The sender has as many transactions in the lane pool as it may.
    #[error("sender has {limit} lane transactions, the most allowed")]
    SenderLimit {
        /// The sender's limit.
        limit: usize,
    },
    /// The pool is full and the transaction is the first to be evicted.
    #[error("lane pool is full")]
    PoolFull,
}

/// A transaction the lane pool admitted.
#[derive(Debug)]
pub struct LaneInsert<T: PoolTransaction> {
    /// The admitted transaction.
    pub transaction: Arc<ValidPoolTransaction<T>>,
    /// Whether it can be included now: every earlier sequence of its lane is pooled.
    pub pending: bool,
    /// The transaction it replaced in its slot.
    pub replaced: Option<Arc<ValidPoolTransaction<T>>>,
    /// Transactions removed to make room, or because the lane had moved past them.
    pub removed: Vec<Arc<ValidPoolTransaction<T>>>,
}

#[derive(Debug)]
struct Lane<T: PoolTransaction> {
    /// On-chain sequence of the lane, as last read by validation.
    state: u64,
    txs: BTreeMap<u64, Arc<ValidPoolTransaction<T>>>,
}

/// Lane and nonce-free native AA transactions.
#[derive(Debug)]
pub struct LanePool<T: PoolTransaction> {
    config: LanePoolConfig,
    lanes: HashMap<(Address, U256), Lane<T>>,
    nonce_free: B256Map<Arc<ValidPoolTransaction<T>>>,
    slots: B256Map<LaneSlot>,
    sender_counts: AddressMap<usize>,
    /// Per sender, how many of its transactions it pays for itself.
    self_paid_counts: AddressMap<usize>,
    sender_ids: AddressMap<SenderId>,
}

impl<T: MantlePooledTx> LanePool<T> {
    /// Creates an empty lane pool.
    pub fn new(config: LanePoolConfig) -> Self {
        Self {
            config,
            lanes: Default::default(),
            nonce_free: Default::default(),
            slots: Default::default(),
            sender_counts: Default::default(),
            self_paid_counts: Default::default(),
            sender_ids: Default::default(),
        }
    }

    /// Number of pooled transactions.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Whether the pool holds `hash`.
    pub fn contains(&self, hash: &TxHash) -> bool {
        self.slots.contains_key(hash)
    }

    /// Returns the pooled transaction `hash`.
    pub fn get(&self, hash: &TxHash) -> Option<Arc<ValidPoolTransaction<T>>> {
        self.get_slot(self.slots.get(hash)?)
    }

    /// Returns the transaction in `slot`.
    pub fn get_slot(&self, slot: &LaneSlot) -> Option<Arc<ValidPoolTransaction<T>>> {
        match slot {
            LaneSlot::Lane { sender, key, sequence } => {
                self.lanes.get(&(*sender, *key))?.txs.get(sequence).cloned()
            }
            LaneSlot::NonceFree(replay_id) => self.nonce_free.get(replay_id).cloned(),
        }
    }

    /// Admits `transaction`, validated with its lane at `state` (zero for nonce-free ones).
    ///
    /// A transaction in an occupied slot must outbid the incumbent by the configured fee bump,
    /// unless `replace_without_bump` is set. A new transaction is held to its sender's limit and,
    /// if the sender is `delegated` and pays for it, to the delegated limit on the transactions the
    /// sender pays for itself: anyone can sweep a delegated account, which invalidates exactly
    /// those. The sender's limit does not apply if the transaction fills the head of a lane already
    /// in the pool: the lane's next executable sequence, which a sender at its limit could
    /// otherwise never supply. A new lane's first transaction counts, so opening lanes does not get
    /// round the limit. If the pool is then over capacity, it evicts lane tails and nonce-free
    /// transactions, never opening a gap in a lane.
    pub fn insert(
        &mut self,
        transaction: T,
        origin: TransactionOrigin,
        propagate: bool,
        state: u64,
        delegated: bool,
        replace_without_bump: bool,
    ) -> Result<LaneInsert<T>, LanePoolError> {
        if self.contains(transaction.hash()) {
            return Err(LanePoolError::AlreadyKnown);
        }
        let slot = LaneSlot::of(&transaction).ok_or(LanePoolError::NotLaneTransaction)?;
        let sender = transaction.sender();

        let mut removed = Vec::new();
        let mut lane_state = state;
        if let LaneSlot::Lane { key, sequence, .. } = slot {
            removed = self.advance_lane(sender, key, state);
            lane_state = self.lanes.get(&(sender, key)).map_or(state, |lane| lane.state);
            if sequence < lane_state {
                return Err(LanePoolError::SequenceTooLow { sequence, state: lane_state });
            }
        }

        let incumbent = self.get_slot(&slot);
        if let Some(incumbent) = &incumbent {
            if !replace_without_bump &&
                self.config
                    .price_bumps
                    .is_replacement_underpriced(&incumbent.transaction, &transaction)
            {
                return Err(LanePoolError::ReplacementUnderpriced);
            }
        } else if !self.config.local_transactions_config.is_local(origin, &sender) {
            let count =
                |counts: &AddressMap<usize>| counts.get(&sender).copied().unwrap_or_default();
            let limit = self.config.max_account_slots;
            if !self.fills_lane_head(&slot, lane_state) && count(&self.sender_counts) >= limit {
                return Err(LanePoolError::SenderLimit { limit });
            }
            // A swept delegated sender invalidates every transaction it pays for itself, so the
            // lane-head exemption does not apply here.
            let limit = self.config.max_delegated_slots;
            if delegated && self_paid(&transaction) && count(&self.self_paid_counts) >= limit {
                return Err(LanePoolError::SenderLimit { limit });
            }
        }

        let sequence = match slot {
            LaneSlot::Lane { sequence, .. } => sequence,
            LaneSlot::NonceFree(_) => 0,
        };
        let transaction = Arc::new(ValidPoolTransaction {
            transaction_id: TransactionId::new(self.sender_id(sender), sequence),
            transaction,
            propagate,
            timestamp: Instant::now(),
            origin,
            authority_ids: None,
        });
        let replaced = incumbent.and_then(|incumbent| self.remove_one(incumbent.hash()));
        self.put(slot, transaction.clone(), lane_state);

        while self.len() > self.config.max_txs {
            let Some(victim) = self.eviction_candidate() else { break };
            let victim = self.remove_one(&victim).expect("candidate is pooled");
            if victim.hash() == transaction.hash() {
                // Put back what the transaction displaced; it was pooled before and fits again.
                if let Some(replaced) = replaced {
                    self.put(slot, replaced, lane_state);
                }
                return Err(LanePoolError::PoolFull);
            }
            removed.push(victim);
        }

        let pending = self.is_pending(&slot);
        Ok(LaneInsert { transaction, pending, replaced, removed })
    }

    /// Removes the given transactions; later sequences of their lanes stay pooled but wait for the
    /// gap to fill.
    pub fn remove(&mut self, hashes: &[TxHash]) -> Vec<Arc<ValidPoolTransaction<T>>> {
        hashes.iter().filter_map(|hash| self.remove_one(hash)).collect()
    }

    /// Removes the given transactions and every later sequence of their lanes.
    pub fn remove_with_descendants(
        &mut self,
        hashes: &[TxHash],
    ) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let mut removed = Vec::new();
        for hash in hashes {
            match self.slots.get(hash).copied() {
                Some(LaneSlot::Lane { sender, key, sequence }) => {
                    let later: Vec<TxHash> = self.lanes[&(sender, key)]
                        .txs
                        .range(sequence..)
                        .map(|(_, tx)| *tx.hash())
                        .collect();
                    removed.extend(later.iter().filter_map(|hash| self.remove_one(hash)));
                }
                Some(LaneSlot::NonceFree(_)) => removed.extend(self.remove_one(hash)),
                None => {}
            }
        }
        removed
    }

    /// Removes the given transactions as included: their lanes move past them, so later
    /// sequences stay pending.
    pub fn prune(&mut self, hashes: &[TxHash]) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let mut pruned = Vec::new();
        for hash in hashes {
            let slot = self.slots.get(hash).copied();
            pruned.extend(self.remove_one(hash));
            if let Some(LaneSlot::Lane { sender, key, sequence }) = slot &&
                let Some(lane) = self.lanes.get_mut(&(sender, key))
            {
                lane.state = lane.state.max(sequence + 1);
            }
        }
        pruned
    }

    /// Records that `sender`'s lane `key` has moved on to `next` on chain, and drops the sequences
    /// below it.
    pub fn advance(
        &mut self,
        sender: Address,
        key: U256,
        next: u64,
    ) -> Vec<Arc<ValidPoolTransaction<T>>> {
        self.advance_lane(sender, key, next)
    }

    /// Drops the nonce-free transaction with `replay_id`, whose replay ID is now used on chain.
    pub fn remove_replay(&mut self, replay_id: &B256) -> Option<Arc<ValidPoolTransaction<T>>> {
        let hash = *self.nonce_free.get(replay_id)?.hash();
        self.remove_one(&hash)
    }

    /// The pooled lanes and replay IDs, for rereading their on-chain state.
    pub fn tracked(&self) -> (Vec<(Address, U256)>, Vec<B256>) {
        (self.lanes.keys().copied().collect(), self.nonce_free.keys().copied().collect())
    }

    /// Transactions whose validity window has closed by `now_ms`.
    pub fn expired(&self, now_ms: u64) -> Vec<TxHash> {
        self.iter()
            .filter(|tx| {
                tx.transaction
                    .as_eip8430()
                    .is_some_and(|aa| valid_before_ms(aa.body().valid_before) < now_ms)
            })
            .map(|tx| *tx.hash())
            .collect()
    }

    /// Whether `hash` can be evicted without opening a gap: it is the last of its lane, or
    /// nonce-free.
    pub fn is_tail(&self, hash: &TxHash) -> bool {
        match self.slots.get(hash) {
            Some(LaneSlot::Lane { sender, key, sequence }) => self
                .lanes
                .get(&(*sender, *key))
                .and_then(|lane| lane.txs.last_key_value())
                .is_some_and(|(last, _)| last == sequence),
            Some(LaneSlot::NonceFree(_)) => true,
            None => false,
        }
    }

    /// Removes every transaction of `sender`.
    pub fn remove_by_sender(&mut self, sender: Address) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let hashes: Vec<TxHash> = self.by_sender(sender).into_iter().map(|tx| *tx.hash()).collect();
        self.remove(&hashes)
    }

    /// Whether `slot` is the next executable sequence of a lane that already holds transactions.
    fn fills_lane_head(&self, slot: &LaneSlot, lane_state: u64) -> bool {
        match slot {
            LaneSlot::Lane { sender, key, sequence } => {
                *sequence == lane_state && self.lanes.contains_key(&(*sender, *key))
            }
            LaneSlot::NonceFree(_) => false,
        }
    }

    /// Every pooled transaction.
    pub fn all(&self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        self.iter().cloned().collect()
    }

    /// Transactions that can be included now: the consecutive run from each lane's state, and
    /// every nonce-free transaction.
    pub fn pending(&self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let mut pending: Vec<_> = self.nonce_free.values().cloned().collect();
        for lane in self.lanes.values() {
            pending.extend(
                lane.txs
                    .iter()
                    .zip(lane.state..)
                    .take_while(|((sequence, _), expected)| *sequence == expected)
                    .map(|((_, tx), _)| tx.clone()),
            );
        }
        pending
    }

    /// The executable runs of the pool, in sequence order: each lane's consecutive run from its
    /// state, and each nonce-free transaction on its own.
    pub fn runs(&self) -> Vec<Vec<Arc<ValidPoolTransaction<T>>>> {
        let mut runs: Vec<_> = self.nonce_free.values().map(|tx| vec![tx.clone()]).collect();
        for lane in self.lanes.values() {
            let run: Vec<_> = lane
                .txs
                .iter()
                .zip(lane.state..)
                .take_while(|((sequence, _), expected)| *sequence == expected)
                .map(|((_, tx), _)| tx.clone())
                .collect();
            if !run.is_empty() {
                runs.push(run);
            }
        }
        runs
    }

    /// Transactions waiting for an earlier sequence of their lane.
    pub fn queued(&self) -> Vec<Arc<ValidPoolTransaction<T>>> {
        self.lanes
            .iter()
            .flat_map(|(&(sender, key), lane)| {
                lane.txs
                    .iter()
                    .filter(move |&(&sequence, _)| {
                        !self.is_pending(&LaneSlot::Lane { sender, key, sequence })
                    })
                    .map(|(_, tx)| tx.clone())
            })
            .collect()
    }

    /// Transactions sent by `sender`.
    pub fn by_sender(&self, sender: Address) -> Vec<Arc<ValidPoolTransaction<T>>> {
        self.iter().filter(|tx| tx.sender() == sender).cloned().collect()
    }

    fn iter(&self) -> impl Iterator<Item = &Arc<ValidPoolTransaction<T>>> {
        self.lanes.values().flat_map(|lane| lane.txs.values()).chain(self.nonce_free.values())
    }

    fn sender_id(&mut self, sender: Address) -> SenderId {
        let next = self.sender_ids.len() as u64;
        *self.sender_ids.entry(sender).or_insert_with(|| SenderId::from(next))
    }

    /// Records a newer lane state from validation and drops the sequences it has passed.
    fn advance_lane(
        &mut self,
        sender: Address,
        key: U256,
        state: u64,
    ) -> Vec<Arc<ValidPoolTransaction<T>>> {
        let Some(lane) = self.lanes.get_mut(&(sender, key)) else { return Vec::new() };
        if state <= lane.state {
            return Vec::new();
        }
        lane.state = state;
        let stale: Vec<TxHash> = lane.txs.range(..state).map(|(_, tx)| *tx.hash()).collect();
        self.remove(&stale)
    }

    /// Pools `transaction` in `slot`; a lane it opens starts at `lane_state`.
    fn put(&mut self, slot: LaneSlot, transaction: Arc<ValidPoolTransaction<T>>, lane_state: u64) {
        let hash = *transaction.hash();
        *self.sender_counts.entry(transaction.sender()).or_default() += 1;
        if self_paid(&transaction.transaction) {
            *self.self_paid_counts.entry(transaction.sender()).or_default() += 1;
        }
        match slot {
            LaneSlot::Lane { sender, key, sequence } => {
                let state = lane_state;
                self.lanes
                    .entry((sender, key))
                    .or_insert_with(|| Lane { state, txs: BTreeMap::new() })
                    .txs
                    .insert(sequence, transaction);
            }
            LaneSlot::NonceFree(replay_id) => {
                self.nonce_free.insert(replay_id, transaction);
            }
        }
        self.slots.insert(hash, slot);
    }

    fn remove_one(&mut self, hash: &TxHash) -> Option<Arc<ValidPoolTransaction<T>>> {
        let slot = self.slots.remove(hash)?;
        let removed = match slot {
            LaneSlot::Lane { sender, key, sequence } => {
                let lane = self.lanes.get_mut(&(sender, key)).expect("slot has a lane");
                let removed = lane.txs.remove(&sequence);
                if lane.txs.is_empty() {
                    self.lanes.remove(&(sender, key));
                }
                removed
            }
            LaneSlot::NonceFree(replay_id) => self.nonce_free.remove(&replay_id),
        }
        .expect("slot is occupied");
        let sender = removed.sender();
        decrement(&mut self.sender_counts, sender);
        if self_paid(&removed.transaction) {
            decrement(&mut self.self_paid_counts, sender);
        }
        Some(removed)
    }

    fn is_pending(&self, slot: &LaneSlot) -> bool {
        match slot {
            LaneSlot::Lane { sender, key, sequence } => {
                let Some(lane) = self.lanes.get(&(*sender, *key)) else { return false };
                lane.txs.range(lane.state..=*sequence).count() as u64 ==
                    sequence.saturating_sub(lane.state) + 1
            }
            LaneSlot::NonceFree(replay_id) => self.nonce_free.contains_key(replay_id),
        }
    }

    /// The transaction to evict first: only lane tails and nonce-free transactions are candidates.
    /// Those waiting on a gap go first, then non-local before local ones, then the lowest
    /// priority fee, then the most recently received.
    fn eviction_candidate(&self) -> Option<TxHash> {
        let tails = self.lanes.iter().filter_map(|(&(sender, key), lane)| {
            let (&sequence, tx) = lane.txs.last_key_value()?;
            Some((tx, self.is_pending(&LaneSlot::Lane { sender, key, sequence })))
        });
        tails
            .chain(self.nonce_free.values().map(|tx| (tx, true)))
            .min_by_key(|(tx, pending)| {
                let local = self.config.local_transactions_config.is_local(tx.origin, &tx.sender());
                (
                    *pending,
                    local,
                    tx.transaction.priority_fee_or_price(),
                    std::cmp::Reverse(tx.timestamp),
                )
            })
            .map(|(tx, _)| *tx.hash())
    }
}

/// A transaction's `valid_before` in milliseconds, or `u64::MAX` if it never expires. Raw
/// timestamps below 10^11 are seconds, as in the protocol.
///
/// TODO(native-aa): use `TxEip8430::valid_before_ms` once the pinned mantle-v2 revision has it.
const fn valid_before_ms(raw: u64) -> u64 {
    match raw {
        0 => u64::MAX,
        seconds if seconds < 100_000_000_000 => seconds.saturating_mul(1000),
        millis => millis,
    }
}

/// Whether the sender of `tx` pays for it.
fn self_paid<T: MantlePooledTx>(tx: &T) -> bool {
    tx.eip8430_info().is_some_and(|info| info.payer == tx.sender())
}

fn decrement(counts: &mut AddressMap<usize>, sender: Address) {
    let count = counts.get_mut(&sender).expect("sender is counted");
    *count -= 1;
    if *count == 0 {
        counts.remove(&sender);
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

    const SENDER: Address = Address::repeat_byte(1);

    fn config() -> LanePoolConfig {
        LanePoolConfig {
            max_txs: 100,
            max_account_slots: 16,
            max_delegated_slots: 1,
            price_bumps: PriceBumpConfig::default(),
            local_transactions_config: LocalTransactionConfig::default(),
        }
    }

    fn insert(
        pool: &mut LanePool<MantlePooledTransaction>,
        tx: MantlePooledTransaction,
        state: u64,
    ) -> Result<LaneInsert<MantlePooledTransaction>, LanePoolError> {
        pool.insert(tx, TransactionOrigin::External, true, state, false, false)
    }

    #[test]
    fn lane_runs_from_its_state_are_pending_and_gaps_queue() {
        let mut pool = LanePool::new(config());
        assert!(insert(&mut pool, lane_tx(SENDER, 1, 5, 1), 5).unwrap().pending);
        assert!(!insert(&mut pool, lane_tx(SENDER, 1, 7, 1), 5).unwrap().pending);
        assert!(insert(&mut pool, lane_tx(SENDER, 1, 6, 1), 5).unwrap().pending);
        assert_eq!(pool.pending().len(), 3);
        assert!(pool.queued().is_empty());

        // A lane whose first pooled sequence is ahead of its state waits for the gap.
        assert!(!insert(&mut pool, lane_tx(SENDER, 2, 3, 1), 1).unwrap().pending);
        assert_eq!(pool.queued().len(), 1);
    }

    #[test]
    fn lanes_and_account_nonces_do_not_collide() {
        // Same sender, same sequence, different lanes.
        let mut pool = LanePool::new(config());
        insert(&mut pool, lane_tx(SENDER, 1, 0, 1), 0).unwrap();
        insert(&mut pool, lane_tx(SENDER, 2, 0, 1), 0).unwrap();
        assert_eq!(pool.pending().len(), 2);
    }

    #[test]
    fn sequence_below_the_lane_state_is_refused() {
        let mut pool = LanePool::new(config());
        insert(&mut pool, lane_tx(SENDER, 1, 5, 1), 5).unwrap();
        assert_eq!(
            insert(&mut pool, lane_tx(SENDER, 1, 4, 1), 5).unwrap_err(),
            LanePoolError::SequenceTooLow { sequence: 4, state: 5 }
        );
    }

    #[test]
    fn newer_lane_state_drops_passed_sequences() {
        let mut pool = LanePool::new(config());
        insert(&mut pool, lane_tx(SENDER, 1, 5, 1), 5).unwrap();
        let outcome = insert(&mut pool, lane_tx(SENDER, 1, 6, 1), 6).unwrap();
        assert_eq!(outcome.removed.len(), 1);
        assert!(outcome.pending);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn replacement_needs_the_fee_bump_unless_waived() {
        let mut pool = LanePool::new(config());
        let first = lane_tx(SENDER, 1, 0, 100);
        insert(&mut pool, first.clone(), 0).unwrap();

        // A different transaction in the same slot, with the same fees.
        let mut body = first.as_eip8430().unwrap().body().clone();
        body.gas_limit += 1;
        let same_fees = unsigned(body, SENDER, NonceMode::Lane(U256::from(1)), None);
        assert_eq!(
            insert(&mut pool, same_fees.clone(), 0).unwrap_err(),
            LanePoolError::ReplacementUnderpriced
        );

        let replaced = pool
            .insert(same_fees, TransactionOrigin::External, true, 0, false, true)
            .unwrap()
            .replaced;
        assert!(replaced.is_some());
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn senders_are_held_to_their_slot_limits() {
        let mut pool = LanePool::new(LanePoolConfig { max_account_slots: 2, ..config() });
        insert(&mut pool, lane_tx(SENDER, 1, 0, 1), 0).unwrap();
        insert(&mut pool, nonce_free_tx(SENDER, 1, 1), 0).unwrap();
        assert_eq!(
            insert(&mut pool, lane_tx(SENDER, 1, 1, 1), 0).unwrap_err(),
            LanePoolError::SenderLimit { limit: 2 }
        );

        let delegated = pool.insert(
            lane_tx(Address::repeat_byte(2), 1, 1, 1),
            TransactionOrigin::External,
            true,
            0,
            true,
            false,
        );
        assert!(delegated.is_ok());
        let second = pool.insert(
            lane_tx(Address::repeat_byte(2), 1, 2, 1),
            TransactionOrigin::External,
            true,
            0,
            true,
            false,
        );
        assert_eq!(second.unwrap_err(), LanePoolError::SenderLimit { limit: 1 });
    }

    #[test]
    fn the_head_of_a_pooled_lane_is_exempt_from_the_sender_limit() {
        let mut pool = LanePool::new(LanePoolConfig { max_account_slots: 2, ..config() });
        // Lane 1 holds sequences 1 and 2; its head, sequence 0, is missing.
        insert(&mut pool, lane_tx(SENDER, 1, 1, 1), 0).unwrap();
        insert(&mut pool, lane_tx(SENDER, 1, 2, 1), 0).unwrap();

        // At the limit, the head still gets in and makes the lane executable.
        assert!(insert(&mut pool, lane_tx(SENDER, 1, 0, 1), 0).unwrap().pending);
        assert_eq!(pool.pending().len(), 3);

        // A further sequence, or the first of a new lane, does not.
        assert_eq!(
            insert(&mut pool, lane_tx(SENDER, 1, 3, 1), 0).unwrap_err(),
            LanePoolError::SenderLimit { limit: 2 }
        );
        assert_eq!(
            insert(&mut pool, lane_tx(SENDER, 2, 0, 1), 0).unwrap_err(),
            LanePoolError::SenderLimit { limit: 2 }
        );
    }

    #[test]
    fn the_lane_head_exemption_does_not_lift_the_delegated_limit() {
        let mut pool = LanePool::new(config());
        let delegated = |pool: &mut LanePool<_>, sequence| {
            pool.insert(
                lane_tx(SENDER, 1, sequence, 1),
                TransactionOrigin::External,
                true,
                0,
                true,
                false,
            )
        };
        // A queued self-paid transaction uses the delegated sender's only slot.
        delegated(&mut pool, 1).unwrap();
        // Filling the lane's head would otherwise be exempt.
        assert_eq!(delegated(&mut pool, 0).unwrap_err(), LanePoolError::SenderLimit { limit: 1 });
    }

    #[test]
    fn eviction_takes_tails_and_never_opens_a_gap() {
        let mut pool = LanePool::new(LanePoolConfig { max_txs: 3, ..config() });
        // A lane whose head pays least: evicting the head would strand the rest.
        insert(&mut pool, lane_tx(SENDER, 1, 0, 1), 0).unwrap();
        insert(&mut pool, lane_tx(SENDER, 1, 1, 50), 0).unwrap();
        insert(&mut pool, nonce_free_tx(Address::repeat_byte(2), 1, 10), 0).unwrap();

        let outcome = insert(&mut pool, nonce_free_tx(Address::repeat_byte(3), 2, 20), 0).unwrap();
        assert_eq!(outcome.removed.len(), 1);
        assert_eq!(outcome.removed[0].transaction.max_priority_fee_per_gas(), Some(10));
        assert_eq!(pool.pending().len(), 3);
    }

    #[test]
    fn transactions_behind_a_gap_are_evicted_first() {
        let mut pool = LanePool::new(LanePoolConfig { max_txs: 2, ..config() });
        insert(&mut pool, lane_tx(SENDER, 1, 3, 100), 0).unwrap();
        insert(&mut pool, nonce_free_tx(Address::repeat_byte(2), 1, 1), 0).unwrap();
        let outcome = insert(&mut pool, nonce_free_tx(Address::repeat_byte(3), 2, 1), 0).unwrap();
        assert_eq!(outcome.removed[0].transaction.nonce(), 3);
    }

    #[test]
    fn full_pool_refuses_the_cheapest_newcomer() {
        let mut pool = LanePool::new(LanePoolConfig { max_txs: 1, ..config() });
        insert(&mut pool, nonce_free_tx(SENDER, 1, 10), 0).unwrap();
        assert_eq!(
            insert(&mut pool, nonce_free_tx(Address::repeat_byte(2), 2, 1), 0).unwrap_err(),
            LanePoolError::PoolFull
        );
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn removal_with_descendants_clears_the_rest_of_the_lane() {
        let mut pool = LanePool::new(config());
        let head = insert(&mut pool, lane_tx(SENDER, 1, 0, 1), 0).unwrap().transaction;
        insert(&mut pool, lane_tx(SENDER, 1, 1, 1), 0).unwrap();
        insert(&mut pool, lane_tx(SENDER, 2, 0, 1), 0).unwrap();
        assert_eq!(pool.remove_with_descendants(&[*head.hash()]).len(), 2);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.remove_by_sender(SENDER).len(), 1);
        assert!(pool.is_empty());
    }
}
