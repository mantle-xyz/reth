//! [`MantlePool`]: the protocol pool, with native AA lane transactions and payer limits beside it.

use crate::{
    MantlePooledTx,
    best::MergedBestTransactions,
    lane_pool::{LaneInsert, LanePool, LanePoolConfig, LanePoolError, LaneSlot},
    payer_ledger::{LimitRejection, PayerLedger, PayerLimits, Reservation},
};
use alloy_consensus::Transaction;
use alloy_eips::{
    eip2718::Encodable2718,
    eip4844::{BlobAndProofV1, BlobAndProofV2, BlobCellsAndProofsV1},
    eip7594::{BlobCellMask, BlobTransactionSidecarVariant},
};
use alloy_primitives::{
    Address, B256, KECCAK256_EMPTY, TxHash, U256,
    map::{AddressSet, B256Set},
};
use op_alloy_consensus::transaction::eip8430::{Payer, nonce_manager};
use parking_lot::Mutex;
use reth_eth_wire_types::HandleMempoolData;
use reth_execution_types::ChangedAccount;
use reth_optimism_primitives::{OpBlock, OpTransaction};
use reth_primitives_traits::{AlloyBlockHeader, Recovered, RecoveredBlock};
use reth_storage_api::{BlockReader, StateProviderFactory};
use reth_transaction_pool::{
    AllPoolTransactions, AllTransactionsEvents, BestTransactions, BestTransactionsAttributes,
    BlobStore, BlobStoreError, BlockInfo, CanonicalStateUpdate, GetPooledTransactionLimit,
    NewBlobSidecar, NewTransactionEvent, PoolResult, PoolSize, PoolTransaction, PoolUpdateKind,
    PropagatedTransactions, SubPool, TransactionEvent, TransactionEvents, TransactionListenerKind,
    TransactionOrigin, TransactionPool, TransactionPoolExt, TransactionValidationOutcome,
    TransactionValidator, ValidPoolTransaction, ValidatingPool,
    error::{PoolError, PoolErrorKind},
    pool::{AddedTransactionOutcome, AddedTransactionState, QueuedReason},
};
use std::{fmt, sync::Arc};
use tokio::sync::mpsc;

/// Buffer of each lane listener channel.
const LANE_LISTENER_BUFFER: usize = 2048;

/// The Mantle transaction pool.
///
/// Wraps the protocol pool and keeps beside it what the protocol pool cannot hold:
///
/// - Native AA transactions on a parallel lane or nonce-free, in a [`LanePool`]. The protocol pool
///   identifies a transaction by sender and account nonce, which a lane sequence would collide
///   with.
/// - A [`PayerLedger`] of what pooled native AA transactions can charge their payers: sponsored
///   ones in either pool, and self-paid lane ones.
///
/// Every query, listing and removal covers both pools, and block building draws from both through
/// [`MergedBestTransactions`]. Each canonical state change advances the lane pool past what the new
/// blocks consumed and rebalances the ledger against the payers' new balances.
///
/// Clones share all state.
#[derive(Clone)]
pub struct MantlePool<P: TransactionPool, Client> {
    inner: P,
    client: Client,
    lanes: Arc<Mutex<Lanes<P::Transaction>>>,
}

struct Lanes<T: PoolTransaction> {
    pool: LanePool<T>,
    ledger: PayerLedger,
    /// Sponsored transactions on their way into the protocol pool; their reservations stand
    /// although the protocol pool does not hold them yet.
    admitting: B256Set,
    /// The last block the lane pool has been advanced to.
    last_block: Option<u64>,
    pending_listeners: Vec<(TransactionListenerKind, mpsc::Sender<TxHash>)>,
    new_listeners: Vec<(TransactionListenerKind, mpsc::Sender<NewTransactionEvent<T>>)>,
}

impl<P: TransactionPool, Client> fmt::Debug for MantlePool<P, Client> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MantlePool").field("inner", &self.inner).finish_non_exhaustive()
    }
}

impl<P, Client> MantlePool<P, Client>
where
    P: TransactionPool + ValidatingPool,
    P::Transaction: MantlePooledTx,
    Client: StateProviderFactory,
{
    /// Wraps `inner`; `client` supplies the payer balances the ledger checks against.
    pub fn new(inner: P, client: Client, lanes: LanePoolConfig, payers: PayerLimits) -> Self {
        Self {
            inner,
            client,
            lanes: Arc::new(Mutex::new(Lanes {
                pool: LanePool::new(lanes),
                ledger: PayerLedger::new(payers),
                admitting: Default::default(),
                last_block: None,
                pending_listeners: Vec::new(),
                new_listeners: Vec::new(),
            })),
        }
    }

    /// Returns the protocol pool.
    pub const fn inner(&self) -> &P {
        &self.inner
    }

    fn lane_get(&self, hash: &TxHash) -> Option<Arc<ValidPoolTransaction<P::Transaction>>> {
        self.lanes.lock().pool.get(hash)
    }

    fn lane_all(&self) -> Vec<Arc<ValidPoolTransaction<P::Transaction>>> {
        self.lanes.lock().pool.all()
    }

    fn lane_pending(&self) -> Vec<Arc<ValidPoolTransaction<P::Transaction>>> {
        self.lanes.lock().pool.pending()
    }

    /// Releases the reservations of transactions that left either pool.
    fn release(&self, removed: &[Arc<ValidPoolTransaction<P::Transaction>>]) {
        let mut lanes = self.lanes.lock();
        for tx in removed {
            lanes.ledger.release(tx.hash());
        }
    }

    fn payer_balance(&self, hash: TxHash, payer: Address) -> PoolResult<U256> {
        self.client
            .latest()
            .and_then(|state| state.account_balance(&payer))
            .map(Option::unwrap_or_default)
            .map_err(|err| PoolError::other(hash, err))
    }

    /// Adds a transaction: native AA ones on a lane, or with a payer, take the Mantle path; every
    /// other one goes to the protocol pool as is.
    async fn add(
        &self,
        origin: TransactionOrigin,
        transaction: P::Transaction,
    ) -> PoolResult<AddedTransactionOutcome> {
        let routed = transaction.as_eip8430().is_some_and(|tx| {
            let body = tx.body();
            !body.nonce_key.is_zero() || body.payer != Payer::SelfPay
        });
        if routed {
            self.add_eip8430(origin, transaction).await
        } else {
            self.inner.add_transaction(origin, transaction).await
        }
    }

    async fn add_eip8430(
        &self,
        origin: TransactionOrigin,
        transaction: P::Transaction,
    ) -> PoolResult<AddedTransactionOutcome> {
        let hash = *transaction.hash();
        if self.inner.contains(&hash) || self.lanes.lock().pool.contains(&hash) {
            return Err(PoolError::new(hash, PoolErrorKind::AlreadyImported));
        }
        let (transaction, state_nonce, delegated, propagate) =
            match self.inner.validator().validate_transaction(origin, transaction).await {
                TransactionValidationOutcome::Valid {
                    transaction,
                    state_nonce,
                    bytecode_hash,
                    propagate,
                    ..
                } => (
                    transaction.into_transaction(),
                    state_nonce,
                    bytecode_hash.is_some_and(|code| code != KECCAK256_EMPTY),
                    propagate,
                ),
                TransactionValidationOutcome::Invalid(transaction, err) => {
                    return Err(PoolError::new(*transaction.hash(), err));
                }
                TransactionValidationOutcome::Error(hash, err) => {
                    return Err(PoolError::other(hash, err));
                }
            };
        let info = *transaction.eip8430_info().expect("a validated native AA transaction has info");
        let sponsored = info.payer != transaction.sender();
        let slot = LaneSlot::of(&transaction);
        if slot.is_none() && !sponsored {
            // Account nonce, paid by its sender under an explicit payer field: the protocol pool's
            // own balance accounting covers it.
            return self.inner.add_transaction(origin, transaction).await;
        }

        let reservation = Reservation {
            hash,
            payer: info.payer,
            sponsored,
            payer_delegated: info.payer_delegated,
            max_cost: info.max_payer_cost,
            priority: transaction.max_priority_fee_per_gas().unwrap_or_default(),
        };
        let balance = self.payer_balance(hash, info.payer)?;
        match slot {
            Some(slot) => self.add_lane(
                origin,
                transaction,
                slot,
                reservation,
                balance,
                state_nonce,
                delegated,
                propagate,
            ),
            None => self.add_sponsored(origin, transaction, reservation, balance).await,
        }
    }

    /// Whether `transaction` may take `incumbent`'s slot without the fee bump: both are versions of
    /// one open-payer transaction, signed by different payers, and the incumbent's payer can no
    /// longer cover what its pooled transactions can charge it.
    fn takes_over(
        &self,
        ledger: &PayerLedger,
        incumbent: &P::Transaction,
        transaction: &P::Transaction,
    ) -> bool {
        let open =
            |tx: &P::Transaction| tx.as_eip8430().is_some_and(|aa| aa.body().payer == Payer::Open);
        let (Some(old), Some(new)) = (incumbent.eip8430_info(), transaction.eip8430_info()) else {
            return false;
        };
        open(incumbent) &&
            open(transaction) &&
            old.payer != new.payer &&
            self.payer_balance(*incumbent.hash(), old.payer)
                .is_ok_and(|balance| !ledger.covered(&old.payer, balance))
    }

    /// Reconciles `payer`'s reservations with the pools and its fresh `balance`, evicting what no
    /// longer fits. Only lane tails, nonce-free transactions and a sender's last protocol pool
    /// transaction are evicted, so no lane or nonce sequence is left with a gap.
    fn refresh_payer(&self, lanes: &mut Lanes<P::Transaction>, payer: Address, balance: U256) {
        let Lanes { pool, ledger, admitting, .. } = lanes;
        ledger.retain_payer(&payer, |hash| {
            pool.contains(hash) || admitting.contains(hash) || self.inner.contains(hash)
        });
        let evicted = ledger.set_balance(payer, balance, |hash| {
            pool.is_tail(hash) ||
                self.inner.get(hash).is_some_and(|tx| {
                    self.inner
                        .get_highest_transaction_by_sender(tx.sender())
                        .is_some_and(|last| last.hash() == hash)
                })
        });
        if !evicted.is_empty() {
            pool.remove(&evicted);
            self.inner.remove_transactions(evicted);
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn add_lane(
        &self,
        origin: TransactionOrigin,
        transaction: P::Transaction,
        slot: LaneSlot,
        reservation: Reservation,
        balance: U256,
        state: u64,
        delegated: bool,
        propagate: bool,
    ) -> PoolResult<AddedTransactionOutcome> {
        let hash = reservation.hash;
        let mut lanes = self.lanes.lock();
        let incumbent = lanes.pool.get_slot(&slot);
        let takeover = incumbent
            .as_ref()
            .is_some_and(|old| self.takes_over(&lanes.ledger, &old.transaction, &transaction));

        self.refresh_payer(&mut lanes, reservation.payer, balance);
        let undo = lanes
            .ledger
            .try_reserve(reservation, balance, incumbent.map(|old| *old.hash()))
            .map_err(|err| limit_error(hash, err))?;

        let LaneInsert { transaction, pending, replaced, removed } =
            match lanes.pool.insert(transaction, origin, propagate, state, delegated, takeover) {
                Ok(insert) => insert,
                Err(err) => {
                    lanes.ledger.rollback(undo);
                    return Err(lane_error(hash, err));
                }
            };
        for tx in replaced.iter().chain(&removed) {
            lanes.ledger.release(tx.hash());
        }
        lanes.notify(&transaction, pending);

        let state = if pending {
            AddedTransactionState::Pending
        } else {
            AddedTransactionState::Queued(QueuedReason::NonceGap)
        };
        Ok(AddedTransactionOutcome { hash, state })
    }

    async fn add_sponsored(
        &self,
        origin: TransactionOrigin,
        transaction: P::Transaction,
        reservation: Reservation,
        balance: U256,
    ) -> PoolResult<AddedTransactionOutcome> {
        let hash = reservation.hash;
        let incumbent = self
            .inner
            .get_transaction_by_sender_and_nonce(transaction.sender(), transaction.nonce());
        let (undo, takeover) = {
            let mut lanes = self.lanes.lock();
            let takeover = incumbent
                .as_ref()
                .is_some_and(|old| self.takes_over(&lanes.ledger, &old.transaction, &transaction));
            self.refresh_payer(&mut lanes, reservation.payer, balance);
            let replacing = incumbent.as_ref().map(|old| *old.hash());
            let undo = lanes
                .ledger
                .try_reserve(reservation, balance, replacing)
                .map_err(|err| limit_error(hash, err))?;
            lanes.admitting.insert(hash);
            (undo, takeover)
        };

        // The protocol pool demands the fee bump of any replacement; a takeover is exempt.
        if takeover && let Some(old) = &incumbent {
            self.inner.remove_transactions(vec![*old.hash()]);
        }
        let added = self.inner.add_transaction(origin, transaction).await;

        let mut lanes = self.lanes.lock();
        lanes.admitting.remove(&hash);
        if added.is_err() {
            lanes.ledger.rollback(undo);
        }
        added
    }

    fn lane_receiver<E: Send + 'static>(
        &self,
        register: impl FnOnce(&mut Lanes<P::Transaction>, mpsc::Sender<E>),
        inner: mpsc::Receiver<E>,
    ) -> mpsc::Receiver<E> {
        let (sender, receiver) = mpsc::channel(LANE_LISTENER_BUFFER);
        register(&mut self.lanes.lock(), sender);
        merge_receivers(inner, receiver)
    }
}

impl<T: MantlePooledTx> Lanes<T> {
    /// Tells the listeners about a newly pooled lane transaction.
    fn notify(&mut self, transaction: &Arc<ValidPoolTransaction<T>>, pending: bool) {
        let wanted = |kind: &TransactionListenerKind| match kind {
            TransactionListenerKind::All => true,
            TransactionListenerKind::PropagateOnly => transaction.propagate,
        };
        if pending {
            self.pending_listeners.retain(|(kind, sender)| {
                !wanted(kind) ||
                    !matches!(
                        sender.try_send(*transaction.hash()),
                        Err(mpsc::error::TrySendError::Closed(_))
                    )
            });
        }
        let subpool = if pending { SubPool::Pending } else { SubPool::Queued };
        self.new_listeners.retain(|(kind, sender)| {
            let event = NewTransactionEvent { subpool, transaction: transaction.clone() };
            !wanted(kind) ||
                !matches!(sender.try_send(event), Err(mpsc::error::TrySendError::Closed(_)))
        });
    }
}

fn limit_error(hash: TxHash, err: LimitRejection) -> PoolError {
    PoolError::other(hash, err)
}

fn lane_error(hash: TxHash, err: LanePoolError) -> PoolError {
    match err {
        LanePoolError::AlreadyKnown => PoolError::new(hash, PoolErrorKind::AlreadyImported),
        LanePoolError::ReplacementUnderpriced => {
            PoolError::new(hash, PoolErrorKind::ReplacementUnderpriced)
        }
        LanePoolError::PoolFull => PoolError::new(hash, PoolErrorKind::DiscardedOnInsert),
        err => PoolError::other(hash, err),
    }
}

/// Forwards both receivers into one.
fn merge_receivers<T: Send + 'static>(
    mut left: mpsc::Receiver<T>,
    mut right: mpsc::Receiver<T>,
) -> mpsc::Receiver<T> {
    let (sender, receiver) = mpsc::channel(LANE_LISTENER_BUFFER);
    tokio::spawn(async move {
        let (mut left_open, mut right_open) = (true, true);
        while left_open || right_open {
            let item = tokio::select! {
                item = left.recv(), if left_open => match item {
                    Some(item) => item,
                    None => { left_open = false; continue }
                },
                item = right.recv(), if right_open => match item {
                    Some(item) => item,
                    None => { right_open = false; continue }
                },
            };
            if sender.send(item).await.is_err() {
                break;
            }
        }
    });
    receiver
}

impl<P, Client> TransactionPool for MantlePool<P, Client>
where
    P: TransactionPool + ValidatingPool,
    P::Transaction: MantlePooledTx,
    Client: StateProviderFactory + Clone + Send + Sync + 'static,
{
    type Transaction = P::Transaction;

    fn pool_size(&self) -> PoolSize {
        let mut size = self.inner.pool_size();
        let lanes = self.lanes.lock();
        let bytes = |txs: &[Arc<ValidPoolTransaction<Self::Transaction>>]| {
            txs.iter().map(|tx| tx.encoded_length()).sum::<usize>()
        };
        let (pending, queued) = (lanes.pool.pending(), lanes.pool.queued());
        size.pending += pending.len();
        size.pending_size += bytes(&pending);
        size.queued += queued.len();
        size.queued_size += bytes(&queued);
        size.total += lanes.pool.len();
        size
    }

    fn block_info(&self) -> BlockInfo {
        self.inner.block_info()
    }

    async fn add_transaction_and_subscribe(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> PoolResult<TransactionEvents> {
        let outcome = self.add(origin, transaction).await?;
        if let Some(events) = self.inner.transaction_event_listener(outcome.hash) {
            return Ok(events);
        }
        // A lane transaction reports only how it was admitted.
        let (sender, receiver) = mpsc::unbounded_channel();
        let event = if outcome.state.is_queued() {
            TransactionEvent::Queued
        } else {
            TransactionEvent::Pending
        };
        let _ = sender.send(event);
        Ok(TransactionEvents::new(outcome.hash, receiver))
    }

    async fn add_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> PoolResult<AddedTransactionOutcome> {
        self.add(origin, transaction).await
    }

    async fn add_transactions(
        &self,
        origin: TransactionOrigin,
        transactions: Vec<Self::Transaction>,
    ) -> Vec<PoolResult<AddedTransactionOutcome>> {
        self.add_transactions_with_origins(
            transactions.into_iter().map(|tx| (origin, tx)).collect(),
        )
        .await
    }

    async fn add_transactions_with_origins(
        &self,
        transactions: Vec<(TransactionOrigin, Self::Transaction)>,
    ) -> Vec<PoolResult<AddedTransactionOutcome>> {
        // Native AA transactions take the Mantle path one by one; the rest go to the protocol pool
        // in one batch. Results come back in submission order.
        let mut results: Vec<Option<PoolResult<AddedTransactionOutcome>>> =
            (0..transactions.len()).map(|_| None).collect();
        let mut batch = Vec::new();
        let mut batch_index = Vec::new();
        for (index, (origin, transaction)) in transactions.into_iter().enumerate() {
            if transaction.as_eip8430().is_some() {
                results[index] = Some(self.add(origin, transaction).await);
            } else {
                batch_index.push(index);
                batch.push((origin, transaction));
            }
        }
        if !batch.is_empty() {
            let added = self.inner.add_transactions_with_origins(batch).await;
            for (index, result) in batch_index.into_iter().zip(added) {
                results[index] = Some(result);
            }
        }
        results.into_iter().map(|result| result.expect("every transaction has a result")).collect()
    }

    fn transaction_event_listener(&self, tx_hash: TxHash) -> Option<TransactionEvents> {
        self.inner.transaction_event_listener(tx_hash)
    }

    fn all_transactions_event_listener(&self) -> AllTransactionsEvents<Self::Transaction> {
        self.inner.all_transactions_event_listener()
    }

    fn pending_transactions_listener_for(
        &self,
        kind: TransactionListenerKind,
    ) -> mpsc::Receiver<TxHash> {
        let inner = self.inner.pending_transactions_listener_for(kind);
        self.lane_receiver(|lanes, sender| lanes.pending_listeners.push((kind, sender)), inner)
    }

    fn blob_transaction_sidecars_listener(&self) -> mpsc::Receiver<NewBlobSidecar> {
        self.inner.blob_transaction_sidecars_listener()
    }

    fn new_transactions_listener_for(
        &self,
        kind: TransactionListenerKind,
    ) -> mpsc::Receiver<NewTransactionEvent<Self::Transaction>> {
        let inner = self.inner.new_transactions_listener_for(kind);
        self.lane_receiver(|lanes, sender| lanes.new_listeners.push((kind, sender)), inner)
    }

    fn pooled_transaction_hashes(&self) -> Vec<TxHash> {
        let mut hashes = self.inner.pooled_transaction_hashes();
        hashes.extend(self.lane_all().iter().filter(|tx| tx.propagate).map(|tx| *tx.hash()));
        hashes
    }

    fn pooled_transaction_hashes_max(&self, max: usize) -> Vec<TxHash> {
        let mut hashes = self.pooled_transaction_hashes();
        hashes.truncate(max);
        hashes
    }

    fn pooled_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.pooled_transactions();
        txs.extend(self.lane_all().into_iter().filter(|tx| tx.propagate));
        txs
    }

    fn pooled_transactions_max(
        &self,
        max: usize,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.pooled_transactions();
        txs.truncate(max);
        txs
    }

    fn get_pooled_transaction_elements(
        &self,
        tx_hashes: Vec<TxHash>,
        limit: GetPooledTransactionLimit,
    ) -> Vec<<Self::Transaction as PoolTransaction>::Pooled> {
        let mut size = 0;
        let mut elements = Vec::new();
        for hash in tx_hashes {
            if let Some(element) = self.get_pooled_transaction_element(hash) {
                size += element.encode_2718_len();
                elements.push(element.into_inner());
                if limit.exceeds(size) {
                    break;
                }
            }
        }
        elements
    }

    fn get_pooled_transaction_element(
        &self,
        tx_hash: TxHash,
    ) -> Option<Recovered<<Self::Transaction as PoolTransaction>::Pooled>> {
        if let Some(element) = self.inner.get_pooled_transaction_element(tx_hash) {
            return Some(element);
        }
        let tx = self.lane_get(&tx_hash).filter(|tx| tx.propagate)?;
        tx.transaction.clone().try_into_pooled().ok()
    }

    fn best_transactions(
        &self,
    ) -> Box<dyn BestTransactions<Item = Arc<ValidPoolTransaction<Self::Transaction>>>> {
        let basefee = self.inner.block_info().pending_basefee;
        let runs = self.lanes.lock().pool.runs();
        Box::new(MergedBestTransactions::new(self.inner.best_transactions(), runs, basefee))
    }

    fn best_transactions_with_attributes(
        &self,
        best_transactions_attributes: BestTransactionsAttributes,
    ) -> Box<dyn BestTransactions<Item = Arc<ValidPoolTransaction<Self::Transaction>>>> {
        let basefee = best_transactions_attributes.basefee;
        let runs = self.lanes.lock().pool.runs();
        let protocol = self.inner.best_transactions_with_attributes(best_transactions_attributes);
        Box::new(MergedBestTransactions::new(protocol, runs, basefee))
    }

    fn pending_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.pending_transactions();
        txs.extend(self.lane_pending());
        txs
    }

    fn pending_transactions_max(
        &self,
        max: usize,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.pending_transactions_max(max);
        if txs.len() < max {
            let room = max - txs.len();
            txs.extend(self.lane_pending().into_iter().take(room));
        }
        txs
    }

    fn queued_transactions(&self) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.queued_transactions();
        txs.extend(self.lanes.lock().pool.queued());
        txs
    }

    fn pending_and_queued_txn_count(&self) -> (usize, usize) {
        let (pending, queued) = self.inner.pending_and_queued_txn_count();
        let lanes = self.lanes.lock();
        let lane_pending = lanes.pool.pending().len();
        (pending + lane_pending, queued + lanes.pool.len() - lane_pending)
    }

    fn all_transactions(&self) -> AllPoolTransactions<Self::Transaction> {
        let mut all = self.inner.all_transactions();
        let lanes = self.lanes.lock();
        all.pending.extend(lanes.pool.pending());
        all.queued.extend(lanes.pool.queued());
        all
    }

    fn all_transactions_by_sender(
        &self,
        sender: Address,
    ) -> AllPoolTransactions<Self::Transaction> {
        let mut all = self.inner.all_transactions_by_sender(sender);
        let lanes = self.lanes.lock();
        all.pending.extend(lanes.pool.pending().into_iter().filter(|tx| tx.sender() == sender));
        all.queued.extend(lanes.pool.queued().into_iter().filter(|tx| tx.sender() == sender));
        all
    }

    fn all_transaction_hashes(&self) -> Vec<TxHash> {
        let mut hashes = self.inner.all_transaction_hashes();
        hashes.extend(self.lane_all().iter().map(|tx| *tx.hash()));
        hashes
    }

    fn remove_transactions(
        &self,
        hashes: Vec<TxHash>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut removed = self.lanes.lock().pool.remove(&hashes);
        removed.extend(self.inner.remove_transactions(hashes));
        self.release(&removed);
        removed
    }

    fn remove_transactions_and_descendants(
        &self,
        hashes: Vec<TxHash>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut removed = self.lanes.lock().pool.remove_with_descendants(&hashes);
        removed.extend(self.inner.remove_transactions_and_descendants(hashes));
        self.release(&removed);
        removed
    }

    fn remove_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut removed = self.lanes.lock().pool.remove_by_sender(sender);
        removed.extend(self.inner.remove_transactions_by_sender(sender));
        self.release(&removed);
        removed
    }

    fn prune_transactions(
        &self,
        hashes: Vec<TxHash>,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut pruned = self.lanes.lock().pool.prune(&hashes);
        pruned.extend(self.inner.prune_transactions(hashes));
        self.release(&pruned);
        pruned
    }

    fn retain_unknown<A>(&self, announcement: &mut A)
    where
        A: HandleMempoolData,
    {
        let lanes = self.lanes.lock();
        announcement
            .retain_by_hash(|hash| !lanes.pool.contains(hash) && !self.inner.contains(hash));
    }

    fn retain_contains<A>(&self, announcement: &mut A)
    where
        A: HandleMempoolData,
    {
        let lanes = self.lanes.lock();
        announcement.retain_by_hash(|hash| lanes.pool.contains(hash) || self.inner.contains(hash));
    }

    fn get(&self, tx_hash: &TxHash) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.inner.get(tx_hash).or_else(|| self.lane_get(tx_hash))
    }

    fn get_all(&self, txs: Vec<TxHash>) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let lanes = self.lanes.lock();
        let mut found: Vec<_> = txs.iter().filter_map(|hash| lanes.pool.get(hash)).collect();
        found.extend(self.inner.get_all(txs));
        found
    }

    fn on_propagated(&self, txs: PropagatedTransactions) {
        self.inner.on_propagated(txs)
    }

    fn get_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.get_transactions_by_sender(sender);
        txs.extend(self.lanes.lock().pool.by_sender(sender));
        txs
    }

    fn get_pending_transactions_with_predicate(
        &self,
        mut predicate: impl FnMut(&ValidPoolTransaction<Self::Transaction>) -> bool,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.get_pending_transactions_with_predicate(&mut predicate);
        txs.extend(self.lane_pending().into_iter().filter(|tx| predicate(tx)));
        txs
    }

    fn get_pending_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.get_pending_transactions_with_predicate(|tx| tx.sender() == sender)
    }

    fn get_queued_transactions_by_sender(
        &self,
        sender: Address,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.get_queued_transactions_by_sender(sender);
        txs.extend(self.lanes.lock().pool.queued().into_iter().filter(|tx| tx.sender() == sender));
        txs
    }

    // The account nonce lookups below concern the protocol pool only: a lane sequence is not an
    // account nonce.

    fn get_highest_transaction_by_sender(
        &self,
        sender: Address,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.inner.get_highest_transaction_by_sender(sender)
    }

    fn get_highest_consecutive_transaction_by_sender(
        &self,
        sender: Address,
        on_chain_nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.inner.get_highest_consecutive_transaction_by_sender(sender, on_chain_nonce)
    }

    fn get_transaction_by_sender_and_nonce(
        &self,
        sender: Address,
        nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.inner.get_transaction_by_sender_and_nonce(sender, nonce)
    }

    fn get_pending_transaction_by_sender_and_nonce(
        &self,
        sender: Address,
        nonce: u64,
    ) -> Option<Arc<ValidPoolTransaction<Self::Transaction>>> {
        self.inner.get_pending_transaction_by_sender_and_nonce(sender, nonce)
    }

    fn get_transactions_by_origin(
        &self,
        origin: TransactionOrigin,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.get_transactions_by_origin(origin);
        txs.extend(self.lane_all().into_iter().filter(|tx| tx.origin == origin));
        txs
    }

    fn get_pending_transactions_by_origin(
        &self,
        origin: TransactionOrigin,
    ) -> Vec<Arc<ValidPoolTransaction<Self::Transaction>>> {
        let mut txs = self.inner.get_pending_transactions_by_origin(origin);
        txs.extend(self.lane_pending().into_iter().filter(|tx| tx.origin == origin));
        txs
    }

    fn unique_senders(&self) -> AddressSet {
        let mut senders = self.inner.unique_senders();
        senders.extend(self.lane_all().iter().map(|tx| tx.sender()));
        senders
    }

    fn get_blob(
        &self,
        tx_hash: TxHash,
    ) -> Result<Option<Arc<BlobTransactionSidecarVariant>>, BlobStoreError> {
        self.inner.get_blob(tx_hash)
    }

    fn get_all_blobs(
        &self,
        tx_hashes: Vec<TxHash>,
    ) -> Result<Vec<(TxHash, Arc<BlobTransactionSidecarVariant>)>, BlobStoreError> {
        self.inner.get_all_blobs(tx_hashes)
    }

    fn get_all_blobs_exact(
        &self,
        tx_hashes: Vec<TxHash>,
    ) -> Result<Vec<Arc<BlobTransactionSidecarVariant>>, BlobStoreError> {
        self.inner.get_all_blobs_exact(tx_hashes)
    }

    fn get_blobs_for_versioned_hashes_v1(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<Vec<Option<BlobAndProofV1>>, BlobStoreError> {
        self.inner.get_blobs_for_versioned_hashes_v1(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v2(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<Option<Vec<BlobAndProofV2>>, BlobStoreError> {
        self.inner.get_blobs_for_versioned_hashes_v2(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v3(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<Vec<Option<BlobAndProofV2>>, BlobStoreError> {
        self.inner.get_blobs_for_versioned_hashes_v3(versioned_hashes)
    }

    fn get_blobs_for_versioned_hashes_v4(
        &self,
        versioned_hashes: &[B256],
        cell_mask: BlobCellMask,
    ) -> Result<Vec<Option<BlobCellsAndProofsV1>>, BlobStoreError> {
        self.inner.get_blobs_for_versioned_hashes_v4(versioned_hashes, cell_mask)
    }

    fn has_blobs_for_versioned_hashes(
        &self,
        versioned_hashes: &[B256],
    ) -> Result<Vec<bool>, BlobStoreError> {
        self.inner.has_blobs_for_versioned_hashes(versioned_hashes)
    }

    fn blob_store(&self) -> Box<dyn BlobStore> {
        self.inner.blob_store()
    }
}

/// Most blocks one canonical update is read back block by block; beyond it, the lane pool rereads
/// its lanes' state instead.
const MAX_BLOCKS_TO_SCAN: u64 = 64;

/// A Nonce Manager entry an included native AA transaction consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsumedNonce {
    /// `sender`'s lane `key` moved on to `next`.
    Lane { sender: Address, key: U256, next: u64 },
    /// A nonce-free transaction used this replay ID.
    Replay(B256),
}

/// The Nonce Manager entries the native AA transactions in `block` consumed.
fn consumed_nonces(block: &RecoveredBlock<OpBlock>) -> Vec<ConsumedNonce> {
    block
        .transactions_with_sender()
        .filter_map(|(sender, tx)| {
            let body = tx.as_eip8430()?.body();
            if let Some(replay_id) = body.replay_id(*sender) {
                Some(ConsumedNonce::Replay(replay_id))
            } else if body.nonce_key.is_zero() {
                None
            } else {
                let next = body.nonce_sequence.saturating_add(1);
                Some(ConsumedNonce::Lane { sender: *sender, key: body.nonce_key, next })
            }
        })
        .collect()
}

fn balances(accounts: &[ChangedAccount]) -> Vec<(Address, U256)> {
    accounts.iter().map(|account| (account.address, account.balance)).collect()
}

impl<P, Client> MantlePool<P, Client>
where
    P: TransactionPool + ValidatingPool,
    P::Transaction: MantlePooledTx,
    Client: StateProviderFactory + BlockReader<Block = OpBlock>,
{
    /// Advances the lane pool to block `number`: drops what the new blocks consumed and what has
    /// expired by `timestamp`.
    ///
    /// Only native AA transactions change the Nonce Manager, and an included one always consumes
    /// its nonce, so the lane state follows from the included transactions. After a reorg, a gap,
    /// or more blocks than are worth reading, the pool rereads its lanes' state instead.
    fn advance_lanes(&self, number: u64, timestamp: u64, reorg: bool) {
        let mut lanes = self.lanes.lock();
        let mut removed = Vec::new();
        let from = lanes.last_block.map(|last| last + 1);
        let scanned = from
            .filter(|from| !reorg && *from <= number && number - from < MAX_BLOCKS_TO_SCAN)
            .and_then(|from| {
                let blocks = self.client.recovered_block_range(from..=number).ok()?;
                // A block the provider cannot return would hide what it consumed.
                (blocks.len() as u64 == number - from + 1).then_some(blocks)
            });
        match scanned {
            Some(blocks) => {
                for consumed in blocks.iter().flat_map(consumed_nonces) {
                    removed.extend(match consumed {
                        ConsumedNonce::Lane { sender, key, next } => {
                            lanes.pool.advance(sender, key, next)
                        }
                        ConsumedNonce::Replay(replay_id) => {
                            lanes.pool.remove_replay(&replay_id).into_iter().collect()
                        }
                    });
                }
            }
            None => removed.extend(self.reread_lanes(&mut lanes.pool)),
        }
        let expired = lanes.pool.expired(timestamp.saturating_mul(1000));
        removed.extend(lanes.pool.remove(&expired));
        for tx in &removed {
            lanes.ledger.release(tx.hash());
        }
        lanes.last_block = Some(number);
    }

    /// Advances every pooled lane and replay ID to the latest state.
    fn reread_lanes(
        &self,
        pool: &mut LanePool<P::Transaction>,
    ) -> Vec<Arc<ValidPoolTransaction<P::Transaction>>> {
        let Ok(state) = self.client.latest() else { return Vec::new() };
        let read = |slot| state.storage(nonce_manager::ADDRESS, slot).ok().flatten();
        let (lanes, replays) = pool.tracked();
        let mut removed = Vec::new();
        for (sender, key) in lanes {
            if let Some(next) = read(nonce_manager::nonce_slot(sender, key)) {
                removed.extend(pool.advance(sender, key, next.saturating_to()));
            }
        }
        for replay_id in replays {
            if read(nonce_manager::seen_slot(replay_id)).is_some_and(|expiry| !expiry.is_zero()) {
                removed.extend(pool.remove_replay(&replay_id));
            }
        }
        removed
    }

    /// Releases the reservations of transactions that left either pool, and holds each payer in
    /// `balances` to its new balance.
    fn rebalance(&self, balances: Vec<(Address, U256)>) {
        let mut lanes = self.lanes.lock();
        {
            let Lanes { pool, ledger, admitting, .. } = &mut *lanes;
            ledger.retain(|hash| {
                pool.contains(hash) || admitting.contains(hash) || self.inner.contains(hash)
            });
        }
        for (payer, balance) in balances {
            if lanes.ledger.available(&payer).is_some() {
                self.refresh_payer(&mut lanes, payer, balance);
            }
        }
    }
}

impl<P, Client> TransactionPoolExt for MantlePool<P, Client>
where
    P: TransactionPoolExt + ValidatingPool,
    P::Transaction: MantlePooledTx,
    Client: StateProviderFactory + BlockReader<Block = OpBlock> + Clone + Send + Sync + 'static,
{
    type Block = P::Block;

    fn set_block_info(&self, info: BlockInfo) {
        self.inner.set_block_info(info)
    }

    fn on_canonical_state_change(&self, update: CanonicalStateUpdate<'_, Self::Block>) {
        let number = update.new_tip.number();
        let timestamp = update.new_tip.timestamp();
        let reorg = update.update_kind == PoolUpdateKind::Reorg;
        let balances = balances(&update.changed_accounts);
        self.inner.on_canonical_state_change(update);
        self.advance_lanes(number, timestamp, reorg);
        self.rebalance(balances);
    }

    fn update_accounts(&self, accounts: Vec<ChangedAccount>) {
        let balances = balances(&accounts);
        self.inner.update_accounts(accounts);
        self.rebalance(balances);
    }

    fn delete_blob(&self, tx: B256) {
        self.inner.delete_blob(tx)
    }

    fn delete_blobs(&self, txs: Vec<B256>) {
        self.inner.delete_blobs(txs)
    }

    fn cleanup_blobs(&self) {
        self.inner.cleanup_blobs()
    }
}

impl<P, Client> ValidatingPool for MantlePool<P, Client>
where
    P: ValidatingPool,
    P::Transaction: MantlePooledTx,
    Client: StateProviderFactory + Clone + Send + Sync + 'static,
{
    type Validator = P::Validator;

    fn validator(&self) -> &Self::Validator {
        self.inner.validator()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MantlePooledTransaction, test_utils::*};
    use alloy_signer::k256::ecdsa::SigningKey;
    use op_alloy_consensus::transaction::eip8430::TxEip8430;
    use reth_provider::test_utils::ExtendedAccount;
    use reth_transaction_pool::{
        CoinbaseTipOrdering, Pool, PoolConfig, blobstore::InMemoryBlobStore,
    };

    type TestPool = MantlePool<
        Pool<Validator, CoinbaseTipOrdering<MantlePooledTransaction>, InMemoryBlobStore>,
        Client,
    >;

    fn pool(accounts: &[(Address, U256)], payers: PayerLimits) -> TestPool {
        let validator = validator(accounts, true);
        let client = validator.inner().client().clone();
        let config = PoolConfig::default();
        let lanes = LanePoolConfig::from_pool_config(&config);
        let inner = Pool::new(
            validator,
            CoinbaseTipOrdering::default(),
            InMemoryBlobStore::default(),
            config,
        );
        MantlePool::new(inner, client, lanes, payers)
    }

    fn set_balance(pool: &TestPool, account: Address, balance: U256) {
        pool.client.add_account(account, ExtendedAccount::new(0, balance));
    }

    fn lane(key: u64, sequence: u64) -> TxEip8430 {
        TxEip8430 { nonce_key: U256::from(key), nonce_sequence: sequence, ..body() }
    }

    fn sponsored(tx: TxEip8430, payer: &SigningKey) -> TxEip8430 {
        TxEip8430 { payer: Payer::named(address(payer)).unwrap(), ..tx }
    }

    fn open(tx: TxEip8430) -> TxEip8430 {
        TxEip8430 { payer: Payer::Open, ..tx }
    }

    /// The most `tx` can charge its payer; the test chain charges no L1 or operator fee.
    fn payer_cost(tx: &TxEip8430) -> U256 {
        U256::from(tx.effective_gas_limit().unwrap()) * U256::from(tx.max_fee_per_gas)
    }

    async fn add(
        pool: &TestPool,
        tx: TxEip8430,
        sender: &SigningKey,
        payer: Option<&SigningKey>,
    ) -> PoolResult<AddedTransactionOutcome> {
        let tx = pooled(sign(tx, sender, payer), address(sender));
        pool.add_transaction(TransactionOrigin::External, tx).await
    }

    fn other_error<E: core::error::Error + Clone + 'static>(err: PoolError) -> E {
        match err.kind {
            PoolErrorKind::Other(err) => err.downcast_ref::<E>().expect("error type").clone(),
            kind => panic!("expected an other error, got {kind:?}"),
        }
    }

    #[tokio::test]
    async fn lane_and_account_nonce_transactions_live_side_by_side() {
        let sender = key(1);
        let pool = pool(&[(address(&sender), U256::MAX)], PayerLimits::default());

        // Sequence 0 of the account nonce and of lane 1 would collide in the protocol pool.
        let account = add(&pool, body(), &sender, None).await.unwrap();
        let on_lane = add(&pool, lane(1, 0), &sender, None).await.unwrap();
        assert!(pool.inner().get(&account.hash).is_some());
        assert!(pool.inner().get(&on_lane.hash).is_none());
        assert!(pool.get(&on_lane.hash).is_some());

        assert_eq!(pool.pool_size().total, 2);
        assert_eq!(pool.pending_transactions().len(), 2);
        assert_eq!(pool.get_transactions_by_sender(address(&sender)).len(), 2);
        assert_eq!(pool.best_transactions().count(), 2);

        assert!(matches!(
            add(&pool, lane(1, 0), &sender, None).await.unwrap_err().kind,
            PoolErrorKind::AlreadyImported
        ));
        assert_eq!(pool.remove_transactions(vec![on_lane.hash]).len(), 1);
        assert_eq!(pool.pool_size().total, 1);
    }

    #[tokio::test]
    async fn lane_transaction_behind_a_gap_is_queued() {
        let sender = key(1);
        let pool = pool(&[(address(&sender), U256::MAX)], PayerLimits::default());
        let outcome = add(&pool, lane(1, 1), &sender, None).await.unwrap();
        assert!(outcome.is_queued());
        assert_eq!(pool.queued_transactions().len(), 1);
        assert!(
            add(&pool, lane(1, 0), &sender, None).await.unwrap().state ==
                AddedTransactionState::Pending
        );
        assert_eq!(pool.pending_transactions().len(), 2);
    }

    #[tokio::test]
    async fn sponsored_transactions_together_must_fit_the_payer_balance() {
        let (alice, bob, payer) = (key(1), key(2), key(3));
        let cost = payer_cost(&sponsored(body(), &payer));
        // Enough for one sponsored transaction, not two.
        let pool = pool(&[(address(&payer), cost + cost / U256::from(2))], PayerLimits::default());

        add(&pool, sponsored(body(), &payer), &alice, Some(&payer)).await.unwrap();
        let err = add(&pool, sponsored(lane(1, 0), &payer), &bob, Some(&payer)).await.unwrap_err();
        assert!(matches!(other_error::<LimitRejection>(err), LimitRejection::PayerBalance { .. }));

        // Once the first leaves the pool, its reservation goes with it.
        let first = pool.inner().all_transaction_hashes();
        pool.remove_transactions(first);
        add(&pool, sponsored(lane(1, 0), &payer), &bob, Some(&payer)).await.unwrap();
    }

    #[tokio::test]
    async fn a_payer_whose_balance_dropped_loses_its_cheapest_transactions() {
        let payer = key(9);
        let tipped =
            |tip| TxEip8430 { max_priority_fee_per_gas: tip, ..sponsored(lane(1, 0), &payer) };
        let cost = payer_cost(&tipped(1));
        let pool = pool(&[(address(&payer), cost * U256::from(2))], PayerLimits::default());
        let cheap = add(&pool, tipped(1), &key(1), Some(&payer)).await.unwrap();
        let dear = add(&pool, tipped(5), &key(2), Some(&payer)).await.unwrap();

        // The balance now covers one; the next admission for this payer finds out.
        set_balance(&pool, address(&payer), cost + cost / U256::from(2));
        let err = add(&pool, tipped(10), &key(3), Some(&payer)).await.unwrap_err();
        assert!(matches!(other_error::<LimitRejection>(err), LimitRejection::PayerBalance { .. }));
        assert!(pool.get(&cheap.hash).is_none());
        assert!(pool.get(&dear.hash).is_some());
    }

    /// Gives `account` an EIP-7702 delegation, keeping its balance.
    fn delegate(pool: &TestPool, account: Address, balance: U256) {
        let mut code = vec![0xef, 0x01, 0x00];
        code.extend_from_slice(Address::repeat_byte(0x77).as_slice());
        pool.client
            .add_account(account, ExtendedAccount::new(0, balance).with_bytecode(code.into()));
    }

    #[tokio::test]
    async fn a_delegated_payer_sponsors_one_transaction() {
        // Anyone can sweep a delegated payer, so one sweep must not invalidate more than one.
        let payer = key(9);
        let pool = pool(&[], PayerLimits::default());
        delegate(&pool, address(&payer), U256::MAX);

        add(&pool, sponsored(lane(1, 0), &payer), &key(1), Some(&payer)).await.unwrap();
        let err = add(&pool, sponsored(body(), &payer), &key(2), Some(&payer)).await.unwrap_err();
        assert_eq!(other_error::<LimitRejection>(err), LimitRejection::PaymentLimit { limit: 1 });
    }

    #[tokio::test]
    async fn a_delegated_sender_is_limited_only_in_what_it_pays_itself() {
        let (sender, payer) = (key(1), key(9));
        let pool = pool(&[(address(&payer), U256::MAX)], PayerLimits::default());
        delegate(&pool, address(&sender), U256::MAX);

        // Sponsored lane transactions do not depend on the sender's balance.
        add(&pool, sponsored(lane(1, 0), &payer), &sender, Some(&payer)).await.unwrap();
        add(&pool, sponsored(lane(2, 0), &payer), &sender, Some(&payer)).await.unwrap();

        // Self-paid ones do: the sender's in-flight limit for delegated accounts applies.
        add(&pool, lane(3, 0), &sender, None).await.unwrap();
        let err = add(&pool, lane(4, 0), &sender, None).await.unwrap_err();
        assert_eq!(other_error::<LanePoolError>(err), LanePoolError::SenderLimit { limit: 1 });
    }

    #[tokio::test]
    async fn payers_are_held_to_their_payment_limit() {
        let (payer, whitelisted) = (key(9), key(10));
        let mut whitelist = AddressSet::default();
        whitelist.insert(address(&whitelisted));
        let limits = PayerLimits {
            payment_limit: 1,
            whitelisted_payment_limit: 2,
            whitelist,
            ..Default::default()
        };
        let pool =
            pool(&[(address(&payer), U256::MAX), (address(&whitelisted), U256::MAX)], limits);

        add(&pool, sponsored(lane(1, 0), &payer), &key(1), Some(&payer)).await.unwrap();
        let err =
            add(&pool, sponsored(lane(1, 0), &payer), &key(2), Some(&payer)).await.unwrap_err();
        assert_eq!(other_error::<LimitRejection>(err), LimitRejection::PaymentLimit { limit: 1 });

        for sender in [key(1), key(2)] {
            add(&pool, sponsored(lane(2, 0), &whitelisted), &sender, Some(&whitelisted))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn open_payer_version_takes_over_from_a_payer_that_cannot_pay() {
        let (sender, first, second) = (key(1), key(2), key(3));
        let tx = open(lane(1, 0));
        let cost = payer_cost(&tx);
        let pool =
            pool(&[(address(&first), cost), (address(&second), cost)], PayerLimits::default());

        let incumbent = add(&pool, tx.clone(), &sender, Some(&first)).await.unwrap();
        // While the first payer can pay, a same-fee version needs the fee bump.
        assert!(matches!(
            add(&pool, tx.clone(), &sender, Some(&second)).await.unwrap_err().kind,
            PoolErrorKind::ReplacementUnderpriced
        ));

        set_balance(&pool, address(&first), U256::ZERO);
        let takeover = add(&pool, tx, &sender, Some(&second)).await.unwrap();
        assert!(pool.get(&incumbent.hash).is_none());
        assert!(pool.get(&takeover.hash).is_some());
    }

    #[tokio::test]
    async fn a_resigned_version_with_the_fee_bump_replaces_a_solvent_payer() {
        // Fees are signed by the sender, so a payer cannot raise them; outbidding takes a version
        // the sender signs again. That is an ordinary replacement, whatever the incumbent's payer
        // holds.
        let (sender, first, second) = (key(1), key(2), key(3));
        let tx = open(lane(1, 0));
        let bumped = TxEip8430 {
            max_fee_per_gas: tx.max_fee_per_gas * 11 / 10,
            max_priority_fee_per_gas: tx.max_priority_fee_per_gas * 11 / 10 + 1,
            ..tx.clone()
        };
        let pool = pool(
            &[(address(&first), U256::MAX), (address(&second), U256::MAX)],
            PayerLimits::default(),
        );

        let incumbent = add(&pool, tx, &sender, Some(&first)).await.unwrap();
        let replacement = add(&pool, bumped, &sender, Some(&second)).await.unwrap();
        assert!(pool.get(&incumbent.hash).is_none());
        assert!(pool.get(&replacement.hash).is_some());
    }

    #[tokio::test]
    async fn open_payer_takeover_also_applies_to_the_account_nonce() {
        let (sender, first, second) = (key(1), key(2), key(3));
        let tx = open(body());
        let cost = payer_cost(&tx);
        let pool =
            pool(&[(address(&first), cost), (address(&second), cost)], PayerLimits::default());

        let incumbent = add(&pool, tx.clone(), &sender, Some(&first)).await.unwrap();
        set_balance(&pool, address(&first), U256::ZERO);
        let takeover = add(&pool, tx, &sender, Some(&second)).await.unwrap();
        assert!(pool.get(&incumbent.hash).is_none());
        assert!(pool.inner().get(&takeover.hash).is_some());
    }

    #[tokio::test]
    async fn listeners_hear_of_lane_transactions() {
        let sender = key(1);
        let pool = pool(&[(address(&sender), U256::MAX)], PayerLimits::default());
        let mut pending = pool.pending_transactions_listener();
        let mut new = pool.new_transactions_listener();

        let added = add(&pool, lane(1, 0), &sender, None).await.unwrap();
        assert_eq!(pending.recv().await, Some(added.hash));
        assert_eq!(*new.recv().await.unwrap().transaction.hash(), added.hash);
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::*;
    use crate::{MantlePooledTransaction, test_utils::*};
    use alloy_consensus::{Block, BlockBody, Header};
    use alloy_signer::k256::ecdsa::SigningKey;
    use op_alloy_consensus::transaction::eip8430::TxEip8430;
    use reth_optimism_primitives::OpTransactionSigned;
    use reth_primitives_traits::SealedBlock;
    use reth_provider::test_utils::ExtendedAccount;
    use reth_transaction_pool::{
        CoinbaseTipOrdering, Pool, PoolConfig, blobstore::InMemoryBlobStore,
    };

    type TestPool = MantlePool<
        Pool<Validator, CoinbaseTipOrdering<MantlePooledTransaction>, InMemoryBlobStore>,
        Client,
    >;

    fn pool(accounts: &[(Address, U256)]) -> TestPool {
        let validator = validator(accounts, true);
        let client = validator.inner().client().clone();
        let config = PoolConfig::default();
        let lanes = LanePoolConfig::from_pool_config(&config);
        let inner = Pool::new(
            validator,
            CoinbaseTipOrdering::default(),
            InMemoryBlobStore::default(),
            config,
        );
        MantlePool::new(inner, client, lanes, PayerLimits::default())
    }

    fn lane(key: u64, sequence: u64) -> TxEip8430 {
        TxEip8430 { nonce_key: U256::from(key), nonce_sequence: sequence, ..body() }
    }

    async fn add(
        pool: &TestPool,
        tx: TxEip8430,
        sender: &SigningKey,
        payer: Option<&SigningKey>,
    ) -> TxHash {
        let tx = pooled(sign(tx, sender, payer), address(sender));
        pool.add_transaction(TransactionOrigin::External, tx).await.unwrap().hash
    }

    /// Delivers a commit of block `number` at `timestamp` whose changed accounts are `accounts`.
    fn commit(pool: &TestPool, number: u64, timestamp: u64, accounts: Vec<ChangedAccount>) {
        let block = SealedBlock::seal_slow(Block::<OpTransactionSigned> {
            header: Header { number, timestamp, ..Default::default() },
            body: BlockBody::default(),
        });
        pool.on_canonical_state_change(CanonicalStateUpdate {
            new_tip: &block,
            pending_block_base_fee: 0,
            pending_block_blob_fee: None,
            changed_accounts: accounts,
            mined_transactions: Vec::new(),
            update_kind: PoolUpdateKind::Commit,
        });
    }

    #[test]
    fn included_transactions_consume_their_nonce_manager_entries() {
        let sender = key(1);
        let signed = |tx: TxEip8430| OpTransactionSigned::Eip8430(sign(tx, &sender, None));
        let free = TxEip8430 { nonce_key: U256::MAX, valid_before: NOW + 10, ..body() };
        let replay_id = free.replay_id(address(&sender)).unwrap();
        let block = RecoveredBlock::new_unhashed(
            Block {
                header: Header::default(),
                body: BlockBody {
                    transactions: vec![signed(lane(3, 7)), signed(free), signed(body())],
                    ..Default::default()
                },
            },
            vec![address(&sender), address(&sender), address(&sender)],
        );
        assert_eq!(
            consumed_nonces(&block),
            vec![
                ConsumedNonce::Lane { sender: address(&sender), key: U256::from(3), next: 8 },
                ConsumedNonce::Replay(replay_id),
            ],
            "an account-nonce transaction leaves the Nonce Manager alone"
        );
    }

    #[tokio::test]
    async fn lanes_follow_the_nonce_manager_and_expired_transactions_leave() {
        let sender = key(1);
        let pool = pool(&[(address(&sender), U256::MAX)]);
        let consumed = add(&pool, lane(1, 0), &sender, None).await;
        let next = add(&pool, lane(1, 1), &sender, None).await;
        let free = TxEip8430 { nonce_key: U256::MAX, valid_before: NOW + 10, ..body() };
        let free = add(&pool, free, &sender, None).await;

        // Lane 1 moved past sequence 0 on chain.
        pool.client.add_account(
            nonce_manager::ADDRESS,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([(
                nonce_manager::nonce_slot(address(&sender), U256::from(1)),
                U256::from(1),
            )]),
        );
        commit(&pool, 1, NOW, Vec::new());
        assert!(pool.get(&consumed).is_none());
        assert!(pool.get(&next).is_some());
        assert_eq!(pool.pending_transactions().len(), 2, "sequence 1 is now executable");

        // The nonce-free transaction expires.
        commit(&pool, 2, NOW + 11, Vec::new());
        assert!(pool.get(&free).is_none());
        assert!(pool.get(&next).is_some());
    }

    #[tokio::test]
    async fn a_payer_balance_drop_evicts_its_cheapest_sponsorships() {
        let payer = key(9);
        let sponsored = |key, tip| TxEip8430 {
            payer: Payer::named(address(&payer)).unwrap(),
            max_priority_fee_per_gas: tip,
            ..lane(key, 0)
        };
        let cost = U256::from(sponsored(1, 1).effective_gas_limit().unwrap()) *
            U256::from(sponsored(1, 1).max_fee_per_gas);
        let pool = pool(&[(address(&payer), cost * U256::from(2))]);
        let cheap = add(&pool, sponsored(1, 1), &key(1), Some(&payer)).await;
        let dear = add(&pool, sponsored(1, 5), &key(2), Some(&payer)).await;

        let balance = cost + cost / U256::from(2);
        commit(&pool, 1, NOW, vec![ChangedAccount { address: address(&payer), nonce: 0, balance }]);
        assert!(pool.get(&cheap).is_none());
        assert!(pool.get(&dear).is_some());
    }
}
