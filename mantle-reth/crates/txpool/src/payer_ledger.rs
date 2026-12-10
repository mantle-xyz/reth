//! Payer ledger: per-payer limits on pooled native AA transactions.
//!
//! Every payer is held to a count of pooled sponsored transactions (a higher one for payers on the
//! node's whitelist, a lower one for delegated payers), and to its balance: the most its pooled
//! transactions can charge it, summed, must not exceed what it holds. A payer whose balance drops
//! loses its least valuable reservations first.
//!
//! The ledger never reads state. The pool reads the payer's balance from the latest state when it
//! admits a transaction and hands it in, so a book is never seeded from a balance older than one
//! the pool has already seen.

use alloy_primitives::{
    Address, TxHash, U256,
    map::{AddressMap, AddressSet, B256Map},
};
use std::collections::BTreeMap;

/// Default cap on pooled sponsored transactions per payer.
pub const DEFAULT_PAYMENT_LIMIT: u32 = 16;
/// Default cap on pooled sponsored transactions per whitelisted payer.
pub const DEFAULT_WHITELISTED_PAYMENT_LIMIT: u32 = 64;
/// Default cap on pooled sponsored transactions per delegated payer, matching the pool's in-flight
/// limit for delegated senders.
pub const DEFAULT_DELEGATED_PAYMENT_LIMIT: u32 = 1;

/// Per-payer limits.
#[derive(Debug, Clone)]
pub struct PayerLimits {
    /// Most pooled sponsored transactions per payer.
    pub payment_limit: u32,
    /// Most pooled sponsored transactions per whitelisted payer.
    pub whitelisted_payment_limit: u32,
    /// Payers held to [`Self::whitelisted_payment_limit`].
    pub whitelist: AddressSet,
    /// Most pooled sponsored transactions per payer with delegated code, whitelisted or not.
    ///
    /// Anyone can call a delegated account's code and sweep its balance, so one unrelated
    /// transaction can invalidate everything the payer sponsors (EIP-7702, "Transaction
    /// propagation"). Holding such a payer to few transactions bounds what one sweep invalidates.
    pub delegated_payment_limit: u32,
}

impl Default for PayerLimits {
    fn default() -> Self {
        Self {
            payment_limit: DEFAULT_PAYMENT_LIMIT,
            whitelisted_payment_limit: DEFAULT_WHITELISTED_PAYMENT_LIMIT,
            whitelist: AddressSet::default(),
            delegated_payment_limit: DEFAULT_DELEGATED_PAYMENT_LIMIT,
        }
    }
}

impl PayerLimits {
    /// The cap on pooled sponsored transactions for `payer`, which has delegated code if
    /// `delegated`.
    pub fn payment_limit(&self, payer: &Address, delegated: bool) -> u32 {
        if delegated {
            self.delegated_payment_limit
        } else if self.whitelist.contains(payer) {
            self.whitelisted_payment_limit
        } else {
            self.payment_limit
        }
    }
}

/// A transaction's claim on its payer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reservation {
    /// Transaction hash.
    pub hash: TxHash,
    /// Account charged for the transaction.
    pub payer: Address,
    /// Whether the payer sponsors another sender; only sponsored transactions count towards the
    /// payment limit.
    pub sponsored: bool,
    /// Whether the payer has delegated code.
    pub payer_delegated: bool,
    /// The most the transaction can charge the payer.
    pub max_cost: U256,
    /// Eviction priority; the lowest goes first.
    pub priority: u128,
}

/// Why the ledger refused a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitRejection {
    /// The payer already sponsors as many pooled transactions as it may.
    #[error("payer sponsors {limit} pooled transactions, the most allowed")]
    PaymentLimit {
        /// The payer's limit.
        limit: u32,
    },
    /// The payer's balance does not cover its pooled transactions and this one.
    #[error("payer balance {available} left after pooled transactions, {required} required")]
    PayerBalance {
        /// Balance not yet reserved.
        available: U256,
        /// The transaction's maximum cost.
        required: U256,
    },
}

/// Undoes a [`PayerLedger::try_reserve`] whose transaction the pool then refused.
#[derive(Debug)]
pub struct ReservationUndo {
    hash: TxHash,
    restore: Option<(TxHash, Address, Entry)>,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    sponsored: bool,
    max_cost: U256,
    priority: u128,
}

#[derive(Debug, Default)]
struct PayerBook {
    balance: U256,
    reserved: U256,
    sponsored: u32,
    by_priority: BTreeMap<(u128, TxHash), ()>,
    entries: B256Map<Entry>,
}

impl PayerBook {
    fn insert(&mut self, hash: TxHash, entry: Entry) {
        self.reserved += entry.max_cost;
        self.sponsored += u32::from(entry.sponsored);
        self.by_priority.insert((entry.priority, hash), ());
        self.entries.insert(hash, entry);
    }

    fn remove(&mut self, hash: &TxHash) -> Option<Entry> {
        let entry = self.entries.remove(hash)?;
        self.reserved -= entry.max_cost;
        self.sponsored -= u32::from(entry.sponsored);
        self.by_priority.remove(&(entry.priority, *hash));
        Some(entry)
    }
}

/// Reservations of pooled native AA transactions against their payers.
#[derive(Debug, Default)]
pub struct PayerLedger {
    limits: PayerLimits,
    books: AddressMap<PayerBook>,
    payers: B256Map<Address>,
}

impl PayerLedger {
    /// Creates an empty ledger.
    pub fn new(limits: PayerLimits) -> Self {
        Self { limits, books: Default::default(), payers: Default::default() }
    }

    /// Whether `hash` holds a reservation.
    pub fn contains(&self, hash: &TxHash) -> bool {
        self.payers.contains_key(hash)
    }

    /// Balance `payer` has not yet reserved, as of the last balance the ledger saw.
    pub fn available(&self, payer: &Address) -> Option<U256> {
        self.books.get(payer).map(|book| book.balance.saturating_sub(book.reserved))
    }

    /// Number of pooled transactions `payer` sponsors.
    pub fn sponsored(&self, payer: &Address) -> u32 {
        self.books.get(payer).map_or(0, |book| book.sponsored)
    }

    /// Whether `payer`'s pooled transactions are covered at `balance`.
    pub fn covered(&self, payer: &Address, balance: U256) -> bool {
        self.books.get(payer).is_none_or(|book| book.reserved <= balance)
    }

    /// Reserves `reservation` against its payer, whose balance is now `balance`. If it replaces
    /// the transaction `replacing`, that reservation is released first, and restored if this one
    /// is refused. If the pool then refuses the transaction, hand the returned undo to
    /// [`Self::rollback`].
    pub fn try_reserve(
        &mut self,
        reservation: Reservation,
        balance: U256,
        replacing: Option<TxHash>,
    ) -> Result<ReservationUndo, LimitRejection> {
        debug_assert!(!self.contains(&reservation.hash), "reserved twice");
        let released = replacing.and_then(|hash| Some((hash, self.release_entry(&hash, false)?)));

        let payer = reservation.payer;
        let limit = self.limits.payment_limit(&payer, reservation.payer_delegated);
        let book = self.books.entry(payer).or_default();
        book.balance = balance;
        let rejection = if reservation.sponsored && book.sponsored >= limit {
            Some(LimitRejection::PaymentLimit { limit })
        } else if book.reserved.saturating_add(reservation.max_cost) > balance {
            Some(LimitRejection::PayerBalance {
                available: balance.saturating_sub(book.reserved),
                required: reservation.max_cost,
            })
        } else {
            None
        };

        if let Some(rejection) = rejection {
            if let Some((hash, (payer, entry))) = released {
                self.restore(hash, payer, entry);
            }
            self.prune_book(&payer);
            return Err(rejection);
        }

        book.insert(
            reservation.hash,
            Entry {
                sponsored: reservation.sponsored,
                max_cost: reservation.max_cost,
                priority: reservation.priority,
            },
        );
        self.payers.insert(reservation.hash, payer);
        if let Some((_, (released_payer, _))) = &released {
            self.prune_book(released_payer);
        }
        Ok(ReservationUndo {
            hash: reservation.hash,
            restore: released.map(|(hash, (payer, entry))| (hash, payer, entry)),
        })
    }

    /// Undoes a reservation whose transaction the pool refused, restoring the one it replaced.
    pub fn rollback(&mut self, undo: ReservationUndo) {
        let released = self.release_entry(&undo.hash, false);
        if let Some((hash, payer, entry)) = undo.restore {
            self.restore(hash, payer, entry);
        }
        if let Some((payer, _)) = released {
            self.prune_book(&payer);
        }
    }

    fn restore(&mut self, hash: TxHash, payer: Address, entry: Entry) {
        self.books.entry(payer).or_default().insert(hash, entry);
        self.payers.insert(hash, payer);
    }

    fn prune_book(&mut self, payer: &Address) {
        if self.books.get(payer).is_some_and(|book| book.entries.is_empty()) {
            self.books.remove(payer);
        }
    }

    /// Releases the reservation of `hash`, if it holds one.
    pub fn release(&mut self, hash: &TxHash) -> bool {
        self.release_entry(hash, true).is_some()
    }

    /// Releases the reservations of transactions `pooled` no longer holds, and returns them.
    pub fn retain(&mut self, pooled: impl Fn(&TxHash) -> bool) -> Vec<TxHash> {
        let gone: Vec<TxHash> = self.payers.keys().filter(|hash| !pooled(hash)).copied().collect();
        for hash in &gone {
            self.release(hash);
        }
        gone
    }

    /// As [`Self::retain`], for `payer`'s reservations only.
    pub fn retain_payer(
        &mut self,
        payer: &Address,
        pooled: impl Fn(&TxHash) -> bool,
    ) -> Vec<TxHash> {
        let Some(book) = self.books.get(payer) else { return Vec::new() };
        let gone: Vec<TxHash> = book.entries.keys().filter(|hash| !pooled(hash)).copied().collect();
        for hash in &gone {
            self.release(hash);
        }
        gone
    }

    /// Records `payer`'s balance. If its reservations no longer fit, releases those `evictable`
    /// allows, lowest priority first, until they do, and returns them for the pool to remove.
    pub fn set_balance(
        &mut self,
        payer: Address,
        balance: U256,
        evictable: impl Fn(&TxHash) -> bool,
    ) -> Vec<TxHash> {
        let Some(book) = self.books.get_mut(&payer) else { return Vec::new() };
        book.balance = balance;
        let mut evicted = Vec::new();
        let mut candidates = book.by_priority.keys().map(|(_, hash)| *hash).collect::<Vec<_>>();
        candidates.retain(|hash| evictable(hash));
        for hash in candidates {
            let book = &self.books[&payer];
            if book.reserved <= book.balance {
                break;
            }
            self.release(&hash);
            evicted.push(hash);
        }
        evicted
    }

    /// Releases `hash`; an emptied book is dropped if `prune`, or kept with its balance for a
    /// restore.
    fn release_entry(&mut self, hash: &TxHash, prune: bool) -> Option<(Address, Entry)> {
        let payer = self.payers.remove(hash)?;
        let book = self.books.get_mut(&payer).expect("reserved payer has a book");
        let entry = book.remove(hash).expect("book holds its reservations");
        if prune {
            self.prune_book(&payer);
        }
        Some((payer, entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;

    const PAYER: Address = Address::repeat_byte(0xaa);

    fn reservation(id: u8, max_cost: u64, priority: u128) -> Reservation {
        Reservation {
            hash: B256::repeat_byte(id),
            payer: PAYER,
            sponsored: true,
            payer_delegated: false,
            max_cost: U256::from(max_cost),
            priority,
        }
    }

    #[test]
    fn reservations_together_must_fit_the_balance() {
        let mut ledger = PayerLedger::default();
        let balance = U256::from(100);
        ledger.try_reserve(reservation(1, 60, 1), balance, None).unwrap();
        assert_eq!(
            ledger.try_reserve(reservation(2, 50, 1), balance, None).unwrap_err(),
            LimitRejection::PayerBalance { available: U256::from(40), required: U256::from(50) }
        );
        ledger.try_reserve(reservation(3, 40, 1), balance, None).unwrap();
        assert_eq!(ledger.available(&PAYER), Some(U256::ZERO));
    }

    #[test]
    fn sponsored_transactions_are_counted_and_whitelisted_payers_get_more() {
        let limits =
            PayerLimits { payment_limit: 2, whitelisted_payment_limit: 3, ..Default::default() };
        let mut ledger = PayerLedger::new(limits.clone());
        let balance = U256::MAX;
        ledger.try_reserve(reservation(1, 1, 1), balance, None).unwrap();
        ledger.try_reserve(reservation(2, 1, 1), balance, None).unwrap();
        assert_eq!(
            ledger.try_reserve(reservation(3, 1, 1), balance, None).unwrap_err(),
            LimitRejection::PaymentLimit { limit: 2 }
        );
        // Self-paid transactions are bounded by the balance only.
        let own = Reservation { sponsored: false, ..reservation(4, 1, 1) };
        ledger.try_reserve(own, balance, None).unwrap();

        let mut whitelist = AddressSet::default();
        whitelist.insert(PAYER);
        let mut ledger = PayerLedger::new(PayerLimits { whitelist, ..limits });
        for id in 1..=3 {
            ledger.try_reserve(reservation(id, 1, 1), balance, None).unwrap();
        }
        assert_eq!(ledger.sponsored(&PAYER), 3);
    }

    #[test]
    fn a_delegated_payer_is_held_to_the_delegated_limit_even_if_whitelisted() {
        let mut whitelist = AddressSet::default();
        whitelist.insert(PAYER);
        let mut ledger = PayerLedger::new(PayerLimits { whitelist, ..Default::default() });
        let delegated = |id| Reservation { payer_delegated: true, ..reservation(id, 1, 1) };
        ledger.try_reserve(delegated(1), U256::MAX, None).unwrap();
        assert_eq!(
            ledger.try_reserve(delegated(2), U256::MAX, None).unwrap_err(),
            LimitRejection::PaymentLimit { limit: DEFAULT_DELEGATED_PAYMENT_LIMIT }
        );
    }

    #[test]
    fn a_refused_replacement_keeps_the_incumbent() {
        let mut ledger = PayerLedger::default();
        let balance = U256::from(100);
        ledger.try_reserve(reservation(1, 60, 1), balance, None).unwrap();

        // Replacing frees the incumbent's share before the check.
        ledger.try_reserve(reservation(2, 100, 2), balance, Some(B256::repeat_byte(1))).unwrap();
        assert!(!ledger.contains(&B256::repeat_byte(1)));

        assert!(
            ledger
                .try_reserve(reservation(3, 101, 3), balance, Some(B256::repeat_byte(2)))
                .is_err()
        );
        assert!(ledger.contains(&B256::repeat_byte(2)));
        assert_eq!(ledger.available(&PAYER), Some(U256::ZERO));
    }

    #[test]
    fn rollback_restores_the_replaced_reservation() {
        let mut ledger = PayerLedger::default();
        let balance = U256::from(100);
        ledger.try_reserve(reservation(1, 60, 1), balance, None).unwrap();
        let undo =
            ledger.try_reserve(reservation(2, 70, 2), balance, Some(B256::repeat_byte(1))).unwrap();
        ledger.rollback(undo);
        assert!(ledger.contains(&B256::repeat_byte(1)));
        assert!(!ledger.contains(&B256::repeat_byte(2)));
        assert_eq!(ledger.available(&PAYER), Some(U256::from(40)));
    }

    #[test]
    fn a_lower_balance_evicts_the_lowest_priority_it_may() {
        let mut ledger = PayerLedger::default();
        let balance = U256::from(90);
        ledger.try_reserve(reservation(1, 30, 1), balance, None).unwrap();
        ledger.try_reserve(reservation(2, 30, 2), balance, None).unwrap();
        ledger.try_reserve(reservation(3, 30, 3), balance, None).unwrap();

        // The lowest priority is not evictable; the next one goes instead.
        let pinned = B256::repeat_byte(1);
        let evicted = ledger.set_balance(PAYER, U256::from(60), |hash| *hash != pinned);
        assert_eq!(evicted, vec![B256::repeat_byte(2)]);
        assert!(ledger.covered(&PAYER, U256::from(60)));
        assert!(!ledger.covered(&PAYER, U256::from(59)));
    }

    #[test]
    fn retain_releases_transactions_that_left_the_pool() {
        let mut ledger = PayerLedger::default();
        ledger.try_reserve(reservation(1, 1, 1), U256::MAX, None).unwrap();
        ledger.try_reserve(reservation(2, 1, 1), U256::MAX, None).unwrap();
        let kept = B256::repeat_byte(2);
        assert_eq!(ledger.retain(|hash| *hash == kept), vec![B256::repeat_byte(1)]);
        assert_eq!(ledger.sponsored(&PAYER), 1);
    }
}
