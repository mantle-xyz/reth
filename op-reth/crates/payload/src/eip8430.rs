//! [MANTLE] Block-building rules for native AA (EIP-8430) transactions that differ from the
//! other transaction types. Shared by the upstream and preconf payload builders.

use alloy_consensus::Transaction;
use reth_optimism_primitives::OpTransactionSigned;

/// Block gas a transaction must have room for before it is executed.
///
/// A native AA transaction is charged for its sender gas limit plus the payer's authentication
/// gas, so it reserves its effective gas limit. Every other transaction reserves its gas limit.
pub fn reserved_block_gas(tx: &OpTransactionSigned) -> u64 {
    match tx {
        // An effective gas limit that overflows can never fit a block.
        OpTransactionSigned::Eip8430(aa) => aa.body().effective_gas_limit().unwrap_or(u64::MAX),
        _ => tx.gas_limit(),
    }
}

/// Whether a transaction's validity window admits a block with `timestamp` (seconds).
///
/// Only native AA transactions carry a window. The pool drops expired ones on the next block, so
/// the builder checks again against the block it is building.
pub fn within_validity_window(tx: &OpTransactionSigned, timestamp: u64) -> bool {
    match tx {
        OpTransactionSigned::Eip8430(aa) => aa.body().valid_at_ms(timestamp.saturating_mul(1000)),
        _ => true,
    }
}

// TODO(native-aa): add builder-level regression tests (an expired native AA transaction is skipped,
// a sponsored one reserves its effective gas limit) once execution accepts native AA. Until then
// execution rejects every native AA transaction, so a test cannot tell a skip before execution
// from a rejection during it.
#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_primitives::{Address, Bytes, Signature, U256};
    use op_alloy_consensus::transaction::eip8430::{
        BoundedList, Call, Payer, SignedEip8430, TxEip8430,
    };

    fn aa(tx: TxEip8430) -> OpTransactionSigned {
        // Builder rules read only the body, so the authentication bytes are irrelevant here.
        OpTransactionSigned::Eip8430(SignedEip8430::new(tx, Bytes::new(), Bytes::new()))
    }

    fn body() -> TxEip8430 {
        TxEip8430 {
            gas_limit: 100_000,
            calls: BoundedList::try_from(vec![vec![Call {
                to: Address::with_last_byte(0x42),
                value: U256::ZERO,
                data: Bytes::new(),
            }]])
            .unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn other_types_reserve_their_gas_limit_and_have_no_window() {
        let tx: OpTransactionSigned = TxEip1559 { gas_limit: 21_000, ..Default::default() }
            .into_signed(Signature::test_signature())
            .into();
        assert_eq!(reserved_block_gas(&tx), 21_000);
        assert!(within_validity_window(&tx, u64::MAX));
    }

    #[test]
    fn native_aa_reserves_payer_authentication_gas() {
        assert_eq!(reserved_block_gas(&aa(body())), 100_000);
        let sponsored =
            TxEip8430 { payer: Payer::named(Address::with_last_byte(9)).unwrap(), ..body() };
        assert_eq!(reserved_block_gas(&aa(sponsored)), 105_100);
        let overflowing = TxEip8430 { gas_limit: u64::MAX, payer: Payer::Open, ..body() };
        assert_eq!(reserved_block_gas(&aa(overflowing)), u64::MAX);
    }

    #[test]
    fn native_aa_window_is_checked_at_the_block_timestamp() {
        let bounded = TxEip8430 { valid_after: 100, valid_before: 200, ..body() };
        assert!(!within_validity_window(&aa(bounded.clone()), 99));
        assert!(within_validity_window(&aa(bounded.clone()), 100));
        assert!(within_validity_window(&aa(bounded.clone()), 200));
        assert!(!within_validity_window(&aa(bounded), 201));
        assert!(within_validity_window(&aa(body()), u64::MAX), "zero bounds leave it open");
    }
}
