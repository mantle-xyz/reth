//! Mantle-specific Eth API helpers.
//!
//! - [`mantle_arsia_check_funds`]: Arsia balance check for gas estimation
//! - [`debug`]: State export hook (compiled but not active by default — see module docs)

pub mod debug;

use alloy_primitives::U256;
use op_evm2::{L1BlockInfo, env::spec_by_timestamp_after_bedrock};
use reth_optimism_forks::OpHardforks;

/// Error when caller's balance is insufficient for gas + L1 + operator + value.
#[derive(Debug, thiserror::Error)]
#[error(
    "insufficient funds for gas + L1 data fee + operator fee + value: have {balance}, need {total}"
)]
pub struct MantleInsufficientFunds {
    /// Total cost required.
    pub total: U256,
    /// Actual balance available.
    pub balance: U256,
}

/// Input for [`mantle_arsia_check_funds`].
#[derive(Debug)]
pub struct ArsiaFundsCheck<'a, C: ?Sized> {
    /// Estimated gas limit.
    pub gas_limit: u64,
    /// Effective fee cap (`max_fee_per_gas` or `gas_price`).
    pub fee_cap: U256,
    /// Value being transferred.
    pub value: U256,
    /// Caller's balance.
    pub from_balance: U256,
    /// L1 block info (for L1 cost + operator fee).
    pub l1_block_info: &'a L1BlockInfo,
    /// Encoded EIP-2718 proxy transaction used to estimate the L1 data fee.
    pub tx_envelope: &'a [u8],
    /// Chain spec for hardfork queries.
    pub chain_spec: &'a C,
    /// Block timestamp.
    pub timestamp: u64,
}

/// Checks that the caller can afford `gas_limit * fee_cap + L1_fee + operator_fee + value`.
///
/// Port of op-geth `mantleArsiaCheckFunds` (`eth/gasestimator/gasestimator.go`):
/// - Skips if `fee_cap == 0` (`GasEstimationWithSkipCheckBalanceMode`)
/// - Skips if Mantle Arsia not active
/// - L1 fee: encoded proxy envelope without `FastLZ` padding (Arsia/Fjord ignores geth's `Ones +=
///   80`)
/// - Operator fee: `gas_limit * scalar * 100 + constant`
/// - Total: `gas_limit * fee_cap + l1_cost + operator_cost + value`
pub fn mantle_arsia_check_funds(
    check: &ArsiaFundsCheck<'_, impl OpHardforks>,
) -> Result<(), MantleInsufficientFunds> {
    // Skip if fee cap is zero (GasEstimationWithSkipCheckBalanceMode)
    if check.fee_cap.is_zero() {
        return Ok(());
    }
    // Skip if not Mantle Arsia
    if !check.chain_spec.is_mantle_arsia_active_at_timestamp(check.timestamp) {
        return Ok(());
    }

    let spec_id = spec_by_timestamp_after_bedrock(check.chain_spec, check.timestamp);

    // Geth's `Ones += 80` does not affect Arsia/Fjord, which prices `FastLzSize`.
    // Price the proxy envelope's compressed size unchanged for parity.
    let l1_cost =
        check.l1_block_info.calculate_tx_l1_cost_for_estimate(check.tx_envelope, spec_id, 0);

    // Operator fee: gas_limit * scalar * 100 + constant
    let operator_cost = {
        let scalar = check.l1_block_info.operator_fee_scalar.unwrap_or(U256::ZERO);
        let constant = check.l1_block_info.operator_fee_constant.unwrap_or(U256::ZERO);
        U256::from(check.gas_limit)
            .saturating_mul(scalar)
            .saturating_mul(U256::from(100))
            .saturating_add(constant)
    };

    // L2 execution cost
    let l2_cost = U256::from(check.gas_limit).saturating_mul(check.fee_cap);

    // Total
    let total =
        l2_cost.saturating_add(l1_cost).saturating_add(operator_cost).saturating_add(check.value);

    if total > check.from_balance {
        return Err(MantleInsufficientFunds { total, balance: check.from_balance });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_primitives::{Signature, TxKind, hex};
    use mantle_reth_chainspec::MANTLE_MAINNET;
    use reth_optimism_chainspec::OP_DEV;

    // Concatenated SHA-256("pr129-review-<offset>") blocks at offsets 0, 32, ... 224.
    // Fixed difficult-to-compress calldata makes the +80 FastLZ error observable.
    const HIGH_ENTROPY_CALLDATA: [u8; 256] = hex!(
        "cabe4cea1cef821b7ee68317529990647ec4d437840c1bd95de394f72ec13c08
         c6560b8062de963e294a1ef51c79c8243e0466697e16fd41fc6fed75c0f2e788
         1720780fd15bc6af555760854e9d451fed98f80c14871a99809a63887a53f938
         ccb8ad313cf88b5d8e3180d9b10afd8aae89d3f5b57c2fc83490c10d83515576
         4c2c7ecdcc44b5bfd41aae7aa92ceba5bd803b9108ab6bd346a9100f434825da
         0b40fdcbcf031d4bd8455eaeec2e2238e20eb892bc0e18512a515b367e37ad6c
         f4298bc315405952d9f9dcc782c6c10ac366d9a2a0738f4611c72cd489c01680
         e1b4d04f9d938ab6c2adec320771445e881572c85d265ca23f66bdef57abccf9"
    );

    /// Arsia timestamp on Mantle mainnet — tests use this to enter the Arsia code path.
    fn arsia_ts() -> u64 {
        // Any timestamp after Arsia activation will do.
        // MANTLE_MAINNET has Arsia active at the known mainnet timestamp.
        // We use a far-future value so it's guaranteed active.
        u64::MAX
    }

    fn l1_info_with_operator_fee(scalar: u64, constant: u64) -> L1BlockInfo {
        L1BlockInfo {
            operator_fee_scalar: Some(U256::from(scalar)),
            operator_fee_constant: Some(U256::from(constant)),
            ..Default::default()
        }
    }

    // --- existing test ---

    #[test]
    fn check_funds_skips_when_fee_cap_zero() {
        let info = L1BlockInfo::default();
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap: U256::ZERO,
                value: U256::ZERO,
                from_balance: U256::ZERO,
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: OP_DEV.as_ref(),
                timestamp: 0,
            })
            .is_ok()
        );
    }

    // --- new tests ---

    #[test]
    fn check_funds_skips_pre_arsia() {
        // On OP_DEV (non-Mantle chain), the check always passes regardless of balance.
        let info = l1_info_with_operator_fee(1, 1_000_000);
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap: U256::from(1_000_000_000u64), // 1 gwei
                value: U256::ZERO,
                from_balance: U256::ZERO, // zero balance
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: OP_DEV.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok(),
            "pre-Arsia (non-Mantle) should skip the balance check entirely"
        );
    }

    #[test]
    fn check_funds_sufficient_balance() {
        // L2 cost = 21000 * 10 gwei = 210_000 gwei
        // Operator cost = 21000 * 0 * 100 + 0 = 0 (default zeros)
        // L1 cost ≈ 0 (empty input)
        // Total ≈ 210_000 gwei
        let info = L1BlockInfo::default();
        let fee_cap = U256::from(10_000_000_000u64); // 10 gwei
        let l2_cost = U256::from(21_000u64) * fee_cap;

        // Give exactly enough
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap,
                value: U256::ZERO,
                from_balance: l2_cost, // exactly enough
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok()
        );
    }

    #[test]
    fn check_funds_insufficient_balance() {
        let info = L1BlockInfo::default();
        let fee_cap = U256::from(10_000_000_000u64); // 10 gwei
        let l2_cost = U256::from(21_000u64) * fee_cap;

        // Give 1 wei less than needed
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value: U256::ZERO,
            from_balance: l2_cost - U256::from(1),
            l1_block_info: &info,
            tx_envelope: &[],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });

        assert!(result.is_err(), "should fail with 1 wei less than needed");
        let err = result.unwrap_err();
        assert!(err.total > err.balance);
    }

    #[test]
    fn check_funds_with_value_transfer() {
        let info = L1BlockInfo::default();
        let fee_cap = U256::from(10_000_000_000u64);
        let value = U256::from(1_000_000_000_000_000_000u128); // 1 ETH
        let l2_cost = U256::from(21_000u64) * fee_cap;
        let total_needed = l2_cost + value;

        // Balance covers gas but not value
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value,
            from_balance: l2_cost, // enough for gas, not for value
            l1_block_info: &info,
            tx_envelope: &[],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        assert!(result.is_err(), "should fail when balance covers gas but not value");

        // Balance covers everything
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap,
                value,
                from_balance: total_needed,
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok()
        );
    }

    #[test]
    fn check_funds_with_operator_fee() {
        // operator_cost = gas_limit * scalar * 100 + constant
        // = 21000 * 2 * 100 + 50000 = 4_250_000
        let info = l1_info_with_operator_fee(2, 50_000);
        let fee_cap = U256::from(10_000_000_000u64);
        let l2_cost = U256::from(21_000u64) * fee_cap;
        let operator_cost =
            U256::from(21_000u64) * U256::from(2u64) * U256::from(100u64) + U256::from(50_000u64);
        let total = l2_cost + operator_cost;

        // Enough for L2 gas but not operator fee
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value: U256::ZERO,
            from_balance: l2_cost, // not enough — missing operator cost
            l1_block_info: &info,
            tx_envelope: &[],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        assert!(result.is_err());

        // Enough for everything
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap,
                value: U256::ZERO,
                from_balance: total,
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok()
        );
    }

    #[test]
    fn check_funds_with_transaction_envelope_l1_fee() {
        // A non-empty encoded envelope increases the L1 data fee.
        // With empty operator fee, the only extra cost beyond L2 gas is L1 data fee.
        let info = L1BlockInfo::default();
        let fee_cap = U256::from(10_000_000_000u64);
        let l2_cost = U256::from(21_000u64) * fee_cap;
        let tx_envelope = vec![0xffu8; 256];

        // Exact L2 cost as balance — L1 data fee makes it insufficient
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value: U256::ZERO,
            from_balance: l2_cost, // only covers L2, not L1 data fee
            l1_block_info: &info,
            tx_envelope: &tx_envelope,
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });

        // Whether this fails depends on L1BlockInfo defaults (base fee = 0 → L1 cost = 0).
        // With default L1BlockInfo, L1 cost is 0, so this should pass.
        // This test documents the behavior: with zero L1 base fee, envelope bytes add no cost.
        assert!(result.is_ok(), "with default (zero) L1 base fee, envelope adds no L1 cost");

        // Now set a non-zero L1 base fee and token_ratio to make L1 data fee meaningful.
        // Mantle's L1 cost formula requires token_ratio > 0 to produce non-zero L1 fees.
        let info_with_l1_fee = L1BlockInfo {
            l1_base_fee: U256::from(30_000_000_000u64), // 30 gwei L1 base fee
            l1_base_fee_scalar: U256::from(5000u64),    // typical scalar
            token_ratio: U256::from(1u64),              // 1:1 ratio (simplest non-zero)
            ..Default::default()
        };

        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value: U256::ZERO,
            from_balance: l2_cost, // only L2 cost — L1 data fee will push it over
            l1_block_info: &info_with_l1_fee,
            tx_envelope: &tx_envelope,
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        // L1 data fee with non-zero L1 base fee and 256 bytes should be significant
        // This should now fail (insufficient funds)
        assert!(result.is_err(), "with non-zero L1 base fee, envelope should add L1 cost");
    }

    /// The fee goldens come from op-geth v1.6.3 (`e33cd26cda583e42196b1be82a79b70258be49af`)
    /// `NewL1CostFuncArsia` on the same zero-signature dynamic-fee proxy transaction.
    /// Geth adds 80 to `Ones`, which does not change the Arsia/Fjord fee's `FastLzSize`.
    fn assert_geth_funds_boundary(calldata_len: usize, geth_l1_fee: u128) {
        let gas_limit = 100_000;
        let fee_cap = 1_000_000;
        let signed = TxEip1559 {
            chain_id: 0,
            nonce: 0,
            gas_limit,
            max_fee_per_gas: fee_cap,
            max_priority_fee_per_gas: fee_cap,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: Default::default(),
            input: HIGH_ENTROPY_CALLDATA[..calldata_len].to_vec().into(),
        }
        .into_signed(Signature::new(U256::ZERO, U256::ZERO, false));
        let mut tx_envelope = Vec::new();
        signed.eip2718_encode(&mut tx_envelope);

        let info = L1BlockInfo {
            l1_base_fee: U256::from(30_000_000_000u64),
            l1_blob_base_fee: Some(U256::from(1_000_000u64)),
            l1_base_fee_scalar: U256::from(5_000u64),
            l1_blob_base_fee_scalar: Some(U256::from(100u64)),
            token_ratio: U256::from(3_000u64),
            operator_fee_scalar: Some(U256::from(2u64)),
            operator_fee_constant: Some(U256::from(50_000u64)),
            ..Default::default()
        };
        let l2_cost = U256::from(gas_limit) * U256::from(fee_cap);
        let operator_cost = U256::from(gas_limit) * U256::from(2 * 100) + U256::from(50_000);
        let total = l2_cost + U256::from(geth_l1_fee) + operator_cost;
        let mut check = ArsiaFundsCheck {
            gas_limit,
            fee_cap: U256::from(fee_cap),
            value: U256::ZERO,
            from_balance: total,
            l1_block_info: &info,
            tx_envelope: &tx_envelope,
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        };

        let result = mantle_arsia_check_funds(&check);
        assert!(result.is_ok(), "geth's exact {calldata_len}-byte balance must pass: {result:?}");

        check.from_balance -= U256::from(1);
        let err =
            mantle_arsia_check_funds(&check).expect_err("one wei below geth's total must fail");
        assert_eq!(err.total, total, "the required balance must match geth's independent golden");
        assert_eq!(err.balance, total - U256::from(1));
    }

    #[test]
    fn check_funds_matches_geth_with_128_byte_calldata() {
        // FastLZ size 156; the unpadded fee stays at the minimum size. Adding 80 instead
        // incorrectly raises the L1 fee to 1_114_764_526_446_000 wei.
        assert_geth_funds_boundary(128, 720_000_030_000_000);
    }

    #[test]
    fn check_funds_matches_geth_with_256_byte_calldata() {
        // FastLZ size 290; adding 80 incorrectly raises the L1 fee to 1_921_819_760_073_000 wei.
        assert_geth_funds_boundary(256, 1_439_995_739_997_000);
    }

    #[test]
    fn check_funds_value_equals_balance_is_ok() {
        // The check uses a strict `total > balance` comparison (op-geth's funds
        // preflight rejects only when the *total* exceeds balance). With zero gas
        // fee + zero operator/L1 cost, total == value, so value == balance must pass.
        let info = L1BlockInfo::default();
        let value = U256::from(1_000_000u64);
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                // fee_cap must be non-zero or the whole check is skipped; keep L2 cost
                // negligible by pairing a tiny fee with a value-dominated balance.
                fee_cap: U256::from(1u64),
                value,
                // balance exactly covers value + the 1 wei/gas L2 cost (21000 * 1)
                from_balance: value + U256::from(21_000u64),
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok(),
            "total == balance must pass (strict > comparison)"
        );
    }

    #[test]
    fn check_funds_operator_constant_only() {
        // scalar = 0, constant > 0 => operator_cost == constant (independent of gas_limit).
        let constant = 1_000_000u64;
        let info = l1_info_with_operator_fee(0, constant);
        let fee_cap = U256::from(10_000_000_000u64);
        let l2_cost = U256::from(21_000u64) * fee_cap;

        // Balance covers L2 but is 1 wei short of the operator constant.
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value: U256::ZERO,
            from_balance: l2_cost + U256::from(constant) - U256::from(1),
            l1_block_info: &info,
            tx_envelope: &[],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        assert!(result.is_err(), "1 wei short of L2 + operator constant must fail");

        // Exactly L2 + constant passes.
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap,
                value: U256::ZERO,
                from_balance: l2_cost + U256::from(constant),
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok()
        );
    }

    #[test]
    fn check_funds_all_components_combined() {
        // Exercise every additive term at once: L2 + operator(scalar+constant) + value.
        // L1 cost stays 0 (default l1_base_fee), so `total` is exactly computable here.
        let info = l1_info_with_operator_fee(2, 50_000);
        let fee_cap = U256::from(10_000_000_000u64);
        let value = U256::from(500_000u64);
        let l2_cost = U256::from(21_000u64) * fee_cap;
        let operator_cost =
            U256::from(21_000u64) * U256::from(2u64) * U256::from(100u64) + U256::from(50_000u64);
        let total = l2_cost + operator_cost + value;

        // 1 wei short of the full total must fail.
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: 21_000,
            fee_cap,
            value,
            from_balance: total - U256::from(1),
            l1_block_info: &info,
            tx_envelope: &[],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.total, total, "reported total must equal L2 + operator + value");

        // Exactly the total passes.
        assert!(
            mantle_arsia_check_funds(&ArsiaFundsCheck {
                gas_limit: 21_000,
                fee_cap,
                value,
                from_balance: total,
                l1_block_info: &info,
                tx_envelope: &[],
                chain_spec: MANTLE_MAINNET.as_ref(),
                timestamp: arsia_ts(),
            })
            .is_ok()
        );
    }

    #[test]
    fn check_funds_saturates_without_panic() {
        // gas_limit * fee_cap and operator math use saturating ops; extreme inputs
        // must not panic on overflow and must report insufficient funds.
        let info = l1_info_with_operator_fee(u64::MAX, u64::MAX);
        let result = mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit: u64::MAX,
            fee_cap: U256::MAX,
            value: U256::MAX,
            from_balance: U256::from(1u64),
            l1_block_info: &info,
            tx_envelope: &[0xff; 64],
            chain_spec: MANTLE_MAINNET.as_ref(),
            timestamp: arsia_ts(),
        });
        assert!(result.is_err(), "saturated total must exceed a 1 wei balance");
    }
}
