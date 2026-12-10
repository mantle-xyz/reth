//! Mantle-specific transaction pool validation.
//!
//! Wraps [`OpTransactionValidator`] to reject transactions that are valid on OP chains
//! but explicitly disabled on Mantle:
//!
//! - EIP-155 unprotected transactions (legacy txs without `chain_id`)
//! - Legacy `MetaTx` transactions (disabled since `MantleEverest`)
//!
//! and to validate native AA (0x79) transactions, which never reach the OP validator.

use crate::{Eip8430PoolError, Eip8430PoolInfo, MantlePooledTx};
use alloy_op_hardforks::is_mantle_meta_tx;
use alloy_primitives::{Address, B256, KECCAK256_EMPTY as KECCAK_EMPTY, U256};
use op_alloy_consensus::{
    EIP8430_TX_TYPE_ID,
    transaction::eip8430::{NonceMode, nonce_manager},
};
use reth_chainspec::ChainSpecProvider;
use reth_evm::ConfigureEvm;
use reth_optimism_evm::{RethL1BlockInfo, revm_spec_by_timestamp_after_bedrock};
use reth_optimism_forks::OpHardforks;
use reth_optimism_txpool::{
    L1_INFO_GAS_OVERHEAD, OpTransactionValidator, effective_gas_limit, operator_fee_addition,
};
use reth_primitives_traits::{
    BlockTy, GotExpected, SealedBlock, transaction::error::InvalidTransactionError,
};
use reth_storage_api::{BlockReaderIdExt, StateProviderFactory};
use reth_transaction_pool::{
    EthPoolTransaction, TransactionOrigin, TransactionValidationOutcome, TransactionValidator,
    error::InvalidPoolTransactionError, validate::ValidTransaction,
};
use std::{any::Any, sync::atomic::Ordering};

/// Legacy Mantle `MetaTx` transactions are permanently disabled since `MantleEverest`.
#[derive(thiserror::Error, Debug)]
#[error("meta tx is disabled")]
pub struct MetaTxDisabled;

impl reth_transaction_pool::error::PoolTransactionError for MetaTxDisabled {
    fn is_bad_transaction(&self) -> bool {
        true
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// EIP-155 unprotected transactions (missing `chain_id`) are rejected on Mantle.
#[derive(thiserror::Error, Debug)]
#[error("only replay-protected (EIP-155) transactions allowed over RPC")]
pub struct UnprotectedTxDisabled;

impl reth_transaction_pool::error::PoolTransactionError for UnprotectedTxDisabled {
    fn is_bad_transaction(&self) -> bool {
        true
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Values a native AA transaction's stateless checks hand to its stateful checks.
#[derive(Debug, Clone, Copy)]
struct Eip8430Admission {
    /// Authenticated sender.
    sender: Address,
    /// Authenticated payer; equals `sender` when the sender pays.
    payer: Address,
    /// How the transaction is protected against replay.
    nonce: NonceMode,
    /// Replay ID of a nonce-free transaction.
    replay_id: Option<B256>,
    /// Whether the transaction carries a delegation entry.
    delegates: bool,
    /// Sender gas limit plus payer authentication gas.
    effective_gas_limit: u64,
    /// `effective_gas_limit × max_fee_per_gas`.
    l2_cost: U256,
}

/// Wraps the [`OpTransactionValidator`] and adds Mantle-specific rules:
///
/// - EIP-155 unprotected legacy transactions (type 0 without `chain_id`) are rejected
/// - Legacy `MetaTx` transactions (disabled since `MantleEverest`) are rejected
/// - Transactions whose max fee (`gas_limit * max_fee_per_gas`) exceeds the configured RPC tx fee
///   cap (`--rpc.txfeecap`) are rejected, matching op-geth's `RPCTxFeeCap` behavior. A native AA
///   transaction's max fee is its effective gas limit at its fee cap, whoever pays it
/// - Native AA (0x79) transactions are validated here in full; they carry their own gas, fee and
///   payment rules and never reach the OP or Ethereum validator
///
/// All other transactions are forwarded to the inner validator unchanged.
///
/// # Why the fee cap lives here
///
/// The inner (upstream) validator only enforces `--rpc.txfeecap` for transactions it
/// considers *local* (`is_local`). op-geth enforces the cap unconditionally at the RPC
/// submission layer. To keep op-reth's user-facing behavior aligned with op-geth we enforce
/// the cap here, for all origins.
#[derive(Debug, Clone)]
pub struct MantleTransactionValidator<Client, Tx, Evm> {
    inner: OpTransactionValidator<Client, Tx, Evm>,
    /// Max transaction fee in wei allowed via RPC (`--rpc.txfeecap`). `0` disables the cap.
    rpc_tx_fee_cap: u128,
    /// Head timestamp from which native AA transactions are admitted; `None` keeps them out.
    /// Stands in for the native AA hardfork until the chain spec defines one.
    ///
    /// TODO(native-aa): replace with the chain spec's native AA hardfork check and remove this
    /// field once mantle-v2 defines the fork. No network may schedule the fork before then,
    /// otherwise the pool and execution would decide activation separately.
    native_aa_activation: Option<u64>,
}

impl<Client, Tx, Evm> MantleTransactionValidator<Client, Tx, Evm> {
    /// Creates a new [`MantleTransactionValidator`] wrapping the given inner validator.
    ///
    /// `rpc_tx_fee_cap` is the configured `--rpc.txfeecap` value in wei (`0` disables it).
    pub const fn new(inner: OpTransactionValidator<Client, Tx, Evm>, rpc_tx_fee_cap: u128) -> Self {
        Self { inner, rpc_tx_fee_cap, native_aa_activation: None }
    }

    /// Returns a reference to the inner validator.
    pub const fn inner(&self) -> &OpTransactionValidator<Client, Tx, Evm> {
        &self.inner
    }

    /// Admits native AA transactions once the head timestamp reaches `timestamp`.
    ///
    /// TODO(native-aa): temporary gate for tests; remove together with `native_aa_activation`
    /// when the chain spec's native AA hardfork check replaces it. Do not wire it to a CLI flag
    /// or node config.
    pub const fn with_native_aa_activation(mut self, timestamp: u64) -> Self {
        self.native_aa_activation = Some(timestamp);
        self
    }

    /// Whether native AA transactions are admitted at the current head.
    fn is_native_aa_active(&self) -> bool {
        self.native_aa_activation
            .is_some_and(|activation| self.inner.block_timestamp() >= activation)
    }
}

impl<Client, Tx, Evm> MantleTransactionValidator<Client, Tx, Evm>
where
    Client:
        ChainSpecProvider<ChainSpec: OpHardforks> + StateProviderFactory + BlockReaderIdExt + Sync,
    Tx: EthPoolTransaction + MantlePooledTx,
    Evm: ConfigureEvm,
{
    /// Validates a native AA transaction. The stateless checks run first; the sender's code, the
    /// nonce state of its replay protection, and the balance of whichever account pays are then
    /// read from the latest state.
    ///
    /// The outcome's `state_nonce` is the on-chain sequence of the transaction's own nonce: the
    /// account nonce, the lane sequence in the Nonce Manager, or zero for a nonce-free one. Call
    /// values are not reserved, so the sender's balance only has to cover the fees when it pays
    /// them.
    fn validate_eip8430(
        &self,
        origin: TransactionOrigin,
        mut transaction: Tx,
    ) -> TransactionValidationOutcome<Tx> {
        let admission = match self.check_eip8430_stateless(&transaction) {
            Ok(admission) => admission,
            Err(err) => return TransactionValidationOutcome::Invalid(transaction, err),
        };

        let state = match self.inner.client().latest() {
            Ok(state) => state,
            Err(err) => {
                return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
            }
        };
        let eth = self.inner.inner();

        let sender = match state.basic_account(&admission.sender) {
            Ok(account) => account.unwrap_or_default(),
            Err(err) => {
                return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
            }
        };
        match eth.validate_sender_bytecode(&transaction, &sender, &state) {
            Err(outcome) => return outcome,
            Ok(Err(err)) => return TransactionValidationOutcome::Invalid(transaction, err),
            Ok(Ok(())) => {}
        }
        let state_nonce = match admission.nonce {
            NonceMode::Account => {
                if let Err(err) = eth.validate_sender_nonce(&transaction, &sender) {
                    return TransactionValidationOutcome::Invalid(transaction, err);
                }
                sender.nonce
            }
            NonceMode::Lane(key) => {
                let slot = nonce_manager::nonce_slot(admission.sender, key);
                let lane = match state.storage(nonce_manager::ADDRESS, slot) {
                    Ok(value) => value.unwrap_or_default().saturating_to::<u64>(),
                    Err(err) => {
                        return TransactionValidationOutcome::Error(
                            *transaction.hash(),
                            Box::new(err),
                        );
                    }
                };
                let sequence = transaction.nonce();
                if sequence < lane {
                    return TransactionValidationOutcome::Invalid(
                        transaction,
                        InvalidTransactionError::NonceNotConsistent { tx: sequence, state: lane }
                            .into(),
                    );
                }
                lane
            }
            NonceMode::NonceFree => {
                let replay_id = admission.replay_id.expect("nonce-free transactions have one");
                match state.storage(nonce_manager::ADDRESS, nonce_manager::seen_slot(replay_id)) {
                    Ok(Some(expiry)) if !expiry.is_zero() => {
                        return TransactionValidationOutcome::Invalid(
                            transaction,
                            InvalidPoolTransactionError::other(Eip8430PoolError::ReplayIdUsed),
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        return TransactionValidationOutcome::Error(
                            *transaction.hash(),
                            Box::new(err),
                        );
                    }
                }
                0
            }
        };

        // The payer is charged the fee bound over the effective gas limit, plus the L1 data fee
        // and the operator fee, as at execution.
        let mut fee_addition = U256::ZERO;
        if self.inner.requires_l1_data_gas_fee() {
            let mut l1_block_info = self.inner.l1_block_info();
            let encoded = transaction.encoded_2718();
            let timestamp = self.inner.block_timestamp();
            let chain_spec = self.inner.chain_spec();
            fee_addition =
                match l1_block_info.l1_tx_data_fee(&chain_spec, timestamp, &encoded, false) {
                    Ok(fee) => fee,
                    Err(err) => {
                        return TransactionValidationOutcome::Error(
                            *transaction.hash(),
                            Box::new(err),
                        );
                    }
                };
            let spec_id = revm_spec_by_timestamp_after_bedrock(&chain_spec, timestamp);
            fee_addition = fee_addition.saturating_add(operator_fee_addition(
                &l1_block_info,
                spec_id,
                &encoded,
                admission.effective_gas_limit,
            ));
        }
        let max_cost = admission.l2_cost.saturating_add(fee_addition);

        let payer = if admission.payer == admission.sender {
            sender
        } else {
            match state.basic_account(&admission.payer) {
                Ok(account) => account.unwrap_or_default(),
                Err(err) => {
                    return TransactionValidationOutcome::Error(*transaction.hash(), Box::new(err));
                }
            }
        };
        let payer_balance = payer.balance;
        if max_cost > payer_balance {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidTransactionError::InsufficientFunds(
                    GotExpected { got: payer_balance, expected: max_cost }.into(),
                )
                .into(),
            );
        }

        // A self-paying sender's `cost()` already holds the L2 bound; the pool's per-sender
        // accounting also needs the L1 and operator fees. A sponsored sender owes nothing.
        if admission.payer == admission.sender {
            transaction.set_extra_balance_cost(fee_addition);
        }
        transaction.set_eip8430_info(Eip8430PoolInfo {
            payer: admission.payer,
            // A payer authenticates with a k1 signature, so any code it holds is a delegation.
            payer_delegated: payer.bytecode_hash.is_some_and(|code| code != KECCAK_EMPTY),
            max_payer_cost: max_cost,
            nonce: admission.nonce,
            replay_id: admission.replay_id,
        });

        if let Err(err) = self.inner.check_da_footprint(&transaction) {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::other(err),
            );
        }

        TransactionValidationOutcome::Valid {
            balance: sender.balance,
            state_nonce,
            bytecode_hash: sender.bytecode_hash,
            transaction: ValidTransaction::Valid(transaction),
            propagate: match origin {
                TransactionOrigin::External => true,
                TransactionOrigin::Local => {
                    eth.local_transactions_config().propagate_local_transactions
                }
                TransactionOrigin::Private => false,
            },
            // A delegation entry delegates the sender like an EIP-7702 authorization, so the
            // pool's in-flight limits for delegated accounts apply to it.
            authorities: admission.delegates.then(|| vec![admission.sender]),
        }
    }

    /// Native AA checks that need no state: activation, size, chain binding and nonce mode,
    /// validity window, fees, signatures, intrinsic gas and the block gas limits.
    fn check_eip8430_stateless(
        &self,
        transaction: &Tx,
    ) -> Result<Eip8430Admission, InvalidPoolTransactionError> {
        let reject = |err: Eip8430PoolError| InvalidPoolTransactionError::other(err);
        if !self.is_native_aa_active() {
            return Err(reject(Eip8430PoolError::NotActive));
        }
        let signed =
            transaction.as_eip8430().ok_or_else(|| reject(Eip8430PoolError::MissingBody))?;
        let body = signed.body();
        let eth = self.inner.inner();

        let size = transaction.encoded_length();
        let limit = eth.max_tx_input_bytes();
        if size > limit {
            return Err(InvalidPoolTransactionError::OversizedData { size, limit });
        }

        let nonce =
            body.validate_chain_and_nonce(eth.chain_id()).map_err(|err| reject(err.into()))?;
        if !body.admissible_at_ms(self.inner.block_timestamp().saturating_mul(1000)) {
            return Err(reject(Eip8430PoolError::OutsideValidityWindow));
        }
        body.validate_pool_fees().map_err(|err| reject(err.into()))?;
        if let Some(minimum_priority_fee) = *eth.minimum_priority_fee() &&
            body.max_priority_fee_per_gas < minimum_priority_fee
        {
            return Err(InvalidPoolTransactionError::PriorityFeeBelowMinimum {
                minimum_priority_fee,
            });
        }

        let authorized = signed.authorize().map_err(|err| reject(err.into()))?;
        if authorized.sender() != transaction.sender() {
            return Err(reject(Eip8430PoolError::SenderMismatch));
        }
        body.validate_gas_limit(authorized.sender()).map_err(|err| reject(err.into()))?;

        let aa_gas_limit = body.effective_gas_limit().map_err(|err| reject(err.into()))?;
        let block_limit = effective_gas_limit(self.inner.block_gas_limit());
        if aa_gas_limit > block_limit {
            return Err(InvalidPoolTransactionError::ExceedsGasLimit(aa_gas_limit, block_limit));
        }
        let build_limit = self.inner.build_gas_limit().saturating_sub(L1_INFO_GAS_OVERHEAD);
        if aa_gas_limit > build_limit {
            return Err(InvalidPoolTransactionError::MaxTxGasLimitExceeded(
                aa_gas_limit,
                build_limit,
            ));
        }
        let tx_gas_limit_cap = eth.fork_tracker().tx_gas_limit_cap.load(Ordering::Relaxed);
        if tx_gas_limit_cap > 0 && aa_gas_limit > tx_gas_limit_cap {
            return Err(InvalidTransactionError::GasLimitTooHigh.into());
        }

        Ok(Eip8430Admission {
            sender: authorized.sender(),
            payer: authorized.payer(),
            nonce,
            replay_id: body.replay_id(authorized.sender()),
            delegates: !body.account_changes.is_empty(),
            effective_gas_limit: aa_gas_limit,
            l2_cost: U256::from(aa_gas_limit).saturating_mul(U256::from(body.max_fee_per_gas)),
        })
    }
}

/// The most a transaction can be charged for gas, checked against `--rpc.txfeecap`.
///
/// A native AA transaction can be charged its effective gas limit at its fee cap whoever pays it,
/// so a sponsored one, whose sender `cost()` is zero, is held to the cap as well.
fn max_tx_fee<Tx: MantlePooledTx>(transaction: &Tx) -> U256 {
    match transaction.as_eip8430() {
        Some(tx) => {
            let body = tx.body();
            body.effective_gas_limit().map_or(U256::MAX, |gas| {
                U256::from(gas).saturating_mul(U256::from(body.max_fee_per_gas))
            })
        }
        None => transaction.cost().saturating_sub(transaction.value()),
    }
}

impl<Client, Tx, Evm> TransactionValidator for MantleTransactionValidator<Client, Tx, Evm>
where
    Client:
        ChainSpecProvider<ChainSpec: OpHardforks> + StateProviderFactory + BlockReaderIdExt + Sync,
    Tx: EthPoolTransaction + MantlePooledTx,
    Evm: ConfigureEvm,
{
    type Transaction = Tx;
    type Block = BlockTy<Evm::Primitives>;

    async fn validate_transaction(
        &self,
        origin: TransactionOrigin,
        transaction: Self::Transaction,
    ) -> TransactionValidationOutcome<Self::Transaction> {
        // [MANTLE] Reject EIP-155 unprotected transactions (no chain_id)
        if transaction.ty() == 0 && transaction.chain_id().is_none() {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::Other(Box::new(UnprotectedTxDisabled)),
            );
        }

        // [MANTLE] Reject legacy MetaTx transactions (disabled since MantleEverest)
        if is_mantle_meta_tx(transaction.input()) {
            return TransactionValidationOutcome::Invalid(
                transaction,
                InvalidPoolTransactionError::Other(Box::new(MetaTxDisabled)),
            );
        }

        // [MANTLE] Enforce the RPC tx fee cap (`--rpc.txfeecap`) for ALL origins.
        //
        // Upstream only enforces this cap for `is_local` transactions. op-geth enforces it
        // unconditionally at the RPC layer; we mirror that here so op-reth stays aligned with
        // op-geth. `0` disables the cap (same convention as op-geth / upstream reth).
        if self.rpc_tx_fee_cap != 0 {
            let max_tx_fee_wei = max_tx_fee(&transaction);
            if max_tx_fee_wei > self.rpc_tx_fee_cap {
                return TransactionValidationOutcome::Invalid(
                    transaction,
                    InvalidPoolTransactionError::ExceedsFeeCap {
                        max_tx_fee_wei: max_tx_fee_wei.saturating_to(),
                        tx_fee_cap_wei: self.rpc_tx_fee_cap,
                    },
                );
            }
        }

        // Native AA transactions carry their own gas, fee and payment rules, so they are
        // validated here in full and never reach the OP or Ethereum validator.
        if transaction.ty() == EIP8430_TX_TYPE_ID {
            return self.validate_eip8430(origin, transaction);
        }

        self.inner.validate_transaction(origin, transaction).await
    }

    fn on_new_head_block(&self, new_tip_block: &SealedBlock<Self::Block>) {
        self.inner.on_new_head_block(new_tip_block);
    }
}

#[cfg(test)]
mod eip8430_tests {
    use crate::{
        Eip8430PoolError, MantlePooledTransaction, MantlePooledTx, MantleTransactionValidator,
        test_utils::*,
    };
    use alloy_primitives::{Address, B256, Bytes, U256};
    use op_alloy_consensus::transaction::eip8430::{
        AccountChange, AuthorizationError, BoundedList, Call, NonceMode, Payer, ProtocolError,
        SignedEip8430, TxEip8430, nonce_manager,
    };
    use reth_primitives_traits::transaction::error::InvalidTransactionError;
    use reth_provider::test_utils::ExtendedAccount;
    use reth_transaction_pool::{
        PoolTransaction, TransactionOrigin, TransactionValidationOutcome, TransactionValidator,
        error::InvalidPoolTransactionError,
    };

    async fn validate(
        validator: &Validator,
        tx: MantlePooledTransaction,
    ) -> TransactionValidationOutcome<MantlePooledTransaction> {
        validator.validate_transaction(TransactionOrigin::External, tx).await
    }

    fn aa_error(
        outcome: TransactionValidationOutcome<MantlePooledTransaction>,
    ) -> Eip8430PoolError {
        match outcome {
            TransactionValidationOutcome::Invalid(_, InvalidPoolTransactionError::Other(err)) => {
                err.as_any().downcast_ref::<Eip8430PoolError>().expect("native AA error").clone()
            }
            other => panic!("expected a native AA rejection, got {other:?}"),
        }
    }

    fn self_pay_cost(tx: &TxEip8430) -> U256 {
        U256::from(tx.effective_gas_limit().unwrap()) * U256::from(tx.max_fee_per_gas)
    }

    #[tokio::test]
    async fn rejected_until_activated() {
        let sender = key(1);
        let tx = pooled(sign(body(), &sender, None), address(&sender));
        let validator = validator(&[(address(&sender), U256::MAX)], false);
        assert_eq!(aa_error(validate(&validator, tx).await), Eip8430PoolError::NotActive);
    }

    #[tokio::test]
    async fn self_paying_account_nonce_transaction_is_admitted() {
        let sender = key(1);
        let tx = body();
        let cost = self_pay_cost(&tx);
        let pooled = pooled(sign(tx, &sender, None), address(&sender));
        assert_eq!(*pooled.cost(), cost);

        let validator = validator(&[(address(&sender), cost)], true);
        let outcome = validate(&validator, pooled).await;
        assert!(outcome.is_valid(), "{outcome:?}");
    }

    #[tokio::test]
    async fn self_paying_sender_must_cover_the_fee_bound() {
        let sender = key(1);
        let tx = body();
        let cost = self_pay_cost(&tx);
        let validator = validator(&[(address(&sender), cost - U256::from(1))], true);
        let outcome = validate(&validator, pooled(sign(tx, &sender, None), address(&sender))).await;
        assert!(matches!(
            outcome,
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(
                    _
                ))
            )
        ));
    }

    #[tokio::test]
    async fn call_value_is_not_reserved() {
        let sender = key(1);
        let mut tx = body();
        tx.calls = BoundedList::try_from(vec![vec![Call {
            to: Address::with_last_byte(0x42),
            value: U256::from(10u128.pow(30)),
            data: Bytes::new(),
        }]])
        .unwrap();
        tx.gas_limit = GAS_LIMIT;
        let cost = self_pay_cost(&tx);
        let validator = validator(&[(address(&sender), cost)], true);
        let outcome = validate(&validator, pooled(sign(tx, &sender, None), address(&sender))).await;
        assert!(outcome.is_valid(), "{outcome:?}");
    }

    #[tokio::test]
    async fn sponsored_transaction_charges_the_payer() {
        let (sender, payer) = (key(1), key(2));
        let mut tx = body();
        tx.payer = Payer::named(address(&payer)).unwrap();
        let cost = self_pay_cost(&tx);
        let pooled = pooled(sign(tx.clone(), &sender, Some(&payer)), address(&sender));
        assert_eq!(*pooled.cost(), U256::ZERO, "a sponsored sender owes no fees");

        let funded = validator(&[(address(&payer), cost)], true);
        let outcome = validate(&funded, pooled.clone()).await;
        assert!(outcome.is_valid(), "{outcome:?}");

        let underfunded = validator(&[(address(&payer), cost - U256::from(1))], true);
        let outcome = validate(&underfunded, pooled).await;
        assert!(matches!(
            outcome,
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::Consensus(InvalidTransactionError::InsufficientFunds(
                    _
                ))
            )
        ));
    }

    /// Adds the Nonce Manager account holding `storage` to `validator`'s state.
    fn nonce_manager_storage(validator: &Validator, storage: Vec<(B256, U256)>) {
        validator.inner().client().add_account(
            nonce_manager::ADDRESS,
            ExtendedAccount::new(0, U256::ZERO).extend_storage(storage),
        );
    }

    /// Returns the admitted transaction and the `state_nonce` its outcome reports.
    fn admitted(
        outcome: TransactionValidationOutcome<MantlePooledTransaction>,
    ) -> (MantlePooledTransaction, u64) {
        match outcome {
            TransactionValidationOutcome::Valid { transaction, state_nonce, .. } => {
                (transaction.into_transaction(), state_nonce)
            }
            other => panic!("expected admission, got {other:?}"),
        }
    }

    fn lane(key: u64, sequence: u64) -> TxEip8430 {
        TxEip8430 { nonce_key: U256::from(key), nonce_sequence: sequence, ..body() }
    }

    fn nonce_free(valid_before: u64) -> TxEip8430 {
        TxEip8430 { nonce_key: U256::MAX, valid_before, ..body() }
    }

    #[tokio::test]
    async fn lane_transaction_reports_its_lane_sequence() {
        let sender = key(1);
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let slot = nonce_manager::nonce_slot(address(&sender), U256::from(3));
        nonce_manager_storage(&validator, vec![(slot, U256::from(5))]);

        let tx = pooled(sign(lane(3, 7), &sender, None), address(&sender));
        let (tx, state_nonce) = admitted(validate(&validator, tx).await);
        assert_eq!(state_nonce, 5);
        assert_eq!(tx.eip8430_info().unwrap().nonce, NonceMode::Lane(U256::from(3)));
    }

    #[tokio::test]
    async fn lane_sequence_below_the_lane_state_is_rejected() {
        let sender = key(1);
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let slot = nonce_manager::nonce_slot(address(&sender), U256::from(3));
        nonce_manager_storage(&validator, vec![(slot, U256::from(5))]);

        let tx = pooled(sign(lane(3, 4), &sender, None), address(&sender));
        assert!(matches!(
            validate(&validator, tx).await,
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::Consensus(
                    InvalidTransactionError::NonceNotConsistent { tx: 4, state: 5 }
                )
            )
        ));
    }

    #[tokio::test]
    async fn nonce_free_transaction_is_admitted_with_its_replay_id() {
        let sender = key(1);
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let tx = nonce_free(NOW + 10);
        let replay_id = tx.replay_id(address(&sender));
        let tx = pooled(sign(tx, &sender, None), address(&sender));
        let (tx, state_nonce) = admitted(validate(&validator, tx).await);
        assert_eq!(state_nonce, 0);
        let info = tx.eip8430_info().unwrap();
        assert_eq!(info.nonce, NonceMode::NonceFree);
        assert_eq!(info.replay_id, replay_id);
    }

    #[tokio::test]
    async fn nonce_free_transaction_must_expire_within_the_pool_window() {
        // Execution accepts an expiry up to 30 seconds ahead; the pool only 20.
        let sender = key(1);
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let tx = pooled(sign(nonce_free(NOW + 25), &sender, None), address(&sender));
        assert_eq!(
            aa_error(validate(&validator, tx).await),
            Eip8430PoolError::OutsideValidityWindow
        );
    }

    #[tokio::test]
    async fn used_replay_id_is_rejected() {
        let sender = key(1);
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let tx = nonce_free(NOW + 10);
        let replay_id = tx.replay_id(address(&sender)).unwrap();
        nonce_manager_storage(
            &validator,
            vec![(nonce_manager::seen_slot(replay_id), U256::from((NOW + 10) * 1000))],
        );
        let tx = pooled(sign(tx, &sender, None), address(&sender));
        assert_eq!(aa_error(validate(&validator, tx).await), Eip8430PoolError::ReplayIdUsed);
    }

    #[tokio::test]
    async fn sponsored_transaction_records_its_payer_and_payer_cost() {
        let (sender, payer) = (key(1), key(2));
        let mut tx = body();
        tx.payer = Payer::named(address(&payer)).unwrap();
        let cost = self_pay_cost(&tx);
        let validator = validator(&[(address(&payer), cost)], true);
        let tx = pooled(sign(tx, &sender, Some(&payer)), address(&sender));
        let (tx, _) = admitted(validate(&validator, tx).await);
        let info = tx.eip8430_info().unwrap();
        assert_eq!(info.payer, address(&payer));
        assert_eq!(info.max_payer_cost, cost);
    }

    #[tokio::test]
    async fn fee_cap_applies_to_sponsored_transactions() {
        let (sender, payer) = (key(1), key(2));
        let mut tx = body();
        tx.payer = Payer::named(address(&payer)).unwrap();
        let cost = self_pay_cost(&tx);
        let op = validator(&[(address(&payer), U256::MAX)], true).inner;
        let validator =
            MantleTransactionValidator::new(op, cost.to::<u128>() - 1).with_native_aa_activation(0);
        let tx = pooled(sign(tx, &sender, Some(&payer)), address(&sender));
        assert!(matches!(
            validate(&validator, tx).await,
            TransactionValidationOutcome::Invalid(
                _,
                InvalidPoolTransactionError::ExceedsFeeCap { .. }
            )
        ));
    }

    #[tokio::test]
    async fn forged_sender_signature_is_rejected() {
        let (sender, other) = (key(1), key(3));
        // Signed by `other`, but submitted as if `sender` had signed it.
        let tx = pooled(sign(body(), &other, None), address(&sender));
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        assert_eq!(aa_error(validate(&validator, tx).await), Eip8430PoolError::SenderMismatch);

        let mut bad = sign(body(), &sender, None).sender_auth().to_vec();
        bad[64] = 30;
        let tampered = SignedEip8430::new(body(), bad.into(), Bytes::new());
        let tx = pooled(tampered, address(&sender));
        assert_eq!(
            aa_error(validate(&validator, tx).await),
            Eip8430PoolError::Authorization(AuthorizationError::Signature)
        );
    }

    #[tokio::test]
    async fn gas_limit_must_cover_intrinsic_gas() {
        let sender = key(1);
        let mut tx = body();
        tx.gas_limit = 10_000;
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let outcome = validate(&validator, pooled(sign(tx, &sender, None), address(&sender))).await;
        assert!(matches!(
            aa_error(outcome),
            Eip8430PoolError::Protocol(ProtocolError::InsufficientGas { .. })
        ));
    }

    #[tokio::test]
    async fn expired_transaction_is_rejected() {
        let sender = key(1);
        let mut tx = body();
        tx.valid_before = NOW - 1;
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let outcome = validate(&validator, pooled(sign(tx, &sender, None), address(&sender))).await;
        assert_eq!(aa_error(outcome), Eip8430PoolError::OutsideValidityWindow);
    }

    #[tokio::test]
    async fn delegation_reserves_the_sender_as_an_authority() {
        let sender = key(1);
        let mut tx = body();
        tx.account_changes = BoundedList::try_from(vec![AccountChange::Delegation {
            target: Address::repeat_byte(7),
        }])
        .unwrap();
        tx.gas_limit = GAS_LIMIT;
        let validator = validator(&[(address(&sender), U256::MAX)], true);
        let outcome = validate(&validator, pooled(sign(tx, &sender, None), address(&sender))).await;
        match outcome {
            TransactionValidationOutcome::Valid { authorities, .. } => {
                assert_eq!(authorities, Some(vec![address(&sender)]));
            }
            other => panic!("expected admission, got {other:?}"),
        }
    }
}
