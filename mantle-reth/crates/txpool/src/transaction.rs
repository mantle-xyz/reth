//! Mantle pool transaction.

use alloy_consensus::{BlobTransactionValidationError, Typed2718, transaction::Recovered};
use alloy_eips::{
    eip2718::WithEncoded, eip2930::AccessList, eip7594::BlobTransactionSidecarVariant,
    eip7702::SignedAuthorization,
};
use alloy_primitives::{Address, B256, Bytes, TxHash, TxKind, U256};
use alloy_rpc_types_eth::erc4337::TransactionConditional;
use c_kzg::KzgSettings;
use op_alloy_consensus::{SignedEip8430, transaction::eip8430::NonceMode};
use reth_optimism_primitives::OpTransactionSigned;
use reth_optimism_txpool::{
    OpPooledTransaction, OpPooledTx, conditional::MaybeConditionalTransaction,
    estimated_da_size::DataAvailabilitySized, interop::MaybeInteropTransaction,
};
use reth_primitives_traits::InMemorySize;
use reth_transaction_pool::{EthBlobTransactionSidecar, EthPoolTransaction, PoolTransaction};
use std::{borrow::Cow, sync::Arc};

/// Pool transaction for Mantle: an [`OpPooledTransaction`] with Mantle's cost rules.
///
/// A native AA (0x79) transaction's sender owes no call value up front, and owes the fees only when
/// it is its own payer; a sponsor's fees are checked against the payer. Every other transaction
/// keeps the OP cost.
#[derive(Debug, Clone)]
pub struct MantlePooledTransaction {
    inner: OpPooledTransaction,
    /// The sender's up-front cost, as returned by [`PoolTransaction::cost`].
    cost: U256,
    /// What validation learned about a native AA transaction; set by the validator.
    eip8430: Option<Eip8430PoolInfo>,
}

/// What validation learned about a native AA transaction, for the lane pool and the payer ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eip8430PoolInfo {
    /// Authenticated payer; equals the sender when the sender pays.
    pub payer: Address,
    /// Whether the payer has delegated code.
    pub payer_delegated: bool,
    /// The most the payer can be charged: the fee bound over the effective gas limit, plus the L1
    /// data fee and the operator fee.
    pub max_payer_cost: U256,
    /// How the transaction is protected against replay.
    pub nonce: NonceMode,
    /// Replay ID of a nonce-free transaction.
    pub replay_id: Option<B256>,
}

impl MantlePooledTransaction {
    /// Creates a pool transaction from a recovered consensus transaction and its encoded length.
    pub fn new(transaction: Recovered<OpTransactionSigned>, encoded_length: usize) -> Self {
        OpPooledTransaction::new(transaction, encoded_length).into()
    }

    /// Returns the OP pool transaction this wraps.
    pub const fn inner(&self) -> &OpPooledTransaction {
        &self.inner
    }

    /// Consumes `self` and returns the OP pool transaction it wraps.
    pub fn into_inner(self) -> OpPooledTransaction {
        self.inner
    }
}

impl From<OpPooledTransaction> for MantlePooledTransaction {
    fn from(inner: OpPooledTransaction) -> Self {
        let cost = match eip8430(&inner) {
            Some(tx) => eip8430_sender_cost(tx, inner.sender()),
            None => *inner.cost(),
        };
        Self { inner, cost, eip8430: None }
    }
}

fn eip8430(tx: &OpPooledTransaction) -> Option<&SignedEip8430> {
    match tx.consensus_ref().into_parts().0 {
        OpTransactionSigned::Eip8430(tx) => Some(tx),
        _ => None,
    }
}

/// L2 gas the sender of a native AA transaction must hold: the full fee bound over the effective
/// gas limit when the sender pays, zero when another account pays. Call values are not reserved: a
/// phase whose value the sender cannot cover fails without invalidating the transaction.
fn eip8430_sender_cost(tx: &SignedEip8430, sender: Address) -> U256 {
    let body = tx.body();
    if tx.resolved_payer(sender).is_ok_and(|payer| payer != sender) {
        return U256::ZERO;
    }
    let gas = body.gas_limit.saturating_add(body.payer.auth_cost());
    U256::from(body.max_fee_per_gas).saturating_mul(U256::from(gas))
}

/// Mantle pool transaction behaviour beyond [`OpPooledTx`].
pub trait MantlePooledTx: OpPooledTx {
    /// Returns the native AA transaction, if this is one.
    fn as_eip8430(&self) -> Option<&SignedEip8430>;

    /// Returns what validation learned about a native AA transaction, once it is validated.
    fn eip8430_info(&self) -> Option<&Eip8430PoolInfo>;

    /// Records what validation learned about a native AA transaction.
    fn set_eip8430_info(&mut self, info: Eip8430PoolInfo);
}

impl MantlePooledTx for MantlePooledTransaction {
    fn as_eip8430(&self) -> Option<&SignedEip8430> {
        eip8430(&self.inner)
    }

    fn eip8430_info(&self) -> Option<&Eip8430PoolInfo> {
        self.eip8430.as_ref()
    }

    fn set_eip8430_info(&mut self, info: Eip8430PoolInfo) {
        self.eip8430 = Some(info);
    }
}

impl OpPooledTx for MantlePooledTransaction {
    fn encoded_2718(&self) -> Cow<'_, Bytes> {
        OpPooledTx::encoded_2718(&self.inner)
    }

    fn set_extra_balance_cost(&mut self, cost: U256) {
        self.inner.set_extra_balance_cost(cost);
    }
}

impl MaybeConditionalTransaction for MantlePooledTransaction {
    fn set_conditional(&mut self, conditional: TransactionConditional) {
        self.inner.set_conditional(conditional);
    }

    fn conditional(&self) -> Option<&TransactionConditional> {
        self.inner.conditional()
    }
}

impl MaybeInteropTransaction for MantlePooledTransaction {
    fn set_interop_deadline(&self, deadline: u64) {
        self.inner.set_interop_deadline(deadline);
    }

    fn interop_deadline(&self) -> Option<u64> {
        self.inner.interop_deadline()
    }
}

impl DataAvailabilitySized for MantlePooledTransaction {
    fn estimated_da_size(&self) -> u64 {
        self.inner.estimated_da_size()
    }
}

impl PoolTransaction for MantlePooledTransaction {
    type TryFromConsensusError = <OpPooledTransaction as PoolTransaction>::TryFromConsensusError;
    type Consensus = <OpPooledTransaction as PoolTransaction>::Consensus;
    type Pooled = <OpPooledTransaction as PoolTransaction>::Pooled;

    fn clone_into_consensus(&self) -> Recovered<Self::Consensus> {
        self.inner.clone_into_consensus()
    }

    fn consensus_ref(&self) -> Recovered<&Self::Consensus> {
        self.inner.consensus_ref()
    }

    fn into_consensus(self) -> Recovered<Self::Consensus> {
        self.inner.into_consensus()
    }

    fn into_consensus_with2718(self) -> WithEncoded<Recovered<Self::Consensus>> {
        self.inner.into_consensus_with2718()
    }

    fn from_pooled(tx: Recovered<Self::Pooled>) -> Self {
        OpPooledTransaction::from_pooled(tx).into()
    }

    fn hash(&self) -> &TxHash {
        self.inner.hash()
    }

    fn sender(&self) -> Address {
        self.inner.sender()
    }

    fn sender_ref(&self) -> &Address {
        self.inner.sender_ref()
    }

    fn cost(&self) -> &U256 {
        &self.cost
    }

    fn extra_balance_cost(&self) -> U256 {
        self.inner.extra_balance_cost()
    }

    fn encoded_length(&self) -> usize {
        self.inner.encoded_length()
    }
}

impl Typed2718 for MantlePooledTransaction {
    fn ty(&self) -> u8 {
        self.inner.ty()
    }
}

impl InMemorySize for MantlePooledTransaction {
    fn size(&self) -> usize {
        self.inner.size()
    }
}

impl alloy_consensus::Transaction for MantlePooledTransaction {
    fn chain_id(&self) -> Option<u64> {
        self.inner.chain_id()
    }

    fn nonce(&self) -> u64 {
        self.inner.nonce()
    }

    fn gas_limit(&self) -> u64 {
        self.inner.gas_limit()
    }

    fn gas_price(&self) -> Option<u128> {
        self.inner.gas_price()
    }

    fn max_fee_per_gas(&self) -> u128 {
        self.inner.max_fee_per_gas()
    }

    fn max_priority_fee_per_gas(&self) -> Option<u128> {
        self.inner.max_priority_fee_per_gas()
    }

    fn max_fee_per_blob_gas(&self) -> Option<u128> {
        self.inner.max_fee_per_blob_gas()
    }

    fn priority_fee_or_price(&self) -> u128 {
        self.inner.priority_fee_or_price()
    }

    fn effective_gas_price(&self, base_fee: Option<u64>) -> u128 {
        self.inner.effective_gas_price(base_fee)
    }

    fn is_dynamic_fee(&self) -> bool {
        self.inner.is_dynamic_fee()
    }

    fn kind(&self) -> TxKind {
        self.inner.kind()
    }

    fn is_create(&self) -> bool {
        self.inner.is_create()
    }

    fn value(&self) -> U256 {
        self.inner.value()
    }

    fn input(&self) -> &Bytes {
        self.inner.input()
    }

    fn access_list(&self) -> Option<&AccessList> {
        self.inner.access_list()
    }

    fn blob_versioned_hashes(&self) -> Option<&[B256]> {
        self.inner.blob_versioned_hashes()
    }

    fn authorization_list(&self) -> Option<&[SignedAuthorization]> {
        self.inner.authorization_list()
    }
}

impl EthPoolTransaction for MantlePooledTransaction {
    fn take_blob(&mut self) -> EthBlobTransactionSidecar {
        self.inner.take_blob()
    }

    fn try_into_pooled_eip4844(
        self,
        sidecar: Arc<BlobTransactionSidecarVariant>,
    ) -> Option<Recovered<Self::Pooled>> {
        self.inner.try_into_pooled_eip4844(sidecar)
    }

    fn try_from_eip4844(
        tx: Recovered<Self::Consensus>,
        sidecar: BlobTransactionSidecarVariant,
    ) -> Option<Self> {
        OpPooledTransaction::try_from_eip4844(tx, sidecar).map(Into::into)
    }

    fn validate_blob(
        &self,
        sidecar: &BlobTransactionSidecarVariant,
        settings: &KzgSettings,
    ) -> Result<(), BlobTransactionValidationError> {
        self.inner.validate_blob(sidecar, settings)
    }
}
