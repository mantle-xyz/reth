//! Eth API extension.

use crate::{
    OpEthApiError, SequencerClient, error::TxConditionalErr,
    eth::transaction::ensure_native_aa_active_at_latest,
};
use alloy_consensus::BlockHeader;
use alloy_eips::{BlockNumberOrTag, Typed2718 as _};
use alloy_primitives::{B256, Bytes, StorageKey, U256};
use alloy_rpc_types_eth::erc4337::{AccountStorage, TransactionConditional};
use jsonrpsee_core::RpcResult;
use reth_chainspec::ChainSpecProvider;
use reth_optimism_forks::OpHardforks;
use reth_optimism_txpool::conditional::MaybeConditionalTransaction;
use reth_rpc_eth_api::L2EthApiExtServer;
use reth_rpc_eth_types::utils::recover_raw_transaction;
use reth_storage_api::{BlockReaderIdExt, StateProviderFactory};
use reth_transaction_pool::{
    AddedTransactionOutcome, PoolTransaction, TransactionOrigin, TransactionPool,
};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// Maximum execution const for conditional transactions.
const MAX_CONDITIONAL_EXECUTION_COST: u64 = 5000;

const MAX_CONCURRENT_CONDITIONAL_VALIDATIONS: usize = 3;

/// OP-Reth `Eth` API extensions implementation.
///
/// Separate from [`super::OpEthApi`] to allow to enable it conditionally,
#[derive(Clone, Debug)]
pub struct OpEthExtApi<Pool, Provider> {
    /// Sequencer client, configured to forward submitted transactions to sequencer of given OP
    /// network.
    sequencer_client: Option<SequencerClient>,
    inner: Arc<OpEthExtApiInner<Pool, Provider>>,
}

impl<Pool, Provider> OpEthExtApi<Pool, Provider>
where
    Provider: BlockReaderIdExt + StateProviderFactory + Clone + 'static,
{
    /// Creates a new [`OpEthExtApi`].
    pub fn new(sequencer_client: Option<SequencerClient>, pool: Pool, provider: Provider) -> Self {
        let inner = Arc::new(OpEthExtApiInner::new(pool, provider));
        Self { sequencer_client, inner }
    }

    /// Returns the configured sequencer client, if any.
    const fn sequencer_client(&self) -> Option<&SequencerClient> {
        self.sequencer_client.as_ref()
    }

    #[inline]
    fn pool(&self) -> &Pool {
        self.inner.pool()
    }

    #[inline]
    fn provider(&self) -> &Provider {
        self.inner.provider()
    }

    /// Validates the conditional's `known accounts` settings against the current state.
    async fn validate_known_accounts(
        &self,
        condition: &TransactionConditional,
    ) -> Result<(), TxConditionalErr> {
        if condition.known_accounts.is_empty() {
            return Ok(());
        }

        let _permit =
            self.inner.validation_semaphore.acquire().await.map_err(TxConditionalErr::internal)?;

        let state = self
            .provider()
            .state_by_block_number_or_tag(BlockNumberOrTag::Latest)
            .map_err(TxConditionalErr::internal)?;

        for (address, storage) in &condition.known_accounts {
            match storage {
                AccountStorage::Slots(slots) => {
                    for (slot, expected_value) in slots {
                        let current = state
                            .storage(*address, StorageKey::from(*slot))
                            .map_err(TxConditionalErr::internal)?
                            .unwrap_or_default();

                        if current != U256::from_be_bytes(**expected_value) {
                            return Err(TxConditionalErr::StorageValueMismatch);
                        }
                    }
                }
                AccountStorage::RootHash(expected_root) => {
                    let actual_root = state
                        .storage_root(*address, Default::default())
                        .map_err(TxConditionalErr::internal)?;

                    if *expected_root != actual_root {
                        return Err(TxConditionalErr::StorageRootMismatch);
                    }
                }
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl<Pool, Provider> L2EthApiExtServer for OpEthExtApi<Pool, Provider>
where
    Provider: BlockReaderIdExt
        + StateProviderFactory
        + ChainSpecProvider<ChainSpec: OpHardforks>
        + Clone
        + 'static,
    Pool: TransactionPool<Transaction: MaybeConditionalTransaction> + 'static,
{
    async fn send_raw_transaction_conditional(
        &self,
        bytes: Bytes,
        condition: TransactionConditional,
    ) -> RpcResult<B256> {
        // calculate and validate cost
        let cost = condition.cost();
        if cost > MAX_CONDITIONAL_EXECUTION_COST {
            return Err(TxConditionalErr::ConditionalCostExceeded.into());
        }

        let recovered_tx = recover_raw_transaction(&bytes).map_err(|_| {
            OpEthApiError::Eth(reth_rpc_eth_types::EthApiError::FailedToDecodeSignedTransaction)
        })?;

        let mut tx = <Pool as TransactionPool>::Transaction::from_pooled(recovered_tx);

        // [MANTLE] Same send-time fork gate as `eth_sendRawTransaction`, before forwarding.
        ensure_native_aa_active_at_latest(self.provider(), tx.ty())?;

        // get current header
        let header_not_found = || {
            OpEthApiError::Eth(reth_rpc_eth_types::EthApiError::HeaderNotFound(
                alloy_eips::BlockId::Number(BlockNumberOrTag::Latest),
            ))
        };
        let header = self
            .provider()
            .latest_header()
            .map_err(|_| header_not_found())?
            .ok_or_else(header_not_found)?;

        // Ensure that the next block can still meet the max bounds. The payload builder does not
        // check conditions, so it would include a tx whose bounds that block breaks. Its timestamp
        // is at least one more than the latest block's.
        if condition.has_exceeded_block_number(header.header().number() + 1) ||
            condition.has_exceeded_timestamp(header.header().timestamp() + 1)
        {
            return Err(TxConditionalErr::InvalidCondition.into());
        }

        // Validate Account
        self.validate_known_accounts(&condition).await?;

        if let Some(sequencer) = self.sequencer_client() {
            // If we have a sequencer client, forward the transaction
            let _ = sequencer
                .forward_raw_transaction_conditional(bytes.as_ref(), condition)
                .await
                .map_err(OpEthApiError::Sequencer)?;
            Ok(*tx.hash())
        } else {
            // otherwise, add to pool with the appended conditional
            tx.set_conditional(condition);
            let AddedTransactionOutcome { hash, .. } =
                self.pool().add_transaction(TransactionOrigin::Private, tx).await.map_err(|e| {
                    OpEthApiError::Eth(reth_rpc_eth_types::EthApiError::PoolError(e.into()))
                })?;

            Ok(hash)
        }
    }
}

#[derive(Debug)]
struct OpEthExtApiInner<Pool, Provider> {
    /// The transaction pool of the node.
    pool: Pool,
    /// The provider type used to interact with the node.
    provider: Provider,
    /// The semaphore used to limit the number of concurrent conditional validations.
    validation_semaphore: Semaphore,
}

impl<Pool, Provider> OpEthExtApiInner<Pool, Provider> {
    fn new(pool: Pool, provider: Provider) -> Self {
        Self {
            pool,
            provider,
            validation_semaphore: Semaphore::new(MAX_CONCURRENT_CONDITIONAL_VALIDATIONS),
        }
    }

    #[inline]
    const fn pool(&self) -> &Pool {
        &self.pool
    }

    #[inline]
    const fn provider(&self) -> &Provider {
        &self.provider
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eth::transaction::ensure_native_aa_active_at_latest;
    use alloy_consensus::{Header, SignableTransaction, TxEip1559};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_op_hardforks::MantleHardfork;
    use alloy_primitives::{Address, TxKind};
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;
    use op_alloy_consensus::{
        EIP8430_TX_TYPE_ID, OpTxEnvelope,
        transaction::eip8430::{BoundedList, Call, SignedEip8430, TxEip8430},
    };
    use reth_chainspec::ForkCondition;
    use reth_optimism_chainspec::{OpChainSpec, OpChainSpecBuilder};
    use reth_optimism_primitives::{OpBlock, OpPrimitives};
    use reth_optimism_txpool::OpPooledTransaction;
    use reth_provider::test_utils::MockEthProvider;
    use reth_transaction_pool::noop::NoopTransactionPool;

    /// Native AA activation time of the test chain.
    const ACTIVATION: u64 = 1_000;
    const GATE_MESSAGE: &str = "native AA transactions are not active";

    type Provider = MockEthProvider<OpPrimitives, Arc<OpChainSpec>>;

    /// A chain whose native AA fork activates at [`ACTIVATION`], with its latest block at
    /// `latest` (no blocks at all for `None`).
    fn provider(latest: Option<u64>) -> Provider {
        let spec = OpChainSpecBuilder::optimism_mainnet()
            .with_fork(MantleHardfork::MantleEIP8430Upgrade, ForkCondition::Timestamp(ACTIVATION))
            .build();
        let provider = MockEthProvider::<OpPrimitives>::new().with_chain_spec(Arc::new(spec));
        if let Some(timestamp) = latest {
            // The mock answers header lookups by block number from its headers, and by block id
            // from its blocks.
            let header = Header { timestamp, ..Default::default() };
            provider.add_header(B256::with_last_byte(1), header.clone());
            provider
                .add_block(B256::with_last_byte(1), OpBlock { header, body: Default::default() });
        }
        provider
    }

    fn signer() -> PrivateKeySigner {
        PrivateKeySigner::from_bytes(&B256::with_last_byte(1)).unwrap()
    }

    fn native_aa_tx() -> Bytes {
        let tx = TxEip8430 {
            chain_id: 10,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 1,
            gas_limit: 100_000,
            calls: BoundedList::try_from(vec![vec![Call {
                to: Address::with_last_byte(0x42),
                value: U256::ZERO,
                data: Bytes::new(),
            }]])
            .unwrap(),
            ..Default::default()
        };
        let auth = signer().sign_hash_sync(&tx.sender_signature_hash()).unwrap().as_bytes();
        let signed = SignedEip8430::new(tx, auth.to_vec().into(), Bytes::new());
        OpTxEnvelope::Eip8430(signed).encoded_2718().into()
    }

    fn eip1559_tx() -> Bytes {
        let tx = TxEip1559 {
            chain_id: 10,
            gas_limit: 21_000,
            max_fee_per_gas: 1_000_000_000,
            to: TxKind::Call(Address::with_last_byte(0x42)),
            ..Default::default()
        };
        let signature = signer().sign_hash_sync(&tx.signature_hash()).unwrap();
        OpTxEnvelope::Eip1559(tx.into_signed(signature)).encoded_2718().into()
    }

    /// `eth_sendRawTransactionConditional` on a node that forwards to an unreachable sequencer:
    /// a transaction past the fork gate fails on forwarding instead.
    async fn send(latest: u64, tx: Bytes) -> jsonrpsee_types::ErrorObjectOwned {
        let sequencer = SequencerClient::new("http://127.0.0.1:1").await.unwrap();
        let api = OpEthExtApi::new(
            Some(sequencer),
            NoopTransactionPool::<OpPooledTransaction>::new(),
            provider(Some(latest)),
        );
        api.send_raw_transaction_conditional(tx, TransactionConditional::default())
            .await
            .expect_err("nothing can accept the transaction")
    }

    /// The transaction passed the gate and reached the (unreachable) sequencer.
    fn assert_forwarded(err: &jsonrpsee_types::ErrorObjectOwned) {
        assert_eq!(err.code(), -32603, "{err:?}");
        assert!(err.message().contains("127.0.0.1:1"), "{err:?}");
    }

    #[test]
    fn gate_checks_the_latest_block() {
        let before = provider(Some(ACTIVATION - 1));
        assert!(matches!(
            ensure_native_aa_active_at_latest(&before, EIP8430_TX_TYPE_ID),
            Err(OpEthApiError::NativeAaNotActiveAtLatest)
        ));
        let at = provider(Some(ACTIVATION));
        assert!(ensure_native_aa_active_at_latest(&at, EIP8430_TX_TYPE_ID).is_ok());
    }

    /// A node without a latest header treats the fork as inactive. The mock answers
    /// `latest_header` from its blocks, so a header without a block gives `Ok(None)`.
    #[test]
    fn gate_rejects_native_aa_without_a_latest_header() {
        let spec = OpChainSpecBuilder::optimism_mainnet()
            .with_fork(MantleHardfork::MantleEIP8430Upgrade, ForkCondition::Timestamp(0))
            .build();
        let provider = MockEthProvider::<OpPrimitives>::new().with_chain_spec(Arc::new(spec));
        provider.add_header(B256::with_last_byte(1), Header::default());
        assert!(matches!(provider.latest_header(), Ok(None)));
        assert!(matches!(
            ensure_native_aa_active_at_latest(&provider, EIP8430_TX_TYPE_ID),
            Err(OpEthApiError::NativeAaNotActiveAtLatest)
        ));
    }

    /// Other types pass without a header lookup: this provider has no blocks, so a lookup would
    /// fail.
    #[test]
    fn gate_ignores_other_transaction_types() {
        let empty = provider(None);
        assert!(empty.latest_header().is_err());
        for ty in [0, 1, 2, 4, 0x7e] {
            assert!(ensure_native_aa_active_at_latest(&empty, ty).is_ok(), "{ty:#x}");
        }
    }

    #[tokio::test]
    async fn conditional_rejects_native_aa_before_forwarding() {
        // Rejected before forwarding: forwarding would fail with the sequencer's error instead.
        let err = send(ACTIVATION - 1, native_aa_tx()).await;
        assert_eq!(err.code(), -32003);
        assert_eq!(err.message(), GATE_MESSAGE);
    }

    #[tokio::test]
    async fn conditional_forwards_native_aa_once_active() {
        let err = send(ACTIVATION, native_aa_tx()).await;
        assert_forwarded(&err);
    }

    #[tokio::test]
    async fn conditional_gate_ignores_other_transaction_types() {
        let err = send(ACTIVATION - 1, eip1559_tx()).await;
        assert_forwarded(&err);
    }
}
