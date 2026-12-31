//! Request-scoped execution against one published consumer snapshot.
//!
//! State remains anchored to the canonical parent hash. Only the execution header
//! is substituted, so the standard call and simulation implementations can derive
//! the correct EVM configuration without publishing a synthetic pending block.

use std::{collections::BTreeMap, sync::Arc};

use alloy_consensus::Header;
use alloy_eips::BlockId;
use alloy_primitives::{B256, U256};
use alloy_rpc_types_eth::{
    BlockOverrides, TransactionRequest,
    state::{AccountOverride, EvmOverrides, StateOverride},
};
use evm2::evm::{CacheDB, Db, DynDatabase};
use op_evm2::{
    L1BlockInfo,
    constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT},
};
use reth_chainspec::ChainSpecProvider;
use reth_evm::{EvmEnvFor, database::StateProviderDatabase};
use reth_optimism_forks::OpHardforks;
use reth_optimism_rpc::eth::mantle_estimate;
use reth_primitives_traits::{
    Block, BlockTy, NodePrimitives, RecoveredBlock, SealedHeader, SealedHeaderFor,
};
use reth_rpc_eth_api::{
    AsEthApiError, EthApiTypes, FromEthApiError, RpcNodeCore, RpcNodeCoreExt, RpcTxReq,
    helpers::{
        Call, EthCall, LoadBlock, LoadPendingBlock, LoadState, SpawnBlocking,
        estimate::EstimateCall, pending_block::PendingEnvBuilder,
    },
};
use reth_rpc_eth_types::{
    EthApiError, EthApiSettings, EthStateCache, PendingBlock, StateCacheDb,
    builder::config::PendingBlockKind, cache::db::apply_state_overrides,
};
use reth_storage_api::{EvmStateProvider, ProviderHeader, StateProvider as _};
use reth_tasks::{
    Runtime,
    pool::{BlockingTaskGuard, BlockingTaskPool},
};
use tokio::sync::{Mutex, Semaphore};

use crate::PendingBlocks;

/// State and execution header captured by a single read of the consumer snapshot.
#[derive(Debug, Clone)]
pub struct PendingExecutionContext {
    /// Canonical parent of the earliest preview block, pinned by hash.
    pub base_block: BlockId,
    /// Latest preview header. Its hash is zero until the producer seals the block.
    pub header: SealedHeader<Header>,
    /// Cumulative state changes from the canonical parent through the preview tip.
    pub state: StateOverride,
    /// L1 attributes for the preview tip, used by Mantle estimation fee checks.
    pub l1_block_info: L1BlockInfo,
    /// Published parent hashes for preview blocks, as used by consumer replay.
    pub block_hashes: BTreeMap<u64, B256>,
}

impl PendingExecutionContext {
    pub(crate) fn from_pending(pending: &PendingBlocks) -> Self {
        let block_hashes = pending.block_hash_overrides();
        Self {
            base_block: pending.parent_hash().into(),
            header: {
                let header = pending.latest_header();
                SealedHeader::new(header.inner().clone(), header.hash())
            },
            state: pending.get_state_overrides().unwrap_or_default(),
            l1_block_info: pending.latest_block_l1_block_info().clone(),
            block_hashes,
        }
    }

    /// Applies user overrides to specified account fields and storage slots after the snapshot.
    pub fn overrides(
        &self,
        state: Option<StateOverride>,
        block: Option<Box<BlockOverrides>>,
    ) -> EvmOverrides {
        let mut merged_state = self.state.clone();
        for (address, account) in state.unwrap_or_default() {
            merge_account_override(merged_state.entry(address).or_default(), account);
        }
        let mut block = block.unwrap_or_default();
        let mut hashes = self.block_hashes.clone();
        // The first simulated block can query the preview tip. Pin its published
        // hash (zero while unsealed), even if canonical history advances later.
        hashes.insert(self.header.number, self.header.hash());
        hashes.extend(block.block_hash.take().unwrap_or_default());
        block.block_hash = Some(hashes);
        EvmOverrides::new(Some(merged_state), Some(block))
    }
}

/// User fields win even when zero or empty; unspecified fields retain preview values.
fn merge_account_override(preview: &mut AccountOverride, user: AccountOverride) {
    let AccountOverride { balance, nonce, code, state, state_diff, move_precompile_to } = user;
    if balance.is_some() {
        preview.balance = balance;
    }
    if nonce.is_some() {
        preview.nonce = nonce;
    }
    if code.is_some() {
        preview.code = code;
    }
    if move_precompile_to.is_some() {
        preview.move_precompile_to = move_precompile_to;
    }
    match (state, state_diff) {
        (Some(state), diff) => {
            // A full replacement discards preview storage. Keep an invalid request's diff
            // alongside it so the standard executor still rejects state + stateDiff.
            preview.state = Some(state);
            preview.state_diff = diff;
        }
        (None, Some(diff)) => {
            // Retain a full replacement's zero defaults when patching its slots.
            if let Some(state) = preview.state.as_mut() {
                state.extend(diff);
            } else {
                preview.state_diff.get_or_insert_with(Default::default).extend(diff);
            }
        }
        (None, None) => {}
    }
}

/// A private view of the Eth API for a single consumer request.
///
/// Delegates execution, scheduling, limits and conversion to the node's API.
/// `evm_env_at` supplies the preview header for calls; `recovered_block` supplies
/// it as the parent for the standard simulator, which executes subsequent blocks.
#[derive(Debug, Clone)]
pub struct PendingEthApi<Eth> {
    inner: Eth,
    context: Arc<PendingExecutionContext>,
}

impl<Eth> PendingEthApi<Eth> {
    /// Captures the execution context for the lifetime of this request.
    pub fn new(inner: Eth, context: PendingExecutionContext) -> Self {
        Self { inner, context: Arc::new(context) }
    }
}

impl<Eth: EthCall> PendingEthApi<Eth>
where
    <Eth::Provider as ChainSpecProvider>::ChainSpec: OpHardforks,
{
    /// Reads fee attributes and the current token ratio from the captured preview state.
    ///
    /// Takes one blocking IO permit for the read and frees it when the read ends, so the
    /// read counts against `--rpc.max-blocking-io-requests` without a caller holding a
    /// permit around it.
    pub async fn l1_block_info(&self) -> Result<L1BlockInfo, Eth::Error> {
        let permit = self.acquire_permit().await?;
        let context = Arc::clone(&self.context);
        self.inner
            .spawn_with_state_at_block(context.base_block, move |_, mut db| {
                let _permit = permit;
                apply_state_overrides(context.state.clone(), &mut db)
                    .map_err(EthApiError::from)
                    .map_err(Eth::Error::from_eth_err)?;
                let mut info = context.l1_block_info.clone();
                info.token_ratio = db
                    .get_storage(&GAS_ORACLE_CONTRACT, &TOKEN_RATIO_SLOT)
                    .map_err(EthApiError::from)
                    .map_err(Eth::Error::from_eth_err)?;
                Ok(info)
            })
            .await
    }

    async fn acquire_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, Eth::Error> {
        self.inner
            .acquire_owned_blocking_io()
            .await
            .map_err(|_| Eth::Error::from_eth_err(EthApiError::InternalEthError))
    }
}

impl<Eth: EthCall> PendingEthApi<Eth>
where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>,
    <Eth::Provider as ChainSpecProvider>::ChainSpec: OpHardforks,
    RpcTxReq<Eth::NetworkTypes>: AsRef<TransactionRequest> + AsMut<TransactionRequest>,
{
    /// `eth_estimateGas` on the preview: the same four steps as `latest`
    /// (`OpEthApi::estimate_gas_at`, #318), calling the same functions of
    /// `reth_optimism_rpc::eth::mantle_estimate`, with the funds read from the preview instead
    /// of the canonical parent the call executes on. `eth_estimateGas(pending)` and rpc-ext's
    /// `eth_estimateTotalFee` on `pending` only call this.
    ///
    /// `state` and `block` are the request's own overrides; they go on top of the preview's.
    /// No blocking IO permit is held across the estimate: the funds read takes its own and frees
    /// it before upstream's `estimate_gas_at` takes another. Holding one around both deadlocks
    /// once every permit is held that way.
    pub async fn estimate_gas_with_funds_checks(
        &self,
        request: RpcTxReq<Eth::NetworkTypes>,
        state: Option<StateOverride>,
        block: Option<Box<BlockOverrides>>,
    ) -> Result<U256, Eth::Error> {
        let at = self.context.base_block;
        let chain_spec = self.inner.provider().chain_spec();

        let mut funds = None;
        if let Some(fee_cap) = mantle_estimate::fee_cap(request.as_ref()) {
            let permit = self.acquire_permit().await?;
            let context = Arc::clone(&self.context);
            let tx = request.as_ref().clone();
            let user_state = state.clone();
            let read = self
                .inner
                .spawn_with_state_at_block(at, move |this, mut db| {
                    let _permit = permit;
                    let chain_spec = this.provider().chain_spec();
                    read_pending_funds(&mut db, &context, &tx, user_state.as_ref(), &*chain_spec)
                        .map_err(Eth::Error::from_eth_err)
                })
                .await?;
            funds = Some((read, fee_cap));
        }
        let overrides = self.context.overrides(state, block);

        estimate_with_funds_checks(request, funds, self.call_gas_limit(), &*chain_spec, |request| {
            EstimateCall::estimate_gas_at(self, request, at, overrides)
        })
        .await
    }
}

/// The pre-estimate read of the pending path on the canonical parent `db`: the preview's changes
/// (`context.state`) are applied, the request's own override (`user_state`) is not, except a
/// balance it gives the caller, as `call.rs` does for `latest`.
fn read_pending_funds<ExtDB: DynDatabase>(
    db: &mut CacheDB<ExtDB>,
    context: &PendingExecutionContext,
    request: &TransactionRequest,
    user_state: Option<&StateOverride>,
    chain_spec: &impl OpHardforks,
) -> Result<mantle_estimate::Funds, EthApiError> {
    let caller = request.from.unwrap_or_default();
    let balance = user_state.and_then(|state| state.get(&caller)?.balance);
    apply_state_overrides(context.state.clone(), db)?;
    preview_funds(db, request, balance, &context.header, &context.l1_block_info, chain_spec)
}

/// What `Funds::read` reads from `latest`'s block, taken from the preview: `db` holds the
/// canonical parent with the preview's writes (not the request's overrides), `header` is the
/// preview tip and `l1_block_info` its L1 attributes. `balance` is the caller's balance if the
/// request's own state override gives one, as `Funds::read`'s parameter of that name.
fn preview_funds(
    db: &mut impl DynDatabase,
    request: &TransactionRequest,
    balance: Option<U256>,
    header: &Header,
    l1_block_info: &L1BlockInfo,
    chain_spec: &impl OpHardforks,
) -> Result<mantle_estimate::Funds, EthApiError> {
    let caller = request.from.unwrap_or_default();
    let balance = match balance {
        Some(balance) => balance,
        None => db.get_account(&caller)?.map(|account| account.balance).unwrap_or_default(),
    };
    let l1_fees = if chain_spec.is_mantle_arsia_active_at_timestamp(header.timestamp) {
        let mut info = l1_block_info.clone();
        info.token_ratio = db.get_storage(&GAS_ORACLE_CONTRACT, &TOKEN_RATIO_SLOT)?;
        Some((info, header.timestamp))
    } else {
        None
    };
    Ok(mantle_estimate::Funds { caller, balance, block_gas_limit: Some(header.gas_limit), l1_fees })
}

/// Steps 1 to 4 of `OpEthApi::estimate_gas_at` (`op-reth/crates/rpc/src/eth/call.rs`) once the
/// funds are read; `estimate` is upstream's estimate. Keep the two in step.
async fn estimate_with_funds_checks<R, E, F, Fut>(
    mut request: R,
    funds: Option<(mantle_estimate::Funds, u128)>,
    gas_cap: u64,
    chain_spec: &impl OpHardforks,
    estimate: F,
) -> Result<U256, E>
where
    R: AsRef<TransactionRequest> + AsMut<TransactionRequest> + Clone,
    E: AsEthApiError + From<EthApiError>,
    F: FnOnce(R) -> Fut,
    Fut: Future<Output = Result<U256, E>>,
{
    let mut allowance = None;
    if let Some((funds, fee_cap)) = &funds {
        allowance = Some(funds.gas_allowance(request.as_ref(), *fee_cap)?);
    }
    mantle_estimate::limit_gas(request.as_mut(), allowance, gas_cap);

    let estimate =
        estimate(request.clone()).await.map_err(mantle_estimate::out_of_gas_as_op_geth)?;

    if let Some((funds, fee_cap)) = funds {
        funds.check_estimate(request.as_ref(), fee_cap, estimate.saturating_to(), chain_spec)?;
    }
    Ok(estimate)
}

impl<Eth: EthApiTypes> EthApiTypes for PendingEthApi<Eth> {
    type Error = Eth::Error;
    type NetworkTypes = Eth::NetworkTypes;
    type RpcConvert = Eth::RpcConvert;
    fn eth_api_settings(&self) -> &EthApiSettings {
        self.inner.eth_api_settings()
    }
    fn converter(&self) -> &Self::RpcConvert {
        self.inner.converter()
    }
}

impl<Eth: RpcNodeCore> RpcNodeCore for PendingEthApi<Eth> {
    type Primitives = Eth::Primitives;
    type Provider = Eth::Provider;
    type Pool = Eth::Pool;
    type Evm = Eth::Evm;
    type Network = Eth::Network;
    fn pool(&self) -> &Self::Pool {
        self.inner.pool()
    }
    fn evm_config(&self) -> &Self::Evm {
        self.inner.evm_config()
    }
    fn network(&self) -> &Self::Network {
        self.inner.network()
    }
    fn provider(&self) -> &Self::Provider {
        self.inner.provider()
    }
}

impl<Eth: RpcNodeCoreExt> RpcNodeCoreExt for PendingEthApi<Eth> {
    fn cache(&self) -> &EthStateCache<Self::Primitives> {
        self.inner.cache()
    }
}

impl<Eth: SpawnBlocking> SpawnBlocking for PendingEthApi<Eth> {
    fn io_task_spawner(&self) -> &Runtime {
        self.inner.io_task_spawner()
    }
    fn tracing_task_pool(&self) -> &BlockingTaskPool {
        self.inner.tracing_task_pool()
    }
    fn tracing_task_guard(&self) -> &BlockingTaskGuard {
        self.inner.tracing_task_guard()
    }
    fn blocking_io_task_guard(&self) -> &Arc<Semaphore> {
        self.inner.blocking_io_task_guard()
    }
}

impl<Eth: LoadPendingBlock> LoadPendingBlock for PendingEthApi<Eth> {
    fn pending_block(&self) -> &Mutex<Option<PendingBlock<Self::Primitives>>> {
        self.inner.pending_block()
    }
    fn pending_env_builder(&self) -> &dyn PendingEnvBuilder<Self::Evm> {
        self.inner.pending_env_builder()
    }
    fn pending_block_kind(&self) -> PendingBlockKind {
        self.inner.pending_block_kind()
    }
    /// The wrapped API's, so its checks apply here too: `OpEthApi` refuses a next block before
    /// Mantle's Arsia, which upstream's default would not. Nothing calls it on this type yet
    /// (`eth_callBundle` and `mev_simBundle` run on the node's API); it is defensive.
    fn next_evm_env_with_overrides(
        &self,
        parent: &SealedHeader<ProviderHeader<Self::Provider>>,
        block_overrides: Option<&BlockOverrides>,
    ) -> Result<EvmEnvFor<Self::Evm>, Self::Error> {
        self.inner.next_evm_env_with_overrides(parent, block_overrides)
    }
}

impl<Eth: EthCall> LoadState for PendingEthApi<Eth>
where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>,
{
    async fn evm_env_at(
        &self,
        at: BlockId,
    ) -> Result<(EvmEnvFor<Self::Evm>, BlockId), Self::Error> {
        if at == self.context.base_block {
            Ok((self.inner.evm_env_for_header(&self.context.header)?, at))
        } else {
            self.inner.evm_env_at(at).await
        }
    }

    /// The wrapped API's, so its checks apply here too: `OpEthApi` refuses a Mantle header
    /// before Arsia, which upstream's default (`evm_config().evm_env`) would not.
    fn evm_env_for_header(
        &self,
        header: &SealedHeaderFor<Self::Primitives>,
    ) -> Result<EvmEnvFor<Self::Evm>, Self::Error> {
        self.inner.evm_env_for_header(header)
    }
}

impl<Eth: EthCall> LoadBlock for PendingEthApi<Eth>
where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>,
{
    async fn recovered_block(
        &self,
        at: BlockId,
    ) -> Result<Option<Arc<RecoveredBlock<BlockTy<Self::Primitives>>>>, Self::Error> {
        if at == self.context.base_block {
            // The simulator only consumes this header; state is loaded separately at `at`.
            let block = BlockTy::<Self::Primitives>::new_sealed(
                self.context.header.clone(),
                Default::default(),
            );
            Ok(Some(Arc::new(RecoveredBlock::new_sealed(block, vec![]))))
        } else {
            self.inner.recovered_block(at).await
        }
    }
}

impl<Eth: EthCall> Call for PendingEthApi<Eth>
where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>,
{
    fn call_gas_limit(&self) -> u64 {
        self.inner.call_gas_limit()
    }
    fn max_simulate_blocks(&self) -> u64 {
        self.inner.max_simulate_blocks()
    }
    fn compute_state_root_for_eth_simulate(&self) -> bool {
        self.inner.compute_state_root_for_eth_simulate()
    }
    fn evm_memory_limit(&self) -> u64 {
        self.inner.evm_memory_limit()
    }

    /// The simulator loads state at the hash of the block `recovered_block` returned (reth#27714),
    /// here the preview header; its state stays anchored at `base_block`.
    fn spawn_with_state_at_block<F, R>(
        &self,
        at: impl Into<BlockId>,
        f: F,
    ) -> impl Future<Output = Result<R, Self::Error>> + Send
    where
        F: FnOnce(Self, StateCacheDb) -> Result<R, Self::Error> + Send + 'static,
        R: Send + 'static,
    {
        let at = at.into();
        let at = if at == self.context.header.hash().into() { self.context.base_block } else { at };
        // No permit here: upstream's callers (`transact_call_at`, `simulate_v1`, ...) take one
        // before calling this, so taking another would nest.
        self.spawn_blocking_io_with_state(at, move |this, state| {
            let db =
                CacheDB::new(Db::new(StateProviderDatabase::new(state.into_evm_state_provider())));
            f(this, db)
        })
    }
}

impl<Eth: EthCall> EstimateCall for PendingEthApi<Eth>
where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>,
{
    fn estimate_gas_with<S: EvmStateProvider>(
        &self,
        env: EvmEnvFor<Self::Evm>,
        request: RpcTxReq<Self::NetworkTypes>,
        state: S,
        overrides: EvmOverrides,
    ) -> Result<U256, Self::Error> {
        // The inner estimator is upstream v2.12.1's: `OpEthApi` overrides `estimate_gas_at`
        // only. #318's checks before and after it run around this in
        // `estimate_gas_with_funds_checks`.
        self.inner.estimate_gas_with(env, request, state, overrides)
    }
}

impl<Eth: EthCall> EthCall for PendingEthApi<Eth> where
    Eth::Primitives: NodePrimitives<BlockHeader = Header>
{
}

#[cfg(test)]
mod tests {
    use alloy_primitives::Address;

    use super::*;

    fn context(account: AccountOverride) -> PendingExecutionContext {
        PendingExecutionContext {
            base_block: B256::ZERO.into(),
            header: SealedHeader::seal_slow(Header::default()),
            state: StateOverride::from_iter([(Address::ZERO, account)]),
            l1_block_info: Default::default(),
            block_hashes: Default::default(),
        }
    }

    #[test]
    fn partial_account_overrides_preserve_unspecified_preview_fields() {
        let preview = AccountOverride {
            balance: Some(U256::from(100)),
            nonce: Some(7),
            code: Some(vec![0x00].into()),
            state_diff: Some([(B256::ZERO, B256::with_last_byte(9))].into_iter().collect()),
            ..Default::default()
        };
        let context = context(preview.clone());
        for user in [
            AccountOverride::default(),
            AccountOverride { balance: Some(U256::ZERO), ..Default::default() },
            AccountOverride { nonce: Some(0), ..Default::default() },
            AccountOverride { code: Some(Default::default()), ..Default::default() },
            AccountOverride {
                move_precompile_to: Some(Address::repeat_byte(1)),
                ..Default::default()
            },
        ] {
            let overrides = context
                .overrides(Some(StateOverride::from_iter([(Address::ZERO, user.clone())])), None)
                .state
                .unwrap();
            let account = &overrides[&Address::ZERO];
            assert_eq!(account.balance, user.balance.or(Some(U256::from(100))));
            assert_eq!(account.nonce, user.nonce.or(Some(7)));
            assert_eq!(account.code, user.code.or(Some(vec![0x00].into())));
            assert_eq!(account.state_diff, preview.state_diff);
            assert_eq!(account.move_precompile_to, user.move_precompile_to);
        }
        assert_eq!(context.state[&Address::ZERO], preview, "requests must not mutate the snapshot");
    }

    #[test]
    fn storage_overrides_replace_or_patch_preview_storage() {
        use evm2::evm::{EmptyDB, InMemoryDB};

        let context = context(AccountOverride {
            state_diff: Some(
                [
                    (B256::ZERO, B256::with_last_byte(7)),
                    (B256::with_last_byte(1), B256::with_last_byte(8)),
                ]
                .into_iter()
                .collect(),
            ),
            ..Default::default()
        });
        let slots = [(B256::ZERO, B256::ZERO), (B256::with_last_byte(2), B256::with_last_byte(9))];
        for (user, expected) in [
            (AccountOverride::default().with_state_diff(slots), [0u64, 8, 9, 42]),
            (AccountOverride::default().with_state(slots), [0, 0, 9, 0]),
            (AccountOverride::default().with_state([]), [0, 0, 0, 0]),
            (AccountOverride::default().with_state_diff([]), [7, 8, 0, 42]),
        ] {
            let mut db = InMemoryDB::new(EmptyDB::default());
            apply_state_overrides(
                StateOverride::from_iter([(
                    Address::ZERO,
                    AccountOverride::default()
                        .with_nonce(1)
                        .with_state_diff([(B256::with_last_byte(3), B256::with_last_byte(42))]),
                )]),
                &mut db,
            )
            .unwrap();
            let overrides = context
                .overrides(Some(StateOverride::from_iter([(Address::ZERO, user)])), None)
                .state
                .unwrap();
            apply_state_overrides(overrides, &mut db).unwrap();
            for (slot, value) in expected.into_iter().enumerate() {
                assert_eq!(
                    db.get_storage(&Address::ZERO, &U256::from(slot)).unwrap(),
                    U256::from(value)
                );
            }
        }
    }

    #[test]
    fn storage_diff_preserves_a_full_preview_storage_replacement() {
        let context = context(AccountOverride::default().with_state([
            (B256::ZERO, B256::with_last_byte(7)),
            (B256::with_last_byte(1), B256::with_last_byte(8)),
        ]));
        let overrides = context
            .overrides(
                Some(StateOverride::from_iter([(
                    Address::ZERO,
                    AccountOverride::default().with_state_diff([(B256::ZERO, B256::ZERO)]),
                )])),
                None,
            )
            .state
            .unwrap();
        let account = &overrides[&Address::ZERO];
        assert_eq!(
            account.state,
            Some(
                [(B256::ZERO, B256::ZERO), (B256::with_last_byte(1), B256::with_last_byte(8)),]
                    .into_iter()
                    .collect()
            )
        );
        assert!(account.state_diff.is_none());
    }

    #[test]
    fn conflicting_user_storage_overrides_still_fail_validation() {
        use evm2::evm::{EmptyDB, InMemoryDB};
        use reth_rpc_eth_types::error::StateOverrideError;

        let context = context(AccountOverride::default());
        let user = AccountOverride::default().with_state([]).with_state_diff([]);
        let overrides = context
            .overrides(Some(StateOverride::from_iter([(Address::ZERO, user)])), None)
            .state
            .unwrap();
        let mut db = InMemoryDB::new(EmptyDB::default());
        assert!(matches!(
            apply_state_overrides(overrides, &mut db),
            Err(StateOverrideError::BothStateAndStateDiff(Address::ZERO))
        ));
    }

    // The pending estimate runs #318's checks (`reth_optimism_rpc::eth::mantle_estimate`) on
    // funds read from the preview. These pin the two layers under the entry point, which needs a
    // whole Eth API: `preview_funds` and `estimate_with_funds_checks` with a fake estimate.
    mod estimate {
        use std::{cell::Cell, sync::Arc};

        use alloy_op_hardforks::MANTLE_MAINNET_ARSIA_TIMESTAMP;
        use evm2::evm::{AccountInfo, InMemoryDB};
        use jsonrpsee_types::ErrorObjectOwned;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use mantle_reth_eth_api::MantleInsufficientFunds;
        use reth_optimism_chainspec::OpChainSpec;
        use reth_optimism_rpc::OpEthApiError;
        use reth_rpc_eth_types::RpcInvalidTransactionError;

        use super::*;

        const POST_ARSIA: u64 = MANTLE_MAINNET_ARSIA_TIMESTAMP + 1_000;
        const GAS_PRICE: u128 = 1_000_000_000;
        const CALLER: Address = Address::repeat_byte(0xca);

        fn chain_spec() -> Arc<OpChainSpec> {
            Arc::clone(&MANTLE_MAINNET)
        }

        fn preview_header(gas_limit: u64, timestamp: u64) -> Header {
            Header { gas_limit, timestamp, ..Default::default() }
        }

        /// L1 attributes with a non-zero L1 data fee and operator fee.
        fn l1_block_info() -> L1BlockInfo {
            L1BlockInfo {
                l1_base_fee: U256::from(30_000_000_000u64),
                l1_base_fee_scalar: U256::from(5_000u64),
                operator_fee_scalar: Some(U256::from(7u64)),
                operator_fee_constant: Some(U256::from(1_000u64)),
                token_ratio: U256::from(3u64),
                ..Default::default()
            }
        }

        fn transfer() -> TransactionRequest {
            TransactionRequest {
                from: Some(CALLER),
                to: Some(Address::repeat_byte(0x0e).into()),
                gas_price: Some(GAS_PRICE),
                ..Default::default()
            }
        }

        fn funds(balance: U256) -> mantle_estimate::Funds {
            mantle_estimate::Funds {
                caller: CALLER,
                balance,
                block_gas_limit: Some(30_000_000),
                l1_fees: Some((l1_block_info(), POST_ARSIA)),
            }
        }

        /// A fake estimate that records the `gas` it was called with.
        struct FakeEstimate {
            seen: Cell<Option<Option<u64>>>,
        }

        impl FakeEstimate {
            const fn new() -> Self {
                Self { seen: Cell::new(None) }
            }

            fn answer(
                &self,
                result: Result<U256, OpEthApiError>,
            ) -> impl FnOnce(TransactionRequest) -> std::future::Ready<Result<U256, OpEthApiError>> + '_
            {
                move |request| {
                    self.seen.set(Some(request.gas));
                    std::future::ready(result)
                }
            }
        }

        async fn run(
            request: TransactionRequest,
            funds: Option<mantle_estimate::Funds>,
            fake: &FakeEstimate,
            result: Result<U256, OpEthApiError>,
        ) -> Result<U256, OpEthApiError> {
            let funds = funds.map(|funds| {
                (funds, mantle_estimate::fee_cap(&request).expect("a priced request"))
            });
            estimate_with_funds_checks(
                request,
                funds,
                30_000_000,
                &*chain_spec(),
                fake.answer(result),
            )
            .await
        }

        fn rpc_error(err: OpEthApiError) -> ErrorObjectOwned {
            ErrorObjectOwned::from(err)
        }

        #[test]
        fn preview_funds_are_read_from_the_preview_data() {
            let preview_balance = U256::from(123_456_789u64);
            let ratio = U256::from(42u64);
            // The db the entry point builds: the canonical parent plus the preview's changes.
            let preview_changes = StateOverride::from_iter([
                (CALLER, AccountOverride { balance: Some(preview_balance), ..Default::default() }),
                (
                    GAS_ORACLE_CONTRACT,
                    AccountOverride::default()
                        .with_state_diff([(B256::from(TOKEN_RATIO_SLOT), B256::from(ratio))]),
                ),
            ]);
            let mut db = InMemoryDB::default();
            apply_state_overrides(preview_changes, &mut db).unwrap();
            let header = preview_header(12_345_678, POST_ARSIA);
            let read =
                |db: &mut InMemoryDB, request: &TransactionRequest, user, header: &Header| {
                    preview_funds(db, request, user, header, &l1_block_info(), &*chain_spec())
                        .unwrap()
                };

            let funds = read(&mut db, &transfer(), None, &header);
            assert_eq!(funds.caller, CALLER);
            assert_eq!(funds.balance, preview_balance);
            assert_eq!(funds.block_gas_limit, Some(12_345_678));
            let expected = L1BlockInfo { token_ratio: ratio, ..l1_block_info() };
            assert_eq!(funds.l1_fees, Some((expected.clone(), POST_ARSIA)));

            // A balance the request's own override gives the caller wins, as for `latest`; the
            // token ratio still comes from the preview.
            let user_balance = U256::from(5u64);
            let funds = read(&mut db, &transfer(), Some(user_balance), &header);
            assert_eq!(funds.balance, user_balance);
            assert_eq!(funds.l1_fees, Some((expected, POST_ARSIA)));

            // Without `from`: the zero address and its balance, as `latest` reads it.
            db.insert_account_info(
                &Address::ZERO,
                AccountInfo::default().with_balance(U256::from(7u64)),
            );
            let anonymous = TransactionRequest { from: None, ..transfer() };
            let funds = read(&mut db, &anonymous, None, &header);
            assert_eq!((funds.caller, funds.balance), (Address::ZERO, U256::from(7u64)));

            // Before Arsia at the preview tip: no L1 fees, as `Funds::read`.
            let before = preview_header(12_345_678, MANTLE_MAINNET_ARSIA_TIMESTAMP - 1);
            assert_eq!(read(&mut db, &transfer(), None, &before).l1_fees, None);
        }

        /// The entry's read: the request's own override reaches the funds only through the
        /// caller's `balance`; a token ratio it overrides, or the caller's nonce and code, do not.
        #[test]
        fn a_user_override_reaches_the_pending_funds_only_through_the_callers_balance() {
            let preview_ratio = U256::from(42u64);
            let context = PendingExecutionContext {
                base_block: B256::ZERO.into(),
                header: SealedHeader::seal_slow(preview_header(30_000_000, POST_ARSIA)),
                state: StateOverride::from_iter([
                    (
                        CALLER,
                        AccountOverride {
                            balance: Some(U256::from(1_000u64)),
                            ..Default::default()
                        },
                    ),
                    (
                        GAS_ORACLE_CONTRACT,
                        AccountOverride::default().with_state_diff([(
                            B256::from(TOKEN_RATIO_SLOT),
                            B256::from(preview_ratio),
                        )]),
                    ),
                ]),
                l1_block_info: l1_block_info(),
                block_hashes: Default::default(),
            };
            let user = StateOverride::from_iter([
                (
                    CALLER,
                    AccountOverride::default()
                        .with_balance(U256::from(5u64))
                        .with_nonce(9)
                        .with_code(vec![0x00]),
                ),
                (
                    GAS_ORACLE_CONTRACT,
                    AccountOverride::default().with_state_diff([(
                        B256::from(TOKEN_RATIO_SLOT),
                        B256::from(U256::from(99u64)),
                    )]),
                ),
            ]);

            let mut db = InMemoryDB::default();
            let funds =
                read_pending_funds(&mut db, &context, &transfer(), Some(&user), &*chain_spec())
                    .unwrap();
            assert_eq!(funds.balance, U256::from(5u64), "the caller's balance override wins");
            let expected = L1BlockInfo { token_ratio: preview_ratio, ..l1_block_info() };
            assert_eq!(funds.l1_fees, Some((expected, POST_ARSIA)), "the preview's token ratio");
            assert_eq!(db.get_account(&CALLER).unwrap().unwrap().nonce, 0, "no user nonce");

            // Without a balance in the override, the preview's balance.
            let mut db = InMemoryDB::default();
            let no_balance =
                StateOverride::from_iter([(CALLER, AccountOverride::default().with_nonce(9))]);
            let funds = read_pending_funds(
                &mut db,
                &context,
                &transfer(),
                Some(&no_balance),
                &*chain_spec(),
            )
            .unwrap();
            assert_eq!(funds.balance, U256::from(1_000u64));
        }

        #[tokio::test]
        async fn pending_estimate_fails_before_estimating_when_21000_gas_is_unaffordable() {
            let fake = FakeEstimate::new();
            let err = run(
                transfer(),
                Some(funds(U256::from(GAS_PRICE * 20_999))),
                &fake,
                Ok(U256::from(21_000)),
            )
            .await
            .expect_err("20,999 gas is not enough");
            assert!(matches!(
                err.as_err(),
                Some(EthApiError::InvalidTransaction(
                    RpcInvalidTransactionError::GasRequiredExceedsAllowance { gas_limit: 20_999 }
                ))
            ));
            assert_eq!(fake.seen.get(), None, "the estimate never ran");
        }

        #[tokio::test]
        async fn pending_estimate_caps_the_request_gas_at_the_allowance() {
            // No L1 fees, so the post-estimate check passes and only the cap shows.
            let affordable = || mantle_estimate::Funds {
                l1_fees: None,
                ..funds(U256::from(GAS_PRICE * 30_000))
            };
            for gas in [100_000, 20_000] {
                let fake = FakeEstimate::new();
                let request = TransactionRequest { gas: Some(gas), ..transfer() };
                run(request, Some(affordable()), &fake, Ok(U256::from(21_000))).await.unwrap();
                assert_eq!(fake.seen.get(), Some(Some(30_000)), "requested gas {gas}");
            }
            // Without a price there is no allowance.
            let fake = FakeEstimate::new();
            let request = TransactionRequest { gas: Some(100_000), gas_price: None, ..transfer() };
            estimate_with_funds_checks(
                request,
                None,
                30_000_000,
                &*chain_spec(),
                fake.answer(Ok(U256::from(21_000))),
            )
            .await
            .unwrap();
            assert_eq!(fake.seen.get(), Some(Some(100_000)));
        }

        #[tokio::test]
        async fn pending_estimate_reports_out_of_gas_as_op_geth() {
            let rich = || funds(U256::from(10u128.pow(24)));
            let out_of_gas = OpEthApiError::from(EthApiError::InvalidTransaction(
                RpcInvalidTransactionError::BasicOutOfGas(50_000),
            ));
            let err = run(transfer(), Some(rich()), &FakeEstimate::new(), Err(out_of_gas))
                .await
                .expect_err("out of gas");
            assert!(matches!(
                err.as_err(),
                Some(EthApiError::InvalidTransaction(
                    RpcInvalidTransactionError::GasRequiredExceedsAllowance { gas_limit: 50_000 }
                ))
            ));
            let object = rpc_error(err);
            assert_eq!(object.code(), -32000);
            assert_eq!(object.message(), "gas required exceeds allowance (50000)");

            // Other errors pass through.
            let other = OpEthApiError::from(EthApiError::InvalidParams("bad".into()));
            let err = run(transfer(), Some(rich()), &FakeEstimate::new(), Err(other))
                .await
                .expect_err("passed through");
            assert!(
                matches!(err.as_err(), Some(EthApiError::InvalidParams(message)) if message == "bad")
            );
        }

        #[tokio::test]
        async fn pending_estimate_passes_with_exactly_enough_funds_and_fails_one_short() {
            let eip1559 = TransactionRequest {
                gas_price: None,
                max_fee_per_gas: Some(2 * GAS_PRICE),
                max_priority_fee_per_gas: Some(GAS_PRICE),
                ..transfer()
            };
            for request in [transfer(), eip1559] {
                let fee_cap = mantle_estimate::fee_cap(&request).unwrap();
                // Enough for the gas, not for the L1 data fee and the operator fee.
                let gas_only = U256::from(fee_cap * 21_000);
                let err = run(
                    request.clone(),
                    Some(funds(gas_only)),
                    &FakeEstimate::new(),
                    Ok(U256::from(21_000)),
                )
                .await
                .expect_err("short of the L1 data fee and the operator fee");
                let message = rpc_error(err).message().to_owned();
                let total: U256 = message.rsplit("need ").next().unwrap().parse().unwrap();
                assert!(total > gas_only);

                let exact = run(
                    request.clone(),
                    Some(funds(total)),
                    &FakeEstimate::new(),
                    Ok(U256::from(21_000)),
                )
                .await
                .expect("exactly enough");
                assert_eq!(exact, U256::from(21_000));

                let short = total - U256::from(1u64);
                let err =
                    run(request, Some(funds(short)), &FakeEstimate::new(), Ok(U256::from(21_000)))
                        .await
                        .expect_err("one short");
                let expected = MantleInsufficientFunds { total, balance: short }.to_string();
                assert!(
                    matches!(err.as_err(), Some(EthApiError::InvalidParams(message)) if *message == expected)
                );
                assert_eq!(rpc_error(err).code(), -32602);
            }
        }

        #[tokio::test]
        async fn pending_estimate_skips_the_funds_checks_without_a_price() {
            for request in [
                TransactionRequest { gas_price: None, ..transfer() },
                TransactionRequest { gas_price: Some(0), ..transfer() },
                TransactionRequest { gas_price: None, max_fee_per_gas: Some(0), ..transfer() },
            ] {
                assert_eq!(mantle_estimate::fee_cap(&request), None);
                // Not even an empty balance is looked at.
                let fake = FakeEstimate::new();
                let estimate = estimate_with_funds_checks(
                    request,
                    None,
                    30_000_000,
                    &*chain_spec(),
                    fake.answer(Ok(U256::from(21_000))),
                )
                .await
                .unwrap();
                assert_eq!(estimate, U256::from(21_000));
            }
        }
    }
}
