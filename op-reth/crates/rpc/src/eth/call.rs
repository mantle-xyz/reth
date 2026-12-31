use crate::{OpEthApi, OpEthApiError, eth::RpcNodeCore};
use alloy_eips::BlockId;
use alloy_primitives::U256;
use alloy_rpc_types_eth::state::EvmOverrides;
use reth_chainspec::ChainSpecProvider;
use reth_optimism_forks::OpHardforks;
use reth_rpc_eth_api::{
    FromEthApiError, FromEvmError, RpcConvert, RpcTxReq,
    helpers::{Call, EthCall, LoadPendingBlock, LoadState, SpawnBlocking, estimate::EstimateCall},
};
use reth_rpc_eth_types::EthApiError;
use reth_storage_api::StateProvider;

pub mod mantle_estimate;
#[cfg(test)]
mod mantle_tests;

impl<N, Rpc> EthCall for OpEthApi<N, Rpc>
where
    N: RpcNodeCore<Provider: ChainSpecProvider<ChainSpec: OpHardforks>>,
    OpEthApiError: FromEvmError<N::Evm>,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = OpEthApiError, Evm = N::Evm>,
{
}

impl<N, Rpc> EstimateCall for OpEthApi<N, Rpc>
where
    N: RpcNodeCore<Provider: ChainSpecProvider<ChainSpec: OpHardforks>>,
    OpEthApiError: FromEvmError<N::Evm>,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = OpEthApiError, Evm = N::Evm>,
{
    /// `[MANTLE]` Upstream's estimate between op-geth's checks of the caller's balance, see the
    /// module `mantle_estimate`.
    ///
    /// Overridden here rather than in `EthCall`: `eth_fillTransaction` and `eth_sendTransaction`
    /// call `EstimateCall::estimate_gas_at` directly, and `EthCall`'s default (`eth_estimateGas`)
    /// forwards to it, so all three run the checks.
    async fn estimate_gas_at(
        &self,
        mut request: RpcTxReq<<Self::RpcConvert as RpcConvert>::Network>,
        at: BlockId,
        overrides: EvmOverrides,
    ) -> Result<U256, Self::Error> {
        // `mantle-reth-flashblocks` runs these steps on its preview for `pending`
        // (`estimate_with_funds_checks`): keep the two in step.
        if !at.is_pending() {
            // A Mantle block before Arsia is refused there (`evm_env_for_header`), before the
            // funds checks below could report a balance error for it instead.
            self.evm_env_at(at).await?;
        }
        let (mut funds, mut allowance) = (None, None);
        if let Some(fee_cap) = mantle_estimate::fee_cap(request.as_ref()) {
            let caller = request.as_ref().from.unwrap_or_default();
            let balance = overrides.state.as_ref().and_then(|state| state.get(&caller)?.balance);
            // Without a pending block in the provider, upstream's estimate runs on the latest
            // block, so read the funds there as well: `block_by_id(pending)` would find no block,
            // and with it no L1 fees or block gas limit.
            let funds_at = if at.is_pending() {
                self.pending_block_env_and_cfg()?.origin.state_block_id()
            } else {
                at
            };
            // As in upstream's `estimate_gas_at`, which takes its own permit after this one is
            // free.
            let permit = self.acquire_owned_blocking_io().await;
            let permit = permit.map_err(|_| EthApiError::InternalEthError)?;
            let read = self
                .spawn_blocking_io_with_state(funds_at, move |this, state| {
                    let _permit = permit;
                    mantle_estimate::Funds::read(this.provider(), &state, funds_at, caller, balance)
                        .map_err(Self::Error::from_eth_err)
                })
                .await?;
            allowance = Some(read.gas_allowance(request.as_ref(), fee_cap)?);
            funds = Some((read, fee_cap));
        }
        mantle_estimate::limit_gas(request.as_mut(), allowance, self.call_gas_limit());

        // Upstream's default `EstimateCall::estimate_gas_at`.
        let estimate = async {
            let permit = self
                .acquire_owned_blocking_io()
                .await
                .map_err(|_| EthApiError::InternalEthError)?;
            let (evm_env, at) = self.evm_env_at(at).await?;
            let request = request.clone();
            self.spawn_blocking_io_with_state(at, move |this, state| {
                let _permit = permit;
                EstimateCall::estimate_gas_with(
                    &this,
                    evm_env,
                    request,
                    state.into_evm_state_provider(),
                    overrides,
                )
            })
            .await
        }
        .await
        .map_err(mantle_estimate::out_of_gas_as_op_geth)?;

        if let Some((funds, fee_cap)) = funds {
            let chain_spec = self.provider().chain_spec();
            let gas_limit = estimate.saturating_to();
            funds.check_estimate(request.as_ref(), fee_cap, gas_limit, &*chain_spec)?;
        }
        Ok(estimate)
    }
}

impl<N, Rpc> Call for OpEthApi<N, Rpc>
where
    N: RpcNodeCore<Provider: ChainSpecProvider<ChainSpec: OpHardforks>>,
    OpEthApiError: FromEvmError<N::Evm>,
    Rpc: RpcConvert<Primitives = N::Primitives, Error = OpEthApiError, Evm = N::Evm>,
{
    #[inline]
    fn call_gas_limit(&self) -> u64 {
        self.inner.eth_api.gas_cap()
    }

    #[inline]
    fn max_simulate_blocks(&self) -> u64 {
        self.inner.eth_api.max_simulate_blocks()
    }

    #[inline]
    fn compute_state_root_for_eth_simulate(&self) -> bool {
        self.inner.eth_api.compute_state_root_for_eth_simulate()
    }

    #[inline]
    fn evm_memory_limit(&self) -> u64 {
        self.inner.eth_api.evm_memory_limit()
    }
}
