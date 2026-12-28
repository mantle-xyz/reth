//! `[MANTLE]` What `eth_estimateGas` on Mantle checks around upstream's estimate, as op-geth's
//! `eth/gasestimator/gasestimator.go`.
//!
//! Upstream caps the gas by what the caller can pay at the effective price,
//! `min(maxFeePerGas, base fee + tip)`. op-geth takes the fee cap, which is what the pool later
//! charges for, and from Arsia also counts the L1 data fee and the operator fee. These checks run
//! before and after upstream's estimate, which needs no copy.

use alloy_consensus::{BlockHeader, SignableTransaction, TxEip1559};
use alloy_eips::{BlockId, eip2718::Encodable2718};
use alloy_primitives::{Address, Signature, TxKind, U256};
use alloy_rpc_types_eth::TransactionRequest;
use mantle_reth_eth_api::{ArsiaFundsCheck, mantle_arsia_check_funds};
use op_evm2::{
    L1BlockInfo,
    constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT},
};
use reth_chainspec::{ChainSpecProvider, MIN_TRANSACTION_GAS};
use reth_optimism_evm::extract_l1_info;
use reth_optimism_forks::OpHardforks;
use reth_primitives_traits::Block;
use reth_rpc_eth_api::AsEthApiError;
use reth_rpc_eth_types::{EthApiError, RpcInvalidTransactionError};
use reth_storage_api::{BlockReaderIdExt, StateProvider, errors::ProviderResult};

/// The highest price per gas that `request` agrees to pay, or `None` if it names none. Without one,
/// op-geth estimates without looking at the balance.
pub fn fee_cap(request: &TransactionRequest) -> Option<u128> {
    request.max_fee_per_gas.or(request.gas_price).filter(|fee_cap| *fee_cap != 0)
}

/// What the caller's balance has to cover, read from the state that the estimate runs on.
#[derive(Debug)]
pub struct Funds {
    /// The caller, `from` or the zero address.
    pub caller: Address,
    /// The caller's balance, as the request overrides it or as the state holds it.
    pub balance: U256,
    /// The gas limit of the block. `None` if there is no such block, as for `pending` between
    /// blocks.
    pub block_gas_limit: Option<u64>,
    /// The L1 fee parameters with the token ratio, and the block's timestamp. `None` before Arsia,
    /// and for a block without an L1 info transaction, such as genesis.
    pub l1_fees: Option<(L1BlockInfo, u64)>,
}

impl Funds {
    /// Reads the funds of `caller` in `state`, the state after the block `at`. `balance` is its
    /// balance if the request overrides it.
    pub(super) fn read<Provider>(
        provider: &Provider,
        state: &(impl StateProvider + ?Sized),
        at: BlockId,
        caller: Address,
        balance: Option<U256>,
    ) -> ProviderResult<Self>
    where
        Provider: BlockReaderIdExt + ChainSpecProvider<ChainSpec: OpHardforks>,
    {
        let balance = match balance {
            Some(balance) => balance,
            None => state.account_balance(&caller)?.unwrap_or_default(),
        };
        let Some(block) = provider.block_by_id(at)? else {
            return Ok(Self { caller, balance, block_gas_limit: None, l1_fees: None });
        };
        let timestamp = block.header().timestamp();
        let mut l1_fees = None;
        if provider.chain_spec().is_mantle_arsia_active_at_timestamp(timestamp) &&
            let Ok(mut info) = extract_l1_info(block.body())
        {
            info.token_ratio =
                state.storage(GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT.into())?.unwrap_or_default();
            l1_fees = Some((info, timestamp));
        }
        Ok(Self { caller, balance, block_gas_limit: Some(block.header().gas_limit()), l1_fees })
    }

    /// The most gas that the caller can buy at `fee_cap`, after `value`. Fails if it cannot pay
    /// `value`, or not even the gas of the cheapest transaction.
    pub fn gas_allowance(
        &self,
        request: &TransactionRequest,
        fee_cap: u128,
    ) -> Result<u64, EthApiError> {
        let value = request.value.unwrap_or_default();
        // op-geth rejects a value equal to the balance too: nothing is left for gas.
        if value >= self.balance {
            let Some(gas) = request.gas.or(self.block_gas_limit).filter(|_| !value.is_zero())
            else {
                return Err(RpcInvalidTransactionError::InsufficientFundsForTransfer.into());
            };
            let caller = self.caller;
            return Err(EthApiError::InvalidParams(format!(
                "failed with {gas} gas: insufficient funds for transfer: address {caller}"
            )));
        }
        let allowance: u64 = ((self.balance - value) / U256::from(fee_cap)).saturating_to();
        if allowance < MIN_TRANSACTION_GAS {
            // Upstream would still answer 21,000 for a plain transfer.
            return Err(RpcInvalidTransactionError::GasRequiredExceedsAllowance {
                gas_limit: allowance,
            }
            .into());
        }
        Ok(allowance)
    }

    /// Checks that the balance covers the estimated `gas_limit` at `fee_cap`, the value, the L1
    /// data fee and the operator fee, as op-geth's `mantleArsiaCheckFunds`.
    pub fn check_estimate(
        &self,
        request: &TransactionRequest,
        fee_cap: u128,
        gas_limit: u64,
        chain_spec: &impl OpHardforks,
    ) -> Result<(), EthApiError> {
        let Some((l1_block_info, timestamp)) = &self.l1_fees else { return Ok(()) };
        mantle_arsia_check_funds(&ArsiaFundsCheck {
            gas_limit,
            fee_cap: U256::from(fee_cap),
            value: request.value.unwrap_or_default(),
            from_balance: self.balance,
            l1_block_info,
            tx_envelope: &priced_envelope(request, gas_limit),
            chain_spec,
            timestamp: *timestamp,
        })
        .map_err(|err| EthApiError::InvalidParams(err.to_string()))
    }
}

/// Sets the gas that upstream's search starts from.
///
/// A `gas` that no transaction can run with is ignored, as in op-geth. `allowance` only replaces it
/// if it is lower than the gas the search would start from, `gas` or `gas_cap`: with an explicit
/// `gas`, upstream runs a call that reverts a second time.
pub fn limit_gas(request: &mut TransactionRequest, allowance: Option<u64>, gas_cap: u64) {
    request.gas = request.gas.filter(|gas| *gas >= MIN_TRANSACTION_GAS);
    // Zero means no cap.
    let gas_cap = if gas_cap == 0 { u64::MAX } else { gas_cap };
    if let Some(allowance) = allowance &&
        allowance < request.gas.unwrap_or(gas_cap)
    {
        request.gas = Some(allowance);
    }
}

/// Reports a call that runs out of gas at the highest gas of the search as op-geth does, `gas
/// required exceeds allowance`. Upstream reports `out of gas`, with another error code.
pub fn out_of_gas_as_op_geth<E: AsEthApiError + From<EthApiError>>(err: E) -> E {
    match err.as_err() {
        Some(EthApiError::InvalidTransaction(
            RpcInvalidTransactionError::BasicOutOfGas(gas_limit) |
            RpcInvalidTransactionError::MemoryOutOfGas(gas_limit) |
            RpcInvalidTransactionError::PrecompileOutOfGas(gas_limit),
        )) => {
            let gas_limit = *gas_limit;
            EthApiError::from(RpcInvalidTransactionError::GasRequiredExceedsAllowance { gas_limit })
                .into()
        }
        _ => err,
    }
}

/// The encoding whose size op-geth's `mantleArsiaCheckFunds` prices: a dynamic fee transaction with
/// only these fields of the request, so without chain ID, recipient, access list and signature.
pub(super) fn priced_envelope(request: &TransactionRequest, gas_limit: u64) -> Vec<u8> {
    let (max_fee_per_gas, max_priority_fee_per_gas) = request.gas_price.map_or_else(
        || {
            (
                request.max_fee_per_gas.unwrap_or_default(),
                request.max_priority_fee_per_gas.unwrap_or_default(),
            )
        },
        |gas_price| (gas_price, gas_price),
    );
    TxEip1559 {
        chain_id: 0,
        nonce: request.nonce.unwrap_or_default(),
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: TxKind::Create,
        value: request.value.unwrap_or_default(),
        access_list: Default::default(),
        input: request.input.input().cloned().unwrap_or_default(),
    }
    .into_signed(Signature::new(U256::ZERO, U256::ZERO, false))
    .encoded_2718()
}
