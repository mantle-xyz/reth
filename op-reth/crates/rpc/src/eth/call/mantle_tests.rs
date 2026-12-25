//! `[MANTLE]` `eth_estimateGas` as op-geth: the caller must be able to pay for the estimate at its
//! fee cap, from Arsia with the L1 data fee. The requests run on the EVM.

use super::mantle_estimate::{Funds, limit_gas, priced_envelope};
use crate::{
    OpEthApi,
    eth::{
        receipt::{
            OpReceiptConverter,
            mantle_tests::{BLOCK_NUMBER, L1_INFO_DEPOSIT, TIMESTAMP},
        },
        transaction::OpTxInfoMapper,
    },
};
use alloy_consensus::{BlockBody, Header, SignableTransaction, TxEip1559};
use alloy_eips::{
    BlockId,
    eip2718::{Decodable2718, Encodable2718},
};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, bytes};
use alloy_rpc_types_eth::{
    BlockOverrides, TransactionRequest,
    state::{AccountOverride, EvmOverrides},
};
use jsonrpsee_types::ErrorObjectOwned;
use mantle_reth_chainspec::MANTLE_MAINNET;
use op_alloy_network::Optimism;
use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};
use reth_network_api::noop::NoopNetwork;
use reth_optimism_evm::{OpEvmConfig, tx::OpTxEnvConverter};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_txpool::OpPooledTransaction;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_rpc::eth::EthApiBuilder;
use reth_rpc_eth_api::{RpcConverter, helpers::EthCall};
use reth_transaction_pool::noop::NoopTransactionPool;

const GWEI: u128 = 1_000_000_000;
const TOKEN_RATIO: u64 = 3_358;
/// Has 1,000 MNT.
const RICH: Address = Address::repeat_byte(0x11);
/// Has no account.
const POOR: Address = Address::repeat_byte(0x22);
/// Has the code of a request's override.
const CONTRACT: Address = Address::repeat_byte(0x33);

/// Writes a storage slot, then stops: about 43,000 gas.
const STORE: Bytes = bytes!("6001600055 00");
/// Loops until the gas runs out.
const LOOP: Bytes = bytes!("5b600056");
/// Reverts with the gas that is left.
const REVERT_WITH_GAS: Bytes = bytes!("5a60005260206000fd");

/// A request to estimate on Mantle mainnet, after a block with an L1 info transaction.
struct Estimate {
    request: TransactionRequest,
    overrides: EvmOverrides,
    token_ratio: u64,
}

impl Estimate {
    fn new(from: Address, to: Address) -> Self {
        let request = TransactionRequest::default().from(from).to(to);
        Self { request, overrides: Default::default(), token_ratio: TOKEN_RATIO }
    }

    /// A call to [`CONTRACT`] with `code`.
    fn call(from: Address, code: Bytes) -> Self {
        Self::new(from, CONTRACT)
            .with_account(CONTRACT, AccountOverride { code: Some(code), ..Default::default() })
    }

    fn with_account(mut self, address: Address, account: AccountOverride) -> Self {
        self.overrides.state.get_or_insert_default().insert(address, account);
        self
    }

    fn with_balance(self, address: Address, balance: u128) -> Self {
        let balance = Some(U256::from(balance));
        self.with_account(address, AccountOverride { balance, ..Default::default() })
    }

    fn with_block_gas_limit(mut self, gas_limit: u64) -> Self {
        let block = BlockOverrides { gas_limit: Some(gas_limit), ..Default::default() };
        self.overrides.block = Some(Box::new(block));
        self
    }

    /// Sets a fee cap far above the base fee, so that the effective price is much lower.
    fn with_fee_cap(mut self, fee_cap: u128) -> Self {
        self.request = self.request.max_fee_per_gas(fee_cap).max_priority_fee_per_gas(1);
        self
    }

    fn with_value(mut self, value: u128) -> Self {
        self.request = self.request.value(U256::from(value));
        self
    }

    fn with_gas(mut self, gas: u64) -> Self {
        self.request = self.request.gas_limit(gas);
        self
    }

    async fn run(self) -> Result<u64, ErrorObjectOwned> {
        self.run_at(BlockId::latest()).await
    }

    /// Estimates at `at`. The provider has no pending block, as on a node between blocks.
    async fn run_at(self, at: BlockId) -> Result<u64, ErrorObjectOwned> {
        let provider =
            MockEthProvider::<OpPrimitives>::new().with_chain_spec(MANTLE_MAINNET.clone());
        let header = Header {
            number: BLOCK_NUMBER,
            timestamp: TIMESTAMP,
            gas_limit: 60_000_000,
            base_fee_per_gas: Some(20_000_000),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        let l1_info = OpTransactionSigned::decode_2718_exact(L1_INFO_DEPOSIT).unwrap();
        let body = BlockBody { transactions: vec![l1_info], ..Default::default() };
        provider.add_block(header.hash_slow(), alloy_consensus::Block { header, body });
        provider.add_account(RICH, ExtendedAccount::new(0, U256::from(1_000 * 10u128.pow(18))));
        let ratio = (TOKEN_RATIO_SLOT.into(), U256::from(self.token_ratio));
        provider.add_account(
            GAS_ORACLE_CONTRACT,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([ratio]),
        );

        let converter = RpcConverter::<Optimism, OpEvmConfig, _>::new(OpReceiptConverter::new(
            provider.clone(),
        ))
        .with_mapper(OpTxInfoMapper::new(provider.clone()))
        .with_tx_env_converter(OpTxEnvConverter);
        let eth_api = EthApiBuilder::new(
            provider,
            NoopTransactionPool::<OpPooledTransaction>::new(),
            NoopNetwork::default(),
            OpEvmConfig::optimism(MANTLE_MAINNET.clone()),
        )
        .with_rpc_converter(converter)
        .build_inner();
        let api = OpEthApi::new(eth_api, None, U256::ZERO, None, false);

        EthCall::estimate_gas_at(&api, self.request.into(), at, self.overrides)
            .await
            .map(|gas| gas.to())
            .map_err(Into::into)
    }
}

#[tokio::test]
async fn a_transfer_costs_21000() {
    assert_eq!(Estimate::new(RICH, POOR).with_value(1).run().await.unwrap(), 21_000);
}

/// The code and the message of the error.
fn error(result: Result<u64, ErrorObjectOwned>) -> (i32, String) {
    let error = result.unwrap_err();
    (error.code(), error.message().to_owned())
}

fn exceeds_allowance(gas: u64) -> (i32, String) {
    (-32000, format!("gas required exceeds allowance ({gas})"))
}

/// Without a fee cap, op-geth does not look at the balance.
#[tokio::test]
async fn without_a_fee_cap_no_balance_is_needed() {
    assert_eq!(Estimate::new(POOR, RICH).run().await.unwrap(), 21_000);
    let store = Estimate::call(POOR, STORE).run().await.unwrap();
    assert!((43_000..45_000).contains(&store), "{store}");
}

#[tokio::test]
async fn a_value_of_the_whole_balance_is_rejected() {
    let transfer = |value| {
        Estimate::new(POOR, RICH).with_balance(POOR, 5).with_value(value).with_fee_cap(GWEI)
    };
    for value in [5, 6] {
        let expected =
            format!("failed with 60000000 gas: insufficient funds for transfer: address {POOR}");
        assert_eq!(error(transfer(value).run().await), (-32602, expected));
    }
    let gas = error(transfer(5).with_gas(30_000).run().await).1;
    assert!(gas.starts_with("failed with 30000 gas: "), "{gas}");

    let nothing = Estimate::new(POOR, RICH).with_fee_cap(GWEI).run().await;
    assert_eq!(error(nothing).1, "insufficient funds for transfer");
}

/// The balance buys 100 gas at the fee cap, and far more at the effective price.
#[tokio::test]
async fn the_allowance_is_at_the_fee_cap() {
    let balance = 100_000 * GWEI;
    let transfer = Estimate::new(RICH, POOR).with_balance(RICH, balance).with_fee_cap(1_000 * GWEI);
    assert_eq!(error(transfer.run().await), exceeds_allowance(100));

    let call = |gas: u128| {
        Estimate::call(RICH, STORE)
            .with_balance(RICH, gas * 1_000 * GWEI)
            .with_fee_cap(1_000 * GWEI)
    };
    assert_eq!(error(call(20_999).run().await), exceeds_allowance(20_999));
    // Enough for a transaction, but not for this one.
    assert_eq!(error(call(30_000).run().await), exceeds_allowance(30_000));
    assert!(call(100_000).run().await.is_ok());

    // A legacy gas price is a fee cap too, and the value is not there to pay gas.
    let mut legacy =
        Estimate::call(RICH, STORE).with_balance(RICH, 5 + 30_000 * GWEI).with_value(5);
    legacy.request.gas_price = Some(GWEI);
    assert_eq!(error(legacy.run().await), exceeds_allowance(30_000));
}

/// op-geth ignores a gas limit that no transaction can run with.
#[tokio::test]
async fn a_gas_limit_below_21000_is_ignored() {
    assert_eq!(Estimate::new(RICH, POOR).with_gas(100).run().await.unwrap(), 21_000);
    let unlimited = Estimate::call(RICH, STORE).run().await.unwrap();
    assert_eq!(Estimate::call(RICH, STORE).with_gas(20_999).run().await.unwrap(), unlimited);
    let limited = Estimate::call(RICH, STORE).with_gas(30_000).run().await;
    assert_eq!(error(limited), exceeds_allowance(30_000));
}

#[tokio::test]
async fn running_out_of_gas_at_the_ceiling_reads_as_op_geth() {
    let looping = Estimate::call(RICH, LOOP).with_block_gas_limit(100_000).run().await;
    assert_eq!(error(looping), exceeds_allowance(100_000));
}

/// A revert keeps its data. The first execution runs at the RPC gas cap, whatever the block allows.
#[tokio::test]
async fn a_revert_is_returned_from_the_gas_cap() {
    let probe = Estimate::call(RICH, REVERT_WITH_GAS)
        .with_fee_cap(GWEI)
        .with_block_gas_limit(1 << 40)
        .run()
        .await
        .unwrap_err();
    assert_eq!(probe.code(), 3);
    let data: Bytes = serde_json::from_str(probe.data().unwrap().get()).unwrap();
    let gas_left = U256::from_be_slice(&data).to::<u64>();
    let cap = reth_rpc_server_types::constants::gas_oracle::RPC_DEFAULT_GAS_CAP;
    assert!(gas_left < cap && gas_left > cap - 50_000, "{gas_left}");
}

/// From Arsia the balance must also cover the operator fee and the L1 data fee, which scales with
/// the token ratio.
#[tokio::test]
async fn the_balance_covers_the_l1_data_fee_and_the_operator_fee() {
    const L2_FEE: u128 = 21_000 * GWEI;
    /// The block's operator fee scalar is 100,000,000, and its constant is zero.
    const OPERATOR_FEE: u128 = 21_000 * 100_000_000 * 100;
    let transfer = |balance, token_ratio| Estimate {
        token_ratio,
        ..Estimate::new(RICH, POOR).with_balance(RICH, balance).with_fee_cap(GWEI)
    };
    let needed = async |token_ratio| {
        let (code, message) = error(transfer(L2_FEE, token_ratio).run().await);
        assert_eq!(code, -32602);
        let expected = format!(
            "insufficient funds for gas + L1 data fee + operator fee + value: have {L2_FEE}, need "
        );
        let needed = message.strip_prefix(&expected).unwrap_or_else(|| panic!("{message}"));
        needed.parse::<u128>().unwrap()
    };

    // Without a token ratio there is no L1 data fee.
    assert_eq!(needed(0).await, L2_FEE + OPERATOR_FEE);
    let l1_fee_in_eth = needed(1).await - L2_FEE - OPERATOR_FEE;
    assert!(l1_fee_in_eth > 0);
    let total = needed(TOKEN_RATIO).await;
    assert_eq!(total, L2_FEE + OPERATOR_FEE + u128::from(TOKEN_RATIO) * l1_fee_in_eth);

    assert_eq!(transfer(total, TOKEN_RATIO).run().await.unwrap(), 21_000);
    assert!(transfer(total - 1, TOKEN_RATIO).run().await.is_err());
    // A legacy gas price is checked too.
    let mut legacy = Estimate::new(RICH, POOR).with_balance(RICH, L2_FEE);
    legacy.request.gas_price = Some(GWEI);
    assert_eq!(error(legacy.run().await).0, -32602);
}

/// Estimates on `latest` and on `pending`, without a pending block in the provider, and checks
/// that both fail the same way. `pending` then estimates on the latest block, so the funds have
/// to be read there too.
async fn fails_as_latest_on_pending(estimate: fn() -> Estimate) -> (i32, String) {
    let latest = error(estimate().run_at(BlockId::latest()).await);
    let pending = error(estimate().run_at(BlockId::pending()).await);
    assert_eq!(pending, latest);
    latest
}

/// The balance buys the gas of a transfer, but not its L1 data fee and operator fee.
#[tokio::test]
async fn pending_checks_the_l1_data_fee_as_latest() {
    let transfer =
        || Estimate::new(RICH, POOR).with_balance(RICH, 21_000 * GWEI).with_fee_cap(GWEI);
    let (code, message) = fails_as_latest_on_pending(transfer).await;
    assert_eq!(code, -32602);
    let expected = "insufficient funds for gas + L1 data fee + operator fee + value: ";
    assert!(message.starts_with(expected), "{message}");
}

/// Without a gas limit in the request, the error has the gas limit of the latest block.
#[tokio::test]
async fn pending_rejects_a_value_of_the_whole_balance_as_latest() {
    let transfer =
        || Estimate::new(POOR, RICH).with_balance(POOR, 5).with_value(5).with_fee_cap(GWEI);
    let expected =
        format!("failed with 60000000 gas: insufficient funds for transfer: address {POOR}");
    assert_eq!(fails_as_latest_on_pending(transfer).await, (-32602, expected));
}

/// A block id with no block, but its caller still has a balance.
#[test]
fn the_balance_is_checked_without_a_block() {
    let funds = Funds {
        caller: POOR,
        balance: U256::from(21_000 * GWEI),
        block_gas_limit: None,
        l1_fees: None,
    };
    let request = TransactionRequest::default();
    assert_eq!(funds.gas_allowance(&request, GWEI).unwrap(), 21_000);
    let err = funds.gas_allowance(&request, GWEI + 1).unwrap_err();
    assert_eq!(err.to_string(), "gas required exceeds allowance (20999)");
    let err = funds.gas_allowance(&request.clone().value(U256::ONE), GWEI).unwrap_err();
    assert_eq!(err.to_string(), "gas required exceeds allowance (20999)");
    let err = funds.gas_allowance(&request.value(funds.balance), GWEI).unwrap_err();
    assert_eq!(err.to_string(), "insufficient funds for transfer");
}

/// A gas limit that does not bind stays unset: with one, upstream runs a reverting call twice.
#[test]
fn only_a_binding_allowance_becomes_the_gas_limit() {
    let gas = |gas: Option<u64>, allowance, cap| {
        let mut request = TransactionRequest { gas, ..Default::default() };
        limit_gas(&mut request, allowance, cap);
        request.gas
    };
    assert_eq!(gas(None, None, 50_000), None);
    assert_eq!(gas(None, Some(50_000), 50_000), None);
    assert_eq!(gas(None, Some(49_999), 50_000), Some(49_999));
    assert_eq!(gas(None, Some(50_000), 0), Some(50_000));
    assert_eq!(gas(None, Some(u64::MAX), 0), None);
    assert_eq!(gas(Some(30_000), Some(40_000), 50_000), Some(30_000));
    assert_eq!(gas(Some(40_000), Some(30_000), 50_000), Some(30_000));
    assert_eq!(gas(Some(20_999), None, 50_000), None);
}

/// op-geth prices a dynamic fee transaction with a few fields of the request, whatever its type.
#[test]
fn the_priced_envelope_has_the_fields_of_op_geth() {
    let priced = |max_fee_per_gas, max_priority_fee_per_gas| {
        let tx = TxEip1559 {
            chain_id: 0,
            nonce: 7,
            gas_limit: 21_000,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to: TxKind::Create,
            value: U256::from(3),
            access_list: Default::default(),
            input: bytes!("7e0102"),
        };
        tx.into_signed(Signature::new(U256::ZERO, U256::ZERO, false)).encoded_2718()
    };
    let request = TransactionRequest::default()
        .to(POOR)
        .nonce(7)
        .value(U256::from(3))
        .input(bytes!("7e0102").into());

    let envelope = |request: TransactionRequest| priced_envelope(&request, 21_000);
    assert_eq!(envelope(request.clone().max_fee_per_gas(100)), priced(100, 0));
    let with_tip = request.clone().max_fee_per_gas(100).max_priority_fee_per_gas(2);
    assert_eq!(envelope(with_tip), priced(100, 2));
    let legacy = TransactionRequest { gas_price: Some(50), ..request };
    assert_eq!(envelope(legacy), priced(50, 50));
}
