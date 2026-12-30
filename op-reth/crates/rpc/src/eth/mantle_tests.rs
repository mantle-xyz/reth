//! `[MANTLE]` Call-type requests at a Mantle block before Arsia are refused when their EVM
//! environment is built (`OpEthApi::evm_env_for_header`, and for the block after a state block
//! `OpEthApi::next_evm_env_with_overrides`): op-evm2 has only Arsia's Mantle rules, and would run
//! them with OP's.

use crate::{
    OpEthApi, OpEthApiError,
    error::{MANTLE_PRE_ARSIA_UNSUPPORTED_CODE, MantlePreArsiaUnsupported},
    eth::{
        OpPendingEnvBuilder,
        receipt::{
            OpReceiptConverter,
            mantle_tests::{BLOCK_NUMBER, L1_INFO_DEPOSIT, TIMESTAMP},
        },
        transaction::OpTxInfoMapper,
    },
};
use alloy_consensus::{BlockBody, Header, SignableTransaction, TxLegacy};
use alloy_eips::{
    BlockId, BlockNumberOrTag,
    eip2718::{Decodable2718, Encodable2718},
};
use alloy_op_hardforks::MANTLE_MAINNET_ARSIA_TIMESTAMP;
use alloy_primitives::{Address, B256, Signature, TxKind, U256};
use alloy_rpc_types_eth::{Bundle, StateContext, TransactionRequest, state::EvmOverrides};
use alloy_rpc_types_mev::EthCallBundle;
use alloy_rpc_types_trace::parity::TraceType;
use jsonrpsee_types::ErrorObjectOwned;
use mantle_reth_chainspec::MANTLE_MAINNET;
use op_alloy_network::Optimism;
use reth_chainspec::EthChainSpec;
use reth_network_api::noop::NoopNetwork;
use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec};
use reth_optimism_evm::{OpEvmConfig, tx::OpTxEnvConverter};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_txpool::OpPooledTransaction;
use reth_primitives_traits::SealedHeader;
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_rpc::{EthBundle, TraceApi, eth::EthApiBuilder};
use reth_rpc_eth_api::{
    EthApiTypes, RpcConverter, RpcNodeCore,
    helpers::{EthCall, EthTransactions, LoadPendingBlock, LoadState, TraceExt},
};
use reth_rpc_eth_types::EthConfig;
use reth_tasks::pool::BlockingTaskGuard;
use reth_transaction_pool::noop::NoopTransactionPool;
use std::sync::Arc;

/// Mantle mainnet's last block before Arsia.
const PRE_ARSIA_NUMBER: u64 = 94_355_443;
/// The block before it, whose next block is also before Arsia.
const PRE_PRE_ARSIA_NUMBER: u64 = PRE_ARSIA_NUMBER - 1;
/// Has 1,000 MNT.
const RICH: Address = Address::repeat_byte(0x11);
/// Has no account.
const TO: Address = Address::repeat_byte(0x22);

/// What the tests use of [`OpEthApi`]; its concrete type spells out the mock provider's.
trait Api:
    EthCall
    + EthTransactions
    + LoadState
    + TraceExt
    + EthApiTypes<Error = OpEthApiError, NetworkTypes = Optimism>
    + RpcNodeCore<Primitives = OpPrimitives, Evm = OpEvmConfig>
    + 'static
{
}

impl<T> Api for T where
    T: EthCall
        + EthTransactions
        + LoadState
        + TraceExt
        + EthApiTypes<Error = OpEthApiError, NetworkTypes = Optimism>
        + RpcNodeCore<Primitives = OpPrimitives, Evm = OpEvmConfig>
        + 'static
{
}

/// The two last blocks before Arsia, a block after Arsia with its L1 info transaction, and an API
/// on `chain_spec` over the two.
fn api(chain_spec: Arc<OpChainSpec>) -> (impl Api, Header, Header) {
    let provider = MockEthProvider::<OpPrimitives>::new().with_chain_spec(chain_spec.clone());
    let pre_arsia = Header {
        number: PRE_ARSIA_NUMBER,
        timestamp: MANTLE_MAINNET_ARSIA_TIMESTAMP - 2,
        gas_limit: 60_000_000,
        base_fee_per_gas: Some(20_000_000),
        ..Default::default()
    };
    let pre_pre_arsia = Header {
        number: PRE_PRE_ARSIA_NUMBER,
        timestamp: MANTLE_MAINNET_ARSIA_TIMESTAMP - 4,
        ..pre_arsia.clone()
    };
    for header in [pre_pre_arsia, pre_arsia.clone()] {
        provider.add_block(
            header.hash_slow(),
            alloy_consensus::Block { header, body: BlockBody::default() },
        );
    }
    let post_arsia = Header {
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
    provider.add_block(
        post_arsia.hash_slow(),
        alloy_consensus::Block { header: post_arsia.clone(), body },
    );
    provider.add_account(RICH, ExtendedAccount::new(0, U256::from(1_000 * 10u128.pow(18))));

    let converter =
        RpcConverter::<Optimism, OpEvmConfig, _>::new(OpReceiptConverter::new(provider.clone()))
            .with_mapper(OpTxInfoMapper::new(provider.clone()))
            .with_tx_env_converter(OpTxEnvConverter);
    let eth_api = EthApiBuilder::new(
        provider,
        NoopTransactionPool::<OpPooledTransaction>::new(),
        NoopNetwork::default(),
        OpEvmConfig::optimism(chain_spec.clone()),
    )
    .with_rpc_converter(converter)
    // As the node: the next block is one block time, 2 s, after its parent.
    .with_pending_env_builder(OpPendingEnvBuilder::new(Some(2), chain_spec.chain()))
    .build_inner();
    (OpEthApi::new(eth_api, None, U256::ZERO, None, false), pre_arsia, post_arsia)
}

fn transfer() -> TransactionRequest {
    TransactionRequest::default().from(RICH).to(TO).value(U256::from(1))
}

/// Asserts `error` is [`MantlePreArsiaUnsupported`]'s: `-32000`, as `mantle-reth-rpc-ext`'s
/// refusals of `eth_estimateTotalFee` and `eth_simulateV1` before Arsia.
fn assert_pre_arsia(error: impl Into<ErrorObjectOwned>) {
    let error = error.into();
    assert_eq!(error.code(), MANTLE_PRE_ARSIA_UNSUPPORTED_CODE);
    assert_eq!(MANTLE_PRE_ARSIA_UNSUPPORTED_CODE, -32000);
    assert_eq!(error.message(), "this method is not supported for pre-Arsia blocks");
    assert_eq!(error.message(), MantlePreArsiaUnsupported.to_string());
}

#[test]
fn evm_env_for_header_refuses_mantle_before_arsia() {
    let (api, pre_arsia, post_arsia) = api(MANTLE_MAINNET.clone());

    let error = api.evm_env_for_header(&SealedHeader::seal_slow(pre_arsia)).unwrap_err();
    assert_pre_arsia(error);

    let post_arsia = SealedHeader::seal_slow(post_arsia);
    let env = api.evm_env_for_header(&post_arsia).unwrap();
    // After Arsia, the environment is the one `evm_config` builds, unchanged.
    let expected = reth_evm::ConfigureEvm::evm_env(
        &OpEvmConfig::optimism(MANTLE_MAINNET.clone()),
        post_arsia.header(),
    )
    .unwrap();
    assert_eq!(format!("{env:?}"), format!("{expected:?}"));
}

#[test]
fn evm_env_for_header_refuses_from_the_arsia_timestamp_down() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    let at = |timestamp| {
        let header = Header { timestamp, ..Default::default() };
        api.evm_env_for_header(&SealedHeader::seal_slow(header))
    };
    assert_pre_arsia(at(MANTLE_MAINNET_ARSIA_TIMESTAMP - 1).unwrap_err());
    assert!(at(MANTLE_MAINNET_ARSIA_TIMESTAMP).is_ok());
}

#[tokio::test]
async fn evm_env_at_refuses_mantle_before_arsia() {
    let (api, pre_arsia, post_arsia) = api(MANTLE_MAINNET.clone());

    assert_pre_arsia(api.evm_env_at(PRE_ARSIA_NUMBER.into()).await.unwrap_err());
    assert_pre_arsia(api.evm_env_at(pre_arsia.hash_slow().into()).await.unwrap_err());

    let (_, at) = api.evm_env_at(BLOCK_NUMBER.into()).await.unwrap();
    assert_eq!(at, post_arsia.hash_slow().into());
}

#[tokio::test]
async fn call_estimate_and_access_list_refuse_mantle_before_arsia() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    let before = BlockId::from(PRE_ARSIA_NUMBER);
    let after = BlockId::from(BLOCK_NUMBER);

    let call = EthCall::call(&api, transfer().into(), Some(before), EvmOverrides::default());
    assert_pre_arsia(call.await.unwrap_err());
    let estimate = EthCall::estimate_gas_at(&api, transfer().into(), before, Default::default());
    assert_pre_arsia(estimate.await.unwrap_err());
    let access_list =
        EthCall::create_access_list_at(&api, transfer().into(), Some(before), Default::default());
    assert_pre_arsia(access_list.await.unwrap_err());

    let call = EthCall::call(&api, transfer().into(), Some(after), EvmOverrides::default());
    assert!(call.await.unwrap().is_empty());
    let estimate = EthCall::estimate_gas_at(&api, transfer().into(), after, Default::default());
    assert_eq!(estimate.await.unwrap(), U256::from(21_000));
    let access_list =
        EthCall::create_access_list_at(&api, transfer().into(), Some(after), Default::default());
    assert!(access_list.await.unwrap().error.is_none());
}

#[tokio::test]
async fn trace_call_refuses_mantle_before_arsia() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    let trace = TraceApi::new(api, BlockingTaskGuard::new(4), EthConfig::default());
    let request = |at: u64| alloy_rpc_types_trace::tracerequest::TraceCallRequest {
        call: transfer().into(),
        trace_types: [TraceType::Trace].into_iter().collect(),
        block_id: Some(at.into()),
        state_overrides: None,
        block_overrides: None,
    };

    assert_pre_arsia(trace.trace_call(request(PRE_ARSIA_NUMBER)).await.unwrap_err());
    let after = trace.trace_call(request(BLOCK_NUMBER)).await.unwrap();
    assert_eq!(after.trace.len(), 1);
}

/// OP chains have no Mantle forks, so no header is refused, whatever its timestamp.
#[tokio::test]
async fn non_mantle_chains_are_not_refused() {
    let (api, pre_arsia, _) = api(OP_MAINNET.clone());

    assert!(api.evm_env_for_header(&SealedHeader::seal_slow(pre_arsia)).is_ok());
    assert!(api.evm_env_at(PRE_ARSIA_NUMBER.into()).await.is_ok());
}

#[tokio::test]
async fn estimate_gas_refuses_before_its_funds_checks() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    // `TO` has no balance: the funds checks would fail first, with a balance error.
    let request = TransactionRequest::default()
        .from(TO)
        .to(RICH)
        .value(U256::from(1))
        .max_fee_per_gas(1_000_000_000)
        .max_priority_fee_per_gas(0);

    let before = EthCall::estimate_gas_at(
        &api,
        request.clone().into(),
        PRE_ARSIA_NUMBER.into(),
        Default::default(),
    );
    assert_pre_arsia(before.await.unwrap_err());

    // After Arsia the funds checks still run.
    let after =
        EthCall::estimate_gas_at(&api, request.into(), BLOCK_NUMBER.into(), Default::default());
    let error: ErrorObjectOwned = after.await.unwrap_err().into();
    assert_ne!(error.message(), MantlePreArsiaUnsupported.to_string());
    assert!(error.message().contains("insufficient funds"), "{}", error.message());
}

#[tokio::test]
async fn call_many_refuses_mantle_before_arsia() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    let call_many = |at: u64| {
        EthCall::call_many(
            &api,
            vec![Bundle { transactions: vec![transfer().into()], block_override: None }],
            Some(StateContext { block_number: Some(at.into()), transaction_index: None }),
            None,
        )
    };

    assert_pre_arsia(call_many(PRE_ARSIA_NUMBER).await.unwrap_err());
    let after = call_many(BLOCK_NUMBER).await.unwrap();
    assert_eq!(after.len(), 1);
    assert!(after[0][0].error.is_none(), "{:?}", after[0][0].error);
}

/// A signed transfer of nothing: its signer has no account, and pays no fee at a zero base fee.
fn raw_transfer(chain_id: u64) -> alloy_primitives::Bytes {
    let tx = TxLegacy {
        chain_id: Some(chain_id),
        gas_limit: 21_000,
        to: TxKind::Call(TO),
        ..Default::default()
    };
    OpTransactionSigned::from(tx.into_signed(Signature::test_signature())).encoded_2718().into()
}

fn bundle(state_block: u64, timestamp: Option<u64>) -> EthCallBundle {
    bundle_on(5000, state_block, timestamp)
}

fn bundle_on(chain_id: u64, state_block: u64, timestamp: Option<u64>) -> EthCallBundle {
    EthCallBundle {
        txs: vec![raw_transfer(chain_id)],
        block_number: state_block + 1,
        state_block_number: BlockNumberOrTag::Number(state_block),
        timestamp,
        base_fee: Some(0),
        ..Default::default()
    }
}

/// `eth_callBundle` runs on the environment of the block after its state block, with neither
/// `evm_env_for_header` nor a block executor: it is refused in `next_evm_env_with_overrides`.
#[tokio::test]
async fn call_bundle_refuses_a_next_block_before_arsia() {
    let (api, ..) = api(MANTLE_MAINNET.clone());
    let bundles = EthBundle::new(api, BlockingTaskGuard::new(4));

    // A state block whose next block, two seconds later, is before Arsia.
    let next_before = bundles.call_bundle(bundle(PRE_PRE_ARSIA_NUMBER, None)).await;
    assert_pre_arsia(next_before.unwrap_err());
    // A state block after Arsia with a `timestamp` before it.
    let dated_before = bundle(BLOCK_NUMBER, Some(MANTLE_MAINNET_ARSIA_TIMESTAMP - 1));
    assert_pre_arsia(bundles.call_bundle(dated_before).await.unwrap_err());

    // The last block before Arsia is followed by the first Arsia block.
    let next_is_arsia = bundles.call_bundle(bundle(PRE_ARSIA_NUMBER, None)).await.unwrap();
    assert_eq!(next_is_arsia.results.len(), 1);
    let after = bundles.call_bundle(bundle(BLOCK_NUMBER, None)).await.unwrap();
    assert_eq!(after.results.len(), 1);
    assert!(after.results[0].revert.is_none() && after.results[0].value.is_some());
    let dated_at_arsia = bundle(BLOCK_NUMBER, Some(MANTLE_MAINNET_ARSIA_TIMESTAMP));
    assert_eq!(bundles.call_bundle(dated_at_arsia).await.unwrap().results.len(), 1);
}

/// OP chains have no Mantle forks: a bundle dated anywhere is not refused.
#[tokio::test]
async fn call_bundle_on_non_mantle_chains_is_not_refused() {
    let (api, pre_arsia, _) = api(OP_MAINNET.clone());
    let parent = SealedHeader::seal_slow(pre_arsia);
    let dated = alloy_rpc_types_eth::BlockOverrides {
        time: Some(MANTLE_MAINNET_ARSIA_TIMESTAMP - 1),
        ..Default::default()
    };
    assert!(api.next_evm_env_with_overrides(&parent, Some(&dated)).is_ok());

    let bundles = EthBundle::new(api, BlockingTaskGuard::new(4));
    let result = bundles.call_bundle(bundle_on(10, PRE_PRE_ARSIA_NUMBER, None)).await.unwrap();
    assert_eq!(result.results.len(), 1);
}
