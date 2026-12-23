//! `[MANTLE]` Receipts on Mantle: the L1 fee scales with the token ratio before each transaction,
//! and deposits have no L1 fee fields.

use super::{
    OpReceiptConverter, OpReceiptFieldsBuilder,
    mantle_fee::{TOKEN_RATIO_UPDATED, TokenRatios, known_unless_pruned},
};
use alloy_consensus::{Block, BlockBody, Header, Receipt, transaction::TransactionMeta};
use alloy_primitives::{Address, B256, Bytes, Log, U256, hex, keccak256};
use mantle_reth_chainspec::MANTLE_MAINNET;
use op_alloy_consensus::{OpDepositReceipt, OpReceipt, TxDeposit};
use op_alloy_network::eip2718::Decodable2718;
use op_alloy_rpc_types::{L1BlockInfo, OpTransactionReceipt};
use op_evm2::constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT};
use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec};
use reth_optimism_evm::extract_l1_info;
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_primitives_traits::{Recovered, RecoveredBlock};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_rpc_eth_api::transaction::{ConvertReceiptInput, ReceiptConverter};
use reth_storage_api::errors::ProviderError;
use std::sync::Arc;

/// The L1 info deposit of Mantle mainnet block 95483648.
///
/// <https://explorer.mantle.xyz/tx/0x0e8f8f4d56d150bc5e30751ce245fb0b0db97ec73b366fc1a59bebb64b1421b5>
pub(in crate::eth) const L1_INFO_DEPOSIT: &[u8] = &hex!(
    "7ef90107a0ad9ed1416f03f55454c736fb50459359b5c059e9c7c5dbc5cfa36427f7c03dad94deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000158080830f42408080b8b249e723830002943b000000000000000000000002000000006a0adfd700000000017f51ff0000000000000000000000000000000000000000000000000000000008b39d5a000000000000000000000000000000000000000000000000003cb55453060882b6c48a1019b05408945ea0657d8e2c880bfcd2ca190cb2033967e066408d9dea0000000000000000000000002f40d796917ffb642bd2e2bdd2c762a5e40fd74905f5e10000000000000000000190"
);

/// The legacy transaction after it.
///
/// <https://explorer.mantle.xyz/tx/0x56d9524c4e20f863e4f1f6a780c3b963ef4149bbbc6f8d496533a6cb5e6e56ab>
const USER_TX: &[u8] = &hex!(
    "f901198312e326850ba6f3c417832625a09488a8984f2b8507bbc1c699594e3a4ecdefed47848a02b111097614c86f1effb8a457b8249256d865729f3f4bfab79878291e948ee50aa31f4f2a85d7c0c631ce9c8d0ab20c56d865729f3f4bfab79878291e948ee50aa31f4f2a85d571d738b88845e5ac4b56d865729f3f4bfab79878291e948ee50aa31f4f2a85d7c0606f303613e4b6a356d865729f3f4bfab79878291e948ee50aa31f4f2a85d7c0aeda68a1f16059ee56d865729f3f4bfab79878291e948ee50aa31f4f2a85d5195776fa0c0c6a05aa822733a0c62f8997cc96dad21d707eb6c44987e9b12ee486a579bd95168cd3002696f583a02ffc25180f1a6f078506afea340d259a9d28f1e08f1e594d0cb902e355779503"
);

pub(in crate::eth) const BLOCK_NUMBER: u64 = 95_483_648;
pub(in crate::eth) const TIMESTAMP: u64 = 1_779_097_608;
/// The token ratio of the block.
const TOKEN_RATIO: u64 = 3_358;
/// The L1 fee of [`USER_TX`] divided by the token ratio.
const FEE_IN_ETH: u128 = 54_190_793_909;

type Provider = MockEthProvider<OpPrimitives, Arc<OpChainSpec>>;

fn decode(raw: &[u8]) -> OpTransactionSigned {
    OpTransactionSigned::decode_2718_exact(raw).unwrap()
}

fn ratio_event(ratio: u64) -> Log {
    let topic = |value: u64| B256::from(U256::from(value));
    Log::new_unchecked(
        GAS_ORACLE_CONTRACT,
        vec![TOKEN_RATIO_UPDATED, topic(1), topic(ratio)],
        Bytes::new(),
    )
}

/// A block with the L1 info deposit and then a copy of [`USER_TX`] for each entry of `logs`, which
/// emits these logs.
struct TestBlock {
    block: RecoveredBlock<Block<OpTransactionSigned>>,
    receipts: Vec<OpReceipt>,
}

impl TestBlock {
    fn new(logs: Vec<Vec<Log>>) -> Self {
        let mut transactions = vec![decode(L1_INFO_DEPOSIT)];
        let mut receipts = vec![OpReceipt::Deposit(OpDepositReceipt {
            inner: Receipt { status: true.into(), ..Default::default() },
            deposit_nonce: Some(BLOCK_NUMBER),
            deposit_receipt_version: None,
        })];
        for logs in logs {
            transactions.push(decode(USER_TX));
            receipts.push(OpReceipt::Legacy(Receipt {
                status: true.into(),
                cumulative_gas_used: 0,
                logs,
            }));
        }
        let senders = vec![Address::ZERO; transactions.len()];
        let block = Block {
            header: Header { number: BLOCK_NUMBER, timestamp: TIMESTAMP, ..Default::default() },
            body: BlockBody { transactions, ..Default::default() },
        };
        Self { block: RecoveredBlock::new_unhashed(block, senders), receipts }
    }

    /// A node on `chain_spec` with the block, its receipts, and [`TOKEN_RATIO`] before the block.
    fn provider(&self, chain_spec: Arc<OpChainSpec>) -> Provider {
        let provider = MockEthProvider::<OpPrimitives>::new().with_chain_spec(chain_spec);
        provider.add_block(self.block.hash(), self.block.clone_block());
        provider.add_receipts(BLOCK_NUMBER, self.receipts.clone());
        let slot = (TOKEN_RATIO_SLOT.into(), U256::from(TOKEN_RATIO));
        provider.add_account(
            GAS_ORACLE_CONTRACT,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([slot]),
        );
        provider
    }

    /// The RPC receipts of the transactions at `indices`, converted in one call.
    fn convert(
        &self,
        converter: &OpReceiptConverter<Provider>,
        indices: impl IntoIterator<Item = usize>,
    ) -> Vec<OpTransactionReceipt> {
        let transactions = &self.block.body().transactions;
        let inputs = indices
            .into_iter()
            .map(|index| ConvertReceiptInput::<OpPrimitives> {
                tx: Recovered::new_unchecked(&transactions[index], Address::ZERO),
                receipt: self.receipts[index].clone(),
                gas_used: 0,
                next_log_index: 0,
                meta: TransactionMeta {
                    index: index as u64,
                    block_number: BLOCK_NUMBER,
                    timestamp: TIMESTAMP,
                    ..Default::default()
                },
            })
            .collect();
        ReceiptConverter::<OpPrimitives>::convert_receipts_with_block(
            converter,
            inputs,
            &self.block,
        )
        .unwrap()
    }
}

fn mantle(block: &TestBlock) -> OpReceiptConverter<Provider> {
    OpReceiptConverter::new(block.provider(MANTLE_MAINNET.clone()))
}

/// The token ratio and the L1 fee of each receipt.
fn fees(receipts: &[OpTransactionReceipt]) -> Vec<(Option<u128>, Option<u128>)> {
    receipts.iter().map(|r| (r.l1_block_info.token_ratio, r.l1_block_info.l1_fee)).collect()
}

fn paid(ratio: u64) -> (Option<u128>, Option<u128>) {
    (Some(ratio.into()), Some(FEE_IN_ETH * u128::from(ratio)))
}

/// The values are those of the Mantle explorer.
#[test]
fn matches_a_mainnet_receipt() {
    let block = TestBlock::new(vec![vec![]]);
    let receipts = block.convert(&mantle(&block), [1]);
    assert_eq!(
        receipts[0].l1_block_info,
        L1BlockInfo {
            l1_gas_price: Some(145_988_954),
            l1_gas_used: Some(2_196),
            l1_fee: Some(181_972_685_946_422),
            l1_fee_scalar: None,
            l1_base_fee_scalar: Some(169_019),
            l1_blob_base_fee: Some(17_087_872_377_424_002),
            l1_blob_base_fee_scalar: Some(0),
            operator_fee_scalar: Some(100_000_000),
            operator_fee_constant: Some(0),
            da_footprint_gas_scalar: Some(400),
            token_ratio: Some(TOKEN_RATIO.into()),
        }
    );
}

/// A transaction that updates the ratio pays the old one, and the next transaction the new one,
/// whether the receipts are requested for the whole block or one at a time.
#[test]
fn an_update_applies_from_the_next_transaction() {
    let block = TestBlock::new(vec![
        vec![],
        vec![ratio_event(4_000)],
        vec![],
        vec![ratio_event(5_000), ratio_event(6_000)],
        vec![],
    ]);
    let expected = [paid(TOKEN_RATIO), paid(TOKEN_RATIO), paid(4_000), paid(4_000), paid(6_000)];

    let all = block.convert(&mantle(&block), 0..6);
    assert_eq!(fees(&all[1..]), expected);

    // Without the cache of the call above, and then with it.
    let converter = mantle(&block);
    for index in (1..6).chain(1..6) {
        assert_eq!(fees(&block.convert(&converter, [index])), [expected[index - 1]], "{index}");
    }
}

/// The ratios of a block are read once.
#[test]
fn caches_the_ratios_of_a_block() {
    let block = TestBlock::new(vec![vec![ratio_event(4_000)], vec![]]);
    let provider = block.provider(MANTLE_MAINNET.clone());
    let converter = OpReceiptConverter::new(provider.clone());
    assert_eq!(fees(&block.convert(&converter, [2])), [paid(4_000)]);

    provider.add_receipts(BLOCK_NUMBER, vec![]);
    assert_eq!(fees(&block.convert(&converter, [2])), [paid(4_000)]);
}

/// Without the receipts before it, the ratio of a transaction is unknown. Its receipt has no L1 fee
/// then, instead of a wrong one, and keeps the other fields.
#[test]
fn an_unknown_ratio_leaves_out_the_l1_fee() {
    let block = TestBlock::new(vec![vec![], vec![]]);
    let provider = block.provider(MANTLE_MAINNET.clone());
    provider.add_receipts(BLOCK_NUMBER, vec![]);
    let receipts = block.convert(&OpReceiptConverter::new(provider), [2]);
    assert_eq!(fees(&receipts), [(None, None)]);
    assert_eq!(receipts[0].l1_block_info.l1_gas_used, Some(2_196));
}

#[test]
fn only_pruned_state_makes_the_ratio_unknown() {
    let ratio = U256::from(TOKEN_RATIO);
    assert_eq!(known_unless_pruned(Ok(Some(ratio))).unwrap(), Some(ratio));
    assert_eq!(known_unless_pruned(Ok(None)).unwrap(), Some(U256::ZERO));
    let pruned = Err(ProviderError::StateAtBlockPruned(BLOCK_NUMBER));
    assert_eq!(known_unless_pruned(pruned).unwrap(), None);
    assert!(known_unless_pruned(Err(ProviderError::BestBlockNotFound)).is_err());
}

/// Mantle's op-geth leaves the L1 fee fields and `blobGasUsed` out of a deposit's receipt.
#[test]
fn a_deposit_has_no_l1_fields_on_mantle() {
    let block = TestBlock::new(vec![vec![]]);
    let receipts = block.convert(&mantle(&block), 0..2);
    assert_eq!(receipts[0].l1_block_info, L1BlockInfo::default());
    assert_eq!(receipts[0].inner.blob_gas_used, None);
    assert!(receipts[1].inner.blob_gas_used.is_some());
}

#[test]
fn op_chains_have_no_token_ratio() {
    let block = TestBlock::new(vec![vec![ratio_event(4_000)], vec![]]);
    let converter = OpReceiptConverter::new(block.provider(OP_MAINNET.clone()));
    let receipts = block.convert(&converter, 0..3);
    let fee = (None, Some(FEE_IN_ETH));
    assert_eq!(fees(&receipts), [(None, Some(0)), fee, fee]);
}

#[test]
fn only_the_oracle_event_updates_the_ratio() {
    let signature = "TokenRatioUpdated(uint256,uint256)";
    assert_eq!(TOKEN_RATIO_UPDATED, keccak256(signature));

    let mut other_contract = ratio_event(4_000);
    other_contract.address = Address::ZERO;
    let mut other_event = ratio_event(4_000);
    other_event.data = Log::new_unchecked(
        GAS_ORACLE_CONTRACT,
        vec![B256::ZERO, B256::ZERO, B256::ZERO],
        Bytes::new(),
    )
    .data;
    let logs = [other_contract, other_event];
    let initial = U256::from(TOKEN_RATIO);
    let unchanged = TokenRatios::new(initial, [&logs[..]]);
    assert_eq!(unchanged, TokenRatios::new(initial, []));
}

/// Before Arsia, Mantle charges Bedrock's L1 fee times the token ratio, although Isthmus is active
/// from Skadi. A node with the state import of mainnet serves these blocks too. The values are
/// those of the public Mantle RPC.
///
/// <https://explorer.mantle.xyz/tx/0xc8db9c4c8650276c91b69e1d6dff2a3428eb1a93dacc8d0e9119faf3761da7f7>
#[test]
fn matches_a_mainnet_receipt_before_arsia() {
    let l1_info = hex!(
        "015d8eb9000000000000000000000000000000000000000000000000000000000171fe6400000000000000000000000000000000000000000000000000000000696a4bf70000000000000000000000000000000000000000000000000000000006574337413e8cf244f18783e27cc490970199bdea5415c6f7e952d987ae71f7de14a8d700000000000000000000000000000000000000000000000000000000000000030000000000000000000000002f40d796917ffb642bd2e2bdd2c762a5e40fd74900000000000000000000000000000000000000000000000000000000000000bc0000000000000000000000000000000000000000000000000000000000002710"
    );
    let tx = decode(&hex!(
        "f8738298378401c9c3858504a817c800946b9a822b2dd539336e7cb46ea00b399f018ab4308089000b270024d5010e01822733a01ab826b857ff3ef56dc5e77908be28fae45eb7f56c399738f374b3479786f62ea0419b2aaa834b378c8f12ea55ed7f85c893a5210e176f1029812776196d2f0949"
    ));
    let deposit = TxDeposit { input: Bytes::copy_from_slice(&l1_info), ..Default::default() };
    let block: Block<OpTransactionSigned> = Block {
        body: BlockBody {
            transactions: vec![OpTransactionSigned::from(deposit), tx.clone()],
            ..Default::default()
        },
        ..Default::default()
    };
    let mut info = extract_l1_info(&block.body).unwrap();
    info.token_ratio = U256::from(3_490);

    let fields = OpReceiptFieldsBuilder::new(1_768_574_000, 90_221_844)
        .l1_block_info(&*MANTLE_MAINNET, &tx, &mut info)
        .unwrap()
        .build();
    let l1 = fields.l1_block_info;
    assert_eq!(l1.l1_fee, Some(0x6d59fcb440c));
    assert_eq!(l1.l1_gas_used, Some(0x7e8));
    assert_eq!(l1.l1_gas_price, Some(0x6574337));
    assert_eq!(l1.l1_base_fee_scalar, Some(0x2710));
    assert_eq!(l1.token_ratio, Some(0xda2));
}
