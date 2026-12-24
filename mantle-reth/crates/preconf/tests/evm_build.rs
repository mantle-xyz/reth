//! Whole builds on the EVM: preconf transactions are admitted to the queue, the block is sealed,
//! and what the clients were told is compared with the block and with the balances it leaves
//! behind.
//!
//! The chain is Mantle mainnet from Arsia on, with the fee parameters of one of its blocks. The
//! state is a mock without a trie, so the state root is not checked.

use alloy_consensus::{
    Header, SignableTransaction, Transaction, TxEip1559, TxEnvelope, TxReceipt,
    transaction::{Recovered, TxHashRef},
};
use alloy_eips::{eip1559::BaseFeeParams, eip2718::Encodable2718};
use alloy_primitives::{Address, B64, B256, Bytes, TxHash, TxKind, U256, bytes, hex};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Revert, SolError};
use mantle_reth_chainspec::MANTLE_MAINNET;
use mantle_reth_preconf::{
    JobCancel, PreconfClassifier, PreconfConfig, PreconfPayloadBuilder, PreconfTxSet,
    admission::capacity_from_pool_config,
    preconf_tx_set::AdmitRequest,
    types::{PreconfError, PreconfReceipt, PreconfSource, PreconfStatus},
};
use op_alloy_consensus::{OpReceipt, encode_jovian_extra_data};
use op_evm2::constants::{
    BASE_FEE_RECIPIENT, GAS_ORACLE_CONTRACT, L1_BLOCK_CONTRACT, L1_FEE_RECIPIENT,
    OPERATOR_FEE_RECIPIENT, TOKEN_RATIO_SLOT,
};
use reth_basic_payload_builder::{BuildArguments, PayloadConfig};
use reth_optimism_evm::OpEvmConfig;
use reth_optimism_node::OpBuiltPayload;
use reth_optimism_payload_builder::{OpPayloadBuilderAttributes, config::OpBuilderConfig};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_txpool::OpPooledTransaction;
use reth_payload_primitives::{BuiltPayload, BuiltPayloadExecutedBlock};
use reth_primitives_traits::{SealedHeader, WithEncoded};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_storage_api::AccountReader;
use reth_transaction_pool::{
    CoinbaseTipOrdering, Pool, TransactionOrigin, TransactionPool, blobstore::InMemoryBlobStore,
    test_utils::OkValidator,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

/// The L1 info deposit of Mantle mainnet block 95483648.
///
/// <https://explorer.mantle.xyz/tx/0x0e8f8f4d56d150bc5e30751ce245fb0b0db97ec73b366fc1a59bebb64b1421b5>
const L1_INFO_DEPOSIT: &[u8] = &hex!(
    "7ef90107a0ad9ed1416f03f55454c736fb50459359b5c059e9c7c5dbc5cfa36427f7c03dad94deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000158080830f42408080b8b249e723830002943b000000000000000000000002000000006a0adfd700000000017f51ff0000000000000000000000000000000000000000000000000000000008b39d5a000000000000000000000000000000000000000000000000003cb55453060882b6c48a1019b05408945ea0657d8e2c880bfcd2ca190cb2033967e066408d9dea0000000000000000000000002f40d796917ffb642bd2e2bdd2c762a5e40fd74905f5e10000000000000000000190"
);
const BLOCK_NUMBER: u64 = 95_483_648;
const TIMESTAMP: u64 = 1_779_097_608;
const BASE_FEE: u64 = 20_000_000;
const TOKEN_RATIO: u64 = 3_358;
const OPERATOR_FEE_SCALAR: u64 = 100_000_000;
/// The storage of the `L1Block` contract that [`L1_INFO_DEPOSIT`] writes. The state has no code, so
/// the values are there from the start.
const L1_BLOCK_STORAGE: [(u8, [u8; 32]); 4] = [
    (1, hex!("0000000000000000000000000000000000000000000000000000000008b39d5a")),
    (3, hex!("000000000000000000000000000000000002943b000000000000000000000002")),
    (7, hex!("000000000000000000000000000000000000000000000000003cb55453060882")),
    (8, hex!("0000000000000000000000000000000000000190 05f5e100 0000000000000000")),
];

const MNT: u128 = 1_000_000_000_000_000_000;
const TIP: u128 = 1_000;
const RECIPIENT: Address = Address::repeat_byte(0x22);

/// Emits one log with topic 0x2a and no data.
const LOGGER: Address = Address::repeat_byte(0x31);
const LOGGER_CODE: Bytes = bytes!("602a5f5fa1");
/// Reverts with its calldata.
const REVERTER: Address = Address::repeat_byte(0x32);
const REVERTER_CODE: Bytes = bytes!("365f5f37365ffd");
/// Loops until the gas runs out.
const LOOPER: Address = Address::repeat_byte(0x33);
const LOOPER_CODE: Bytes = bytes!("5b5f56");
/// Stands in for the `GasOracle`: sets the token ratio to its calldata.
const SET_TOKEN_RATIO_CODE: Bytes = bytes!("5f355f55");

type Provider = MockEthProvider<OpPrimitives, reth_optimism_chainspec::OpChainSpec>;
type TestPool = Pool<
    OkValidator<OpPooledTransaction>,
    CoinbaseTipOrdering<OpPooledTransaction>,
    InMemoryBlobStore,
>;

/// A signer with 1,000 MNT, unless a test gives it another balance.
fn signer(index: u8) -> PrivateKeySigner {
    PrivateKeySigner::from_bytes(&B256::repeat_byte(index)).expect("a valid key")
}

fn call(to: Address) -> TxEip1559 {
    TxEip1559 {
        chain_id: MANTLE_MAINNET.chain.id(),
        gas_limit: 100_000,
        max_fee_per_gas: u128::from(BASE_FEE) * 10,
        max_priority_fee_per_gas: TIP,
        to: TxKind::Call(to),
        ..Default::default()
    }
}

fn sign(signer: &PrivateKeySigner, tx: TxEip1559) -> TxEnvelope {
    let signature = signer.sign_hash_sync(&tx.signature_hash()).expect("signs");
    tx.into_signed(signature).into()
}

/// A block to build, and the transactions for it.
struct Build {
    provider: Provider,
    preconfs: Vec<AdmitRequest>,
    pool: Vec<(Address, TxEnvelope)>,
}

/// What a build told its clients, and the block it sealed.
struct Built {
    answers: Vec<Result<PreconfReceipt, PreconfError>>,
    statuses: Vec<Option<PreconfStatus>>,
    provider: Provider,
    payload: OpBuiltPayload,
}

impl Build {
    fn new() -> Self {
        let provider =
            MockEthProvider::<OpPrimitives>::new().with_chain_spec(MANTLE_MAINNET.as_ref().clone());
        for (address, code) in
            [(LOGGER, LOGGER_CODE), (REVERTER, REVERTER_CODE), (LOOPER, LOOPER_CODE)]
        {
            provider.add_account(address, ExtendedAccount::new(1, U256::ZERO).with_bytecode(code));
        }
        let l1_block = L1_BLOCK_STORAGE
            .map(|(slot, value)| (U256::from(slot).into(), U256::from_be_bytes(value)));
        provider.add_account(
            L1_BLOCK_CONTRACT,
            ExtendedAccount::new(1, U256::ZERO).extend_storage(l1_block),
        );
        provider.add_account(
            GAS_ORACLE_CONTRACT,
            ExtendedAccount::new(1, U256::ZERO)
                .with_bytecode(SET_TOKEN_RATIO_CODE)
                .extend_storage([(TOKEN_RATIO_SLOT.into(), U256::from(TOKEN_RATIO))]),
        );
        Self { provider, preconfs: vec![], pool: vec![] }
    }

    fn with_balance(self, signer: &PrivateKeySigner, balance: u128) -> Self {
        self.provider.add_account(signer.address(), ExtendedAccount::new(0, U256::from(balance)));
        self
    }

    fn preconf(self, signer: &PrivateKeySigner, tx: TxEip1559) -> Self {
        self.preconf_at_nonce(0, signer, tx)
    }

    /// Admission reads the sender's nonce as `chain_nonce`.
    fn preconf_at_nonce(
        mut self,
        chain_nonce: u64,
        signer: &PrivateKeySigner,
        tx: TxEip1559,
    ) -> Self {
        self.preconfs.push(AdmitRequest {
            tx: Arc::new(sign(signer, tx)),
            from: signer.address(),
            source: PreconfSource::Rpc,
            responder: None,
            chain_nonce,
            bytecode_hash: None,
        });
        self
    }

    fn pool(mut self, signer: &PrivateKeySigner, tx: TxEip1559) -> Self {
        self.pool.push((signer.address(), sign(signer, tx)));
        self
    }

    /// Builds the block. It is sealed once every preconf client has its answer and every pool
    /// transaction has been executed.
    async fn run(self) -> Built {
        let Self { provider, preconfs, pool: pool_txs } = self;
        for index in 1..=3 {
            let address = signer(index).address();
            if !provider.accounts.lock().contains_key(&address) {
                provider.add_account(address, ExtendedAccount::new(0, U256::from(1_000 * MNT)));
            }
        }
        let parent = SealedHeader::seal_slow(Header {
            number: BLOCK_NUMBER - 1,
            timestamp: TIMESTAMP - 2,
            gas_limit: 60_000_000,
            base_fee_per_gas: Some(BASE_FEE),
            excess_blob_gas: Some(0),
            blob_gas_used: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            extra_data: encode_jovian_extra_data(B64::ZERO, BaseFeeParams::optimism(), BASE_FEE)
                .expect("valid parameters"),
            ..Default::default()
        });
        let parent_hash = parent.hash();
        provider.add_header(parent_hash, parent.header().clone());

        let l1_info: OpTransactionSigned =
            alloy_eips::Decodable2718::decode_2718_exact(L1_INFO_DEPOSIT).expect("a deposit");
        let attributes = OpPayloadBuilderAttributes {
            timestamp: TIMESTAMP,
            gas_limit: Some(60_000_000),
            eip_1559_params: Some(B64::ZERO),
            min_base_fee: Some(BASE_FEE),
            parent_beacon_block_root: Some(B256::ZERO),
            withdrawals: Default::default(),
            transactions: vec![WithEncoded::new(L1_INFO_DEPOSIT.into(), l1_info)],
            ..Default::default()
        };
        let config = PayloadConfig {
            parent_header: Arc::new(parent),
            parent_block_info: None,
            payload_id: attributes.id,
            attributes,
        };

        let pool: TestPool = Pool::new(
            OkValidator::default(),
            CoinbaseTipOrdering::default(),
            InMemoryBlobStore::default(),
            Default::default(),
        );
        let mut pool_hashes = vec![];
        for (sender, tx) in pool_txs {
            let tx: OpTransactionSigned = tx.try_into().expect("an OP transaction");
            pool_hashes.push(*TxHashRef::tx_hash(&tx));
            let length = tx.encode_2718_len();
            let tx = OpPooledTransaction::new(Recovered::new_unchecked(tx, sender), length);
            pool.add_transaction(TransactionOrigin::Local, tx).await.expect("the pool takes it");
        }

        let fifo = Arc::new(PreconfTxSet::new(8));
        // The canon handler has seen the parent; before that, a build takes no preconf transaction.
        fifo.note_canon_processed(parent_hash);
        let cfg = Arc::new(PreconfConfig {
            enabled: true,
            all_preconfs: true,
            preconf_timeout: Duration::from_secs(60),
            ..Default::default()
        });
        let capacity = capacity_from_pool_config(&Default::default(), &cfg);
        let mut hashes = vec![];
        let mut responses = vec![];
        for request in preconfs {
            hashes.push(*request.tx.tx_hash());
            let (responder, response) = oneshot::channel();
            responses.push(response);
            let request = AdmitRequest { responder: Some((Instant::now(), responder)), ..request };
            fifo.admit(request, capacity).await.expect("the queue admits it");
        }

        let builder = PreconfPayloadBuilder::new(
            pool,
            provider.clone(),
            OpEvmConfig::optimism(MANTLE_MAINNET.clone()),
            OpBuilderConfig::default(),
            cfg.clone(),
            Arc::new(PreconfClassifier::from_config(&cfg)),
            fifo.clone(),
        );
        let args =
            BuildArguments::new(Default::default(), None, None, config, Default::default(), None);
        let cancel = JobCancel::new();
        let clients = async {
            let mut answers = vec![];
            for response in responses {
                answers.push(response.await.expect("the build answers"));
            }
            for hash in pool_hashes {
                while !fifo.contains(&hash).await {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            cancel.resolve();
            answers
        };
        let build = async {
            let build = builder.build_payload(args, cancel.clone());
            tokio::pin!(build);
            let answers = tokio::select! {
                payload = &mut build => panic!("ended before the answers: {payload:?}"),
                answers = clients => answers,
            };
            (answers, build.await.expect("the build succeeds"))
        };
        let (answers, payload) =
            tokio::time::timeout(Duration::from_secs(30), build).await.expect("the build ends");

        let mut statuses = vec![];
        for hash in &hashes {
            statuses.push(fifo.status_of(hash).await);
        }
        Built { answers, statuses, provider, payload }
    }
}

impl Built {
    /// The only answer, a receipt.
    fn receipt(&self) -> &PreconfReceipt {
        let [answer] = &self.answers[..] else { panic!("{} answers", self.answers.len()) };
        answer.as_ref().expect("a receipt")
    }

    fn block(&self) -> BuiltPayloadExecutedBlock<OpPrimitives> {
        self.payload.executed_block().expect("the executed block")
    }

    /// The transactions after the L1 info deposit.
    fn transactions(&self) -> Vec<TxHash> {
        let transactions = &self.payload.block().body().transactions;
        assert!(transactions[0].is_deposit());
        transactions[1..].iter().map(|tx| *TxHashRef::tx_hash(tx)).collect()
    }

    fn sealed_receipts(&self) -> Vec<OpReceipt> {
        self.block().execution_output.result.receipts.clone()
    }

    /// The balances before and after the block.
    fn balances(&self, address: Address) -> (U256, U256) {
        let before = self.provider.basic_account(&address).unwrap().unwrap_or_default().balance;
        let after = match self.block().execution_output.state.account(&address) {
            Some(account) => account.info.as_ref().map_or(U256::ZERO, |info| info.balance),
            None => before,
        };
        (before, after)
    }

    fn earned(&self, address: Address) -> u128 {
        let (before, after) = self.balances(address);
        (after - before).to()
    }

    fn spent(&self, address: Address) -> u128 {
        let (before, after) = self.balances(address);
        (before - after).to()
    }

    /// Checks `receipt` against the block's own receipt for the transaction.
    fn assert_sealed(&self, receipt: &PreconfReceipt) {
        let index = receipt.tx_index as usize;
        let block = self.payload.block();
        assert_eq!(receipt.block_height, BLOCK_NUMBER);
        assert_eq!(receipt.block_timestamp, TIMESTAMP);
        assert_eq!(*TxHashRef::tx_hash(&block.body().transactions[index]), receipt.tx_hash);

        let receipts = self.sealed_receipts();
        let (sealed, earlier) = (&receipts[index], &receipts[..index]);
        assert_eq!(receipt.status, sealed.status());
        assert_eq!(receipt.logs, sealed.logs());
        assert_eq!(receipt.logs_bloom, sealed.bloom());
        assert_eq!(receipt.cumulative_gas_used, sealed.cumulative_gas_used());
        assert_eq!(
            receipt.gas_used,
            sealed.cumulative_gas_used() - earlier.last().unwrap().cumulative_gas_used()
        );
        let logs_before = earlier.iter().map(|receipt| receipt.logs().len() as u64).sum::<u64>();
        assert_eq!(receipt.log_index_base, logs_before);
    }
}

/// The L1 data fee that the client was told.
fn l1_fee(receipt: &PreconfReceipt) -> u128 {
    receipt.l1_fields.l1_block_info.l1_fee.expect("an L1 fee")
}

/// Everything that the transaction cost its sender beyond the value it sent.
fn cost(receipt: &PreconfReceipt) -> u128 {
    let gas_used = u128::from(receipt.gas_used);
    let operator_fee = gas_used * u128::from(OPERATOR_FEE_SCALAR) * 100;
    gas_used * receipt.effective_gas_price + operator_fee + l1_fee(receipt)
}

#[tokio::test]
async fn the_receipt_is_the_sealed_one_and_names_what_was_paid() {
    let alice = signer(1);
    let transfer = TxEip1559 { value: U256::from(MNT), ..call(RECIPIENT) };
    let built = Build::new().preconf(&alice, transfer).run().await;

    let receipt = built.receipt();
    built.assert_sealed(receipt);
    assert!(receipt.status);
    assert_eq!(receipt.reason, "");
    assert_eq!(receipt.gas_used, 21_000);
    assert_eq!(receipt.effective_gas_price, u128::from(BASE_FEE) + TIP);
    assert_eq!((receipt.from, receipt.to), (alice.address(), Some(RECIPIENT)));
    assert_eq!(built.transactions(), [receipt.tx_hash]);
    assert_eq!(built.statuses, [Some(PreconfStatus::Success)]);

    // The EVM charges the fees on its own, so the receipt cannot be right by agreeing with itself.
    assert!(l1_fee(receipt) > 0);
    assert_eq!(built.earned(RECIPIENT), MNT);
    assert_eq!(built.earned(L1_FEE_RECIPIENT), l1_fee(receipt));
    assert_eq!(built.earned(BASE_FEE_RECIPIENT), 21_000 * u128::from(BASE_FEE));
    assert_eq!(
        built.earned(OPERATOR_FEE_RECIPIENT),
        21_000 * u128::from(OPERATOR_FEE_SCALAR) * 100
    );
    assert_eq!(built.spent(alice.address()), MNT + cost(receipt));
    assert_eq!(built.payload.fees(), U256::from(21_000 * TIP));
}

#[tokio::test]
async fn preconf_and_pool_transactions_share_one_block() {
    let (alice, bob, carol) = (signer(1), signer(2), signer(3));
    let built = Build::new()
        .preconf(&alice, call(LOGGER))
        .preconf(&alice, TxEip1559 { nonce: 1, ..call(LOGGER) })
        .preconf(&bob, call(LOGGER))
        .pool(&carol, call(LOGGER))
        .run()
        .await;

    let receipts = built.answers.iter().map(|answer| answer.as_ref().expect("a receipt"));
    for receipt in receipts.clone() {
        built.assert_sealed(receipt);
        assert!(receipt.status);
        assert_eq!(receipt.logs.len(), 1);
        assert_eq!(receipt.logs[0].address, LOGGER);
    }
    let sealed = built.transactions();
    assert_eq!(sealed.len(), 4);
    assert!(receipts.clone().all(|receipt| sealed.contains(&receipt.tx_hash)));
    assert_eq!(built.spent(alice.address()), receipts.take(2).map(cost).sum::<u128>());
}

#[tokio::test]
async fn a_creation_names_the_contract_it_deploys() {
    let alice = signer(1);
    // Returns one byte of code, a `STOP`.
    let create = TxEip1559 { to: TxKind::Create, input: bytes!("60015ff3"), ..call(Address::ZERO) };
    let built = Build::new().preconf(&alice, create).run().await;

    let receipt = built.receipt();
    built.assert_sealed(receipt);
    let contract = alice.address().create(0);
    assert_eq!((receipt.to, receipt.contract_address), (None, Some(contract)));
    let state = &built.block().execution_output.state;
    let account = state.account(&contract).and_then(|account| account.info.clone());
    assert!(account.expect("the contract exists").code_hash != alloy_primitives::KECCAK256_EMPTY);
}

/// A transaction that reverts or halts is in the block and pays: its client gets a receipt that
/// says why, not an error.
#[tokio::test]
async fn a_failed_execution_is_answered_with_its_reason() {
    let revert = Bytes::from(Revert { reason: "allowance".into() }.abi_encode());
    for (tx, reason, revert_data) in [
        (
            TxEip1559 { input: revert.clone(), ..call(REVERTER) },
            "execution reverted: allowance",
            revert,
        ),
        (call(REVERTER), "execution reverted", Bytes::new()),
        (call(LOOPER), "out of gas", Bytes::new()),
    ] {
        let gas_limit = tx.gas_limit();
        let value = TxEip1559 { value: U256::from(5), ..tx };
        let alice = signer(1);
        let built = Build::new().preconf(&alice, value).run().await;

        let receipt = built.receipt();
        built.assert_sealed(receipt);
        assert!(!receipt.status);
        assert_eq!(receipt.reason, reason);
        assert_eq!(receipt.revert_data, revert_data);
        assert_eq!(receipt.gas_used == gas_limit, reason == "out of gas");
        assert_eq!(built.spent(alice.address()), cost(receipt), "the value came back");
        assert_eq!(built.statuses, [Some(PreconfStatus::Success)]);
    }
}

/// A transaction the EVM refuses is not in the block. Its client is told which check failed, and
/// the build goes on with the next one.
#[tokio::test]
async fn a_refused_transaction_is_left_out_with_the_evms_figures() {
    let (poor, bob) = (signer(1), signer(2));
    let refused = async |balance, tx: TxEip1559| {
        let built = Build::new()
            .with_balance(&poor, balance)
            // The queue refuses a nonce gap itself, unless a reorg has taken back the block that
            // admission read the nonce from.
            .preconf_at_nonce(tx.nonce, &poor, tx)
            .preconf(&bob, call(LOGGER))
            .run()
            .await;
        let [Err(error), Ok(next)] = &built.answers[..] else { panic!("{:?}", built.answers) };
        assert_eq!(built.transactions(), [next.tx_hash]);
        built.assert_sealed(next);
        assert_eq!(built.spent(poor.address()), 0);
        assert_eq!(built.statuses, [None, Some(PreconfStatus::Success)]);
        (error.clone(), next.clone())
    };

    let transfer = TxEip1559 { value: U256::from(MNT), ..call(RECIPIENT) };
    let (error, _) = refused(MNT, transfer.clone()).await;
    let PreconfError::InsufficientFunds { balance, required } = error else { panic!("{error}") };
    assert_eq!(balance, U256::from(MNT));
    // What the sender needs is the value, the gas at the fee cap, and Mantle's L1 and operator fee.
    let gas_at_cap = u128::from(transfer.gas_limit) * transfer.max_fee_per_gas;
    let operator_fee = u128::from(transfer.gas_limit) * u128::from(OPERATOR_FEE_SCALAR) * 100;
    let l1_fee = required - U256::from(MNT + gas_at_cap + operator_fee);
    assert!(!l1_fee.is_zero());

    let fee_cap = u128::from(BASE_FEE) - 1;
    let cheap =
        TxEip1559 { max_fee_per_gas: fee_cap, max_priority_fee_per_gas: 0, ..call(RECIPIENT) };
    let (error, _) = refused(MNT, cheap).await;
    assert_eq!(error, PreconfError::BaseFeeTooLow { tx_max_fee: fee_cap, base_fee: BASE_FEE });

    let (error, _) = refused(MNT, TxEip1559 { nonce: 1, ..call(RECIPIENT) }).await;
    let reason = "invalid nonce: expected 0, got 1".to_string();
    assert_eq!(error, PreconfError::BuilderRejected(reason));
}

/// A transaction that changes the token ratio pays its own L1 fee at the ratio before it, and the
/// next one pays at the new ratio, in the same block.
#[tokio::test]
async fn the_l1_fee_follows_a_token_ratio_that_changes_in_the_block() {
    let (alice, bob) = (signer(1), signer(2));
    let set_ratio = |ratio: u64| TxEip1559 {
        input: U256::from(ratio).to_be_bytes_vec().into(),
        ..call(GAS_ORACLE_CONTRACT)
    };
    let built = Build::new()
        .preconf(&alice, set_ratio(TOKEN_RATIO * 2))
        .preconf(&bob, set_ratio(TOKEN_RATIO * 2))
        .run()
        .await;

    let [Ok(first), Ok(second)] = &built.answers[..] else { panic!("{:?}", built.answers) };
    for (signer, receipt) in [(&alice, first), (&bob, second)] {
        assert!(receipt.status);
        built.assert_sealed(receipt);
        assert_eq!(built.spent(signer.address()), cost(receipt));
    }
    assert_eq!(built.earned(L1_FEE_RECIPIENT), l1_fee(first) + l1_fee(second));
    // The two transactions differ in their signature only, so their sizes are nearly the same.
    let ratio = l1_fee(second) as f64 / l1_fee(first) as f64;
    assert!((1.9..2.1).contains(&ratio), "{ratio}");
}
