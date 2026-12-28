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
use alloy_eips::{
    eip1559::BaseFeeParams,
    eip2718::Encodable2718,
    eip2935::{HISTORY_SERVE_WINDOW, HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
    eip4788::{BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE},
};
use alloy_primitives::{Address, B64, B256, Bytes, TxHash, TxKind, U256, bytes, hex, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{Revert, SolError};
use futures_util::StreamExt;
use mantle_reth_chainspec::MANTLE_MAINNET;
use mantle_reth_flashblocks_types::MantleFlashblockPayload;
use mantle_reth_preconf::{
    JobCancel, PreconfClassifier, PreconfConfig, PreconfJournal, PreconfPayloadBuilder,
    PreconfTxSet,
    admission::capacity_from_pool_config,
    flashblocks::{
        FlashblockPosition, FlashblockProducerConfig, FlashblocksProducerHandles,
        MIN_FLASHBLOCK_BLOCK_TIME,
    },
    preconf_tx_set::AdmitRequest,
    types::{PreconfError, PreconfReceipt, PreconfSource, PreconfStatus},
};
use op_alloy_consensus::{OpReceipt, encode_jovian_extra_data};
use op_evm2::{
    L1BlockInfo,
    constants::{
        BASE_FEE_RECIPIENT, GAS_ORACLE_CONTRACT, L1_BLOCK_CONTRACT, L1_FEE_RECIPIENT,
        OPERATOR_FEE_RECIPIENT, TOKEN_RATIO_SLOT,
    },
};
use reth_basic_payload_builder::{BuildArguments, PayloadConfig};
use reth_optimism_evm::{OpEvmConfig, spec_by_timestamp_after_bedrock};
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
use tokio_tungstenite::tungstenite::Message;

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
/// Writes its calldata into slot 0.
const STORE: Address = Address::repeat_byte(0x34);
const STORE_CODE: Bytes = bytes!("5f355f5500");
/// Adds one to slot 0 and logs the new value.
const COUNTER: Address = Address::repeat_byte(0x35);
const COUNTER_CODE: Bytes = bytes!("5f54600101805f555f5260205fa000");
/// Receives what a self-destructing contract holds.
const BENEFICIARY: Address = Address::repeat_byte(0x36);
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
    /// The parent beacon block root the attributes carry.
    parent_beacon_block_root: B256,
    /// Whether the build publishes slices; see [`Build::sliced`].
    sliced: bool,
    /// Where the preconf transactions split into groups, as indices into `preconfs`.
    slice_breaks: Vec<usize>,
}

/// What a build told its clients, and the block it sealed.
struct Built {
    answers: Vec<Result<PreconfReceipt, PreconfError>>,
    statuses: Vec<Option<PreconfStatus>>,
    provider: Provider,
    payload: OpBuiltPayload,
    parent_hash: B256,
    /// For a sliced build, the newest slice once each group had its answers.
    slice_positions: Vec<FlashblockPosition>,
    /// For a sliced build, every slice of the block, in order.
    slices: Vec<MantleFlashblockPayload>,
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
        Self {
            provider,
            preconfs: vec![],
            pool: vec![],
            parent_beacon_block_root: B256::ZERO,
            sliced: false,
            slice_breaks: vec![],
        }
    }

    /// Builds in slices: the builder publishes a slice on every tick, journals what each slice
    /// carries, and the preconf transactions arrive in the groups [`Build::next_slice`] marks.
    /// A group is sent once the previous group's answers are in and a slice has gone out since,
    /// so each group runs in a later slice than the one before. The block is sealed after the
    /// last group's answers, with the closing slice.
    fn sliced(mut self) -> Self {
        self.sliced = true;
        self
    }

    /// The preconf transactions after this point form the next group. Only a sliced build
    /// groups them; otherwise they all arrive before the build starts.
    fn next_slice(mut self) -> Self {
        self.slice_breaks.push(self.preconfs.len());
        self
    }

    /// Deploys the EIP-4788 beacon roots and EIP-2935 block hash history
    /// contracts, which the mock state otherwise lacks (their system calls are
    /// then no-ops), and has the attributes carry `parent_beacon_block_root`.
    fn with_system_contracts(mut self, parent_beacon_block_root: B256) -> Self {
        for (address, code) in [
            (BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE.clone()),
            (HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE.clone()),
        ] {
            self.provider
                .add_account(address, ExtendedAccount::new(1, U256::ZERO).with_bytecode(code));
        }
        self.parent_beacon_block_root = parent_beacon_block_root;
        self
    }

    /// Puts a contract at `address`, with its storage.
    fn with_contract<const N: usize>(
        self,
        address: Address,
        code: Bytes,
        storage: [(u64, u64); N],
    ) -> Self {
        let storage = storage.map(|(slot, value)| (U256::from(slot).into(), U256::from(value)));
        self.provider.add_account(
            address,
            ExtendedAccount::new(1, U256::ZERO).with_bytecode(code).extend_storage(storage),
        );
        self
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
        let Self {
            provider,
            preconfs,
            pool: pool_txs,
            parent_beacon_block_root,
            sliced,
            slice_breaks,
        } = self;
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
            parent_beacon_block_root: Some(parent_beacon_block_root),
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
        let hashes: Vec<TxHash> = preconfs.iter().map(|request| *request.tx.tx_hash()).collect();
        let mut groups = vec![];
        let mut rest = preconfs;
        for at in slice_breaks.iter().rev().filter(|_| sliced) {
            groups.push(rest.split_off(*at));
        }
        groups.push(rest);
        groups.reverse();
        let admit = async |requests: Vec<AdmitRequest>| {
            let mut responses = vec![];
            for request in requests {
                let (responder, response) = oneshot::channel();
                responses.push(response);
                let request =
                    AdmitRequest { responder: Some((Instant::now(), responder)), ..request };
                fifo.admit(request, capacity).await.expect("the queue admits it");
            }
            responses
        };
        let mut groups = groups.into_iter();
        let first = admit(groups.next().unwrap_or_default()).await;

        let mut builder = PreconfPayloadBuilder::new(
            pool,
            provider.clone(),
            OpEvmConfig::optimism(MANTLE_MAINNET.clone()),
            OpBuilderConfig::default(),
            cfg.clone(),
            Arc::new(PreconfClassifier::from_config(&cfg)),
            fifo.clone(),
        );
        let journal_dir = tempfile::tempdir().expect("a temporary directory");
        let mut slicing = None;
        if sliced {
            let handles = FlashblocksProducerHandles::bind(FlashblockProducerConfig {
                addr: std::net::Ipv4Addr::LOCALHOST.into(),
                port: 0,
                block_time: MIN_FLASHBLOCK_BLOCK_TIME,
                ..Default::default()
            })
            .expect("binds");
            tokio::spawn(handles.take_accept_loop().expect("the accept loop"));
            let journal = PreconfJournal::open(journal_dir.path().join("journal"), 1 << 20)
                .await
                .expect("the journal opens");
            builder = builder
                .with_flashblocks(handles.producer().clone())
                .with_journal(Arc::new(journal));
            let subscriber = subscribe(handles.publisher().local_addr());
            slicing = Some((handles, subscriber));
        }
        let publisher = slicing.as_ref().map(|(handles, _)| handles.producer().publisher.clone());

        let args =
            BuildArguments::new(Default::default(), None, None, config, Default::default(), None);
        let cancel = JobCancel::new();
        let clients = async {
            let mut answers = vec![];
            let mut slice_positions = vec![];
            let mut responses = first;
            loop {
                for response in responses {
                    answers.push(response.await.expect("the build answers"));
                }
                let next = groups.next();
                if let Some(publisher) = &publisher {
                    let at = publisher.latest_position();
                    slice_positions.push(at.expect("the first slice went out before any group"));
                    while next.is_some() && publisher.latest_position() == at {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                let Some(group) = next else { break };
                responses = admit(group).await;
            }
            for hash in pool_hashes {
                while !fifo.contains(&hash).await {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            cancel.resolve();
            (answers, slice_positions)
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
        let ((answers, slice_positions), payload) =
            tokio::time::timeout(Duration::from_secs(30), build).await.expect("the build ends");

        let mut statuses = vec![];
        for hash in &hashes {
            statuses.push(fifo.status_of(hash).await);
        }
        let mut slices = vec![];
        if let Some((handles, mut subscriber)) = slicing {
            let last = handles.producer().publisher.latest_position().expect("slices went out");
            while slices.last().is_none_or(|slice: &MantleFlashblockPayload| {
                (slice.metadata.block_number, slice.index) !=
                    (last.block_number, last.flashblock_index)
            }) {
                let slice = tokio::time::timeout(Duration::from_secs(5), subscriber.recv())
                    .await
                    .expect("every slice arrives")
                    .expect("the subscription is open");
                slices.push(slice);
            }
        }
        Built { answers, statuses, provider, payload, parent_hash, slice_positions, slices }
    }
}

/// Subscribes to the slices from the start of [`BLOCK_NUMBER`], whenever the build publishes
/// them. The resume position makes the producer replay what it published before the
/// subscription took effect, so connecting early or late misses nothing.
fn subscribe(
    address: std::net::SocketAddr,
) -> tokio::sync::mpsc::UnboundedReceiver<MantleFlashblockPayload> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let url = format!("ws://{address}/?block_number={}&flashblock_index=0", BLOCK_NUMBER - 1);
    tokio::spawn(async move {
        let (mut stream, _) = tokio_tungstenite::connect_async(url).await.expect("subscribes");
        while let Some(Ok(message)) = stream.next().await {
            let Message::Text(text) = message else { continue };
            let slice = serde_json::from_str(&text).expect("a slice");
            if sender.send(slice).is_err() {
                break;
            }
        }
    });
    receiver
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

    /// The nonces before and after the block.
    fn nonces(&self, address: Address) -> (u64, u64) {
        let before = self.provider.basic_account(&address).unwrap().unwrap_or_default().nonce;
        let after = match self.block().execution_output.state.account(&address) {
            Some(account) => account.info.as_ref().map_or(0, |info| info.nonce),
            None => before,
        };
        (before, after)
    }

    /// A storage slot as the block left it, if the block wrote it.
    fn storage(&self, address: Address, slot: U256) -> Option<U256> {
        self.block().execution_output.state.account(&address)?.storage_slot(slot)
    }

    /// Every answer, each a receipt.
    fn receipts(&self) -> Vec<&PreconfReceipt> {
        self.answers.iter().map(|answer| answer.as_ref().expect("a receipt")).collect()
    }

    /// The slice that carried the transaction `hash`.
    fn slice_of(&self, hash: TxHash) -> &MantleFlashblockPayload {
        self.slices
            .iter()
            .find(|slice| slice.diff.transactions.iter().any(|tx| keccak256(tx) == hash))
            .expect("a slice carried it")
    }

    /// Checks that this sliced build ran each of its `groups` in a later slice than the one
    /// before, and that it persisted what `whole`, the same transactions built in one go, did.
    /// The mock state has no trie, so the state roots are not compared.
    fn assert_one_execution(&self, whole: &Self, groups: usize) {
        assert_eq!(self.slice_positions.len(), groups);
        assert!(self.slice_positions.windows(2).all(|pair| pair[0] < pair[1]));
        let indices: Vec<u64> =
            self.receipts().iter().map(|receipt| self.slice_of(receipt.tx_hash).index).collect();
        // One transaction per group in these tests, so one slice each.
        assert_eq!(indices.len(), groups);
        assert!(indices.windows(2).all(|pair| pair[0] < pair[1]), "{indices:?}");
        assert!(indices[0] > 0, "slice 0 carries the deposits only");
        assert!(whole.slices.is_empty());

        assert_eq!(self.transactions(), whole.transactions());
        let (sliced, whole) = (self.block(), whole.block());
        let (sliced, whole) = (&sliced.execution_output.state, &whole.execution_output.state);
        assert_eq!(sliced.state, whole.state);
        assert_eq!(sliced.contracts, whole.contracts);
        assert_eq!(sliced.reverts, whole.reverts);
        assert_eq!(sliced.reverts.len(), 1);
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

/// The L1 data fee and the operator fee that op-evm2 charges `tx` on this fixture's block, for
/// `gas`, computed the way the EVM computes them.
fn mantle_fees(tx: &TxEnvelope, gas: u64) -> (u128, u128) {
    let storage = L1_BLOCK_STORAGE
        .map(|(slot, value)| (U256::from(slot), U256::from_be_bytes(value)))
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    let spec = spec_by_timestamp_after_bedrock(MANTLE_MAINNET.as_ref(), TIMESTAMP);
    let mut info = L1BlockInfo::try_fetch(
        |slot| Ok::<_, std::convert::Infallible>(storage.get(&slot).copied().unwrap_or_default()),
        U256::from(BLOCK_NUMBER),
        spec,
    )
    .expect("reads");
    info.token_ratio = U256::from(TOKEN_RATIO);
    let encoded = tx.encoded_2718();
    let l1_fee = info.calculate_tx_l1_cost(&encoded, spec);
    let operator_fee = info.operator_fee_charge(&encoded, U256::from(gas), spec);
    (l1_fee.to(), operator_fee.to())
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
        let (nonce_before, nonce_after) = built.nonces(poor.address());
        assert_eq!(nonce_after, nonce_before, "a refused transaction does not use its nonce");
        assert_eq!(built.statuses, [None, Some(PreconfStatus::Success)]);
        (error.clone(), next.clone())
    };

    // op-evm2 checks the balance in three steps and reports the balance before the transaction
    // each time. The old EVM checked the L1 fee first and reported the balance less that fee
    // against the rest. The figures below are this fixture's, as quoted in the release notes.
    let transfer = TxEip1559 { value: U256::from(MNT), ..call(RECIPIENT) };
    let gas_at_cap = u128::from(transfer.gas_limit) * transfer.max_fee_per_gas;
    let (l1_fee, operator_fee) = mantle_fees(&sign(&poor, transfer.clone()), transfer.gas_limit);
    assert_eq!(
        (gas_at_cap, l1_fee, operator_fee),
        (20_000_000_000_000, 132_573_340_413_550, 1_000_000_000_000_000)
    );

    // Not even the value and the gas at the fee cap: those two are what it is short of.
    let (error, _) = refused(MNT, transfer.clone()).await;
    let PreconfError::InsufficientFunds { balance, required } = error else { panic!("{error}") };
    assert_eq!((balance, required), (U256::from(MNT), U256::from(MNT + gas_at_cap)));

    // Enough for the value and the gas, not for Mantle's L1 and operator fees on top: everything
    // the transaction could cost is what it is short of.
    let (error, _) = refused(MNT + gas_at_cap, transfer.clone()).await;
    let PreconfError::InsufficientFunds { balance, required } = error else { panic!("{error}") };
    assert_eq!(balance, U256::from(MNT + gas_at_cap));
    assert_eq!(required, U256::from(MNT + gas_at_cap + l1_fee + operator_fee));
    assert_eq!(required, U256::from(1_001_152_573_340_413_550u128));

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

/// A transaction the EVM refuses changes nothing the next one pays: with op-evm2 the L1 fee
/// parameters are loaded only once a transaction passes its sender checks, and they are the
/// block's either way.
#[tokio::test]
async fn a_refusal_leaves_the_next_transactions_l1_fee_unchanged() {
    let (poor, bob) = (signer(1), signer(2));
    let next = || call(LOGGER);
    let after_a_refusal = Build::new()
        .preconf_at_nonce(1, &poor, TxEip1559 { nonce: 1, ..call(RECIPIENT) })
        .preconf(&bob, next())
        .run()
        .await;
    let alone = Build::new().preconf(&bob, next()).run().await;

    let [Err(_), Ok(first)] = &after_a_refusal.answers[..] else {
        panic!("{:?}", after_a_refusal.answers)
    };
    let second = alone.receipt();
    assert_eq!(first.tx_hash, second.tx_hash);
    assert!(l1_fee(first) > 0);
    assert_eq!(l1_fee(first), l1_fee(second));
    assert_eq!(first.l1_fields, second.l1_fields);
}

/// The token ratio is read again before every transaction: a transaction that changes it pays at
/// the ratio before it, and the next one at the new ratio. Reading it after the transaction
/// would charge the second one the new ratio; reading it once per block would charge the third
/// one the old.
#[tokio::test]
async fn the_token_ratio_is_reread_before_every_transaction() {
    let (alice, bob, carol) = (signer(1), signer(2), signer(3));
    let new_ratio = TOKEN_RATIO * 3;
    let set_ratio = TxEip1559 {
        input: U256::from(new_ratio).to_be_bytes_vec().into(),
        ..call(GAS_ORACLE_CONTRACT)
    };
    let built = Build::new()
        .preconf(&alice, call(RECIPIENT))
        .preconf(&bob, set_ratio)
        .preconf(&carol, call(RECIPIENT))
        .run()
        .await;

    let [Ok(first), Ok(setter), Ok(third)] = &built.answers[..] else {
        panic!("{:?}", built.answers)
    };
    let ratio = |receipt: &PreconfReceipt| receipt.l1_fields.l1_block_info.token_ratio;
    assert_eq!(ratio(first), Some(u128::from(TOKEN_RATIO)));
    assert_eq!(ratio(setter), Some(u128::from(TOKEN_RATIO)), "the setter pays the old ratio");
    assert_eq!(ratio(third), Some(u128::from(new_ratio)));
    // The two transfers are the same size and both under the minimum the L1 fee charges for, so
    // their fees differ by the ratio alone.
    assert_eq!(
        sign(&alice, call(RECIPIENT)).encode_2718_len(),
        sign(&carol, call(RECIPIENT)).encode_2718_len()
    );
    assert_eq!(l1_fee(third) * u128::from(TOKEN_RATIO), l1_fee(first) * u128::from(new_ratio));
    for receipt in [first, setter, third] {
        built.assert_sealed(receipt);
    }
    assert_eq!(built.earned(L1_FEE_RECIPIENT), l1_fee(first) + l1_fee(setter) + l1_fee(third));
}

/// The block's pre-execution system call stores the parent beacon block root (EIP-4788): the
/// timestamp in slot `timestamp % 8191` and the root 8191 slots further.
#[tokio::test]
async fn the_block_stores_the_parent_beacon_root() {
    let root = B256::repeat_byte(0xbe);
    let built =
        Build::new().with_system_contracts(root).preconf(&signer(1), call(LOGGER)).run().await;

    let slot = U256::from(TIMESTAMP % 8191);
    assert_eq!(built.storage(BEACON_ROOTS_ADDRESS, slot), Some(U256::from(TIMESTAMP)));
    assert_eq!(
        built.storage(BEACON_ROOTS_ADDRESS, slot + U256::from(8191)),
        Some(U256::from_be_bytes(root.0))
    );
}

/// The block's pre-execution system call stores the parent's hash (EIP-2935) in slot
/// `(number - 1) % 8191`.
#[tokio::test]
async fn the_block_stores_the_parent_hash() {
    let built = Build::new()
        .with_system_contracts(B256::repeat_byte(0xbe))
        .preconf(&signer(1), call(LOGGER))
        .run()
        .await;

    let slot = U256::from((BLOCK_NUMBER - 1) % HISTORY_SERVE_WINDOW as u64);
    assert_eq!(
        built.storage(HISTORY_STORAGE_ADDRESS, slot),
        Some(U256::from_be_bytes(built.parent_hash.0))
    );
}

/// The transactions a creation of `initcode` needs room for.
fn create(initcode: Bytes) -> TxEip1559 {
    TxEip1559 { to: TxKind::Create, input: initcode, gas_limit: 300_000, ..call(Address::ZERO) }
}

/// The same sender changes its balance, its nonce and one storage slot in each of three slices.
/// The block persists what one execution of the three would.
#[tokio::test]
async fn a_block_built_in_slices_matches_one_execution_across_balance_nonce_and_storage() {
    let alice = signer(1);
    let write = |nonce, value: u64| TxEip1559 {
        nonce,
        value: U256::from(1_000),
        input: U256::from(value).to_be_bytes_vec().into(),
        ..call(STORE)
    };
    let build = || {
        Build::new()
            .with_contract(STORE, STORE_CODE, [(0, 5)])
            .preconf(&alice, write(0, 2))
            .next_slice()
            .preconf(&alice, write(1, 3))
            .next_slice()
            .preconf(&alice, write(2, 1))
    };
    let sliced = build().sliced().run().await;
    let whole = build().run().await;

    sliced.assert_one_execution(&whole, 3);
    let receipts = sliced.receipts();
    for receipt in &receipts {
        assert!(receipt.status);
        sliced.assert_sealed(receipt);
    }
    assert_eq!(sliced.nonces(alice.address()), (0, 3));
    assert_eq!(sliced.storage(STORE, U256::ZERO), Some(U256::from(1)));
    assert_eq!(sliced.earned(STORE), 3_000);
    assert_eq!(
        sliced.spent(alice.address()),
        receipts.iter().map(|receipt| 1_000 + cost(receipt)).sum::<u128>()
    );
}

/// A slice reads what the slice before it wrote, and a slot no slice touched stays out of the
/// block's state.
#[tokio::test]
async fn a_slice_reads_the_storage_the_previous_slice_wrote() {
    let (alice, bob) = (signer(1), signer(2));
    let build = || {
        Build::new()
            .with_contract(COUNTER, COUNTER_CODE, [(0, 7), (1, 7)])
            .preconf(&alice, call(COUNTER))
            .next_slice()
            .preconf(&bob, call(COUNTER))
    };
    let sliced = build().sliced().run().await;
    let whole = build().run().await;

    sliced.assert_one_execution(&whole, 2);
    let [first, second] = sliced.receipts()[..] else { panic!("{:?}", sliced.answers) };
    let logged = |receipt: &PreconfReceipt| U256::from_be_slice(&receipt.logs[0].data.data);
    assert_eq!(logged(first), U256::from(8));
    assert_eq!(logged(second), U256::from(9), "the second slice read the first one's write");
    assert_eq!(sliced.storage(COUNTER, U256::ZERO), Some(U256::from(9)));
    assert_eq!(sliced.storage(COUNTER, U256::from(1)), None, "untouched, so the parent's");
}

/// EIP-6780, case one: an address funded in one slice, then created and destroyed by one
/// transaction in the next, does not exist after the block.
#[tokio::test]
async fn an_address_funded_in_one_slice_and_created_and_destroyed_in_the_next_is_absent_from_the_block()
 {
    let (alice, bob) = (signer(1), signer(2));
    let doomed = bob.address().create(0);
    let build = || {
        Build::new()
            .preconf(&alice, TxEip1559 { value: U256::from(1_000), ..call(doomed) })
            .next_slice()
            // `CALLER SELFDESTRUCT`, run as the constructor.
            .preconf(&bob, create(bytes!("33ff")))
    };
    let sliced = build().sliced().run().await;
    let whole = build().run().await;

    sliced.assert_one_execution(&whole, 2);
    let [funding, creation] = sliced.receipts()[..] else { panic!("{:?}", sliced.answers) };
    assert!(funding.status && creation.status);
    assert_eq!(creation.contract_address, Some(doomed));
    assert!(sliced.block().execution_output.state.account(&doomed).is_none());
}

/// EIP-6780, case two: a contract created in one slice and self-destructed in the next keeps its
/// code, nonce and storage; only its balance moves.
#[tokio::test]
async fn a_contract_selfdestructed_in_a_later_slice_keeps_code_nonce_and_storage() {
    let (alice, bob) = (signer(1), signer(2));
    // `PUSH20 BENEFICIARY SELFDESTRUCT`
    let runtime: Bytes = [&[0x73][..], BENEFICIARY.as_slice(), &[0xff]].concat().into();
    // Writes 0x2a to slot 0, then returns `runtime`, which follows these 14 bytes.
    let initcode: Bytes =
        [&hex!("602a5f55" "6016600e5f39" "60165ff3")[..], &runtime].concat().into();
    let contract = bob.address().create(0);
    let build = || {
        Build::new()
            .preconf(&bob, TxEip1559 { value: U256::from(500), ..create(initcode.clone()) })
            .next_slice()
            .preconf(&alice, call(contract))
    };
    let sliced = build().sliced().run().await;
    let whole = build().run().await;

    sliced.assert_one_execution(&whole, 2);
    let [creation, destruction] = sliced.receipts()[..] else { panic!("{:?}", sliced.answers) };
    assert!(creation.status && destruction.status);
    assert_eq!(creation.contract_address, Some(contract));
    let block = sliced.block();
    let account = block.execution_output.state.account(&contract).expect("in the block");
    let info = account.info.as_ref().expect("still exists");
    assert_eq!(info.code_hash, keccak256(&runtime));
    assert_eq!(info.nonce, 1);
    assert_eq!(info.balance, U256::ZERO);
    assert_eq!(account.storage_slot(U256::ZERO), Some(U256::from(0x2a)));
    assert_eq!(sliced.earned(BENEFICIARY), 500);
}

/// Calldata that does not compress, `length` bytes of it.
fn incompressible(length: u32) -> Bytes {
    (0..length).map(|i| keccak256(i.to_be_bytes())[0]).collect::<Vec<_>>().into()
}

/// A slice header's `blob_gas_used`, the block's DA footprint so far, is what op-evm2 computes
/// for the transactions executed so far. The builder computes it from its own DA estimates, so
/// this pins the two computations together.
#[tokio::test]
async fn the_slice_header_da_footprint_matches_the_executor() {
    let (alice, bob) = (signer(1), signer(2));
    let built = Build::new()
        .preconf(&alice, TxEip1559 { input: incompressible(600), ..call(LOGGER) })
        .next_slice()
        .preconf(&bob, call(RECIPIENT))
        .sliced()
        .run()
        .await;

    let [first, second] = built.receipts()[..] else { panic!("{:?}", built.answers) };
    let scalar = first.l1_fields.l1_block_info.da_footprint_gas_scalar.expect("after Jovian");
    let footprint = |hash| {
        let slice = built.slice_of(hash);
        let tx = slice.diff.transactions.iter().find(|tx| keccak256(tx) == hash).expect("there");
        op_evm2::transaction::encoded_tx_da_footprint(tx, u64::from(scalar))
    };
    let (first_footprint, second_footprint) = (footprint(first.tx_hash), footprint(second.tx_hash));
    assert!(first_footprint > second_footprint && second_footprint > 0);

    let first_slice = built.slice_of(first.tx_hash);
    assert!(first_slice.index < built.slice_of(second.tx_hash).index);
    assert_eq!(first_slice.diff.blob_gas_used, Some(first_footprint));
    let closing = built.slices.last().expect("slices");
    assert_eq!(closing.diff.blob_gas_used, Some(first_footprint + second_footprint));
    assert_eq!(closing.diff.blob_gas_used, built.payload.block().header().blob_gas_used);
}

/// The closing slice describes the block that is sealed: the same gas used, receipts root, logs
/// bloom and DA footprint. Its hash and state root are not the block's, since a slice leaves
/// the state root at zero.
#[tokio::test]
async fn the_last_slice_header_agrees_with_the_sealed_block() {
    let (alice, bob) = (signer(1), signer(2));
    let built = Build::new()
        .preconf(&alice, call(LOGGER))
        .next_slice()
        .preconf(&bob, call(LOGGER))
        .sliced()
        .run()
        .await;

    // The newest slice once the block was sealed.
    let closing = built.slices.last().expect("slices");
    assert_eq!(closing.metadata.block_number, BLOCK_NUMBER);
    assert!(closing.index > built.slice_of(built.receipts()[0].tx_hash).index);
    let block = built.payload.block();
    let header = block.header();
    assert_eq!(closing.diff.gas_used, header.gas_used);
    assert_eq!(closing.diff.receipts_root, header.receipts_root);
    assert_eq!(closing.diff.logs_bloom, header.logs_bloom);
    assert_ne!(header.logs_bloom, alloy_primitives::Bloom::ZERO);
    assert_eq!(closing.diff.blob_gas_used, header.blob_gas_used);
    assert_eq!(closing.diff.state_root, B256::ZERO);
}
