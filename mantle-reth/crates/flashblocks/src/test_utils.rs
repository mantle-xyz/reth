//! A block of nine transactions in three slices, run the way the processor runs slices and
//! the way op-evm2's block executor runs a block (02-design state-accumulation.md §8.1).

use std::sync::Arc;

use alloy_consensus::{
    Block, BlockBody, Header, SignableTransaction, TxEip1559, transaction::Recovered,
};
use alloy_op_hardforks::MANTLE_MAINNET_ARSIA_TIMESTAMP;
use alloy_primitives::{Address, B256, Bytes, Sealed, Signature, TxKind, U256, address};
use alloy_rpc_types_engine::PayloadId;
use alloy_rpc_types_eth::state::StateOverride;
use evm2::{
    block::{BlockExecutor, BlockState, BundleState},
    bytecode::Bytecode,
    evm::{AccountInfo, CacheDB, InMemoryDB},
};
use mantle_reth_chainspec::MANTLE_MAINNET;
use mantle_reth_flashblocks_types::{MantleFlashblockMetadata, MantleFlashblockPayload};
use op_alloy_consensus::OpTxEnvelope;
use op_alloy_rpc_types_engine::{OpFlashblockPayloadBase, OpFlashblockPayloadDelta};
use op_evm2::{
    L1BlockInfo, OpBlockExecutionCtx, OpBlockExecutor, OpEvmEnv, PostExecMode,
    constants::L1_BLOCK_CONTRACT, op_precompiles,
};
use reth_evm::ConfigureEvm;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::OpEvmConfig;

use crate::{
    ExecutedPendingTransaction, PendingBlocks, PendingBlocksBuilder, PendingStateBuilder,
    slice_state::SliceState,
};

pub(crate) const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
pub(crate) const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
/// `SSTORE(0, CALLDATALOAD(0))`; parent state slot 0 = 1, slot 1 = 7.
pub(crate) const STORE: Address = address!("0x3000000000000000000000000000000000000003");
/// `CREATE(0, initcode = CALLER SELFDESTRUCT)`: the child is created and destroyed in one
/// transaction.
pub(crate) const FACTORY_A: Address = address!("0x4000000000000000000000000000000000000004");
/// `CREATE(CALLVALUE, initcode)`, the initcode writing slot 0 = 0x2a and returning the runtime
/// `CALLER SELFDESTRUCT`.
pub(crate) const FACTORY_B: Address = address!("0x5000000000000000000000000000000000000005");

pub(crate) const BASE_FEE: u64 = 1_000_000;
pub(crate) const NUMBER: u64 = 100;
pub(crate) const TIMESTAMP: u64 = MANTLE_MAINNET_ARSIA_TIMESTAMP + 1_000;
/// What [`FACTORY_B`]'s child writes to its slot 0 when it is deployed.
pub(crate) const Y_SLOT_0: u64 = 0x2a;

/// The child [`FACTORY_A`] creates with its first `CREATE`: funded in slice 1, then created and
/// destroyed in one transaction in slice 2.
pub(crate) fn x() -> Address {
    FACTORY_A.create(1)
}

/// The child [`FACTORY_B`] creates in slice 1; its `SELFDESTRUCT` runs in slice 2.
pub(crate) fn y() -> Address {
    FACTORY_B.create(1)
}

fn code_account(code: &'static [u8]) -> AccountInfo {
    AccountInfo::default().with_nonce(1).with_code(Bytecode::new_raw(Bytes::from_static(code)))
}

/// The canonical parent state.
pub(crate) fn base_db() -> InMemoryDB {
    let mut db = InMemoryDB::default();
    db.insert_account_info(&L1_BLOCK_CONTRACT, AccountInfo::default().with_nonce(1));
    db.insert_account_info(
        &SENDER,
        AccountInfo::default().with_balance(U256::from(10u128.pow(21))),
    );
    // PUSH1 0 CALLDATALOAD PUSH1 0 SSTORE STOP
    db.insert_account_info(&STORE, code_account(&[0x60, 0x00, 0x35, 0x60, 0x00, 0x55, 0x00]));
    db.insert_account_storage(&STORE, &U256::ZERO, &U256::from(1));
    db.insert_account_storage(&STORE, &U256::from(1), &U256::from(7));
    // PUSH2 0x33ff PUSH1 0 MSTORE PUSH1 2 PUSH1 30 PUSH1 0 CREATE POP STOP
    db.insert_account_info(
        &FACTORY_A,
        code_account(&[
            0x61, 0x33, 0xff, 0x60, 0x00, 0x52, 0x60, 0x02, 0x60, 0x1e, 0x60, 0x00, 0xf0, 0x50,
            0x00,
        ]),
    );
    // PUSH16 <PUSH1 0x2a PUSH1 0 SSTORE PUSH2 0x33ff PUSH1 0 MSTORE PUSH1 2 PUSH1 30 RETURN>
    // PUSH1 0 MSTORE PUSH1 16 PUSH1 16 CALLVALUE CREATE POP STOP
    db.insert_account_info(
        &FACTORY_B,
        code_account(&[
            0x6f, 0x60, 0x2a, 0x60, 0x00, 0x55, 0x61, 0x33, 0xff, 0x60, 0x00, 0x52, 0x60, 0x02,
            0x60, 0x1e, 0xf3, 0x60, 0x00, 0x52, 0x60, 0x10, 0x60, 0x10, 0x34, 0xf0, 0x50, 0x00,
        ]),
    );
    db
}

pub(crate) fn tx(nonce: u64, to: Address, value: u64, input: Bytes) -> Recovered<OpTxEnvelope> {
    let tx = TxEip1559 {
        chain_id: 5000,
        nonce,
        gas_limit: 300_000,
        max_fee_per_gas: 2 * BASE_FEE as u128,
        max_priority_fee_per_gas: 0,
        to: TxKind::Call(to),
        value: U256::from(value),
        input,
        ..Default::default()
    };
    let signed = tx.into_signed(Signature::test_signature());
    Recovered::new_unchecked(OpTxEnvelope::Eip1559(signed), SENDER)
}

pub(crate) fn word(value: u64) -> Bytes {
    Bytes::from(B256::from(U256::from(value)).to_vec())
}

/// Three slices of one block.
pub(crate) fn slices() -> Vec<Vec<Recovered<OpTxEnvelope>>> {
    vec![
        vec![
            tx(0, STORE, 0, word(2)),            // STORE slot 0: 1 -> 2
            tx(1, x(), 1_000, Bytes::new()),     // fund X before it exists as a contract
            tx(2, FACTORY_B, 500, Bytes::new()), // create Y holding 500, slot 0 = 0x2a
            tx(3, RECEIVER, 10, Bytes::new()),
        ],
        vec![
            tx(4, STORE, 0, word(3)), // STORE slot 0: 2 -> 3 (same slot, next slice)
            tx(5, FACTORY_A, 0, Bytes::new()), // create X and destroy it in one transaction
            tx(6, y(), 0, Bytes::new()), // SELFDESTRUCT Y, created in an earlier slice
            tx(7, RECEIVER, 20, Bytes::new()),
        ],
        vec![
            tx(8, STORE, 0, word(1)), // STORE slot 0 back to its parent value
        ],
    ]
}

pub(crate) fn header() -> Header {
    Header {
        number: NUMBER,
        timestamp: TIMESTAMP,
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(BASE_FEE),
        ..Default::default()
    }
}

pub(crate) fn ctx() -> OpBlockExecutionCtx {
    OpBlockExecutionCtx {
        parent_hash: B256::repeat_byte(0xaa),
        no_user_tx_activation_block: false,
        parent_beacon_block_root: Some(B256::repeat_byte(0xbb)),
        extra_data: Bytes::new(),
        post_exec_mode: PostExecMode::Disabled,
    }
}

pub(crate) fn chain_spec() -> Arc<OpChainSpec> {
    Arc::clone(&MANTLE_MAINNET)
}

/// op-evm2's block executor over `db`, for `header` on Mantle mainnet.
pub(crate) fn executor<'a>(
    db: impl evm2::evm::DynDatabase + 'a,
    header: Header,
) -> OpBlockExecutor<'a> {
    executor_on(chain_spec(), db, header, ctx())
}

/// op-evm2's block executor over `db`, for `header` on `chain` with `ctx`.
pub(crate) fn executor_on<'a>(
    chain: Arc<OpChainSpec>,
    db: impl evm2::evm::DynDatabase + 'a,
    header: Header,
    ctx: OpBlockExecutionCtx,
) -> OpBlockExecutor<'a> {
    let chain_id = reth_chainspec::EthChainSpec::chain_id(&*chain);
    let env = OpEvmEnv::for_block(header, Arc::clone(&chain), chain_id);
    OpBlockExecutor::new(env.into_evm(db, op_precompiles), ctx, chain)
}

/// The reference: one executor runs the block's transactions at once.
pub(crate) fn one_shot() -> BundleState {
    let mut db = CacheDB::new(base_db());
    let mut ex = executor(&mut db, header());
    ex.apply_pre_execution_changes().unwrap();
    for tx in slices().iter().flatten() {
        ex.execute_transaction(tx).unwrap();
    }
    ex.finish().unwrap().state
}

/// `bundle` with each revert block sorted by address: the order inside a revert block is not
/// defined.
pub(crate) fn normalized(mut bundle: BundleState) -> BundleState {
    for block in bundle.reverts.iter_mut() {
        block.sort_by_key(|(address, _)| *address);
    }
    bundle
}

/// A preview serving `bundle`, to read it through `PendingBlocks`' own lookups.
pub(crate) fn pending_with(bundle: BundleState) -> PendingBlocks {
    let mut builder = PendingBlocksBuilder::new();
    builder.with_header(Sealed::new_unchecked(header(), B256::ZERO));
    builder.with_flashblocks([flashblock(&header())]);
    builder.with_bundle_state(bundle);
    builder.build().expect("a preview")
}

/// A base slice for `header`, enough for `PendingBlocksBuilder::build`.
pub(crate) fn flashblock(header: &Header) -> MantleFlashblockPayload {
    MantleFlashblockPayload {
        payload_id: PayloadId::default(),
        index: 0,
        base: Some(OpFlashblockPayloadBase {
            parent_beacon_block_root: B256::ZERO,
            parent_hash: B256::ZERO,
            fee_recipient: Address::ZERO,
            prev_randao: B256::ZERO,
            block_number: header.number,
            gas_limit: header.gas_limit,
            timestamp: header.timestamp,
            extra_data: Default::default(),
            base_fee_per_gas: U256::from(header.base_fee_per_gas.unwrap_or_default()),
        }),
        diff: OpFlashblockPayloadDelta {
            state_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: Default::default(),
            gas_used: 0,
            block_hash: B256::ZERO,
            transactions: vec![],
            withdrawals: vec![],
            withdrawals_root: B256::ZERO,
            blob_gas_used: None,
            post_exec_tx: None,
        },
        metadata: MantleFlashblockMetadata {
            block_number: header.number,
            ..MantleFlashblockMetadata::default()
        },
    }
}

/// The carried state of the processor's slices, over a copy of the parent state.
pub(crate) type TestSliceState = SliceState<CacheDB<InMemoryDB>>;

/// Runs blocks slice by slice as the processor does: the block's pre-execution changes on a
/// borrowed executor, then per slice one `PendingStateBuilder` over the carried state, its
/// cache merged back once the slice ends.
#[derive(Debug)]
pub(crate) struct SliceRunner {
    pub(crate) slice: TestSliceState,
    pub(crate) overrides: StateOverride,
    pub(crate) executed: Vec<ExecutedPendingTransaction>,
    pub(crate) prev: Option<Arc<PendingBlocks>>,
    header: Header,
    cumulative_gas_used: u64,
    next_log_index: usize,
}

impl SliceRunner {
    pub(crate) fn new(prev: Option<Arc<PendingBlocks>>) -> Self {
        let mut runner = Self {
            slice: SliceState::new(CacheDB::new(base_db())),
            overrides: StateOverride::default(),
            executed: Vec::new(),
            prev,
            header: header(),
            cumulative_gas_used: 0,
            next_log_index: 0,
        };
        runner.open_block(header());
        runner
    }

    /// Starts `header`'s block: the previous one is closed first if there was one.
    pub(crate) fn next_block(&mut self, header: Header) {
        self.slice.next_block();
        self.open_block(header);
    }

    fn open_block(&mut self, header: Header) {
        let evm_config = OpEvmConfig::optimism(chain_spec());
        let evm_env = evm_config.evm_env(&header).expect("evm env");
        let pre = self
            .slice
            .apply_pre_execution_changes(&evm_config, evm_env, ctx())
            .expect("pre-execution");
        let mut overrides = std::mem::take(&mut self.overrides);
        // Through the builder, as the processor writes them.
        let mut builder = self.builder(&evm_config, &header, &mut overrides);
        builder.write_pre_execution_overrides(&pre).expect("pre-execution overrides");
        let (cache, block, written) = builder.finish();
        self.slice.merge(cache);
        self.slice.block = block;
        self.overrides = written;
        self.header = header;
        self.cumulative_gas_used = 0;
        self.next_log_index = 0;
    }

    fn builder<'a>(
        &'a mut self,
        evm_config: &OpEvmConfig,
        header: &Header,
        overrides: &mut StateOverride,
    ) -> PendingStateBuilder<reth_evm::EvmFor<'a, OpEvmConfig>, Arc<OpChainSpec>> {
        let evm_env = evm_config.evm_env(header).expect("evm env");
        let block: BlockState = std::mem::take(&mut self.slice.block);
        let evm = evm_config.evm_with_env(&mut self.slice.db, evm_env);
        PendingStateBuilder::new(
            chain_spec(),
            evm,
            block,
            Block { header: header.clone(), body: BlockBody::<OpTxEnvelope>::default() },
            self.prev.clone(),
            L1BlockInfo::default(),
            std::mem::take(overrides),
        )
    }

    /// Runs one slice of the current block.
    pub(crate) fn run_slice(&mut self, txs: &[Recovered<OpTxEnvelope>]) {
        let evm_config = OpEvmConfig::optimism(chain_spec());
        let header = self.header.clone();
        let (cumulative_gas_used, next_log_index) = (self.cumulative_gas_used, self.next_log_index);
        let first_index = self
            .executed
            .iter()
            .filter(|e| e.rpc_transaction.inner.block_number == Some(header.number))
            .count();
        let mut overrides = std::mem::take(&mut self.overrides);
        let mut builder = self.builder(&evm_config, &header, &mut overrides);
        builder.set_execution_offsets(cumulative_gas_used, next_log_index);
        let mut executed = Vec::new();
        for (offset, tx) in txs.iter().enumerate() {
            executed.push(
                builder.execute_transaction(first_index + offset, tx.clone()).expect("execution"),
            );
        }
        let (cumulative_gas_used, next_log_index) =
            (builder.cumulative_gas_used(), builder.next_log_index());
        let (cache, block, written) = builder.finish();
        self.slice.merge(cache);
        self.slice.block = block;
        self.overrides = written;
        self.cumulative_gas_used = cumulative_gas_used;
        self.next_log_index = next_log_index;
        self.executed.extend(executed);
    }

    /// Runs the scenario's three slices.
    pub(crate) fn run_all(prev: Option<Arc<PendingBlocks>>) -> Self {
        let mut runner = Self::new(prev);
        for slice in slices() {
            runner.run_slice(&slice);
        }
        runner
    }
}

/// A preview holding the receipts, states and results of `executed`, so a builder replays them
/// from the cache.
pub(crate) fn cache_of(executed: &[ExecutedPendingTransaction]) -> Arc<PendingBlocks> {
    let mut builder = PendingBlocksBuilder::new();
    builder.with_header(Sealed::new_unchecked(header(), B256::ZERO));
    builder.with_flashblocks([flashblock(&header())]);
    for tx in executed {
        let hash = alloy_network::TransactionResponse::tx_hash(&tx.rpc_transaction);
        builder.with_receipt(hash, tx.receipt.clone());
        builder.with_transaction_state(hash, tx.state.clone());
        builder.with_transaction_result(hash, tx.result.clone());
    }
    Arc::new(builder.build().expect("a cache"))
}
