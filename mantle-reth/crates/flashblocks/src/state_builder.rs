//! Local replay of flashblock transactions into pending state.

use std::{sync::Arc, time::Instant};

use alloy_consensus::{
    Block, Header, TxReceipt,
    transaction::{Recovered, TransactionMeta},
};
use alloy_eips::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use alloy_rpc_types_eth::{TransactionTrait, state::StateOverride};
use evm2::{
    TxResultWithState,
    block::{BlockState, BundleState},
    evm::{AccountChanges, Cache, PendingState},
};
use op_alloy_consensus::OpTxEnvelope;
use op_alloy_rpc_types::{OpTransactionReceipt, Transaction};
use op_evm2::{
    L1BlockInfo, OpTxResult,
    constants::{GAS_ORACLE_CONTRACT, L1_BLOCK_CONTRACT, TOKEN_RATIO_SLOT},
    transaction::encoded_tx_da_footprint,
};
use reth_evm::Evm;
use reth_optimism_evm::{OpRethEvmTypes, OpTxEnv};
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::{OpPrimitives, OpReceipt};
use reth_optimism_rpc::OpReceiptBuilder;
use reth_rpc_convert::transaction::ConvertReceiptInput;

use crate::{ExecutionError, PendingBlocks, StateProcessorError, UnifiedReceiptBuilder};

/// Result of executing or fetching a cached pending transaction.
#[derive(Debug, Clone)]
pub struct ExecutedPendingTransaction {
    /// The RPC transaction.
    pub rpc_transaction: Transaction,
    /// The receipt of the transaction.
    pub receipt: OpTransactionReceipt,
    /// The state changes of the transaction, as the EVM produced them (never rebuilt, D5).
    pub state: PendingState,
    /// The execution result of the transaction.
    pub result: OpTxResult,
    /// Per-transaction EVM execution time, if known.
    pub execution_time_us: Option<u128>,
}

#[derive(Debug)]
struct CachedTransactionExecution {
    receipt: OpTransactionReceipt,
    state: PendingState,
    result: OpTxResult,
    execution_time_us: Option<u128>,
}

/// Executes or fetches cached values for transactions in a flashblock.
///
/// One op-evm2 EVM per slice, executing transaction by transaction: `evm` borrows the
/// carried `CacheDB` of the slice state, and `block` is the carried `BlockState`, moved in
/// and handed back by [`Self::finish`]. Every commit goes to both.
pub struct PendingStateBuilder<E, ChainSpec> {
    cumulative_gas_used: u64,
    next_log_index: usize,

    evm: E,
    block: BlockState,
    pending_block: Block<OpTxEnvelope, Header>,
    l1_block_info: L1BlockInfo,
    receipt_builder: UnifiedReceiptBuilder<ChainSpec>,
    chain_spec: ChainSpec,

    prev_pending_blocks: Option<Arc<PendingBlocks>>,
    state_overrides: StateOverride,
}

impl<E, ChainSpec> std::fmt::Debug for PendingStateBuilder<E, ChainSpec> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingStateBuilder").finish_non_exhaustive()
    }
}

impl<E, ChainSpec> PendingStateBuilder<E, ChainSpec>
where
    E: Evm<EvmTypes = OpRethEvmTypes, Transaction = OpTxEnv>,
    ChainSpec: OpHardforks + reth_chainspec::EthChainSpec + Clone,
{
    /// Creates a new pending state builder.
    pub fn new(
        chain_spec: ChainSpec,
        evm: E,
        block: BlockState,
        pending_block: Block<OpTxEnvelope, Header>,
        prev_pending_blocks: Option<Arc<PendingBlocks>>,
        l1_block_info: L1BlockInfo,
        state_overrides: StateOverride,
    ) -> Self {
        Self {
            pending_block,
            evm,
            block,
            cumulative_gas_used: 0,
            next_log_index: 0,
            prev_pending_blocks,
            l1_block_info,
            state_overrides,
            chain_spec: chain_spec.clone(),
            receipt_builder: UnifiedReceiptBuilder::new(chain_spec),
        }
    }

    /// Consumes the builder: the EVM's accepted writes (to merge into the carried `CacheDB`),
    /// the block state and the state overrides.
    pub fn finish(mut self) -> (Cache, BlockState, StateOverride) {
        (self.evm.take_state_cache(), self.block, self.state_overrides)
    }

    /// Seeds block-level offsets when appending transactions to an already-executed block.
    ///
    /// Omitting this leaves every receipt in the slice with a `cumulative_gas_used`
    /// and log index restarting from zero.
    pub const fn set_execution_offsets(&mut self, cumulative_gas_used: u64, next_log_index: usize) {
        self.cumulative_gas_used = cumulative_gas_used;
        self.next_log_index = next_log_index;
    }

    /// Returns the cumulative gas used for the current pending block.
    pub const fn cumulative_gas_used(&self) -> u64 {
        self.cumulative_gas_used
    }

    /// Returns the next log index for the current pending block.
    pub const fn next_log_index(&self) -> usize {
        self.next_log_index
    }

    /// Executes a single transaction and updates internal state.
    ///
    /// Must be called in block order for each transaction.
    pub fn execute_transaction(
        &mut self,
        idx: usize,
        transaction: Recovered<OpTxEnvelope>,
    ) -> Result<ExecutedPendingTransaction, StateProcessorError> {
        let tx_hash = transaction.tx_hash();

        let effective_gas_price = if transaction.is_deposit() {
            0
        } else {
            self.pending_block
                .base_fee_per_gas
                .map(|base_fee| {
                    transaction.effective_tip_per_gas(base_fee).unwrap_or_default() +
                        base_fee as u128
                })
                .unwrap_or_else(|| transaction.max_fee_per_gas())
        };

        let cached_execution = self.prev_pending_blocks.as_ref().and_then(|p| {
            Some(CachedTransactionExecution {
                receipt: p.get_receipt(tx_hash)?.clone(),
                state: p.get_transaction_state(&tx_hash)?,
                result: p.get_transaction_result(&tx_hash)?.clone(),
                execution_time_us: p.get_execution_time(&tx_hash),
            })
        });

        if let Some(cached_execution) = cached_execution {
            self.execute_with_cached_data(transaction, cached_execution, idx, effective_gas_price)
        } else {
            self.execute_with_evm(transaction, idx, effective_gas_price)
        }
    }

    /// Copies a block's pre-execution changes into the pending overrides, so pending calls
    /// see what `eth_getCode` / `eth_getStorageAt` read from the bundle.
    ///
    /// `pre` is the bundle [`SliceState::apply_pre_execution_changes`] returned: everything
    /// op-evm2's executor wrote before the first transaction, which on Mantle is the
    /// EIP-2935 and EIP-4788 system calls plus, on Mantle Hoodi's `HoodiBvmUpgrade`
    /// activation block, the two predeploys' code (no create2 deployer). Written
    /// generically, so whatever the executor adds there later follows without a list of
    /// slots to keep in step. Only changed values go in: a system call that rewrites a
    /// slot's current value leaves no entry, and pending calls read that value from the
    /// parent state.
    ///
    /// [`SliceState::apply_pre_execution_changes`]: crate::slice_state::SliceState::apply_pre_execution_changes
    pub fn write_pre_execution_overrides(
        &mut self,
        pre: &BundleState,
    ) -> Result<(), StateProcessorError> {
        for (&address, account) in &pre.state {
            let Some(info) = account.info.as_ref() else {
                if account.original_info.is_some() {
                    // Pre-execution never deletes an account: refuse rather than serve a
                    // pending view the executor would not produce.
                    return Err(ExecutionError::EvmEnv(format!(
                        "pre-execution changes deleted account {address}"
                    ))
                    .into());
                }
                // Absent before and after: a system call brushed an empty address.
                continue;
            };
            let entry = self.state_overrides.entry(address).or_default();
            let original = account.original_info.as_ref();
            if account.is_contract_changed() {
                let code = if info.code_hash == KECCAK256_EMPTY {
                    Bytes::new()
                } else {
                    // Refuse rather than serve a predeploy without its code.
                    info.code
                        .clone()
                        .or_else(|| pre.bytecode(&info.code_hash))
                        .map(|code| code.original_bytes())
                        .ok_or_else(|| {
                            ExecutionError::EvmEnv(format!(
                                "pre-execution changes gave {address} code {} that the bundle does not hold",
                                info.code_hash
                            ))
                        })?
                };
                entry.code = Some(code);
            }
            if original.map(|o| o.balance) != Some(info.balance) {
                entry.balance = Some(info.balance);
            }
            if original.map(|o| o.nonce) != Some(info.nonce) {
                entry.nonce = Some(info.nonce);
            }
            write_storage_override(
                &mut self.state_overrides,
                address,
                account
                    .storage
                    .iter()
                    .filter(|(_, slot)| slot.is_changed())
                    .map(|(&key, slot)| (B256::from(key), B256::from(slot.present_value))),
            );
        }
        Ok(())
    }

    /// Commits a transaction's state changes to the EVM and the carried block state.
    fn commit(&mut self, state: &PendingState) {
        for changes in state.account_changes() {
            self.block.commit_account_changes(changes, None);
        }
        self.evm.commit_state(state);
    }

    /// Builds transaction result from cached receipt and state data.
    fn execute_with_cached_data(
        &mut self,
        transaction: Recovered<OpTxEnvelope>,
        cached_execution: CachedTransactionExecution,
        idx: usize,
        effective_gas_price: u128,
    ) -> Result<ExecutedPendingTransaction, StateProcessorError> {
        let CachedTransactionExecution { receipt, state, result, execution_time_us } =
            cached_execution;

        let (deposit_receipt_version, deposit_nonce) = if transaction.is_deposit() {
            let OpReceipt::Deposit(deposit_receipt) = &receipt.inner.inner.receipt else {
                return Err(ExecutionError::DepositReceiptMismatch.into());
            };

            (deposit_receipt.deposit_receipt_version, deposit_receipt.deposit_nonce)
        } else {
            (None, None)
        };

        let rpc_transaction = Transaction {
            inner: alloy_rpc_types_eth::Transaction {
                inner: transaction,
                block_hash: None,
                block_number: Some(self.pending_block.number),
                block_timestamp: Some(self.pending_block.timestamp),
                transaction_index: Some(idx as u64),
                effective_gas_price: Some(effective_gas_price),
            },
            deposit_nonce,
            deposit_receipt_version,
        };

        self.cumulative_gas_used = self
            .cumulative_gas_used
            .checked_add(receipt.inner.gas_used)
            .ok_or(ExecutionError::GasOverflow)?;
        self.next_log_index += receipt.inner.logs().len();

        // The cached `PendingState` is the EVM's own (D5): commit it as is, no reload needed.
        self.commit(&state);

        Ok(ExecutedPendingTransaction {
            rpc_transaction,
            receipt,
            state,
            result,
            execution_time_us,
        })
    }

    fn jovian_da_footprint_estimation(
        &mut self,
        tx_env: &Recovered<OpTxEnvelope>,
    ) -> Result<u64, StateProcessorError> {
        let db = self.evm.state_db_mut();
        let da_footprint_gas_scalar = L1BlockInfo::fetch_da_footprint_gas_scalar(|slot| {
            db.get_storage(&L1_BLOCK_CONTRACT, &slot)
        })
        .map_err(|err| StateProcessorError::Execution(ExecutionError::EvmEnv(err.to_string())))?;

        Ok(encoded_tx_da_footprint(tx_env.encoded_2718().as_ref(), da_footprint_gas_scalar.into()))
    }

    /// Executes the transaction through the EVM and builds the result from scratch.
    fn execute_with_evm(
        &mut self,
        transaction: Recovered<OpTxEnvelope>,
        idx: usize,
        effective_gas_price: u128,
    ) -> Result<ExecutedPendingTransaction, StateProcessorError> {
        let tx_hash = transaction.tx_hash();
        let is_deposit = transaction.is_deposit();

        // Mantle's token ratio is not carried in L1 attributes. Read it before
        // execution so an oracle update is charged using the old ratio and
        // subsequent transactions (including later slices) use the new one.
        if self.chain_spec.is_mantle() && !is_deposit {
            self.l1_block_info.token_ratio = self
                .evm
                .state_db_mut()
                .get_storage(&GAS_ORACLE_CONTRACT, &TOKEN_RATIO_SLOT)
                .map_err(|err| ExecutionError::RpcReceiptBuild(err.to_string()))?;
        }

        let da_footprint_used =
            if self.chain_spec.is_jovian_active_at_timestamp(self.pending_block.timestamp) &&
                !is_deposit
            {
                Some(self.jovian_da_footprint_estimation(&transaction)?)
            } else {
                None
            };

        let evm_tx = Recovered::new_unchecked(
            OpTxEnv::from(transaction.inner().clone()),
            transaction.signer(),
        );
        let start = Instant::now();
        let transact_result = self.evm.transact(&evm_tx);
        let elapsed_us = start.elapsed().as_micros();

        match transact_result {
            Ok(TxResultWithState { result, pending_state: state, .. }) => {
                let gas_used = result.tx_gas_used();
                for changes in state.account_changes() {
                    write_account_override(&mut self.state_overrides, &changes);
                }

                self.cumulative_gas_used = self
                    .cumulative_gas_used
                    .checked_add(gas_used)
                    .ok_or(ExecutionError::GasOverflow)?;

                let receipt = self.receipt_builder.build(
                    &transaction,
                    &result,
                    self.cumulative_gas_used,
                    self.pending_block.timestamp,
                );

                let meta = TransactionMeta {
                    tx_hash,
                    index: idx as u64,
                    // A pending block has no hash, and the two upstream types
                    // spell that differently: this one is a bare `B256`, so
                    // zero is its only "unknown", while the `Transaction` above
                    // has `Option<B256>` and uses `None`. Receipts therefore
                    // report `0x00..0` where transactions report `null` for the
                    // same block. Reconciling them would mean lying in one.
                    block_hash: B256::ZERO,
                    block_number: self.pending_block.number,
                    base_fee: self.pending_block.base_fee_per_gas,
                    excess_blob_gas: self.pending_block.excess_blob_gas,
                    timestamp: self.pending_block.timestamp,
                };

                let sender = transaction.signer();
                let input: ConvertReceiptInput<'_, OpPrimitives> = ConvertReceiptInput {
                    receipt: receipt.clone(),
                    tx: Recovered::new_unchecked(&transaction, sender),
                    gas_used,
                    next_log_index: self.next_log_index,
                    meta,
                };

                // No SDM accounting here: the refund is produced by an EVM inspector
                // this path never arms, so gas and balances follow legacy accounting.
                // Only correct while SDM stays disabled.
                let mut op_receipt = OpReceiptBuilder::new(
                    self.receipt_builder.chain_spec(),
                    input,
                    &mut self.l1_block_info,
                    None,
                )
                .map_err(|e| ExecutionError::RpcReceiptBuild(e.to_string()))?
                .build();

                // Only non-deposit transactions after Jovian carry `blob_gas_used`, as in
                // `OpReceiptBuilder`.
                if let Some(da_footprint_used) = da_footprint_used {
                    op_receipt.inner.blob_gas_used = Some(da_footprint_used);
                }
                self.next_log_index += receipt.logs().len();

                let (deposit_receipt_version, deposit_nonce) = if is_deposit {
                    let OpReceipt::Deposit(deposit_receipt) = &op_receipt.inner.inner.receipt
                    else {
                        return Err(ExecutionError::DepositReceiptMismatch.into());
                    };

                    (deposit_receipt.deposit_receipt_version, deposit_receipt.deposit_nonce)
                } else {
                    (None, None)
                };

                let rpc_transaction = Transaction {
                    inner: alloy_rpc_types_eth::Transaction {
                        inner: transaction,
                        block_hash: None,
                        block_number: Some(self.pending_block.number),
                        block_timestamp: Some(self.pending_block.timestamp),
                        transaction_index: Some(idx as u64),
                        effective_gas_price: Some(effective_gas_price),
                    },
                    deposit_nonce,
                    deposit_receipt_version,
                };
                self.commit(&state);

                Ok(ExecutedPendingTransaction {
                    rpc_transaction,
                    receipt: op_receipt,
                    state,
                    result,
                    execution_time_us: Some(elapsed_us),
                })
            }
            Err(e) => Err(ExecutionError::TransactionFailed {
                tx_hash,
                sender: transaction.signer(),
                reason: format!("{e:?}"),
            }
            .into()),
        }
    }
}

/// Folds one account's post-transaction state into the pending overrides.
fn write_account_override(overrides: &mut StateOverride, changes: &AccountChanges<'_>) {
    // evm2 reports every account the transaction loaded. One it only read changes nothing:
    // writing it would, for an account absent before and after, materialise an empty account in
    // pending calls (an override with `state` always creates the account), which for example
    // turns an EIP-7702 authority into an existing one and changes its refund.
    if !changes.is_changed() {
        return;
    }
    let address = changes.address;
    let entry = overrides.entry(address).or_default();
    let Some(current) = changes.current else {
        // Deleted by the transaction (EIP-6780 same-transaction destruction, or EIP-161).
        entry.balance = Some(U256::ZERO);
        entry.nonce = Some(0);
        entry.code = Some(Bytes::new());
        entry.state = Some(Default::default());
        entry.state_diff = None;
        return;
    };
    entry.balance = Some(current.balance);
    entry.nonce = Some(current.nonce);
    // Only code this transaction changed goes in. Every pending call hashes and
    // analyses each override's code, so carrying merely-called contracts makes a
    // call's cost grow with the bytecode the overlay touched. Unchanged code is
    // read from the canonical parent, or kept from an earlier transaction's write.
    let original_code_hash = changes.original.map_or(KECCAK256_EMPTY, |info| info.code_hash);
    if current.code_hash != original_code_hash {
        // Overrides must carry the unpadded original, for the reason
        // `PendingBlocks::get_code` gives.
        let code = changes
            .code
            .map(|(_, code)| code.original_bytes())
            .or_else(|| current.code.as_ref().map(|code| code.original_bytes()));
        // After a destruction the explicit empty code must survive: dropping it
        // would let the replaced storage sit under the pre-destruction code.
        entry.code = match code {
            Some(code) if !code.is_empty() => Some(code),
            _ if entry.state.is_some() => Some(Bytes::new()),
            code => code,
        };
    }
    if changes.storage.wiped {
        // The account's earlier storage is gone: replace it rather than patch it.
        entry.state = Some(Default::default());
        entry.state_diff = None;
    }
    write_storage_override(
        overrides,
        address,
        changes
            .storage
            .changed_slots()
            .map(|(&key, slot)| (B256::from(key), B256::from(slot.current))),
    );
}

/// Writes storage slots into the pending overrides, touching nothing else.
fn write_storage_override(
    overrides: &mut StateOverride,
    address: Address,
    slots: impl IntoIterator<Item = (B256, B256)>,
) {
    let entry = overrides.entry(address).or_default();
    // A storage replacement must stay the only storage field: `apply_state_overrides`
    // rejects an account carrying both `state` and `state_diff`.
    match entry.state.as_mut() {
        Some(state) => state.extend(slots),
        None => entry.state_diff.get_or_insert_with(Default::default).extend(slots),
    }
}

#[cfg(test)]
mod tests {
    use alloy_consensus::{Block, BlockBody, Sealed, Signed, transaction::Recovered};
    use alloy_eips::{
        eip2935::{HISTORY_SERVE_WINDOW, HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE},
        eip4788::{BEACON_ROOTS_ADDRESS, BEACON_ROOTS_CODE},
    };
    use alloy_op_hardforks::{MANTLE_MAINNET_ARSIA_TIMESTAMP, MANTLE_MAINNET_SKADI_TIMESTAMP};
    use alloy_primitives::{Address, Bytes, Signature, TxKind, U256, address, bytes, uint};
    use alloy_rpc_types_engine::PayloadId;
    use evm2::{
        block::BlockExecutor,
        bytecode::Bytecode,
        evm::{
            AccountInfo, DynDatabase, EmptyDB, InMemoryDB, StorageOverlay, StorageSlot, Tracked,
        },
    };
    use mantle_reth_chainspec::MANTLE_MAINNET;
    use mantle_reth_flashblocks_types::{MantleFlashblockMetadata, MantleFlashblockPayload};
    use op_alloy_consensus::TxDeposit;
    use op_alloy_rpc_types_engine::{OpFlashblockPayloadBase, OpFlashblockPayloadDelta};
    use reth_evm::{ConfigureEvm, EvmFor};
    use reth_optimism_chainspec::OpChainSpec;
    use reth_optimism_evm::{OpBlockExecutionCtx, OpEvmConfig, PostExecMode};
    use reth_rpc_eth_types::cache::db::apply_state_overrides;

    use super::*;
    use crate::slice_state::SliceState;

    /// Length of the EIP-4788 beacon roots ring buffer, hardcoded in the contract.
    const BEACON_ROOTS_HISTORY_BUFFER_LENGTH: u64 = 8191;

    const POST_SKADI_TIMESTAMP: u64 = MANTLE_MAINNET_SKADI_TIMESTAMP + 1;
    const POST_ARSIA_TIMESTAMP: u64 = MANTLE_MAINNET_ARSIA_TIMESTAMP + 1;

    const L1_BLOCK_ADDRESS: Address =
        Address::new([0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15]);
    const DA_FOOTPRINT_GAS_SCALAR_SLOT: U256 = uint!(8_U256);

    fn chain_spec() -> Arc<OpChainSpec> {
        Arc::clone(&MANTLE_MAINNET)
    }

    fn funded_sender_db(sender: Address) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &sender,
            AccountInfo {
                balance: U256::from(1_000_000_000_000_000_000u128),
                ..Default::default()
            },
        );
        db
    }

    fn seed_da_footprint_scalar(db: &mut InMemoryDB, scalar: u16) {
        let mut slot_value = [0u8; 32];
        slot_value[18..20].copy_from_slice(&scalar.to_be_bytes());
        db.insert_account_info(&L1_BLOCK_ADDRESS, AccountInfo::default());
        db.insert_account_storage(
            &L1_BLOCK_ADDRESS,
            &DA_FOOTPRINT_GAS_SCALAR_SLOT,
            &U256::from_be_bytes(slot_value),
        );
    }

    fn make_db_with_beacon_roots_contract() -> InMemoryDB {
        let mut db = InMemoryDB::default();
        let code = Bytecode::new_raw(BEACON_ROOTS_CODE.clone());
        let code_hash = code.hash_slow();
        db.insert_account_info(
            &BEACON_ROOTS_ADDRESS,
            AccountInfo { code: Some(code), code_hash, nonce: 1, ..Default::default() },
        );
        db
    }

    /// Runs a block's pre-execution changes on `slice` the way the processor does, and
    /// returns what they wrote.
    fn pre_execution(
        slice: &mut SliceState<InMemoryDB>,
        spec: Arc<OpChainSpec>,
        header: &Header,
        parent_hash: B256,
        parent_beacon_block_root: Option<B256>,
    ) -> crate::Result<BundleState> {
        let evm_config = OpEvmConfig::optimism(spec);
        let evm_env = evm_config.evm_env(header).expect("failed to create evm env");
        slice.apply_pre_execution_changes(
            &evm_config,
            evm_env,
            OpBlockExecutionCtx {
                parent_hash,
                no_user_tx_activation_block: false,
                parent_beacon_block_root,
                extra_data: Default::default(),
                post_exec_mode: PostExecMode::Disabled,
            },
        )
    }

    fn test_header(timestamp: u64) -> Header {
        Header {
            number: 1,
            timestamp,
            gas_limit: 30_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Default::default()
        }
    }

    fn create_legacy_tx() -> Recovered<OpTxEnvelope> {
        let tx = alloy_consensus::TxLegacy {
            chain_id: Some(5000),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Default::default(),
        };
        let envelope = OpTxEnvelope::Legacy(Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));
        Recovered::new_unchecked(envelope, Address::ZERO)
    }

    fn legacy_tx(
        nonce: u64,
        to: TxKind,
        gas_limit: u64,
        value: U256,
        input: Bytes,
    ) -> Recovered<OpTxEnvelope> {
        let tx = alloy_consensus::TxLegacy {
            chain_id: Some(5000),
            nonce,
            gas_price: 1_000_000_000,
            gas_limit,
            to,
            value,
            input,
        };
        let envelope = OpTxEnvelope::Legacy(Signed::new_unchecked(
            tx,
            Signature::test_signature(),
            B256::ZERO,
        ));
        Recovered::new_unchecked(envelope, Address::ZERO)
    }

    /// Init code of a factory: CREATEs a child, then CALLs it. The child's init
    /// code (`PUSH1 7 PUSH1 1 SSTORE`, then return runtime `30ff`) writes slot 1
    /// and deploys `ADDRESS SELFDESTRUCT`, so the child destroys itself in the
    /// transaction that created it.
    const FACTORY_INIT_CODE: Bytes = bytes!(
        "6f60076001556130ff6000526002601ef3600052601060106000f060006000600060006000855af1505000"
    );

    fn factory_child() -> Address {
        Address::ZERO.create(0).create(1)
    }

    fn create_factory_tx() -> Recovered<OpTxEnvelope> {
        legacy_tx(0, TxKind::Create, 300_000, U256::ZERO, FACTORY_INIT_CODE)
    }

    fn create_deposit_tx(sender: Address) -> Recovered<OpTxEnvelope> {
        let deposit = TxDeposit {
            source_hash: B256::repeat_byte(0xdd),
            from: sender,
            to: TxKind::Call(Address::ZERO),
            mint: U256::ZERO,
            value: U256::ZERO,
            gas_limit: 21_000,
            is_system_transaction: false,
            eth_value: U256::ZERO,
            input: Default::default(),
            eth_tx_value: None,
        };
        Recovered::new_unchecked(
            OpTxEnvelope::Deposit(alloy_consensus::Sealed::new_unchecked(deposit, B256::ZERO)),
            sender,
        )
    }

    fn builder_over(
        spec: Arc<OpChainSpec>,
        db: &mut InMemoryDB,
        header: Header,
    ) -> PendingStateBuilder<EvmFor<'_, OpEvmConfig>, Arc<OpChainSpec>> {
        let evm_config = OpEvmConfig::optimism(Arc::clone(&spec));
        let evm_env = evm_config.evm_env(&header).expect("failed to create evm env");
        let evm = evm_config.evm_with_env(db, evm_env);
        let pending_block = Block { header, body: BlockBody::<OpTxEnvelope>::default() };
        PendingStateBuilder::new(
            spec,
            evm,
            BlockState::default(),
            pending_block,
            None,
            L1BlockInfo::default(),
            StateOverride::default(),
        )
    }

    /// The changes `state` reports for `address`.
    fn changes_of(state: &PendingState, address: Address) -> AccountChanges<'_> {
        state
            .account_changes()
            .find(|changes| changes.address == address)
            .unwrap_or_else(|| panic!("{address} is not in the transaction's state"))
    }

    /// A storage overlay with `(slot, original, current)` entries.
    fn storage_with<const N: usize>(slots: [(u64, u64, u64); N]) -> StorageOverlay {
        StorageOverlay {
            slots: slots
                .into_iter()
                .map(|(slot, original, current)| {
                    (
                        U256::from(slot),
                        StorageSlot {
                            value: Tracked::from_parts(U256::from(original), U256::from(current)),
                            ..Default::default()
                        },
                    )
                })
                .collect(),
            ..Default::default()
        }
    }

    fn cached_pending_blocks(
        header: &Header,
        tx_hash: B256,
        executed: &ExecutedPendingTransaction,
        execution_time_us: u128,
    ) -> Arc<PendingBlocks> {
        let mut builder = crate::PendingBlocksBuilder::new();
        builder.with_header(Sealed::new_unchecked(header.clone(), B256::ZERO));
        builder.with_flashblocks([MantleFlashblockPayload {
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
                gas_used: executed.receipt.inner.gas_used,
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
        }]);
        builder.with_receipt(tx_hash, executed.receipt.clone());
        builder.with_transaction_state(tx_hash, executed.state.clone());
        builder.with_transaction_result(tx_hash, executed.result.clone());
        builder.with_execution_time(tx_hash, execution_time_us);
        Arc::new(builder.build().expect("should build cached pending blocks"))
    }

    #[test]
    fn an_account_created_and_destroyed_in_one_transaction_is_cleared() {
        let mut db = funded_sender_db(Address::ZERO);
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let executed = builder.execute_transaction(0, create_factory_tx()).expect("execution");
        let child = factory_child();

        assert!(executed.result.is_success());
        let account = changes_of(&executed.state, child);
        assert!(account.selfdestructed);
        assert!(account.created);
        // revm kept the destroyed account's nonce, code and slot 1 (= 7) and only zeroed the
        // balance, which is why the override must clear them explicitly. evm2 reports the
        // account as gone: no account, no code, and its storage wiped, slot 1 included.
        assert!(account.current.is_none());
        assert!(account.code.is_none());
        assert!(account.storage.wiped);
        assert_eq!(account.storage.slots[&U256::from(1)].value.current, U256::ZERO);

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&child];
        assert_eq!(entry.balance, Some(U256::ZERO));
        assert_eq!(entry.nonce, Some(0));
        assert_eq!(entry.code, Some(Bytes::new()));
        assert_eq!(entry.state, Some(Default::default()));
        assert_eq!(entry.state_diff, None);
    }

    #[test]
    fn an_account_written_after_its_destruction_keeps_one_storage_field() {
        let mut db = funded_sender_db(Address::ZERO);
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let child = factory_child();
        builder.execute_transaction(0, create_factory_tx()).expect("create");
        builder
            .execute_transaction(
                1,
                legacy_tx(1, TxKind::Call(child), 21_000, U256::from(1), Bytes::new()),
            )
            .expect("transfer");

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&child];
        assert_eq!(entry.balance, Some(U256::from(1)));
        assert_eq!(entry.nonce, Some(0));
        assert_eq!(entry.code, Some(Bytes::new()));
        assert_eq!(entry.state, Some(Default::default()));
        assert_eq!(entry.state_diff, None);

        let mut db = InMemoryDB::new(EmptyDB::default());
        apply_state_overrides(overrides, &mut db).expect("overrides must be accepted by the evm");
    }

    #[test]
    fn storage_written_after_a_destruction_extends_the_replacement() {
        let child = factory_child();
        let mut overrides = StateOverride::default();

        // Created and destroyed in one transaction: evm2 reports the account as gone.
        let destroyed_storage = storage_with([(1, 0, 7)]);
        let destroyed = AccountChanges {
            address: child,
            original: None,
            current: None,
            created: true,
            selfdestructed: true,
            touched: true,
            code: None,
            storage: &destroyed_storage,
        };
        write_account_override(&mut overrides, &destroyed);

        let live_info = AccountInfo { nonce: 1, code: None, ..Default::default() };
        let live_storage = storage_with([(2, 0, 9)]);
        let live = AccountChanges {
            address: child,
            original: None,
            current: Some(&live_info),
            created: false,
            selfdestructed: false,
            touched: true,
            code: None,
            storage: &live_storage,
        };
        write_account_override(&mut overrides, &live);

        let entry = &overrides[&child];
        let expected = [(B256::from(U256::from(2)), B256::from(U256::from(9)))];
        assert_eq!(entry.state, Some(expected.into_iter().collect()));
        assert_eq!(entry.state_diff, None);
        assert_eq!(entry.code, Some(Bytes::new()));
        assert_eq!(entry.nonce, Some(1));
    }

    /// EIP-6780: `SELFDESTRUCT` outside the creating transaction only moves the balance; code,
    /// nonce and storage stay. The code is unchanged, so the override leaves it to canonical.
    #[test]
    fn a_preexisting_contract_that_selfdestructs_keeps_its_code_and_nonce() {
        let y = address!("0x000000000000000000000000000000000000dead");
        let mut db = funded_sender_db(Address::ZERO);
        let code = Bytecode::new_raw(bytes!("6000ff"));
        db.insert_account_info(
            &y,
            AccountInfo {
                balance: U256::from(5),
                nonce: 1,
                code_hash: code.hash_slow(),
                code: Some(code),
                ..Default::default()
            },
        );
        db.insert_account_storage(&y, &U256::from(1), &U256::from(7));
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let executed = builder
            .execute_transaction(
                0,
                legacy_tx(0, TxKind::Call(y), 100_000, U256::ZERO, Bytes::new()),
            )
            .expect("execution");
        assert!(changes_of(&executed.state, y).current.is_some());

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&y];
        assert_eq!(entry.balance, Some(U256::ZERO));
        assert_eq!(entry.nonce, Some(1));
        assert_eq!(entry.code, None);
        assert_eq!(entry.state, None);
    }

    /// Init code that deploys [`DEPLOYED_RUNTIME`]: `CODECOPY` the two bytes after
    /// the 12-byte prefix and `RETURN` them.
    const DEPLOYING_INIT_CODE: Bytes = bytes!("6002600c60003960026000f36001");
    const DEPLOYED_RUNTIME: Bytes = bytes!("6001");

    #[test]
    fn a_called_contract_whose_code_is_unchanged_carries_no_code() {
        let contract = address!("0x000000000000000000000000000000000000c0de");
        let mut db = funded_sender_db(Address::ZERO);
        let code = Bytecode::new_raw(DEPLOYED_RUNTIME);
        db.insert_account_info(
            &contract,
            AccountInfo { code_hash: code.hash_slow(), code: Some(code), ..Default::default() },
        );
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        builder
            .execute_transaction(
                0,
                legacy_tx(0, TxKind::Call(contract), 100_000, U256::from(1), Bytes::new()),
            )
            .expect("call");

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&contract];
        assert_eq!(entry.balance, Some(U256::from(1)));
        assert_eq!(entry.code, None);
    }

    /// A later call that leaves the code alone must not drop what the deployment wrote.
    #[test]
    fn a_contract_deployed_by_the_overlay_keeps_its_code_through_later_calls() {
        let mut db = funded_sender_db(Address::ZERO);
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let deployed = Address::ZERO.create(0);
        let created = builder
            .execute_transaction(
                0,
                legacy_tx(0, TxKind::Create, 200_000, U256::ZERO, DEPLOYING_INIT_CODE),
            )
            .expect("create");
        assert!(created.result.is_success());
        builder
            .execute_transaction(
                1,
                legacy_tx(1, TxKind::Call(deployed), 100_000, U256::from(1), Bytes::new()),
            )
            .expect("call");

        let (_, _, overrides) = builder.finish();
        assert_eq!(overrides[&deployed].code, Some(DEPLOYED_RUNTIME));

        let mut db = InMemoryDB::new(EmptyDB::default());
        apply_state_overrides(overrides, &mut db).expect("overrides must be accepted by the evm");
        let info = db.get_account(&deployed).unwrap().expect("the deployment reaches the db");
        let code = db.get_code_by_hash(&info.code_hash).expect("code");
        assert_eq!(code.original_bytes(), DEPLOYED_RUNTIME);
    }

    /// EIP-7702 changes an account's code without creating it.
    #[test]
    fn a_delegation_set_on_an_existing_account_carries_its_code() {
        let authority = address!("0x00000000000000000000000000000000000a0a0a");
        let delegate = address!("0x00000000000000000000000000000000000d0d0d");
        let original = AccountInfo { balance: U256::from(1), nonce: 1, ..Default::default() };
        let delegation = Bytecode::new_eip7702(delegate);
        let current = AccountInfo {
            balance: U256::from(1),
            nonce: 2,
            code_hash: delegation.hash_slow(),
            code: Some(delegation.clone()),
            ..Default::default()
        };
        let storage = StorageOverlay::default();
        let account = AccountChanges {
            address: authority,
            original: Some(&original),
            current: Some(&current),
            created: false,
            selfdestructed: false,
            touched: true,
            code: Some((current.code_hash, &delegation)),
            storage: &storage,
        };

        let mut overrides = StateOverride::default();
        write_account_override(&mut overrides, &account);

        assert_eq!(overrides[&authority].code, Some(delegation.original_bytes()));
    }

    #[test]
    fn beacon_root_system_call_reaches_the_overrides() {
        let header = test_header(POST_ARSIA_TIMESTAMP);
        let ts = header.timestamp;
        let mut slice = SliceState::new(make_db_with_beacon_roots_contract());
        let root = B256::from([0xab; 32]);
        let pre = pre_execution(&mut slice, chain_spec(), &header, B256::ZERO, Some(root))
            .expect("system calls");
        let mut builder = builder_over(chain_spec(), &mut slice.db, header);
        builder.write_pre_execution_overrides(&pre).expect("pre-execution overrides");

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&BEACON_ROOTS_ADDRESS];
        let slot = ts % BEACON_ROOTS_HISTORY_BUFFER_LENGTH;
        let diff = entry.state_diff.as_ref().expect("state_diff");
        assert_eq!(diff[&B256::from(U256::from(slot))], B256::from(U256::from(ts)));
        assert_eq!(diff[&B256::from(U256::from(slot + BEACON_ROOTS_HISTORY_BUFFER_LENGTH))], root);
        assert_eq!(entry.balance, None);
        assert_eq!(entry.nonce, None);
        assert_eq!(entry.code, None);
    }

    #[test]
    fn block_hash_system_call_reaches_the_overrides() {
        let mut db = InMemoryDB::default();
        let code = Bytecode::new_raw(HISTORY_STORAGE_CODE.clone());
        db.insert_account_info(
            &HISTORY_STORAGE_ADDRESS,
            AccountInfo {
                code_hash: code.hash_slow(),
                code: Some(code),
                nonce: 1,
                ..Default::default()
            },
        );
        let mut header = test_header(POST_ARSIA_TIMESTAMP);
        header.number = 10_000;
        let mut slice = SliceState::new(db);
        let parent_hash = B256::from([0xcd; 32]);
        let pre = pre_execution(
            &mut slice,
            chain_spec(),
            &header,
            parent_hash,
            Some(B256::from([0xab; 32])),
        )
        .expect("system calls");
        let mut builder = builder_over(chain_spec(), &mut slice.db, header);
        builder.write_pre_execution_overrides(&pre).expect("pre-execution overrides");

        let (_, _, overrides) = builder.finish();
        let entry = &overrides[&HISTORY_STORAGE_ADDRESS];
        let slot = B256::from(U256::from(9_999 % HISTORY_SERVE_WINDOW as u64));
        assert_eq!(entry.state_diff.as_ref().expect("state_diff")[&slot], parent_hash);
        assert_eq!(entry.balance, None);
        assert_eq!(entry.nonce, None);
        assert_eq!(entry.code, None);
    }

    #[test]
    fn system_call_slots_follow_a_storage_replacement() {
        let address = Address::repeat_byte(0x11);
        let mut overrides = StateOverride::default();
        overrides.entry(address).or_default().state = Some(Default::default());

        write_storage_override(
            &mut overrides,
            address,
            [(B256::repeat_byte(1), B256::repeat_byte(2))],
        );

        let entry = &overrides[&address];
        assert_eq!(entry.state.as_ref().unwrap()[&B256::repeat_byte(1)], B256::repeat_byte(2));
        assert_eq!(entry.state_diff, None);
    }

    #[test]
    fn apply_pre_execution_changes_stores_beacon_root_in_eip4788_contract() {
        let header = test_header(POST_ARSIA_TIMESTAMP);
        let mut slice = SliceState::new(make_db_with_beacon_roots_contract());

        let parent_beacon_block_root = B256::from([0xab; 32]);
        let pre = pre_execution(
            &mut slice,
            chain_spec(),
            &header,
            B256::ZERO,
            Some(parent_beacon_block_root),
        )
        .expect("apply_pre_execution_changes should succeed");

        // EIP-4788 slot = timestamp % BUFFER_LENGTH + BUFFER_LENGTH.
        let timestamp_idx = header.timestamp % BEACON_ROOTS_HISTORY_BUFFER_LENGTH;
        let root_slot = U256::from(timestamp_idx + BEACON_ROOTS_HISTORY_BUFFER_LENGTH);
        let beacon_account = pre
            .account(&BEACON_ROOTS_ADDRESS)
            .expect("beacon roots contract should be in the block state after pre-execution");
        let stored_root = beacon_account
            .storage
            .get(&root_slot)
            .expect("beacon root slot should be written")
            .present_value;
        assert_eq!(
            slice.db.get_storage(&BEACON_ROOTS_ADDRESS, &root_slot).unwrap(),
            stored_root,
            "the carried cache sees the write too"
        );

        assert_eq!(
            stored_root,
            U256::from_be_bytes(parent_beacon_block_root.0),
            "EIP-4788 should store parent_beacon_block_root at the timestamp-indexed slot"
        );
    }

    /// Pre-execution now runs on op-evm2's executor, which refuses Mantle blocks before
    /// Arsia, and Arsia includes Cancun: Mantle has no block without EIP-4788. The rule this
    /// pins, no EIP-4788 write before Cancun, is checked on an OP chain where Canyon is
    /// active and Ecotone (Cancun) is not.
    #[test]
    fn apply_pre_execution_changes_pre_ecotone_with_no_beacon_root_is_noop() {
        let spec = Arc::new(
            reth_optimism_chainspec::OpChainSpecBuilder::default()
                .chain(reth_chainspec::Chain::from_id(10))
                .genesis(MANTLE_MAINNET.genesis().clone())
                .canyon_activated()
                .build(),
        );
        let header = test_header(1_000);
        let mut slice = SliceState::new(make_db_with_beacon_roots_contract());

        let pre = pre_execution(&mut slice, spec, &header, B256::ZERO, None)
            .expect("should succeed pre-Ecotone with no beacon root");

        let has_storage_writes = pre
            .account(&BEACON_ROOTS_ADDRESS)
            .is_some_and(|account| account.storage.values().any(|slot| slot.is_changed()));
        assert!(!has_storage_writes, "EIP-4788 contract should not be called pre-Ecotone");
    }

    #[test]
    fn cached_execute_transaction_preserves_timing_from_prev_pending_blocks() {
        let spec = chain_spec();
        let header = test_header(POST_ARSIA_TIMESTAMP);

        let mut first_db = funded_sender_db(Address::ZERO);
        let mut first_builder = builder_over(Arc::clone(&spec), &mut first_db, header.clone());
        let tx = create_legacy_tx();
        let tx_hash = tx.tx_hash();
        let first_result =
            first_builder.execute_transaction(0, tx).expect("transaction execution failed");

        let prev = cached_pending_blocks(&header, tx_hash, &first_result, 1_234);

        let evm_config = OpEvmConfig::optimism(Arc::clone(&spec));
        let evm_env = evm_config.evm_env(&header).expect("failed to create evm env");
        let mut second_db = InMemoryDB::default();
        let evm = evm_config.evm_with_env(&mut second_db, evm_env);
        let mut second_builder = PendingStateBuilder::new(
            spec,
            evm,
            BlockState::default(),
            Block { header, body: BlockBody::<OpTxEnvelope>::default() },
            Some(prev),
            L1BlockInfo::default(),
            StateOverride::default(),
        );

        let cached_result = second_builder
            .execute_transaction(0, create_legacy_tx())
            .expect("cached transaction execution failed");

        assert_eq!(cached_result.execution_time_us, Some(1_234));
    }

    #[test]
    fn flashblock_tx_has_nonzero_blob_gas_used_when_jovian_active() {
        let mut db = funded_sender_db(Address::ZERO);
        seed_da_footprint_scalar(&mut db, 100);

        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let result = builder
            .execute_transaction(0, create_legacy_tx())
            .expect("transaction execution failed");

        let blob_gas_used =
            result.receipt.inner.blob_gas_used.expect("blob_gas_used should be set");
        assert!(
            blob_gas_used > 0,
            "blob_gas_used should be > 0 for a non-deposit tx once Jovian is active, got {blob_gas_used}"
        );
    }

    /// On Mantle, Jovian activates with Arsia, so a pre-Jovian block is a pre-Arsia one, which
    /// op-evm2's executor refuses at pre-execution (`MantlePreArsiaBlock`): production never
    /// reaches this path. The bare EVM still runs it under the OP spec, which is what this pins.
    #[test]
    fn flashblock_tx_has_no_blob_gas_used_when_jovian_inactive() {
        let mut db = funded_sender_db(Address::ZERO);
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_SKADI_TIMESTAMP));
        let result = builder
            .execute_transaction(0, create_legacy_tx())
            .expect("transaction execution failed");

        assert_eq!(
            result.receipt.inner.blob_gas_used, None,
            "blob_gas_used must be None while Jovian is inactive"
        );
    }

    #[test]
    fn flashblock_deposit_tx_has_no_blob_gas_used_when_jovian_active() {
        let deposit_sender = address!("0x1234567890123456789012345678901234567890");
        let mut db = funded_sender_db(deposit_sender);
        seed_da_footprint_scalar(&mut db, 100);

        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let result = builder
            .execute_transaction(0, create_deposit_tx(deposit_sender))
            .expect("deposit execution failed");

        assert_eq!(
            result.receipt.inner.blob_gas_used, None,
            "deposit receipts do not carry blob_gas_used, matching OpReceiptBuilder"
        );
    }

    #[test]
    fn cached_execute_commits_state_so_subsequent_fresh_txs_see_updated_nonce() {
        let spec = chain_spec();
        let sender = Address::ZERO;
        let header = test_header(POST_ARSIA_TIMESTAMP);

        let mut first_db = funded_sender_db(sender);
        let mut first_builder = builder_over(Arc::clone(&spec), &mut first_db, header.clone());

        let tx_a = create_legacy_tx();
        let tx_a_hash = tx_a.tx_hash();
        let first_result =
            first_builder.execute_transaction(0, tx_a).expect("first execution failed");

        let (first_cache, _, _) = first_builder.finish();
        first_db.cache.merge(first_cache);
        let nonce_after_tx_a = first_db
            .account_info(&sender)
            .map(|info| info.nonce)
            .expect("sender should be in cache after tx A");
        assert_eq!(nonce_after_tx_a, 1, "fresh execution should increment the nonce to 1");

        let prev = cached_pending_blocks(&header, tx_a_hash, &first_result, 1);

        let evm_config = OpEvmConfig::optimism(Arc::clone(&spec));
        let evm_env = evm_config.evm_env(&header).expect("failed to create evm env");
        let mut second_db = funded_sender_db(sender);
        let evm = evm_config.evm_with_env(&mut second_db, evm_env);
        let mut second_builder = PendingStateBuilder::new(
            spec,
            evm,
            BlockState::default(),
            Block { header, body: BlockBody::<OpTxEnvelope>::default() },
            Some(prev),
            L1BlockInfo::default(),
            StateOverride::default(),
        );

        second_builder.execute_transaction(0, create_legacy_tx()).expect("cached execution failed");

        let (second_cache, _, _) = second_builder.finish();
        second_db.cache.merge(second_cache);
        let nonce_after_cached = second_db
            .account_info(&sender)
            .map(|info| info.nonce)
            .expect("sender should be in cache after cached replay");

        assert_eq!(
            nonce_after_cached, 1,
            "cached replay must commit state so later fresh txs see the advanced nonce"
        );
    }

    // ---- R5: the per-transaction route against op-evm2's block executor ----

    fn builder_with_l1(
        spec: Arc<OpChainSpec>,
        db: &mut InMemoryDB,
        header: Header,
        l1_block_info: L1BlockInfo,
    ) -> PendingStateBuilder<EvmFor<'_, OpEvmConfig>, Arc<OpChainSpec>> {
        let evm_config = OpEvmConfig::optimism(Arc::clone(&spec));
        let evm_env = evm_config.evm_env(&header).expect("failed to create evm env");
        let evm = evm_config.evm_with_env(db, evm_env);
        PendingStateBuilder::new(
            spec,
            evm,
            BlockState::default(),
            Block { header, body: BlockBody::<OpTxEnvelope>::default() },
            None,
            l1_block_info,
            StateOverride::default(),
        )
    }

    /// An oracle whose code sets the token ratio to `ratio`.
    fn db_with_token_ratio_setter(ratio: u8, initial: u64, sender_nonce: u64) -> InMemoryDB {
        let mut db = InMemoryDB::default();
        db.insert_account_info(
            &Address::ZERO,
            AccountInfo {
                balance: U256::from(1_000_000_000_000_000_000u128),
                nonce: sender_nonce,
                ..Default::default()
            },
        );
        // PUSH1 ratio PUSH1 0 SSTORE STOP
        let code = Bytecode::new_raw(Bytes::from(vec![0x60, ratio, 0x60, 0x00, 0x55, 0x00]));
        db.insert_account_info(
            &GAS_ORACLE_CONTRACT,
            AccountInfo { code_hash: code.hash_slow(), code: Some(code), ..Default::default() },
        );
        db.insert_account_storage(&GAS_ORACLE_CONTRACT, &TOKEN_RATIO_SLOT, &U256::from(initial));
        db
    }

    fn l1_attributes() -> L1BlockInfo {
        L1BlockInfo {
            l1_base_fee: U256::from(30_000_000_000u64),
            l1_base_fee_scalar: U256::from(5_000u64),
            ..Default::default()
        }
    }

    #[test]
    fn token_ratio_is_read_before_each_transaction() {
        let (r1, r2) = (2u8, 4u8);
        let transfer = || {
            legacy_tx(
                1,
                TxKind::Call(Address::repeat_byte(0x0e)),
                21_000,
                U256::from(1),
                Bytes::new(),
            )
        };
        let header = test_header(POST_ARSIA_TIMESTAMP);

        let mut db = db_with_token_ratio_setter(r2, r1.into(), 0);
        let mut builder = builder_with_l1(chain_spec(), &mut db, header.clone(), l1_attributes());
        let update = builder
            .execute_transaction(
                0,
                legacy_tx(0, TxKind::Call(GAS_ORACLE_CONTRACT), 100_000, U256::ZERO, Bytes::new()),
            )
            .expect("oracle update");
        let after = builder.execute_transaction(1, transfer()).expect("transfer");
        // The update is charged at the old ratio, the next transaction at the new one.
        assert_eq!(update.receipt.l1_block_info.token_ratio, Some(r1.into()));
        assert_eq!(after.receipt.l1_block_info.token_ratio, Some(r2.into()));

        // The same transfer while the ratio is still r1 pays a smaller L1 fee.
        let mut db = db_with_token_ratio_setter(r2, r1.into(), 1);
        let mut builder = builder_with_l1(chain_spec(), &mut db, header, l1_attributes());
        let at_r1 = builder.execute_transaction(0, transfer()).expect("transfer at r1");
        assert_eq!(at_r1.receipt.l1_block_info.token_ratio, Some(r1.into()));
        let fee = |receipt: &OpTransactionReceipt| receipt.l1_block_info.l1_fee.expect("l1 fee");
        assert!(fee(&at_r1.receipt) > 0);
        assert!(fee(&after.receipt) > fee(&at_r1.receipt), "the L1 fee follows the new ratio");
    }

    #[test]
    fn da_footprint_matches_the_executor() {
        let header = test_header(POST_ARSIA_TIMESTAMP);
        let seeded = || {
            let mut db = funded_sender_db(Address::ZERO);
            seed_da_footprint_scalar(&mut db, 100);
            db
        };

        let mut db = seeded();
        let mut builder = builder_over(chain_spec(), &mut db, header.clone());
        let receipt =
            builder.execute_transaction(0, create_legacy_tx()).expect("execution").receipt;

        let mut db = seeded();
        let mut executor = crate::test_utils::executor(&mut db, header);
        executor.apply_pre_execution_changes().expect("pre-execution");
        let outcome =
            executor.execute_transaction_without_commit(&create_legacy_tx()).expect("execution");

        assert!(outcome.da_footprint() > 0);
        assert_eq!(receipt.inner.blob_gas_used, Some(outcome.da_footprint()));
    }

    /// Mantle Hoodi chain spec contracts, at their EIP-2935 / EIP-4788 addresses.
    fn db_with_system_contracts() -> InMemoryDB {
        let mut db = make_db_with_beacon_roots_contract();
        let code = Bytecode::new_raw(HISTORY_STORAGE_CODE.clone());
        db.insert_account_info(
            &HISTORY_STORAGE_ADDRESS,
            AccountInfo {
                code_hash: code.hash_slow(),
                code: Some(code),
                nonce: 1,
                ..Default::default()
            },
        );
        db
    }

    fn executor_pre_execution(
        spec: Arc<OpChainSpec>,
        db: InMemoryDB,
        header: &Header,
        ctx: OpBlockExecutionCtx,
    ) -> BundleState {
        let mut db = db;
        let mut executor = crate::test_utils::executor_on(spec, &mut db, header.clone(), ctx);
        executor.apply_pre_execution_changes().expect("pre-execution");
        executor.block_state().clone().into_bundle()
    }

    fn block_ctx(parent_hash: B256, root: B256) -> OpBlockExecutionCtx {
        OpBlockExecutionCtx {
            parent_hash,
            no_user_tx_activation_block: false,
            parent_beacon_block_root: Some(root),
            extra_data: Default::default(),
            post_exec_mode: PostExecMode::Disabled,
        }
    }

    #[test]
    fn pre_execution_matches_the_executor_on_an_ordinary_block() {
        let mut header = test_header(POST_ARSIA_TIMESTAMP);
        header.number = 10_000;
        let (parent_hash, root) = (B256::repeat_byte(0xcd), B256::repeat_byte(0xab));

        let mut slice = SliceState::new(db_with_system_contracts());
        let pre = pre_execution(&mut slice, chain_spec(), &header, parent_hash, Some(root))
            .expect("pre-execution");
        let reference = executor_pre_execution(
            chain_spec(),
            db_with_system_contracts(),
            &header,
            block_ctx(parent_hash, root),
        );
        assert_eq!(
            crate::test_utils::normalized(pre.clone()),
            crate::test_utils::normalized(reference)
        );

        let mut builder = builder_over(chain_spec(), &mut slice.db, header.clone());
        builder.write_pre_execution_overrides(&pre).expect("pre-execution overrides");
        let (_, _, overrides) = builder.finish();
        assert_eq!(
            overrides.keys().copied().collect::<std::collections::BTreeSet<_>>(),
            [HISTORY_STORAGE_ADDRESS, BEACON_ROOTS_ADDRESS].into_iter().collect(),
            "only the two system contracts"
        );
        for entry in overrides.values() {
            assert_eq!(
                (entry.balance, entry.nonce, &entry.code, &entry.state),
                (None, None, &None, &None)
            );
        }
        let history = overrides[&HISTORY_STORAGE_ADDRESS].state_diff.clone().unwrap();
        let history_slot = B256::from(U256::from(9_999 % HISTORY_SERVE_WINDOW as u64));
        assert_eq!(history, [(history_slot, parent_hash)].into_iter().collect());
        let beacon = overrides[&BEACON_ROOTS_ADDRESS].state_diff.clone().unwrap();
        let ts = header.timestamp % BEACON_ROOTS_HISTORY_BUFFER_LENGTH;
        assert_eq!(
            beacon,
            [
                (B256::from(U256::from(ts)), B256::from(U256::from(header.timestamp))),
                (B256::from(U256::from(ts + BEACON_ROOTS_HISTORY_BUFFER_LENGTH)), root),
            ]
            .into_iter()
            .collect(),
            "the EIP-4788 slot holds the base slice's parent beacon block root"
        );
        // Mantle never deploys OP Canyon's create2 deployer.
        let create2_deployer = address!("0x13b0D85CcB8bf860b6b79AF3029fCA081AE9beF2");
        assert!(pre.account(&create2_deployer).is_none());
    }

    #[test]
    fn the_hoodi_activation_block_writes_both_predeploys() {
        let spec = Arc::clone(&mantle_reth_chainspec::MANTLE_HOODI);
        let activation = alloy_op_hardforks::MANTLE_HOODI_BVM_UPGRADE_TIMESTAMP
            .expect("Mantle Hoodi schedules HoodiBvmUpgrade");
        assert_eq!(activation, 1_794_380_400);
        let mut header = test_header(activation);
        header.number = 1_000;
        let (parent_hash, root) = (B256::repeat_byte(0x01), B256::repeat_byte(0x02));

        let mut slice = SliceState::new(InMemoryDB::default());
        let pre = pre_execution(&mut slice, Arc::clone(&spec), &header, parent_hash, Some(root))
            .expect("pre-execution on Hoodi's activation block");
        let reference = executor_pre_execution(
            Arc::clone(&spec),
            InMemoryDB::default(),
            &header,
            block_ctx(parent_hash, root),
        );
        assert_eq!(
            crate::test_utils::normalized(pre.clone()),
            crate::test_utils::normalized(reference.clone())
        );

        let changed: Vec<(Address, Bytes)> = reference
            .state
            .iter()
            .filter(|(_, account)| account.is_contract_changed())
            .map(|(address, account)| {
                let info = account.info.as_ref().expect("a predeploy");
                let code =
                    info.code.clone().or_else(|| reference.bytecode(&info.code_hash)).unwrap();
                (*address, code.original_bytes())
            })
            .collect();
        assert_eq!(changed.len(), 2, "BVM_ETH and LegacyERC20MNT");
        assert!(changed.iter().any(|(address, _)| *address == op_evm2::constants::BVM_ETH));

        let mut builder = builder_over(Arc::clone(&spec), &mut slice.db, header);
        builder.write_pre_execution_overrides(&pre).expect("pre-execution overrides");
        let (_, _, overrides) = builder.finish();
        let pending = crate::test_utils::pending_with(pre);
        for (address, code) in changed {
            assert!(!code.is_empty());
            assert_eq!(pending.get_code(address), Some(code.clone()), "pending eth_getCode");
            assert_eq!(overrides[&address].code, Some(code), "pending eth_call");
        }
    }

    #[test]
    fn deposit_receipt_matches_the_executor() {
        let sender = address!("0x1234567890123456789012345678901234567890");
        let header = test_header(POST_ARSIA_TIMESTAMP);
        let with_nonce = || {
            let mut db = InMemoryDB::default();
            db.insert_account_info(
                &sender,
                AccountInfo { balance: U256::from(10u64.pow(18)), nonce: 5, ..Default::default() },
            );
            db
        };

        let mut db = with_nonce();
        let mut builder = builder_over(chain_spec(), &mut db, header.clone());
        let receipt = builder
            .execute_transaction(0, create_deposit_tx(sender))
            .expect("deposit")
            .receipt
            .inner
            .inner
            .receipt
            .clone();

        let mut db = with_nonce();
        let mut executor = crate::test_utils::executor(&mut db, header);
        executor.apply_pre_execution_changes().expect("pre-execution");
        let outcome = executor
            .execute_transaction_without_commit(&create_deposit_tx(sender))
            .expect("deposit");
        executor.commit_transaction(outcome).expect("commit");
        let reference = executor.receipts().last().expect("a receipt").clone();

        let (OpReceipt::Deposit(ours), OpReceipt::Deposit(theirs)) = (&receipt, &reference) else {
            panic!("deposit receipts expected: {receipt:?} / {reference:?}");
        };
        assert_eq!(ours.deposit_nonce, Some(5));
        assert_eq!(ours.deposit_nonce, theirs.deposit_nonce);
        assert_eq!(ours.deposit_receipt_version, theirs.deposit_receipt_version);
        assert_eq!(ours.inner.status, theirs.inner.status);
        assert_eq!(
            ours.inner.logs.iter().map(|log| &log.inner).collect::<Vec<_>>(),
            theirs.inner.logs.iter().collect::<Vec<_>>()
        );
    }

    /// An account a transaction only reads, absent before and after, leaves no override entry.
    #[test]
    fn an_account_only_read_leaves_no_override() {
        let absent = Address::repeat_byte(0xab);
        let reader = Address::repeat_byte(0xc0);
        let mut db = funded_sender_db(Address::ZERO);
        // PUSH20 absent BALANCE POP STOP
        let mut code = vec![0x73];
        code.extend_from_slice(absent.as_slice());
        code.extend([0x31, 0x50, 0x00]);
        let code = Bytecode::new_raw(code.into());
        db.insert_account_info(
            &reader,
            AccountInfo { code_hash: code.hash_slow(), code: Some(code), ..Default::default() },
        );
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let executed = builder
            .execute_transaction(
                0,
                legacy_tx(0, TxKind::Call(reader), 100_000, U256::ZERO, Bytes::new()),
            )
            .expect("call");
        let read = changes_of(&executed.state, absent);
        assert!(read.current.is_none() && !read.is_changed(), "loaded, absent, unchanged");

        let (_, _, overrides) = builder.finish();
        assert!(!overrides.contains_key(&absent), "{:?}", overrides.get(&absent));
        assert!(!overrides.contains_key(&reader), "called, not changed");
        assert!(overrides.contains_key(&Address::ZERO), "the sender changed");
    }

    /// Pre-execution that changes an account's code to bytecode the bundle does not hold is
    /// refused instead of written as empty code.
    #[test]
    fn pre_execution_code_missing_from_the_bundle_is_refused() {
        use evm2::block::bundle_state::{AccountStatus, BundleAccount};

        let address = Address::repeat_byte(0x5a);
        let mut pre = BundleState::default();
        // As `BlockState` stores it: no code in the account, only its hash.
        let info =
            AccountInfo { code_hash: B256::repeat_byte(0x11), code: None, ..Default::default() };
        pre.state.insert(
            address,
            BundleAccount::new(None, Some(info), Default::default(), AccountStatus::InMemoryChange),
        );
        let mut db = InMemoryDB::default();
        let mut builder = builder_over(chain_spec(), &mut db, test_header(POST_ARSIA_TIMESTAMP));
        let err = builder.write_pre_execution_overrides(&pre).expect_err("missing bytecode");
        assert!(err.to_string().contains("does not hold"), "{err}");
    }
}
