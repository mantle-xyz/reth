//! Re-execute blocks from database in parallel.
//!
//! `[MANTLE]` A copy of paradigmxyz/reth `v2.12.1`'s `crates/cli/commands/src/re_execute.rs`, with
//! read-only sync enabled on the provider factory (see `execute`). reth#23357 removed the static
//! file watcher from the CLI's read-only environment without enabling its replacement, so against a
//! node that keeps writing to the datadir every new view fails within seconds with
//! `HeaderNotFound(<head>)`. Upstream's `Command` keeps its environment private, so a wrapper like
//! `init_state` cannot reach it.
//!
//! `[MANTLE]` It also checks what upstream's leaves out: the final value of every account and slot
//! a bundle wrote ([`verify_bundle_against_state`]), and every receipt against the database's on
//! every block, not only when validation fails. Drop this copy once the CLI enables read-only sync
//! and upstream has both checks.

use alloy_consensus::{BlockHeader, TxReceipt, transaction::TxHashRef};
use alloy_eip7928::bal::Bal;
use alloy_primitives::{Address, B256, U256};
use clap::Parser;
use eyre::WrapErr;
use reth_chainspec::{EthChainSpec, EthereumHardforks, Hardforks};
use reth_cli::chainspec::ChainSpecParser;
use reth_cli_commands::common::{
    AccessRights, CliComponentsBuilder, CliNodeComponents, CliNodeTypes, Environment,
    EnvironmentArgs,
};
use reth_cli_util::cancellation::CancellationToken;
use reth_concurrency::sync::thread;
use reth_consensus::FullConsensus;
use reth_evm::{ConfigureEvm, database::StateProviderDatabase, execute::Executor};
use reth_node_core::args::JitArgs;
use reth_primitives_traits::{Account, BlockBody, GotExpected, format_gas_throughput};
use reth_provider::{
    BlockHashReader, BlockNumReader, BlockReader, ChainSpecProvider, DatabaseProviderFactory,
    ReceiptProvider, StaticFileProviderFactory, TransactionVariant, providers::BlockchainProvider,
};
use reth_stages::stages::calculate_gas_used_from_headers;
use reth_storage_api::{ChangeSetReader, DBProvider, StateProvider, StorageChangeSetReader};
use reth_trie::bundle_state::{AccountInfoRevert, BundleState, RevertToSlot};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::mpsc, task::JoinSet};
use tracing::*;

/// `reth re-execute` command
///
/// Re-execute blocks in parallel to verify historical sync correctness.
#[derive(Debug, Parser)]
pub struct Command<C: ChainSpecParser> {
    #[command(flatten)]
    env: EnvironmentArgs<C>,

    /// The height to start at.
    #[arg(long, default_value = "1", value_parser = clap::value_parser!(u64).range(1..))]
    from: u64,

    /// The height to end at. Defaults to the latest block.
    #[arg(long)]
    to: Option<u64>,

    /// Number of tasks to run in parallel. Defaults to the number of available CPUs.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    num_tasks: Option<u64>,

    /// Number of blocks each worker processes before grabbing the next chunk.
    #[arg(long, default_value = "5000", value_parser = clap::value_parser!(u64).range(1..))]
    blocks_per_chunk: u64,

    /// Continues with execution when an invalid block is encountered and collects these blocks.
    #[arg(long)]
    skip_invalid_blocks: bool,

    /// EVM JIT settings.
    #[command(flatten)]
    pub jit: JitArgs,
}

impl<C: ChainSpecParser> Command<C> {
    /// Returns the underlying chain being used to run this command
    pub fn chain_spec(&self) -> Option<&Arc<C::ChainSpec>> {
        Some(&self.env.chain)
    }
}

impl<C: ChainSpecParser<ChainSpec: EthChainSpec + Hardforks + EthereumHardforks>> Command<C> {
    /// Execute `re-execute` command
    pub async fn execute<N>(
        mut self,
        components: impl CliComponentsBuilder<N>,
        runtime: reth_tasks::Runtime,
    ) -> eyre::Result<()>
    where
        N: CliNodeTypes<ChainSpec = C::ChainSpec>,
    {
        // Default to 4GB RocksDB block cache for re-execute unless explicitly set.
        if self.env.db.rocksdb_block_cache_size.is_none() {
            self.env.db.rocksdb_block_cache_size = Some(4 << 30);
        }

        let Environment { provider_factory, .. } = self.env.init::<N>(AccessRights::RO, runtime)?;
        // [MANTLE] Re-sync the static file index and the RocksDB secondary whenever a provider is
        // opened, after its MDBX transaction, so the head that transaction sees is always indexed.
        let provider_factory = provider_factory.with_read_only_sync(false);

        let components = components(provider_factory.chain_spec());

        let min_block = self.from;
        let best_block = DatabaseProviderFactory::database_provider_ro(&provider_factory)?
            .best_block_number()?;
        let mut max_block = best_block;
        if let Some(to) = self.to {
            if to > best_block {
                warn!(
                    requested = to,
                    best_block,
                    "Requested --to is beyond available chain head; clamping to best block"
                );
            } else {
                max_block = to;
            }
        };

        if min_block > max_block {
            eyre::bail!("--from ({min_block}) is beyond --to ({max_block}), nothing to re-execute");
        }

        let num_tasks = self.num_tasks.unwrap_or_else(|| {
            thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(10)
        });

        let total_gas = calculate_gas_used_from_headers(
            &provider_factory.static_file_provider(),
            min_block..=max_block,
        )?;

        let skip_invalid_blocks = self.skip_invalid_blocks;
        let blocks_per_chunk = self.blocks_per_chunk;
        let (stats_tx, mut stats_rx) = mpsc::unbounded_channel();
        let (info_tx, mut info_rx) = mpsc::unbounded_channel();
        let cancellation = CancellationToken::new();
        let _guard = cancellation.drop_guard();

        // Shared counter for work stealing: workers atomically grab the next chunk of blocks.
        let next_block = Arc::new(AtomicU64::new(min_block));

        let mut tasks = JoinSet::new();
        for _ in 0..num_tasks {
            let provider_factory = provider_factory.clone();
            let evm_config = components.evm_config().clone();
            let consensus = components.consensus().clone();
            let stats_tx = stats_tx.clone();
            let info_tx = info_tx.clone();
            let cancellation = cancellation.clone();
            let next_block = Arc::clone(&next_block);
            tasks.spawn_blocking(move || {
                let evm_config = evm_config.with_jit_support();
                let executor_lifetime = Duration::from_secs(600);
                let provider = provider_factory.database_provider_ro()?.disable_long_read_transaction_safety();
                let state_provider_factory = BlockchainProvider::new(provider_factory.clone())?;
                // Reused across blocks for BAL hash encoding.
                let mut bal_buf = Vec::new();

                // [MANTLE] The state after a block: executed from by `db_at`, and the reference for
                // a bundle's final values in `verify_bundle_against_state`.
                let state_at = |block_number: u64| {
                    let provider = state_provider_factory.long_read_consistent_provider()?;
                    let hash = provider.block_hash(block_number)?.ok_or_else(|| {
                        eyre::eyre!("hash for block {block_number} not found in the database")
                    })?;
                    eyre::Ok(provider.state_by_hash(hash, false)?)
                };
                let db_at = |block_number: u64| {
                    eyre::Ok(StateProviderDatabase(state_at(block_number)?.into_evm_state_provider()))
                };

                loop {
                    if cancellation.is_cancelled() {
                        break;
                    }

                    // Atomically grab the next chunk of blocks.
                    let chunk_start =
                        next_block.fetch_add(blocks_per_chunk, Ordering::Relaxed);
                    if chunk_start > max_block {
                        break;
                    }
                    let chunk_end = (chunk_start + blocks_per_chunk).min(max_block + 1);

                    let mut executor = evm_config.batch_executor(db_at(chunk_start - 1)?);
                    let mut executor_created = Instant::now();

                    'blocks: for block in chunk_start..chunk_end {
                        if cancellation.is_cancelled() {
                            break;
                        }

                        let block = provider_factory
                            .recovered_block(block.into(), TransactionVariant::NoHash)?
                            .ok_or_else(|| eyre::eyre!("block {block} not found in the database"))?;

                        let result = match executor.execute_one(&block) {
                            Ok(result) => result,
                            Err(err) => {
                                if skip_invalid_blocks {
                                    executor =
                                        evm_config.batch_executor(db_at(block.number())?);
                                    let _ =
                                        info_tx.send((block, eyre::Report::new(err)));
                                    continue
                                }
                                return Err(err.into())
                            }
                        };

                        let bal_hash = executor
                            .take_bal()
                            .map(|bal| Bal::from(bal).compute_hash_with_buf(&mut bal_buf));

                        // [MANTLE] Compare the receipts with the database's on every block, not only
                        // when validation fails: Mantle's receipts root leaves out a deposit's nonce
                        // and receipt version, so a receipt can differ under a matching root.
                        let correct_receipts = provider_factory
                            .receipts_by_block(block.number().into())?
                            .ok_or_else(|| {
                                eyre::eyre!(
                                    "receipts for block {} not found in the database",
                                    block.number()
                                )
                            })?;
                        let validation = consensus
                            .validate_block_post_execution(&block, &result, None, bal_hash)
                            .map_err(eyre::Report::new)
                            .and_then(|()| {
                                eyre::ensure!(
                                    result.receipts == correct_receipts,
                                    "receipts differ from the database's"
                                );
                                Ok(())
                            });
                        if let Err(err) = validation.wrap_err_with(|| {
                            format!("Failed to validate block {} {}", block.number(), block.hash())
                        }) {
                            for (i, (receipt, correct_receipt)) in
                                result.receipts.iter().zip(correct_receipts.iter()).enumerate()
                            {
                                if receipt != correct_receipt {
                                    let tx_hash =
                                        block.body().transactions()[i].tx_hash();
                                    error!(
                                        ?receipt,
                                        ?correct_receipt,
                                        index = i,
                                        ?tx_hash,
                                        "Invalid receipt"
                                    );
                                    let expected_gas_used =
                                        correct_receipt.cumulative_gas_used() -
                                            if i == 0 {
                                                0
                                            } else {
                                                correct_receipts[i - 1]
                                                    .cumulative_gas_used()
                                            };
                                    let got_gas_used = receipt.cumulative_gas_used() -
                                        if i == 0 {
                                            0
                                        } else {
                                            result.receipts[i - 1].cumulative_gas_used()
                                        };
                                    if got_gas_used != expected_gas_used {
                                        let mismatch = GotExpected {
                                            expected: expected_gas_used,
                                            got: got_gas_used,
                                        };

                                        error!(number=?block.number(), ?mismatch, "Gas usage mismatch");
                                        if skip_invalid_blocks {
                                            executor = evm_config
                                                .batch_executor(db_at(block.number())?);
                                            let _ = info_tx.send((block, err));
                                            continue 'blocks;
                                        }
                                        return Err(err);
                                    }
                                } else {
                                    continue;
                                }
                            }

                            if skip_invalid_blocks {
                                executor =
                                    evm_config.batch_executor(db_at(block.number())?);
                                let _ = info_tx.send((block, err));
                                continue 'blocks;
                            }
                            return Err(err);
                        }
                        let _ = stats_tx.send((block.number(), block.gas_used()));

                        // Reset DB once in a while to avoid OOM or read tx timeouts
                        if executor.size_hint() > 5_000_000 ||
                            executor_created.elapsed() > executor_lifetime
                        {
                            let last_block = block.number();
                            let old_executor = std::mem::replace(
                                &mut executor,
                                evm_config.batch_executor(db_at(last_block)?),
                            );
                            let bundle = old_executor.into_state();
                            verify_bundle_against_changesets(
                                &provider,
                                &bundle,
                                last_block,
                            )?;
                            verify_bundle_against_state(&*state_at(last_block)?, &bundle, last_block)?;
                            executor_created = Instant::now();
                        }
                    }

                    // Full verification at chunk end for remaining unverified blocks
                    let bundle = executor.into_state();
                    verify_bundle_against_changesets(
                        &provider,
                        &bundle,
                        chunk_end - 1,
                    )?;
                    verify_bundle_against_state(&*state_at(chunk_end - 1)?, &bundle, chunk_end - 1)?;
                }

                eyre::Ok(())
            });
        }

        let instant = Instant::now();
        let mut total_executed_blocks = 0;
        let mut total_executed_gas = 0;
        let mut latest_executed_block = None;

        let mut last_logged_gas = 0;
        let mut last_logged_blocks = 0;
        let mut last_logged_time = Instant::now();
        let mut invalid_blocks = Vec::new();

        let mut interval = tokio::time::interval(Duration::from_secs(10));

        loop {
            tokio::select! {
                Some((block_number, gas_used)) = stats_rx.recv() => {
                    total_executed_blocks += 1;
                    total_executed_gas += gas_used;
                    latest_executed_block =
                        Some(latest_executed_block.unwrap_or(block_number).max(block_number));
                }
                Some((block, err)) = info_rx.recv() => {
                    error!(?err, block=?block.num_hash(), "Invalid block");
                    invalid_blocks.push(block.num_hash());
                }
                result = tasks.join_next() => {
                    let Some(result) = result else { break };
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => return Err(err.wrap_err("Re-execution failed")),
                        Err(err) => {
                            return Err(eyre::Report::new(err).wrap_err("Re-execution failed"))
                        }
                    }
                }
                _ = interval.tick() => {
                    let blocks_executed = total_executed_blocks - last_logged_blocks;
                    let gas_executed = total_executed_gas - last_logged_gas;

                    if blocks_executed > 0 {
                        let progress = 100.0 * total_executed_gas as f64 / total_gas as f64;
                        info!(
                            throughput=?format_gas_throughput(gas_executed, last_logged_time.elapsed()),
                            progress=format!("{progress:.2}%"),
                            ?latest_executed_block,
                            "Executed {blocks_executed} blocks"
                        );
                    }

                    last_logged_blocks = total_executed_blocks;
                    last_logged_gas = total_executed_gas;
                    last_logged_time = Instant::now();
                }
            }
        }

        if invalid_blocks.is_empty() {
            info!(
                start_block = min_block,
                end_block = max_block,
                %total_executed_blocks,
                ?latest_executed_block,
                throughput=?format_gas_throughput(total_executed_gas, instant.elapsed()),
                "Re-executed successfully"
            );
        } else {
            info!(
                start_block = min_block,
                end_block = max_block,
                %total_executed_blocks,
                ?latest_executed_block,
                invalid_block_count = invalid_blocks.len(),
                ?invalid_blocks,
                throughput=?format_gas_throughput(total_executed_gas, instant.elapsed()),
                "Re-executed with invalid blocks"
            );
        }

        Ok(())
    }
}

/// Verifies reverts against database changesets.
///
/// For each block, reverts must match changeset entries exactly. No extra slots/accounts
/// in reverts for non-destroyed accounts. Destroyed accounts may have extra changeset slots
/// (from DB storage wipe) absent from reverts.
fn verify_bundle_against_changesets<P>(
    provider: &P,
    bundle: &BundleState,
    last_block: u64,
) -> eyre::Result<()>
where
    P: ChangeSetReader + StorageChangeSetReader,
{
    // Verify reverts against changesets per block
    for (i, block_reverts) in bundle.reverts.iter().rev().enumerate() {
        let block_number = last_block - i as u64;

        let mut cs_accounts: HashMap<Address, Option<Account>> = provider
            .account_block_changeset(block_number)?
            .into_iter()
            .map(|cs| (cs.address, cs.info))
            .collect();

        let mut cs_storage: HashMap<Address, HashMap<B256, U256>> = HashMap::new();
        for (bna, entry) in provider.storage_changeset(block_number)? {
            cs_storage.entry(bna.address()).or_default().insert(entry.key, entry.value);
        }

        for (addr, revert) in block_reverts {
            // Verify account info
            match &revert.account {
                AccountInfoRevert::DoNothing => {
                    eyre::ensure!(
                        !cs_accounts.contains_key(addr),
                        "Block {block_number}: account {addr} in changeset but revert is DoNothing",
                    );
                }
                AccountInfoRevert::DeleteIt => {
                    let cs_info = cs_accounts.remove(addr).ok_or_else(|| {
                        eyre::eyre!("Block {block_number}: account {addr} revert is DeleteIt but not in changeset")
                    })?;
                    eyre::ensure!(
                        cs_info.is_none(),
                        "Block {block_number}: account {addr} revert is DeleteIt but changeset has {cs_info:?}",
                    );
                }
                AccountInfoRevert::RevertTo(info) => {
                    let cs_info = cs_accounts.remove(addr).ok_or_else(|| {
                        eyre::eyre!("Block {block_number}: account {addr} revert is RevertTo but not in changeset")
                    })?;
                    let revert_acct = Some(Account::from(info));
                    eyre::ensure!(
                        revert_acct == cs_info,
                        "Block {block_number}: account {addr} info mismatch: revert={revert_acct:?} cs={cs_info:?}",
                    );
                }
            }

            // Verify storage slots — remove matched changeset entries as we go
            let mut cs_slots = cs_storage.get_mut(addr);
            for (slot_key, revert_slot) in &revert.storage {
                let b256_key = B256::from(*slot_key);
                let cs_value = cs_slots.as_mut().and_then(|s| s.remove(&b256_key));
                match (revert_slot, cs_value) {
                    // When a contract is selfdestructed and re-created at the same address
                    // within the same block, revm marks slots touched by the new contract
                    // as `Destroyed` and never reads the original DB value, so
                    // `to_previous_value()` would resolve to zero, which might be wrong.
                    (RevertToSlot::Destroyed, _) => {}
                    (RevertToSlot::Some(prev), Some(cs_value)) => eyre::ensure!(
                        *prev == cs_value,
                        "Block {block_number}: {addr} slot {b256_key} mismatch: \
                         revert={prev} cs={cs_value}",
                    ),
                    (RevertToSlot::Some(_), None) => eyre::ensure!(
                        revert.wipe_storage,
                        "Block {block_number}: {addr} slot {b256_key} in reverts but not in changeset",
                    ),
                }
            }

            // Any remaining cs_storage slots for this address must be from a destroyed account
            if let Some(remaining) = cs_slots.filter(|s| !s.is_empty()) {
                eyre::ensure!(
                    revert.wipe_storage,
                    "Block {block_number}: {addr} has {} unmatched storage slots in changeset",
                    remaining.len(),
                );
            }
        }

        // Any remaining cs_accounts entries had no corresponding revert
        if let Some(addr) = cs_accounts.keys().next() {
            eyre::bail!("Block {block_number}: account {addr} in changeset but not in reverts");
        }
    }

    Ok(())
}

/// `[MANTLE]` Verifies the final value of every account and storage slot in `bundle` against
/// `state`, the database's state after `last_block`, the bundle's last block.
///
/// [`verify_bundle_against_changesets`] compares the value each block found before it wrote, so a
/// wrong write shows only when a later block of the same bundle touches the account or slot again,
/// and the last write of each is never compared. Together the two compare every value the blocks
/// wrote with the state the node checked against the headers' state roots when it synced. A
/// mismatch names the last block of the bundle that wrote the value, the block a run starting from
/// the database's state reproduces it from.
fn verify_bundle_against_state<P: StateProvider + ?Sized>(
    state: &P,
    bundle: &BundleState,
    last_block: u64,
) -> eyre::Result<()> {
    for (addr, account) in &bundle.state {
        let ours = account.info.as_ref().map(Account::from);
        let db = state.basic_account(addr)?;
        if ours != db {
            let block = last_writer(bundle, last_block, addr, None);
            eyre::bail!(
                "Block {block}: account {addr} ends as {ours:?} but the database has {db:?} after block {last_block}",
            );
        }
        for (key, slot) in &account.storage {
            let db = state.storage(*addr, B256::from(*key))?.unwrap_or_default();
            if slot.present_value != db {
                let block = last_writer(bundle, last_block, addr, Some(*key));
                eyre::bail!(
                    "Block {block}: {addr} slot {} ends as {} but the database has {db} after block {last_block}",
                    B256::from(*key),
                    slot.present_value,
                );
            }
        }
    }

    Ok(())
}

/// `[MANTLE]` The last block of `bundle` that changed the account `addr`, or its slot `key`: the
/// last one whose reverts hold it, counting back from `last_block`. `last_block` if none does.
fn last_writer(bundle: &BundleState, last_block: u64, addr: &Address, key: Option<U256>) -> u64 {
    bundle
        .reverts
        .iter()
        .rev()
        .position(|reverts| {
            reverts.iter().any(|(a, revert)| {
                a == addr &&
                    key.map_or(!matches!(revert.account, AccountInfoRevert::DoNothing), |key| {
                        revert.storage.contains_key(&key)
                    })
            })
        })
        .map_or(last_block, |i| last_block - i as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use evm2::evm::AccountInfo;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};

    const ADDR: Address = address!("0x00000000000000000000000000000000000000a1");
    const SLOT: U256 = U256::from_limbs([1, 0, 0, 0]);

    /// Blocks 9 and 10: block 9 creates `ADDR` with a balance of 7 and sets its slot 1 to 5, and
    /// block 10 does not touch it.
    fn bundle() -> BundleState {
        let info = AccountInfo { balance: U256::from(7), ..Default::default() };
        let storage =
            alloy_primitives::map::HashMap::from_iter([(SLOT, (U256::ZERO, U256::from(5)))]);
        BundleState::new(
            [(ADDR, None, Some(info), storage)],
            [vec![(ADDR, Some(None), vec![(SLOT, U256::ZERO)])], vec![]],
            [],
        )
    }

    fn db(balance: u64, slot: u64) -> MockEthProvider {
        let db = MockEthProvider::default();
        let storage = [(B256::from(SLOT), U256::from(slot))];
        db.add_account(ADDR, ExtendedAccount::new(0, U256::from(balance)).extend_storage(storage));
        db
    }

    #[test]
    fn final_state_that_the_database_holds_verifies() {
        verify_bundle_against_state(&db(7, 5), &bundle(), 10).unwrap();
    }

    #[test]
    fn final_account_mismatch_names_the_block_that_wrote_it() {
        let err = verify_bundle_against_state(&db(8, 5), &bundle(), 10).unwrap_err().to_string();
        assert!(err.starts_with("Block 9: account"), "{err}");
    }

    #[test]
    fn final_slot_mismatch_names_the_block_that_wrote_it() {
        let err = verify_bundle_against_state(&db(7, 6), &bundle(), 10).unwrap_err().to_string();
        assert!(err.starts_with("Block 9: ") && err.contains(" slot "), "{err}");
    }
}
