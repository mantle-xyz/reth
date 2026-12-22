//! `[MANTLE]` The L1 data fee of Mantle's receipts: the token ratio that each transaction of a
//! block paid it with, and its formula before Arsia.
//!
//! The ratio is in neither the L1 info calldata nor the stored receipts. It is the `GasOracle`
//! state before the transaction, so it is rebuilt from the state before the block and the
//! `TokenRatioUpdated` events of the block. A transaction that updates the ratio still pays the old
//! one, as in op-geth (`core/state_processor.go`, `ApplyTransactionWithEVM`).

use alloy_primitives::{B256, Log, U256, b256};
use op_evm2::{
    L1BlockInfo, OpSpecId,
    constants::{GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT},
};
use parking_lot::Mutex;
use reth_storage_api::{
    StateProviderFactory,
    errors::{ProviderError, ProviderResult},
};
use schnellru::{ByLength, LruMap};
use std::{fmt, sync::Arc};

/// The first topic of `GasOracle`'s
/// `TokenRatioUpdated(uint256 indexed previousTokenRatio, uint256 indexed newTokenRatio)`.
pub(super) const TOKEN_RATIO_UPDATED: B256 =
    b256!("5d6ae9db2d6725497bed0302a8212c0db5fdb3bd7d14f188a83b5589089caafd");

/// The number of blocks whose ratios are kept.
const MAX_CACHED_BLOCKS: u32 = 1024;

/// The token ratios of a block: the index of the first transaction that pays each ratio. Most
/// blocks have a single entry, because the ratio changes rarely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TokenRatios(Vec<(usize, U256)>);

impl TokenRatios {
    /// The ratios of a block that starts with the ratio `initial` and whose transactions emit
    /// `logs`, in order.
    pub(super) fn new<'a>(initial: U256, logs: impl IntoIterator<Item = &'a [Log]>) -> Self {
        let mut ratios = vec![(0, initial)];
        for (index, logs) in logs.into_iter().enumerate() {
            if let Some(ratio) = logs.iter().rev().find_map(updated_ratio) {
                ratios.push((index + 1, ratio));
            }
        }
        Self(ratios)
    }

    /// The ratio that the transaction at `index` pays.
    pub(super) fn before_tx(&self, index: usize) -> U256 {
        let after = self.0.partition_point(|(first, _)| *first <= index);
        self.0[after - 1].1
    }
}

/// The new ratio, if `log` is `GasOracle`'s `TokenRatioUpdated`.
fn updated_ratio(log: &Log) -> Option<U256> {
    let is_update =
        log.address == GAS_ORACLE_CONTRACT && log.topics().first() == Some(&TOKEN_RATIO_UPDATED);
    is_update.then(|| log.topics().get(2)).flatten().map(|ratio| (*ratio).into())
}

/// The L1 data fee and the L1 gas of a transaction with the encoding `raw_tx` in a block before
/// Arsia: Bedrock's fee, times the token ratio before the division.
///
/// op-evm2 has only the rules from Arsia. It takes a block from Skadi as Isthmus, with Fjord's fee.
/// A node does not execute these blocks, but one with the state import of mainnet serves them.
pub(super) fn l1_fee_before_arsia(info: &L1BlockInfo, raw_tx: &[u8]) -> (U256, U256) {
    let info = L1BlockInfo {
        l1_base_fee: info.l1_base_fee.saturating_mul(info.token_ratio),
        ..info.clone()
    };
    let fee = info.calculate_tx_l1_cost(raw_tx, OpSpecId::REGOLITH);
    (fee, info.data_gas(raw_tx, OpSpecId::REGOLITH))
}

/// The token ratio in the state of the block `hash`, or `None` if this node pruned that state.
pub(super) fn ratio_after_block(
    provider: &impl StateProviderFactory,
    hash: B256,
) -> ProviderResult<Option<U256>> {
    let read = provider
        .state_by_block_hash(hash)
        .and_then(|state| state.storage(GAS_ORACLE_CONTRACT, TOKEN_RATIO_SLOT.into()));
    known_unless_pruned(read)
}

/// An unset slot is a zero ratio, as in the EVM. Only pruned state makes the ratio unknown: other
/// errors must not turn into a receipt with a wrong fee.
pub(super) fn known_unless_pruned(
    read: ProviderResult<Option<U256>>,
) -> ProviderResult<Option<U256>> {
    match read {
        Ok(ratio) => Ok(Some(ratio.unwrap_or_default())),
        Err(ProviderError::StateAtBlockPruned(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// The ratios of recent blocks by block hash. A request for a single receipt would otherwise load
/// all receipts of the block each time.
#[derive(Clone)]
pub(super) struct TokenRatioCache(Arc<Mutex<LruMap<B256, Arc<TokenRatios>, ByLength>>>);

impl TokenRatioCache {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(LruMap::new(ByLength::new(MAX_CACHED_BLOCKS)))))
    }

    pub(super) fn get(&self, block: B256) -> Option<Arc<TokenRatios>> {
        self.0.lock().get(&block).cloned()
    }

    pub(super) fn insert(&self, block: B256, ratios: Arc<TokenRatios>) {
        self.0.lock().insert(block, ratios);
    }
}

impl fmt::Debug for TokenRatioCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRatioCache").finish_non_exhaustive()
    }
}
