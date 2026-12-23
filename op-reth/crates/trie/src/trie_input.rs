//! `[MANTLE]` The unsorted trie input that reth removed in v2.12.
//!
//! Vendored from `reth-trie-common` v2.11.0 (`crates/trie/common/src/input.rs`): the proofs storage
//! is OP's and still built on it, while reth v2.12.1 only has [`TrieInputSorted`]. Drop this module
//! when a re-sync brings OP's own port of the proofs storage.

use std::sync::Arc;
use reth_trie_common::{
    prefix_set::TriePrefixSetsMut, updates::TrieUpdates, HashedPostState, TrieInputSorted,
};

/// Inputs for trie-related computations.
#[derive(Default, Debug, Clone)]
pub struct TrieInput {
    /// The collection of cached in-memory intermediate trie nodes that can be reused for
    /// computation.
    pub nodes: TrieUpdates,
    /// The in-memory overlay hashed state.
    pub state: HashedPostState,
    /// The collection of prefix sets for the computation. Since the prefix sets _always_
    /// invalidate the in-memory nodes, not all keys from `self.state` might be present here, if we
    /// have cached nodes for them.
    pub prefix_sets: TriePrefixSetsMut,
}

impl TrieInput {
    /// Create new trie input from in-memory state. The prefix sets will be constructed and set
    /// automatically.
    pub fn from_state(state: HashedPostState) -> Self {
        let prefix_sets = state.construct_prefix_sets();
        Self { nodes: TrieUpdates::default(), state, prefix_sets }
    }

    /// Create unsorted trie input from the sorted input reth v2.12 passes to providers.
    pub fn from_sorted(input: TrieInputSorted) -> Self {
        let mut nodes = TrieUpdates::default();
        nodes.extend_from_sorted(&input.nodes);
        Self { nodes, state: Arc::unwrap_or_clone(input.state).into(), prefix_sets: input.prefix_sets }
    }

    /// Converts into the sorted input reth v2.12 providers take.
    pub fn into_sorted(self) -> TrieInputSorted {
        TrieInputSorted::new(
            Arc::new(self.nodes.into_sorted()),
            Arc::new(self.state.into_sorted()),
            self.prefix_sets,
        )
    }

    /// Prepend another trie input to the current one.
    pub fn prepend_self(&mut self, mut other: Self) {
        core::mem::swap(&mut self.nodes, &mut other.nodes);
        self.nodes.extend(other.nodes);
        core::mem::swap(&mut self.state, &mut other.state);
        self.state.extend(other.state);
        // No need to swap prefix sets, as they will be sorted and deduplicated.
        self.prefix_sets.extend(other.prefix_sets);
    }

    /// Append state to the input and extend the prefix sets.
    pub fn append(&mut self, state: HashedPostState) {
        self.prefix_sets.extend(state.construct_prefix_sets());
        self.state.extend(state);
    }

    /// This method clears the trie input nodes, state, and prefix sets.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.state.clear();
        self.prefix_sets.clear();
    }
}
