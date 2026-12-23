# evm2 migration skeleton (`dev/eip-8141`)

`dev/eip-8141` is cut from `mantle-v1.8.0-rc2` (identical to `dev/amsterdam` at `97b6f94a33`). It is the
shared development base for moving the Mantle node from revm to evm2. The goal of the skeleton is that
everyone builds on the same tree; unit-test failures are expected until the Mantle execution rules are
ported.

## Pins

| What | Source |
|-|-|
| reth crates | `paradigmxyz/reth` tag `v2.12.1` (2026-12-08) |
| reth-core crates (`reth-codecs`, `reth-primitives-traits`, `reth-rpc-traits`, `reth-zstd-compressors`) | crates.io `0.9.0`, as reth v2.12.1 pins |
| evm2, evm2-inspectors | crates.io `1.0.0`, as reth v2.12.1 pins |
| `op-reth/` | `ethereum-optimism/optimism#24591` head `af8db35f` (op-reth on evm2), copied over the rc2 tree |
| op-evm2 | `mantle-xyz/mantle-v2` branch `dev/eip-8141`, vendored from `ethereum-optimism/optimism#24540` head `63b1867c` and ported to evm2 1.0 |
| op-alloy, alloy-op-hardforks, op-revm, alloy-op-evm | `mantle-xyz/mantle-v2` branch `dev/eip-8141` |
| alloy | `2.7.0`, as reth v2.12.1 pins |
| Rust | `1.100`, the MSRV of reth v2.12.1 and evm2 1.0 |

## Dropped from rc2, to be ported

1. **Mantle edits to `op-reth/`**, listed in [MANTLE_CHANGES.md §2](../MANTLE_CHANGES.md#2-edits-to-op-reth).
   `rc2-op-reth-mantle-edits.patch` is the diff of rc2's `op-reth/` against OP's `op-reth/v2.11.0`
   (`f3c48c1`), the tree rc2 vendored; it leaves out `tests/` directories.
2. **`patches/`** (16 crates, removed with their `[patch]` entries). The upstream fixes it carried
   are all in v2.12.1. Its four Mantle-only changes need porting, one of them into
   `reth-rpc-convert`, where reth v2.12 moved alloy-evm's `CallFees`:
   [MANTLE_CHANGES.md §3](../MANTLE_CHANGES.md#3-patched-reth-crates).
3. **Mantle execution rules**: ported to op-evm2, from Arsia on (mantle-v2 `rust/MANTLE_CHANGES.md`
   §3.15). They came from mantle-v2's `rust/op-revm`
   (`handler.rs`, `l1block.rs`, `transaction/bvm_eth.rs`, `spec.rs`, `precompiles.rs`) and
   `rust/alloy-op-evm` (`env.rs`, `block/mod.rs`, `block/hoodi_bvm_upgrade.rs`), not from the revm fork:
   `mantle-xyz/revm` `v120-mantle.1` differs from upstream v120 in three source files (`result.rs`,
   `gas.rs`, `alloydb.rs`), none of which changes execution results.
4. **`mantle-xyz/revm-inspectors` `v0.44.3-mantle.1`**: to be compared against evm2-inspectors
   ([MANTLE_CHANGES.md §5](../MANTLE_CHANGES.md#5-forks)).

## Build status

`cargo check` with Rust 1.100:

| Crates | Status |
|-|-|
| op-evm2 (mantle-v2) | passes, with its tests against Mantle's op-revm and alloy-op-evm; mantle-v2's `rust-op-evm2` check runs them on every PR |
| op-reth: every crate and the `op-reth` binary | passes |
| mantle-reth: chainspec, flashblocks-types, eth-api, ws-proxy | passes |
| mantle-reth-flashblocks | 41 errors: its execution code still uses the revm `Evm` API (`DB`/`Tx`/`HaltReason` associated types, `db_mut`, `CacheDB` helpers, `op_revm::L1BlockInfo`, `reth_revm`) |
| mantle-reth: rpc-ext, preconf | blocked by flashblocks. With the crates they depend on stubbed (12-23): rpc-ext has about 20 errors, most in `debug_trace.rs`; preconf has 16 in a first pass, all in block building (`apply.rs`, `builder/`) |
| mantle-reth-cli | blocked by those three. With them stubbed it compiles and passes its tests |
| mantle-reth-integration-tests | removed from the workspace: it needs jsonrpsee HTTP/WS clients, which reth v2.12's in-tree jsonrpsee no longer ships. Planned: this crate alone takes crates.io jsonrpsee `=0.26.2`, which `[patch]` does not replace, once the four crates above it compile |

## What changed to build op-reth on reth v2.12.1

- reth v2.12 vendors a server-only jsonrpsee 0.26.1. The workspace and `[patch.crates-io]` point
  jsonrpsee at it; RPC impls lost `#[async_trait]`, and `RpcServiceT` impls lost the response
  associated types.
- reth v2.12 removed the unsorted `TrieInput`. `reth-optimism-trie` vendors the v2.11.0 type in
  `trie_input.rs` and adapts to the new `StateRootProvider` / `StateProofProvider`
  signatures.
- The RPC memory overlay (`reth-optimism-rpc`) refuses `proof` and `witness` while blocks are only in
  memory, because the new interfaces cannot carry the overlay
  ([MANTLE_CHANGES.md §2](../MANTLE_CHANGES.md#2-edits-to-op-reth)).
- `CanonicalInMemoryState::empty` is gone; the no-op provider builds an empty state through
  `CanonicalInMemoryStateWriter`.
- `convert_payload_to_block` returns an `Arc`; receipt conversion takes a recovered block.
- `reth-optimism-chainspec` needs `res/superchain-configs.tar`. It is generated from
  superchain-registry `bfeb4b01` (the commit #24591 pins) and committed, as rc2 did.
- Mantle has no interop fork: the pool builder no longer asks the chain spec about interop.

## Working rules

- Changes reach `dev/eip-8141` through reviewed PRs, not direct pushes, so parallel work does not
  collide.
- A PR that ports, adds or drops a Mantle change updates [MANTLE_CHANGES.md](../MANTLE_CHANGES.md).
- Mark temporary code with `EVM2-TODO`. None may remain in a release candidate.
- Change a pin only together with the table above.
- Merge into `dev/amsterdam` only through a reviewed PR once the agreed gate is met.
