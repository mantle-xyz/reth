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

1. **Mantle edits to `op-reth/`** (49 paths). `rc2-op-reth-mantle-edits.patch` is the diff of rc2's
   `op-reth/` against OP's `op-reth/v2.11.0` (`f3c48c1`), the tree rc2 vendored.
2. **`patches/`** (16 crates, removed with their `[patch]` entries). Most entries are upstream picks
   that predate v2.12.1 and only need checking. The Mantle-specific ones need porting:

   | Crate | Carried |
   |-|-|
   | reth-cli-commands | reth#28067 #28269 |
   | reth-db | reth#28064 #28405 |
   | reth-db-api | reth#28067 |
   | reth-db-common | reth#28053 |
   | reth-nippy-jar | reth#28405 #28468 |
   | reth-node-builder | reth#28067 #28510 |
   | reth-provider | reth#28053 #28064 #28067 #28405 #28481; **Mantle: hashed-only snapshot exec-read fallback** |
   | reth-rpc | reth#28510 #28616 #28690; **Mantle: JS tracer timeout on `debug_traceBlock*`** |
   | reth-rpc-eth-api | reth#28091 #28510 #28690 |
   | reth-rpc-eth-types | reth#28091 #28243 #28312 #28390 #28510 |
   | reth-stages, reth-stages-api, reth-storage-api | reth#28067 |
   | reth-transaction-pool | reth#28358; **Mantle: `PoolTransaction::extra_balance_cost` hook, pruned-gap pending fix (#267)** |
   | reth-trie-common | reth#28091 |
   | alloy-evm | alloy-rs/evm#444; reth v2.12.1 no longer depends on alloy-evm |

3. **Mantle execution rules**, to be ported to op-evm2. They live in mantle-v2's `rust/op-revm`
   (`handler.rs`, `l1block.rs`, `transaction/bvm_eth.rs`, `spec.rs`, `precompiles.rs`) and
   `rust/alloy-op-evm` (`env.rs`, `block/mod.rs`, `block/hoodi_bvm_upgrade.rs`). Not in the revm fork:
   `mantle-xyz/revm` `v120-mantle.1` differs from upstream v120 in three source files (`result.rs`,
   `gas.rs`, `alloydb.rs`), none of which changes execution results. `rust/MANTLE_CHANGES.md` §2.1,
   §2.5 and §3.7b in mantle-v2 still describe the older fork and are out of date.
4. **`mantle-xyz/revm-inspectors` `v0.44.3-mantle.1`**: to be compared against evm2-inspectors.

## Build status

`cargo check` with Rust 1.100:

| Crates | Status |
|-|-|
| op-evm2 (mantle-v2) | library passes; its tests do not compile: they are written against upstream op-revm (no BVM_ETH deposit fields, a 3-argument `operator_fee_charge`, `encoded_tx_da_footprint`) and map only upstream's OP forks, not Arsia. They need porting before they can compare op-evm2 with Mantle's op-revm |
| op-reth: every crate and the `op-reth` binary | passes |
| mantle-reth: chainspec, flashblocks-types, eth-api, ws-proxy | passes |
| mantle-reth-flashblocks | 41 errors: its execution code still uses the revm `Evm` API (`DB`/`Tx`/`HaltReason` associated types, `db_mut`, `CacheDB` helpers, `op_revm::L1BlockInfo`, `reth_revm`) |
| mantle-reth: preconf, rpc-ext, cli | not reached yet; they depend on flashblocks |
| mantle-reth-integration-tests | removed from the workspace: it needs jsonrpsee HTTP/WS clients, which reth v2.12's in-tree jsonrpsee no longer ships |

## What changed to build op-reth on reth v2.12.1

- reth v2.12 vendors a server-only jsonrpsee 0.26.1. The workspace and `[patch.crates-io]` point
  jsonrpsee at it; RPC impls lost `#[async_trait]`, and `RpcServiceT` impls lost the response
  associated types.
- reth v2.12 removed the unsorted `TrieInput`. `reth-optimism-trie` vendors the v2.11.0 type in
  `trie_input.rs` (EVM2-TODO) and adapts to the new `StateRootProvider` / `StateProofProvider`
  signatures.
- The RPC memory overlay (`reth-optimism-rpc`) refuses `proof` and `witness` while blocks are only in
  memory, because the new interfaces cannot carry the overlay (EVM2-TODO).
- `CanonicalInMemoryState::empty` is gone; the no-op provider builds an empty state through
  `CanonicalInMemoryStateWriter`.
- `convert_payload_to_block` returns an `Arc`; receipt conversion takes a recovered block.
- `reth-optimism-chainspec` needs `res/superchain-configs.tar`. It is generated from
  superchain-registry `bfeb4b01` (the commit #24591 pins) and committed, as rc2 did.
- Mantle has no interop fork: the pool builder no longer asks the chain spec about interop.
- `L1BlockInfo.token_ratio` is reported as `None` until op-evm2 carries Mantle's token ratio
  (EVM2-TODO).

## Working rules

- Mark temporary code with `EVM2-TODO`. None may remain in a release candidate.
- Change a pin only together with the table above.
- Merge into `dev/amsterdam` only through a reviewed PR once the agreed gate is met.
