# Mantle changes

Every place where this repository differs from what it copies or depends on: the `op-reth/` tree
copied from OP, the reth crates Mantle patches, Mantle's own crates, and the forks it pins. Read it
before re-syncing op-reth or reth, and use it afterwards to check that nothing was dropped.

- A PR that adds, changes or removes a Mantle change updates this file in the same PR.
- Mark Mantle code in copied trees: `[MANTLE]` in `op-reth/`, `[MANTLE PATCH]` in patched reth
  crates. In a doc comment, put the marker in backticks, or rustdoc reads it as a link.
- New unit tests of a Mantle change in `op-reth/` go into a `mantle_tests.rs` next to the code they
  test, not into upstream's test modules, so that a re-sync does not conflict with them. Tests that
  need a node go into `mantle-reth-integration-tests`.
- `EVM2-TODO` marks temporary code of the evm2 migration
  ([evm2-migration/README.md](evm2-migration/README.md)). It is not a Mantle change and is not
  listed here.

The status columns are for `dev/eip-8141`. **to port** means the change is in `mantle-v1.8.0-rc2`
and not re-applied yet.

## 1. Baseline

| | `mantle-v1.8.0-rc2` | `dev/eip-8141` |
|-|-|-|
| `op-reth/` | OP `op-reth/v2.11.0` (`f3c48c1`) plus §2 | `ethereum-optimism/optimism#24591` head `af8db35f`; §2 not re-applied. Merge base: split `c770d05f` on `op-reth-split`, recorded by the ours-merge `14ae27a36` (§6) |
| reth crates | `ethereum-optimism/reth` `op-v2.8.1-0` plus `patches/` (§3) | `paradigmxyz/reth` `v2.12.1`; §3 not re-applied |
| Execution | revm `v120-mantle.1`; op-revm and alloy-op-evm from mantle-v2 | evm2 `1.0.0`; op-evm2 from mantle-v2 |
| Tracing | revm-inspectors `v0.44.3-mantle.1` | evm2-inspectors `1.0.0`; no workspace crate depends on revm-inspectors, and its pin can be dropped, coordinated with the root `Cargo.toml` owner (§5) |
| mantle-v2 crates | tag `kona-node/v1.13.0-mantle.1` | branch `dev/eip-8141` |

## 2. Edits to `op-reth/`

rc2's `op-reth/` differs from OP `op-reth/v2.11.0` in 49 paths (`diff -rq`): the 41 in
[`evm2-migration/rc2-op-reth-mantle-edits.patch`](evm2-migration/rc2-op-reth-mantle-edits.patch),
2 test files the patch leaves out, and 6 upstream paths rc2 does not carry. Paths are under
`op-reth/crates/` unless they start with `op-reth/`.

A row is ported by a three-way merge of each of its files, `git merge-file` with base `8ff8275c2b`
(the `op-reth/v2.11.0` split rc2 was built on), ours `dev/eip-8141` and theirs
`mantle-v1.8.0-rc2`; the commit message lists the conflicts and how they were resolved.

| Path | Change | Status |
|-|-|-|
| `chainspec/res/superchain-configs.tar`, `chainspec/build.rs` | The tar is committed and used as is. Upstream regenerates it from the optimism monorepo's superchain-registry submodule, which this repository cannot reach. | done (tar from superchain-registry `bfeb4b01`); the `build.rs` note is not re-added |
| `chainspec/src/lib.rs`, `chainspec/Cargo.toml` | `blob_params_at_timestamp` returns zero blob counts, as op-geth: OP chains have no blob schedule, and from Jovian `blobGasUsed` holds the DA footprint, which skewed `eth_feeHistory`'s `blobGasUsedRatio`. Before Arsia the base fee stays at the parent's, as op-geth's `CalcBaseFee`. Mantle fork predicates (`is_mantle`, Skadi, Limb, Arsia, HoodiBvmUpgrade). | done |
| `cli/src/chainspec.rs`, `cli/Cargo.toml`, `cli/tests/snapshots/cli.snap` | `--chain` takes `mantle` (the default), `mantle-mainnet` (alias), `mantle-sepolia` and `mantle-hoodi`. A genesis file gets Mantle's hardfork fields (`from_mantle_genesis`). | done |
| `cli/src/metrics.rs` | The hardfork activation metric also reports Mantle's forks. | done |
| `cli/src/commands/re_execute.rs` (new), `cli/src/commands.rs`, `cli/Cargo.toml` | `re-execute` is a copy of reth `v2.12.1`'s command with read-only sync enabled (`ProviderFactory::with_read_only_sync`), so it runs against a node that keeps writing to the datadir. reth#23357 dropped the static file watcher from the CLI's read-only environment without enabling its replacement; without it every new view fails within seconds with `HeaderNotFound(<head>)`. reth's `Command` keeps its environment private, so it cannot be wrapped like `init_state`. The root `Cargo.toml` gains `reth-concurrency` for it. It also checks two things upstream's leaves out: at the end of every bundle, the final value of every account and slot it wrote against the database's state after its last block (`verify_bundle_against_state`; the changeset check only compares the value a block found before writing, so the last write of each was never compared), naming the last block that wrote a wrong value; and every block's receipts against the database's, not only after validation fails, since Mantle's receipts root leaves out a deposit's nonce and receipt version. Drop the copy once the CLI enables read-only sync upstream and upstream has both checks. | done (added on this branch) |
| `consensus/src/lib.rs`, `consensus/Cargo.toml` | On Mantle: header `extraData` is checked as op-geth does (exact length and version, elasticity 0 accepted); the EIP-7934 block size limit applies once Osaka (Limb) is active, where upstream OP disables it; no EIP-1559 base fee check before Arsia; the receipt root precomputed by the streaming task is ignored, because it does not strip the deposit fields. | done |
| `consensus/src/proof.rs` | The receipt root always strips `deposit_nonce` and `deposit_receipt_version` on Mantle. Mantle activates Canyon with Arsia, so upstream's `regolith && !canyon` rule would stop stripping. | done: Mantle or upstream's `receipt_root_strips_deposit_nonce` |
| `evm/src/build.rs`, `node/src/engine.rs` | Withdrawals in an assembled block and the engine's Shanghai check follow Shanghai's own activation (Skadi), not Canyon. | done |
| `evm/src/config.rs` | A pending or simulated block gets a zero parent beacon root, as op-geth's `eth_simulateV1` (`internal/ethapi/simulate.go`: zero unless a `beaconRoot` override is given) and paradigmxyz/reth#24652. OP keeps the parent's root, already in v2.11.0; rc2 overrode that on purpose (`26877ce038`). | done, with tests in `config/mantle_tests.rs` |
| `evm/src/l1.rs` | L1 info is also read from `setL1BlockValuesArsia()` (selector `0x49e72383`), laid out as Jovian's. Two tests build their deposit from the calldata, because OP's raw deposits do not decode in Mantle's encoding. | done |
| `evm/src/execute.rs` | Test: deposit receipts have no `deposit_receipt_version` on Mantle. | not needed: op-evm2 builds the receipts, and its `src/block/tests` and `tests/block_parity.rs` check it |
| `evm/src/tx.rs` | `OpTxEnvConverter` rejects a legacy `gasPrice` below the base fee in `eth_call`, `eth_estimateGas` and `eth_simulateV1`, as geth's `preCheck`. rc2 did it in its alloy-evm patch (alloy-rs/evm#444); reth v2.12's `CallFees` in `reth-rpc-convert` does not. | done (added on this branch) |
| `node/src/args.rs`, `node/src/node.rs` | `--rollup.historicalrpc.cutoff`, the first block served locally when historical forwarding is on. Defaults to 87,370,343 on Mantle mainnet (the first complete block after the state-import anchor 87,370,342) and to Bedrock elsewhere; 0 turns forwarding off. | done |
| `node/src/node.rs`, `rpc/src/eth/mod.rs` | `--rpc.send-raw-transaction-sync-timeout` reaches the `eth` API. reth parses the flag but never passes it on, so `eth_sendRawTransactionSync` always waited up to 30 seconds. `mantle-reth-cli` sets it in its own `main.rs`. | done (added on this branch), with a test in `node/mantle_tests.rs` and one that runs the `mantle-reth-cli` binary (`tests/send_raw_transaction_sync_timeout.rs`); drop it once paradigmxyz/reth#28009 is in the pinned reth |
| `node/src/derived_payload_service.rs`, `node/src/lib.rs` | `DerivedPayloadServiceBuilder::with_request_listener`: a listener is told about every request for a derived payload. `mantle-reth-preconf` abandons the preconf build in progress on it; the wrapped service never sees the request. | done (added on this branch) |
| `node/src/node.rs` | The pool builder does not ask the chain spec about interop: Mantle has no interop fork. | done (added on this branch) |
| `payload/src/block_size.rs` (new), `payload/src/builder.rs`, `payload/src/lib.rs`, `payload/Cargo.toml` | The builder keeps a Mantle block within the EIP-7934 size limit once Osaka is active, counting the SDM post-exec transaction, and checks the final RLP length. Payload attributes that fail to decode are reported as invalid attributes. | done: the budget moved to `mantle-reth-block-size` (§4), so `builder.rs` and `Cargo.toml` carry only the calls and `block_size.rs` is not in `op-reth/` |
| `payload/src/builder.rs` | A pool transaction whose fee cap is below the block's base fee is skipped with its descendants and counted (`optimism_payload_builder.underpriced_pool_tx_skipped_total`), as in the preconf builder (mantle-xyz/reth#332). | done, with a test in `builder/mantle_tests.rs`; the pool part of #332 is in reth v2.12.1 (paradigmxyz/reth#26956) |
| `payload/src/payload.rs`, `payload/src/builder/admission_tests.rs`, `payload/src/builder/tests.rs`, `payload/src/builder/mantle_tests.rs` (new) | Tests: a BVM_ETH `ethTxValue` above `u128::MAX` decodes; Mantle's 1,000,000 pool overhead; the fee overlay; the block size budget in the builder. | `payload.rs`, `mantle_tests.rs`: done. `admission_tests.rs`: done. `builder/tests.rs`: not needed, its change was the `extra_balance_cost` overlay |
| `primitives/src/transaction/signed.rs`, `primitives/proptest-regressions/` | Test: network RLP round trip of a post-exec transaction. | to port |
| `rpc/src/engine.rs`, `rpc/src/witness.rs`, `rpc/src/lib.rs`, `rpc/Cargo.toml` | The `client` feature is removed. It generates jsonrpsee clients, which the jsonrpsee reth `v2.12.1` patches in does not have, so `--all-features` did not compile; nothing here uses it. `engine.rs` also drops two `Ok(..?)` wrappers that clippy rejects. | done (added on this branch) |
| `rpc/src/debug.rs`, `rpc/src/miner.rs`, `rpc/src/sdm_admin.rs`, `rpc/src/eth/ext.rs`, `rpc/src/eth/receipt/tests.rs`, `txpool/src/interop_filter/client.rs`, `consensus/src/validation/isthmus.rs` | Fitted to reth v2.12's in-tree jsonrpsee: RPC impls without `#[async_trait]`, tests without a generated client. The receipt tests also build OP's L1 info deposits from their calldata, as `evm/src/l1.rs`'s do. The Isthmus test adds its in-memory blocks through `InMemoryStateWriter`. | done (added on this branch); take OP's version once it is on reth v2.12 |
| `rpc/src/error.rs` | BVM_ETH errors (a value above the BVM_ETH balance, as op-geth's `ErrEthTxValueTooLarge`; other BVM_ETH failures) and an L1-cost-out-of-range error, mapped to op-geth's error types. | not needed: op-evm2 has no such errors. A deposit that cannot move its BVM_ETH is a failed deposit in the execution result (`DepositFailure::BvmEthTransferExceedsBalance`), and rc2's op-revm also turned that error into a failed deposit before it could reach RPC. The L1 cost error came only from the gas rules before Arsia |
| `rpc/src/eth/call.rs`, `rpc/src/eth/call/mantle_estimate.rs` (new), `rpc/Cargo.toml` | `eth_estimateGas` follows op-geth's `gasestimator.go`: the caller must be able to pay for the estimate at its fee cap, not at the effective price, and from Arsia also the L1 data fee and the operator fee; the balance may come from `stateOverride`; a value of the whole balance is rejected; a `gas` below 21,000 is ignored; running out of gas at the ceiling is op-geth's error. `mantle_estimate`'s checks (`fee_cap`, `Funds` and its fields, `gas_allowance`, `check_estimate`, `limit_gas`, `out_of_gas_as_op_geth`, the last generic over the error type) are public, re-exported as `eth::mantle_estimate`, so `mantle-reth-flashblocks` runs the same checks on `pending` (§4). | done, with tests in `call/mantle_tests.rs`. rc2 copied `estimate_gas_with`; here the checks run around upstream's, which since v2.12 also applies the RPC gas cap. Unlike rc2: a call that reverts with the gas the caller can pay for, or with an explicit `gas` or legacy `gasPrice`, and succeeds with more, reports `gas required exceeds allowance`; without a `from`, the L1 data fee and the operator fee are checked against the zero address, as op-geth, where rc2 skipped them; an unpayable fee cap is reported before other errors in the fees; provider errors are returned |
| `rpc/src/eth/memory_overlay.rs` | `proof` and `witness` are unsupported on in-memory blocks: reth v2.12 dropped the trie input from both, so the blocks cannot be layered onto the historical proof. Only op-reth's own flashblocks consumer (`--flashblocks-url`) gets there; Mantle's nodes run `mantle-reth-flashblocks` (§4). | done (added on this branch); take OP's version once it is on reth v2.12 |
| `rpc/src/eth/proofs.rs` | `eth_getProof` returns a zero `codeHash` and `storageHash` for an account that does not exist, as geth. | upstream has it: `into_eip1186_response_with(keys, true)` in #24591's `eth/proofs.rs` and in reth's own `eth_getProof` |
| `rpc/src/eth/receipt.rs`, `rpc/src/eth/receipt/mantle_fee.rs` (new), `rpc/Cargo.toml` | Receipts compute the L1 fee with the token ratio before each transaction, rebuilt from the GasOracle state before the block and its `TokenRatioUpdated` events, and cached per block. Before Arsia the fee is Bedrock's times the ratio, which op-evm2 does not have. A deposit's receipt has no L1 fee fields and no `blobGasUsed` on Mantle, as in op-geth. | done, with tests in `receipt/mantle_tests.rs`. Unlike rc2: if the node pruned the state, `l1Fee` is left out instead of zero, and other read errors are returned; a ratio above 1e9 is not ignored; `receipt/tests.rs` stays upstream's file |
| `rpc/src/historical.rs`, `rpc/Cargo.toml`, `node/src/node.rs` | Historical forwarding also routes raw transactions by hash, fee history (by its earliest block), raw blocks, `eth_simulateV1`, logs and log filters (a filter installed on the historical endpoint stays there), and briefly remembers hashes the endpoint reported missing. Only methods the historical endpoint (op-geth) serves are forwarded. The historical endpoint must be an archive mantlenetworkio/op-geth no older than `v1.6.2-rc0` with the `eth` and `debug` HTTP namespaces enabled; the list is checked against that minimum version, and every forwarded method is also present in `v1.6.3`. Also forwarded: raw `debug_traceBlock` (by the number in its RLP header); `eth_estimateTotalFee` (by its optional block; op-geth refuses blocks before Arsia with its own error); `eth_getStorageValues` (by its optional block); `debug_storageRangeAt`, `debug_intermediateRoots` and `debug_getModifiedAccountsByHash` (by their first block hash), `debug_getModifiedAccountsByNumber` (by its first block, like logs; for both, a range crossing the cutoff is forwarded whole) and `debug_printBlock` (by their block number), `debug_dumpBlock` and `debug_accountRange` (by their block number or tag, not hash, nor `earliest`, which op-geth reads as block -5 there), and `debug_executionWitness` (by its block number, tag or hash). Not forwarded, because op-geth does not serve them, so they are answered locally even for a block before the cutoff (a node without that block returns an error): `trace_*` (by block and by transaction hash), `debug_traceCallMany`, `eth_callMany`, `ots_*`, `erigon_getHeaderByNumber`, `eth_getAccount`, `eth_getAccountInfo`, `debug_accountAt`, `debug_codeByHash`, `debug_getRawTransactions`, and `debug_executionWitnessByBlockHash`. Also local: `debug_getAccessibleState`, which scans the endpoint's own database, and the methods that write files or read bad blocks on the node. A request is forwarded only from a transport that serves its method (Zenith audit 2026-12-mantle #12), so a forwarded method must have a required parameter: the check calls it locally without any. Forwarded answers follow the node's limits (mantle-xyz/reth#308): `--rpc.max-response-size`, for one answer while it is read and for a batch as a whole; `--rpc.max-logs-per-response`; 5 s to connect and 30 s for a request; and 8 requests at once, not counting `eth_getTransactionByHash` and `eth_getTransactionReceipt`. In a batch with a forwarded call, a local answer that jsonrpsee streams is buffered first. | done; the routing rules and the limits have unit tests in `historical/mantle_tests.rs` |
| `rpc/src/sequencer.rs` | `forward_raw_transaction_with_preconf` (`eth_sendRawTransactionWithPreconf`). | done |
| `rpc/src/state.rs` | `acquire_tracing_permit`, which bounds `eth_getProof` on the proofs sidecar. | upstream has it: #24591's `eth/proofs.rs` `get_proof_inner` takes the tracing permit |
| `trie/src/trie_input.rs` (new), `trie/src/lib.rs`, `trie/src/provider.rs`, `trie/src/proof.rs`, `trie/src/engine/buffer/overlay.rs`, `trie/src/engine/canonical_state.rs` | reth v2.12 removed the unsorted `TrieInput`, which OP's proofs storage is built on. `trie_input.rs` is a copy of v2.11.0's, converted to and from `TrieInputSorted` at reth's provider traits. The no-op provider builds its empty in-memory state through `CanonicalInMemoryStateWriter`. | done (added on this branch); drop `trie_input.rs` and take OP's version once it is on reth v2.12 |
| `txpool/src/validator.rs`, `txpool/Cargo.toml` | L1 info gas overhead 1,000,000 (op-geth's Mantle `l1InfoGasOverhead`; upstream 70,000). The L1 fee is scaled by the token ratio, read from GasOracle state at each new head. | done, with tests in `validator/mantle_tests.rs`. Not needed from rc2: the operator fee from Arsia (upstream's Isthmus rule covers it, and the L1 info has no operator fee parameters before Arsia) and the fee overlay (`transaction.rs` row) |
| `txpool/src/transaction.rs` | `extra_balance_cost` replaces upstream's `set_op_fee_reservation`. Needs the `reth-transaction-pool` hook (§3). | not needed: upstream's `set_op_fee_reservation` does the same, and the validator row reserves Mantle's fees through it |
| `txpool/src/estimated_da_size.rs` | The DA size estimate matches Mantle's executor: divide, then multiply by the scalar. | not needed: op-evm2's `tx_da_footprint` divides first too, and upstream's `pool_and_executor_footprints_agree` test passes |
| `node/tests/it/debug_trace_post_exec.rs` | Test: deposit literals gain `eth_value` and `eth_tx_value`. Not in the patch. | ported |
| `op-reth/DockerfileOp`, `op-reth/DockerfileOp.cross`, `op-reth/Cross.toml` | Image source label `mantle-xyz/reth`. `just docker-build-push-tags` builds the image from `DockerfileOp.cross`. Nothing references `op-reth/Cross.toml`; the release build uses the root one. | done: the label and `DockerfileOp.cross`; `op-reth/Cross.toml` is left out |
| `op-reth/dprint.json`, `examples/`, `flake.lock`, `flake.nix`, `funding.json`, `tests/` | Not carried by rc2. | `examples/` and `tests/` came back with #24591 |

## 3. Patched reth crates

rc2 patched 16 crates through `patches/` and `[patch]` entries. On `dev/eip-8141` reth comes from
`paradigmxyz/reth` `v2.12.1`, and `patches/` holds only the crates that carry a Mantle change. Each
is first vendored from `v2.12.1` unchanged, in a commit of its own that the next reth upgrade merges
against; the Mantle change follows, ported by a three-way merge with base the crate in
`ethereum-optimism/reth` `op-v2.8.1-0`, the copy rc2 patched.

The upstream fixes rc2 took early are all in `v2.12.1` (each merge commit is an ancestor of the
tag), so they need nothing: reth#28053, #28064, #28067, #28091, #28243, #28269, #28312, #28358,
#28390, #28405, #28468, #28481, #28510, #28616, #28690.

The Mantle-only changes are not in `v2.12.1`:

| Crate | Change | Used by | Status |
|-|-|-|-|
| `reth-provider` | Hashed-only snapshot fallback. A database built by `init-state --without-evm` from a hashed-only snapshot carries a marker; on such a legacy-layout database (`storage_v2 = false`), `LatestStateProvider` reads accounts and slots missing from the plain tables out of the hashed tables. Without it they read as zero and the state root diverges. On `v2.12.1` only the pipeline and `ProviderFactory::latest` read through `LatestStateProvider`; the engine reads through `reth-storage-overlay` (next row). | Nodes initialised from such a snapshot | done: `patches/reth-provider`, vendored unchanged in `f7a52b4e40` |
| `reth-storage-overlay` | The same fallback in `OverlayStateProvider`, which block execution, payload building, `latest` with in-memory blocks and historical reads go through on `v2.12.1`: on a marked legacy-layout database a plain-table miss falls back to the hashed tables, and history lookups resolve as on a pruned node. | Nodes initialised from such a snapshot | done: `patches/reth-storage-overlay`, vendored unchanged in `47b3fb6c48` |
| `reth-rpc` | `JsTraceInterrupt` is public. | `mantle-reth-rpc-ext`: its per-transaction `debug_traceBlock*` fallback applies the same JS tracer timeout | not needed: `debug_traceBlock*` follows upstream reth v2.12.1 (provisional decision 2026-12-23), so `MantleDebugTrace` and its per-transaction fallback were removed |
| `reth-transaction-pool` | The `PoolTransaction::extra_balance_cost` hook. The pending pool keeps a sender's candidate when a discard meets a pruned nonce gap (mantle-xyz/reth#267). | op-reth's txpool; `mantle-reth-preconf` | not needed: v2.12.1 has the pruned-gap fix (`pool/pending.rs` `remove_transaction`), and #24591's `OpPooledTx::set_op_fee_reservation` folds the OP fees into `cost()`, which every pool balance check sums |
| `reth-rpc-convert` | `CallFees::ensure_fees` rejects a legacy `gasPrice` below the base fee, as geth. rc2 patched this in alloy-evm (alloy-rs/evm#444, still open); reth v2.12 moved `CallFees` into `reth-rpc-convert` without the check. | `eth_call`, `eth_estimateGas` | not needed: done in op-reth's `OpTxEnvConverter` instead (§2 `evm/src/tx.rs`) |

## 4. Mantle crates

`mantle-reth/crates/`, Mantle's own code. Their build state on `dev/eip-8141` is in
[evm2-migration/README.md](evm2-migration/README.md).

| Crate | What |
|-|-|
| `mantle-reth-cli` | The shipped node binary (`op-reth`): Mantle chain spec parser, node entry point, version injection. Build it with `-p mantle-reth-cli`. |
| `mantle-reth-block-size` | The EIP-7934 block size budget for Mantle blocks from Osaka (Limb), shared by op-reth's payload builder and `mantle-reth-preconf`. |
| `mantle-reth-chainspec` | Mantle mainnet, Sepolia and Hoodi chain specs. |
| `mantle-reth-eth-api` | Eth API helpers: the Arsia gas estimation balance check, the state export hook. |
| `mantle-reth-rpc-ext` | `eth_sendRawTransactionWithPreconf` (the local preconf handler, or forwarding to the sequencer, decoded into `PreconfTxEvent`); `eth_estimateTotalFee`, as mantle-v1.8.0-rc2, with the L2 gas estimated as `eth_estimateGas` does, the same funds checks on `pending` and `latest`, and no blocking IO permit held around the estimate; the `eth_simulateV1` override that rejects crossing the Arsia activation, as op-geth: the one exception to following upstream RPC behaviour, kept for op-geth compatibility. The per-transaction `debug_traceBlock*` fallback was removed (§3 `reth-rpc`). The `eth_getProof` override was removed: upstream v2.12.1 already returns a zero `codeHash` and `storageHash` for absent accounts (reth#28091). The preconf response types and `DynPreconfHandler`, defined here in rc2, are defined in `mantle-reth-preconf` (`src/wire.rs`) and re-exported here unchanged; they stay there, since moving them back would make `mantle-reth-preconf` depend on this crate and on `mantle-reth-flashblocks` again. |
| `mantle-reth-flashblocks-types` | The flashblock wire format, shared by the sequencer and RPC nodes. |
| `mantle-reth-flashblocks` | Flashblock consumer: follows the sequencer's stream and serves the `pending` tag. On evm2 each slice replays its transactions one by one on an op-evm2 EVM over the state carried from the previous slice (`SliceState`); a block's pre-execution changes come from op-evm2's executor and all of them reach `pending` calls, including the two predeploys of Mantle Hoodi's `HoodiBvmUpgrade` block. The processing loop runs on a dedicated thread (devops-issue #121); rc2 ran it on a tokio worker, where a large slice stalled the node's RPC and engine API. `eth_estimateGas` on `pending` runs the same funds checks as `latest` (`reth-optimism-rpc`'s `eth::mantle_estimate`) on the preview, without holding a blocking IO permit around the estimate. |
| `mantle-reth-preconf` | Sequencer side of preconfirmation: admission and RPC, the flashblock-producing payload builder, pool maintenance between slices. Its builder has its own copy of op-reth's `execute_sequencer_transactions`, so upstream changes to that function are ported by hand; as there, an invalid transaction fails a derived build. A difference from rc2 on evm2: when the EVM refuses a transaction for a reason other than funds or base fee, the error message has evm2's text (`invalid nonce: expected 6, got 5`, before `nonce 5 too low, expected 6`); and a transaction sent straight to a precompile that fails is always `precompiled failed`, without the precompile's own message. When the EVM refuses a transaction for funds, the two figures of `insufficient funds: sender balance .. < required ..` are op-evm2's: the balance before the transaction, against what it is short of. op-evm2 first checks the value plus the gas at the fee cap, then the L1 and operator fees, then everything together; rc2 checked the L1 fee first and reported the balance less that fee against the gas and value. The wording, the error variant and the block are unchanged. For example, a 1 MNT transfer with a 100,000 gas limit at a 0.2 gwei fee cap, on the fee parameters of Mantle mainnet block 95483648: from a balance of 1 MNT it reports `balance 1000000000000000000 < required 1000020000000000000` (value and gas); from a balance of 1.00002 MNT, `balance 1000020000000000000 < required 1001152573340413550` (value, gas, an L1 fee of 132573340413550 and an operator fee of 1000000000000000). The post-execution refund mechanism (SDM) is not enabled on Mantle, so no Mantle transaction is refunded after execution: the builder now gates preconf admission on the pre-refund block gas, as the executor and the pool path already did, which changes nothing observable today, and the tests of that gate simulate a refund in the gas counters. The builder reads the post-exec mode once per block and shares it between the EVM, the block size budget and the post-exec transaction; a `no_tx_pool` build with the operator opt-in on follows the `Verify` mode the EVM was built in rather than producing. |
| `mantle-reth-ws-proxy` | Flashblock websocket fan-out proxy, shipped as its own image. |
| `mantle-reth-integration-tests` | Integration tests, back in the workspace. The clients are alloy's `RpcClient` (what `RpcServerHandle::http_client()` / `ws_client()` and `AuthServerHandle::http_client()` return on reth v2.12); jsonrpsee, server side only, backs the mock historical node, mock sequencer and the standalone pub/sub server. `token_ratio_midblock.rs` drives op-evm2's executor and the other tests take Mantle's predeploy constants from op-evm2; only `replay.rs` still runs op-revm. |

## 5. Forks

| Fork | Pin | What Mantle changes | Recorded in |
|-|-|-|-|
| `mantle-xyz/mantle-v2` | rc2: tag `kona-node/v1.13.0-mantle.1`; `dev/eip-8141`: branch `dev/eip-8141` | op-alloy, alloy-op-hardforks, op-revm, alloy-op-evm, op-evm2: Mantle's forks, BVM_ETH deposits, the token ratio and the execution rules | mantle-v2 `rust/MANTLE_CHANGES.md` |
| `mantle-xyz/revm` | `v120-mantle.1` | Three files against upstream `v120`: a public `Gas::set_limit`, which op-revm's token_ratio logic calls; documentation and `serde(default)` for `Halt` logs (`result.rs`); errors instead of panics in `alloydb.rs`. None changes execution behaviour. | This row. Drop the fork once nothing here depends on revm; op-revm needs `set_limit` until then. The only workspace code still on revm and op-revm is `mantle-reth-integration-tests`' `replay.rs` (offline replays of recorded mainnet transactions, some before Arsia), so the root `[patch]` entries for the revm family stay until it moves off them, and can be removed after that. |
| `mantle-xyz/revm-inspectors` | `v0.44.3-mantle.1` | 20 files against `v0.44.3`: mostly the JS tracer's geth compatibility (`src/tracing/js`) and geth's handling of built-in tracer configs (`mux.rs`), plus upstream fixes taken early. | This row. Compare with evm2-inspectors before dropping it. `mantle-reth-rpc-ext` no longer depends on it, and no other workspace crate does; dropping the workspace pin is coordinated with the root `Cargo.toml` owner. |
| evm2, evm2-inspectors | crates.io `1.0.0` | Not forked. A change Mantle needs goes upstream first; a temporary `[patch]` is listed in §3 with its upstream PR. | — |

## 6. Re-syncing op-reth or reth

`op-reth/` follows OP through split commits on the `op-reth-split` branch. Each holds OP's
`rust/op-reth` and `rust/op-version` as `op-reth/` and `op-version/`, is signed, and has the
previous split as its parent; tags `op-reth-split-<version>` name the releases. The last split is
`c770d05f`, the draft of `ethereum-optimism/optimism#24591` (`af8db35f`) that `dev/eip-8141` copied
over `op-reth/`. The ours-merge `14ae27a36` records it here without changing a file, so the next
merge has the draft as its base.

1. Split the new OP release onto `op-reth-split`, with the last split as its parent. Leave out what
   this repository does not carry: `dprint.json`, `flake.lock`, `flake.nix` and `funding.json`
   (the last row of §2).
2. Merge the split into this branch (`subtree: merge op-reth <version>`). The merge applies OP's
   changes since the last split onto the §2 rows. Keep each row and its `[MANTLE]` marker through the
   conflicts, and list the resolutions in the merge commit message. A row upstream now carries is
   marked as such instead.
3. Move the pins in `Cargo.toml` and §1.
4. Merge each crate in `patches/` with the new reth release's copy, three-way, with base its unchanged
   vendored commit (§3), and vendor the new copy unchanged in a commit of its own first. Drop the
   patch once upstream has the Mantle change.
5. `diff -rq` the result against the split's `op-reth/`: every difference must be a §2 row.
6. Land it as one PR that also updates this file.

Do not copy a tree over `op-reth/` without recording it: the next merge then has no base. If a copy
cannot be avoided, split the copied tree onto `op-reth-split` and ours-merge it, as `14ae27a36` does.
