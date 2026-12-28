//! Smoke + behavioural tests for Mantle-specific gas estimation RPCs.
//!
//! These exercise the live `eth_estimateGas` / `eth_estimateTotalFee` paths through a
//! booted `MantleNode`, covering the Arsia funds-preflight wiring added in
//! `op-reth/crates/rpc/src/eth/call.rs` (port of op-geth `mantleArsiaCheckFunds` +
//! the `value > balance` pre-check). Numerical accuracy is cross-checked against geth
//! by `tests/rpc_compat`; the pure formula is unit-tested in `mantle-reth-eth-api`.

use crate::helpers::with_mantle_rpc_client;
use alloy_primitives::U256;
use mantle_reth_integration_tests::RpcClient;

/// Pre-funded Hardhat account from `assets/genesis.json` (holds ~1M ETH).
const FUNDED: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
/// Second pre-funded Hardhat account.
const FUNDED_2: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
/// An address with no genesis allocation — balance is zero.
const UNFUNDED: &str = "0x000000000000000000000000000000000000dEaD";
/// The identity precompile: a call with calldata that needs no deployed code.
const IDENTITY: &str = "0x0000000000000000000000000000000000000004";

/// A call to the identity precompile. Carries calldata so the estimate goes through
/// the binary search rather than the 21000 basic-transfer short-circuit, which
/// executes at `MIN_TRANSACTION_GAS` and never reaches the search ceiling.
fn identity_call() -> serde_json::Value {
    serde_json::json!({ "from": FUNDED, "to": IDENTITY, "data": "0x00" })
}

/// `eth_estimateGas` with params `[request, "latest", null, blockOverrides]`.
async fn estimate_with_block_overrides(
    client: &RpcClient,
    block_overrides: serde_json::Value,
) -> Result<U256, mantle_reth_integration_tests::TransportError> {
    client
        .request(
            "eth_estimateGas",
            vec![
                identity_call(),
                serde_json::json!("latest"),
                serde_json::Value::Null,
                block_overrides,
            ],
        )
        .await
}

/// `eth_estimateGas` for a simple transfer returns >= 21000 via RPC.
///
/// No block mining needed — estimateGas works against genesis state.
#[tokio::test]
async fn estimate_gas_simple_transfer_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let gas: U256 = client
            .request(
                "eth_estimateGas",
                vec![serde_json::json!({
                    "from": FUNDED,
                    "to": FUNDED_2,
                    "value": "0x1"
                })],
            )
            .await
            .expect("eth_estimateGas should succeed");

        assert!(gas >= U256::from(21_000u64), "expected >= 21000, got {gas}");
    })
    .await;
}

/// The access list and gas quote returned by `eth_createAccessList` must be usable together.
/// Legacy-style requests used to rerun with the discovered list but retain a Legacy internal
/// transaction type, omitting its intrinsic cost and warming. Exercise the RPC conversion too:
/// an explicit type without an initial list can still be inferred as Legacy internally.
#[tokio::test]
async fn create_access_list_quote_executes_with_generated_list_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        const TARGET: &str = "0x1000000000000000000000000000000000000010";
        const SLOT_0: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
        const SLOT_1: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
        const EXPECTED: &str = "0x0000000000000000000000000000000000000000000000000000000000000003";

        // SLOAD(0) + SLOAD(1), returning the sum. Overrides remain local to each RPC request.
        let overrides = serde_json::json!({ TARGET: {
            "code": "0x6000546001540160005260206000f3",
            "state": { SLOT_0: SLOT_1, SLOT_1:
                "0x0000000000000000000000000000000000000000000000000000000000000002" }
        }});
        let base = serde_json::json!({
            "from": FUNDED, "to": TARGET, "data": "0x", "gas": "0xf4240"
        });
        let positive: String = client
            .request("eth_call", vec![base.clone(), serde_json::json!("latest"), overrides.clone()])
            .await
            .expect("two-slot fixture should execute before access-list generation");
        assert_eq!(positive, EXPECTED);

        let scenarios = [
            ("implicit_legacy", serde_json::json!({})),
            ("explicit_type1", serde_json::json!({ "type": "0x1" })),
            (
                "type2",
                serde_json::json!({
                    "type": "0x2", "maxFeePerGas": "0x3b9aca00",
                    "maxPriorityFeePerGas": "0x0"
                }),
            ),
            (
                "initial_access_list",
                serde_json::json!({ "accessList": [{
                    "address": TARGET, "storageKeys": [SLOT_0, SLOT_1]
                }] }),
            ),
        ];
        for (name, fields) in scenarios {
            let mut request = base.clone();
            request
                .as_object_mut()
                .expect("transaction object")
                .extend(fields.as_object().expect("scenario fields").clone());
            let quote: serde_json::Value = client
                .request(
                    "eth_createAccessList",
                    vec![request.clone(), serde_json::json!("latest"), overrides.clone()],
                )
                .await
                .unwrap_or_else(|error| panic!("{name}: access-list generation failed: {error}"));
            assert!(
                quote.get("error").is_none_or(serde_json::Value::is_null),
                "{name}: access-list execution failed: {quote}"
            );
            let list = quote["accessList"].as_array().expect("generated access list");
            let target = list
                .iter()
                .find(|entry| {
                    entry["address"]
                        .as_str()
                        .is_some_and(|address| address.eq_ignore_ascii_case(TARGET))
                })
                .unwrap_or_else(|| panic!("{name}: target missing from generated list: {quote}"));
            let slots = target["storageKeys"].as_array().expect("target storage keys");
            for slot in [SLOT_0, SLOT_1] {
                assert!(
                    slots.iter().any(|key| key.as_str() == Some(slot)),
                    "{name}: missing target slot {slot}: {quote}"
                );
            }

            let storage_keys: usize = list
                .iter()
                .map(|entry| entry["storageKeys"].as_array().expect("storage keys").len())
                .sum();
            let intrinsic = U256::from(21_000u64) +
                U256::from(list.len()) * U256::from(2_400u64) +
                U256::from(storage_keys) * U256::from(1_900u64);
            let gas: U256 = serde_json::from_value(quote["gasUsed"].clone()).expect("gas quote");
            assert!(gas >= intrinsic, "{name}: quote {gas} is below list intrinsic {intrinsic}");

            request["accessList"] = quote["accessList"].clone();
            request["gas"] = quote["gasUsed"].clone();
            let result: String = client
                .request("eth_call", vec![request, serde_json::json!("latest"), overrides.clone()])
                .await
                .unwrap_or_else(|error| {
                    panic!("{name}: generated quote/list cannot execute: {error}")
                });
            assert_eq!(result, EXPECTED, "{name}: generated quote/list returned the wrong value");
        }
    })
    .await;
}

/// A value transfer the caller cannot afford is rejected up front with an
/// "insufficient funds for transfer" error — this is the `value >= balance` pre-check
/// in the Mantle `estimate_gas_at` override (op-geth `gasestimator.go` clause 6). Like
/// geth, the check only runs when a fee cap is set, so the request specifies
/// `maxFeePerGas`; it does not require a mined L1-info block.
#[tokio::test]
async fn estimate_gas_value_exceeds_balance_rejected_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        // UNFUNDED has zero balance; any non-zero value exceeds it. A fee cap is set so
        // the geth-gated value pre-check (feeCap != 0) actually runs.
        let res: Result<U256, _> = client
            .request(
                "eth_estimateGas",
                vec![serde_json::json!({
                    "from": UNFUNDED,
                    "to": FUNDED,
                    "value": "0xde0b6b3a7640000", // 1 ETH
                    "maxFeePerGas": "0x3b9aca00"   // 1 gwei → fee gate is open
                })],
            )
            .await;

        let err =
            res.expect_err("estimateGas must reject a value transfer from a zero-balance account");
        let msg = err.to_string();
        assert!(
            msg.contains("insufficient funds for transfer"),
            "expected 'insufficient funds for transfer', got: {msg}"
        );
    })
    .await;
}

/// With no value and no fee specified, an unfunded account still gets an estimate:
/// the `value > balance` pre-check is skipped (value == 0) and the Arsia funds
/// preflight is skipped (no fee → `fee_cap == 0`, mirroring op-geth's
/// `GasEstimationWithSkipCheckBalanceMode`). Documents the skip gates.
#[tokio::test]
async fn estimate_gas_zero_value_unfunded_skips_funds_check_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let gas: U256 = client
            .request(
                "eth_estimateGas",
                vec![serde_json::json!({
                    "from": UNFUNDED,
                    "to": FUNDED
                })],
            )
            .await
            .expect("estimateGas with no value/fee should skip the funds check and succeed");

        assert!(gas >= U256::from(21_000u64), "expected >= 21000, got {gas}");
    })
    .await;
}

/// `eth_estimateTotalFee` is reachable on an Arsia chain and returns a structurally
/// valid total (L2 gas + L1 data + operator fee). Shares the estimateGas path with
/// `eth_estimateGas` (op-geth `DoEstimateGas`), so the funds-preflight wiring is
/// exercised transitively.
#[tokio::test]
async fn estimate_total_fee_simple_transfer_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let total: U256 = client
            .request(
                "eth_estimateTotalFee",
                // positional params: [request, block?] — block defaults to latest.
                vec![serde_json::json!({
                    "from": FUNDED,
                    "to": FUNDED_2,
                    "value": "0x1"
                })],
            )
            .await
            .expect("eth_estimateTotalFee should succeed on an Arsia chain");

        // L2 gas estimate is always >= 21000; the total fee is gas * price + L1 + operator,
        // so it must be representable (no panic / overflow). On the zero-base-fee genesis
        // state the numeric value may be small, so we only assert the call shape here —
        // numerical parity with geth lives in tests/rpc_compat.
        let _ = total;
    })
    .await;
}

/// [MANTLE] Balance-gating divisor: a low-balance caller passing a `maxFeePerGas` far
/// above the base fee must be rejected with `gas required exceeds allowance`, matching
/// op-geth `gasestimator.go` (`allowance = (balance - value) / feeCap`). Upstream reth
/// divides by the *effective* gas price `min(maxFee, base + tip)`, which over-estimates
/// the allowance and would let the estimate through. `stateOverride` pins the caller
/// balance so the check is deterministic. With `data` present this is not a basic
/// transfer, so it exercises the divisor directly (not the short-circuit).
#[tokio::test]
async fn estimate_gas_low_balance_high_maxfee_data_exceeds_allowance_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        // balance 1e14 wei (0.0001 ETH), maxFeePerGas 1e12 (1000 gwei)
        // → allowance = 1e14 / 1e12 = 100 < intrinsic gas, so estimation must reject.
        let res: Result<U256, _> = client
            .request(
                "eth_estimateGas",
                vec![
                    serde_json::json!({
                        "from": FUNDED,
                        "to": FUNDED_2,
                        "data": "0xa9059cbb0000000000000000000000003333333333333333333333333333333333333333000000000000000000000000000000000000000000000000000000000000000a",
                        "maxFeePerGas": "0xe8d4a51000",
                        "maxPriorityFeePerGas": "0x3b9aca00"
                    }),
                    serde_json::json!("latest"),
                    serde_json::json!({ FUNDED: { "balance": "0x5af3107a4000" } }),
                ],
            )
            .await;

        let err = res
            .expect_err("estimateGas must reject when balance / maxFeePerGas is below intrinsic gas");
        let msg = err.to_string();
        assert!(
            msg.contains("gas required exceeds allowance"),
            "expected 'gas required exceeds allowance', got: {msg}"
        );
    })
    .await;
}

/// [MANTLE] Balance-gating short-circuit guard: the same low-balance / high-`maxFeePerGas`
/// scenario for a *basic transfer* (no calldata) must also be rejected with `gas required
/// exceeds allowance`. Upstream reth would return `21000` via the basic-transfer
/// short-circuit (estimation disables fee charging, so that path never checks the maxFee
/// balance); the Mantle guard skips the short-circuit when the allowance is below 21000.
#[tokio::test]
async fn estimate_gas_low_balance_high_maxfee_transfer_exceeds_allowance_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let res: Result<U256, _> = client
            .request(
                "eth_estimateGas",
                vec![
                    serde_json::json!({
                        "from": FUNDED,
                        "to": FUNDED_2,
                        "maxFeePerGas": "0xe8d4a51000",
                        "maxPriorityFeePerGas": "0x3b9aca00"
                    }),
                    serde_json::json!("latest"),
                    serde_json::json!({ FUNDED: { "balance": "0x5af3107a4000" } }),
                ],
            )
            .await;

        let err = res.expect_err(
            "basic-transfer estimateGas must not short-circuit to 21000 when it is unaffordable",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("gas required exceeds allowance"),
            "expected 'gas required exceeds allowance', got: {msg}"
        );
    })
    .await;
}

/// A `blockOverrides.gasLimit` below the block's own limit, but still enough for the
/// call, must leave the estimate unchanged.
///
/// The search ceiling is derived from the block gas limit, so the override has to be
/// applied before that derivation, as upstream reth does (#23990, mirroring
/// go-ethereum#30695). Applied after it, the search starts from the genesis 30M
/// against a 100k block, and the first execution is refused as exceeding the block gas
/// limit — the estimate errors although the call needs a fraction of the override.
#[tokio::test]
async fn estimate_gas_honours_a_lowered_block_gas_limit_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let unconstrained: U256 = client
            .request("eth_estimateGas", vec![identity_call()])
            .await
            .expect("premise: the call estimates without overrides");

        let lowered = estimate_with_block_overrides(
            &client,
            serde_json::json!({ "gasLimit": "0x186a0" }), // 100_000
        )
        .await
        .expect("a block gas limit that still covers the call must not fail the estimate");

        assert_eq!(lowered, unconstrained, "a sufficient block gas limit changes nothing");
    })
    .await;
}

/// A `blockOverrides.gasLimit` the call cannot fit in must fail the estimate.
///
/// The other direction of the test above: this one fails if the override is dropped
/// on the way in (the estimate then runs against the unmodified block and succeeds),
/// which is what the copy of `estimate_gas_with` did before it took `EvmOverrides`.
#[tokio::test]
async fn estimate_gas_fails_when_the_block_override_cannot_fit_the_call_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        let starved = estimate_with_block_overrides(
            &client,
            serde_json::json!({ "gasLimit": "0x4e20" }), // 20_000, below the 21000 intrinsic cost
        )
        .await;

        assert!(
            starved.is_err(),
            "a block gas limit below the intrinsic cost must fail the estimate, got {starved:?}"
        );
    })
    .await;
}

/// A call that never finishes runs out of gas at the ceiling, and the estimate reports it as
/// op-geth does: `gas required exceeds allowance (<ceiling>)`, -32000. reth's own error for it
/// is `out of gas: gas required exceeds: <ceiling>`, -32003.
#[tokio::test]
async fn estimate_gas_out_of_gas_at_the_ceiling_reads_as_op_geth_via_rpc() {
    with_mantle_rpc_client(|client| async move {
        // JUMPDEST PUSH1 0 JUMP: loops until the gas runs out.
        let looping = serde_json::json!({ UNFUNDED: { "code": "0x5b600056" } });
        let res: Result<U256, _> = client
            .request(
                "eth_estimateGas",
                vec![
                    serde_json::json!({ "from": FUNDED, "to": UNFUNDED, "data": "0x01" }),
                    serde_json::json!("latest"),
                    looping,
                    serde_json::json!({ "gasLimit": "0x186a0" }),
                ],
            )
            .await;

        match res {
            Err(alloy_json_rpc::RpcError::ErrorResp(error)) => {
                assert_eq!(
                    (error.code, &*error.message),
                    (-32000, "gas required exceeds allowance (100000)")
                );
            }
            other => panic!("expected an RPC error, got {other:?}"),
        }
    })
    .await;
}

/// A raised `blockOverrides.gasLimit` does not lift the search ceiling past the RPC gas cap.
/// The target reverts with the gas it was handed, so the test reads the ceiling off the first
/// execution instead of running it out.
#[tokio::test]
async fn estimate_gas_ceiling_stays_within_the_rpc_gas_cap_via_rpc() {
    let cap = reth_node_core::args::RpcServerArgs::default().rpc_gas_cap;

    with_mantle_rpc_client(|client| async move {
        // GAS PUSH1 0 MSTORE PUSH1 32 PUSH1 0 REVERT
        let probe = serde_json::json!({ UNFUNDED: { "code": "0x5a60005260206000fd" } });
        let res: Result<U256, _> = client
            .request(
                "eth_estimateGas",
                vec![
                    serde_json::json!({ "from": FUNDED, "to": UNFUNDED, "data": "0x01" }),
                    serde_json::json!("latest"),
                    probe,
                    serde_json::json!({ "gasLimit": "0x10000000000" }),
                ],
            )
            .await;

        let Err(alloy_json_rpc::RpcError::ErrorResp(error)) = res else {
            panic!("expected the probe's revert, got {res:?}");
        };
        let data: alloy_primitives::Bytes =
            serde_json::from_str(error.data.as_deref().expect("revert data").get())
                .expect("hex data");
        let gas_left = U256::from_be_slice(&data);
        // What is left once the transaction's intrinsic gas is paid.
        assert!(
            gas_left < U256::from(cap) && gas_left > U256::from(cap - 50_000),
            "the first execution must run at the {cap} cap, it had {gas_left}"
        );
    })
    .await;
}
