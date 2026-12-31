//! Smoke test for the proofs-history sidecar wiring.
//!
//! This exists because the wiring is exactly the kind of thing that fails *silently*: the
//! `--proofs-history` flags parse fine, the node starts clean, and nothing warns you that the
//! ExEx and the RPC overrides were never installed — you find out when a historical
//! `eth_getProof` is slow in production. The test asserts on effects only the real wiring can
//! produce, and it goes through the same
//! [`with_proofs_history`](mantle_reth_cli::proofs_history::with_proofs_history) entry point the
//! shipped binary uses.

use crate::helpers::{
    mantle_payload_attributes, mantle_test_chain_spec, with_configured_mantle_node_opts,
    with_configured_mantle_node_rpc_opts,
};
use alloy_json_rpc::RpcError;
use alloy_primitives::Address;
use mantle_reth_cli::node::MantleNode;
use mantle_reth_integration_tests::TransportError;
use reth_node_api::TreeConfig;
use reth_node_core::args::RpcServerArgs;
use reth_optimism_node::args::{ProofsHistoryStorageArgs, ProofsStorageVersion, RollupArgs};
use serde_json::Value;

/// `debug_proofsSyncStatus` only exists when the debug override is installed, and the sidecar only
/// reports a window once the ExEx has actually written to it. Both halves of the wiring have to be
/// live for this to pass — which is precisely what regressed when the flags were a silent no-op.
#[tokio::test]
async fn proofs_history_wiring_serves_sidecar_rpc() {
    let sidecar = tempfile::tempdir().expect("tempdir");
    let sidecar_path = sidecar.path().join("proofs");

    let args = RollupArgs {
        proofs_history: true,
        history: ProofsHistoryStorageArgs {
            storage_path: Some(sidecar_path.clone()),
            storage_version: Some(ProofsStorageVersion::V2),
        },
        ..Default::default()
    };

    // As on the proof nodes since v1.7.0: debug on HTTP, only eth on WS. Different modules need
    // their own WS port.
    let ws_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut rpc = RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("eth,net,web3,debug".parse().unwrap())
        .with_ws()
        .with_ws_api("eth".parse().unwrap());
    rpc.ws_port = ws_port.local_addr().unwrap().port();
    drop(ws_port);
    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        Some((args, sidecar_path)),
        rpc,
        async |node, client| {
            // 1. The debug override is installed. Without the wiring this is `Method not found` —
            //    which is exactly how the silent no-op presented in production.
            let status: Value = client
                .request("debug_proofsSyncStatus", ())
                .await
                .expect("debug_proofsSyncStatus should exist once the overrides are installed");

            let earliest = status["earliest"].as_u64().expect("earliest in window");
            let latest = status["latest"].as_u64().expect("latest in window");
            assert!(
                latest >= earliest,
                "sidecar window should be coherent, got earliest={earliest} latest={latest}"
            );

            // 2. `eth_getProof` inside the window is served from the sidecar.
            let proof: Value = client
                .request(
                    "eth_getProof",
                    (Address::ZERO, Vec::<String>::new(), format!("0x{latest:x}")),
                )
                .await
                .expect("in-window eth_getProof should be served");
            assert!(proof["accountProof"].is_array(), "expected an account proof back");

            // 3. Below the window the sidecar refuses rather than silently falling back to the
            //    revert-based path. This is the assertion that proves the override is actually in
            //    the request path: the native implementation would happily answer here.
            if earliest > 0 {
                let below = format!("0x{:x}", earliest - 1);
                let out: Result<Value, _> = client
                    .request("eth_getProof", (Address::ZERO, Vec::<String>::new(), below))
                    .await;
                assert!(
                    out.is_err(),
                    "below-window eth_getProof must fail, not fall back to the native path"
                );
            }

            // 4. The debug overrides are not served on a transport without the debug namespace.
            let ws = node.inner.rpc_server_handle().ws_client().await.expect("ws client");
            let error = ws
                .request::<_, Value>("debug_proofsSyncStatus", ())
                .await
                .expect_err("debug is not enabled on WS");
            assert!(
                matches!(&error, RpcError::ErrorResp(error) if error.code == -32601),
                "debug_proofsSyncStatus must not be registered on WS: {error:?}"
            );
        },
    )
    .await;
}

/// The auth port serves the sidecar-backed `eth_getProof` too.
///
/// reth serves `eth_getProof` on the auth port through `EngineEthApi` whatever modules are
/// selected, and that version refuses anything further below the tip than `--rpc.eth-proof-window`
/// (default 0) with `ExceedsMaxProofWindow`. op-node with `--fetch-withdrawal-root-from-state`
/// asks the auth port for these proofs to compute output roots, so the hook has to replace the
/// method there as well as on HTTP/WS/IPC. Genesis is in the sidecar (it is seeded there) but two
/// blocks below the tip: only the sidecar's `eth_getProof` answers it.
#[tokio::test]
async fn proofs_history_serves_auth_port_get_proof() {
    let sidecar = tempfile::tempdir().expect("tempdir");
    let sidecar_path = sidecar.path().join("proofs");

    let args = RollupArgs {
        proofs_history: true,
        history: ProofsHistoryStorageArgs {
            storage_path: Some(sidecar_path.clone()),
            storage_version: Some(ProofsStorageVersion::V2),
        },
        ..Default::default()
    };

    // Pin the window reth's own `eth_getProof` allows: the test tells the two versions apart only
    // while genesis, two blocks below the tip, is outside it.
    let mut rpc = RpcServerArgs::default().with_unused_ports().with_http();
    rpc.rpc_eth_proof_window = 0;
    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        Some((args, sidecar_path)),
        rpc,
        async |node, client| {
            let mut node = node;
            for _ in 0..2 {
                let block = node.advance_block().await.expect("mine block");
                node.sync_to(block.block().hash()).await.expect("settle block");
            }

            let params = (Address::ZERO, Vec::<String>::new(), "0x0");
            let auth = node.inner.auth_server_handle().http_client();
            let from_auth: Value =
                auth.request("eth_getProof", params.clone()).await.unwrap_or_else(|error| {
                    panic!(
                        "auth port eth_getProof below the proof window must be served from the \
                         sidecar, got {error:?}"
                    )
                });
            assert!(from_auth["accountProof"].is_array(), "expected an account proof back");

            // Same answer as the HTTP override, which reads the sidecar.
            let from_http: Value =
                client.request("eth_getProof", params).await.expect("HTTP eth_getProof");
            assert_eq!(from_auth, from_http, "auth and HTTP eth_getProof must agree");
        },
    )
    .await;
}

/// The sidecar's `eth_getProof` only goes on the transports whose module selection enables `eth`.
///
/// Here HTTP serves `net,web3` and WS serves `eth`. reth does not put `eth_getProof` on HTTP, and
/// neither must the proofs-history hook. On WS the method is the sidecar's: genesis is two blocks
/// below the tip, outside reth's own `--rpc.eth-proof-window` (0), and only the sidecar answers it.
#[tokio::test]
async fn proofs_history_get_proof_follows_module_selection() {
    let sidecar = tempfile::tempdir().expect("tempdir");
    let sidecar_path = sidecar.path().join("proofs");

    let args = RollupArgs {
        proofs_history: true,
        history: ProofsHistoryStorageArgs {
            storage_path: Some(sidecar_path.clone()),
            storage_version: Some(ProofsStorageVersion::V2),
        },
        ..Default::default()
    };

    // Different modules need their own WS port.
    let ws_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut rpc = RpcServerArgs::default()
        .with_unused_ports()
        .with_http()
        .with_http_api("net,web3".parse().unwrap())
        .with_ws()
        .with_ws_api("eth".parse().unwrap());
    rpc.ws_port = ws_port.local_addr().unwrap().port();
    drop(ws_port);
    rpc.rpc_eth_proof_window = 0;
    with_configured_mantle_node_rpc_opts(
        MantleNode::default(),
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        Some((args, sidecar_path)),
        rpc,
        async |node, client| {
            let mut node = node;
            for _ in 0..2 {
                let block = node.advance_block().await.expect("mine block");
                node.sync_to(block.block().hash()).await.expect("settle block");
            }
            let params = (Address::ZERO, Vec::<String>::new(), "0x0");

            let error = client
                .request::<_, Value>("eth_getProof", params.clone())
                .await
                .expect_err("eth is not enabled on HTTP");
            assert!(
                matches!(&error, RpcError::ErrorResp(error) if error.code == -32601),
                "eth_getProof must not be registered on HTTP: {error:?}"
            );

            let ws = node.inner.rpc_server_handle().ws_client().await.expect("ws client");
            let proof: Value = ws.request("eth_getProof", params).await.unwrap_or_else(|error| {
                panic!(
                    "WS eth_getProof below the proof window must be served from the sidecar, got \
                     {error:?}"
                )
            });
            assert!(proof["accountProof"].is_array(), "expected an account proof back");
        },
    )
    .await;
}

/// `--proofs-history.prefetch-threads` reaches the ExEx.
///
/// With a non-zero value the ExEx's engine spawns a `proofs-prefetch` thread that warms the
/// sidecar's pages; with 0, the default, it spawns none. No other test sets the flag, so the
/// thread showing up in this process means this node's ExEx got the value.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn proofs_history_passes_prefetch_threads() {
    const PREFETCH_THREAD: &str = "proofs-prefetch";

    let sidecar = tempfile::tempdir().expect("tempdir");
    let sidecar_path = sidecar.path().join("proofs");

    let args = RollupArgs {
        proofs_history: true,
        proofs_history_prefetch_threads: 2,
        history: ProofsHistoryStorageArgs {
            storage_path: Some(sidecar_path.clone()),
            storage_version: Some(ProofsStorageVersion::V2),
        },
        ..Default::default()
    };

    with_configured_mantle_node_opts(
        MantleNode::default(),
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        Some((args, sidecar_path)),
        async |_node, _client| {
            // The ExEx starts its engine shortly after launch, not before it.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !thread_names().iter().any(|name| name == PREFETCH_THREAD) {
                assert!(
                    std::time::Instant::now() < deadline,
                    "no {PREFETCH_THREAD} thread: --proofs-history.prefetch-threads did not reach \
                     the ExEx"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        },
    )
    .await;
}

/// The names of this process's threads.
#[cfg(target_os = "linux")]
fn thread_names() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .expect("list /proc/self/task")
        .filter_map(|task| std::fs::read_to_string(task.ok()?.path().join("comm")).ok())
        .map(|name| name.trim_end().to_owned())
        .collect()
}

/// The names of this process's threads.
#[cfg(target_os = "macos")]
fn thread_names() -> Vec<String> {
    use libproc::{
        proc_pid::{ListThreads, listpidinfo, pidinfo},
        task_info::TaskAllInfo,
        thread_info::ThreadInfo,
    };

    let pid = std::process::id() as i32;
    let count = pidinfo::<TaskAllInfo>(pid, 0).expect("task info").ptinfo.pti_threadnum;
    // Room for threads started since the count was read.
    listpidinfo::<ListThreads>(pid, count as usize * 2)
        .expect("list threads")
        .into_iter()
        .filter_map(|thread| pidinfo::<ThreadInfo>(pid, thread).ok())
        .map(|info| {
            let name: Vec<u8> =
                info.pth_name.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
            String::from_utf8_lossy(&name).into_owned()
        })
        .collect()
}

/// Regression: enabling `--proofs-history` must not drop the Mantle RPC extensions.
///
/// reth keeps a single `extend_rpc_modules` hook slot. The proofs-history wiring installs its own
/// hook, which used to overwrite the one `MantleNode::add_ons` installed, so on every
/// proofs-history node the Mantle-only methods (`eth_estimateTotalFee`,
/// `eth_sendRawTransactionWithPreconf`) silently answered `-32601 Method not found` — with no
/// startup warning. The wiring now composes both, so these methods stay registered.
///
/// The assertion is only about registration: each method may still reject these dummy arguments,
/// but a registered method never returns `-32601`.
#[tokio::test]
async fn proofs_history_keeps_mantle_rpc_extensions() {
    const METHOD_NOT_FOUND: i32 = -32601;

    let sidecar = tempfile::tempdir().expect("tempdir");
    let sidecar_path = sidecar.path().join("proofs");

    let args = RollupArgs {
        proofs_history: true,
        history: ProofsHistoryStorageArgs {
            storage_path: Some(sidecar_path.clone()),
            storage_version: Some(ProofsStorageVersion::V2),
        },
        ..Default::default()
    };

    with_configured_mantle_node_opts(
        MantleNode::default(),
        mantle_test_chain_spec(),
        mantle_payload_attributes,
        TreeConfig::default(),
        Some((args, sidecar_path)),
        async |_node, client| {
            // `eth_estimateTotalFee(tx, block)` — Mantle-only; with the hook dropped this was
            // `-32601`.
            let fee: Result<Value, TransportError> = client
                .request(
                    "eth_estimateTotalFee",
                    (serde_json::json!({
                        "from": Address::ZERO,
                        "to": Address::ZERO,
                        "value": "0x0",
                    }),),
                )
                .await;
            assert_registered("eth_estimateTotalFee", &fee, METHOD_NOT_FOUND);

            // `eth_sendRawTransactionWithPreconf(raw)` — Mantle-only. With preconf disabled and no
            // sequencer configured it rejects with a different error, but it is registered.
            let preconf: Result<Value, TransportError> =
                client.request("eth_sendRawTransactionWithPreconf", ("0x",)).await;
            assert_registered("eth_sendRawTransactionWithPreconf", &preconf, METHOD_NOT_FOUND);
        },
    )
    .await;
}

/// Asserts a JSON-RPC call reached a registered method: it either succeeded or failed with
/// something other than `-32601 Method not found`.
fn assert_registered(method: &str, out: &Result<Value, TransportError>, not_found: i32) {
    if let Err(alloy_json_rpc::RpcError::ErrorResp(err)) = out {
        assert_ne!(
            err.code,
            i64::from(not_found),
            "{method} must stay registered with --proofs-history, got -32601: {err}"
        );
    }
}
