//! Integration tests for Mantle op-reth node.
//!
//! Each `[[test]]` target is its own crate root, so machinery shared between
//! suites lives here rather than in any one target's `helpers`.

pub use alloy_json_rpc::ErrorPayload;
pub use alloy_rpc_client::RpcClient;
/// `RpcError<TransportErrorKind>`: what every `RpcClient` call returns on failure.
pub use alloy_transport::TransportError;

/// The JSON-RPC error response carried by `err`.
///
/// Panics with the original error when `err` is not an error response (a
/// transport, serialization or null-response failure), so a test that expects
/// the server to reject a request fails loudly when the request never reached
/// it.
pub fn rpc_error(err: &TransportError) -> &ErrorPayload {
    err.as_error_resp().unwrap_or_else(|| panic!("expected a JSON-RPC error response, got {err}"))
}

/// Launches a `MantleNode` on a temporary datadir and returns
/// `(NodeTestContext, http client, Wallet, chain_id)`.
///
/// `$node` is the fully-configured node to launch; `$payload_attributes` is the
/// attributes builder handed to `NodeTestContext`. Suites wrap this with their
/// own subsystem setup — see `launch_preconf_node!`.
#[macro_export]
macro_rules! launch_mantle_node {
    ($chain_spec:expr, $node:expr, $payload_attributes:expr) => {
        $crate::launch_mantle_node!(
            $chain_spec,
            $node,
            $payload_attributes,
            persist_each_block = false
        )
    };
    (
        $chain_spec:expr, $node:expr, $payload_attributes:expr,persist_each_block = $persist:expr
        $(, rpc_pending_block = $pending_kind:expr)?
        $(, rpc = $rpc:expr)?
    ) => {{
        async {
            use mantle_reth_cli::node::MantleNode;
            use reth_chainspec::EthChainSpec;
            use reth_db::test_utils::create_test_rw_db_with_path;
            use reth_e2e_test_utils::{node::NodeTestContext, wallet::Wallet};
            use reth_node_builder::{EngineNodeLauncher, Node, NodeBuilder, NodeConfig};
            use reth_node_core::args::{DatadirArgs, RpcServerArgs};
            use reth_provider::providers::BlockchainProvider;
            use reth_tasks::Runtime;

            let chain_spec = $chain_spec;
            let chain_id = chain_spec.chain().id();
            let wallet = Wallet::default().with_chain_id(chain_id);

            let mut config: NodeConfig<reth_optimism_chainspec::OpChainSpec> =
                NodeConfig::new(chain_spec)
                    .with_unused_ports()
                    .with_datadir_args(DatadirArgs {
                        datadir: reth_db::test_utils::tempdir_path().into(),
                        ..Default::default()
                    })
                    .with_rpc(RpcServerArgs::default().with_unused_ports().with_http());
            $(config.rpc.rpc_pending_block = $pending_kind;)?
            $(config.rpc = $rpc;)?
            config.network.discovery.discv5_port = Some(0);
            config.network.discovery.discv5_port_ipv6 = Some(0);
            // An isolated single node has no peers to discover, and building
            // the resolver reads the host's nameserver list: hickory 0.26
            // rejects a scoped link-local entry (`fe80::...%en0`), which some
            // machines get from IPv6 router advertisements, and the node then
            // fails to launch.
            config.network.discovery.disable_dns_discovery = true;

            let db = create_test_rw_db_with_path(
                config
                    .datadir
                    .datadir
                    .unwrap_or_chain_default(config.chain.chain(), config.datadir.clone())
                    .db(),
            );

            let node_type: MantleNode = $node;

            let runtime = Runtime::test();
            let node_handle = NodeBuilder::new(config)
                .with_database(db)
                .with_types_and_provider::<MantleNode, BlockchainProvider<_>>()
                .with_components(node_type.components())
                .with_add_ons(node_type.add_ons())
                .launch_with_fn(|builder| {
                    let mut launcher = EngineNodeLauncher::new(
                        runtime.clone(),
                        builder.config.datadir(),
                        Default::default(),
                    );
                    if $persist {
                        launcher.engine_tree_config = launcher
                            .engine_tree_config
                            .with_persistence_threshold(0)
                            .with_memory_block_buffer_target(0);
                    }
                    builder.launch_with(launcher)
                })
                .await
                .expect("MantleNode failed to launch");

            let http = node_handle
                .node
                .rpc_server_handle()
                .http_client()
                .expect("HTTP RPC must be enabled");

            let node_ctx =
                NodeTestContext::new(node_handle.node, $payload_attributes).await.unwrap();

            (node_ctx, http, wallet, chain_id)
        }
    }};
}
