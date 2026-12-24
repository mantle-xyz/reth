#![allow(missing_docs, rustdoc::missing_crate_level_docs)]

use eyre::ErrReport;
use mantle_reth_cli::{
    MantleArgs, MantleConfigs, MantleNode, proofs_history::with_proofs_history_launch_ctx,
    seed_blockchain_tree_metrics, spawn_proofs_db_metrics,
};
use mantle_reth_preconf::{PreconfServiceBuilder, seed_preconf_metrics};
use reth_db::DatabaseEnv;
use reth_db_api::database_metrics::DatabaseMetrics;
use reth_node_builder::{NodeBuilder, WithLaunchContext};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_node::args::RollupArgs;
use reth_optimism_trie::{OpProofsStore, db::MdbxProofsStorage};
use std::sync::Arc;
use tracing::{info, warn};

#[global_allocator]
static ALLOC: reth_cli_util::allocator::Allocator = reth_cli_util::allocator::new_allocator();

#[cfg(all(feature = "jemalloc-prof", unix))]
#[unsafe(export_name = "_rjem_malloc_conf")]
static MALLOC_CONF: &[u8] = b"prof:true,prof_active:true,lg_prof_sample:19\0";

fn main() {
    reth_cli_util::sigsegv_handler::install();
    mantle_reth_cli::version::init_mantle_version();

    if std::env::var_os("RUST_BACKTRACE").is_none() {
        unsafe {
            std::env::set_var("RUST_BACKTRACE", "1");
        }
    }

    // op-reth's own entrypoint: defaults state masking to 0 and rejects a nonzero value and the
    // other arguments op-reth does not support.
    let cli = reth_optimism_cli::Cli::<MantleArgs>::parse_with_denied_args();
    if let Err(err) = cli.run(
        async move |builder, args| {
            info!(target: "reth::cli", "Launching Mantle node");
            let mut node = MantleNode::new(args.rollup.clone());
            // reth never passes this flag on to the `eth` API.
            // EVM2-TODO: not compiled or run yet. Once this crate builds, check that
            // `eth_sendRawTransactionSync` waits as long as the flag says, also with the flashblocks
            // consumer on, and add a test that launches a node to `mantle-reth-integration-tests`.
            node.op_node.send_raw_transaction_sync_timeout =
                Some(builder.config().rpc.rpc_send_raw_transaction_sync_timeout);
            let rollup = args.rollup.clone();
            let sweep_interval_given = args.preconf.sweep_interval_ms.is_some();
            let MantleConfigs { preconf: preconf_cfg, publisher: flashblocks_cfg, consumer } =
                args.into_configs()?;
            let preconf_enabled = preconf_cfg.is_some();
            let consumer_enabled = consumer.is_some();
            if flashblocks_cfg.is_some() && consumer.is_some() {
                warn!(
                    target: "reth::cli",
                    "Mantle flashblocks publisher and consumer are both enabled; this node will \
                     subscribe to a stream it may itself produce",
                );
            }
            if let Some(fb) = flashblocks_cfg.as_ref() {
                info!(
                    target: "reth::cli",
                    "Mantle flashblocks ENABLED (publish={}:{}, block_time={:?}, leeway={:?})",
                    fb.addr, fb.port, fb.block_time, fb.leeway_time,
                );
                if sweep_interval_given {
                    warn!(
                        target: "reth::cli",
                        "--preconf.sweep-interval-ms is superseded by --flashblocks.block-time while flashblocks are enabled",
                    );
                }
            } else {
                info!(
                    target: "reth::cli",
                    "Mantle flashblocks DISABLED (pass --flashblocks.enable to opt in)",
                );
            }
            match preconf_cfg {
                Some(mut cfg) => {
                    let all = cfg.all_preconfs;
                    // The journal is mandatory. When the operator did not pass
                    // `--preconf.journal-path`, default to a datadir-relative
                    // path resolved via reth's own datadir resolver.
                    if cfg.journal_path.is_none() {
                        cfg.journal_path = Some(
                            builder
                                .config()
                                .datadir()
                                .data_dir()
                                .join("mantle-preconf")
                                .join("journal.jsonl"),
                        );
                    }
                    let journal = cfg.journal_path.clone();
                    let whitelist = cfg.whitelist_contract;
                    let mut svc = PreconfServiceBuilder::from_config(cfg)
                        .await
                        .map_err(|e| eyre::eyre!("preconf service init: {e}"))?;
                    // Bind here rather than inside a task: a port already in
                    // use should stop the node with a clear message, not leave
                    // it running with an endpoint nobody is serving.
                    if let Some(fb) = flashblocks_cfg {
                        let addr = format!("{}:{}", fb.addr, fb.port);
                        svc.bind_flashblocks(fb).map_err(|e| {
                            eyre::eyre!("flashblocks publisher could not bind {addr}: {e}")
                        })?;
                    }
                    node = node.with_preconf(svc);
                    info!(
                        target: "reth::cli",
                        "Mantle preconf ENABLED (all_preconfs={all}, whitelist_contract={whitelist:?}, journal={journal:?})",
                    );
                }
                None => {
                    info!(
                        target: "reth::cli",
                        "Mantle preconf DISABLED (pass --preconf.enable to opt in)",
                    );
                }
            }
            match consumer {
                Some(cfg) => {
                    info!(
                        target: "reth::cli",
                        url = %mantle_reth_flashblocks::redact_ws_url(cfg.websocket_url.as_str()),
                        max_leading_depth = cfg.max_leading_depth,
                        "Mantle flashblock consumer ENABLED",
                    );
                    node = node.with_flashblocks(cfg);
                }
                None => {
                    info!(
                        target: "reth::cli",
                        "Mantle flashblock consumer DISABLED (pass --flashblocks.websocket-url to opt in)",
                    );
                }
            }

            launch_node(builder, node, rollup, preconf_enabled, consumer_enabled).await
        },
    ) {
        eprintln!("Error: {err:?}");
        std::process::exit(1);
    }
}

/// Launches the node, installing the proofs-history sidecar when `--proofs-history` is set.
///
/// Without the flag this is the plain launch path. With it, the ExEx (write side), the
/// `eth_getProof` / `debug_*` RPC overrides (read side), and the storage metrics task are
/// wired up against a shared MDBX sidecar handle.
///
/// The preconf whitelist cold start + watcher deliberately do **not** live in the
/// `on_node_started` hooks below. Those run once the RPC server, payload builder and
/// consensus engine are already accepting work, and a preconf tx admitted before the
/// allowlists have loaded would be refused for good — the door is asked once
/// per transaction and never again. They run inside
/// `MantlePoolBuilder::build_pool` instead; see the comment there.
async fn launch_node(
    builder: WithLaunchContext<NodeBuilder<DatabaseEnv, OpChainSpec>>,
    node: MantleNode,
    args: RollupArgs,
    preconf_enabled: bool,
    consumer_enabled: bool,
) -> eyre::Result<(), ErrReport> {
    if !args.proofs_history {
        let handle = builder
            .node(node)
            .on_node_started(move |full_node| {
                seed_blockchain_tree_metrics(&full_node.provider);
                // Pre-register preconf metric series (0 baseline). Preconf-only.
                if preconf_enabled {
                    seed_preconf_metrics();
                }
                // Same for the consumer's own series, which are seeded by its
                // crate rather than by `seed_preconf_metrics` — a node can run
                // the consumer without preconf at all.
                if consumer_enabled {
                    mantle_reth_flashblocks::Metrics::init();
                }
                Ok(())
            })
            .launch()
            .await?;
        return handle.node_exit_future.await;
    }

    let path = args.history.resolve_storage_path(builder.config().datadir().as_ref());

    // v2 is the only proofs storage format since op-reth v2.8.0; same check as its `launch_node`.
    info!(target: "reth::cli", "Using on-disk storage for proofs history");
    let mdbx = Arc::new(
        MdbxProofsStorage::new(&path)
            .map_err(|e| eyre::eyre!("Failed to create MdbxProofsStorage: {e}"))?,
    );
    if mdbx.holds_only_legacy_v1_data()? {
        eyre::bail!(
            "Proofs storage at {} only holds legacy v1 data. Delete the proofs storage \
             directory (or use a fresh --proofs-history.storage-path), then run \
             'op-reth proofs init --proofs-history.storage-path <PATH>'.",
            path.display()
        );
    }
    launch_with_proof_history(builder, node, args, mdbx, preconf_enabled, consumer_enabled).await
}

/// Installs the ExEx, RPC overrides, and metrics hook for proof history, then launches the node.
async fn launch_with_proof_history<S>(
    builder: WithLaunchContext<NodeBuilder<DatabaseEnv, OpChainSpec>>,
    node: MantleNode,
    args: RollupArgs,
    mdbx: Arc<S>,
    preconf_enabled: bool,
    consumer_enabled: bool,
) -> eyre::Result<(), ErrReport>
where
    S: OpProofsStore + DatabaseMetrics + Send + Sync + 'static,
{
    let metrics_mdbx = mdbx.clone();

    // Captured before `node` is moved into the builder: reth keeps a single
    // `extend_rpc_modules` slot, so the proofs-history hook has to re-install the Mantle
    // extensions itself (see `install_mantle_rpc_extensions`) rather than letting
    // `MantleNode::add_ons` own that slot.
    let sequencer_url = node.op_node.args.sequencer.clone();
    let sequencer_headers = node.op_node.args.sequencer_headers.clone();
    let preconf = node.preconf.clone();
    let flashblocks_cfg = node.flashblocks.clone();

    let builder = builder.node(node).on_node_started(move |full_node| {
        seed_blockchain_tree_metrics(&full_node.provider);
        // Pre-register preconf metric series (0 baseline). Preconf-only.
        if preconf_enabled {
            seed_preconf_metrics();
        }
        // See the matching block in `launch_node`.
        if consumer_enabled {
            mantle_reth_flashblocks::Metrics::init();
        }
        spawn_proofs_db_metrics(
            full_node.task_executor,
            metrics_mdbx,
            full_node.config.metrics.push_gateway_interval,
        );
        Ok(())
    });

    let handle = with_proofs_history_launch_ctx(
        builder,
        &args,
        mdbx,
        sequencer_url,
        sequencer_headers,
        preconf,
        flashblocks_cfg,
    )
    .launch()
    .await?;

    handle.node_exit_future.await
}
