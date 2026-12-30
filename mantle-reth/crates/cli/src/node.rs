//! Mantle node type configuration.
//!
//! [`MantleNode`] wraps [`OpNode`](reth_optimism_node::OpNode) and swaps two of
//! its component builders: the pool builder becomes [`MantlePoolBuilder`],
//! which layers Mantle-specific transaction validation on top of the OP stack
//! checks, and the payload builder becomes [`MantlePreconfServiceBuilder`].
//! When a flashblock consumer is configured it also installs `eth_*` RPC
//! overrides that answer the `pending` tag from flashblock state.

use crate::txpool::MantleTransactionValidator;
use alloy_consensus::BlockHeader;
use mantle_reth_flashblocks::{
    EthApiExt as FlashblocksEthApiExt, EthApiOverrideServer as _,
    EthPubSub as FlashblocksEthPubSub, EthPubSubApiServer as _, FlashblocksConfig,
    FlashblocksState, FlashblocksSubscriber,
};
use mantle_reth_preconf::{
    MantlePreconfServiceBuilder, PreconfAdmission, PreconfClassifier, PreconfConfig,
    PreconfServiceBuilder, PreconfTxSet, admission::capacity_from_pool_config, bootstrap_whitelist,
    run_whitelist_watcher,
};
use mantle_reth_rpc_ext::{MantleEthApiExtServer, MantleRpcExt};
use op_alloy_consensus::OpTxEnvelope;
use reth_evm::ConfigureEvm;
use reth_node_api::{FullNodeComponents, PrimitivesTy, TxTy};
use reth_node_builder::{
    BuilderContext, Node, NodeAdapter, NodeComponentsBuilder,
    components::{ComponentsBuilder, PoolBuilder, PoolBuilderConfigOverrides, TxPoolBuilder},
    node::{FullNodeTypes, NodeTypes},
};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_forks::OpHardforks;
use reth_optimism_node::{
    DerivedPayloadServiceBuilder, OpAddOns, OpConsensusBuilder, OpExecutorBuilder,
    OpNetworkBuilder, OpNodeTypes, args::RollupArgs, engine::OpEngineTypes,
};
use reth_optimism_payload_builder::config::{OpBuilderConfig, OpDAConfig, OpGasLimitConfig};
use reth_optimism_primitives::OpPrimitives;
use reth_optimism_storage::OpStorage;
use reth_optimism_txpool::{OpPool, OpPooledTransaction, OpPooledTx};
use reth_provider::{BlockReaderIdExt, CanonStateSubscriptions};
use reth_rpc_builder::RethRpcModule;
use reth_transaction_pool::{
    CoinbaseTipOrdering, EthPoolTransaction, Pool, TransactionValidationTaskExecutor,
    blobstore::DiskFileBlobStore, validate::ValidationTask,
};
use tracing::info;

use std::sync::Arc;

/// Type alias for the Mantle transaction pool.
///
/// Same structure as `OpTransactionPool` but the inner validator chain is:
///
/// ```text
/// MantleTransactionValidator<OpTransactionValidator<...>>
/// ```
///
/// The pool knows nothing about preconf: the preconf replacement guard and
/// per-tx gas ceiling are `PreconfAdmission`'s judgements, on a path the pool
/// is not part of. The same chain is shared with admission rather than
/// duplicated, so both give one answer to "is this transaction valid".
pub type MantleTransactionPool<Client, S, Evm, T = OpPooledTransaction> = OpPool<
    Pool<
        TransactionValidationTaskExecutor<
            MantleTransactionValidator<
                reth_optimism_txpool::OpTransactionValidator<Client, T, Evm>,
            >,
        >,
        CoinbaseTipOrdering<T>,
        S,
    >,
>;

/// Mantle pool builder.
///
/// Wraps [`OpPoolBuilder`] but adds [`MantleTransactionValidator`] to reject:
/// - EIP-155 unprotected transactions (legacy type 0 without `chain_id`)
/// - Legacy `MetaTx` transactions (disabled since `MantleEverest`)
///
/// Mantle does not use OP Stack interop, so supervisor/interop logic is omitted.
#[derive(Debug, Clone)]
pub struct MantlePoolBuilder<T = OpPooledTransaction> {
    pool_config_overrides: PoolBuilderConfigOverrides,
    enable_tx_conditional: bool,
    /// The operator's gas limit, shared with the payload builder.
    gas_limit_config: OpGasLimitConfig,
    /// Optional preconfirmation wiring. `None` ⇒ preconf disabled and the pool
    /// is built exactly as upstream builds it. `Some(_)` ⇒ the journal restore
    /// that runs once the pool is up is driven by the provided `cfg` / `fifo`.
    preconf: Option<PreconfWiring>,
    _pd: core::marker::PhantomData<T>,
}

/// Preconf wiring bundle held by [`MantlePoolBuilder`]. Constructed and
/// owned by the preconf service builder; the pool builder only needs the
/// shared handles.
#[derive(Debug, Clone)]
pub struct PreconfWiring {
    /// Runtime preconf configuration; cloned into the validator.
    pub cfg: Arc<PreconfConfig>,
    /// Owns the allowlists and the commitment records. Shared with the RPC
    /// handler and the payload builder — see `PreconfServiceBuilder` for why
    /// there is exactly one instance.
    pub classifier: Arc<PreconfClassifier>,
    /// Commitment fifo shared between validator, RPC handler, and builder.
    pub fifo: Arc<PreconfTxSet>,
    /// Handle to the application-level service builder — used by
    /// [`MantlePoolBuilder::build_pool`] to run [`PreconfServiceBuilder::start`]
    /// immediately after the pool is up, replaying any journaled commitments
    /// into the fifo before the canon handler or the payload builder is spawned.
    /// `None` when preconf is disabled on the node (the default pass-through
    /// path).
    pub svc: Option<Arc<PreconfServiceBuilder>>,
}

impl<T> Default for MantlePoolBuilder<T> {
    fn default() -> Self {
        Self {
            pool_config_overrides: Default::default(),
            enable_tx_conditional: false,
            gas_limit_config: OpGasLimitConfig::default(),
            preconf: None,
            _pd: core::marker::PhantomData,
        }
    }
}

impl<T> MantlePoolBuilder<T> {
    /// Sets the `enable_tx_conditional` flag.
    pub fn with_enable_tx_conditional(mut self, enable_tx_conditional: bool) -> Self {
        self.enable_tx_conditional = enable_tx_conditional;
        self
    }

    /// Shares the operator's gas limit with the pool's validator.
    pub fn with_gas_limit_config(mut self, gas_limit_config: OpGasLimitConfig) -> Self {
        self.gas_limit_config = gas_limit_config;
        self
    }

    /// Sets the [`PoolBuilderConfigOverrides`].
    pub fn with_pool_config_overrides(
        mut self,
        pool_config_overrides: PoolBuilderConfigOverrides,
    ) -> Self {
        self.pool_config_overrides = pool_config_overrides;
        self
    }

    /// Enable preconfirmation: thread `cfg`, `fifo`, and the service builder
    /// handle into admission and the startup restore. The journal is mandatory
    /// and carried by `svc` (read via [`PreconfServiceBuilder::journal`]).
    pub fn with_preconf(
        mut self,
        cfg: Arc<PreconfConfig>,
        classifier: Arc<PreconfClassifier>,
        fifo: Arc<PreconfTxSet>,
        svc: Arc<PreconfServiceBuilder>,
    ) -> Self {
        self.preconf = Some(PreconfWiring { cfg, classifier, fifo, svc: Some(svc) });
        self
    }
}

impl<N, T, Evm> PoolBuilder<N, Evm> for MantlePoolBuilder<T>
where
    N: FullNodeTypes<Types: NodeTypes<ChainSpec: OpHardforks, Primitives = OpPrimitives>>,
    T: EthPoolTransaction<Consensus = TxTy<N::Types>> + OpPooledTx,
    Evm: ConfigureEvm<Primitives = PrimitivesTy<N::Types>> + Clone + 'static,
    // Admission converts the pool's consensus transaction into `OpTxEnvelope`
    // before it reaches the queue. This bound makes the conversion path
    // discoverable to the compiler; for any OP-stack `NodePrimitives` it is
    // satisfied by `impl From<OpTransactionSigned> for OpTxEnvelope`.
    OpTxEnvelope: From<TxTy<N::Types>>,
{
    type Pool = MantleTransactionPool<N::Provider, DiskFileBlobStore, Evm, T>;

    async fn build_pool(
        self,
        ctx: &BuilderContext<N>,
        evm_config: Evm,
    ) -> eyre::Result<Self::Pool> {
        let blob_store = reth_node_builder::components::create_blob_store(ctx)?;

        // Resolve preconf wiring once. When no caller has wired up preconf
        // (`with_preconf` not invoked), `preconf_svc` is `None` and the journal
        // restore below is skipped outright; the default-disabled cfg /
        // classifier / fifo exist only so these bindings are unconditional.
        // No journal handle is pulled out here: nothing in this scope needs one —
        // rotation reaches it through `svc.journal()` in `MantleNode::add_ons`.
        let (preconf_cfg, preconf_classifier, preconf_fifo, preconf_svc) =
            match self.preconf.clone() {
                Some(p) => (p.cfg, p.classifier, p.fifo, p.svc),
                None => {
                    let cfg = PreconfConfig::default();
                    let classifier = Arc::new(PreconfClassifier::from_config(&cfg));
                    let fifo = Arc::new(PreconfTxSet::new(cfg.broadcast_cap));
                    (Arc::new(cfg), classifier, fifo, None)
                }
            };
        // Reth's validator assumes a 30M block gas limit until it sees its first canonical update.
        // Start it with the chain's limit.
        let latest_header =
            ctx.provider().latest_header()?.ok_or_else(|| eyre::eyre!("no latest header"))?;
        let gas_limit_config = self.gas_limit_config.clone();
        let validator =
            TransactionValidationTaskExecutor::eth_builder(ctx.provider().clone(), evm_config)
                .set_block_gas_limit(latest_header.gas_limit())
                .no_eip4844()
                .with_max_tx_input_bytes(ctx.config().txpool.max_tx_input_bytes)
                .kzg_settings(ctx.kzg_settings()?)
                .set_tx_fee_cap(ctx.config().rpc.rpc_tx_fee_cap)
                .with_max_tx_gas_limit(ctx.config().txpool.max_tx_gas_limit)
                .with_minimum_priority_fee(ctx.config().txpool.minimum_priority_fee)
                .with_additional_tasks(
                    self.pool_config_overrides
                        .additional_validation_tasks
                        .unwrap_or_else(|| ctx.config().txpool.additional_validation_tasks),
                )
                .build_with_tasks(ctx.task_executor().clone(), blob_store.clone())
                .map(move |validator| {
                    let op_validator = reth_optimism_txpool::OpTransactionValidator::new(validator)
                        .require_l1_data_gas_fee(!ctx.config().dev.dev)
                        .with_gas_limit_config(gas_limit_config.clone());
                    // Enforce `--rpc.txfeecap` for all RPC-submitted txs (op-geth parity);
                    // see MantleTransactionValidator docs for why this can't live in the
                    // inner (upstream) validator. Same config source as `set_tx_fee_cap` above.
                    MantleTransactionValidator::new(op_validator, ctx.config().rpc.rpc_tx_fee_cap)
                });

        let final_pool_config = self.pool_config_overrides.apply(ctx.pool_config());

        // Taken here because this is where the chain exists; the RPC handler
        // is assembled in a later phase. Only built when preconf is wired.
        let admission_validator = preconf_svc
            .as_ref()
            .map(|_| admission_validation_executor(&validator, ctx.task_executor()));

        let inner_pool = TxPoolBuilder::new(ctx)
            .with_validator(validator)
            .build(blob_store, final_pool_config.clone());

        // Mantle does not use OP interop — filter is always disabled
        let transaction_pool = OpPool::new(inner_pool, false);

        // Load the on-chain allowlists BEFORE anything can classify a
        // transaction, and start tracking updates.
        //
        // This cannot live in the binary's `on_node_started` hook, which runs
        // only once the RPC server, payload builder and consensus engine are up:
        // the record is written at admission, so anything admitted against
        // empty allowlists would be refused and never get a second chance.
        //
        // Fatal on a code-less address — `build_pool` returns `eyre::Result`, so
        // the launch aborts. An *empty* allowlist is not an error; it is a
        // legitimate governance state (see the whitelist module's "whose decision
        // is it").
        //
        // Gated on `enabled` because preconf is sequencer-only. Both entry points
        // also self-gate via `wants_whitelist` (which is what covers
        // `--preconf.all`); the check here keeps a verifier from spawning a
        // critical task that would only return immediately.
        if preconf_cfg.enabled {
            bootstrap_whitelist(ctx.provider(), &preconf_cfg, &preconf_classifier)
                .map_err(|e| eyre::eyre!("preconf whitelist bootstrap: {e}"))?;

            let watcher_cfg = preconf_cfg.clone();
            let watcher_classifier = preconf_classifier.clone();
            let watcher_provider = ctx.provider().clone();
            ctx.task_executor().spawn_critical_task(
                "mantle-preconf-whitelist-watcher",
                run_whitelist_watcher(watcher_provider, watcher_cfg, watcher_classifier),
            );
        }

        // Restore the journal before anything else can submit transactions:
        // - before `spawn_maintenance_tasks` (reth's local-tx backup loader), so every restored
        //   record has claimed its `(sender, nonce)` before a same-nonce transaction can arrive;
        // - before admission is reachable, so the restored fifo entries are not mistaken for fresh
        //   RPC submissions.
        //
        // Restore decodes the journal straight into the fifo; it does not go
        // through the pool or its validator. A journal that cannot be read
        // aborts the launch (see `PreconfServiceBuilder::start`).
        if let (Some(svc), Some(admission_validator)) = (preconf_svc.as_ref(), admission_validator)
        {
            svc.set_admission(Arc::new(PreconfAdmission::new(
                admission_validator,
                preconf_fifo.clone(),
                preconf_classifier.clone(),
                preconf_cfg.clone(),
                capacity_from_pool_config(&final_pool_config, &preconf_cfg),
            )));

            use mantle_reth_preconf::{ProviderChainView, RestoreDirect};
            let adapter = RestoreDirect::<T, TxTy<N::Types>>::new();
            // Answers restore's two chain questions: whether an entry's nonce
            // is still unused, and if not, whether this transaction used it.
            let chain_view = ProviderChainView::new(ctx.provider().clone());
            svc.start(&adapter, &chain_view)
                .await
                // Display, not Debug: the error's own text names the journal
                // and the cause, which the variant names do not.
                .map_err(|e| eyre::eyre!("preconf service start: {e}"))?;
            info!(target: "reth::cli", "Mantle preconf service builder started (restore + wire)");
        }

        reth_node_builder::components::spawn_maintenance_tasks(
            ctx,
            transaction_pool.clone(),
            &final_pool_config,
        )?;

        if self.enable_tx_conditional {
            let chain_events = ctx.provider().canonical_state_stream();
            ctx.task_executor().spawn_critical_task(
                "Mantle txpool conditional maintenance task",
                reth_optimism_txpool::maintain::maintain_transaction_pool_conditional_future(
                    transaction_pool.clone(),
                    chain_events,
                ),
            );
        }

        info!(target: "reth::cli", "Mantle transaction pool initialized");

        Ok(transaction_pool)
    }
}

/// The pool's validator (same `Arc`, so validity and head tracking are shared)
/// behind a job queue of its own, so public transactions cannot delay a
/// preconfirmation past its deadline.
///
/// Call after every `map` on the pool executor: `map` panics once the `Arc` is shared.
fn admission_validation_executor<V>(
    pool: &TransactionValidationTaskExecutor<V>,
    tasks: &reth_tasks::TaskExecutor,
) -> TransactionValidationTaskExecutor<V> {
    let (sender, task) = ValidationTask::new();
    tasks.spawn_critical_blocking_task("mantle-preconf-admission-validation", async move {
        task.run().await;
    });
    TransactionValidationTaskExecutor {
        validator: pool.validator.clone(),
        to_validation_task: Arc::new(sender),
    }
}

/// Type alias for the Mantle node component builder.
///
/// The outer type is always [`MantlePreconfServiceBuilder`] so the
/// `ComponentsBuilder` type stays stable across enable/disable modes.
/// At spawn time (`spawn_payload_builder_service`) the builder
/// inspects `cfg.enabled`:
///
/// - `true` (preconf enabled) — spawns the fork's [`PreconfPayloadBuilder`] with the shared `(cfg,
///   fifo)` pair, wire publisher, select! loop, sweep-ticker quota, etc.
/// - `false` (preconf disabled) — delegates to reth's upstream
///   [`BasicPayloadServiceBuilder`]`<`[`OpPayloadBuilder`]`>`, giving byte-identical behavior to
///   vanilla op-reth. Provides a rollback path if a fatal preconf-fork bug is discovered in
///   production — omit `--preconf.enable` and the fork is bypassed at runtime.
///
/// [`PreconfPayloadBuilder`]: mantle_reth_preconf::builder::payload_builder::PreconfPayloadBuilder
/// [`BasicPayloadServiceBuilder`]: reth_node_builder::components::BasicPayloadServiceBuilder
/// [`OpPayloadBuilder`]: reth_optimism_node::node::OpPayloadBuilder
pub type MantleNodeComponentBuilder<N> = ComponentsBuilder<
    N,
    MantlePoolBuilder,
    DerivedPayloadServiceBuilder<MantlePreconfServiceBuilder<OpPrimitives>>,
    OpNetworkBuilder,
    OpExecutorBuilder,
    OpConsensusBuilder,
>;

/// Mantle node type configuration.
///
/// Wraps [`OpNode`](reth_optimism_node::OpNode) and carries the two Mantle
/// subsystems that change how it is built. [`MantleNode::components`] swaps in
/// [`MantlePoolBuilder`] for the pool and [`MantlePreconfServiceBuilder`] for
/// the payload builder; [`MantleNode::add_ons`] registers the preconf RPC
/// handler and, when a consumer is configured, the flashblock `eth_*`
/// overrides.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct MantleNode {
    /// Underlying OP node configuration.
    pub op_node: reth_optimism_node::OpNode,
    /// Optional preconfirmation subsystem handle. `None` ⇒ preconf
    /// disabled (default); the node behaves exactly like the underlying OP
    /// node. `Some` ⇒ admission, the canonical-state cleaner and the RPC handler
    /// all get wired up to the shared `cfg` / `fifo` held by the builder.
    pub preconf: Option<Arc<PreconfServiceBuilder>>,
    /// Optional flashblock consumer configuration. `None` ⇒ the `pending` tag
    /// keeps its standard local-mempool semantics.
    pub flashblocks: Option<FlashblocksConfig>,
}

impl MantleNode {
    /// Creates a new [`MantleNode`] with the given rollup arguments.
    pub fn new(args: RollupArgs) -> Self {
        Self { op_node: reth_optimism_node::OpNode::new(args), preconf: None, flashblocks: None }
    }

    /// Enables the flashblock consumer with the given configuration.
    pub fn with_flashblocks(mut self, cfg: FlashblocksConfig) -> Self {
        self.flashblocks = Some(cfg);
        self
    }

    /// Configure the data availability configuration for the Mantle builder.
    pub fn with_da_config(mut self, da_config: OpDAConfig) -> Self {
        self.op_node = self.op_node.with_da_config(da_config);
        self
    }

    /// Configure the gas limit configuration for the Mantle builder.
    pub fn with_gas_limit_config(mut self, gas_limit_config: OpGasLimitConfig) -> Self {
        self.op_node = self.op_node.with_gas_limit_config(gas_limit_config);
        self
    }

    /// Enable the preconfirmation subsystem on this node. The provided builder
    /// owns the shared `cfg` / `fifo` handles; the same handles thread into
    /// admission, the canonical-state handler (spawned in
    /// [`MantleNode::add_ons`]), and the RPC handler (injected into
    /// [`MantleRpcExt`]).
    pub fn with_preconf(mut self, builder: PreconfServiceBuilder) -> Self {
        self.preconf = Some(Arc::new(builder));
        self
    }

    /// Returns the component builder for this Mantle node.
    pub fn components<N>(&self) -> MantleNodeComponentBuilder<N>
    where
        N: FullNodeTypes<Types: OpNodeTypes>,
    {
        let args = &self.op_node.args;

        // Hand the pool builder the preconf handles it needs to run the journal
        // restore once the pool is up. Otherwise it stays in its default
        // pass-through state.
        let mut pool_builder = MantlePoolBuilder::default()
            .with_enable_tx_conditional(args.enable_tx_conditional)
            .with_gas_limit_config(self.op_node.gas_limit_config.clone());
        if let Some(p) = &self.preconf {
            pool_builder = pool_builder.with_preconf(
                p.cfg().clone(),
                p.classifier().clone(),
                p.fifo().clone(),
                p.clone(),
            );
        }

        // Construct the preconf-aware payload service. When
        // `self.preconf == None` the config passed down has `enabled ==
        // false`, and `spawn_payload_builder_service` then delegates to
        // upstream's `BasicPayloadServiceBuilder<OpPayloadBuilder>`; the
        // preconf fork is not constructed at all.
        let mut builder_config = OpBuilderConfig::new(
            self.op_node.da_config.clone(),
            self.op_node.gas_limit_config.clone(),
        );
        // [MANTLE] Clone the node's handle rather than seeding a new one, so the builder and
        // the executor observe the same `admin_setOperatorSdmOptIn` toggle.
        builder_config.operator_sdm_opt_in = self.op_node.operator_sdm_opt_in.clone();
        // `OpBuilderConfig::new` leaves this unset; without it
        // `--rollup.max-uncompressed-block-size` never reaches the builder.
        builder_config.max_uncompressed_block_size = self.op_node.args.max_uncompressed_block_size;

        // Slice publishing rides on the preconf handle: `--flashblocks.enable`
        // requires `--preconf.enable`, so there is no path where flashblocks
        // are configured without a preconf service to carry them.
        //
        // The endpoint goes to the payload service layer rather than being
        // taken apart here: that layer both hands the publish handle to the
        // builder and spawns the accept loop, and it runs exactly once — which
        // is what a take-once accept loop needs.
        let flashblocks = self.preconf.as_ref().and_then(|p| p.flashblocks()).map(Arc::clone);

        let (cfg, classifier, fifo, journal) = if let Some(p) = &self.preconf {
            (p.cfg().clone(), p.classifier().clone(), p.fifo().clone(), Some(p.journal().clone()))
        } else {
            // Disabled path: default-empty cfg / classifier / fifo (no allowlists,
            // no events). Built by hand rather than via `PreconfServiceBuilder`,
            // which would open the journal file and needs a resolved
            // `journal_path` the default config deliberately leaves unset. Same
            // shape as the disabled path in `build_pool` above.
            let cfg = PreconfConfig::default();
            let classifier = Arc::new(PreconfClassifier::from_config(&cfg));
            let fifo = Arc::new(PreconfTxSet::new(cfg.broadcast_cap));
            (Arc::new(cfg), classifier, fifo, None)
        };
        let payload_service = MantlePreconfServiceBuilder::<OpPrimitives>::new(
            cfg,
            classifier,
            fifo,
            journal,
            builder_config,
            flashblocks,
        );
        let live_build = Arc::new(payload_service.live_build());

        ComponentsBuilder::default()
            .node_types::<N>()
            .executor(OpExecutorBuilder::default())
            .pool(pool_builder)
            // Required of every payload service that replaces `OpNode`'s.
            .payload(
                DerivedPayloadServiceBuilder::new(payload_service)
                    .with_request_listener(live_build),
            )
            .network(OpNetworkBuilder::new(args.disable_txpool_gossip, !args.discovery_v4))
            .consensus(OpConsensusBuilder::default())
    }
}

impl NodeTypes for MantleNode {
    type Primitives = OpPrimitives;
    type ChainSpec = OpChainSpec;
    type Storage = OpStorage;
    type Payload = OpEngineTypes;
}

impl<N> Node<N> for MantleNode
where
    N: FullNodeTypes<Types: OpNodeTypes>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        MantlePoolBuilder,
        DerivedPayloadServiceBuilder<MantlePreconfServiceBuilder<OpPrimitives>>,
        OpNetworkBuilder,
        OpExecutorBuilder,
        OpConsensusBuilder,
    >;

    type AddOns =
        OpAddOns<NodeAdapter<N, <Self::ComponentsBuilder as NodeComponentsBuilder<N>>::Components>>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        self.components()
    }

    fn add_ons(&self) -> Self::AddOns {
        let sequencer_url = self.op_node.args.sequencer.clone();
        let sequencer_headers = self.op_node.args.sequencer_headers.clone();
        let preconf = self.preconf.clone();
        let flashblocks_cfg = self.flashblocks.clone();
        // Historical log and feeHistory ranges are forwarded whole. The history endpoint must
        // cover the full range; latest/safe/finalized tags are interpreted by that endpoint.
        // For a frozen backend, use explicit end blocks within its retained history. A log
        // filter whose range starts before the cutoff is installed on the history endpoint and
        // polled there, so it reports new logs only while that endpoint follows the chain.
        // Unlisted extensions remain local and may lack pre-snapshot data. Unknown hashes fall
        // back to local RPC on history failures; an absent old hash can therefore return null.
        // A hash the history endpoint reported missing is looked up locally for a minute.
        let mut add_ons: Self::AddOns = self.op_node.add_ons_builder().build();
        add_ons = add_ons.extend_rpc_modules(move |mut ctx| {
            install_mantle_rpc_extensions(
                &mut ctx,
                sequencer_url,
                sequencer_headers,
                preconf,
                flashblocks_cfg,
            )
        });
        add_ons
    }
}

/// Installs the Mantle `eth_` / preconf / flashblocks RPC extensions onto `ctx`.
///
/// Factored out of [`MantleNode::add_ons`] so the proofs-history wiring can run it too.
/// reth keeps a single `extend_rpc_modules` hook slot, so installing the proofs-history
/// overrides as a second hook silently overwrites this one. The proofs-history path calls
/// this first and then adds its own overrides on top, keeping both.
pub(crate) fn install_mantle_rpc_extensions<Node, EthApi>(
    ctx: &mut reth_node_builder::rpc::RpcContext<'_, Node, EthApi>,
    sequencer_url: Option<String>,
    sequencer_headers: Vec<String>,
    preconf: Option<Arc<PreconfServiceBuilder>>,
    flashblocks_cfg: Option<FlashblocksConfig>,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = OpPrimitives, ChainSpec = OpChainSpec>>,
    EthApi: reth_rpc_eth_api::helpers::FullEthApi<NetworkTypes = op_alloy_network::Optimism>
        + reth_rpc_eth_api::helpers::LoadPendingBlock,
    EthApi::Error: reth_rpc_eth_api::FromEthApiError,
    EthApi::Primitives:
        reth_primitives_traits::NodePrimitives<BlockHeader = alloy_consensus::Header>,
    EthApi::Provider:
        reth_chainspec::ChainSpecProvider<ChainSpec: OpHardforks> + reth_provider::BlockReaderIdExt,
    jsonrpsee_types::error::ErrorObject<'static>: From<EthApi::Error>,
{
    // Forward the same sequencer headers as the standard OP RPC client.
    // Client construction is async; this RPC hook runs inside tokio.
    let sequencer_client = sequencer_url
        .map(|url| {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(
                    reth_optimism_rpc::SequencerClient::new_with_headers(url, sequencer_headers),
                )
            })
        })
        .transpose()
        .map_err(|e| eyre::eyre!("failed to create SequencerClient: {e}"))?;

    // If preconf is enabled, spin up the canonical-state handler and
    // build the RPC handler.
    let preconf_handler: Option<Arc<dyn mantle_reth_rpc_ext::DynPreconfHandler>> =
        preconf.as_ref().map(|svc| {
            let canon = svc.canon_handler(ctx.node().provider().clone());
            ctx.node()
                .task_executor()
                .spawn_critical_task("mantle-preconf-canon-handler", canon.run());
            info!(target: "reth::cli", "Mantle preconf canonical-state handler spawned");

            // If persistence is on, drive the periodic rotation
            // loop under the reth `TaskManager`'s graceful-
            // shutdown protocol. Holding the `GracefulShutdownGuard`
            // across `run_rejournal_loop`'s final rotate makes the
            // `TaskManager` wait for the last on-disk write to
            // finish before returning from process shutdown, so
            // sealed hashes reported by the canon handler on the
            // way down are dropped from the journal file before
            // the node exits.
            // Journal is mandatory, so no `Option` dance here.
            let journal = svc.journal().clone();
            // Rotation asks the classifier which commitments are still
            // tracked — it owns that answer.
            let rotate_claims = svc.fifo().claims().clone();
            let interval = svc.cfg().rejournal_interval;
            ctx.node().task_executor().spawn_critical_with_graceful_shutdown_signal(
                "mantle-preconf-rejournal-loop",
                move |signal| async move {
                    // `signal` (`GracefulShutdown`) resolves to
                    // a `GracefulShutdownGuard` when the reth
                    // `TaskManager` begins shutdown. Passing it
                    // as the shutdown future to
                    // `run_rejournal_loop` — whose `T` type
                    // parameter carries the guard through the
                    // final-rotate step — keeps the guard alive
                    // until the last on-disk write finishes,
                    // so the process only exits after the
                    // journal file has been closed cleanly.
                    let guard = mantle_reth_preconf::run_rejournal_loop(
                        journal,
                        rotate_claims,
                        interval,
                        signal,
                    )
                    .await;
                    // Explicit drop for clarity; the guard is
                    // released here, letting `TaskManager`'s
                    // outstanding-tasks counter reach zero.
                    drop(guard);
                },
            );
            info!(target: "reth::cli", "Mantle preconf journal rotation loop spawned");

            // Handed over while the pool was being built; see
            // `PreconfServiceBuilder::set_admission`.
            let admission =
                svc.admission().expect("preconf admission is wired in build_pool before this runs");
            let handler = svc.rpc_handler(admission);
            Arc::new(handler) as Arc<dyn mantle_reth_rpc_ext::DynPreconfHandler>
        });

    // Flashblock consumer: start the state processor, the websocket
    // subscription and the canonical feed, then override the `pending`
    // reads. Registered before `MantleRpcExt` so the latter can borrow
    // the overlay for `eth_simulateV1`.
    let flashblocks_state = flashblocks_cfg
        .map(|cfg| -> eyre::Result<Arc<FlashblocksState>> {
            let state = Arc::new(FlashblocksState::new(
                cfg.max_trailing_depth,
                cfg.max_leading_depth,
                cfg.max_cache_ahead_blocks,
            ));
            state.start(ctx.node().provider().clone());

            let mut subscriber = FlashblocksSubscriber::new(
                Arc::clone(&state),
                cfg.websocket_url.clone(),
                cfg.subscriber_ping_interval,
            );
            subscriber.start();

            let state_for_canonical = Arc::clone(&state);
            let forwarder = mantle_reth_flashblocks::forward_canonical_state(
                "flashblocks_overlay",
                ctx.node().provider().subscribe_to_canonical_state(),
                move |notification| {
                    // `committed()` only, `reverted()` never: on a reorg
                    // it is the new chain, and the overlay is reconciled
                    // against each block as it arrives rather than
                    // rolled back, so the blocks that replace a reverted
                    // one carry everything the consumer acts on. It
                    // re-executes for itself, so it needs nothing out of
                    // the chain that went away.
                    //
                    // A reorg is therefore inferred, not reported:
                    // `ReorgDetector::detect` compares the overlay's tx
                    // list for a height with the canonical block's, and
                    // a block whose declared parent is no longer the
                    // canonical one is refused before it runs — which
                    // also catches a height re-sealed with the same
                    // transactions and a different header.
                    for block in notification.committed().blocks_iter() {
                        // op-reth v2.4.2 yields `&Arc<RecoveredBlock<_>>` here.
                        state_for_canonical.on_canonical_block_received(block.as_ref().clone());
                    }
                },
            );
            // Non-critical on purpose: losing the canonical feed
            // degrades the overlay, it must not stop the node.
            ctx.node().task_executor().spawn_task(
                mantle_reth_flashblocks::run_canonical_forwarder("flashblocks_overlay", forwarder),
            );

            let eth_api_ext = FlashblocksEthApiExt::new(
                ctx.registry.eth_api().clone(),
                ctx.registry.eth_handlers().filter.clone(),
                Arc::clone(&state),
                Some(ctx.config().rpc.rpc_max_logs_per_response.unwrap_or_max() as usize),
            );
            ctx.modules
                .add_or_replace_if_module_configured(RethRpcModule::Eth, eth_api_ext.into_rpc())?;

            let pubsub = FlashblocksEthPubSub::new(
                ctx.registry.eth_api().clone(),
                ctx.node().task_executor().clone(),
                Arc::clone(&state),
            );
            ctx.modules
                .add_or_replace_if_module_configured(RethRpcModule::Eth, pubsub.into_rpc())?;

            info!(
                target: "reth::cli",
                url = %mantle_reth_flashblocks::redact_ws_url(cfg.websocket_url.as_str()),
                "Mantle flashblock consumer started",
            );
            Ok(state)
        })
        .transpose()?;

    let mantle_ext = MantleRpcExt::new(
        ctx.node().provider().clone(),
        Arc::new(ctx.registry.eth_api().clone()),
        sequencer_client,
        preconf_handler,
    )
    .with_pending_overrides(
        flashblocks_state
            .map(|state| state as Arc<dyn mantle_reth_flashblocks::PendingStateOverrides>),
    );
    // Override existing methods only on transports that enable the eth namespace.
    ctx.modules.add_or_replace_if_module_configured(RethRpcModule::Eth, mantle_ext.into_rpc())?;

    // `debug_traceBlock*` with a JS tracer's timeout applied to each transaction, which upstream
    // reth only applies to `debug_traceTransaction` and `debug_traceCall`; other tracers are served
    // by upstream's `DebugApi` unchanged. The same three methods upstream registers, replaced only
    // on transports that enable the debug namespace: `replace_configured` would add them to every
    // transport. The proofs-history overrides (`proofs_history.rs`) replace other debug methods.
    #[cfg(feature = "js-tracer")]
    {
        let debug_trace = mantle_reth_rpc_ext::MantleDebugTrace::new(
            ctx.registry.debug_api(),
            ctx.config().rpc.rpc_max_tracing_requests,
        );
        ctx.modules.add_or_replace_if_module_configured(
            RethRpcModule::Debug,
            mantle_reth_rpc_ext::MantleDebugTraceApiServer::into_rpc(debug_trace),
        )?;
    }

    info!(target: "reth::cli", "Mantle RPC extensions registered");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mantle_reth_preconf::PreconfConfig;
    use reth_optimism_node::args::RollupArgs;

    fn default_args() -> RollupArgs {
        RollupArgs::default()
    }

    #[test]
    fn new_starts_with_preconf_disabled() {
        // Default constructor: preconf opt-in, must be None at entry. Regression
        // guard for the "MantleNode behaves exactly like OpNode when preconf is
        // not configured" contract.
        let node = MantleNode::new(default_args());
        assert!(node.preconf.is_none());
    }

    /// Build a service builder with a fresh journal under a temp dir.
    /// The journal is mandatory, so construction opens a real file.
    async fn test_svc(dir: &tempfile::TempDir) -> PreconfServiceBuilder {
        let cfg = PreconfConfig {
            journal_path: Some(dir.path().join("preconf.jsonl")),
            ..PreconfConfig::default()
        };
        PreconfServiceBuilder::from_config(cfg).await.expect("default validates + journal opens")
    }

    #[tokio::test]
    async fn with_preconf_attaches_service_builder() {
        // `with_preconf` must store the service builder reachable through
        // `self.preconf` so that `components()` / `add_ons()` can thread the
        // same Arc<cfg, fifo, journal> handles into all consumers.
        let dir = tempfile::TempDir::new().unwrap();
        let svc = test_svc(&dir).await;
        let cfg_ptr = svc.cfg().clone();
        let fifo_ptr = svc.fifo().clone();
        let classifier_ptr = svc.classifier().clone();

        let node = MantleNode::new(default_args()).with_preconf(svc);
        let stored = node.preconf.as_ref().expect("with_preconf must attach handle");
        // Pointer-equal: no clone-and-rebuild — same Arc instance.
        assert!(Arc::ptr_eq(stored.cfg(), &cfg_ptr));
        assert!(Arc::ptr_eq(stored.fifo(), &fifo_ptr));
        assert!(Arc::ptr_eq(stored.classifier(), &classifier_ptr));
    }

    #[tokio::test]
    async fn with_preconf_replaces_previous_builder() {
        // Last-wins semantics. Documents the builder contract — important
        // because the call site in main.rs writes `node = node.with_preconf(...)`
        // unconditionally within the `Some(cfg)` branch.
        let dir1 = tempfile::TempDir::new().unwrap();
        let dir2 = tempfile::TempDir::new().unwrap();
        let svc1 = test_svc(&dir1).await;
        let svc2 = test_svc(&dir2).await;
        let fifo2 = svc2.fifo().clone();

        let node = MantleNode::new(default_args()).with_preconf(svc1).with_preconf(svc2);
        let stored = node.preconf.as_ref().expect("attached");
        // svc1's handles dropped; stored points at svc2's.
        assert!(Arc::ptr_eq(stored.fifo(), &fifo2));
    }

    /// Admission shares the pool's validator but not its job queue.
    #[tokio::test]
    async fn admission_executor_shares_validator_but_not_queue() {
        let tasks = reth_tasks::Runtime::test();
        let (pool, _pool_task) = TransactionValidationTaskExecutor::new(());

        let admission = admission_validation_executor(&pool, &tasks);

        assert!(
            Arc::ptr_eq(&admission.validator, &pool.validator),
            "admission must validate with the pool's validator instance"
        );
        assert!(
            !Arc::ptr_eq(&admission.to_validation_task, &pool.to_validation_task),
            "admission must not queue behind the pool's validation jobs"
        );
    }
}
