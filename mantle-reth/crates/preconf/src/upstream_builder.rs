//! The upstream OP payload builder, drawing pool transactions through
//! [`MantlePayloadTransactions`].
//!
//! The upstream builder hardcodes reth's `BestPayloadTransactions`, which drops every later
//! transaction of a sender after one of its transactions fails. Native AA lane transactions do not
//! share their sender's account nonce, so [`MantlePayloadBuilder`] builds with the Mantle pool
//! iteration instead, which scopes a failure to its nonce sequence. Everything else is the
//! upstream builder's.

use mantle_reth_txpool::{MantlePayloadTransactions, MantlePooledTx};
use reth_basic_payload_builder::{
    BuildArguments, BuildOutcome, MissingPayloadBehaviour, PayloadBuilder, PayloadConfig,
};
use reth_chainspec::ChainSpecProvider;
use reth_node_api::FullNodeTypes;
use reth_node_builder::{BuilderContext, components::PayloadBuilderBuilder};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_evm::{ConfigurePostExecEvm, OpNextBlockEnvAttributes};
use reth_optimism_node::OpNodeTypes;
use reth_optimism_payload_builder::{OpBuiltPayload, OpPayloadAttrs, builder::convert_build_args};
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_payload_primitives::PayloadBuilderError;
use reth_storage_api::StateProviderFactory;
use reth_transaction_pool::TransactionPool;

/// The upstream OP payload builder with Mantle pool iteration.
#[derive(Debug, Clone)]
pub struct MantlePayloadBuilder<Pool, Client, Evm>(
    reth_optimism_payload_builder::OpPayloadBuilder<Pool, Client, Evm>,
);

impl<Pool, Client, Evm> MantlePayloadBuilder<Pool, Client, Evm> {
    /// Wraps the upstream builder.
    pub const fn new(
        inner: reth_optimism_payload_builder::OpPayloadBuilder<Pool, Client, Evm>,
    ) -> Self {
        Self(inner)
    }
}

impl<Pool, Client, Evm> PayloadBuilder for MantlePayloadBuilder<Pool, Client, Evm>
where
    Client: StateProviderFactory + ChainSpecProvider<ChainSpec = OpChainSpec> + Clone,
    Pool: TransactionPool<Transaction: MantlePooledTx<Consensus = OpTransactionSigned>>,
    Evm:
        ConfigurePostExecEvm<Primitives = OpPrimitives, NextBlockEnvCtx = OpNextBlockEnvAttributes>,
{
    type Attributes = OpPayloadAttrs;
    type BuiltPayload = OpBuiltPayload;

    fn try_build(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> Result<BuildOutcome<Self::BuiltPayload>, PayloadBuilderError> {
        let pool = self.0.pool.clone();
        self.0.build_payload(convert_build_args(args)?, |attrs| {
            MantlePayloadTransactions::new(pool.best_transactions_with_attributes(attrs))
        })
    }

    fn on_missing_payload(
        &self,
        args: BuildArguments<Self::Attributes, Self::BuiltPayload>,
    ) -> MissingPayloadBehaviour<Self::BuiltPayload> {
        self.0.on_missing_payload(args)
    }

    fn build_empty_payload(
        &self,
        config: PayloadConfig<Self::Attributes>,
    ) -> Result<Self::BuiltPayload, PayloadBuilderError> {
        self.0.build_empty_payload(config)
    }
}

/// Builds a [`MantlePayloadBuilder`] from the upstream node's payload builder configuration.
#[derive(Debug, Clone)]
pub struct MantlePayloadBuilderBuilder(pub reth_optimism_node::node::OpPayloadBuilder);

impl<Node, Pool, Evm> PayloadBuilderBuilder<Node, Pool, Evm> for MantlePayloadBuilderBuilder
where
    Node: FullNodeTypes<Types: OpNodeTypes>,
    Evm: ConfigurePostExecEvm<Primitives = OpPrimitives, NextBlockEnvCtx = OpNextBlockEnvAttributes>
        + 'static,
    Pool: TransactionPool<Transaction: MantlePooledTx<Consensus = OpTransactionSigned>>
        + Unpin
        + 'static,
{
    type PayloadBuilder = MantlePayloadBuilder<Pool, Node::Provider, Evm>;

    async fn build_payload_builder(
        self,
        ctx: &BuilderContext<Node>,
        pool: Pool,
        evm_config: Evm,
    ) -> eyre::Result<Self::PayloadBuilder> {
        let upstream = self.0.build_payload_builder(ctx, pool, evm_config).await?;
        Ok(MantlePayloadBuilder::new(upstream))
    }
}
