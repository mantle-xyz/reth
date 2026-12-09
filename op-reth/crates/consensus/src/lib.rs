//! Optimism Consensus implementation.

#![doc(
    html_logo_url = "https://raw.githubusercontent.com/paradigmxyz/reth/main/assets/reth-docs.png",
    html_favicon_url = "https://avatars0.githubusercontent.com/u/97369466?s=256",
    issue_tracker_base_url = "https://github.com/paradigmxyz/reth/issues/"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(test), warn(unused_crate_dependencies))]

extern crate alloc;

use alloc::{format, sync::Arc};
use alloy_consensus::{
    BlockHeader as _, EMPTY_OMMER_ROOT_HASH, Header, constants::MAXIMUM_EXTRA_DATA_SIZE,
};
use alloy_primitives::{B64, B256};
use op_alloy_consensus::{
    EIP1559ParamError, decode_eip_1559_params, decode_holocene_extra_data, decode_jovian_extra_data,
};
use reth_chainspec::EthereumHardforks;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{
    MAX_RLP_BLOCK_SIZE, validate_against_parent_eip1559_base_fee,
    validate_against_parent_hash_number, validate_against_parent_timestamp, validate_cancun_gas,
    validate_header_base_fee, validate_header_extra_data, validate_header_gas,
};
use reth_execution_types::BlockExecutionResult;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_forks::{OpHardfork, OpHardforks};
use reth_optimism_primitives::{OpBlock, OpBlockBody, OpPrimitives, OpReceipt};
use reth_primitives_traits::{BlockBody, GotExpected, RecoveredBlock, SealedBlock, SealedHeader};

mod proof;
pub use proof::calculate_receipt_root_optimism;

#[cfg(feature = "std")]
mod sdm_metrics;

pub mod validation;
pub use validation::{canyon, isthmus, validate_block_post_execution};

pub mod error;
pub use error::OpConsensusError;

/// Validates that a header's `extraData` has the encoding required by the fork active at its
/// timestamp: the Jovian or Holocene encoding, or empty before Holocene.
///
/// Before Holocene, the rollup genesis block may carry arbitrary `extraData`. That is the Bedrock
/// transition block: block 0, or on chains migrated from a legacy chain (OP Mainnet) the first
/// Bedrock block, whose chain-spec genesis is the legacy block 0.
fn validate_op_header_extra_data(
    header: &Header,
    chain_spec: &OpChainSpec,
) -> Result<(), ConsensusError> {
    let jovian = chain_spec.is_jovian_active_at_timestamp(header.timestamp());
    let (expected_len, version) = if jovian {
        (17, 1)
    } else if chain_spec.is_holocene_active_at_timestamp(header.timestamp()) {
        (9, 0)
    } else {
        if !header.extra_data().is_empty() &&
            !chain_spec
                .op_fork_activation(OpHardfork::Bedrock)
                .transitions_at_block(header.number())
        {
            return Err(ConsensusError::msg("extraData must be empty before Holocene"));
        }
        return Ok(());
    };

    if chain_spec.is_mantle() {
        let extra_data = header.extra_data();
        if extra_data.len() != expected_len {
            return Err(ConsensusError::other(EIP1559ParamError::InvalidExtraDataLength));
        }
        if extra_data[0] != version {
            return Err(ConsensusError::other(EIP1559ParamError::InvalidVersion(extra_data[0])));
        }

        // Mantle op-geth accepts zero elasticity; the OP decoder rejects it before returning.
        let (elasticity, denominator) = decode_eip_1559_params(B64::from_slice(&extra_data[1..9]));
        if elasticity != 0 && denominator == 0 {
            return Err(ConsensusError::msg(
                "holocene params cannot have a 0 denominator unless elasticity is also 0",
            ));
        }
    } else if jovian {
        decode_jovian_extra_data(header.extra_data()).map_err(ConsensusError::other)?;
    } else {
        decode_holocene_extra_data(header.extra_data()).map_err(ConsensusError::other)?;
    }

    Ok(())
}

/// Optimism consensus implementation.
///
/// Provides basic checks as outlined in the execution specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpBeaconConsensus {
    /// Configuration
    chain_spec: Arc<OpChainSpec>,
    /// Maximum allowed extra data size in bytes
    max_extra_data_size: usize,
}

impl OpBeaconConsensus {
    /// Create a new instance of [`OpBeaconConsensus`]
    pub const fn new(chain_spec: Arc<OpChainSpec>) -> Self {
        Self { chain_spec, max_extra_data_size: MAXIMUM_EXTRA_DATA_SIZE }
    }

    /// Returns the maximum allowed extra data size.
    pub const fn max_extra_data_size(&self) -> usize {
        self.max_extra_data_size
    }

    /// Sets the maximum allowed extra data size and returns the updated instance.
    pub const fn with_max_extra_data_size(mut self, size: usize) -> Self {
        self.max_extra_data_size = size;
        self
    }
}

impl FullConsensus<OpPrimitives> for OpBeaconConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<OpBlock>,
        result: &BlockExecutionResult<OpReceipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        _block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        // [MANTLE] The streaming receipt root task does not strip deposit_nonce /
        // deposit_receipt_version, so its pre-computed root is wrong for Mantle.
        // Force the fallback path through verify_receipts_optimism which applies
        // the Mantle-specific strip logic.
        let receipt_root_bloom =
            if self.chain_spec.is_mantle() { None } else { receipt_root_bloom };
        validate_block_post_execution(
            block.header(),
            &self.chain_spec,
            result,
            receipt_root_bloom,
        )?;
        #[cfg(feature = "std")]
        sdm_metrics::record_validated_block(block.header().gas_used(), &block.body().transactions);
        Ok(())
    }
}

impl Consensus<OpBlock> for OpBeaconConsensus {
    fn validate_body_against_header(
        &self,
        body: &OpBlockBody,
        header: &SealedHeader,
    ) -> Result<(), ConsensusError> {
        validation::validate_body_against_header_op(&self.chain_spec, body, header.header())
    }

    /// UPSTREAM-MIRROR(copy): reth@op-v2.8.1-0
    /// `reth_consensus_common::validation::validate_block_pre_execution`
    ///
    /// Follows upstream's checks with OP forks in place of Ethereum's: Canyon for Shanghai,
    /// Ecotone and Jovian for Cancun blob gas, Isthmus for the withdrawals root. Upstream's Osaka
    /// EIP-7934 block size check is not mirrored.
    fn validate_block_pre_execution(
        &self,
        block: &SealedBlock<OpBlock>,
    ) -> Result<(), ConsensusError> {
        // Upstream OP Stack disables EIP-7934, but Mantle activates the rule with Limb/Osaka to
        // match Mantle op-geth consensus.
        if self.chain_spec.is_mantle() &&
            self.chain_spec.is_osaka_active_at_timestamp(block.timestamp())
        {
            let rlp_length = block.rlp_length();
            if rlp_length > MAX_RLP_BLOCK_SIZE {
                return Err(ConsensusError::BlockTooLarge {
                    rlp_length,
                    max_rlp_length: MAX_RLP_BLOCK_SIZE,
                });
            }
        }

        // Check ommers hash
        let ommers_hash = BlockBody::calculate_ommers_root(block.body());
        if Some(block.ommers_hash()) != ommers_hash {
            return Err(ConsensusError::BodyOmmersHashDiff(
                GotExpected {
                    got: ommers_hash.unwrap_or(EMPTY_OMMER_ROOT_HASH),
                    expected: block.ommers_hash(),
                }
                .into(),
            ));
        }

        // Check transaction root
        if let Err(error) = block.ensure_transaction_root_valid() {
            return Err(ConsensusError::BodyTransactionRootDiff(error.into()));
        }

        // Check empty shanghai-withdrawals
        if self.chain_spec.is_shanghai_active_at_timestamp(block.timestamp()) {
            canyon::ensure_empty_shanghai_withdrawals(block.body()).map_err(|err| {
                ConsensusError::msg(format!("failed to verify block {}: {err}", block.number()))
            })?
        } else if block.body().withdrawals.is_some() {
            // Pre-Canyon headers carry no withdrawals root, so the block hash does not commit to
            // body withdrawals.
            return Err(ConsensusError::BodyWithdrawalsUnexpected);
        } else {
            return Ok(());
        }

        // Blob gas used validation
        // In Jovian, the blob gas used computation has changed. We are moving the blob base fee
        // validation to post-execution since the DA footprint calculation is stateful.
        // Pre-execution we only validate that the blob gas used is present in the header.
        if self.chain_spec.is_jovian_active_at_timestamp(block.timestamp()) {
            block.blob_gas_used().ok_or(ConsensusError::BlobGasUsedMissing)?;
        } else if self.chain_spec.is_ecotone_active_at_timestamp(block.timestamp()) {
            validate_cancun_gas(block)?;
        }

        // Check withdrawals root field in header
        if self.chain_spec.is_isthmus_active_at_timestamp(block.timestamp()) {
            // storage root of withdrawals pre-deploy is verified post-execution
            isthmus::ensure_withdrawals_storage_root_is_some(block.header()).map_err(|err| {
                ConsensusError::msg(format!("failed to verify block {}: {err}", block.number()))
            })?
        } else {
            // canyon is active, else would have returned already
            canyon::ensure_empty_withdrawals_root(block.header())?
        }

        Ok(())
    }
}

impl HeaderValidator for OpBeaconConsensus {
    fn validate_header(&self, header: &SealedHeader) -> Result<(), ConsensusError> {
        let header = header.header();
        // with OP-stack Bedrock activation number determines when TTD (eth Merge) has been reached.
        debug_assert!(
            self.chain_spec.is_bedrock_active_at_block(header.number()),
            "manually import OVM blocks"
        );

        if header.nonce() != Some(B64::ZERO) {
            return Err(ConsensusError::TheMergeNonceIsNotZero);
        }

        if header.ommers_hash() != EMPTY_OMMER_ROOT_HASH {
            return Err(ConsensusError::TheMergeOmmerRootIsNotEmpty);
        }

        // Post-merge, the consensus layer is expected to perform checks such that the block
        // timestamp is a function of the slot. This is different from pre-merge, where blocks
        // are only allowed to be in the future (compared to the system's clock) by a certain
        // threshold.
        //
        // Block validation with respect to the parent should ensure that the block timestamp
        // is greater than its parent timestamp.

        // validate header extra data for all networks post merge
        validate_header_extra_data(header, self.max_extra_data_size)?;
        validate_op_header_extra_data(header, &self.chain_spec)?;
        validate_header_gas(header)?;
        validate_header_base_fee(header, &self.chain_spec)
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader,
        parent: &SealedHeader,
    ) -> Result<(), ConsensusError> {
        validate_against_parent_hash_number(header.header(), parent)?;

        if self.chain_spec.is_bedrock_active_at_block(header.number()) {
            validate_against_parent_timestamp(header.header(), parent.header())?;
        }

        // [MANTLE] Skip EIP-1559 basefee validation for pre-Arsia Mantle chains.
        // Mantle's Skadi/Limb hardforks use a custom basefee model that does not follow
        // EIP-1559 constraints. Standard validation is re-enabled from Arsia onward.
        let is_pre_arsia_mantle = self.chain_spec.is_mantle() &&
            !self.chain_spec.is_mantle_arsia_active_at_timestamp(parent.timestamp());

        if !is_pre_arsia_mantle {
            validate_against_parent_eip1559_base_fee(
                header.header(),
                parent.header(),
                &self.chain_spec,
            )?;
        }

        // Ensure that the blob gas fields for this block are correctly set.
        // In the op-stack, the excess blob gas is always 0 for all blocks after ecotone.
        // The blob gas used and the excess blob gas should both be set after ecotone.
        // After Jovian, the blob gas used contains the current DA footprint.
        if self.chain_spec.is_ecotone_active_at_timestamp(header.timestamp()) {
            let blob_gas_used = header.blob_gas_used().ok_or(ConsensusError::BlobGasUsedMissing)?;

            // Before Jovian and after ecotone, the blob gas used should be 0.
            if !self.chain_spec.is_jovian_active_at_timestamp(header.timestamp()) &&
                blob_gas_used != 0
            {
                return Err(ConsensusError::BlobGasUsedDiff(GotExpected {
                    got: blob_gas_used,
                    expected: 0,
                }));
            }

            let excess_blob_gas =
                header.excess_blob_gas().ok_or(ConsensusError::ExcessBlobGasMissing)?;
            if excess_blob_gas != 0 {
                return Err(ConsensusError::ExcessBlobGasDiff {
                    diff: GotExpected { got: excess_blob_gas, expected: 0 },
                    parent_excess_blob_gas: parent.excess_blob_gas().unwrap_or(0),
                    parent_blob_gas_used: parent.blob_gas_used().unwrap_or(0),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_consensus::{BlockBody, Eip658Value, Header, Receipt, TxEip7702, TxReceipt};
    use alloy_eips::{eip4895::Withdrawals, eip7685::Requests};
    use alloy_primitives::{Address, B64, Bytes, Log, Signature, U256};
    use op_alloy_consensus::{
        OpTypedTransaction, encode_holocene_extra_data, encode_jovian_extra_data,
    };
    use reth_chainspec::{BaseFeeParams, EthChainSpec, ForkCondition};
    use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator};
    use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec, OpChainSpecBuilder};
    use reth_optimism_forks::OpHardfork;
    use reth_optimism_primitives::{OpPrimitives, OpReceipt, OpTransactionSigned};
    use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader, proofs};
    use reth_provider::BlockExecutionResult;

    use crate::OpBeaconConsensus;

    fn mock_tx(nonce: u64) -> OpTransactionSigned {
        mock_tx_with_input(nonce, Bytes::from(vec![1, 2]))
    }

    fn mock_tx_with_input(nonce: u64, input: Bytes) -> OpTransactionSigned {
        let tx = TxEip7702 {
            chain_id: 1u64,
            nonce,
            max_fee_per_gas: 0x28f000fff,
            max_priority_fee_per_gas: 0x28f000fff,
            gas_limit: 10,
            to: Address::default(),
            value: U256::from(3_u64),
            input,
            access_list: Default::default(),
            authorization_list: Default::default(),
        };

        let signature = Signature::new(U256::default(), U256::default(), true);

        OpTransactionSigned::new_unhashed(OpTypedTransaction::Eip7702(tx), signature)
            .expect("an EIP-7702 transaction carries one signature")
    }

    fn test_chain_spec(builder: OpChainSpecBuilder, genesis_extra_data: Bytes) -> Arc<OpChainSpec> {
        let mut genesis = OP_MAINNET.genesis.clone();
        genesis.config.chain_id = 12_345;
        genesis.extra_data = genesis_extra_data;
        Arc::new(builder.genesis(genesis).chain(12_345u64.into()).build())
    }

    fn child_header_with_extra_data(
        chain_spec: &OpChainSpec,
        extra_data: Bytes,
    ) -> SealedHeader<Header> {
        header_at(chain_spec, chain_spec.genesis_header().timestamp + 2, extra_data)
    }

    fn header_at(
        chain_spec: &OpChainSpec,
        timestamp: u64,
        extra_data: Bytes,
    ) -> SealedHeader<Header> {
        let mut header = chain_spec.genesis_header().clone();
        header.number += 1;
        header.parent_hash = chain_spec.genesis_hash();
        header.timestamp = timestamp;
        header.extra_data = extra_data;
        SealedHeader::seal_slow(header)
    }

    /// OP Mainnet's chain spec genesis is the legacy block 0, while its rollup genesis is the
    /// Bedrock transition block, which carries `BEDROCK` as `extraData`.
    #[test]
    fn header_extra_data_op_mainnet_bedrock_block() {
        let consensus = OpBeaconConsensus::new(OP_MAINNET.clone());
        let bedrock_block = |number, extra_data| {
            SealedHeader::seal_slow(Header {
                number,
                timestamp: 1_686_068_903,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1_000_000_000),
                extra_data,
                ..Default::default()
            })
        };

        let result =
            consensus.validate_header(&bedrock_block(105_235_063, Bytes::from_static(b"BEDROCK")));
        assert!(result.is_ok(), "{result:?}");
        assert!(
            consensus
                .validate_header(&bedrock_block(105_235_064, Bytes::from_static(b"BEDROCK")))
                .is_err()
        );
    }

    #[test]
    fn header_extra_data_at_fork_boundaries() {
        const HOLOCENE: u64 = 10;
        const JOVIAN: u64 = 20;
        let chain_spec = test_chain_spec(
            OpChainSpecBuilder::default()
                .granite_activated()
                .with_fork(OpHardfork::Holocene, ForkCondition::Timestamp(HOLOCENE))
                .with_fork(OpHardfork::Jovian, ForkCondition::Timestamp(JOVIAN)),
            Bytes::new(),
        );
        let consensus = OpBeaconConsensus::new(chain_spec.clone());
        let holocene = encode_holocene_extra_data(B64::ZERO, BaseFeeParams::optimism()).unwrap();
        let jovian =
            encode_jovian_extra_data(B64::ZERO, BaseFeeParams::optimism(), 1_000_000_000).unwrap();

        for (timestamp, valid, invalid) in [
            (HOLOCENE - 1, Bytes::new(), holocene.clone()),
            (HOLOCENE, holocene.clone(), Bytes::new()),
            (JOVIAN - 1, holocene.clone(), jovian.clone()),
            (JOVIAN, jovian, holocene),
        ] {
            let result = consensus.validate_header(&header_at(&chain_spec, timestamp, valid));
            assert!(result.is_ok(), "timestamp {timestamp}: {result:?}");
            assert!(
                consensus.validate_header(&header_at(&chain_spec, timestamp, invalid)).is_err(),
                "timestamp {timestamp}"
            );
        }
    }

    #[test]
    fn header_extra_data_before_holocene() {
        let genesis_extra_data = Bytes::from_static(b"custom genesis");
        let chain_spec = test_chain_spec(
            OpChainSpecBuilder::default().granite_activated(),
            genesis_extra_data.clone(),
        );
        let consensus = OpBeaconConsensus::new(chain_spec.clone());
        let genesis = SealedHeader::seal_slow(chain_spec.genesis_header().clone());

        assert_eq!(genesis.extra_data, genesis_extra_data);
        let genesis_result = consensus.validate_header(&genesis);
        assert!(genesis_result.is_ok(), "{genesis_result:?}");
        assert!(
            consensus
                .validate_header(&child_header_with_extra_data(&chain_spec, Bytes::new()))
                .is_ok()
        );
        assert!(
            consensus
                .validate_header(&child_header_with_extra_data(
                    &chain_spec,
                    Bytes::from_static(b"not allowed"),
                ))
                .is_err()
        );
    }

    #[test]
    fn header_extra_data_at_holocene() {
        let chain_spec =
            test_chain_spec(OpChainSpecBuilder::default().holocene_activated(), Bytes::new());
        let consensus = OpBeaconConsensus::new(chain_spec.clone());
        let valid = encode_holocene_extra_data(B64::ZERO, BaseFeeParams::optimism()).unwrap();

        assert!(
            consensus.validate_header(&child_header_with_extra_data(&chain_spec, valid)).is_ok()
        );

        for invalid in [
            Bytes::new(),
            encode_jovian_extra_data(B64::ZERO, BaseFeeParams::optimism(), 1_000_000_000).unwrap(),
            Bytes::from(vec![0; 8]),
            Bytes::from(vec![1, 0, 0, 0, 1, 0, 0, 0, 1]),
            Bytes::from(vec![0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Bytes::from(vec![0, 0, 0, 0, 1, 0, 0, 0, 0]),
        ] {
            assert!(
                consensus
                    .validate_header(&child_header_with_extra_data(&chain_spec, invalid))
                    .is_err()
            );
        }
    }

    #[test]
    fn header_extra_data_at_jovian() {
        let chain_spec =
            test_chain_spec(OpChainSpecBuilder::default().jovian_activated(), Bytes::new());
        let consensus = OpBeaconConsensus::new(chain_spec.clone());
        let valid =
            encode_jovian_extra_data(B64::ZERO, BaseFeeParams::optimism(), 1_000_000_000).unwrap();

        assert!(
            consensus.validate_header(&child_header_with_extra_data(&chain_spec, valid)).is_ok()
        );

        for invalid in [
            encode_holocene_extra_data(B64::ZERO, BaseFeeParams::optimism()).unwrap(),
            Bytes::from(vec![0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
            Bytes::from(vec![1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]),
            Bytes::from(vec![1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            assert!(
                consensus
                    .validate_header(&child_header_with_extra_data(&chain_spec, invalid))
                    .is_err()
            );
        }
    }

    #[test]
    fn mantle_header_extra_data_params_match_op_geth() {
        use alloy_op_hardforks::mantle::mainnet::MANTLE_MAINNET_ARSIA_TIMESTAMP;
        use mantle_reth_chainspec::MANTLE_MAINNET;

        let consensus = OpBeaconConsensus::new(MANTLE_MAINNET.clone());
        let arsia_header = |extra_data| {
            let mut header = MANTLE_MAINNET.genesis_header().clone();
            header.number += 1;
            header.parent_hash = MANTLE_MAINNET.genesis_hash();
            header.timestamp = MANTLE_MAINNET_ARSIA_TIMESTAMP;
            header.extra_data = extra_data;
            SealedHeader::seal_slow(header)
        };

        // Current Mantle op-geth only rejects a zero denominator when elasticity is non-zero.
        for compatible in [
            Bytes::from(vec![1, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Bytes::from(vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ] {
            let result = consensus.validate_header(&arsia_header(compatible));
            assert!(result.is_ok(), "{result:?}");
        }

        let invalid = Bytes::from(vec![1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(consensus.validate_header(&arsia_header(invalid)).is_err());
    }

    fn mantle_block_with_input(
        timestamp: u64,
        input_len: usize,
    ) -> SealedBlock<alloy_consensus::Block<OpTransactionSigned>> {
        let transaction = mock_tx_with_input(0, Bytes::from(vec![0; input_len]));
        let header = Header {
            base_fee_per_gas: Some(1_000_000_000),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            timestamp,
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };

        SealedBlock::seal_slow(alloy_consensus::Block { header, body })
    }

    fn mantle_block_with_rlp_length(
        timestamp: u64,
        target: usize,
    ) -> SealedBlock<alloy_consensus::Block<OpTransactionSigned>> {
        let mut input_len = target.saturating_sub(512);

        for _ in 0..16 {
            let block = mantle_block_with_input(timestamp, input_len);
            let actual = block.rlp_length();
            match actual.cmp(&target) {
                core::cmp::Ordering::Equal => return block,
                core::cmp::Ordering::Less => input_len += target - actual,
                core::cmp::Ordering::Greater => input_len -= actual - target,
            }
        }

        panic!("failed to construct block with RLP length {target}")
    }

    #[test]
    fn pre_canyon_block_with_withdrawals_fails() {
        let chain_spec = OpChainSpecBuilder::default()
            .regolith_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();
        let consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let header = Header {
            transactions_root: proofs::calculate_transaction_root::<OpTransactionSigned>(&[]),
            ..Default::default()
        };
        let body = BlockBody::<OpTransactionSigned>::default();
        let block =
            SealedBlock::seal_slow(alloy_consensus::Block::new(header.clone(), body.clone()));
        assert!(consensus.validate_block_pre_execution(&block).is_ok());

        let body = BlockBody { withdrawals: Some(Withdrawals::default()), ..body };
        let block = SealedBlock::seal_slow(alloy_consensus::Block::new(header, body));
        assert!(matches!(
            consensus.validate_block_pre_execution(&block).unwrap_err(),
            ConsensusError::BodyWithdrawalsUnexpected
        ));
    }

    #[test]
    fn test_block_blob_gas_used_validation_isthmus() {
        let chain_spec = OpChainSpecBuilder::default()
            .isthmus_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let header = Header {
            base_fee_per_gas: Some(1337),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            timestamp: u64::MAX,
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };

        let block = SealedBlock::seal_slow(alloy_consensus::Block { header, body });

        // validate blob, it should pass blob gas used validation
        let pre_execution = beacon_consensus.validate_block_pre_execution(&block);

        assert!(pre_execution.is_ok());
    }

    #[test]
    fn test_block_blob_gas_used_validation_failure_isthmus() {
        let chain_spec = OpChainSpecBuilder::default()
            .isthmus_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let header = Header {
            base_fee_per_gas: Some(1337),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(10),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            timestamp: u64::MAX,
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };

        let block = SealedBlock::seal_slow(alloy_consensus::Block { header, body });

        // validate blob, it should fail blob gas used validation
        let pre_execution = beacon_consensus.validate_block_pre_execution(&block);

        assert!(matches!(
            pre_execution.unwrap_err(),
            ConsensusError::BlobGasUsedDiff(diff) if diff.got == 10 && diff.expected == 0
        ));
    }

    #[test]
    fn test_block_blob_gas_used_validation_jovian() {
        const BLOB_GAS_USED: u64 = 1000;
        const GAS_USED: u64 = 10;

        let chain_spec = OpChainSpecBuilder::default()
            .jovian_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: GAS_USED,
            logs: vec![],
        });

        let header = Header {
            base_fee_per_gas: Some(1337),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(BLOB_GAS_USED),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            timestamp: u64::MAX,
            gas_used: GAS_USED,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };

        let block = SealedBlock::seal_slow(alloy_consensus::Block { header, body });

        let result = BlockExecutionResult::<OpReceipt> {
            blob_gas_used: BLOB_GAS_USED,
            receipts: vec![receipt],
            requests: Requests::default(),
            gas_used: GAS_USED,
        };

        // validate blob, it should pass blob gas used validation
        let pre_execution = beacon_consensus.validate_block_pre_execution(&block);

        assert!(pre_execution.is_ok());

        let block = RecoveredBlock::new_sealed(block, vec![Address::default()]);

        let post_execution =
            <OpBeaconConsensus as FullConsensus<OpPrimitives>>::validate_block_post_execution(
                &beacon_consensus,
                &block,
                &result,
                None,
                None,
            );

        // validate blob, it should pass blob gas used validation
        assert!(post_execution.is_ok());
    }

    #[test]
    fn test_block_blob_gas_used_validation_failure_jovian() {
        const BLOB_GAS_USED: u64 = 1000;
        const GAS_USED: u64 = 10;

        let chain_spec = OpChainSpecBuilder::default()
            .jovian_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: GAS_USED,
            logs: vec![],
        });

        let header = Header {
            base_fee_per_gas: Some(1337),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(BLOB_GAS_USED),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: GAS_USED,
            timestamp: u64::MAX,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };

        let block = SealedBlock::seal_slow(alloy_consensus::Block { header, body });

        let result = BlockExecutionResult::<OpReceipt> {
            blob_gas_used: BLOB_GAS_USED + 1,
            receipts: vec![receipt],
            requests: Requests::default(),
            gas_used: GAS_USED,
        };

        // validate blob, it should pass blob gas used validation
        let pre_execution = beacon_consensus.validate_block_pre_execution(&block);

        assert!(pre_execution.is_ok());

        let block = RecoveredBlock::new_sealed(block, vec![Address::default()]);

        let post_execution =
            <OpBeaconConsensus as FullConsensus<OpPrimitives>>::validate_block_post_execution(
                &beacon_consensus,
                &block,
                &result,
                None,
                None,
            );

        // validate blob, it should fail blob gas used validation post execution.
        assert!(matches!(
            post_execution.unwrap_err(),
            ConsensusError::BlobGasUsedDiff(diff)
                if diff.got == BLOB_GAS_USED + 1 && diff.expected == BLOB_GAS_USED
        ));
    }

    #[test]
    fn test_header_min_base_fee_validation() {
        const MIN_BASE_FEE: u64 = 1000;

        let chain_spec = OpChainSpecBuilder::default()
            .jovian_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: 0,
            logs: vec![],
        });

        let parent = Header {
            number: 0,
            base_fee_per_gas: Some(MIN_BASE_FEE / 10),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX - 1,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            extra_data: encode_jovian_extra_data(
                Default::default(),
                BaseFeeParams::optimism(),
                MIN_BASE_FEE,
            )
            .unwrap(),
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent);

        let header = Header {
            number: 1,
            base_fee_per_gas: Some(MIN_BASE_FEE),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            parent_hash: parent.hash(),
            ..Default::default()
        };
        let header = SealedHeader::seal_slow(header);

        let result = beacon_consensus.validate_header_against_parent(&header, &parent);

        assert!(result.is_ok());
    }

    #[test]
    fn test_header_min_base_fee_validation_failure() {
        const MIN_BASE_FEE: u64 = 1000;

        let chain_spec = OpChainSpecBuilder::default()
            .jovian_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: 0,
            logs: vec![],
        });

        let parent = Header {
            number: 0,
            base_fee_per_gas: Some(MIN_BASE_FEE / 10),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX - 1,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            extra_data: encode_jovian_extra_data(
                Default::default(),
                BaseFeeParams::optimism(),
                MIN_BASE_FEE,
            )
            .unwrap(),
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent);

        let header = Header {
            number: 1,
            base_fee_per_gas: Some(MIN_BASE_FEE - 1),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            parent_hash: parent.hash(),
            ..Default::default()
        };
        let header = SealedHeader::seal_slow(header);

        let result = beacon_consensus.validate_header_against_parent(&header, &parent);

        assert!(matches!(
            result.unwrap_err(),
            ConsensusError::BaseFeeDiff(diff)
                if diff.got == MIN_BASE_FEE - 1 && diff.expected == MIN_BASE_FEE
        ));
    }

    #[test]
    fn test_header_da_footprint_validation() {
        const MIN_BASE_FEE: u64 = 100_000;
        const DA_FOOTPRINT: u64 = GAS_LIMIT - 1;
        const GAS_LIMIT: u64 = 100_000_000;

        let chain_spec = OpChainSpecBuilder::default()
            .jovian_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: 0,
            logs: vec![],
        });

        let parent = Header {
            number: 0,
            base_fee_per_gas: Some(MIN_BASE_FEE),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(DA_FOOTPRINT),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX - 1,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            extra_data: encode_jovian_extra_data(
                Default::default(),
                BaseFeeParams::optimism(),
                MIN_BASE_FEE,
            )
            .unwrap(),
            gas_limit: GAS_LIMIT,
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent);

        let header = Header {
            number: 1,
            base_fee_per_gas: Some(MIN_BASE_FEE + MIN_BASE_FEE / 10),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(DA_FOOTPRINT),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            parent_hash: parent.hash(),
            ..Default::default()
        };
        let header = SealedHeader::seal_slow(header);

        let result = beacon_consensus.validate_header_against_parent(&header, &parent);

        assert!(result.is_ok());
    }

    #[test]
    fn test_header_isthmus_validation() {
        const MIN_BASE_FEE: u64 = 100_000;
        const DA_FOOTPRINT: u64 = GAS_LIMIT - 1;
        const GAS_LIMIT: u64 = 100_000_000;

        let chain_spec = OpChainSpecBuilder::default()
            .isthmus_activated()
            .genesis(OP_MAINNET.genesis.clone())
            .chain(OP_MAINNET.chain)
            .build();

        // create a tx
        let transaction = mock_tx(0);

        let beacon_consensus = OpBeaconConsensus::new(Arc::new(chain_spec));

        let receipt = OpReceipt::Eip7702(Receipt::<Log> {
            status: Eip658Value::success(),
            cumulative_gas_used: 0,
            logs: vec![],
        });

        let parent = Header {
            number: 0,
            base_fee_per_gas: Some(MIN_BASE_FEE),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(DA_FOOTPRINT),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX - 1,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            extra_data: encode_holocene_extra_data(Default::default(), BaseFeeParams::optimism())
                .unwrap(),
            gas_limit: GAS_LIMIT,
            ..Default::default()
        };
        let parent = SealedHeader::seal_slow(parent);

        let header = Header {
            number: 1,
            base_fee_per_gas: Some(MIN_BASE_FEE - 2 * MIN_BASE_FEE / 100),
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(DA_FOOTPRINT),
            excess_blob_gas: Some(0),
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            gas_used: 0,
            timestamp: u64::MAX,
            receipts_root: proofs::calculate_receipt_root(std::slice::from_ref(
                &receipt.with_bloom_ref(),
            )),
            logs_bloom: receipt.bloom(),
            parent_hash: parent.hash(),
            ..Default::default()
        };
        let header = SealedHeader::seal_slow(header);

        let result = beacon_consensus.validate_header_against_parent(&header, &parent);

        assert!(matches!(
            result.unwrap_err(),
            ConsensusError::BlobGasUsedDiff(diff)
                if diff.got == DA_FOOTPRINT && diff.expected == 0
        ));
    }

    /// Verifies that on Mantle chains, `validate_block_post_execution` ignores a
    /// pre-computed receipt root (which lacks the Mantle deposit-field strip) and
    /// re-computes the correct root via `verify_receipts_optimism`.
    #[test]
    fn mantle_ignores_precomputed_receipt_root() {
        use crate::proof::calculate_receipt_root_optimism;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use op_alloy_consensus::OpDepositReceipt;

        let transaction = mock_tx(0);

        // Build a deposit receipt WITH deposit_nonce and deposit_receipt_version set.
        let deposit_receipt = OpReceipt::Deposit(OpDepositReceipt {
            inner: Receipt {
                status: Eip658Value::success(),
                cumulative_gas_used: 21000,
                logs: vec![],
            },
            deposit_nonce: Some(42),
            deposit_receipt_version: Some(1),
        });

        // Root WITHOUT strip (what the streaming task computes)
        let unstripped_root =
            proofs::calculate_receipt_root(std::slice::from_ref(&deposit_receipt.with_bloom_ref()));
        let bloom = deposit_receipt.bloom();

        // Root WITH Mantle strip (correct canonical root)
        let mantle_root = calculate_receipt_root_optimism(
            std::slice::from_ref(&deposit_receipt.with_bloom_ref()),
            MANTLE_MAINNET.as_ref(),
            u64::MAX,
        );

        // Sanity: the two roots must differ (strip changes the encoding)
        assert_ne!(unstripped_root, mantle_root, "strip should produce a different root");

        // Build block header with the CORRECT (stripped) receipt root
        let header = Header {
            base_fee_per_gas: Some(1337),
            gas_used: 21000,
            transactions_root: proofs::calculate_transaction_root(std::slice::from_ref(
                &transaction,
            )),
            receipts_root: mantle_root,
            logs_bloom: bloom,
            timestamp: u64::MAX,
            withdrawals_root: Some(proofs::calculate_withdrawals_root(&[])),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            ..Default::default()
        };
        let body = BlockBody {
            transactions: vec![transaction],
            ommers: vec![],
            withdrawals: Some(Withdrawals::default()),
        };
        let block = SealedBlock::seal_slow(alloy_consensus::Block { header, body });
        let block = RecoveredBlock::new_sealed(block, vec![Address::default()]);

        let result = BlockExecutionResult::<OpReceipt> {
            receipts: vec![deposit_receipt],
            gas_used: 21000,
            blob_gas_used: 0,
            requests: Requests::default(),
        };

        let mantle_consensus = OpBeaconConsensus::new(MANTLE_MAINNET.clone());

        // Pass the WRONG (unstripped) pre-computed root — Mantle should ignore it
        // and re-compute with strip, matching the header.
        let post_exec =
            <OpBeaconConsensus as FullConsensus<OpPrimitives>>::validate_block_post_execution(
                &mantle_consensus,
                &block,
                &result,
                Some((unstripped_root, bloom)),
                // EIP-7928 block access list hash; not exercised by this Mantle test.
                None,
            );
        assert!(post_exec.is_ok(), "Mantle should ignore pre-computed receipt root: {post_exec:?}");

        // Sanity: on non-Mantle (OP_MAINNET), the same wrong pre-computed root IS
        // used, so validation should FAIL with receipt root mismatch.
        let op_consensus = OpBeaconConsensus::new(OP_MAINNET.clone());
        let post_exec_op =
            <OpBeaconConsensus as FullConsensus<OpPrimitives>>::validate_block_post_execution(
                &op_consensus,
                &block,
                &result,
                Some((unstripped_root, bloom)),
                // EIP-7928 block access list hash; not exercised by this Mantle test.
                None,
            );
        assert!(
            post_exec_op.is_err(),
            "Non-Mantle should use pre-computed root and detect mismatch"
        );
    }

    #[test]
    fn mantle_skadi_without_arsia_strips_deposit_fields() {
        use crate::proof::calculate_receipt_root_optimism;
        use alloy_hardforks::ForkCondition;
        use alloy_op_hardforks::{MantleHardfork, OpHardfork};
        use op_alloy_consensus::OpDepositReceipt;
        use reth_chainspec::{ChainHardforks, ChainSpec, EthereumHardfork, Hardfork as _};
        use reth_optimism_chainspec::OpChainSpec;
        use reth_optimism_forks::OpHardforks;

        let skadi_only_spec = std::sync::Arc::new(OpChainSpec {
            inner: ChainSpec {
                chain: 5000u64.into(),
                hardforks: ChainHardforks::new(vec![
                    (EthereumHardfork::London.boxed(), ForkCondition::Block(0)),
                    (OpHardfork::Bedrock.boxed(), ForkCondition::Block(0)),
                    (OpHardfork::Regolith.boxed(), ForkCondition::Timestamp(0)),
                    (OpHardfork::Ecotone.boxed(), ForkCondition::Timestamp(0)),
                    (MantleHardfork::Skadi.boxed(), ForkCondition::Timestamp(0)),
                    // Canyon and Arsia NOT activated
                ]),
                ..Default::default()
            },
        });

        assert!(skadi_only_spec.is_mantle());
        assert!(!skadi_only_spec.is_canyon_active_at_timestamp(1));
        assert!(!skadi_only_spec.is_mantle_arsia_active_at_timestamp(1));

        let deposit_receipt = OpReceipt::Deposit(OpDepositReceipt {
            inner: Receipt {
                status: Eip658Value::success(),
                cumulative_gas_used: 21000,
                logs: vec![],
            },
            deposit_nonce: Some(42),
            deposit_receipt_version: Some(1),
        });

        let unstripped_root =
            proofs::calculate_receipt_root(std::slice::from_ref(&deposit_receipt.with_bloom_ref()));

        let mantle_root = calculate_receipt_root_optimism(
            std::slice::from_ref(&deposit_receipt.with_bloom_ref()),
            skadi_only_spec.as_ref(),
            1,
        );

        assert_ne!(
            unstripped_root, mantle_root,
            "Skadi-only (no Canyon/Arsia) should still strip deposit fields"
        );
    }

    #[test]
    fn mantle_block_size_limit_is_inactive_before_limb() {
        use alloy_op_hardforks::mantle::mainnet::MANTLE_MAINNET_LIMB_TIMESTAMP;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;

        let block =
            mantle_block_with_rlp_length(MANTLE_MAINNET_LIMB_TIMESTAMP - 1, MAX_RLP_BLOCK_SIZE + 1);
        let consensus = OpBeaconConsensus::new(MANTLE_MAINNET.clone());

        assert!(consensus.validate_block_pre_execution(&block).is_ok());
    }

    #[test]
    fn mantle_block_size_limit_accepts_exact_boundary_after_limb() {
        use alloy_op_hardforks::mantle::mainnet::MANTLE_MAINNET_LIMB_TIMESTAMP;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;

        let block = mantle_block_with_rlp_length(MANTLE_MAINNET_LIMB_TIMESTAMP, MAX_RLP_BLOCK_SIZE);
        let consensus = OpBeaconConsensus::new(MANTLE_MAINNET.clone());

        assert!(consensus.validate_block_pre_execution(&block).is_ok());
    }

    #[test]
    fn mantle_block_size_limit_rejects_one_byte_over_after_limb() {
        use alloy_op_hardforks::mantle::mainnet::MANTLE_MAINNET_LIMB_TIMESTAMP;
        use mantle_reth_chainspec::MANTLE_MAINNET;
        use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;

        let block =
            mantle_block_with_rlp_length(MANTLE_MAINNET_LIMB_TIMESTAMP, MAX_RLP_BLOCK_SIZE + 1);
        let consensus = OpBeaconConsensus::new(MANTLE_MAINNET.clone());

        assert!(matches!(
            consensus.validate_block_pre_execution(&block),
            Err(ConsensusError::BlockTooLarge { rlp_length, max_rlp_length })
                if rlp_length == MAX_RLP_BLOCK_SIZE + 1 &&
                    max_rlp_length == MAX_RLP_BLOCK_SIZE
        ));
    }

    #[test]
    fn op_block_size_limit_remains_disabled_after_osaka() {
        use alloy_hardforks::ForkCondition;
        use reth_chainspec::EthereumHardfork;
        use reth_consensus_common::validation::MAX_RLP_BLOCK_SIZE;

        let chain_spec = Arc::new(
            OpChainSpecBuilder::default()
                .jovian_activated()
                .with_fork(EthereumHardfork::Osaka, ForkCondition::Timestamp(0))
                .genesis(OP_MAINNET.genesis.clone())
                .chain(OP_MAINNET.chain)
                .build(),
        );
        let block = mantle_block_with_rlp_length(1, MAX_RLP_BLOCK_SIZE + 1);
        let consensus = OpBeaconConsensus::new(chain_spec);

        assert!(consensus.validate_block_pre_execution(&block).is_ok());
    }
}
