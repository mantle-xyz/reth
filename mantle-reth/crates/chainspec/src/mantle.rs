use alloc::{borrow::ToOwned, vec};
use alloy_genesis::Genesis;
use alloy_hardforks::Hardfork;
use alloy_op_hardforks::MantleHardfork;
use alloy_primitives::U256;
use alloy_serde::OtherFields;
use reth_chainspec::{BaseFeeParams, BaseFeeParamsKind};

pub(crate) const MANTLE_BASE_FEE_DENOMINATOR: u64 = 8;
pub(crate) const MANTLE_BASE_FEE_ELASTICITY: u64 = 2;

/// Failure to parse the Mantle hardfork schedule from a genesis configuration.
#[derive(Debug, thiserror::Error)]
pub enum MantleGenesisError {
    /// A supplied timestamp must be an unsigned JSON integer or null.
    #[error("invalid {field}: {source}")]
    InvalidTimestamp {
        /// Genesis configuration key.
        field: &'static str,
        /// Underlying JSON decoding error.
        source: serde_json::Error,
    },
    /// The native transaction fee model requires Arsia.
    #[error("mantleEip8430UpgradeTime requires mantleArsiaTime")]
    MissingArsia,
    /// The configured timestamps violate Mantle's hardfork order.
    #[error(
        "mantleEip8430UpgradeTime ({upgrade}) must follow mantleArsiaTime ({arsia}), except at genesis"
    )]
    InvalidForkOrder {
        /// Configured EIP-8430 activation time.
        upgrade: u64,
        /// Configured Arsia activation time.
        arsia: u64,
    },
}

#[derive(Default, Debug, Clone, Copy, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub(crate) struct MantleGenesisInfo {
    pub mantle_skadi_time: Option<u64>,
    pub mantle_limb_time: Option<u64>,
    pub mantle_arsia_time: Option<u64>,
    /// [MANTLE] Optional native AA activation timestamp.
    pub mantle_eip8430_upgrade_time: Option<u64>,
    /// Mantle Hoodi only: activation time of the `HoodiBvmUpgrade` irregular state transition.
    pub mantle_hoodi_bvm_upgrade_time: Option<u64>,
}

impl TryFrom<&OtherFields> for MantleGenesisInfo {
    type Error = MantleGenesisError;

    fn try_from(others: &OtherFields) -> Result<Self, Self::Error> {
        let time = |field| {
            others
                .get_deserialized::<Option<u64>>(field)
                .transpose()
                .map(Option::flatten)
                .map_err(|source| MantleGenesisError::InvalidTimestamp { field, source })
        };
        let info = Self {
            mantle_skadi_time: time("mantleSkadiTime")?,
            mantle_limb_time: time("mantleLimbTime")?,
            mantle_arsia_time: time("mantleArsiaTime")?,
            mantle_hoodi_bvm_upgrade_time: time("mantleHoodiBvmUpgradeTime")?,
            mantle_eip8430_upgrade_time: time("mantleEip8430UpgradeTime")?,
        };
        // [MANTLE] Native AA uses the Arsia fee model from its first block.
        if let Some(upgrade) = info.mantle_eip8430_upgrade_time {
            let arsia = info.mantle_arsia_time.ok_or(MantleGenesisError::MissingArsia)?;
            if upgrade < arsia || (upgrade == arsia && upgrade != 0) {
                return Err(MantleGenesisError::InvalidForkOrder { upgrade, arsia });
            }
        }
        Ok(info)
    }
}

pub(crate) fn extract_mantle_base_fee_params(
    optimism_chain_info: &op_alloy_rpc_types::OpChainInfo,
) -> BaseFeeParamsKind {
    optimism_chain_info
        .base_fee_info
        .and_then(|info| {
            info.eip1559_denominator.zip(info.eip1559_elasticity).map(
                |(denominator, elasticity)| {
                    BaseFeeParamsKind::Variable(
                        vec![(
                            MantleHardfork::Arsia.boxed(),
                            BaseFeeParams::new(denominator as u128, elasticity as u128),
                        )]
                        .into(),
                    )
                },
            )
        })
        .unwrap_or_else(|| BaseFeeParamsKind::Constant(BaseFeeParams::ethereum()))
}

pub(crate) fn configure_mantle_genesis(
    genesis: &mut Genesis,
    mantle_genesis_info: MantleGenesisInfo,
) {
    // Keep London active at the synthetic block zero. When `baseFeePerGas` is absent,
    // `reth_chainspec::make_genesis_header` deliberately supplies the EIP-1559 initial base fee of
    // 1 gwei. The resulting `base_fee_per_gas` is part of the built-in chainspec identity; removing
    // it would require a new genesis hash and make existing MDBX databases fail the startup
    // compatibility check.
    genesis.config.london_block.get_or_insert(0);
    genesis.config.arrow_glacier_block.get_or_insert(0);
    genesis.config.gray_glacier_block.get_or_insert(0);
    genesis.config.merge_netsplit_block.get_or_insert(0);
    genesis.config.terminal_total_difficulty = Some(U256::ZERO);
    genesis.config.terminal_total_difficulty_passed = true;

    // These EIP-1559 params are used as defaults by the Arsia payload builder when
    // PayloadAttributes does not specify overrides. Pre-Arsia, basefee is inherited from
    // the parent block directly (see CalcBaseFee in op-geth eip1559.go:67-68).
    let mut extra_fields = serde_json::Map::from_iter([
        ("bedrockBlock".to_owned(), serde_json::json!(0)),
        ("regolithTime".to_owned(), serde_json::json!(0)),
        (
            "optimism".to_owned(),
            serde_json::json!({
                "eip1559Elasticity": MANTLE_BASE_FEE_ELASTICITY,
                "eip1559Denominator": MANTLE_BASE_FEE_DENOMINATOR,
            }),
        ),
    ]);
    if let Some(skadi_time) = mantle_genesis_info.mantle_skadi_time {
        extra_fields.insert("mantleSkadiTime".to_owned(), serde_json::json!(skadi_time));
    }
    if let Some(limb_time) = mantle_genesis_info.mantle_limb_time {
        extra_fields.insert("mantleLimbTime".to_owned(), serde_json::json!(limb_time));
    }
    if let Some(arsia_time) = mantle_genesis_info.mantle_arsia_time {
        extra_fields.insert("mantleArsiaTime".to_owned(), serde_json::json!(arsia_time));
    }
    if let Some(aa_time) = mantle_genesis_info.mantle_eip8430_upgrade_time {
        extra_fields.insert("mantleEip8430UpgradeTime".to_owned(), serde_json::json!(aa_time));
    }
    if let Some(upgrade_time) = mantle_genesis_info.mantle_hoodi_bvm_upgrade_time {
        extra_fields
            .insert("mantleHoodiBvmUpgradeTime".to_owned(), serde_json::json!(upgrade_time));
    }

    genesis.config.extra_fields =
        serde_json::Value::Object(extra_fields).try_into().unwrap_or_default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_mantle_genesis_uses_mantle_genesis_info() {
        let mut genesis = Genesis::default();
        let mantle_genesis_info = MantleGenesisInfo {
            mantle_skadi_time: Some(10),
            mantle_limb_time: Some(20),
            mantle_arsia_time: None,
            mantle_eip8430_upgrade_time: None,
            mantle_hoodi_bvm_upgrade_time: None,
        };

        configure_mantle_genesis(&mut genesis, mantle_genesis_info);

        assert_eq!(
            MantleGenesisInfo::try_from(&genesis.config.extra_fields).unwrap(),
            mantle_genesis_info
        );
        assert_eq!(genesis.config.extra_fields.get("bedrockBlock"), Some(&serde_json::json!(0)));
        assert_eq!(genesis.config.extra_fields.get("regolithTime"), Some(&serde_json::json!(0)));
        assert_eq!(genesis.config.extra_fields.get("mantleArsiaTime"), None);
    }

    #[test]
    fn native_aa_genesis_activation_boundary() {
        use alloy_op_hardforks::OpHardforks;
        for time in [None, Some(0), Some(20)] {
            let mut genesis = Genesis::default();
            configure_mantle_genesis(
                &mut genesis,
                MantleGenesisInfo {
                    mantle_skadi_time: Some(0),
                    mantle_arsia_time: Some(0),
                    mantle_eip8430_upgrade_time: time,
                    ..Default::default()
                },
            );
            let spec = crate::from_mantle_genesis(genesis).unwrap();
            for t in [0, 19, 20, 21] {
                assert_eq!(
                    spec.is_mantle_eip8430_upgrade_active_at_timestamp(t),
                    time.is_some_and(|activation| t >= activation)
                );
            }
        }
    }

    /// A `null` fork time reads as unset and does not drop the other fork times, with and
    /// without the `serde` feature.
    #[test]
    fn null_fork_time_reads_as_unset() {
        let others: OtherFields = serde_json::from_value(serde_json::json!({
            "mantleSkadiTime": 10,
            "mantleLimbTime": 20,
            "mantleArsiaTime": 30,
            "mantleEip8430UpgradeTime": null,
            "mantleHoodiBvmUpgradeTime": null,
        }))
        .unwrap();

        assert_eq!(
            MantleGenesisInfo::try_from(&others).unwrap(),
            MantleGenesisInfo {
                mantle_skadi_time: Some(10),
                mantle_limb_time: Some(20),
                mantle_arsia_time: Some(30),
                mantle_eip8430_upgrade_time: None,
                mantle_hoodi_bvm_upgrade_time: None,
            }
        );
    }
}
