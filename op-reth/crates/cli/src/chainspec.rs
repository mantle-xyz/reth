use mantle_reth_chainspec::{MANTLE_HOODI, MANTLE_MAINNET, MANTLE_SEPOLIA, from_mantle_genesis};
use reth_cli::chainspec::{ChainSpecParser, parse_genesis};
use reth_optimism_chainspec::{OpChainSpec, generated_chain_value_parser};
use std::sync::Arc;

/// [MANTLE] The `--chain` names listed in help, `mantle` first so it stays the default.
/// `mantle-mainnet` is a backwards-compatible alias for the pre-elysium chain name. The OP
/// Superchain names still parse.
const SUPPORTED_CHAINS: &[&str] = &["mantle", "mantle-mainnet", "mantle-sepolia", "mantle-hoodi"];

/// Optimism chain specification parser.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct OpChainSpecParser;

impl ChainSpecParser for OpChainSpecParser {
    type ChainSpec = OpChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        chain_value_parser(s)
    }
}

/// Clap value parser for [`OpChainSpec`]s.
///
/// The value parser matches either a known chain, the path
/// to a json file, or a json formatted string in-memory. The json needs to be a Genesis struct.
pub fn chain_value_parser(s: &str) -> eyre::Result<Arc<OpChainSpec>, eyre::Error> {
    // [MANTLE] Mantle's chains, and Mantle's hardfork fields for a genesis file.
    match s {
        "mantle" | "mantle-mainnet" => return Ok(MANTLE_MAINNET.clone()),
        "mantle-sepolia" => return Ok(MANTLE_SEPOLIA.clone()),
        "mantle-hoodi" => return Ok(MANTLE_HOODI.clone()),
        _ => {}
    }
    if let Some(op_chain_spec) = generated_chain_value_parser(s) {
        Ok(op_chain_spec)
    } else {
        Ok(Arc::new(from_mantle_genesis(parse_genesis(s)?)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_genesis_fork_schedule() {
        use alloy_op_hardforks::OpHardforks;
        use serde_json::{Value, json};

        let genesis = |arsia: Option<u64>, upgrade: Option<Value>| {
            let mut genesis = serde_json::to_value(alloy_genesis::Genesis::default()).unwrap();
            let cfg = &mut genesis["config"];
            cfg["mantleSkadiTime"] = json!(0);
            cfg["mantleLimbTime"] = json!(1);
            if let Some(time) = arsia {
                cfg["mantleArsiaTime"] = json!(time);
            }
            if let Some(value) = upgrade {
                cfg["mantleEip8430UpgradeTime"] = value;
            }
            OpChainSpecParser::parse(&genesis.to_string())
        };
        for (arsia, upgrade, reason) in [
            (None, json!(25), "requires mantleArsiaTime"),
            (Some(20), json!(19), "must follow mantleArsiaTime"),
            (Some(20), json!(20), "must follow mantleArsiaTime"),
            (Some(20), json!("25"), "invalid mantleEip8430UpgradeTime"),
        ] {
            assert!(genesis(arsia, Some(upgrade)).unwrap_err().to_string().contains(reason));
        }
        for upgrade in [None, Some(Value::Null), Some(json!(25))] {
            let scheduled = upgrade == Some(json!(25));
            let spec = genesis(Some(20), upgrade).unwrap();
            assert!(spec.is_mantle_limb_active_at_timestamp(1));
            assert!(spec.is_mantle_arsia_active_at_timestamp(20));
            assert!(!spec.is_mantle_eip8430_upgrade_active_at_timestamp(24));
            assert_eq!(spec.is_mantle_eip8430_upgrade_active_at_timestamp(25), scheduled);
        }
        assert!(
            genesis(Some(0), Some(json!(0)))
                .unwrap()
                .is_mantle_eip8430_upgrade_active_at_timestamp(0)
        );
    }

    #[test]
    fn parse_known_chain_spec() {
        for &chain in OpChainSpecParser::SUPPORTED_CHAINS {
            assert!(
                <OpChainSpecParser as ChainSpecParser>::parse(chain).is_ok(),
                "Failed to parse {chain}"
            );
        }
    }
}
