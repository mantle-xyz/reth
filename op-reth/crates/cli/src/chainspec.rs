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
        Ok(Arc::new(from_mantle_genesis(parse_genesis(s)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
