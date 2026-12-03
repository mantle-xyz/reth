//! Mantle chain specification parser.
//!
//! op-reth v2.11.0's CLI no longer takes a chain spec parser parameter, so the Mantle chains are
//! parsed by op-reth's own [`OpChainSpecParser`]; this name stays for existing callers.

/// Mantle chain specification parser: `--chain mantle` (alias `mantle-mainnet`),
/// `--chain mantle-sepolia`, `--chain mantle-hoodi`, and JSON genesis files.
pub use reth_optimism_cli::chainspec::OpChainSpecParser as MantleChainSpecParser;

#[cfg(test)]
mod tests {
    use super::*;
    use reth_cli::chainspec::ChainSpecParser;

    #[test]
    fn parse_mantle_mainnet() {
        let spec = MantleChainSpecParser::parse("mantle").unwrap();
        assert_eq!(spec.chain.id(), 5000);
    }

    #[test]
    fn parse_mantle_mainnet_alias() {
        // `mantle-mainnet` is a backwards-compatible alias for `mantle` (pre-elysium name).
        let spec = MantleChainSpecParser::parse("mantle-mainnet").unwrap();
        assert_eq!(spec.chain.id(), 5000);
    }

    #[test]
    fn parse_mantle_sepolia() {
        let spec = MantleChainSpecParser::parse("mantle-sepolia").unwrap();
        assert_eq!(spec.chain.id(), 5003);
    }

    #[test]
    fn parse_mantle_hoodi() {
        let spec = MantleChainSpecParser::parse("mantle-hoodi").unwrap();
        assert_eq!(spec.chain.id(), 50002);
    }

    #[test]
    fn parse_known_chains() {
        for &chain in MantleChainSpecParser::SUPPORTED_CHAINS {
            assert!(
                <MantleChainSpecParser as ChainSpecParser>::parse(chain).is_ok(),
                "Failed to parse {chain}"
            );
        }
    }
}
