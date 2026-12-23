//! Mantle version metadata injection.
//!
//! Overrides the default reth version strings with Mantle-specific build metadata.
//!
//! Call [`init_mantle_version`] **before** `Cli::parse()` so the clap
//! `--version` flag and startup log use the Mantle values.

use reth_node_core::version::{RethCliVersionConsts, try_init_version_metadata};
use std::borrow::Cow;

/// The human-readable client name used in `--version` and P2P handshake.
pub const MANTLE_CLIENT_NAME: &str = "Mantle-Reth";

/// Overrides the global reth version metadata with Mantle-specific values.
///
/// Must be called **before** `Cli::parse()` so the clap `--version` flag
/// and startup log use the Mantle version.
pub fn init_mantle_version() {
    let version = env!("MANTLE_VERSION");
    let sha = env!("MANTLE_GIT_SHA_SHORT");
    let full_sha = env!("MANTLE_GIT_SHA");
    let profile = env!("MANTLE_BUILD_PROFILE");
    let timestamp = env!("MANTLE_BUILD_TIMESTAMP");
    let features = env!("MANTLE_BUILD_FEATURES");

    let _ = try_init_version_metadata(RethCliVersionConsts {
        name_client: Cow::Borrowed(MANTLE_CLIENT_NAME),
        cargo_pkg_version: Cow::Borrowed(version),
        short_version: Cow::Owned(format!("{version} ({sha})")),
        long_version: Cow::Owned(format!(
            "Version: {version}\n\
             Commit SHA: {sha}\n\
             Build Timestamp: {timestamp}\n\
             Build Features: {features}\n\
             Build Profile: {profile}",
        )),
        p2p_client_version: Cow::Owned(format!(
            "mantle-reth/{version}-{sha}/{}-{}",
            std::env::consts::ARCH,
            std::env::consts::OS,
        )),
        extra_data: Cow::Owned(format!("mantle-reth/{version}/{}", std::env::consts::OS,)),
        vergen_git_sha: Cow::Borrowed(sha),
        vergen_git_sha_long: Cow::Borrowed(full_sha),
        vergen_build_timestamp: Cow::Borrowed(timestamp),
        vergen_cargo_target_triple: Cow::Borrowed(env!("MANTLE_BUILD_TARGET")),
        vergen_cargo_features: Cow::Borrowed(features),
        build_profile_name: Cow::Borrowed(profile),
    });
}
