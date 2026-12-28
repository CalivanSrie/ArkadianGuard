#![forbid(unsafe_code)]
#![cfg_attr(
    feature = "disk",
    allow(
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "the disk layer reads files, the clock and the environment by design; only the build without it must not (ARC-5)"
    )
)]

#[cfg(feature = "disk")]
pub mod agent_adapter;
#[cfg(feature = "disk")]
pub mod agent_approve;
#[cfg(feature = "disk")]
pub mod agent_claude;
#[cfg(feature = "disk")]
pub mod agent_fs;
#[cfg(feature = "disk")]
pub mod agent_locked;
#[cfg(feature = "disk")]
pub mod agent_ops;
#[cfg(feature = "disk")]
pub mod agent_policy;
#[cfg(feature = "disk")]
pub mod agent_rules;
#[cfg(feature = "disk")]
pub mod agent_service;
#[cfg(feature = "disk")]
pub mod agent_vault;
#[cfg(feature = "disk")]
pub mod ai_catalog;
#[cfg(feature = "disk")]
pub mod ai_chat;
#[cfg(feature = "disk")]
pub mod ai_install;
#[cfg(feature = "disk")]
pub mod appdirs;
#[cfg(feature = "disk")]
pub mod apply;
pub mod changes;
#[cfg(feature = "disk")]
pub mod context;
#[cfg(feature = "disk")]
pub mod dates;
pub mod deps;
#[cfg(feature = "disk")]
pub mod diag;
pub mod digest;
#[cfg(feature = "disk")]
pub mod distribution;
#[cfg(feature = "disk")]
pub mod editor_settings;
#[cfg(feature = "disk")]
pub mod explorer;
#[cfg(feature = "disk")]
pub mod explorer_ops;
#[cfg(feature = "disk")]
pub mod fetch;
pub mod findings;
#[cfg(feature = "disk")]
pub mod fsutil;
#[cfg(feature = "disk")]
pub mod git_plan;
pub mod guards;
pub mod labels;
pub mod languages;
#[cfg(feature = "disk")]
pub mod license;
pub mod limits;
#[cfg(feature = "disk")]
pub mod local_history;
#[cfg(feature = "disk")]
pub mod log_anchor;
#[cfg(feature = "disk")]
pub mod log_export;
#[cfg(feature = "disk")]
pub mod logs;
#[cfg(feature = "disk")]
pub mod ops;
pub mod paths;
#[cfg(feature = "disk")]
pub mod policy;
pub mod process_plan;
#[cfg(feature = "disk")]
pub mod project_git;
#[cfg(feature = "disk")]
pub mod project_search;
mod readings;
#[cfg(feature = "disk")]
pub mod recent;
#[cfg(feature = "disk")]
pub mod recipient;
pub mod redact;
#[cfg(feature = "disk")]
pub mod redaction;
pub mod release;
#[cfg(feature = "disk")]
pub mod report;
#[cfg(feature = "disk")]
pub mod scan;
pub mod scope;
pub mod secrets;
#[cfg(feature = "disk")]
pub mod shadow;
#[cfg(feature = "disk")]
pub mod signing;
#[cfg(feature = "disk")]
pub mod snapshot;
pub mod syntax;
#[cfg(feature = "disk")]
pub mod terminal;
pub mod text;
#[cfg(feature = "disk")]
pub mod theme;
#[cfg(feature = "disk")]
pub mod update;
#[cfg(feature = "disk")]
pub mod vault;
#[cfg(feature = "disk")]
pub mod verdict;
#[cfg(feature = "disk")]
pub mod view;
#[cfg(feature = "disk")]
pub mod workspace;
#[cfg(feature = "disk")]
pub mod ws_link;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const PRODUCT_NAME: &str = "ArkadianGuard";
pub const VAULT_NAME: &str = "ArkadianVault";
pub const POLICY_ENGINE_NAME: &str = "Arkadian Policy Engine";

#[cfg(feature = "disk")]
#[cfg(test)]
mod tests {
    use super::PRODUCT_NAME;

    #[test]
    fn product_name_is_used_in_fixed_texts() {
        assert!(crate::report::ETH_1.starts_with(PRODUCT_NAME));
        let rules = include_str!("../rules/guards.toml");
        assert!(rules.contains(PRODUCT_NAME));
        for text in [crate::report::ETH_1, rules] {
            assert!(!text.contains("ArkGuard"), "old name left behind");
        }
    }
}
