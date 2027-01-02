//! LSPosed module repository constants and legacy hub identity.
//!
//! Parsing, endpoint resolution, mirror fallback, and APK candidate selection
//! policy live in `crates/getter-core/src/luaclass/lsposed_modules.lua`.

pub const LSPOSED_PROVIDER_ID: &str = "lsposed";
/// Legacy UpgradeAll hub UUID for the LSPosed module repository.
pub const LSPOSED_LEGACY_HUB_UUID: &str = "401e6259-2eab-46f0-8e8a-d2bfafedf5bf";
/// Canonical catalog published by the LSPosed modules site.
pub const LSPOSED_MODULES_URL: &str = "https://modules.lsposed.org/modules.json";
/// Official public JSON mirror (GitHub Pages of `Xposed-Modules-Repo/modules`,
/// served on `backup.modules.lsposed.org`). It lags production by about a week.
pub const LSPOSED_BACKUP_MODULES_URL: &str = "https://backup.modules.lsposed.org/modules.json";

pub fn matches_lsposed_legacy_hub(uuid: &str) -> bool {
    uuid.eq_ignore_ascii_case(LSPOSED_LEGACY_HUB_UUID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_legacy_hub_uuid_case_insensitively() {
        assert!(matches_lsposed_legacy_hub(
            "401E6259-2EAB-46F0-8E8A-D2BFAFEDF5BF"
        ));
        assert!(!matches_lsposed_legacy_hub(
            "00000000-0000-0000-0000-000000000000"
        ));
    }
}
