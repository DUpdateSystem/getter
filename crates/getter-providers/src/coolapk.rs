//! CoolApk (酷安) provider identifiers.
//!
//! Detail/history JSON parsing and candidate normalization live in
//! `crates/getter-core/src/luaclass/coolapk.lua`; client token signing and
//! transport live in `crates/getter-operations/src/coolapk.rs`.

pub const COOLAPK_PROVIDER_ID: &str = "coolapk";
/// Legacy UpgradeAll hub UUID for 酷安.
pub const COOLAPK_LEGACY_HUB_UUID: &str = "1c010cc9-cff8-4461-8993-a86cd190d377";
pub const COOLAPK_API_BASE: &str = "https://api2.coolapk.com";

pub fn matches_coolapk_legacy_hub(hub_uuid: &str) -> bool {
    hub_uuid.eq_ignore_ascii_case(COOLAPK_LEGACY_HUB_UUID)
}
