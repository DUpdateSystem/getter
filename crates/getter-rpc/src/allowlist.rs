//! Optional peer IP allowlist for the JSON-RPC server expose mode.
//!
//! Entries are single IPv4/IPv6 addresses (`192.168.1.10`, `::1`) or CIDR
//! subnets (`192.168.1.0/24`, `100.64.0.0/10`, `fe80::/10`). IPv4-mapped IPv6
//! addresses (`::ffff:192.168.1.10`) are normalized to plain IPv4 so a
//! dual-stack listener (`[::]`) matches IPv4 rules.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Validation failure for one allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid IP allowlist entry {entry:?}: {reason}")]
pub struct IpRuleError {
    pub entry: String,
    pub reason: String,
}

/// One parsed allowlist entry: an exact address or a CIDR subnet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRule {
    network: IpAddr,
    prefix: u8,
    cidr: bool,
}

/// Convert IPv4-mapped IPv6 addresses to IPv4; leave everything else as is.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

fn max_prefix(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let masked = if prefix == 0 {
                0
            } else {
                bits & (u32::MAX << (32 - u32::from(prefix)))
            };
            IpAddr::V4(Ipv4Addr::from(masked))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let masked = if prefix == 0 {
                0
            } else {
                bits & (u128::MAX << (128 - u32::from(prefix)))
            };
            IpAddr::V6(Ipv6Addr::from(masked))
        }
    }
}

impl IpRule {
    /// Parse one entry. Surrounding whitespace is ignored.
    pub fn parse(entry: &str) -> Result<Self, IpRuleError> {
        let err = |reason: String| IpRuleError {
            entry: entry.to_owned(),
            reason,
        };
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(err("empty entry".to_owned()));
        }
        let (addr_text, prefix_text) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (trimmed, None),
        };
        let raw_ip = addr_text
            .parse::<IpAddr>()
            .map_err(|_| err(format!("{addr_text:?} is not an IPv4 or IPv6 address")))?;
        let mapped = matches!(raw_ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        let ip = normalize_ip(raw_ip);
        let Some(prefix_text) = prefix_text else {
            return Ok(Self {
                network: ip,
                prefix: max_prefix(ip),
                cidr: false,
            });
        };
        if prefix_text.is_empty() || !prefix_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err(format!(
                "CIDR prefix {prefix_text:?} is not a decimal number"
            )));
        }
        let mut prefix: u8 = prefix_text
            .parse()
            .map_err(|_| err(format!("CIDR prefix {prefix_text:?} is out of range")))?;
        // A mapped IPv4 subnet written as IPv6: ::ffff:192.168.1.0/120 -> 192.168.1.0/24.
        if mapped {
            if prefix < 96 {
                return Err(err(format!(
                    "IPv4-mapped IPv6 CIDR prefix /{prefix} must be between /96 and /128"
                )));
            }
            prefix -= 96;
        }
        let max = max_prefix(ip);
        if prefix > max {
            return Err(err(format!("CIDR prefix /{prefix} is larger than /{max}")));
        }
        Ok(Self {
            network: mask(ip, prefix),
            prefix,
            cidr: true,
        })
    }

    /// Whether `ip` (normalized or not) matches this rule.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        if std::mem::discriminant(&ip) != std::mem::discriminant(&self.network) {
            return false;
        }
        mask(ip, self.prefix) == self.network
    }

    /// Canonical text form of the rule.
    pub fn to_entry(self) -> String {
        if self.cidr {
            format!("{}/{}", self.network, self.prefix)
        } else {
            self.network.to_string()
        }
    }
}

impl fmt::Display for IpRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_entry())
    }
}

/// Allowlist rules pre-compiled to integer `(network, mask)` pairs so the
/// per-connection check is a handful of integer operations with no parsing
/// and no allocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledAllowlist {
    enabled: bool,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl CompiledAllowlist {
    /// Whether the allowlist is enforced.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether a peer address may connect. Allocation-free.
    #[inline]
    pub fn allows(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return true;
        }
        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                self.v4
                    .iter()
                    .any(|(network, mask)| bits & mask == *network)
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                self.v6
                    .iter()
                    .any(|(network, mask)| bits & mask == *network)
            }
        }
    }
}

/// Optional allowlist. When `enabled` is false every peer is allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAllowlist {
    pub enabled: bool,
    rules: Vec<IpRule>,
}

impl IpAllowlist {
    /// Disabled allowlist with no rules.
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Build an allowlist from textual entries, failing on the first invalid one.
    pub fn parse<I, S>(enabled: bool, entries: I) -> Result<Self, IpRuleError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules = Vec::new();
        for entry in entries {
            rules.push(IpRule::parse(entry.as_ref())?);
        }
        Ok(Self { enabled, rules })
    }

    /// Parsed rules.
    pub fn rules(&self) -> &[IpRule] {
        &self.rules
    }

    /// Canonical textual entries.
    pub fn entries(&self) -> Vec<String> {
        self.rules.iter().map(|rule| rule.to_entry()).collect()
    }

    /// Compile rules into integer network/mask pairs once, before serving.
    pub fn compile(&self) -> CompiledAllowlist {
        let mut compiled = CompiledAllowlist {
            enabled: self.enabled,
            v4: Vec::new(),
            v6: Vec::new(),
        };
        for rule in &self.rules {
            match rule.network {
                IpAddr::V4(v4) => compiled
                    .v4
                    .push((u32::from(v4) & mask_v4(rule.prefix), mask_v4(rule.prefix))),
                IpAddr::V6(v6) => compiled
                    .v6
                    .push((u128::from(v6) & mask_v6(rule.prefix), mask_v6(rule.prefix))),
            }
        }
        compiled
    }

    /// Whether a peer address may connect. An enabled allowlist with no rules
    /// rejects every peer.
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.compile().allows(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn ipv4_exact_match() {
        let rule = IpRule::parse("192.168.1.10").unwrap();
        assert!(rule.contains(ip("192.168.1.10")));
        assert!(!rule.contains(ip("192.168.1.11")));
        assert_eq!(rule.to_entry(), "192.168.1.10");
    }

    #[test]
    fn ipv6_exact_match() {
        let rule = IpRule::parse(" ::1 ").unwrap();
        assert!(rule.contains(ip("::1")));
        assert!(rule.contains(ip("0:0:0:0:0:0:0:1")));
        assert!(!rule.contains(ip("::2")));
        assert!(!rule.contains(ip("127.0.0.1")));
    }

    #[test]
    fn cidr_v4_match() {
        let lan = IpRule::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("192.168.1.0")));
        assert!(lan.contains(ip("192.168.1.255")));
        assert!(!lan.contains(ip("192.168.2.1")));
        let tailscale = IpRule::parse("100.64.0.0/10").unwrap();
        assert!(tailscale.contains(ip("100.64.0.1")));
        assert!(tailscale.contains(ip("100.127.255.254")));
        assert!(!tailscale.contains(ip("100.128.0.1")));
        // Host bits are masked to the network address.
        assert_eq!(
            IpRule::parse("10.1.2.3/8").unwrap().to_entry(),
            "10.0.0.0/8"
        );
        let all = IpRule::parse("0.0.0.0/0").unwrap();
        assert!(all.contains(ip("8.8.8.8")));
        assert!(!all.contains(ip("::1")));
    }

    #[test]
    fn cidr_v6_match() {
        let link_local = IpRule::parse("fe80::/10").unwrap();
        assert!(link_local.contains(ip("fe80::1")));
        assert!(link_local.contains(ip("febf::1")));
        assert!(!link_local.contains(ip("fec0::1")));
        assert!(!link_local.contains(ip("192.168.1.1")));
        let ula = IpRule::parse("fd00::/8").unwrap();
        assert!(ula.contains(ip("fd12:3456::1")));
        assert!(!ula.contains(ip("fc12::1")));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_normalized() {
        assert_eq!(normalize_ip(ip("::ffff:192.168.1.10")), ip("192.168.1.10"));
        assert_eq!(normalize_ip(ip("::1")), ip("::1"));
        let exact = IpRule::parse("192.168.1.10").unwrap();
        assert!(exact.contains(ip("::ffff:192.168.1.10")));
        let mapped_rule = IpRule::parse("::ffff:192.168.1.10").unwrap();
        assert_eq!(mapped_rule.to_entry(), "192.168.1.10");
        assert!(mapped_rule.contains(ip("192.168.1.10")));
        let lan = IpRule::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("::ffff:192.168.1.77")));
        assert!(!lan.contains(ip("::ffff:192.168.9.77")));
        let mapped_cidr = IpRule::parse("::ffff:192.168.1.0/120").unwrap();
        assert_eq!(mapped_cidr.to_entry(), "192.168.1.0/24");
        assert!(mapped_cidr.contains(ip("192.168.1.5")));
    }

    #[test]
    fn invalid_entries_report_clear_errors() {
        for bad in [
            "",
            "   ",
            "not-an-ip",
            "192.168.1.300",
            "192.168.1.0/",
            "192.168.1.0/33",
            "192.168.1.0/-1",
            "192.168.1.0/abc",
            "fe80::/129",
            "::ffff:1.2.3.0/64",
            "192.168.1.0/24/1",
            "[::1]",
        ] {
            let error = IpRule::parse(bad).expect_err(bad);
            assert!(
                error.to_string().starts_with("invalid IP allowlist entry"),
                "{bad}"
            );
        }
        let error = IpAllowlist::parse(true, ["127.0.0.1", "bogus"]).unwrap_err();
        assert_eq!(error.entry, "bogus");
    }

    #[test]
    fn disabled_allowlist_allows_any_peer() {
        let list = IpAllowlist::parse(false, ["192.0.2.0/24"]).unwrap();
        assert!(list.allows(ip("127.0.0.1")));
        assert!(list.allows(ip("::1")));
        let compiled = IpAllowlist::parse(true, ["192.0.2.0/24", "fe80::/10"])
            .unwrap()
            .compile();
        assert!(compiled.enabled());
        assert!(compiled.allows(ip("192.0.2.9")));
        assert!(compiled.allows(ip("::ffff:192.0.2.9")));
        assert!(compiled.allows(ip("fe80::abcd")));
        assert!(!compiled.allows(ip("127.0.0.1")));
        let enabled = IpAllowlist::parse(true, ["192.0.2.0/24"]).unwrap();
        assert!(!enabled.allows(ip("127.0.0.1")));
        assert!(enabled.allows(ip("192.0.2.9")));
        let empty = IpAllowlist::parse(true, Vec::<String>::new()).unwrap();
        assert!(!empty.allows(ip("127.0.0.1")));
    }
}
