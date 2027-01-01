//! Pure-Rust version comparison for Linux and FreeBSD package managers.
//!
//! Handles epoch prefixes (`epoch:version`), FreeBSD trailing epochs
//! (`version,epoch`), Debian/RPM/Arch/APK/Gentoo/FreeBSD release suffixes,
//! tilde pre-releases (`1.0~rc1 < 1.0`), and numeric vs lexical segments.

use std::cmp::Ordering;

/// Extracts `(epoch, rest)` supporting both `epoch:rest` (Debian/RPM/Arch)
/// and `rest,epoch` (FreeBSD pkg/ports).
fn split_epoch(v: &str) -> (u64, &str) {
    let trimmed = v.trim();
    if let Some((ep, rest)) = trimmed.split_once(':') {
        if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = ep.parse::<u64>() {
                return (num, rest);
            }
        }
    }
    if let Some((rest, ep)) = trimmed.rsplit_once(',') {
        if !ep.is_empty() && ep.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(num) = ep.parse::<u64>() {
                return (num, rest);
            }
        }
    }
    (0, trimmed)
}

/// Compares two package version strings.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = split_epoch(a);
    let (epoch_b, rest_b) = split_epoch(b);
    match epoch_a.cmp(&epoch_b) {
        Ordering::Equal => compare_alnum_tilde(rest_a, rest_b),
        other => other,
    }
}

/// Returns `true` if `candidate` is strictly newer than `installed`.
pub fn is_newer_version(installed: &str, candidate: &str) -> bool {
    compare_versions(candidate, installed) == Ordering::Greater
}

fn compare_alnum_tilde(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (mut ia, mut ib) = (0usize, 0usize);

    while ia < ab.len() || ib < bb.len() {
        // Handle tilde pre-release marker ('~' sorts before everything, including end-of-string)
        let a_tilde = ab.get(ia) == Some(&b'~');
        let b_tilde = bb.get(ib) == Some(&b'~');
        if a_tilde || b_tilde {
            match (a_tilde, b_tilde) {
                (true, true) => {
                    ia += 1;
                    ib += 1;
                    continue;
                }
                (true, false) => return Ordering::Less,
                (false, true) => return Ordering::Greater,
                (false, false) => unreachable!(),
            }
        }

        // Skip non-alphanumeric separators (., -, _, +)
        while ia < ab.len() && !ab[ia].is_ascii_alphanumeric() && ab[ia] != b'~' {
            ia += 1;
        }
        while ib < bb.len() && !bb[ib].is_ascii_alphanumeric() && bb[ib] != b'~' {
            ib += 1;
        }

        if ia >= ab.len() || ib >= bb.len() {
            break;
        }

        let a_is_num = ab[ia].is_ascii_digit();
        let b_is_num = bb[ib].is_ascii_digit();

        if a_is_num && b_is_num {
            let sa = ia;
            while ia < ab.len() && ab[ia].is_ascii_digit() {
                ia += 1;
            }
            let sb = ib;
            while ib < bb.len() && bb[ib].is_ascii_digit() {
                ib += 1;
            }
            let na = trim_leading_zeros(&ab[sa..ia]);
            let nb = trim_leading_zeros(&bb[sb..ib]);
            match na.len().cmp(&nb.len()).then_with(|| na.cmp(nb)) {
                Ordering::Equal => {}
                other => return other,
            }
        } else if a_is_num != b_is_num {
            // Numeric segments sort newer than alpha segments (RPM/Debian/Arch convention)
            return if a_is_num {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        } else {
            let sa = ia;
            while ia < ab.len() && ab[ia].is_ascii_alphabetic() {
                ia += 1;
            }
            let sb = ib;
            while ib < bb.len() && bb[ib].is_ascii_alphabetic() {
                ib += 1;
            }
            match ab[sa..ia].cmp(&bb[sb..ib]) {
                Ordering::Equal => {}
                other => return other,
            }
        }
    }

    // Check if remaining tail starts with '~'
    if ab.get(ia) == Some(&b'~') {
        return Ordering::Less;
    }
    if bb.get(ib) == Some(&b'~') {
        return Ordering::Greater;
    }
    (ab.len() - ia).cmp(&(bb.len() - ib))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let idx = bytes.iter().position(|&b| b != b'0').unwrap_or(bytes.len());
    &bytes[idx..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_standard_and_epoch_versions() {
        assert!(is_newer_version("1.2.3-1", "1.2.4-1"));
        assert!(is_newer_version("1.9.0", "1.10.0"));
        assert!(is_newer_version("2.0~rc1", "2.0"));
        assert!(is_newer_version("1.5-1", "1:0.1-1"));
        assert!(is_newer_version("2.3_1", "2.3_2"));
        assert!(is_newer_version("1.0,1", "0.9,2"));
        assert!(!is_newer_version("1.2.3", "1.2.3"));
        assert!(!is_newer_version("2.0.0", "1.9.9"));
    }
}
