use crate::ENGINE_VERSION;
use std::cmp::Ordering;

pub const STATUS: &str = "Pre-release / Non-official";

pub const LABEL: [&str; 2] = [
    "PRE-RELEASE — NOT AN OFFICIAL RELEASE",
    "For testing and evaluation only",
];

pub const CHANNELS: [&str; 6] = ["dev", "internal", "preview", "alpha", "beta", "rc"];

const LOCAL_ONLY_CHANNEL: &str = "dev";

struct Version<'a> {
    core: [u64; 3],
    pre: Vec<&'a str>,
}

fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

fn parse(version: &str) -> Option<Version<'_>> {
    let (without_build, build) = match version.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (version, None),
    };
    if let Some(build) = build {
        let valid = build
            .split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        if !valid {
            return None;
        }
    }
    let (core_text, pre_text) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };
    let mut core = [0u64; 3];
    let mut parts = core_text.split('.');
    for slot in &mut core {
        *slot = number(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(text) = pre_text {
        for id in text.split('.') {
            let allowed = id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            let numeric_with_zero =
                id.len() > 1 && id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit());
            if id.is_empty() || !allowed || numeric_with_zero {
                return None;
            }
            pre.push(id);
        }
    }
    Some(Version { core, pre })
}

pub fn channel_of(version: &str) -> Option<&'static str> {
    let parsed = parse(version)?;
    let label = parsed.pre.first()?;
    CHANNELS.iter().copied().find(|c| c == label)
}

pub fn channel() -> Option<&'static str> {
    channel_of(ENGINE_VERSION)
}

pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (parse(a)?, parse(b)?);
    Some(
        a.core
            .cmp(&b.core)
            .then_with(|| compare_pre(&a.pre, &b.pre)),
    )
}

fn compare_pre(a: &[&str], b: &[&str]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.iter().zip(b) {
        let order = match (number(x), number(y)) {
            (Some(m), Some(n)) => m.cmp(&n),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => x.cmp(y),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

pub fn is_distributable(version: &str) -> bool {
    channel_of(version).is_some_and(|c| c != LOCAL_ONLY_CHANNEL)
}

#[cfg(test)]
mod tests {
    use super::{CHANNELS, channel, channel_of, compare, is_distributable};
    use crate::ENGINE_VERSION;
    use std::cmp::Ordering;

    #[test]
    fn rel_2_this_build_carries_a_pre_release_label() {
        assert!(
            channel().is_some(),
            "version {ENGINE_VERSION} has no known pre-release label — not allowed until the owner approves an Official Release (REL-1, REL-2 · docs\\RELEASE.md)"
        );
        assert!(!env!("CARGO_PKG_VERSION_PRE").is_empty());
    }

    #[test]
    fn rel_2_versions_without_a_known_label_are_rejected() {
        for v in [
            "1.0.0",
            "0.9.0",
            "1.0.0+build-1",
            "1.0.0-final",
            "1.0.0-stable",
            "1.0.0-ga",
            "1.0.0-Dev",
            "1.0.0-",
            "v0.9.0-rc.1",
            "0.9-rc.1",
            "1.0.0.0-rc.1",
            "01.0.0-rc.1",
            "x.y.z-dev",
            "",
        ] {
            assert_eq!(channel_of(v), None, "{v}");
        }
    }

    #[test]
    fn rel_2_known_labels_are_accepted() {
        for (v, expected) in [
            ("0.9.0-dev", "dev"),
            ("1.0.0-internal.1", "internal"),
            ("0.9.0-preview.12", "preview"),
            ("0.9.0-alpha.1", "alpha"),
            ("0.9.0-beta.4", "beta"),
            ("0.9.0-rc.3", "rc"),
            ("0.9.0-rc.3+abc-1", "rc"),
        ] {
            assert_eq!(channel_of(v), Some(expected), "{v}");
        }
        assert_eq!(CHANNELS.len(), 6);
    }

    #[test]
    fn rel_8_semver_precedence_follows_the_specification() {
        let ordered = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ];
        for pair in ordered.windows(2) {
            assert_eq!(compare(pair[0], pair[1]), Some(Ordering::Less), "{pair:?}");
            assert_eq!(
                compare(pair[1], pair[0]),
                Some(Ordering::Greater),
                "{pair:?}"
            );
        }
        assert_eq!(compare("1.0.0+a", "1.0.0+b"), Some(Ordering::Equal));
        for bad in [
            "1.0",
            "01.0.0",
            "1.0.0-rc.01",
            "1.0.0-",
            "1.0.0-rc..1",
            "v1.0.0",
            "1.0.0-rc_1",
        ] {
            assert_eq!(compare(bad, "1.0.0"), None, "{bad}");
        }
    }

    #[test]
    fn rel_8_channel_order_needs_a_patch_bump_and_3x_cannot_precede_1_0_0() {
        assert_eq!(
            compare("0.9.0-beta.1", "0.9.0-preview.12"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare("0.9.1-beta.1", "0.9.0-preview.12"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare("0.9.0-rc.1", "0.9.0-preview.12"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare("3.0.0-alpha.0", "1.0.0"), Some(Ordering::Greater));
        assert_eq!(compare("0.9.0-dev", "1.0.0"), Some(Ordering::Less));
    }

    #[test]
    fn rel_9_crate_license_is_apache_2_0_with_license_and_notice() {
        assert_eq!(env!("CARGO_PKG_LICENSE"), "Apache-2.0");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let license = std::fs::read_to_string(root.join("LICENSE")).unwrap();
        assert!(license.contains("Apache License") && license.contains("Version 2.0"));
        let notice = std::fs::read_to_string(root.join("NOTICE")).unwrap();
        assert!(notice.starts_with("ArkadianGuard") && notice.contains("Apache License"));
        assert!(root.join("TRADEMARKS.md").is_file());
    }

    #[test]
    fn rel_8_dev_and_plain_versions_are_not_distributable() {
        assert!(!is_distributable("0.9.0-dev"));
        assert!(!is_distributable("1.0.0"));
        assert!(!is_distributable("0.9.0-nightly.1"));
        assert!(is_distributable("0.9.0-preview.1"));
        assert!(is_distributable("0.9.0-internal.2"));
        assert!(is_distributable("0.9.0-rc.3"));
    }

    #[test]
    fn rel_8_build_metadata_must_be_valid_semver() {
        for good in ["0.9.0-beta.1+r.ab12", "1.0.0+build-7.x", "0.9.0-rc.1+001"] {
            assert!(
                channel_of(good).is_some() || good.starts_with("1.0.0"),
                "{good}"
            );
            assert_eq!(compare(good, good), Some(Ordering::Equal), "{good}");
        }
        for bad in [
            "0.9.0-beta.1+",
            "0.9.0-beta.1+r..x",
            "0.9.0-beta.1+r.x.",
            "0.9.0-beta.1+r_x",
            "0.9.0-beta.1+r+x",
            "0.9.0-beta.1+r x",
        ] {
            assert_eq!(channel_of(bad), None, "{bad}");
            assert_eq!(compare(bad, "0.9.0-beta.1"), None, "{bad}");
        }
    }
}
