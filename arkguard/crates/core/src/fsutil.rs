use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn unique_suffix() -> String {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{}-{}", std::process::id(), n, now_unix_ms())
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub const TRUSTED_TIME_FLOOR_MS: u64 = 1_790_812_800_000;

pub fn clock_is_plausible(now_ms: u64) -> bool {
    now_ms >= TRUSTED_TIME_FLOOR_MS
}

const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampTrust {
    Trusted,
    Behind { by_ms: u64 },
    Unknown,
}

pub fn stamp_trust(items: impl IntoIterator<Item = (u64, u64)>) -> Vec<StampTrust> {
    let (mut latest, mut offset, mut prev) = (0u64, 0u64, None::<u64>);
    let mut residual = 0u64;
    let mut out = Vec::new();
    let mut stretch: Vec<usize> = Vec::new();
    for (t, kept_ms) in items {
        if !clock_is_plausible(t) {
            out.push(StampTrust::Unknown);
            continue;
        }
        let mut behind = if t.saturating_add(DAY_MS) < latest {
            let step = prev
                .filter(|&p| t.saturating_add(DAY_MS) < p)
                .map_or(0, |p| p - t);
            let base = if offset > 0 { offset } else { residual };
            offset = offset.max(latest - t).max(base.saturating_add(step));
            true
        } else if offset > 0 {
            let jump = offset.saturating_sub(DAY_MS).max(offset / 2);
            let fixed = prev.is_some_and(|p| t >= p.saturating_add(jump));
            if fixed {
                for &i in &stretch {
                    out[i] = StampTrust::Unknown;
                }
                stretch.clear();
                residual = residual.max(offset);
                offset = 0;
            }
            !fixed
        } else {
            false
        };
        if kept_ms > 0 {
            offset = offset.max(kept_ms);
            behind = true;
        }
        if behind {
            stretch.push(out.len());
            out.push(StampTrust::Behind { by_ms: 0 });
        } else if residual > 0 {
            out.push(StampTrust::Behind { by_ms: residual });
        } else {
            out.push(StampTrust::Trusted);
        }
        latest = latest.max(t);
        prev = Some(t);
    }
    for i in stretch {
        out[i] = StampTrust::Behind { by_ms: offset };
    }
    out
}

pub fn age_point(t: u64, trust: StampTrust) -> Option<u64> {
    match trust {
        StampTrust::Trusted => Some(t.saturating_add(DAY_MS)),
        StampTrust::Behind { by_ms } => Some(t.saturating_add(by_ms).saturating_add(DAY_MS)),
        StampTrust::Unknown => None,
    }
}

pub fn write_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = target.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target has no parent folder")
    })?;
    let tmp = dir.join(temporary_name());
    let written = (|| {
        let mut file = fs::File::create_new(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    let result = written.and_then(|()| fs::rename(&tmp, target));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(crate) const HALF_MADE_NAME: &str = ".arkguard-tmp-";

fn temporary_name() -> String {
    format!("{HALF_MADE_NAME}{}", unique_suffix())
}

pub(crate) fn write_atomic_in(
    folder: &fs::File,
    name: &std::ffi::OsStr,
    bytes: &[u8],
) -> io::Result<()> {
    arkguard_winsec::write_in_folder(folder, name, temporary_name().as_ref(), bytes)
}

pub fn write_new(target: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::File::create_new(target)?;
    let result = write_atomic(target, bytes);
    if result.is_err() {
        let _ = fs::remove_file(target);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_new_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("r.md");
        write_new(&target, b"one").unwrap();
        let err = write_new(&target, b"two").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"one");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_atomic_creates_and_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a.txt");
        write_atomic(&target, b"one").unwrap();
        write_atomic(&target, b"two").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"two");
        let leftovers = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(leftovers, 1, "no temp file may be left behind");
    }

    #[test]
    fn sbx_11_stamp_trust_open_fixed_and_kept_stretches() {
        use StampTrust::{Behind, Trusted, Unknown};
        let (f, d, h) = (TRUSTED_TIME_FLOOR_MS, DAY_MS, 3_600_000);
        let ten = Behind { by_ms: 10 * d };
        assert_eq!(
            stamp_trust([(f + 20 * d, 0), (f + 10 * d, 0), (f + 11 * d, 0)]),
            [Trusted, ten, ten]
        );
        assert_eq!(
            stamp_trust([(f + 20 * d, 0), (f + 10 * d, 0), (f + 21 * d, 0)]),
            [Trusted, Unknown, ten]
        );
        assert_eq!(
            stamp_trust([
                (f + 20 * d, 0),
                (f + 10 * d, 0),
                (f + 21 * d, 0),
                (f + 90 * d, 0)
            ])[3],
            ten
        );
        let trust = stamp_trust([
            (f + 20 * d, 0),
            (f + 10 * d, 0),
            (f + 25 * d, 0),
            (f + 20 * d, 0),
        ]);
        assert_eq!(trust[3], Behind { by_ms: 15 * d });
        assert_eq!(stamp_trust([(1_000, 0), (f, 0)]), [Unknown, Trusted]);
        assert_eq!(
            stamp_trust([(f + 10 * d, 10 * d), (f + 11 * d, 0)]),
            [ten, ten]
        );
        assert_eq!(
            stamp_trust([(f + 10 * d, 10 * d), (f + 25 * d, 0)]),
            [Unknown, ten]
        );
        let t1 = f + 20 * d - (d + 2 * h);
        let trust = stamp_trust([(f + 20 * d, 0), (t1, 0), (t1 + 3 * h, 0)]);
        assert_eq!(trust[2], Behind { by_ms: d + 2 * h });
        assert_eq!(
            stamp_trust([(f + 20 * d, 0), (t1, 0), (t1 + 13 * h, 0)])[1],
            Unknown
        );
        assert_eq!(age_point(f, Trusted), Some(f + d));
        assert_eq!(age_point(f, ten), Some(f + 11 * d));
        assert_eq!(age_point(f, Unknown), None);
    }

    #[test]
    fn unique_suffixes_differ() {
        assert_ne!(unique_suffix(), unique_suffix());
    }
}
