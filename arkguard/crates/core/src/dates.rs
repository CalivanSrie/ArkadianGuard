pub fn is_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| {
        text.get(r)
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=last).contains(&day)
}

pub fn today_utc() -> String {
    crate::logs::day_key(crate::fsutil::now_unix_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_1_dates_are_checked_strictly() {
        for good in ["2026-10-04", "2030-12-31"] {
            assert!(is_date(good), "{good}");
        }
        for bad in [
            "2026-13-01",
            "2026-1-01",
            "26-10-04",
            "2026/10/04",
            "2026-10-4x",
            "",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
        assert!(is_date(&today_utc()));
    }

    #[test]
    fn io_1_dates_must_exist_on_the_calendar() {
        for good in ["2028-02-29", "2000-02-29", "2026-04-30", "2026-01-31"] {
            assert!(is_date(good), "{good}");
        }
        for bad in [
            "2026-02-31",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-00-10",
            "2026-10-00",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }
}
