use crate::WinSecError;

pub fn event_write(source: &str, text: &str) -> Result<(), WinSecError> {
    imp::event_write(source, text)
}

pub fn event_read(source: &str) -> Result<Vec<String>, WinSecError> {
    imp::event_read(source)
}

#[cfg(any(windows, test))]
pub fn parse_records(buffer: &[u8], source: &str, out: &mut Vec<String>) {
    const LENGTH_AT: usize = 0;
    const NUM_STRINGS_AT: usize = 26;
    const STRING_OFFSET_AT: usize = 36;
    const FIXED_SIZE: usize = 56;
    let u32_at = |record: &[u8], at: usize| -> Option<usize> {
        let bytes: [u8; 4] = record.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    };
    let wide_at = |record: &[u8], at: usize| -> Option<(String, usize)> {
        let mut units = Vec::new();
        let mut pos = at;
        loop {
            let bytes: [u8; 2] = record.get(pos..pos + 2)?.try_into().ok()?;
            pos += 2;
            match u16::from_le_bytes(bytes) {
                0 => return Some((String::from_utf16_lossy(&units), pos)),
                unit => units.push(unit),
            }
        }
    };
    let mut rest = buffer;
    while let Some(length) = u32_at(rest, LENGTH_AT) {
        if length < FIXED_SIZE || length > rest.len() {
            return;
        }
        let (record, after) = rest.split_at(length);
        rest = after;
        let strings = record
            .get(NUM_STRINGS_AT..NUM_STRINGS_AT + 2)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_le_bytes);
        let (Some(strings), Some(offset)) = (strings, u32_at(record, STRING_OFFSET_AT)) else {
            continue;
        };
        if strings == 0 || wide_at(record, FIXED_SIZE).is_none_or(|(name, _)| name != source) {
            continue;
        }
        if let Some((text, _)) = wide_at(record, offset) {
            out.push(text);
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::parse_records;
    use crate::WinSecError;
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, GetLastError,
    };
    use windows_sys::Win32::System::EventLog::{
        CloseEventLog, DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, EVENTLOG_SEQUENTIAL_READ,
        OpenEventLogW, ReadEventLogW, RegisterEventSourceW, ReportEventW,
    };

    const FORWARDS_READ: u32 = 0x0004;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error(call: &'static str) -> WinSecError {
        #[allow(unsafe_code)]
        let code = unsafe { GetLastError() };
        WinSecError::Os {
            call,
            code: i32::from_ne_bytes(code.to_ne_bytes()),
        }
    }

    const EVENT_ID: u32 = 1000;
    const FIRST_BUFFER: usize = 64 * 1024;
    const MAX_BUFFER: usize = 1024 * 1024;

    #[allow(unsafe_code)]
    pub fn event_write(source: &str, text: &str) -> Result<(), WinSecError> {
        let name = wide(source);
        let handle = unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) };
        if handle.is_null() {
            return Err(last_error("RegisterEventSourceW"));
        }
        let line = wide(text);
        let strings = [line.as_ptr()];
        let ok = unsafe {
            ReportEventW(
                handle,
                EVENTLOG_INFORMATION_TYPE,
                0,
                EVENT_ID,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        let result = if ok == 0 {
            Err(last_error("ReportEventW"))
        } else {
            Ok(())
        };
        unsafe { DeregisterEventSource(handle) };
        result
    }

    #[allow(unsafe_code)]
    pub fn event_read(source: &str) -> Result<Vec<String>, WinSecError> {
        let log = wide("Application");
        let handle = unsafe { OpenEventLogW(std::ptr::null(), log.as_ptr()) };
        if handle.is_null() {
            return Err(last_error("OpenEventLogW"));
        }
        let mut out = Vec::new();
        let mut buffer = vec![0u8; FIRST_BUFFER];
        let result = loop {
            let (mut read, mut needed) = (0u32, 0u32);
            let size = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            let ok = unsafe {
                ReadEventLogW(
                    handle,
                    EVENTLOG_SEQUENTIAL_READ | FORWARDS_READ,
                    0,
                    buffer.as_mut_ptr().cast(),
                    size,
                    &mut read,
                    &mut needed,
                )
            };
            if ok != 0 {
                if read == 0 {
                    break Err(WinSecError::Os {
                        call: "ReadEventLogW",
                        code: 0,
                    });
                }
                let got = usize::try_from(read).unwrap_or(0).min(buffer.len());
                parse_records(&buffer[..got], source, &mut out);
                continue;
            }
            let code = unsafe { GetLastError() };
            if code == ERROR_HANDLE_EOF {
                break Ok(());
            }
            let want = usize::try_from(needed).unwrap_or(usize::MAX);
            if code == ERROR_INSUFFICIENT_BUFFER && want > buffer.len() && want <= MAX_BUFFER {
                buffer.resize(want, 0);
                continue;
            }
            break Err(WinSecError::Os {
                call: "ReadEventLogW",
                code: i32::from_ne_bytes(code.to_ne_bytes()),
            });
        };
        unsafe { CloseEventLog(handle) };
        result.map(|()| out)
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::WinSecError;

    pub fn event_write(_source: &str, _text: &str) -> Result<(), WinSecError> {
        Err(WinSecError::Unsupported)
    }

    pub fn event_read(_source: &str) -> Result<Vec<String>, WinSecError> {
        Err(WinSecError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn record(source: &str, strings: u16, text: &str) -> Vec<u8> {
        let mut tail = wide(source);
        tail.extend(wide("PC"));
        let offset = 56 + tail.len();
        tail.extend(wide(text));
        let length = 56 + tail.len() + 4;
        let mut r = vec![0u8; 56];
        r[0..4].copy_from_slice(&u32::try_from(length).unwrap().to_le_bytes());
        r[26..28].copy_from_slice(&strings.to_le_bytes());
        r[36..40].copy_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
        r.extend(tail);
        r.extend([0u8; 4]);
        r
    }

    #[test]
    fn log_6_records_of_other_sources_are_skipped() {
        let mut buffer = record("Other", 1, "not ours");
        buffer.extend(record("ArkadianGuard", 1, "one"));
        buffer.extend(record("ArkadianGuard", 0, "no strings"));
        buffer.extend(record("ArkadianGuard", 1, "two"));
        let mut out = Vec::new();
        parse_records(&buffer, "ArkadianGuard", &mut out);
        assert_eq!(out, ["one", "two"]);
    }

    #[test]
    fn log_6_bad_records_end_the_walk() {
        let good = record("ArkadianGuard", 1, "one");
        for cut in 0..good.len() {
            let mut out = Vec::new();
            parse_records(&good[..cut], "ArkadianGuard", &mut out);
            assert!(out.is_empty(), "{cut}");
        }
        let mut too_long = good.clone();
        too_long[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut bad_offset = good.clone();
        bad_offset[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut too_short = good.clone();
        too_short[0..4].copy_from_slice(&8u32.to_le_bytes());
        for buffer in [too_long, bad_offset, too_short] {
            let mut out = Vec::new();
            parse_records(&buffer, "ArkadianGuard", &mut out);
            assert!(out.is_empty());
        }
    }

    #[test]
    fn tst_2_damaged_event_records_end_the_walk_without_a_panic() {
        let good = [
            record("Other", 1, "secret of another"),
            record("ArkadianGuard", 1, "one"),
        ]
        .concat();
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
        };
        for _ in 0..20_000 {
            let mut buffer = good.clone();
            for _ in 0..=next(6) {
                let at = next(buffer.len());
                buffer[at] = u8::try_from(next(256)).unwrap();
            }
            buffer.truncate(next(good.len() + 1));
            let mut out = Vec::new();
            parse_records(&buffer, "ArkadianGuard", &mut out);
            assert!(out.len() <= 2);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "writes one entry to the real Application log"]
    fn log_6_real_event_log_keeps_what_was_written() {
        let text = format!("arkguard-test {}", std::process::id());
        event_write("ArkadianGuardTest", &text).unwrap();
        let entries = event_read("ArkadianGuardTest").unwrap();
        assert!(entries.contains(&text), "{entries:?}");
    }
}
