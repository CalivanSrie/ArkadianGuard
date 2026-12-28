use serde::Serialize;

const BINARY_SNIFF_BYTES: usize = 8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Encoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    Text { text: String, encoding: Encoding },
    Binary,
    InvalidEncoding,
}

pub fn decode(bytes: &[u8]) -> Decoded {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(rest) {
            Ok(s) => Decoded::Text {
                text: s.to_owned(),
                encoding: Encoding::Utf8Bom,
            },
            Err(_) => Decoded::InvalidEncoding,
        };
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, u16::from_le_bytes, Encoding::Utf16Le);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, u16::from_be_bytes, Encoding::Utf16Be);
    }
    let sniff = &bytes[..bytes.len().min(BINARY_SNIFF_BYTES)];
    if sniff.contains(&0) {
        return Decoded::Binary;
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Decoded::Text {
            text: s.to_owned(),
            encoding: Encoding::Utf8,
        },
        Err(_) => Decoded::InvalidEncoding,
    }
}

fn decode_utf16(bytes: &[u8], to_u16: fn([u8; 2]) -> u16, encoding: Encoding) -> Decoded {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return Decoded::InvalidEncoding;
    }
    let units = pairs.iter().map(|pair| to_u16(*pair));
    match char::decode_utf16(units).collect::<Result<String, _>>() {
        Ok(text) => Decoded::Text { text, encoding },
        Err(_) => Decoded::InvalidEncoding,
    }
}

pub fn encode(text: &str, encoding: Encoding) -> Vec<u8> {
    let utf16 = |bom: [u8; 2], to_bytes: fn(u16) -> [u8; 2]| {
        let mut out = bom.to_vec();
        for unit in text.encode_utf16() {
            out.extend_from_slice(&to_bytes(unit));
        }
        out
    };
    match encoding {
        Encoding::Utf8 => text.as_bytes().to_vec(),
        Encoding::Utf8Bom => [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat(),
        Encoding::Utf16Le => utf16([0xFF, 0xFE], u16::to_le_bytes),
        Encoding::Utf16Be => utf16([0xFE, 0xFF], u16::to_be_bytes),
    }
}

#[derive(Debug, Clone)]
pub struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        LineIndex { starts }
    }

    pub fn locate(&self, text: &str, byte: usize) -> (usize, usize) {
        let byte = byte.min(text.len());
        let line = match self.starts.binary_search(&byte) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let start = self.starts.get(line).copied().unwrap_or(0);
        let column = text
            .get(start..byte)
            .map_or(0, |segment| segment.chars().count());
        (line + 1, column + 1)
    }
}

pub fn split_lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

pub fn line_body(line: &str) -> &str {
    match line.strip_suffix('\n') {
        Some(rest) => rest.strip_suffix('\r').unwrap_or(rest),
        None => line,
    }
}

pub fn is_hidden_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_round_trips_every_encoding() {
        let text = "\u{0E44}\u{0E17}\u{0E22} a\r\nb 😀\n";
        for encoding in [
            Encoding::Utf8,
            Encoding::Utf8Bom,
            Encoding::Utf16Le,
            Encoding::Utf16Be,
        ] {
            assert_eq!(
                decode(&encode(text, encoding)),
                Decoded::Text {
                    text: text.to_owned(),
                    encoding
                }
            );
        }
    }

    #[test]
    fn io_2_utf8_plain_and_bom() {
        assert_eq!(
            decode("\u{0E2A}\u{0E27}\u{0E31}\u{0E2A}\u{0E14}\u{0E35}".as_bytes()),
            Decoded::Text {
                text: "\u{0E2A}\u{0E27}\u{0E31}\u{0E2A}\u{0E14}\u{0E35}".into(),
                encoding: Encoding::Utf8
            }
        );
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(b"abc");
        assert_eq!(
            decode(&bom),
            Decoded::Text {
                text: "abc".into(),
                encoding: Encoding::Utf8Bom
            }
        );
    }

    #[test]
    fn io_2_utf16_le_and_be_with_bom() {
        let mut le = vec![0xFF, 0xFE];
        for u in "\u{0E44}\u{0E17}\u{0E22}".encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            decode(&le),
            Decoded::Text {
                text: "\u{0E44}\u{0E17}\u{0E22}".into(),
                encoding: Encoding::Utf16Le
            }
        );
        let mut be = vec![0xFE, 0xFF];
        for u in "ok".encode_utf16() {
            be.extend_from_slice(&u.to_be_bytes());
        }
        assert_eq!(
            decode(&be),
            Decoded::Text {
                text: "ok".into(),
                encoding: Encoding::Utf16Be
            }
        );
    }

    #[test]
    fn io_2_rejects_broken_or_unknown_encodings() {
        assert_eq!(decode(&[0xE4, 0xB7, 0xC2]), Decoded::InvalidEncoding);
        assert_eq!(decode(&[0xFF, 0xFE, 0x41]), Decoded::InvalidEncoding);
        assert_eq!(decode(&[0xFF, 0xFE, 0x00, 0xD8]), Decoded::InvalidEncoding);
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, 0xFF]), Decoded::InvalidEncoding);
    }

    #[test]
    fn io_2_nul_means_binary() {
        assert_eq!(decode(b"MZ\x90\x00\x03"), Decoded::Binary);
        let empty = Decoded::Text {
            text: String::new(),
            encoding: Encoding::Utf8,
        };
        assert_eq!(decode(b""), empty);
    }

    #[test]
    fn line_index_counts_chars_not_bytes() {
        let text = "\u{0E01}\n\u{0E02}\u{0E04}=1\nlast";
        let idx = LineIndex::new(text);
        assert_eq!(idx.locate(text, 0), (1, 1));
        let eq = text.find('=').unwrap();
        assert_eq!(idx.locate(text, eq), (2, 3));
        assert_eq!(idx.locate(text, text.len() + 50), (3, 5));
    }

    #[test]
    fn tst_3_split_lines_counts_like_line_index() {
        let text = "a\rb\r\nc\n\nlast\r";
        let lines = split_lines(text);
        assert_eq!(lines, ["a\rb\r\n", "c\n", "\n", "last\r"]);
        let bodies: Vec<&str> = lines.iter().map(|l| line_body(l)).collect();
        assert_eq!(bodies, ["a\rb", "c", "", "last\r"]);
        assert_eq!(bodies, text.lines().collect::<Vec<_>>());
        let index = LineIndex::new(text);
        let mut start = 0;
        for (n, line) in lines.iter().enumerate() {
            assert_eq!(index.locate(text, start).0, n + 1);
            assert_eq!(index.locate(text, start + line.len() - 1).0, n + 1);
            start += line.len();
        }
        assert!(split_lines("").is_empty());
    }

    #[test]
    fn hidden_chars_detected_and_thai_is_not() {
        for ch in [
            '\u{202E}',
            '\u{200B}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{E0041}',
            '\u{034F}',
            '\u{3164}',
            '\u{2800}',
            '\u{FFF9}',
        ] {
            assert!(is_hidden_char(ch), "{:X}", ch as u32);
        }
        for ch in "\u{0E01}\u{0E48}\u{0E02}\u{0E49}\u{0E2D}\u{0E04}\u{0E27}\u{0E32}\u{0E21} abc 123 \u{0E51}\u{0E52}\u{0E53}".chars() {
            assert!(!is_hidden_char(ch), "{:X}", ch as u32);
        }
    }
}
