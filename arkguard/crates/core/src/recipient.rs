use crate::text::is_hidden_char;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const MARKER_LEN: usize = 24;
const MARKER_XORED: [u8; MARKER_LEN] = *b"\x1b\x08\x11\x1d\x0f\x1b\x08\x1e\x77\x08\x1f\x19\x13\x0a\x13\x1f\x14\x0e\x77\x09\x16\x15\x0e\x6b";
const XOR: u8 = 0x5A;
pub const MAX_PAYLOAD: usize = 1024;
const LEN_AT: usize = MARKER_LEN;
const SHA_AT: usize = LEN_AT + 4;
const PAYLOAD_AT: usize = SHA_AT + 32;
pub const SLOT_LEN: usize = PAYLOAD_AT + MAX_PAYLOAD;
pub const FORMAT: u32 = 1;
pub const EXPIRED_NOTICE: &str = "The testing period named for this kit has ended — the program keeps working, and a newer build may already fix what was found since";
const ID_LEN: usize = 8;
const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const MAX_NAME_CHARS: usize = 80;
const MAX_ORG_CHARS: usize = 120;
const MAX_EXE_BYTES: u64 = 512 * 1024 * 1024;

const fn empty_slot() -> [u8; SLOT_LEN] {
    let mut slot = [0u8; SLOT_LEN];
    let mut i = 0;
    while i < MARKER_LEN {
        slot[i] = MARKER_XORED[i] ^ XOR;
        i += 1;
    }
    slot
}

#[used]
static SLOT: [u8; SLOT_LEN] = empty_slot();

pub fn marker() -> [u8; MARKER_LEN] {
    let mut out = std::hint::black_box(MARKER_XORED);
    for b in &mut out {
        *b ^= XOR;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    pub format: u32,
    pub id: String,
    pub name: String,
    pub organization: Option<String>,
    pub issued: String,
    pub evaluation_ends: Option<String>,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum RecipientState {
    None,
    Valid { recipient: Recipient, expired: bool },
    Unreadable { detail: String },
}

impl RecipientState {
    pub fn display_version(&self, version: &str) -> String {
        match self {
            RecipientState::Valid { recipient, .. } => format!("{version}+r.{}", recipient.id),
            _ => version.to_owned(),
        }
    }

    pub fn id(&self) -> Option<&str> {
        match self {
            RecipientState::Valid { recipient, .. } => Some(&recipient.id),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientError(pub String);

impl std::fmt::Display for RecipientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(message: impl Into<String>) -> RecipientError {
    RecipientError(message.into())
}

fn check_text(what: &str, value: &str, max: usize, required: bool) -> Result<(), RecipientError> {
    let chars = value.chars().count();
    if required && chars == 0 {
        return Err(err(format!("{what} is empty")));
    }
    if chars > max {
        return Err(err(format!("{what} is longer than {max} characters")));
    }
    if value.trim() != value {
        return Err(err(format!("{what} has leading or trailing spaces")));
    }
    if value.chars().any(|c| c.is_control() || is_hidden_char(c)) {
        return Err(err(format!("{what} contains control or hidden characters")));
    }
    Ok(())
}

pub fn validate(r: &Recipient, version: &str) -> Result<(), RecipientError> {
    if r.format != FORMAT {
        return Err(err(format!("unknown recipient data format {}", r.format)));
    }
    if r.id.len() != ID_LEN || !r.id.bytes().all(|b| ID_ALPHABET.contains(&b)) {
        return Err(err("recipient code has the wrong format"));
    }
    check_text("recipient name", &r.name, MAX_NAME_CHARS, true)?;
    if let Some(org) = &r.organization {
        check_text("organization name", org, MAX_ORG_CHARS, true)?;
    }
    if !crate::dates::is_date(&r.issued) {
        return Err(err("issue date has the wrong format (YYYY-MM-DD)"));
    }
    if let Some(ends) = &r.evaluation_ends {
        if !crate::dates::is_date(ends) {
            return Err(err("evaluation end date has the wrong format (YYYY-MM-DD)"));
        }
        if ends.as_str() < r.issued.as_str() {
            return Err(err("evaluation end date is before the issue date"));
        }
    }
    if r.version != version {
        return Err(err(format!(
            "recipient data belongs to version {}, not {version}",
            r.version
        )));
    }
    Ok(())
}

pub fn new_id() -> Result<String, RecipientError> {
    let mut bytes = [0u8; ID_LEN];
    getrandom::fill(&mut bytes)
        .map_err(|e| err(format!("cannot generate a recipient code: {e}")))?;
    Ok(bytes
        .iter()
        .map(|b| char::from(ID_ALPHABET[usize::from(b & 31)]))
        .collect())
}

fn find_markers(image: &[u8]) -> Vec<usize> {
    let marker = marker();
    image
        .windows(MARKER_LEN)
        .enumerate()
        .filter(|(_, w)| *w == marker)
        .map(|(at, _)| at)
        .collect()
}

fn single_slot(image: &[u8]) -> Result<usize, RecipientError> {
    match find_markers(image).as_slice() {
        [at] if at + SLOT_LEN <= image.len() => Ok(*at),
        [] => Err(err("recipient slot not found in the program file")),
        [_] => Err(err("recipient slot is cut off")),
        many => Err(err(format!(
            "found {} recipient slots (must be exactly one)",
            many.len()
        ))),
    }
}

pub fn parse_image(image: &[u8], version: &str, today: &str) -> RecipientState {
    let unreadable = |detail: String| RecipientState::Unreadable { detail };
    let at = match single_slot(image) {
        Ok(at) => at,
        Err(e) => return unreadable(e.0),
    };
    let slot = &image[at..at + SLOT_LEN];
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&slot[LEN_AT..SHA_AT]);
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len == 0 {
        return if slot[LEN_AT..].iter().all(|b| *b == 0) {
            RecipientState::None
        } else {
            unreadable("recipient slot is not empty but has no length".to_owned())
        };
    }
    if len > MAX_PAYLOAD {
        return unreadable(format!("recipient data is {len} bytes, over {MAX_PAYLOAD}"));
    }
    let payload = &slot[PAYLOAD_AT..PAYLOAD_AT + len];
    if Sha256::digest(payload).as_slice() != &slot[SHA_AT..PAYLOAD_AT] {
        return unreadable("recipient data is damaged (hash mismatch)".to_owned());
    }
    if slot[PAYLOAD_AT + len..].iter().any(|b| *b != 0) {
        return unreadable("trailing bytes after the recipient data".to_owned());
    }
    let recipient: Recipient = match serde_json::from_slice(payload) {
        Ok(r) => r,
        Err(e) => {
            return unreadable(format!(
                "recipient data has the wrong format (line {} column {})",
                e.line(),
                e.column()
            ));
        }
    };
    if let Err(e) = validate(&recipient, version) {
        return unreadable(e.0);
    }
    let expired = recipient
        .evaluation_ends
        .as_deref()
        .is_some_and(|ends| ends < today);
    RecipientState::Valid { recipient, expired }
}

pub fn fill_image(
    image: &mut [u8],
    recipient: &Recipient,
    version: &str,
) -> Result<(), RecipientError> {
    validate(recipient, version)?;
    let payload = serde_json::to_vec(recipient)
        .map_err(|e| err(format!("cannot encode the recipient data: {e}")))?;
    if payload.len() > MAX_PAYLOAD {
        return Err(err(format!(
            "recipient data is {} bytes, over {MAX_PAYLOAD}",
            payload.len()
        )));
    }
    let at = single_slot(image)?;
    let slot = &mut image[at..at + SLOT_LEN];
    if slot[LEN_AT..].iter().any(|b| *b != 0) {
        return Err(err(
            "the recipient slot is already filled — use a base program file that is not filled yet",
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| err("recipient data too long"))?;
    slot[LEN_AT..SHA_AT].copy_from_slice(&len.to_le_bytes());
    slot[SHA_AT..PAYLOAD_AT].copy_from_slice(Sha256::digest(&payload).as_slice());
    slot[PAYLOAD_AT..PAYLOAD_AT + payload.len()].copy_from_slice(&payload);
    Ok(())
}

pub fn current() -> &'static RecipientState {
    static STATE: OnceLock<RecipientState> = OnceLock::new();
    STATE.get_or_init(|| {
        std::hint::black_box(SLOT.as_ptr());
        let today = crate::logs::day_key(crate::fsutil::now_unix_ms());
        match read_own_exe() {
            Ok(image) => parse_image(&image, crate::ENGINE_VERSION, &today),
            Err(detail) => RecipientState::Unreadable { detail },
        }
    })
}

fn read_own_exe() -> Result<Vec<u8>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the program file: {e}"))?;
    crate::distribution::read_bounded(&exe, MAX_EXE_BYTES)
        .map_err(|e| format!("cannot read the program file: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: &str = "0.9.0-alpha.1";
    const THAI_NAME: &str =
        "\u{0E2A}\u{0E21}\u{0E0A}\u{0E32}\u{0E22} \u{0E17}\u{0E14}\u{0E2A}\u{0E2D}\u{0E1A}";

    fn person() -> Recipient {
        Recipient {
            format: FORMAT,
            id: "abcd2345".to_owned(),
            name: THAI_NAME.to_owned(),
            organization: Some("Example Co., Ltd.".to_owned()),
            issued: "2026-10-24".to_owned(),
            evaluation_ends: Some("2026-11-23".to_owned()),
            version: V.to_owned(),
        }
    }

    fn image() -> Vec<u8> {
        let mut out = vec![0x90u8; 300];
        out.extend_from_slice(&empty_slot());
        out.extend(vec![0xCCu8; 200]);
        out
    }

    fn filled() -> Vec<u8> {
        let mut img = image();
        fill_image(&mut img, &person(), V).unwrap();
        img
    }

    #[test]
    fn rel_10_empty_slot_means_not_a_per_recipient_kit() {
        assert_eq!(parse_image(&image(), V, "2026-10-24"), RecipientState::None);
        assert_eq!(RecipientState::None.display_version(V), V);
    }

    #[test]
    fn rel_10_filled_slot_reads_back_and_shows_the_recipient_code() {
        let state = parse_image(&filled(), V, "2026-10-24");
        let RecipientState::Valid { recipient, expired } = &state else {
            panic!("{state:?}");
        };
        assert_eq!(recipient, &person());
        assert!(!expired);
        assert_eq!(state.display_version(V), "0.9.0-alpha.1+r.abcd2345");
        assert_eq!(state.id(), Some("abcd2345"));
    }

    #[test]
    fn rel_10_evaluation_end_is_inclusive_and_then_only_warns() {
        let img = filled();
        let on_last_day = parse_image(&img, V, "2026-11-23");
        assert!(matches!(
            on_last_day,
            RecipientState::Valid { expired: false, .. }
        ));
        let after = parse_image(&img, V, "2026-11-24");
        assert!(matches!(after, RecipientState::Valid { expired: true, .. }));
        let mut open = person();
        open.evaluation_ends = None;
        let mut img = image();
        fill_image(&mut img, &open, V).unwrap();
        assert!(matches!(
            parse_image(&img, V, "2099-01-01"),
            RecipientState::Valid { expired: false, .. }
        ));
    }

    fn unreadable(state: RecipientState) -> String {
        match state {
            RecipientState::Unreadable { detail } => detail,
            other => panic!("must be unreadable: {other:?}"),
        }
    }

    #[test]
    fn rel_10_damaged_or_foreign_slots_are_unreadable_not_silent() {
        let at = find_markers(&image())[0];
        let mut img = filled();
        img[at + PAYLOAD_AT + 3] ^= 1;
        assert!(unreadable(parse_image(&img, V, "2026-10-24")).contains("hash"));
        let mut img = filled();
        img[at + LEN_AT..at + SHA_AT].copy_from_slice(&5000u32.to_le_bytes());
        assert!(unreadable(parse_image(&img, V, "2026-10-24")).contains("over"));
        let mut img = filled();
        img[at + SLOT_LEN - 1] = 7;
        assert!(unreadable(parse_image(&img, V, "2026-10-24")).contains("trailing"));
        let mut img = image();
        img[at + PAYLOAD_AT] = 1;
        assert!(!unreadable(parse_image(&img, V, "2026-10-24")).is_empty());
        assert!(
            unreadable(parse_image(&filled(), "0.9.0-alpha.2", "2026-10-24")).contains("version")
        );
        assert!(unreadable(parse_image(&[0u8; 2000], V, "2026-10-24")).contains("not found"));
        let mut two = image();
        two.extend_from_slice(&empty_slot());
        assert!(unreadable(parse_image(&two, V, "2026-10-24")).contains("2 recipient slots"));
        let cut = &image()[..at + 100];
        assert!(unreadable(parse_image(cut, V, "2026-10-24")).contains("cut off"));
    }

    fn raw(payload: &[u8]) -> Vec<u8> {
        let mut img = image();
        let at = find_markers(&img)[0];
        img[at + LEN_AT..at + SHA_AT].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img[at + SHA_AT..at + PAYLOAD_AT].copy_from_slice(Sha256::digest(payload).as_slice());
        img[at + PAYLOAD_AT..at + PAYLOAD_AT + payload.len()].copy_from_slice(payload);
        img
    }

    #[test]
    fn rel_10_payload_is_checked_strictly_when_read() {
        let mut bad_json = serde_json::to_vec(&person()).unwrap();
        bad_json.pop();
        let detail = unreadable(parse_image(&raw(&bad_json), V, "2026-10-24"));
        assert!(
            detail.contains("line") && !detail.contains(THAI_NAME),
            "{detail}"
        );
        let mut extra: serde_json::Value = serde_json::to_value(person()).unwrap();
        extra["contact"] = "x@example.com".into();
        assert!(
            !unreadable(parse_image(
                &raw(&serde_json::to_vec(&extra).unwrap()),
                V,
                "2026-10-24"
            ))
            .is_empty()
        );
        let mut hidden = person();
        hidden.name = "Somchai\u{202E}Tester".to_owned();
        assert!(
            unreadable(parse_image(
                &raw(&serde_json::to_vec(&hidden).unwrap()),
                V,
                "2026-10-24"
            ))
            .contains("hidden characters")
        );
    }

    #[test]
    fn rel_10_invalid_recipient_data_is_refused_before_filling() {
        type Case = (fn(&mut Recipient), &'static str);
        let cases: Vec<Case> = vec![
            (|r| r.name = String::new(), "is empty"),
            (|r| r.name = "x".repeat(81), "longer than"),
            (|r| r.name = "\u{0E01}".repeat(81), "longer than"),
            (|r| r.name = " Somchai".to_owned(), "spaces"),
            (|r| r.name = "a\u{0007}b".to_owned(), "control"),
            (|r| r.organization = Some("x\u{200B}y".to_owned()), "hidden"),
            (|r| r.organization = Some(String::new()), "is empty"),
            (|r| r.id = "ABCD2345".to_owned(), "recipient code"),
            (|r| r.id = "abc".to_owned(), "recipient code"),
            (|r| r.issued = "24/10/2026".to_owned(), "issue date"),
            (
                |r| r.evaluation_ends = Some("2026-13-01".to_owned()),
                "evaluation end date",
            ),
            (
                |r| r.evaluation_ends = Some("2026-10-01".to_owned()),
                "before the issue date",
            ),
            (|r| r.format = 2, "format"),
        ];
        for (change, want) in cases {
            let mut r = person();
            change(&mut r);
            let mut img = image();
            let e = fill_image(&mut img, &r, V).unwrap_err();
            assert!(e.0.contains(want), "{want}: {e}");
            assert_eq!(img, image(), "a failure must not touch the file");
        }
        assert!(fill_image(&mut image(), &person(), "0.9.0-alpha.2").is_err());
    }

    #[test]
    fn rel_10_name_limit_counts_characters_not_bytes() {
        let mut r = person();
        r.name = "\u{0E01}".repeat(MAX_NAME_CHARS);
        let mut img = image();
        fill_image(&mut img, &r, V).unwrap();
        let state = parse_image(&img, V, "2026-10-24");
        let RecipientState::Valid { recipient, .. } = &state else {
            panic!("{state:?}");
        };
        assert_eq!(recipient.name, r.name);
    }

    #[test]
    fn rel_10_fill_needs_one_empty_slot() {
        let mut img = filled();
        assert!(
            fill_image(&mut img, &person(), V)
                .unwrap_err()
                .0
                .contains("already filled")
        );
        let mut two = image();
        two.extend_from_slice(&empty_slot());
        assert!(
            fill_image(&mut two, &person(), V)
                .unwrap_err()
                .0
                .contains("2 recipient slots")
        );
        assert!(
            fill_image(&mut [0u8; 2000], &person(), V)
                .unwrap_err()
                .0
                .contains("not found")
        );
    }

    #[test]
    fn rel_10_new_ids_are_random_and_well_formed() {
        let a = new_id().unwrap();
        let b = new_id().unwrap();
        assert_ne!(a, b);
        for id in [a, b] {
            let mut r = person();
            r.id = id;
            validate(&r, V).unwrap();
        }
    }

    #[test]
    fn rel_10_marker_appears_only_in_the_slot() {
        let marker = String::from_utf8(marker().to_vec()).unwrap();
        assert_eq!(marker, ["ARKGUARD", "RECIPIENT", "SLOT1"].join("-"));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut hits = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file()
                && std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .contains(&marker)
            {
                hits.push(path.display().to_string());
            }
        }
        assert!(hits.is_empty(), "{hits:?}");
        assert_eq!(find_markers(&image()).len(), 1);
    }
}
