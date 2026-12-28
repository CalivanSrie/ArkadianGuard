#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "tests read fixture files from disk; only the pure library build must not (ARC-5)"
)]

use arkguard_core::redact::{
    Numbering, WITHHELD_OVER_CAP, find_placeholders, redact, redact_keeping_values, redact_scan,
    restore,
};
use arkguard_core::secrets::{MAX_FINDINGS_PER_TEXT, SecretRules, TextScan, Tier};
use std::collections::HashSet;
use std::path::Path;

const LEVELS: [Tier; 4] = [Tier::Strict, Tier::Data, Tier::Loose, Tier::Report];
const GITHUB: &str = "ghp_ARKGUARDFAKE000000000000000000000000";

fn rules() -> &'static SecretRules {
    SecretRules::builtin().unwrap()
}

fn scan(text: &str, level: Tier) -> TextScan {
    rules().scan_level(text, level, &HashSet::new())
}

fn hide(text: &str, level: Tier) -> String {
    let found = scan(text, level);
    assert!(!found.truncated);
    redact(text, &found.findings, &mut Numbering::default()).text
}

fn placeholder(rule: &str, number: u32) -> String {
    format!("[[ARKGUARD:{rule}:{number}]]")
}

fn every_kind() -> Vec<String> {
    rules()
        .content_rules()
        .iter()
        .map(|rule| rule.id.clone())
        .chain(["secret-assignment".to_owned(), "secret-label".to_owned()])
        .collect()
}

fn fixture_texts() -> Vec<String> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/redaction/web_cases.json");
    let cases: Vec<(String, String)> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    cases.into_iter().map(|(input, _)| input).collect()
}

const VALUES: &[&str] = &[
    GITHUB,
    "AKIAARKGUARDFAKE0001",
    "hunter2",
    "Tr0ub4dor&3",
    "4111 1111 1111 1111",
    "somchai.fake@arkguard-fake.co.th",
    "sk-ant-api03-ARKGUARDFAKE00000000000000",
    "081-234-5678",
    "10.1.2.3",
    "DESKTOP-ARK0FAKE",
    "123456789:ARKGUARDFAKE_0000000000000000000000",
    "postgres://admin:ARKGUARDFAKE123@db.internal:5432/app",
    "C:\\Users\\fakeuser\\app\\main.rs",
    "-----BEGIN RSA PRIVATE KEY-----\nARKGUARDFAKE\n-----END RSA PRIVATE KEY-----",
];
const LABELS: &[&str] = &[
    "",
    "password=",
    "password: ",
    "password is ",
    "PASSWORD=",
    "api.key: ",
    "\"token\": \"",
    "Authorization: Bearer ",
    "token ",
    "db login is ",
    "username: ",
    "https://me:",
    "https://",
    "{password=",
    "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19}\u{0E04}\u{0E37}\u{0E2D} ",
];
const TAILS: &[&str] = &[
    "",
    " and then",
    "/repo",
    "\"",
    "}",
    ";",
    "@github.com/a/b.git",
    "!x9",
    "\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
    " / Monkey1730#",
    "\nnext line",
];

#[test]
fn dat_1_redacting_redacted_text_changes_nothing_for_many_mixed_texts() {
    let mut texts = fixture_texts();
    assert!(texts.len() >= 45);
    for value in VALUES {
        for label in LABELS {
            for tail in TAILS {
                texts.push(format!("{label}{value}{tail}"));
            }
        }
    }
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for label in LABELS {
            texts.push(format!("{label}{own} and password=hunter2 end"));
            texts.push(format!("{label}{own}hunter2 {own}"));
        }
    }
    let mut changed = Vec::new();
    for text in &texts {
        for level in LEVELS {
            let once = hide(text, level);
            let twice = hide(&once, level);
            if once != twice {
                changed.push(format!("{level:?} {text:?}\n  1 {once:?}\n  2 {twice:?}"));
            }
        }
    }
    assert!(
        changed.is_empty(),
        "{} of {} texts changed again:\n{}",
        changed.len(),
        texts.len(),
        changed.join("\n")
    );
}

#[test]
fn dat_1_text_that_holds_only_placeholders_behind_its_labels_stays_as_it_is() {
    for kind in every_kind() {
        for number in [1, 12, 999] {
            let own = placeholder(&kind, number);
            for text in [
                own.clone(),
                format!("password={own}"),
                format!("password: \"{own}\","),
                format!("password is {own} and then some words"),
                format!("PASSWORD={own};"),
                format!("{{password={own}}}"),
                format!("password={own}{own}"),
                format!("https://me:{own}@github.com/a/b.git"),
                format!("https://{own}@github.com/a/b.git"),
                format!("use {own}/repo and {own}\u{0E04}\u{0E23}\u{0E31}\u{0E1A}"),
            ] {
                for level in LEVELS {
                    assert_eq!(hide(&text, level), text, "{level:?}");
                }
            }
        }
    }
}

#[test]
fn dat_1_a_value_beside_a_placeholder_is_still_replaced() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for text in [
            format!("password={own}hunter2"),
            format!("password=hunter2{own}"),
            format!("password={own}hunter2{own}"),
            format!("password=\"{own} hunter2 {own}\""),
            format!("password is {own}hunter2"),
            format!("password is hunter2{own}"),
            format!("password is hunter2;{own}"),
            format!("{own} password=hunter2"),
            format!("{own}\u{0E04}\u{0E23}\u{0E31}\u{0E1A} password=hunter2"),
            format!("x?token={own}&password=hunter2"),
            format!("db login is {own} / hunter2"),
            format!("https://me:{own}hunter2@host/a"),
        ] {
            for level in [Tier::Loose, Tier::Report] {
                let out = hide(&text, level);
                assert!(!out.contains("hunter2"), "{level:?} {text:?} gave {out:?}");
                assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
            }
        }
        for text in [
            format!("{own}{GITHUB}"),
            format!("{GITHUB}{own}"),
            format!("{own}AKIAARKGUARDFAKE0001{own}"),
            format!("{own}somchai.fake@arkguard-fake.co.th"),
        ] {
            for level in LEVELS {
                let out = hide(&text, level);
                assert!(out.contains(&own), "{level:?} {text:?} gave {out:?}");
                assert!(
                    !out.contains("FAKE0") && !out.contains("somchai"),
                    "{out:?}"
                );
            }
        }
    }
}

#[test]
fn dat_1_a_value_typed_right_after_or_before_a_placeholder_is_found_for_every_kind() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for (value, level) in [
            ("0812345678", Tier::Strict),
            ("081-234-5678", Tier::Strict),
            ("4111111111111111", Tier::Strict),
            ("1101700230708", Tier::Strict),
            ("203.0.113.77", Tier::Report),
            ("password=hunter2", Tier::Loose),
        ] {
            let secret = value.strip_prefix("password=").unwrap_or(value);
            for level in LEVELS.into_iter().filter(|l| *l >= level) {
                for text in [
                    format!("x {own}{value} y"),
                    format!("x {value}{own} y"),
                    format!("x {own}{value}{own} y"),
                ] {
                    let out = hide(&text, level);
                    assert!(!out.contains(secret), "{level:?} {text:?} gave {out:?}");
                    assert!(find_placeholders(&out).len() >= 2 || !out.contains(&own));
                    assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
                }
            }
        }
    }
}

#[test]
fn dat_1_text_typed_on_after_a_placeholder_named_like_a_label_stays_hidden() {
    for kind in [
        "github-token",
        "secret-assignment",
        "assigned-secret",
        "npm-token",
    ] {
        let own = placeholder(kind, 1);
        for level in LEVELS {
            for before in [
                "",
                "-",
                "_",
                "!",
                "/",
                ".",
                ":",
                "&",
                "=",
                "**",
                "@x_",
                "]",
                ")",
                "|",
                "<b>",
                "\u{1F511}",
                "\u{0E04}\u{0E23}\u{0E31}\u{0E1A}",
            ] {
                let out = hide(&format!("x {own}{before}hunter2 y"), level);
                assert!(!out.contains("hunter2"), "{level:?} {kind} gave {out:?}");
                assert!(out.starts_with(&format!("x {own}[[ARKGUARD:")), "{out:?}");
                assert_eq!(hide(&out, level), out);
            }
        }
    }
}

#[test]
fn dat_1_any_unclear_text_typed_on_after_a_secret_placeholder_is_hidden() {
    let thai = "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}";
    let mut tails: Vec<String> = [
        "hunter",
        "!abcdefgh!",
        "!hunter",
        "#hunter",
        "$hunter",
        "%hunter",
        "^hunter",
        "+hunter",
        "=hunter",
        "~hunter",
        "-hunter",
        "_hunter",
        "*hunter",
        "**hunter**",
        "@hunter",
        "@hunter2!",
        "&hunter",
        "?hunter",
        "/hunter",
        ".hunter",
        ":hunter",
        "\\hunter2",
        "|hunter2",
        "(hunter2)",
        "(hunter)",
        "]hunter",
        "<hunter2",
        "<b>hunter",
        "</hunter>",
        "</b>hunter",
        "&x=hunter2",
        "?x=hunter2",
        "@db.host.co.th",
        "@db.host.co.th/hunter",
        "/repo/hunter",
        "password=",
        "#$%",
        "\u{2026}hunter",
        "\u{1F511}hunter",
        "\u{1F511}",
        "\u{FF48}\u{FF55}\u{FF4E}\u{FF54}",
    ]
    .map(str::to_owned)
    .to_vec();
    tails.extend([
        format!("{thai}2"),
        format!("{thai}hunter"),
        format!("){thai}x"),
    ]);
    for kind in [
        "github-token",
        "secret-assignment",
        "secret-label",
        "url-credentials",
        "jwt",
    ] {
        let own = placeholder(kind, 1);
        for tail in &tails {
            for level in LEVELS {
                let out = hide(&format!("x {own}{tail} end"), level);
                assert!(
                    !out.contains(tail.as_str()),
                    "{level:?} {tail:?} gave {out:?}"
                );
                assert!(out.starts_with(&format!("x {own}")), "{out:?}");
                assert_eq!(hide(&out, level), out);
            }
        }
    }
}

#[test]
fn dat_1_a_tail_that_follows_a_glued_placeholder_of_another_kind_is_hidden() {
    let (secret, home) = (
        placeholder("github-token", 1),
        placeholder("home-directory", 1),
    );
    for level in LEVELS {
        let out = hide(&format!("x {secret}/{home}!hunter end"), level);
        assert!(!out.contains("hunter"), "{level:?} gave {out:?}");
    }
}

#[test]
fn dat_1_the_second_half_of_a_login_pair_after_a_credentials_placeholder_is_hidden() {
    let own = placeholder("url-credentials", 1);
    for text in [
        format!("{own} / hunter2 end"),
        format!("{own}/ hunter2 end"),
        format!("{own} | hunter2 end"),
    ] {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(&text, level);
            assert!(!out.contains("hunter2"), "{level:?} {text:?} gave {out:?}");
            assert_eq!(hide(&out, level), out);
        }
    }
}

fn digits_left(out: &str) -> String {
    let mut left = out.to_owned();
    for p in find_placeholders(out).iter().rev() {
        left.replace_range(p.start..p.end, "");
    }
    left.chars().filter(char::is_ascii_digit).collect()
}

#[test]
fn dat_1_a_label_that_takes_part_of_a_card_number_leaves_none_of_it() {
    let own = placeholder("github-token", 1);
    let labels = [
        "password: ",
        "password=",
        "pin: ",
        "secret = \"",
        "password is ",
        "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}: ",
        "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}\u{0E1C}\u{0E48}\u{0E32}\u{0E19} ",
        "\u{0E1A}\u{0E31}\u{0E15}\u{0E23}: ",
        "card=",
        "pin 4242 4242 4242 4242, password: ",
        &format!("{own}/{{password=a1&"),
        &format!("password={own}"),
    ]
    .map(str::to_owned);
    let numbers = [
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "5500 0000 0000 0004",
        "081 234 5678",
        "+66 81 234 5678",
        "3782 822463 10005",
        "11017 00230 708",
    ];
    for label in &labels {
        for number in numbers.iter().take(5) {
            for tail in ["", " and ok", ", then", "\"", "\n", " 4111 1111 1111 1111"] {
                for level in LEVELS {
                    let text = format!("{label}{number}{tail}");
                    let out = hide(&text, level);
                    assert_eq!(digits_left(&out), "", "{level:?} {text:?} gave {out:?}");
                    assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
                }
            }
        }
    }
    for number in numbers {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(&format!("password: {number} ok"), level);
            assert_eq!(digits_left(&out), "", "{level:?} {number} gave {out:?}");
            assert!(out.ends_with(" ok"), "{out:?}");
        }
    }
}

#[test]
fn dat_1_digit_groups_after_a_label_are_hidden_even_when_no_number_rule_fits() {
    let labels = [
        "password: ",
        "pin: ",
        "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}: ",
        "password: \"",
    ];
    for label in labels {
        for number in [
            "4111 1111 1111 1112",
            "1234 5678 9012 3456",
            "4111\u{00A0}1111\u{00A0}1111\u{00A0}1111",
            "4111\u{202F}1111\u{202F}1111\u{202F}1111",
            "4111.1111.1111.1111",
            "4111 - 1111 - 1111 - 1111",
            "4111\u{2013}1111\u{2013}1111\u{2013}1111",
            "1234  5678  9012  3456",
            "9999 999999 99999",
            "1234 5678 9012 3",
        ] {
            for tail in ["", " ok", "\u{0E04}\u{0E23}\u{0E31}\u{0E1A}", "\nnext"] {
                for level in [Tier::Loose, Tier::Report] {
                    let text = format!("{label}{number}{tail}");
                    let out = hide(&text, level);
                    assert_eq!(digits_left(&out), "", "{level:?} {text:?} gave {out:?}");
                    assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
                }
            }
        }
    }
}

#[test]
fn dat_1_ordinary_numbers_after_a_labelled_value_stay_as_they_are() {
    for (text, kept) in [
        ("password: 1234 5 users logged in", " 5 users logged in"),
        ("password: 1234 56 users logged in", " 56 users logged in"),
        (
            "password: 1234. 500 users logged in",
            " 500 users logged in",
        ),
        (
            "password: 1234, 500 users logged in",
            ", 500 users logged in",
        ),
        (
            "password: 1234\n500 users logged in",
            "\n500 users logged in",
        ),
        ("password: 1234 500px wide", " 500px wide"),
        (
            "password: hunter2 500 users logged in",
            " 500 users logged in",
        ),
        ("password: 1234 12:30 today", " 12:30 today"),
    ] {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(text, level);
            assert!(out.ends_with(kept), "{level:?} {text:?} gave {out:?}");
        }
    }
}

#[test]
fn dat_1_a_count_after_a_short_labelled_number_stays() {
    for (text, kept) in [
        ("password: 1234 500 users", " 500 users"),
        ("pin: 1660 200 people waiting", " 200 people waiting"),
        ("password: 482910 1500 items", " 1500 items"),
        ("pin: 1234 500, then stop", " 500, then stop"),
    ] {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(text, level);
            assert!(out.ends_with(kept), "{level:?} {text:?} gave {out:?}");
            assert_eq!(digits_left(&out), digits_left(kept), "{out:?}");
            assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
        }
    }
    for number in [
        "123 456",
        "1234 5678",
        "123 456 7890",
        "12345 67890",
        "4111 1111 1111 1111",
        "3782 822463 10005",
        "081 234 5678",
    ] {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(&format!("otp: {number} ok"), level);
            assert_eq!(digits_left(&out), "", "{level:?} {number} gave {out:?}");
            assert!(out.ends_with(" ok"), "{out:?}");
        }
    }
}

#[test]
fn dat_1_a_url_password_with_a_slash_typed_on_before_the_at_sign_is_hidden() {
    for kind in ["url-credentials", "secret-assignment", "github-token"] {
        let own = placeholder(kind, 1);
        for text in [
            format!("postgres://a:{own}/Monkey84"),
            format!("postgres://a:{own}/Monkey84 end"),
            format!("postgres://a:{own}?Monkey84=x"),
            format!("postgres://a:{own}&Monkey84=x"),
            format!("postgres://a:b{own}/Monkey84"),
            format!("redis://:{own}/Monkey84"),
            format!("https://{own}:{own}/Monkey84"),
            format!("postgres://a:{own}/Monkey84@db/app"),
        ] {
            for level in LEVELS {
                let out = hide(&text, level);
                assert!(!out.contains("Monkey84"), "{level:?} {text:?} gave {out:?}");
                assert_eq!(hide(&out, level), out, "{level:?} {text:?}");
            }
        }
        for text in [
            format!("https://{own}/docs"),
            format!("https://{own}/v1/users"),
            format!("https://user:{own}@host/path"),
            format!("https://user:{own}@host:8443/path?a=b"),
            format!("https://host:8443/{own}/v1/users"),
            format!("https://host:8443/a?key={own}&page=2"),
        ] {
            for level in LEVELS {
                assert_eq!(hide(&text, level), text, "{level:?}");
            }
        }
    }
}

#[test]
fn dat_1_a_url_keeps_its_plain_parts_and_hides_the_unclear_ones() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for text in [
            format!("https://host/a?key={own}&page=2"),
            format!("https://host/{own}/v1/users."),
            format!("https://{own}@host:8443/a?b=c"),
        ] {
            assert_eq!(hide(&text, Tier::Strict), text);
        }
    }
    let own = placeholder("github-token", 1);
    let out = hide(&format!("https://me:{own}@10.1.2.3:5432/app"), Tier::Report);
    let address = placeholder("ip-address", 1);
    assert_eq!(out, format!("https://me:{own}@{address}:5432/app"));
    for text in [
        format!("https://me:{own}@{own}Zx9kQ2 end"),
        format!("https://me:{own}@{own}.Zx9kQ2 end"),
        format!("https://me:{own}@{address}!Zx9kQ2 end"),
        format!("https://host/{own}/Zx9kQ2mW7pLr4TvB8nYc end"),
        format!("https://host/{own}@db.Zx9kQ2.co.th end"),
        format!("https://host/a?key={own}&password=Zx9kQ2 end"),
        format!("https://host/a?key={own}&Zx9kQ2 end"),
        format!("https://host/a {own}/Zx9kQ2 end"),
    ] {
        for level in LEVELS {
            let out = hide(&text, level);
            assert!(!out.contains("Zx9kQ2"), "{level:?} {text:?} gave {out:?}");
        }
    }
}

#[test]
fn dat_1_ordinary_text_after_a_placeholder_stays_as_it_is() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for text in [
            format!("postgres://{own}@db1.internal:5432/app2"),
            format!("open {own}/repo, then stop."),
            format!("https://host/a?key={own}"),
            format!("<h1>{own}</h1>"),
            format!("**{own}** and ({own})."),
            format!("{own}\u{0E04}\u{0E23}\u{0E31}\u{0E1A} 2 \u{0E04}\u{0E19}"),
        ] {
            assert_eq!(hide(&text, Tier::Strict), text);
            assert_eq!(hide(&text, Tier::Loose), text);
        }
    }
}

#[test]
fn dat_1_a_number_with_spaces_typed_after_a_placeholder_is_replaced_whole() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for label in ["", "password is ", "password=", "token "] {
            for level in LEVELS {
                let text = format!("{label}{own}4111 1111 1111 1111 end");
                let out = hide(&text, level);
                assert!(!out.contains("1111"), "{level:?} {text:?} gave {out:?}");
                assert!(out.contains(&own) && out.ends_with(" end"), "{out:?}");
            }
        }
    }
}

#[test]
fn dat_1_every_cut_of_a_mixed_text_is_scanned_without_a_panic_and_stays_stable() {
    let own = placeholder("github-token", 1);
    let text = format!(
        "\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}: {own}\u{1F511}hunter2\u{0E04}\u{0E23}\u{0E31}\u{0E1A}{own}\u{FF1A}x9\u{2014}{own}\u{0E04}{GITHUB}\u{1F468}\u{200D}\u{1F469}"
    );
    for (at, _) in text.char_indices() {
        for part in [&text[..at], &text[at..]] {
            for level in LEVELS {
                let once = hide(part, level);
                assert_eq!(hide(&once, level), once, "{level:?} {part:?}");
            }
        }
    }
}

#[test]
fn dat_1_a_url_password_typed_on_after_a_placeholder_stays_hidden() {
    for kind in every_kind() {
        let own = placeholder(&kind, 1);
        for level in LEVELS {
            let out = hide(&format!("https://{own}hunter2@host/a"), level);
            assert!(!out.contains("hunter2"), "{level:?} {kind} gave {out:?}");
            assert_eq!(hide(&out, level), out);
        }
    }
}

#[test]
fn dat_1_a_real_secret_written_inside_the_brackets_is_replaced() {
    for forged in [
        format!("[[ARKGUARD:{GITHUB}:1]]"),
        format!("[[ARKGUARD:github-token:{GITHUB}]]"),
        format!("[[ARKGUARD:github-token:1]{GITHUB}]"),
        "[[ARKGUARD:github-token:4111111111111111]]".to_owned(),
        "[[ARKGUARD:payment-card:4111 1111 1111 1111]]".to_owned(),
        "[[ARKGUARD:thai-phone-number:0812345678]]".to_owned(),
    ] {
        for level in LEVELS {
            let out = hide(&forged, level);
            for secret in [GITHUB, "4111", "0812345678"] {
                assert!(!out.contains(secret), "{level:?} {forged} gave {out:?}");
            }
            assert_eq!(hide(&out, level), out);
        }
    }
}

#[test]
fn dat_1_a_forged_placeholder_hides_nothing() {
    for forged in [
        "[[ARKGUARD:hunter2:1]]",
        "[[ARKGUARD:realsecretvalue:7]]",
        "[[ARKGUARD:env-file:1]]",
        "[[ARKGUARD:secret-assignment:482910482910]]",
        "[[ARKGUARD:secret-assignment:1660]]",
        "[[ARKGUARD:secret-assignment:12345]]",
        "[[ARKGUARD:secret-assignment:0]]",
        "[[ARKGUARD:secret-assignment:01]]",
        "[[ARKGUARD:secret-assignment:hunter2]]",
        "[[arkguard:secret-assignment:1]]",
        "[ARKGUARD:secret-assignment:1]",
        "[[0:0]]",
    ] {
        for level in [Tier::Loose, Tier::Report] {
            let out = hide(&format!("password={forged}"), level);
            assert_ne!(out, format!("password={forged}"), "{level:?}");
            let left = &out["password=".len()..];
            let whole = find_placeholders(left);
            assert!(
                whole.len() == 1 && whole[0].start == 0 && whole[0].end == left.len(),
                "{level:?} {forged} gave {out:?}"
            );
        }
    }
}

#[test]
fn dat_1_no_finding_starts_or_ends_inside_a_placeholder() {
    for kind in every_kind() {
        let own = placeholder(&kind, 12);
        for label in LABELS {
            for tail in TAILS {
                let text = format!("{label}{own}{tail}");
                for level in LEVELS {
                    for f in scan(&text, level).findings {
                        for p in find_placeholders(&text) {
                            let inside = |at: usize| p.start < at && at < p.end;
                            assert!(!inside(f.start) && !inside(f.end), "{text:?} {f:?}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn dat_1_the_rest_of_a_value_that_holds_a_known_token_is_replaced_too() {
    let out = hide(&format!("password={GITHUB}/hunter2"), Tier::Loose);
    assert_eq!(
        out,
        "password=[[ARKGUARD:github-token:1]][[ARKGUARD:secret-assignment:1]]"
    );
    let out = hide(&format!("{{password={GITHUB}}}"), Tier::Loose);
    assert_eq!(out, "{password=[[ARKGUARD:github-token:1]]}");
}

#[test]
fn arc_6_text_with_old_placeholders_comes_back_whole() {
    let own = placeholder("secret-assignment", 1);
    for text in [
        format!("old password={own} new password=hunter2"),
        format!("password={own}hunter2 password={own}"),
        format!("password={GITHUB}/hunter2 {own}"),
    ] {
        let found = scan(&text, Tier::Loose);
        let (hidden, values) = redact_keeping_values(&text, &found, &mut Numbering::default());
        assert!(!hidden.text.contains("hunter2"), "{}", hidden.text);
        assert!(values.iter().all(|v| v.token != own));
        let back = restore(&hidden.text, &values, usize::MAX).unwrap();
        assert_eq!(back.text, text);
    }
}

#[test]
fn dat_1_placeholders_do_not_use_up_the_finding_cap() {
    let own = placeholder("secret-assignment", 1);
    let many = format!("password={own}\n").repeat(MAX_FINDINGS_PER_TEXT + 1);
    let found = scan(&many, Tier::Loose);
    assert!(!found.truncated && found.findings.is_empty());
    let over = format!(
        "{many}{}",
        "password=hunter2\n".repeat(MAX_FINDINGS_PER_TEXT + 1)
    );
    let found = scan(&over, Tier::Loose);
    assert!(found.truncated);
    let hidden = redact_scan(&over, &found, &mut Numbering::default());
    assert_eq!(hidden.text, WITHHELD_OVER_CAP);
}

#[test]
fn tst_2_a_long_text_of_placeholders_is_scanned_in_linear_time() {
    let own = placeholder("secret-assignment", 1);
    let lines = format!("password={own}\n").repeat(20_000);
    let glued = format!("password=\"{}\"", own.repeat(20_000));
    let started = std::time::Instant::now();
    for text in [&lines, &glued] {
        assert_eq!(&hide(text, Tier::Loose), text);
    }
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
}

#[test]
fn tst_2_a_text_where_every_answer_uncovers_the_next_one_ends_in_bounded_time() {
    let chain = format!("login {}", "abcdef / ".repeat(20_000));
    let started = std::time::Instant::now();
    let found = scan(&chain, Tier::Loose);
    assert!(!found.findings.is_empty());
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
}

#[test]
fn dat_1_a_text_that_still_changes_after_the_last_round_is_withheld_whole() {
    let chain = |links: usize| {
        format!(
            "https://a:bcd@{}",
            "a:bcd@\u{0E23}\u{0E2B}\u{0E31}\u{0E2A}/,".repeat(links)
        )
    };
    let short = chain(4);
    let found = scan(&short, Tier::Loose);
    assert!(!found.truncated && found.findings.len() >= 4);
    let long = chain(30);
    let found = scan(&long, Tier::Loose);
    assert!(found.truncated);
    let hidden = redact_scan(&long, &found, &mut Numbering::default());
    assert_eq!(hidden.text, WITHHELD_OVER_CAP);
}
