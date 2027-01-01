#![no_main]

use arkguard_core::agent_policy::RuleSource;
use arkguard_core::agent_rules::{export, import, parse, to_text};
use arkguard_core::distribution::{KeyPurpose, parse_keys, parse_sums};
use arkguard_core::paths::SafePath;
use arkguard_core::project_git::{
    config_keys, dangerous_keys, filter_overrides, parse_batch_blob, parse_branches, parse_log,
    parse_status,
};
use arkguard_core::scope::{CriticalRules, Scope};
use arkguard_core::secrets::SecretRules;
use arkguard_core::text::{Decoded, decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let secrets = SecretRules::builtin().expect("the built-in rules load");
    let _ = parse_status(data, secrets);
    let _ = parse_log(data, secrets);
    let _ = parse_branches(data, secrets);
    let _ = filter_overrides(data);
    let _ = parse_batch_blob(data, "HEAD:a");
    if let Decoded::Text { text, encoding } = decode(data) {
        assert_eq!(encode(&text, encoding), data, "decoding lost bytes");
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = config_keys(text);
    let _ = dangerous_keys(text);
    let _ = parse_keys(text, KeyPurpose::Release);
    let _ = parse_sums(text);
    let _ = Scope::parse(&[text.to_owned()]);
    let _ = CriticalRules::from_toml(text);
    let _ = import(text);
    if let Ok(path) = SafePath::parse(text) {
        let path = path.as_str();
        assert!(!path.starts_with('/') && !path.contains(['\\', ':', '\0']));
        assert!(!path.split('/').any(|part| part.is_empty() || part == "." || part == ".."));
    }
    for windows in [true, false] {
        if let Ok(rules) = parse(text, RuleSource::User, windows) {
            let again = parse(&to_text(&rules), RuleSource::User, windows)
                .expect("rules written by ArkadianGuard are read again");
            assert_eq!(to_text(&again), to_text(&rules), "saving changed a rule");
            let moved = import(&export(&rules)).expect("an export is imported again");
            let moved = parse(&moved, RuleSource::User, windows).expect("imported rules are read");
            assert_eq!(to_text(&moved), to_text(&rules), "export and import changed a rule");
        }
    }
});
