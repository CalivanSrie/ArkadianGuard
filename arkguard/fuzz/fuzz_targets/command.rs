#![no_main]

use arkguard_core::agent_policy::{Decision, RuleSet, Workspace, canonicalize, evaluate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let rules = RuleSet::builtin().expect("the built-in rules load");
    let places = [
        (Workspace::windows("C:\\work\\app", "C:\\Users\\me"), "C:\\work\\app"),
        (Workspace::linux("/home/me/app", "/home/me"), "/home/me/app"),
        (Workspace::macos("/Users/me/app", "/Users/me"), "/Users/me/app"),
    ];
    for (ws, root) in places {
        let ws = ws.expect("the workspace is valid");
        let path = canonicalize(text, &ws);
        if !path.is_url && path.path.split('/').any(|part| part == "..") {
            let read = evaluate(rules, &ws, "read_file", text);
            assert_eq!(
                read.decision,
                Decision::Deny,
                "a step up is left in {:?} and it is not blocked",
                path.path
            );
        }
        for action in ["read_file", "write_file"] {
            let _ = evaluate(rules, &ws, action, text);
        }
        let alone = evaluate(rules, &ws, text, root).decision;
        let after = evaluate(rules, &ws, &format!("echo ok && {text}"), root).decision;
        assert!(
            after >= alone,
            "{alone} became {after} behind another command: {text:?}"
        );
    }
});
