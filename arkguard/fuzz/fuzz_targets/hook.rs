#![no_main]

use arkguard_core::agent_claude::{file_level, read_call, redact_output};
use arkguard_core::secrets::{Scanner, SecretRules};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

fuzz_target!(|data: &[u8]| {
    let _ = read_call(data);
    let _ = file_level(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let rules = SecretRules::builtin().expect("the built-in rules load");
    let scanner = Scanner::code(rules);
    let value = serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({ "stdout": text }));
    if let Some((out, used)) = redact_output(&value, &scanner) {
        assert!(!used.is_empty());
        assert!(
            out != value || text.contains("[[ARKGUARD:"),
            "something was named as hidden but nothing changed"
        );
    }
    for tool in ["Bash", "PowerShell", "Read", "Write", "Glob", "Grep", "WebFetch"] {
        let call = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": tool,
            "cwd": "/w",
            "tool_input": { "command": text, "file_path": text, "pattern": text, "path": text, "url": text, "glob": text, "content": text },
        });
        read_call(call.to_string().as_bytes()).expect("a complete call is read");
    }
});
