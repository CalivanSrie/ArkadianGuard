#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

fn ask(request: &Value) -> Value {
    let answer = arkguard_wasm::call(request.to_string().as_bytes());
    serde_json::from_str(&answer).expect("the engine answers with JSON")
}

fuzz_target!(|data: &[u8]| {
    let raw: Value =
        serde_json::from_str(&arkguard_wasm::call(data)).expect("the engine answers with JSON");
    assert!(raw["ok"].is_boolean());

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for level in ["strict", "data"] {
        let hidden = ask(&json!({ "op": "redact", "text": text, "level": level, "keep_values": true }));
        if hidden["ok"] != true || hidden["withheld"] == true {
            continue;
        }
        let back = ask(&json!({ "op": "restore", "text": hidden["text"], "values": hidden["values"] }));
        assert_eq!(back["ok"], true, "{back}");
        assert_eq!(back["text"], text, "hiding and putting back changed the text");
        let scan = ask(&json!({ "op": "scan", "text": text, "level": level }));
        for finding in scan["findings"].as_array().expect("findings") {
            let (start, end) = (
                finding["start"].as_u64().expect("start"),
                finding["end"].as_u64().expect("end"),
            );
            assert!(start < end && end <= text.encode_utf16().count() as u64);
        }
    }
    assert_eq!(ask(&json!({ "op": "check_text", "text": text }))["ok"], true);
});
