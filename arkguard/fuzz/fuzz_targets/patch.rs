#![no_main]

use arkguard_core::changes::from_patch;
use arkguard_core::deps::{CacheDirs, analyze};
use arkguard_core::paths::WorkspaceRoot;
use arkguard_core::policy::Policy;
use arkguard_core::syntax;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;
use std::sync::OnceLock;

fn root() -> &'static WorkspaceRoot {
    static ROOT: OnceLock<WorkspaceRoot> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temp folder is there")
            .join(format!("arkguard-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("src")).expect("a folder can be made");
        std::fs::write(dir.join("src/a.txt"), "one\ntwo\nthree\n").expect("a file can be made");
        std::fs::write(dir.join("package.json"), "{\n  \"dependencies\": {}\n}\n")
            .expect("a file can be made");
        WorkspaceRoot::open(&dir).expect("the folder opens")
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let changes = from_patch(root(), text, &Policy::builtin().limits.patch());
    for item in &changes.items {
        let path = item.path.as_str();
        assert!(!path.starts_with('/') && !path.split('/').any(|part| part == ".." || part.is_empty()));
    }
    let _ = syntax::check(&changes);
    let _ = analyze(Some(root()), &changes, &BTreeSet::new(), &CacheDirs::default());
});
