fn cargo_cfg(name: &str) -> String {
    match std::env::var(name) {
        Ok(value) => value,
        Err(e) => panic!("cargo did not set {name}: {e}"),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if cargo_cfg("CARGO_CFG_TARGET_OS") == "windows" && cargo_cfg("CARGO_CFG_TARGET_ENV") == "msvc"
    {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}
