#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

#[cfg(target_arch = "wasm32")]
mod abi;
mod engine;

pub use engine::{ABI_VERSION, MAX_INPUT_BYTES, call};
