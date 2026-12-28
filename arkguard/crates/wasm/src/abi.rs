#![allow(
    unsafe_code,
    reason = "the WebAssembly exports read and hand over raw memory with the JavaScript loader; nothing else in this crate is unsafe (DEV-3)"
)]

use std::alloc::{Layout, alloc, dealloc};

fn layout(len: usize) -> Option<Layout> {
    Layout::from_size_align(len.max(1), 1).ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn ark_alloc(len: usize) -> *mut u8 {
    match layout(len) {
        Some(l) => unsafe { alloc(l) },
        None => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ark_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    if let Some(l) = layout(len) {
        unsafe {
            std::ptr::write_bytes(ptr, 0, l.size());
            dealloc(ptr, l)
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ark_call(ptr: *const u8, len: usize) -> u64 {
    let answer = if ptr.is_null() {
        crate::call(b"")
    } else {
        let request = unsafe { std::slice::from_raw_parts(ptr, len) };
        crate::call(request)
    };
    let mut bytes = answer.into_bytes();
    let out_len = bytes.len();
    let out = ark_alloc(out_len);
    if !out.is_null() {
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, out_len) };
    }
    bytes.fill(0);
    if out.is_null() {
        return 0;
    }
    ((out as usize as u64) << 32) | (out_len as u64)
}
