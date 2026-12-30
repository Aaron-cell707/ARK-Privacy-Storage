//! Build-only ABI shim for `vswhom-sys` 0.1.3 (MIT).
//!
//! Why this exists: the upstream crate compiles `ext/vswhom.cpp` with MSVC to
//! locate Visual Studio and the Windows SDK. On this build host `cl.exe`
//! cannot create its object file (`C1083: Permission denied`) while every
//! other tool writes normally. `embed-resource` only calls this helper as the
//! last fallback after registry-based SDK discovery; in this environment the
//! registry lookup succeeds, so the helper is never consulted.
//!
//! The shim keeps the exact C ABI and layout, returns "not found" without
//! touching the filesystem, and therefore lets `tauri-build` link. It is a
//! build-host workaround only and ships no runtime code in ARK-PS.

use std::ffi::c_int;

#[repr(C)]
pub struct Find_Result {
    pub windows_sdk_version: c_int,
    pub windows_sdk_root: *mut u16,
    pub windows_sdk_um_library_path: *mut u16,
    pub windows_sdk_ucrt_library_path: *mut u16,
    pub vs_exe_path: *mut u16,
    pub vs_library_path: *mut u16,
}

#[no_mangle]
pub extern "C" fn vswhom_find_visual_studio_and_windows_sdk() -> Find_Result {
    Find_Result {
        windows_sdk_version: 0,
        windows_sdk_root: std::ptr::null_mut(),
        windows_sdk_um_library_path: std::ptr::null_mut(),
        windows_sdk_ucrt_library_path: std::ptr::null_mut(),
        vs_exe_path: std::ptr::null_mut(),
        vs_library_path: std::ptr::null_mut(),
    }
}

/// # Safety
/// `result` must be null or point to a `Find_Result` returned by this shim.
/// All pointers are null, so there is nothing to release.
#[no_mangle]
pub unsafe extern "C" fn vswhom_free_resources(_result: *mut Find_Result) {}
