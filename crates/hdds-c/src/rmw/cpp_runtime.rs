// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Function table through which the walker reaches the C++ containers of
//! messages whose introspection handle is `rosidl_typesupport_introspection_cpp`.
//!
//! The table is implemented by the C++ runtime of the rmw layer and registered
//! once, when the middleware context is initialised. Every entry that can
//! allocate or throw on the C++ side is a `noexcept` trampoline that reports
//! failure as `false`; the walker never calls a throwing C++ function pointer
//! directly. The library carries no C++ symbol of its own, so a process without
//! the C++ runtime (the C SDK) refuses C++ handles instead of reading them.

use crate::HddsError;
use std::ffi::c_char;
use std::ffi::c_void;
use std::sync::OnceLock;

/// Version of [`HddsRmwCppRuntime`]. Registration refuses any other value.
pub const HDDS_RMW_CPP_RUNTIME_ABI_VERSION: u32 = 1;

/// Table of C++ operations. All pointers are plain addresses of the generated
/// accessors or of the C++ objects; the walker only forwards them.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HddsRmwCppRuntime {
    /// Must be [`HDDS_RMW_CPP_RUNTIME_ABI_VERSION`].
    pub abi_version: u32,
    /// Calls the member's `resize_function` (C++ signature `void (*)(void *, size_t)`)
    /// on `field`. `false` when the resize threw.
    pub sequence_resize:
        unsafe extern "C" fn(resize: *const c_void, field: *mut c_void, size: usize) -> bool,
    /// Calls the member's `assign_function` (`void (*)(void *, size_t, const void *)`).
    /// `false` when the assignment threw.
    pub member_assign: unsafe extern "C" fn(
        assign: *const c_void,
        field: *mut c_void,
        index: usize,
        value: *const c_void,
    ) -> bool,
    /// Calls the member's `fetch_function` (`void (*)(const void *, size_t, void *)`).
    /// `false` when the copy threw.
    pub member_fetch: unsafe extern "C" fn(
        fetch: *const c_void,
        field: *const c_void,
        index: usize,
        value: *mut c_void,
    ) -> bool,
    /// Reads a `std::string`: `*data` and `*len` receive its characters.
    pub string_read: unsafe extern "C" fn(
        string: *const c_void,
        data: *mut *const c_char,
        len: *mut usize,
    ) -> bool,
    /// Assigns `len` characters to a `std::string`. `false` when it threw.
    pub string_assign:
        unsafe extern "C" fn(string: *mut c_void, data: *const c_char, len: usize) -> bool,
    /// Reads a `std::u16string`.
    pub u16string_read:
        unsafe extern "C" fn(string: *const c_void, data: *mut *const u16, len: *mut usize) -> bool,
    /// Assigns `len` units to a `std::u16string`. `false` when it threw.
    pub u16string_assign:
        unsafe extern "C" fn(string: *mut c_void, data: *const u16, len: usize) -> bool,
}

static CPP_RUNTIME: OnceLock<HddsRmwCppRuntime> = OnceLock::new();

#[cfg(test)]
thread_local! {
    /// Test-only override: `Some(None)` simulates a missing runtime, `Some(Some(t))`
    /// installs `t` for the current thread, `None` defers to the process table.
    static TEST_OVERRIDE: std::cell::Cell<Option<Option<&'static HddsRmwCppRuntime>>> =
        const { std::cell::Cell::new(None) };
}

/// The registered C++ table, if any.
pub(crate) fn cpp_runtime() -> Option<&'static HddsRmwCppRuntime> {
    #[cfg(test)]
    if let Some(over) = TEST_OVERRIDE.with(std::cell::Cell::get) {
        return over;
    }
    CPP_RUNTIME.get()
}

/// Runs `f` with `runtime` as the C++ table of the current thread (tests only).
#[cfg(test)]
pub(crate) fn with_test_runtime<R>(
    runtime: Option<&'static HddsRmwCppRuntime>,
    f: impl FnOnce() -> R,
) -> R {
    let previous = TEST_OVERRIDE.with(|cell| cell.replace(Some(runtime)));
    let result = f();
    TEST_OVERRIDE.with(|cell| cell.set(previous));
    result
}

fn same_table(a: &HddsRmwCppRuntime, b: &HddsRmwCppRuntime) -> bool {
    a.abi_version == b.abi_version
        && a.sequence_resize as usize == b.sequence_resize as usize
        && a.member_assign as usize == b.member_assign as usize
        && a.member_fetch as usize == b.member_fetch as usize
        && a.string_read as usize == b.string_read as usize
        && a.string_assign as usize == b.string_assign as usize
        && a.u16string_read as usize == b.u16string_read as usize
        && a.u16string_assign as usize == b.u16string_assign as usize
}

/// Registers the C++ table for the process.
///
/// The first registration wins. Registering the same table again succeeds;
/// a different table after one is stored fails with `HDDS_OPERATION_FAILED`.
///
/// # Safety
/// `table` must be NULL or point to a readable `HddsRmwCppRuntime` whose
/// function pointers stay valid for the life of the process.
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_cpp_runtime_register(
    table: *const HddsRmwCppRuntime,
) -> HddsError {
    if table.is_null() {
        return HddsError::HddsInvalidArgument;
    }
    let candidate = *table;
    if candidate.abi_version != HDDS_RMW_CPP_RUNTIME_ABI_VERSION {
        return HddsError::HddsInvalidArgument;
    }
    match CPP_RUNTIME.get() {
        Some(stored) if same_table(stored, &candidate) => HddsError::HddsOk,
        Some(_) => HddsError::HddsOperationFailed,
        None => {
            // A concurrent registration may have won the race; that is the same outcome.
            let _ = CPP_RUNTIME.set(candidate);
            HddsError::HddsOk
        }
    }
}

/// Whether a C++ table is registered for this process.
#[no_mangle]
pub extern "C" fn hdds_rmw_cpp_runtime_available() -> bool {
    cpp_runtime().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn refuse_resize(_: *const c_void, _: *mut c_void, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn refuse_assign(
        _: *const c_void,
        _: *mut c_void,
        _: usize,
        _: *const c_void,
    ) -> bool {
        false
    }
    unsafe extern "C" fn refuse_fetch(
        _: *const c_void,
        _: *const c_void,
        _: usize,
        _: *mut c_void,
    ) -> bool {
        false
    }
    unsafe extern "C" fn refuse_read(
        _: *const c_void,
        _: *mut *const c_char,
        _: *mut usize,
    ) -> bool {
        false
    }
    unsafe extern "C" fn refuse_assign_string(_: *mut c_void, _: *const c_char, _: usize) -> bool {
        false
    }
    unsafe extern "C" fn refuse_read_u16(
        _: *const c_void,
        _: *mut *const u16,
        _: *mut usize,
    ) -> bool {
        false
    }
    unsafe extern "C" fn refuse_assign_u16(_: *mut c_void, _: *const u16, _: usize) -> bool {
        false
    }
    /// Same signature as `refuse_read`, different behaviour, so its address differs.
    unsafe extern "C" fn accept_read(
        _: *const c_void,
        _: *mut *const c_char,
        _: *mut usize,
    ) -> bool {
        true
    }

    fn table(
        read: unsafe extern "C" fn(*const c_void, *mut *const c_char, *mut usize) -> bool,
    ) -> HddsRmwCppRuntime {
        HddsRmwCppRuntime {
            abi_version: HDDS_RMW_CPP_RUNTIME_ABI_VERSION,
            sequence_resize: refuse_resize,
            member_assign: refuse_assign,
            member_fetch: refuse_fetch,
            string_read: read,
            string_assign: refuse_assign_string,
            u16string_read: refuse_read_u16,
            u16string_assign: refuse_assign_u16,
        }
    }

    #[test]
    fn registration_refuses_bad_tables_and_keeps_the_first() {
        // SAFETY: the null case is the documented input; the others point at live locals.
        unsafe {
            assert_eq!(
                hdds_rmw_cpp_runtime_register(std::ptr::null()),
                HddsError::HddsInvalidArgument
            );
            let mut wrong_version = table(refuse_read);
            wrong_version.abi_version = 0;
            assert_eq!(
                hdds_rmw_cpp_runtime_register(&wrong_version),
                HddsError::HddsInvalidArgument
            );

            let first = table(refuse_read);
            assert_eq!(hdds_rmw_cpp_runtime_register(&first), HddsError::HddsOk);
            assert_eq!(hdds_rmw_cpp_runtime_register(&first), HddsError::HddsOk);

            let other = table(accept_read);
            assert_eq!(
                hdds_rmw_cpp_runtime_register(&other),
                HddsError::HddsOperationFailed
            );
        }
        assert!(hdds_rmw_cpp_runtime_available());
    }
}
