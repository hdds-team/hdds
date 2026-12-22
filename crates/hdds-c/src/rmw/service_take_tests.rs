// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Service take pins: the service take entry point serves only service
//! endpoints.

use super::attach_pins_tests::quiet_context;
use crate::{hdds_reader_take_svc, HddsError};
use hdds::api::QoS;

/// Runs the service take on `reader` against an empty or refused reader and
/// returns the status it reports.
fn take_svc_status(reader: *mut std::os::raw::c_void) -> HddsError {
    let mut buffer = [0u8; 64];
    let mut len = 0usize;
    let mut family = 0u8;
    let mut related_guid = [0u8; 16];
    let mut related_sn = 0i64;
    let mut prefix = [0u8; 16];
    // SAFETY: every output pointer addresses a live local of the size the
    // function is documented to write, and the reader handle comes from the
    // context that created it in the calling test.
    unsafe {
        hdds_reader_take_svc(
            reader.cast(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut len,
            &mut family,
            related_guid.as_mut_ptr(),
            &mut related_sn,
            prefix.as_mut_ptr(),
        )
    }
}

#[test]
fn take_svc_refuses_a_reader_that_is_not_a_service_endpoint() {
    let ctx = quiet_context("pin-take-svc-plain");
    let plain = ctx
        .create_reader_raw("pin_take_svc_plain")
        .expect("plain reader");
    assert_eq!(
        take_svc_status(plain),
        HddsError::HddsInvalidArgument,
        "a plain reader is refused by the service take"
    );
}

#[test]
fn take_svc_serves_a_service_endpoint() {
    let ctx = quiet_context("pin-take-svc-service");
    let service = ctx
        .create_service_reader_raw_with_qos("pin_take_svc_service", &QoS::reliable())
        .expect("service reader");
    assert_eq!(
        take_svc_status(service),
        HddsError::HddsNotFound,
        "an empty service endpoint reports nothing to take"
    );
}

/// A panic while the registry of service readers is locked leaves the
/// registry usable: the readers noted afterwards are still served, instead of
/// every service take being refused for the rest of the process.
#[test]
fn a_poisoned_service_reader_registry_still_serves_its_readers() {
    let poisoner = std::thread::spawn(|| {
        let _guard = crate::service_reader_handles()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        panic!("poisons the registry of service readers");
    });
    assert!(poisoner.join().is_err(), "fixture: the thread panicked");
    assert!(
        crate::service_reader_handles().is_poisoned(),
        "fixture: the registry is poisoned"
    );

    // Addresses only: the registry never dereferences a handle.
    let handle = 0x5eed_0001usize as *const std::os::raw::c_void;
    crate::note_service_reader(handle);
    assert!(
        crate::is_service_reader(handle),
        "a reader noted after the poisoning is a service reader"
    );
    crate::forget_service_reader(handle);
    assert!(
        !crate::is_service_reader(handle),
        "and it is forgotten when released"
    );
}
