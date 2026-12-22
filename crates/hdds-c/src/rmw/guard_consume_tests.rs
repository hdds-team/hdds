// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Guard consume pins: a guard trigger is taken with one exchange through the
//! C ABI, and a wait reports only the guard keys its own core woke.

use super::attach_pins_tests::quiet_context;
use super::ForeignRmwWaitSet;
use crate::{
    hdds_guard_condition_create, hdds_guard_condition_get_trigger, hdds_guard_condition_release,
    hdds_guard_condition_set_trigger, hdds_guard_condition_take_trigger,
};
use hdds::api::GuardCondition;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn take_trigger_returns_the_raised_value_and_clears_it() {
    // SAFETY: the handle comes from hdds_guard_condition_create and is released
    // once, at the end of the test.
    unsafe {
        let handle = hdds_guard_condition_create();
        assert!(!handle.is_null(), "guard condition created");
        hdds_guard_condition_set_trigger(handle, true);
        assert!(
            hdds_guard_condition_take_trigger(handle),
            "the first take returns the raised trigger"
        );
        assert!(
            !hdds_guard_condition_take_trigger(handle),
            "the second take finds the trigger clear"
        );
        assert!(
            !hdds_guard_condition_get_trigger(handle),
            "the trigger stays clear"
        );
        hdds_guard_condition_release(handle);
    }
}

#[test]
fn abi_wait_keeps_the_trigger_of_a_guard_without_room_for_its_key() {
    use crate::{
        hdds_guard_condition_get_trigger as get_trigger, hdds_rmw_context_create,
        hdds_rmw_context_destroy, hdds_rmw_waitset_attach_guard_condition, hdds_rmw_waitset_create,
        hdds_rmw_waitset_destroy, hdds_rmw_waitset_wait_guards, HddsError, HddsRmwContext,
    };
    use std::ffi::CString;

    let name = CString::new("pin-abi-guard-room").expect("name");
    // SAFETY: every handle is created here, used only in this test, and released
    // in reverse order at the end.
    unsafe {
        let ctx: *mut HddsRmwContext = hdds_rmw_context_create(name.as_ptr());
        assert!(!ctx.is_null(), "context created");
        let ws = hdds_rmw_waitset_create(ctx);
        assert!(!ws.is_null(), "wait set created");
        let guard = hdds_guard_condition_create();
        let mut key = 0u64;
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, guard, &mut key),
            HddsError::HddsOk,
            "guard attached"
        );
        hdds_guard_condition_set_trigger(guard, true);

        // No room for keys: the guard is not reported and keeps its trigger.
        let mut len = 0usize;
        let mut graph = false;
        let mut guard_len = usize::MAX;
        let err = hdds_rmw_waitset_wait_guards(
            ws,
            0,
            std::ptr::null_mut(),
            0,
            &mut len,
            &mut graph,
            std::ptr::null_mut(),
            0,
            &mut guard_len,
        );
        assert_eq!(err, HddsError::HddsOk, "wait without key room succeeds");
        assert_eq!(guard_len, 0, "no guard key is written without room");
        assert!(get_trigger(guard), "the unreported guard keeps its trigger");

        // With room: the woken key is reported.
        let mut keys = [0u64; 1];
        let err = hdds_rmw_waitset_wait_guards(
            ws,
            2_000_000_000,
            std::ptr::null_mut(),
            0,
            &mut len,
            &mut graph,
            keys.as_mut_ptr(),
            keys.len(),
            &mut guard_len,
        );
        assert_eq!(err, HddsError::HddsOk, "wait with key room succeeds");
        assert_eq!(guard_len, 1, "the woken guard is reported");
        assert_eq!(keys[0], key, "the reported key is the attached guard's key");

        hdds_rmw_waitset_destroy(ws);
        hdds_guard_condition_release(guard);
        hdds_rmw_context_destroy(ctx);
    }
}

#[test]
fn wait_reports_only_the_guards_its_core_woke() {
    let ctx = quiet_context("pin-guard-report");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let raised = Arc::new(GuardCondition::new());
    let idle = Arc::new(GuardCondition::new());
    let raised_key = ws.attach_guard(&raised).expect("attach the raised guard");
    let _idle_key = ws.attach_guard(&idle).expect("attach the idle guard");

    raised.set_trigger_value(true);
    let report = ws
        .wait_report(Some(Duration::from_secs(2)))
        .expect("wait returns on the raised guard");
    assert_eq!(
        report.guards,
        vec![raised_key],
        "only the raised guard is reported"
    );
    assert!(!report.graph, "the graph guard was not raised");
    assert!(report.readers.is_empty(), "no reader is reported");
}
