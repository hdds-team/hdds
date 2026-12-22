// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Untimed wait pin: a guard raised from another thread wakes an rmw wait that
//! has no timeout. Only symbols that exist before the services work are used,
//! so the same test runs on any tree of the same ABI.

use crate::{
    hdds_guard_condition_create, hdds_guard_condition_release, hdds_guard_condition_set_trigger,
    hdds_rmw_context_create, hdds_rmw_context_destroy, hdds_rmw_waitset_attach_guard_condition,
    hdds_rmw_waitset_create, hdds_rmw_waitset_destroy, hdds_rmw_waitset_wait, HddsError,
    HddsGuardCondition, HddsRmwContext, HddsRmwWaitSet,
};
use std::ffi::CString;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Bound for the untimed wait. The trigger is raised after 200 ms, so a wait
/// that returns is expected well inside this bound.
const WATCHDOG: Duration = Duration::from_secs(5);
const RAISE_AFTER: Duration = Duration::from_millis(200);
const MAX_WAKE: Duration = Duration::from_secs(1);

#[test]
fn guard_raised_from_another_thread_wakes_an_untimed_wait() {
    let name = CString::new("pin-untimed-guard-wake").expect("name");
    // SAFETY: every handle is created here, used by the waiter thread only through
    // its address, and released after the waiter has reported. The waiter is the
    // only thread that waits on the wait set; the raiser only sets the trigger.
    unsafe {
        let ctx: *mut HddsRmwContext = hdds_rmw_context_create(name.as_ptr());
        assert!(!ctx.is_null(), "context created");
        let ws: *mut HddsRmwWaitSet = hdds_rmw_waitset_create(ctx);
        assert!(!ws.is_null(), "wait set created");
        let guard: *const HddsGuardCondition = hdds_guard_condition_create();
        let mut key = 0u64;
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, guard, &mut key),
            HddsError::HddsOk,
            "guard attached to the wait set"
        );

        let (tx, rx) = mpsc::channel();
        let ws_addr = ws as usize;
        thread::spawn(move || {
            let mut len = 0usize;
            let mut graph = false;
            let started = Instant::now();
            let status = hdds_rmw_waitset_wait(
                ws_addr as *mut HddsRmwWaitSet,
                -1,
                std::ptr::null_mut(),
                0,
                &mut len,
                &mut graph,
            );
            let _ = tx.send((status, started.elapsed()));
        });

        let guard_addr = guard as usize;
        thread::spawn(move || {
            thread::sleep(RAISE_AFTER);
            hdds_guard_condition_set_trigger(guard_addr as *const HddsGuardCondition, true);
        });

        let outcome = rx.recv_timeout(WATCHDOG);
        // The waiter has returned (or is stuck); only a returned wait may be freed.
        if let Ok((status, elapsed)) = outcome {
            assert_eq!(status, HddsError::HddsOk, "the untimed wait returns OK");
            assert!(
                elapsed <= MAX_WAKE,
                "the wait returned {elapsed:?} after it started; the guard was raised after {RAISE_AFTER:?}"
            );
            hdds_rmw_waitset_destroy(ws);
            hdds_guard_condition_release(guard);
            hdds_rmw_context_destroy(ctx);
        } else {
            panic!(
                "an untimed wait did not return within {WATCHDOG:?} of a guard raised after {RAISE_AFTER:?}: the trigger did not wake the wait set"
            );
        }
    }
}

/// The rmw_wait shape of a reader-bearing wait: one reader and one guard are
/// attached, the wait has no timeout, and the guard is raised from another thread.
#[test]
fn guard_raised_wakes_an_untimed_wait_that_also_holds_a_reader() {
    use crate::{hdds_rmw_context_create_reader, hdds_rmw_waitset_attach_reader, HddsDataReader};
    let name = CString::new("pin-untimed-reader-guard").expect("name");
    let topic = CString::new("pin_untimed_reader_topic").expect("topic");
    // SAFETY: handles are created here, used by the waiter only through their
    // addresses, and released after the waiter has reported.
    unsafe {
        let ctx: *mut HddsRmwContext = hdds_rmw_context_create(name.as_ptr());
        assert!(!ctx.is_null(), "context created");
        let mut reader: *mut HddsDataReader = std::ptr::null_mut();
        assert_eq!(
            hdds_rmw_context_create_reader(ctx, topic.as_ptr(), &mut reader),
            HddsError::HddsOk,
            "reader created"
        );
        let ws: *mut HddsRmwWaitSet = hdds_rmw_waitset_create(ctx);
        assert!(!ws.is_null(), "wait set created");
        assert_eq!(
            hdds_rmw_waitset_attach_reader(ws, reader),
            HddsError::HddsOk,
            "reader attached"
        );
        let guard: *const HddsGuardCondition = hdds_guard_condition_create();
        let mut key = 0u64;
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, guard, &mut key),
            HddsError::HddsOk,
            "guard attached"
        );

        let (tx, rx) = mpsc::channel();
        let ws_addr = ws as usize;
        thread::spawn(move || {
            let mut len = 0usize;
            let mut graph = false;
            let mut out: [*mut HddsDataReader; 1] = [std::ptr::null_mut()];
            let started = Instant::now();
            let status = hdds_rmw_waitset_wait(
                ws_addr as *mut HddsRmwWaitSet,
                -1,
                out.as_mut_ptr(),
                1,
                &mut len,
                &mut graph,
            );
            let _ = tx.send((status, started.elapsed()));
        });

        let guard_addr = guard as usize;
        thread::spawn(move || {
            thread::sleep(RAISE_AFTER);
            hdds_guard_condition_set_trigger(guard_addr as *const HddsGuardCondition, true);
        });

        match rx.recv_timeout(WATCHDOG) {
            Ok((status, elapsed)) => {
                assert_eq!(status, HddsError::HddsOk, "the untimed wait returns OK");
                assert!(
                    elapsed <= MAX_WAKE,
                    "the wait returned {elapsed:?} after it started; the guard was raised after {RAISE_AFTER:?}"
                );
                hdds_rmw_waitset_destroy(ws);
                hdds_guard_condition_release(guard);
                hdds_rmw_context_destroy(ctx);
            }
            Err(_) => panic!(
                "an untimed wait with a reader attached did not return within {WATCHDOG:?} of a guard raised after {RAISE_AFTER:?}"
            ),
        }
    }
}
