// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Guard attachment pins: one condition may be attached to one wait set more
//! than once, and the graph guard is attached by every wait that listens to it.

use super::{ForeignRmwContext, ForeignRmwWaitSet};
use hdds::api::GuardCondition;
use std::sync::Arc;
use std::time::Duration;

const POLL: Duration = Duration::from_millis(50);

/// A context whose graph guard is cleared, so no wait returns on creation residue.
// The context holds raw handles, as the C ABI does; the tests stay on one thread.
#[allow(clippy::arc_with_non_send_sync)]
pub(super) fn quiet_context(name: &str) -> Arc<ForeignRmwContext> {
    let ctx = Arc::new(ForeignRmwContext::create(name).expect("context"));
    ctx.graph_guard_condition().set_trigger_value(false);
    ctx
}

#[test]
fn unlisted_graph_guard_is_silent_when_idle() {
    let ctx = quiet_context("pin-idle-graph");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let mut wakeups = 0u32;
    for _ in 0..40 {
        let keys = ws.wait_keys(Some(POLL)).expect("wait");
        if !keys.is_empty() {
            wakeups += 1;
        }
    }
    assert_eq!(wakeups, 0, "no event, so no wakeup in 40 waits");
}

#[test]
fn already_true_guard_wakes_wait_at_attach() {
    let ctx = quiet_context("pin-attach-level");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let guard = Arc::new(GuardCondition::new());
    guard.set_trigger_value(true);
    let key = ws.attach_guard(&guard).expect("attach a triggered guard");
    let keys = ws
        .wait_keys(Some(Duration::from_secs(2)))
        .expect("wait returns at once");
    assert!(keys.contains(&key), "the already-true guard is reported");
}

#[test]
fn explicit_graph_guard_after_unlisted_wait_attaches() {
    let ctx = quiet_context("pin-explicit-graph");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let _ = ws.wait_keys(Some(POLL)).expect("unlisted wait");
    ws.attach_guard(&ctx.graph_guard_condition())
        .expect("explicit attach of the graph guard after an unlisted wait");
}

#[test]
fn guard_stays_attached_until_its_last_holder_detaches() {
    let ctx = quiet_context("pin-holders");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let guard = Arc::new(GuardCondition::new());
    let key = ws.attach_guard(&guard).expect("first holder");
    ws.attach_guard(&guard).expect("second holder");
    ws.detach_condition(key).expect("first holder leaves");

    guard.set_trigger_value(true);
    let keys = ws
        .wait_keys(Some(Duration::from_secs(2)))
        .expect("wait with one holder left");
    assert!(
        keys.contains(&key),
        "the guard is attached for the remaining holder"
    );

    ws.detach_condition(key).expect("last holder leaves");
    let keys = ws
        .wait_keys(Some(POLL))
        .expect("wait after the last detach");
    assert!(
        !keys.contains(&key),
        "a guard with no holder is not reported"
    );
}

#[test]
fn same_guard_attached_twice_keeps_one_key() {
    let ctx = quiet_context("pin-twice");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let guard = Arc::new(GuardCondition::new());
    let first = ws.attach_guard(&guard).expect("first attach");
    let second = ws
        .attach_guard(&guard)
        .expect("second attach of the same guard");
    assert_eq!(first, second, "the same guard keeps one key");
}

#[test]
fn graph_guard_of_two_nodes_attaches_twice() {
    let ctx = quiet_context("pin-graph-twice");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let graph = ctx.graph_guard_condition();
    ws.attach_guard(&graph).expect("first node's graph guard");
    ws.attach_guard(&graph)
        .expect("second node's graph guard, same native guard");
}

#[test]
fn abi_graph_guard_of_two_nodes_attaches_twice() {
    use crate::{
        hdds_rmw_context_graph_guard_condition, hdds_rmw_waitset_attach_guard_condition,
        hdds_rmw_waitset_create, HddsError, HddsRmwContext,
    };
    let ctx = quiet_context("pin-abi-graph-twice");
    let ctx_handle = Box::into_raw(Box::new(Arc::clone(&ctx))).cast::<HddsRmwContext>();
    // SAFETY: ctx_handle is the Arc<ForeignRmwContext> box the ABI expects; the
    // graph guard and wait set handles are used only inside this test.
    unsafe {
        let ws = hdds_rmw_waitset_create(ctx_handle);
        assert!(!ws.is_null(), "wait set created");
        let guard_a = hdds_rmw_context_graph_guard_condition(ctx_handle);
        let guard_b = hdds_rmw_context_graph_guard_condition(ctx_handle);
        let mut key_a = 0u64;
        let mut key_b = 0u64;
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, guard_a, &mut key_a),
            HddsError::HddsOk,
            "node a graph guard attaches"
        );
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, guard_b, &mut key_b),
            HddsError::HddsOk,
            "node b graph guard (same native guard) attaches"
        );
    }
}
