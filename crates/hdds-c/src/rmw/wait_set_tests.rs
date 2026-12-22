// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Wait isolation: every rmw wait set blocks on its own core waitset, so two
//! wait sets of one context can block at the same time.

use super::{ForeignRmwContext, ForeignRmwWaitSet};
use hdds::api::GuardCondition;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(20);
const BOUND: Duration = Duration::from_secs(5);
const SETTLE: Duration = Duration::from_millis(200);

/// Hands a value to a waiting thread. The wait set keeps raw handles, as the C
/// ABI does, so it is not `Send` by itself. The C side passes the same pointers
/// across threads; the mutexes inside the types do the synchronising.
struct Shared<T>(Arc<T>);

// SAFETY: test-only. Every piece of mutable state reached through the wrapped
// value sits behind a `Mutex`, and waits on distinct wait sets are allowed
// from several threads.
unsafe impl<T> Send for Shared<T> {}

impl<T> Shared<T> {
    fn get(&self) -> &T {
        &self.0
    }
}

/// A new wait set of `ctx`, shared for the test threads.
// The wait set holds raw handles, as the C ABI does; it is passed to waiter threads through `Shared`.
#[allow(clippy::arc_with_non_send_sync)]
fn wait_set(ctx: &Arc<ForeignRmwContext>) -> Arc<ForeignRmwWaitSet> {
    Arc::new(ForeignRmwWaitSet::new(Arc::clone(ctx)))
}

/// Waits on `ws` and sends the triggered keys back over the returned channel.
fn spawn_wait(
    ws: &Arc<ForeignRmwWaitSet>,
    timeout: Duration,
) -> mpsc::Receiver<Result<Vec<u64>, String>> {
    let (tx, rx) = mpsc::channel();
    let shared = Shared(Arc::clone(ws));
    thread::spawn(move || {
        let outcome = shared
            .get()
            .wait_keys(Some(timeout))
            .map_err(|err| format!("{err:?}"));
        let _ = tx.send(outcome);
    });
    rx
}

/// A context whose graph guard is cleared, so no wait returns on creation residue.
// The context holds raw handles, as the C ABI does; wait sets built on it reach waiter threads through `Shared`.
#[allow(clippy::arc_with_non_send_sync)]
fn quiet_context(name: &str) -> Arc<ForeignRmwContext> {
    let ctx = Arc::new(ForeignRmwContext::create(name).expect("context"));
    ctx.graph_guard_condition().set_trigger_value(false);
    ctx
}

/// Asserts that the waiter is still inside its wait: no outcome yet.
fn assert_still_blocked(rx: &mpsc::Receiver<Result<Vec<u64>, String>>, who: &str) {
    thread::sleep(SETTLE);
    if let Ok(outcome) = rx.try_recv() {
        panic!("wait set {who} returned before its guard fired: {outcome:?}");
    }
}

/// Wait set A blocks on guard A; wait set B, started while A blocks, must block
/// too and return when guard B fires, while A is still blocked; A must return
/// when guard A fires.
#[test]
fn second_wait_set_is_not_refused_while_first_blocks() {
    let ctx = quiet_context("hdds-c-two-wait-sets");
    let ws_a = wait_set(&ctx);
    let ws_b = wait_set(&ctx);
    let guard_a = Arc::new(GuardCondition::new());
    let guard_b = Arc::new(GuardCondition::new());
    let key_a = ws_a
        .attach_guard(&guard_a)
        .expect("attach guard A to wait set A");
    let key_b = ws_b
        .attach_guard(&guard_b)
        .expect("attach guard B to wait set B");

    let rx_a = spawn_wait(&ws_a, LONG);
    thread::sleep(SETTLE);
    let rx_b = spawn_wait(&ws_b, LONG);
    assert_still_blocked(&rx_b, "B");
    assert_still_blocked(&rx_a, "A");

    guard_b.set_trigger_value(true);
    let keys_b = rx_b
        .recv_timeout(BOUND)
        .expect("wait set B returned within the bound")
        .expect("wait set B must not fail");
    assert!(
        keys_b.contains(&key_b),
        "wait set B reports guard B: {keys_b:?}"
    );

    assert!(
        rx_a.recv_timeout(SETTLE).is_err(),
        "wait set A must still be blocked after B returned"
    );

    guard_a.set_trigger_value(true);
    let keys_a = rx_a
        .recv_timeout(BOUND)
        .expect("wait set A returned within the bound")
        .expect("wait set A wait must succeed");
    assert!(
        keys_a.contains(&key_a),
        "wait set A reports guard A: {keys_a:?}"
    );
}

/// One guard attached to both wait sets wakes both of them, and at least one of
/// them reports it. A triggered guard wakes every wait set it is attached to, and
/// the trigger is consumed by whichever wait takes it. The test does not require
/// both waits to see the same trigger.
#[test]
fn shared_guard_wakes_both_wait_sets() {
    let ctx = quiet_context("hdds-c-shared-guard");
    let ws_a = wait_set(&ctx);
    let ws_b = wait_set(&ctx);
    let guard = Arc::new(GuardCondition::new());
    let key_a = ws_a.attach_guard(&guard).expect("attach shared guard to A");
    let key_b = ws_b.attach_guard(&guard).expect("attach shared guard to B");

    let rx_a = spawn_wait(&ws_a, LONG);
    thread::sleep(SETTLE);
    let rx_b = spawn_wait(&ws_b, LONG);
    assert_still_blocked(&rx_b, "B");
    assert_still_blocked(&rx_a, "A");

    guard.set_trigger_value(true);
    let mut reported = false;
    for (name, rx, key) in [("A", rx_a, key_a), ("B", rx_b, key_b)] {
        let keys = rx
            .recv_timeout(BOUND)
            .unwrap_or_else(|_| panic!("wait set {name} woke within the bound"))
            .unwrap_or_else(|err| panic!("wait set {name} must not fail: {err}"));
        reported |= keys.contains(&key);
    }
    assert!(reported, "at least one wait set reports the shared guard");
}
