// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! The node graph guard is an ordinary guard of a wait set: reported when the
//! caller lists it, never attached or consumed when it does not, and a guard
//! trigger is taken with one exchange that no other guard can delay.

use super::attach_pins_tests::quiet_context;
use super::{Attachment, ForeignRmwWaitSet};
use crate::{
    guard_registry_clone, hdds_guard_condition_create, hdds_guard_condition_get_trigger,
    hdds_guard_condition_release, hdds_guard_condition_set_trigger,
    hdds_guard_condition_take_trigger, hdds_rmw_context_create, hdds_rmw_context_destroy,
    hdds_rmw_context_graph_guard_condition, hdds_rmw_waitset_attach_guard_condition,
    hdds_rmw_waitset_create, hdds_rmw_waitset_destroy, hdds_rmw_waitset_wait_guards, HddsError,
    HddsGuardCondition, HddsRmwContext,
};
use hdds::api::{GuardCondition, StatusCondition};
use hdds::core::rt::WaitsetSignal;
use hdds::dds::Condition;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

const POLL: Duration = Duration::from_millis(100);
const BOUND: Duration = Duration::from_secs(5);

/// Wait result as the C wait reads it: readers, graph flag, woken guard keys.
struct AbiWait {
    status: HddsError,
    graph_flag: bool,
    keys: Vec<u64>,
}

/// One `hdds_rmw_waitset_wait_guards` call with room for `room` guard keys.
///
/// # Safety
/// `ws` must be a live wait set handle.
unsafe fn abi_wait(ws: *mut crate::HddsRmwWaitSet, timeout: Duration, room: usize) -> AbiWait {
    let mut len = 0usize;
    let mut graph_flag = false;
    let mut guard_len = usize::MAX;
    let mut keys = vec![0u64; room.max(1)];
    let status = hdds_rmw_waitset_wait_guards(
        ws,
        i64::try_from(timeout.as_nanos()).expect("timeout fits"),
        std::ptr::null_mut(),
        0,
        &mut len,
        &mut graph_flag,
        keys.as_mut_ptr(),
        room,
        &mut guard_len,
    );
    keys.truncate(guard_len.min(room));
    AbiWait {
        status,
        graph_flag,
        keys,
    }
}

/// A graph guard the caller lists is a guard like any other: the wake names its
/// key, which is what a caller that listed it needs to keep its entry.
#[test]
fn a_listed_graph_guard_is_reported_as_a_guard_key() {
    let ctx = quiet_context("pin-graph-listed");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let graph = ctx.graph_guard_condition();
    let key = ws.attach_guard(&graph).expect("list the graph guard");

    graph.set_trigger_value(true);
    let report = ws
        .wait_report(Some(Duration::from_secs(2)))
        .expect("wait returns on the graph guard");
    assert!(
        report.guards.contains(&key),
        "the listed graph guard is reported in guards: {:?}",
        report.guards
    );
    assert!(report.readers.is_empty(), "no reader is reported");
}

/// The same through the ABI an rmw_wait caller uses: the key lands in the key
/// buffer of a wait that has room for it.
#[test]
fn abi_a_listed_graph_guard_lands_in_the_key_buffer() {
    let name = CString::new("pin-abi-graph-listed").expect("name");
    // SAFETY: every handle is created here, used only in this test, and released
    // in reverse order at the end.
    unsafe {
        let ctx: *mut HddsRmwContext = hdds_rmw_context_create(name.as_ptr());
        assert!(!ctx.is_null(), "context created");
        let ws = hdds_rmw_waitset_create(ctx);
        assert!(!ws.is_null(), "wait set created");
        let graph = hdds_rmw_context_graph_guard_condition(ctx);
        let mut key = 0u64;
        assert_eq!(
            hdds_rmw_waitset_attach_guard_condition(ws, graph, &mut key),
            HddsError::HddsOk,
            "graph guard listed"
        );
        // Creation may leave the graph guard raised: consume it, as rcl's first
        // wait does, then raise it again.
        let _ = hdds_guard_condition_take_trigger(graph);
        hdds_guard_condition_set_trigger(graph, true);

        let out = abi_wait(ws, Duration::from_secs(2), 1);
        assert_eq!(out.status, HddsError::HddsOk, "the wait succeeds");
        assert_eq!(out.keys, vec![key], "the graph guard key is reported");

        hdds_rmw_waitset_destroy(ws);
        hdds_guard_condition_release(graph);
        hdds_rmw_context_destroy(ctx);
    }
}

/// A wait set that was not given the graph guard does not hold it: a graph
/// event neither wakes the wait nor is consumed by it.
#[test]
fn an_unlisted_graph_guard_neither_wakes_nor_is_consumed() {
    let ctx = quiet_context("pin-graph-unlisted");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let graph = ctx.graph_guard_condition();

    graph.set_trigger_value(true);
    let keys = ws.wait_keys(Some(POLL)).expect("unlisted wait");
    assert!(
        keys.is_empty(),
        "a graph event wakes a wait set that did not list the graph guard: {keys:?}"
    );
    assert!(
        graph.get_trigger_value(),
        "the unlisted wait left the graph trigger alone"
    );
}

/// The same through the ABI: nothing is reported, and the raise is still there
/// for the wait set that does list the guard.
#[test]
fn abi_an_unlisted_graph_guard_keeps_its_trigger() {
    let name = CString::new("pin-abi-graph-unlisted").expect("name");
    // SAFETY: every handle is created here, used only in this test, and released
    // in reverse order at the end.
    unsafe {
        let ctx: *mut HddsRmwContext = hdds_rmw_context_create(name.as_ptr());
        assert!(!ctx.is_null(), "context created");
        let ws = hdds_rmw_waitset_create(ctx);
        assert!(!ws.is_null(), "wait set created");
        let graph = hdds_rmw_context_graph_guard_condition(ctx);
        let _ = hdds_guard_condition_take_trigger(graph);
        hdds_guard_condition_set_trigger(graph, true);

        let out = abi_wait(ws, POLL, 1);
        assert_eq!(out.status, HddsError::HddsOk, "the wait succeeds");
        assert!(
            out.keys.is_empty() && !out.graph_flag,
            "an unlisted graph guard is not reported: keys {:?}, flag {}",
            out.keys,
            out.graph_flag
        );
        assert!(
            hdds_guard_condition_get_trigger(graph),
            "the graph trigger is untouched"
        );

        hdds_rmw_waitset_destroy(ws);
        hdds_guard_condition_release(graph);
        hdds_rmw_context_destroy(ctx);
    }
}

/// A signal hook that blocks inside `signal()` until released, standing in for
/// a wake that is slow to deliver.
struct BlockingSignal {
    entered: AtomicBool,
    release: AtomicBool,
}

impl WaitsetSignal for BlockingSignal {
    fn signal(&self) {
        self.entered.store(true, Ordering::SeqCst);
        while !self.release.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn id(&self) -> u64 {
        u64::MAX - 1
    }
}

/// Taking one guard never waits for the delivery of another guard's wake: no
/// lock is shared across guards.
#[test]
fn a_take_does_not_wait_for_another_guards_wake() {
    // SAFETY: both handles come from hdds_guard_condition_create and are released
    // once, after the raiser thread has finished.
    unsafe {
        let slow = hdds_guard_condition_create();
        let other = hdds_guard_condition_create();
        let hook = Arc::new(BlockingSignal {
            entered: AtomicBool::new(false),
            release: AtomicBool::new(false),
        });
        let slow_core = guard_registry_clone(slow).expect("slow guard is registered");
        slow_core.add_waitset_signal(Arc::clone(&hook) as Arc<dyn WaitsetSignal>);

        // Raised before the slow raise starts: once a raise is stuck in its
        // hook, no call that waits for it can be made from this thread.
        hdds_guard_condition_set_trigger(other, true);

        let slow_addr = slow as usize;
        let raiser = thread::spawn(move || {
            hdds_guard_condition_set_trigger(slow_addr as *const HddsGuardCondition, true);
        });
        let mut waited = 0;
        while !hook.entered.load(Ordering::SeqCst) && waited < 500 {
            thread::sleep(Duration::from_millis(10));
            waited += 1;
        }
        assert!(
            hook.entered.load(Ordering::SeqCst),
            "the raise reached the hook"
        );

        let (tx, rx) = mpsc::channel();
        let other_addr = other as usize;
        let taker = thread::spawn(move || {
            let taken = hdds_guard_condition_take_trigger(other_addr as *const HddsGuardCondition);
            let _ = tx.send(taken);
        });
        let outcome = rx.recv_timeout(BOUND);

        // Let the slow wake finish before any assertion can unwind.
        hook.release.store(true, Ordering::SeqCst);
        raiser.join().expect("raiser finished");
        taker.join().expect("taker finished");

        assert_eq!(
            outcome,
            Ok(true),
            "the take of an unrelated guard returned while another guard's wake was in flight"
        );
        hdds_guard_condition_release(other);
        hdds_guard_condition_release(slow);
    }
}

/// Several threads taking one raised trigger: exactly one gets it.
#[test]
fn concurrent_takes_of_one_raise_yield_exactly_one_true() {
    const TAKERS: usize = 8;
    const ROUNDS: usize = 200;
    // SAFETY: the handle comes from hdds_guard_condition_create and is released
    // once, after every taker joined.
    unsafe {
        let guard = hdds_guard_condition_create();
        let addr = guard as usize;
        for round in 0..ROUNDS {
            hdds_guard_condition_set_trigger(guard, true);
            let barrier = Arc::new(std::sync::Barrier::new(TAKERS));
            let takers: Vec<_> = (0..TAKERS)
                .map(|_| {
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        barrier.wait();
                        hdds_guard_condition_take_trigger(addr as *const HddsGuardCondition)
                    })
                })
                .collect();
            let winners = takers
                .into_iter()
                .map(|t| t.join().expect("taker finished"))
                .filter(|taken| *taken)
                .count();
            assert_eq!(winners, 1, "round {round}: one raise, one winner");
        }
        hdds_guard_condition_release(guard);
    }
}

/// A key belongs to one kind of attachment: a guard whose key a reader
/// attachment already holds is refused, not counted as one more holder of the
/// reader's attachment (where it would never reach the core).
#[test]
fn a_guard_never_joins_a_reader_attachment() {
    let ctx = quiet_context("pin-key-kinds");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let guard = Arc::new(GuardCondition::new());
    let handle = ws
        .core
        .attach_status(Arc::new(StatusCondition::new()))
        .expect("attach a status condition");
    ws.attached.lock().expect("attached").insert(
        guard.condition_id(),
        Attachment {
            handle,
            holders: 1,
            guard: false,
        },
    );
    assert!(
        ws.attach_guard(&guard).is_err(),
        "a guard does not join an attachment of another kind"
    );
}

/// Listing the graph guard twice (two nodes of one context) and detaching one
/// listing keeps the guard watched for the other.
#[test]
fn the_graph_guard_listed_twice_stays_watched_after_one_detach() {
    let ctx = quiet_context("pin-graph-two-holders");
    let ws = ForeignRmwWaitSet::new(Arc::clone(&ctx));
    let graph = ctx.graph_guard_condition();
    let key = ws.attach_guard(&graph).expect("first listing");
    ws.attach_guard(&graph).expect("second listing");
    ws.detach_condition(key).expect("first listing leaves");

    graph.set_trigger_value(true);
    let report = ws
        .wait_report(Some(Duration::from_secs(2)))
        .expect("wait with one listing left");
    assert!(
        report.guards.contains(&key),
        "the graph guard is still watched: {:?}",
        report.guards
    );
}
