// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! A condition whose registry entry is removed while a wait is in progress
//! must not fail the whole wait.

use super::RmwWaitSet;
use crate::core::rt::WaitsetSignal;
use crate::dds::{Condition, GuardCondition};
use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A condition that runs a hook the first time a true trigger is read, which
/// is when the inner waitset has already taken it as triggered.
struct DetachOnFirstTriggerRead {
    guard: Arc<GuardCondition>,
    on_trigger: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Condition for DetachOnFirstTriggerRead {
    fn get_trigger_value(&self) -> bool {
        let value = self.guard.get_trigger_value();
        if value {
            let hook = self.on_trigger.lock().expect("trigger hook").take();
            if let Some(hook) = hook {
                hook();
            }
        }
        value
    }

    fn condition_id(&self) -> u64 {
        self.guard.condition_id()
    }

    fn add_waitset_signal(&self, signal: Arc<dyn WaitsetSignal>) {
        self.guard.add_waitset_signal(signal);
    }

    fn remove_waitset_signal(&self, signal_id: u64) {
        self.guard.remove_waitset_signal(signal_id);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[test]
fn triggered_key_removed_mid_wait_is_skipped_not_refused() {
    let waitset = RmwWaitSet::new();
    let guard = Arc::new(GuardCondition::new());
    let handle = waitset.attach_guard(&guard).expect("attach guard");
    let key = handle.key();

    // The window a concurrent detach opens: the registry entry is gone while
    // the inner waitset still holds the condition, and its trigger fires.
    let inner = Arc::clone(&waitset.inner);
    let trigger = Arc::clone(&guard);
    waitset
        .inner
        .waitset
        .before_next_driver_wait(Box::new(move || {
            inner.registry.lock().expect("registry").remove(&key);
            trigger.set_trigger_value(true);
        }));

    let keys = waitset
        .wait(Some(Duration::from_secs(5)))
        .expect("a key removed mid-wait must not fail the whole wait");
    assert!(
        !keys.contains(&key),
        "a removed key is not reported: {keys:?}"
    );
    drop(handle);
}

#[test]
fn wait_waits_out_its_timeout_when_its_only_key_is_detached_mid_wait() {
    const TIMEOUT: Duration = Duration::from_millis(500);

    let waitset = RmwWaitSet::new();
    let guard = Arc::new(GuardCondition::new());
    guard.set_trigger_value(true);
    let condition = Arc::new(DetachOnFirstTriggerRead {
        guard: Arc::clone(&guard),
        on_trigger: Mutex::new(None),
    });
    let handle = waitset
        .attach_condition(Arc::clone(&condition) as Arc<dyn Condition>)
        .expect("attach condition");
    let key = handle.key();

    // The detach takes the same two steps as `ConditionHandle::detach`: the
    // registry entry goes first, then the inner waitset lets go of it.
    let inner = Arc::downgrade(&waitset.inner);
    let trigger = Arc::clone(&guard) as Arc<dyn Condition>;
    *condition.on_trigger.lock().expect("trigger hook") = Some(Box::new(move || {
        let Some(inner) = inner.upgrade() else {
            return;
        };
        let mut registry = inner.registry.lock().expect("registry");
        registry.remove(&key);
        inner
            .waitset
            .detach_condition(trigger)
            .expect("inner detach");
    }));

    let started = Instant::now();
    let keys = waitset
        .wait(Some(TIMEOUT))
        .expect("a wait whose only key was detached must not fail");
    let elapsed = started.elapsed();

    assert!(keys.is_empty(), "no key is reported: {keys:?}");
    assert!(
        elapsed >= TIMEOUT * 9 / 10,
        "the wait returned after {elapsed:?}, long before its {TIMEOUT:?} timeout"
    );
    drop(handle);
}
