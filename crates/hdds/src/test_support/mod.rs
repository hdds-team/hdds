// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Test-only helpers (DDS domain allocation, UDP port reservation, fake HTTP
//! and DNS servers) shared between this crate's unit tests, its own
//! integration tests under `tests/`, and dependent crates' test suites
//! (currently `hdds-discovery-server`).
//!
//! Compiled only under `cfg(test)` (automatic for unit tests and for this
//! crate's own integration tests once the self dev-dependency below enables
//! the feature) or the `test-support` cargo feature, which defaults to off.
//! Neither path adds anything to a normal build's public API surface.

/// Deterministic reproduction of the intra-process coherent-set staging
/// race (widens the window between a coherent write's stamp and the stage
/// of its sample).
pub mod coherent_race;
/// Unique DDS domain allocation, arbitrated across every test process on
/// this machine. Use it instead of a hand-written domain constant.
pub mod domains;
/// In-process AWS Cloud Map endpoint (SigV4-verifying) over `fake_http`.
#[cfg(feature = "cloud-discovery")]
pub mod fake_aws;
/// In-process Azure token issuer + Table Storage REST endpoint.
pub mod fake_azure;
/// In-process Consul agent (register / health / KV / TTL checks).
#[cfg(feature = "cloud-discovery")]
pub mod fake_consul;
/// In-process DNS server (A / SRV) standing in for a DNS-SD nameserver.
pub mod fake_dns;
/// In-process HTTP/1.1 server standing in for a cloud registry.
pub mod fake_http;
/// Pins discovery-dependent tests onto the loopback interface, independent
/// of host routing (VPN/tunnel default routes, container bridges, multi-NIC
/// hosts). Wired into [`domains::try_unique_domain`]; see its module docs
/// for why a test author cannot forget this.
pub mod network;
/// UDP port reservation for tests that need to bind real sockets.
pub mod ports;
/// Thread lifetime hooks for tests of the participant teardown.
pub mod threads;
/// The DATA a writer puts on the wire, captured and taken apart.
pub mod wire;

/// Test-only switch: DATA of a writer on a named topic omits PID_KEY_HASH.
pub use crate::dds::writer::emit_canonical::omit_key_hash_for_tests;

/// Test-only switch: DATA of a writer on a named topic carries XCDR1.
#[cfg(any(test, feature = "test-support"))]
pub use crate::dds::writer::emit_canonical::xcdr1_samples_for_tests;

/// Test-only rematch: the reader's departure epoch moves once, just before the
/// credit of a representation refusal on a topic and sequence number, as if the
/// writer had left and matched again between reception and credit.
#[cfg(any(test, feature = "test-support"))]
pub mod rematch_for_tests {
    use std::sync::Mutex;

    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static ARMED: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());

    /// Arm the rematch of the next refusal of `sequence` on `topic`.
    pub fn arm(topic: &str, sequence: u64) {
        ARMED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((topic.to_owned(), sequence));
    }

    /// True (once) when this refusal must see a rematch.
    pub(crate) fn take(topic: &str, sequence: u64) -> bool {
        let mut armed = ARMED.lock().unwrap_or_else(|e| e.into_inner());
        match armed.iter().position(|(t, s)| t == topic && *s == sequence) {
            Some(index) => {
                armed.swap_remove(index);
                true
            }
            None => false,
        }
    }
}

/// Test-only count of the credits refused because the receipt was made stale.
#[cfg(any(test, feature = "test-support"))]
pub mod credit_refusals_for_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNT: AtomicU64 = AtomicU64::new(0);

    /// The number of refused credits so far in this process.
    pub fn count() -> u64 {
        COUNT.load(Ordering::SeqCst)
    }

    pub(crate) fn bump() {
        COUNT.fetch_add(1, Ordering::SeqCst);
    }
}

/// Test-only detach: the pair (writer, reader) of the next refusal on a topic and
/// sequence number has no proxy during its credit, so its receipts take the
/// unmatched path; the proxy is put back right after.
#[cfg(any(test, feature = "test-support"))]
pub mod detach_pair_for_tests {
    use std::sync::Mutex;

    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static ARMED: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());

    /// Arm the detach of the next refusal of `sequence` on `topic`.
    pub fn arm(topic: &str, sequence: u64) {
        ARMED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((topic.to_owned(), sequence));
    }

    /// True (once) when this refusal must detach its pair.
    pub(crate) fn take(topic: &str, sequence: u64) -> bool {
        let mut armed = ARMED.lock().unwrap_or_else(|e| e.into_inner());
        match armed.iter().position(|(t, s)| t == topic && *s == sequence) {
            Some(index) => {
                armed.swap_remove(index);
                true
            }
            None => false,
        }
    }
}

/// Test-only count of the gate steps taken for refused changes.
#[cfg(any(test, feature = "test-support"))]
pub mod refusal_steps_for_tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    /// The (writer, sequence) pairs stepped over so far.
    type SteppedPairs = HashSet<([u8; 16], u64)>;

    static COUNT: AtomicU64 = AtomicU64::new(0);
    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static STEPPED: Mutex<Option<SteppedPairs>> = Mutex::new(None);

    /// The number of gate steps so far in this process, a resend of a refused
    /// change counted again.
    pub fn count() -> u64 {
        COUNT.load(Ordering::SeqCst)
    }

    /// The number of distinct (writer, sequence) pairs stepped over so far in this
    /// process: a resend of a refused change does not count again.
    pub fn distinct_count() -> u64 {
        let stepped = STEPPED.lock().unwrap_or_else(|e| e.into_inner());
        stepped.as_ref().map_or(0, |set| set.len() as u64)
    }

    pub(crate) fn bump(writer: [u8; 16], sequence: u64) {
        COUNT.fetch_add(1, Ordering::SeqCst);
        let mut stepped = STEPPED.lock().unwrap_or_else(|e| e.into_inner());
        stepped
            .get_or_insert_with(HashSet::new)
            .insert((writer, sequence));
    }
}

/// Test-only record of the last refusal made while its pair was detached: the
/// receipts it added to the unmatched registry, and whether the gate stepped.
#[cfg(any(test, feature = "test-support"))]
pub mod detached_refusal_for_tests {
    use std::sync::Mutex;

    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static LAST: Mutex<Option<(usize, bool)>> = Mutex::new(None);

    /// The last record, if any refusal was made while its pair was detached.
    pub fn last() -> Option<(usize, bool)> {
        *LAST.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn record(unmatched_added: usize, stepped: bool) {
        *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some((unmatched_added, stepped));
    }
}

/// Test-only ledger of the statuses reported per member: each LOST or REJECTED
/// status of a sample, with its writer and sequence number, in report order.
#[cfg(any(test, feature = "test-support"))]
pub mod member_status_for_tests {
    use std::sync::Mutex;

    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static LOG: Mutex<Vec<([u8; 16], u64, &'static str)>> = Mutex::new(Vec::new());

    /// Every status reported so far in this process.
    pub fn snapshot() -> Vec<([u8; 16], u64, &'static str)> {
        LOG.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub(crate) fn record(writer: [u8; 16], sequence: u64, kind: &'static str) {
        LOG.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((writer, sequence, kind));
    }
}

/// Test-only inbound loss: the reader drops the first arrival of a given
/// sequence number on a topic, as a lost packet would. The
/// writer's repair (HEARTBEAT / ACKNACK) then delivers it late.
#[cfg(any(test, feature = "test-support"))]
pub mod inbound_loss_for_tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};

    /// Set while a drop is armed: an arrival on an unarmed process pays one load,
    /// not the lock.
    static ARMED: AtomicBool = AtomicBool::new(false);

    /// Topic -> sequence numbers whose first arrival is dropped. An entry is
    /// consumed by its first drop; the lookup by topic borrows, it allocates nothing.
    fn pending() -> &'static Mutex<HashMap<String, HashSet<u64>>> {
        static PENDING: OnceLock<Mutex<HashMap<String, HashSet<u64>>>> = OnceLock::new();
        PENDING.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Arm the drop of the first arrival of `sequence` on `topic`.
    pub fn drop_first_on(topic: &str, sequence: u64) {
        let mut map = pending().lock().unwrap_or_else(|e| e.into_inner());
        map.entry(topic.to_owned()).or_default().insert(sequence);
        ARMED.store(true, Ordering::Release);
    }

    /// True (once) when this arrival must be dropped.
    pub(crate) fn take(topic: &str, sequence: u64) -> bool {
        if !ARMED.load(Ordering::Acquire) {
            return false;
        }
        let mut map = pending().lock().unwrap_or_else(|e| e.into_inner());
        let dropped = map
            .get_mut(topic)
            .is_some_and(|sequences| sequences.remove(&sequence));
        if map.values().all(HashSet::is_empty) {
            ARMED.store(false, Ordering::Release);
        }
        dropped
    }
}

/// Test-only window between the verdict for a credit and the credit itself: an armed
/// writer's pair is detached at that point, so the test sees whether the receipt still
/// lands in the unmatched registry. Free in a release build.
#[cfg(any(test, feature = "test-support"))]
pub mod verdict_window_for_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    /// Set while a window is armed: an unarmed credit pays one load, not the lock.
    static ARMED: AtomicBool = AtomicBool::new(false);
    // @audit-ok: test-only hook (test or test-support builds), shared across test threads through its Mutex.
    static WRITERS: Mutex<Vec<[u8; 16]>> = Mutex::new(Vec::new());

    /// Arm the detach for the next credit of `writer`.
    pub fn arm(writer: [u8; 16]) {
        WRITERS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(writer);
        ARMED.store(true, Ordering::Release);
    }

    /// True (once) when this credit of `writer` must detach its pair.
    pub(crate) fn take(writer: [u8; 16]) -> bool {
        if !ARMED.load(Ordering::Acquire) {
            return false;
        }
        let mut writers = WRITERS.lock().unwrap_or_else(|e| e.into_inner());
        let hit = match writers.iter().position(|w| *w == writer) {
            Some(index) => {
                writers.swap_remove(index);
                true
            }
            None => false,
        };
        if writers.is_empty() {
            ARMED.store(false, Ordering::Release);
        }
        hit
    }
}
