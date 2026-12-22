// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! GROUP scope, on the wire: a refused member of a GROUP
//! coherent set must not let part of the set be delivered.
//!
//! This is the GROUP-scope twin of `a_coherent_set_with_a_refused_member_is_not_delivered_in_part`.
//! The reader runs in this process and accepts XCDR2 only, through a
//! Subscriber with GROUP presentation and two DataReaders (one per topic).
//! A writer runs in a child process of this same test binary (an ignored
//! test, started with `--exact --ignored`, selected by the environment).
//!
//! The child has ONE GROUP Publisher and two DataWriters on it, one per topic
//! (writer A on topic A, writer B on topic B). It writes one coherent set:
//!   - writer A, value 0: XCDR2, accepted (SN 1 of writer A);
//!   - writer B, value 1: XCDR1 by the test switch (SN 1 of writer B, the
//!     only sample of writer B), refused at the representation gate;
//!   - writer A, value 2: XCDR2, accepted (SN 2 of writer A).
//!
//! The switch is per topic and per sequence number, and sequence numbers are
//! per writer, so switching topic B for SN 1..=1 refuses exactly writer B's
//! sample and nothing of writer A.
//!
//! It then writes a second coherent set, every member XCDR2: writer A value 10
//! (SN 3 of A), writer B value 11 (SN 2 of B, outside the switched range),
//! writer A value 12 (SN 4 of A).
//!
//! Expected (the GROUP set is delivered whole or not at all): nothing of the
//! first set may be delivered, neither by reader A (values 0 and 2) nor by
//! reader B. Accounting, summed over the two readers of the Subscriber: the
//! three members are each reported lost once (lost 3) and none is rejected
//! (rejected 0): the representation refusal is not a resource limit. The second
//! set is delivered whole (A [10, 12], B [11]): the first set was rejected, not
//! held, so it does not block the sets after it.

use hdds::test_support::domains::unique_domain;
use hdds::test_support::xcdr1_samples_for_tests;
use hdds::{Participant, QoS, TransportMode};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, hdds::DDS)]
struct SetSample {
    value: i32,
}

const CHILD_ENV: &str = "GROUP_REFUSED_CHILD";
const TOPIC_A: &str = "rt/refused-group/a";
const TOPIC_B: &str = "rt/refused-group/b";
/// Bound on the child's wait for acknowledgments: a red run times out here.
const ACK_TIMEOUT_MS: u64 = 20_000;
/// Bound on the wait for matched writers and readers.
const MATCH_DEADLINE: Duration = Duration::from_secs(30);
/// Window in which a would-be delivery of the set must show up, after the child
/// has exited (every sample acknowledged). Polled, the window only bounds the
/// negative observation.
const SETTLE_WINDOW: Duration = Duration::from_secs(5);

/// The parent test sets HDDS_INTERFACE for the whole process: parent tests run one at a time.
static DOMAIN_LOCK: Mutex<()> = Mutex::new(());

/// Writer side: a reliable GROUP-coherent QoS announcing XCDR2 only.
fn writer_qos() -> QoS {
    QoS::reliable()
        .keep_all()
        .presentation_group_coherent()
        .data_representation_xcdr2()
}

/// Reader side: the same QoS, accepting XCDR2 only.
fn reader_qos() -> QoS {
    writer_qos()
}

fn wait_until(deadline: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + deadline;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_child(test_name: &str, role: &str, domain_id: u32) -> Child {
    let exe = std::env::current_exe().expect("the test binary");
    Command::new(exe)
        .args([test_name, "--exact", "--ignored", "--nocapture"])
        .env(CHILD_ENV, role)
        .env("HDDS_DOMAIN_ID", domain_id.to_string())
        .env("HDDS_INTERFACE", "127.0.0.1")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn the child writer")
}

/// Takes everything both readers deliver, inside a begin_access/end_access
/// pair of the shared Subscriber, until the settle window closes. Returns the
/// delivered `value`s of each reader, in order.
fn collect_delivered(
    subscriber: &hdds::dds::Subscriber,
    reader_a: &hdds::DataReader<SetSample>,
    reader_b: &hdds::DataReader<SetSample>,
    window: Duration,
) -> (Vec<i32>, Vec<i32>) {
    let until = Instant::now() + window;
    let mut from_a = Vec::new();
    let mut from_b = Vec::new();
    loop {
        subscriber.begin_access().expect("begin_access");
        let batch_a = reader_a.take_all().expect("take_all reader A");
        let batch_b = reader_b.take_all().expect("take_all reader B");
        subscriber.end_access().expect("end_access");
        from_a.extend(batch_a.into_iter().map(|s| s.value));
        from_b.extend(batch_b.into_iter().map(|s| s.value));
        if Instant::now() >= until {
            return (from_a, from_b);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "child process of a_group_coherent_set_with_a_refused_member_delivers_nothing"]
fn group_refused_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("set") {
        return;
    }
    let domain_id: u32 = std::env::var("HDDS_DOMAIN_ID")
        .expect("HDDS_DOMAIN_ID set by the parent")
        .parse()
        .expect("numeric domain id");
    // Writer B's first (and only) sample, SN 1 of topic B, is sent as XCDR1.
    // Writer A's samples on topic A are not switched and keep XCDR2.
    xcdr1_samples_for_tests::switch_on_range(TOPIC_B, 1, 1);

    let participant = Participant::builder("refused-group-writer")
        .domain_id(domain_id)
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("child participant");
    let publisher = Arc::new(
        participant
            .create_publisher(writer_qos())
            .expect("child publisher"),
    );
    let topic_a = participant
        .topic::<SetSample>(TOPIC_A)
        .expect("child topic A");
    let topic_b = participant
        .topic::<SetSample>(TOPIC_B)
        .expect("child topic B");
    let writer_a = topic_a
        .writer()
        .qos(writer_qos())
        .publisher(&publisher)
        .build()
        .expect("child writer A");
    let writer_b = topic_b
        .writer()
        .qos(writer_qos())
        .publisher(&publisher)
        .build()
        .expect("child writer B");

    assert!(
        wait_until(MATCH_DEADLINE, || {
            writer_a.matched_reader_count() >= 1 && writer_b.matched_reader_count() >= 1
        }),
        "child writers never matched their readers"
    );

    // One GROUP coherent set: A 0 (accepted), B 1 (XCDR1, refused), A 2 (accepted).
    publisher
        .begin_coherent_changes()
        .expect("begin_coherent_changes");
    writer_a
        .write(&SetSample { value: 0 })
        .expect("child write A 0");
    writer_b
        .write(&SetSample { value: 1 })
        .expect("child write B 1");
    writer_a
        .write(&SetSample { value: 2 })
        .expect("child write A 2");
    publisher
        .end_coherent_changes()
        .expect("end_coherent_changes");

    // A second GROUP coherent set, every member accepted: A 10, B 11, A 12.
    publisher
        .begin_coherent_changes()
        .expect("begin_coherent_changes (second set)");
    writer_a
        .write(&SetSample { value: 10 })
        .expect("child write A 10");
    writer_b
        .write(&SetSample { value: 11 })
        .expect("child write B 11");
    writer_a
        .write(&SetSample { value: 12 })
        .expect("child write A 12");
    publisher
        .end_coherent_changes()
        .expect("end_coherent_changes (second set)");

    publisher
        .wait_for_acknowledgments(Duration::from_millis(ACK_TIMEOUT_MS))
        .unwrap_or_else(|e| {
            panic!("child writer: samples not acknowledged within {ACK_TIMEOUT_MS} ms: {e:?}")
        });
    xcdr1_samples_for_tests::switch_off(TOPIC_B);
}

/// The GROUP set {A0 accepted, B1 refused XCDR1, A2 accepted} must deliver nothing
/// of the set, through either reader, and count three LOST and no REJECTED; the
/// accepted set written after it is delivered whole.
#[test]
fn a_group_coherent_set_with_a_refused_member_delivers_nothing() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = unique_domain();
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");

    let participant = Participant::builder("refused-group-reader")
        .domain_id(lease.id())
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("parent participant");
    let subscriber = Arc::new(
        participant
            .create_subscriber(reader_qos())
            .expect("parent subscriber"),
    );
    let topic_a = participant
        .topic::<SetSample>(TOPIC_A)
        .expect("parent topic A");
    let topic_b = participant
        .topic::<SetSample>(TOPIC_B)
        .expect("parent topic B");
    let reader_a = topic_a
        .reader()
        .qos(reader_qos())
        .subscriber(&subscriber)
        .build()
        .expect("reader A accepting XCDR2 only");
    let reader_b = topic_b
        .reader()
        .qos(reader_qos())
        .subscriber(&subscriber)
        .build()
        .expect("reader B accepting XCDR2 only");

    let mut child = spawn_child("group_refused_child_writer", "set", lease.id());
    let match_started = Instant::now();
    // Latched total, not the live list: a fast child can match, write, get its acks
    // and leave before the first poll, and a departed writer leaves the live list.
    let matched = wait_until(MATCH_DEADLINE, || {
        reader_a.get_subscription_matched_status().total_count >= 1
            && reader_b.get_subscription_matched_status().total_count >= 1
    });
    record_match("group", matched, match_started.elapsed());
    let status = child.wait().expect("wait for the child writer");
    let (from_a, from_b) = collect_delivered(&subscriber, &reader_a, &reader_b, SETTLE_WINDOW);
    let lost_a = reader_a.get_sample_lost_status().total_count;
    let lost_b = reader_b.get_sample_lost_status().total_count;
    let rejected_a = reader_a.get_sample_rejected_status().total_count;
    let rejected_b = reader_b.get_sample_rejected_status().total_count;
    let lost = lost_a + lost_b;
    let rejected = rejected_a + rejected_b;
    eprintln!(
        "REFUSED-GROUP matched {matched}, delivered A {from_a:?} B {from_b:?}, \
         lost {lost} (A {lost_a}, B {lost_b}), rejected {rejected} (A {rejected_a}, B {rejected_b})"
    );

    assert!(
        status.success(),
        "the child writer did not get every sample acknowledged: {status}"
    );
    assert!(
        matched,
        "the child writers never matched the XCDR2-only readers"
    );
    // Each of the three members of the refused set is reported lost once across the
    // two readers; none is rejected (the refusal is not a resource limit).
    assert_eq!(
        lost, 3,
        "each member of the refused GROUP set is reported lost once \
         (lost {lost}, rejected {rejected})"
    );
    assert_eq!(
        rejected, 0,
        "a representation refusal reports no rejection (lost {lost}, rejected {rejected})"
    );
    // Nothing of the refused set, and the whole of the set after it.
    assert_eq!(
        (from_a.as_slice(), from_b.as_slice()),
        (&[10, 12][..], &[11][..]),
        "the refused GROUP set (A0 = value 0, B1 = value 1 refused, A2 = value 2) delivers \
         nothing and the next set (A 10, B 11, A 12) is delivered whole; \
         delivered A {from_a:?}, B {from_b:?}"
    );
}

/// Appends one line to the match ledger named by `MATCH_LEDGER` (a path in the
/// evidence tree, set by the runs that keep the rate of match timeouts). Unset,
/// nothing is written.
fn record_match(test: &str, matched: bool, elapsed: Duration) {
    let Ok(path) = std::env::var("MATCH_LEDGER") else {
        return;
    };
    let stamp = std::process::Command::new("date")
        .arg("+%Y-%m-%dT%H:%M:%S")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .unwrap_or_default();
    let line = format!(
        "{}\t{}\t{}\t{}\n",
        stamp.trim(),
        test,
        matched,
        elapsed.as_millis()
    );
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()));
}
