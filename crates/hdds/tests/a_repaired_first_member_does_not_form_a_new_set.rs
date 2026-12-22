// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! On the wire: the first member of a coherent set is lost, the set has a refused
//! member, and the first member is repaired after the set was rejected. The
//! repaired member must not form a new set with the later member.
//!
//! The reader runs in this process and accepts XCDR2 only. A writer runs in a
//! child process of this same test binary (an ignored test, started with
//! `--exact --ignored`, selected by the environment). The writer announces XCDR2
//! and writes ONE coherent set of three samples, sequence numbers 1, 2, 3. The
//! test switch sends SN 2 as XCDR1, so the reader refuses it at the
//! representation gate (`data_repr_incompatible`, coherent staging path).
//!
//! A set that lost a member must not deliver its other members. Nothing of the set may be delivered:
//! in particular {SN1, SN3} must not be delivered without SN2.
//!
//! The samples carry their index as `value` (SN1 = 0, SN2 = 1, SN3 = 2), so
//! the delivered vector names exactly which members reached the application.

use hdds::test_support::domains::unique_domain;
use hdds::test_support::{inbound_loss_for_tests, xcdr1_samples_for_tests};
use hdds::{Participant, QoS, TransportMode};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, hdds::DDS)]
struct SetSample {
    value: i32,
}

const CHILD_ENV: &str = "REPAIRED_SET_CHILD";
const TOPIC: &str = "rt/repaired/set";
/// Bound on the child's wait for acknowledgments: a red run times out here.
const ACK_TIMEOUT_MS: u64 = 20_000;
/// Bound on the child's wait for a matched reader.
const MATCH_DEADLINE: Duration = Duration::from_secs(30);
/// Window in which a would-be delivery of the set must show up, after the child
/// has exited (every sample acknowledged). Polled, the window only bounds the
/// negative observation.
const SETTLE_WINDOW: Duration = Duration::from_secs(5);

/// The parent test sets HDDS_INTERFACE for the whole process: parent tests run one at a time.
static DOMAIN_LOCK: Mutex<()> = Mutex::new(());

/// Writer side: a reliable QoS announcing XCDR2 only, topic-coherent presentation.
fn writer_qos() -> QoS {
    QoS::reliable()
        .keep_all()
        .presentation_topic_coherent()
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

/// Takes everything the reader delivers, inside a begin_access/end_access pair,
/// until the settle window closes. Returns the delivered `value`s in order.
fn collect_delivered(
    subscriber: &hdds::dds::Subscriber,
    reader: &hdds::DataReader<SetSample>,
    window: Duration,
) -> Vec<i32> {
    let until = Instant::now() + window;
    let mut values = Vec::new();
    loop {
        subscriber.begin_access().expect("begin_access");
        let batch = reader.take_all().expect("take_all");
        subscriber.end_access().expect("end_access");
        values.extend(batch.into_iter().map(|s| s.value));
        if Instant::now() >= until {
            return values;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "child process of a_repaired_first_member_is_not_delivered_into_a_new_set"]
fn repaired_set_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("set") {
        return;
    }
    let domain_id: u32 = std::env::var("HDDS_DOMAIN_ID")
        .expect("HDDS_DOMAIN_ID set by the parent")
        .parse()
        .expect("numeric domain id");
    // SN 2 is sent as XCDR1; SN 1 and SN 3 keep the writer's XCDR2.
    xcdr1_samples_for_tests::switch_on_range(TOPIC, 2, 2);

    let participant = Participant::builder("repaired-writer")
        .domain_id(domain_id)
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("child participant");
    let publisher = Arc::new(
        participant
            .create_publisher(writer_qos())
            .expect("child publisher"),
    );
    let topic = participant.topic::<SetSample>(TOPIC).expect("child topic");
    let writer = topic
        .writer()
        .qos(writer_qos())
        .publisher(&publisher)
        .build()
        .expect("child writer");

    assert!(
        wait_until(MATCH_DEADLINE, || writer.matched_reader_count() >= 1),
        "child writer never matched the reader"
    );

    // One coherent set of three samples: SN 1, 2 (XCDR1), 3.
    publisher
        .begin_coherent_changes()
        .expect("begin_coherent_changes");
    for index in 0..3 {
        writer
            .write(&SetSample { value: index })
            .expect("child write");
    }
    publisher
        .end_coherent_changes()
        .expect("end_coherent_changes");

    publisher
        .wait_for_acknowledgments(Duration::from_millis(ACK_TIMEOUT_MS))
        .unwrap_or_else(|e| {
            panic!("child writer: samples not acknowledged within {ACK_TIMEOUT_MS} ms: {e:?}")
        });
    xcdr1_samples_for_tests::switch_off(TOPIC);
}

/// The set {SN1 accepted, SN2 refused XCDR1, SN3
/// accepted} must deliver nothing of the set.
#[test]
fn a_repaired_first_member_is_not_delivered_into_a_new_set() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = unique_domain();
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");

    let participant = Participant::builder("repaired-reader")
        .domain_id(lease.id())
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("parent participant");
    let subscriber = Arc::new(
        participant
            .create_subscriber(reader_qos())
            .expect("parent subscriber"),
    );
    let topic = participant.topic::<SetSample>(TOPIC).expect("parent topic");
    let reader = topic
        .reader()
        .qos(reader_qos())
        .subscriber(&subscriber)
        .build()
        .expect("reader accepting XCDR2 only");

    // SN 1 (the first member) is lost on arrival; the writer repairs it later.
    inbound_loss_for_tests::drop_first_on(TOPIC, 1);
    let mut child = spawn_child("repaired_set_child_writer", "set", lease.id());
    let match_started = Instant::now();
    // Latched total, not the live list: a fast child can match, write, get its acks
    // and leave before the first poll, and a departed writer leaves the live list.
    let matched = wait_until(MATCH_DEADLINE, || {
        reader.get_subscription_matched_status().total_count >= 1
    });
    record_match("repaired", matched, match_started.elapsed());
    let status = child.wait().expect("wait for the child writer");
    let delivered = collect_delivered(&subscriber, &reader, SETTLE_WINDOW);
    let lost = reader.get_sample_lost_status().total_count;
    eprintln!("REFUSED-SET matched {matched}, delivered {delivered:?}, lost {lost}");

    assert!(
        status.success(),
        "the child writer did not get every sample acknowledged: {status}"
    );
    assert!(
        matched,
        "the child writer never matched the XCDR2-only reader"
    );
    // Each member of the set is reported LOST exactly once, whenever it arrives:
    // SN 1 (repaired after the set was rejected), SN 2 (refused) and SN 3.
    let rejected = reader.get_sample_rejected_status().total_count;
    eprintln!("REPAIRED-SET lost {lost}, rejected {rejected}");
    // Member by member: SN 1, 2 and 3 each carry exactly one status, LOST.
    let statuses = hdds::test_support::member_status_for_tests::snapshot();
    eprintln!(
        "MEMBER-STATUS {:?}",
        statuses
            .iter()
            .map(|(_, seq, kind)| (*seq, *kind))
            .collect::<Vec<_>>()
    );
    for seq in 1..=3u64 {
        let reported = statuses
            .iter()
            .filter(|(_, s, kind)| *s == seq && *kind == "LOST")
            .count();
        assert_eq!(
            reported, 1,
            "member {seq} is reported lost exactly once (reported {reported} times)"
        );
    }
    assert_eq!(
        statuses.len(),
        3,
        "no other status is reported for this set: {statuses:?}"
    );
    assert_eq!(
        lost, 3,
        "each member of the set is reported lost exactly once (lost {lost})"
    );
    assert_eq!(
        rejected, 0,
        "no member of a set rejected for a refused member is reported rejected"
    );
    assert!(
        delivered.is_empty(),
        "a coherent set with a refused member must deliver nothing of the set \
         (SN1 = value 0, SN2 = value 1 refused, SN3 = value 2); delivered {delivered:?}"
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
