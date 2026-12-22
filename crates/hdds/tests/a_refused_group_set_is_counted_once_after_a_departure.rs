// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! GROUP scope with ordered access, on the wire: a member staged in a reader and
//! discarded because a later member of its own set is refused is counted lost
//! once, also after its writer leaves.
//!
//! The reader runs in this process and accepts XCDR2 only, through a Subscriber
//! with GROUP coherent and ordered presentation (so the reader orders its GROUP
//! sets on the wire and its staged members carry an order token). A writer runs
//! in a child process of this same test binary (an ignored test, started with
//! `--exact --ignored`, selected by the environment).
//!
//! The child has ONE GROUP Publisher and one DataWriter. It writes one coherent
//! set: value 0 (SN 1, XCDR2, staged by the reader) and value 1 (SN 2, sent as
//! XCDR1 by the test switch, refused at the representation gate). The refusal
//! rejects the set in the same reader that staged SN 1, so SN 1 is discarded with
//! its order token. The child then exits once both samples are acknowledged, and
//! the parent waits for the writer to leave.
//!
//! Expected: lost 2 (SN 1 and SN 2, each once), rejected 0, nothing delivered.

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

const CHILD_ENV: &str = "REFUSED_GROUP_DEPARTURE_CHILD";
const TOPIC: &str = "rt/refused-group-departure";
/// Bound on the child's wait for acknowledgments: a red run times out here.
const ACK_TIMEOUT_MS: u64 = 20_000;
/// Bound on the wait for a matched writer, and for its departure.
const MATCH_DEADLINE: Duration = Duration::from_secs(30);
/// Window after the departure in which a late count would show up.
const SETTLE_WINDOW: Duration = Duration::from_secs(3);

/// The parent test sets HDDS_INTERFACE for the whole process: parent tests run one at a time.
static DOMAIN_LOCK: Mutex<()> = Mutex::new(());

/// Writer side: a reliable GROUP coherent and ordered QoS announcing XCDR2 only.
fn writer_qos() -> QoS {
    QoS::reliable()
        .keep_all()
        .presentation_group_coherent_ordered()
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
/// until the window closes. Returns the delivered `value`s in order.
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
#[ignore = "child process of a_refused_group_set_is_counted_once_after_a_departure"]
fn refused_group_departure_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("set") {
        return;
    }
    let domain_id: u32 = std::env::var("HDDS_DOMAIN_ID")
        .expect("HDDS_DOMAIN_ID set by the parent")
        .parse()
        .expect("numeric domain id");
    // SN 2 is sent as XCDR1: the reader refuses it at the representation gate.
    xcdr1_samples_for_tests::switch_on_range(TOPIC, 2, 2);

    let participant = Participant::builder("refused-group-departure-writer")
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

    // One GROUP coherent set: SN 1 (accepted, staged), SN 2 (XCDR1, refused).
    publisher
        .begin_coherent_changes()
        .expect("begin_coherent_changes");
    writer
        .write(&SetSample { value: 0 })
        .expect("child write 0");
    writer
        .write(&SetSample { value: 1 })
        .expect("child write 1");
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

/// The set {SN 1 staged, SN 2 refused} counts two LOST, once each, also after the
/// writer left, and delivers nothing.
#[test]
fn a_refused_group_set_is_counted_once_after_a_departure() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = unique_domain();
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");

    let participant = Participant::builder("refused-group-departure-reader")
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

    let mut child = spawn_child("refused_group_departure_child_writer", "set", lease.id());
    // Latched total, not the live list: a fast child can match, write, get its acks
    // and leave before the first poll, and a departed writer leaves the live list.
    let matched = wait_until(MATCH_DEADLINE, || {
        reader.get_subscription_matched_status().total_count >= 1
    });
    let status = child.wait().expect("wait for the child writer");
    let lost_before = reader.get_sample_lost_status().total_count;
    let left = wait_until(MATCH_DEADLINE, || {
        reader.get_matched_publications().is_empty()
    });
    let delivered = collect_delivered(&subscriber, &reader, SETTLE_WINDOW);
    let lost = reader.get_sample_lost_status().total_count;
    let rejected = reader.get_sample_rejected_status().total_count;
    eprintln!(
        "REFUSED-GROUP-DEPARTURE matched {matched}, left {left}, delivered {delivered:?}, \
         lost before the departure {lost_before}, lost {lost}, rejected {rejected}"
    );

    assert!(
        status.success(),
        "the child writer did not get every sample acknowledged: {status}"
    );
    assert!(
        matched,
        "the child writer never matched the XCDR2-only reader"
    );
    assert!(left, "the child writer never left the reader");
    assert_eq!(
        lost, 2,
        "SN 1 (staged, discarded) and SN 2 (refused) are each lost once, \
         also after the departure (lost before the departure {lost_before})"
    );
    assert_eq!(rejected, 0, "a representation refusal reports no rejection");
    assert!(
        delivered.is_empty(),
        "a refused set delivers nothing; delivered {delivered:?}"
    );
}
