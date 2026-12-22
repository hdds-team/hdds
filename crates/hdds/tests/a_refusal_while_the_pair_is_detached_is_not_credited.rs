// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! On the wire: a refused sample whose pair has no positive match verdict at its
//! credit is neither credited nor stepped over.
//!
//! The reader runs in this process and accepts XCDR2 only. A writer runs in a
//! child process of this same test binary (an ignored test, started with
//! `--exact --ignored`, selected by the environment). The writer announces XCDR2
//! (topic-coherent presentation) and writes ONE sample, sequence number 1,
//! outside any coherent block. The test switch sends it as XCDR1, so the reader
//! refuses it at the representation gate (`data_repr_incompatible`, the
//! non-coherent path in `receive_writer`).
//!
//! The test switch `detach_pair_for_tests` detaches the pair during the credit of
//! the first refusal: that refusal must add no unmatched receipt and step no gate.
//! The writer resends; a later reception, with the pair matched, is credited and
//! the child exits once the sample is acknowledged. The refused sample is never
//! delivered.
//!
//! Checked: `detached_refusal_for_tests::last()` is `Some((0, false))` (no
//! unmatched receipt added, no gate step), and nothing is delivered. Only the
//! non-coherent refusal path is driven.

use hdds::test_support::domains::unique_domain;
use hdds::test_support::{
    detach_pair_for_tests, detached_refusal_for_tests, xcdr1_samples_for_tests,
};
use hdds::{Participant, QoS, TransportMode};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, hdds::DDS)]
struct SetSample {
    value: i32,
}

const CHILD_ENV: &str = "DETACHED_PAIR_CHILD";
const TOPIC: &str = "rt/detached/pair";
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
#[ignore = "child process of a_refusal_while_the_pair_is_detached_is_neither_credited_nor_stepped"]
fn detached_pair_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("set") {
        return;
    }
    let domain_id: u32 = std::env::var("HDDS_DOMAIN_ID")
        .expect("HDDS_DOMAIN_ID set by the parent")
        .parse()
        .expect("numeric domain id");
    // The one sample is sent as XCDR1: the reader refuses it at the representation gate.
    xcdr1_samples_for_tests::switch_on_range(TOPIC, 1, 1);

    let participant = Participant::builder("detached-writer")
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

    writer.write(&SetSample { value: 0 }).expect("child write");

    publisher
        .wait_for_acknowledgments(Duration::from_millis(ACK_TIMEOUT_MS))
        .unwrap_or_else(|e| {
            panic!("child writer: samples not acknowledged within {ACK_TIMEOUT_MS} ms: {e:?}")
        });
    xcdr1_samples_for_tests::switch_off(TOPIC);
}

/// A refused sample whose pair is detached at its credit is neither credited nor
/// stepped over, and is not delivered.
#[test]
fn a_refusal_while_the_pair_is_detached_is_neither_credited_nor_stepped() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = unique_domain();
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");

    let participant = Participant::builder("detached-reader")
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

    // The pair of the sample has no proxy during the credit of its refusal (the
    // match verdict is not positive): the refusal must not be credited nor stepped.
    detach_pair_for_tests::arm(TOPIC, 1);
    let mut child = spawn_child("detached_pair_child_writer", "set", lease.id());
    let match_started = Instant::now();
    // Latched total, not the live list: a fast child can match, write, get its acks
    // and leave before the first poll, and a departed writer leaves the live list.
    let matched = wait_until(MATCH_DEADLINE, || {
        reader.get_subscription_matched_status().total_count >= 1
    });
    record_match("topic", matched, match_started.elapsed());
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
    let outcome = detached_refusal_for_tests::last();
    eprintln!("DETACHED-PAIR outcome (unmatched receipts added, gate stepped) {outcome:?}");
    assert_eq!(
        outcome,
        Some((0, false)),
        "a refusal without a positive verdict adds no unmatched receipt and steps no gate"
    );
    assert!(
        delivered.is_empty(),
        "the refused sample (value 0) must not be delivered; delivered {delivered:?}"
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
