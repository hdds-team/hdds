// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Reliability cases of the acknowledgement of refused samples, on
//! the wire. Each case runs a reader in this process and a writer in a child
//! process of this same test binary (the child is an ignored test, started
//! with `--exact --ignored`, selected by the environment).
//!
//! Representation-gate case: a writer announces XCDR2 and sends XCDR1 samples; the reader accepts
//!     XCDR2 only. Every sample is refused at the representation gate: none is
//!     delivered, and each must still be acknowledged (not resent forever).
//! Refused-middle case: ten samples. Sample 1 (XCDR2) is lost on arrival at the reader; samples
//!     2..9 (XCDR1) reach it while sample 1 is missing and are refused; sample
//!     10 (XCDR2) arrives after them. Once sample 1 is repaired, exactly samples
//!     1 and 10 are delivered (rounds 0 and 9). A reader whose gate stalls on the
//!     refused samples never delivers round 9: that is what the case catches.
//!
//! The acknowledgement base is judged on the wire by the scripts that run this
//! binary under a network namespace (case-data-repr / case-gap-ack analysis).

use hdds::test_support::domains::{unique_domain, DomainLease};
use hdds::test_support::{inbound_loss_for_tests, xcdr1_samples_for_tests};
use hdds_c::*;
use std::ffi::{c_void, CString};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

// The QoS constructors are not re-exported at the crate root; they are the
// same #[no_mangle] C symbols a C program links against.
extern "C" {
    fn hdds_qos_reliable() -> *mut c_void;
    fn hdds_qos_set_history_keep_all(qos: *mut c_void) -> HddsError;
    fn hdds_qos_set_data_representation(
        qos: *mut c_void,
        ids: *const i16,
        count: usize,
    ) -> HddsError;
}

/// Both parent cases set HDDS_DOMAIN_ID for their participants: they run one at a time.
static DOMAIN_LOCK: Mutex<()> = Mutex::new(());

const TOPIC_C: &str = "rt/reliability/repr";
const TOPIC_B: &str = "rt/reliability/gap";
const TOPIC_CTRL: &str = "rt/reliability/control";
const CHILD_ENV: &str = "REL_CASE_CHILD";
/// Bound on the child's wait for acknowledgments: a red run times out here.
const ACK_TIMEOUT_MS: u64 = 20_000;
/// Bound on the parent's wait for the samples it must deliver.
const DELIVERY_DEADLINE: Duration = Duration::from_secs(10);

/// A domain from the test pool (`test_support::domains`, which excludes the
/// domains other services claim). Never a hand-written range.
fn domain() -> DomainLease {
    unique_domain()
}

/// `hdds_participant_create` reads the domain from HDDS_DOMAIN_ID.
fn use_domain(id: u32) {
    std::env::set_var("HDDS_DOMAIN_ID", id.to_string());
}

/// A reliable QoS announcing XCDR2 only (representation id 2), KEEP_ALL history:
/// every sample of a case's burst stays readable until the parent takes it. (An
/// earlier KEEP_LAST(16) reader result, newest sample only, was not reproduced.)
unsafe fn xcdr2_only_reliable() -> *mut c_void {
    let qos = hdds_qos_reliable();
    assert_eq!(hdds_qos_set_history_keep_all(qos), HddsError::HddsOk);
    let ids: [i16; 1] = [2];
    assert_eq!(
        hdds_qos_set_data_representation(qos, ids.as_ptr(), 1),
        HddsError::HddsOk
    );
    qos
}

/// Wait until the writer sees a matched reader (30 s at most).
unsafe fn wait_writer_matched(writer: *mut HddsDataWriter) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut status: HddsPublicationMatchedStatus = Default::default();
        if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
            && status.current_count >= 1
        {
            return;
        }
        assert!(Instant::now() < deadline, "writer never matched");
        sleep(Duration::from_millis(50));
    }
}

/// Wait until the reader sees a matched writer (30 s at most); returns the count.
unsafe fn wait_reader_matched(reader: *mut HddsDataReader) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut status: HddsSubscriptionMatchedStatus = Default::default();
        if hdds_reader_get_subscription_matched_status(reader, &mut status) == HddsError::HddsOk
            && status.current_count >= 1
        {
            return status.current_count;
        }
        if Instant::now() >= deadline {
            return 0;
        }
        sleep(Duration::from_millis(50));
    }
}

/// Take every delivered sample; returns the first byte (the round) of each.
unsafe fn drain_rounds(reader: *mut HddsDataReader) -> Vec<u8> {
    let mut rounds = Vec::new();
    loop {
        let mut buf = [0u8; 256];
        let mut len: usize = 0;
        if hdds_reader_take(
            reader,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            &mut len,
        ) != HddsError::HddsOk
            || len == 0
        {
            break;
        }
        rounds.push(buf[0]);
    }
    rounds
}

/// Take what the reader delivers until `expected` samples are in, or the deadline
/// passes; returns everything taken. The count is the observable the case waits on,
/// never a fixed sleep.
unsafe fn drain_until(reader: *mut HddsDataReader, expected: usize, deadline: Duration) -> Vec<u8> {
    let until = Instant::now() + deadline;
    let mut rounds = Vec::new();
    loop {
        rounds.extend(drain_rounds(reader));
        if rounds.len() >= expected || Instant::now() >= until {
            return rounds;
        }
        sleep(Duration::from_millis(20));
    }
}

/// The writer half of both cases: ten samples, round 0..10.
/// The child exits only once every sample is acknowledged (delivered, or refused and
/// credited); a sample that is never credited is resent and the wait times out, so
/// the child panics (non-zero exit).
unsafe fn write_ten_rounds(topic: &str, qos: *mut c_void) {
    let participant = hdds_participant_create(CString::new("rel_child").unwrap().as_ptr());
    assert!(!participant.is_null(), "child participant");
    let topic = CString::new(topic).unwrap();
    let writer = hdds_writer_create_with_qos(participant, topic.as_ptr(), qos as *const HddsQoS);
    assert!(!writer.is_null(), "child writer");
    wait_writer_matched(writer);
    for round in 0..10u8 {
        let body = [round; 16];
        assert_eq!(
            hdds_writer_write(writer, body.as_ptr().cast::<c_void>(), body.len()),
            HddsError::HddsOk
        );
        sleep(Duration::from_millis(33));
    }
    let ack = hdds_writer_wait_for_acknowledgments(writer, ACK_TIMEOUT_MS);
    assert_eq!(
        ack,
        HddsError::HddsOk,
        "child writer: samples not acknowledged within {ACK_TIMEOUT_MS} ms"
    );
}

/// The writer half of the refused-middle case, with no fixed pause: samples 1..9 are
/// written back to back, while sample 1 is still missing at the reader, so 2..9 are
/// refused. The writer then waits until every one of them is acknowledged, which
/// happens only once sample 1 has been repaired and seen; only then is sample 10
/// written, so it arrives after them.
unsafe fn write_ten_rounds_gated(topic: &str, qos: *mut c_void) {
    let participant = hdds_participant_create(CString::new("rel_child").unwrap().as_ptr());
    assert!(!participant.is_null(), "child participant");
    let topic = CString::new(topic).unwrap();
    let writer = hdds_writer_create_with_qos(participant, topic.as_ptr(), qos as *const HddsQoS);
    assert!(!writer.is_null(), "child writer");
    wait_writer_matched(writer);
    for round in 0..9u8 {
        let body = [round; 16];
        assert_eq!(
            hdds_writer_write(writer, body.as_ptr().cast::<c_void>(), body.len()),
            HddsError::HddsOk
        );
    }
    let ack = hdds_writer_wait_for_acknowledgments(writer, ACK_TIMEOUT_MS);
    assert_eq!(
        ack,
        HddsError::HddsOk,
        "child writer: samples 1..9 not acknowledged within {ACK_TIMEOUT_MS} ms"
    );
    let body = [9u8; 16];
    assert_eq!(
        hdds_writer_write(writer, body.as_ptr().cast::<c_void>(), body.len()),
        HddsError::HddsOk
    );
    let ack = hdds_writer_wait_for_acknowledgments(writer, ACK_TIMEOUT_MS);
    assert_eq!(
        ack,
        HddsError::HddsOk,
        "child writer: sample 10 not acknowledged within {ACK_TIMEOUT_MS} ms"
    );
}

fn spawn_child(test_name: &str, mode: &str, domain_id: u32) -> Child {
    let exe = std::env::current_exe().expect("the test binary");
    Command::new(exe)
        .args([test_name, "--exact", "--ignored", "--nocapture"])
        .env(CHILD_ENV, mode)
        .env("HDDS_DOMAIN_ID", domain_id.to_string())
        .env("HDDS_INTERFACE", "127.0.0.1")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn the child writer")
}

#[test]
#[ignore = "child process of xcdr1_samples_are_refused_at_the_representation_gate"]
fn xcdr1_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("c") {
        return;
    }
    unsafe {
        xcdr1_samples_for_tests::switch_on(TOPIC_C);
        let qos = xcdr2_only_reliable();
        write_ten_rounds(TOPIC_C, qos);
        xcdr1_samples_for_tests::switch_off(TOPIC_C);
    }
}

#[test]
#[ignore = "child process of refused_middle_waits_for_the_predecessor"]
fn refused_middle_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("b") {
        return;
    }
    unsafe {
        // Samples 2..9 are XCDR1 (refused); samples 1 and 10 are XCDR2 (accepted).
        xcdr1_samples_for_tests::switch_on_range(TOPIC_B, 2, 9);
        let qos = xcdr2_only_reliable();
        write_ten_rounds_gated(TOPIC_B, qos);
        xcdr1_samples_for_tests::switch_off(TOPIC_B);
    }
}

/// Case (c): nothing is delivered (every sample refused), and the reader matched.
/// The child's exit (every sample acknowledged) is the observable the parent waits
/// on: a refused sample is never delivered, so the drain after it is final.
#[test]
fn xcdr1_samples_are_refused_at_the_representation_gate() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("rel_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let rqos = xcdr2_only_reliable();
        let topic = CString::new(TOPIC_C).unwrap();
        let reader = hdds_reader_create_with_qos(reader_p, topic.as_ptr(), rqos as *const HddsQoS);
        assert!(!reader.is_null(), "reader accepting XCDR2 only");
        let mut child = spawn_child("xcdr1_child_writer", "c", lease.id());
        let matched = wait_reader_matched(reader);
        let status = child.wait().expect("wait for the child writer");
        let delivered = drain_rounds(reader);
        eprintln!("XCDR1-SAMPLES matched {matched}, delivered {delivered:?}");
        assert!(
            status.success(),
            "the child writer did not get every sample acknowledged: {status}"
        );
        assert!(
            matched >= 1,
            "the child writer never matched the XCDR2-only reader"
        );
        assert!(
            delivered.is_empty(),
            "a representation-refused sample must not be delivered: {delivered:?}"
        );
        hdds_reader_destroy(reader);
        hdds_participant_destroy(reader_p);
    }
}

/// Control of the refused-middle case (ignored by default, run with --ignored): the same loss of
/// sample 1, but NO refusal: all ten samples are XCDR2 and accepted. Separates
/// "the first sample lost is repaired and delivered" from the refusal-gate interplay
/// of the refused-middle case: if round 0 is missing here too, the loss of the first sample is not
/// the refusal's doing.
#[test]
#[ignore = "control: run with --ignored; a measurement, not a gate"]
fn first_sample_lost_without_refusal() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("rel_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let rqos = xcdr2_only_reliable();
        let topic = CString::new(TOPIC_CTRL).unwrap();
        let reader = hdds_reader_create_with_qos(reader_p, topic.as_ptr(), rqos as *const HddsQoS);
        assert!(!reader.is_null(), "reader accepting XCDR2");
        inbound_loss_for_tests::drop_first_on(TOPIC_CTRL, 1);
        let mut child = spawn_child("first_sample_lost_child_writer", "k", lease.id());
        let matched = wait_reader_matched(reader);
        let status = child.wait().expect("wait for the child writer");
        let delivered = drain_until(reader, 10, DELIVERY_DEADLINE);
        eprintln!("FIRST-SAMPLE-CONTROL matched {matched}, delivered {delivered:?}");
        assert!(
            status.success(),
            "the child writer did not get every sample acknowledged: {status}"
        );
        assert_eq!(
            delivered,
            (0u8..10).collect::<Vec<u8>>(),
            "the repaired first sample is delivered"
        );
        hdds_reader_destroy(reader);
        hdds_participant_destroy(reader_p);
    }
}

#[test]
#[ignore = "child process of first_sample_lost_without_refusal"]
fn first_sample_lost_child_writer() {
    if std::env::var(CHILD_ENV).as_deref() != Ok("k") {
        return;
    }
    unsafe {
        let qos = xcdr2_only_reliable();
        write_ten_rounds(TOPIC_CTRL, qos);
    }
}

/// Case (b): sample 1 is lost on arrival; 2..9 are refused while it is missing;
/// after its repair, exactly samples 1 and 10 (rounds 0 and 9) are delivered. A gate
/// that stalls on the refused 2..9 never delivers round 9.
#[test]
fn refused_middle_waits_for_the_predecessor() {
    let _guard = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let steps_before = hdds::test_support::refusal_steps_for_tests::distinct_count();
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("rel_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let rqos = xcdr2_only_reliable();
        let topic = CString::new(TOPIC_B).unwrap();
        let reader = hdds_reader_create_with_qos(reader_p, topic.as_ptr(), rqos as *const HddsQoS);
        assert!(!reader.is_null(), "reader accepting XCDR2 only");
        // Lose the first arrival of sample 1; it is repaired after 2..9 were refused.
        inbound_loss_for_tests::drop_first_on(TOPIC_B, 1);
        let mut child = spawn_child("refused_middle_child_writer", "b", lease.id());
        let matched = wait_reader_matched(reader);
        let status = child.wait().expect("wait for the child writer");
        // The child exits once every sample is acknowledged; delivery of the repaired
        // sample 1 and of sample 10 follows the gate: wait for the two expected.
        let delivered = drain_until(reader, 2, DELIVERY_DEADLINE);
        eprintln!("REFUSED-MIDDLE matched {matched}, delivered {delivered:?}");
        assert!(
            status.success(),
            "the child writer did not get every sample acknowledged: {status}"
        );
        assert!(matched >= 1, "the child writer never matched the reader");
        // The refused samples 2..9 are each reported lost once: the representation gate
        // has no SAMPLE_REJECTED reason (DDS defines resource-limit reasons only), so
        // rejected stays 0.
        let mut lost_status: HddsSampleLostStatus = Default::default();
        let mut rejected_status: HddsSampleRejectedStatus = Default::default();
        assert_eq!(
            hdds_reader_get_sample_lost_status(reader, &mut lost_status),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_reader_get_sample_rejected_status(reader, &mut rejected_status),
            HddsError::HddsOk
        );
        eprintln!(
            "REFUSED-MIDDLE lost {}, rejected {}",
            lost_status.total_count, rejected_status.total_count
        );
        let steps = hdds::test_support::refusal_steps_for_tests::distinct_count() - steps_before;
        eprintln!("REFUSED-MIDDLE gate steps {steps}");
        assert_eq!(steps, 8, "one gate step per refused sample (samples 2..9)");
        assert_eq!(
            lost_status.total_count, 8,
            "each of the eight refused samples is lost once"
        );
        assert_eq!(rejected_status.total_count, 0, "no resource-limit rejection: the representation refusals are reported lost, not rejected");
        assert_eq!(
            delivered,
            vec![0u8, 9u8],
            "only the repaired sample 1 (round 0) and sample 10 (round 9) may be delivered; 2..9 are refused"
        );
        hdds_reader_destroy(reader);
        hdds_participant_destroy(reader_p);
    }
}
