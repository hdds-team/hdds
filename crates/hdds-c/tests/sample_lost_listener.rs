// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! A C reader listener with `on_sample_lost` set is called when the reader
//! counts a sample as lost (DDS v1.4 Sec.2.2.4.1, SAMPLE_LOST). A BEST_EFFORT
//! reader passes a sequence gap permanently when a newer DATA arrives from
//! the writer (RTPS v2.5 Sec.8.4.12.1). The gap is made by dropping one
//! arrival at the reader, through the public C ABI on a UDP loopback pair.

use hdds::test_support::domains::unique_domain;
use hdds::test_support::inbound_loss_for_tests;
use hdds_c::*;
use std::ffi::{c_void, CString};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

// The QoS constructors are not re-exported at the crate root; they are the
// same #[no_mangle] C symbols a C program links against.
extern "C" {
    fn hdds_qos_best_effort() -> *mut c_void;
    fn hdds_qos_set_history_keep_all(qos: *mut c_void) -> HddsError;
    fn hdds_qos_set_data_representation(
        qos: *mut c_void,
        ids: *const i16,
        count: usize,
    ) -> HddsError;
    fn hdds_qos_destroy(qos: *mut c_void);
}

const TOPIC: &str = "rt/listener/sample_lost";

/// What the C callback saw.
#[derive(Default)]
struct Seen {
    calls: AtomicU32,
    total_count: AtomicU32,
    total_count_change: AtomicU32,
}

unsafe extern "C" fn on_sample_lost(status: *const HddsSampleLostStatus, user: *mut c_void) {
    let seen = &*user.cast::<Seen>();
    seen.total_count
        .store((*status).total_count, Ordering::SeqCst);
    seen.total_count_change
        .store((*status).total_count_change as u32, Ordering::SeqCst);
    seen.calls.fetch_add(1, Ordering::SeqCst);
}

unsafe fn best_effort_xcdr2() -> *mut c_void {
    let qos = hdds_qos_best_effort();
    assert!(!qos.is_null());
    assert_eq!(hdds_qos_set_history_keep_all(qos), HddsError::HddsOk);
    let ids: [i16; 1] = [2];
    assert_eq!(
        hdds_qos_set_data_representation(qos, ids.as_ptr(), 1),
        HddsError::HddsOk
    );
    qos
}

fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        sleep(Duration::from_millis(10));
    }
    done()
}

/// The first byte of every sample the reader has to give.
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

unsafe fn write_round(writer: *mut HddsDataWriter, round: u8) {
    let body = [round; 16];
    assert_eq!(
        hdds_writer_write(writer, body.as_ptr().cast::<c_void>(), body.len()),
        HddsError::HddsOk
    );
}

#[test]
fn a_c_reader_listener_is_called_with_the_sample_lost_status() {
    let lease = unique_domain();
    std::env::set_var("HDDS_DOMAIN_ID", lease.id().to_string());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("lost_reader").unwrap().as_ptr());
        let writer_p = hdds_participant_create(CString::new("lost_writer").unwrap().as_ptr());
        assert!(!reader_p.is_null() && !writer_p.is_null(), "participants");
        let topic = CString::new(TOPIC).unwrap();
        let qos = best_effort_xcdr2();
        let reader = hdds_reader_create_with_qos(reader_p, topic.as_ptr(), qos.cast::<HddsQoS>());
        let writer = hdds_writer_create_with_qos(writer_p, topic.as_ptr(), qos.cast::<HddsQoS>());
        hdds_qos_destroy(qos);
        assert!(!reader.is_null() && !writer.is_null(), "reader and writer");

        let seen = Box::new(Seen::default());
        let listener = HddsReaderListener {
            on_data_available: None,
            on_subscription_matched: None,
            on_liveliness_changed: None,
            on_sample_lost: Some(on_sample_lost),
            on_sample_rejected: None,
            on_deadline_missed: None,
            on_incompatible_qos: None,
            user_data: (&*seen as *const Seen).cast_mut().cast::<c_void>(),
        };
        assert_eq!(
            hdds_reader_set_listener(reader, &listener),
            HddsError::HddsOk
        );

        assert!(
            wait_for(Duration::from_secs(30), || {
                let mut status: HddsPublicationMatchedStatus = Default::default();
                hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                    && status.current_count >= 1
            }),
            "the writer never matched the reader"
        );

        // Sample 1 sets the reader's floor for this writer.
        write_round(writer, 1);
        let mut delivered = Vec::new();
        assert!(
            wait_for(Duration::from_secs(10), || {
                delivered.extend(drain_rounds(reader));
                !delivered.is_empty()
            }),
            "sample 1 was never delivered"
        );
        assert_eq!(seen.calls.load(Ordering::SeqCst), 0, "nothing lost yet");

        // Sample 2 never reaches the reader; sample 3 reveals the gap.
        inbound_loss_for_tests::drop_first_on(TOPIC, 2);
        write_round(writer, 2);
        write_round(writer, 3);
        assert!(
            wait_for(Duration::from_secs(10), || {
                delivered.extend(drain_rounds(reader));
                delivered.contains(&3)
            }),
            "sample 3 was never delivered: {delivered:?}"
        );
        assert!(
            wait_for(Duration::from_secs(10), || seen
                .calls
                .load(Ordering::SeqCst)
                >= 1),
            "on_sample_lost was never called"
        );
        assert_eq!(delivered, vec![1, 3], "sample 2 is never delivered");
        assert_eq!(seen.calls.load(Ordering::SeqCst), 1, "one report");
        assert_eq!(seen.total_count.load(Ordering::SeqCst), 1);
        assert_eq!(seen.total_count_change.load(Ordering::SeqCst), 1);

        assert_eq!(hdds_reader_clear_listener(reader), HddsError::HddsOk);
        hdds_reader_destroy(reader);
        hdds_writer_destroy(writer);
        hdds_participant_destroy(reader_p);
        hdds_participant_destroy(writer_p);
    }
}
