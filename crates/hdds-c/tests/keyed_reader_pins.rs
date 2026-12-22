// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Pins for the keyed C reader: what must hold for a keyed C reader.
//!
//! (a) A keyed C writer with three instances, and a keyed C reader (the
//!     `hdds_reader_create_keyed` entry) with KEEP_LAST depth 1
//!     on the same topic: DDS 1.4 2.2.3.18 keeps the history per instance, so
//!     each instance must be delivered.
//! (b) An external Cyclone DDS 11.0.1 WITH_KEY writer (its shape_main, the
//!     mirror binary) and a keyed C reader of the type Cyclone announces
//!     (`ShapeType`). Run only when CYCLONE_SHAPE_MAIN names the binary.

use hdds::test_support::domains::{unique_domain, DomainLease};
use hdds_c::*;
use std::ffi::{c_void, CString};

// The QoS constructors are not re-exported at the crate root; they are the
// same #[no_mangle] C symbols a C program links against, so declare them here.
extern "C" {
    fn hdds_qos_best_effort() -> *mut c_void;
    fn hdds_qos_set_history_depth(qos: *mut c_void, depth: u32) -> HddsError;
}
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

static DOMAIN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn domain() -> DomainLease {
    let mut other = Vec::new();
    loop {
        let lease = unique_domain();
        if (200..=230).contains(&lease.id()) {
            return lease;
        }
        other.push(lease);
    }
}

/// `hdds_participant_create` reads the domain from HDDS_DOMAIN_ID.
fn use_domain(id: u32) {
    std::env::set_var("HDDS_DOMAIN_ID", id.to_string());
}

fn key(payload: &[u8]) -> HddsSerializedKey {
    let mut hash = [0u8; 16];
    hash[..payload.len()].copy_from_slice(payload);
    HddsSerializedKey {
        hash,
        protected_hash: hash,
        payload: payload.as_ptr(),
        payload_len: payload.len(),
        representation: 2,
    }
}

/// Drain every sample the reader holds; returns the first byte of each.
unsafe fn drain(reader: *mut HddsDataReader) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 64];
    let mut len = 0usize;
    loop {
        let status = hdds_reader_take(
            reader,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            &mut len,
        );
        if status != HddsError::HddsOk || len == 0 {
            break;
        }
        out.push(buf[0]);
    }
    out
}

#[test]
fn pin_a_keyed_writer_three_instances_each_delivered_at_depth_one() {
    let _domain_lock = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const ROUNDS: usize = 60;
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("pin_a_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("pin_a_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null(), "participants");

        let topic = CString::new("rt/check/keyed_depth1").unwrap();
        let type_name = CString::new("pin::VehicleState").unwrap();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            hdds_qos_best_effort() as *const _,
            0,
        );
        assert!(!writer.is_null(), "keyed writer");

        let rqos = hdds_qos_best_effort();
        assert_eq!(hdds_qos_set_history_depth(rqos, 1), HddsError::HddsOk);
        let reader =
            hdds_reader_create_keyed(reader_p, topic.as_ptr(), std::ptr::null(), rqos as *const _);
        assert!(!reader.is_null(), "keyed reader");

        // Wait for the match, bounded.
        let mut matched = 0;
        for _ in 0..100 {
            let mut status: HddsSubscriptionMatchedStatus = Default::default();
            assert_eq!(
                hdds_reader_get_subscription_matched_status(reader, &mut status),
                HddsError::HddsOk
            );
            matched = status.current_count;
            if matched >= 1 {
                break;
            }
            sleep(Duration::from_millis(50));
        }
        assert!(matched >= 1, "the keyed writer never matched the C reader");

        let mut counts = [0usize; 3];
        for round in 0..ROUNDS {
            for id in 1u8..=3 {
                let body = [id, round as u8];
                let payload = [id];
                let k = key(&payload);
                assert_eq!(
                    hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                    HddsError::HddsOk
                );
            }
            sleep(Duration::from_millis(20));
            for id in drain(reader) {
                counts[id as usize - 1] += 1;
            }
        }
        sleep(Duration::from_millis(300));
        for id in drain(reader) {
            counts[id as usize - 1] += 1;
        }
        eprintln!(
            "KEYED-DEPTH1 delivered per instance {counts:?} of {ROUNDS} rounds (matched {matched})"
        );
        for (i, c) in counts.iter().enumerate() {
            assert!(
                *c * 10 >= ROUNDS * 8,
                "instance {} delivered {} of {} rounds",
                i + 1,
                c,
                ROUNDS
            );
        }
    }
}

struct Writer(Child);
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "needs CYCLONE_SHAPE_MAIN=<eclipse_cyclone-11.0.1_shape_main_linux>; run with --ignored"]
fn pin_b_cyclone_with_key_writer_reaches_a_c_reader_created_today() {
    let _domain_lock = DOMAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let shape_main = std::env::var_os("CYCLONE_SHAPE_MAIN")
        .expect("CYCLONE_SHAPE_MAIN is not set: this pin cannot run without the Cyclone binary");
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let reader_p = hdds_participant_create(CString::new("pin_b_reader").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "participant");
        let topic = CString::new("Square").unwrap();
        // A keyed reader of the type Cyclone announces (ShapeType, keyed by color).
        let type_name = CString::new("ShapeType").unwrap();
        let reader = hdds_reader_create_keyed(
            reader_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            std::ptr::null(),
        );
        assert!(!reader.is_null(), "keyed reader");

        let child = Command::new(shape_main)
            .args([
                "-P",
                "-t",
                "Square",
                "-c",
                "BLUE",
                "-x",
                "2",
                "--write-period",
                "33",
            ])
            .args(["-d", &lease.id().to_string(), "--num-iterations", "600"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn Cyclone shape_main");
        let mut writer = Writer(child);

        // Wait for the match, up to 30 s: the peer's SEDP can arrive late. A
        // failure names the side that was silent.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut matched = 0;
        while matched == 0 && std::time::Instant::now() < deadline {
            sleep(Duration::from_millis(100));
            let mut status: HddsSubscriptionMatchedStatus = Default::default();
            hdds_reader_get_subscription_matched_status(reader, &mut status);
            matched = status.current_count;
            if let Ok(Some(code)) = writer.0.try_wait() {
                panic!("CYCLONE EXITED: shape_main exited ({code}) before any match, see its run");
            }
        }
        assert!(
            matched > 0,
            "SILENT PEER: no Cyclone writer matched this reader within 30 s (no SEDP publication from the peer reached it)"
        );

        // Then a 6 s data window: samples must be taken.
        let mut delivered = 0usize;
        for _ in 0..60 {
            sleep(Duration::from_millis(100));
            delivered += drain(reader).len();
        }
        eprintln!(
            "CYCLONE-KEYED matched {matched}, samples delivered {delivered} in the 6 s after the match"
        );
        assert!(
            delivered > 0,
            "MATCHED BUT SILENT: a Cyclone writer matched (count {matched}) but 0 samples were taken in 6 s"
        );
    }
}
