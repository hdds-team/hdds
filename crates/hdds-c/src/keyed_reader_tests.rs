// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Keyed C reader pins. Unit tests: the keyed readers
//! are made by `hdds_reader_create_keyed`.
//!
//! - `keyed_writer_three_instances_each_delivered_at_depth_one`: a keyed C
//!   writer and a keyed C reader on two participants, KEEP_LAST 1 per
//!   instance (DDS 1.4 2.2.3.18): every instance is delivered.
//! - the same on ONE participant: the local (intra-process) path.
//! - `keyless_reader_keeps_its_single_history_unchanged`: a plain reader is
//!   unchanged; a drain never yields more than one sample.

use crate::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// `use_domain` sets the process environment, shared by every test thread: the
/// tests of this file run one at a time so each creates its participants on the
/// domain it set.
use crate::TEST_DOMAIN_LOCK as SERIAL;
use hdds::test_support::domains::{unique_domain, DomainLease};
use std::ffi::{c_void, CString};
use std::thread::sleep;
use std::time::Duration;

fn domain() -> DomainLease {
    unique_domain()
}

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

/// Every sample the reader holds: (first byte, second byte) of each.
unsafe fn drain(reader: *mut HddsDataReader) -> Vec<(u8, u8)> {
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
        out.push((buf[0], buf[1]));
    }
    out
}

unsafe fn wait_matched(writer: *mut HddsDataWriter, reader: *mut HddsDataReader) -> u32 {
    // Up to 30 s: the loop returns as soon as the reader matches, so a healthy
    // run pays nothing. A failure names the side that was silent.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut reader_matched: u32;
    loop {
        let mut status: HddsSubscriptionMatchedStatus = Default::default();
        assert_eq!(
            hdds_reader_get_subscription_matched_status(reader, &mut status),
            HddsError::HddsOk
        );
        reader_matched = status.current_count;
        if reader_matched >= 1 || std::time::Instant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(50));
    }
    if reader_matched == 0 {
        let mut writer_status: HddsPublicationMatchedStatus = Default::default();
        let writer_matched = hdds_writer_get_publication_matched_status(writer, &mut writer_status)
            == HddsError::HddsOk
            && writer_status.current_count >= 1;
        let side = if writer_matched {
            "the writer matched a reader, but the reader saw no writer (reader side silent)"
        } else {
            "neither side matched (both silent)"
        };
        panic!("no match within 30 s: {side}");
    }
    reader_matched
}

/// Three keyed instances at 30 Hz for 60 rounds; each instance must arrive in
/// at least 80% of the rounds.
unsafe fn three_instances_run(
    writer_p: *mut HddsParticipant,
    reader_p: *mut HddsParticipant,
    topic: &str,
) {
    const ROUNDS: usize = 60;
    let topic_c = CString::new(topic).unwrap();
    let type_name = CString::new("pin::VehicleState").unwrap();
    let writer = hdds_writer_create_keyed(
        writer_p,
        topic_c.as_ptr(),
        type_name.as_ptr(),
        crate::qos::hdds_qos_best_effort() as *const HddsQoS,
        0,
    );
    assert!(!writer.is_null(), "keyed writer");
    let rqos = crate::qos::hdds_qos_best_effort();
    assert_eq!(
        crate::qos::hdds_qos_set_history_depth(rqos, 1),
        HddsError::HddsOk
    );
    let reader = hdds_reader_create_keyed(
        reader_p,
        topic_c.as_ptr(),
        std::ptr::null(),
        rqos as *const HddsQoS,
    );
    assert!(!reader.is_null(), "keyed C reader");
    let matched = wait_matched(writer, reader);
    assert!(
        matched >= 1,
        "the keyed writer never matched the keyed C reader"
    );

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
        for (id, _) in drain(reader) {
            counts[id as usize - 1] += 1;
        }
    }
    sleep(Duration::from_millis(300));
    for (id, _) in drain(reader) {
        counts[id as usize - 1] += 1;
    }
    eprintln!("delivered per instance {counts:?} of {ROUNDS} rounds (matched {matched})");
    for (i, c) in counts.iter().enumerate() {
        assert!(
            c * 10 >= ROUNDS * 8,
            "instance {} delivered {} of {} rounds",
            i + 1,
            c,
            ROUNDS
        );
    }
}

#[test]
fn keyed_writer_three_instances_each_delivered_at_depth_one() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kr_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("kr_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());
        three_instances_run(writer_p, reader_p, "rt/check/keyed_unit_two_participants");
    }
}

#[test]
fn keyed_writer_three_instances_each_delivered_on_one_participant() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let p = hdds_participant_create(CString::new("kr_both").unwrap().as_ptr());
        assert!(!p.is_null());
        three_instances_run(p, p, "rt/check/keyed_unit_one_participant");
    }
}

#[test]
fn keyless_reader_keeps_its_single_history_unchanged() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kl_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("kl_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());
        let topic = CString::new("rt/check/keyless_unit").unwrap();
        // A KEYED writer: its samples carry three instances. The reader is a
        // plain one and must keep its single history (depth 1, one sample per
        // drain). A mutation that splits a plain reader's instances fails here.
        let type_name = CString::new("pin::VehicleState").unwrap();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            crate::qos::hdds_qos_best_effort() as *const HddsQoS,
            0,
        );
        assert!(!writer.is_null());
        let rqos = crate::qos::hdds_qos_best_effort();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_with_qos(reader_p, topic.as_ptr(), rqos as *const HddsQoS);
        assert!(!reader.is_null());
        assert!(wait_matched(writer, reader) >= 1);
        for round in 0..30u8 {
            for id in 1u8..=3 {
                let body = [id, round];
                let payload = [id];
                let k = key(&payload);
                assert_eq!(
                    hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                    HddsError::HddsOk
                );
            }
            sleep(Duration::from_millis(20));
            let got = drain(reader);
            assert!(
                got.len() <= 1,
                "keyless depth-1 reader drained {} samples in one round, expected at most 1",
                got.len()
            );
        }
    }
}

/// Leak pin: the bytes a C taker gets from a keyed reader are the bytes the
/// writer wrote, with no key header in front. Checked on the taken bytes
/// themselves, not on the instance.
#[test]
fn keyed_take_returns_exactly_the_bytes_written() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let p = hdds_participant_create(CString::new("kleak").unwrap().as_ptr());
        assert!(!p.is_null());
        let topic = "rt/check/keyed_leak_unit";
        let topic_c = CString::new(topic).unwrap();
        let type_name = CString::new("pin::Leak").unwrap();
        let writer = hdds_writer_create_keyed(
            p,
            topic_c.as_ptr(),
            type_name.as_ptr(),
            crate::qos::hdds_qos_best_effort() as *const HddsQoS,
            0,
        );
        assert!(!writer.is_null());
        let rqos = crate::qos::hdds_qos_best_effort();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed(
            p,
            topic_c.as_ptr(),
            std::ptr::null(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null());
        assert!(wait_matched(writer, reader) >= 1);

        let written = [0x07u8, 0x01, 0x02, 0xfe, 0x80];
        let payload = [0x07u8];
        let k = key(&payload);
        assert_eq!(
            hdds_writer_write_keyed(writer, written.as_ptr().cast::<c_void>(), written.len(), &k),
            HddsError::HddsOk
        );
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        let mut status = HddsError::HddsNotFound;
        for _ in 0..100 {
            sleep(Duration::from_millis(20));
            status = hdds_reader_take(
                reader,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len(),
                &mut len,
            );
            if status == HddsError::HddsOk {
                break;
            }
        }
        assert_eq!(status, HddsError::HddsOk, "the keyed sample was not taken");
        assert_eq!(
            &buf[..len],
            &written,
            "the taker must see exactly the bytes written"
        );
    }
}

/// Samples counted per instance by the listener; the body's first byte is the
/// instance id (`three_instances_run` writes `[id, round]`).
struct ListenerCounts {
    per_instance: [AtomicUsize; 3],
}

unsafe extern "C" fn count_instance(data: *const u8, len: usize, user: *mut c_void) {
    let counts = &*user.cast::<ListenerCounts>();
    if len == 0 || data.is_null() {
        return;
    }
    let id = usize::from(*data);
    if (1..=3).contains(&id) {
        counts.per_instance[id - 1].fetch_add(1, Ordering::SeqCst);
    }
}

/// a listener on a keyed C reader is delivered, not refused.
/// Three instances, each written ROUNDS times on a keyed writer; the listener
/// must see most of every instance (depth 1 per instance, so a sample can only
/// be skipped when the next one of its instance has already replaced it).
#[test]
fn keyed_reader_listener_delivers_each_instance() {
    const ROUNDS: usize = 40;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kl_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("kl_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());

        let topic = CString::new("rt/check/keyed_listener").unwrap();
        let type_name = CString::new("pin::VehicleState").unwrap();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            crate::qos::hdds_qos_best_effort() as *const HddsQoS,
            0,
        );
        assert!(!writer.is_null(), "keyed writer");
        let rqos = crate::qos::hdds_qos_best_effort();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "keyed C reader");
        assert!(
            wait_matched(writer, reader) >= 1,
            "the keyed writer never matched"
        );

        let counts = ListenerCounts {
            per_instance: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
        };
        let listener = HddsReaderListener {
            on_data_available: Some(count_instance),
            on_subscription_matched: None,
            on_liveliness_changed: None,
            on_sample_lost: None,
            on_sample_rejected: None,
            on_deadline_missed: None,
            on_incompatible_qos: None,
            user_data: (&counts as *const ListenerCounts)
                .cast_mut()
                .cast::<c_void>(),
        };
        assert_eq!(
            hdds_reader_set_listener(reader, &listener),
            HddsError::HddsOk,
            "a listener on a keyed C reader must be accepted"
        );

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
        }
        sleep(Duration::from_millis(300));

        // Detach before `counts` and `listener` go out of scope.
        assert_eq!(hdds_reader_clear_listener(reader), HddsError::HddsOk);
        let seen: Vec<usize> = counts
            .per_instance
            .iter()
            .map(|c| c.load(Ordering::SeqCst))
            .collect();
        eprintln!("KEYED-LISTENER delivered per instance {seen:?} of {ROUNDS} rounds");
        for (i, c) in seen.iter().enumerate() {
            assert!(
                *c * 10 >= ROUNDS * 8,
                "instance {} delivered {} of {} rounds to the listener",
                i + 1,
                c,
                ROUNDS
            );
        }
    }
}

/// the Subscriber entry: `hdds_subscriber_create_reader_keyed`
/// delivers the same three instances as the participant entry, KEEP_LAST 1 per
/// instance (DDS 1.4 2.2.3.18).
#[test]
fn keyed_subscriber_reader_three_instances_each_delivered_at_depth_one() {
    const ROUNDS: usize = 60;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("ks_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("ks_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());

        let topic = CString::new("rt/check/keyed_subscriber").unwrap();
        let type_name = CString::new("pin::VehicleState").unwrap();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            crate::qos::hdds_qos_best_effort() as *const HddsQoS,
            0,
        );
        assert!(!writer.is_null(), "keyed writer");

        let subscriber = hdds_subscriber_create(reader_p);
        assert!(!subscriber.is_null(), "subscriber");
        let rqos = crate::qos::hdds_qos_best_effort();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_subscriber_create_reader_keyed(
            subscriber,
            topic.as_ptr(),
            std::ptr::null(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "keyed reader from the subscriber");
        assert!(
            wait_matched(writer, reader) >= 1,
            "the keyed writer never matched"
        );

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
            for (id, _) in drain(reader) {
                counts[id as usize - 1] += 1;
            }
        }
        sleep(Duration::from_millis(300));
        for (id, _) in drain(reader) {
            counts[id as usize - 1] += 1;
        }
        eprintln!("KEYED-SUBSCRIBER delivered per instance {counts:?} of {ROUNDS} rounds");
        for (i, c) in counts.iter().enumerate() {
            assert!(
                *c * 10 >= ROUNDS * 8,
                "instance {} delivered {} of {} rounds through the subscriber",
                i + 1,
                c,
                ROUNDS
            );
        }
    }
}

/// the builder: `hdds_type_builder_mark_key` marks the named
/// members, in declaration order; the others stay unkeyed.
#[test]
fn mark_key_marks_only_the_named_members() {
    unsafe {
        let name = CString::new("MarkedSample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        assert!(!builder.is_null());
        let names = ["a", "b", "c"].map(|n| CString::new(n).unwrap());
        // Kind 3 is U32, kind 4 is U64 (dynamic_ffi.rs to_primitive_kind).
        assert_eq!(
            hdds_type_builder_add_field(builder, names[0].as_ptr(), 3),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_add_field(builder, names[1].as_ptr(), 4),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_add_field(builder, names[2].as_ptr(), 3),
            HddsError::HddsOk
        );
        // Marked out of declaration order on purpose: the flags, not the call order, decide.
        assert_eq!(
            hdds_type_builder_mark_key(builder, names[2].as_ptr()),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, names[0].as_ptr()),
            HddsError::HddsOk
        );

        let desc = hdds_type_builder_build(builder);
        assert!(!desc.is_null());
        let arc = &*desc.cast::<Arc<hdds::dynamic::TypeDescriptor>>();
        let flags: Vec<(String, bool)> = match &arc.kind {
            hdds::dynamic::TypeKind::Struct(fields) => {
                fields.iter().map(|f| (f.name.clone(), f.is_key)).collect()
            }
            other => panic!("expected a struct, got {other:?}"),
        };
        assert_eq!(
            flags,
            vec![
                ("a".to_string(), true),
                ("b".to_string(), false),
                ("c".to_string(), true)
            ]
        );
        hdds_type_descriptor_destroy(desc);
    }
}

/// `mark_key` refuses a name that is not a field yet, and a second mark of the
/// same field: both are invalid arguments, not silent no-ops.
#[test]
fn mark_key_refuses_an_unknown_or_repeated_name() {
    unsafe {
        let name = CString::new("RefusedSample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        let a = CString::new("a").unwrap();
        let zz = CString::new("zz").unwrap();
        assert_eq!(
            hdds_type_builder_mark_key(builder, a.as_ptr()),
            HddsError::HddsInvalidArgument
        );
        assert_eq!(
            hdds_type_builder_add_field(builder, a.as_ptr(), 3),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, zz.as_ptr()),
            HddsError::HddsInvalidArgument
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, a.as_ptr()),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, a.as_ptr()),
            HddsError::HddsInvalidArgument
        );
        hdds_type_builder_destroy(builder);
    }
}

/// A keyed reader needs a descriptor with a key: no `@key` member, no reader.
#[test]
fn keyed_reader_from_a_descriptor_without_a_key_is_refused() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let p = hdds_participant_create(CString::new("kd_nokey").unwrap().as_ptr());
        assert!(!p.is_null());
        let name = CString::new("NoKeySample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        let a = CString::new("a").unwrap();
        assert_eq!(
            hdds_type_builder_add_field(builder, a.as_ptr(), 3),
            HddsError::HddsOk
        );
        let desc = hdds_type_builder_build(builder);
        assert!(!desc.is_null());
        let topic = CString::new("rt/check/kd_nokey").unwrap();
        let reader = hdds_reader_create_keyed_with_type(
            p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            std::ptr::null(),
        );
        assert!(
            reader.is_null(),
            "a descriptor with no key must not key a reader"
        );
        hdds_type_descriptor_destroy(desc);
    }
}

/// A descriptor with a key creates the keyed reader, announcing the
/// descriptor's own name when the caller gives no type name.
#[test]
fn keyed_reader_from_a_keyed_descriptor_is_created() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let p = hdds_participant_create(CString::new("kd_key").unwrap().as_ptr());
        assert!(!p.is_null());
        let name = CString::new("KeyedDescSample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        let a = CString::new("a").unwrap();
        assert_eq!(
            hdds_type_builder_add_field(builder, a.as_ptr(), 3),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, a.as_ptr()),
            HddsError::HddsOk
        );
        let desc = hdds_type_builder_build(builder);
        assert!(!desc.is_null());
        let topic = CString::new("rt/check/kd_key").unwrap();
        let reader = hdds_reader_create_keyed_with_type(
            p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            std::ptr::null(),
        );
        assert!(
            !reader.is_null(),
            "a keyed descriptor must create the reader"
        );
        hdds_reader_destroy(reader);
        hdds_type_descriptor_destroy(desc);
    }
}

/// The creation check, below the C ABI: a key of `long double` is a kind the
/// hasher refuses (the refusal names it); a `U32` key is the control.
#[test]
fn keyed_descriptor_refusal_names_a_key_kind_the_hasher_refuses() {
    use hdds::dynamic::{FieldDescriptor, PrimitiveKind, TypeDescriptor};
    use std::sync::Arc;

    let refused = Arc::new(TypeDescriptor::struct_type(
        "LongDoubleKey",
        vec![FieldDescriptor::new(
            "x",
            Arc::new(TypeDescriptor::primitive(
                "long_double",
                PrimitiveKind::LongDouble,
            )),
        )
        .with_key()],
    ));
    let reason = crate::key_ffi::keyed_descriptor_refusal(&refused)
        .expect("a long double key must be refused at creation");
    assert!(reason.contains("cannot be hashed"), "reason: {reason}");

    let covered = Arc::new(TypeDescriptor::struct_type(
        "U32Key",
        vec![FieldDescriptor::new(
            "x",
            Arc::new(TypeDescriptor::primitive("u32", PrimitiveKind::U32)),
        )
        .with_key()],
    ));
    assert_eq!(crate::key_ffi::keyed_descriptor_refusal(&covered), None);
}

/// Keyed rejections of a C keyed reader.
unsafe fn keyed_rejections(reader: *mut HddsDataReader) -> u64 {
    match &*reader.cast::<CReader>() {
        CReader::Keyed(data_reader) => data_reader.key_rejections(),
        CReader::Plain(_) => 0,
    }
}

/// the acknowledgement of an unextractable sample. A FINAL keyed
/// writer (encapsulation 0x0007) is read through an APPENDABLE description, so
/// every sample is refused at its key. Each refusal is counted once and
/// acknowledged (credited, nothing delivered): over 6 s on a reliable stream the
/// count must stay at the number of samples, not grow with the writer's repairs.
#[ignore = "invalid for the wire path: a writer and a reader of the same process share the local door (dds/reader/local_door.rs), which bypasses receive_writer; the wire cases are the Cyclone ones in this file"]
#[test]
fn refused_key_is_acknowledged_and_not_resent() {
    const SAMPLES: usize = 5;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("ack_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("ack_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());
        let topic = CString::new("rt/check/keyed_ack").unwrap();
        // Our writer omits PID_KEY_HASH on this topic (test switch): the reader must extract.
        hdds::test_support::omit_key_hash_for_tests::switch_on("rt/check/keyed_ack");

        // The description: one @key member (U8), APPENDABLE by default.
        let name = CString::new("AckSample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        let id = CString::new("id").unwrap();
        assert_eq!(
            hdds_type_builder_add_field(builder, id.as_ptr(), 1),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, id.as_ptr()),
            HddsError::HddsOk
        );
        let desc = hdds_type_builder_build(builder);
        assert!(!desc.is_null());

        // A FINAL keyed writer, reliable: its samples carry 0x0007.
        let type_name = CString::new("AckSample").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            0,
        );
        assert!(!writer.is_null(), "keyed writer");

        let rqos = crate::qos::hdds_qos_reliable();
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(
            !reader.is_null(),
            "keyed reader from the APPENDABLE description"
        );
        wait_matched(writer, reader);

        for round in 0..SAMPLES {
            let body = [1u8, round as u8];
            let payload = [1u8];
            let k = key(&payload);
            assert_eq!(
                hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                HddsError::HddsOk
            );
        }
        sleep(Duration::from_secs(2));
        let early = keyed_rejections(reader);
        sleep(Duration::from_secs(4));
        let late = keyed_rejections(reader);
        eprintln!("ACK-PIN rejections at 2 s {early}, at 6 s {late}, samples {SAMPLES}");
        assert_eq!(
            late, SAMPLES as u64,
            "every sample refused once: a count above {SAMPLES} means the writer resent what was acknowledged"
        );
        assert_eq!(
            early, late,
            "the count grew between 2 s and 6 s: repairs are not acknowledged"
        );
        hdds::test_support::omit_key_hash_for_tests::switch_off("rt/check/keyed_ack");
        assert!(
            drain(reader).is_empty(),
            "a refused sample must not be delivered"
        );
    }
}

/// Samples written by the case (a) writer, and the bound on its wait for their
/// acknowledgments (a red run times out there).
const ACK_SAMPLES: usize = 5;
const ACK_TIMEOUT_MS: u64 = 20_000;

/// The writer half of `keyed_refused_key_is_acknowledged_across_processes` (
/// case (a)): a FINAL keyed writer that omits PID_KEY_HASH on its topic, so the readers
/// take the key from the body. It waits, bounded, until every sample is acknowledged;
/// a sample never acknowledged makes this child panic (non-zero exit). Runs only when
/// the parent sets KEYED_ACK_CHILD.
#[test]
#[ignore = "child process of keyed_refused_key_is_acknowledged_across_processes: runs only when spawned by it"]
fn keyed_ack_writer_child() {
    if std::env::var_os("KEYED_ACK_CHILD").is_none() {
        return;
    }
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("ka_child").unwrap().as_ptr());
        assert!(!writer_p.is_null(), "child participant");
        hdds::test_support::omit_key_hash_for_tests::switch_on("rt/check/keyed_ack");
        let topic = CString::new("rt/check/keyed_ack").unwrap();
        let type_name = CString::new("AckSample").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            HDDS_EXTENSIBILITY_FINAL,
        );
        assert!(!writer.is_null(), "child writer");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut status: HddsPublicationMatchedStatus = Default::default();
            if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                && status.current_count >= 1
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child writer never matched"
            );
            sleep(Duration::from_millis(50));
        }
        for round in 0..ACK_SAMPLES {
            let body = [1u8, round as u8];
            let payload = [1u8];
            let k = key(&payload);
            assert_eq!(
                hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                HddsError::HddsOk
            );
        }
        // Every sample must be acknowledged (refused and credited counts). A refused
        // sample that is never credited is resent forever: this wait times out and
        // the child panics.
        let ack = hdds_writer_wait_for_acknowledgments(writer, ACK_TIMEOUT_MS);
        assert_eq!(
            ack,
            HddsError::HddsOk,
            "child writer: samples not acknowledged within {ACK_TIMEOUT_MS} ms"
        );
        hdds::test_support::omit_key_hash_for_tests::switch_off("rt/check/keyed_ack");
    }
}

/// case (a), on the wire: a child FINAL keyed writer omits PID_KEY_HASH, and
/// this APPENDABLE keyed reader takes each key from the body, so every sample is
/// refused at its key. Each refusal must be credited (acknowledged, not resent):
/// the child's bounded wait for acknowledgments must succeed, the key rejections
/// must equal the number of samples, and no sample is delivered (nothing is filed
/// under an instance). Without the key credit the writer resends and the child times out.
#[test]
fn keyed_refused_key_is_acknowledged_across_processes() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("ka_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let topic = CString::new("rt/check/keyed_ack").unwrap();
        // The description: one @key member (U8), APPENDABLE by default.
        let name = CString::new("AckSample").unwrap();
        let builder = hdds_type_builder_new(name.as_ptr());
        let id = CString::new("id").unwrap();
        assert_eq!(
            hdds_type_builder_add_field(builder, id.as_ptr(), 1),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_type_builder_mark_key(builder, id.as_ptr()),
            HddsError::HddsOk
        );
        let desc = hdds_type_builder_build(builder);
        assert!(!desc.is_null());
        let rqos = crate::qos::hdds_qos_reliable();
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(
            !reader.is_null(),
            "keyed reader from the APPENDABLE description"
        );
        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "keyed_reader_tests::keyed_ack_writer_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("KEYED_ACK_CHILD", "1")
            .env("HDDS_DOMAIN_ID", lease.id().to_string())
            .env("HDDS_INTERFACE", "127.0.0.1")
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn the acknowledgment child");
        let matched = wait_reader_matched(reader);
        let status = child.wait().expect("wait for the child writer");
        assert!(
            status.success(),
            "the child writer did not get every sample acknowledged: {status}"
        );
        let refused = keyed_rejections(reader);
        let delivered = drain(reader);
        let mut lost: crate::listener::HddsSampleLostStatus = Default::default();
        assert_eq!(
            crate::status_ffi::hdds_reader_get_sample_lost_status(reader, &mut lost),
            HddsError::HddsOk
        );
        eprintln!(
            "ACK-XPROC-PIN matched {matched}, rejections {refused}, lost {}, delivered {delivered:?}",
            lost.total_count
        );
        assert!(matched >= 1, "the child writer never matched the reader");
        assert_eq!(
            refused, ACK_SAMPLES as u64,
            "every sample refused once: a larger count means the writer resent a sample it was told was acknowledged"
        );
        // A sample refused at its key is received and never delivered: the
        // application learns of it through SAMPLE_LOST, once per sample, as for a
        // representation refusal.
        assert_eq!(
            lost.total_count, ACK_SAMPLES as u32,
            "each sample refused at its key is reported lost once"
        );
        assert!(
            delivered.is_empty(),
            "a refused sample must not be delivered: {delivered:?}"
        );
        hdds_reader_destroy(reader);
    }
}

/// the key hash of BLUE (the `key_plan` golden vector cac217c3...), the
/// instance a reader names BLUE by. Its serialized key, as a ShapeType key member
/// sequence: APPENDABLE DHEADER 9, length 5, "BLUE" and NUL; FINAL, the same
/// without the DHEADER.
const BLUE_HASH: [u8; 16] = [
    0xca, 0xc2, 0x17, 0xc3, 0x18, 0x36, 0x3f, 0x8e, 0xf1, 0x16, 0x0e, 0xee, 0xde, 0xf9, 0xe8, 0x86,
];
const BLUE_KEY: [u8; 13] = [0x09, 0, 0, 0, 0x05, 0, 0, 0, b'B', b'L', b'U', b'E', 0];
const BLUE_KEY_FINAL: [u8; 9] = [0x05, 0, 0, 0, b'B', b'L', b'U', b'E', 0];
/// RED's instance is never on the wire by hash in these cases (samples carry no
/// PID_KEY_HASH on their topic): the reader names it from the body.
const RED_HASH: [u8; 16] = [0x52; 16];
const RED_KEY: [u8; 8] = [0x04, 0, 0, 0, b'R', b'E', b'D', 0];
const RED_KEY_FINAL: [u8; 4] = [b'R', b'E', b'D', 0];
const ALIVE: u32 = HddsInstanceStateKind::HddsInstanceStateAlive as u32;
const NOT_ALIVE_DISPOSED: u32 = HddsInstanceStateKind::HddsInstanceStateNotAliveDisposed as u32;

fn dispose_topic(mode: &str) -> &'static str {
    match mode {
        "2" => "rt/check/dispose2",
        "3" => "rt/check/dispose3",
        "4" => "rt/check/dispose4",
        "5" => "rt/check/dispose5",
        other => panic!("unknown dispose case mode {other}"),
    }
}

fn serialized_key(raw: &[u8], hash: [u8; 16]) -> HddsSerializedKey {
    HddsSerializedKey {
        hash,
        protected_hash: hash,
        payload: raw.as_ptr(),
        payload_len: raw.len(),
        representation: 2,
    }
}

/// One sample or instance transition the reader holds: the color of a sample, its
/// instance handle and the instance state after it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    color: Option<String>,
    handle: [u8; 16],
    state: u32,
}

/// Take everything the reader holds, transitions included, with the instance of
/// each (`hdds_reader_take_w_condition`, any state).
unsafe fn take_with_states(reader: *mut HddsDataReader) -> Vec<Seen> {
    const ANY_SAMPLE: u32 = HddsSampleStateKind::HddsSampleStateAny as u32;
    const ANY_VIEW: u32 = HddsViewStateKind::HddsViewStateAny as u32;
    const ANY_INSTANCE: u32 = HddsInstanceStateKind::HddsInstanceStateAny as u32;
    let cond = hdds_create_read_condition(reader, ANY_SAMPLE, ANY_VIEW, ANY_INSTANCE);
    assert!(!cond.is_null(), "read condition");
    let mut out = Vec::new();
    for _ in 0..256 {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        let mut info: HddsSampleInfo = std::mem::zeroed();
        if hdds_reader_take_w_condition(
            reader,
            cond,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            &mut len,
            &mut info,
        ) != HddsError::HddsOk
        {
            break;
        }
        let color = if info.valid_data && len >= 8 {
            let color_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            (color_len >= 1 && 8 + color_len - 1 <= len)
                .then(|| String::from_utf8_lossy(&buf[8..8 + color_len - 1]).into_owned())
        } else {
            None
        };
        out.push(Seen {
            color,
            handle: info.instance_handle,
            state: info.instance_state,
        });
    }
    hdds_read_condition_delete(cond);
    out
}

/// The last state of the instance `handle`, if the reader holds any of it.
fn last_state(states: &[Seen], handle: [u8; 16]) -> Option<u32> {
    states
        .iter()
        .rev()
        .find(|s| s.handle == handle)
        .map(|s| s.state)
}

/// The writer half of the cases (a child process, `KEYED_DISPOSE_CHILD`):
/// a ShapeType keyed writer writes BLUE then RED, and disposes BLUE. Mode "2": the
/// samples and the dispose carry no PID_KEY_HASH (the dispose is named by its key
/// alone). Mode "3": only the samples carry none, the dispose keeps its PID.
/// Mode "4": a FINAL writer, whose samples and key-only dispose an APPENDABLE reader
/// refuses (encapsulation class mismatch). Every change must be acknowledged: the
/// bounded wait panics otherwise (non-zero exit).
#[test]
#[ignore = "child process of the keyed_dispose_* cases: runs only when spawned by them"]
fn keyed_dispose_writer_child() {
    let Ok(mode) = std::env::var("KEYED_DISPOSE_CHILD") else {
        return;
    };
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let topic_name = dispose_topic(&mode);
    let (extensibility, blue_raw, red_raw, key_only) = match mode.as_str() {
        "4" => (
            HDDS_EXTENSIBILITY_FINAL,
            &BLUE_KEY_FINAL[..],
            &RED_KEY_FINAL[..],
            true,
        ),
        "2" => (
            HDDS_EXTENSIBILITY_APPENDABLE,
            &BLUE_KEY[..],
            &RED_KEY[..],
            true,
        ),
        _ => (
            HDDS_EXTENSIBILITY_APPENDABLE,
            &BLUE_KEY[..],
            &RED_KEY[..],
            false,
        ),
    };
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kd_child").unwrap().as_ptr());
        assert!(!writer_p.is_null(), "child participant");
        // Samples carry no PID_KEY_HASH on this topic: readers take the key from the body.
        hdds::test_support::omit_key_hash_for_tests::switch_on(topic_name);
        if key_only {
            hdds::test_support::omit_key_hash_for_tests::switch_on_key_only(topic_name);
        }
        let topic = CString::new(topic_name).unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let wqos = dispose_case_qos(&mode);
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            extensibility,
        );
        assert!(!writer.is_null(), "child writer");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut status: HddsPublicationMatchedStatus = Default::default();
            if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                && status.current_count >= 1
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child writer never matched"
            );
            sleep(Duration::from_millis(50));
        }
        let blue_body = appendable_shape_body("BLUE", 0);
        let red_body = appendable_shape_body("RED", 1);
        let blue = serialized_key(blue_raw, BLUE_HASH);
        let red = serialized_key(red_raw, RED_HASH);
        assert_eq!(
            hdds_writer_write_keyed(
                writer,
                blue_body.as_ptr().cast::<c_void>(),
                blue_body.len(),
                &blue
            ),
            HddsError::HddsOk
        );
        assert_eq!(
            hdds_writer_write_keyed(
                writer,
                red_body.as_ptr().cast::<c_void>(),
                red_body.len(),
                &red
            ),
            HddsError::HddsOk
        );
        // Mode "5": the dispose carries its key as XCDR1, a representation the
        // reader does not accept (the samples before it are XCDR2).
        if mode == "5" {
            hdds::test_support::xcdr1_samples_for_tests::switch_on_lifecycle(topic_name);
        }
        // The dispose of BLUE: its key payload is the instance's serialized key.
        assert_eq!(
            hdds_writer_dispose_keyed(
                writer,
                blue_body.as_ptr().cast::<c_void>(),
                blue_body.len(),
                &blue
            ),
            HddsError::HddsOk
        );
        let ack = hdds_writer_wait_for_acknowledgments(writer, ACK_TIMEOUT_MS);
        assert_eq!(
            ack,
            HddsError::HddsOk,
            "child writer: changes not acknowledged within {ACK_TIMEOUT_MS} ms"
        );
        if mode == "5" {
            let sent = hdds::test_support::xcdr1_samples_for_tests::lifecycle_sent();
            eprintln!("DISPOSE-CASE-5 child: lifecycle changes sent as XCDR1 {sent}");
            assert!(sent >= 1, "the dispose was not sent as XCDR1");
        }
        hdds::test_support::omit_key_hash_for_tests::switch_off(topic_name);
        hdds::test_support::omit_key_hash_for_tests::switch_off_key_only(topic_name);
        hdds::test_support::xcdr1_samples_for_tests::switch_off_lifecycle(topic_name);
    }
}

/// The QoS of both sides of a dispose case: reliable, and for mode "5" XCDR2 only.
unsafe fn dispose_case_qos(mode: &str) -> *mut HddsQoS {
    let qos = crate::qos::hdds_qos_reliable();
    if mode == "5" {
        let ids: [i16; 1] = [2];
        assert_eq!(
            crate::qos::hdds_qos_set_data_representation(qos, ids.as_ptr(), 1),
            HddsError::HddsOk
        );
    }
    qos
}

/// One case, parent side: a reader from the ShapeType description
/// (APPENDABLE), the child writer of `mode`, and what the reader holds afterwards.
struct DisposePin {
    matched: u32,
    status: std::process::ExitStatus,
    rejections: u64,
    states: Vec<Seen>,
}

unsafe fn run_dispose_pin(mode: &str, domain_id: u32) -> DisposePin {
    let reader_p = hdds_participant_create(CString::new("kd_parent").unwrap().as_ptr());
    assert!(!reader_p.is_null(), "parent participant");
    let topic = CString::new(dispose_topic(mode)).unwrap();
    let desc = shape_description(None);
    assert!(!desc.is_null(), "ShapeType description");
    let rqos = dispose_case_qos(mode);
    let reader = hdds_reader_create_keyed_with_type(
        reader_p,
        topic.as_ptr(),
        std::ptr::null(),
        desc,
        rqos as *const HddsQoS,
    );
    assert!(
        !reader.is_null(),
        "keyed reader from the APPENDABLE description"
    );
    let exe = std::env::current_exe().expect("the test binary");
    let mut child = std::process::Command::new(exe)
        .args([
            "keyed_reader_tests::keyed_dispose_writer_child",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("KEYED_DISPOSE_CHILD", mode)
        .env("HDDS_DOMAIN_ID", domain_id.to_string())
        .env("HDDS_INTERFACE", "127.0.0.1")
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("spawn the dispose child");
    let matched = wait_reader_matched(reader);
    let status = child.wait().expect("wait for the child writer");
    let rejections = keyed_rejections(reader);
    let states = take_with_states(reader);
    hdds_reader_destroy(reader);
    DisposePin {
        matched,
        status,
        rejections,
        states,
    }
}

/// case (2), on the wire: a dispose without PID_KEY_HASH (and samples
/// without it) names its instance from the serialized key. BLUE ends NOT_ALIVE
/// (DISPOSED), RED stays ALIVE, nothing is refused. Without the key-only extractor
/// the dispose names no instance: it is not acknowledged and the child times out.
#[test]
fn keyed_dispose_without_pid_names_its_instance_from_the_key() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    let case = unsafe { run_dispose_pin("2", lease.id()) };
    eprintln!(
        "DISPOSE-CASE-2 matched {}, child {}, rejections {}, states {:?}",
        case.matched, case.status, case.rejections, case.states
    );
    assert!(
        case.matched >= 1,
        "the child writer never matched the reader"
    );
    assert!(
        case.status.success(),
        "the child writer did not get every change acknowledged: {}",
        case.status
    );
    assert_eq!(
        case.rejections, 0,
        "every change names its instance: none refused"
    );
    assert_eq!(
        last_state(&case.states, BLUE_HASH),
        Some(NOT_ALIVE_DISPOSED),
        "the dispose without PID_KEY_HASH is applied to BLUE's instance"
    );
    let red = case
        .states
        .iter()
        .find(|s| s.color.as_deref() == Some("RED"))
        .map(|s| s.handle)
        .expect("RED is delivered");
    assert_eq!(
        last_state(&case.states, red),
        Some(ALIVE),
        "RED stays ALIVE"
    );
}

/// case (3), identity across both paths: the samples carry no PID_KEY_HASH
/// (the body names their instances), the dispose keeps its PID. Both must land on
/// ONE instance per key: two instances in all (BLUE disposed, RED alive), not three.
#[test]
fn keyed_dispose_with_pid_and_samples_without_share_one_instance() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    let case = unsafe { run_dispose_pin("3", lease.id()) };
    eprintln!(
        "DISPOSE-CASE-3 matched {}, child {}, rejections {}, states {:?}",
        case.matched, case.status, case.rejections, case.states
    );
    assert!(
        case.matched >= 1,
        "the child writer never matched the reader"
    );
    assert!(
        case.status.success(),
        "the child writer did not get every change acknowledged: {}",
        case.status
    );
    assert_eq!(case.rejections, 0, "no change is refused");
    let handles: std::collections::BTreeSet<[u8; 16]> =
        case.states.iter().map(|s| s.handle).collect();
    assert_eq!(
        handles.len(),
        2,
        "one instance for BLUE on both paths, one for RED: {handles:?}"
    );
    assert_eq!(
        last_state(&case.states, BLUE_HASH),
        Some(NOT_ALIVE_DISPOSED),
        "the dispose lands on the instance the samples named"
    );
}

/// A lifecycle change and the representation gate: both sides accept XCDR2 only,
/// the samples of BLUE and RED are XCDR2, and the dispose of BLUE (with its
/// PID_KEY_HASH) carries its key as XCDR1. A sample in that representation is
/// refused at the gate; this records what the reader does with the dispose.
#[test]
fn keyed_dispose_in_a_refused_representation() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    let case = unsafe { run_dispose_pin("5", lease.id()) };
    eprintln!(
        "DISPOSE-CASE-5 matched {}, child {}, rejections {}, states {:?}",
        case.matched, case.status, case.rejections, case.states
    );
    assert!(
        case.matched >= 1,
        "the child writer never matched the reader"
    );
    assert!(
        case.status.success(),
        "the child writer did not get every change acknowledged: {}",
        case.status
    );
    // Recorded behaviour, not a requirement: the lifecycle change does not go
    // through the representation gate, so the dispose is applied and nothing
    // is refused. A change to that rule changes this pin.
    assert_eq!(case.rejections, 0, "no change refused at its key");
    assert_eq!(
        last_state(&case.states, BLUE_HASH),
        Some(NOT_ALIVE_DISPOSED),
        "the dispose with an XCDR1 key is applied to BLUE"
    );
}

/// case (4): a refused key-only change is acknowledged. A FINAL writer's
/// samples and key-only dispose reach an APPENDABLE reader: each is refused at its
/// encapsulation class (counted), nothing is named or delivered, and the writer's
/// bounded wait for acknowledgments succeeds. Without the credit the child times out.
#[test]
fn keyed_refused_dispose_is_acknowledged_and_counted() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    let case = unsafe { run_dispose_pin("4", lease.id()) };
    eprintln!(
        "DISPOSE-CASE-4 matched {}, child {}, rejections {}, states {:?}",
        case.matched, case.status, case.rejections, case.states
    );
    assert!(
        case.matched >= 1,
        "the child writer never matched the reader"
    );
    assert!(
        case.status.success(),
        "the child writer did not get every change acknowledged: {}",
        case.status
    );
    assert_eq!(
        case.rejections, 3,
        "two samples and the dispose refused once each (a larger count means a resend)"
    );
    assert!(
        case.states.is_empty(),
        "nothing is named or delivered: {:?}",
        case.states
    );
}

/// ShapeType as a C description: `@key string color`, then three i32. `extensibility`
/// None keeps the default (APPENDABLE).
unsafe fn shape_description(extensibility: Option<u32>) -> *mut HddsTypeDescriptor {
    let name = CString::new("ShapeType").unwrap();
    let builder = hdds_type_builder_new(name.as_ptr());
    let color = CString::new("color").unwrap();
    assert_eq!(
        hdds_type_builder_add_string_field(builder, color.as_ptr()),
        HddsError::HddsOk
    );
    for field in ["x", "y", "shapesize"] {
        let c = CString::new(field).unwrap();
        // Kind 7 is I32 (dynamic_ffi.rs to_primitive_kind).
        assert_eq!(
            hdds_type_builder_add_field(builder, c.as_ptr(), 7),
            HddsError::HddsOk
        );
    }
    assert_eq!(
        hdds_type_builder_mark_key(builder, color.as_ptr()),
        HddsError::HddsOk
    );
    if let Some(extensibility) = extensibility {
        assert_eq!(
            hdds_type_builder_set_extensibility(builder, extensibility),
            HddsError::HddsOk
        );
    }
    hdds_type_builder_build(builder)
}

/// Waits up to 30 s for the reader to match a writer; returns the matched count.
unsafe fn wait_reader_matched(reader: *mut HddsDataReader) -> u32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let mut status: HddsSubscriptionMatchedStatus = Default::default();
        assert_eq!(
            hdds_reader_get_subscription_matched_status(reader, &mut status),
            HddsError::HddsOk
        );
        if status.current_count >= 1 || std::time::Instant::now() >= deadline {
            return status.current_count;
        }
        sleep(Duration::from_millis(50));
    }
}

/// Takes every sample and collects the color of each body. A ShapeType body
/// (APPENDABLE XCDR2 LE) is DHEADER, then the color: length (counting the NUL), chars.
unsafe fn take_colors(reader: *mut HddsDataReader, into: &mut std::collections::BTreeSet<String>) {
    let mut buf = [0u8; 256];
    loop {
        let mut len = 0usize;
        let status = hdds_reader_take(
            reader,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            &mut len,
        );
        if status != HddsError::HddsOk || len < 8 {
            break;
        }
        let color_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        if color_len >= 1 && 8 + color_len - 1 <= len {
            into.insert(String::from_utf8_lossy(&buf[8..8 + color_len - 1]).into_owned());
        }
    }
}

/// Starts a Cyclone 11.0.1 ShapeType publisher (no PID_KEY_HASH on its DATA: the
/// green capture has 0 of 181) on `domain`, `iterations` samples at 33 ms.
fn cyclone_publisher(
    shape_main: &std::ffi::OsStr,
    domain: u32,
    color: &str,
    iterations: u32,
) -> std::process::Child {
    std::process::Command::new(shape_main)
        .args([
            "-P",
            "-t",
            "Square",
            "-c",
            color,
            "-x",
            "2",
            "--write-period",
            "33",
        ])
        .args([
            "-d",
            &domain.to_string(),
            "--num-iterations",
            &iterations.to_string(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn Cyclone shape_main")
}

/// two Cyclone publishers (BLUE, RED) send bodies with no
/// PID_KEY_HASH. Read through an APPENDABLE ShapeType description keyed by color,
/// the reader must extract each color as its own instance (KEEP_LAST 1): both
/// colors delivered, nothing refused. With no extraction both would land in the
/// nil instance and only one color would survive.
#[test]
#[ignore = "needs CYCLONE_SHAPE_MAIN=<eclipse_cyclone-11.0.1_shape_main_linux> and a private netns (unshare -rn); run with --ignored"]
fn cyclone_bodies_without_pid_are_keyed_by_their_colors() {
    let shape_main = std::env::var_os("CYCLONE_SHAPE_MAIN").expect("CYCLONE_SHAPE_MAIN is not set");
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let reader_p = hdds_participant_create(CString::new("cy_p1").unwrap().as_ptr());
        assert!(!reader_p.is_null());
        let desc = shape_description(None);
        assert!(!desc.is_null());
        let topic = CString::new("Square").unwrap();
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(
            !reader.is_null(),
            "keyed reader from the APPENDABLE description"
        );

        let mut blue = cyclone_publisher(&shape_main, lease.id(), "BLUE", 600);
        let mut red = cyclone_publisher(&shape_main, lease.id(), "RED", 600);
        assert!(
            wait_reader_matched(reader) >= 1,
            "the Cyclone publishers never matched"
        );

        let mut colors = std::collections::BTreeSet::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline && colors.len() < 2 {
            sleep(Duration::from_millis(50));
            take_colors(reader, &mut colors);
        }
        let rejected = keyed_rejections(reader);
        let _ = blue.kill();
        let _ = red.kill();
        let _ = blue.wait();
        let _ = red.wait();
        eprintln!("CYCLONE-case one colors {colors:?}, rejections {rejected}");
        assert_eq!(rejected, 0, "no body may be refused on the key path");
        assert!(
            colors.contains("BLUE") && colors.contains("RED"),
            "both instances must be delivered, got {colors:?}"
        );
        hdds_reader_destroy(reader);
        hdds_type_descriptor_destroy(desc);
    }
}

/// (the acknowledgement): a FINAL description against
/// Cyclone's APPENDABLE bodies refuses every sample on the extensibility check.
/// The Cyclone publisher is reliable and finite (30 samples). An acknowledged
/// refusal is never repeated: the count must be the same at 5 s and at 10 s,
/// and above zero. Repairs of unacknowledged samples would raise it.
#[test]
#[ignore = "needs CYCLONE_SHAPE_MAIN=<eclipse_cyclone-11.0.1_shape_main_linux> and a private netns (unshare -rn); run with --ignored"]
fn cyclone_refused_samples_are_acknowledged_and_not_resent() {
    let shape_main = std::env::var_os("CYCLONE_SHAPE_MAIN").expect("CYCLONE_SHAPE_MAIN is not set");
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let reader_p = hdds_participant_create(CString::new("cy_p2").unwrap().as_ptr());
        assert!(!reader_p.is_null());
        let desc = shape_description(Some(crate::HDDS_EXTENSIBILITY_FINAL));
        assert!(!desc.is_null());
        let topic = CString::new("Square").unwrap();
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "keyed reader from the FINAL description");

        let mut blue = cyclone_publisher(&shape_main, lease.id(), "BLUE", 30);
        assert!(
            wait_reader_matched(reader) >= 1,
            "the Cyclone publisher never matched"
        );
        sleep(Duration::from_secs(5));
        let at_5 = keyed_rejections(reader);
        sleep(Duration::from_secs(5));
        let at_10 = keyed_rejections(reader);
        let mut colors = std::collections::BTreeSet::new();
        take_colors(reader, &mut colors);
        let _ = blue.kill();
        let _ = blue.wait();
        eprintln!(
            "CYCLONE-case two rejections at 5 s {at_5}, at 10 s {at_10}, colors delivered {colors:?}"
        );
        assert!(at_5 > 0, "no sample reached the key path: {at_5}");
        assert_eq!(
            at_5, at_10,
            "the count grew after the writer finished: acknowledged refusals were resent"
        );
        assert!(
            colors.is_empty(),
            "a refused sample must not be delivered: {colors:?}"
        );
        hdds_reader_destroy(reader);
        hdds_type_descriptor_destroy(desc);
    }
}

/// A ShapeType body, APPENDABLE XCDR2 LE, written by hand: DHEADER (the length of
/// what follows), the color (length counting the NUL, characters, NUL), padding to
/// 4, then x, y, shapesize as i32.
fn appendable_shape_body(color: &str, x: i32) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend_from_slice(&((color.len() as u32) + 1).to_le_bytes());
    rest.extend_from_slice(color.as_bytes());
    rest.push(0);
    while rest.len() % 4 != 0 {
        rest.push(0);
    }
    rest.extend_from_slice(&x.to_le_bytes());
    rest.extend_from_slice(&0i32.to_le_bytes());
    rest.extend_from_slice(&20i32.to_le_bytes());
    let mut body = (rest.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(&rest);
    body
}

/// in process: our keyed writer omits PID_KEY_HASH on this topic (the
/// test switch), so the reader takes each color's key from the body. Two colors
/// over ten rounds, KEEP_LAST 1: both colors delivered, nothing refused.
#[ignore = "invalid for the wire path: a writer and a reader of the same process share the local door (dds/reader/local_door.rs), which bypasses receive_writer; the wire cases are the Cyclone ones in this file"]
#[test]
fn keyed_colors_without_pid_are_each_an_instance() {
    const ROUNDS: i32 = 10;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kc_writer").unwrap().as_ptr());
        let reader_p = hdds_participant_create(CString::new("kc_reader").unwrap().as_ptr());
        assert!(!writer_p.is_null() && !reader_p.is_null());
        let topic = CString::new("rt/check/keyed_colors").unwrap();
        hdds::test_support::omit_key_hash_for_tests::switch_on("rt/check/keyed_colors");

        let type_name = CString::new("ShapeType").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            HDDS_EXTENSIBILITY_APPENDABLE,
        );
        assert!(!writer.is_null(), "keyed APPENDABLE writer");

        let desc = shape_description(None);
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(
            !reader.is_null(),
            "keyed reader from the APPENDABLE description"
        );
        wait_matched(writer, reader);

        let mut colors = std::collections::BTreeSet::new();
        for round in 0..ROUNDS {
            for color in ["BLUE", "RED"] {
                let body = appendable_shape_body(color, round);
                let k = key(color.as_bytes());
                assert_eq!(
                    hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                    HddsError::HddsOk
                );
            }
            sleep(Duration::from_millis(20));
            take_colors(reader, &mut colors);
        }
        sleep(Duration::from_millis(300));
        take_colors(reader, &mut colors);
        let rejected = keyed_rejections(reader);
        hdds::test_support::omit_key_hash_for_tests::switch_off("rt/check/keyed_colors");
        eprintln!("KEYED-COLORS colors {colors:?}, rejections {rejected}");
        assert_eq!(rejected, 0, "no body may be refused on the key path");
        assert!(
            colors.contains("BLUE") && colors.contains("RED"),
            "both colors must be instances, got {colors:?}"
        );
        hdds_reader_destroy(reader);
        hdds_type_descriptor_destroy(desc);
    }
}

/// The writer half of `keyed_colors_wire_across_processes`, run as a child process
/// (the same test binary, filtered to this test). It only acts when the parent
/// sets KEYED_COLORS_CHILD: in its own process, so its omit switch never reaches
/// the parent's reader.
#[test]
#[ignore = "child process of keyed_colors_wire_across_processes: runs only when spawned by it"]
fn keyed_colors_writer_child() {
    if std::env::var_os("KEYED_COLORS_CHILD").is_none() {
        return;
    }
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kcw_child").unwrap().as_ptr());
        assert!(!writer_p.is_null(), "child participant");
        hdds::test_support::omit_key_hash_for_tests::switch_on("rt/check/keyed_wire");
        let topic = CString::new("rt/check/keyed_wire").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            HDDS_EXTENSIBILITY_APPENDABLE,
        );
        assert!(!writer.is_null(), "child writer");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut status: HddsPublicationMatchedStatus = Default::default();
            if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                && status.current_count >= 1
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child writer never matched"
            );
            sleep(Duration::from_millis(50));
        }
        for round in 0..10 {
            for color in ["BLUE", "RED"] {
                let body = appendable_shape_body(color, round);
                let k = key(color.as_bytes());
                assert_eq!(
                    hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                    HddsError::HddsOk
                );
            }
            sleep(Duration::from_millis(20));
        }
        // Stay up so the reader takes the last samples before this process exits.
        sleep(Duration::from_secs(3));
        hdds::test_support::omit_key_hash_for_tests::switch_off("rt/check/keyed_wire");
    }
}

/// the wire path with no Cyclone and no local door: the writer is a
/// child process whose DATA carry no PID_KEY_HASH (the child's test switch). The
/// reader here, through a description, must take each color from the body: both
/// colors delivered, nothing refused. The case is deterministic and runs anywhere
/// the test binary runs.
#[test]
fn keyed_colors_wire_across_processes() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("kcw_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let topic = CString::new("rt/check/keyed_wire").unwrap();
        let desc = shape_description(None);
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed_with_type(
            reader_p,
            topic.as_ptr(),
            std::ptr::null(),
            desc,
            rqos as *const HddsQoS,
        );
        assert!(
            !reader.is_null(),
            "keyed reader from the APPENDABLE description"
        );

        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "keyed_reader_tests::keyed_colors_writer_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("KEYED_COLORS_CHILD", "1")
            .env("HDDS_DOMAIN_ID", lease.id().to_string())
            .env("HDDS_INTERFACE", "127.0.0.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the writer child");

        let matched = wait_reader_matched(reader);
        let mut colors = std::collections::BTreeSet::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline && colors.len() < 2 {
            sleep(Duration::from_millis(50));
            take_colors(reader, &mut colors);
        }
        let rejected = keyed_rejections(reader);
        let status = child.wait().expect("wait for the writer child");
        eprintln!("CHILD-WIRE matched {matched}, colors {colors:?}, rejections {rejected}, child {status}");
        assert!(matched >= 1, "the child writer never matched the reader");
        assert_eq!(rejected, 0, "no body may be refused on the key path");
        assert!(
            colors.contains("BLUE") && colors.contains("RED"),
            "both colors must be instances across processes, got {colors:?}"
        );
        hdds_reader_destroy(reader);
        hdds_type_descriptor_destroy(desc);
    }
}

/// Mutation check for `keyed_colors_wire_across_processes`: the same child writer,
/// but the parent reader is created with NO description (`hdds_reader_create_keyed`,
/// so no key extractor), announcing the same type name. Without PID_KEY_HASH the
/// samples fall in one nil instance; KEEP_LAST 1 keeps one color only. Expected to
/// FAIL: this shows the green case above depends on the extraction.
#[test]
#[ignore = "mutation check: MUST fail (no description, one nil instance); run with --ignored"]
fn keyed_colors_wire_without_description_is_red() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("kcw_mut").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let topic = CString::new("rt/check/keyed_wire").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        // No description: a plain keyed reader, no key extractor.
        let reader = hdds_reader_create_keyed(
            reader_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "plain keyed reader");

        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "keyed_reader_tests::keyed_colors_writer_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("KEYED_COLORS_CHILD", "1")
            .env("HDDS_DOMAIN_ID", lease.id().to_string())
            .env("HDDS_INTERFACE", "127.0.0.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the writer child");

        let matched = wait_reader_matched(reader);
        let mut colors = std::collections::BTreeSet::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline && colors.len() < 2 {
            sleep(Duration::from_millis(50));
            take_colors(reader, &mut colors);
        }
        let _ = child.wait();
        eprintln!("MUTATION-NO-DESCRIPTION matched {matched}, colors {colors:?}");
        assert!(
            colors.contains("BLUE") && colors.contains("RED"),
            "without a description both colors collapse into one instance, got {colors:?}"
        );
        hdds_reader_destroy(reader);
    }
}

/// The writer half of `keyed_xcdr1_samples_are_refused_at_the_representation_gate`:
/// a child process whose keyed writer announces XCDR2 and sends XCDR1 samples (the
/// test switch). Runs only when the parent sets KEYED_REPR_CHILD.
#[test]
#[ignore = "child process of keyed_xcdr1_samples_are_refused_at_the_representation_gate: runs only when spawned by it"]
fn keyed_repr_writer_child() {
    if std::env::var_os("KEYED_REPR_CHILD").is_none() {
        return;
    }
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kr_child").unwrap().as_ptr());
        assert!(!writer_p.is_null(), "child participant");
        hdds::test_support::xcdr1_samples_for_tests::switch_on("rt/check/repr");
        let topic = CString::new("rt/check/repr").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        // Announce XCDR2 only (representation id 2), while the switch sends XCDR1
        // bodies: announcing XCDR1 would be refused at the match (cdr_negotiation.rs),
        // before any sample. This is the case the per-sample gate exists for.
        let announced: [i16; 1] = [2];
        assert_eq!(
            crate::qos::hdds_qos_set_data_representation(wqos, announced.as_ptr(), 1),
            HddsError::HddsOk
        );
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            HDDS_EXTENSIBILITY_APPENDABLE,
        );
        assert!(!writer.is_null(), "child writer");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut status: HddsPublicationMatchedStatus = Default::default();
            if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                && status.current_count >= 1
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child writer never matched"
            );
            sleep(Duration::from_millis(50));
        }
        for round in 0..10 {
            let body = appendable_shape_body("BLUE", round);
            let k = key(b"BLUE");
            assert_eq!(
                hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                HddsError::HddsOk
            );
            sleep(Duration::from_millis(33));
        }
        sleep(Duration::from_secs(3));
        hdds::test_support::xcdr1_samples_for_tests::switch_off("rt/check/repr");
    }
}

/// on the representation gate: a child writer announces
/// XCDR2 and sends XCDR1 samples; this reader accepts XCDR2 only. Every
/// sample must be refused at the representation gate (none delivered). The
/// acknowledgement is measured on the wire by case-data-repr.sh.
#[test]
fn keyed_xcdr1_samples_are_refused_at_the_representation_gate() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("kr_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let topic = CString::new("rt/check/repr").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let accepted: [i16; 1] = [2];
        assert_eq!(
            crate::qos::hdds_qos_set_data_representation(rqos, accepted.as_ptr(), 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed(
            reader_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "reader accepting XCDR2 only");
        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "keyed_reader_tests::keyed_repr_writer_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("KEYED_REPR_CHILD", "1")
            .env("HDDS_DOMAIN_ID", lease.id().to_string())
            .env("HDDS_INTERFACE", "127.0.0.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the representation child");
        let matched = wait_reader_matched(reader);
        sleep(Duration::from_secs(5));
        let mut colors = std::collections::BTreeSet::new();
        take_colors(reader, &mut colors);
        let _ = child.wait();
        eprintln!("REPR-PIN matched {matched}, delivered {colors:?}");
        assert!(
            matched >= 1,
            "the child writer never matched the XCDR2-only reader"
        );
        assert!(
            colors.is_empty(),
            "a representation-refused sample must not be delivered: {colors:?}"
        );
        hdds_reader_destroy(reader);
    }
}

/// The writer half of `keyed_middle_refusal_waits_for_the_predecessor`: announces
/// XCDR2 and sends XCDR1 from sequence 2 on (the test switch), so sample 1 is
/// accepted and samples 2..10 are refused at the representation gate. Runs only
/// when the parent sets KEYED_GAP_CHILD.
#[test]
#[ignore = "child process of keyed_middle_refusal_waits_for_the_predecessor: runs only when spawned by it"]
fn keyed_gap_writer_child() {
    if std::env::var_os("KEYED_GAP_CHILD").is_none() {
        return;
    }
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    unsafe {
        let writer_p = hdds_participant_create(CString::new("kg_child").unwrap().as_ptr());
        assert!(!writer_p.is_null(), "child participant");
        hdds::test_support::xcdr1_samples_for_tests::switch_on_from("rt/check/gap", 2);
        let topic = CString::new("rt/check/gap").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let wqos = crate::qos::hdds_qos_reliable();
        let announced: [i16; 1] = [2];
        assert_eq!(
            crate::qos::hdds_qos_set_data_representation(wqos, announced.as_ptr(), 1),
            HddsError::HddsOk
        );
        let writer = hdds_writer_create_keyed(
            writer_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            wqos as *const HddsQoS,
            HDDS_EXTENSIBILITY_APPENDABLE,
        );
        assert!(!writer.is_null(), "child writer");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let mut status: HddsPublicationMatchedStatus = Default::default();
            if hdds_writer_get_publication_matched_status(writer, &mut status) == HddsError::HddsOk
                && status.current_count >= 1
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "child writer never matched"
            );
            sleep(Duration::from_millis(50));
        }
        for round in 0..10 {
            let body = appendable_shape_body("BLUE", round);
            let k = key(b"BLUE");
            assert_eq!(
                hdds_writer_write_keyed(writer, body.as_ptr().cast::<c_void>(), body.len(), &k),
                HddsError::HddsOk
            );
            sleep(Duration::from_millis(33));
        }
        sleep(Duration::from_secs(3));
        hdds::test_support::xcdr1_samples_for_tests::switch_off("rt/check/gap");
    }
}

/// sample 1 is lost on arrival, so samples 2..10
/// reach the reader while their predecessor is missing. Samples 2..10 are
/// refused at the representation gate. The acknowledgement base must not pass
/// sample 1 while it is missing (measured on the wire by case-gap-ack.sh); sample 1
/// is then repaired and delivered, and only it.
#[test]
fn keyed_middle_refusal_waits_for_the_predecessor() {
    let _domain_lock = crate::TEST_DOMAIN_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lease = domain();
    use_domain(lease.id());
    std::env::set_var("HDDS_INTERFACE", "127.0.0.1");
    unsafe {
        let reader_p = hdds_participant_create(CString::new("kg_parent").unwrap().as_ptr());
        assert!(!reader_p.is_null(), "parent participant");
        let topic = CString::new("rt/check/gap").unwrap();
        let type_name = CString::new("ShapeType").unwrap();
        let rqos = crate::qos::hdds_qos_reliable();
        assert_eq!(
            crate::qos::hdds_qos_set_history_depth(rqos, 1),
            HddsError::HddsOk
        );
        let accepted: [i16; 1] = [2];
        assert_eq!(
            crate::qos::hdds_qos_set_data_representation(rqos, accepted.as_ptr(), 1),
            HddsError::HddsOk
        );
        let reader = hdds_reader_create_keyed(
            reader_p,
            topic.as_ptr(),
            type_name.as_ptr(),
            rqos as *const HddsQoS,
        );
        assert!(!reader.is_null(), "reader accepting XCDR2 only");
        // Lose the first arrival of sample 1: it is repaired after 2..10 were refused.
        hdds::test_support::inbound_loss_for_tests::drop_first_on("rt/check/gap", 1);
        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe)
            .args([
                "keyed_reader_tests::keyed_gap_writer_child",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .env("KEYED_GAP_CHILD", "1")
            .env("HDDS_DOMAIN_ID", lease.id().to_string())
            .env("HDDS_INTERFACE", "127.0.0.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the gap child");
        let matched = wait_reader_matched(reader);
        // Repair is driven by the writer's HEARTBEAT: wait for it to run.
        sleep(Duration::from_secs(8));
        let mut colors = std::collections::BTreeSet::new();
        take_colors(reader, &mut colors);
        let _ = child.wait();
        eprintln!("GAP-PIN matched {matched}, delivered {colors:?}");
        assert!(matched >= 1, "the child writer never matched the reader");
        let expected: std::collections::BTreeSet<String> =
            ["BLUE".to_string()].into_iter().collect();
        assert_eq!(
            colors, expected,
            "only the repaired sample 1 may be delivered (2..10 are refused)"
        );
        hdds_reader_destroy(reader);
    }
}
