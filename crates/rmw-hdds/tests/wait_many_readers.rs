// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! One wait set holding many ready readers: a single wait reports every one of
//! them, with no error and no truncation.

use hdds_c::{HddsDataReader, HddsError};
use rmw_hdds::ffi::{
    rmw_hdds_context_create, rmw_hdds_context_create_reader, rmw_hdds_context_create_writer,
    rmw_hdds_context_destroy, rmw_hdds_context_publish_with_codec, rmw_hdds_waitset_attach_reader,
    rmw_hdds_waitset_create, rmw_hdds_waitset_destroy, rmw_hdds_waitset_wait,
};
use std::ffi::CString;
use std::os::raw::{c_char, c_void};
use std::ptr;

/// Readers on the wait set, all of them ready when the wait starts.
const READERS: usize = 300;
const TIMEOUT_NS: i64 = 5_000_000_000;
/// Codec kind of a ROS 2 `std_msgs/String` message.
const CODEC_STRING: u8 = 1;

/// Layout of the ROS 2 string the codec reads.
#[repr(C)]
struct RosString {
    data: *mut c_char,
    size: usize,
    capacity: usize,
}

#[test]
fn one_wait_reports_every_ready_reader_of_a_wait_set() {
    unsafe {
        let name = CString::new("rmw-wait-many-readers").unwrap();
        let mut ctx = ptr::null_mut();
        assert_eq!(
            rmw_hdds_context_create(name.as_ptr(), &mut ctx),
            HddsError::HddsOk
        );

        let topic = CString::new("rmw_wait_many_readers").unwrap();
        let mut ws = ptr::null_mut();
        assert_eq!(rmw_hdds_waitset_create(ctx, &mut ws), HddsError::HddsOk);

        let mut readers: Vec<*mut HddsDataReader> = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let mut reader = ptr::null_mut();
            assert_eq!(
                rmw_hdds_context_create_reader(ctx, topic.as_ptr(), &mut reader),
                HddsError::HddsOk
            );
            assert_eq!(
                rmw_hdds_waitset_attach_reader(ws, reader),
                HddsError::HddsOk
            );
            readers.push(reader);
        }

        let mut writer = ptr::null_mut();
        assert_eq!(
            rmw_hdds_context_create_writer(ctx, topic.as_ptr(), &mut writer),
            HddsError::HddsOk
        );
        let mut payload = *b"hello\0";
        let message = RosString {
            data: payload.as_mut_ptr().cast::<c_char>(),
            size: 5,
            capacity: 6,
        };
        assert_eq!(
            rmw_hdds_context_publish_with_codec(
                ctx,
                writer,
                CODEC_STRING,
                std::ptr::from_ref(&message).cast::<c_void>(),
            ),
            HddsError::HddsOk
        );

        let mut out: Vec<*mut HddsDataReader> = vec![ptr::null_mut(); READERS];
        let mut out_len = 0usize;
        let mut guard_triggered = false;
        let status = rmw_hdds_waitset_wait(
            ws,
            TIMEOUT_NS,
            out.as_mut_ptr(),
            READERS,
            &mut out_len,
            &mut guard_triggered,
        );
        assert_eq!(
            status,
            HddsError::HddsOk,
            "a wait with {READERS} ready readers must not fail"
        );
        assert_eq!(out_len, READERS, "one wait reports every ready reader");
        for reader in &readers {
            assert!(out[..out_len].contains(reader), "a ready reader is missing");
        }

        rmw_hdds_waitset_destroy(ws);
        rmw_hdds_context_destroy(ctx);
    }
}
