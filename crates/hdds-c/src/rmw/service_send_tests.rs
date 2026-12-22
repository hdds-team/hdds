// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Service request send pins. A request writer with no matched server writes the
//! request in the OOB request form, and the call reports the family it wrote and
//! the DATA sequence number of the sample.

use super::attach_pins_tests::quiet_context;
use crate::{
    hdds_writer_write_svc_request, HddsDataWriter, HddsError, HDDS_SVC_FAMILY_OOB_REQUEST,
};
use hdds::api::QoS;

#[test]
fn request_without_a_matched_server_is_written_in_oob_form_with_its_data_sn() {
    let ctx = quiet_context("pin-send-oob-request");
    let writer = ctx
        .create_service_writer_raw_with_qos("rq/pin_send_oob_request", &QoS::reliable())
        .expect("service request writer")
        .cast::<HddsDataWriter>();
    let body = [0x11u8, 0x22, 0x33, 0x44];
    let reply_reader = [0x5au8; 16];
    let ib16_prefix = [0u8; 16];

    let mut first_sn = 0i64;
    let mut first_family = 0u8;
    // SAFETY: the writer handle comes from the context created above, every
    // pointer addresses a live local of the size the function documents, and the
    // body and identities are valid for the call.
    let status = unsafe {
        hdds_writer_write_svc_request(
            writer,
            body.as_ptr().cast(),
            body.len(),
            reply_reader.as_ptr(),
            ib16_prefix.as_ptr(),
            &mut first_sn,
            &mut first_family,
        )
    };
    assert_eq!(
        status,
        HddsError::HddsOk,
        "a request with no matched server is written"
    );
    assert_eq!(
        first_family, HDDS_SVC_FAMILY_OOB_REQUEST,
        "with no matched server the request takes the OOB request form"
    );
    assert!(
        first_sn > 0,
        "the DATA sequence number of the sample is reported"
    );

    let mut second_sn = 0i64;
    let mut second_family = 0u8;
    // SAFETY: as above.
    let status = unsafe {
        hdds_writer_write_svc_request(
            writer,
            body.as_ptr().cast(),
            body.len(),
            reply_reader.as_ptr(),
            ib16_prefix.as_ptr(),
            &mut second_sn,
            &mut second_family,
        )
    };
    assert_eq!(status, HddsError::HddsOk, "the second request is written");
    assert_eq!(
        second_family, HDDS_SVC_FAMILY_OOB_REQUEST,
        "the second request is OOB too"
    );
    assert!(
        second_sn > first_sn,
        "each request gets its own DATA sequence number ({first_sn} then {second_sn})"
    );
}
