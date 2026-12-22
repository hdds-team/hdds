// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! A service request writer created the way the C ABI creates one accepts a
//! framed sample with no matched reader, and reports the reason when it does
//! not.

use hdds::dds::service_frame::ServiceIdentity;
use hdds::{Participant, QoS, TransportMode};

#[derive(Clone, Debug, PartialEq, hdds::DDS)]
struct Frame {
    data: Vec<u8>,
}

#[test]
fn a_service_request_writer_accepts_a_framed_sample_with_no_reader() {
    let participant = Participant::builder("service_writer_frames")
        .domain_id(41)
        .participant_id(Some(41))
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("participant");
    let writer = participant
        .topic::<Frame>("rq/framing_add_twoRequest")
        .expect("topic")
        .writer()
        .qos(QoS::reliable())
        .with_type_name("example_interfaces::srv::dds_::AddTwoInts_Request_")
        .service_endpoint()
        .build()
        .expect("service writer");
    let identity = ServiceIdentity::Reply {
        related_guid: [0x6b; 16],
        related_sn: 1,
    };
    let result = writer.write_service(
        &Frame {
            data: vec![0xde, 0xad, 0xbe],
        },
        identity,
        0,
    );
    assert!(result.is_ok(), "write_service refused: {:?}", result.err());
}

/// A service sample far above one DATA is accepted by the writer: the C ABI
/// has no frame limit of its own, and the core fragments it.
#[test]
fn a_service_writer_accepts_a_sample_of_64_kb() {
    let participant = Participant::builder("service_writer_frames_large")
        .domain_id(42)
        .participant_id(Some(42))
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("participant");
    let writer = participant
        .topic::<Frame>("rr/framing_large_blobReply")
        .expect("topic")
        .writer()
        .qos(QoS::reliable())
        .with_type_name("hdds_ros2_probe::srv::dds_::EchoBlob_Response_")
        .service_endpoint()
        .build()
        .expect("service writer");
    for identity in [
        ServiceIdentity::Reply {
            related_guid: [0x6b; 16],
            related_sn: 1,
        },
        ServiceIdentity::Ib16 { prefix: [0x6c; 16] },
    ] {
        let result = writer.write_service(
            &Frame {
                data: vec![0x5a; 64 * 1024],
            },
            identity,
            0,
        );
        assert!(result.is_ok(), "write_service refused: {:?}", result.err());
    }
}
