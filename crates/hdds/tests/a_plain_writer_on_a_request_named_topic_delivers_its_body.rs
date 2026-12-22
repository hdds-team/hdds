// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! A topic whose name starts with `rq/` is ordinary DDS unless its writer is
//! created as a service endpoint. A plain writer on such a topic must be
//! accepted by write(), and its samples must reach a plain reader unchanged:
//! the name alone selects no framing.
//!
//! Both participants live in this process but talk over UDP.

use hdds::test_support::domains::unique_domain;
use hdds::{Participant, QoS, TransportMode};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, hdds::DDS)]
struct Job {
    id: u32,
    payload: Vec<u8>,
}

fn udp_participant(name: &str, domain_id: u32, participant_id: u8) -> Arc<Participant> {
    Participant::builder(name)
        .domain_id(domain_id)
        .participant_id(Some(participant_id))
        .with_transport(TransportMode::UdpMulticast)
        .build()
        .expect("participant")
}

#[test]
fn a_plain_writer_on_a_request_named_topic_delivers_its_body_unchanged() {
    let domain = unique_domain();
    let publisher = udp_participant("plain_rq_pub", domain.id(), 72);
    let subscriber = udp_participant("plain_rq_sub", domain.id(), 73);

    let topic = "rq/jobs";
    let writer = publisher
        .topic::<Job>(topic)
        .expect("topic")
        .writer()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("writer");
    let reader = subscriber
        .topic::<Job>(topic)
        .expect("topic")
        .reader()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("reader");

    let deadline = Instant::now() + Duration::from_secs(10);
    while writer.matched_reader_count() != 1 {
        assert!(Instant::now() < deadline, "the reader never matched");
        std::thread::sleep(Duration::from_millis(20));
    }

    // The first bytes look like a framing family and a prefix: a body that
    // a framing layer would wrongly strip or read must come back intact.
    let sent = Job {
        id: 7,
        payload: vec![
            1, 2, 3, 0, 0, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 42,
        ],
    };
    writer.write(&sent).expect("write on a plain rq/ topic");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = None;
    while got.is_none() {
        assert!(Instant::now() < deadline, "the plain sample never arrived");
        if let Ok(Some(sample)) = reader.take() {
            got = Some(sample);
        } else {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert_eq!(got, Some(sent));
}
