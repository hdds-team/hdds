// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! The wire family of a ROS 2 service sample decides which readers get it.
//!
//! A service sample is framed for one family (OOB: the identity in inline
//! QoS; IB16: the identity in the first 16 body bytes). Every send path must
//! reach only the matched readers of that family: the first send and the NACK
//! repair alike. The bytes are decoded here BY
//! HAND from the RTPS layout, not with our own extractors, and the assertions
//! compare what each capture socket received, not an internal counter.

use super::coherent_dispose_tests::{bind_capture, drain, writer_ctx, WRITER_EID};
use super::frag_route::FragRouteProfile;
use super::nack::{RetransmitCfg, WriterNackHandler};
use super::runtime::RecordedFamily;
use crate::core::discovery::multicast::DiscoveryFsm;
use crate::core::discovery::{EndpointRegistry, GUID};
use crate::core::rt::slabpool::SlabPool;
use crate::dds::service_frame::{
    encode_ib16, encode_oob, ServiceIdentity, FAMILY_IB16, FAMILY_OOB, FAMILY_OOB_REQUEST,
};
use crate::dds::{Publisher, QoS, DDS};
use crate::engine::NackHandler;
use crate::protocol::builder;
use crate::protocol::discovery::{SedpData, SpdpData};
use crate::qos::History;
use crate::reliability::{HistoryCache, ReliableMetrics};
use crate::transport::{PortMapping, UdpTransport};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Prefix of the local participant the writers below live in.
const OUR_PREFIX: [u8; 12] = [0x44; 12];
/// The entity id every fake reader below uses (the DATA reader id).
const READER_EID: [u8; 4] = [0x00, 0x00, 0x20, 0x04];
/// Vendor of an eProsima peer: its service samples are OOB.
const VENDOR_EPROSIMA: u16 = 0x010F;
/// Vendor of a Cyclone DDS peer: its service samples are IB16.
const VENDOR_CYCLONE: u16 = 0x0110;
/// Prefix of the OOB fake reader.
const OOB_READER_PREFIX: [u8; 12] = [0x61; 12];
/// Prefix of the IB16 fake reader.
const IB16_READER_PREFIX: [u8; 12] = [0x62; 12];
/// The RTPS participant entity id of a remote participant.
const PARTICIPANT_EID: [u8; 4] = [0x00, 0x00, 0x01, 0xC1];
/// The OOB identity a reply carries (the request it answers).
const RELATED_GUID: [u8; 16] = [0xA1; 16];
/// The IB16 prefix of a sample (instance id, then sequence).
const IB16_PREFIX: [u8; 16] = [0xB2; 16];

/// One DATA a capture socket received, as the bytes say it is framed.
#[derive(Debug, PartialEq, Eq)]
enum Received {
    /// An OOB sample: the identity from inline QoS (PID 0x0083 and 0x800f).
    Oob {
        seq: u64,
        guid: [u8; 16],
        sn: u64,
        body: Vec<u8>,
    },
    /// An IB16 sample: the 16 prefix bytes, then the body.
    Ib16 {
        seq: u64,
        prefix: [u8; 16],
        body: Vec<u8>,
    },
}

/// A little-endian SequenceNumber_t at `b`: high word first, then low word.
fn sequence_at(b: &[u8]) -> u64 {
    let high = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let low = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    (u64::from(high) << 32) | u64::from(low)
}

/// One DATA submessage: writer SN, inline-QoS PIDs, serialized payload.
type DataSubmessage = (u64, BTreeMap<u16, Vec<u8>>, Vec<u8>);

/// The DATA submessages of one captured packet (other submessages are
/// skipped), each as (writer SN, inline-QoS PIDs, serialized payload). The
/// layout is RTPS v2.5 9.4.5.3: the RTPS header (20 bytes), then submessages
/// with a 4-byte header; DATA is id 0x15, flags bit 0 little endian, bit 1
/// inline QoS present, and `octetsToInlineQos` counted from its own field.
fn data_submessages(pkt: &[u8]) -> Vec<DataSubmessage> {
    let mut out = Vec::new();
    let mut at = 20;
    while at + 4 <= pkt.len() {
        let (id, flags) = (pkt[at], pkt[at + 1]);
        let len = if flags & 0x01 != 0 {
            usize::from(u16::from_le_bytes([pkt[at + 2], pkt[at + 3]]))
        } else {
            usize::from(u16::from_be_bytes([pkt[at + 2], pkt[at + 3]]))
        };
        let body_start = at + 4;
        let end = (body_start + len).min(pkt.len());
        let body = &pkt[body_start..end];
        at = end;
        if id != 0x15 {
            continue;
        }
        assert!(flags & 0x01 != 0, "the fixtures write DATA little endian");
        let oti = usize::from(u16::from_le_bytes([body[2], body[3]]));
        let sn = sequence_at(&body[12..20]);
        let mut pids = BTreeMap::new();
        let mut payload_at = 4 + oti;
        if flags & 0x02 != 0 {
            let mut p = payload_at;
            loop {
                let pid = u16::from_le_bytes([body[p], body[p + 1]]);
                let plen = usize::from(u16::from_le_bytes([body[p + 2], body[p + 3]]));
                if pid == 0x0001 {
                    payload_at = p + 4;
                    break;
                }
                pids.insert(pid, body[p + 4..p + 4 + plen].to_vec());
                p += 4 + plen;
            }
        }
        out.push((sn, pids, body[payload_at..].to_vec()));
    }
    out
}

/// Every DATA of every captured packet, decoded by its framing.
fn received(packets: &[Vec<u8>]) -> Vec<Received> {
    let mut out = Vec::new();
    for pkt in packets {
        for (seq, pids, payload) in data_submessages(pkt) {
            // The payload starts with the 4-byte CDR encapsulation header.
            let body_part = &payload[4..];
            match pids.get(&0x0083) {
                Some(value) => {
                    assert_eq!(
                        pids.get(&0x800f),
                        Some(value),
                        "both identity PIDs carry the same value"
                    );
                    assert_eq!(value.len(), 24, "the identity is 24 bytes");
                    let mut guid = [0u8; 16];
                    guid.copy_from_slice(&value[..16]);
                    out.push(Received::Oob {
                        seq,
                        guid,
                        sn: sequence_at(&value[16..24]),
                        body: body_part.to_vec(),
                    });
                }
                None => {
                    assert!(pids.is_empty(), "an IB16 DATA carries no inline QoS");
                    let mut prefix = [0u8; 16];
                    prefix.copy_from_slice(&body_part[..16]);
                    out.push(Received::Ib16 {
                        seq,
                        prefix,
                        body: body_part[16..].to_vec(),
                    });
                }
            }
        }
    }
    out
}

/// The GAP submessages of every captured packet, as (gapStart, gapList base,
/// numBits, readerId). A little-endian GAP holds readerId, writerId, gapStart
/// and then a SequenceNumberSet (bitmapBase, numBits, bitmap words).
fn gaps_of(packets: &[Vec<u8>]) -> Vec<(u64, u64, u32, [u8; 4])> {
    const GAP: u8 = 0x08;
    let mut out = Vec::new();
    for pkt in packets {
        let mut at = 20;
        while at + 4 <= pkt.len() {
            let (id, flags) = (pkt[at], pkt[at + 1]);
            let len = if flags & 0x01 != 0 {
                usize::from(u16::from_le_bytes([pkt[at + 2], pkt[at + 3]]))
            } else {
                usize::from(u16::from_be_bytes([pkt[at + 2], pkt[at + 3]]))
            };
            let body_start = at + 4;
            let end = (body_start + len).min(pkt.len());
            if id == GAP {
                assert!(flags & 0x01 != 0, "the fixtures write GAP little endian");
                let body = &pkt[body_start..end];
                let mut reader = [0u8; 4];
                reader.copy_from_slice(&body[..4]);
                let start = sequence_at(&body[8..16]);
                let base = sequence_at(&body[16..24]);
                let num_bits = u32::from_le_bytes([body[24], body[25], body[26], body[27]]);
                out.push((start, base, num_bits, reader));
            }
            at = end;
        }
    }
    out
}

/// For every GAP of every captured packet, in order: the prefix of the
/// INFO_DST that precedes it in the same datagram (`None` when there is none).
fn info_dst_of_gaps(packets: &[Vec<u8>]) -> Vec<Option<[u8; 12]>> {
    const GAP: u8 = 0x08;
    const INFO_DST: u8 = 0x0e;
    let mut out = Vec::new();
    for pkt in packets {
        let mut dst = None;
        let mut at = 20;
        while at + 4 <= pkt.len() {
            let (id, flags) = (pkt[at], pkt[at + 1]);
            let len = if flags & 0x01 != 0 {
                usize::from(u16::from_le_bytes([pkt[at + 2], pkt[at + 3]]))
            } else {
                usize::from(u16::from_be_bytes([pkt[at + 2], pkt[at + 3]]))
            };
            let body = &pkt[at + 4..(at + 4 + len).min(pkt.len())];
            if id == INFO_DST && body.len() >= 12 {
                let mut prefix = [0u8; 12];
                prefix.copy_from_slice(&body[..12]);
                dst = Some(prefix);
            }
            if id == GAP {
                out.push(dst);
            }
            at += 4 + len;
        }
    }
    out
}

fn transport_on(domain_id: u32, participant: u8) -> Arc<UdpTransport> {
    let mapping = PortMapping::calculate(domain_id, participant).expect("port mapping");
    Arc::new(UdpTransport::new(domain_id, participant, mapping).expect("transport"))
}

fn history_cache() -> Arc<HistoryCache> {
    Arc::new(HistoryCache::new_with_limits(
        Arc::new(SlabPool::new()),
        16,
        256 * 1024,
        History::KeepLast(16),
    ))
}

/// A remote participant of `prefix`, announcing `vendor` (SPDP only).
fn spdp_of(prefix: [u8; 12], vendor: u16) -> SpdpData {
    SpdpData {
        participant_guid: GUID::new(prefix, PARTICIPANT_EID),
        lease_duration_ms: 100_000,
        domain_id: 0,
        metatraffic_unicast_locators: vec![],
        default_unicast_locators: vec![],
        default_multicast_locators: vec![],
        metatraffic_multicast_locators: vec![],
        identity_token: None,
        permissions_token: None,
        participant_security_info: None,
        vendor_id: Some(vendor),
        hdds_capabilities: None,
        builtin_endpoint_set: None,
    }
}

/// A discovery state that knows the two fake peers' vendors, with each reader
/// registered at its capture address (what the repair path reads).
fn peers_fsm(
    reg: &EndpointRegistry,
    oob_addr: SocketAddr,
    ib16_addr: SocketAddr,
) -> Arc<DiscoveryFsm> {
    let fsm = DiscoveryFsm::new(GUID::zero(), 100_000);
    fsm.handle_spdp(spdp_of(OOB_READER_PREFIX, VENDOR_EPROSIMA));
    fsm.handle_spdp(spdp_of(IB16_READER_PREFIX, VENDOR_CYCLONE));
    for (prefix, addr) in [
        (OOB_READER_PREFIX, oob_addr),
        (IB16_READER_PREFIX, ib16_addr),
    ] {
        let reader = GUID::new(prefix, READER_EID);
        reg.register_reader_locator(reader, addr);
        reg.register(GUID::new(prefix, PARTICIPANT_EID), addr);
    }
    Arc::new(fsm)
}

/// A record of the wire families the fake readers were matched with, by the
/// prefix of the reader's participant (`RecordedFamily`), set in a cell as a
/// writer's match entry does.
fn matched_families(families: &[([u8; 12], u8)]) -> Arc<std::sync::OnceLock<RecordedFamily>> {
    let families = families.to_vec();
    let record: RecordedFamily = Arc::new(move |guid: &[u8; 16]| {
        families
            .iter()
            .find(|(prefix, _)| guid[..12] == prefix[..])
            .map(|(_, family)| *family)
    });
    let cell = Arc::new(std::sync::OnceLock::new());
    assert!(cell.set(record).is_ok());
    cell
}

/// Each fake reader matched with the family its vendor gives.
fn matched_as_vendors_give() -> Arc<std::sync::OnceLock<RecordedFamily>> {
    matched_families(&[
        (OOB_READER_PREFIX, FAMILY_OOB),
        (IB16_READER_PREFIX, FAMILY_IB16),
    ])
}

/// The two journaled service frames of the fixture: seq 1 is an OOB reply,
/// seq 2 an IB16 sample.
fn journal_two_families(cache: &HistoryCache) -> (Vec<u8>, Vec<u8>) {
    let oob = encode_oob(RELATED_GUID, 42, false, b"oob-rep1");
    let ib16 = encode_ib16(IB16_PREFIX, b"ib16-rep");
    cache.insert(1, &oob).expect("journal OOB frame");
    cache.insert(2, &ib16).expect("journal IB16 frame");
    (oob, ib16)
}

fn oob_expected(seq: u64) -> Received {
    Received::Oob {
        seq,
        guid: RELATED_GUID,
        sn: 42,
        body: b"oob-rep1".to_vec(),
    }
}

fn ib16_expected(seq: u64) -> Received {
    Received::Ib16 {
        seq,
        prefix: IB16_PREFIX,
        body: b"ib16-rep".to_vec(),
    }
}

/// The NACK repair of a service writer reaches a reader only with its own
/// family's frame. Both readers NACK both samples.
#[test]
fn a_service_nack_repair_reaches_only_the_readers_of_the_frame_family() {
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), 61);
    let (oob_sock, oob_addr) = bind_capture();
    let (ib16_sock, ib16_addr) = bind_capture();
    let reg = EndpointRegistry::new();
    let fsm = peers_fsm(&reg, oob_addr, ib16_addr);
    let cache = history_cache();
    journal_two_families(&cache);

    let handler = WriterNackHandler::new(
        "rq/nack_repair".to_string(),
        Arc::clone(&cache),
        transport,
        Arc::new(ReliableMetrics::new()),
        RetransmitCfg {
            service: true,
            rtps_endpoint: Some(writer_ctx()),
            endpoint_registry: Some(reg),
            canonical_encapsulation_kind: 0x0007,
            ack_track: None,
            frag_route: Arc::new(FragRouteProfile::new(
                u16::try_from(builder::DEFAULT_FRAGMENT_SIZE).expect("fits u16"),
            )),
            discovery_fsm: Some(fsm),
            recorded_family: matched_as_vendors_give(),
        },
    );
    for (prefix, reader) in [
        (OOB_READER_PREFIX, GUID::new(OOB_READER_PREFIX, READER_EID)),
        (
            IB16_READER_PREFIX,
            GUID::new(IB16_READER_PREFIX, READER_EID),
        ),
    ] {
        let acknack = builder::build_acknack_packet(
            prefix,
            OUR_PREFIX,
            READER_EID,
            WRITER_EID,
            1,
            &[1, 2],
            1,
        );
        handler.on_nack(&acknack, Some(reader.as_bytes()));
    }

    let oob_packets = drain(&oob_sock);
    let ib16_packets = drain(&ib16_sock);
    assert_eq!(
        received(&oob_packets),
        vec![oob_expected(1)],
        "the OOB reader is repaired its OOB sample, and never the IB16 one"
    );
    assert_eq!(
        received(&ib16_packets),
        vec![ib16_expected(2)],
        "the IB16 reader is repaired its IB16 sample, and never the OOB one"
    );
    assert_eq!(
        gaps_of(&oob_packets),
        vec![(2, 3, 0, READER_EID)],
        "the OOB reader gets a GAP covering exactly the IB16 sample it is not owed"
    );
    assert_eq!(
        info_dst_of_gaps(&oob_packets),
        vec![Some(OOB_READER_PREFIX)],
        "the GAP is preceded by INFO_DST naming the OOB reader's participant"
    );
    assert_eq!(
        info_dst_of_gaps(&ib16_packets),
        vec![Some(IB16_READER_PREFIX)],
        "the GAP is preceded by INFO_DST naming the IB16 reader's participant"
    );
    assert_eq!(
        gaps_of(&ib16_packets),
        vec![(1, 2, 0, READER_EID)],
        "the IB16 reader gets a GAP covering exactly the OOB sample it is not owed"
    );
}

/// The sample type of the live-path fixtures.
#[derive(Debug, Clone, Copy, PartialEq, crate::DDS)]
struct Sample {
    v: u32,
}

/// A UDP participant on a fresh domain. The lease comes back with it and must
/// outlive it: the participant keeps the domain's ports until it is dropped.
fn participant(
    name: &str,
) -> (
    crate::test_support::domains::DomainLease,
    Arc<crate::dds::Participant>,
) {
    let lease = loop {
        let lease = crate::test_support::domains::unique_domain();
        if (200..=230).contains(&lease.id()) {
            break lease;
        }
    };
    let participant = crate::dds::Participant::builder(name)
        .domain_id(lease.id())
        .with_transport(crate::dds::TransportMode::UdpMulticast)
        .build()
        .expect("udp participant");
    // A peer first heard during the startup probation of the discovery state
    // is not match eligible until it has been silent for the probation's
    // length. The fixtures announce their peers only after that window, as an
    // established network would present them.
    std::thread::sleep(Duration::from_millis(1_600));
    (lease, participant)
}

/// A reader SEDP of `topic` for the participant of `prefix`, at `dest`.
fn reader_sedp(topic: &str, type_name: &str, prefix: [u8; 12], dest: SocketAddr) -> SedpData {
    SedpData {
        topic_name: topic.to_string(),
        type_name: type_name.to_string(),
        participant_guid: GUID::new(prefix, PARTICIPANT_EID),
        endpoint_guid: GUID::new(prefix, READER_EID),
        qos_hash: 0,
        qos: Some(QoS::reliable()),
        type_object: None,
        dependents: Vec::new(),
        type_object_legacy_v1: false,
        unicast_locators: vec![dest],
        user_data: None,
        shm_capability: None,
        has_explicit_reliability: false,
        has_explicit_ownership: false,
        has_ownership_strength: false,
        type_information: None,
        type_consistency: None,
        group_entity_id: None,
        endpoint_security_info: None,
    }
}

/// Announces the participant of `prefix` (two counted SPDPs, which is what
/// confirms it) and its locator in the endpoint registry, as discovery does.
fn announce_participant(
    fsm: &DiscoveryFsm,
    reg: &EndpointRegistry,
    prefix: [u8; 12],
    vendor: u16,
    dest: SocketAddr,
) {
    // The SPDP carries the default unicast locator: the discovery state
    // registers it in the endpoint registry, as it does for a real peer.
    let spdp = || SpdpData {
        default_unicast_locators: vec![dest],
        ..spdp_of(prefix, vendor)
    };
    fsm.handle_spdp(spdp());
    std::thread::sleep(Duration::from_millis(120));
    fsm.handle_spdp(spdp());
    assert_eq!(
        reg.get(&GUID::new(prefix, PARTICIPANT_EID)),
        Some(dest),
        "the SPDP registered the participant's default locator"
    );
}

/// Waits until the writer's matched-family mask equals `want`.
fn wait_for_mask<T: DDS>(writer: &crate::dds::DataWriter<T>, want: u8) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while writer.service_family_mask() != Some(want) {
        assert!(
            Instant::now() < deadline,
            "the family mask never reached {want}: {:?}",
            writer.service_family_mask()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The CDR body `sample` is written with at `version` (the writer's own
/// version): the encoder the write path uses.
fn body_of(version: crate::dds::CdrVersion, sample: &Sample) -> Vec<u8> {
    let scratch = std::sync::Mutex::new(Vec::new());
    let encoded =
        crate::dds::encode_scratch::encode_into(&scratch, sample, version).expect("encode");
    encoded.bytes().to_vec()
}

/// A reader whose SEDP arrives before its participant's SPDP gets the
/// family its vendor decides once SPDP is known, not a default: an IB16
/// sample reaches it, an OOB sample does not.
#[test]
fn a_reader_announced_before_its_participant_gets_its_own_family() {
    let (_lease, p) = participant("svc_sedp_before_spdp");
    let topic = "rq/sedp_before_spdp";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let (cyclone_sock, cyclone_addr) = bind_capture();

    // SEDP first: the participant is not known yet, so its vendor is not.
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    fsm.handle_sedp(reader_sedp(
        topic,
        type_name,
        IB16_READER_PREFIX,
        cyclone_addr,
    ));
    reg.register_reader_locator(GUID::new(IB16_READER_PREFIX, READER_EID), cyclone_addr);
    // Then its SPDP: the vendor is known now.
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, cyclone_addr);

    wait_for_mask(&writer, 2);
    let body = body_of(writer.effective_cdr_version(), &Sample { v: 7 });
    let sn = writer
        .write_service(
            &Sample { v: 7 },
            ServiceIdentity::Ib16 {
                prefix: IB16_PREFIX,
            },
            0,
        )
        .expect("IB16 sample");
    // The OOB sample of the same writer must not reach the IB16 reader.
    writer
        .write_service(
            &Sample { v: 8 },
            ServiceIdentity::Reply {
                related_guid: RELATED_GUID,
                related_sn: 9,
            },
            0,
        )
        .expect("OOB sample");

    let got = received(&drain(&cyclone_sock));
    assert_eq!(
        got,
        vec![Received::Ib16 {
            seq: sn,
            prefix: IB16_PREFIX,
            body,
        }],
        "the IB16 reader gets its own family, and no OOB sample"
    );
}

/// The live send of a service writer with an OOB and an IB16 matched reader:
/// each sample reaches only the readers of its frame's family.
#[test]
fn a_live_service_sample_reaches_only_the_matched_readers_of_its_family() {
    let (_lease, p) = participant("svc_live_families");
    let topic = "rq/live_families";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let (oob_sock, oob_addr) = bind_capture();
    let (ib16_sock, ib16_addr) = bind_capture();
    let type_name = <Sample as DDS>::type_descriptor().type_name;

    for (prefix, vendor, addr) in [
        (OOB_READER_PREFIX, VENDOR_EPROSIMA, oob_addr),
        (IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr),
    ] {
        announce_participant(&fsm, &reg, prefix, vendor, addr);
        fsm.handle_sedp(reader_sedp(topic, type_name, prefix, addr));
        reg.register_reader_locator(GUID::new(prefix, READER_EID), addr);
    }
    wait_for_mask(&writer, 3);

    let oob_sn = writer
        .write_service(
            &Sample { v: 1 },
            ServiceIdentity::Reply {
                related_guid: RELATED_GUID,
                related_sn: 42,
            },
            0,
        )
        .expect("OOB sample");
    let oob_body = body_of(writer.effective_cdr_version(), &Sample { v: 1 });
    let ib16_sn = writer
        .write_service(
            &Sample { v: 2 },
            ServiceIdentity::Ib16 {
                prefix: IB16_PREFIX,
            },
            0,
        )
        .expect("IB16 sample");
    let ib16_body = body_of(writer.effective_cdr_version(), &Sample { v: 2 });

    let oob_packets = drain(&oob_sock);
    let ib16_packets = drain(&ib16_sock);
    assert_eq!(
        received(&oob_packets),
        vec![Received::Oob {
            seq: oob_sn,
            guid: RELATED_GUID,
            sn: 42,
            body: oob_body,
        }],
        "the OOB reader gets the OOB sample only"
    );
    assert_eq!(
        received(&ib16_packets),
        vec![Received::Ib16 {
            seq: ib16_sn,
            prefix: IB16_PREFIX,
            body: ib16_body,
        }],
        "the IB16 reader gets the IB16 sample only"
    );
    assert_eq!(
        gaps_of(&oob_packets),
        vec![(ib16_sn, ib16_sn + 1, 0, READER_EID)],
        "the OOB reader gets a GAP covering exactly the IB16 sample, and no data for it"
    );
    assert_eq!(
        info_dst_of_gaps(&oob_packets),
        vec![Some(OOB_READER_PREFIX)],
        "the live GAP to the OOB reader is preceded by INFO_DST naming its participant"
    );
    assert_eq!(
        info_dst_of_gaps(&ib16_packets),
        vec![Some(IB16_READER_PREFIX)],
        "the live GAP to the IB16 reader is preceded by INFO_DST naming its participant"
    );
    assert_eq!(
        gaps_of(&ib16_packets),
        vec![(oob_sn, oob_sn + 1, 0, READER_EID)],
        "the IB16 reader gets a GAP covering exactly the OOB sample, and no data for it"
    );
}

/// The mask is read from the matched readers as they are now. A reply writer
/// with readers of two families is not refused, while a caller that expects a
/// single family is.
#[test]
fn the_family_mask_follows_the_matched_readers_and_a_reply_may_span_two_families() {
    let (_lease, p) = participant("svc_mask_follows");
    let topic = "rq/mask_follows";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    assert_eq!(writer.service_family_mask(), Some(0), "no reader yet");

    let (ib16_sock, ib16_addr) = bind_capture();
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, IB16_READER_PREFIX, ib16_addr));
    reg.register_reader_locator(GUID::new(IB16_READER_PREFIX, READER_EID), ib16_addr);
    wait_for_mask(&writer, 2);

    let (oob_sock, oob_addr) = bind_capture();
    announce_participant(&fsm, &reg, OOB_READER_PREFIX, VENDOR_EPROSIMA, oob_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, OOB_READER_PREFIX, oob_addr));
    reg.register_reader_locator(GUID::new(OOB_READER_PREFIX, READER_EID), oob_addr);
    wait_for_mask(&writer, 3);

    let reply = ServiceIdentity::Reply {
        related_guid: RELATED_GUID,
        related_sn: 5,
    };
    assert!(
        writer.write_service(&Sample { v: 3 }, reply, 1).is_err(),
        "a single-family caller is refused when two families are matched"
    );
    assert!(
        writer.write_service(&Sample { v: 3 }, reply, 0).is_ok(),
        "a reply with readers of two families is not refused"
    );
    drain(&oob_sock);
    drain(&ib16_sock);
}

/// A same-participant service endpoint is OOB, whatever its vendor is (there is
/// none for the local participant), and it is counted in the mask.
#[test]
fn a_local_service_reader_counts_as_oob_in_the_mask() {
    let (_lease, p) = participant("svc_local_is_oob");
    let topic = "rq/local_oob";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let _reader = p
        .topic::<Sample>(topic)
        .expect("topic")
        .reader()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service reader");
    wait_for_mask(&writer, 1);
}

/// A request written while no server is matched, with a Cyclone participant
/// known on the network, reaches no reader of another family: the OOB frame
/// must not go to that participant's default locator (fail closed).
#[test]
fn a_request_with_no_matched_server_reaches_no_participant_of_another_family() {
    let (_lease, p) = participant("svc_no_server_fallback");
    let topic = "rq/no_server";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let (ib16_sock, ib16_addr) = bind_capture();
    // The Cyclone participant is known (SPDP), with no service reader of the
    // topic announced: no route, no match.
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr);

    writer
        .write_service(
            &Sample { v: 4 },
            ServiceIdentity::Request {
                reply_reader: RELATED_GUID,
            },
            0,
        )
        .expect("request is written in OOB form with no server matched");

    assert_eq!(
        received(&drain(&ib16_sock)),
        Vec::<Received>::new(),
        "no IB16 participant receives an OOB request"
    );
}

/// A socket joined to the data multicast group of `domain` for participant
/// `participant`: the group and port a writer's multicast fallback sends to
/// (port = metatraffic multicast port + 1, group 239.255.0.1).
fn data_multicast_listener(domain: u32, participant: u8) -> UdpSocket {
    let mapping = PortMapping::calculate(domain, participant).expect("port mapping");
    let socket = UdpSocket::bind(("0.0.0.0", mapping.metatraffic_multicast + 1))
        .expect("bind the data multicast port");
    socket
        .join_multicast_v4(&Ipv4Addr::new(239, 255, 0, 1), &Ipv4Addr::UNSPECIFIED)
        .expect("join the data multicast group");
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .expect("listener read timeout");
    socket
}

/// A writer of `Sample` with no participant: its route is whatever `fsm` and
/// its endpoint registry know. `service` marks a ROS 2 service endpoint.
fn writer_without_participant(
    transport: Arc<UdpTransport>,
    fsm: &Arc<DiscoveryFsm>,
    topic: &str,
    service: bool,
) -> (Arc<Publisher>, super::DataWriter<Sample>) {
    let publisher = Arc::new(Publisher::new(QoS::default(), None, None, None));
    let builder = super::WriterBuilder::<Sample>::new(topic.to_string())
        .qos(QoS::reliable().keep_last(4))
        .with_transport(transport)
        .with_endpoint_registry(fsm.endpoint_registry())
        .with_discovery_fsm(Arc::clone(fsm))
        .publisher(&publisher);
    let builder = if service {
        builder.service_endpoint()
    } else {
        builder
    };
    let mut writer = builder.build().expect("writer build");
    writer.rtps_endpoint = Some(writer_ctx());
    (publisher, writer)
}

/// The body of every DATA payload in `datagrams`: each payload without its
/// 4-byte encapsulation header.
fn data_payloads_of(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
    datagrams
        .iter()
        .flat_map(|d| data_submessages(d))
        .map(|(_, _, payload)| payload[4..].to_vec())
        .collect()
}

/// SPDP of a participant that announces no vendor id (PID_VENDORID absent),
/// with its default unicast locator at `dest`.
fn spdp_without_vendor(prefix: [u8; 12], dest: SocketAddr) -> SpdpData {
    SpdpData {
        default_unicast_locators: vec![dest],
        vendor_id: None,
        ..spdp_of(prefix, VENDOR_EPROSIMA)
    }
}

/// Two counted SPDPs of a participant that announces no vendor id.
fn announce_vendorless(fsm: &DiscoveryFsm, prefix: [u8; 12], dest: SocketAddr) {
    fsm.handle_spdp(spdp_without_vendor(prefix, dest));
    std::thread::sleep(Duration::from_millis(120));
    fsm.handle_spdp(spdp_without_vendor(prefix, dest));
}

/// A service request with no route at all (no reader known, nothing registered
/// for the topic) is never multicast: the multicast fallback reaches whoever
/// listens on the group, where no wire family can be checked.
#[test]
fn a_service_sample_with_no_endpoint_route_never_takes_the_multicast_fallback() {
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), 64);
    let listener = data_multicast_listener(lease.id(), 64);
    let fsm = Arc::new(DiscoveryFsm::new(GUID::zero(), 100_000));
    let (_publisher, writer) =
        writer_without_participant(transport, &fsm, "rq/multicast_service", true);

    writer
        .write_service(
            &Sample { v: 5 },
            ServiceIdentity::Request {
                reply_reader: RELATED_GUID,
            },
            0,
        )
        .expect("request written");

    assert_eq!(
        data_payloads_of(&drain(&listener)),
        Vec::<Vec<u8>>::new(),
        "a service request reaches no multicast listener"
    );
}

/// The positive control of the test above: the same writer, plain, with no
/// route at all, takes the multicast fallback, so the listener does receive
/// what the fallback sends.
#[test]
fn the_multicast_fallback_still_carries_a_plain_sample_with_no_route() {
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), 65);
    let listener = data_multicast_listener(lease.id(), 65);
    let fsm = Arc::new(DiscoveryFsm::new(GUID::zero(), 100_000));
    let (_publisher, writer) =
        writer_without_participant(transport, &fsm, "rq/multicast_plain", false);

    writer
        .write(&Sample { v: 6 })
        .expect("plain sample written");

    assert_eq!(
        data_payloads_of(&drain(&listener)),
        vec![body_of(writer.effective_cdr_version(), &Sample { v: 6 })],
        "the multicast fallback carries the plain sample, once"
    );
}

/// A plain writer with no reader route still reaches the participants its
/// endpoint registry knows, through the participant-level fallback.
#[test]
fn a_plain_sample_with_no_reader_route_still_reaches_participants_through_the_fallback() {
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), 66);
    let (ib16_sock, ib16_addr) = bind_capture();
    let fsm = Arc::new(DiscoveryFsm::new(GUID::zero(), 100_000));
    let reg = fsm.endpoint_registry();
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr);
    let (_publisher, writer) =
        writer_without_participant(transport, &fsm, "rq/plain_fallback", false);

    writer
        .write(&Sample { v: 7 })
        .expect("plain sample written");

    assert_eq!(
        data_payloads_of(&drain(&ib16_sock)),
        vec![body_of(writer.effective_cdr_version(), &Sample { v: 7 })],
        "the participant fallback carries the plain sample to the known participant"
    );
}

/// A service endpoint pairs only with a vendor whose service framing this
/// release reads. A reader whose participant announces no vendor id is not
/// matched by a service writer; a plain writer on the same topic matches it.
#[test]
fn a_service_writer_never_pairs_with_a_reader_whose_participant_announces_no_vendor() {
    let (_lease, p) = participant("svc_vendorless");
    let topic = "rq/vendorless";
    let plain = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("plain writer");
    let service = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    let vendorless = [0x64; 12];
    let (_vendorless_sock, vendorless_addr) = bind_capture();
    announce_vendorless(&fsm, vendorless, vendorless_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, vendorless, vendorless_addr));
    reg.register_reader_locator(GUID::new(vendorless, READER_EID), vendorless_addr);

    // Control: the plain writer pairs with the vendorless reader.
    let deadline = Instant::now() + Duration::from_secs(10);
    while plain.matched_reader_count() != 1 {
        assert!(Instant::now() < deadline, "the plain writer never matched");
        std::thread::sleep(Duration::from_millis(20));
    }

    // A Cyclone reader is matched by the service writer: its family is known.
    let (_cyclone_sock, cyclone_addr) = bind_capture();
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, cyclone_addr);
    fsm.handle_sedp(reader_sedp(
        topic,
        type_name,
        IB16_READER_PREFIX,
        cyclone_addr,
    ));
    reg.register_reader_locator(GUID::new(IB16_READER_PREFIX, READER_EID), cyclone_addr);
    wait_for_mask(&service, 2);

    assert_eq!(
        service.matched_reader_count(),
        1,
        "the service writer is matched with the Cyclone reader only"
    );
}

/// A plain local reader of a topic that a service writer writes gets the body,
/// not the service frame.
#[test]
fn a_plain_local_reader_of_a_service_topic_gets_the_body() {
    let (_lease, p) = participant("plain_local_service_topic");
    let topic = "rq/plain_local_body";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let reader = p
        .topic::<Sample>(topic)
        .expect("topic")
        .reader()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("plain local reader");
    let deadline = Instant::now() + Duration::from_secs(3);
    while reader.get_matched_publications().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !reader.get_matched_publications().is_empty(),
        "precondition: the plain local reader matched the local service writer"
    );
    let body = body_of(writer.effective_cdr_version(), &Sample { v: 7 });
    writer
        .write_service(
            &Sample { v: 7 },
            ServiceIdentity::Ib16 {
                prefix: IB16_PREFIX,
            },
            0,
        )
        .expect("IB16 sample");
    let deadline = Instant::now() + Duration::from_secs(5);
    let got: Result<Sample, String> = loop {
        match reader.take() {
            Ok(Some(sample)) => break Ok(sample),
            Ok(None) => {}
            Err(e) => break Err(format!("take failed: {e:?}")),
        }
        if Instant::now() >= deadline {
            break Err("no sample within 5 s".to_string());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        got,
        Ok(Sample { v: 7 }),
        "plain reader must get the body {body:02x?}, not the IB16 service frame"
    );
}

/// A NACK_FRAG for a service sample from a reader of the other wire family is
/// answered with a GAP for that sample, never with its fragments. A sample
/// that was sent whole has no fragments to resend: a reader of its own family
/// gets nothing.
#[test]
fn a_nack_frag_for_a_service_sample_of_the_other_family_is_answered_with_a_gap() {
    use super::nack::WriterNackFragHandler;
    use crate::engine::NackFragHandler;
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), 63);
    let (oob_sock, oob_addr) = bind_capture();
    let (ib16_sock, ib16_addr) = bind_capture();
    let reg = EndpointRegistry::new();
    let fsm = peers_fsm(&reg, oob_addr, ib16_addr);
    let cache = history_cache();
    journal_two_families(&cache);
    let ctx = writer_ctx();

    let handler = WriterNackFragHandler::new(
        "rq/nack_frag".to_string(),
        Arc::clone(&cache),
        transport,
        Arc::new(ReliableMetrics::new()),
        ctx.writer_entity_id,
        RetransmitCfg {
            service: true,
            rtps_endpoint: Some(ctx),
            endpoint_registry: Some(reg),
            canonical_encapsulation_kind: 0x0007,
            ack_track: None,
            frag_route: Arc::new(FragRouteProfile::new(
                u16::try_from(builder::DEFAULT_FRAGMENT_SIZE).expect("fits u16"),
            )),
            discovery_fsm: Some(fsm),
            recorded_family: matched_as_vendors_give(),
        },
    );
    let oob_reader = GUID::new(OOB_READER_PREFIX, READER_EID);
    let ib16_reader = GUID::new(IB16_READER_PREFIX, READER_EID);
    // The IB16 reader asks for fragments of the OOB sample (seq 1).
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1], Some(ib16_reader.as_bytes()));

    let ib16_packets = drain(&ib16_sock);
    assert!(
        received(&ib16_packets).is_empty() && fragments_of(&ib16_packets).is_empty(),
        "a sample of the other family is never repaired"
    );
    assert_eq!(
        gaps_of(&ib16_packets),
        vec![(1, 2, 0, READER_EID)],
        "the NACK_FRAG for the OOB sample is answered with a GAP for it"
    );
    assert_eq!(
        info_dst_of_gaps(&ib16_packets),
        vec![Some(IB16_READER_PREFIX)],
        "the GAP is preceded by INFO_DST naming the requesting reader"
    );
    assert!(
        drain(&oob_sock).is_empty(),
        "the other family's reader is not addressed"
    );

    // The OOB reader asks for fragments of its own sample, which went whole.
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1], Some(oob_reader.as_bytes()));
    assert!(
        drain(&oob_sock).is_empty(),
        "a sample sent whole has no fragments to resend"
    );
}

/// A sample whose packet cannot be built is not published, so it must not take
/// a sequence number: a RELIABLE reader would NACK the hole forever.
#[test]
fn a_packet_that_cannot_be_built_gives_its_sequence_number_back() {
    let (_lease, p) = participant("svc_unbuildable_sn");
    let topic = format!("rr/{}", "t".repeat(65_536));
    let writer = p
        .topic::<Sample>(&topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let before = writer.next_seq.load(std::sync::atomic::Ordering::SeqCst);
    let refused = writer.write_service(
        &Sample { v: 1 },
        ServiceIdentity::Reply {
            related_guid: RELATED_GUID,
            related_sn: 1,
        },
        0,
    );
    assert!(refused.is_err(), "the packet cannot be built");
    assert_eq!(
        writer.next_seq.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "the refused sample took no sequence number"
    );
}

/// A service endpoint has no instance lifecycle: dispose and unregister are
/// refused before anything is sent.
#[test]
fn a_service_writer_refuses_dispose_and_unregister() {
    let (_lease, p) = participant("svc_no_lifecycle");
    let writer = p
        .topic::<Sample>("rq/no_lifecycle")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    assert!(
        writer.dispose(&Sample { v: 1 }).is_err(),
        "a service writer refuses dispose"
    );
    assert!(
        writer.unregister_instance(&Sample { v: 1 }).is_err(),
        "a service writer refuses unregister"
    );
}

/// A reply names the request it answers by a sequence number the receiver
/// accepts only in `1..2^62`: the writer refuses any other number before it
/// emits anything.
#[test]
fn a_reply_with_an_out_of_range_related_sequence_number_is_refused_at_emission() {
    let (_lease, p) = participant("svc_related_sn_range");
    let writer = p
        .topic::<Sample>("rr/related_sn_range")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    for related_sn in [0u64, 1 << 62] {
        let result = writer.write_service(
            &Sample { v: 1 },
            ServiceIdentity::Reply {
                related_guid: RELATED_GUID,
                related_sn,
            },
            0,
        );
        assert!(
            result.is_err(),
            "related sequence number {related_sn} must be refused at emission"
        );
    }
    let accepted = writer.write_service(
        &Sample { v: 2 },
        ServiceIdentity::Reply {
            related_guid: RELATED_GUID,
            related_sn: 1,
        },
        0,
    );
    assert_eq!(
        accepted.ok(),
        Some(1),
        "the refusals consumed no sequence number"
    );
}

/// On a service writer's merger each entry reaches the readers of its framing
/// only: the frame to a service reader, the body to any other reader.
#[test]
fn a_service_writer_entry_reaches_only_the_readers_of_its_framing() {
    use crate::core::rt::{
        framing_gate, Claim, IndexEntry, IndexRing, MergerReader, SlabPool, TopicMerger,
    };
    let pool = SlabPool::new();
    let merger = TopicMerger::new();
    merger.mark_service_writer();
    let service_ring = Arc::new(IndexRing::with_capacity(16));
    let plain_ring = Arc::new(IndexRing::with_capacity(16));
    let noop: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    let service = MergerReader::new(Arc::clone(&service_ring), Arc::clone(&noop))
        .gated(Some(framing_gate(true, None)));
    let plain =
        MergerReader::new(Arc::clone(&plain_ring), noop).gated(Some(framing_gate(false, None)));
    assert!(merger.add_reader(service));
    assert!(merger.add_reader(plain));

    // The gates read the payload of each entry, so both are written to the
    // slab. The frame is one our own encoder builds: the service gate reads
    // its family from the bytes.
    let frame_bytes = encode_oob(RELATED_GUID, 1, false, &[7u8; 75]);
    let frame_len = u32::try_from(frame_bytes.len()).expect("frame length");
    let (frame_handle, _) = pool
        .reserve_and_write(&frame_bytes, Claim::Writer)
        .expect("frame slab");
    let (body_handle, _) = pool
        .reserve_and_write(&[9u8; 90], Claim::Writer)
        .expect("body slab");
    let mut frame = IndexEntry::new(1, frame_handle, frame_len);
    frame.set_service_frame();
    let body = IndexEntry::new(1, body_handle, 90);
    // The gated-out registration makes each push report false: the rings say
    // what was delivered.
    merger.push(frame, &pool);
    merger.push(body, &pool);

    let taken = service_ring
        .pop()
        .expect("the service reader takes the frame");
    assert!(taken.is_service_frame());
    assert_eq!(taken.len, frame_len);
    assert!(
        service_ring.pop().is_none(),
        "the service reader takes no body"
    );
    let taken = plain_ring.pop().expect("the plain reader takes the body");
    assert!(!taken.is_service_frame());
    assert_eq!(taken.len, 90);
    assert!(
        plain_ring.pop().is_none(),
        "the plain reader takes no frame"
    );
}

/// A plain writer's merger does not split its entries: every reader takes them.
#[test]
fn a_plain_writer_entry_reaches_every_reader() {
    use crate::core::rt::{IndexEntry, IndexRing, MergerReader, SlabHandle, SlabPool, TopicMerger};
    let pool = SlabPool::new();
    let merger = TopicMerger::new();
    let first_ring = Arc::new(IndexRing::with_capacity(16));
    let second_ring = Arc::new(IndexRing::with_capacity(16));
    let noop: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
    assert!(merger.add_reader(MergerReader::new(
        Arc::clone(&first_ring),
        Arc::clone(&noop)
    )));
    assert!(merger.add_reader(MergerReader::new(Arc::clone(&second_ring), noop)));

    let body = IndexEntry::new(1, SlabHandle::legacy_handle_to_primary(42), 90);
    assert!(merger.push(body, &pool));

    assert_eq!(first_ring.pop().map(|e| e.len), Some(90));
    assert_eq!(second_ring.pop().map(|e| e.len), Some(90));
}

/// A match change between the caller's read of the family mask and its write
/// does not fail the write: the request is framed for the family matched when
/// it is written.
#[test]
fn a_request_written_after_the_matched_family_changed_takes_the_new_family() {
    let (_lease, p) = participant("c7_family_change");
    let topic = "rq/c7_change";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    let (_oob_sock, oob_addr) = bind_capture();
    announce_participant(&fsm, &reg, OOB_READER_PREFIX, VENDOR_EPROSIMA, oob_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, OOB_READER_PREFIX, oob_addr));
    reg.register_reader_locator(GUID::new(OOB_READER_PREFIX, READER_EID), oob_addr);
    wait_for_mask(&writer, 1);
    // The caller reads the mask: the OOB family.
    assert_eq!(writer.service_family_mask(), Some(1));

    // The OOB server departs and an IB16 server matches.
    fsm.remove_participant(GUID::new(OOB_READER_PREFIX, PARTICIPANT_EID));
    let (ib16_sock, ib16_addr) = bind_capture();
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, IB16_READER_PREFIX, ib16_addr));
    reg.register_reader_locator(GUID::new(IB16_READER_PREFIX, READER_EID), ib16_addr);
    wait_for_mask(&writer, 2);

    // A write that takes the earlier read is refused, as it always was.
    let stale = writer.write_service(
        &Sample { v: 1 },
        ServiceIdentity::Request {
            reply_reader: RELATED_GUID,
        },
        1,
    );
    assert!(
        stale.is_err(),
        "a write that takes the earlier read is refused"
    );

    // The request is written in the family matched now.
    let (_sn, family) = writer
        .write_service_request(&Sample { v: 2 }, RELATED_GUID, IB16_PREFIX)
        .expect("the request is written in the family matched when it is written");
    assert_eq!(family, FAMILY_IB16);
    let packets = drain(&ib16_sock);
    assert!(
        received(&packets)
            .iter()
            .any(|r| matches!(r, Received::Ib16 { prefix, .. } if *prefix == IB16_PREFIX)),
        "the IB16 server gets the request with the given prefix"
    );
}

/// Servers of two wire families take no request: the caller must not send one
/// that only some of them can read.
#[test]
fn a_request_with_servers_of_two_wire_families_is_refused() {
    let (_lease, p) = participant("c7_two_families");
    let topic = "rq/c7_two";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    for (prefix, vendor) in [
        (OOB_READER_PREFIX, VENDOR_EPROSIMA),
        (IB16_READER_PREFIX, VENDOR_CYCLONE),
    ] {
        let (_sock, addr) = bind_capture();
        announce_participant(&fsm, &reg, prefix, vendor, addr);
        fsm.handle_sedp(reader_sedp(topic, type_name, prefix, addr));
        reg.register_reader_locator(GUID::new(prefix, READER_EID), addr);
    }
    wait_for_mask(&writer, 3);

    let refused = writer.write_service_request(&Sample { v: 1 }, RELATED_GUID, IB16_PREFIX);
    assert!(
        refused.is_err(),
        "servers of two wire families take no request"
    );
}

/// With no matched server a request is framed as OOB, as it always was: it
/// reaches nobody.
#[test]
fn a_request_with_no_matched_server_is_framed_as_oob() {
    let (_lease, p) = participant("c7_no_server");
    let writer = p
        .topic::<Sample>("rq/c7_none")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let (_sn, family) = writer
        .write_service_request(&Sample { v: 1 }, RELATED_GUID, IB16_PREFIX)
        .expect("a request with no matched server is written");
    assert_eq!(family, FAMILY_OOB_REQUEST);
}

/// Servers of the IB16 family alone take the request framed with the prefix
/// the caller gives.
#[test]
fn a_request_to_ib16_servers_carries_the_given_prefix() {
    let (_lease, p) = participant("c7_ib16_only");
    let topic = "rq/c7_ib16";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let type_name = <Sample as DDS>::type_descriptor().type_name;
    let (ib16_sock, ib16_addr) = bind_capture();
    announce_participant(&fsm, &reg, IB16_READER_PREFIX, VENDOR_CYCLONE, ib16_addr);
    fsm.handle_sedp(reader_sedp(topic, type_name, IB16_READER_PREFIX, ib16_addr));
    reg.register_reader_locator(GUID::new(IB16_READER_PREFIX, READER_EID), ib16_addr);
    wait_for_mask(&writer, 2);

    let (_sn, family) = writer
        .write_service_request(&Sample { v: 3 }, RELATED_GUID, IB16_PREFIX)
        .expect("the request is written to the IB16 servers");
    assert_eq!(family, FAMILY_IB16);
    let packets = drain(&ib16_sock);
    assert!(
        received(&packets)
            .iter()
            .any(|r| matches!(r, Received::Ib16 { prefix, .. } if *prefix == IB16_PREFIX)),
        "the IB16 server gets the request carrying the given prefix"
    );
}

/// A service endpoint has no coherent or group presentation: the writer refuses
/// it at creation with an explicit error.
#[test]
fn a_service_writer_refuses_coherent_presentation() {
    let (_lease, p) = participant("svc_refuse_coherent_writer");
    let built = p
        .topic::<Sample>("rq/refuse_coherent_writer")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4).presentation_topic_coherent())
        .build();
    assert!(
        matches!(built, Err(crate::dds::Error::InvalidQos(_))),
        "a service writer refuses coherent presentation with InvalidQos"
    );
}

/// A service endpoint supports only VOLATILE durability: a writer that asks
/// for TRANSIENT_LOCAL is refused at creation.
#[test]
fn a_service_writer_refuses_transient_local_durability() {
    let (_lease, p) = participant("svc_refuse_durable_writer");
    let built = p
        .topic::<Sample>("rq/refuse_durable_writer")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4).transient_local())
        .build();
    assert!(
        matches!(built, Err(crate::dds::Error::InvalidQos(_))),
        "a service writer refuses TRANSIENT_LOCAL with InvalidQos"
    );
}

/// A service reader refuses coherent presentation at creation.
#[test]
fn a_service_reader_refuses_coherent_presentation() {
    let (_lease, p) = participant("svc_refuse_coherent_reader");
    let built = p
        .topic::<Sample>("rq/refuse_coherent_reader")
        .expect("topic")
        .reader()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4).presentation_topic_coherent())
        .build();
    assert!(
        matches!(built, Err(crate::dds::Error::InvalidQos(_))),
        "a service reader refuses coherent presentation with InvalidQos"
    );
}

/// A service reader refuses any durability other than VOLATILE at creation.
#[test]
fn a_service_reader_refuses_transient_local_durability() {
    let (_lease, p) = participant("svc_refuse_durable_reader");
    let built = p
        .topic::<Sample>("rq/refuse_durable_reader")
        .expect("topic")
        .reader()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4).transient_local())
        .build();
    assert!(
        matches!(built, Err(crate::dds::Error::InvalidQos(_))),
        "a service reader refuses TRANSIENT_LOCAL with InvalidQos"
    );
}

// ---------------------------------------------------------------------------
// Fragmented service samples: a sample larger than one DATA goes out as
// DATA_FRAG, an OOB identity in every fragment.
// ---------------------------------------------------------------------------

/// Vendor of an hdds peer: its service samples are OOB.
const VENDOR_HDDS: u16 = 0x011A;
/// Length of the large sample bodies of the fixtures below.
const LARGE_BODY: usize = 64 * 1024;

/// A sample with a body of any length.
#[derive(Debug, Clone, PartialEq, crate::DDS)]
struct Big {
    body: Vec<u8>,
}

/// A body of `len` bytes that no reordering or truncation can leave intact.
fn big_sample(len: usize) -> Big {
    Big {
        body: (0..len)
            .map(|i| u8::try_from(i % 251).expect("below 251"))
            .collect(),
    }
}

/// The CDR body `sample` is written with at `version`: the encoder the write
/// path uses.
fn encoded_body_of<T: DDS>(version: crate::dds::CdrVersion, sample: &T) -> Vec<u8> {
    let scratch = std::sync::Mutex::new(Vec::new());
    let encoded =
        crate::dds::encode_scratch::encode_into(&scratch, sample, version).expect("encode");
    encoded.bytes().to_vec()
}

/// One DATA_FRAG submessage a capture socket received, decoded by hand from
/// RTPS v2.5 9.4.5.4: id 0x16, flags bit 0 little endian and bit 1 inline QoS
/// present; after the 4-byte submessage header come extraFlags,
/// octetsToInlineQos, readerId, writerId, writerSN, fragmentStartingNum,
/// fragmentsInSubmessage, fragmentSize and sampleSize, then the inline QoS
/// when present, then the fragment bytes.
#[derive(Debug)]
struct Fragment {
    seq: u64,
    first: u32,
    count: u16,
    fragment_size: u16,
    sample_size: u32,
    pids: BTreeMap<u16, Vec<u8>>,
    data: Vec<u8>,
}

/// Every DATA_FRAG submessage of the captured packets, in capture order.
fn fragments_of(packets: &[Vec<u8>]) -> Vec<Fragment> {
    const DATA_FRAG: u8 = 0x16;
    let mut out = Vec::new();
    for pkt in packets {
        let mut at = 20;
        while at + 4 <= pkt.len() {
            let (id, flags) = (pkt[at], pkt[at + 1]);
            let len = if flags & 0x01 != 0 {
                usize::from(u16::from_le_bytes([pkt[at + 2], pkt[at + 3]]))
            } else {
                usize::from(u16::from_be_bytes([pkt[at + 2], pkt[at + 3]]))
            };
            let start = at + 4;
            let end = (start + len).min(pkt.len());
            at = end;
            if id != DATA_FRAG {
                continue;
            }
            assert!(
                flags & 0x01 != 0,
                "the fixtures write DATA_FRAG little endian"
            );
            let body = &pkt[start..end];
            let oti = usize::from(u16::from_le_bytes([body[2], body[3]]));
            let mut pids = BTreeMap::new();
            let mut data_at = 4 + oti;
            let has_qos = flags & 0x02 != 0;
            if has_qos {
                let mut p = data_at;
                loop {
                    let pid = u16::from_le_bytes([body[p], body[p + 1]]);
                    let plen = usize::from(u16::from_le_bytes([body[p + 2], body[p + 3]]));
                    if pid == 0x0001 {
                        data_at = p + 4;
                        break;
                    }
                    pids.insert(pid, body[p + 4..p + 4 + plen].to_vec());
                    p += 4 + plen;
                }
            }
            out.push(Fragment {
                seq: sequence_at(&body[12..20]),
                first: u32::from_le_bytes([body[20], body[21], body[22], body[23]]),
                count: u16::from_le_bytes([body[24], body[25]]),
                fragment_size: u16::from_le_bytes([body[26], body[27]]),
                sample_size: u32::from_le_bytes([body[28], body[29], body[30], body[31]]),
                pids,
                data: body[data_at..].to_vec(),
            });
        }
    }
    out
}

/// The writer sequence numbers that have at least one DATA_FRAG in `packets`.
fn fragmented_seqs(packets: &[Vec<u8>]) -> Vec<u64> {
    let mut seqs: Vec<u64> = fragments_of(packets).iter().map(|f| f.seq).collect();
    seqs.sort_unstable();
    seqs.dedup();
    seqs
}

/// Everything `sock` receives in a fixed window. A live RELIABLE writer
/// keeps sending HEARTBEATs, so `drain`, which stops at the first quiet
/// moment, would read for as long as the writer announces (and past the
/// lease of the fake peers); a sample the writer has already sent is in the
/// socket buffer when this starts.
fn drain_window(sock: &UdpSocket) -> Vec<Vec<u8>> {
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .expect("set timeout");
    let until = Instant::now() + Duration::from_millis(500);
    let mut packets = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < until {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            packets.push(buf[..n].to_vec());
        }
    }
    packets
}

/// The submessage ids of each captured packet, for failure messages.
fn submessage_ids(packets: &[Vec<u8>]) -> Vec<Vec<u8>> {
    packets
        .iter()
        .map(|pkt| {
            let mut ids = Vec::new();
            let mut at = 20;
            while at + 4 <= pkt.len() {
                ids.push(pkt[at]);
                let flags = pkt[at + 1];
                let len = if flags & 0x01 != 0 {
                    usize::from(u16::from_le_bytes([pkt[at + 2], pkt[at + 3]]))
                } else {
                    usize::from(u16::from_be_bytes([pkt[at + 2], pkt[at + 3]]))
                };
                at += 4 + len;
            }
            ids
        })
        .collect()
}

/// The count of DATA submessages (not fragments) in `packets`.
fn whole_data_count(packets: &[Vec<u8>]) -> usize {
    packets.iter().map(|p| data_submessages(p).len()).sum()
}

/// One sample put back together from its fragments, and what each fragment
/// carried in inline QoS (in fragment-number order).
#[derive(Debug)]
struct Reassembled {
    fragment_pids: Vec<BTreeMap<u16, Vec<u8>>>,
    /// The serialized payload: encapsulation header, then the body.
    payload: Vec<u8>,
}

/// Puts the fragments of writer sequence number `seq` together by their
/// numbers, requiring every number from 1 to the last to be present once and
/// the total to be the announced sample size.
fn reassemble(packets: &[Vec<u8>], seq: u64) -> Reassembled {
    let mut frags: Vec<Fragment> = fragments_of(packets)
        .into_iter()
        .filter(|f| f.seq == seq)
        .collect();
    assert!(!frags.is_empty(), "no DATA_FRAG of sequence number {seq}");
    frags.sort_by_key(|f| f.first);
    let sample_size = frags[0].sample_size;
    let fragment_size = usize::from(frags[0].fragment_size);
    let want = usize::try_from(sample_size)
        .expect("sample size fits")
        .div_ceil(fragment_size);
    assert_eq!(
        frags.len(),
        want,
        "every fragment of the sample is present once"
    );
    let mut payload = Vec::new();
    for (index, frag) in frags.iter().enumerate() {
        assert_eq!(
            usize::try_from(frag.first).expect("fits"),
            index + 1,
            "fragment numbers run 1..=n without a hole or a repeat"
        );
        assert_eq!(frag.count, 1, "one fragment per submessage");
        assert_eq!(frag.sample_size, sample_size, "one sample size");
        assert_eq!(usize::from(frag.fragment_size), fragment_size);
        payload.extend_from_slice(&frag.data);
    }
    assert_eq!(
        payload.len(),
        usize::try_from(sample_size).expect("fits"),
        "the fragments add up to the announced sample size"
    );
    Reassembled {
        fragment_pids: frags.iter().map(|f| f.pids.clone()).collect(),
        payload,
    }
}

/// The 24-byte value of an OOB identity PID: the related GUID, then the
/// sequence number as a high word and a low word, little endian.
fn oob_identity_value(guid: [u8; 16], sn: u64) -> Vec<u8> {
    let mut value = guid.to_vec();
    value.extend_from_slice(&u32::try_from(sn >> 32).expect("high").to_le_bytes());
    value.extend_from_slice(&u32::try_from(sn & 0xFFFF_FFFF).expect("low").to_le_bytes());
    value
}

/// What a reassembled OOB sample must be: the same identity in the inline
/// QoS of every fragment under both PIDs, and the payload the body alone
/// makes.
fn assert_oob_sample(got: &Reassembled, related_sn: u64, body: &[u8]) {
    let want = oob_identity_value(RELATED_GUID, related_sn);
    assert!(got.fragment_pids.len() > 1, "the sample is fragmented");
    for (index, pids) in got.fragment_pids.iter().enumerate() {
        assert_eq!(
            pids.get(&0x0083),
            Some(&want),
            "PID 0x0083 in fragment {}",
            index + 1
        );
        assert_eq!(
            pids.get(&0x800f),
            Some(&want),
            "PID 0x800f in fragment {}",
            index + 1
        );
        assert_eq!(
            pids,
            &got.fragment_pids[0],
            "fragment {} carries the same inline QoS as fragment 1",
            index + 1
        );
    }
    assert_eq!(got.payload[1] & 0x01, 1, "a little-endian encapsulation");
    assert_eq!(
        &got.payload[4..],
        body,
        "the payload is the encapsulation, then the body"
    );
}

/// What a reassembled IB16 sample must be: no inline QoS anywhere, and the
/// 16 prefix bytes at the start of the serialized body.
fn assert_ib16_sample(got: &Reassembled, body: &[u8]) {
    assert!(
        got.fragment_pids.iter().all(BTreeMap::is_empty),
        "an IB16 sample carries no identity PID and no inline QoS"
    );
    assert_eq!(got.payload[1] & 0x01, 1, "a little-endian encapsulation");
    assert_eq!(
        &got.payload[4..4 + 16],
        &IB16_PREFIX,
        "the prefix starts the body after the encapsulation"
    );
    assert_eq!(&got.payload[4 + 16..], body, "the body follows the prefix");
}

/// A service writer of `Big` with one matched reader of `vendor`, its
/// capture socket, and the sample the writer sends.
struct LargeFixture {
    _lease: crate::test_support::domains::DomainLease,
    _participant: Arc<crate::dds::Participant>,
    writer: crate::dds::DataWriter<Big>,
    capture: UdpSocket,
}

fn large_fixture(name: &str, vendor: u16, prefix: [u8; 12], mask: u8) -> LargeFixture {
    let (lease, p) = participant(name);
    let topic = format!("rr/{name}");
    let writer = p
        .topic::<Big>(&topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let fsm = p.discovery_fsm.as_ref().expect("discovery").clone();
    let reg = fsm.endpoint_registry();
    let (capture, addr) = bind_capture();
    let type_name = <Big as DDS>::type_descriptor().type_name;
    announce_participant(&fsm, &reg, prefix, vendor, addr);
    fsm.handle_sedp(reader_sedp(&topic, type_name, prefix, addr));
    reg.register_reader_locator(GUID::new(prefix, READER_EID), addr);
    wait_for_mask(&writer, mask);
    LargeFixture {
        _lease: lease,
        _participant: p,
        writer,
        capture,
    }
}

fn reply_identity() -> ServiceIdentity {
    ServiceIdentity::Reply {
        related_guid: RELATED_GUID,
        related_sn: 42,
    }
}

fn ib16_identity() -> ServiceIdentity {
    ServiceIdentity::Ib16 {
        prefix: IB16_PREFIX,
    }
}

/// Writes a 64 KB sample to a fixture and returns what its reader captured.
fn write_large(fixture: &LargeFixture, identity: ServiceIdentity) -> (u64, Vec<Vec<u8>>, Vec<u8>) {
    let sample = big_sample(LARGE_BODY);
    let body = encoded_body_of(fixture.writer.effective_cdr_version(), &sample);
    let sn = fixture
        .writer
        .write_service(&sample, identity, 0)
        .expect("a service sample larger than one DATA is sent, not refused");
    (sn, drain_window(&fixture.capture), body)
}

/// A 64 KB OOB reply to an hdds peer goes out as DATA_FRAG, its identity in
/// the first fragment's inline QoS.
#[test]
fn a_large_oob_reply_to_an_hdds_peer_is_sent_as_data_frag() {
    let fixture = large_fixture("r6_oob_hdds", VENDOR_HDDS, OOB_READER_PREFIX, 1);
    let (sn, packets, body) = write_large(&fixture, reply_identity());
    assert_eq!(
        whole_data_count(&packets),
        0,
        "no DATA: the sample is fragmented"
    );
    assert_eq!(fragmented_seqs(&packets), vec![sn]);
    assert_oob_sample(&reassemble(&packets, sn), 42, &body);
}

/// The same reply to a Fast DDS peer.
#[test]
fn a_large_oob_reply_to_a_fast_dds_peer_is_sent_as_data_frag() {
    let fixture = large_fixture("r6_oob_fastdds", VENDOR_EPROSIMA, OOB_READER_PREFIX, 1);
    let (sn, packets, body) = write_large(&fixture, reply_identity());
    assert_eq!(
        whole_data_count(&packets),
        0,
        "no DATA: the sample is fragmented"
    );
    assert_eq!(fragmented_seqs(&packets), vec![sn]);
    assert_oob_sample(&reassemble(&packets, sn), 42, &body);
}

/// A 64 KB IB16 reply to a Cyclone peer: the prefix starts the serialized body,
/// so it lands in the first fragment.
#[test]
fn a_large_ib16_reply_to_a_cyclone_peer_is_sent_as_data_frag() {
    let fixture = large_fixture("r6_ib16_cyclone", VENDOR_CYCLONE, IB16_READER_PREFIX, 2);
    let (sn, packets, body) = write_large(&fixture, ib16_identity());
    assert_eq!(
        whole_data_count(&packets),
        0,
        "no DATA: the sample is fragmented"
    );
    assert_eq!(fragmented_seqs(&packets), vec![sn]);
    assert_ib16_sample(&reassemble(&packets, sn), &body);
}

/// The fields of a fragment that the same sample must repeat wherever it is
/// sent from: its place, geometry, inline QoS and bytes.
type FragmentView = (u32, u16, u32, BTreeMap<u16, Vec<u8>>, Vec<u8>);

fn views_of(packets: &[Vec<u8>], seq: u64) -> Vec<FragmentView> {
    let mut views: Vec<FragmentView> = fragments_of(packets)
        .into_iter()
        .filter(|f| f.seq == seq)
        .map(|f| (f.first, f.fragment_size, f.sample_size, f.pids, f.data))
        .collect();
    views.sort_by_key(|view| view.0);
    views
}

/// The same fragments leave the writer whichever door they take: the live
/// send, the repair of a NACK and the repair of a NACK_FRAG.
#[test]
fn a_service_sample_has_the_same_fragments_live_and_in_both_repairs() {
    use super::nack::WriterNackFragHandler;
    use crate::engine::NackFragHandler;
    use crate::reliability::ChangeMetadata;
    let fixture = large_fixture("r6_same_fragments", VENDOR_EPROSIMA, OOB_READER_PREFIX, 1);
    let (sn, live_packets, body) = write_large(&fixture, reply_identity());
    let live = views_of(&live_packets, sn);
    assert!(live.len() > 2, "the sample is fragmented");
    let count = u32::try_from(live.len()).expect("fits");
    let live_size = live[0].1;

    // The same frame journaled as the live write journals it: the live
    // fragment size and the writer's encoding.
    let journal = |fx: &RepairFixture| {
        fx.cache
            .insert_with_metadata(
                3,
                &crate::dds::service_frame::build_frame(reply_identity(), 0, &body),
                0,
                ChangeMetadata {
                    cdr_version: fixture.writer.effective_cdr_version(),
                    frag_size: live_size,
                    ..ChangeMetadata::user_data()
                },
            )
            .expect("journal the sample");
    };
    let fx = repair_fixture(71);
    journal(&fx);
    let handler = WriterNackHandler::new(
        "rr/r6_same_fragments".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        fx.cfg,
    );
    let reader = GUID::new(OOB_READER_PREFIX, READER_EID);
    let acknack = builder::build_acknack_packet(
        OOB_READER_PREFIX,
        OUR_PREFIX,
        READER_EID,
        WRITER_EID,
        3,
        &[3],
        1,
    );
    handler.on_nack(&acknack, Some(reader.as_bytes()));
    let nacked = views_of(&drain(&fx.oob_sock), 3);
    assert_eq!(nacked, live, "the repair of a NACK repeats the live send");

    let ctx = writer_ctx();
    let fx = repair_fixture(72);
    journal(&fx);
    let frag_handler = WriterNackFragHandler::new(
        "rr/r6_same_fragments".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        ctx.writer_entity_id,
        fx.cfg,
    );
    let wanted: Vec<u32> = (1..=count).collect();
    frag_handler.on_nack_frag(&ctx.writer_entity_id, 3, &wanted, Some(reader.as_bytes()));
    let nack_frag = views_of(&drain(&fx.oob_sock), 3);
    assert_eq!(
        nack_frag, live,
        "the repair of a NACK_FRAG repeats the live send"
    );
}

/// Overwrites a DATA_FRAG packet of the shape `build_data_frag_packets_ts`
/// makes (RTPS header, INFO_TS, one DATA_FRAG submessage) with the same
/// fragment and no inline QoS.
fn without_inline_qos(packet: &[u8]) -> Vec<u8> {
    const SUBMESSAGE: usize = 32;
    const FIXED_END: usize = SUBMESSAGE + 4 + 32;
    assert_eq!(packet[SUBMESSAGE], 0x16, "a DATA_FRAG submessage");
    if packet[SUBMESSAGE + 1] & 0x02 == 0 {
        return packet.to_vec();
    }
    let mut at = FIXED_END;
    loop {
        let pid = u16::from_le_bytes([packet[at], packet[at + 1]]);
        let len = usize::from(u16::from_le_bytes([packet[at + 2], packet[at + 3]]));
        at += 4 + len;
        if pid == 0x0001 {
            break;
        }
    }
    let removed = at - FIXED_END;
    let mut out = packet[..FIXED_END].to_vec();
    out.extend_from_slice(&packet[at..]);
    out[SUBMESSAGE + 1] &= !0x02;
    let body = u16::from_le_bytes([out[SUBMESSAGE + 2], out[SUBMESSAGE + 3]]);
    let shrunk = body - u16::try_from(removed).expect("fits");
    out[SUBMESSAGE + 2..SUBMESSAGE + 4].copy_from_slice(&shrunk.to_le_bytes());
    out
}

/// A receiver that takes the identity of a sample from the first fragment it
/// receives (Fast DDS does) must find it there whichever fragment that is:
/// with fragment 1 arriving last, and only one fragment carrying its inline
/// QoS, the reassembled sample still has its identity, whichever fragment
/// that one is.
#[test]
fn a_reassembly_with_fragment_one_last_yields_the_identity_from_any_fragment() {
    use crate::dds::service_frame::build_frame;
    let fixture = large_fixture(
        "r6_fragment_one_last",
        VENDOR_EPROSIMA,
        OOB_READER_PREFIX,
        1,
    );
    let guid = fixture.writer.endpoint_guid_bytes().expect("endpoint guid");
    let (sn, packets, body) = write_large(&fixture, reply_identity());
    let mut by_number: Vec<(u32, Vec<u8>)> = fragments_of(&packets)
        .iter()
        .map(|f| f.first)
        .zip(packets.iter().cloned())
        .collect();
    by_number.sort_by_key(|(number, _)| *number);
    let last = by_number.len();
    assert!(last > 2, "the sample is fragmented");
    for keeper in [1, 2, last / 2, last] {
        // Fragment 1 last, the others in order: only `keeper` has its QoS.
        let mut order: Vec<&(u32, Vec<u8>)> = by_number[1..].iter().collect();
        order.push(&by_number[0]);
        let arriving: Vec<Vec<u8>> = order
            .into_iter()
            .map(|(number, packet)| {
                if usize::try_from(*number).expect("fits") == keeper {
                    packet.clone()
                } else {
                    without_inline_qos(packet)
                }
            })
            .collect();
        let got = route_to_service_subscriber(&arriving, guid, FAMILY_OOB);
        assert_eq!(
            got,
            vec![(sn, build_frame(reply_identity(), 0, &body))],
            "the identity carried by fragment {keeper} alone reaches the subscriber"
        );
    }
}

/// A subscriber of a service topic that keeps every (sequence number, frame).
struct FrameCapture {
    topic: String,
    got: std::sync::Mutex<Vec<(u64, Vec<u8>)>>,
}

impl crate::engine::Subscriber for FrameCapture {
    fn topic_name(&self) -> &str {
        &self.topic
    }
    fn reader_entity_id(&self) -> Option<[u8; 4]> {
        Some(READER_EID)
    }
    fn on_data(&self, _topic: &str, seq: u64, data: &[u8]) {
        self.got
            .lock()
            .expect("capture lock")
            .push((seq, data.to_vec()));
    }
    fn service_endpoint(&self) -> bool {
        true
    }
}

/// Feeds captured DATA_FRAG packets of `writer` to the receive router, as a
/// service subscriber of the writer's `family` would be fed, and returns the
/// (sequence number, frame) pairs the subscriber got.
fn route_to_service_subscriber(
    packets: &[Vec<u8>],
    writer: [u8; 16],
    family: u8,
) -> Vec<(u64, Vec<u8>)> {
    use crate::core::discovery::multicast::classify_rtps;
    use crate::core::discovery::FragmentBuffer;
    use crate::engine::{RouterMetrics, TopicRegistry};
    let topic = "rr/r6_round_trip";
    let registry = TopicRegistry::new();
    let subscriber = Arc::new(FrameCapture {
        topic: topic.to_string(),
        got: std::sync::Mutex::new(Vec::new()),
    });
    registry
        .register_subscriber(subscriber.clone())
        .expect("register subscriber");
    registry.register_writer_guid(writer, topic.to_string());
    registry.register_writer_service_family(writer, Some(family), false);
    let metrics = RouterMetrics::new();
    let buffer = std::sync::Mutex::new(FragmentBuffer::new(8, 5_000));
    let mut statuses = Vec::new();
    for packet in packets {
        let (_kind, offset, meta, _ctx) = classify_rtps(packet);
        if meta.is_none() {
            continue;
        }
        statuses.push(crate::engine::router::route_data_frag_packet(
            packet,
            packet.len(),
            offset,
            meta.as_ref(),
            &buffer,
            &registry,
            &metrics,
        ));
    }
    let got = subscriber.got.lock().expect("capture lock").clone();
    assert!(
        !got.is_empty(),
        "nothing delivered; the router answered {:?}",
        statuses
            .iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
    );
    got
}

/// What a service subscriber receives when the fragments of a large sample
/// reach the router: the frame with the identity the sender gave.
#[test]
fn a_large_service_sample_round_trips_through_the_router_as_a_frame() {
    use crate::dds::service_frame::build_frame;
    for (name, vendor, prefix, mask, identity, family) in [
        (
            "r6_round_oob",
            VENDOR_HDDS,
            OOB_READER_PREFIX,
            1,
            reply_identity(),
            FAMILY_OOB,
        ),
        (
            "r6_round_ib16",
            VENDOR_CYCLONE,
            IB16_READER_PREFIX,
            2,
            ib16_identity(),
            FAMILY_IB16,
        ),
    ] {
        let fixture = large_fixture(name, vendor, prefix, mask);
        let guid = fixture.writer.endpoint_guid_bytes().expect("endpoint guid");
        let (sn, packets, body) = write_large(&fixture, identity);
        let got = route_to_service_subscriber(&packets, guid, family);
        assert_eq!(
            got,
            vec![(sn, build_frame(identity, 0, &body))],
            "{name}: the subscriber gets the frame with the sender's identity"
        );
    }
}

/// A fixture of the repair tests: a service writer's journal with one large
/// OOB frame (seq 1) and one large IB16 frame (seq 2), and the two readers.
struct RepairFixture {
    _lease: crate::test_support::domains::DomainLease,
    oob_sock: UdpSocket,
    ib16_sock: UdpSocket,
    cache: Arc<HistoryCache>,
    transport: Arc<UdpTransport>,
    cfg: RetransmitCfg,
    oob_body: Vec<u8>,
    ib16_body: Vec<u8>,
}

fn repair_fixture(participant_index: u8) -> RepairFixture {
    use crate::dds::service_frame::build_frame;
    let lease = crate::test_support::domains::unique_domain();
    let transport = transport_on(lease.id(), participant_index);
    let (oob_sock, oob_addr) = bind_capture();
    let (ib16_sock, ib16_addr) = bind_capture();
    let reg = EndpointRegistry::new();
    let fsm = peers_fsm(&reg, oob_addr, ib16_addr);
    let cache = history_cache();
    let sample = big_sample(LARGE_BODY);
    let body = encoded_body_of(crate::dds::CdrVersion::Xcdr2, &sample);
    cache
        .insert(1, &build_frame(reply_identity(), 0, &body))
        .expect("journal OOB frame");
    cache
        .insert(2, &build_frame(ib16_identity(), 0, &body))
        .expect("journal IB16 frame");
    let cfg = RetransmitCfg {
        service: true,
        rtps_endpoint: Some(writer_ctx()),
        endpoint_registry: Some(reg),
        canonical_encapsulation_kind: 0x0007,
        ack_track: None,
        frag_route: Arc::new(FragRouteProfile::new(
            u16::try_from(builder::DEFAULT_FRAGMENT_SIZE).expect("fits u16"),
        )),
        discovery_fsm: Some(fsm),
        recorded_family: matched_as_vendors_give(),
    };
    RepairFixture {
        _lease: lease,
        oob_sock,
        ib16_sock,
        cache,
        transport,
        cfg,
        oob_body: body.clone(),
        ib16_body: body,
    }
}

/// A DATA-level NACK of a fragmented service sample resends its fragments in
/// the sample's own family, and the reader of the other family gets a GAP
/// and no fragment.
#[test]
fn a_nack_of_a_fragmented_service_sample_resends_its_fragments_in_its_family() {
    let fx = repair_fixture(65);
    let handler = WriterNackHandler::new(
        "rr/r6_repair".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        fx.cfg,
    );
    for (prefix, reader) in [
        (OOB_READER_PREFIX, GUID::new(OOB_READER_PREFIX, READER_EID)),
        (
            IB16_READER_PREFIX,
            GUID::new(IB16_READER_PREFIX, READER_EID),
        ),
    ] {
        let acknack = builder::build_acknack_packet(
            prefix,
            OUR_PREFIX,
            READER_EID,
            WRITER_EID,
            1,
            &[1, 2],
            1,
        );
        handler.on_nack(&acknack, Some(reader.as_bytes()));
    }
    let oob_packets = drain(&fx.oob_sock);
    let ib16_packets = drain(&fx.ib16_sock);
    assert_eq!(whole_data_count(&oob_packets), 0);
    assert_eq!(whole_data_count(&ib16_packets), 0);
    assert_eq!(
        fragmented_seqs(&oob_packets),
        vec![1],
        "the OOB reader gets fragments of its own sample only"
    );
    assert_oob_sample(&reassemble(&oob_packets, 1), 42, &fx.oob_body);
    assert_eq!(
        gaps_of(&oob_packets),
        vec![(2, 3, 0, READER_EID)],
        "and a GAP for the IB16 sample"
    );
    assert_eq!(
        fragmented_seqs(&ib16_packets),
        vec![2],
        "the IB16 reader gets fragments of its own sample only"
    );
    assert_ib16_sample(&reassemble(&ib16_packets, 2), &fx.ib16_body);
    assert_eq!(
        gaps_of(&ib16_packets),
        vec![(1, 2, 0, READER_EID)],
        "and a GAP for the OOB sample"
    );
}

/// A NACK_FRAG for fragments of a service sample, from a reader of the
/// sample's family, gets exactly those fragments; from a reader of the other
/// family it gets a GAP and no fragment.
#[test]
fn a_nack_frag_of_a_service_sample_resends_exactly_the_fragments_asked() {
    use super::nack::WriterNackFragHandler;
    use crate::engine::NackFragHandler;
    let fx = repair_fixture(66);
    let ctx = writer_ctx();
    let handler = WriterNackFragHandler::new(
        "rr/r6_nack_frag".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        ctx.writer_entity_id,
        fx.cfg,
    );
    let oob_reader = GUID::new(OOB_READER_PREFIX, READER_EID).as_bytes();
    let ib16_reader = GUID::new(IB16_READER_PREFIX, READER_EID).as_bytes();

    // The OOB reader asks for fragments 1, 3 and 5 of its sample; the IB16
    // reader asks for 1 and 2 of its own.
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1, 3, 5], Some(oob_reader));
    handler.on_nack_frag(&ctx.writer_entity_id, 2, &[1, 2], Some(ib16_reader));
    let oob_packets = drain(&fx.oob_sock);
    let ib16_packets = drain(&fx.ib16_sock);
    let oob_frags = fragments_of(&oob_packets);
    assert_eq!(
        oob_frags
            .iter()
            .map(|f| (f.seq, f.first))
            .collect::<Vec<_>>(),
        vec![(1, 1), (1, 3), (1, 5)],
        "exactly the fragments the OOB reader asked for"
    );
    let want = oob_identity_value(RELATED_GUID, 42);
    for frag in &oob_frags {
        assert_eq!(
            frag.pids.get(&0x0083),
            Some(&want),
            "fragment {} carries the identity",
            frag.first
        );
        assert_eq!(frag.pids.get(&0x800f), Some(&want));
    }
    assert!(
        gaps_of(&oob_packets).is_empty(),
        "nothing is retired for a reader that is owed it"
    );
    let ib16_frags = fragments_of(&ib16_packets);
    assert_eq!(
        ib16_frags
            .iter()
            .map(|f| (f.seq, f.first))
            .collect::<Vec<_>>(),
        vec![(2, 1), (2, 2)],
        "exactly the fragments the IB16 reader asked for"
    );
    assert!(ib16_frags.iter().all(|f| f.pids.is_empty()));
    assert_eq!(
        &ib16_frags[0].data[4..4 + 16],
        &IB16_PREFIX,
        "the prefix is at the start of the first fragment's body"
    );
    assert!(gaps_of(&ib16_packets).is_empty());

    // Each reader now asks for fragments of the other family's sample.
    handler.on_nack_frag(&ctx.writer_entity_id, 2, &[1, 2], Some(oob_reader));
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1, 2], Some(ib16_reader));
    let oob_packets = drain(&fx.oob_sock);
    let ib16_packets = drain(&fx.ib16_sock);
    assert!(
        fragments_of(&oob_packets).is_empty(),
        "no fragment of the other family"
    );
    assert!(
        fragments_of(&ib16_packets).is_empty(),
        "no fragment of the other family"
    );
    assert_eq!(gaps_of(&oob_packets), vec![(2, 3, 0, READER_EID)]);
    assert_eq!(gaps_of(&ib16_packets), vec![(1, 2, 0, READER_EID)]);
    assert_eq!(
        info_dst_of_gaps(&oob_packets),
        vec![Some(OOB_READER_PREFIX)],
        "the GAP names the requesting reader's participant"
    );
}

/// The size decision is made on the serialized sample the packet carries, not
/// on the frame: a frame longer than one DATA whose sample still fits is sent
/// whole, and a sample over the limit is fragmented.
#[test]
fn a_service_sample_is_fragmented_by_its_packet_size_not_its_frame_size() {
    // An OOB frame has 25 bytes the packet does not carry; an IB16 frame
    // has one byte more than the sample it carries. The limit is on the
    // serialized sample: 8192 bytes go as one DATA, 8193 as DATA_FRAG.
    for (name, vendor, prefix, mask, identity, header, bodies) in [
        (
            "r6_boundary_oob",
            VENDOR_HDDS,
            OOB_READER_PREFIX,
            1u8,
            reply_identity(),
            0usize,
            // Each entry: (serialized sample length, fragmented)
            [(8192usize, false), (8193, true)],
        ),
        (
            "r6_boundary_ib16",
            VENDOR_CYCLONE,
            IB16_READER_PREFIX,
            2,
            ib16_identity(),
            16,
            [(8192, false), (8193, true)],
        ),
    ] {
        let fixture = large_fixture(name, vendor, prefix, mask);
        for (serialized, fragmented) in bodies {
            // The CDR body of `Big` is a 4-byte length and the bytes, so the
            // byte count that makes a body of `serialized - header` octets:
            let bytes = serialized - header - 4;
            let sample = big_sample(bytes);
            let sn = fixture
                .writer
                .write_service(&sample, identity, 0)
                .expect("the sample is sent");
            let packets = drain_window(&fixture.capture);
            if fragmented {
                assert_eq!(
                    whole_data_count(&packets),
                    0,
                    "{name} {serialized}: fragmented"
                );
                assert_eq!(
                    fragmented_seqs(&packets),
                    vec![sn],
                    "{name} {serialized}: captured {:?}",
                    submessage_ids(&packets)
                );
            } else {
                assert_eq!(
                    whole_data_count(&packets),
                    1,
                    "{name} {serialized}: one DATA"
                );
                assert!(
                    fragments_of(&packets).is_empty(),
                    "{name} {serialized}: no fragment"
                );
            }
        }
    }
}

/// A fragmented sample whose first packet cannot be built is not published,
/// so it takes no sequence number: a RELIABLE reader would NACK the hole
/// forever.
#[test]
fn a_fragmented_packet_that_cannot_be_built_gives_its_sequence_number_back() {
    let (_lease, p) = participant("svc_unbuildable_frag_sn");
    let topic = format!("rr/{}", "t".repeat(65_536));
    let writer = p
        .topic::<Big>(&topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let before = writer.next_seq.load(std::sync::atomic::Ordering::SeqCst);
    let refused = writer.write_service(&big_sample(LARGE_BODY), reply_identity(), 0);
    assert!(refused.is_err(), "the packet cannot be built");
    assert_eq!(
        writer.next_seq.load(std::sync::atomic::Ordering::SeqCst),
        before,
        "the refused sample took no sequence number"
    );
}

/// A plain local reader of a service topic gets a large body whole.
#[test]
fn a_plain_local_reader_of_a_service_topic_gets_a_large_body() {
    let (_lease, p) = participant("r6_plain_local_large");
    let topic = "rr/r6_plain_local_large";
    let writer = p
        .topic::<Big>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let reader = p
        .topic::<Big>(topic)
        .expect("topic")
        .reader()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("plain local reader");
    let deadline = Instant::now() + Duration::from_secs(3);
    while reader.get_matched_publications().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !reader.get_matched_publications().is_empty(),
        "precondition: matched"
    );
    let sample = big_sample(LARGE_BODY);
    writer
        .write_service(&sample, ib16_identity(), 0)
        .expect("a large service sample is sent, not refused");
    let deadline = Instant::now() + Duration::from_secs(5);
    let got = loop {
        match reader.take() {
            Ok(Some(taken)) => break Some(taken),
            Ok(None) => {}
            Err(e) => panic!("take failed: {e:?}"),
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        got,
        Some(sample),
        "the plain reader gets the body, not the frame"
    );
}

// ---------------------------------------------------------------------------
// Repair follows the family recorded at match, never the reader's vendor.
// ---------------------------------------------------------------------------

/// A DATA-level NACK of a fragmented service sample is repaired in the family
/// each reader was matched with, even when its vendor would give the other
/// one: here the Fast DDS peer was recorded IB16 and the Cyclone peer OOB.
#[test]
fn a_repair_follows_the_family_recorded_at_match_not_the_vendor() {
    let mut fx = repair_fixture(67);
    fx.cfg.recorded_family = matched_families(&[
        (OOB_READER_PREFIX, FAMILY_IB16),
        (IB16_READER_PREFIX, FAMILY_OOB),
    ]);
    let handler = WriterNackHandler::new(
        "rr/r6_recorded_repair".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        fx.cfg,
    );
    for (prefix, reader) in [
        (OOB_READER_PREFIX, GUID::new(OOB_READER_PREFIX, READER_EID)),
        (
            IB16_READER_PREFIX,
            GUID::new(IB16_READER_PREFIX, READER_EID),
        ),
    ] {
        let acknack = builder::build_acknack_packet(
            prefix,
            OUR_PREFIX,
            READER_EID,
            WRITER_EID,
            1,
            &[1, 2],
            1,
        );
        handler.on_nack(&acknack, Some(reader.as_bytes()));
    }
    // The reader of the Fast DDS peer was recorded IB16: it gets sample 2.
    let recorded_ib16 = drain(&fx.oob_sock);
    assert_eq!(
        fragmented_seqs(&recorded_ib16),
        vec![2],
        "a reader recorded IB16 is repaired its IB16 sample, whatever its vendor says"
    );
    assert_ib16_sample(&reassemble(&recorded_ib16, 2), &fx.ib16_body);
    assert_eq!(gaps_of(&recorded_ib16), vec![(1, 2, 0, READER_EID)]);
    // The reader of the Cyclone peer was recorded OOB: it gets sample 1.
    let recorded_oob = drain(&fx.ib16_sock);
    assert_eq!(
        fragmented_seqs(&recorded_oob),
        vec![1],
        "a reader recorded OOB is repaired its OOB sample, whatever its vendor says"
    );
    assert_oob_sample(&reassemble(&recorded_oob, 1), 42, &fx.oob_body);
    assert_eq!(gaps_of(&recorded_oob), vec![(2, 3, 0, READER_EID)]);
}

/// A NACK_FRAG is answered in the family recorded at match too.
#[test]
fn a_nack_frag_follows_the_family_recorded_at_match_not_the_vendor() {
    use super::nack::WriterNackFragHandler;
    use crate::engine::NackFragHandler;
    let mut fx = repair_fixture(68);
    fx.cfg.recorded_family = matched_families(&[
        (OOB_READER_PREFIX, FAMILY_IB16),
        (IB16_READER_PREFIX, FAMILY_OOB),
    ]);
    let ctx = writer_ctx();
    let handler = WriterNackFragHandler::new(
        "rr/r6_recorded_nack_frag".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        ctx.writer_entity_id,
        fx.cfg,
    );
    let fast_dds_reader = GUID::new(OOB_READER_PREFIX, READER_EID).as_bytes();
    let cyclone_reader = GUID::new(IB16_READER_PREFIX, READER_EID).as_bytes();
    // Each asks for fragments 1 and 2 of the sample of the family it was
    // recorded with, then for the other family's sample.
    handler.on_nack_frag(&ctx.writer_entity_id, 2, &[1, 2], Some(fast_dds_reader));
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1, 2], Some(cyclone_reader));
    let fast_dds = drain(&fx.oob_sock);
    let cyclone = drain(&fx.ib16_sock);
    assert_eq!(
        fragments_of(&fast_dds)
            .iter()
            .map(|f| (f.seq, f.first))
            .collect::<Vec<_>>(),
        vec![(2, 1), (2, 2)],
        "recorded IB16: the IB16 sample's fragments"
    );
    assert_eq!(
        fragments_of(&cyclone)
            .iter()
            .map(|f| (f.seq, f.first))
            .collect::<Vec<_>>(),
        vec![(1, 1), (1, 2)],
        "recorded OOB: the OOB sample's fragments"
    );
    handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1], Some(fast_dds_reader));
    handler.on_nack_frag(&ctx.writer_entity_id, 2, &[1], Some(cyclone_reader));
    let fast_dds = drain(&fx.oob_sock);
    let cyclone = drain(&fx.ib16_sock);
    assert!(fragments_of(&fast_dds).is_empty() && fragments_of(&cyclone).is_empty());
    assert_eq!(gaps_of(&fast_dds), vec![(1, 2, 0, READER_EID)]);
    assert_eq!(gaps_of(&cyclone), vec![(2, 3, 0, READER_EID)]);
}

/// A reader with no recorded family is sent nothing by a repair: no fragment
/// and no GAP, on the DATA-level door and on the NACK_FRAG door alike.
#[test]
fn a_reader_with_no_recorded_family_is_repaired_nothing() {
    use super::nack::WriterNackFragHandler;
    use crate::engine::NackFragHandler;
    let fx = repair_fixture(69);
    let ctx = writer_ctx();
    // The record exists, but knows only the IB16 peer.
    let record = matched_families(&[(IB16_READER_PREFIX, FAMILY_IB16)]);
    let handler = WriterNackHandler::new(
        "rr/r6_unrecorded".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        RetransmitCfg {
            recorded_family: Arc::clone(&record),
            ..fx.cfg
        },
    );
    let unrecorded = GUID::new(OOB_READER_PREFIX, READER_EID);
    let acknack = builder::build_acknack_packet(
        OOB_READER_PREFIX,
        OUR_PREFIX,
        READER_EID,
        WRITER_EID,
        1,
        &[1, 2],
        1,
    );
    handler.on_nack(&acknack, Some(unrecorded.as_bytes()));
    assert!(
        drain(&fx.oob_sock).is_empty(),
        "a reader with no recorded family gets neither fragments nor a GAP"
    );

    let fx = repair_fixture(70);
    let frag_handler = WriterNackFragHandler::new(
        "rr/r6_unrecorded_frag".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::new(ReliableMetrics::new()),
        ctx.writer_entity_id,
        RetransmitCfg {
            recorded_family: record,
            ..fx.cfg
        },
    );
    frag_handler.on_nack_frag(&ctx.writer_entity_id, 1, &[1], Some(unrecorded.as_bytes()));
    assert!(
        drain(&fx.oob_sock).is_empty(),
        "and a NACK_FRAG from it is not answered either"
    );
}

// ---------------------------------------------------------------------------
// The local leg of a service writer, and its repairs.
// ---------------------------------------------------------------------------

/// The bytes of a local delivery, whatever they are: what a service reader
/// of the framework above this crate receives (a service frame), and what
/// any reader of an unframed topic receives (a body). Typed as `Sample`
/// for matching.
#[derive(Debug, Clone, PartialEq)]
struct RawBytes(Vec<u8>);

impl DDS for RawBytes {
    fn type_descriptor() -> &'static crate::core::types::TypeDescriptor {
        <Sample as DDS>::type_descriptor()
    }

    fn encode(
        &self,
        buf: &mut [u8],
        _version: crate::dds::CdrVersion,
    ) -> crate::dds::Result<usize> {
        if buf.len() < self.0.len() {
            return Err(crate::dds::Error::BufferTooSmall);
        }
        buf[..self.0.len()].copy_from_slice(&self.0);
        Ok(self.0.len())
    }

    fn decode(buf: &[u8], _version: crate::dds::CdrVersion) -> crate::dds::Result<Self> {
        Ok(RawBytes(buf.to_vec()))
    }

    fn encodes_xcdr1_natively() -> bool {
        <Sample as DDS>::encodes_xcdr1_natively()
    }

    fn get_type_object() -> Option<crate::xtypes::CompleteTypeObject> {
        <Sample as DDS>::get_type_object()
    }

    fn nested_type_objects() -> Vec<crate::xtypes::CompleteTypeObject> {
        <Sample as DDS>::nested_type_objects()
    }
}

/// Everything `reader` takes within `window`.
fn take_for(reader: &crate::dds::DataReader<RawBytes>, window: Duration) -> Vec<RawBytes> {
    let until = Instant::now() + window;
    let mut got = Vec::new();
    while Instant::now() < until {
        match reader.take() {
            Ok(Some(sample)) => got.push(sample),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("take failed: {e:?}"),
        }
    }
    got
}

/// A service reader of the local participant takes the OOB frame of a local
/// reply and never an IB16 one: a local pairing is OOB, and an IB16 frame
/// addresses a Cyclone peer's client.
#[test]
fn an_ib16_reply_is_not_delivered_to_a_local_service_reader() {
    use crate::dds::service_frame::{decode, Frame};
    let (_lease, p) = participant("r13a_local_ib16");
    let topic = "rq/r13a_local_ib16";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    let reader = p
        .topic::<RawBytes>(topic)
        .expect("topic")
        .reader()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("local service reader");
    wait_for_mask(&writer, 1);

    // Control: the OOB reply of the same writer reaches the reader as a frame.
    writer
        .write_service(&Sample { v: 1 }, reply_identity(), 0)
        .expect("OOB reply");
    let got = take_for(&reader, Duration::from_millis(700));
    assert_eq!(got.len(), 1, "the OOB reply is delivered: {got:?}");
    assert!(
        matches!(decode(&got[0].0), Some(Frame::Oob { .. })),
        "and it is an OOB frame"
    );

    writer
        .write_service(&Sample { v: 2 }, ib16_identity(), 0)
        .expect("IB16 reply");
    assert_eq!(
        take_for(&reader, Duration::from_millis(700)),
        Vec::<RawBytes>::new(),
        "an IB16 reply never enters the local leg of a service reader"
    );
}

/// A service reader bound to the merger of a PLAIN writer of the same topic
/// takes no sample: a body is not a frame, and it must never be read as one.
#[test]
fn a_local_service_reader_never_takes_a_raw_body_from_a_plain_writer() {
    let (_lease, p) = participant("r13b_plain_writer");
    let topic = "rq/r13b_plain_writer";
    let writer = p
        .topic::<Sample>(topic)
        .expect("topic")
        .writer()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("plain writer");
    let service_reader = p
        .topic::<RawBytes>(topic)
        .expect("topic")
        .reader()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("local service reader");
    let plain_reader = p
        .topic::<RawBytes>(topic)
        .expect("topic")
        .reader()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("plain reader");
    let deadline = Instant::now() + Duration::from_secs(5);
    while (service_reader.get_matched_publications().is_empty()
        || plain_reader.get_matched_publications().is_empty())
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !plain_reader.get_matched_publications().is_empty(),
        "fixture: the plain reader matched the plain writer"
    );
    // The first byte of a body can look like a frame family (1, 2 or 3).
    writer.write(&Sample { v: 0x0101_0101 }).expect("write");

    let body = take_for(&plain_reader, Duration::from_millis(700));
    assert_eq!(body.len(), 1, "control: the plain reader gets the body");
    assert_eq!(
        take_for(&service_reader, Duration::from_millis(700)),
        Vec::<RawBytes>::new(),
        "a service reader gets no raw body from a plain writer"
    );
}

/// A NACK from a reader with no recorded family runs no repair at all: the
/// retransmission counter does not move for a repair nobody sends.
#[test]
fn a_nack_from_a_reader_with_no_recorded_family_is_not_counted() {
    let fx = repair_fixture(73);
    let metrics = Arc::new(ReliableMetrics::new());
    let record = matched_families(&[(IB16_READER_PREFIX, FAMILY_IB16)]);
    let handler = WriterNackHandler::new(
        "rr/r13e_unrecorded".to_string(),
        Arc::clone(&fx.cache),
        Arc::clone(&fx.transport),
        Arc::clone(&metrics),
        RetransmitCfg {
            recorded_family: record,
            ..fx.cfg
        },
    );
    let nack_from = |prefix: [u8; 12]| {
        builder::build_acknack_packet(prefix, OUR_PREFIX, READER_EID, WRITER_EID, 1, &[1, 2], 1)
    };

    handler.on_nack(
        &nack_from(OOB_READER_PREFIX),
        Some(GUID::new(OOB_READER_PREFIX, READER_EID).as_bytes()),
    );
    assert_eq!(
        metrics.retransmit_sent(),
        0,
        "nothing was repaired for the unrecorded reader, so nothing is counted"
    );
    assert!(drain(&fx.oob_sock).is_empty(), "and nothing was sent");

    handler.on_nack(
        &nack_from(IB16_READER_PREFIX),
        Some(GUID::new(IB16_READER_PREFIX, READER_EID).as_bytes()),
    );
    assert!(
        metrics.retransmit_sent() > 0,
        "control: a recorded reader's repair is counted"
    );
}

/// A service endpoint never uses shared memory, so a policy that REQUIRES it
/// can never be met: creation says so, instead of an endpoint that never
/// matches or one that silently stays on UDP.
#[test]
fn a_service_endpoint_refuses_the_require_shm_policy() {
    use crate::transport::shm::ShmPolicy;
    let (_lease, p) = participant("r13f_require");
    let topic = "rq/r13f_require";
    let reader = |policy: ShmPolicy| {
        p.topic::<Sample>(topic)
            .expect("topic")
            .reader()
            .service_endpoint()
            .shm_policy(policy)
            .qos(QoS::best_effort())
            .build()
    };
    let writer = |policy: ShmPolicy| {
        p.topic::<Sample>(topic)
            .expect("topic")
            .writer()
            .service_endpoint()
            .shm_policy(policy)
            .qos(QoS::best_effort())
            .build()
    };
    assert!(
        reader(ShmPolicy::Prefer).is_ok(),
        "control: the same reader with another policy is created"
    );
    assert!(
        writer(ShmPolicy::Prefer).is_ok(),
        "control: the same writer with another policy is created"
    );
    assert!(
        matches!(
            reader(ShmPolicy::Require),
            Err(crate::dds::Error::Config(_))
        ),
        "a service reader refuses ShmPolicy::Require at creation"
    );
    assert!(
        matches!(
            writer(ShmPolicy::Require),
            Err(crate::dds::Error::Config(_))
        ),
        "a service writer refuses ShmPolicy::Require at creation"
    );
}

/// A service writer has no replay: services are VOLATILE (a durable service
/// endpoint is refused at creation), so nothing is ever owed to a reader that
/// matches later, and the writer registers no replay at all.
#[test]
fn a_service_writer_registers_no_replay() {
    let (_lease, p) = participant("r13c_no_replay");
    let service = p
        .topic::<Sample>("rq/r13c_no_replay")
        .expect("topic")
        .writer()
        .service_endpoint()
        .qos(QoS::reliable().keep_last(4))
        .build()
        .expect("service writer");
    assert!(
        service._replay_token.is_none() && service._replay_state.is_none(),
        "a service writer registers no replay"
    );
}
