// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Service samples on the wire.
//!
//! A ROS 2 service request or reply is one DATA, or the DATA_FRAGs of one sample
//! when its serialized body is larger than a DATA carries. Its identity (the pair
//! that ties a reply to its request) travels in one of two families:
//!
//! * `OOB` (family 1): out of band, in the DATA's inline QoS. PID 0x0083
//!   (PID_RELATED_SAMPLE_IDENTITY, reserved by DDS-RPC) and PID 0x800f (the
//!   vendor copy some eProsima releases read) carry the same 24-byte value:
//!   the GUID, then the sequence number as a high `i32` and a low `u32`. The
//!   payload has no prefix. A fragmented sample carries it in every
//!   fragment, so a receiver that reads the identity from the first
//!   fragment it receives finds it. Used toward eProsima and hdds peers.
//! * `IB16` (family 2): in band, as the first 16 bytes of the serialized body
//!   after the encapsulation (an 8-byte writer instance id, then an `i64`
//!   sequence number, both little endian). The reply echoes the 16 bytes.
//!   A fragmented sample carries them at the start of the first fragment.
//!   Used toward Cyclone DDS peers.
//!
//! Inside the core a service sample is a *frame*: one family byte, then the
//! identity that family carries, then the CDR body (without its encapsulation
//! header, which the builder writes). A frame is what the writer journals and
//! what a reader stores, so the repair and the local delivery paths see the
//! same bytes as the network path.
//!
//! Frame layout:
//!
//! | family | bytes                                            |
//! |--------|--------------------------------------------------|
//! | 1      | 1, GUID (16), SN (8, little endian), body        |
//! | 3      | as 1; the DATA goes out with an UNKNOWN identity SN (requests) |
//! | 2      | 2, the 16 IB16 bytes, body                       |

/// OOB family: the identity SN is the frame's SN.
pub const FAMILY_OOB: u8 = 1;
/// IB16 family: the frame carries the 16 prefix bytes.
pub const FAMILY_IB16: u8 = 2;
/// OOB family for a request: the identity SN goes out as UNKNOWN
/// (SequenceNumber_t {-1, 0}); the frame SN is the DATA sequence number.
pub const FAMILY_OOB_REQUEST: u8 = 3;

/// PID_RELATED_SAMPLE_IDENTITY (DDS-RPC, DDSI-RTPS 2.5 Table 9.24).
pub const PID_RELATED_SAMPLE_IDENTITY: u16 = 0x0083;
/// The vendor copy of the identity PID (eProsima's custom PID).
pub const PID_CUSTOM_RELATED_SAMPLE_IDENTITY: u16 = 0x800f;

/// eProsima (Fast DDS) vendor id.
pub const VENDOR_EPROSIMA: u16 = 0x010F;
/// RTI Connext vendor id.
pub const VENDOR_RTI: u16 = 0x0101;
/// Eclipse Cyclone DDS vendor id.
pub const VENDOR_CYCLONE: u16 = 0x0110;
/// hdds vendor id.
pub const VENDOR_HDDS: u16 = 0x011A;

/// Service sequence numbers are in `1..SN_LIMIT`. The OOB space stays below
/// the client sequence space of the IB16 family, which sets bit 62.
pub const SN_LIMIT: u64 = 1 << 62;

/// Bytes of an OOB frame before its body: family, GUID, SN.
pub const OOB_HEADER_LEN: usize = 1 + 16 + 8;
/// Bytes of an IB16 frame before its body: family, the 16 prefix bytes.
pub const IB16_HEADER_LEN: usize = 1 + 16;
/// Length of the IB16 prefix (instance id, then sequence number).
pub const IB16_PREFIX_LEN: usize = 16;

/// The framing a vendor's service endpoints use, resolved once when the
/// endpoints match. `None` for a vendor this release has not measured: such
/// an endpoint is not matched on a service topic.
pub fn family_of_vendor(vendor: Option<u16>) -> Option<u8> {
    match vendor {
        Some(VENDOR_EPROSIMA | VENDOR_HDDS) => Some(FAMILY_OOB),
        Some(VENDOR_CYCLONE) => Some(FAMILY_IB16),
        _ => None,
    }
}

/// The wire family of a remote service endpoint of participant prefix
/// `remote`, as seen from the participant with prefix `local`: OOB inside the
/// participant, otherwise the family of its vendor. `None` for a vendor this
/// release does not read: such an endpoint is not matched on a service.
pub fn family_of_remote(local: [u8; 12], remote: [u8; 12], vendor: Option<u16>) -> Option<u8> {
    if remote == local {
        return Some(FAMILY_OOB);
    }
    family_of_vendor(vendor)
}

/// The wire family of a stored service frame (`None` when it is not one).
pub fn family_of_frame(frame: &[u8]) -> Option<u8> {
    match decode(frame)? {
        Frame::Oob { .. } => Some(FAMILY_OOB),
        Frame::Ib16 { .. } => Some(FAMILY_IB16),
    }
}

/// Whether a writer of this vendor may carry its identity in PID 0x800f
/// alone (the reader then accepts that PID; PID 0x0083 is accepted from any
/// vendor).
pub fn accepts_custom_pid(vendor: Option<u16>) -> bool {
    matches!(vendor, Some(VENDOR_EPROSIMA | VENDOR_HDDS))
}

/// The first QoS a service endpoint does not support, as the text of the
/// creation error that refuses it. `None` when the QoS is supported.
pub fn unsupported_service_qos(qos: &crate::dds::QoS) -> Option<&'static str> {
    if qos.presentation.coherent_access || qos.presentation.is_group_scope() {
        return Some("a service endpoint does not support coherent or group presentation");
    }
    if !matches!(qos.durability, crate::dds::Durability::Volatile) {
        return Some("a service endpoint supports only VOLATILE durability");
    }
    None
}

/// The identity a DATA's inline QoS carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireIdentity {
    /// The GUID the identity names (the reply reader of a request).
    pub guid: [u8; 16],
    /// The SN the identity carries. `None` for SEQUENCENUMBER_UNKNOWN.
    pub sn: Option<u64>,
}

/// A decoded frame, borrowing its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    Oob {
        guid: [u8; 16],
        sn: u64,
        body: &'a [u8],
        /// The DATA goes out with an UNKNOWN identity SN (a request).
        wire_sn_unknown: bool,
    },
    Ib16 {
        prefix: [u8; 16],
        body: &'a [u8],
    },
}

/// Whether a service sequence number is one the OOB family may carry.
pub fn sn_in_range(sn: u64) -> bool {
    (1..SN_LIMIT).contains(&sn)
}

/// Builds an OOB frame. `wire_sn_unknown` selects family 3.
pub fn encode_oob(guid: [u8; 16], sn: u64, wire_sn_unknown: bool, body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(OOB_HEADER_LEN + body.len());
    frame.push(if wire_sn_unknown {
        FAMILY_OOB_REQUEST
    } else {
        FAMILY_OOB
    });
    frame.extend_from_slice(&guid);
    frame.extend_from_slice(&sn.to_le_bytes());
    frame.extend_from_slice(body);
    frame
}

/// Builds an IB16 frame.
pub fn encode_ib16(prefix: [u8; 16], body: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(IB16_HEADER_LEN + body.len());
    frame.push(FAMILY_IB16);
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(body);
    frame
}

/// Decodes a frame. `None` for an unknown family or a frame shorter than its
/// header: the caller refuses the sample, it is never run.
pub fn decode(frame: &[u8]) -> Option<Frame<'_>> {
    match *frame.first()? {
        family @ (FAMILY_OOB | FAMILY_OOB_REQUEST) => {
            if frame.len() < OOB_HEADER_LEN {
                return None;
            }
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&frame[1..17]);
            let mut sn = [0u8; 8];
            sn.copy_from_slice(&frame[17..25]);
            Some(Frame::Oob {
                guid,
                sn: u64::from_le_bytes(sn),
                body: &frame[OOB_HEADER_LEN..],
                wire_sn_unknown: family == FAMILY_OOB_REQUEST,
            })
        }
        FAMILY_IB16 => {
            if frame.len() < IB16_HEADER_LEN {
                return None;
            }
            let mut prefix = [0u8; 16];
            prefix.copy_from_slice(&frame[1..17]);
            Some(Frame::Ib16 {
                prefix,
                body: &frame[IB16_HEADER_LEN..],
            })
        }
        _ => None,
    }
}

/// The identity a service sample is written with (the writer's view).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceIdentity {
    /// An OOB request: the reply reader GUID. The identity SN goes out UNKNOWN;
    /// the DATA sequence number the writer assigns is the request's SN.
    Request { reply_reader: [u8; 16] },
    /// An OOB reply: the identity of the request it answers.
    Reply {
        related_guid: [u8; 16],
        related_sn: u64,
    },
    /// An IB16 sample: the 16 prefix bytes (instance id, then sequence).
    Ib16 { prefix: [u8; 16] },
}

/// The wire family a service frame of `identity` is sent in.
pub fn family_of_identity(identity: &ServiceIdentity) -> u8 {
    match identity {
        ServiceIdentity::Request { .. } | ServiceIdentity::Reply { .. } => FAMILY_OOB,
        ServiceIdentity::Ib16 { .. } => FAMILY_IB16,
    }
}

/// The frame a writer journals and sends for `identity` and `body`, where
/// `request_sn` is the DATA sequence number of a request (ignored otherwise).
pub fn build_frame(identity: ServiceIdentity, request_sn: u64, body: &[u8]) -> Vec<u8> {
    match identity {
        ServiceIdentity::Request { reply_reader } => {
            encode_oob(reply_reader, request_sn, true, body)
        }
        ServiceIdentity::Reply {
            related_guid,
            related_sn,
        } => encode_oob(related_guid, related_sn, false, body),
        ServiceIdentity::Ib16 { prefix } => encode_ib16(prefix, body),
    }
}

/// The frame a reader stores for an arriving OOB service DATA: the identity
/// PIDs, with an UNKNOWN identity SN replaced by the DATA sequence number.
/// `None` when the resulting SN is outside `1..SN_LIMIT`: the sample is
/// refused, never run.
pub fn frame_from_oob_wire(identity: WireIdentity, data_seq: u64, body: &[u8]) -> Option<Vec<u8>> {
    let sn = identity.sn.unwrap_or(data_seq);
    if !sn_in_range(sn) || !sn_in_range(data_seq) {
        return None;
    }
    Some(encode_oob(identity.guid, sn, false, body))
}

/// The frame a reader stores for an arriving IB16 service DATA: the 16 bytes
/// after the encapsulation header are the prefix, the rest is the body. `None`
/// when the sample is shorter than the prefix.
pub fn frame_from_ib16_wire(after_encapsulation: &[u8]) -> Option<Vec<u8>> {
    if after_encapsulation.len() < IB16_PREFIX_LEN {
        return None;
    }
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&after_encapsulation[..IB16_PREFIX_LEN]);
    Some(encode_ib16(prefix, &after_encapsulation[IB16_PREFIX_LEN..]))
}

/// A decoded service sample as the reader hands it to the rmw layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSample<'a> {
    /// `FAMILY_OOB` or `FAMILY_IB16`.
    pub family: u8,
    /// The CDR body, without its encapsulation and without the framing.
    pub body: &'a [u8],
    /// OOB: the identity GUID (the reply reader of a request, or the request's
    /// identity of a reply).
    pub related_guid: Option<[u8; 16]>,
    /// OOB: the identity SN (the DATA SN of a request, or the related SN of a reply).
    pub related_sn: Option<u64>,
    /// IB16: the 16 prefix bytes.
    pub ib16_prefix: Option<[u8; 16]>,
}

/// Decodes a stored frame for the rmw layer. `None` when it is not a frame.
pub fn decode_frame(frame: &[u8]) -> Option<ServiceSample<'_>> {
    match decode(frame)? {
        Frame::Oob { guid, sn, body, .. } => Some(ServiceSample {
            family: FAMILY_OOB,
            body,
            related_guid: Some(guid),
            related_sn: Some(sn),
            ib16_prefix: None,
        }),
        Frame::Ib16 { prefix, body } => Some(ServiceSample {
            family: FAMILY_IB16,
            body,
            related_guid: None,
            related_sn: None,
            ib16_prefix: Some(prefix),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID: [u8; 16] = [7; 16];

    #[test]
    fn oob_frame_round_trips_identity_and_body() {
        let frame = encode_oob(GUID, (1 << 32) + 7, false, b"body");
        assert_eq!(
            decode(&frame),
            Some(Frame::Oob {
                guid: GUID,
                sn: (1 << 32) + 7,
                body: b"body",
                wire_sn_unknown: false,
            })
        );
    }

    #[test]
    fn request_frame_is_marked_as_unknown_on_the_wire() {
        let frame = encode_oob(GUID, 1, true, b"");
        assert_eq!(frame[0], FAMILY_OOB_REQUEST);
        assert!(matches!(
            decode(&frame),
            Some(Frame::Oob {
                wire_sn_unknown: true,
                ..
            })
        ));
    }

    #[test]
    fn ib16_frame_round_trips_prefix_and_body() {
        let prefix = [9u8; 16];
        let frame = encode_ib16(prefix, b"xyz");
        assert_eq!(
            decode(&frame),
            Some(Frame::Ib16 {
                prefix,
                body: b"xyz",
            })
        );
    }

    #[test]
    fn truncated_frames_are_refused() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[FAMILY_OOB, 0, 0]), None);
        assert_eq!(decode(&[FAMILY_IB16; 4]), None);
        assert_eq!(decode(&[0x7f; 40]), None);
    }

    #[test]
    fn oob_wire_sn_unknown_takes_the_data_sequence_number() {
        let identity = WireIdentity {
            guid: GUID,
            sn: None,
        };
        let frame = frame_from_oob_wire(identity, 5, b"b").expect("in range");
        assert_eq!(
            decode(&frame),
            Some(Frame::Oob {
                guid: GUID,
                sn: 5,
                body: b"b",
                wire_sn_unknown: false,
            })
        );
    }

    #[test]
    fn oob_sequence_numbers_outside_the_range_are_refused() {
        let zero = WireIdentity {
            guid: GUID,
            sn: Some(0),
        };
        assert!(frame_from_oob_wire(zero, 1, b"").is_none());
        let too_big = WireIdentity {
            guid: GUID,
            sn: Some(SN_LIMIT),
        };
        assert!(frame_from_oob_wire(too_big, 1, b"").is_none());
        let unknown_and_zero = WireIdentity {
            guid: GUID,
            sn: None,
        };
        assert!(frame_from_oob_wire(unknown_and_zero, 0, b"").is_none());
    }

    #[test]
    fn ib16_wire_shorter_than_its_prefix_is_refused() {
        assert!(frame_from_ib16_wire(&[0u8; 15]).is_none());
        let frame = frame_from_ib16_wire(&[3u8; 17]).expect("prefix present");
        assert_eq!(
            decode(&frame),
            Some(Frame::Ib16 {
                prefix: [3u8; 16],
                body: &[3u8],
            })
        );
    }

    #[test]
    fn vendors_map_to_their_measured_families() {
        assert_eq!(family_of_vendor(Some(VENDOR_EPROSIMA)), Some(FAMILY_OOB));
        assert_eq!(family_of_vendor(Some(VENDOR_HDDS)), Some(FAMILY_OOB));
        assert_eq!(family_of_vendor(Some(VENDOR_CYCLONE)), Some(FAMILY_IB16));
        assert_eq!(family_of_vendor(Some(VENDOR_RTI)), None);
        assert_eq!(family_of_vendor(None), None);
    }

    #[test]
    fn a_remote_endpoint_inside_the_participant_is_oob_whatever_its_vendor() {
        let local = [1u8; 12];
        assert_eq!(family_of_remote(local, local, None), Some(FAMILY_OOB));
        assert_eq!(
            family_of_remote(local, local, Some(VENDOR_CYCLONE)),
            Some(FAMILY_OOB)
        );
        assert_eq!(
            family_of_remote(local, [2u8; 12], Some(VENDOR_CYCLONE)),
            Some(FAMILY_IB16)
        );
        assert_eq!(family_of_remote(local, [2u8; 12], None), None);
    }

    #[test]
    fn a_frame_names_its_family_and_a_short_one_names_none() {
        assert_eq!(
            family_of_frame(&encode_oob(GUID, 5, false, b"b")),
            Some(FAMILY_OOB)
        );
        assert_eq!(
            family_of_frame(&encode_oob(GUID, 1, true, b"")),
            Some(FAMILY_OOB)
        );
        assert_eq!(
            family_of_frame(&encode_ib16([9; 16], b"x")),
            Some(FAMILY_IB16)
        );
        assert_eq!(family_of_frame(&[0x7f; 40]), None);
    }

    #[test]
    fn custom_pid_is_read_only_from_the_measured_vendors() {
        assert!(accepts_custom_pid(Some(VENDOR_EPROSIMA)));
        assert!(accepts_custom_pid(Some(VENDOR_HDDS)));
        assert!(!accepts_custom_pid(Some(VENDOR_CYCLONE)));
        assert!(!accepts_custom_pid(None));
    }
}
