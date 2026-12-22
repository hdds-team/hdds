// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! A `sequence<>` member must reach a JSON consumer as an array.
//!
//! The WebSocket bridge resolves a writer's announced type in two steps: a
//! layout walk decides whether an exact decoder exists, then the converter
//! builds the descriptor. The walk refused every plain collection, and the
//! converter mapped one onto a single byte, so one sequence member made the
//! whole topic fall back to opaque base64 for its lifetime.
//!
//! The InfluxDB sink shares the converter but NOT the walk: it calls
//! `type_descriptor_from_xtypes` on a peer's TypeObject directly, so it has
//! no gate in front of it at all. It gains the decoding fixed here, and none
//! of the refusals.
//!
//! `trailer` is the load-bearing part of this test. A sequence decoded as
//! one byte would not fail loudly: it would leave the cursor short and
//! decode every following member at the wrong offset, handing a consumer
//! numbers that read as measured. Checking the member AFTER the sequence is
//! what proves the collection was consumed whole.
//!
//! This exercises the real chain -- the TypeObject the derive announces and
//! the CDR the derive's own `encode` writes, the same two the wire carries
//! -- with no participant or socket in the way.

#![cfg(feature = "json")]

use hdds::dynamic::json::cdr_to_json_dynamic_with_version;
use hdds::dynamic::{type_descriptor_from_xtypes, TypeKind};
use hdds::{CdrVersion, DdsTrait};

#[derive(hdds::DDS, Debug, Clone)]
struct Frame {
    tag: u32,
    blob: Vec<u8>,
    trailer: i64,
}

#[test]
fn a_sequence_member_decodes_and_leaves_the_following_member_in_place() {
    let sample = Frame {
        tag: 7,
        blob: vec![10, 20, 30],
        trailer: 0x0102_0304_0506_0708,
    };
    let type_object = Frame::get_type_object().expect("the derive announces a TypeObject");
    let descriptor = type_descriptor_from_xtypes(&type_object);

    // The descriptor itself, before any bytes: the member must be a
    // sequence. It used to be a one-byte primitive placeholder.
    let TypeKind::Struct(fields) = &descriptor.kind else {
        panic!("Frame lowers to a struct, got {:?}", descriptor.kind);
    };
    let blob = fields
        .iter()
        .find(|f| f.name == "blob")
        .expect("the blob member survives the round trip");
    assert!(
        matches!(blob.type_desc.kind, TypeKind::Sequence(_)),
        "a Vec<u8> member must resolve to a sequence, got {:?}",
        blob.type_desc.kind
    );

    for version in [CdrVersion::Xcdr1, CdrVersion::Xcdr2] {
        let mut buf = vec![0u8; 128];
        let n = sample.encode(&mut buf, version).expect("encode");
        let decoded = cdr_to_json_dynamic_with_version(&buf[..n], &descriptor, version);
        assert!(
            decoded.get("_raw").is_none(),
            "{version:?} fell back to opaque bytes: {decoded}"
        );
        assert_eq!(decoded["tag"], serde_json::json!(sample.tag), "{version:?}");
        assert_eq!(
            decoded["blob"],
            serde_json::json!([10, 20, 30]),
            "{version:?} must project the sequence as an array: {decoded}"
        );
        assert_eq!(
            decoded["trailer"],
            serde_json::json!(sample.trailer),
            "{version:?} decoded the member after the sequence at the wrong \
             offset, so the sequence was not consumed whole: {decoded}"
        );
    }
}

/// An empty sequence is a sequence, not a missing member: it must project as
/// `[]` and still leave the following member readable.
#[test]
fn an_empty_sequence_projects_as_an_empty_array() {
    let sample = Frame {
        tag: 1,
        blob: Vec::new(),
        trailer: -1,
    };
    let descriptor = type_descriptor_from_xtypes(
        &Frame::get_type_object().expect("the derive announces a TypeObject"),
    );
    for version in [CdrVersion::Xcdr1, CdrVersion::Xcdr2] {
        let mut buf = vec![0u8; 128];
        let n = sample.encode(&mut buf, version).expect("encode");
        let decoded = cdr_to_json_dynamic_with_version(&buf[..n], &descriptor, version);
        assert_eq!(decoded["blob"], serde_json::json!([]), "{version:?}");
        assert_eq!(decoded["trailer"], serde_json::json!(-1), "{version:?}");
    }
}
