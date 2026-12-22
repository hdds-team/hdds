// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! `KeyedBytePayload` on its own: the key survives the store re-encode, a
//! missing key is nil, and the bytes a taker sees are the bytes written.

use super::{BytePayload, KeyedBytePayload, DDS};
use hdds::CdrVersion;

fn written(bytes: &[u8]) -> BytePayload {
    BytePayload::to_write(bytes.to_vec())
}

#[test]
fn keyed_payload_has_key_and_no_wire_identity_capture() {
    assert!(<KeyedBytePayload as DDS>::has_key());
    assert!(!<KeyedBytePayload as DDS>::captures_wire_identity());
}

#[test]
fn captured_receipt_decodes_to_the_wire_key_and_the_plain_bytes() {
    let wire = [1u8, 2, 3, 4];
    let key = [9u8; 16];
    let captured = <KeyedBytePayload as DDS>::capture_wire_data(&wire, Some(key));
    let sample = <KeyedBytePayload as DDS>::decode(&captured, CdrVersion::Xcdr2).unwrap();
    assert_eq!(sample.wire_key(), key);
    // Leak pin: the taker gets the bytes the writer wrote, with no prefix.
    assert_eq!(sample.into_plain().as_slice(), &wire);
}

#[test]
fn missing_wire_key_is_the_nil_instance_and_still_delivers() {
    let wire = [5u8, 6];
    let captured = <KeyedBytePayload as DDS>::capture_wire_data(&wire, None);
    let sample = <KeyedBytePayload as DDS>::decode(&captured, CdrVersion::Xcdr2).unwrap();
    assert_eq!(sample.wire_key(), [0u8; 16]);
    assert_eq!(sample.into_plain().as_slice(), &wire);
}

#[test]
fn store_reencode_keeps_the_key_and_the_bytes() {
    let wire = [7u8, 8, 9];
    let key = [0xabu8; 16];
    let decoded = <KeyedBytePayload as DDS>::decode(
        &<KeyedBytePayload as DDS>::capture_wire_data(&wire, Some(key)),
        CdrVersion::Xcdr2,
    )
    .unwrap();
    let mut stored = vec![0u8; 64];
    let n = decoded.encode(&mut stored, CdrVersion::Xcdr2).unwrap();
    assert_eq!(n, 16 + wire.len());
    let again = <KeyedBytePayload as DDS>::decode(&stored[..n], CdrVersion::Xcdr2).unwrap();
    assert_eq!(again.wire_key(), key);
    assert_eq!(again.into_plain().as_slice(), &wire);
}

#[test]
fn encode_refuses_a_buffer_without_room_for_the_key() {
    let sample = KeyedBytePayload {
        bytes: written(&[1, 2, 3]),
        key: [0; 16],
    };
    let mut small = [0u8; 8];
    assert!(sample.encode(&mut small, CdrVersion::Xcdr2).is_err());
}
