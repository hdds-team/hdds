// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! lot 2a: the key hash of a keyed sample that carries no
//! PID_KEY_HASH, from its body and its type description (RTPS 2.5 9.6.4.8).
//!
//! v1 decodes the body with the dynamic decoder and hashes it with the core
//! KeyHolder (`DynamicData::compute_key_hash`), the writer generated code uses.
//!
//! The encapsulation identifier fixes three things: the XCDR version, the byte
//! order and the extensibility class (DDS-XTypes v1.3 Table 60; the same table
//! as `dds/cdr_negotiation.rs` lines 248-249). The class must agree with the
//! descriptor's extensibility, or the sample is refused with both values named.
//! Big-endian bodies and MUTABLE bodies are refused explicitly in v1: the
//! dynamic decoder reads little-endian only, and MUTABLE has no pinned vector
//! yet. Every refusal is an error value, never a guessed key.

use std::sync::Arc;

use hdds::core::key_hash::KeyPayloadReader;
use hdds::dynamic::{
    decode_dynamic_with_version, DynamicData, DynamicValue, Extensibility, FieldDescriptor,
    PrimitiveKind, TypeDescriptor, TypeKind,
};
use hdds::CdrVersion;

/// Byte order named by an encapsulation identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByteOrder {
    Big,
    Little,
}

/// What an encapsulation identifier says about its body.
pub(crate) struct EncapsulationClass {
    pub(crate) version: CdrVersion,
    pub(crate) order: ByteOrder,
    pub(crate) extensibility: Extensibility,
}

/// The encapsulation identifiers the key plan knows (XTypes v1.3 Table 60).
/// Vendor-flagged forms 0x8001 and 0x8003 are the little-endian XCDR1 forms
/// the negotiation code also accepts; 0x8000 and 0x8002 are not accepted there
/// and are not here.
pub(crate) fn encapsulation_class(id: u16) -> Option<EncapsulationClass> {
    use ByteOrder::{Big, Little};
    use Extensibility::{Appendable, Final, Mutable};
    let (version, order, extensibility) = match id {
        0x0000 => (CdrVersion::Xcdr1, Big, Final),
        0x0001 | 0x8001 => (CdrVersion::Xcdr1, Little, Final),
        0x0002 => (CdrVersion::Xcdr1, Big, Mutable),
        0x0003 | 0x8003 => (CdrVersion::Xcdr1, Little, Mutable),
        0x0006 => (CdrVersion::Xcdr2, Big, Final),
        0x0007 => (CdrVersion::Xcdr2, Little, Final),
        0x0008 => (CdrVersion::Xcdr2, Big, Appendable),
        0x0009 => (CdrVersion::Xcdr2, Little, Appendable),
        0x000A => (CdrVersion::Xcdr2, Big, Mutable),
        0x000B => (CdrVersion::Xcdr2, Little, Mutable),
        _ => return None,
    };
    Some(EncapsulationClass {
        version,
        order,
        extensibility,
    })
}

/// Why a sample without PID_KEY_HASH has no key. Every variant is a refusal:
/// the sample is rejected and counted, never filed under a guessed key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyPlanError {
    /// The identifier is not one the table knows.
    UnsupportedEncapsulation(u16),
    /// A big-endian body: the dynamic decoder reads little-endian only.
    BigEndianNotSupported(u16),
    /// The body's extensibility class (from the identifier) is not the descriptor's.
    ExtensibilityMismatch {
        encapsulation: u16,
        wire: Extensibility,
        descriptor: Extensibility,
    },
    /// A MUTABLE body: refused in v1 until a vector cases its decoding.
    MutableNotPinned(u16),
    /// The body does not decode as the description says, or a value cannot be hashed.
    Undecodable(String),
    /// The body decodes, but its type has no key to hash.
    NoKey,
}

impl std::fmt::Display for KeyPlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedEncapsulation(id) => {
                write!(f, "encapsulation 0x{id:04x} is not in the key plan table")
            }
            Self::BigEndianNotSupported(id) => write!(
                f,
                "encapsulation 0x{id:04x} is big-endian: the key plan reads little-endian only"
            ),
            Self::ExtensibilityMismatch {
                encapsulation,
                wire,
                descriptor,
            } => write!(
                f,
                "encapsulation 0x{encapsulation:04x} names {wire:?} but the type is {descriptor:?}"
            ),
            Self::MutableNotPinned(id) => write!(
                f,
                "encapsulation 0x{id:04x} is MUTABLE: refused until a vector cases its decoding"
            ),
            Self::Undecodable(why) => write!(f, "the sample cannot be decoded for its key: {why}"),
            Self::NoKey => write!(f, "the type has no key to hash"),
        }
    }
}

/// The 16-byte key hash of a body, read with `version`. The caller has already
/// chosen the version from the encapsulation.
pub(crate) fn key_hash_of_body(
    desc: &Arc<TypeDescriptor>,
    version: CdrVersion,
    body: &[u8],
) -> Result<[u8; 16], KeyPlanError> {
    let sample = decode_dynamic_with_version(body, desc, version)
        .map_err(|error| KeyPlanError::Undecodable(format!("{error:?}")))?;
    hash_of(&sample)
}

/// The 16-byte key hash of a sample's body, identifier first: every refusal of
/// the table (unknown, big-endian, extensibility mismatch, MUTABLE) comes out
/// here before any byte is decoded.
pub(crate) fn key_hash_of_payload(
    desc: &Arc<TypeDescriptor>,
    encapsulation: u16,
    body: &[u8],
) -> Result<[u8; 16], KeyPlanError> {
    let Some(class) = encapsulation_class(encapsulation) else {
        return Err(KeyPlanError::UnsupportedEncapsulation(encapsulation));
    };
    if class.order == ByteOrder::Big {
        return Err(KeyPlanError::BigEndianNotSupported(encapsulation));
    }
    if class.extensibility == Extensibility::Mutable {
        return Err(KeyPlanError::MutableNotPinned(encapsulation));
    }
    if class.extensibility != desc.extensibility {
        return Err(KeyPlanError::ExtensibilityMismatch {
            encapsulation,
            wire: class.extensibility,
            descriptor: desc.extensibility,
        });
    }
    key_hash_of_body(desc, class.version, body)
}

/// the 16-byte key hash of a key-only payload: the serialized key of a
/// dispose or unregister DATA(K), encapsulation header included. Only the key
/// members are read, the descriptor's `is_key` members in declaration order, each
/// with the framing of the header's class (a DHEADER before them for an APPENDABLE
/// type under XCDR2, none otherwise). The encapsulation table is the one
/// `key_hash_of_payload` uses. Refused, never guessed: a name-hash type (autoid
/// HASH), a member id not in declaration order, a member that is not a primitive
/// or a string, a top-level type that is not a structure, a trailing byte.
pub(crate) fn key_hash_of_key_payload(
    desc: &Arc<TypeDescriptor>,
    payload: &[u8],
) -> Result<[u8; 16], KeyPlanError> {
    let refuse = |why: &str| KeyPlanError::Undecodable(format!("key-only payload: {why}"));
    let Some(head) = payload.get(..2) else {
        return Err(refuse("no encapsulation header"));
    };
    let id = u16::from_be_bytes([head[0], head[1]]);
    let Some(class) = encapsulation_class(id) else {
        return Err(KeyPlanError::UnsupportedEncapsulation(id));
    };
    if class.order == ByteOrder::Big {
        return Err(KeyPlanError::BigEndianNotSupported(id));
    }
    if class.extensibility == Extensibility::Mutable {
        return Err(KeyPlanError::MutableNotPinned(id));
    }
    if class.extensibility != desc.extensibility {
        return Err(KeyPlanError::ExtensibilityMismatch {
            encapsulation: id,
            wire: class.extensibility,
            descriptor: desc.extensibility,
        });
    }
    if desc.autoid_hash {
        return Err(refuse("a type keyed by name hash is not read"));
    }
    let TypeKind::Struct(fields) = &desc.kind else {
        return Err(refuse("the top-level type is not a structure"));
    };
    let keys: Vec<&FieldDescriptor> = fields.iter().filter(|f| f.is_key).collect();
    if keys.is_empty() {
        return Err(KeyPlanError::NoKey);
    }
    let mut last_id: Option<u32> = None;
    for field in &keys {
        if let Some(member) = field.id {
            if last_id.is_some_and(|last| member <= last) {
                return Err(refuse("the key members are not in declaration order"));
            }
            last_id = Some(member);
        }
    }

    let mut reader = KeyPayloadReader::new(payload).ok_or_else(|| refuse("not readable"))?;
    let delimited =
        class.version == CdrVersion::Xcdr2 && desc.extensibility == Extensibility::Appendable;
    let end = if delimited {
        Some(reader.read_dheader().ok_or_else(|| refuse("no DHEADER"))?)
    } else {
        None
    };
    let mut data = DynamicData::new(desc);
    for field in &keys {
        let value = read_key_member(&mut reader, &field.type_desc)
            .ok_or_else(|| refuse(&format!("member '{}' is not read", field.name)))?;
        let slot = data
            .get_field_mut(&field.name)
            .map_err(|error| KeyPlanError::Undecodable(error.to_string()))?;
        *slot = value;
    }
    if let Some(end) = end {
        reader
            .close(end)
            .ok_or_else(|| refuse("the DHEADER does not frame the key"))?;
    }
    reader
        .finish()
        .ok_or_else(|| refuse("trailing bytes after the key"))?;
    hash_of(&data)
}

/// One key member of a key-only payload: a primitive or a string, read in its
/// wire form. `None` for any other kind (not read, not guessed).
fn read_key_member(
    reader: &mut KeyPayloadReader<'_>,
    desc: &TypeDescriptor,
) -> Option<DynamicValue> {
    let mut desc = desc;
    while let TypeKind::Nested(inner) = &desc.kind {
        desc = inner.as_ref();
    }
    let TypeKind::Primitive(kind) = &desc.kind else {
        return None;
    };
    Some(match kind {
        PrimitiveKind::Bool => DynamicValue::Bool(reader.read_bool()?),
        PrimitiveKind::U8 => DynamicValue::U8(reader.read_u8()?),
        PrimitiveKind::U16 => DynamicValue::U16(reader.read_u16()?),
        PrimitiveKind::U32 => DynamicValue::U32(reader.read_u32()?),
        PrimitiveKind::U64 => DynamicValue::U64(reader.read_u64()?),
        PrimitiveKind::I8 => DynamicValue::I8(reader.read_i8()?),
        PrimitiveKind::I16 => DynamicValue::I16(reader.read_i16()?),
        PrimitiveKind::I32 => DynamicValue::I32(reader.read_i32()?),
        PrimitiveKind::I64 => DynamicValue::I64(reader.read_i64()?),
        PrimitiveKind::F32 => DynamicValue::F32(reader.read_f32()?),
        PrimitiveKind::F64 => DynamicValue::F64(reader.read_f64()?),
        PrimitiveKind::String { max_length } => {
            let bound = match max_length {
                Some(max) => Some(u32::try_from(*max).ok()?),
                None => None,
            };
            DynamicValue::String(reader.read_string(bound)?)
        }
        _ => return None,
    })
}

fn hash_of(sample: &DynamicData) -> Result<[u8; 16], KeyPlanError> {
    match sample.compute_key_hash() {
        Ok(Some(hash)) => Ok(hash),
        Ok(None) => Err(KeyPlanError::NoKey),
        Err(error) => Err(KeyPlanError::Undecodable(error.to_string())),
    }
}

#[cfg(test)]
mod golden_tests {
    use super::*;
    use hdds::dynamic::{FieldDescriptor, PrimitiveKind};

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The 16-byte value of a hex string of exactly 32 digits.
    fn hash_hex(text: &str) -> [u8; 16] {
        let bytes = hex(text);
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes);
        out
    }

    /// ShapeType as the OMG shape_main types it: `@key string<128> color`, then three i32.
    fn shape_type(extensibility: Extensibility) -> Arc<TypeDescriptor> {
        let string = Arc::new(TypeDescriptor::primitive(
            "string",
            PrimitiveKind::String {
                max_length: Some(128),
            },
        ));
        let int = Arc::new(TypeDescriptor::primitive("i32", PrimitiveKind::I32));
        Arc::new(
            TypeDescriptor::struct_type(
                "ShapeType",
                vec![
                    FieldDescriptor::new("color", string).with_key(),
                    FieldDescriptor::new("x", int.clone()),
                    FieldDescriptor::new("y", int.clone()),
                    FieldDescriptor::new("shapesize", int),
                ],
            )
            .with_extensibility(extensibility),
        )
    }

    /// The BLUE body of Fast DDS 3.6.1 (golden/fastdds-keyed-lo.pcap, frame 31), without
    /// its 4-byte encapsulation header 0x0009 0x0000. The frame carries PID_KEY_HASH
    /// cac217c318363f8ef1160eeedef9e886, derived by hand in golden/GOLDEN.md.
    const FASTDDS_BLUE_D_CDR2_BODY: &str =
        "1c00000005000000424c554500000000ed000000f30000001400000000000000";

    /// The same ShapeType BLUE, FINAL framing (no DHEADER), hand-written: length 5,
    /// "BLUE" and NUL, pad to 4, x=237, y=243, shapesize=20. Same key, same hash.
    const BLUE_FINAL_XCDR2_BODY: &str = "05000000424c554500000000ed000000f3000000 14000000";

    /// case (1): the key-only payload of BLUE, with the writer's
    /// encapsulation (kind, then the padding count in the options), hashes to the
    /// key hash of the full sample: XCDR2 APPENDABLE (0x0009, DHEADER 9 over the
    /// key), and FINAL (0x0007, no DHEADER).
    const BLUE_KEY_ONLY_D_CDR2: &str = "00090003 09000000 05000000 424c5545 00 000000";
    const BLUE_KEY_ONLY_PLAIN_CDR2: &str = "00070003 05000000 424c5545 00 000000";

    #[test]
    fn key_only_blue_hashes_to_the_full_sample_key_hash() {
        let payload = hex(&BLUE_KEY_ONLY_D_CDR2.replace(' ', ""));
        assert_eq!(
            key_hash_of_key_payload(&shape_type(Extensibility::Appendable), &payload),
            Ok(hash_hex("cac217c318363f8ef1160eeedef9e886")),
            "0x0009 key-only BLUE, APPENDABLE: the full sample's key hash"
        );
        let payload = hex(&BLUE_KEY_ONLY_PLAIN_CDR2.replace(' ', ""));
        assert_eq!(
            key_hash_of_key_payload(&shape_type(Extensibility::Final), &payload),
            Ok(hash_hex("cac217c318363f8ef1160eeedef9e886")),
            "0x0007 key-only BLUE, FINAL: the same key, the same hash"
        );
    }

    /// case (1), refusals: a string beyond the payload, a non-zero byte
    /// after the key (not padding), and an encapsulation the table does not map
    /// are errors, never a guessed key.
    #[test]
    fn key_only_payload_that_is_malformed_is_refused() {
        let desc = shape_type(Extensibility::Appendable);
        let truncated = hex("00090000 04000000 05000000".replace(' ', "").as_str());
        assert!(
            key_hash_of_key_payload(&desc, &truncated).is_err(),
            "a string past the end"
        );
        let packed = BLUE_KEY_ONLY_D_CDR2.replace(' ', "");
        let trailing = hex(&format!("{}01", &packed[..packed.len() - 2]));
        assert!(
            key_hash_of_key_payload(&desc, &trailing).is_err(),
            "a non-zero trailing byte"
        );
        let unknown = hex(&BLUE_KEY_ONLY_D_CDR2
            .replace(' ', "")
            .replacen("0009", "0042", 1));
        assert!(
            matches!(
                key_hash_of_key_payload(&desc, &unknown),
                Err(KeyPlanError::UnsupportedEncapsulation(0x0042))
            ),
            "an unmapped encapsulation is named"
        );
    }

    #[test]
    fn fastdds_blue_d_cdr2_body_hashes_to_its_captured_key_hash() {
        let desc = shape_type(Extensibility::Appendable);
        let body = hex(FASTDDS_BLUE_D_CDR2_BODY);
        assert_eq!(body.len(), 32, "the captured body is 32 bytes");
        assert_eq!(
            key_hash_of_payload(&desc, 0x0009, &body),
            Ok(hash_hex("cac217c318363f8ef1160eeedef9e886")),
            "0x0009 (D_CDR2_LE) is APPENDABLE and the captured body is its framing"
        );
    }

    #[test]
    fn blue_final_xcdr2_body_hashes_to_the_same_key_hash() {
        let desc = shape_type(Extensibility::Final);
        let body = hex(BLUE_FINAL_XCDR2_BODY.replace(' ', "").as_str());
        assert_eq!(body.len(), 24);
        assert_eq!(
            key_hash_of_payload(&desc, 0x0007, &body),
            Ok(hash_hex("cac217c318363f8ef1160eeedef9e886")),
            "0x0007 (PLAIN_CDR2_LE) is FINAL: same key, same KeyHolder, same hash"
        );
    }

    #[test]
    fn appendable_body_under_a_final_descriptor_is_refused_with_both_values() {
        let desc = shape_type(Extensibility::Final);
        let body = hex(FASTDDS_BLUE_D_CDR2_BODY);
        assert_eq!(
            key_hash_of_payload(&desc, 0x0009, &body),
            Err(KeyPlanError::ExtensibilityMismatch {
                encapsulation: 0x0009,
                wire: Extensibility::Appendable,
                descriptor: Extensibility::Final,
            })
        );
    }

    #[test]
    fn big_endian_mutable_and_unknown_identifiers_are_refused_not_guessed() {
        let desc = shape_type(Extensibility::Appendable);
        let body = hex(FASTDDS_BLUE_D_CDR2_BODY);
        assert_eq!(
            key_hash_of_payload(&desc, 0x0008, &body),
            Err(KeyPlanError::BigEndianNotSupported(0x0008))
        );
        assert_eq!(
            key_hash_of_payload(&desc, 0x000B, &body),
            Err(KeyPlanError::MutableNotPinned(0x000B))
        );
        assert_eq!(
            key_hash_of_payload(&desc, 0x0042, &body),
            Err(KeyPlanError::UnsupportedEncapsulation(0x0042))
        );
    }
}
