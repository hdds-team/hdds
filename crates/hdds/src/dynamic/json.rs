// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! JSON projection of dynamically decoded samples (feature `json`).
//!
//! One implementation for every bridge that has to hand a DDS sample to
//! something JSON-shaped: the WebSocket bridge (`tools/hdds-ws`), the
//! InfluxDB sink, and anything else that follows. It lives here rather than
//! privately inside `hdds-ws`, so that every bridge can reuse it and it can
//! be tested in isolation.
//!
//! The projection is lossy on purpose and says where:
//! - `LongDouble` becomes `null` rather than a rounded `f64`, because a
//!   silently wrong number is worse than an absent one;
//! - `u64` / `i64` keep full precision in the JSON number, which a JavaScript
//!   consumer will round; a base64 fallback exists for opaque payloads only;
//! - unions project to their active branch, enums to their label.

use std::sync::Arc;

use serde_json::{json, Map, Value};

use super::{decode_dynamic_with_version, DynamicValue, TypeDescriptor, TypeKind};
use crate::dds::CdrVersion;

/// Decode CDR bytes with a discovered [`TypeDescriptor`] and project to JSON.
///
/// Falls back to [`raw_cdr_to_json`] when the bytes do not match the
/// descriptor, so a bridge keeps forwarding samples instead of stalling on
/// one bad type.
pub fn cdr_to_json_dynamic(cdr_bytes: &[u8], descriptor: &Arc<TypeDescriptor>) -> Value {
    cdr_to_json_dynamic_with_version(cdr_bytes, descriptor, CdrVersion::Xcdr1)
}

/// Decode a headerless CDR body with its actual wire encoding version.
/// Use the version returned by `RawDataReader::try_take_raw_with_encoding`.
pub fn cdr_to_json_dynamic_with_version(
    cdr_bytes: &[u8],
    descriptor: &Arc<TypeDescriptor>,
    version: CdrVersion,
) -> Value {
    match decode_dynamic_with_version(cdr_bytes, descriptor, version) {
        Ok(data) => dynamic_value_to_json_shaped(descriptor, data.value()),
        Err(_) => raw_cdr_to_json(cdr_bytes),
    }
}

/// Project a value onto JSON using its descriptor for the shape the value alone
/// does not carry.
///
/// `DynamicValue::Array` is a flat `Vec`, so a multi-dimensional array loses its
/// dimensions the moment it is projected without its type: `float m[2][3]` reads
/// as a run of six numbers, and a consumer indexing row 1 silently gets element
/// 3. The dimensions are in `ArrayDescriptor::dims` (DDS-XTypes v1.3 sec.
/// 7.2.2.4.3) and every caller that decodes has the descriptor in hand, so the
/// information exists and only has to stop being dropped here.
///
/// Anything whose shape the descriptor does not describe falls through to
/// [`dynamic_value_to_json`]: a descriptor that disagrees with the value yields
/// the flat projection rather than an invented structure.
fn dynamic_value_to_json_shaped(descriptor: &TypeDescriptor, value: &DynamicValue) -> Value {
    match (&descriptor.kind, value) {
        (TypeKind::Nested(inner), _) => dynamic_value_to_json_shaped(inner, value),
        (TypeKind::Struct(fields), DynamicValue::Struct(values)) => {
            let mut obj = Map::new();
            for (name, val) in values {
                let projected = match fields.iter().find(|f| &f.name == name) {
                    Some(field) => dynamic_value_to_json_shaped(&field.type_desc, val),
                    None => dynamic_value_to_json(val),
                };
                obj.insert(name.clone(), projected);
            }
            Value::Object(obj)
        }
        (TypeKind::Array(arr), DynamicValue::Array(items)) => {
            let projected: Vec<Value> = items
                .iter()
                .map(|v| dynamic_value_to_json_shaped(&arr.element_type, v))
                .collect();
            reshape_array(&projected, &arr.dims)
        }
        (TypeKind::Sequence(seq), DynamicValue::Sequence(items)) => Value::Array(
            items
                .iter()
                .map(|v| dynamic_value_to_json_shaped(&seq.element_type, v))
                .collect(),
        ),
        (TypeKind::Union(u), DynamicValue::Union(_, case_name, inner)) => {
            match u.cases.iter().find(|c| &c.name == case_name) {
                Some(case) => dynamic_value_to_json_shaped(&case.type_desc, inner),
                None => dynamic_value_to_json(inner),
            }
        }
        _ => dynamic_value_to_json(value),
    }
}

/// Fold a flat run of elements into the nested shape `dims` declares.
///
/// Returns the flat array unchanged when the element count does not match the
/// product of the dimensions: a disagreement between the payload and the
/// declared shape must not be answered with a shape nobody sent.
fn reshape_array(items: &[Value], dims: &[u32]) -> Value {
    if dims.len() < 2 {
        return Value::Array(items.to_vec());
    }
    let outer = dims[0] as usize;
    let inner = &dims[1..];
    let chunk: usize = inner.iter().map(|&d| d as usize).product();
    if chunk == 0 || outer == 0 || items.len() != outer * chunk {
        return Value::Array(items.to_vec());
    }
    Value::Array(
        items
            .chunks(chunk)
            .map(|c| reshape_array(c, inner))
            .collect(),
    )
}

/// Project a [`DynamicValue`] onto JSON.
pub fn dynamic_value_to_json(value: &DynamicValue) -> Value {
    match value {
        DynamicValue::Bool(b) => Value::Bool(*b),
        DynamicValue::U8(n) => json!(*n),
        DynamicValue::U16(n) => json!(*n),
        DynamicValue::U32(n) => json!(*n),
        DynamicValue::U64(n) => json!(*n),
        DynamicValue::I8(n) => json!(*n),
        DynamicValue::I16(n) => json!(*n),
        DynamicValue::I32(n) => json!(*n),
        DynamicValue::I64(n) => json!(*n),
        DynamicValue::F32(n) => json!(*n),
        DynamicValue::F64(n) => json!(*n),
        // 128-bit float has no JSON number: report absence, never a rounded
        // value that would read as measured data.
        DynamicValue::LongDouble(_) => Value::Null,
        DynamicValue::Char(c) => json!(c.to_string()),
        DynamicValue::String(s) => Value::String(s.clone()),
        DynamicValue::WString(s) => Value::String(s.clone()),
        DynamicValue::Struct(fields) => {
            let mut obj = Map::new();
            for (name, val) in fields {
                obj.insert(name.clone(), dynamic_value_to_json(val));
            }
            Value::Object(obj)
        }
        DynamicValue::Sequence(items) | DynamicValue::Array(items) => {
            Value::Array(items.iter().map(dynamic_value_to_json).collect())
        }
        DynamicValue::Enum(_, name) => Value::String(name.clone()),
        DynamicValue::Union(_, _, value) => dynamic_value_to_json(value),
        DynamicValue::Null => Value::Null,
    }
}

/// Best-effort projection when no TypeObject is available.
///
/// Recognises the ROS 2 `std_msgs/String` shape (4-byte length, bytes, NUL)
/// and otherwise reports the payload as base64 with its length. The `_raw`
/// field is always present, so a consumer can always recover the bytes.
pub fn raw_cdr_to_json(cdr_bytes: &[u8]) -> Value {
    if cdr_bytes.is_empty() {
        return Value::Null;
    }
    let base64_payload = base64_encode(cdr_bytes);

    if cdr_bytes.len() >= 4 {
        let str_len =
            u32::from_le_bytes([cdr_bytes[0], cdr_bytes[1], cdr_bytes[2], cdr_bytes[3]]) as usize;
        // Checked, not `str_len + 4`: the length comes off the wire, and on a
        // 32-bit target a value near u32::MAX wraps, passes the comparison,
        // and panics in the slice below.
        if str_len > 0
            && str_len
                .checked_add(4)
                .is_some_and(|end| end <= cdr_bytes.len())
        {
            if let Ok(s) = std::str::from_utf8(&cdr_bytes[4..4 + str_len.saturating_sub(1)]) {
                return json!({ "data": s, "_raw": base64_payload });
            }
        }
    }

    json!({ "_raw": base64_payload, "_bytes": cdr_bytes.len() })
}

/// Standard base64 with padding. Small and local: the crate does not take a
/// base64 dependency for one encoder.
pub fn base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;

        result.push(CHARS[b0 >> 2] as char);
        result.push(CHARS[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((b1 & 0x0F) << 2) | (b2 >> 6)] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[b2 & 0x3F] as char);
        } else {
            result.push('=');
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_version_controls_u64_alignment_and_appendable_framing() {
        use crate::dynamic::{
            type_descriptor_from_xtypes, type_descriptor_to_xtypes, Extensibility, FieldDescriptor,
            PrimitiveKind,
        };
        let descriptor = TypeDescriptor::struct_type(
            "Stamp",
            vec![
                FieldDescriptor::new(
                    "id",
                    Arc::new(TypeDescriptor::primitive("u32", PrimitiveKind::U32)),
                ),
                FieldDescriptor::new(
                    "time",
                    Arc::new(TypeDescriptor::primitive("u64", PrimitiveKind::U64)),
                ),
            ],
        );
        let timestamp = 1234567890123u64;
        let expected = json!({"id": 7, "time": timestamp});
        let mut xcdr2 = 7u32.to_le_bytes().to_vec();
        xcdr2.extend_from_slice(&timestamp.to_le_bytes());
        let mut xcdr1 = 7u32.to_le_bytes().to_vec();
        xcdr1.extend_from_slice(&[0; 4]);
        xcdr1.extend_from_slice(&timestamp.to_le_bytes());
        let final_desc = Arc::new(descriptor.clone().with_extensibility(Extensibility::Final));
        assert_eq!(
            cdr_to_json_dynamic_with_version(&xcdr1, &final_desc, CdrVersion::Xcdr1),
            expected
        );
        assert_eq!(
            cdr_to_json_dynamic_with_version(&xcdr2, &final_desc, CdrVersion::Xcdr2),
            expected
        );
        assert!(cdr_to_json_dynamic(&xcdr2, &final_desc)
            .get("_raw")
            .is_some());
        let appendable = descriptor.with_extensibility(Extensibility::Appendable);
        let type_object = type_descriptor_to_xtypes(&appendable).unwrap();
        let discovered = type_descriptor_from_xtypes(&type_object);
        assert_eq!(discovered.extensibility, Extensibility::Appendable);
        let mut delimited = 12u32.to_le_bytes().to_vec();
        delimited.extend_from_slice(&xcdr2);
        assert_eq!(
            cdr_to_json_dynamic_with_version(&delimited, &discovered, CdrVersion::Xcdr2),
            expected
        );
        assert_eq!(
            cdr_to_json_dynamic_with_version(&xcdr1, &discovered, CdrVersion::Xcdr1),
            expected
        );
    }

    #[test]
    fn primitives_and_containers_project_as_expected() {
        assert_eq!(
            dynamic_value_to_json(&DynamicValue::Bool(true)),
            json!(true)
        );
        assert_eq!(dynamic_value_to_json(&DynamicValue::U32(7)), json!(7));
        assert_eq!(dynamic_value_to_json(&DynamicValue::F64(2.5)), json!(2.5));
        assert_eq!(
            dynamic_value_to_json(&DynamicValue::String("hi".to_string())),
            json!("hi")
        );
        assert_eq!(
            dynamic_value_to_json(&DynamicValue::Sequence(vec![
                DynamicValue::I32(1),
                DynamicValue::I32(2)
            ])),
            json!([1, 2])
        );
        assert_eq!(
            dynamic_value_to_json(&DynamicValue::Struct(std::collections::HashMap::from([
                ("id".to_string(), DynamicValue::U32(3)),
                ("name".to_string(), DynamicValue::String("s".to_string())),
            ]))),
            json!({"id": 3, "name": "s"})
        );
    }

    #[test]
    fn long_double_is_null_not_a_rounded_zero() {
        // The hdds-ws version returned 0.0 here, which a dashboard would plot
        // as a measurement.
        assert_eq!(
            dynamic_value_to_json(&DynamicValue::LongDouble(
                [0xAA; super::super::LONG_DOUBLE_SIZE]
            )),
            Value::Null
        );
    }

    #[test]
    fn raw_fallback_recognises_a_ros_string_and_always_keeps_the_bytes() {
        let mut cdr = Vec::new();
        cdr.extend_from_slice(&6u32.to_le_bytes());
        cdr.extend_from_slice(b"hello");
        cdr.push(0);
        let json = raw_cdr_to_json(&cdr);
        assert_eq!(json["data"], "hello");
        assert!(json["_raw"].is_string());

        let opaque = raw_cdr_to_json(&[0xFF, 0xFE, 0xFD]);
        assert_eq!(opaque["_bytes"], 3);
        assert!(opaque["_raw"].is_string());

        assert_eq!(raw_cdr_to_json(&[]), Value::Null);
    }

    /// A wire length near `u32::MAX` must not be added to an offset without
    /// a check: on a 32-bit target the sum wraps, the bound test passes and
    /// the slice panics. Harmless on 64-bit, fatal where the sink runs on an
    /// embedded gateway.
    #[test]
    fn a_hostile_string_length_is_projected_as_opaque_bytes() {
        for len in [u32::MAX, u32::MAX - 3, 0x8000_0000, 0xFFFF_FFFC] {
            let mut cdr = len.to_le_bytes().to_vec();
            cdr.extend_from_slice(b"short");
            let value = raw_cdr_to_json(&cdr);
            assert!(
                value.get("data").is_none(),
                "length {} was treated as a string",
                len
            );
            assert_eq!(value["_bytes"], 9);
        }
    }

    #[test]
    fn base64_matches_the_reference_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    /// A multi-dimensional array keeps its shape in JSON.
    ///
    /// DDS-XTypes v1.3 sec. 7.2.2.4.3: an array's bounds are a sequence of
    /// dimensions, and `ArrayDescriptor::dims` carries them. Flattening
    /// `float m[2][3]` to six numbers is not a rounding of the shape, it is a
    /// different value: a consumer reading row 1 gets element 3, and nothing in
    /// the payload says the rows were ever 3 wide. The descriptor is in hand at
    /// this entry point, so the information is available and must not be dropped.
    #[test]
    fn a_multi_dimensional_array_keeps_its_shape_in_json() {
        use crate::dynamic::{
            encode_dynamic, ArrayDescriptor, DynamicData, DynamicValue, FieldDescriptor,
            PrimitiveKind, TypeKind,
        };
        let f32_type = Arc::new(TypeDescriptor::primitive("f32", PrimitiveKind::F32));
        let descriptor = Arc::new(TypeDescriptor::struct_type(
            "Matrix",
            vec![FieldDescriptor::new(
                "m",
                Arc::new(TypeDescriptor::new(
                    "float[2][3]",
                    TypeKind::Array(ArrayDescriptor::multi_dim(f32_type, vec![2, 3])),
                )),
            )],
        ));
        // Wire produced by our own encoder, never hand-written bytes.
        let sent = DynamicValue::Struct(std::collections::HashMap::from([(
            "m".to_string(),
            DynamicValue::Array((1..=6).map(|n| DynamicValue::F32(n as f32)).collect()),
        )]));
        let bytes = encode_dynamic(&DynamicData::from_value(&descriptor, sent).expect("sample"))
            .expect("encode");

        let got = cdr_to_json_dynamic(&bytes, &descriptor);
        assert_eq!(
            got,
            json!({"m": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]]}),
            "a 2x3 array must project as 2 rows of 3, not as a flat run of 6"
        );

        // The shape must survive the XTypes wire, because that is the only path a
        // discovered type takes: a descriptor built by hand in a test proves
        // nothing about what a peer's TypeObject yields.
        let object = crate::dynamic::type_descriptor_to_xtypes(&descriptor)
            .expect("the descriptor must be expressible as a TypeObject");
        let round = crate::dynamic::type_descriptor_from_xtypes(&object);
        let dims = match &round.field("m").expect("field m").type_desc.kind {
            TypeKind::Array(a) => a.dims.clone(),
            other => panic!("m came back as {other:?}, not an array"),
        };
        assert_eq!(
            dims,
            vec![2, 3],
            "the dimensions must survive the TypeObject"
        );
        assert_eq!(
            cdr_to_json_dynamic(&bytes, &round),
            json!({"m": [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]]}),
            "a type learnt from the wire must project with its shape too"
        );
    }

    /// A payload that disagrees with the declared dimensions stays flat.
    ///
    /// Reshaping is only legitimate when the element count equals the product of
    /// the dimensions. Answering a disagreement with a nested shape would invent
    /// a structure nobody sent, which is worse than the flat projection it
    /// replaces -- the caller can see six numbers and judge; it cannot see that
    /// rows of three were manufactured.
    #[test]
    fn a_count_that_contradicts_the_declared_dimensions_is_not_reshaped() {
        let five: Vec<Value> = (1..=5).map(|n| json!(n)).collect();
        assert_eq!(
            reshape_array(&five, &[2, 3]),
            Value::Array(five.clone()),
            "5 elements cannot be 2 rows of 3: keep them flat"
        );
        // A zero dimension must not divide, and must not panic.
        assert_eq!(reshape_array(&five, &[0, 3]), Value::Array(five.clone()));
        assert_eq!(reshape_array(&five, &[2, 0]), Value::Array(five.clone()));
        // One dimension, or none, is already the flat form.
        assert_eq!(reshape_array(&five, &[5]), Value::Array(five.clone()));
        assert_eq!(reshape_array(&five, &[]), Value::Array(five.clone()));
        // And the agreeing case still nests, including three deep.
        let eight: Vec<Value> = (1..=8).map(|n| json!(n)).collect();
        assert_eq!(
            reshape_array(&eight, &[2, 2, 2]),
            json!([[[1, 2], [3, 4]], [[5, 6], [7, 8]]]),
            "2x2x2 must nest three deep"
        );
    }
}
