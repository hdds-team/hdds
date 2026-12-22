// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2026 naskel.com

//! Poll-driven dynamic decoding with bounded, content-addressed dependencies.

use super::*;
use crate::core::discovery::GUID;
use crate::dds::{Error, Result};
use crate::dynamic::{type_descriptor_from_xtypes_with_registry, TypeDescriptor, TypeRegistry};
#[cfg(test)]
use crate::xtypes::StructTypeFlag;
use crate::xtypes::{
    CompleteBitmaskType, CompleteEnumeratedType, CompleteStructType, CompleteUnionType, MemberFlag,
    TypeIdentifier,
};
use std::collections::HashSet;

struct RegistryView<'a>(&'a HashMap<EquivalenceHash, CompleteTypeObject>);
impl TypeRegistry for RegistryView<'_> {
    fn lookup(&self, hash: &EquivalenceHash) -> Option<&CompleteTypeObject> {
        self.0.get(hash)
    }
}

impl TypeLookupService {
    pub(in crate::dds::participant) fn resolve_type_descriptor(
        &self,
        endpoint_guid: &GUID,
    ) -> Result<Option<Arc<TypeDescriptor>>> {
        let endpoint = self
            .fsm
            .get_all_topics()
            .into_values()
            .flat_map(|(writers, readers)| writers.into_iter().chain(readers))
            .find(|e| e.endpoint_guid == *endpoint_guid);
        let Some(endpoint) = endpoint else {
            return Ok(None);
        };
        // `GUID` stores the prefix as its own field, so there is nothing to
        // reslice and nothing that can fail. The previous form went through
        // `as_bytes()[..12].try_into().expect(..)`, which reconstructed a
        // 16-byte array for every database entry it compared against.
        let peer = endpoint.participant_guid.prefix;
        let address = self.fsm.db().read().ok().and_then(|db| {
            db.iter()
                .find(|(guid, _)| guid.prefix == peer)
                .and_then(|(_, info)| info.endpoints.first().copied())
        });
        let cache = self.resolved_types.read().objects().clone();
        let announced_hash = endpoint
            .type_information
            .as_ref()
            .and_then(|info| info.complete.as_ref())
            .map(|id| id.hash);
        // Prefer the advertised COMPLETE identity over an older inline hybrid
        // whose member references may still use minimal hashes.
        let root = if let Some(hash) = announced_hash {
            cache.get(&hash).cloned().or_else(|| {
                endpoint
                    .type_object
                    .filter(|obj| obj.compute_equivalence_hash().ok() == Some(hash))
            })
        } else {
            endpoint.type_object
        };
        let Some(root) = root else {
            if let (Some(hash), Some(address)) = (announced_hash, address) {
                self.request_complete_type(None, hash, Origin::direct(address), peer);
            }
            return Ok(None);
        };
        let missing = missing_dependencies(&root, &cache)?;
        if !missing.is_empty() {
            if let Some(address) = address {
                for hash in missing {
                    self.request_complete_type(None, hash, Origin::direct(address), peer);
                }
            }
            return Ok(None);
        }
        Ok(Some(type_descriptor_from_xtypes_with_registry(
            &root,
            Some(&RegistryView(&cache)),
        )))
    }
}

/// Check the entire supported layout before the permissive converter sees it.
/// Repeated branches count toward the budget because conversion expands them.
fn missing_dependencies(
    root: &CompleteTypeObject,
    cache: &HashMap<EquivalenceHash, CompleteTypeObject>,
) -> Result<HashSet<EquivalenceHash>> {
    let mut walk = LayoutWalk {
        cache,
        missing: HashSet::new(),
        path: HashSet::new(),
        budget: 4096,
    };
    walk.object(root, 0, 1)?;
    Ok(walk.missing)
}

struct LayoutWalk<'a> {
    cache: &'a HashMap<EquivalenceHash, CompleteTypeObject>,
    missing: HashSet<EquivalenceHash>,
    path: HashSet<EquivalenceHash>,
    budget: usize,
}

fn unsupported(reason: &str) -> Error {
    Error::InvalidState(format!("Dynamic type resolution: {reason}"))
}

impl LayoutWalk<'_> {
    /// `elements` is how many times one value of this layout is materialised
    /// by the arrays enclosing it, so a nested array multiplies rather than
    /// resets the ceiling.
    fn object(&mut self, obj: &CompleteTypeObject, depth: usize, elements: usize) -> Result<()> {
        if depth >= 32 || self.budget == 0 {
            return Err(unsupported("layout exceeds the depth or expansion limit"));
        }
        self.budget -= 1;
        match obj {
            CompleteTypeObject::Struct(s) => self.structure(s, depth, elements)?,
            CompleteTypeObject::Alias(a) => {
                self.identifier(&a.body.common.related_type, depth + 1, elements)?
            }
            CompleteTypeObject::Enumerated(e) => check_enumerated(e)?,
            // A union decodes exactly when its discriminator does and every
            // branch does. Only this walk refused unions: the converter builds
            // them and the decoder reads all three extensibilities, so every
            // union-typed member reached a consumer as opaque bytes.
            CompleteTypeObject::Union(u) => self.union(u, depth, elements)?,
            CompleteTypeObject::Bitmask(b) => check_bitmask(b)?,
            // A collection referenced by hash decodes exactly as its inline
            // plain form does, so accept it on the same terms: the element
            // must itself have a decoder.
            CompleteTypeObject::Sequence(s) => {
                self.identifier(&s.element.type_id, depth + 1, elements)?
            }
            CompleteTypeObject::Array(a) => {
                let inner = self.array_bounds(&a.header.bound_seq, elements)?;
                self.identifier(&a.element.type_id, depth + 1, inner)?
            }
            _ => return Err(unsupported("layout has no complete dynamic decoder")),
        }
        Ok(())
    }

    fn structure(&mut self, s: &CompleteStructType, depth: usize, elements: usize) -> Result<()> {
        if s.header.base_type.is_some() {
            return Err(unsupported("inherited structs are not supported"));
        }
        for member in &s.member_seq {
            if member.common.member_flags.contains(MemberFlag::IS_OPTIONAL) {
                return Err(unsupported(
                    "optional members have no exact dynamic decoder",
                ));
            }
            self.identifier(&member.common.member_type_id, depth + 1, elements)?;
        }
        Ok(())
    }

    fn union(&mut self, u: &CompleteUnionType, depth: usize, elements: usize) -> Result<()> {
        self.discriminator(&u.header.discriminator, depth + 1, elements)?;
        let mut labels = HashSet::new();
        let mut defaults = 0usize;
        for member in &u.member_seq {
            let flags = member.common.member_flags;
            // A union branch has no presence bit to read, so the
            // converter drops the flag: honouring it is not something
            // this decoder can do, and ignoring it misreads the body.
            if flags.contains(MemberFlag::IS_OPTIONAL) {
                return Err(unsupported(
                    "optional union members have no exact dynamic decoder",
                ));
            }
            if flags.contains(MemberFlag::IS_DEFAULT) {
                defaults += 1;
            }
            // Case selection takes the FIRST branch carrying a label,
            // so a label claimed twice makes the layout of the body
            // ambiguous: two branches of different types would read
            // the same bytes.
            for label in &member.common.label_seq {
                if !labels.insert(*label) {
                    return Err(unsupported(
                        "a case label claimed by two branches selects neither exactly",
                    ));
                }
            }
            self.identifier(&member.common.member_type_id, depth + 1, elements)?;
        }
        // Two defaults disagree with each other: the converter keeps
        // the last as the branch and the first as its declared slot.
        if defaults > 1 {
            return Err(unsupported(
                "a union with two default branches selects neither exactly",
            ));
        }
        Ok(())
    }

    /// An array's dimensions must yield an element count the decoder can
    /// honour. Checked here so the walk and the converter refuse the same
    /// layouts: a zero or overflowing dimension has no exact decoder.
    ///
    /// Returns the count an element of this array stands for, the enclosing
    /// arrays included. The ceiling applies to that product, not to one set
    /// of dimensions: nesting `[1024][1024]` inside `[1024][1024]` passes any
    /// per-node check while declaring a million million leaves.
    fn array_bounds(&self, dims: &[u32], elements: usize) -> Result<usize> {
        crate::dynamic::array_element_count(dims, elements)
            .ok_or_else(|| unsupported("array dimensions have no exact decoder"))
    }

    /// A union discriminator the decoder reads exactly.
    ///
    /// Case selection turns the decoded discriminator into an integer, and
    /// that conversion has one arm per integer-shaped value. A discriminator
    /// of any other kind falls through it as 0, so EVERY sample would select
    /// the branch labelled 0 (or the default) whatever the writer sent -- the
    /// wrong branch, with no error on any path. This accepts exactly the kinds
    /// the conversion covers.
    fn discriminator(&mut self, id: &TypeIdentifier, depth: usize, elements: usize) -> Result<()> {
        // Walk it as any member first: that requests a missing dependency,
        // refuses a cycle, and holds an enum or bitmask to its own terms.
        self.identifier(id, depth, elements)?;
        if self.discriminator_reads_as_an_integer(id, depth) {
            Ok(())
        } else {
            Err(unsupported(
                "union discriminator has no exact dynamic decoder",
            ))
        }
    }

    fn discriminator_reads_as_an_integer(&self, id: &TypeIdentifier, depth: usize) -> bool {
        use crate::xtypes::TypeKind as K;
        if depth >= 32 {
            return false;
        }
        match id {
            TypeIdentifier::Primitive(kind) => matches!(
                kind,
                K::TK_BOOLEAN
                    | K::TK_BYTE
                    | K::TK_INT8
                    | K::TK_UINT8
                    | K::TK_INT16
                    | K::TK_UINT16
                    | K::TK_INT32
                    | K::TK_UINT32
                    | K::TK_INT64
                    | K::TK_UINT64
                    | K::TK_CHAR8
            ),
            TypeIdentifier::Complete(hash) => match self.cache.get(hash) {
                // Not here yet. `identifier` has recorded it as missing, so
                // the type is not ready and this runs again on the pass that
                // follows the object's arrival.
                None => true,
                Some(CompleteTypeObject::Enumerated(_) | CompleteTypeObject::Bitmask(_)) => true,
                Some(CompleteTypeObject::Alias(a)) => {
                    self.discriminator_reads_as_an_integer(&a.body.common.related_type, depth + 1)
                }
                Some(_) => false,
            },
            _ => false,
        }
    }

    fn identifier(&mut self, id: &TypeIdentifier, depth: usize, elements: usize) -> Result<()> {
        // Depth is checked here too, not only in `object`: a plain collection
        // nests through this function alone, so without this a chain of them
        // would only ever be stopped by the expansion budget.
        if depth >= 32 || self.budget == 0 {
            return Err(unsupported("layout exceeds the depth or expansion limit"));
        }
        self.budget -= 1;
        match id {
            TypeIdentifier::Complete(hash) => self.complete_reference(hash, depth, elements)?,
            TypeIdentifier::Primitive(kind) => {
                if !primitive_has_decoder(kind) {
                    return Err(unsupported("primitive has no exact dynamic decoder"));
                }
            }
            TypeIdentifier::StringSmall { .. }
            | TypeIdentifier::StringLarge { .. }
            | TypeIdentifier::WStringSmall { .. }
            | TypeIdentifier::WStringLarge { .. } => {}
            // Plain collections carry their element type inline, and the
            // converter now synthesises them, so the only question left is
            // whether the element has a decoder of its own. Refusing them
            // here is what shipped every `sequence<>` member to a consumer
            // as opaque base64.
            TypeIdentifier::PlainSequenceSmall(d) => {
                self.identifier(&d.element_identifier, depth + 1, elements)?
            }
            TypeIdentifier::PlainSequenceLarge(d) => {
                self.identifier(&d.element_identifier, depth + 1, elements)?
            }
            TypeIdentifier::PlainArraySmall(d) => {
                let dims: Vec<u32> = d.array_bound_seq.iter().copied().map(u32::from).collect();
                let inner = self.array_bounds(&dims, elements)?;
                self.identifier(&d.element_identifier, depth + 1, inner)?
            }
            TypeIdentifier::PlainArrayLarge(d) => {
                let inner = self.array_bounds(&d.array_bound_seq, elements)?;
                self.identifier(&d.element_identifier, depth + 1, inner)?
            }
            // Maps stay out: there is no `TypeKind::Map`, so no descriptor
            // could describe one without inventing a layout.
            _ => {
                return Err(unsupported(
                    "requires COMPLETE references and supported collection layouts",
                ))
            }
        }
        Ok(())
    }

    fn complete_reference(
        &mut self,
        hash: &EquivalenceHash,
        depth: usize,
        elements: usize,
    ) -> Result<()> {
        if !self.path.insert(*hash) {
            return Err(unsupported("cyclic type dependency"));
        }
        if let Some(obj) = self.cache.get(hash) {
            self.object(obj, depth, elements)?;
        } else {
            self.missing.insert(*hash);
            if self.missing.len() > 128 {
                return Err(unsupported("too many missing dependencies"));
            }
        }
        self.path.remove(hash);
        Ok(())
    }
}

/// The holder is Int8, Int16 or Int32 by bound, and that is how many bytes a
/// sample is read as; a bound the converter has to guess would misread this
/// member and every one after it.
fn check_enumerated(e: &CompleteEnumeratedType) -> Result<()> {
    if !(1..=32).contains(&e.header.bit_bound)
        || e.literal_seq.iter().any(|literal| literal.common.value < 0)
    {
        return Err(unsupported(
            "only a nonnegative enum bounded to 1..=32 bits has an exact decoder",
        ));
    }
    Ok(())
}

// A bitmask decodes as the unsigned integer that holds it, so the declared
// bound has to name a holder and every flag has to fit in it: a flag outside
// the holder has no mask, and the converter drops it rather than naming a bit
// that is not the one declared.
fn check_bitmask(b: &CompleteBitmaskType) -> Result<()> {
    let Some(width) = crate::dynamic::bitmask_holder_width(b.header.bit_bound) else {
        return Err(unsupported(
            "only a bitmask bounded to 1..=64 bits has an exact decoder",
        ));
    };
    if b.flag_seq
        .iter()
        .any(|flag| u32::from(flag.common.position) >= width)
    {
        return Err(unsupported(
            "a bitmask flag outside its holder has no exact decoder",
        ));
    }
    Ok(())
}

fn primitive_has_decoder(kind: &crate::xtypes::TypeKind) -> bool {
    use crate::xtypes::TypeKind as K;
    matches!(
        kind,
        K::TK_BOOLEAN
            | K::TK_BYTE
            | K::TK_INT8
            | K::TK_UINT8
            | K::TK_INT16
            | K::TK_UINT16
            | K::TK_INT32
            | K::TK_UINT32
            | K::TK_INT64
            | K::TK_UINT64
            | K::TK_FLOAT32
            | K::TK_FLOAT64
            | K::TK_CHAR8
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xtypes::{
        CommonStructMember, CompleteMemberDetail, CompleteStructHeader, CompleteStructMember,
        CompleteStructType, CompleteTypeDetail, MemberFlag,
    };

    fn structure(name: &str, fields: Vec<(&str, TypeIdentifier)>) -> CompleteTypeObject {
        CompleteTypeObject::Struct(CompleteStructType {
            struct_flags: StructTypeFlag::IS_FINAL,
            header: CompleteStructHeader {
                base_type: None,
                detail: CompleteTypeDetail::new(name),
            },
            member_seq: fields
                .into_iter()
                .enumerate()
                .map(|(i, (name, id))| CompleteStructMember {
                    common: CommonStructMember {
                        member_id: i as u32,
                        member_flags: MemberFlag::empty(),
                        member_type_id: id,
                    },
                    detail: CompleteMemberDetail::new(name),
                })
                .collect(),
        })
    }

    #[test]
    fn transitive_dependencies_are_required_before_decoding() {
        let inner = structure(
            "Vector3",
            vec![
                ("x", TypeIdentifier::TK_FLOAT32),
                ("y", TypeIdentifier::TK_FLOAT32),
                ("z", TypeIdentifier::TK_FLOAT32),
            ],
        );
        let inner_hash = inner.compute_equivalence_hash().unwrap();
        let pose = structure(
            "Pose",
            vec![("position", TypeIdentifier::Complete(inner_hash))],
        );
        let pose_hash = pose.compute_equivalence_hash().unwrap();
        let root = structure(
            "State",
            vec![
                ("pose", TypeIdentifier::Complete(pose_hash)),
                ("tail", TypeIdentifier::TK_UINT32),
            ],
        );
        let mut cache = HashMap::new();
        assert_eq!(
            missing_dependencies(&root, &cache).unwrap(),
            HashSet::from([pose_hash])
        );
        cache.insert(pose_hash, pose);
        assert_eq!(
            missing_dependencies(&root, &cache).unwrap(),
            HashSet::from([inner_hash])
        );
        cache.insert(inner_hash, inner);
        assert!(missing_dependencies(&root, &cache).unwrap().is_empty());
        #[cfg(feature = "json")]
        {
            let desc =
                type_descriptor_from_xtypes_with_registry(&root, Some(&RegistryView(&cache)));
            let mut bytes = Vec::new(); // RawDataReader supplies the CDR body without encapsulation.
            for value in [1.25f32, -2.5, 3.75] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
            bytes.extend_from_slice(&123456u32.to_le_bytes());
            let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
            assert_eq!(value["pose"]["position"]["x"], 1.25);
            assert_eq!(value["pose"]["position"]["y"], -2.5);
            assert_eq!(value["pose"]["position"]["z"], 3.75);
            assert_eq!(value["tail"], 123456);
        }
    }

    #[test]
    fn incomplete_and_unsupported_layouts_never_become_ready() {
        let hash = EquivalenceHash::from_bytes([9; 14]);
        let root = structure("Cycle", vec![("child", TypeIdentifier::Complete(hash))]);
        let cache = HashMap::from([(hash, root.clone())]);
        assert!(missing_dependencies(&root, &cache).is_err());
        let minimal = structure("Minimal", vec![("child", TypeIdentifier::Minimal(hash))]);
        assert!(missing_dependencies(&minimal, &HashMap::new()).is_err());
        let mut inherited = structure("Inherited", vec![]);
        if let CompleteTypeObject::Struct(s) = &mut inherited {
            s.header.base_type = Some(TypeIdentifier::Complete(hash));
        }
        assert!(missing_dependencies(&inherited, &HashMap::new()).is_err());
        let mut optional = structure("Optional", vec![("x", TypeIdentifier::TK_FLOAT32)]);
        if let CompleteTypeObject::Struct(s) = &mut optional {
            s.member_seq[0].common.member_flags = MemberFlag::IS_OPTIONAL;
        }
        assert!(missing_dependencies(&optional, &HashMap::new()).is_err());
        let negative = crate::dynamic::TypeDescriptor::new(
            "Negative",
            crate::dynamic::TypeKind::Enum(crate::dynamic::EnumDescriptor::new(vec![
                crate::dynamic::EnumVariant::new("negative", -1),
            ])),
        );
        let negative = crate::dynamic::type_descriptor_to_xtypes(&negative).unwrap();
        assert!(missing_dependencies(&negative, &HashMap::new()).is_err());
        let mut appendable = structure("Appendable", vec![]);
        if let CompleteTypeObject::Struct(s) = &mut appendable {
            s.struct_flags = StructTypeFlag::IS_APPENDABLE;
        }
        assert!(missing_dependencies(&appendable, &HashMap::new())
            .unwrap()
            .is_empty());
        let desc = type_descriptor_from_xtypes_with_registry(
            &appendable,
            Some(&RegistryView(&HashMap::new())),
        );
        assert_eq!(
            desc.extensibility,
            crate::dynamic::Extensibility::Appendable
        );
    }

    /// A `sequence<>` member must reach a JSON consumer as an array.
    ///
    /// This walks the same two steps the WebSocket bridge does: the layout
    /// walk decides whether an exact decoder exists, then the converter
    /// builds the descriptor. A bounded sequence of floats carries its
    /// element type inline, so nothing has to be fetched from a peer.
    #[test]
    #[cfg(feature = "json")]
    fn a_sequence_member_decodes_instead_of_falling_back_to_opaque_bytes() {
        use crate::dynamic::{
            type_descriptor_to_xtypes, Extensibility, FieldDescriptor, PrimitiveKind,
            SequenceDescriptor, TypeKind,
        };
        let element = Arc::new(TypeDescriptor::primitive("f32", PrimitiveKind::F32));
        let readings = Arc::new(TypeDescriptor::new(
            "sequence<f32>",
            TypeKind::Sequence(SequenceDescriptor::bounded(element, 180)),
        ));
        let batch = TypeDescriptor::struct_type(
            "LidarBatch",
            vec![
                FieldDescriptor::new(
                    "id",
                    Arc::new(TypeDescriptor::primitive("u32", PrimitiveKind::U32)),
                ),
                FieldDescriptor::new("readings", readings),
            ],
        )
        .with_extensibility(Extensibility::Final);
        let announced = type_descriptor_to_xtypes(&batch).expect("a struct lowers to XTypes");
        let cache = HashMap::new();
        assert!(
            missing_dependencies(&announced, &cache)
                .expect("a bounded sequence of floats is a supported layout")
                .is_empty(),
            "the element type is inline, so no dependency can be missing"
        );
        let desc =
            type_descriptor_from_xtypes_with_registry(&announced, Some(&RegistryView(&cache)));
        // RawDataReader hands over the CDR body without encapsulation.
        let mut bytes = 7u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&3u32.to_le_bytes());
        for value in [0.5f32, 1.5, -2.25] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
        assert_eq!(value["id"], 7);
        assert_eq!(
            value["readings"],
            serde_json::json!([0.5, 1.5, -2.25]),
            "a sequence must project as an array, not as opaque bytes"
        );
    }

    /// A union and a bitmask both have a complete decoder, and the converter
    /// builds both; only this walk refused them, which shipped every
    /// union-typed or bitmask-typed member to a consumer as opaque bytes.
    ///
    /// The wire comes from our own encoder: a hand-written union body is a
    /// claim about the format, not a check of it.
    #[test]
    #[cfg(feature = "json")]
    fn a_union_and_a_bitmask_member_decode_instead_of_falling_back_to_opaque_bytes() {
        use crate::dynamic::{
            encode_dynamic, type_descriptor_to_xtypes, DynamicData, DynamicValue, EnumDescriptor,
            EnumVariant, Extensibility, FieldDescriptor, PrimitiveKind, TypeKind, UnionCase,
            UnionDescriptor,
        };
        let u32_t = Arc::new(TypeDescriptor::primitive("u32", PrimitiveKind::U32));
        let i32_t = Arc::new(TypeDescriptor::primitive("i32", PrimitiveKind::I32));
        let f64_t = Arc::new(TypeDescriptor::primitive("f64", PrimitiveKind::F64));
        let payload = Arc::new(
            TypeDescriptor::new(
                "Payload",
                TypeKind::Union(UnionDescriptor::new(
                    i32_t.clone(),
                    vec![
                        UnionCase::new("count", vec![0], i32_t),
                        UnionCase::new("ratio", vec![1], f64_t),
                    ],
                )),
            )
            .with_extensibility(Extensibility::Final),
        );
        let flags = Arc::new(TypeDescriptor::new(
            "Flags",
            TypeKind::Enum(
                EnumDescriptor::new_bitmask(vec![
                    EnumVariant::new("urgent", 1),
                    EnumVariant::new("stale", 2),
                ])
                .with_underlying(PrimitiveKind::U32),
            ),
        ));
        let sample = Arc::new(
            TypeDescriptor::struct_type(
                "Reading",
                vec![
                    FieldDescriptor::new("payload", payload.clone()),
                    FieldDescriptor::new("flags", flags.clone()),
                    FieldDescriptor::new("tail", u32_t),
                ],
            )
            .with_extensibility(Extensibility::Final),
        );

        // Both travel as their own TypeObject, referenced by Complete hash.
        let union_obj = type_descriptor_to_xtypes(&payload).expect("a union lowers to XTypes");
        let union_hash = union_obj.compute_equivalence_hash().unwrap();
        let flags_obj = type_descriptor_to_xtypes(&flags).expect("a bitmask lowers to XTypes");
        let flags_hash = flags_obj.compute_equivalence_hash().unwrap();
        let announced = structure(
            "Reading",
            vec![
                ("payload", TypeIdentifier::Complete(union_hash)),
                ("flags", TypeIdentifier::Complete(flags_hash)),
                ("tail", TypeIdentifier::TK_UINT32),
            ],
        );
        let cache = HashMap::from([(union_hash, union_obj), (flags_hash, flags_obj)]);
        assert!(
            missing_dependencies(&announced, &cache)
                .expect("a union of primitives and a bitmask are supported layouts")
                .is_empty(),
            "both dependencies are in the cache, so none can be missing"
        );
        let desc =
            type_descriptor_from_xtypes_with_registry(&announced, Some(&RegistryView(&cache)));

        let mut map = std::collections::HashMap::new();
        map.insert(
            "payload".to_string(),
            DynamicValue::Union(1, "ratio".to_string(), Box::new(DynamicValue::F64(0.25))),
        );
        map.insert("flags".to_string(), DynamicValue::Enum(3, String::new()));
        map.insert("tail".to_string(), DynamicValue::U32(99));
        let data = DynamicData::from_value(&sample, DynamicValue::Struct(map)).unwrap();
        let bytes = encode_dynamic(&data).expect("our own encoder produces the wire");

        let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
        // The JSON projection of a union is its selected branch.
        assert_eq!(
            value["payload"], 0.25,
            "the active branch must decode, whole sample: {value}"
        );
        assert_eq!(
            value["flags"], "urgent|stale",
            "a bitmask names every flag it carries, not just an exact literal"
        );
        assert_eq!(
            value["tail"], 99,
            "the member AFTER the union must land on its own bytes"
        );
    }

    /// A union announced with `discriminator`, and one branch per
    /// `(name, labels, type)`; `default` flags the branch at that index.
    fn union_object(
        name: &str,
        discriminator: TypeIdentifier,
        branches: Vec<(&str, Vec<i32>, TypeIdentifier)>,
        default: Option<usize>,
    ) -> CompleteTypeObject {
        use crate::xtypes::{
            CommonUnionMember, CompleteUnionHeader, CompleteUnionMember, CompleteUnionType,
            UnionTypeFlag,
        };
        CompleteTypeObject::Union(CompleteUnionType {
            union_flags: UnionTypeFlag::IS_FINAL,
            header: CompleteUnionHeader {
                discriminator,
                discriminator_flags: MemberFlag::empty(),
                detail: CompleteTypeDetail::new(name),
            },
            member_seq: branches
                .into_iter()
                .enumerate()
                .map(|(i, (name, labels, id))| CompleteUnionMember {
                    common: CommonUnionMember {
                        member_id: i as u32 + 1,
                        member_flags: if default == Some(i) {
                            MemberFlag::IS_DEFAULT
                        } else {
                            MemberFlag::empty()
                        },
                        member_type_id: id,
                        label_seq: labels,
                    },
                    detail: CompleteMemberDetail::new(name),
                })
                .collect(),
        })
    }

    /// Accepting a union means naming what makes one undecodable. Each cause
    /// here is a WRONG VALUE with no error, not a failure to read: that is why
    /// the refusal has to happen before a sample is ever decoded.
    #[test]
    fn a_union_this_decoder_cannot_read_exactly_is_refused_by_cause() {
        // A branch has no presence bit to read.
        let mut optional = union_object(
            "OptionalBranch",
            TypeIdentifier::TK_INT32,
            vec![("zero", vec![0], TypeIdentifier::TK_INT32)],
            None,
        );
        if let CompleteTypeObject::Union(u) = &mut optional {
            u.member_seq[0].common.member_flags = MemberFlag::IS_OPTIONAL;
        }
        // Two defaults disagree: the converter keeps the last as the branch
        // and the first as its declared slot.
        let mut two_defaults = union_object(
            "TwoDefaults",
            TypeIdentifier::TK_INT32,
            vec![
                ("first", vec![], TypeIdentifier::TK_INT32),
                ("second", vec![], TypeIdentifier::TK_FLOAT64),
            ],
            Some(0),
        );
        if let CompleteTypeObject::Union(u) = &mut two_defaults {
            u.member_seq[1].common.member_flags = MemberFlag::IS_DEFAULT;
        }
        let one_branch = |id| vec![("zero", vec![0], id)];
        let cases: Vec<(&str, &str, CompleteTypeObject)> = vec![
            // Case selection reads the discriminator as an integer, and none
            // of these is one of the kinds that conversion covers.
            (
                "a float discriminator",
                "discriminator has no exact dynamic decoder",
                union_object(
                    "FloatSwitch",
                    TypeIdentifier::TK_FLOAT64,
                    one_branch(TypeIdentifier::TK_INT32),
                    None,
                ),
            ),
            (
                "a string discriminator",
                "discriminator has no exact dynamic decoder",
                union_object(
                    "StringSwitch",
                    TypeIdentifier::StringSmall { bound: 16 },
                    one_branch(TypeIdentifier::TK_INT32),
                    None,
                ),
            ),
            (
                "a struct discriminator",
                "discriminator has no exact dynamic decoder",
                union_object(
                    "StructSwitch",
                    TypeIdentifier::Complete([2; 14].into()),
                    one_branch(TypeIdentifier::TK_INT32),
                    None,
                ),
            ),
            ("an optional branch", "optional union members", optional),
            // Two branches claiming label 0: selection takes the first, so
            // the body's layout is whichever of the two types that happens
            // to be.
            (
                "a label claimed twice",
                "claimed by two branches",
                union_object(
                    "TwiceClaimed",
                    TypeIdentifier::TK_INT32,
                    vec![
                        ("first", vec![0], TypeIdentifier::TK_INT32),
                        ("second", vec![0], TypeIdentifier::TK_FLOAT64),
                    ],
                    None,
                ),
            ),
            ("two default branches", "two default branches", two_defaults),
            // And a branch type is held to the same terms as a struct member.
            (
                "a branch with no decoder",
                "primitive has no exact dynamic decoder",
                union_object(
                    "BadBranch",
                    TypeIdentifier::TK_INT32,
                    one_branch(TypeIdentifier::TK_CHAR16),
                    None,
                ),
            ),
        ];

        // Every case is walked before anything is asserted, so one run names
        // every refusal that is missing instead of stopping at the first.
        let mut wrong = Vec::new();
        for (what, cause, obj) in cases {
            let root = structure(
                "Root",
                vec![("u", TypeIdentifier::Complete([1; 14].into()))],
            );
            let cache = HashMap::from([
                ([1; 14].into(), obj),
                (
                    [2; 14].into(),
                    structure("NotADiscriminator", vec![("x", TypeIdentifier::TK_INT32)]),
                ),
            ]);
            match missing_dependencies(&root, &cache) {
                Err(e) if e.to_string().contains(cause) => {}
                other => wrong.push(format!("{what}: expected {cause:?}, got {other:?}")),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// What the refusal above prevents, measured: with the gate open on a
    /// discriminator the decoder cannot read, every sample selects the branch
    /// labelled 0 whatever the writer sent -- and nothing reports it.
    #[test]
    fn a_discriminator_the_decoder_cannot_read_would_select_the_wrong_branch() {
        use crate::dynamic::{
            decode_dynamic, encode_dynamic, DynamicData, DynamicValue, Extensibility,
            FieldDescriptor, PrimitiveKind, TypeKind, UnionCase, UnionDescriptor,
        };
        let f64_t = Arc::new(TypeDescriptor::primitive("f64", PrimitiveKind::F64));
        let i32_t = Arc::new(TypeDescriptor::primitive("i32", PrimitiveKind::I32));
        // The writer's wire: discriminator 1.0, then the branch value.
        let written = Arc::new(
            TypeDescriptor::struct_type(
                "Written",
                vec![
                    FieldDescriptor::new("d", f64_t.clone()),
                    FieldDescriptor::new("v", i32_t.clone()),
                ],
            )
            .with_extensibility(Extensibility::Final),
        );
        let mut map = std::collections::HashMap::new();
        map.insert("d".to_string(), DynamicValue::F64(1.0));
        map.insert("v".to_string(), DynamicValue::I32(7));
        let data = DynamicData::from_value(&written, DynamicValue::Struct(map)).unwrap();
        let bytes = encode_dynamic(&data).expect("our own encoder produces the wire");

        let as_union = Arc::new(
            TypeDescriptor::new(
                "FloatSwitch",
                TypeKind::Union(UnionDescriptor::new(
                    f64_t,
                    vec![UnionCase::new("zero", vec![0], i32_t)],
                )),
            )
            .with_extensibility(Extensibility::Final),
        );
        let decoded = decode_dynamic(&bytes, &as_union).expect("it decodes, which is the problem");
        assert_eq!(
            decoded.value(),
            &DynamicValue::Union(0, "zero".to_string(), Box::new(DynamicValue::I32(7))),
            "a discriminator of 1.0 reads as 0 and selects the branch labelled 0"
        );
    }

    /// `switch(char)` is ordinary IDL, and the integer conversion had no arm
    /// for it: the discriminator read as 0, so every sample took the branch
    /// labelled 0.
    #[test]
    #[cfg(feature = "json")]
    fn a_char_discriminated_union_selects_the_branch_the_writer_sent() {
        use crate::dynamic::{
            encode_dynamic, type_descriptor_to_xtypes, DynamicData, DynamicValue, Extensibility,
            FieldDescriptor, PrimitiveKind, TypeKind, UnionCase, UnionDescriptor,
        };
        let char_t = Arc::new(TypeDescriptor::primitive("char", PrimitiveKind::Char));
        let i32_t = Arc::new(TypeDescriptor::primitive("i32", PrimitiveKind::I32));
        let u8_t = Arc::new(TypeDescriptor::primitive("u8", PrimitiveKind::U8));
        let tagged = Arc::new(
            TypeDescriptor::new(
                "Tagged",
                TypeKind::Union(UnionDescriptor::new(
                    char_t,
                    vec![
                        UnionCase::new("small", vec![i64::from(b'a')], u8_t),
                        UnionCase::new("wide", vec![i64::from(b'z')], i32_t.clone()),
                    ],
                )),
            )
            .with_extensibility(Extensibility::Final),
        );
        let sample = Arc::new(
            TypeDescriptor::struct_type("Msg", vec![FieldDescriptor::new("body", tagged.clone())])
                .with_extensibility(Extensibility::Final),
        );
        let announced = type_descriptor_to_xtypes(&tagged).expect("a union lowers to XTypes");
        let hash = announced.compute_equivalence_hash().unwrap();
        let root = structure("Msg", vec![("body", TypeIdentifier::Complete(hash))]);
        let cache = HashMap::from([(hash, announced)]);
        assert!(missing_dependencies(&root, &cache)
            .expect("a char discriminator decodes exactly")
            .is_empty());
        let desc = type_descriptor_from_xtypes_with_registry(&root, Some(&RegistryView(&cache)));

        let mut map = std::collections::HashMap::new();
        map.insert(
            "body".to_string(),
            DynamicValue::Union(
                i64::from(b'z'),
                "wide".to_string(),
                Box::new(DynamicValue::I32(-5)),
            ),
        );
        let data = DynamicData::from_value(&sample, DynamicValue::Struct(map)).unwrap();
        let bytes = encode_dynamic(&data).expect("our own encoder produces the wire");
        let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
        assert_eq!(
            value["body"], -5,
            "the branch labelled 'z' is the one the writer sent, whole sample: {value}"
        );
    }

    /// A bitmask decodes as the unsigned integer that holds it, so a bound
    /// with no holder would read a different number of bytes than the writer
    /// wrote -- this member and every one after it -- and a flag outside the
    /// holder has no mask at all.
    #[test]
    fn a_bitmask_whose_bits_do_not_fit_its_holder_is_refused() {
        use crate::xtypes::{
            BitflagFlag, CommonBitflag, CompleteBitflag, CompleteBitmaskHeader,
            CompleteBitmaskType, StructTypeFlag,
        };
        let bitmask = |bit_bound: i16, position: u16| {
            CompleteTypeObject::Bitmask(CompleteBitmaskType {
                bitmask_flags: StructTypeFlag::empty(),
                header: CompleteBitmaskHeader {
                    bit_bound,
                    detail: CompleteTypeDetail::new("Flags"),
                },
                flag_seq: vec![CompleteBitflag {
                    common: CommonBitflag {
                        position,
                        flags: BitflagFlag(0),
                    },
                    detail: CompleteMemberDetail::new("flag"),
                }],
            })
        };
        let walk = |obj: CompleteTypeObject| {
            let root = structure(
                "Root",
                vec![("f", TypeIdentifier::Complete([3; 14].into()))],
            );
            let cache = HashMap::from([([3; 14].into(), obj)]);
            missing_dependencies(&root, &cache)
        };
        // Accepted at the exact frontier: the last bit of each holder.
        let mut wrong = Vec::new();
        for (bit_bound, position) in [(32i16, 31u16), (64, 63), (8, 7)] {
            if let Err(e) = walk(bitmask(bit_bound, position)) {
                wrong.push(format!(
                    "bit {position} of a {bit_bound}-bit bitmask is inside its holder, got {e:?}"
                ));
            }
        }
        // Refused, each by its own cause.
        for (bit_bound, position, cause) in [
            (65i16, 0u16, "bounded to 1..=64 bits"),
            (0, 0, "bounded to 1..=64 bits"),
            (-1, 0, "bounded to 1..=64 bits"),
            (32, 32, "flag outside its holder"),
            (8, 8, "flag outside its holder"),
            (64, 64, "flag outside its holder"),
        ] {
            match walk(bitmask(bit_bound, position)) {
                Err(e) if e.to_string().contains(cause) => {}
                other => wrong.push(format!(
                    "bound {bit_bound} position {position}: expected {cause:?}, got {other:?}"
                )),
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// An enum narrower than 32 bits sits in a 1 or 2-byte holder and reads
    /// exactly, yet the walk demanded exactly 32: a narrow enum member was
    /// refused, so its whole topic arrived as opaque bytes.
    #[test]
    #[cfg(feature = "json")]
    fn an_enum_narrower_than_32_bits_decodes() {
        use crate::dynamic::{
            encode_dynamic, type_descriptor_to_xtypes, DynamicData, DynamicValue, EnumDescriptor,
            EnumVariant, Extensibility, FieldDescriptor, PrimitiveKind, TypeKind,
        };
        let mode = Arc::new(TypeDescriptor::new(
            "Mode",
            TypeKind::Enum(
                EnumDescriptor::new(vec![
                    EnumVariant::new("idle", 0),
                    EnumVariant::new("busy", 1),
                ])
                .with_underlying(PrimitiveKind::I8),
            ),
        ));
        let sample = Arc::new(
            TypeDescriptor::struct_type(
                "State",
                vec![
                    FieldDescriptor::new("mode", mode.clone()),
                    FieldDescriptor::new(
                        "tail",
                        Arc::new(TypeDescriptor::primitive("u8", PrimitiveKind::U8)),
                    ),
                ],
            )
            .with_extensibility(Extensibility::Final),
        );
        let announced = type_descriptor_to_xtypes(&mode).expect("an enum lowers to XTypes");
        let hash = announced.compute_equivalence_hash().unwrap();
        let root = structure(
            "State",
            vec![
                ("mode", TypeIdentifier::Complete(hash)),
                ("tail", TypeIdentifier::TK_UINT8),
            ],
        );
        let cache = HashMap::from([(hash, announced)]);
        assert!(missing_dependencies(&root, &cache)
            .expect("an 8-bit enum sits in a 1-byte holder and reads exactly")
            .is_empty());
        let desc = type_descriptor_from_xtypes_with_registry(&root, Some(&RegistryView(&cache)));
        let mut map = std::collections::HashMap::new();
        map.insert(
            "mode".to_string(),
            DynamicValue::Enum(1, "busy".to_string()),
        );
        map.insert("tail".to_string(), DynamicValue::U8(9));
        let data = DynamicData::from_value(&sample, DynamicValue::Struct(map)).unwrap();
        let bytes = encode_dynamic(&data).expect("our own encoder produces the wire");
        assert_eq!(bytes.len(), 2, "an 8-bit enum holder is one byte");
        let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
        assert_eq!(value["mode"], "busy");
        assert_eq!(
            value["tail"], 9,
            "the member after a narrow enum lands on its own byte"
        );
    }

    /// A bound above 255 travels as `PlainSequenceLarge` and a fixed array as
    /// `PlainArray*`, which are different wire shapes from the small
    /// sequence. All three must decode, so the fix is not one lucky arm.
    #[test]
    #[cfg(feature = "json")]
    fn large_sequences_and_fixed_arrays_decode_too() {
        use crate::dynamic::{
            type_descriptor_to_xtypes, ArrayDescriptor, Extensibility, FieldDescriptor,
            PrimitiveKind, SequenceDescriptor, TypeKind,
        };
        let u16_element = Arc::new(TypeDescriptor::primitive("u16", PrimitiveKind::U16));
        let f32_element = Arc::new(TypeDescriptor::primitive("f32", PrimitiveKind::F32));
        let announced = type_descriptor_to_xtypes(
            &TypeDescriptor::struct_type(
                "MapBatch",
                vec![
                    FieldDescriptor::new(
                        "cells",
                        Arc::new(TypeDescriptor::new(
                            "sequence<u16>",
                            // 600 > 255, so this cannot be a small sequence.
                            TypeKind::Sequence(SequenceDescriptor::bounded(u16_element, 600)),
                        )),
                    ),
                    FieldDescriptor::new(
                        "origin",
                        Arc::new(TypeDescriptor::new(
                            "f32[3]",
                            TypeKind::Array(ArrayDescriptor::new(f32_element, 3)),
                        )),
                    ),
                ],
            )
            .with_extensibility(Extensibility::Final),
        )
        .expect("a struct lowers to XTypes");
        let cache = HashMap::new();
        assert!(missing_dependencies(&announced, &cache)
            .expect("both layouts are supported")
            .is_empty());
        let desc =
            type_descriptor_from_xtypes_with_registry(&announced, Some(&RegistryView(&cache)));
        let mut bytes = 2u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&7u16.to_le_bytes());
        bytes.extend_from_slice(&9u16.to_le_bytes());
        // A fixed array carries no length on the wire, just its elements.
        for value in [1.0f32, 2.0, 3.0] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        let value = crate::dynamic::json::cdr_to_json_dynamic(&bytes, &desc);
        assert_eq!(value["cells"], serde_json::json!([7, 9]));
        assert_eq!(value["origin"], serde_json::json!([1.0, 2.0, 3.0]));
    }

    /// The walk must stay narrower than "any collection".
    ///
    /// A map has no `TypeKind` counterpart, and an array whose dimensions
    /// yield no usable element count has no decoder either. Accepting either
    /// would produce a descriptor that decodes every following member at the
    /// wrong offset -- numbers that read as measured. Opaque bytes are the
    /// honest answer there.
    #[test]
    fn maps_and_unusable_array_dimensions_are_still_refused() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainArrayLElemDefn, PlainCollectionHeader,
            PlainMapSTypeDefn,
        };
        let header = || PlainCollectionHeader {
            equiv_kind: EquivalenceKind::Complete,
            element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
        };
        let map = TypeIdentifier::PlainMapSmall(PlainMapSTypeDefn {
            header: header(),
            bound: 4,
            element_identifier: Box::new(TypeIdentifier::TK_FLOAT32),
            key_flags: CollectionElementFlag::TRY_CONSTRUCT1,
            key_identifier: Box::new(TypeIdentifier::TK_INT32),
        });
        // The reason is asserted, not just the refusal: the code this
        // replaced refused every collection, so "it is an error" would pass
        // there too and the test would pin nothing.
        let err = missing_dependencies(&structure("WithMap", vec![("m", map)]), &HashMap::new())
            .expect_err("a map has no TypeKind, so no descriptor can describe it")
            .to_string();
        assert!(
            err.contains("supported collection layouts"),
            "refused for the wrong reason: {err}"
        );

        // Empty, zero, and a product that overflows usize.
        for dims in [vec![], vec![0u32], vec![u32::MAX, u32::MAX, u32::MAX]] {
            let array = TypeIdentifier::PlainArrayLarge(PlainArrayLElemDefn {
                header: header(),
                array_bound_seq: dims.clone(),
                element_identifier: Box::new(TypeIdentifier::TK_FLOAT32),
            });
            let err =
                missing_dependencies(&structure("WithArray", vec![("a", array)]), &HashMap::new())
                    .expect_err("dimensions yield no element count the decoder can honour")
                    .to_string();
            assert!(
                err.contains("array dimensions have no exact decoder"),
                "dimensions {dims:?} refused for the wrong reason: {err}"
            );
        }
    }

    /// The array ceiling counts leaves, not nodes.
    ///
    /// `[1024][1024]` of `[1024][1024]` is exactly one mebi-element at each
    /// node and a million million leaves in total. A per-node check waves it
    /// through, and the decoder then materialises the whole thing -- as
    /// default values too, where no wire byte bounds it at all. The two halves
    /// of this test sit on either side of the ceiling: one node alone is
    /// accepted, the same node nested inside itself is not.
    #[test]
    fn the_array_ceiling_counts_leaves_not_nodes() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainArrayLElemDefn, PlainCollectionHeader,
        };
        let square = |element: Box<TypeIdentifier>| {
            TypeIdentifier::PlainArrayLarge(PlainArrayLElemDefn {
                header: PlainCollectionHeader {
                    equiv_kind: EquivalenceKind::Complete,
                    element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
                },
                array_bound_seq: vec![1024, 1024],
                element_identifier: element,
            })
        };
        let walk = |id: TypeIdentifier| {
            missing_dependencies(&structure("Holder", vec![("a", id)]), &HashMap::new())
        };

        let one_node = square(Box::new(TypeIdentifier::TK_FLOAT32));
        assert!(
            walk(one_node.clone()).is_ok(),
            "a mebi-element array is exactly at the ceiling and decodes"
        );

        let err = walk(square(Box::new(one_node)))
            .expect_err("a million million leaves have no decoder")
            .to_string();
        assert!(
            err.contains("array dimensions have no exact decoder"),
            "refused for the wrong reason: {err}"
        );
    }

    /// An element type without a decoder is still refused through a
    /// collection: the sequence arm must recurse, not wave the member
    /// through because its outer shape is known.
    #[test]
    fn a_sequence_of_an_unsupported_element_is_refused() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainCollectionHeader, PlainSequenceSElemDefn,
            TypeKind as XK,
        };
        let seq = TypeIdentifier::PlainSequenceSmall(PlainSequenceSElemDefn {
            header: PlainCollectionHeader {
                equiv_kind: EquivalenceKind::Complete,
                element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
            },
            bound: 4,
            // 128-bit float has no exact dynamic decoder.
            element_identifier: Box::new(TypeIdentifier::Primitive(XK::TK_FLOAT128)),
        });
        let err = missing_dependencies(
            &structure("WithLongDouble", vec![("s", seq)]),
            &HashMap::new(),
        )
        .expect_err("the element type decides, whatever the collection around it")
        .to_string();
        assert!(
            err.contains("primitive has no exact dynamic decoder"),
            "the refusal must come from the element, not from the collection: {err}"
        );
    }

    /// A sequence of a type the peer has not sent yet reports that type as
    /// missing instead of being refused outright, so the lookup can fetch it
    /// and the topic decodes on a later poll.
    #[test]
    fn a_sequence_of_a_missing_struct_is_requested_not_refused() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainCollectionHeader, PlainSequenceSElemDefn,
        };
        let inner = structure("Point", vec![("x", TypeIdentifier::TK_FLOAT32)]);
        let inner_hash = inner.compute_equivalence_hash().unwrap();
        let seq = TypeIdentifier::PlainSequenceSmall(PlainSequenceSElemDefn {
            header: PlainCollectionHeader {
                equiv_kind: EquivalenceKind::Complete,
                element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
            },
            bound: 8,
            element_identifier: Box::new(TypeIdentifier::Complete(inner_hash)),
        });
        let root = structure("Track", vec![("points", seq)]);
        let mut cache = HashMap::new();
        assert_eq!(
            missing_dependencies(&root, &cache).unwrap(),
            HashSet::from([inner_hash]),
            "the element's TypeObject is what the lookup must go and fetch"
        );
        cache.insert(inner_hash, inner);
        assert!(missing_dependencies(&root, &cache).unwrap().is_empty());
    }

    /// Each new arm must accept and refuse, so a passing test is not just the
    /// blanket refusal that preceded it.
    #[test]
    fn every_collection_arm_has_an_accepted_and_a_refused_case() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainArrayLElemDefn, PlainArraySElemDefn,
            PlainCollectionHeader, PlainSequenceLElemDefn, PlainSequenceSElemDefn, TypeKind as XK,
        };
        let header = || PlainCollectionHeader {
            equiv_kind: EquivalenceKind::Complete,
            element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
        };
        // A supported element and one with no exact decoder, to drive each
        // arm both ways through the same element check.
        let ok_elem = || Box::new(TypeIdentifier::TK_FLOAT32);
        let bad_elem = || Box::new(TypeIdentifier::Primitive(XK::TK_FLOAT128));
        let walk = |id: TypeIdentifier| {
            missing_dependencies(&structure("Holder", vec![("m", id)]), &HashMap::new())
        };

        // Small sequence: bound 0 means unbounded, which is a real sequence.
        for bound in [0u8, 1, 255] {
            let id = TypeIdentifier::PlainSequenceSmall(PlainSequenceSElemDefn {
                header: header(),
                bound,
                element_identifier: ok_elem(),
            });
            assert!(
                walk(id).is_ok(),
                "small sequence bound {bound} is supported"
            );
        }
        assert!(
            walk(TypeIdentifier::PlainSequenceSmall(PlainSequenceSElemDefn {
                header: header(),
                bound: 4,
                element_identifier: bad_elem(),
            }))
            .is_err()
        );

        // Large sequence, including the unbounded encoding.
        for bound in [0u32, 600, u32::MAX] {
            let id = TypeIdentifier::PlainSequenceLarge(PlainSequenceLElemDefn {
                header: header(),
                bound,
                element_identifier: ok_elem(),
            });
            assert!(
                walk(id).is_ok(),
                "large sequence bound {bound} is supported"
            );
        }
        assert!(
            walk(TypeIdentifier::PlainSequenceLarge(PlainSequenceLElemDefn {
                header: header(),
                bound: 600,
                element_identifier: bad_elem(),
            }))
            .is_err()
        );

        // Small array: dimensions accepted, then a zero dimension refused.
        assert!(walk(TypeIdentifier::PlainArraySmall(PlainArraySElemDefn {
            header: header(),
            array_bound_seq: vec![2, 3],
            element_identifier: ok_elem(),
        }))
        .is_ok());
        assert!(walk(TypeIdentifier::PlainArraySmall(PlainArraySElemDefn {
            header: header(),
            array_bound_seq: vec![2, 0],
            element_identifier: ok_elem(),
        }))
        .is_err());

        // Large array: within the ceiling, then above it.
        assert!(walk(TypeIdentifier::PlainArrayLarge(PlainArrayLElemDefn {
            header: header(),
            array_bound_seq: vec![1024, 1024],
            element_identifier: ok_elem(),
        }))
        .is_ok());
        assert!(
            walk(TypeIdentifier::PlainArrayLarge(PlainArrayLElemDefn {
                header: header(),
                array_bound_seq: vec![1024, 1024, 2],
                element_identifier: ok_elem(),
            }))
            .is_err(),
            "an element count past the ceiling has no decoder, even without overflow"
        );
    }

    /// Nesting is bounded in the walk itself, not only by the wire parser.
    ///
    /// A plain collection recurses through `identifier` alone, which checked
    /// only its expansion budget. The budget is 4096, so without a depth
    /// check a long chain would recurse thousands of frames deep before
    /// being refused.
    #[test]
    fn a_deeply_nested_collection_chain_is_refused_on_depth() {
        use crate::xtypes::{
            CollectionElementFlag, EquivalenceKind, PlainCollectionHeader, PlainSequenceSElemDefn,
        };
        let mut id = TypeIdentifier::TK_FLOAT32;
        for _ in 0..40 {
            id = TypeIdentifier::PlainSequenceSmall(PlainSequenceSElemDefn {
                header: PlainCollectionHeader {
                    equiv_kind: EquivalenceKind::Complete,
                    element_flags: CollectionElementFlag::TRY_CONSTRUCT1,
                },
                bound: 0,
                element_identifier: Box::new(id),
            });
        }
        assert!(
            missing_dependencies(&structure("Deep", vec![("m", id)]), &HashMap::new()).is_err(),
            "40 nested collections exceed the depth limit"
        );
    }

    fn reply(
        service: &TypeLookupService,
        obj: CompleteTypeObject,
        claimed_hash: EquivalenceHash,
        seq: u64,
    ) -> Vec<u8> {
        use crate::core::types::{Distro, ROS_HASH_SIZE};
        let minimal = crate::dynamic::complete_to_minimal_type_object(&obj).unwrap();
        let min_hash = minimal.compute_equivalence_hash().unwrap();
        let handle = Arc::new(TypeObjectHandle::new(
            Distro::Humble,
            Arc::from("Fixture"),
            0,
            Arc::new([0; ROS_HASH_SIZE]),
            obj,
            minimal,
            TypeIdentifier::Complete(claimed_hash),
            TypeIdentifier::Minimal(min_hash),
        ));
        let mut writer = [0u8; 16];
        writer[..12].copy_from_slice(&service.our_guid_prefix);
        writer[12..].copy_from_slice(&RTPS_ENTITYID_TYPELOOKUP_REQUEST_WRITER);
        encode_omg_get_types_reply(
            &writer,
            (seq >> 32) as i32,
            seq as u32,
            &[(EK_COMPLETE, *claimed_hash.as_bytes(), handle)],
        )
        .unwrap()
    }

    #[test]
    fn replies_require_peer_sequence_hash_and_live_request() {
        let domain = crate::test_support::domains::unique_domain();
        let participant = crate::Participant::builder("lookup-correlation-test")
            .domain_id(domain.id())
            .with_transport(crate::TransportMode::UdpMulticast)
            .build()
            .unwrap();
        let service = participant.type_lookup.as_ref().unwrap();
        let peer = [6u8; 12];
        let address = Origin::direct("127.0.0.1:9".parse().unwrap());
        let obj = structure("Fixture", vec![("value", TypeIdentifier::TK_FLOAT32)]);
        let hash = obj.compute_equivalence_hash().unwrap();
        let key = (peer, *hash.as_bytes());
        service.request_complete_type(None, hash, address, peer);
        let first_seq = service.pending_requests.lock()[&key].sequence;
        service.request_complete_type(Some("Fixture"), hash, address, peer);
        assert_eq!(service.pending_requests.lock()[&key].sequence, first_seq);
        assert_eq!(
            service.pending_requests.lock()[&key].type_name.as_deref(),
            Some("Fixture")
        );
        let valid_reply = reply(service, obj.clone(), hash, first_seq);
        service.handle_omg_get_types_reply(&valid_reply, Some([7; 12]));
        service.handle_omg_get_types_reply(
            &reply(service, obj.clone(), hash, first_seq + 100),
            Some(peer),
        );
        service.handle_omg_get_types_reply(
            &reply(service, structure("Different", vec![]), hash, first_seq),
            Some(peer),
        );
        assert!(!service.resolved_types.read().contains_key(&hash));
        assert!(service.pending_requests.lock().contains_key(&key));
        service
            .pending_requests
            .lock()
            .get_mut(&key)
            .unwrap()
            .sent_at = Instant::now() - Duration::from_secs(6);
        service.handle_omg_get_types_reply(&valid_reply, Some(peer));
        assert!(!service.resolved_types.read().contains_key(&hash));
        service.request_complete_type(None, hash, address, peer);
        let retry_seq = service.pending_requests.lock()[&key].sequence;
        assert_ne!(retry_seq, first_seq);
        service.handle_omg_get_types_reply(&valid_reply, Some(peer));
        assert_eq!(service.pending_requests.lock()[&key].sequence, retry_seq);
        service
            .handle_omg_get_types_reply(&reply(service, obj.clone(), hash, retry_seq), Some(peer));
        assert_eq!(service.resolved_types.read().get(&hash), Some(&obj));
        assert!(!service.pending_requests.lock().contains_key(&key));
        for end in 0..valid_reply.len() {
            let _ = parse_omg_get_types_reply(&valid_reply[..end]);
        }
    }

    #[test]
    fn zero_length_type_object_is_rejected_without_panicking() {
        // A single identifier followed by an empty TypeObject delimiter.
        let mut data = vec![0; 24];
        data[..4].copy_from_slice(&1u32.to_le_bytes());
        data[4] = EK_COMPLETE;
        let mut pairs = Vec::new();
        parse_type_object_pairs(&data, 0, data.len(), &mut pairs);
        assert!(pairs.is_empty());
    }
}
