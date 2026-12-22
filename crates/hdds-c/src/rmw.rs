// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

use self::cpp_runtime::cpp_runtime;
use crate::{plain_reader, BytePayload, HddsError, HddsRmwQosProfile};
use hdds::api::{Condition, DataWriter, Error as ApiError, GuardCondition, QoS, StatusCondition};
use hdds::core::rt::TopicMerger;
#[cfg(feature = "xtypes")]
use hdds::core::types::TypeObjectHandle;
use hdds::core::types::ROS_HASH_SIZE;
use hdds::rmw::context::RmwContext;
use hdds::rmw::graph::{EndpointQos, NodeEndpointSummary, RMW_GID_STORAGE_SIZE};
use hdds::rmw::waitset::{ConditionHandle, ConditionKey, RmwWaitSet};
use hdds::xtypes::builder::{
    rosidl_message_type_support_t, rosidl_type_hash_t,
    rosidl_typesupport_introspection_c__MessageMember, RosMessageMetadata, RosidlError,
    TypesupportFlavour,
};
use std::collections::HashMap;
use std::convert::TryFrom;
use std::ffi::CStr;
use std::fmt;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::raw::{c_char, c_void};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod codec;
mod cpp_runtime;
mod dynamic_to_ros;
mod ros2_types;

pub use codec::Ros2CodecKind;
pub use dynamic_to_ros::deserialize_dynamic_to_ros;
pub use ros2_types::ros2_type_to_descriptor;

impl From<HddsRmwQosProfile> for EndpointQos {
    fn from(profile: HddsRmwQosProfile) -> Self {
        EndpointQos {
            history: profile.history,
            depth: profile.depth,
            reliability: profile.reliability,
            durability: profile.durability,
            deadline_ns: profile.deadline_ns,
            lifespan_ns: profile.lifespan_ns,
            liveliness: profile.liveliness,
            liveliness_lease_ns: profile.liveliness_lease_ns,
            avoid_ros_namespace_conventions: profile.avoid_ros_namespace_conventions,
        }
    }
}

impl From<&EndpointQos> for HddsRmwQosProfile {
    fn from(qos: &EndpointQos) -> Self {
        HddsRmwQosProfile {
            history: qos.history,
            depth: qos.depth,
            reliability: qos.reliability,
            durability: qos.durability,
            deadline_ns: qos.deadline_ns,
            lifespan_ns: qos.lifespan_ns,
            liveliness: qos.liveliness,
            liveliness_lease_ns: qos.liveliness_lease_ns,
            avoid_ros_namespace_conventions: qos.avoid_ros_namespace_conventions,
        }
    }
}

pub unsafe fn encode_special(
    codec: Ros2CodecKind,
    ros_message: *const c_void,
) -> Result<Option<BytePayload>, ApiError> {
    codec::encode(codec, ros_message)
}

pub unsafe fn decode_special(
    codec: Ros2CodecKind,
    data: &[u8],
    ros_message: *mut c_void,
) -> Result<bool, ApiError> {
    codec::decode(codec, data, ros_message)
}

const ROS_TYPE_FLOAT: u8 = 1;
const ROS_TYPE_DOUBLE: u8 = 2;
const ROS_TYPE_LONG_DOUBLE: u8 = 3;
const ROS_TYPE_CHAR: u8 = 4;
const ROS_TYPE_WCHAR: u8 = 5;
const ROS_TYPE_BOOLEAN: u8 = 6;
const ROS_TYPE_OCTET: u8 = 7;
const ROS_TYPE_UINT8: u8 = 8;
const ROS_TYPE_INT8: u8 = 9;
const ROS_TYPE_UINT16: u8 = 10;
const ROS_TYPE_INT16: u8 = 11;
const ROS_TYPE_UINT32: u8 = 12;
const ROS_TYPE_INT32: u8 = 13;
const ROS_TYPE_UINT64: u8 = 14;
const ROS_TYPE_INT64: u8 = 15;
const ROS_TYPE_STRING: u8 = 16;
const ROS_TYPE_WSTRING: u8 = 17;
const ROS_TYPE_MESSAGE: u8 = 18;

#[cfg(target_os = "windows")]
const LONG_DOUBLE_SIZE: usize = 8;
#[cfg(not(target_os = "windows"))]
const LONG_DOUBLE_SIZE: usize = 16;

#[cfg(target_os = "windows")]
const LONG_DOUBLE_ALIGN: usize = 8;
#[cfg(not(target_os = "windows"))]
const LONG_DOUBLE_ALIGN: usize = 16;

/// Internal wrapper used by the C bindings to manage an `RmwContext`.
///
/// # Lock ordering rules
///
/// When acquiring multiple locks, always respect this hierarchy (acquire
/// higher-numbered locks AFTER lower-numbered ones):
///
///   1. `registry`
///   2. `reader_map`              (registry must be held or released first)
///   3. `graph_guard_ptr`         (only acquired inside `wait()` while registry held)
///   4. `writer_mergers`          (never held simultaneously with reader_ptrs_by_topic)
///   5. `reader_ptrs_by_topic`    (never held simultaneously with writer_mergers)
///   6. `reader_status`           (independent, never overlaps with 1-5)
///
/// For `ForeignRmwWaitSet`: `reader_keys` must NEVER be held when calling
/// context methods that acquire `registry` or `reader_map`.
pub struct ForeignRmwContext {
    ctx: RmwContext,
    registry: Mutex<HashMap<ConditionKey, ConditionRecord>>,
    reader_map: Mutex<HashMap<*const c_void, ConditionKey>>,
    reader_status: Mutex<HashMap<*const c_void, Arc<StatusCondition>>>,
    graph_guard_ptr: Mutex<Option<*const GuardCondition>>,
    #[cfg(feature = "xtypes")]
    type_handles: Mutex<HashMap<*const rosidl_message_type_support_t, Arc<TypeObjectHandle>>>,
    #[cfg(feature = "xtypes")]
    topic_types: Mutex<HashMap<String, Arc<TypeObjectHandle>>>,
    metadata_cache: Mutex<HashMap<*const rosidl_message_type_support_t, Arc<RosMessageMetadata>>>,
    /// Writer mergers keyed by topic for intra-process binding
    writer_mergers: Mutex<HashMap<String, Vec<Arc<TopicMerger>>>>,
    /// Reader pointers keyed by topic for late writer binding
    reader_ptrs_by_topic: Mutex<HashMap<String, Vec<*const c_void>>>,
}

struct ConditionRecord {
    raw_ptr: *const c_void,
    handle: ConditionHandle,
    reader_ptr: Option<*const c_void>,
}

pub(crate) struct WaitHit {
    pub(crate) key: ConditionKey,
    pub(crate) condition_ptr: *const c_void,
    pub(crate) reader_ptr: Option<*const c_void>,
}

/// One condition attached to a wait set, with the number of holders that
/// attached it. The core refuses a second attach of the same condition, so the
/// wait set counts the holders and detaches the condition with the last one.
struct Attachment {
    handle: ConditionHandle,
    holders: usize,
    /// True for a guard condition, false for a reader's status condition. A key
    /// belongs to one kind: a guard never joins a reader's attachment.
    guard: bool,
}

/// What one wait of a wait set woke.
pub struct WaitReport {
    /// Readers of the wait set whose status condition fired.
    pub readers: Vec<*const c_void>,
    /// Whether the context graph guard fired. It is reported only to a wait
    /// set that attached it, like any other guard.
    pub graph: bool,
    /// Keys of the attached guards that fired, the graph guard included when
    /// the caller attached it.
    pub guards: Vec<ConditionKey>,
}

/// One rmw wait set: a core waitset of its own plus the conditions attached to it.
///
/// Every wait set blocks on its own core waitset, so two wait sets of one
/// context can wait at the same time (the core waitset refuses a second waiter
/// on the same object). Conditions are attached per wait set; a core condition
/// may be attached to several waitsets at once.
///
/// Lock order: `attached`, then `reader_keys`. Neither is held across `wait`.
pub struct ForeignRmwWaitSet {
    ctx: Arc<ForeignRmwContext>,
    core: RmwWaitSet,
    /// Attachments of this wait set, by condition key. The last holder to detach
    /// an entry removes it, and its handle detaches the condition from `core`.
    attached: Mutex<HashMap<ConditionKey, Attachment>>,
    reader_keys: Mutex<HashMap<*const c_void, ConditionKey>>,
}

#[cfg(feature = "xtypes")]
fn map_rosidl_error(err: RosidlError) -> ApiError {
    match err {
        RosidlError::NullTypeSupport
        | RosidlError::NullMembers
        | RosidlError::MissingHash
        | RosidlError::UnsupportedTypeSupport { .. } => ApiError::Config(String::new()),
        RosidlError::UnsupportedType(_) => ApiError::Unsupported,
        RosidlError::InvalidUtf8(_)
        | RosidlError::BoundOverflow { .. }
        | RosidlError::Builder(_) => ApiError::SerializationError,
    }
}

#[cfg(not(feature = "xtypes"))]
fn map_rosidl_error(_err: RosidlError) -> ApiError {
    ApiError::Unsupported
}

impl ForeignRmwContext {
    pub fn create(name: &str) -> Result<Self, ApiError> {
        let ctx = RmwContext::create(name)?;
        Self::wrap(ctx)
    }

    /// Same as [`ForeignRmwContext::create`], on an explicit DDS domain.
    ///
    /// `rmw_init` hands down the domain `rcl` resolved from `ROS_DOMAIN_ID`.
    pub fn create_with_domain(name: &str, domain_id: u32) -> Result<Self, ApiError> {
        let ctx = RmwContext::create_with_domain(name, domain_id)?;
        Self::wrap(ctx)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub fn from_builder(builder: hdds::api::ParticipantBuilder) -> Result<Self, ApiError> {
        let ctx = RmwContext::from_builder(builder)?;
        Self::wrap(ctx)
    }

    fn wrap(ctx: RmwContext) -> Result<Self, ApiError> {
        Ok(Self {
            ctx,
            registry: Mutex::new(HashMap::new()),
            reader_map: Mutex::new(HashMap::new()),
            reader_status: Mutex::new(HashMap::new()),
            graph_guard_ptr: Mutex::new(None),
            #[cfg(feature = "xtypes")]
            type_handles: Mutex::new(HashMap::new()),
            #[cfg(feature = "xtypes")]
            topic_types: Mutex::new(HashMap::new()),
            metadata_cache: Mutex::new(HashMap::new()),
            writer_mergers: Mutex::new(HashMap::new()),
            reader_ptrs_by_topic: Mutex::new(HashMap::new()),
        })
    }

    pub fn graph_guard_key(&self) -> ConditionKey {
        self.ctx.graph_guard_key()
    }

    pub fn graph_guard_condition(&self) -> Arc<GuardCondition> {
        self.ctx.graph_guard_condition()
    }

    /// DDS domain the underlying participant joined.
    pub fn domain_id(&self) -> u32 {
        self.ctx.participant().domain_id()
    }

    /// Returns the 12-byte GUID prefix of the underlying participant.
    pub fn guid_prefix(&self) -> [u8; 12] {
        self.ctx.participant().guid().prefix
    }

    pub fn user_unicast_locators(&self) -> Vec<SocketAddr> {
        self.ctx.user_unicast_locators()
    }

    /// Metadata for a type support, cached by pointer. The identifier check lives in
    /// `RosMessageMetadata::from_type_support_with_hash`: a foreign handle comes back as
    /// `ApiError::Config`, which the endpoint callers turn into fallback metadata.
    fn metadata_for(
        &self,
        type_support: *const rosidl_message_type_support_t,
        type_hash: Option<&rosidl_type_hash_t>,
    ) -> Result<Arc<RosMessageMetadata>, ApiError> {
        if type_support.is_null() {
            return Err(ApiError::Config(String::new()));
        }

        let mut cache = self
            .metadata_cache
            .lock()
            .map_err(|_| ApiError::WouldBlock)?;

        if let Some(entry) = cache.get(&type_support) {
            return Ok(Arc::clone(entry));
        }

        let metadata =
            unsafe { RosMessageMetadata::from_type_support_with_hash(type_support, type_hash) }
                .map_err(map_rosidl_error)?;
        // RosMessageMetadata contains raw FFI pointers (not Send/Sync) but Arc is used
        // only for ref-counting within the single-threaded FFI context, not cross-thread sharing.
        #[allow(clippy::arc_with_non_send_sync)]
        let arc = Arc::new(metadata);
        cache.insert(type_support, Arc::clone(&arc));
        Ok(arc)
    }

    fn fallback_metadata(
        topic: &str,
        type_support: *const rosidl_message_type_support_t,
    ) -> RosMessageMetadata {
        let normalized = topic.trim_start_matches('/');
        let base = if normalized.is_empty() {
            "unresolved"
        } else {
            normalized
        };

        let topic_token = base.replace('/', "_");
        let type_hint = unsafe {
            if type_support.is_null() {
                "unknown"
            } else {
                let identifier_ptr = (*type_support).typesupport_identifier;
                if identifier_ptr.is_null() {
                    "unknown"
                } else {
                    CStr::from_ptr(identifier_ptr).to_str().unwrap_or("invalid")
                }
            }
        };

        let namespace = "__rmw_hdds".to_string();
        let name = format!("{topic_token}__{type_hint}");
        let fqn = format!("{namespace}::{name}");

        RosMessageMetadata {
            type_support,
            members: ptr::null(),
            namespace,
            name,
            fqn,
            hash_version: 0,
            hash_value: [0u8; ROS_HASH_SIZE],
            // No members to detect from; nothing walks this metadata's fields.
            layout: hdds::xtypes::builder::ros_introspection_layout(),
            flavour: hdds::xtypes::builder::TypesupportFlavour::C,
        }
    }

    pub fn register_node_info(&self, name: &str, namespace_: &str, enclave: &str) {
        self.ctx
            .register_node_with_enclave(name, namespace_, enclave);
    }

    pub fn unregister_node_info(&self, name: &str, namespace_: &str) {
        self.ctx.unregister_node(name, namespace_);
    }

    #[allow(clippy::too_many_arguments)] // mirrors the C entry point: one argument per wire field
    pub fn register_publisher_endpoint(
        &self,
        name: &str,
        namespace_: &str,
        topic: &str,
        type_support: *const rosidl_message_type_support_t,
        type_hash: Option<&rosidl_type_hash_t>,
        gid: [u8; RMW_GID_STORAGE_SIZE],
        qos: EndpointQos,
    ) -> Result<(), ApiError> {
        let metadata = match self.metadata_for(type_support, type_hash) {
            Ok(meta) => meta,
            Err(ApiError::Config(_)) => {
                if type_support.is_null() {
                    return Err(ApiError::Config(String::new()));
                }

                #[allow(clippy::arc_with_non_send_sync)]
                let fallback = Arc::new(Self::fallback_metadata(topic, type_support));
                if let Ok(mut cache) = self.metadata_cache.lock() {
                    cache.insert(type_support, Arc::clone(&fallback));
                }
                fallback
            }
            Err(err) => {
                return Err(err);
            }
        };
        self.ctx.register_publisher_endpoint(
            name,
            namespace_,
            topic,
            metadata.fqn.as_str(),
            &metadata.hash_value,
            &gid,
            qos,
        );
        Ok(())
    }

    pub fn unregister_publisher_endpoint(
        &self,
        name: &str,
        namespace_: &str,
        topic: &str,
        gid: &[u8; RMW_GID_STORAGE_SIZE],
    ) {
        self.ctx
            .unregister_publisher_endpoint(name, namespace_, topic, gid);
    }

    #[allow(clippy::too_many_arguments)] // mirrors the C entry point: one argument per wire field
    pub fn register_subscription_endpoint(
        &self,
        name: &str,
        namespace_: &str,
        topic: &str,
        type_support: *const rosidl_message_type_support_t,
        type_hash: Option<&rosidl_type_hash_t>,
        gid: [u8; RMW_GID_STORAGE_SIZE],
        qos: EndpointQos,
    ) -> Result<(), ApiError> {
        let metadata = match self.metadata_for(type_support, type_hash) {
            Ok(meta) => meta,
            Err(ApiError::Config(_)) => {
                if type_support.is_null() {
                    return Err(ApiError::Config(String::new()));
                }

                #[allow(clippy::arc_with_non_send_sync)]
                let fallback = Arc::new(Self::fallback_metadata(topic, type_support));
                if let Ok(mut cache) = self.metadata_cache.lock() {
                    cache.insert(type_support, Arc::clone(&fallback));
                }
                fallback
            }
            Err(err) => {
                return Err(err);
            }
        };
        self.ctx.register_subscription_endpoint(
            name,
            namespace_,
            topic,
            metadata.fqn.as_str(),
            &metadata.hash_value,
            &gid,
            qos,
        );
        Ok(())
    }

    pub fn unregister_subscription_endpoint(
        &self,
        name: &str,
        namespace_: &str,
        topic: &str,
        gid: &[u8; RMW_GID_STORAGE_SIZE],
    ) {
        self.ctx
            .unregister_subscription_endpoint(name, namespace_, topic, gid);
    }

    pub fn list_nodes_with<F>(&self, mut visitor: F) -> (u64, usize)
    where
        F: FnMut(&str, &str),
    {
        let snapshot = self.ctx.graph_cache().snapshot();
        for node in &snapshot.nodes {
            visitor(&node.name, &node.namespace);
        }
        (snapshot.version, snapshot.nodes.len())
    }

    pub fn list_nodes_with_enclave<F>(&self, mut visitor: F) -> (u64, usize)
    where
        F: FnMut(&str, &str, &str),
    {
        let snapshot = self.ctx.graph_cache().snapshot();
        for node in &snapshot.nodes {
            visitor(&node.name, &node.namespace, &node.enclave);
        }
        (snapshot.version, snapshot.nodes.len())
    }

    pub fn visit_publishers_with<F>(
        &self,
        name: &str,
        namespace_: &str,
        mut visitor: F,
    ) -> Result<(u64, usize), ApiError>
    where
        F: FnMut(&NodeEndpointSummary),
    {
        let snapshot = self.ctx.graph_cache().snapshot();
        let mut count = 0usize;

        for node in &snapshot.nodes {
            if node.name == name && node.namespace == namespace_ {
                for endpoint in &node.publishers {
                    visitor(endpoint);
                }
                count = node.publishers.len();
                break;
            }
        }

        Ok((snapshot.version, count))
    }

    pub fn visit_subscriptions_with<F>(
        &self,
        name: &str,
        namespace_: &str,
        mut visitor: F,
    ) -> Result<(u64, usize), ApiError>
    where
        F: FnMut(&NodeEndpointSummary),
    {
        let snapshot = self.ctx.graph_cache().snapshot();
        let mut count = 0usize;

        for node in &snapshot.nodes {
            if node.name == name && node.namespace == namespace_ {
                for endpoint in &node.subscriptions {
                    visitor(endpoint);
                }
                count = node.subscriptions.len();
                break;
            }
        }

        Ok((snapshot.version, count))
    }

    pub fn create_reader_raw(&self, topic: &str) -> Result<*mut c_void, ApiError> {
        let participant = self.ctx.participant();
        let qos = classic_cdr_qos(&QoS::default());
        let reader = {
            #[cfg(feature = "xtypes")]
            if let Some(handle) = self.topic_type_handle(topic) {
                participant.create_reader_with_type::<BytePayload>(
                    topic,
                    qos.clone(),
                    handle.fqn.as_ref(),
                    Some(handle.complete.clone()),
                )?
            } else {
                participant
                    .topic::<BytePayload>(topic)?
                    .reader()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }

            #[cfg(not(feature = "xtypes"))]
            {
                participant
                    .topic::<BytePayload>(topic)?
                    .reader()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }
        };
        self.ctx.register_reader(topic);
        // Bind to any existing writers on the same topic (intra-process delivery)
        if let Ok(mergers) = self.writer_mergers.lock() {
            if let Some(topic_mergers) = mergers.get(topic) {
                for merger in topic_mergers {
                    reader.bind_to_writer(Arc::clone(merger));
                }
            }
        }
        let status = reader.get_status_condition();
        let raw = crate::reader_into_handle(reader).cast::<c_void>();
        // Track reader for late writer binding
        if let Ok(mut readers) = self.reader_ptrs_by_topic.lock() {
            readers.entry(topic.to_string()).or_default().push(raw);
        }
        self.register_reader_status(raw, status);
        Ok(raw)
    }

    pub fn create_reader_raw_with_qos(
        &self,
        topic: &str,
        qos: &QoS,
    ) -> Result<*mut c_void, ApiError> {
        self.create_reader_raw_of_kind(topic, qos, false)
    }

    /// `create_reader_raw_with_qos` for a ROS 2 service request or reply reader
    /// (`ReaderBuilder::service_endpoint`).
    pub fn create_service_reader_raw_with_qos(
        &self,
        topic: &str,
        qos: &QoS,
    ) -> Result<*mut c_void, ApiError> {
        self.create_reader_raw_of_kind(topic, qos, true)
    }

    fn create_reader_raw_of_kind(
        &self,
        topic: &str,
        qos: &QoS,
        service: bool,
    ) -> Result<*mut c_void, ApiError> {
        let qos = &classic_cdr_qos(qos);
        let participant = self.ctx.participant();
        let reader = if service {
            let builder = participant
                .topic::<BytePayload>(topic)?
                .reader()
                .qos(qos.clone())
                .with_type_name(self.service_type_name(topic));
            // The same TypeObject the plain path announces for a bound topic.
            #[cfg(feature = "xtypes")]
            let builder = match self.topic_type_handle(topic) {
                Some(handle) => builder.with_type_object_override(handle.complete.clone()),
                None => builder,
            };
            builder.service_endpoint().build()?
        } else {
            #[cfg(feature = "xtypes")]
            if let Some(handle) = self.topic_type_handle(topic) {
                participant.create_reader_with_type::<BytePayload>(
                    topic,
                    qos.clone(),
                    handle.fqn.as_ref(),
                    Some(handle.complete.clone()),
                )?
            } else {
                participant
                    .topic::<BytePayload>(topic)?
                    .reader()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }

            #[cfg(not(feature = "xtypes"))]
            {
                participant
                    .topic::<BytePayload>(topic)?
                    .reader()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }
        };
        self.ctx.register_reader(topic);
        // Bind to any existing writers on the same topic (intra-process delivery)
        if let Ok(mergers) = self.writer_mergers.lock() {
            if let Some(topic_mergers) = mergers.get(topic) {
                for merger in topic_mergers {
                    reader.bind_to_writer(Arc::clone(merger));
                }
            }
        }
        let status = reader.get_status_condition();
        let raw = crate::reader_into_handle(reader).cast::<c_void>();
        if let Ok(mut readers) = self.reader_ptrs_by_topic.lock() {
            readers.entry(topic.to_string()).or_default().push(raw);
        }
        self.register_reader_status(raw, status);
        if service {
            crate::note_service_reader(raw);
        }

        Ok(raw)
    }

    pub fn create_writer_raw(&self, topic: &str) -> Result<*mut c_void, ApiError> {
        let participant = self.ctx.participant();
        let qos = classic_cdr_qos(&QoS::default());
        let writer = {
            #[cfg(feature = "xtypes")]
            if let Some(handle) = self.topic_type_handle(topic) {
                participant.create_writer_with_type::<BytePayload>(
                    topic,
                    qos.clone(),
                    handle.fqn.as_ref(),
                    Some(handle.complete.clone()),
                )?
            } else {
                participant
                    .topic::<BytePayload>(topic)?
                    .writer()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }

            #[cfg(not(feature = "xtypes"))]
            {
                participant
                    .topic::<BytePayload>(topic)?
                    .writer()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }
        };
        self.ctx.register_writer(topic);
        let merger = writer.merger();
        // Bind existing readers on the same topic
        if let Ok(readers) = self.reader_ptrs_by_topic.lock() {
            if let Some(reader_list) = readers.get(topic) {
                for &reader_ptr in reader_list {
                    let reader_ref = unsafe { plain_reader(reader_ptr.cast_mut().cast()) };
                    reader_ref.bind_to_writer(Arc::clone(&merger));
                }
            }
        }
        // Store merger for future readers
        if let Ok(mut mergers) = self.writer_mergers.lock() {
            mergers.entry(topic.to_string()).or_default().push(merger);
        }
        Ok(Box::into_raw(Box::new(writer)).cast::<c_void>())
    }

    /// The type name a service endpoint announces: the type its topic is bound
    /// to, else the placeholder of byte-payload endpoints.
    fn service_type_name(&self, topic: &str) -> String {
        #[cfg(feature = "xtypes")]
        if let Some(handle) = self.topic_type_handle(topic) {
            return handle.fqn.to_string();
        }
        let _ = topic;
        hdds::PLACEHOLDER_TYPE_NAME.to_string()
    }

    pub fn create_writer_raw_with_qos(
        &self,
        topic: &str,
        qos: &QoS,
    ) -> Result<*mut c_void, ApiError> {
        self.create_writer_raw_of_kind(topic, qos, false)
    }

    /// `create_writer_raw_with_qos` for a ROS 2 service request or reply writer
    /// (`WriterBuilder::service_endpoint`): its samples are service frames.
    pub fn create_service_writer_raw_with_qos(
        &self,
        topic: &str,
        qos: &QoS,
    ) -> Result<*mut c_void, ApiError> {
        self.create_writer_raw_of_kind(topic, qos, true)
    }

    fn create_writer_raw_of_kind(
        &self,
        topic: &str,
        qos: &QoS,
        service: bool,
    ) -> Result<*mut c_void, ApiError> {
        let qos = &classic_cdr_qos(qos);
        let participant = self.ctx.participant();
        let writer = if service {
            let builder = participant
                .topic::<BytePayload>(topic)?
                .writer()
                .qos(qos.clone())
                .with_type_name(self.service_type_name(topic));
            // The same TypeObject the plain path announces for a bound topic.
            #[cfg(feature = "xtypes")]
            let builder = match self.topic_type_handle(topic) {
                Some(handle) => builder.with_type_object_override(handle.complete.clone()),
                None => builder,
            };
            builder.service_endpoint().build()?
        } else {
            #[cfg(feature = "xtypes")]
            if let Some(handle) = self.topic_type_handle(topic) {
                participant.create_writer_with_type::<BytePayload>(
                    topic,
                    qos.clone(),
                    handle.fqn.as_ref(),
                    Some(handle.complete.clone()),
                )?
            } else {
                participant
                    .topic::<BytePayload>(topic)?
                    .writer()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }

            #[cfg(not(feature = "xtypes"))]
            {
                participant
                    .topic::<BytePayload>(topic)?
                    .writer()
                    .qos(qos.clone())
                    .with_type_name(hdds::PLACEHOLDER_TYPE_NAME)
                    .build()?
            }
        };
        self.ctx.register_writer(topic);
        let merger = writer.merger();
        if let Ok(readers) = self.reader_ptrs_by_topic.lock() {
            if let Some(reader_list) = readers.get(topic) {
                for &reader_ptr in reader_list {
                    let reader_ref = unsafe { plain_reader(reader_ptr.cast_mut().cast()) };
                    reader_ref.bind_to_writer(Arc::clone(&merger));
                }
            }
        }
        if let Ok(mut mergers) = self.writer_mergers.lock() {
            mergers
                .entry(topic.to_string())
                .or_default()
                .push(Arc::clone(&merger));
        }

        Ok(Box::into_raw(Box::new(writer)).cast::<c_void>())
    }

    #[cfg(feature = "xtypes")]
    pub fn bind_topic_type(
        &self,
        topic: &str,
        type_support: *const rosidl_message_type_support_t,
        type_hash: Option<&rosidl_type_hash_t>,
    ) -> Result<(), ApiError> {
        if type_support.is_null() {
            return Err(ApiError::Config(String::new()));
        }

        let handle = {
            let mut registry = self.type_handles.lock().map_err(|_| ApiError::WouldBlock)?;

            if let Some(handle) = registry.get(&type_support) {
                Arc::clone(handle)
            } else {
                let participant = self.ctx.participant();
                let handle = unsafe {
                    participant
                        .register_type_from_type_support_default(type_support, type_hash)
                        .map_err(map_rosidl_error)?
                };
                registry.insert(type_support, Arc::clone(&handle));
                handle
            }
        };

        if let Err(_err) = unsafe { ros2_types::register_type_descriptor(type_support) } {
            log::debug!("register_type_descriptor({topic}) failed: {_err:?}");
        }
        self.ctx.register_topic_type(topic, Arc::clone(&handle));
        if let Ok(mut map) = self.topic_types.lock() {
            map.insert(topic.to_string(), Arc::clone(&handle));
        }
        Ok(())
    }

    #[cfg(not(feature = "xtypes"))]
    #[allow(unused_variables)]
    pub fn bind_topic_type(
        &self,
        topic: &str,
        type_support: *const rosidl_message_type_support_t,
        type_hash: Option<&rosidl_type_hash_t>,
    ) -> Result<(), ApiError> {
        Err(ApiError::Unsupported)
    }

    pub fn destroy_writer_raw(&self, writer_ptr: *const c_void) -> Result<(), ApiError> {
        if writer_ptr.is_null() {
            return Ok(());
        }

        unsafe {
            let writer_mut =
                writer_ptr.cast::<DataWriter<BytePayload>>() as *mut DataWriter<BytePayload>;
            let topic = (*writer_mut).topic_name().to_string();
            if let crate::listener::Detached::Free =
                crate::listener::writer_listener_detach(writer_mut.cast::<crate::HddsDataWriter>())
            {
                let _ = Box::from_raw(writer_mut);
            }
            self.ctx.unregister_writer(&topic);
        }

        Ok(())
    }

    pub fn publish_writer(
        &self,
        writer_ptr: *const c_void,
        payload: &BytePayload,
    ) -> Result<(), ApiError> {
        if writer_ptr.is_null() {
            return Err(ApiError::Config(String::new()));
        }

        let writer_ref = unsafe { &*writer_ptr.cast::<DataWriter<BytePayload>>() };

        writer_ref.write(payload)
    }

    pub fn register_graph_guard_ptr(&self, raw_ptr: *const GuardCondition) {
        if let Ok(mut slot) = self.graph_guard_ptr.lock() {
            *slot = Some(raw_ptr);
        }
    }

    #[cfg(feature = "xtypes")]
    fn topic_type_handle(&self, topic: &str) -> Option<Arc<TypeObjectHandle>> {
        let map = self.topic_types.lock().ok()?;
        map.get(topic).cloned()
    }

    pub fn attach_guard(
        &self,
        guard: Arc<GuardCondition>,
        raw_ptr: *const GuardCondition,
    ) -> Result<ConditionKey, ApiError> {
        let handle = self.ctx.attach_guard(&guard)?;
        let key = handle.key();
        let mut registry = self.registry.lock().map_err(|_| ApiError::WouldBlock)?;
        registry.insert(
            key,
            ConditionRecord {
                raw_ptr: raw_ptr.cast::<c_void>(),
                handle,
                reader_ptr: None,
            },
        );
        Ok(key)
    }

    pub fn attach_status(
        &self,
        status: Arc<StatusCondition>,
        raw_ptr: *const StatusCondition,
    ) -> Result<ConditionKey, ApiError> {
        self.attach_status_internal(status, raw_ptr, None)
    }

    pub fn attach_reader(
        &self,
        reader_ptr: *const c_void,
        status: Arc<StatusCondition>,
        raw_ptr: *const StatusCondition,
    ) -> Result<ConditionKey, ApiError> {
        let key = self.attach_status_internal(status, raw_ptr, Some(reader_ptr))?;

        let mut map = self.reader_map.lock().map_err(|_| ApiError::WouldBlock)?;
        if map.insert(reader_ptr, key).is_some() {
            let _ = self.detach_condition(key);
            return Err(ApiError::Config(String::new()));
        }

        Ok(key)
    }

    pub fn detach_condition(&self, key: ConditionKey) -> Result<(), ApiError> {
        let mut registry = self.registry.lock().map_err(|_| ApiError::WouldBlock)?;

        if let Some(record) = registry.remove(&key) {
            if let Some(reader_ptr) = record.reader_ptr {
                if let Ok(mut map) = self.reader_map.lock() {
                    let _ = map.remove(&reader_ptr);
                }
            }
            record.handle.detach()?;
            Ok(())
        } else if key == self.ctx.graph_guard_key() {
            // Graph guard is owned by the context; detaching is not allowed.
            Err(ApiError::Config(String::new()))
        } else {
            Err(ApiError::Config(String::new()))
        }
    }

    pub fn detach_reader(&self, reader_ptr: *const c_void) -> Result<(), ApiError> {
        let key = {
            let mut map = self.reader_map.lock().map_err(|_| ApiError::WouldBlock)?;
            match map.remove(&reader_ptr) {
                Some(key) => key,
                None => return Err(ApiError::Config(String::new())),
            }
        };

        self.detach_condition(key)
    }

    pub fn register_reader_status(&self, reader_ptr: *const c_void, status: Arc<StatusCondition>) {
        if reader_ptr.is_null() {
            return;
        }
        if let Ok(mut map) = self.reader_status.lock() {
            map.insert(reader_ptr, status);
        }
    }

    pub fn unregister_reader_status(&self, reader_ptr: *const c_void) {
        if reader_ptr.is_null() {
            return;
        }
        if let Ok(mut map) = self.reader_status.lock() {
            map.remove(&reader_ptr);
        }
    }

    pub fn status_for_reader(
        &self,
        reader_ptr: *const c_void,
    ) -> Result<Arc<StatusCondition>, ApiError> {
        if reader_ptr.is_null() {
            return Err(ApiError::Config(String::new()));
        }
        let map = self
            .reader_status
            .lock()
            .map_err(|_| ApiError::WouldBlock)?;
        map.get(&reader_ptr)
            .cloned()
            .ok_or(ApiError::Config(String::new()))
    }

    pub fn wait(&self, timeout: Option<Duration>) -> Result<Vec<WaitHit>, ApiError> {
        let keys = self.ctx.wait(timeout)?;

        let registry = self.registry.lock().map_err(|_| ApiError::WouldBlock)?;
        let guard_ptr = {
            let guard_lock = self
                .graph_guard_ptr
                .lock()
                .map_err(|_| ApiError::WouldBlock)?;
            guard_lock.as_ref().map_or(std::ptr::null(), |ptr| *ptr)
        };

        let mut result = Vec::with_capacity(keys.len());
        for key in keys {
            if key == self.ctx.graph_guard_key() {
                result.push(WaitHit {
                    key,
                    condition_ptr: guard_ptr.cast::<c_void>(),
                    reader_ptr: None,
                });
            } else if let Some(record) = registry.get(&key) {
                result.push(WaitHit {
                    key,
                    condition_ptr: record.raw_ptr,
                    reader_ptr: record.reader_ptr,
                });
            } else {
                // Don't abort on unknown keys - skip them instead
                continue;
            }
        }

        Ok(result)
    }

    pub fn destroy_reader_raw(&self, reader_ptr: *const c_void) -> Result<(), ApiError> {
        if reader_ptr.is_null() {
            return Ok(());
        }

        if let Err(err) = self.detach_reader(reader_ptr) {
            if !matches!(err, ApiError::Config(_)) {
                return Err(err);
            }
        }

        self.unregister_reader_status(reader_ptr);
        unsafe {
            let reader_ref = plain_reader(reader_ptr.cast_mut().cast());
            let topic = reader_ref.topic_name().to_string();
            // Unregister from topic registry FIRST to stop intra-process delivery,
            // then remove from tracking, then drop the reader.
            self.ctx.unregister_reader(&topic);
            if let Ok(mut readers) = self.reader_ptrs_by_topic.lock() {
                if let Some(list) = readers.get_mut(&topic) {
                    list.retain(|&p| p != reader_ptr);
                }
            }
            if let crate::listener::Detached::Free = crate::listener::reader_listener_detach(
                reader_ptr.cast::<crate::HddsDataReader>().cast_mut(),
            ) {
                crate::reader_release_handle(reader_ptr.cast::<crate::HddsDataReader>().cast_mut());
            }
        }

        Ok(())
    }

    pub fn for_each_topic<F>(&self, mut visitor: F) -> u64
    where
        F: FnMut(&str, &str, u32, u32),
    {
        let snapshot = self.ctx.graph_cache().snapshot();
        let mut merged: HashMap<String, (String, u32, u32)> = HashMap::new();

        for entry in &snapshot.topics {
            merged.insert(
                entry.name.clone(),
                (
                    ros_type_name_from_dds(&entry.type_name),
                    entry.writer_count,
                    entry.reader_count,
                ),
            );
        }

        if let Ok(discovered) = self.ctx.participant().discover_topics() {
            for topic in discovered {
                let name = topic.name;
                let type_name = ros_type_name_from_dds(&topic.type_name);
                let writer_count = u32::try_from(topic.publisher_count).unwrap_or(u32::MAX);
                let reader_count = u32::try_from(topic.subscriber_count).unwrap_or(u32::MAX);

                merged
                    .entry(name)
                    .and_modify(|entry| {
                        if entry.0.is_empty() {
                            entry.0 = type_name.clone();
                        }
                        entry.1 = entry.1.max(writer_count);
                        entry.2 = entry.2.max(reader_count);
                    })
                    .or_insert((type_name, writer_count, reader_count));
            }
        }

        for (name, (type_name, writer_count, reader_count)) in merged {
            visitor(&name, &type_name, writer_count, reader_count);
        }
        snapshot.version
    }

    fn attach_status_internal(
        &self,
        status: Arc<StatusCondition>,
        raw_ptr: *const StatusCondition,
        reader_ptr: Option<*const c_void>,
    ) -> Result<ConditionKey, ApiError> {
        let handle = self.ctx.attach_status_condition(status)?;
        let key = handle.key();
        let mut registry = self.registry.lock().map_err(|_| ApiError::WouldBlock)?;
        registry.insert(
            key,
            ConditionRecord {
                raw_ptr: raw_ptr.cast::<c_void>(),
                handle,
                reader_ptr,
            },
        );
        Ok(key)
    }
}

/// Converts a DDS type name to the ROS form used by the rmw layer.
///
/// A name of the shape `<ns>::dds_::<Name>_` becomes `<ns with "::" as "/">/<Name>`; with an
/// empty namespace (`dds_::<Name>_`) the result is `<Name>`. A service request or response keeps
/// its `_Request` or `_Response` suffix. Any other name is not a ROS type name and is returned
/// unchanged.
pub(crate) fn ros_type_name_from_dds(dds_type: &str) -> String {
    const MARKER: &str = "::dds_::";
    const BARE_MARKER: &str = "dds_::";

    let (namespace, rest) = if let Some(rest) = dds_type.strip_prefix(BARE_MARKER) {
        ("", rest)
    } else if let Some(at) = dds_type.find(MARKER) {
        (&dds_type[..at], &dds_type[at + MARKER.len()..])
    } else {
        return dds_type.to_string();
    };

    match rest.strip_suffix('_') {
        Some(name) if !name.is_empty() => {
            if namespace.is_empty() {
                name.to_string()
            } else {
                format!("{}/{name}", namespace.replace("::", "/"))
            }
        }
        _ => dds_type.to_string(),
    }
}

#[cfg(test)]
mod ros_type_name_tests {
    use super::ros_type_name_from_dds;

    #[test]
    fn message_type_loses_the_dds_decoration() {
        assert_eq!(
            ros_type_name_from_dds("std_msgs::msg::dds_::String_"),
            "std_msgs/msg/String"
        );
    }

    #[test]
    fn service_request_keeps_its_suffix() {
        assert_eq!(
            ros_type_name_from_dds("example_interfaces::srv::dds_::AddTwoInts_Request_"),
            "example_interfaces/srv/AddTwoInts_Request"
        );
    }

    #[test]
    fn empty_namespace_yields_the_bare_name() {
        assert_eq!(ros_type_name_from_dds("dds_::Bare_"), "Bare");
    }

    #[test]
    fn names_outside_the_ros_shape_are_unchanged() {
        assert_eq!(ros_type_name_from_dds("RawBytes"), "RawBytes");
        assert_eq!(ros_type_name_from_dds("a::b"), "a::b");
        assert_eq!(
            ros_type_name_from_dds("std_msgs::msg::String"),
            "std_msgs::msg::String"
        );
        assert_eq!(
            ros_type_name_from_dds("std_msgs::msg::dds_::String"),
            "std_msgs::msg::dds_::String"
        );
        assert_eq!(
            ros_type_name_from_dds("pkg::msg::dds_::_"),
            "pkg::msg::dds_::_"
        );
    }
}

impl ForeignRmwWaitSet {
    pub fn new(ctx: Arc<ForeignRmwContext>) -> Self {
        Self {
            ctx,
            core: RmwWaitSet::new(),
            attached: Mutex::new(HashMap::new()),
            reader_keys: Mutex::new(HashMap::new()),
        }
    }

    fn ctx(&self) -> &ForeignRmwContext {
        &self.ctx
    }

    /// Attaches a reader's status condition to this wait set's core, so `wait()`
    /// reports it. Attaching a reader already attached here does nothing.
    /// The context keeps its own attachment for the reader's lifetime.
    pub fn attach_reader(&self, reader_ptr: *const c_void) -> Result<(), ApiError> {
        let status = self.ctx().status_for_reader(reader_ptr)?;
        let mut attached = self.attached.lock().map_err(|_| ApiError::WouldBlock)?;
        let mut reader_keys = self.reader_keys.lock().map_err(|_| ApiError::WouldBlock)?;
        if reader_keys.contains_key(&reader_ptr) {
            return Ok(());
        }
        let handle = self.core.attach_status(status)?;
        let key = handle.key();
        attached.insert(
            key,
            Attachment {
                handle,
                holders: 1,
                guard: false,
            },
        );
        reader_keys.insert(reader_ptr, key);
        Ok(())
    }

    /// Attaches a guard condition to this wait set's core. Returns the key of the
    /// attachment; it stays attached until `detach_condition` is called with it.
    /// Attaching a guard that this wait set already holds adds one holder and
    /// returns the same key; the core sees a single attachment.
    pub fn attach_guard(&self, guard: &Arc<GuardCondition>) -> Result<ConditionKey, ApiError> {
        let key = guard.condition_id();
        let mut attached = self.attached.lock().map_err(|_| ApiError::WouldBlock)?;
        if let Some(entry) = attached.get_mut(&key) {
            if !entry.guard {
                return Err(ApiError::Config(
                    "guard condition key is already held by a reader attachment".to_string(),
                ));
            }
            entry.holders += 1;
            return Ok(key);
        }
        let handle = self.core.attach_guard(guard)?;
        attached.insert(
            key,
            Attachment {
                handle,
                holders: 1,
                guard: true,
            },
        );
        Ok(key)
    }

    /// Releases one holder of an attachment of this wait set by key (a guard, a
    /// reader or the graph guard). The condition leaves the core with its last holder.
    pub fn detach_condition(&self, key: ConditionKey) -> Result<(), ApiError> {
        let mut attached = self.attached.lock().map_err(|_| ApiError::WouldBlock)?;
        let mut reader_keys = self.reader_keys.lock().map_err(|_| ApiError::WouldBlock)?;
        let Some(entry) = attached.get_mut(&key) else {
            return Err(ApiError::Config(String::new()));
        };
        entry.holders -= 1;
        if entry.holders > 0 {
            return Ok(());
        }
        reader_keys.retain(|_, attached_key| *attached_key != key);
        match attached.remove(&key) {
            Some(entry) => entry.handle.detach(),
            None => Ok(()),
        }
    }

    /// Detaches a reader from this wait set. The context keeps its own attachment.
    pub fn detach_reader(&self, reader_ptr: *const c_void) -> Result<(), ApiError> {
        let key = {
            let reader_keys = self.reader_keys.lock().map_err(|_| ApiError::WouldBlock)?;
            reader_keys.get(&reader_ptr).copied()
        };
        match key {
            Some(key) => self.detach_condition(key),
            None => Ok(()),
        }
    }

    /// Waits until an attachment of this wait set triggers and returns the keys
    /// that triggered. Only what was attached to this wait set is watched: the
    /// graph guard is watched when, and only when, the caller attached it.
    pub fn wait_keys(&self, timeout: Option<Duration>) -> Result<Vec<ConditionKey>, ApiError> {
        self.core.wait(timeout)
    }

    /// Waits and reports what this wait woke: the triggered readers, the keys of
    /// the attached guards that fired, and whether one of them is the graph guard.
    pub fn wait_report(&self, timeout: Option<Duration>) -> Result<WaitReport, ApiError> {
        let keys = self.wait_keys(timeout)?;
        let graph_key = self.ctx().graph_guard_key();

        let reader_keys = self.reader_keys.lock().map_err(|_| ApiError::WouldBlock)?;
        let mut report = WaitReport {
            readers: Vec::new(),
            graph: false,
            guards: Vec::new(),
        };
        for key in keys {
            if let Some((&ptr, _)) = reader_keys.iter().find(|(_, k)| **k == key) {
                report.readers.push(ptr);
                continue;
            }
            if key == graph_key {
                report.graph = true;
            }
            report.guards.push(key);
        }

        Ok(report)
    }

    /// Drops every attachment of this wait set. Each handle detaches its condition
    /// from this wait set's core only.
    pub fn detach_all(&self) {
        let handles: Vec<ConditionHandle> = {
            let mut attached = match self.attached.lock() {
                Ok(lock) => lock,
                Err(poisoned) => poisoned.into_inner(),
            };
            attached.drain().map(|(_, entry)| entry.handle).collect()
        };
        match self.reader_keys.lock() {
            Ok(mut keys) => keys.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
        drop(handles);
    }
}

#[cfg(test)]
mod wait_set_tests;

#[cfg(test)]
mod attach_pins_tests;

#[cfg(test)]
mod guard_consume_tests;

#[cfg(test)]
mod graph_guard_pins_tests;

#[cfg(test)]
mod service_take_tests;

#[cfg(test)]
mod untimed_wait_tests;

#[cfg(test)]
mod service_send_tests;

pub fn map_api_error(err: ApiError) -> HddsError {
    match err {
        ApiError::Config(_)
        | ApiError::InvalidQos(_)
        | ApiError::TypeMismatch
        | ApiError::QosIncompatible => HddsError::HddsInvalidArgument,
        ApiError::WouldBlock => HddsError::HddsOperationFailed,
        ApiError::Io | ApiError::IoError(_) | ApiError::SerializationError => {
            HddsError::HddsOperationFailed
        }
        ApiError::BufferTooSmall => HddsError::HddsInvalidArgument,
        _ => HddsError::HddsOperationFailed,
    }
}

#[repr(C)]
pub struct rosidl_runtime_c__String {
    pub data: *mut c_char,
    pub size: usize,
    pub capacity: usize,
}

#[repr(C)]
pub struct rosidl_runtime_c__U16String {
    pub data: *mut u16,
    pub size: usize,
    pub capacity: usize,
}

#[cfg(not(test))]
extern "C" {
    fn rosidl_runtime_c__String__init(str_: *mut rosidl_runtime_c__String) -> bool;
    fn rosidl_runtime_c__String__fini(str_: *mut rosidl_runtime_c__String);
    fn rosidl_runtime_c__String__assign(
        str_: *mut rosidl_runtime_c__String,
        value: *const c_char,
    ) -> bool;
    fn rosidl_runtime_c__U16String__init(str_: *mut rosidl_runtime_c__U16String) -> bool;
    fn rosidl_runtime_c__U16String__fini(str_: *mut rosidl_runtime_c__U16String);
    fn rosidl_runtime_c__U16String__assignn(
        str_: *mut rosidl_runtime_c__U16String,
        value: *const u16,
        len: usize,
    ) -> bool;
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__String__init(
    str_: *mut rosidl_runtime_c__String,
) -> bool {
    if str_.is_null() {
        return false;
    }

    let bytes = 1usize;
    let ptr = libc::malloc(bytes);
    if ptr.is_null() {
        return false;
    }

    *(ptr as *mut u8) = 0;
    (*str_).data = ptr.cast::<c_char>();
    (*str_).size = 0;
    (*str_).capacity = 1;
    true
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__String__fini(str_: *mut rosidl_runtime_c__String) {
    if str_.is_null() {
        return;
    }

    if !(*str_).data.is_null() {
        libc::free((*str_).data.cast());
        (*str_).data = ptr::null_mut();
    }
    (*str_).size = 0;
    (*str_).capacity = 0;
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__String__assign(
    str_: *mut rosidl_runtime_c__String,
    value: *const c_char,
) -> bool {
    if str_.is_null() || value.is_null() {
        return false;
    }

    let bytes = std::ffi::CStr::from_ptr(value).to_bytes();
    let required = match bytes.len().checked_add(1) {
        Some(len) => len,
        None => return false,
    };

    let new_ptr = libc::realloc((*str_).data.cast::<libc::c_void>(), required);
    if new_ptr.is_null() {
        return false;
    }

    ptr::copy_nonoverlapping(bytes.as_ptr(), new_ptr as *mut u8, bytes.len());
    *(new_ptr as *mut u8).add(bytes.len()) = 0;
    (*str_).data = new_ptr.cast::<c_char>();
    (*str_).size = bytes.len();
    (*str_).capacity = required;
    true
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__U16String__init(
    str_: *mut rosidl_runtime_c__U16String,
) -> bool {
    if str_.is_null() {
        return false;
    }

    let bytes = std::mem::size_of::<u16>();
    let ptr = libc::malloc(bytes);
    if ptr.is_null() {
        return false;
    }

    *(ptr as *mut u16) = 0;
    (*str_).data = ptr.cast::<u16>();
    (*str_).size = 0;
    (*str_).capacity = 1;
    true
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__U16String__fini(str_: *mut rosidl_runtime_c__U16String) {
    if str_.is_null() {
        return;
    }

    if !(*str_).data.is_null() {
        libc::free((*str_).data.cast::<libc::c_void>());
        (*str_).data = ptr::null_mut();
    }
    (*str_).size = 0;
    (*str_).capacity = 0;
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn rosidl_runtime_c__U16String__assignn(
    str_: *mut rosidl_runtime_c__U16String,
    value: *const u16,
    len: usize,
) -> bool {
    if str_.is_null() || value.is_null() {
        return false;
    }

    let capacity = match len.checked_add(1) {
        Some(cap) => cap,
        None => return false,
    };
    let bytes = match capacity.checked_mul(std::mem::size_of::<u16>()) {
        Some(total) => total,
        None => return false,
    };

    let new_ptr = libc::realloc((*str_).data.cast::<libc::c_void>(), bytes);
    if new_ptr.is_null() {
        return false;
    }

    ptr::copy_nonoverlapping(value, new_ptr as *mut u16, len);
    *(new_ptr as *mut u16).add(len) = 0;
    (*str_).data = new_ptr.cast::<u16>();
    (*str_).size = len;
    (*str_).capacity = capacity;
    true
}

/// The QoS of every rmw endpoint: `qos` with DATA_REPRESENTATION set to
/// XCDR1 only.
///
/// Every rmw codec here writes and reads classic CDR: `CdrWriter` and
/// `CdrCursor` align an 8-byte value at 8 counted from the body, the XCDR1
/// layout (DDS-XTypes 1.3 7.4.3.2.2, `MAXALIGN(VERSION1) = 8`; XCDR2 caps it
/// at 4), and `BytePayload` copies those bytes unchanged whatever version
/// the writer negotiated. With DATA_REPRESENTATION left empty a writer
/// offers XCDR2 first and chose it against any HDDS reader, putting these
/// bytes under `CDR2_LE`. Declaring XCDR1 makes the identifier `CDR_LE`
/// whatever the reader, and a reader that only accepts XCDR2 is refused at
/// matching (INCOMPATIBLE_QOS) instead of reading 8-byte members at the
/// wrong offset. XCDR1 is also what the ROS 2 RMWs exchange for ROS types.
fn classic_cdr_qos(qos: &QoS) -> QoS {
    qos.clone().data_representation_xcdr1()
}

struct CdrCursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> CdrCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn align(&mut self, alignment: usize) -> Result<(), DeserializeError> {
        if alignment <= 1 {
            return Ok(());
        }
        let mask = alignment - 1;
        let aligned = (self.offset + mask) & !mask;
        if aligned > self.data.len() {
            return Err(DeserializeError::BufferUnderflow);
        }
        self.offset = aligned;
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, DeserializeError> {
        if self.offset >= self.data.len() {
            return Err(DeserializeError::BufferUnderflow);
        }
        let value = self.data[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn read_u16(&mut self) -> Result<u16, DeserializeError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, DeserializeError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, DeserializeError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_i16(&mut self) -> Result<i16, DeserializeError> {
        Ok(self.read_u16()? as i16)
    }

    fn read_i32(&mut self) -> Result<i32, DeserializeError> {
        Ok(self.read_u32()? as i32)
    }

    fn read_i64(&mut self) -> Result<i64, DeserializeError> {
        Ok(self.read_u64()? as i64)
    }

    fn read_f32(&mut self) -> Result<f32, DeserializeError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    fn read_f64(&mut self) -> Result<f64, DeserializeError> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DeserializeError> {
        if self.offset + len > self.data.len() {
            return Err(DeserializeError::BufferUnderflow);
        }
        let slice = &self.data[self.offset..self.offset + len];
        self.offset += len;
        Ok(slice)
    }
}

#[derive(Debug)]
enum DeserializeError {
    BufferUnderflow,
    UnsupportedType(&'static str),
    LengthExceeded(&'static str),
    ResizeFailed,
    MissingIntrospection,
    MissingGetFunction,
    StringAssignFailed,
    /// The C++ runtime table is not registered, so C++ objects cannot be walked.
    CppRuntimeUnavailable,
    /// A nested message has a different flavour from the walk it belongs to.
    MixedFlavour,
    /// A C++ member has no accessor the walker can use.
    MissingAccessor(&'static str),
    /// The C++ runtime reported an allocation failure (or a throw).
    AllocFailed,
    Rosidl(RosidlError),
}

impl From<RosidlError> for DeserializeError {
    fn from(err: RosidlError) -> Self {
        DeserializeError::Rosidl(err)
    }
}

impl fmt::Display for DeserializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeserializeError::BufferUnderflow => write!(f, "buffer underflow"),
            DeserializeError::UnsupportedType(reason) => {
                write!(f, "unsupported type: {reason}")
            }
            DeserializeError::LengthExceeded(reason) => write!(f, "{reason}"),
            DeserializeError::ResizeFailed => write!(f, "resize callback failed"),
            DeserializeError::MissingIntrospection => {
                write!(f, "missing introspection metadata")
            }
            DeserializeError::MissingGetFunction => {
                write!(f, "missing get_function for sequence element")
            }
            DeserializeError::StringAssignFailed => {
                write!(f, "failed to assign string buffer")
            }
            DeserializeError::CppRuntimeUnavailable => {
                write!(f, "C++ message types need the rmw_hdds C++ runtime")
            }
            DeserializeError::MixedFlavour => {
                write!(f, "C and C++ introspection mixed in one message")
            }
            DeserializeError::MissingAccessor(reason) => write!(f, "missing accessor: {reason}"),
            DeserializeError::AllocFailed => write!(f, "C++ runtime allocation failed"),
            DeserializeError::Rosidl(err) => write!(f, "rosidl error: {:?}", err),
        }
    }
}

fn map_deserialize_error(err: DeserializeError) -> ApiError {
    match err {
        DeserializeError::UnsupportedType(_)
        | DeserializeError::LengthExceeded(_)
        | DeserializeError::CppRuntimeUnavailable
        | DeserializeError::MixedFlavour
        | DeserializeError::MissingAccessor(_) => ApiError::Unsupported,
        _ => ApiError::SerializationError,
    }
}

#[derive(Debug)]
enum SerializeError {
    BufferOverflow,
    UnsupportedType(&'static str),
    LengthExceeded(&'static str),
    MissingIntrospection,
    MissingSizeFunction,
    MissingGetFunction,
    CppRuntimeUnavailable,
    MixedFlavour,
    MissingAccessor(&'static str),
    AllocFailed,
    Rosidl(RosidlError),
}

impl From<RosidlError> for SerializeError {
    fn from(err: RosidlError) -> Self {
        SerializeError::Rosidl(err)
    }
}

impl From<DeserializeError> for SerializeError {
    fn from(err: DeserializeError) -> Self {
        match err {
            DeserializeError::BufferUnderflow => SerializeError::BufferOverflow,
            DeserializeError::UnsupportedType(reason) => SerializeError::UnsupportedType(reason),
            DeserializeError::LengthExceeded(reason) => SerializeError::LengthExceeded(reason),
            DeserializeError::ResizeFailed => SerializeError::MissingSizeFunction,
            DeserializeError::MissingIntrospection => SerializeError::MissingIntrospection,
            DeserializeError::MissingGetFunction => SerializeError::MissingGetFunction,
            DeserializeError::StringAssignFailed => {
                SerializeError::UnsupportedType("string assignment failed")
            }
            DeserializeError::CppRuntimeUnavailable => SerializeError::CppRuntimeUnavailable,
            DeserializeError::MixedFlavour => SerializeError::MixedFlavour,
            DeserializeError::MissingAccessor(reason) => SerializeError::MissingAccessor(reason),
            DeserializeError::AllocFailed => SerializeError::AllocFailed,
            DeserializeError::Rosidl(err) => SerializeError::Rosidl(err),
        }
    }
}

impl fmt::Display for SerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SerializeError::BufferOverflow => write!(f, "buffer overflow"),
            SerializeError::UnsupportedType(reason) => write!(f, "unsupported type: {reason}"),
            SerializeError::LengthExceeded(reason) => write!(f, "{reason}"),
            SerializeError::MissingIntrospection => write!(f, "missing introspection metadata"),
            SerializeError::MissingSizeFunction => {
                write!(f, "missing size_function for sequence")
            }
            SerializeError::MissingGetFunction => {
                write!(f, "missing accessor for sequence element")
            }
            SerializeError::CppRuntimeUnavailable => {
                write!(f, "C++ message types need the rmw_hdds C++ runtime")
            }
            SerializeError::MixedFlavour => {
                write!(f, "C and C++ introspection mixed in one message")
            }
            SerializeError::MissingAccessor(reason) => write!(f, "missing accessor: {reason}"),
            SerializeError::AllocFailed => write!(f, "C++ runtime allocation failed"),
            SerializeError::Rosidl(err) => write!(f, "rosidl error: {:?}", err),
        }
    }
}

fn map_serialize_error(err: SerializeError) -> ApiError {
    match err {
        SerializeError::UnsupportedType(_) | SerializeError::LengthExceeded(_) => {
            ApiError::Unsupported
        }
        SerializeError::MissingIntrospection
        | SerializeError::MissingSizeFunction
        | SerializeError::MissingGetFunction => ApiError::Config(String::new()),
        SerializeError::Rosidl(err) => map_deserialize_error(DeserializeError::from(err)),
        SerializeError::CppRuntimeUnavailable
        | SerializeError::MixedFlavour
        | SerializeError::MissingAccessor(_) => ApiError::Unsupported,
        SerializeError::BufferOverflow | SerializeError::AllocFailed => {
            ApiError::SerializationError
        }
    }
}

struct CdrWriter {
    buffer: Vec<u8>,
}

impl CdrWriter {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn align(&mut self, alignment: usize) {
        if alignment <= 1 {
            return;
        }
        let mask = alignment - 1;
        let padding = (alignment - (self.buffer.len() & mask)) & mask;
        if padding != 0 {
            self.buffer.extend(std::iter::repeat_n(0, padding));
        }
    }

    fn write_u8(&mut self, value: u8) {
        self.buffer.push(value);
    }

    fn write_u16(&mut self, value: u16) {
        self.buffer.extend_from_slice(&value.to_le_bytes());
    }

    fn write_u32(&mut self, value: u32) {
        self.buffer.extend_from_slice(&value.to_le_bytes());
    }

    fn write_u64(&mut self, value: u64) {
        self.buffer.extend_from_slice(&value.to_le_bytes());
    }

    fn write_i16(&mut self, value: i16) {
        self.write_u16(value as u16);
    }

    fn write_i32(&mut self, value: i32) {
        self.write_u32(value as u32);
    }

    fn write_i64(&mut self, value: i64) {
        self.write_u64(value as u64);
    }

    fn write_f32(&mut self, value: f32) {
        self.write_u32(value.to_bits());
    }

    fn write_f64(&mut self, value: f64) {
        self.write_u64(value.to_bits());
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    fn into_payload(self) -> BytePayload {
        BytePayload::to_write(self.buffer)
    }
}

struct MetadataCache {
    entries: HashMap<*const rosidl_message_type_support_t, Arc<RosMessageMetadata>>,
    /// Flavour of the walk. The root handle decides it; every nested handle must match.
    flavour: Option<TypesupportFlavour>,
}

impl MetadataCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            flavour: None,
        }
    }

    unsafe fn get(
        &mut self,
        ts: *const rosidl_message_type_support_t,
    ) -> Result<Arc<RosMessageMetadata>, DeserializeError> {
        if ts.is_null() {
            return Err(DeserializeError::MissingIntrospection);
        }

        if let Some(entry) = self.entries.get(&ts) {
            return Ok(Arc::clone(entry));
        }

        let metadata = RosMessageMetadata::from_type_support(ts).map_err(DeserializeError::from)?;
        match self.flavour {
            None => self.flavour = Some(metadata.flavour),
            Some(flavour) if flavour != metadata.flavour => {
                return Err(DeserializeError::MixedFlavour);
            }
            Some(_) => {}
        }
        #[allow(clippy::arc_with_non_send_sync)]
        let arc = Arc::new(metadata);
        self.entries.insert(ts, Arc::clone(&arc));
        Ok(arc)
    }
}

/// True when the walk runs over C++ objects.
fn walk_is_cpp(cache: &MetadataCache) -> bool {
    cache.flavour == Some(TypesupportFlavour::Cpp)
}

/// True when `type_support` carries the C++ introspection identifier.
pub(crate) fn is_cpp_typesupport(type_support: *const rosidl_message_type_support_t) -> bool {
    if type_support.is_null() {
        return false;
    }
    // SAFETY: the caller passes a handle it received from the middleware; the
    // identifier pointer is checked for null before it is read.
    unsafe {
        let identifier = (*type_support).typesupport_identifier;
        !identifier.is_null()
            && CStr::from_ptr(identifier).to_bytes() == b"rosidl_typesupport_introspection_cpp"
    }
}

/// C-visible code for a walker error. Only C++ handles map `Unsupported` to
/// `HDDS_UNSUPPORTED`; the C path keeps `map_api_error` unchanged.
pub(crate) fn walk_error_code(
    type_support: *const rosidl_message_type_support_t,
    err: ApiError,
) -> HddsError {
    match err {
        ApiError::Unsupported if is_cpp_typesupport(type_support) => HddsError::HddsUnsupported,
        other => map_api_error(other),
    }
}

pub fn deserialize_into_ros(
    type_support: *const rosidl_message_type_support_t,
    data: &[u8],
    ros_message: *mut c_void,
) -> Result<(), ApiError> {
    if ros_message.is_null() {
        return Err(ApiError::Config(String::new()));
    }

    unsafe {
        let mut cache = MetadataCache::new();
        let metadata = cache.get(type_support).map_err(map_deserialize_error)?;
        if walk_is_cpp(&cache) && cpp_runtime().is_none() {
            return Err(ApiError::Unsupported);
        }
        if data.is_empty() {
            // Zero bytes decode only a message with no members. Any other
            // message with an empty body is a short sample: refused, so no
            // caller runs on a message it never received.
            if (*metadata.members).member_count_ == 0 {
                return Ok(());
            }
            return Err(map_deserialize_error(DeserializeError::BufferUnderflow));
        }
        let mut cursor = CdrCursor::new(data);
        deserialize_message(&mut cursor, metadata.as_ref(), ros_message, &mut cache)
            .map_err(map_deserialize_error)
    }
}

pub fn serialize_from_ros(
    type_support: *const rosidl_message_type_support_t,
    ros_message: *const c_void,
) -> Result<BytePayload, ApiError> {
    if ros_message.is_null() {
        return Err(ApiError::Config(String::new()));
    }

    unsafe {
        let mut cache = MetadataCache::new();
        let metadata = cache
            .get(type_support)
            .map_err(SerializeError::from)
            .map_err(map_serialize_error)?;
        if walk_is_cpp(&cache) && cpp_runtime().is_none() {
            return Err(ApiError::Unsupported);
        }
        let mut writer = CdrWriter::new();
        serialize_message(&mut writer, metadata.as_ref(), ros_message, &mut cache)
            .map_err(map_serialize_error)?;
        Ok(writer.into_payload())
    }
}

unsafe fn serialize_message(
    writer: &mut CdrWriter,
    metadata: &RosMessageMetadata,
    ros_message: *const c_void,
    cache: &mut MetadataCache,
) -> Result<(), SerializeError> {
    writer.align(4);

    // The introspection layout is a property of the TYPE, resolved once when
    // its metadata was decoded. Read it into a local here: nothing on this
    // path may consult a process-global or the environment per field.
    let layout = metadata.layout;
    let members = metadata.members;
    let fields = slice::from_raw_parts(layout.members(members), (*members).member_count_ as usize);

    for member in fields {
        let field_ptr = (ros_message as *const u8).add(member.offset_ as usize) as *const c_void;
        if layout.member_is_array(std::ptr::from_ref(member)) {
            if member.array_size_ > 0 && !member.is_upper_bound_ {
                serialize_fixed_array(writer, member, field_ptr, cache)?;
            } else {
                serialize_sequence(writer, member, field_ptr, cache)?;
            }
        } else {
            serialize_value(writer, member, field_ptr, cache)?;
        }
    }

    Ok(())
}

unsafe fn serialize_fixed_array(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *const c_void,
    cache: &mut MetadataCache,
) -> Result<(), SerializeError> {
    let size = member.array_size_;
    if let Some(get_const_fn) = member.get_const_function {
        for index in 0..size {
            let element = get_const_fn(field_ptr, index);
            serialize_value(writer, member, element, cache)?;
        }
        Ok(())
    } else if walk_is_cpp(cache) {
        // C++ storage has no pointer-arithmetic layout the walker may assume.
        Err(SerializeError::MissingAccessor(
            "c++ fixed array without get_const_function",
        ))
    } else {
        let element_size = element_size(member, cache)?;
        for index in 0..size {
            let element = (field_ptr as *const u8).add(element_size * index) as *const c_void;
            serialize_value(writer, member, element, cache)?;
        }
        Ok(())
    }
}

unsafe fn serialize_sequence(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *const c_void,
    cache: &mut MetadataCache,
) -> Result<(), SerializeError> {
    writer.align(4);

    let len = if let Some(size_fn) = member.size_function {
        size_fn(field_ptr)
    } else if member.array_size_ > 0 && !member.is_upper_bound_ {
        member.array_size_
    } else {
        return Err(SerializeError::MissingSizeFunction);
    };

    // The C++ path refuses an over-bound sequence before writing it. The C path
    // keeps its bytes unchanged (see the follow-up on the C serialize-side bound).
    if walk_is_cpp(cache) && member.is_upper_bound_ && len > member.array_size_ {
        return Err(SerializeError::LengthExceeded("sequence exceeds bound"));
    }

    let len_u32 = u32::try_from(len).map_err(|_| SerializeError::BufferOverflow)?;
    writer.write_u32(len_u32);

    for index in 0..len {
        match (
            member.get_const_function,
            member.get_function,
            member.fetch_function,
        ) {
            (Some(get_const_fn), _, _) => {
                serialize_value(writer, member, get_const_fn(field_ptr, index), cache)?;
            }
            (None, Some(get_fn), _) => {
                serialize_value(
                    writer,
                    member,
                    get_fn(field_ptr as *mut c_void, index).cast(),
                    cache,
                )?;
            }
            // `std::vector<bool>` has no element pointer: read the bit through fetch.
            (None, None, Some(fetch_fn))
                if walk_is_cpp(cache) && member.type_id_ == ROS_TYPE_BOOLEAN =>
            {
                let runtime = cpp_runtime().ok_or(SerializeError::CppRuntimeUnavailable)?;
                let mut value = MaybeUninit::<bool>::uninit();
                if !(runtime.member_fetch)(
                    fetch_fn as *const () as *const c_void,
                    field_ptr,
                    index,
                    value.as_mut_ptr().cast(),
                ) {
                    return Err(SerializeError::MissingAccessor(
                        "c++ sequence fetch refused",
                    ));
                }
                serialize_value(writer, member, value.as_ptr().cast(), cache)?;
            }
            _ if walk_is_cpp(cache) => {
                return Err(SerializeError::MissingAccessor(
                    "c++ sequence element without accessor",
                ));
            }
            _ => return Err(SerializeError::MissingGetFunction),
        }
    }

    Ok(())
}

unsafe fn serialize_value(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    element_ptr: *const c_void,
    cache: &mut MetadataCache,
) -> Result<(), SerializeError> {
    match member.type_id_ {
        ROS_TYPE_FLOAT => {
            writer.align(4);
            writer.write_f32(*(element_ptr as *const f32));
        }
        ROS_TYPE_DOUBLE => {
            writer.align(8);
            writer.write_f64(*(element_ptr as *const f64));
        }
        ROS_TYPE_LONG_DOUBLE => {
            writer.align(LONG_DOUBLE_ALIGN);
            let bytes = std::slice::from_raw_parts(element_ptr as *const u8, LONG_DOUBLE_SIZE);
            writer.write_bytes(bytes);
        }
        ROS_TYPE_CHAR | ROS_TYPE_OCTET | ROS_TYPE_UINT8 => {
            writer.write_u8(*(element_ptr as *const u8));
        }
        ROS_TYPE_INT8 => {
            writer.write_u8(*(element_ptr as *const i8) as u8);
        }
        ROS_TYPE_BOOLEAN => {
            writer.write_u8(u8::from(*(element_ptr as *const bool)));
        }
        ROS_TYPE_UINT16 => {
            writer.align(2);
            writer.write_u16(*(element_ptr as *const u16));
        }
        ROS_TYPE_INT16 => {
            writer.align(2);
            writer.write_i16(*(element_ptr as *const i16));
        }
        ROS_TYPE_UINT32 => {
            writer.align(4);
            writer.write_u32(*(element_ptr as *const u32));
        }
        ROS_TYPE_INT32 => {
            writer.align(4);
            writer.write_i32(*(element_ptr as *const i32));
        }
        ROS_TYPE_UINT64 => {
            writer.align(8);
            writer.write_u64(*(element_ptr as *const u64));
        }
        ROS_TYPE_INT64 => {
            writer.align(8);
            writer.write_i64(*(element_ptr as *const i64));
        }
        ROS_TYPE_WCHAR => {
            writer.align(2);
            writer.write_u16(*(element_ptr as *const u16));
        }
        ROS_TYPE_STRING => {
            writer.align(4);
            if walk_is_cpp(cache) {
                let runtime = cpp_runtime().ok_or(SerializeError::CppRuntimeUnavailable)?;
                let mut data: *const c_char = ptr::null();
                let mut len: usize = 0;
                if !(runtime.string_read)(element_ptr, &mut data, &mut len) {
                    return Err(SerializeError::MissingAccessor("c++ string read refused"));
                }
                serialize_string_bytes(writer, member, data.cast(), len)?;
            } else {
                let string = element_ptr as *const rosidl_runtime_c__String;
                serialize_string(writer, member, &*string)?;
            }
        }
        ROS_TYPE_WSTRING => {
            writer.align(4);
            if walk_is_cpp(cache) {
                let runtime = cpp_runtime().ok_or(SerializeError::CppRuntimeUnavailable)?;
                let mut data: *const u16 = ptr::null();
                let mut len: usize = 0;
                if !(runtime.u16string_read)(element_ptr, &mut data, &mut len) {
                    return Err(SerializeError::MissingAccessor(
                        "c++ u16string read refused",
                    ));
                }
                serialize_wstring_units(writer, member, data, len)?;
            } else {
                let wstring = element_ptr as *const rosidl_runtime_c__U16String;
                serialize_wstring(writer, member, &*wstring)?;
            }
        }
        ROS_TYPE_MESSAGE => {
            let nested_ts = member.members_;
            let metadata = cache.get(nested_ts)?;
            serialize_message(writer, metadata.as_ref(), element_ptr, cache)?;
        }
        _ => return Err(SerializeError::UnsupportedType("unsupported type id")),
    }

    Ok(())
}

unsafe fn serialize_string(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string: &rosidl_runtime_c__String,
) -> Result<(), SerializeError> {
    serialize_string_bytes(writer, member, string.data.cast(), string.size)
}

/// Writes a CDR string (length including the NUL, the bytes, the NUL) from
/// characters the caller already read, whichever runtime owns them.
unsafe fn serialize_string_bytes(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    data: *const u8,
    len: usize,
) -> Result<(), SerializeError> {
    if member.string_upper_bound_ > 0 && len > member.string_upper_bound_ {
        return Err(SerializeError::LengthExceeded("string exceeds bound"));
    }

    let bytes: &[u8] = if data.is_null() {
        &[]
    } else {
        slice::from_raw_parts(data, len)
    };

    let total = len.checked_add(1).ok_or(SerializeError::BufferOverflow)?;
    let len_u32 = u32::try_from(total).map_err(|_| SerializeError::BufferOverflow)?;
    writer.write_u32(len_u32);

    writer.write_bytes(bytes);
    writer.write_u8(0);

    Ok(())
}

unsafe fn serialize_wstring(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string: &rosidl_runtime_c__U16String,
) -> Result<(), SerializeError> {
    serialize_wstring_units(writer, member, string.data, string.size)
}

/// Writes a CDR wstring from UTF-16 units the caller already read.
unsafe fn serialize_wstring_units(
    writer: &mut CdrWriter,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    data: *const u16,
    len: usize,
) -> Result<(), SerializeError> {
    if member.string_upper_bound_ > 0 && len > member.string_upper_bound_ {
        return Err(SerializeError::LengthExceeded("wstring exceeds bound"));
    }

    let units: &[u16] = if data.is_null() {
        &[]
    } else {
        slice::from_raw_parts(data, len)
    };

    let total = len.checked_add(1).ok_or(SerializeError::BufferOverflow)?;
    let len_u32 = u32::try_from(total).map_err(|_| SerializeError::BufferOverflow)?;
    writer.write_u32(len_u32);
    writer.align(2);
    for value in units {
        writer.write_u16(*value);
    }
    writer.write_u16(0);
    Ok(())
}

unsafe fn deserialize_message(
    cursor: &mut CdrCursor<'_>,
    metadata: &RosMessageMetadata,
    ros_message: *mut c_void,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    cursor.align(4)?;

    // As in `serialize_message`: one plain field read, not a per-field lookup.
    let layout = metadata.layout;
    let members = metadata.members;
    let fields = slice::from_raw_parts(layout.members(members), (*members).member_count_ as usize);

    for member in fields {
        let field_ptr = (ros_message as *mut u8).add(member.offset_ as usize) as *mut c_void;
        if layout.member_is_array(std::ptr::from_ref(member)) {
            if member.array_size_ > 0 && !member.is_upper_bound_ {
                deserialize_fixed_array(cursor, member, field_ptr, cache)?;
            } else {
                deserialize_sequence(cursor, member, field_ptr, cache)?;
            }
        } else {
            deserialize_value(cursor, member, field_ptr, cache)?;
        }
    }

    Ok(())
}

unsafe fn deserialize_fixed_array(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *mut c_void,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    let size = member.array_size_;
    if let Some(get_fn) = member.get_function {
        for index in 0..size {
            let element = get_fn(field_ptr, index);
            deserialize_value(cursor, member, element, cache)?;
        }
        Ok(())
    } else if walk_is_cpp(cache) {
        Err(DeserializeError::MissingAccessor(
            "c++ fixed array without get_function",
        ))
    } else {
        let element_size = element_size(member, cache)?;
        for index in 0..size {
            let element = (field_ptr as *mut u8).add(element_size * index) as *mut c_void;
            deserialize_value(cursor, member, element, cache)?;
        }
        Ok(())
    }
}

unsafe fn deserialize_sequence(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *mut c_void,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    cursor.align(4)?;
    let len = cursor.read_u32()? as usize;

    if member.is_upper_bound_ && len > member.array_size_ {
        return Err(DeserializeError::LengthExceeded("sequence exceeds bound"));
    }

    if walk_is_cpp(cache) {
        // The C++ resize returns void: it is called only through the runtime table.
        let resize_fn = member
            .resize_function
            .ok_or(DeserializeError::MissingAccessor(
                "c++ sequence without resize_function",
            ))?;
        let runtime = cpp_runtime().ok_or(DeserializeError::CppRuntimeUnavailable)?;
        if !(runtime.sequence_resize)(resize_fn as *const () as *const c_void, field_ptr, len) {
            return Err(DeserializeError::AllocFailed);
        }
    } else if let Some(resize_fn) = member.resize_function {
        if !resize_fn(field_ptr, len) {
            return Err(DeserializeError::ResizeFailed);
        }
    } else if member.assign_function.is_some() {
        resize_sequence_with_assign(member, field_ptr, len, cache)?;
    } else {
        return Err(DeserializeError::UnsupportedType("sequence without resize"));
    }

    if let Some(get_fn) = member.get_function {
        for index in 0..len {
            let element = get_fn(field_ptr, index);
            deserialize_value(cursor, member, element, cache)?;
        }
        Ok(())
    } else if let Some(assign_fn) = member.assign_function {
        for index in 0..len {
            decode_sequence_element_with_assign(
                cursor, member, field_ptr, index, assign_fn, cache,
            )?;
        }
        Ok(())
    } else if walk_is_cpp(cache) {
        Err(DeserializeError::MissingAccessor(
            "c++ sequence without element accessor",
        ))
    } else {
        Err(DeserializeError::MissingGetFunction)
    }
}

#[repr(C)]
struct GenericSequence {
    data: *mut c_void,
    size: usize,
    capacity: usize,
}

unsafe fn resize_sequence_with_assign(
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *mut c_void,
    len: usize,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    let seq = &mut *(field_ptr as *mut GenericSequence);

    if !seq.data.is_null() {
        let elem_size = element_size(member, cache)?;
        for idx in 0..seq.size {
            let elem_ptr = (seq.data as *mut u8).add(idx * elem_size) as *mut c_void;
            fini_sequence_element(member, elem_ptr, cache);
        }
        libc::free(seq.data);
        seq.data = ptr::null_mut();
        seq.size = 0;
        seq.capacity = 0;
    }

    if len == 0 {
        return Ok(());
    }

    let elem_size = element_size(member, cache)?;
    let total = len
        .checked_mul(elem_size)
        .ok_or(DeserializeError::ResizeFailed)?;
    let data = libc::malloc(total);
    if data.is_null() {
        return Err(DeserializeError::ResizeFailed);
    }
    ptr::write_bytes(data, 0, total);

    if let Err(err) = init_sequence_elements(member, data, len, cache) {
        libc::free(data);
        return Err(err);
    }

    seq.data = data;
    seq.size = len;
    seq.capacity = len;
    Ok(())
}

unsafe fn init_sequence_elements(
    member: &rosidl_typesupport_introspection_c__MessageMember,
    data: *mut c_void,
    len: usize,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    match member.type_id_ {
        ROS_TYPE_STRING => {
            for idx in 0..len {
                let elem_ptr = (data as *mut u8)
                    .add(idx * std::mem::size_of::<rosidl_runtime_c__String>())
                    as *mut rosidl_runtime_c__String;
                if !rosidl_runtime_c__String__init(elem_ptr) {
                    for back in 0..idx {
                        let back_ptr = (data as *mut u8)
                            .add(back * std::mem::size_of::<rosidl_runtime_c__String>())
                            as *mut rosidl_runtime_c__String;
                        rosidl_runtime_c__String__fini(back_ptr);
                    }
                    return Err(DeserializeError::ResizeFailed);
                }
            }
        }
        ROS_TYPE_WSTRING => {
            for idx in 0..len {
                let elem_ptr = (data as *mut u8)
                    .add(idx * std::mem::size_of::<rosidl_runtime_c__U16String>())
                    as *mut rosidl_runtime_c__U16String;
                if !rosidl_runtime_c__U16String__init(elem_ptr) {
                    for back in 0..idx {
                        let back_ptr = (data as *mut u8)
                            .add(back * std::mem::size_of::<rosidl_runtime_c__U16String>())
                            as *mut rosidl_runtime_c__U16String;
                        rosidl_runtime_c__U16String__fini(back_ptr);
                    }
                    return Err(DeserializeError::ResizeFailed);
                }
            }
        }
        ROS_TYPE_MESSAGE => {
            let metadata = cache.get(member.members_)?;
            let members = metadata.members;
            let size_of = unsafe { (*members).size_of_ };
            if let Some(init_fn) = metadata.layout.init_fn(members) {
                for idx in 0..len {
                    let elem_ptr = (data as *mut u8).add(idx * size_of).cast::<c_void>();
                    init_fn(elem_ptr, 0);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

unsafe fn fini_sequence_element(
    member: &rosidl_typesupport_introspection_c__MessageMember,
    elem_ptr: *mut c_void,
    cache: &mut MetadataCache,
) {
    match member.type_id_ {
        ROS_TYPE_STRING => {
            rosidl_runtime_c__String__fini(elem_ptr as *mut rosidl_runtime_c__String);
        }
        ROS_TYPE_WSTRING => {
            rosidl_runtime_c__U16String__fini(elem_ptr as *mut rosidl_runtime_c__U16String);
        }
        ROS_TYPE_MESSAGE => {
            if let Ok(metadata) = cache.get(member.members_) {
                if let Some(fini_fn) = metadata.layout.fini_fn(metadata.members) {
                    fini_fn(elem_ptr);
                }
            }
        }
        _ => {}
    }
}

unsafe fn deserialize_value(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    element_ptr: *mut c_void,
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    match member.type_id_ {
        ROS_TYPE_FLOAT => {
            cursor.align(4)?;
            *(element_ptr as *mut f32) = cursor.read_f32()?;
        }
        ROS_TYPE_DOUBLE => {
            cursor.align(8)?;
            *(element_ptr as *mut f64) = cursor.read_f64()?;
        }
        ROS_TYPE_LONG_DOUBLE => {
            cursor.align(LONG_DOUBLE_ALIGN)?;
            let bytes = cursor.read_bytes(LONG_DOUBLE_SIZE)?;
            ptr::copy_nonoverlapping(bytes.as_ptr(), element_ptr.cast::<u8>(), LONG_DOUBLE_SIZE);
        }
        ROS_TYPE_CHAR => {
            *(element_ptr as *mut u8) = cursor.read_u8()?;
        }
        ROS_TYPE_INT8 => {
            *(element_ptr as *mut i8) = cursor.read_u8()? as i8;
        }
        ROS_TYPE_BOOLEAN => {
            *(element_ptr as *mut bool) = cursor.read_u8()? != 0;
        }
        ROS_TYPE_OCTET => {
            *(element_ptr as *mut u8) = cursor.read_u8()?;
        }
        ROS_TYPE_UINT8 => {
            *(element_ptr as *mut u8) = cursor.read_u8()?;
        }
        ROS_TYPE_UINT16 => {
            cursor.align(2)?;
            *(element_ptr as *mut u16) = cursor.read_u16()?;
        }
        ROS_TYPE_INT16 => {
            cursor.align(2)?;
            *(element_ptr as *mut i16) = cursor.read_i16()?;
        }
        ROS_TYPE_UINT32 => {
            cursor.align(4)?;
            *(element_ptr as *mut u32) = cursor.read_u32()?;
        }
        ROS_TYPE_INT32 => {
            cursor.align(4)?;
            *(element_ptr as *mut i32) = cursor.read_i32()?;
        }
        ROS_TYPE_UINT64 => {
            cursor.align(8)?;
            *(element_ptr as *mut u64) = cursor.read_u64()?;
        }
        ROS_TYPE_INT64 => {
            cursor.align(8)?;
            *(element_ptr as *mut i64) = cursor.read_i64()?;
        }
        ROS_TYPE_WCHAR => {
            cursor.align(2)?;
            *(element_ptr as *mut u16) = cursor.read_u16()?;
        }
        ROS_TYPE_STRING => {
            cursor.align(4)?;
            if walk_is_cpp(cache) {
                deserialize_string_cpp(cursor, member, element_ptr)?;
            } else {
                deserialize_string(cursor, member, element_ptr as *mut rosidl_runtime_c__String)?;
            }
        }
        ROS_TYPE_WSTRING => {
            cursor.align(4)?;
            if walk_is_cpp(cache) {
                deserialize_wstring_cpp(cursor, member, element_ptr)?;
            } else {
                deserialize_wstring(
                    cursor,
                    member,
                    element_ptr as *mut rosidl_runtime_c__U16String,
                )?;
            }
        }
        ROS_TYPE_MESSAGE => {
            cursor.align(4)?;
            let nested_ts = member.members_;
            let metadata = cache.get(nested_ts)?;
            deserialize_message(cursor, metadata.as_ref(), element_ptr, cache)?;
        }
        _ => {
            return Err(DeserializeError::UnsupportedType("unsupported type id"));
        }
    }

    Ok(())
}

unsafe fn decode_sequence_element_with_assign(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    field_ptr: *mut c_void,
    index: usize,
    assign_fn: unsafe extern "C" fn(*mut c_void, usize, *const c_void),
    cache: &mut MetadataCache,
) -> Result<(), DeserializeError> {
    if walk_is_cpp(cache) {
        // C++ sequences use the element accessors; only `std::vector<bool>` (no
        // get_function) reaches the assign path, and its element is a bool.
        if member.type_id_ != ROS_TYPE_BOOLEAN {
            return Err(DeserializeError::UnsupportedType(
                "c++ assign-only sequence of non-bool",
            ));
        }
        let runtime = cpp_runtime().ok_or(DeserializeError::CppRuntimeUnavailable)?;
        let mut value = MaybeUninit::<bool>::uninit();
        deserialize_value(cursor, member, value.as_mut_ptr().cast(), cache)?;
        if !(runtime.member_assign)(
            assign_fn as *const () as *const c_void,
            field_ptr,
            index,
            value.as_ptr().cast(),
        ) {
            return Err(DeserializeError::AllocFailed);
        }
        return Ok(());
    }
    macro_rules! decode_scalar {
        ($ty:ty) => {{
            let mut value = MaybeUninit::<$ty>::uninit();
            deserialize_value(cursor, member, value.as_mut_ptr().cast(), cache)?;
            assign_fn(field_ptr, index, value.as_ptr().cast());
            Ok(())
        }};
    }

    match member.type_id_ {
        ROS_TYPE_BOOLEAN => decode_scalar!(bool),
        ROS_TYPE_CHAR | ROS_TYPE_OCTET | ROS_TYPE_UINT8 => decode_scalar!(u8),
        ROS_TYPE_INT8 => decode_scalar!(i8),
        ROS_TYPE_UINT16 | ROS_TYPE_WCHAR => decode_scalar!(u16),
        ROS_TYPE_INT16 => decode_scalar!(i16),
        ROS_TYPE_UINT32 => decode_scalar!(u32),
        ROS_TYPE_INT32 => decode_scalar!(i32),
        ROS_TYPE_UINT64 => decode_scalar!(u64),
        ROS_TYPE_INT64 => decode_scalar!(i64),
        ROS_TYPE_FLOAT => decode_scalar!(f32),
        ROS_TYPE_DOUBLE => decode_scalar!(f64),
        ROS_TYPE_LONG_DOUBLE => {
            let mut storage = [0u8; 16];
            deserialize_value(cursor, member, storage.as_mut_ptr().cast(), cache)?;
            assign_fn(field_ptr, index, storage.as_ptr().cast());
            Ok(())
        }
        ROS_TYPE_STRING => {
            let mut string = rosidl_runtime_c__String {
                data: ptr::null_mut(),
                size: 0,
                capacity: 0,
            };
            if !rosidl_runtime_c__String__init(&mut string) {
                return Err(DeserializeError::StringAssignFailed);
            }
            struct RosStringGuard(*mut rosidl_runtime_c__String);
            impl Drop for RosStringGuard {
                fn drop(&mut self) {
                    unsafe { rosidl_runtime_c__String__fini(self.0) };
                }
            }
            let guard = RosStringGuard(&mut string);
            deserialize_string(cursor, member, &mut string)?;
            assign_fn(field_ptr, index, &string as *const _ as *const c_void);
            drop(guard);
            Ok(())
        }
        ROS_TYPE_WSTRING => {
            let mut wstring = rosidl_runtime_c__U16String {
                data: ptr::null_mut(),
                size: 0,
                capacity: 0,
            };
            if !rosidl_runtime_c__U16String__init(&mut wstring) {
                return Err(DeserializeError::StringAssignFailed);
            }
            struct RosWStringGuard(*mut rosidl_runtime_c__U16String);
            impl Drop for RosWStringGuard {
                fn drop(&mut self) {
                    unsafe { rosidl_runtime_c__U16String__fini(self.0) };
                }
            }
            let guard = RosWStringGuard(&mut wstring);
            deserialize_wstring(cursor, member, &mut wstring)?;
            assign_fn(field_ptr, index, &wstring as *const _ as *const c_void);
            drop(guard);
            Ok(())
        }
        ROS_TYPE_MESSAGE => {
            let metadata = cache.get(member.members_)?;
            let members = metadata.members;
            let layout = metadata.layout;
            let size_of = unsafe { (*members).size_of_ };
            let mut buffer = vec![0u8; size_of];
            let element_ptr = buffer.as_mut_ptr() as *mut c_void;

            struct MessageGuard {
                ptr: *mut c_void,
                fini: Option<unsafe extern "C" fn(*mut c_void)>,
            }

            impl Drop for MessageGuard {
                fn drop(&mut self) {
                    if let Some(fini_fn) = self.fini {
                        unsafe { fini_fn(self.ptr) };
                    }
                }
            }

            if let Some(init_fn) = unsafe { layout.init_fn(members) } {
                unsafe { init_fn(element_ptr, 0) };
            } else {
                unsafe {
                    ptr::write_bytes(element_ptr.cast::<u8>(), 0, size_of);
                }
            }

            let guard = MessageGuard {
                ptr: element_ptr,
                fini: unsafe { layout.fini_fn(members) },
            };

            deserialize_message(cursor, metadata.as_ref(), element_ptr, cache)?;
            assign_fn(field_ptr, index, element_ptr);
            drop(guard);
            Ok(())
        }
        _ => Err(DeserializeError::UnsupportedType(
            "assign-only sequence type unsupported",
        )),
    }
}

/// Decodes a CDR string into a `std::string` through the C++ runtime.
unsafe fn deserialize_string_cpp(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string_field: *mut c_void,
) -> Result<(), DeserializeError> {
    let runtime = cpp_runtime().ok_or(DeserializeError::CppRuntimeUnavailable)?;
    let len = cursor.read_u32()? as usize;
    let raw = cursor.read_bytes(len)?;
    let content = if len > 0 && raw[len - 1] == 0 {
        &raw[..len - 1]
    } else {
        raw
    };

    if member.string_upper_bound_ > 0 && content.len() > member.string_upper_bound_ {
        return Err(DeserializeError::LengthExceeded("string exceeds bound"));
    }

    if !(runtime.string_assign)(string_field, content.as_ptr().cast(), content.len()) {
        return Err(DeserializeError::AllocFailed);
    }
    Ok(())
}

/// Decodes a CDR wstring into a `std::u16string` through the C++ runtime.
unsafe fn deserialize_wstring_cpp(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string_field: *mut c_void,
) -> Result<(), DeserializeError> {
    let runtime = cpp_runtime().ok_or(DeserializeError::CppRuntimeUnavailable)?;
    let char_count = cursor.read_u32()? as usize;
    cursor.align(2)?;
    let width = std::mem::size_of::<u16>();
    let total_bytes = char_count
        .checked_mul(width)
        .ok_or(DeserializeError::UnsupportedType("wstring length overflow"))?;
    let raw = cursor.read_bytes(total_bytes)?;

    let mut values = Vec::with_capacity(char_count);
    for chunk in raw.chunks_exact(width) {
        values.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&0) = values.last() {
        values.pop();
    }

    if member.string_upper_bound_ > 0 && values.len() > member.string_upper_bound_ {
        return Err(DeserializeError::LengthExceeded("wstring exceeds bound"));
    }

    if !(runtime.u16string_assign)(string_field, values.as_ptr(), values.len()) {
        return Err(DeserializeError::AllocFailed);
    }
    Ok(())
}

unsafe fn deserialize_string(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string_field: *mut rosidl_runtime_c__String,
) -> Result<(), DeserializeError> {
    let len = cursor.read_u32()? as usize;
    let raw = cursor.read_bytes(len)?;
    let content = if len > 0 && raw[len - 1] == 0 {
        &raw[..len - 1]
    } else {
        raw
    };

    if member.string_upper_bound_ > 0 && content.len() > member.string_upper_bound_ {
        return Err(DeserializeError::LengthExceeded("string exceeds bound"));
    }

    if (*string_field).data.is_null() && !rosidl_runtime_c__String__init(string_field) {
        return Err(DeserializeError::StringAssignFailed);
    }

    let mut tmp = Vec::with_capacity(content.len() + 1);
    tmp.extend_from_slice(content);
    tmp.push(0);

    if !rosidl_runtime_c__String__assign(string_field, tmp.as_ptr() as *const c_char) {
        return Err(DeserializeError::StringAssignFailed);
    }

    Ok(())
}

unsafe fn deserialize_wstring(
    cursor: &mut CdrCursor<'_>,
    member: &rosidl_typesupport_introspection_c__MessageMember,
    string_field: *mut rosidl_runtime_c__U16String,
) -> Result<(), DeserializeError> {
    let char_count = cursor.read_u32()? as usize;
    cursor.align(2)?;
    let width = std::mem::size_of::<u16>();
    let total_bytes = char_count
        .checked_mul(width)
        .ok_or(DeserializeError::UnsupportedType("wstring length overflow"))?;
    let raw = cursor.read_bytes(total_bytes)?;

    let mut values = Vec::with_capacity(char_count);
    for chunk in raw.chunks_exact(width) {
        values.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }

    if let Some(&0) = values.last() {
        values.pop();
    }

    if member.string_upper_bound_ > 0 && values.len() > member.string_upper_bound_ {
        return Err(DeserializeError::LengthExceeded("wstring exceeds bound"));
    }

    if (*string_field).data.is_null() && !rosidl_runtime_c__U16String__init(string_field) {
        return Err(DeserializeError::StringAssignFailed);
    }

    static EMPTY_U16: [u16; 1] = [0];
    let (ptr, len) = if values.is_empty() {
        (EMPTY_U16.as_ptr(), 0)
    } else {
        (values.as_ptr(), values.len())
    };

    if !rosidl_runtime_c__U16String__assignn(string_field, ptr, len) {
        return Err(DeserializeError::StringAssignFailed);
    }

    Ok(())
}

fn primitive_size(type_id: u8) -> Option<usize> {
    match type_id {
        ROS_TYPE_BOOLEAN => Some(1),
        ROS_TYPE_CHAR => Some(1),
        ROS_TYPE_OCTET => Some(1),
        ROS_TYPE_UINT8 => Some(1),
        ROS_TYPE_INT8 => Some(1),
        ROS_TYPE_UINT16 => Some(2),
        ROS_TYPE_INT16 => Some(2),
        ROS_TYPE_WCHAR => Some(std::mem::size_of::<u16>()),
        ROS_TYPE_FLOAT => Some(4),
        ROS_TYPE_UINT32 => Some(4),
        ROS_TYPE_INT32 => Some(4),
        ROS_TYPE_DOUBLE => Some(8),
        ROS_TYPE_UINT64 => Some(8),
        ROS_TYPE_INT64 => Some(8),
        ROS_TYPE_LONG_DOUBLE => Some(LONG_DOUBLE_SIZE),
        _ => None,
    }
}

unsafe fn element_size(
    member: &rosidl_typesupport_introspection_c__MessageMember,
    cache: &mut MetadataCache,
) -> Result<usize, DeserializeError> {
    if let Some(size) = primitive_size(member.type_id_) {
        return Ok(size);
    }

    match member.type_id_ {
        ROS_TYPE_STRING => Ok(std::mem::size_of::<rosidl_runtime_c__String>()),
        ROS_TYPE_WSTRING => Ok(std::mem::size_of::<rosidl_runtime_c__U16String>()),
        ROS_TYPE_MESSAGE => {
            let metadata = cache.get(member.members_)?;
            Ok((*metadata.members).size_of_)
        }
        _ => Err(DeserializeError::UnsupportedType(
            "unable to determine element size",
        )),
    }
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_deserialize_ros_message(
    type_support: *const rosidl_message_type_support_t,
    data: *const u8,
    len: usize,
    ros_message: *mut c_void,
) -> HddsError {
    if type_support.is_null() || ros_message.is_null() {
        return HddsError::HddsInvalidArgument;
    }

    let slice = if len == 0 || data.is_null() {
        &[]
    } else {
        slice::from_raw_parts(data, len)
    };

    match deserialize_into_ros(type_support, slice, ros_message) {
        Ok(()) => HddsError::HddsOk,
        Err(err) => walk_error_code(type_support, err),
    }
}
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_serialize_ros_message(
    type_support: *const rosidl_message_type_support_t,
    ros_message: *const c_void,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> HddsError {
    if type_support.is_null() || ros_message.is_null() {
        return HddsError::HddsInvalidArgument;
    }

    let payload = match serialize_from_ros(type_support, ros_message) {
        Ok(payload) => payload,
        Err(err) => return walk_error_code(type_support, err),
    };

    let len = payload.data.len();
    if !out_len.is_null() {
        out_len.write(len);
    }

    if len == 0 {
        return HddsError::HddsOk;
    }

    if buffer.is_null() || capacity < len {
        return HddsError::HddsOutOfMemory;
    }

    ptr::copy_nonoverlapping(payload.data.as_ptr(), buffer, len);
    HddsError::HddsOk
}

/// The CDR encapsulation header every `rmw_serialized_message_t` starts with:
/// representation identifier `CDR_LE` (0x0001, DDS-XTypes v1.3 Sec.7.6.3.1.2
/// Table 60) then two zero option bytes.
///
/// ROS 2 passes serialized messages around with this header in front of the
/// CDR body: `rmw_serialize` emits it and `rmw_deserialize`,
/// `rmw_publish_serialized_message` and `rmw_take_serialized_message` carry it
/// (rmw_cyclonedds `Serialization.cpp` `put_rtps_header` / `serdes.cpp`
/// `cycdeserbase`, rmw_fastrtps `type_support_common.cpp`
/// `serialize_encapsulation` / `read_encapsulation`). The wire never carries
/// it inside the sample: the writer labels the body with its own
/// representation identifier, so everything between the rmw layer and the
/// writer or reader is the body alone.
const CDR_LE_ENCAPSULATION: [u8; 4] = [0x00, 0x01, 0x00, 0x00];

/// Length of [`CDR_LE_ENCAPSULATION`].
const ENCAPSULATION_LEN: usize = CDR_LE_ENCAPSULATION.len();

/// The body of a serialized message with no content. A message type with no
/// member has no CDR body, and the reference rmw implementations still write
/// one byte after the header for it (rmw_cyclonedds `Serialization.cpp`
/// `serialize_top_level`, rmw_fastrtps `type_support_common.cpp`
/// `serializeROSmessage`, "add a dummy byte"), so a serialized message is
/// never the header alone. On the way in either form is accepted: the byte
/// is a body like any other and is forwarded as it came.
const EMPTY_BODY_PLACEHOLDER: [u8; 1] = [0x00];

/// `body`, or the placeholder byte when it is empty.
fn body_or_placeholder(body: &[u8]) -> &[u8] {
    if body.is_empty() {
        &EMPTY_BODY_PLACEHOLDER
    } else {
        body
    }
}

/// The body of a serialized message: what follows its encapsulation header.
///
/// Only `CDR_LE` is accepted. The cursor that decodes the body reads little
/// endian, so a big-endian message is refused rather than misread. The two
/// option bytes are ignored, as the reference rmw implementations ignore them.
fn body_of_serialized(message: &[u8]) -> Result<&[u8], HddsError> {
    match message.split_first_chunk::<ENCAPSULATION_LEN>() {
        Some((header, body)) if header[..2] == CDR_LE_ENCAPSULATION[..2] => Ok(body),
        _ => Err(HddsError::HddsInvalidArgument),
    }
}

/// Copy `parts` one after the other into `out` when `capacity` holds them.
/// `*out_len` always receives their total length.
///
/// # Safety
/// `out_len` must be valid; `out` must be NULL or point to `capacity` writable
/// bytes that overlap none of `parts`.
unsafe fn copy_parts_out(
    parts: &[&[u8]],
    out: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> HddsError {
    let total: usize = parts.iter().map(|part| part.len()).sum();
    out_len.write(total);
    if out.is_null() || capacity < total {
        return HddsError::HddsOutOfMemory;
    }
    let mut at = 0;
    for part in parts {
        ptr::copy_nonoverlapping(part.as_ptr(), out.add(at), part.len());
        at += part.len();
    }
    HddsError::HddsOk
}

/// Put the CDR encapsulation header in front of a CDR body: the form an
/// `rmw_serialized_message_t` holds.
///
/// `*out_len` receives the length of the whole message (`body_len + 4`, or 5
/// for an empty body, which is followed by one placeholder byte), whether or
/// not `capacity` holds it; the message is written only when it does,
/// `HDDS_OUT_OF_MEMORY` otherwise.
///
/// # Safety
/// - `body` must point to `body_len` readable bytes (NULL only when
///   `body_len` is 0)
/// - `out` must be NULL or point to `capacity` writable bytes that do not
///   overlap `body`
/// - `out_len` must be a valid pointer
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_encapsulate_cdr(
    body: *const u8,
    body_len: usize,
    out: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> HddsError {
    if out_len.is_null() || (body.is_null() && body_len != 0) {
        return HddsError::HddsInvalidArgument;
    }
    let body: &[u8] = if body_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(body, body_len)
    };
    copy_parts_out(
        &[&CDR_LE_ENCAPSULATION, body_or_placeholder(body)],
        out,
        capacity,
        out_len,
    )
}

/// Find the CDR body of an `rmw_serialized_message_t`: skip its encapsulation
/// header.
///
/// `*body_out` and `*body_len_out` receive the body, which lives inside
/// `message`. `HDDS_INVALID_ARGUMENT` when `message` is shorter than the
/// header or is not `CDR_LE` (nothing is written then). A message of the
/// header alone and one of the header and the placeholder byte of an empty
/// message are both accepted; the body is what follows the header.
///
/// # Safety
/// - `message` must point to `len` readable bytes
/// - `body_out` and `body_len_out` must be valid pointers
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_decapsulate_cdr(
    message: *const u8,
    len: usize,
    body_out: *mut *const u8,
    body_len_out: *mut usize,
) -> HddsError {
    if message.is_null() || body_out.is_null() || body_len_out.is_null() {
        return HddsError::HddsInvalidArgument;
    }
    match body_of_serialized(slice::from_raw_parts(message, len)) {
        Ok(body) => {
            body_out.write(body.as_ptr());
            body_len_out.write(body.len());
            HddsError::HddsOk
        }
        Err(err) => err,
    }
}

/// Serialize a ROS message into the form an `rmw_serialized_message_t` holds:
/// the encapsulation header, then the CDR body that
/// `hdds_rmw_serialize_ros_message` produces.
///
/// `*out_len` receives the length of the whole message whether or not
/// `capacity` holds it (`HDDS_OUT_OF_MEMORY` when it does not), so a NULL
/// `buffer` measures.
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_serialize_ros_message_encapsulated(
    type_support: *const rosidl_message_type_support_t,
    ros_message: *const c_void,
    buffer: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> HddsError {
    if type_support.is_null() || ros_message.is_null() || out_len.is_null() {
        return HddsError::HddsInvalidArgument;
    }
    match serialize_from_ros(type_support, ros_message) {
        Ok(payload) => copy_parts_out(
            &[
                &CDR_LE_ENCAPSULATION,
                body_or_placeholder(payload.data.as_slice()),
            ],
            buffer,
            capacity,
            out_len,
        ),
        Err(err) => walk_error_code(type_support, err),
    }
}

/// Deserialize the content of an `rmw_serialized_message_t`: skip its
/// encapsulation header, then `hdds_rmw_deserialize_ros_message` on the body.
/// `HDDS_INVALID_ARGUMENT` when the header is missing or not `CDR_LE`.
///
/// # Safety
/// Caller must ensure all pointer arguments are valid or NULL.
#[no_mangle]
pub unsafe extern "C" fn hdds_rmw_deserialize_ros_message_encapsulated(
    type_support: *const rosidl_message_type_support_t,
    data: *const u8,
    len: usize,
    ros_message: *mut c_void,
) -> HddsError {
    if data.is_null() {
        return HddsError::HddsInvalidArgument;
    }
    match body_of_serialized(slice::from_raw_parts(data, len)) {
        Ok(body) => {
            hdds_rmw_deserialize_ros_message(type_support, body.as_ptr(), body.len(), ros_message)
        }
        Err(err) => err,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hdds::xtypes::builder::{
        rosidl_runtime_c__message_initialization,
        rosidl_typesupport_introspection_c__MessageMembers,
    };
    #[cfg(target_os = "linux")]
    use hdds::Participant;
    use libc::{free, malloc, realloc};
    use std::ptr;

    #[repr(C)]
    struct U32Sequence {
        data: *mut u32,
        size: usize,
        capacity: usize,
    }

    impl U32Sequence {
        fn new() -> Self {
            Self {
                data: ptr::null_mut(),
                size: 0,
                capacity: 0,
            }
        }

        unsafe fn free(&mut self) {
            if !self.data.is_null() {
                free(self.data.cast());
                self.data = ptr::null_mut();
            }
            self.size = 0;
            self.capacity = 0;
        }
    }

    unsafe extern "C" fn resize_u32_sequence(untyped_member: *mut c_void, size: usize) -> bool {
        let seq = &mut *(untyped_member as *mut U32Sequence);
        if size == 0 {
            seq.free();
            return true;
        }

        let bytes = match size.checked_mul(std::mem::size_of::<u32>()) {
            Some(total) => total,
            None => return false,
        };

        let ptr = if seq.data.is_null() {
            malloc(bytes)
        } else {
            realloc(seq.data.cast(), bytes)
        };

        if ptr.is_null() {
            return false;
        }

        seq.data = ptr.cast::<u32>();
        seq.size = size;
        seq.capacity = size;
        ptr::write_bytes(seq.data, 0, size);
        true
    }

    unsafe extern "C" fn get_u32_sequence(
        untyped_member: *mut c_void,
        index: usize,
    ) -> *mut c_void {
        let seq = &mut *(untyped_member as *mut U32Sequence);
        debug_assert!(index < seq.size);
        seq.data.add(index).cast()
    }

    unsafe extern "C" fn assign_u32_sequence(
        untyped_member: *mut c_void,
        index: usize,
        value: *const c_void,
    ) {
        let seq = &mut *(untyped_member as *mut U32Sequence);
        debug_assert!(index < seq.size);
        *seq.data.add(index) = *(value as *const u32);
    }

    fn make_member(type_id: u8) -> rosidl_typesupport_introspection_c__MessageMember {
        rosidl_typesupport_introspection_c__MessageMember {
            name_: ptr::null(),
            type_id_: type_id,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }
    }

    #[test]
    fn deserialize_string_assigns_utf8_payload() {
        let data = [3, 0, 0, 0, b'a', b'b', 0];
        let mut cursor = CdrCursor::new(&data);
        let mut member = make_member(ROS_TYPE_STRING);
        member.string_upper_bound_ = 8;
        let mut ros_string = rosidl_runtime_c__String {
            data: ptr::null_mut(),
            size: 0,
            capacity: 0,
        };

        unsafe {
            deserialize_string(&mut cursor, &member, &mut ros_string).unwrap();
            let slice = std::slice::from_raw_parts(ros_string.data as *const u8, ros_string.size);
            assert_eq!(slice, b"ab");
            rosidl_runtime_c__String__fini(&mut ros_string);
        }
    }

    #[test]
    fn deserialize_string_respects_upper_bound() {
        let data = [3, 0, 0, 0, b'a', b'b', 0];
        let mut cursor = CdrCursor::new(&data);
        let mut member = make_member(ROS_TYPE_STRING);
        member.string_upper_bound_ = 1;
        let mut ros_string = rosidl_runtime_c__String {
            data: ptr::null_mut(),
            size: 0,
            capacity: 0,
        };

        unsafe {
            let result = deserialize_string(&mut cursor, &member, &mut ros_string);
            assert!(matches!(
                result,
                Err(DeserializeError::LengthExceeded("string exceeds bound"))
            ));
        }
    }

    #[test]
    fn deserialize_wstring_decodes_utf16_payload() {
        let data = [
            3, 0, 0, 0, // length
            0x48, 0x00, // 'H'
            0x69, 0x00, // 'i'
            0x00, 0x00, // null terminator
        ];
        let mut cursor = CdrCursor::new(&data);
        let mut member = make_member(ROS_TYPE_WSTRING);
        member.string_upper_bound_ = 8;
        let mut ros_wstring = rosidl_runtime_c__U16String {
            data: ptr::null_mut(),
            size: 0,
            capacity: 0,
        };

        unsafe {
            deserialize_wstring(&mut cursor, &member, &mut ros_wstring).unwrap();
            let slice = std::slice::from_raw_parts(ros_wstring.data, ros_wstring.size);
            assert_eq!(slice, &[0x0048, 0x0069]);
            rosidl_runtime_c__U16String__fini(&mut ros_wstring);
        }
    }

    #[test]
    fn deserialize_wstring_respects_upper_bound() {
        let data = [
            3, 0, 0, 0, // length
            0x48, 0x00, // 'H'
            0x69, 0x00, // 'i'
            0x00, 0x00, // null terminator
        ];
        let mut cursor = CdrCursor::new(&data);
        let mut member = make_member(ROS_TYPE_WSTRING);
        member.string_upper_bound_ = 1;
        let mut ros_wstring = rosidl_runtime_c__U16String {
            data: ptr::null_mut(),
            size: 0,
            capacity: 0,
        };

        unsafe {
            let result = deserialize_wstring(&mut cursor, &member, &mut ros_wstring);
            assert!(matches!(
                result,
                Err(DeserializeError::LengthExceeded("wstring exceeds bound"))
            ));
        }
    }

    #[test]
    fn deserialize_u32_sequence_populates_elements() {
        #[repr(C)]
        struct Message {
            seq: U32Sequence,
        }

        let mut message = Message {
            seq: U32Sequence::new(),
        };

        let mut member = make_member(ROS_TYPE_UINT32);
        member.is_array_ = true;
        member.array_size_ = 0;
        member.is_upper_bound_ = false;
        member.resize_function = Some(resize_u32_sequence);
        member.get_function = Some(get_u32_sequence);
        member.offset_ = 0;

        // CDR2 layout: length (u32 LE) followed by elements (u32 LE each).
        let mut data = Vec::new();
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&42u32.to_le_bytes());

        let mut cursor = CdrCursor::new(&data);
        let mut cache = MetadataCache::new();

        unsafe {
            deserialize_sequence(
                &mut cursor,
                &member,
                &mut message.seq as *mut _ as *mut c_void,
                &mut cache,
            )
            .unwrap();

            let slice = std::slice::from_raw_parts(message.seq.data, message.seq.size);
            assert_eq!(slice, &[1, 2, 42]);
            message.seq.free();
        }
    }

    #[test]
    fn deserialize_u32_sequence_respects_upper_bound() {
        #[repr(C)]
        struct Message {
            seq: U32Sequence,
        }

        let mut message = Message {
            seq: U32Sequence::new(),
        };

        let mut member = make_member(ROS_TYPE_UINT32);
        member.is_array_ = true;
        member.array_size_ = 2;
        member.is_upper_bound_ = true;
        member.resize_function = Some(resize_u32_sequence);
        member.get_function = Some(get_u32_sequence);
        member.offset_ = 0;

        let mut data = Vec::new();
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&3u32.to_le_bytes());

        let mut cursor = CdrCursor::new(&data);
        let mut cache = MetadataCache::new();

        unsafe {
            let result = deserialize_sequence(
                &mut cursor,
                &member,
                &mut message.seq as *mut _ as *mut c_void,
                &mut cache,
            );
            assert!(matches!(
                result,
                Err(DeserializeError::LengthExceeded("sequence exceeds bound"))
            ));
            message.seq.free();
        }
    }

    #[test]
    fn deserialize_u32_sequence_with_assign_only() {
        #[repr(C)]
        struct Message {
            seq: U32Sequence,
        }

        let mut message = Message {
            seq: U32Sequence::new(),
        };

        let mut member = make_member(ROS_TYPE_UINT32);
        member.is_array_ = true;
        member.array_size_ = 0;
        member.is_upper_bound_ = false;
        member.assign_function = Some(assign_u32_sequence);
        member.offset_ = 0;

        let mut data = Vec::new();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&5u32.to_le_bytes());
        data.extend_from_slice(&7u32.to_le_bytes());

        let mut cursor = CdrCursor::new(&data);
        let mut cache = MetadataCache::new();

        unsafe {
            deserialize_sequence(
                &mut cursor,
                &member,
                &mut message.seq as *mut _ as *mut c_void,
                &mut cache,
            )
            .unwrap();

            let slice = std::slice::from_raw_parts(message.seq.data, message.seq.size);
            assert_eq!(slice, &[5, 7]);
            message.seq.free();
        }
    }

    #[repr(C)]
    struct NestedMsg {
        value: u32,
    }

    #[repr(C)]
    struct NestedSequence {
        data: *mut NestedMsg,
        size: usize,
        capacity: usize,
    }

    impl NestedSequence {
        const fn new() -> Self {
            Self {
                data: ptr::null_mut(),
                size: 0,
                capacity: 0,
            }
        }
    }

    unsafe extern "C" fn nested_init(
        msg: *mut c_void,
        _init: rosidl_runtime_c__message_initialization,
    ) {
        if msg.is_null() {
            return;
        }
        let nested = &mut *(msg as *mut NestedMsg);
        nested.value = 0;
    }

    unsafe extern "C" fn nested_fini(_msg: *mut c_void) {}

    unsafe extern "C" fn resize_nested_sequence(untyped_member: *mut c_void, size: usize) -> bool {
        let seq = &mut *(untyped_member as *mut NestedSequence);

        if !seq.data.is_null() {
            for idx in 0..seq.size {
                nested_fini(seq.data.add(idx) as *mut c_void);
            }
            free(seq.data.cast());
            seq.data = ptr::null_mut();
            seq.size = 0;
            seq.capacity = 0;
        }

        if size == 0 {
            return true;
        }

        let bytes = match size.checked_mul(std::mem::size_of::<NestedMsg>()) {
            Some(total) => total,
            None => return false,
        };

        let ptr = malloc(bytes);
        if ptr.is_null() {
            return false;
        }

        for idx in 0..size {
            nested_init((ptr as *mut NestedMsg).add(idx) as *mut c_void, 0);
        }

        seq.data = ptr.cast::<NestedMsg>();
        seq.size = size;
        seq.capacity = size;
        true
    }

    unsafe extern "C" fn assign_nested_sequence(
        untyped_member: *mut c_void,
        index: usize,
        value: *const c_void,
    ) {
        let seq = &mut *(untyped_member as *mut NestedSequence);
        let dest = seq.data.add(index);
        ptr::copy_nonoverlapping(value as *const NestedMsg, dest, 1);
    }

    unsafe extern "C" fn container_init(
        msg: *mut c_void,
        _init: rosidl_runtime_c__message_initialization,
    ) {
        if msg.is_null() {
            return;
        }
        let container = &mut *(msg as *mut ContainerMsg);
        container.nested = NestedSequence::new();
    }

    unsafe extern "C" fn container_fini(msg: *mut c_void) {
        if msg.is_null() {
            return;
        }
        let container = &mut *(msg as *mut ContainerMsg);
        resize_nested_sequence(&mut container.nested as *mut _ as *mut c_void, 0);
    }

    #[repr(C)]
    struct ContainerMsg {
        nested: NestedSequence,
    }

    #[test]
    fn deserialize_sequence_of_messages_with_assign() {
        let mut container = ContainerMsg {
            nested: NestedSequence::new(),
        };

        let mut data = Vec::new();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&10u32.to_le_bytes());
        data.extend_from_slice(&20u32.to_le_bytes());

        let nested_members_array = Box::leak(Box::new([
            rosidl_typesupport_introspection_c__MessageMember {
                name_: c"value".as_ptr(),
                type_id_: ROS_TYPE_UINT32,
                string_upper_bound_: 0,
                members_: ptr::null(),
                is_array_: false,
                array_size_: 0,
                is_upper_bound_: false,
                offset_: 0,
                default_value_: ptr::null(),
                size_function: None,
                get_const_function: None,
                get_function: None,
                fetch_function: None,
                assign_function: None,
                resize_function: None,
            },
        ]));

        let nested_members = Box::leak(Box::new(
            rosidl_typesupport_introspection_c__MessageMembers {
                message_namespace_: c"test".as_ptr(),
                message_name_: c"Nested".as_ptr(),
                member_count_: 1,
                size_of_: std::mem::size_of::<NestedMsg>(),
                members_: nested_members_array.as_ptr(),
                init_function: Some(nested_init),
                fini_function: Some(nested_fini),
            },
        ));

        let nested_type_support = Box::leak(Box::new(rosidl_message_type_support_t {
            typesupport_identifier: c"rosidl_typesupport_introspection_c".as_ptr(),
            data: nested_members as *const _ as *const c_void,
            func: None,
        }));

        let container_members_array = Box::leak(Box::new([
            rosidl_typesupport_introspection_c__MessageMember {
                name_: c"nested".as_ptr(),
                type_id_: ROS_TYPE_MESSAGE,
                string_upper_bound_: 0,
                members_: nested_type_support as *const _,
                is_array_: true,
                array_size_: 0,
                is_upper_bound_: false,
                offset_: 0,
                default_value_: ptr::null(),
                size_function: None,
                get_const_function: None,
                get_function: None,
                fetch_function: None,
                assign_function: Some(assign_nested_sequence),
                resize_function: Some(resize_nested_sequence),
            },
        ]));

        let container_members = Box::leak(Box::new(
            rosidl_typesupport_introspection_c__MessageMembers {
                message_namespace_: c"test".as_ptr(),
                message_name_: c"Container".as_ptr(),
                member_count_: 1,
                size_of_: std::mem::size_of::<ContainerMsg>(),
                members_: container_members_array.as_ptr(),
                init_function: Some(container_init),
                fini_function: Some(container_fini),
            },
        ));

        let container_type_support = Box::leak(Box::new(rosidl_message_type_support_t {
            typesupport_identifier: c"rosidl_typesupport_introspection_c".as_ptr(),
            data: container_members as *const _ as *const c_void,
            func: None,
        }));

        let mut cache = MetadataCache::new();
        let metadata = unsafe {
            cache
                .get(container_type_support as *const _)
                .expect("metadata")
        };

        let mut cursor = CdrCursor::new(&data);

        unsafe {
            container_init(&mut container as *mut _ as *mut c_void, 0);
            deserialize_message(
                &mut cursor,
                metadata.as_ref(),
                &mut container as *mut _ as *mut c_void,
                &mut cache,
            )
            .unwrap();

            assert_eq!(container.nested.size, 2);
            let slice = std::slice::from_raw_parts(container.nested.data, container.nested.size);
            assert_eq!(slice[0].value, 10);
            assert_eq!(slice[1].value, 20);

            container_fini(&mut container as *mut _ as *mut c_void);
        }
    }

    /// A body with no bytes at all cannot be read as a message that has
    /// members: the take must refuse the sample, so no caller runs on a
    /// zero-filled message the wire never described.
    #[test]
    fn empty_body_is_refused_for_a_message_with_members() {
        #[repr(C)]
        struct TwoInt64 {
            a: i64,
            b: i64,
        }

        let mut member_a = make_member(ROS_TYPE_INT64);
        member_a.name_ = c"a".as_ptr();
        member_a.offset_ = 0;
        let mut member_b = make_member(ROS_TYPE_INT64);
        member_b.name_ = c"b".as_ptr();
        member_b.offset_ = 8;
        let members_array = Box::leak(Box::new([member_a, member_b]));
        let members = Box::leak(Box::new(
            rosidl_typesupport_introspection_c__MessageMembers {
                message_namespace_: c"test".as_ptr(),
                message_name_: c"TwoInt64".as_ptr(),
                member_count_: 2,
                size_of_: std::mem::size_of::<TwoInt64>(),
                members_: members_array.as_ptr(),
                init_function: None,
                fini_function: None,
            },
        ));
        let type_support = rosidl_message_type_support_t {
            typesupport_identifier: c"rosidl_typesupport_introspection_c".as_ptr(),
            data: members as *const _ as *const c_void,
            func: None,
        };

        let mut message = TwoInt64 { a: 0, b: 0 };
        let result = deserialize_into_ros(
            &type_support as *const _,
            &[],
            &mut message as *mut _ as *mut c_void,
        );
        assert!(
            result.is_err(),
            "an empty body was accepted for a message with two int64 members"
        );
    }

    /// What the rmw writers put on the wire is labelled with the encoding
    /// of their bytes, and the rmw readers are matched only with writers
    /// that send that encoding.
    ///
    /// The rmw codecs write classic CDR: `CdrWriter::align(8)` before every
    /// 8-byte value, the XCDR1 layout (DDS-XTypes 1.3 7.4.3.2.2,
    /// `MAXALIGN(VERSION1) = 8`), here the body Eclipse Cyclone DDS 0.11
    /// writes at version 1 for `@final struct { octet a; int64 b; }` (captured
    /// with a probe program; its version-2 body is `110000000807060504030201`).
    /// An HDDS reader with default QoS (it accepts both encodings) must see
    /// the sample under an XCDR1 identifier; a writer that sends XCDR2 only
    /// must not reach an rmw reader, whose cursor reads XCDR1. Both creation
    /// paths of each endpoint are covered, `_raw` and `_raw_with_qos`.
    ///
    /// UDP between two participants of this process: run with
    /// `HDDS_INTERFACE=lo` on a host whose multicast route is not loopback.
    #[test]
    #[cfg(target_os = "linux")]
    fn rmw_endpoints_exchange_classic_cdr_under_its_identifier() {
        let _domain_lock = crate::TEST_DOMAIN_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use hdds::dds::TransportMode;
        const DOMAIN: u32 = 77;
        const CYCLONE_U8I64_XCDR1: [u8; 16] = [
            0x11, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        ];
        const W_RAW: &str = "rt/rmw_wire_writer_raw";
        const W_QOS: &str = "rt/rmw_wire_writer_qos";
        const R_RAW: &str = "rt/rmw_wire_reader_raw";
        const R_QOS: &str = "rt/rmw_wire_reader_qos";

        // Every native reader/writer created below goes through HDDS's
        // normal SHM-enabled path (`ShmPolicy::Prefer`, the participant
        // default), which attaches each topic's shared notify segment. The
        // segment is released by its last user, so once this test's
        // participants are gone none of the four may remain.
        struct NotifySegmentsGone(Vec<String>);
        impl Drop for NotifySegmentsGone {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    return;
                }
                for name in &self.0 {
                    assert!(
                        !hdds::transport::shm::ShmSegment::exists(name),
                        "notify segment {name} outlived every user of its topic"
                    );
                }
            }
        }
        let _notify_guard = NotifySegmentsGone(
            [W_RAW, W_QOS, R_RAW, R_QOS]
                .iter()
                .map(|topic| hdds::transport::shm::TopicNotify::segment_name(DOMAIN, topic))
                .collect(),
        );

        let ctx = ForeignRmwContext::from_builder(
            Participant::builder("rmw_wire_ctx")
                .domain_id(DOMAIN)
                .with_transport(TransportMode::UdpMulticast),
        )
        .unwrap();
        let peer = Participant::builder("rmw_wire_peer")
            .domain_id(DOMAIN)
            .with_transport(TransportMode::UdpMulticast)
            .build()
            .unwrap();

        // rmw writers, native readers that accept both encodings.
        let writers = [
            ctx.create_writer_raw(W_RAW).unwrap(),
            ctx.create_writer_raw_with_qos(W_QOS, &QoS::reliable())
                .unwrap(),
        ];
        let native_readers = [W_RAW, W_QOS].map(|topic| {
            peer.create_raw_reader_with_type(topic, "RawBytes", None, None, None)
                .unwrap()
        });

        // rmw readers; on each topic one native writer offering both
        // encodings (control) and one offering XCDR2 only.
        let readers = [
            ctx.create_reader_raw(R_RAW).unwrap(),
            ctx.create_reader_raw_with_qos(R_QOS, &QoS::best_effort())
                .unwrap(),
        ];
        let control = [0xC0u8; 4];
        let xcdr2_only = [0xEEu8; 4];
        let native_writers = [R_RAW, R_QOS].map(|topic| {
            (
                peer.create_raw_writer_with_type(topic, "RawBytes", None, None, None)
                    .unwrap(),
                peer.create_raw_writer_with_type(
                    topic,
                    "RawBytes",
                    Some(QoS::default().data_representation_xcdr2()),
                    None,
                    None,
                )
                .unwrap(),
            )
        });

        let mut cdr = CdrWriter::new();
        cdr.write_u8(0x11);
        cdr.align(8);
        cdr.write_i64(0x0102_0304_0506_0708);
        let payload = cdr.into_payload();
        assert_eq!(payload.as_slice(), &CYCLONE_U8I64_XCDR1[..]);

        std::thread::sleep(std::time::Duration::from_millis(1500));
        let mut seen: [Option<(Vec<u8>, hdds::CdrVersion)>; 2] = [None, None];
        let mut saw_control = [false; 2];
        let mut saw_xcdr2 = [false; 2];
        for _ in 0..60 {
            for w in writers {
                ctx.publish_writer(w, &payload).unwrap();
            }
            for (both, x2) in &native_writers {
                both.write_raw(&control).unwrap();
                x2.write_raw(&xcdr2_only).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            for (k, reader) in native_readers.iter().enumerate() {
                for (sample, version) in reader.try_take_raw_with_encoding().unwrap() {
                    seen[k].get_or_insert((sample.payload, version));
                }
            }
            for (k, &r) in readers.iter().enumerate() {
                let reader = unsafe { plain_reader(r.cast()) };
                while let Ok(Some(sample)) = reader.take() {
                    saw_control[k] |= sample.data == control;
                    saw_xcdr2[k] |= sample.data == xcdr2_only;
                }
            }
        }
        for w in writers {
            ctx.destroy_writer_raw(w).unwrap();
        }
        for r in readers {
            ctx.destroy_reader_raw(r).unwrap();
        }

        for (k, path) in ["create_writer_raw", "create_writer_raw_with_qos"]
            .iter()
            .enumerate()
        {
            assert_eq!(
                seen[k],
                Some((CYCLONE_U8I64_XCDR1.to_vec(), hdds::CdrVersion::Xcdr1)),
                "{path}: classic CDR bytes must travel under CDR_LE"
            );
        }
        for (k, path) in ["create_reader_raw", "create_reader_raw_with_qos"]
            .iter()
            .enumerate()
        {
            assert!(saw_control[k], "{path}: control writer never delivered");
            assert!(
                !saw_xcdr2[k],
                "{path}: an XCDR2-only writer must not be matched with an rmw reader"
            );
        }
    }
}

/// The serialized-message form of ROS 2 (`rmw_serialized_message_t`): CDR body
/// behind a 4-byte encapsulation header. The expected bytes below are what
/// rmw_cyclonedds writes for the same message (`put_rtps_header` emits
/// 00 01 00 00 on a little-endian host, the body follows aligned from the
/// end of the header) and what rmw_fastrtps writes (`serialize_encapsulation`).
#[cfg(test)]
mod serialized_message_tests {
    use super::*;
    use hdds::xtypes::builder::{
        rosidl_runtime_c__message_initialization,
        rosidl_typesupport_introspection_c__MessageMembers,
    };

    #[repr(C)]
    #[derive(Debug, PartialEq)]
    struct U8I64 {
        a: u8,
        b: i64,
    }

    /// `U8I64 { a: 0x11, b: 0x0102030405060708 }` as a serialized message.
    const SERIALIZED: [u8; 20] = [
        0x00, 0x01, 0x00, 0x00, // CDR_LE, options
        0x11, 0, 0, 0, 0, 0, 0, 0, // a, padding to the 8-byte boundary of the body
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // b, little endian
    ];
    /// The same message as the writer puts it on the wire: no header.
    const BODY: [u8; 16] = [
        0x11, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
    ];

    unsafe extern "C" fn u8i64_init(
        _msg: *mut c_void,
        _init: rosidl_runtime_c__message_initialization,
    ) {
    }

    unsafe extern "C" fn u8i64_fini(_msg: *mut c_void) {}

    fn member(
        name: &'static std::ffi::CStr,
        type_id: u8,
        offset: usize,
    ) -> rosidl_typesupport_introspection_c__MessageMember {
        rosidl_typesupport_introspection_c__MessageMember {
            name_: name.as_ptr(),
            type_id_: type_id,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: u32::try_from(offset).unwrap(),
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }
    }

    /// Introspection type support of `U8I64`, with the layout `repr(C)` gives
    /// it (`b` at offset 8).
    fn u8i64_type_support() -> *const rosidl_message_type_support_t {
        let members = Box::leak(Box::new([
            member(c"a", ROS_TYPE_UINT8, std::mem::offset_of!(U8I64, a)),
            member(c"b", ROS_TYPE_INT64, std::mem::offset_of!(U8I64, b)),
        ]));
        let message_members = Box::leak(Box::new(
            rosidl_typesupport_introspection_c__MessageMembers {
                message_namespace_: c"test".as_ptr(),
                message_name_: c"U8I64".as_ptr(),
                member_count_: 2,
                size_of_: std::mem::size_of::<U8I64>(),
                members_: members.as_ptr(),
                init_function: Some(u8i64_init),
                fini_function: Some(u8i64_fini),
            },
        ));
        Box::leak(Box::new(rosidl_message_type_support_t {
            typesupport_identifier: c"rosidl_typesupport_introspection_c".as_ptr(),
            data: std::ptr::from_ref(message_members).cast::<c_void>(),
            func: None,
        }))
    }

    fn message() -> U8I64 {
        U8I64 {
            a: 0x11,
            b: 0x0102_0304_0506_0708,
        }
    }

    /// The bytes the rmw layer hands to the writer for `message()`, i.e. what
    /// a typed `rmw_publish` writes.
    fn typed_body(ts: *const rosidl_message_type_support_t) -> Vec<u8> {
        let msg = message();
        let mut buf = [0u8; 64];
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_serialize_ros_message(
                ts,
                std::ptr::from_ref(&msg).cast(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        buf[..len].to_vec()
    }

    /// `rmw_serialize` hands out the header and then the body; a typed
    /// publish hands the writer the body alone.
    #[test]
    fn rmw_serialize_output_is_the_encapsulated_body() {
        let ts = u8i64_type_support();
        assert_eq!(typed_body(ts), BODY, "the typed publish body has no header");

        let msg = message();
        let mut buf = [0xAAu8; 64];
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_serialize_ros_message_encapsulated(
                ts,
                std::ptr::from_ref(&msg).cast(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(&buf[..len], &SERIALIZED[..]);
    }

    /// A NULL or short buffer measures: the length is the whole message, the
    /// caller's bytes are untouched.
    #[test]
    fn rmw_serialize_measures_the_whole_message() {
        let ts = u8i64_type_support();
        let msg = message();
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_serialize_ros_message_encapsulated(
                ts,
                std::ptr::from_ref(&msg).cast(),
                ptr::null_mut(),
                0,
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOutOfMemory);
        assert_eq!(len, SERIALIZED.len());

        let mut short = [0xAAu8; 19];
        let status = unsafe {
            hdds_rmw_serialize_ros_message_encapsulated(
                ts,
                std::ptr::from_ref(&msg).cast(),
                short.as_mut_ptr(),
                short.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOutOfMemory);
        assert_eq!(len, SERIALIZED.len());
        assert_eq!(short, [0xAAu8; 19]);
    }

    /// Typed publish -> serialized take: the sample the reader hands back is
    /// the body; the serialized message the take returns is that body behind
    /// the header.
    #[test]
    fn serialized_take_puts_the_header_in_front_of_the_sample() {
        let mut out = [0xAAu8; 32];
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_encapsulate_cdr(
                BODY.as_ptr(),
                BODY.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(&out[..len], &SERIALIZED[..]);

        // Too small: the length says what to allocate, nothing is written.
        let mut small = [0xAAu8; 19];
        let status = unsafe {
            hdds_rmw_encapsulate_cdr(
                BODY.as_ptr(),
                BODY.len(),
                small.as_mut_ptr(),
                small.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOutOfMemory);
        assert_eq!(len, SERIALIZED.len());
        assert_eq!(small, [0xAAu8; 19]);
    }

    /// An empty sample is taken as the header and the placeholder byte the
    /// reference rmw implementations write for an empty message.
    #[test]
    fn serialized_take_of_an_empty_sample_is_the_header_and_the_placeholder() {
        let mut out = [0xAAu8; 8];
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_encapsulate_cdr(ptr::null(), 0, out.as_mut_ptr(), out.len(), &mut len)
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(&out[..len], &[0x00, 0x01, 0x00, 0x00, 0x00]);

        let status =
            unsafe { hdds_rmw_encapsulate_cdr(ptr::null(), 0, ptr::null_mut(), 0, &mut len) };
        assert_eq!(status, HddsError::HddsOutOfMemory);
        assert_eq!(len, 5, "the measure counts the placeholder");
    }

    /// A message type with no member: introspection with `member_count_` 0
    /// (the C++ one; the C one of an empty message carries a dummy octet).
    fn empty_type_support() -> *const rosidl_message_type_support_t {
        let no_member = Box::leak(Box::new([member(c"unused", ROS_TYPE_UINT8, 0)]));
        let message_members = Box::leak(Box::new(
            rosidl_typesupport_introspection_c__MessageMembers {
                message_namespace_: c"test".as_ptr(),
                message_name_: c"Empty".as_ptr(),
                member_count_: 0,
                size_of_: 1,
                members_: no_member.as_ptr(),
                init_function: Some(u8i64_init),
                fini_function: Some(u8i64_fini),
            },
        ));
        Box::leak(Box::new(rosidl_message_type_support_t {
            typesupport_identifier: c"rosidl_typesupport_introspection_c".as_ptr(),
            data: std::ptr::from_ref(message_members).cast::<c_void>(),
            func: None,
        }))
    }

    /// `rmw_serialize` of a message with no member is the header and one
    /// byte, as rmw_cyclonedds and rmw_fastrtps write it; the body a typed
    /// publish hands the writer stays empty.
    #[test]
    fn rmw_serialize_of_an_empty_message_adds_the_placeholder() {
        let ts = empty_type_support();
        let msg = 0u8;
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_serialize_ros_message_encapsulated(
                ts,
                std::ptr::from_ref(&msg).cast(),
                ptr::null_mut(),
                0,
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOutOfMemory);
        assert_eq!(len, 5);

        let mut buf = [0xAAu8; 16];
        let status = unsafe {
            hdds_rmw_serialize_ros_message_encapsulated(
                ts,
                std::ptr::from_ref(&msg).cast(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(&buf[..len], &[0x00, 0x01, 0x00, 0x00, 0x00]);
    }

    /// Both forms of an empty message are accepted by deserialize and by
    /// the publish-side split: the header alone, and the header with the
    /// placeholder byte (which is forwarded as it came, like the other rmw
    /// implementations do).
    #[test]
    fn an_empty_message_is_accepted_with_or_without_the_placeholder() {
        let ts = empty_type_support();
        for message in [
            &[0x00u8, 0x01, 0x00, 0x00][..],
            &[0x00, 0x01, 0x00, 0x00, 0x00][..],
        ] {
            let mut msg = 0xEEu8;
            let status = unsafe {
                hdds_rmw_deserialize_ros_message_encapsulated(
                    ts,
                    message.as_ptr(),
                    message.len(),
                    std::ptr::from_mut(&mut msg).cast(),
                )
            };
            assert_eq!(status, HddsError::HddsOk, "{message:02x?}");

            let (mut body, mut body_len) = (ptr::null::<u8>(), 99usize);
            let status = unsafe {
                hdds_rmw_decapsulate_cdr(message.as_ptr(), message.len(), &mut body, &mut body_len)
            };
            assert_eq!(status, HddsError::HddsOk, "{message:02x?}");
            assert_eq!(body_len, message.len() - 4, "{message:02x?}");
        }
    }

    /// Serialized publish: the writer gets the body, the header is not
    /// forwarded (a doubled header would put 00 01 00 00 in front of every
    /// sample on the wire).
    #[test]
    fn serialized_publish_hands_the_writer_the_body_only() {
        let (mut body, mut body_len) = (ptr::null::<u8>(), 0usize);
        let status = unsafe {
            hdds_rmw_decapsulate_cdr(
                SERIALIZED.as_ptr(),
                SERIALIZED.len(),
                &mut body,
                &mut body_len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        let body = unsafe { slice::from_raw_parts(body, body_len) };
        assert_eq!(body, &BODY[..]);
        assert_eq!(body, typed_body(u8i64_type_support()).as_slice());
    }

    /// Message that is only a header carries an empty body.
    #[test]
    fn a_header_only_message_has_an_empty_body() {
        let header = [0x00u8, 0x01, 0x00, 0x00];
        let (mut body, mut body_len) = (ptr::null::<u8>(), 99usize);
        let status = unsafe {
            hdds_rmw_decapsulate_cdr(header.as_ptr(), header.len(), &mut body, &mut body_len)
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(body_len, 0);
    }

    /// The option bytes are not part of the rule: the reference
    /// implementations skip them.
    #[test]
    fn the_option_bytes_are_ignored() {
        let mut message = SERIALIZED;
        message[2] = 0x12;
        message[3] = 0x03;
        let (mut body, mut body_len) = (ptr::null::<u8>(), 0usize);
        let status = unsafe {
            hdds_rmw_decapsulate_cdr(message.as_ptr(), message.len(), &mut body, &mut body_len)
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(body_len, BODY.len());
    }

    /// A message that is not CDR_LE, or too short to hold the header, is
    /// refused and nothing is written: big endian would be decoded as little
    /// endian, a PLAIN_CDR2 body as XCDR1.
    #[test]
    fn a_message_without_a_cdr_le_header_is_refused() {
        let ts = u8i64_type_support();
        let refused: [&[u8]; 6] = [
            &[],
            &[0x00, 0x01, 0x00],
            &[0x00, 0x00, 0x00, 0x00, 0x11],
            &[0x00, 0x07, 0x00, 0x00, 0x11],
            &[0x00, 0x03, 0x00, 0x00, 0x11],
            // The body of a message, header forgotten.
            &BODY,
        ];
        for message in refused {
            let sentinel = ptr::NonNull::<u8>::dangling().as_ptr().cast_const();
            let (mut body, mut body_len) = (sentinel, 77usize);
            let probe = if message.is_empty() {
                [0u8; 1].as_ptr()
            } else {
                message.as_ptr()
            };
            let status =
                unsafe { hdds_rmw_decapsulate_cdr(probe, message.len(), &mut body, &mut body_len) };
            assert_eq!(status, HddsError::HddsInvalidArgument, "{message:02x?}");
            assert_eq!((body, body_len), (sentinel, 77), "{message:02x?}");

            let mut msg = U8I64 { a: 0, b: 0 };
            let status = unsafe {
                hdds_rmw_deserialize_ros_message_encapsulated(
                    ts,
                    probe,
                    message.len(),
                    std::ptr::from_mut(&mut msg).cast(),
                )
            };
            assert_eq!(status, HddsError::HddsInvalidArgument, "{message:02x?}");
            assert_eq!(msg, U8I64 { a: 0, b: 0 }, "{message:02x?}");
        }
    }

    /// `rmw_deserialize` of what `rmw_serialize` produced, and of the bytes
    /// another rmw produces for the same message.
    #[test]
    fn rmw_deserialize_reads_a_serialized_message() {
        let ts = u8i64_type_support();
        let mut msg = U8I64 { a: 0, b: 0 };
        let status = unsafe {
            hdds_rmw_deserialize_ros_message_encapsulated(
                ts,
                SERIALIZED.as_ptr(),
                SERIALIZED.len(),
                std::ptr::from_mut(&mut msg).cast(),
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(msg, message());
    }

    /// Both directions through real rmw endpoints of one participant: a
    /// serialized publish received by the typed take, a typed publish received
    /// by the serialized take. Only the steps the C layer performs around the
    /// writer and the reader are applied.
    #[test]
    #[cfg(target_os = "linux")]
    fn serialized_and_typed_paths_meet_through_an_endpoint_pair() {
        let _domain_lock = crate::TEST_DOMAIN_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use hdds::dds::TransportMode;
        const DOMAIN: u32 = 213;
        const TOPIC: &str = "rt/rmw_serialized_pair";

        let ctx = ForeignRmwContext::from_builder(
            hdds::Participant::builder("rmw_serialized_ctx")
                .domain_id(DOMAIN)
                .with_transport(TransportMode::UdpMulticast),
        )
        .unwrap();
        let writer = ctx.create_writer_raw(TOPIC).unwrap();
        let reader = ctx.create_reader_raw(TOPIC).unwrap();
        let reader_ref = unsafe { plain_reader(reader.cast()) };
        let ts = u8i64_type_support();

        // What rmw_publish_serialized_message sends, what rmw_take receives.
        let mut taken = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while taken.is_none() && std::time::Instant::now() < deadline {
            let (mut body, mut body_len) = (ptr::null::<u8>(), 0usize);
            assert_eq!(
                unsafe {
                    hdds_rmw_decapsulate_cdr(
                        SERIALIZED.as_ptr(),
                        SERIALIZED.len(),
                        &mut body,
                        &mut body_len,
                    )
                },
                HddsError::HddsOk
            );
            let body = unsafe { slice::from_raw_parts(body, body_len) };
            ctx.publish_writer(writer, &BytePayload::to_write(body.to_vec()))
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            taken = reader_ref.take().unwrap();
        }
        let sample = taken.expect("the serialized publish never reached the reader");
        let mut msg = U8I64 { a: 0, b: 0 };
        let status = unsafe {
            hdds_rmw_deserialize_ros_message(
                ts,
                sample.data.as_ptr(),
                sample.data.len(),
                std::ptr::from_mut(&mut msg).cast(),
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(msg, message(), "serialized publish -> typed take");

        // What rmw_publish sends, what rmw_take_serialized_message returns.
        while reader_ref.take().unwrap().is_some() {}
        let mut taken = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while taken.is_none() && std::time::Instant::now() < deadline {
            ctx.publish_writer(writer, &BytePayload::to_write(typed_body(ts)))
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
            taken = reader_ref.take().unwrap();
        }
        let sample = taken.expect("the typed publish never reached the reader");
        let mut out = [0u8; 64];
        let mut len = 0usize;
        let status = unsafe {
            hdds_rmw_encapsulate_cdr(
                sample.data.as_ptr(),
                sample.data.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut len,
            )
        };
        assert_eq!(status, HddsError::HddsOk);
        assert_eq!(
            &out[..len],
            &SERIALIZED[..],
            "typed publish -> serialized take"
        );

        ctx.destroy_writer_raw(writer).unwrap();
        ctx.destroy_reader_raw(reader).unwrap();
    }
}

/// Walker tests for C++ introspection handles. The C++ runtime is replaced by
/// Rust fakes that implement the same table ABI over Rust-laid-out objects: a
/// `std::string` stand-in with the libstdc++ three-word layout, and vectors
/// with the accessor signatures the generator emits (void resize included).
#[cfg(test)]
mod cpp_layout_tests {
    use super::cpp_runtime::{
        with_test_runtime, HddsRmwCppRuntime, HDDS_RMW_CPP_RUNTIME_ABI_VERSION,
    };
    use super::*;
    use hdds::xtypes::builder::rosidl_runtime_c__message_initialization;
    use hdds::xtypes::builder::rosidl_typesupport_introspection_c__MessageMembers as Members;
    use std::sync::atomic::{AtomicBool, Ordering};

    type Member = rosidl_typesupport_introspection_c__MessageMember;

    /// Layout of `std::string` on the targets this crate builds for: pointer, size, capacity.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FakeString {
        ptr: *mut u8,
        len: usize,
        cap: usize,
    }

    /// Layout of `std::vector<T>`: pointer, size, capacity.
    #[repr(C)]
    struct FakeVec<T> {
        data: *mut T,
        size: usize,
        cap: usize,
    }

    /// Replaces the contents of a fake string with a copy of `len` bytes.
    unsafe fn fake_string_set(s: *mut FakeString, data: *const u8, len: usize) -> bool {
        let buf = libc::malloc(len + 1).cast::<u8>();
        if buf.is_null() {
            return false;
        }
        if len > 0 {
            ptr::copy_nonoverlapping(data, buf, len);
        }
        *buf.add(len) = 0;
        if !(*s).ptr.is_null() {
            libc::free((*s).ptr.cast());
        }
        (*s).ptr = buf;
        (*s).len = len;
        (*s).cap = len;
        true
    }

    /// Bytes of a fake string.
    unsafe fn fake_string_bytes<'a>(s: &FakeString) -> &'a [u8] {
        if s.ptr.is_null() {
            &[]
        } else {
            slice::from_raw_parts(s.ptr, s.len)
        }
    }

    /// Resizes a fake vector to `size`, zero-filling new elements (the generated
    /// `resize_function` returns void; the runtime wraps it).
    unsafe fn fake_vec_resize<T>(v: *mut FakeVec<T>, size: usize) {
        let bytes = size.max(1) * std::mem::size_of::<T>();
        let data = libc::realloc((*v).data.cast(), bytes).cast::<T>();
        assert!(!data.is_null());
        if size > (*v).size {
            ptr::write_bytes(data.add((*v).size), 0, size - (*v).size);
        }
        (*v).data = data;
        (*v).size = size;
        (*v).cap = size;
    }

    // ---- table entries (the table ABI, implemented over the fakes above)

    unsafe extern "C" fn ok_sequence_resize(
        resize: *const c_void,
        field: *mut c_void,
        size: usize,
    ) -> bool {
        let f =
            std::mem::transmute::<*const c_void, unsafe extern "C" fn(*mut c_void, usize)>(resize);
        f(field, size);
        true
    }

    unsafe extern "C" fn ok_member_assign(
        assign: *const c_void,
        field: *mut c_void,
        index: usize,
        value: *const c_void,
    ) -> bool {
        let f = std::mem::transmute::<
            *const c_void,
            unsafe extern "C" fn(*mut c_void, usize, *const c_void),
        >(assign);
        f(field, index, value);
        true
    }

    unsafe extern "C" fn ok_member_fetch(
        fetch: *const c_void,
        field: *const c_void,
        index: usize,
        value: *mut c_void,
    ) -> bool {
        let f = std::mem::transmute::<
            *const c_void,
            unsafe extern "C" fn(*const c_void, usize, *mut c_void),
        >(fetch);
        f(field, index, value);
        true
    }

    unsafe extern "C" fn ok_string_read(
        string: *const c_void,
        data: *mut *const c_char,
        len: *mut usize,
    ) -> bool {
        let s = &*string.cast::<FakeString>();
        *data = s.ptr.cast();
        *len = s.len;
        true
    }

    unsafe extern "C" fn ok_string_assign(
        string: *mut c_void,
        data: *const c_char,
        len: usize,
    ) -> bool {
        fake_string_set(string.cast(), data.cast(), len)
    }

    /// Layout of `std::u16string` on the same targets: pointer, size, capacity.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FakeU16String {
        ptr: *mut u16,
        len: usize,
        cap: usize,
    }

    unsafe extern "C" fn ok_u16string_read(
        string: *const c_void,
        data: *mut *const u16,
        len: *mut usize,
    ) -> bool {
        let s = &*string.cast::<FakeU16String>();
        *data = s.ptr;
        *len = s.len;
        true
    }

    unsafe extern "C" fn ok_u16string_assign(
        string: *mut c_void,
        data: *const u16,
        len: usize,
    ) -> bool {
        let s = string.cast::<FakeU16String>();
        let buf = libc::malloc((len + 1) * 2).cast::<u16>();
        if buf.is_null() {
            return false;
        }
        if len > 0 {
            ptr::copy_nonoverlapping(data, buf, len);
        }
        *buf.add(len) = 0;
        if !(*s).ptr.is_null() {
            libc::free((*s).ptr.cast());
        }
        (*s).ptr = buf;
        (*s).len = len;
        (*s).cap = len;
        true
    }

    unsafe extern "C" fn failing_sequence_resize(
        _: *const c_void,
        _: *mut c_void,
        _: usize,
    ) -> bool {
        false
    }

    unsafe extern "C" fn failing_string_assign(_: *mut c_void, _: *const c_char, _: usize) -> bool {
        false
    }

    /// The table every fake-backed test installs.
    static OK_TABLE: HddsRmwCppRuntime = HddsRmwCppRuntime {
        abi_version: HDDS_RMW_CPP_RUNTIME_ABI_VERSION,
        sequence_resize: ok_sequence_resize,
        member_assign: ok_member_assign,
        member_fetch: ok_member_fetch,
        string_read: ok_string_read,
        string_assign: ok_string_assign,
        u16string_read: ok_u16string_read,
        u16string_assign: ok_u16string_assign,
    };

    /// The same table with the two allocating entries refusing.
    static FAILING_TABLE: HddsRmwCppRuntime = HddsRmwCppRuntime {
        abi_version: HDDS_RMW_CPP_RUNTIME_ABI_VERSION,
        sequence_resize: failing_sequence_resize,
        member_assign: ok_member_assign,
        member_fetch: ok_member_fetch,
        string_read: ok_string_read,
        string_assign: failing_string_assign,
        u16string_read: ok_u16string_read,
        u16string_assign: ok_u16string_assign,
    };

    // ---- element accessors, as the C++ generator emits them

    unsafe extern "C" fn u32_size(field: *const c_void) -> usize {
        (*field.cast::<FakeVec<u32>>()).size
    }
    unsafe extern "C" fn u32_get_const(field: *const c_void, index: usize) -> *const c_void {
        (*field.cast::<FakeVec<u32>>()).data.add(index).cast()
    }
    unsafe extern "C" fn u32_get(field: *mut c_void, index: usize) -> *mut c_void {
        (*field.cast::<FakeVec<u32>>()).data.add(index).cast()
    }
    unsafe extern "C" fn u32_resize(field: *mut c_void, size: usize) {
        fake_vec_resize(field.cast::<FakeVec<u32>>(), size);
    }

    unsafe extern "C" fn bool_size(field: *const c_void) -> usize {
        (*field.cast::<FakeVec<bool>>()).size
    }
    unsafe extern "C" fn bool_fetch(field: *const c_void, index: usize, value: *mut c_void) {
        *value.cast::<bool>() = *(*field.cast::<FakeVec<bool>>()).data.add(index);
    }
    unsafe extern "C" fn bool_assign(field: *mut c_void, index: usize, value: *const c_void) {
        *(*field.cast::<FakeVec<bool>>()).data.add(index) = *value.cast::<bool>();
    }
    unsafe extern "C" fn bool_resize(field: *mut c_void, size: usize) {
        fake_vec_resize(field.cast::<FakeVec<bool>>(), size);
    }

    unsafe extern "C" fn str_size(field: *const c_void) -> usize {
        (*field.cast::<FakeVec<FakeString>>()).size
    }
    unsafe extern "C" fn str_get_const(field: *const c_void, index: usize) -> *const c_void {
        (*field.cast::<FakeVec<FakeString>>())
            .data
            .add(index)
            .cast()
    }
    unsafe extern "C" fn str_get(field: *mut c_void, index: usize) -> *mut c_void {
        (*field.cast::<FakeVec<FakeString>>())
            .data
            .add(index)
            .cast()
    }
    unsafe extern "C" fn str_resize(field: *mut c_void, size: usize) {
        fake_vec_resize(field.cast::<FakeVec<FakeString>>(), size);
    }

    /// Set when a zero-index element accessor is asked for an empty sequence.
    static ZERO_INDEX_ON_EMPTY: AtomicBool = AtomicBool::new(false);
    unsafe extern "C" fn guarded_get_const(field: *const c_void, index: usize) -> *const c_void {
        let v = &*field.cast::<FakeVec<u32>>();
        if v.size == 0 && index == 0 {
            ZERO_INDEX_ON_EMPTY.store(true, Ordering::SeqCst);
            return ptr::null();
        }
        v.data.add(index).cast()
    }

    // ---- fixtures

    unsafe extern "C" fn no_init(
        _msg: *mut c_void,
        _init: rosidl_runtime_c__message_initialization,
    ) {
    }
    unsafe extern "C" fn no_fini(_msg: *mut c_void) {}

    /// A type support handle of `identifier` over a leaked member table.
    fn type_support(
        identifier: &'static CStr,
        name: &'static CStr,
        members: &'static [Member],
        size: usize,
    ) -> *const rosidl_message_type_support_t {
        let table: &'static Members = Box::leak(Box::new(Members {
            message_namespace_: c"test".as_ptr(),
            message_name_: name.as_ptr(),
            member_count_: u32::try_from(members.len()).unwrap(),
            size_of_: size,
            members_: members.as_ptr(),
            init_function: Some(no_init),
            fini_function: Some(no_fini),
        }));
        Box::leak(Box::new(rosidl_message_type_support_t {
            typesupport_identifier: identifier.as_ptr(),
            data: std::ptr::from_ref(table).cast::<c_void>(),
            func: None,
        }))
    }

    fn cpp(
        name: &'static CStr,
        members: &'static [Member],
        size: usize,
    ) -> *const rosidl_message_type_support_t {
        type_support(c"rosidl_typesupport_introspection_cpp", name, members, size)
    }

    fn c_ts(
        name: &'static CStr,
        members: &'static [Member],
        size: usize,
    ) -> *const rosidl_message_type_support_t {
        type_support(c"rosidl_typesupport_introspection_c", name, members, size)
    }

    /// `struct CppText { std::string text; }`
    #[repr(C)]
    struct CppText {
        text: FakeString,
    }

    /// `struct CText { rosidl_runtime_c__String text; }`
    #[repr(C)]
    struct CText {
        text: rosidl_runtime_c__String,
    }

    fn cpp_text_ts() -> *const rosidl_message_type_support_t {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_STRING,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        cpp(c"CppText", &MEMBERS, std::mem::size_of::<CppText>())
    }

    /// Encodes `value` as its CDR bytes through the walker.
    fn encode(
        ts: *const rosidl_message_type_support_t,
        value: *const c_void,
    ) -> Result<Vec<u8>, ApiError> {
        serialize_from_ros(ts, value).map(|p| p.data)
    }

    fn decode(
        ts: *const rosidl_message_type_support_t,
        bytes: &[u8],
        out: *mut c_void,
    ) -> Result<(), ApiError> {
        deserialize_into_ros(ts, bytes, out)
    }

    fn cpp_string(text: &FakeString) -> Vec<u8> {
        unsafe { fake_string_bytes(text) }.to_vec()
    }

    // ---- tests

    #[test]
    fn cpp_string_bytes_equal_c_string_bytes() {
        const C_MEMBERS: [Member; 1] = [Member {
            type_id_: ROS_TYPE_STRING,
            ..Member {
                name_: c"text".as_ptr(),
                type_id_: 0,
                string_upper_bound_: 0,
                members_: ptr::null(),
                is_array_: false,
                array_size_: 0,
                is_upper_bound_: false,
                offset_: 0,
                default_value_: ptr::null(),
                size_function: None,
                get_const_function: None,
                get_function: None,
                fetch_function: None,
                assign_function: None,
                resize_function: None,
            }
        }];
        let mut bytes_text = *b"abc\0";
        let c_message = CText {
            text: rosidl_runtime_c__String {
                data: bytes_text.as_mut_ptr().cast(),
                size: 3,
                capacity: 4,
            },
        };
        let mut storage = *b"abc";
        let cpp_message = CppText {
            text: FakeString {
                ptr: storage.as_mut_ptr(),
                len: 3,
                cap: 3,
            },
        };
        let c_bytes = encode(
            c_ts(c"CText", &C_MEMBERS, std::mem::size_of::<CText>()),
            ptr::from_ref(&c_message).cast(),
        )
        .unwrap();
        let cpp_bytes = with_test_runtime(Some(&OK_TABLE), || {
            encode(cpp_text_ts(), ptr::from_ref(&cpp_message).cast())
        })
        .unwrap();
        assert_eq!(c_bytes, vec![4, 0, 0, 0, b'a', b'b', b'c', 0]);
        assert_eq!(cpp_bytes, c_bytes);
    }

    #[test]
    fn cpp_string_deserialize_calls_table() {
        let mut message = CppText {
            text: FakeString {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        let bytes = [4, 0, 0, 0, b'x', b'y', b'z', 0];
        with_test_runtime(Some(&OK_TABLE), || {
            decode(cpp_text_ts(), &bytes, ptr::from_mut(&mut message).cast())
        })
        .unwrap();
        assert_eq!(cpp_string(&message.text), b"xyz");
    }

    #[test]
    fn cpp_refused_without_table_and_message_untouched() {
        let mut message = CppText {
            text: FakeString {
                ptr: ptr::null_mut(),
                len: 0xAB,
                cap: 0xAB,
            },
        };
        let before = (message.text.len, message.text.cap);
        let bytes = [4, 0, 0, 0, b'x', b'y', b'z', 0];
        let result = with_test_runtime(None, || {
            decode(cpp_text_ts(), &bytes, ptr::from_mut(&mut message).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));
        assert_eq!((message.text.len, message.text.cap), before);
        let serialized = with_test_runtime(None, || {
            encode(cpp_text_ts(), ptr::from_ref(&message).cast())
        });
        assert!(matches!(serialized, Err(ApiError::Unsupported)));
    }

    #[test]
    fn cpp_outer_identifier_refused() {
        let outer = type_support(c"rosidl_typesupport_cpp", c"CppText", &[], 0);
        let message = CppText {
            text: FakeString {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        // The identifier refusal reaches the walker as a rosidl error, which maps
        // to the serialization error class (the publisher then reports it).
        let result = with_test_runtime(Some(&OK_TABLE), || {
            encode(outer, ptr::from_ref(&message).cast())
        });
        assert!(matches!(result, Err(ApiError::SerializationError)));
    }

    #[test]
    fn cpp_unsupported_type_id_refused() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"value".as_ptr(),
            type_id_: 19,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let ts = cpp(c"Odd", &MEMBERS, 8);
        let message = [0u8; 8];
        let result = with_test_runtime(Some(&OK_TABLE), || encode(ts, message.as_ptr().cast()));
        assert!(matches!(result, Err(ApiError::Unsupported)));
    }

    #[test]
    fn cpp_bounds_are_enforced_both_ways() {
        // string bound
        const BOUNDED: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_STRING,
            string_upper_bound_: 2,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let ts = cpp(c"Bounded", &BOUNDED, std::mem::size_of::<CppText>());
        let mut storage = *b"abc";
        let message = CppText {
            text: FakeString {
                ptr: storage.as_mut_ptr(),
                len: 3,
                cap: 3,
            },
        };
        let result = with_test_runtime(Some(&OK_TABLE), || {
            encode(ts, ptr::from_ref(&message).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));

        // sequence bound, serialize side
        const SEQ: [Member; 1] = [Member {
            is_array_: true,
            array_size_: 2,
            is_upper_bound_: true,
            size_function: Some(u32_size),
            get_const_function: Some(u32_get_const),
            get_function: Some(u32_get),
            resize_function: None,
            ..Member {
                name_: c"values".as_ptr(),
                type_id_: ROS_TYPE_UINT32,
                string_upper_bound_: 0,
                members_: ptr::null(),
                is_array_: false,
                array_size_: 0,
                is_upper_bound_: false,
                offset_: 0,
                default_value_: ptr::null(),
                size_function: None,
                get_const_function: None,
                get_function: None,
                fetch_function: None,
                assign_function: None,
                resize_function: None,
            }
        }];
        let seq_ts = cpp(c"Seq", &SEQ, std::mem::size_of::<FakeVec<u32>>());
        let mut elements = [1u32, 2, 3];
        let seq = FakeVec {
            data: elements.as_mut_ptr(),
            size: 3,
            cap: 3,
        };
        let result = with_test_runtime(Some(&OK_TABLE), || {
            encode(seq_ts, ptr::from_ref(&seq).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));

        // sequence bound, deserialize side
        let mut out = FakeVec::<u32> {
            data: ptr::null_mut(),
            size: 0,
            cap: 0,
        };
        let bytes = [3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
        let result = with_test_runtime(Some(&OK_TABLE), || {
            decode(seq_ts, &bytes, ptr::from_mut(&mut out).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));
    }

    #[test]
    fn cpp_allocation_failure_is_an_error() {
        let mut message = CppText {
            text: FakeString {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        let bytes = [4, 0, 0, 0, b'x', b'y', b'z', 0];
        let result = with_test_runtime(Some(&FAILING_TABLE), || {
            decode(cpp_text_ts(), &bytes, ptr::from_mut(&mut message).cast())
        });
        assert!(matches!(result, Err(ApiError::SerializationError)));
    }

    #[test]
    fn cpp_resize_is_called_with_the_void_abi() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"values".as_ptr(),
            type_id_: ROS_TYPE_UINT32,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: true,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: Some(u32_size),
            get_const_function: Some(u32_get_const),
            get_function: Some(u32_get),
            fetch_function: None,
            assign_function: Some(assign_not_used),
            resize_function: None,
        }];
        // The resize entry is set below with the void fn; a `None` here would
        // hide the path under test.
        let mut members = MEMBERS;
        members[0].resize_function = Some(unsafe {
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, usize),
                unsafe extern "C" fn(*mut c_void, usize) -> bool,
            >(u32_resize)
        });
        let ts = cpp(
            c"Values",
            Box::leak(Box::new(members)),
            std::mem::size_of::<FakeVec<u32>>(),
        );
        let bytes = [3, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0];
        let mut out = FakeVec::<u32> {
            data: ptr::null_mut(),
            size: 0,
            cap: 0,
        };
        with_test_runtime(Some(&OK_TABLE), || {
            decode(ts, &bytes, ptr::from_mut(&mut out).cast())
        })
        .unwrap();
        let values = unsafe { slice::from_raw_parts(out.data, out.size) };
        assert_eq!(values, &[1, 2, 3]);
    }

    unsafe extern "C" fn assign_not_used(_: *mut c_void, _: usize, _: *const c_void) {}

    #[test]
    fn cpp_vector_bool_round_trips_through_fetch_and_assign() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"flags".as_ptr(),
            type_id_: ROS_TYPE_BOOLEAN,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: true,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: Some(bool_size),
            get_const_function: None,
            get_function: None,
            fetch_function: Some(bool_fetch),
            assign_function: Some(bool_assign),
            resize_function: None,
        }];
        let mut members = MEMBERS;
        members[0].resize_function = Some(unsafe {
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, usize),
                unsafe extern "C" fn(*mut c_void, usize) -> bool,
            >(bool_resize)
        });
        let ts = cpp(
            c"Flags",
            Box::leak(Box::new(members)),
            std::mem::size_of::<FakeVec<bool>>(),
        );
        let mut bits = [true, false, true];
        let source = FakeVec {
            data: bits.as_mut_ptr(),
            size: 3,
            cap: 3,
        };
        let bytes = with_test_runtime(Some(&OK_TABLE), || {
            encode(ts, ptr::from_ref(&source).cast())
        })
        .unwrap();
        assert_eq!(bytes, vec![3, 0, 0, 0, 1, 0, 1]);
        let mut out = FakeVec::<bool> {
            data: ptr::null_mut(),
            size: 0,
            cap: 0,
        };
        with_test_runtime(Some(&OK_TABLE), || {
            decode(ts, &bytes, ptr::from_mut(&mut out).cast())
        })
        .unwrap();
        assert_eq!(
            unsafe { slice::from_raw_parts(out.data, out.size) },
            &[true, false, true]
        );
    }

    #[test]
    fn cpp_sequence_of_strings_round_trips() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"topics".as_ptr(),
            type_id_: ROS_TYPE_STRING,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: true,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: Some(str_size),
            get_const_function: Some(str_get_const),
            get_function: Some(str_get),
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let mut members = MEMBERS;
        members[0].resize_function = Some(unsafe {
            std::mem::transmute::<
                unsafe extern "C" fn(*mut c_void, usize),
                unsafe extern "C" fn(*mut c_void, usize) -> bool,
            >(str_resize)
        });
        let ts = cpp(
            c"Topics",
            Box::leak(Box::new(members)),
            std::mem::size_of::<FakeVec<FakeString>>(),
        );
        let mut first = *b"ab";
        let mut second = *b"c";
        let mut elements = [
            FakeString {
                ptr: first.as_mut_ptr(),
                len: 2,
                cap: 2,
            },
            FakeString {
                ptr: second.as_mut_ptr(),
                len: 1,
                cap: 1,
            },
        ];
        let source = FakeVec {
            data: elements.as_mut_ptr(),
            size: 2,
            cap: 2,
        };
        let bytes = with_test_runtime(Some(&OK_TABLE), || {
            encode(ts, ptr::from_ref(&source).cast())
        })
        .unwrap();
        let mut out = FakeVec::<FakeString> {
            data: ptr::null_mut(),
            size: 0,
            cap: 0,
        };
        with_test_runtime(Some(&OK_TABLE), || {
            decode(ts, &bytes, ptr::from_mut(&mut out).cast())
        })
        .unwrap();
        let back = unsafe { slice::from_raw_parts(out.data, out.size) };
        assert_eq!(back.len(), 2);
        assert_eq!(cpp_string(&back[0]), b"ab");
        assert_eq!(cpp_string(&back[1]), b"c");
    }

    #[test]
    fn cpp_empty_sequence_never_asks_for_index_zero() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"values".as_ptr(),
            type_id_: ROS_TYPE_UINT32,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: true,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: Some(u32_size),
            get_const_function: Some(guarded_get_const),
            get_function: Some(u32_get),
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let ts = cpp(c"Empty", &MEMBERS, std::mem::size_of::<FakeVec<u32>>());
        let empty = FakeVec::<u32> {
            data: ptr::null_mut(),
            size: 0,
            cap: 0,
        };
        ZERO_INDEX_ON_EMPTY.store(false, Ordering::SeqCst);
        let bytes = with_test_runtime(Some(&OK_TABLE), || encode(ts, ptr::from_ref(&empty).cast()))
            .unwrap();
        assert_eq!(bytes, vec![0, 0, 0, 0]);
        assert!(!ZERO_INDEX_ON_EMPTY.load(Ordering::SeqCst));
    }

    #[test]
    fn cpp_mixed_flavour_is_refused() {
        const C_INNER: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_STRING,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let c_inner = c_ts(c"CInner", &C_INNER, std::mem::size_of::<CText>());
        const OUTER_MEMBERS: [Member; 1] = [Member {
            name_: c"inner".as_ptr(),
            type_id_: ROS_TYPE_MESSAGE,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let mut members = OUTER_MEMBERS;
        members[0].members_ = c_inner;
        let outer = cpp(
            c"Outer",
            Box::leak(Box::new(members)),
            std::mem::size_of::<CText>(),
        );
        let message = CText {
            text: rosidl_runtime_c__String {
                data: ptr::null_mut(),
                size: 0,
                capacity: 0,
            },
        };
        let result = with_test_runtime(Some(&OK_TABLE), || {
            encode(outer, ptr::from_ref(&message).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));
    }

    #[test]
    fn cpp_nested_message_inherits_the_flavour() {
        const OUTER_MEMBERS: [Member; 1] = [Member {
            name_: c"inner".as_ptr(),
            type_id_: ROS_TYPE_MESSAGE,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let mut members = OUTER_MEMBERS;
        members[0].members_ = cpp_text_ts();
        let outer = cpp(
            c"Outer",
            Box::leak(Box::new(members)),
            std::mem::size_of::<CppText>(),
        );
        let mut storage = *b"abc";
        let message = CppText {
            text: FakeString {
                ptr: storage.as_mut_ptr(),
                len: 3,
                cap: 3,
            },
        };
        let bytes = with_test_runtime(Some(&OK_TABLE), || {
            encode(outer, ptr::from_ref(&message).cast())
        })
        .unwrap();
        assert_eq!(bytes, vec![4, 0, 0, 0, b'a', b'b', b'c', 0]);
    }

    #[test]
    fn cpp_fixed_array_without_accessor_is_refused() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"values".as_ptr(),
            type_id_: ROS_TYPE_UINT32,
            string_upper_bound_: 0,
            members_: ptr::null(),
            is_array_: true,
            array_size_: 2,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let ts = cpp(c"Array", &MEMBERS, 8);
        let message = [1u8, 0, 0, 0, 2, 0, 0, 0];
        let result = with_test_runtime(Some(&OK_TABLE), || encode(ts, message.as_ptr().cast()));
        assert!(matches!(result, Err(ApiError::Unsupported)));
    }

    /// `struct CppWide { std::u16string text; }`
    #[repr(C)]
    struct CppWide {
        text: FakeU16String,
    }

    /// `struct CWide { rosidl_runtime_c__U16String text; }`
    #[repr(C)]
    struct CWide {
        text: rosidl_runtime_c__U16String,
    }

    #[test]
    fn cpp_wstring_bytes_equal_c_wstring_bytes_at_and_over_the_bound() {
        const C_MEMBERS: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_WSTRING,
            string_upper_bound_: 3,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        const CPP_MEMBERS: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_WSTRING,
            string_upper_bound_: 3,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let c_ts = c_ts(c"CWide", &C_MEMBERS, std::mem::size_of::<CWide>());
        let cpp_ts = cpp(c"CppWide", &CPP_MEMBERS, std::mem::size_of::<CppWide>());

        // At the bound: three units, the same bytes from both runtimes.
        let mut c_units: [u16; 3] = [u16::from(b'a'), u16::from(b'b'), u16::from(b'c')];
        let c_message = CWide {
            text: rosidl_runtime_c__U16String {
                data: c_units.as_mut_ptr(),
                size: 3,
                capacity: 3,
            },
        };
        let mut cpp_units: [u16; 3] = c_units;
        let cpp_message = CppWide {
            text: FakeU16String {
                ptr: cpp_units.as_mut_ptr(),
                len: 3,
                cap: 3,
            },
        };
        let c_bytes = encode(c_ts, ptr::from_ref(&c_message).cast()).unwrap();
        let cpp_bytes = with_test_runtime(Some(&OK_TABLE), || {
            encode(cpp_ts, ptr::from_ref(&cpp_message).cast())
        })
        .unwrap();
        assert_eq!(c_bytes, vec![4, 0, 0, 0, b'a', 0, b'b', 0, b'c', 0, 0, 0]);
        assert_eq!(cpp_bytes, c_bytes);

        // Over the bound: four units, refused by both runtimes with nothing written.
        let mut over_c: [u16; 4] = [
            u16::from(b'a'),
            u16::from(b'b'),
            u16::from(b'c'),
            u16::from(b'd'),
        ];
        let c_over = CWide {
            text: rosidl_runtime_c__U16String {
                data: over_c.as_mut_ptr(),
                size: 4,
                capacity: 4,
            },
        };
        let mut over_cpp: [u16; 4] = over_c;
        let cpp_over = CppWide {
            text: FakeU16String {
                ptr: over_cpp.as_mut_ptr(),
                len: 4,
                cap: 4,
            },
        };
        assert!(matches!(
            encode(c_ts, ptr::from_ref(&c_over).cast()),
            Err(ApiError::Unsupported)
        ));
        let refused = with_test_runtime(Some(&OK_TABLE), || {
            encode(cpp_ts, ptr::from_ref(&cpp_over).cast())
        });
        assert!(matches!(refused, Err(ApiError::Unsupported)));
    }

    #[test]
    fn cpp_wstring_round_trips_and_refuses_over_the_bound() {
        const MEMBERS: [Member; 1] = [Member {
            name_: c"text".as_ptr(),
            type_id_: ROS_TYPE_WSTRING,
            string_upper_bound_: 3,
            members_: ptr::null(),
            is_array_: false,
            array_size_: 0,
            is_upper_bound_: false,
            offset_: 0,
            default_value_: ptr::null(),
            size_function: None,
            get_const_function: None,
            get_function: None,
            fetch_function: None,
            assign_function: None,
            resize_function: None,
        }];
        let ts = cpp(c"CppWide", &MEMBERS, std::mem::size_of::<CppWide>());
        let bytes = [4, 0, 0, 0, b'x', 0, b'y', 0, b'z', 0, 0, 0];
        let mut out = CppWide {
            text: FakeU16String {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        with_test_runtime(Some(&OK_TABLE), || {
            decode(ts, &bytes, ptr::from_mut(&mut out).cast())
        })
        .unwrap();
        let units = unsafe { slice::from_raw_parts(out.text.ptr, out.text.len) };
        assert_eq!(units, &[u16::from(b'x'), u16::from(b'y'), u16::from(b'z')]);

        // Four characters on the wire against a bound of three: refused, nothing assigned.
        let over = [5, 0, 0, 0, b'w', 0, b'x', 0, b'y', 0, b'z', 0, 0, 0];
        let mut untouched = CppWide {
            text: FakeU16String {
                ptr: ptr::null_mut(),
                len: 0,
                cap: 0,
            },
        };
        let result = with_test_runtime(Some(&OK_TABLE), || {
            decode(ts, &over, ptr::from_mut(&mut untouched).cast())
        });
        assert!(matches!(result, Err(ApiError::Unsupported)));
        assert!(untouched.text.ptr.is_null());
    }
}
