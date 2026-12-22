// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! DDS Bridge - Connects WebSocket clients to DDS topics.
//!
//! Manages a DomainParticipant and creates dynamic readers/writers
//! for topics requested by WebSocket clients.

use crate::protocol::{QosConfig, SampleInfo, TopicInfo};
use dashmap::DashMap;
use hdds::dds::{Participant, RawDataReader, RawDataWriter, TransportMode};
use hdds::dynamic::json::{cdr_to_json_dynamic_with_version, raw_cdr_to_json};
use hdds::dynamic::TypeDescriptor;
use hdds::DiscoveredEndpointKind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::{broadcast, Mutex};
use tracing::{debug, info, warn};

/// A sample received from DDS
#[derive(Debug, Clone)]
pub struct BridgeSample {
    pub topic: String,
    pub data: serde_json::Value,
    pub info: Option<SampleInfo>,
}

/// The QoS policies a client may ask for, in a form that can key a map.
///
/// Built from the RESOLVED `hdds::QoS`, not from the request, so that an
/// absent field and an explicitly-stated default land on the same reader.
/// The core policy enums do not derive `Hash`; the mapping below is
/// exhaustive on purpose, so a new policy variant has to be given a key
/// here instead of silently collapsing onto an existing one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct QosKey {
    reliable: bool,
    durability: DurabilityKey,
    history: HistoryKey,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum DurabilityKey {
    Volatile,
    TransientLocal,
    Transient,
    Persistent,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum HistoryKey {
    KeepAll,
    KeepLast(u32),
}

impl QosKey {
    fn of(qos: &hdds::QoS) -> Self {
        Self {
            reliable: match qos.reliability {
                hdds::qos::Reliability::BestEffort => false,
                hdds::qos::Reliability::Reliable => true,
            },
            durability: match qos.durability {
                hdds::qos::Durability::Volatile => DurabilityKey::Volatile,
                hdds::qos::Durability::TransientLocal => DurabilityKey::TransientLocal,
                hdds::qos::Durability::Transient => DurabilityKey::Transient,
                hdds::qos::Durability::Persistent => DurabilityKey::Persistent,
            },
            history: match qos.history {
                hdds::qos::History::KeepAll => HistoryKey::KeepAll,
                hdds::qos::History::KeepLast(depth) => HistoryKey::KeepLast(depth),
            },
        }
    }

    /// Whether a reader with this QoS may be shared between sessions.
    ///
    /// A VOLATILE reader may: all a session gets from one is the live flow,
    /// which a broadcast fan-out delivers to everyone. A durable one may
    /// not. Durability is honoured once, when the reader matches a writer,
    /// and `tokio::broadcast` replays nothing to a later receiver -- so a
    /// second session would need the bridge to replay the history itself.
    /// It cannot: a `RawSample` carries no instance identity, only bytes,
    /// timestamps, a sequence number and a writer GUID, so a bridge-side
    /// buffer could only replay "the last N samples, instances mixed",
    /// which is not a keyed topic's history. Its own reader lets DDS do
    /// that replay correctly, one sample per instance.
    fn shares_a_reader(&self) -> bool {
        matches!(self.durability, DurabilityKey::Volatile)
    }
}

/// Identifies one bridge-side reader.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct SubscriptionKey {
    topic: String,
    qos: QosKey,
    /// `0` for a reader sessions share; a unique id for one they must not,
    /// which keeps it out of the lookup path without a second map.
    exclusive: u64,
}

/// Active subscription state
struct Subscription {
    /// Kept alive for proper shutdown (reader dropped = DDS reader unregistered).
    _reader: Arc<RawDataReader>,
    sender: broadcast::Sender<BridgeSample>,
    /// TypeDescriptor for dynamic CDR decoding (discovered via XTypes)
    /// Stored here to keep the Arc alive for the subscription's lifetime.
    _type_descriptor: Option<Arc<TypeDescriptor>>,
}

/// DDS Bridge - manages participant and topic subscriptions
pub struct DdsBridge {
    domain_id: u32,
    participant: Arc<Participant>,
    /// Active subscriptions, keyed by topic AND requested QoS: two sessions
    /// asking for different policies get different DDS readers, which is how
    /// DDS itself models them. Wrapped in `Arc` so the per-reader task can
    /// self-remove its entry on exit (when the last WebSocket client for
    /// that key goes away, see `reader_task`'s grace-period exit).
    subscriptions: Arc<DashMap<SubscriptionKey, Subscription>>,
    /// Writers for publishing: topic_name -> RawDataWriter (wrapped in Mutex for thread safety)
    writers: DashMap<String, Arc<Mutex<RawDataWriter>>>,
    /// Sequence counter for published messages
    publish_seq: AtomicU64,
    /// Hands out the id that keeps an unshared reader out of the lookup path.
    exclusive_seq: AtomicU64,
}

/// Use the same dependency-aware path for initial and late subscriptions.
fn resolve_topic_descriptor(
    participant: &Participant,
    topic_name: &str,
) -> Option<Arc<TypeDescriptor>> {
    let endpoints = participant.discover_endpoints().ok()?;
    for endpoint in endpoints {
        if endpoint.topic_name == topic_name && endpoint.kind == DiscoveredEndpointKind::Writer {
            match participant.resolve_type_descriptor(&endpoint.endpoint_guid) {
                Ok(Some(descriptor)) => return Some(descriptor),
                Ok(None) => {}
                Err(error) => debug!("Cannot resolve layout for '{}': {}", topic_name, error),
            }
        }
    }
    None
}

/// True when an announced type name is a real DDS type, not the raw
/// placeholder and not an empty name.
fn is_real_type_name(type_name: &str) -> bool {
    !type_name.is_empty() && type_name != hdds::PLACEHOLDER_TYPE_NAME
}

/// Period after which the core re-sends a type request (`GETTYPES_REQUEST_TIMEOUT`
/// in the core type lookup handler). Mirrored here because the core constant is
/// private.
const TYPE_REQUEST_RETRY: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a reader holds its samples while a typed layout stays pending.
/// Twice the request retry period: a request lost on its first attempt gets
/// its retry before the reader gives up and decodes raw.
const TYPE_WAIT_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(TYPE_REQUEST_RETRY.as_secs() * 2);

/// Lookup and poll cadence while a typed layout is pending.
const TYPE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Lookup cadence otherwise: no typed layout pending, or the wait deadline passed.
const TYPE_LOOKUP_IDLE: std::time::Duration = std::time::Duration::from_millis(250);

/// What a reader does with the samples it sees on one tick.
#[derive(Debug, PartialEq, Eq)]
enum SampleAction {
    Take,
    Hold,
}

/// Outcome of one layout lookup for a topic.
enum LayoutLookup<T> {
    Resolved(T),
    /// A real type is announced and the core answered "not yet".
    Pending,
    /// No real type to wait for, or every lookup failed for good.
    Unavailable,
}

/// Decide what a reader does with its samples on one tick. Samples of a typed
/// topic cannot be decoded without the layout, so while the layout is pending
/// they stay in the reader cache; past the deadline they are decoded raw.
fn sample_action(decoded: bool, layout_pending: bool, waited: std::time::Duration) -> SampleAction {
    if decoded || !layout_pending || waited >= TYPE_WAIT_DEADLINE {
        SampleAction::Take
    } else {
        SampleAction::Hold
    }
}

/// Lookup cadence: tight while a typed layout is pending, relaxed otherwise, so
/// a topic whose layout never resolves does not keep the lookup at poll speed.
fn lookup_interval(layout_pending: bool, waited: std::time::Duration) -> std::time::Duration {
    if layout_pending && waited < TYPE_WAIT_DEADLINE {
        TYPE_RETRY_INTERVAL
    } else {
        TYPE_LOOKUP_IDLE
    }
}

/// Resolve the layout of a topic's real-typed writers. `Pending` means the core
/// answered "not yet" for at least one of them; a failure is not a reason to
/// wait, so it yields `Unavailable` unless another writer is still pending.
fn resolve_topic_layout(
    participant: &Participant,
    topic_name: &str,
) -> LayoutLookup<Arc<TypeDescriptor>> {
    let Ok(endpoints) = participant.discover_endpoints() else {
        return LayoutLookup::Unavailable;
    };
    let mut pending = false;
    for endpoint in endpoints {
        if endpoint.topic_name != topic_name || endpoint.kind != DiscoveredEndpointKind::Writer {
            continue;
        }
        let typed = is_real_type_name(&endpoint.type_name);
        match participant.resolve_type_descriptor(&endpoint.endpoint_guid) {
            Ok(Some(descriptor)) => return LayoutLookup::Resolved(descriptor),
            Ok(None) => pending |= typed,
            Err(error) => debug!("Cannot resolve layout for '{}': {}", topic_name, error),
        }
    }
    if pending {
        LayoutLookup::Pending
    } else {
        LayoutLookup::Unavailable
    }
}

impl DdsBridge {
    /// Create a new DDS bridge
    pub async fn new(
        domain_id: u32,
        name: &str,
        transport: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let transport_mode = match transport {
            "udp" | "multicast" => TransportMode::UdpMulticast,
            "intra" | "intraprocess" => TransportMode::IntraProcess,
            other => {
                warn!("Unknown transport '{}', defaulting to UDP multicast", other);
                TransportMode::UdpMulticast
            }
        };

        info!(
            "Creating DDS participant '{}' on domain {} with {:?} transport",
            name, domain_id, transport_mode
        );

        let participant = Participant::builder(name)
            .domain_id(domain_id)
            .with_transport(transport_mode)
            .build()?;

        Ok(Self {
            domain_id,
            participant,
            subscriptions: Arc::new(DashMap::new()),
            writers: DashMap::new(),
            publish_seq: AtomicU64::new(0),
            exclusive_seq: AtomicU64::new(1),
        })
    }

    /// Get domain ID
    pub fn domain_id(&self) -> u32 {
        self.domain_id
    }

    /// Subscribe to a topic, returns a receiver for samples
    pub async fn subscribe(
        &self,
        topic_name: &str,
        qos: Option<&QosConfig>,
    ) -> Result<broadcast::Receiver<BridgeSample>, Box<dyn std::error::Error + Send + Sync>> {
        let requested = match qos {
            Some(config) => config.to_dds()?,
            None => hdds::QoS::default(),
        };
        let qos_key = QosKey::of(&requested);
        let key = SubscriptionKey {
            topic: topic_name.to_string(),
            qos: qos_key,
            exclusive: if qos_key.shares_a_reader() {
                0
            } else {
                self.exclusive_seq.fetch_add(1, Ordering::Relaxed)
            },
        };

        // Fast path: an existing subscription for this key -- just hand out
        // another broadcast::Receiver. No DashMap::entry() here to avoid
        // contending the shard lock with concurrent subscribe() calls. An
        // unshared key never hits this, since its id is fresh.
        if let Some(sub) = self.subscriptions.get(&key) {
            debug!("Reusing existing subscription for topic '{}'", topic_name);
            return Ok(sub.sender.subscribe());
        }

        // Slow path: no entry yet. Use `entry()` so the check-then-insert is
        // atomic across concurrent subscribe() calls for the *same* key.
        // Without this, two near-simultaneous subscribers both saw the
        // vacant state, both called `create_raw_reader`, both inserted, and
        // one winner's subscription was silently overwritten -- leaving an
        // orphan DDS reader attached to the participant.
        match self.subscriptions.entry(key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(e) => {
                debug!(
                    "Another task created subscription for '{}' between our get() and entry() -- reusing",
                    topic_name
                );
                Ok(e.get().sender.subscribe())
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                info!("Creating subscription for topic '{}'", topic_name);

                // Try to discover TypeObject for this topic (XTypes dynamic
                // decoding). Safe to do under the entry lock -- it's a read
                // against the participant's discovery cache, not an
                // await-point.
                let type_descriptor = self.discover_type_descriptor(topic_name);
                if type_descriptor.is_some() {
                    info!(
                        "Discovered TypeObject for '{}' - enabling dynamic CDR decoding",
                        topic_name
                    );
                } else {
                    debug!(
                        "No TypeObject found for '{}' - using fallback decoding",
                        topic_name
                    );
                }

                // Create DDS raw reader with the QoS the client asked for.
                // `None` here would be `unwrap_or_default()` inside the core,
                // so an absent request and a default one are the same reader.
                let reader = self
                    .participant
                    .create_raw_reader(topic_name, Some(requested))?;
                let reader = Arc::new(reader);

                // Create broadcast channel for this topic
                let (tx, rx) = broadcast::channel(256);

                // Insert; the returned RefMut drops at statement end, releasing
                // the shard lock before we spawn.
                v.insert(Subscription {
                    _reader: reader.clone(),
                    sender: tx.clone(),
                    _type_descriptor: type_descriptor.clone(),
                });

                // Spawn task to read from DDS and forward to broadcast.
                // The task is passed an Arc clone of the subscriptions map so
                // it can remove its own entry when the last receiver goes
                // away -- this avoids the "zombie reader_task" leak where
                // unsubscribed topics kept a DDS reader + a tokio task
                // running for the life of the process.
                let tx_clone = tx;
                let reader_clone = reader;
                let desc_clone = type_descriptor;
                let participant_clone = self.participant.clone();
                let subs_clone = Arc::clone(&self.subscriptions);

                tokio::spawn(async move {
                    Self::reader_task(
                        key,
                        reader_clone,
                        tx_clone,
                        desc_clone,
                        participant_clone,
                        subs_clone,
                    )
                    .await;
                });

                Ok(rx)
            }
        }
    }

    /// Try to discover TypeObject for a topic and convert to TypeDescriptor
    fn discover_type_descriptor(&self, topic_name: &str) -> Option<Arc<TypeDescriptor>> {
        resolve_topic_descriptor(&self.participant, topic_name)
    }

    /// Reader task - reads from DDS and forwards to broadcast channel.
    ///
    /// If `type_descriptor` is `None` on startup (TypeObject not yet discovered),
    /// the task retries discovery on each poll until successful.
    ///
    /// # Lifecycle
    ///
    /// The task exits when the last WebSocket client has disconnected from
    /// this topic for `RECEIVER_GRACE_TICKS` consecutive iterations (~300 ms
    /// of idle). On exit it removes its own entry from `subscriptions`, so
    /// a future `subscribe(topic)` call re-creates a fresh reader rather than
    /// reusing a closed sender. The grace window tolerates brief reconnects
    /// and per-client task-spawn delays.
    async fn reader_task(
        key: SubscriptionKey,
        reader: Arc<RawDataReader>,
        tx: broadcast::Sender<BridgeSample>,
        initial_descriptor: Option<Arc<TypeDescriptor>>,
        participant: Arc<Participant>,
        subscriptions: Arc<DashMap<SubscriptionKey, Subscription>>,
    ) {
        /// Number of consecutive idle ticks with zero broadcast receivers
        /// before the task self-terminates. Deliberately counted in ticks,
        /// not wall-clock: depending on the adaptive sleep cadence below,
        /// 30 ticks maps to ~300 ms when hot or ~3 s when cold. Both are
        /// reasonable grace windows and neither blocks shutdown.
        const RECEIVER_GRACE_TICKS: u32 = 30;
        /// Consecutive empty polls before we back off to the slow cadence.
        const IDLE_BACKOFF_TICKS: u32 = 5;
        /// Fast poll interval while samples are flowing.
        const ACTIVE_POLL_MS: u64 = 10;
        /// Slow poll interval when no data has arrived for a while -- keeps
        /// CPU cost low on ARM / embedded hosts where 100 wakeups/s-per-topic
        /// adds up (7 topics x 100 Hz = 700 wakeups/s).
        const IDLE_POLL_MS: u64 = 100;

        let topic_name = key.topic.clone();
        info!(
            "Reader for '{}' started (qos: {:?}, dynamic decoding: {})",
            topic_name,
            key.qos,
            initial_descriptor.is_some()
        );

        let mut type_descriptor = initial_descriptor;
        let mut next_type_lookup = tokio::time::Instant::now();
        let mut idle_ticks: u32 = 0;
        let mut empty_poll_ticks: u32 = 0;
        // Set while the topic announces a real type and its layout is still
        // unresolved: samples are held from this instant.
        let mut typed_since: Option<tokio::time::Instant> = None;
        let mut warned_raw_fallback = false;

        loop {
            // Self-terminate when no WebSocket clients have been listening
            // for RECEIVER_GRACE_TICKS consecutive iterations. This replaces
            // the previous forever-loop which kept the DDS reader (and this
            // task) alive for the lifetime of the process even after every
            // client had disconnected.
            if tx.receiver_count() == 0 {
                idle_ticks = idle_ticks.saturating_add(1);
                if idle_ticks >= RECEIVER_GRACE_TICKS {
                    info!(
                        "Reader for '{}' idle {} ticks, self-terminating and removing subscription",
                        topic_name, idle_ticks
                    );
                    // Drop our entry so the next subscribe() creates a fresh
                    // reader+sender pair rather than handing out a closed one.
                    subscriptions.remove(&key);
                    break;
                }
            } else {
                idle_ticks = 0;
            }

            // Retry the complete dependency closure, not just the root.
            if type_descriptor.is_none() && tokio::time::Instant::now() >= next_type_lookup {
                next_type_lookup = Self::retry_type_lookup(
                    &participant,
                    &topic_name,
                    &mut type_descriptor,
                    &mut typed_since,
                );
            }

            // Hold the samples of a typed topic while its layout is pending;
            // past the deadline, decode them raw, with one warning.
            let now = tokio::time::Instant::now();
            let waited =
                typed_since.map_or(std::time::Duration::ZERO, |since| now.duration_since(since));
            if typed_since.is_some() && !warned_raw_fallback && waited >= TYPE_WAIT_DEADLINE {
                warn!(
                    "Topic '{}' announces a type but its layout did not resolve within {:?}; \
                     decoding its samples as raw CDR from now on",
                    topic_name, TYPE_WAIT_DEADLINE
                );
                warned_raw_fallback = true;
            }
            if sample_action(type_descriptor.is_some(), typed_since.is_some(), waited)
                == SampleAction::Hold
            {
                tokio::time::sleep(TYPE_RETRY_INTERVAL).await;
                continue;
            }

            // Poll for data
            let samples_in_batch =
                Self::drain_samples(&reader, &topic_name, type_descriptor.as_ref(), &tx);

            // Adaptive poll cadence: 10 ms while data is flowing (keep
            // WebSocket-visible latency sharp), 100 ms once the topic has
            // been quiet for IDLE_BACKOFF_TICKS ticks (cuts wakeups/s by
            // 10x per topic on idle workloads, which dominates the CPU
            // budget on embedded hosts).
            if samples_in_batch > 0 {
                empty_poll_ticks = 0;
            } else {
                empty_poll_ticks = empty_poll_ticks.saturating_add(1);
            }
            let sleep_ms = if empty_poll_ticks < IDLE_BACKOFF_TICKS {
                ACTIVE_POLL_MS
            } else {
                IDLE_POLL_MS
            };
            tokio::time::sleep(tokio::time::Duration::from_millis(sleep_ms)).await;
        }
    }

    /// One layout-discovery attempt for a topic still lacking a decoder.
    /// Updates the descriptor and the pending-since instant, and returns the
    /// instant of the next attempt.
    fn retry_type_lookup(
        participant: &Participant,
        topic_name: &str,
        type_descriptor: &mut Option<Arc<TypeDescriptor>>,
        typed_since: &mut Option<tokio::time::Instant>,
    ) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        match resolve_topic_layout(participant, topic_name) {
            LayoutLookup::Resolved(descriptor) => {
                info!(
                    "Resolved complete layout for '{}' - enabling dynamic CDR decoding",
                    topic_name
                );
                *type_descriptor = Some(descriptor);
                *typed_since = None;
            }
            LayoutLookup::Pending => {
                if typed_since.is_none() {
                    *typed_since = Some(now);
                }
            }
            LayoutLookup::Unavailable => *typed_since = None,
        }
        let waited =
            typed_since.map_or(std::time::Duration::ZERO, |since| now.duration_since(since));
        now + lookup_interval(typed_since.is_some(), waited)
    }

    /// Take every pending sample from the reader, decode it and broadcast it.
    /// Returns the number of samples taken.
    fn drain_samples(
        reader: &RawDataReader,
        topic_name: &str,
        type_descriptor: Option<&Arc<TypeDescriptor>>,
        tx: &broadcast::Sender<BridgeSample>,
    ) -> usize {
        let mut samples_in_batch = 0usize;
        match reader.try_take_raw_with_encoding() {
            Ok(samples) => {
                for (raw_sample, cdr_version) in samples {
                    samples_in_batch += 1;
                    // Convert raw CDR to JSON
                    let json_value = if let Some(desc) = type_descriptor {
                        // Use XTypes dynamic decoding
                        cdr_to_json_dynamic_with_version(&raw_sample.payload, desc, cdr_version)
                    } else {
                        // Fallback to basic decoding
                        raw_cdr_to_json(&raw_sample.payload)
                    };

                    let sample = BridgeSample {
                        topic: topic_name.to_owned(),
                        data: json_value,
                        info: Some(SampleInfo {
                            source_timestamp_ms: system_time_to_ms(raw_sample.source_timestamp),
                            reception_timestamp_ms: system_time_to_ms(
                                raw_sample.reception_timestamp,
                            ),
                            sequence: raw_sample.sequence_number,
                            writer_guid: Some(format!("{:?}", raw_sample.writer_guid)),
                        }),
                    };

                    // Send to all WebSocket clients (ignore if no receivers)
                    let _ = tx.send(sample);
                }
            }
            Err(e) => {
                warn!("Read error on '{}': {}", topic_name, e);
            }
        }
        samples_in_batch
    }

    /// Warn once, when a topic's writer is created, if discovery already shows
    /// a real type on that topic: raw publishes cannot satisfy such a reader.
    fn warn_if_topic_is_typed(&self, topic_name: &str) {
        let Ok(endpoints) = self.participant.discover_endpoints() else {
            return;
        };
        // Every endpoint, not one per topic: discover_topics() reports the
        // first writer's type, so a placeholder writer would hide a typed reader.
        let typed = endpoints
            .iter()
            .filter(|endpoint| endpoint.topic_name == topic_name)
            .find(|endpoint| is_real_type_name(&endpoint.type_name));
        if let Some(endpoint) = typed {
            warn!(
                "Topic '{}' announces type '{}': this bridge publishes a single CDR string, \
                 so unless that type is a single string its readers cannot decode the \
                 sample; send the CDR bytes in '_raw' instead",
                topic_name, endpoint.type_name
            );
        }
    }

    /// Publish data to a topic
    pub async fn publish(
        &self,
        topic_name: &str,
        data: serde_json::Value,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        // Get or create writer
        let writer = if let Some(w) = self.writers.get(topic_name) {
            w.clone()
        } else {
            info!("Creating writer for topic '{}'", topic_name);
            // json_to_raw_cdr RE-ENCODES from scratch (it does not pass
            // through opaque captured bytes), so this writer must offer
            // the representation that encoder actually implements rather
            // than whatever an unset DATA_REPRESENTATION happens to
            // resolve to. json_to_raw_cdr only ever emits a single
            // top-level string member (len:u32 + bytes + NUL): XCDR1 and
            // XCDR2 encode that identically, so the choice carries no
            // observable difference today, but leaving it to the
            // implicit default (which happens to also be XCDR1, since
            // RawBytes::encodes_xcdr1_natively() is true) is exactly the
            // "label whatever we were given" pattern item 6 fixed
            // elsewhere. Pin it explicitly: XCDR1, matching what a
            // default-QoS writer of a plain derived type (e.g. a
            // std_msgs::String-shaped struct) offers elsewhere in HDDS,
            // so a peer expecting that convention is not surprised.
            let qos = hdds::QoS::default().data_representation_xcdr1();
            let writer = self.participant.create_raw_writer(topic_name, Some(qos))?;
            self.warn_if_topic_is_typed(topic_name);
            let writer = Arc::new(Mutex::new(writer));
            self.writers.insert(topic_name.to_string(), writer.clone());
            writer
        };

        // Convert JSON to CDR bytes
        let cdr_bytes = json_to_raw_cdr(&data)?;

        // Publish (lock the writer)
        {
            let writer_guard = writer.lock().await;
            writer_guard.write_raw(&cdr_bytes)?;
        }

        let seq = self.publish_seq.fetch_add(1, Ordering::Relaxed);
        debug!("Published to '{}' (seq={})", topic_name, seq);

        Ok(seq)
    }

    /// List discovered topics
    pub fn list_topics(&self) -> Vec<TopicInfo> {
        match self.participant.discover_topics() {
            Ok(topics) => topics
                .into_iter()
                .map(|t| TopicInfo {
                    name: t.name,
                    type_name: t.type_name,
                    subscribers: t.subscriber_count as u32,
                    publishers: t.publisher_count as u32,
                })
                .collect(),
            Err(e) => {
                warn!("Failed to discover topics: {}", e);
                Vec::new()
            }
        }
    }
}

/// Convert JSON to raw CDR bytes
///
/// Simple conversion for demo purposes.
fn json_to_raw_cdr(
    value: &serde_json::Value,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    // If the value has a "data" field (ROS2 std_msgs/String style)
    if let Some(data) = value.get("data") {
        if let Some(s) = data.as_str() {
            // Encode as ROS2 string: 4-byte length + string + null terminator
            let bytes = s.as_bytes();
            let len = (bytes.len() + 1) as u32; // +1 for null terminator
            let mut cdr = Vec::with_capacity(4 + bytes.len() + 1);
            cdr.extend_from_slice(&len.to_le_bytes());
            cdr.extend_from_slice(bytes);
            cdr.push(0); // null terminator
            return Ok(cdr);
        }
    }

    // If there's a _raw field with base64, decode it
    if let Some(raw) = value.get("_raw") {
        if let Some(b64) = raw.as_str() {
            return base64_decode(b64);
        }
    }

    // Fallback: serialize JSON as string
    let json_str = serde_json::to_string(value)?;
    let bytes = json_str.as_bytes();
    let len = (bytes.len() + 1) as u32;
    let mut cdr = Vec::with_capacity(4 + bytes.len() + 1);
    cdr.extend_from_slice(&len.to_le_bytes());
    cdr.extend_from_slice(bytes);
    cdr.push(0);
    Ok(cdr)
}

/// Convert SystemTime to milliseconds since epoch
fn system_time_to_ms(time: SystemTime) -> Option<u64> {
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

/// Decode standard base64 with padding into the original bytes.
///
/// Returns `Err` on any byte outside the ASCII base64 alphabet, rather than
/// folding it into the output (the `-1` sentinel was cast to `u8 = 255` and
/// fed into arithmetic).
fn base64_decode(input: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    const DECODE: [i8; 128] = [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1,
        -1, 63, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 4,
        5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1,
        -1, -1, -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45,
        46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
    ];

    // Validated lookup: byte must be ASCII (< 128) AND the table entry must
    // be non-negative (a real base64 char). `=` padding is stripped earlier.
    fn lookup(byte: u8, decode: &[i8; 128]) -> Result<u8, String> {
        if byte >= 128 {
            return Err(format!("non-ASCII byte 0x{byte:02x} in base64 input"));
        }
        let v = decode[byte as usize];
        u8::try_from(v).map_err(|_| format!("invalid base64 char 0x{byte:02x}"))
    }

    let input = input.trim_end_matches('=');
    let mut result = Vec::with_capacity((input.len() * 3) / 4);

    let chars: Vec<u8> = input.bytes().collect();
    for chunk in chars.chunks(4) {
        if chunk.len() < 2 {
            break;
        }

        let b0 = lookup(chunk[0], &DECODE)?;
        let b1 = lookup(chunk[1], &DECODE)?;
        result.push((b0 << 2) | (b1 >> 4));

        if chunk.len() > 2 && chunk[2] != b'=' {
            let b2 = lookup(chunk[2], &DECODE)?;
            result.push((b1 << 4) | (b2 >> 2));

            if chunk.len() > 3 && chunk[3] != b'=' {
                let b3 = lookup(chunk[3], &DECODE)?;
                result.push((b2 << 6) | b3);
            }
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Only the tests encode; importing it at module scope leaves it unused in a
    // non-test build, which `-D warnings` refuses.
    use hdds::dynamic::json::base64_encode;

    #[test]
    fn test_base64_roundtrip() {
        let data = b"Hello, DDS!";
        let encoded = base64_encode(data);
        let decoded = base64_decode(&encoded).unwrap();
        assert_eq!(data.as_slice(), decoded.as_slice());
    }

    #[test]
    fn test_ros2_string_encoding() {
        let json = serde_json::json!({"data": "Hello"});
        let cdr = json_to_raw_cdr(&json).unwrap();

        // Should be: 6 (length with null) + "Hello" + null
        assert_eq!(cdr.len(), 4 + 5 + 1);
        assert_eq!(&cdr[0..4], &6u32.to_le_bytes());
        assert_eq!(&cdr[4..9], b"Hello");
        assert_eq!(cdr[9], 0);
    }

    #[test]
    fn test_ros2_string_decoding() {
        // ROS2 std_msgs/String: length + "test" + null
        let cdr = [5, 0, 0, 0, b't', b'e', b's', b't', 0];
        let json = raw_cdr_to_json(&cdr);

        assert_eq!(json["data"], "test");
    }

    /// Non-ASCII bytes in base64 input previously panicked via
    /// `DECODE[byte as usize]` on an array of only 128 entries. The
    /// validated lookup now returns Err instead.
    #[test]
    fn test_base64_decode_rejects_non_ascii() {
        // "cafe" with a U+00E9 on the end -- it encodes to 0xC3 0xA9,
        // and both bytes are >= 128
        let input = "caf\u{00e9}";
        let err = base64_decode(input).expect_err("non-ASCII must error, not panic");
        let msg = err.to_string();
        assert!(
            msg.contains("non-ASCII"),
            "error should mention non-ASCII, got: {msg}"
        );
    }

    /// ASCII characters that aren't part of the base64 alphabet (the
    /// `-1` sentinel entries in DECODE) previously cast to 255 and silently
    /// produced garbage output. They now return Err.
    #[test]
    fn test_base64_decode_rejects_invalid_ascii() {
        // '!' (0x21) is ASCII but not a base64 char
        let err = base64_decode("!A==").expect_err("invalid char must error");
        let msg = err.to_string();
        assert!(
            msg.contains("invalid base64 char"),
            "error should mention invalid base64, got: {msg}"
        );
    }

    /// Empty input must decode to empty output without panicking.
    #[test]
    fn test_base64_decode_empty() {
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(base64_decode("====").unwrap(), Vec::<u8>::new());
    }

    /// Full ASCII-alphabet roundtrip to make sure the validated path still
    /// accepts every legitimate base64 character.
    #[test]
    fn test_base64_all_chars_roundtrip() {
        // Data that exercises every 6-bit slot of the base64 alphabet.
        let data: Vec<u8> = (0u8..=255u8).collect();
        let encoded = base64_encode(&data);
        let decoded = base64_decode(&encoded).expect("must roundtrip");
        assert_eq!(data, decoded);
    }

    #[test]
    fn test_reader_holds_samples_only_while_a_typed_layout_is_pending() {
        use std::time::Duration;
        let just_before = TYPE_WAIT_DEADLINE - Duration::from_millis(1);
        // Decoded: take.
        assert_eq!(
            sample_action(true, true, Duration::ZERO),
            SampleAction::Take
        );
        // Nothing pending (untyped topic, or no lookup can succeed): take at once, raw.
        assert_eq!(
            sample_action(false, false, Duration::ZERO),
            SampleAction::Take
        );
        // Pending: hold, early on and just before the deadline.
        assert_eq!(
            sample_action(false, true, Duration::ZERO),
            SampleAction::Hold
        );
        assert_eq!(sample_action(false, true, just_before), SampleAction::Hold);
        // Pending past the deadline: raw fallback.
        assert_eq!(
            sample_action(false, true, TYPE_WAIT_DEADLINE),
            SampleAction::Take
        );
    }

    #[test]
    fn test_lookup_cadence_tightens_while_pending_and_relaxes_after_the_deadline() {
        use std::time::Duration;
        let just_before = TYPE_WAIT_DEADLINE - Duration::from_millis(1);
        assert_eq!(lookup_interval(true, Duration::ZERO), TYPE_RETRY_INTERVAL);
        assert_eq!(lookup_interval(true, just_before), TYPE_RETRY_INTERVAL);
        assert_eq!(lookup_interval(true, TYPE_WAIT_DEADLINE), TYPE_LOOKUP_IDLE);
        assert_eq!(lookup_interval(false, Duration::ZERO), TYPE_LOOKUP_IDLE);
    }

    #[test]
    fn test_wait_deadline_outlasts_one_type_request_retry() {
        // Strictly longer than the retry period, with room for the retry itself.
        assert!(TYPE_WAIT_DEADLINE > TYPE_REQUEST_RETRY);
        assert!(TYPE_WAIT_DEADLINE >= TYPE_REQUEST_RETRY * 2);
    }

    #[test]
    fn test_publish_warns_only_for_a_real_type_name() {
        assert!(!is_real_type_name(""));
        assert!(!is_real_type_name(hdds::PLACEHOLDER_TYPE_NAME));
        assert!(is_real_type_name("std_msgs::msg::String"));
        assert!(is_real_type_name("SensorReading"));
    }

    /// Count what a bridge receiver gets, stopping as soon as `want` samples
    /// have arrived, or when the window closes.
    async fn collect(
        mut rx: broadcast::Receiver<BridgeSample>,
        want: usize,
        window_secs: u64,
    ) -> usize {
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(window_secs);
        let mut seen = 0usize;
        while tokio::time::Instant::now() < deadline && seen < want.max(1) {
            match rx.try_recv() {
                Ok(_) => seen += 1,
                Err(broadcast::error::TryRecvError::Empty) => {
                    tokio::time::sleep(tokio::time::Duration::from_millis(20)).await;
                }
                Err(_) => break,
            }
        }
        seen
    }

    /// A DURABILITY request must be honoured, and honoured for EVERY
    /// session rather than only the one that happened to arrive first.
    ///
    /// The sample is published exactly once, before anything subscribes, so
    /// the only way to see it later is for the bridge reader to really be
    /// TRANSIENT_LOCAL and for the writer to replay it on match. The
    /// VOLATILE leg runs the same setup in reverse: it must receive
    /// nothing. Without it, a pass could just mean "a subscription receives
    /// live traffic", which proves nothing about durability.
    #[tokio::test]
    async fn a_durability_request_is_honoured_for_every_session() {
        let domain = hdds::test_support::domains::unique_domain();
        let domain_id = domain.id();
        std::mem::forget(domain);
        let topic = "ws_qos_transient_local_history";

        let bridge = DdsBridge::new(domain_id, "ws-qos-probe", "udp")
            .await
            .expect("bridge should start");

        let native = hdds::Participant::builder("ws-qos-probe-writer")
            .domain_id(domain_id)
            .with_transport(hdds::TransportMode::UdpMulticast)
            .build()
            .expect("native participant");
        let writer = native
            .create_raw_writer(topic, Some(hdds::QoS::reliable().transient_local()))
            .expect("durable writer");
        writer.write_raw(b"the join event").expect("write");

        let durable = QosConfig {
            reliability: Some("reliable".into()),
            durability: Some("transient_local".into()),
            history_depth: None,
        };

        let first = bridge
            .subscribe(topic, Some(&durable))
            .await
            .expect("first durable subscribe");
        assert_eq!(
            collect(first, 1, 15).await,
            1,
            "a TRANSIENT_LOCAL subscriber must receive history published before it existed"
        );

        let second = bridge
            .subscribe(topic, Some(&durable))
            .await
            .expect("second durable subscribe");
        assert_eq!(
            collect(second, 1, 15).await,
            1,
            "the second session must get that same history, not an empty live stream"
        );

        let volatile = bridge
            .subscribe(topic, None)
            .await
            .expect("volatile subscribe");
        assert_eq!(
            collect(volatile, 1, 3).await,
            0,
            "a VOLATILE subscriber must NOT be given history: this leg proves the test can fail"
        );

        drop(writer);
    }

    /// Real path: `DdsBridge::publish` must create a writer that actually
    /// OFFERS XCDR1 (see the comment at its call site), not leave it to an
    /// implicit default that happens to agree today. Proven the only way
    /// that is provable from outside: a native reader that REQUESTS only
    /// XCDR1 matches and receives the published bytes; a native reader
    /// that requests only XCDR2 never matches at all.
    #[tokio::test]
    async fn publish_creates_a_writer_that_offers_xcdr1() {
        let domain = hdds::test_support::domains::unique_domain();
        let domain_id = domain.id();
        std::mem::forget(domain);
        let topic = "ws_publish_offers_xcdr1";

        let bridge = DdsBridge::new(domain_id, "ws-publish-probe", "udp")
            .await
            .expect("bridge should start");

        let native = hdds::Participant::builder("ws-publish-probe-native")
            .domain_id(domain_id)
            .with_transport(hdds::TransportMode::UdpMulticast)
            .build()
            .expect("native participant");
        let xcdr1_reader = native
            .create_raw_reader_with_type(
                topic,
                "RawBytes",
                Some(hdds::QoS::default().data_representation_xcdr1()),
                None,
                None,
            )
            .expect("xcdr1 reader");
        let xcdr2_reader = native
            .create_raw_reader_with_type(
                topic,
                "RawBytes",
                Some(hdds::QoS::default().data_representation_xcdr2()),
                None,
                None,
            )
            .expect("xcdr2 reader");

        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
        bridge
            .publish(topic, serde_json::json!({"data": "hello"}))
            .await
            .expect("publish");

        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        let mut xcdr1_got = Vec::new();
        while tokio::time::Instant::now() < deadline && xcdr1_got.is_empty() {
            xcdr1_got = xcdr1_reader.try_take_raw().expect("xcdr1 take");
            if xcdr1_got.is_empty() {
                tokio::time::sleep(tokio::time::Duration::from_millis(20)).await;
            }
        }

        assert!(
            !xcdr1_got.is_empty(),
            "an XCDR1-only reader must receive the published sample"
        );
        assert_eq!(
            xcdr1_got[0].payload,
            json_to_raw_cdr(&serde_json::json!({"data": "hello"})).unwrap()
        );

        let xcdr2_got = xcdr2_reader.try_take_raw().expect("xcdr2 take");
        assert!(
            xcdr2_got.is_empty(),
            "an XCDR2-only reader must never match a writer that offers XCDR1: got {xcdr2_got:?}"
        );
    }
}
