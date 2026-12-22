// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! WebSocket protocol messages for DDS bridge.
//!
//! JSON-based protocol for browser <-> DDS communication.

use serde::{Deserialize, Serialize};

/// Client -> Server messages
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Subscribe to a topic
    Subscribe {
        topic: String,
        #[serde(default)]
        qos: Option<QosConfig>,
    },

    /// Unsubscribe from a topic
    Unsubscribe { topic: String },

    /// Publish data to a topic
    Publish {
        topic: String,
        data: serde_json::Value,
    },

    /// List available topics
    ListTopics,

    /// Ping (keepalive)
    Ping {
        #[serde(default)]
        id: Option<u64>,
    },
}

/// Server -> Client messages
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// Subscription confirmed
    Subscribed {
        topic: String,
        subscription_id: String,
    },

    /// Unsubscription confirmed
    Unsubscribed { topic: String },

    /// Data received from topic
    Data {
        topic: String,
        subscription_id: String,
        sample: serde_json::Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        info: Option<SampleInfo>,
    },

    /// Publish confirmed
    Published { topic: String, sequence: u64 },

    /// Topic list
    Topics { topics: Vec<TopicInfo> },

    /// Pong response
    Pong {
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
    },

    /// Error occurred
    Error {
        code: ErrorCode,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        topic: Option<String>,
    },

    /// Welcome message on connection
    Welcome { version: String, domain: u32 },
}

/// Sample metadata
#[derive(Debug, Clone, Serialize)]
pub struct SampleInfo {
    /// Source timestamp (milliseconds since epoch)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_timestamp_ms: Option<u64>,

    /// Reception timestamp (milliseconds since epoch)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reception_timestamp_ms: Option<u64>,

    /// Sample sequence number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,

    /// Writer GUID (hex string)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writer_guid: Option<String>,
}

/// Topic information
#[derive(Debug, Clone, Serialize)]
pub struct TopicInfo {
    pub name: String,
    pub type_name: String,
    pub subscribers: u32,
    pub publishers: u32,
}

/// Simplified QoS configuration for web clients.
///
/// A subset of the DDS policies, kept to the ones a subscriber can act on:
/// RELIABILITY and DURABILITY are request/offered policies, so they decide
/// whether the reader matches a writer at all and whether it gets history.
/// HISTORY bounds what a late match can still deliver.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    /// Reliability: "reliable" or "best_effort"
    #[serde(default)]
    pub reliability: Option<String>,

    /// Durability: "volatile", "transient_local", "transient" or "persistent"
    #[serde(default)]
    pub durability: Option<String>,

    /// History depth, i.e. KEEP_LAST with this many samples
    #[serde(default)]
    pub history_depth: Option<u32>,
}

/// Largest history a client may ask the bridge's reader to keep.
///
/// A reader queue deeper than this cannot reach the browser anyway: the
/// per-topic fan-out channel holds 256 samples, past which a slow client is
/// told it lagged. The cap exists so one request cannot size a queue in the
/// billions, not because 1000 is a meaningful DDS limit.
const MAX_HISTORY_DEPTH: u32 = 1000;

impl QosConfig {
    /// Translate into a DDS QoS, or explain why the request is not valid.
    ///
    /// An unparseable value is an error rather than a silently ignored
    /// field: a client that misspells a policy must learn that its request
    /// did not take effect, otherwise it reads defaults as its own choice.
    ///
    /// KEEP_ALL is deliberately not offered. An unbounded reader queue
    /// behind a fixed-size browser fan-out channel turns writer history
    /// into bridge memory growth, with the samples dropped further down
    /// the chain anyway.
    pub fn to_dds(&self) -> Result<hdds::QoS, String> {
        let mut qos = match self.reliability.as_deref() {
            None => hdds::QoS::default(),
            Some("best_effort") => hdds::QoS::best_effort(),
            Some("reliable") => hdds::QoS::reliable(),
            Some(other) => {
                return Err(format!(
                    "unknown reliability '{other}': expected 'reliable' or 'best_effort'"
                ))
            }
        };

        qos = match self.durability.as_deref() {
            None => qos,
            Some("volatile") => qos.volatile(),
            Some("transient_local") => qos.transient_local(),
            Some("transient") => qos.transient(),
            Some("persistent") => qos.persistent(),
            Some(other) => {
                return Err(format!(
                    "unknown durability '{other}': expected 'volatile', \
                     'transient_local', 'transient' or 'persistent'"
                ))
            }
        };

        if let Some(depth) = self.history_depth {
            if depth == 0 || depth > MAX_HISTORY_DEPTH {
                return Err(format!(
                    "history_depth must be between 1 and {MAX_HISTORY_DEPTH}"
                ));
            }
            qos = qos.keep_last(depth);
        }

        Ok(qos)
    }
}

/// Error codes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(dead_code)] // Some variants reserved for future use
pub enum ErrorCode {
    /// Invalid message format
    InvalidMessage,
    /// Topic not found
    TopicNotFound,
    /// Already subscribed to topic
    AlreadySubscribed,
    /// Not subscribed to topic
    NotSubscribed,
    /// Publish failed
    PublishFailed,
    /// The requested QoS could not be parsed
    InvalidQos,
    /// Samples were dropped between the bridge and this client
    SamplesLost,
    /// The bridge runs read-only: publishing is refused
    ReadOnly,
    /// The topic is not in the bridge's allowed topic list
    TopicNotAllowed,
    /// Internal error
    InternalError,
    /// Rate limit exceeded
    RateLimited,
}

impl ServerMessage {
    /// Create a welcome message
    pub fn welcome(domain: u32) -> Self {
        Self::Welcome {
            version: env!("CARGO_PKG_VERSION").to_string(),
            domain,
        }
    }

    /// Create an error message
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
            topic: None,
        }
    }

    /// Create a topic-specific error message
    pub fn topic_error(
        code: ErrorCode,
        message: impl Into<String>,
        topic: impl Into<String>,
    ) -> Self {
        Self::Error {
            code,
            message: message.into(),
            topic: Some(topic.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_subscribe() {
        let json = r#"{"type": "subscribe", "topic": "temperature"}"#;
        let msg: ClientMessage = serde_json::from_str(json).unwrap();
        match msg {
            ClientMessage::Subscribe { topic, qos } => {
                assert_eq!(topic, "temperature");
                assert!(qos.is_none());
            }
            _ => panic!("Expected Subscribe"),
        }
    }

    #[test]
    fn parse_subscribe_carries_the_requested_qos() {
        let json = r#"{"type": "subscribe", "topic": "t",
                       "qos": {"reliability": "reliable",
                               "durability": "transient_local",
                               "history_depth": 50}}"#;
        let msg: ClientMessage = serde_json::from_str(json).unwrap();
        match msg {
            ClientMessage::Subscribe { qos, .. } => {
                let qos = qos.expect("qos must survive parsing");
                assert_eq!(qos.reliability.as_deref(), Some("reliable"));
                assert_eq!(qos.durability.as_deref(), Some("transient_local"));
                assert_eq!(qos.history_depth, Some(50));
            }
            _ => panic!("Expected Subscribe"),
        }
    }

    /// A misspelled policy name must be refused, not dropped: the whole
    /// point of the field is that the client learns what it actually got.
    #[test]
    fn a_misspelled_qos_field_is_refused() {
        let json = r#"{"type": "subscribe", "topic": "t",
                       "qos": {"durabilty": "transient_local"}}"#;
        assert!(serde_json::from_str::<ClientMessage>(json).is_err());
    }

    #[test]
    fn qos_maps_onto_the_dds_policies() {
        let qos = QosConfig {
            reliability: Some("reliable".into()),
            durability: Some("transient_local".into()),
            history_depth: Some(7),
        }
        .to_dds()
        .expect("a valid request must convert");
        assert_eq!(qos.reliability, hdds::qos::Reliability::Reliable);
        assert_eq!(qos.durability, hdds::qos::Durability::TransientLocal);
        assert_eq!(qos.history, hdds::qos::History::KeepLast(7));
    }

    /// An empty request must leave the bridge on the DDS defaults, so that
    /// sending `"qos": {}` is not a silent behaviour change.
    #[test]
    fn an_empty_qos_request_is_the_default_profile() {
        let mapped = QosConfig::default().to_dds().expect("empty is valid");
        let default = hdds::QoS::default();
        assert_eq!(mapped.reliability, default.reliability);
        assert_eq!(mapped.durability, default.durability);
        assert_eq!(mapped.history, default.history);
        assert_eq!(mapped.data_representation, default.data_representation);
    }

    #[test]
    fn unknown_policy_values_are_rejected() {
        for bad in [
            QosConfig {
                reliability: Some("RELIABLE".into()),
                ..Default::default()
            },
            QosConfig {
                durability: Some("transientlocal".into()),
                ..Default::default()
            },
            QosConfig {
                history_depth: Some(0),
                ..Default::default()
            },
        ] {
            assert!(
                bad.to_dds().is_err(),
                "must be refused rather than ignored: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_publish() {
        let json = r#"{"type": "publish", "topic": "commands", "data": {"action": "start"}}"#;
        let msg: ClientMessage = serde_json::from_str(json).unwrap();
        match msg {
            ClientMessage::Publish { topic, data } => {
                assert_eq!(topic, "commands");
                assert_eq!(data["action"], "start");
            }
            _ => panic!("Expected Publish"),
        }
    }

    #[test]
    fn serialize_data_message() {
        let msg = ServerMessage::Data {
            topic: "temperature".into(),
            subscription_id: "sub_123".into(),
            sample: serde_json::json!({"value": 23.5}),
            info: Some(SampleInfo {
                source_timestamp_ms: Some(1704567890123),
                reception_timestamp_ms: None,
                sequence: Some(42),
                writer_guid: None,
            }),
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("temperature"));
        assert!(json.contains("23.5"));
    }
}
