// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! WebSocket client session management.
//!
//! Each connected WebSocket client gets a Session that handles:
//! - Message parsing and routing
//! - Subscription management
//! - Data forwarding from DDS to WebSocket

use crate::access::{AccessPolicy, Refusal};
use crate::bridge::DdsBridge;
use crate::protocol::{ClientMessage, ErrorCode, QosConfig, ServerMessage};
use axum::extract::ws::{Message, WebSocket};
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Per-subscription state held by a session.
///
/// Keeps the DDS -> WebSocket forwarding task handle alongside the topic
/// name so that `handle_unsubscribe` can abort the task and drop its
/// broadcast receiver immediately. Dropping the receiver is what lets the
/// bridge's `reader_task` observe `receiver_count == 0` and eventually
/// self-clean its subscription entry (see `bridge.rs::reader_task`).
struct SubscriptionEntry {
    topic: String,
    task: JoinHandle<()>,
}

/// A WebSocket client session
pub struct ClientSession {
    bridge: Arc<DdsBridge>,
    /// Active subscriptions: subscription_id -> entry (topic + forwarding task)
    subscriptions: DashMap<String, SubscriptionEntry>,
    /// Session ID for logging
    session_id: String,
    /// What this client may subscribe to and publish
    policy: Arc<AccessPolicy>,
    /// Set once the first refused publish of this session has been logged
    publish_refusal_logged: AtomicBool,
    /// Set once the first refused subscribe of this session has been logged
    subscribe_refusal_logged: AtomicBool,
}

impl ClientSession {
    /// Create a new client session
    pub fn new(bridge: Arc<DdsBridge>, policy: Arc<AccessPolicy>) -> Self {
        let session_id = Uuid::new_v4().to_string()[..8].to_string();
        info!("[{}] New session created", session_id);

        Self {
            bridge,
            subscriptions: DashMap::new(),
            session_id,
            policy,
            publish_refusal_logged: AtomicBool::new(false),
            subscribe_refusal_logged: AtomicBool::new(false),
        }
    }

    /// Run the session, handling messages until disconnect
    pub async fn run(
        self,
        socket: WebSocket,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (mut ws_tx, mut ws_rx) = socket.split();

        // Send welcome message
        let welcome = ServerMessage::welcome(self.bridge.domain_id());
        let welcome_json = serde_json::to_string(&welcome)?;
        ws_tx.send(Message::Text(welcome_json)).await?;

        // Channel for sending messages to WebSocket
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ServerMessage>(256);

        // Spawn task to forward messages to WebSocket
        let session_id = self.session_id.clone();
        let ws_forward = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                match serde_json::to_string(&msg) {
                    Ok(json) => {
                        if ws_tx.send(Message::Text(json)).await.is_err() {
                            debug!("[{}] WebSocket send failed, closing", session_id);
                            break;
                        }
                    }
                    Err(e) => {
                        error!("[{}] Failed to serialize message: {}", session_id, e);
                    }
                }
            }
        });

        // Handle incoming messages
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Text(text)) => {
                    if let Err(e) = self.handle_message(&text, tx.clone()).await {
                        warn!("[{}] Error handling message: {}", self.session_id, e);
                        let error_msg =
                            ServerMessage::error(ErrorCode::InternalError, e.to_string());
                        let _ = tx.send(error_msg).await;
                    }
                }
                Ok(Message::Close(_)) => {
                    info!("[{}] Client closed connection", self.session_id);
                    break;
                }
                Ok(Message::Ping(_)) => {
                    // Axum handles pong automatically
                }
                Ok(Message::Pong(_)) => {
                    debug!("[{}] Pong received", self.session_id);
                }
                Ok(Message::Binary(_)) => {
                    warn!("[{}] Binary messages not supported", self.session_id);
                }
                Err(e) => {
                    error!("[{}] WebSocket error: {}", self.session_id, e);
                    break;
                }
            }
        }

        // Cleanup: abort the ws_forward task AND every per-subscription
        // forwarding task we spawned. Without this, forwarding tasks would
        // linger after the WebSocket dies until their broadcast channel
        // happened to close, keeping bridge-side receivers alive and
        // blocking the bridge's reader_task grace-period exit.
        ws_forward.abort();
        let sub_count = self.subscriptions.len();
        for entry in self.subscriptions.iter() {
            entry.value().task.abort();
        }
        self.subscriptions.clear();
        info!(
            "[{}] Session ended ({} subscriptions aborted)",
            self.session_id, sub_count
        );

        Ok(())
    }

    /// Handle a single client message
    // @audit-ok: Sequential handler (cyclo 14, cogni 2) - message type dispatch with error handling
    async fn handle_message(
        &self,
        text: &str,
        tx: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let msg: ClientMessage = match serde_json::from_str(text) {
            Ok(m) => m,
            Err(e) => {
                let error =
                    ServerMessage::error(ErrorCode::InvalidMessage, format!("Invalid JSON: {}", e));
                tx.send(error).await?;
                return Ok(());
            }
        };

        debug!("[{}] Received: {:?}", self.session_id, msg);

        match msg {
            ClientMessage::Subscribe { topic, qos } => {
                self.handle_subscribe(&topic, qos.as_ref(), tx).await?;
            }
            ClientMessage::Unsubscribe { topic } => {
                self.handle_unsubscribe(&topic, tx).await?;
            }
            ClientMessage::Publish { topic, data } => {
                self.handle_publish(&topic, data, tx).await?;
            }
            ClientMessage::ListTopics => {
                self.handle_list_topics(tx).await?;
            }
            ClientMessage::Ping { id } => {
                tx.send(ServerMessage::Pong { id }).await?;
            }
        }

        Ok(())
    }

    /// Handle subscribe request
    async fn handle_subscribe(
        &self,
        topic: &str,
        qos: Option<&QosConfig>,
        tx: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let Err(refusal) = self.policy.check_subscribe(topic) {
            return self
                .refuse(
                    &self.subscribe_refusal_logged,
                    "subscribe",
                    topic,
                    refusal,
                    &tx,
                )
                .await;
        }

        // Check if already subscribed
        for entry in self.subscriptions.iter() {
            if entry.value().topic == topic {
                let error = ServerMessage::topic_error(
                    ErrorCode::AlreadySubscribed,
                    "Already subscribed to this topic",
                    topic,
                );
                tx.send(error).await?;
                return Ok(());
            }
        }

        // Refuse a QoS request we cannot honour, before creating anything.
        // A client that asked for a policy it misspelled must hear about it
        // rather than silently receive the defaults.
        if let Some(config) = qos {
            if let Err(reason) = config.to_dds() {
                tx.send(ServerMessage::topic_error(
                    ErrorCode::InvalidQos,
                    reason,
                    topic,
                ))
                .await?;
                return Ok(());
            }
        }

        // Subscribe via bridge
        let mut receiver = self.bridge.subscribe(topic, qos).await?;

        // Generate subscription ID
        let sub_id = format!("sub_{}", &Uuid::new_v4().to_string()[..8]);

        // Send confirmation
        let confirm = ServerMessage::Subscribed {
            topic: topic.to_string(),
            subscription_id: sub_id.clone(),
        };
        tx.send(confirm).await?;

        info!(
            "[{}] Subscribed to '{}' ({})",
            self.session_id, topic, sub_id
        );

        // Spawn task to forward samples.
        //
        // We retain the JoinHandle on the session so `handle_unsubscribe` can
        // abort it synchronously. Aborting drops the broadcast receiver,
        // which lets the bridge's reader_task observe `receiver_count == 0`
        // and eventually self-clean the bridge-side subscription.
        let session_id = self.session_id.clone();
        let topic_name = topic.to_string();
        let sub_id_clone = sub_id.clone();

        let task = tokio::spawn(async move {
            loop {
                match receiver.recv().await {
                    Ok(sample) => {
                        let msg = ServerMessage::Data {
                            topic: sample.topic,
                            subscription_id: sub_id_clone.clone(),
                            sample: sample.data,
                            info: sample.info,
                        };
                        if tx.send(msg).await.is_err() {
                            debug!(
                                "[{}] Client disconnected, stopping subscription",
                                session_id
                            );
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        // Tell the client, do not only log it. DDS honours a
                        // RELIABLE request between the writer and the
                        // bridge, but this fan-out channel is bounded, so a
                        // slow client still loses samples here. Silence
                        // would make RELIABLE a promise the bridge cannot
                        // keep.
                        warn!("[{}] Lagged {} messages on '{}'", session_id, n, topic_name);
                        let lost = ServerMessage::topic_error(
                            ErrorCode::SamplesLost,
                            format!("{n} samples dropped: this client is not keeping up"),
                            topic_name.clone(),
                        );
                        if tx.send(lost).await.is_err() {
                            debug!(
                                "[{}] Client disconnected, stopping subscription",
                                session_id
                            );
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("[{}] Subscription '{}' closed", session_id, topic_name);
                        break;
                    }
                }
            }
        });

        self.subscriptions.insert(
            sub_id.clone(),
            SubscriptionEntry {
                topic: topic.to_string(),
                task,
            },
        );

        Ok(())
    }

    /// Handle unsubscribe request
    ///
    /// Finds the subscription entry for the given topic, aborts the
    /// forwarding task (which drops its broadcast receiver), and removes
    /// the entry from the session map. The bridge-side reader_task detects
    /// the receiver loss via `tx.receiver_count() == 0` on its next tick
    /// and self-cleans after a short grace window.
    async fn handle_unsubscribe(
        &self,
        topic: &str,
        tx: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Collect sub_ids matching this topic. We can't remove inside iter().
        let matching_ids: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|e| e.value().topic == topic)
            .map(|e| e.key().clone())
            .collect();

        let found = !matching_ids.is_empty();
        for sub_id in matching_ids {
            if let Some((_k, entry)) = self.subscriptions.remove(&sub_id) {
                // Aborting the task drops the broadcast receiver it owned.
                entry.task.abort();
            }
        }

        if found {
            let confirm = ServerMessage::Unsubscribed {
                topic: topic.to_string(),
            };
            tx.send(confirm).await?;
            info!("[{}] Unsubscribed from '{}'", self.session_id, topic);
        } else {
            let error = ServerMessage::topic_error(
                ErrorCode::NotSubscribed,
                "Not subscribed to this topic",
                topic,
            );
            tx.send(error).await?;
        }

        Ok(())
    }

    /// Handle publish request
    async fn handle_publish(
        &self,
        topic: &str,
        data: serde_json::Value,
        tx: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let Err(refusal) = self.policy.check_publish(topic) {
            return self
                .refuse(&self.publish_refusal_logged, "publish", topic, refusal, &tx)
                .await;
        }

        match self.bridge.publish(topic, data).await {
            Ok(seq) => {
                let confirm = ServerMessage::Published {
                    topic: topic.to_string(),
                    sequence: seq,
                };
                tx.send(confirm).await?;
                debug!(
                    "[{}] Published to '{}' (seq={})",
                    self.session_id, topic, seq
                );
            }
            Err(e) => {
                let error = ServerMessage::topic_error(
                    ErrorCode::PublishFailed,
                    format!("Publish failed: {}", e),
                    topic,
                );
                tx.send(error).await?;
            }
        }

        Ok(())
    }

    /// Tell the client a request was refused by the access policy.
    ///
    /// The first refusal of each kind in a session is logged at warn level;
    /// later ones only at debug, so a client that keeps retrying cannot flood
    /// the log.
    async fn refuse(
        &self,
        logged: &AtomicBool,
        operation: &str,
        topic: &str,
        refusal: Refusal,
        tx: &tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if logged.swap(true, Ordering::Relaxed) {
            debug!(
                "[{}] Refused {} on '{}': {}",
                self.session_id, operation, topic, refusal.message
            );
        } else {
            warn!(
                "[{}] Refused {} on '{}': {} (further refusals of this kind in this session are logged at debug level)",
                self.session_id, operation, topic, refusal.message
            );
        }
        tx.send(ServerMessage::topic_error(
            refusal.code,
            refusal.message,
            topic,
        ))
        .await?;
        Ok(())
    }

    /// Handle list topics request
    async fn handle_list_topics(
        &self,
        tx: tokio::sync::mpsc::Sender<ServerMessage>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let topics: Vec<_> = self
            .bridge
            .list_topics()
            .into_iter()
            .filter(|t| self.policy.allows_topic(&t.name))
            .collect();

        let msg = ServerMessage::Topics { topics };
        tx.send(msg).await?;

        debug!("[{}] Listed topics", self.session_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Duration, Instant};

    /// A bridge on a domain of its own, so that tests never see each other.
    async fn bridge(name: &str) -> (Arc<DdsBridge>, u32) {
        let domain = hdds::test_support::domains::unique_domain();
        let domain_id = domain.id();
        std::mem::forget(domain);
        let bridge = DdsBridge::new(domain_id, name, "udp")
            .await
            .expect("bridge should start");
        (Arc::new(bridge), domain_id)
    }

    fn session(bridge: &Arc<DdsBridge>, policy: AccessPolicy) -> ClientSession {
        ClientSession::new(bridge.clone(), Arc::new(policy))
    }

    /// Send one client message through the real dispatch and return the
    /// first reply it produced.
    async fn exchange(session: &ClientSession, json: &str) -> ServerMessage {
        let (tx, mut rx) = mpsc::channel(16);
        session
            .handle_message(json, tx)
            .await
            .expect("handle_message must not fail");
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a reply within 5 s")
            .expect("a reply")
    }

    fn publish_json(topic: &str) -> String {
        format!(r#"{{"type":"publish","topic":"{topic}","data":{{"data":"hello"}}}}"#)
    }

    fn subscribe_json(topic: &str) -> String {
        format!(r#"{{"type":"subscribe","topic":"{topic}"}}"#)
    }

    fn assert_error(msg: ServerMessage, want: ErrorCode, want_topic: &str) {
        match msg {
            ServerMessage::Error {
                code,
                message,
                topic,
            } => {
                assert_eq!(code, want, "wrong error code, message was: {message}");
                assert_eq!(topic.as_deref(), Some(want_topic));
                assert!(!message.is_empty(), "the error must explain itself");
            }
            other => panic!("expected {want:?}, got {other:?}"),
        }
    }

    /// Without any flag the bridge keeps its original behaviour: a client
    /// may publish on any topic.
    #[tokio::test]
    async fn default_policy_still_publishes() {
        let (bridge, _) = bridge("ws-access-default").await;
        let session = session(&bridge, AccessPolicy::default());

        match exchange(&session, &publish_json("access_default_topic")).await {
            ServerMessage::Published { topic, .. } => {
                assert_eq!(topic, "access_default_topic");
            }
            other => panic!("a default bridge must accept a publish, got {other:?}"),
        }
    }

    /// Read-only refuses the publish with its own error code, and no
    /// writer is created: a native reader on the topic sees nothing.
    #[tokio::test]
    async fn read_only_refuses_publish_and_writes_nothing() {
        let (bridge, domain_id) = bridge("ws-access-readonly").await;
        let topic = "access_readonly_publish";

        let native = hdds::Participant::builder("ws-access-readonly-native")
            .domain_id(domain_id)
            .with_transport(hdds::TransportMode::UdpMulticast)
            .build()
            .expect("native participant");
        let reader = native
            .create_raw_reader_with_type(
                topic,
                "RawBytes",
                Some(hdds::QoS::default().data_representation_xcdr1()),
                None,
                None,
            )
            .expect("native reader");

        let session = session(&bridge, AccessPolicy::new(true, Vec::new()));
        tokio::time::sleep(Duration::from_millis(500)).await;

        let reply = exchange(&session, &publish_json(topic)).await;
        assert_error(reply, ErrorCode::ReadOnly, topic);

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            reader.try_take_raw().expect("take").is_empty(),
            "a refused publish must not reach DDS"
        );
    }

    /// Read-only blocks publishing on a topic the allowlist would admit.
    #[tokio::test]
    async fn read_only_wins_over_the_allowlist() {
        let (bridge, _) = bridge("ws-access-readonly-allow").await;
        let session = session(
            &bridge,
            AccessPolicy::new(true, vec!["access_listed".to_string()]),
        );

        let reply = exchange(&session, &publish_json("access_listed")).await;
        assert_error(reply, ErrorCode::ReadOnly, "access_listed");
    }

    /// Read-only must not cost the subscription: the client subscribes and
    /// then receives a sample written by another participant.
    #[tokio::test]
    async fn read_only_still_delivers_a_subscription() {
        let (bridge, domain_id) = bridge("ws-access-readonly-sub").await;
        let topic = "access_readonly_subscribe";
        let session = session(&bridge, AccessPolicy::new(true, Vec::new()));

        let (tx, mut rx) = mpsc::channel(64);
        session
            .handle_message(&subscribe_json(topic), tx)
            .await
            .expect("subscribe");
        match rx.recv().await.expect("a reply") {
            ServerMessage::Subscribed { topic: t, .. } => assert_eq!(t, topic),
            other => panic!("a read-only bridge must accept a subscribe, got {other:?}"),
        }

        let native = hdds::Participant::builder("ws-access-readonly-sub-native")
            .domain_id(domain_id)
            .with_transport(hdds::TransportMode::UdpMulticast)
            .build()
            .expect("native participant");
        let writer = native
            .create_raw_writer(topic, Some(hdds::QoS::default()))
            .expect("writer");

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut delivered = false;
        while Instant::now() < deadline && !delivered {
            let _ = writer.write_raw(b"a sample");
            while let Ok(Some(msg)) = timeout(Duration::from_millis(200), rx.recv()).await {
                if let ServerMessage::Data { topic: t, .. } = msg {
                    assert_eq!(t, topic);
                    delivered = true;
                    break;
                }
            }
        }
        assert!(delivered, "a read-only bridge must still deliver samples");
    }

    /// The allowlist refuses a topic that is not listed, for subscribe and
    /// for publish, and says which code applies.
    #[tokio::test]
    async fn allowlist_refuses_an_unlisted_subscribe_and_publish() {
        let (bridge, _) = bridge("ws-access-allow-refuse").await;
        let session = session(
            &bridge,
            AccessPolicy::new(false, vec!["access_listed".to_string()]),
        );

        let reply = exchange(&session, &subscribe_json("access_other")).await;
        assert_error(reply, ErrorCode::TopicNotAllowed, "access_other");

        let reply = exchange(&session, &publish_json("access_other")).await;
        assert_error(reply, ErrorCode::TopicNotAllowed, "access_other");

        assert_eq!(
            session.subscriptions.len(),
            0,
            "a refused subscribe must not create a subscription"
        );
    }

    /// The match is exact: a prefix, a different case and a wildcard are
    /// all different topic names.
    #[tokio::test]
    async fn allowlist_match_is_exact() {
        let (bridge, _) = bridge("ws-access-allow-exact").await;
        let session = session(
            &bridge,
            AccessPolicy::new(false, vec!["access_listed".to_string()]),
        );

        for name in [
            "access_liste",
            "access_listed2",
            "ACCESS_LISTED",
            "access_*",
        ] {
            let reply = exchange(&session, &subscribe_json(name)).await;
            assert_error(reply, ErrorCode::TopicNotAllowed, name);
        }
    }

    /// A listed topic works for both subscribe and publish.
    #[tokio::test]
    async fn allowlist_accepts_a_listed_topic() {
        let (bridge, _) = bridge("ws-access-allow-accept").await;
        let session = session(
            &bridge,
            AccessPolicy::new(
                false,
                vec!["access_listed".to_string(), "access_listed_b".to_string()],
            ),
        );

        match exchange(&session, &subscribe_json("access_listed")).await {
            ServerMessage::Subscribed { topic, .. } => assert_eq!(topic, "access_listed"),
            other => panic!("a listed subscribe must be accepted, got {other:?}"),
        }
        match exchange(&session, &publish_json("access_listed_b")).await {
            ServerMessage::Published { topic, .. } => assert_eq!(topic, "access_listed_b"),
            other => panic!("a listed publish must be accepted, got {other:?}"),
        }
    }

    /// Unsubscribe and ping stay available under every policy.
    #[tokio::test]
    async fn ping_and_unsubscribe_are_not_restricted() {
        let (bridge, _) = bridge("ws-access-other-ops").await;
        let session = session(
            &bridge,
            AccessPolicy::new(true, vec!["access_listed".to_string()]),
        );

        match exchange(&session, r#"{"type":"ping","id":7}"#).await {
            ServerMessage::Pong { id } => assert_eq!(id, Some(7)),
            other => panic!("ping must work, got {other:?}"),
        }
        let reply = exchange(
            &session,
            r#"{"type":"unsubscribe","topic":"access_listed"}"#,
        )
        .await;
        assert_error(reply, ErrorCode::NotSubscribed, "access_listed");
    }

    #[test]
    fn policy_unit_checks() {
        let open = AccessPolicy::default();
        assert!(open.check_subscribe("any").is_ok());
        assert!(open.check_publish("any").is_ok());

        let ro = AccessPolicy::new(true, Vec::new());
        assert!(ro.check_subscribe("any").is_ok());
        assert_eq!(
            ro.check_publish("any").unwrap_err().code,
            ErrorCode::ReadOnly
        );

        let listed = AccessPolicy::new(false, vec!["a".to_string()]);
        assert!(listed.allows_topic("a"));
        assert!(!listed.allows_topic("b"));
        assert!(!listed.allows_topic(""));
    }
}
