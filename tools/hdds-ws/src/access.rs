// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! Access policy for WebSocket clients.
//!
//! The bridge is open by default: every client may subscribe to and publish on
//! any topic of the domain. An [`AccessPolicy`] narrows that with two
//! independent switches, both off by default:
//!
//! - read-only: `publish` is refused for every topic. `publish` is the only
//!   write-side message of the protocol (it is also what creates a DDS writer),
//!   so a read-only bridge never creates a writer or writes a sample.
//! - topic allowlist: when at least one name is configured, `subscribe` and
//!   `publish` are limited to exactly those topic names, and `list_topics`
//!   reports only them.

use crate::protocol::ErrorCode;
use std::collections::HashSet;

/// Why a request was refused: the error code and text sent to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub message: String,
}

/// What a client of this bridge is allowed to do.
#[derive(Debug, Clone, Default)]
pub struct AccessPolicy {
    read_only: bool,
    /// `None` = every topic is allowed; `Some` = only these exact names.
    allowed_topics: Option<HashSet<String>>,
}

impl AccessPolicy {
    /// Build a policy. An empty `allowed_topics` means "no allowlist", not
    /// "nothing is allowed".
    pub fn new(read_only: bool, allowed_topics: impl IntoIterator<Item = String>) -> Self {
        let set: HashSet<String> = allowed_topics.into_iter().collect();
        Self {
            read_only,
            allowed_topics: if set.is_empty() { None } else { Some(set) },
        }
    }

    /// True when `topic` passes the allowlist (always true without one).
    pub fn allows_topic(&self, topic: &str) -> bool {
        match &self.allowed_topics {
            Some(set) => set.contains(topic),
            None => true,
        }
    }

    /// Check a `subscribe` request.
    pub fn check_subscribe(&self, topic: &str) -> Result<(), Refusal> {
        if self.allows_topic(topic) {
            Ok(())
        } else {
            Err(not_allowed(topic))
        }
    }

    /// Check a `publish` request.
    pub fn check_publish(&self, topic: &str) -> Result<(), Refusal> {
        if self.read_only {
            return Err(Refusal {
                code: ErrorCode::ReadOnly,
                message: "This bridge is read-only: publishing is not permitted".to_string(),
            });
        }
        if self.allows_topic(topic) {
            Ok(())
        } else {
            Err(not_allowed(topic))
        }
    }
}

fn not_allowed(topic: &str) -> Refusal {
    Refusal {
        code: ErrorCode::TopicNotAllowed,
        message: format!("Topic '{topic}' is not in this bridge's allowed topic list"),
    }
}
