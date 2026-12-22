// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! hdds-record - Record DDS messages to file.
//!
//! Usage:
//!   hdds-record --domain 0 --output capture.hdds
//!   hdds-record --domain 0 --output capture.hdds --topics "rt/*"
//!   hdds-record --domain 0 --output capture.hdds --rotate-size 100

use clap::Parser;
use hdds::{Participant, TransportMode};
use hdds_recording::{
    filter::{TopicFilter, TypeFilter},
    recorder::{Recorder, RecorderConfig},
    rotation::RotationPolicy,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "hdds-record")]
#[command(about = "Record DDS messages to file")]
#[command(version)]
struct Args {
    /// DDS domain ID
    #[arg(short, long, default_value = "0")]
    domain: u32,

    /// Output file path, written in the native .hdds format. A .mcap path is
    /// refused: record to .hdds, then convert with the library function
    /// hdds_recording::convert_hdds_to_mcap (feature `mcap`).
    #[arg(short, long)]
    output: PathBuf,

    /// Topic filter (include pattern, supports wildcards)
    #[arg(short, long)]
    topics: Option<String>,

    /// Exclude topics (comma-separated patterns). With --topics, removes
    /// matches from the selection.
    #[arg(long)]
    exclude_topics: Option<String>,

    /// Type filter (comma-separated include patterns, supports wildcards)
    #[arg(long)]
    types: Option<String>,

    /// Recording description
    #[arg(long)]
    description: Option<String>,

    /// Rotate files by size (MB)
    #[arg(long)]
    rotate_size: Option<u64>,

    /// Rotate files by duration (seconds)
    #[arg(long)]
    rotate_duration: Option<u64>,

    /// Maximum number of rotated files to keep
    #[arg(long, default_value = "0")]
    max_files: u32,

    /// Duration to record (seconds, 0 = indefinite)
    #[arg(long, default_value = "0")]
    duration: u64,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Quiet mode (minimal output)
    #[arg(short, long)]
    quiet: bool,
}

struct RecordingReader {
    reader: hdds::RawDataReader,
    type_name: String,
    qos_hash: u32,
}

/// Split a comma-separated pattern list, trimming each entry.
fn split_patterns(raw: &str) -> Vec<String> {
    raw.split(',').map(|s| s.trim().to_string()).collect()
}

/// Build the recorder configuration from the parsed command line.
fn build_config(args: &Args) -> RecorderConfig {
    let mut config = RecorderConfig::new(&args.output).domain_id(args.domain);

    // --exclude-topics removes from the --topics selection; alone, it excludes.
    let topic_filter = match (&args.topics, &args.exclude_topics) {
        (Some(include), exclude) => {
            let filter = TopicFilter::include(split_patterns(include));
            Some(match exclude {
                Some(exclude) => filter.with_exclusions(split_patterns(exclude)),
                None => filter,
            })
        }
        (None, Some(exclude)) => Some(TopicFilter::exclude(split_patterns(exclude))),
        (None, None) => None,
    };
    if let Some(filter) = topic_filter {
        config = config.topic_filter(filter);
    }

    // Type filter
    if let Some(types) = &args.types {
        config = config.type_filter(TypeFilter::include(split_patterns(types)));
    }

    // Description
    if let Some(desc) = &args.description {
        config = config.description(desc.clone());
    }

    // Rotation policy
    if let Some(size_mb) = args.rotate_size {
        let policy = RotationPolicy::by_size(size_mb).with_max_files(args.max_files);
        config = config.rotation(policy);
    } else if let Some(duration) = args.rotate_duration {
        let policy = RotationPolicy::by_duration(duration).with_max_files(args.max_files);
        config = config.rotation(policy);
    }

    config
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Setup logging
    let filter = args.log_level.parse().unwrap_or(tracing::Level::INFO);
    tracing_subscriber::fmt()
        .with_max_level(filter)
        .with_target(false)
        .init();

    let config = build_config(&args);

    // Create recorder
    let mut recorder = Recorder::new(config);

    if !args.quiet {
        info!("HDDS Recording Service v{}", env!("CARGO_PKG_VERSION"));
        info!("Domain: {}", args.domain);
        info!("Output: {}", args.output.display());
        if let Some(ref topics) = args.topics {
            info!("Topics: {}", topics);
        }
    }

    // Start recording
    recorder.start()?;

    if !args.quiet {
        info!("Recording started. Press Ctrl+C to stop.");
    }

    let running = Arc::new(AtomicBool::new(true));
    let r = Arc::clone(&running);
    ctrlc::set_handler(move || {
        r.store(false, Ordering::SeqCst);
    })?;

    let participant = Participant::builder("hdds-record")
        .with_transport(TransportMode::UdpMulticast)
        .domain_id(args.domain)
        .build()?;

    let topic_filter = recorder.config().topic_filter.clone();
    let type_filter = recorder.config().type_filter.clone();
    let mut readers: HashMap<String, RecordingReader> = HashMap::new();
    let mut last_discovery = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let mut last_report = Instant::now();

    // Recording loop
    let start = Instant::now();
    let duration_limit = if args.duration > 0 {
        Some(std::time::Duration::from_secs(args.duration))
    } else {
        None
    };

    while running.load(Ordering::SeqCst) {
        // Check duration limit
        if let Some(limit) = duration_limit {
            if start.elapsed() >= limit {
                info!("Duration limit reached");
                break;
            }
        }

        if last_discovery.elapsed() >= Duration::from_secs(1) {
            match participant.discover_topics() {
                Ok(topics) => {
                    for info in topics {
                        if info.publisher_count == 0 {
                            continue;
                        }

                        if let Some(ref filter) = topic_filter {
                            if !filter.matches(&info.name) {
                                continue;
                            }
                        }

                        if let Some(ref filter) = type_filter {
                            if !filter.matches(&info.type_name) {
                                continue;
                            }
                        }

                        if readers.contains_key(&info.name) {
                            continue;
                        }

                        // The relay's raw reader must accept EVERY
                        // representation the source topic can carry, not
                        // just the one representation the first
                        // discovered writer happens to offer:
                        // DATA_REPRESENTATION is directional (a writer
                        // announces its single offer, a reader its whole
                        // acceptance list), so cloning the discovered
                        // WRITER's resolved single-element list onto this
                        // READER's QoS would wrongly restrict it to that
                        // one representation and silently miss any other
                        // writer on the same topic offering the other one.
                        let mut reader_qos = info.qos.clone();
                        reader_qos.data_representation = Vec::new();
                        let reader = match participant.create_raw_reader_with_type(
                            &info.name,
                            &info.type_name,
                            Some(reader_qos),
                            info.type_object.clone(),
                            None,
                        ) {
                            Ok(reader) => reader,
                            Err(err) => {
                                warn!("Failed to create reader for {}: {}", info.name, err);
                                continue;
                            }
                        };

                        readers.insert(
                            info.name.clone(),
                            RecordingReader {
                                reader,
                                type_name: info.type_name.clone(),
                                qos_hash: info.qos_hash,
                            },
                        );
                    }
                }
                Err(err) => {
                    warn!("DDS discovery failed: {}", err);
                }
            }
            last_discovery = Instant::now();
        }

        for (topic, entry) in readers.iter() {
            match entry.reader.try_take_raw_with_encoding() {
                Ok(samples) => {
                    for (sample, version) in samples {
                        let seq = sample.sequence_number.unwrap_or(0);
                        let writer_guid = if sample.writer_guid.is_zero() {
                            "unknown".to_string()
                        } else {
                            sample.writer_guid.to_string()
                        };
                        recorder.record_sample(
                            topic,
                            &entry.type_name,
                            &writer_guid,
                            seq,
                            &sample.payload,
                            entry.qos_hash,
                            version.representation_code(),
                        )?;
                    }
                }
                Err(err) => {
                    warn!("DDS read failed for {}: {}", topic, err);
                }
            }
        }

        // Print periodic stats
        if !args.quiet && last_report.elapsed() >= Duration::from_secs(10) {
            let stats = recorder.stats();
            if stats.message_count > 0 {
                info!(
                    "Recorded {} messages ({:.1} MB)",
                    stats.message_count,
                    stats.bytes_written as f64 / 1_048_576.0
                );
            }
            last_report = Instant::now();
        }

        std::thread::sleep(Duration::from_millis(20));
    }

    // Stop recording
    let stats = recorder.stop()?;

    if !args.quiet {
        info!("Recording stopped");
        info!("  Messages: {}", stats.message_count);
        info!("  Duration: {:.1}s", stats.duration_secs);
        info!("  Throughput: {:.1} msg/s", stats.messages_per_second);
        info!("  File: {}", args.output.display());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_for(extra: &[&str]) -> RecorderConfig {
        let argv = ["hdds-record", "--output", "capture.hdds"]
            .into_iter()
            .chain(extra.iter().copied());
        build_config(&Args::try_parse_from(argv).expect("arguments parse"))
    }

    #[test]
    fn types_option_reaches_the_type_filter() {
        let config = config_for(&["--types", "sensor_msgs/*"]);
        let filter = config
            .type_filter
            .expect("--types must set the type filter");

        assert!(filter.matches("sensor_msgs/Imu"));
        assert!(!filter.matches("std_msgs/String"));
    }

    #[test]
    fn topics_and_exclude_topics_both_take_effect() {
        let config = config_for(&["--topics", "rt/*", "--exclude-topics", "rt/debug"]);
        let filter = config.topic_filter.expect("a topic filter");

        assert!(filter.matches("rt/sensor"));
        assert!(!filter.matches("rt/debug"), "an excluded topic was kept");
        assert!(
            !filter.matches("other/topic"),
            "a non-included topic was kept"
        );
    }
}
