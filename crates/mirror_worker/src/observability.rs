// Copyright (c) 2025-2026 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Per-invocation mirror telemetry. Registries are flushed through the same
//! optional Wshim binding used by the frontend and the CT Durable Objects.

use std::cell::Cell;

use generic_log_worker::{
    obs::{self, Wshim, metrics},
    util::now_millis,
};
use prometheus::{
    CounterVec, GaugeVec, HistogramVec, Registry, register_counter_vec_with_registry,
    register_gauge_vec_with_registry, register_histogram_vec_with_registry,
};
use worker::{Env, Response, State};

use crate::{mirror_state_do::MirrorStateSnapshot, storage::origin_hash};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TreeStage {
    Pending,
    NextEntry,
    Committed,
}

impl TreeStage {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::NextEntry => "next_entry",
            Self::Committed => "committed",
        }
    }
}

pub(crate) struct InvocationMetrics {
    registry: Registry,
    requests: CounterVec,
    duration: HistogramVec,
    errors: CounterVec,
    publication: GaugeVec,
    witness_failures: GaugeVec,
    tree_size: GaugeVec,
    cleaner_backlog: GaugeVec,
    registry_sync: GaugeVec,
    component: &'static str,
    operation: &'static str,
    started: u64,
    degraded: Cell<bool>,
}

impl InvocationMetrics {
    pub(crate) fn new(component: &'static str, operation: &'static str) -> Self {
        Self::with_started(component, operation, now_millis())
    }

    fn with_started(component: &'static str, operation: &'static str, started: u64) -> Self {
        let registry = metrics::registry();
        let requests = register_counter_vec_with_registry!(
            "mirror_invocations_total",
            "Mirror DO and scheduled invocations by outcome.",
            &["component", "operation", "outcome"],
            &registry,
        )
        .unwrap();
        let duration = register_histogram_vec_with_registry!(
            "mirror_invocation_duration_seconds",
            "Mirror DO and scheduled invocation duration.",
            &["component", "operation"],
            vec![0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0],
            &registry,
        )
        .unwrap();
        let errors = register_counter_vec_with_registry!(
            "mirror_invocation_errors_total",
            "Mirror invocation failures by kind.",
            &["component", "operation", "kind"],
            &registry,
        )
        .unwrap();
        let publication = register_gauge_vec_with_registry!(
            "mirror_last_publication_timestamp_seconds",
            "Last successful checkpoint publication (Unix time), by origin and role.",
            &["origin", "role"],
            &registry,
        )
        .unwrap();
        let witness_failures = register_gauge_vec_with_registry!(
            "mirror_witness_publication_failure_event",
            "Witness checkpoint signing or publication failed in this invocation, by origin.",
            &["origin"],
            &registry,
        )
        .unwrap();
        let tree_size = register_gauge_vec_with_registry!(
            "mirror_tree_size_leaves",
            "Observed tree size in leaves by origin and MirrorState stage (pending, next_entry, committed).",
            &["origin", "stage"],
            &registry,
        )
        .unwrap();
        let cleaner_backlog = register_gauge_vec_with_registry!(
            "mirror_cleaner_backlog_leaves",
            "Committed entries awaiting partial-tile cleanup, by origin.",
            &["origin"],
            &registry,
        )
        .unwrap();
        let registry_sync = register_gauge_vec_with_registry!(
            "mirror_registry_last_sync_timestamp_seconds",
            "Last successful cosigner registry synchronization (Unix time).",
            &["component"],
            &registry,
        )
        .unwrap();
        Self {
            registry,
            requests,
            duration,
            errors,
            publication,
            witness_failures,
            tree_size,
            cleaner_backlog,
            registry_sync,
            component,
            operation,
            started,
            degraded: Cell::new(false),
        }
    }

    fn record(&self, outcome: &str) {
        self.requests
            .with_label_values(&[self.component, self.operation, outcome])
            .inc();
        #[allow(clippy::cast_precision_loss)]
        self.duration
            .with_label_values(&[self.component, self.operation])
            .observe(now_millis().saturating_sub(self.started) as f64 / 1000.0);
    }

    pub(crate) fn response(&self, response: &worker::Result<Response>) {
        let (outcome, error) = match response.as_ref().map(Response::status_code) {
            Ok(code) if code >= 500 => ("error", Some("http_5xx")),
            Ok(code) if code >= 400 => ("rejected", None),
            Ok(_) if self.degraded.get() => ("error", None),
            Ok(_) => ("success", None),
            Err(_) => ("error", Some("handler")),
        };
        self.record(outcome);
        if let Some(kind) = error {
            self.error(kind);
        }
    }

    pub(crate) fn scheduled(&self, result: &worker::Result<()>) {
        if result.is_err() {
            self.record("error");
            self.error("sync");
        } else {
            self.record("success");
        }
    }

    pub(crate) fn error(&self, kind: &'static str) {
        self.errors
            .with_label_values(&[self.component, self.operation, kind])
            .inc();
    }

    /// Record a failure swallowed by a best-effort handler returning HTTP 200.
    pub(crate) fn degraded(&self, kind: &'static str) {
        self.degraded.set(true);
        self.error(kind);
    }

    pub(crate) fn publication(&self, origin: &str, role: &'static str) {
        self.publication
            .with_label_values(&[&origin_hash(origin), role])
            .set(as_f64(generic_log_worker::util::now_millis()) / 1000.0);
    }

    pub(crate) fn witness_failure(&self, origin: &str) {
        self.witness_failures
            .with_label_values(&[&origin_hash(origin)])
            .set(1.0);
    }

    pub(crate) fn cleaner_backlog(&self, origin: &str, cleaned: u64, committed: u64) {
        self.cleaner_backlog
            .with_label_values(&[&origin_hash(origin)])
            .set(as_f64(committed.saturating_sub(cleaned)));
    }

    pub(crate) fn tree_state(
        &self,
        origin: &str,
        snapshot: &MirrorStateSnapshot,
        mirror_enabled: bool,
    ) {
        let Some(pending) = snapshot.pending.as_ref() else {
            return;
        };
        let hashed_origin = origin_hash(origin);
        self.tree_size
            .with_label_values(&[&hashed_origin, TreeStage::Pending.as_str()])
            .set(as_f64(pending.size));
        if mirror_enabled {
            let committed_size = snapshot
                .committed
                .as_ref()
                .map_or(0, |committed| committed.size);
            self.tree_size
                .with_label_values(&[&hashed_origin, TreeStage::NextEntry.as_str()])
                .set(as_f64(snapshot.next_entry.size));
            self.tree_size
                .with_label_values(&[&hashed_origin, TreeStage::Committed.as_str()])
                .set(as_f64(committed_size));
        }
    }

    pub(crate) fn registry_sync(&self) {
        self.registry_sync
            .with_label_values(&["cosigner_registry"])
            .set(as_f64(generic_log_worker::util::now_millis()) / 1000.0);
    }

    pub(crate) fn flush_do(self, state: &State, env: &Env) {
        if let Ok(wshim) = Wshim::from_env(env) {
            state.wait_until(async move {
                wshim.flush(&obs::logs::LOGGER).await;
                wshim.flush(&self.registry).await;
            });
        }
    }

    pub(crate) async fn flush(self, env: &Env) {
        if let Ok(wshim) = Wshim::from_env(env) {
            wshim.flush(&obs::logs::LOGGER).await;
            wshim.flush(&self.registry).await;
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn as_f64(value: u64) -> f64 {
    value as f64
}

#[cfg(test)]
mod tests {
    use super::InvocationMetrics;
    use crate::{
        mirror_state_do::{CommittedCheckpoint, MirrorStateSnapshot, NextEntry, PendingCheckpoint},
        storage::origin_hash,
    };
    use prometheus::proto::MetricFamily;
    use tlog_core::Hash;

    fn sample_value(
        families: &[MetricFamily],
        metric_name: &str,
        expected_labels: &[(&str, &str)],
    ) -> Option<f64> {
        let family = families.iter().find(|f| f.name() == metric_name)?;
        family.get_metric().iter().find_map(|metric| {
            let matches = expected_labels.iter().all(|(name, value)| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == *name && label.value() == *value)
            });
            if !matches {
                return None;
            }
            metric.gauge.as_ref().map(prometheus::proto::Gauge::value)
        })
    }

    fn snapshot(
        pending: Option<u64>,
        next_entry: u64,
        committed: Option<u64>,
    ) -> MirrorStateSnapshot {
        MirrorStateSnapshot {
            pending: pending.map(|size| PendingCheckpoint {
                size,
                ..PendingCheckpoint::default()
            }),
            next_entry: NextEntry {
                size: next_entry,
                hash: Hash::default(),
            },
            committed: committed.map(|size| CommittedCheckpoint {
                size,
                hash: Hash::default(),
                checkpoint_note_bytes: Vec::new(),
                signed_note_bytes: Vec::new(),
            }),
        }
    }

    #[test]
    fn tree_state_omits_metrics_without_pending_checkpoint() {
        let obs = InvocationMetrics::with_started("mirror_state", "get_state", 0);
        obs.tree_state("example.com/log", &MirrorStateSnapshot::default(), true);
        let families = obs.registry.gather();
        assert!(
            families
                .iter()
                .all(|f| f.name() != "mirror_tree_size_leaves"),
            "no tree-size metrics should be emitted before first pending checkpoint"
        );
    }

    #[test]
    fn tree_state_emits_all_stages_in_mirror_mode() {
        let origin = "example.com/log";
        let hashed = origin_hash(origin);
        let obs = InvocationMetrics::with_started("mirror_state", "commit", 0);
        obs.tree_state(origin, &snapshot(Some(1_000), 400, None), true);
        let families = obs.registry.gather();

        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "pending")]
            ),
            Some(1_000.0)
        );
        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "next_entry")]
            ),
            Some(400.0)
        );
        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "committed")]
            ),
            Some(0.0)
        );
    }

    #[test]
    fn tree_state_emits_caught_up_and_empty_tree_sizes() {
        let origin = "example.com/log";
        let hashed = origin_hash(origin);

        let caught_up = InvocationMetrics::with_started("mirror_state", "commit", 0);
        caught_up.tree_state(origin, &snapshot(Some(512), 512, Some(512)), true);
        let families = caught_up.registry.gather();
        for stage in ["pending", "next_entry", "committed"] {
            assert_eq!(
                sample_value(
                    &families,
                    "mirror_tree_size_leaves",
                    &[("origin", &hashed), ("stage", stage)]
                ),
                Some(512.0)
            );
        }

        let empty_tree = InvocationMetrics::with_started("mirror_state", "update_pending", 0);
        empty_tree.tree_state(origin, &snapshot(Some(0), 0, None), true);
        let families = empty_tree.registry.gather();
        for stage in ["pending", "next_entry", "committed"] {
            assert_eq!(
                sample_value(
                    &families,
                    "mirror_tree_size_leaves",
                    &[("origin", &hashed), ("stage", stage)]
                ),
                Some(0.0)
            );
        }
    }

    #[test]
    fn tree_state_witness_only_emits_pending_only() {
        let origin = "example.com/log";
        let hashed = origin_hash(origin);
        let obs = InvocationMetrics::with_started("mirror_state", "update_pending", 0);
        obs.tree_state(origin, &snapshot(Some(250), 0, None), false);
        let families = obs.registry.gather();

        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "pending")]
            ),
            Some(250.0)
        );
        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "next_entry")]
            ),
            None
        );
        assert_eq!(
            sample_value(
                &families,
                "mirror_tree_size_leaves",
                &[("origin", &hashed), ("stage", "committed")]
            ),
            None
        );
    }
}
