// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded process-lifetime counters and latency of the protected API.
//! We retain only fixed counts, not URI, methods, sources or identities.
use axum::{
    extract::{MatchedPath, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use ironcell_core::metrics::{API_LATENCY_BUCKETS_MS, ApiRequestMetrics};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Counts {
    snapshot: ApiRequestMetrics,
    // Preserve accuracy when accumulating many short requests and prevent
    // wraparound. Convert to finite seconds only when taking a snapshot.
    latency_sum_ns: u128,
}

#[derive(Default)]
pub struct RequestMetrics {
    counts: Mutex<Counts>,
}

impl RequestMetrics {
    fn lock(&self) -> MutexGuard<'_, Counts> {
        // Observability must not fail the management API if a previous
        // task panicked. No user values or fallible arithmetic under lock.
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn snapshot(&self) -> ApiRequestMetrics {
        let counts = self.lock();
        let mut snapshot = counts.snapshot;
        snapshot.latency.sum_seconds = counts.latency_sum_ns as f64 / 1e9;
        snapshot
    }

    fn begin(self: &Arc<Self>) -> Observation {
        {
            let mut counts = self.lock();
            let metrics = &mut counts.snapshot;
            increment(&mut metrics.started);
            increment(&mut metrics.in_flight);
        }
        Observation {
            metrics: Arc::clone(self),
            finished: false,
        }
    }

    fn complete(&self, status: StatusCode, elapsed: Duration) {
        let mut counts = self.lock();
        counts.latency_sum_ns = counts.latency_sum_ns.saturating_add(elapsed.as_nanos());
        let metrics = &mut counts.snapshot;
        metrics.in_flight = metrics.in_flight.saturating_sub(1);
        increment(&mut metrics.completed);
        increment(&mut metrics.latency.count);
        let class = match status.as_u16() / 100 {
            1 => &mut metrics.responses.informational,
            2 => &mut metrics.responses.success,
            3 => &mut metrics.responses.redirection,
            4 => &mut metrics.responses.client_error,
            5 => &mut metrics.responses.server_error,
            _ => &mut metrics.responses.other,
        };
        increment(class);
        match status {
            StatusCode::UNAUTHORIZED => increment(&mut metrics.selected_status.unauthorized),
            StatusCode::FORBIDDEN => increment(&mut metrics.selected_status.forbidden),
            StatusCode::TOO_MANY_REQUESTS => increment(&mut metrics.selected_status.rate_limited),
            _ => {}
        }
        // Increment cumulative buckets by exact Duration comparison (not
        // truncating sub-millisecond values). All boundaries are constants.
        for (bucket, limit_ms) in metrics
            .latency
            .buckets
            .iter_mut()
            .zip(API_LATENCY_BUCKETS_MS)
        {
            if elapsed <= Duration::from_millis(limit_ms) {
                increment(&mut bucket.count);
            }
        }
    }

    fn abort(&self) {
        let mut counts = self.lock();
        let metrics = &mut counts.snapshot;
        metrics.in_flight = metrics.in_flight.saturating_sub(1);
        increment(&mut metrics.aborted);
    }
}

fn increment(value: &mut u64) {
    *value = value.saturating_add(1);
}

struct Observation {
    metrics: Arc<RequestMetrics>,
    finished: bool,
}

impl Observation {
    fn complete(mut self, status: StatusCode, elapsed: Duration) {
        self.metrics.complete(status, elapsed);
        self.finished = true;
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        if !self.finished {
            self.metrics.abort();
        }
    }
}

pub(super) async fn observe(
    State(metrics): State<Arc<RequestMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    // Layer executes after routing and outside protection/body limit.
    // MatchedPath is used only as a Boolean scope check and never retained.
    // Unknown paths (404 fallback), /v1/health and static UI are excluded.
    if !request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| {
            let template = path.as_str();
            template.starts_with("/v1/") && template != "/v1/health"
        })
    {
        return next.run(request).await;
    }
    let started = Instant::now();
    let observation = metrics.begin();
    let response = next.run(request).await;
    observation.complete(response.status(), started.elapsed());
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_cumulative_bucket_boundaries_and_reset() {
        let metrics = Arc::new(RequestMetrics::default());
        let first = metrics.begin();
        assert_eq!(metrics.snapshot().in_flight, 1);
        first.complete(StatusCode::OK, Duration::from_millis(1));
        metrics
            .begin()
            .complete(StatusCode::UNAUTHORIZED, Duration::from_nanos(1_000_001));
        metrics
            .begin()
            .complete(StatusCode::SERVICE_UNAVAILABLE, Duration::from_secs(301));
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.started, 3);
        assert_eq!(snapshot.completed, 3);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.latency.count, 3);
        assert_eq!(snapshot.latency.buckets[0].count, 1);
        assert_eq!(snapshot.latency.buckets[1].count, 2);
        assert_eq!(snapshot.latency.buckets.last().unwrap().count, 2);
        assert!((snapshot.latency.sum_seconds - 301.002000001).abs() < 1e-10);
        assert_eq!(snapshot.responses.success, 1);
        assert_eq!(snapshot.responses.client_error, 1);
        assert_eq!(snapshot.responses.server_error, 1);
        assert_eq!(snapshot.selected_status.unauthorized, 1);
        let restarted = RequestMetrics::default().snapshot();
        assert_eq!(restarted, ApiRequestMetrics::default());
    }

    #[test]
    fn abandoned_middleware_observation_is_not_completed_latency() {
        let metrics = Arc::new(RequestMetrics::default());
        let pending = metrics.begin();
        assert_eq!(metrics.snapshot().in_flight, 1);
        drop(pending);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.started, 1);
        assert_eq!(snapshot.aborted, 1);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.completed, 0);
        assert_eq!(snapshot.latency.count, 0);
        assert_eq!(snapshot.latency.sum_seconds, 0.0);
    }

    #[test]
    fn saturating_counts_do_not_wrap_or_poison() {
        let metrics = Arc::new(RequestMetrics::default());
        {
            let mut counts = metrics.lock();
            counts.snapshot.started = u64::MAX;
            counts.snapshot.completed = u64::MAX;
            counts.snapshot.latency.count = u64::MAX;
            counts.snapshot.responses.success = u64::MAX;
            counts.snapshot.latency.buckets[0].count = u64::MAX;
            counts.latency_sum_ns = u128::MAX;
        }
        metrics
            .begin()
            .complete(StatusCode::OK, Duration::from_nanos(1));
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.started, u64::MAX);
        assert_eq!(snapshot.completed, u64::MAX);
        assert_eq!(snapshot.latency.count, u64::MAX);
        assert_eq!(snapshot.latency.buckets[0].count, u64::MAX);
        assert_eq!(snapshot.responses.success, u64::MAX);
        assert!(snapshot.latency.sum_seconds.is_finite());
        assert_eq!(snapshot.in_flight, 0);
    }

    #[test]
    fn concurrent_completion_keeps_counts_and_buckets_coherent() {
        let metrics = Arc::new(RequestMetrics::default());
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let metrics = Arc::clone(&metrics);
                scope.spawn(move || {
                    for _ in 0..100 {
                        metrics
                            .begin()
                            .complete(StatusCode::FORBIDDEN, Duration::from_millis(5));
                    }
                });
            }
        });
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.started, 800);
        assert_eq!(snapshot.completed, 800);
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(snapshot.aborted, 0);
        assert_eq!(snapshot.responses.client_error, 800);
        assert_eq!(snapshot.selected_status.forbidden, 800);
        assert_eq!(snapshot.latency.count, 800);
        assert_eq!(snapshot.latency.buckets[0].count, 0);
        assert!(
            snapshot.latency.buckets[1..]
                .iter()
                .all(|bucket| bucket.count == 800)
        );
    }
}
