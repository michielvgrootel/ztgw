//! Lightweight in-process counters exposed in Prometheus text format.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters describing gateway traffic and outcomes.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Requests that reached the data plane.
    pub requests: AtomicU64,
    /// Requests authorized and forwarded.
    pub allowed: AtomicU64,
    /// Requests refused by the policy engine.
    pub denied: AtomicU64,
    /// Requests that failed authentication.
    pub auth_failed: AtomicU64,
    /// Requests that matched no configured route.
    pub no_route: AtomicU64,
    /// Upstream connection or response failures.
    pub upstream_errors: AtomicU64,
}

impl Metrics {
    fn get(&self, counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    /// Render the counters as Prometheus text exposition format.
    pub fn render(&self) -> String {
        let rows = [
            ("ztgw_requests_total", &self.requests),
            ("ztgw_allowed_total", &self.allowed),
            ("ztgw_denied_total", &self.denied),
            ("ztgw_auth_failed_total", &self.auth_failed),
            ("ztgw_no_route_total", &self.no_route),
            ("ztgw_upstream_errors_total", &self.upstream_errors),
        ];

        let mut out = String::with_capacity(512);
        for (name, counter) in rows {
            out.push_str(&format!(
                "# TYPE {name} counter\n{name} {}\n",
                self.get(counter)
            ));
        }
        out
    }
}
