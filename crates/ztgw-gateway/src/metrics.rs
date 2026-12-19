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
    /// Requests refused by the rate limiter.
    pub rate_limited: AtomicU64,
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
            ("ztgw_rate_limited_total", &self.rate_limited),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_set_of_counters_starts_at_zero() {
        let rendered = Metrics::default().render();
        assert!(rendered.contains("ztgw_requests_total 0\n"));
        assert!(rendered.contains("ztgw_upstream_errors_total 0\n"));
    }

    #[test]
    fn every_counter_is_declared_with_a_type() {
        // Prometheus consumers rely on the TYPE line to know a series is a
        // counter; a bare sample would be silently misinterpreted.
        let rendered = Metrics::default().render();
        for name in [
            "ztgw_requests_total",
            "ztgw_allowed_total",
            "ztgw_denied_total",
            "ztgw_auth_failed_total",
            "ztgw_no_route_total",
            "ztgw_rate_limited_total",
            "ztgw_upstream_errors_total",
        ] {
            assert!(
                rendered.contains(&format!("# TYPE {name} counter\n")),
                "missing TYPE for {name}"
            );
        }
    }

    #[test]
    fn counters_reflect_increments() {
        let metrics = Metrics::default();
        metrics.requests.fetch_add(3, Ordering::Relaxed);
        metrics.allowed.fetch_add(2, Ordering::Relaxed);

        let rendered = metrics.render();
        assert!(rendered.contains("ztgw_requests_total 3\n"));
        assert!(rendered.contains("ztgw_allowed_total 2\n"));
        // Untouched counters stay at zero.
        assert!(rendered.contains("ztgw_denied_total 0\n"));
    }

    #[test]
    fn the_exposition_format_ends_every_line_with_a_newline() {
        let rendered = Metrics::default().render();
        assert!(rendered.ends_with('\n'), "must end with a newline");
        // No blank lines, which the text format tolerates but wastes bytes on.
        assert!(!rendered.contains("\n\n"));
    }
}
