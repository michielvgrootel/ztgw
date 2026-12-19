//! Structured audit trail for every authorization decision.

use std::io::Write;
use std::sync::Mutex;

use serde::Serialize;

/// One audit record, emitted as a single JSON line.
#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub ts_ms: u64,
    pub request_id: String,
    pub route: String,
    pub method: String,
    pub path: String,
    pub subject: String,
    pub decision: &'static str,
    pub policy: Option<String>,
    pub reason: Option<String>,
    pub remote_addr: Option<String>,
    pub duration_ms: u128,
}

/// Emits [`AuditRecord`]s as JSON lines.
///
/// Writing is serialized through a mutex so concurrent requests cannot
/// interleave partial lines in the output stream.
pub struct Auditor {
    writer: Mutex<Box<dyn Write + Send>>,
}

impl std::fmt::Debug for Auditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auditor").finish_non_exhaustive()
    }
}

impl Auditor {
    /// Wrap an existing writer.
    pub fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            writer: Mutex::new(writer),
        }
    }

    /// Emit one record. Write failures are swallowed: auditing must never
    /// take the gateway down, and the decision is already made by then.
    pub fn emit(&self, record: &AuditRecord) {
        // Serialize outside the lock to keep the critical section short.
        let Ok(line) = serde_json::to_string(record) else {
            return;
        };

        if let Ok(mut guard) = self.writer.lock() {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that appends into a buffer the test can still read.
    ///
    /// `Auditor` owns its writer as `Box<dyn Write + Send>`, so the buffer has
    /// to be shared rather than borrowed.
    #[derive(Clone)]
    struct SharedSink(std::sync::Arc<Mutex<Vec<u8>>>);

    impl SharedSink {
        fn new() -> (Self, std::sync::Arc<Mutex<Vec<u8>>>) {
            let buffer = std::sync::Arc::new(Mutex::new(Vec::new()));
            (Self(std::sync::Arc::clone(&buffer)), buffer)
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("valid utf-8")
        }
    }

    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn record() -> AuditRecord {
        AuditRecord {
            ts_ms: 1_700_000_000_000,
            request_id: "req-1".to_string(),
            route: "api".to_string(),
            method: "GET".to_string(),
            path: "/api/users".to_string(),
            subject: "alice".to_string(),
            decision: "allow",
            policy: Some("api-admin".to_string()),
            reason: None,
            remote_addr: Some("127.0.0.1:5555".to_string()),
            duration_ms: 3,
        }
    }

    #[test]
    fn each_record_is_exactly_one_json_line() {
        let (sink, _) = SharedSink::new();
        let auditor = Auditor::new(Box::new(sink.clone()));

        auditor.emit(&record());
        auditor.emit(&record());

        let text = sink.text();
        // Two records means exactly two newlines: no record spans more than one.
        assert_eq!(text.matches('\n').count(), 2);
        for line in text.lines() {
            let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON line");
            assert_eq!(value["subject"], "alice");
            assert_eq!(value["decision"], "allow");
        }
    }

    #[test]
    fn absent_optional_fields_are_serialised_as_null() {
        let (sink, _) = SharedSink::new();
        Auditor::new(Box::new(sink.clone())).emit(&record());

        let emitted = sink.text();
        let value: serde_json::Value = serde_json::from_str(emitted.trim()).unwrap();
        // `reason` is None. serde emits an explicit null rather than omitting
        // the key, which keeps the field set stable for log shippers.
        assert!(value["reason"].is_null());
        assert_eq!(value["policy"], "api-admin");
    }

    #[test]
    fn a_failing_writer_never_panics() {
        // Auditing must not be able to take the gateway down: the decision has
        // already been made by the time a record is written.
        struct Failing;
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::other("disk full"))
            }
        }

        let auditor = Auditor::new(Box::new(Failing));
        auditor.emit(&record()); // must not panic
    }

    #[test]
    fn concurrent_emission_does_not_interleave_lines() {
        // The mutex exists so two requests cannot each write a half line into
        // the same stream. Hammer it from several threads at once.
        let (sink, _) = SharedSink::new();
        let auditor = std::sync::Arc::new(Auditor::new(Box::new(sink.clone())));

        let threads: Vec<_> = (0..8)
            .map(|i| {
                let auditor = std::sync::Arc::clone(&auditor);
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let mut rec = record();
                        rec.request_id = format!("req-{i}");
                        auditor.emit(&rec);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }

        let emitted = sink.text();
        let lines: Vec<&str> = emitted.lines().collect();
        assert_eq!(lines.len(), 200);
        // Every line must parse on its own; a torn write would not.
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("torn line {line:?}: {e}"));
        }
    }

    #[test]
    fn now_ms_is_past_the_epoch() {
        // A clock that returned 0 would sort every record before every other.
        assert!(now_ms() > 1_700_000_000_000);
    }
}
