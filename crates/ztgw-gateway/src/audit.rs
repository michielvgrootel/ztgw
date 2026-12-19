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
