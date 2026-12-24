//! Interactive TTY [`HumanApprovalGate`] for Netground Strict Signing Mode.

use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ng_core::{ApprovalAction, CoreError, HumanApprovalGate};

/// Interactive terminal approval gate that prints the [`ApprovalAction`] summary
/// and requires an explicit `"yes"` or `"y"` line before allowing guarded operations.
#[derive(Clone)]
pub struct TtyApprovalGate {
    reader: Arc<Mutex<Box<dyn BufRead + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl TtyApprovalGate {
    /// Construct a production gate reading confirmations from stdin and prompting on stderr.
    pub fn stdin_stderr() -> Self {
        Self::with_io(io::BufReader::new(io::stdin()), io::stderr())
    }

    /// Construct a gate with injectable reader and writer streams (useful for unit tests).
    pub fn with_io<R, W>(reader: R, writer: W) -> Self
    where
        R: BufRead + Send + 'static,
        W: Write + Send + 'static,
    {
        Self {
            reader: Arc::new(Mutex::new(Box::new(reader))),
            writer: Arc::new(Mutex::new(Box::new(writer))),
        }
    }
}

/// Format an [`ApprovalAction`] into the exact human-readable summary shown at confirmation time.
pub fn format_approval_action(action: &ApprovalAction) -> String {
    match action {
        ApprovalAction::Push { repo_name, message } => match message {
            Some(msg) => format!("push repository '{repo_name}' with ping \"{msg}\""),
            None => format!("push repository '{repo_name}'"),
        },
        ApprovalAction::SendPing { repo_name, preview } => {
            format!("send ping to repository '{repo_name}': \"{preview}\"")
        }
        ApprovalAction::RestoreBackup { repo_name } => {
            format!("restore cold backup for repository '{repo_name}'")
        }
        ApprovalAction::AdminEpochChange { repo_name, summary } => {
            format!("admin epoch change on repository '{repo_name}': {summary}")
        }
    }
}

#[async_trait]
impl HumanApprovalGate for TtyApprovalGate {
    async fn request_approval(&self, action: &ApprovalAction) -> Result<bool, CoreError> {
        let prompt = format!(
            "[netground strict-mode] Approve {}? [y/N]: ",
            format_approval_action(action)
        );
        let reader = Arc::clone(&self.reader);
        let writer = Arc::clone(&self.writer);

        tokio::task::spawn_blocking(move || {
            {
                let mut w = writer
                    .lock()
                    .map_err(|_| CoreError::Vault("tty approval writer lock poisoned".into()))?;
                w.write_all(prompt.as_bytes())?;
                w.flush()?;
            }

            let mut line = String::new();
            let read_bytes = {
                let mut r = reader
                    .lock()
                    .map_err(|_| CoreError::Vault("tty approval reader lock poisoned".into()))?;
                r.read_line(&mut line)?
            };

            if read_bytes == 0 {
                return Ok(false);
            }

            let answer = line.trim().to_ascii_lowercase();
            Ok(matches!(answer.as_str(), "y" | "yes"))
        })
        .await
        .map_err(|e| CoreError::Store(format!("approval prompt task failed: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn formats_all_approval_action_variants() {
        let actions = [
            (
                ApprovalAction::Push {
                    repo_name: "Alpha".into(),
                    message: Some("ping msg".into()),
                },
                "push repository 'Alpha' with ping \"ping msg\"",
            ),
            (
                ApprovalAction::Push {
                    repo_name: "Alpha".into(),
                    message: None,
                },
                "push repository 'Alpha'",
            ),
            (
                ApprovalAction::SendPing {
                    repo_name: "Beta".into(),
                    preview: "knk".into(),
                },
                "send ping to repository 'Beta': \"knk\"",
            ),
            (
                ApprovalAction::RestoreBackup {
                    repo_name: "Gamma".into(),
                },
                "restore cold backup for repository 'Gamma'",
            ),
            (
                ApprovalAction::AdminEpochChange {
                    repo_name: "Delta".into(),
                    summary: "revoke abc".into(),
                },
                "admin epoch change on repository 'Delta': revoke abc",
            ),
        ];

        for (action, expected) in actions {
            let cap = Capture::default();
            let gate = TtyApprovalGate::with_io(Cursor::new("yes\n"), cap.clone());
            assert!(gate.request_approval(&action).await.unwrap());
            let out = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
            assert!(
                out.contains(expected),
                "expected prompt {out:?} to contain {expected:?}"
            );
        }
    }
}
