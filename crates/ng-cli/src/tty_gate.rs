//! Interactive TTY [`HumanApprovalGate`] for Netground Strict Signing Mode.

use std::io::{self, BufRead, Write};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ng_core::{ApprovalAction, CoreError, HumanApprovalGate};

struct TtyIo {
    reader: Box<dyn BufRead + Send>,
    writer: Box<dyn Write + Send>,
}

/// Interactive terminal approval gate that prints the [`ApprovalAction`] summary
/// and requires an explicit `"yes"` or `"y"` line before allowing guarded operations.
#[derive(Clone)]
pub struct TtyApprovalGate {
    io: Arc<Mutex<TtyIo>>,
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
            io: Arc::new(Mutex::new(TtyIo {
                reader: Box::new(reader),
                writer: Box::new(writer),
            })),
        }
    }
}

/// Strip ANSI CSI/OSC/Fe escape sequences and replace remaining control characters with spaces
/// so untrusted repository metadata or feed messages cannot inject terminal control sequences.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(next) if ('@'..='_').contains(&next) => {
                    let _ = chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c.is_control() {
            out.push(' ');
        } else {
            out.push(c);
        }
    }

    out
}

/// Format an [`ApprovalAction`] into the exact human-readable summary shown at confirmation time.
pub fn format_approval_action(action: &ApprovalAction) -> String {
    match action {
        ApprovalAction::Push { repo_name, message } => {
            let repo_name = sanitize_terminal_text(repo_name);
            match message {
                Some(msg) => {
                    let msg = sanitize_terminal_text(msg);
                    format!("push repository '{repo_name}' ({msg})")
                }
                None => format!("push repository '{repo_name}'"),
            }
        }
        ApprovalAction::SendPing { repo_name, preview } => {
            let repo_name = sanitize_terminal_text(repo_name);
            let preview = sanitize_terminal_text(preview);
            format!("send ping to repository '{repo_name}': \"{preview}\"")
        }
        ApprovalAction::SaveLocal { repo_name } => {
            let repo_name = sanitize_terminal_text(repo_name);
            format!("save changes locally in repository '{repo_name}'")
        }
        ApprovalAction::RestoreBackup { repo_name } => {
            let repo_name = sanitize_terminal_text(repo_name);
            format!("restore cold backup for repository '{repo_name}'")
        }
        ApprovalAction::CreateBackup { repo_name, label } => {
            let repo_name = sanitize_terminal_text(repo_name);
            match label {
                Some(label) => {
                    let label = sanitize_terminal_text(label);
                    format!(
                        "create server backup for repository '{repo_name}' with label \"{label}\""
                    )
                }
                None => format!("create server backup for repository '{repo_name}'"),
            }
        }
        ApprovalAction::AdminEpochChange { repo_name, summary } => {
            let repo_name = sanitize_terminal_text(repo_name);
            let summary = sanitize_terminal_text(summary);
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
        let io = Arc::clone(&self.io);

        tokio::task::spawn_blocking(move || {
            let mut io = io
                .lock()
                .map_err(|_| CoreError::Vault("tty approval io lock poisoned".into()))?;
            io.writer.write_all(prompt.as_bytes())?;
            io.writer.flush()?;

            let mut line = String::new();
            let read_bytes = io.reader.read_line(&mut line)?;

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
                    message: Some("commit: \"fix bug\"".into()),
                },
                "push repository 'Alpha' (commit: \"fix bug\")",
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
                ApprovalAction::CreateBackup {
                    repo_name: "Gamma".into(),
                    label: Some("pre-release".into()),
                },
                "create server backup for repository 'Gamma' with label \"pre-release\"",
            ),
            (
                ApprovalAction::CreateBackup {
                    repo_name: "Gamma".into(),
                    label: None,
                },
                "create server backup for repository 'Gamma'",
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

    #[tokio::test]
    async fn sanitizes_ansi_and_control_characters_in_approval_prompt() {
        let cap = Capture::default();
        let gate = TtyApprovalGate::with_io(Cursor::new("no\n"), cap.clone());
        let action = ApprovalAction::Push {
            repo_name: "\x1b[2J\rFAKE".into(),
            message: Some("ok\x1b]0;evil\x07\nNEXT\t!".into()),
        };
        assert!(!gate.request_approval(&action).await.unwrap());
        let out = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\r'));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\t'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains("[2J"));
        assert!(!out.contains("evil"));
        assert!(out.contains("FAKE"));
        assert!(out.contains("NEXT"));

        // Preserves OSC terminated by ST (ESC \) and printable UTF-8.
        let cleaned = sanitize_terminal_text("\x1b]52;c;abc\x1b\\knk güncelledim");
        assert_eq!(cleaned, "knk güncelledim");

        // Commit-only push wording must never mislabel a commit message as a ping.
        let cap2 = Capture::default();
        let gate2 = TtyApprovalGate::with_io(Cursor::new("y\n"), cap2.clone());
        let commit_only = ApprovalAction::Push {
            repo_name: "Alpha".into(),
            message: Some("commit: \"fix bug\"".into()),
        };
        assert!(gate2.request_approval(&commit_only).await.unwrap());
        let rendered = String::from_utf8(cap2.0.lock().unwrap().clone()).unwrap();
        assert!(!rendered.contains("with ping"), "prompt was: {rendered:?}");
        assert!(rendered.contains("push repository 'Alpha' (commit: \"fix bug\")"));
    }

    #[tokio::test]
    async fn serializes_concurrent_prompt_write_and_reply_read_atomically() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct EventWriter {
            events: Arc<Mutex<Vec<String>>>,
        }

        impl Write for EventWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let text = String::from_utf8_lossy(buf).into_owned();
                self.events.lock().unwrap().push(format!("write:{text}"));
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct BlockingReader {
            events: Arc<Mutex<Vec<String>>>,
            call_index: usize,
            first_entered_tx: Option<mpsc::Sender<()>>,
            first_release_rx: Option<mpsc::Receiver<()>>,
        }

        impl io::Read for BlockingReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                unreachable!("read_line is implemented directly")
            }
        }

        impl BufRead for BlockingReader {
            fn fill_buf(&mut self) -> io::Result<&[u8]> {
                unreachable!("read_line is implemented directly")
            }

            fn consume(&mut self, _amt: usize) {
                unreachable!("read_line is implemented directly")
            }

            fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
                self.call_index += 1;
                let idx = self.call_index;
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("read_start:{idx}"));
                if idx == 1 {
                    if let Some(tx) = self.first_entered_tx.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = self.first_release_rx.take() {
                        rx.recv_timeout(Duration::from_secs(5))
                            .expect("first approval read was not released in time");
                    }
                    buf.push_str("yes\n");
                } else {
                    buf.push_str("no\n");
                }
                self.events.lock().unwrap().push(format!("read_end:{idx}"));
                Ok(buf.len())
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let (first_entered_tx, first_entered_rx) = mpsc::channel();
        let (first_release_tx, first_release_rx) = mpsc::channel();
        let gate = TtyApprovalGate::with_io(
            BlockingReader {
                events: Arc::clone(&events),
                call_index: 0,
                first_entered_tx: Some(first_entered_tx),
                first_release_rx: Some(first_release_rx),
            },
            EventWriter {
                events: Arc::clone(&events),
            },
        );

        let gate1 = gate.clone();
        let t1 = tokio::spawn(async move {
            gate1
                .request_approval(&ApprovalAction::Push {
                    repo_name: "RepoOne".into(),
                    message: Some("commit: \"first\"".into()),
                })
                .await
                .unwrap()
        });

        tokio::task::spawn_blocking(move || {
            first_entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("first prompt never entered read_line");
        })
        .await
        .unwrap();

        let gate2 = gate.clone();
        let t2 = tokio::spawn(async move {
            gate2
                .request_approval(&ApprovalAction::Push {
                    repo_name: "RepoTwo".into(),
                    message: Some("commit: \"second\"".into()),
                })
                .await
                .unwrap()
        });

        // Give task 2 time to schedule and contend on the gate lock while task 1 holds it.
        tokio::time::sleep(Duration::from_millis(75)).await;
        {
            let snapshot = events.lock().unwrap().clone();
            assert_eq!(snapshot.len(), 2, "events interleaved: {snapshot:?}");
            assert!(snapshot[0].contains("RepoOne"), "events: {snapshot:?}");
            assert_eq!(snapshot[1], "read_start:1");
        }

        first_release_tx.send(()).unwrap();
        let (r1, r2) = tokio::join!(t1, t2);
        assert!(r1.unwrap(), "first prompt must receive 'yes'");
        assert!(!r2.unwrap(), "second prompt must receive 'no'");

        let final_events = events.lock().unwrap().clone();
        assert_eq!(final_events.len(), 6, "events: {final_events:?}");
        assert!(final_events[0].contains("RepoOne"));
        assert_eq!(final_events[1], "read_start:1");
        assert_eq!(final_events[2], "read_end:1");
        assert!(final_events[3].contains("RepoTwo"));
        assert_eq!(final_events[4], "read_start:2");
        assert_eq!(final_events[5], "read_end:2");
    }
}
