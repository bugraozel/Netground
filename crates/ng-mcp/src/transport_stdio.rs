//! Bounded newline-delimited JSON-RPC 2.0 `stdio` transport for `ng-mcp`.

use std::sync::Arc;

use ng_sync::SyncTransport;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::protocol::{
    handle_jsonrpc_message, jsonrpc_error_response, ERR_INVALID_REQUEST, ERR_PARSE_ERROR,
    MAX_JSONRPC_FRAME_BYTES,
};
use crate::router::McpRouter;
use crate::McpError;

enum LineRead {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

/// Serve MCP requests over newline-delimited `stdio` streams.
///
/// Only JSON-RPC 2.0 responses terminated by `\n` are written to `writer`. Lines exceeding
/// [`MAX_JSONRPC_FRAME_BYTES`] are drained without unbounded buffering, return a JSON-RPC
/// `-32600` error response, and keep the loop alive for subsequent messages.
pub async fn serve_stdio<T, R, W>(
    router: Arc<McpRouter<T>>,
    agent_id: String,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpError>
where
    T: SyncTransport,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let response = match read_bounded_line(&mut reader, MAX_JSONRPC_FRAME_BYTES).await? {
            LineRead::Eof => break,
            LineRead::Oversized => Some(jsonrpc_error_response(
                Value::Null,
                ERR_INVALID_REQUEST,
                "frame exceeds 2 MiB limit",
            )),
            LineRead::Line(bytes) => match std::str::from_utf8(&bytes) {
                Ok(line) if line.trim().is_empty() => None,
                Ok(line) => handle_jsonrpc_message(&router, &agent_id, line).await,
                Err(_) => Some(jsonrpc_error_response(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    "invalid UTF-8 in JSON-RPC frame",
                )),
            },
        };

        if let Some(resp) = response {
            writer.write_all(resp.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }

    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<LineRead, std::io::Error> {
    let mut buf = Vec::new();
    let mut oversized = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if oversized || buf.len() > max_bytes {
                return Ok(LineRead::Oversized);
            }
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !oversized {
                let segment = &available[..nl_pos];
                // Allow one extra byte while accumulating so a trailing '\r' before '\n' fits.
                if buf.len().saturating_add(segment.len()) > max_bytes.saturating_add(1) {
                    oversized = true;
                } else {
                    buf.extend_from_slice(segment);
                    if buf.ends_with(b"\r") {
                        buf.pop();
                    }
                    if buf.len() > max_bytes {
                        oversized = true;
                    }
                }
                if oversized {
                    buf = Vec::new();
                }
            }
            reader.consume(nl_pos + 1);
            return if oversized {
                Ok(LineRead::Oversized)
            } else {
                Ok(LineRead::Line(buf))
            };
        }

        let chunk_len = available.len();
        if !oversized {
            if buf.len().saturating_add(chunk_len) > max_bytes.saturating_add(1) {
                oversized = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(available);
            }
        }
        reader.consume(chunk_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncRead;

    struct ChunkedReader<'a> {
        chunks: Vec<&'a [u8]>,
        pos: usize,
        offset: usize,
    }

    impl AsyncRead for ChunkedReader<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            unreachable!("fill_buf is used directly")
        }
    }

    impl AsyncBufRead for ChunkedReader<'_> {
        fn poll_fill_buf(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
            let me = self.get_mut();
            while me.pos < me.chunks.len() {
                let slice = &me.chunks[me.pos][me.offset..];
                if !slice.is_empty() {
                    return Poll::Ready(Ok(slice));
                }
                me.pos += 1;
                me.offset = 0;
            }
            Poll::Ready(Ok(&[]))
        }

        fn consume(self: Pin<&mut Self>, amt: usize) {
            self.get_mut().offset += amt;
        }
    }

    #[tokio::test]
    async fn read_bounded_line_handles_split_crlf_at_exact_limit() {
        let exact = b"abcd\r";
        let mut reader = ChunkedReader {
            chunks: vec![exact, b"\nok\n"],
            pos: 0,
            offset: 0,
        };
        match read_bounded_line(&mut reader, 4).await.unwrap() {
            LineRead::Line(bytes) => assert_eq!(bytes, b"abcd"),
            _ => panic!("expected exact-limit CRLF line to succeed"),
        }
        match read_bounded_line(&mut reader, 4).await.unwrap() {
            LineRead::Line(bytes) => assert_eq!(bytes, b"ok"),
            _ => panic!("expected following line to remain aligned"),
        }
    }

    #[tokio::test]
    async fn read_bounded_line_rejects_one_byte_over_limit_and_eof_without_nl() {
        let mut reader = ChunkedReader {
            chunks: vec![b"abcde", b"\nok\n"],
            pos: 0,
            offset: 0,
        };
        assert!(matches!(
            read_bounded_line(&mut reader, 4).await.unwrap(),
            LineRead::Oversized
        ));
        match read_bounded_line(&mut reader, 4).await.unwrap() {
            LineRead::Line(bytes) => assert_eq!(bytes, b"ok"),
            _ => panic!("expected following line to stay synchronized"),
        }

        let mut eof_reader = ChunkedReader {
            chunks: vec![b"abcde"],
            pos: 0,
            offset: 0,
        };
        assert!(matches!(
            read_bounded_line(&mut eof_reader, 4).await.unwrap(),
            LineRead::Oversized
        ));
    }
}
