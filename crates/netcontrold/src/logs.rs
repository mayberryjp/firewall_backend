use anyhow::Result;
use netcontrol_core::{DiskLog, LOG_MESSAGE_BYTES};
use std::{io::Write, path::Path};
use tracing_subscriber::fmt::writer::MakeWriterExt;

pub(crate) fn http_error(stage: &'static str, error: reqwest::Error) -> anyhow::Error {
    use std::error::Error;
    use std::io::ErrorKind;

    let mut cause = error.source();
    let mut io_error = None;
    let mut tls_error = None;
    while let Some(source) = cause {
        if let Some(error) = source.downcast_ref::<std::io::Error>() {
            io_error = Some(error);
        }
        if let Some(error) = source.downcast_ref::<rustls::Error>() {
            tls_error = Some(error);
        }
        cause = source.source();
    }
    // Library error text can contain URLs, credentials or peer-controlled content.
    let reason = if error.is_timeout() {
        "request timed out"
    } else if matches!(tls_error, Some(rustls::Error::InvalidCertificate(_))) {
        "TLS certificate validation failed; check trust, hostname and clock"
    } else if tls_error.is_some() {
        "TLS handshake failed"
    } else if let Some(error) = io_error {
        match error.kind() {
            ErrorKind::ConnectionRefused => "connection refused; check remote listener and port",
            ErrorKind::ConnectionReset => "connection reset by peer",
            ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof => {
                "connection closed or interrupted"
            }
            ErrorKind::PermissionDenied => {
                "socket permission denied; check interface-binding privileges and firewall policy"
            }
            ErrorKind::AddrNotAvailable => "source address unavailable; check selected interface",
            ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => {
                "network or host unreachable; check selected interface and routing"
            }
            ErrorKind::TimedOut => "network operation timed out",
            _ => "network I/O failed; check DNS, routing, interface and TLS",
        }
    } else if error.is_connect() {
        "connection failed; check host DNS, routing, selected interface and TLS"
    } else if error.is_body() {
        "response body transfer failed"
    } else if error.is_decode() {
        "response decoding failed"
    } else if error.is_builder() {
        "HTTP client or request configuration invalid"
    } else if error.is_redirect() {
        "HTTP redirect failed"
    } else {
        "HTTP request failed"
    };
    let status = error
        .status()
        .map(|status| format!(" (HTTP {})", status.as_u16()))
        .unwrap_or_default();
    let os_code = io_error
        .and_then(std::io::Error::raw_os_error)
        .map(|code| format!(" (OS error {code})"))
        .unwrap_or_default();
    anyhow::anyhow!("{stage}: {reason}{status}{os_code}")
}

struct EventWriter {
    log: DiskLog,
    buffer: Vec<u8>,
}

impl Write for EventWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            let complete = part.last() == Some(&b'\n');
            let content = if complete {
                &part[..part.len() - 1]
            } else {
                part
            };
            if self.buffer.len() + content.len() > LOG_MESSAGE_BYTES {
                return Err(std::io::Error::other(
                    "daemon log event exceeds 65000 bytes",
                ));
            }
            self.buffer.extend_from_slice(content);
            if complete {
                let text = std::str::from_utf8(&self.buffer).map_err(std::io::Error::other)?;
                self.log.append(text).map_err(std::io::Error::other)?;
                self.buffer.clear();
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.log.sync().map_err(std::io::Error::other)
    }
}

pub fn configure(directory: Option<&Path>) -> Result<Option<DiskLog>> {
    let log = directory
        .map(|path| DiskLog::open(&path.join("logs").join("netcontrol")))
        .transpose()?;
    if let Some(log) = &log {
        let writer_log = log.clone();
        let writer = move || EventWriter {
            log: writer_log.clone(),
            buffer: Vec::new(),
        };
        tracing_subscriber::fmt()
            .json()
            .with_writer(writer.and(std::io::stderr))
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize daemon logging: {error}"))?;
    } else {
        tracing_subscriber::fmt()
            .json()
            .with_writer(std::io::stderr)
            .try_init()
            .map_err(|error| anyhow::anyhow!("initialize daemon logging: {error}"))?;
    }
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcontrol_core::LogQuery;

    #[tokio::test]
    async fn http_diagnostics_distinguish_timeouts_and_status_without_peer_text_or_urls() {
        use axum::{Router, routing::get};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route(
                "/timeout",
                get(|| async {
                    std::future::pending::<()>().await;
                    "never"
                }),
            )
            .route(
                "/rejected",
                get(|| async {
                    (
                        axum::http::StatusCode::FORBIDDEN,
                        "synthetic-private-provider-message",
                    )
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(100))
            .build()
            .unwrap();
        let timeout = client
            .get(format!("{url}/timeout?token=synthetic-secret"))
            .send()
            .await
            .unwrap_err();
        let timeout = http_error("synthetic request", timeout).to_string();
        assert!(timeout.contains("timed out"), "{timeout}");
        let rejected = client
            .get(format!("{url}/rejected?token=synthetic-secret"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap_err();
        let rejected = http_error("synthetic request", rejected).to_string();
        assert!(rejected.contains("HTTP 403"), "{rejected}");
        let invalid = client
            .get("invalid://synthetic-secret")
            .send()
            .await
            .unwrap_err();
        let invalid = http_error("synthetic request", invalid).to_string();
        assert!(invalid.contains("configuration invalid"), "{invalid}");
        for message in [timeout, rejected, invalid] {
            assert!(!message.contains("synthetic-secret"), "{message}");
            assert!(!message.contains("provider-message"), "{message}");
            assert!(!message.contains("127.0.0.1"), "{message}");
        }
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn tracing_diagnostics_are_queryable_after_reopening_storage() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("logs");
        let log = DiskLog::open(&path).unwrap();
        let sink = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || EventWriter {
                log: sink.clone(),
                buffer: Vec::new(),
            })
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(component = "synthetic", "daemon generated event");
            tracing::error!(component = "synthetic-worker", "worker generated failure");
        });
        drop(log);
        let reopened = DiskLog::open(&path).unwrap();
        let page = reopened.read(&LogQuery::parse("").unwrap()).unwrap();
        assert_eq!(page.entries.len(), 2);
        let first: serde_json::Value = serde_json::from_str(&page.entries[0].message).unwrap();
        let second: serde_json::Value = serde_json::from_str(&page.entries[1].message).unwrap();
        assert_eq!(first["fields"]["message"], "daemon generated event");
        assert_eq!(second["level"], "ERROR");
    }

    #[test]
    fn daemon_events_are_captured_once_despite_fragmented_writes() {
        let directory = tempfile::tempdir().unwrap();
        let log = DiskLog::open(&directory.path().join("logs")).unwrap();
        let mut writer = EventWriter {
            log: log.clone(),
            buffer: Vec::new(),
        };
        writer.write_all(b"{\"message\":\"synthetic").unwrap();
        assert!(
            log.read(&LogQuery::parse("").unwrap())
                .unwrap()
                .entries
                .is_empty()
        );
        writer
            .write_all(b" event\"}\n{\"message\":\"second\"}\n")
            .unwrap();
        writer.flush().unwrap();
        let page = log.read(&LogQuery::parse("").unwrap()).unwrap();
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].message, "{\"message\":\"synthetic event\"}");
        assert!(
            writer
                .write_all(&vec![b'x'; LOG_MESSAGE_BYTES + 1])
                .is_err()
        );
    }
}
