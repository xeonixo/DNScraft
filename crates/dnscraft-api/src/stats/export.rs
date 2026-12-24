//! Streaming CSV/NDJSON export of the stored query log.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use hyper::body::{Body as HttpBody, Bytes, Frame};
use serde_json::Value as Json;
use tokio::sync::mpsc;

use crate::error::ControlApiError;
use crate::query_log::{QueryLog, QueryLogFilter};

const EXPORT_PAGE_ROWS: u32 = 512;
const EXPORT_CHANNEL_DEPTH: usize = 16;

/// CSV columns exported for the documented query-log record schema.
const CSV_COLUMNS: &[&str] = &[
    "id",
    "time",
    "node_id",
    "listener_id",
    "protocol",
    "source_ip",
    "source_ip_truncated",
    "client_id",
    "client_name",
    "query_name",
    "query_type",
    "query_class",
    "view_id",
    "profile_id",
    "answer_source",
    "dnssec",
    "rcode",
    "answer_size",
];

/// Export wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportFormat {
    /// Streaming NDJSON (one stored record per line).
    Ndjson,
    /// Streaming CSV projection of the documented record schema.
    Csv,
}

impl ExportFormat {
    /// Response content type.
    pub(crate) fn content_type(self) -> &'static str {
        match self {
            Self::Ndjson => "application/x-ndjson",
            Self::Csv => "text/csv; charset=utf-8",
        }
    }

    /// Download file name.
    pub(crate) fn file_name(self) -> &'static str {
        match self {
            Self::Ndjson => "query-log.ndjson",
            Self::Csv => "query-log.csv",
        }
    }
}

/// Streams the filtered query log as a response body.
///
/// The first page is fetched before the response is built so a storage failure
/// is a normal `control_api.query_log.export` 500; later pages are streamed
/// from SQLite in `rowid` order and written to the body incrementally.
pub(crate) async fn export_body(
    log: Arc<QueryLog>,
    filter: QueryLogFilter,
    format: ExportFormat,
) -> Result<Body, ControlApiError> {
    let first_page = log.export_records(&filter, 0, EXPORT_PAGE_ROWS).await?;
    let (tx, rx) = mpsc::channel::<Result<Bytes, ControlApiError>>(EXPORT_CHANNEL_DEPTH);
    tokio::spawn(async move {
        stream_export(&log, &filter, first_page, format, &tx).await;
    });
    Ok(Body::new(ChannelBody { rx }))
}

/// Writes the header (CSV) and every page to `tx` until the export ends or the
/// client disconnects.
async fn stream_export(
    log: &QueryLog,
    filter: &QueryLogFilter,
    first_page: Vec<(i64, String)>,
    format: ExportFormat,
    tx: &mpsc::Sender<Result<Bytes, ControlApiError>>,
) {
    if format == ExportFormat::Csv {
        let header = format!("{}\n", CSV_COLUMNS.join(","));
        if tx.send(Ok(Bytes::from(header))).await.is_err() {
            return;
        }
    }
    let mut page = first_page;
    while !page.is_empty() {
        let cursor = page.last().map_or(0, |(rowid, _)| *rowid);
        let chunk = match format {
            ExportFormat::Ndjson => Ok(ndjson_chunk(&page)),
            ExportFormat::Csv => csv_chunk(&page),
        };
        match chunk {
            Ok(chunk) => {
                if tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = tx.send(Err(error)).await;
                return;
            }
        }
        page = match log.export_records(filter, cursor, EXPORT_PAGE_ROWS).await {
            Ok(page) => page,
            Err(error) => {
                let _ = tx.send(Err(error)).await;
                return;
            }
        };
    }
}

/// Renders one NDJSON chunk (stored records, one per line).
fn ndjson_chunk(page: &[(i64, String)]) -> String {
    let mut chunk = String::new();
    for (_, raw) in page {
        chunk.push_str(raw);
        chunk.push('\n');
    }
    chunk
}

/// Renders one CSV chunk.
fn csv_chunk(page: &[(i64, String)]) -> Result<String, ControlApiError> {
    let mut chunk = String::new();
    for (_, raw) in page {
        chunk.push_str(&csv_row(raw)?);
    }
    Ok(chunk)
}

/// Projects one stored record onto [`CSV_COLUMNS`].
fn csv_row(raw: &str) -> Result<String, ControlApiError> {
    let record: Json =
        serde_json::from_str(raw).map_err(|error| ControlApiError::QueryLogExport {
            message: format!("stored query-log record is not valid JSON: {error}"),
        })?;
    let fields = [
        json_field(&record, &["id"]),
        json_field(&record, &["time"]),
        json_field(&record, &["node_id"]),
        json_field(&record, &["listener_id"]),
        json_field(&record, &["protocol"]),
        json_field(&record, &["source_ip"]),
        json_field(&record, &["source_ip_truncated"]),
        json_field(&record, &["client_id"]),
        json_field(&record, &["client", "display_name"]),
        json_field(&record, &["query", "name"]),
        json_field(&record, &["query", "type"]),
        json_field(&record, &["query", "class"]),
        json_field(&record, &["view_id"]),
        json_field(&record, &["profile_id"]),
        json_field(&record, &["answer_source"]),
        json_field(&record, &["dnssec"]),
        json_field(&record, &["rcode"]),
        json_field(&record, &["answer_size"]),
    ];
    let mut row = fields
        .iter()
        .map(|field| csv_escape(field))
        .collect::<Vec<_>>()
        .join(",");
    row.push('\n');
    Ok(row)
}

/// Reads a nested JSON scalar as text (`""` for absent/null).
fn json_field(record: &Json, path: &[&str]) -> String {
    let mut current = record;
    for key in path {
        match current.get(*key) {
            Some(value) => current = value,
            None => return String::new(),
        }
    }
    match current {
        Json::Null => String::new(),
        Json::String(value) => value.clone(),
        other => other.to_string(),
    }
}

/// Quotes a CSV field when it contains a comma, quote or line break, and
/// neutralises spreadsheet formula injection (a leading `=`, `+`, `-`, `@`,
/// tab or CR) with the standard single-quote prefix.
fn csv_escape(field: &str) -> String {
    let field = if field
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{field}")
    } else {
        field.to_owned()
    };
    if field
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

/// Response body backed by a bounded channel of rendered chunks.
pub(crate) struct ChannelBody {
    pub(crate) rx: mpsc::Receiver<Result<Bytes, ControlApiError>>,
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = ControlApiError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut().rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn csv_escape_quotes_only_when_needed() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("a\"b"), "\"a\"\"b\"");
        assert_eq!(csv_escape("a\nb"), "\"a\nb\"");
    }

    #[test]
    fn csv_escape_neutralises_formula_injection() {
        for field in [
            "=1+1",
            "+cmd|' /C calc'!A0",
            "-2+3",
            "@SUM(A1)",
            "\t=HYPERLINK(\"http://example.net\")",
        ] {
            let escaped = csv_escape(field);
            assert!(
                !escaped.starts_with(&['=', '+', '-', '@', '\t'][..]),
                "{field:?} escaped to {escaped:?}"
            );
        }
        assert_eq!(csv_escape("=1+1"), "'=1+1");
        assert_eq!(csv_escape("+1+1"), "'+1+1");
    }

    #[test]
    fn json_field_reads_nested_scalars() {
        let record = serde_json::json!({
            "client": { "display_name": "iPhone" },
            "client_id": null,
            "answer_size": 184,
        });
        assert_eq!(json_field(&record, &["client", "display_name"]), "iPhone");
        assert_eq!(json_field(&record, &["client_id"]), "");
        assert_eq!(json_field(&record, &["missing"]), "");
        assert_eq!(json_field(&record, &["answer_size"]), "184");
    }
}
