//! Domain-zone and zone-record MCP tools (list, create, update, delete)
//! over the TLS admin.

use dnscraft_mcp::backend::BackendError;
use dnscraft_mcp::dto::{
    DeleteZoneRecordParams, DeleteZoneRecordResult, DomainZoneSummary, ListDomainZonesResult,
    ListZoneRecordsResult, ZoneRecord, ZoneRecordWriteParams, ZoneRecordWriteResult,
};
use serde_json::{Value, json};

use crate::tls::TlsAdmin;

use super::ControlMcpBackend;

/// Zone records per page for the MCP reads and the update/delete lookups.
const ZONE_PAGE_SIZE: u32 = 100;

/// Reads a `u32` count from a zone-page body, `0` when absent.
fn body_u32(body: &Value, key: &str) -> u32 {
    body.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0)
}

/// The record type key: the TLS adapter emits `record_type`, older rows `type`.
fn record_type_of(row: &Value) -> Option<&str> {
    row.get("record_type")
        .or_else(|| row.get("type"))
        .and_then(Value::as_str)
}

/// The records of one zone page, skipping rows without an id.
fn zone_record_rows(body: &Value) -> Vec<ZoneRecord> {
    body.get("records")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    Some(ZoneRecord {
                        id: row.get("id")?.as_str()?.to_owned(),
                        name: row.get("name")?.as_str()?.to_owned(),
                        r#type: record_type_of(row)?.to_owned(),
                        content: row.get("content")?.as_str()?.to_owned(),
                        proxied: row.get("proxied").and_then(Value::as_bool).unwrap_or(false),
                        ttl: body_u32(row, "ttl"),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Finds one zone record by id, reading pages until it appears or the zone ends.
async fn find_zone_record(
    admin: &dyn TlsAdmin,
    zone_id: &str,
    record_id: &str,
) -> Result<Option<ZoneRecord>, BackendError> {
    let mut page = 1;
    loop {
        let body = admin
            .domain_zone_records(zone_id, page, ZONE_PAGE_SIZE, None)
            .await
            .map_err(|err| BackendError::Internal {
                message: err.to_string(),
            })?;
        if let Some(found) = zone_record_rows(&body)
            .into_iter()
            .find(|record| record.id == record_id)
        {
            return Ok(Some(found));
        }
        if page >= body_u32(&body, "total_pages") {
            return Ok(None);
        }
        page += 1;
    }
}

pub(super) async fn write_zone_record(
    backend: &ControlMcpBackend,
    params: ZoneRecordWriteParams,
    update: bool,
) -> Result<ZoneRecordWriteResult, BackendError> {
    let admin = backend
        .inner
        .tls_admin
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "domain zones not configured".into(),
        })?;
    // An update starts from the stored record, so omitted proxied/ttl keep
    // their current values. A record that cannot be found is refused.
    let before = match (update, params.record_id.as_deref()) {
        (true, Some(record_id)) => Some(
            find_zone_record(admin.as_ref(), &params.zone_id, record_id)
                .await?
                .ok_or_else(|| BackendError::NotFound {
                    what: format!("record {record_id}"),
                })?,
        ),
        _ => None,
    };
    let body = json!({
        "name": params.name,
        "type": params.r#type,
        "content": params.content,
        "proxied": params.proxied.or(before.as_ref().map(|r| r.proxied)).unwrap_or(false),
        "ttl": params.ttl.or(before.as_ref().map(|r| r.ttl)).unwrap_or(1),
    });
    let record = if update {
        let record_id = params.record_id.as_deref().ok_or(BackendError::Internal {
            message: "record_id required".into(),
        })?;
        admin
            .update_domain_zone_record(&params.zone_id, record_id, body)
            .await
    } else {
        admin.create_domain_zone_record(&params.zone_id, body).await
    }
    .map_err(|err| BackendError::Internal {
        message: err.to_string(),
    })?;
    Ok(ZoneRecordWriteResult {
        zone_id: params.zone_id,
        before,
        record: ZoneRecord {
            id: record
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            name: record
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            r#type: record_type_of(&record).unwrap_or("").to_owned(),
            content: record
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned(),
            proxied: record
                .get("proxied")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            ttl: record.get("ttl").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        },
    })
}

pub(super) async fn list_domain_zones(
    backend: &ControlMcpBackend,
) -> Result<ListDomainZonesResult, BackendError> {
    let admin = backend
        .inner
        .tls_admin
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "domain zones not configured".into(),
        })?;
    let attached = admin
        .attached_domain_zones()
        .await
        .map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?;
    let zones = attached
        .get("zones")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|zone| {
                    let name = zone.get("name")?.as_str()?;
                    let id = zone.get("id").and_then(|v| v.as_str()).unwrap_or(name);
                    Some(DomainZoneSummary {
                        id: id.to_owned(),
                        name: name.to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ListDomainZonesResult { zones })
}

pub(super) async fn list_zone_records(
    backend: &ControlMcpBackend,
    zone_id: &str,
    page: u32,
) -> Result<ListZoneRecordsResult, BackendError> {
    let admin = backend
        .inner
        .tls_admin
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "domain zones not configured".into(),
        })?;
    let body = admin
        .domain_zone_records(zone_id, page, ZONE_PAGE_SIZE, None)
        .await
        .map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?;
    Ok(ListZoneRecordsResult {
        zone_id: zone_id.to_owned(),
        records: zone_record_rows(&body),
        page,
        total_count: body_u32(&body, "total_count"),
        total_pages: body_u32(&body, "total_pages"),
    })
}

pub(super) async fn delete_zone_record(
    backend: &ControlMcpBackend,
    params: DeleteZoneRecordParams,
) -> Result<DeleteZoneRecordResult, BackendError> {
    let admin = backend
        .inner
        .tls_admin
        .as_ref()
        .ok_or(BackendError::Internal {
            message: "domain zones not configured".into(),
        })?;
    // Read the record first so the audit keeps the old value.
    let before = find_zone_record(admin.as_ref(), &params.zone_id, &params.record_id).await?;
    admin
        .delete_domain_zone_record(&params.zone_id, &params.record_id)
        .await
        .map_err(|err| BackendError::Internal {
            message: err.to_string(),
        })?;
    Ok(DeleteZoneRecordResult {
        deleted: true,
        zone_id: params.zone_id,
        record_id: params.record_id,
        before,
    })
}
