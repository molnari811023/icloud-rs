//! iCloud Reminders service (CloudKit `com.apple.reminders`, zone `Reminders`).

use std::io::{Read, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, NaiveDate, Utc};
use flate2::Compression;
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cloudkit::CloudKitClient;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

const REMINDERS_PATH: &str = "database/1/com.apple.reminders/production/private";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReminderList {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReminderItem {
    pub id: String,
    pub list_id: Option<String>,
    pub title: String,
    pub notes: Option<String>,
    pub completed: bool,
    pub priority: i64,
    pub due_date_ms: Option<i64>,
}

pub struct RemindersService<'a> {
    ck: CloudKitClient<'a>,
}

impl<'a> RemindersService<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            ck: CloudKitClient::new(http, ckdatabase_root, params),
        }
    }

    async fn fetch_zone_records(&self) -> Result<Value> {
        let body = json!({
            "zones": [{
                "zoneID": { "zoneName": "Reminders", "zoneType": "REGULAR_CUSTOM_ZONE" },
                "resultsLimit": 200
            }]
        });
        match self
            .ck
            .post(&format!("{REMINDERS_PATH}/changes/zone"), &body)
            .await
        {
            Ok(val) => {
                if let Some(zone) = val.get("zones").and_then(Value::as_array).and_then(|a| a.first()) {
                    if zone.get("serverErrorCode").and_then(Value::as_str) == Some("ZONE_NOT_FOUND") {
                        return Ok(json!({ "records": [] }));
                    }
                    return Ok(zone.clone());
                }
                Ok(json!({ "records": [] }))
            }
            Err(IcloudError::ZoneNotFound(_)) => Ok(json!({ "records": [] })),
            Err(e) => Err(e),
        }
    }

    pub async fn lists(&self) -> Result<Vec<ReminderList>> {
        let zone = self.fetch_zone_records().await?;
        Ok(parse_lists(&zone))
    }

    pub async fn items(&self, include_completed: bool, limit: usize) -> Result<Vec<ReminderItem>> {
        let zone = self.fetch_zone_records().await?;
        let mut rows = parse_reminders(&zone);
        if !include_completed {
            rows.retain(|r| !r.completed);
        }
        rows.truncate(limit);
        Ok(rows)
    }

    async fn find_record_change_tag(&self, record_name: &str) -> Result<Option<String>> {
        let zone = self.fetch_zone_records().await?;
        let target = normalize_reminder_record_name(record_name);
        if let Some(arr) = zone.get("records").and_then(Value::as_array) {
            for rec in arr {
                if rec.get("recordName").and_then(Value::as_str) == Some(target.as_str()) {
                    return Ok(rec
                        .get("recordChangeTag")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned));
                }
            }
        }
        Ok(None)
    }

    /// Create a new Reminder in the given list (or the first available list if omitted).
    pub async fn add(
        &self,
        title: &str,
        notes: Option<&str>,
        list_id: Option<&str>,
        due_date: Option<&str>,
        priority: i64,
    ) -> Result<Value> {
        let resolved_list = match list_id {
            Some(id) => id.to_string(),
            None => self
                .lists()
                .await?
                .into_iter()
                .next()
                .map(|l| l.id)
                .ok_or_else(|| IcloudError::Other("no Reminders list found in account".into()))?,
        };
        let reminder_uuid = Uuid::new_v4().to_string().to_uppercase();
        let record_name = format!("Reminder/{reminder_uuid}");
        let now_ms = Utc::now().timestamp_millis();

        let title_doc = encode_crdt_document(title);
        let notes_doc = encode_crdt_document(notes.unwrap_or(""));
        let token_map = generate_resolution_token_map(&[
            "allDay",
            "titleDocument",
            "notesDocument",
            "priority",
            "creationDate",
            "list",
            "flagged",
            "completed",
            "completionDate",
            "lastModifiedDate",
            "dueDate",
            "timeZone",
        ]);

        let mut fields = serde_json::Map::new();
        fields.insert("AllDay".into(), json!({ "type": "INT64", "value": 0 }));
        fields.insert("Completed".into(), json!({ "type": "INT64", "value": 0 }));
        fields.insert(
            "CompletionDate".into(),
            json!({ "type": "TIMESTAMP", "value": Value::Null }),
        );
        fields.insert(
            "CreationDate".into(),
            json!({ "type": "TIMESTAMP", "value": now_ms }),
        );
        fields.insert("Deleted".into(), json!({ "type": "INT64", "value": 0 }));
        fields.insert("Flagged".into(), json!({ "type": "INT64", "value": 0 }));
        fields.insert("Imported".into(), json!({ "type": "INT64", "value": 0 }));
        fields.insert(
            "LastModifiedDate".into(),
            json!({ "type": "TIMESTAMP", "value": now_ms }),
        );
        fields.insert(
            "List".into(),
            json!({
                "type": "REFERENCE",
                "value": { "recordName": resolved_list, "action": "VALIDATE" }
            }),
        );
        fields.insert(
            "NotesDocument".into(),
            json!({ "type": "STRING", "value": notes_doc }),
        );
        fields.insert(
            "Priority".into(),
            json!({ "type": "INT64", "value": priority }),
        );
        fields.insert(
            "ResolutionTokenMap".into(),
            json!({ "type": "STRING", "value": token_map }),
        );
        fields.insert(
            "TitleDocument".into(),
            json!({ "type": "STRING", "value": title_doc }),
        );

        if let Some(due_str) = due_date {
            let due_ms = parse_due_date_ms(due_str)?;
            fields.insert(
                "DueDate".into(),
                json!({ "type": "TIMESTAMP", "value": due_ms }),
            );
            fields.insert("TimeZone".into(), json!({ "type": "STRING", "value": "UTC" }));
        }

        let body = json!({
            "zoneID": { "zoneName": "Reminders", "zoneType": "REGULAR_CUSTOM_ZONE" },
            "atomic": false,
            "operations": [{
                "operationType": "create",
                "record": {
                    "recordName": record_name,
                    "recordType": "Reminder",
                    "parent": { "recordName": resolved_list },
                    "fields": Value::Object(fields)
                }
            }]
        });
        let resp = self
            .ck
            .post(&format!("{REMINDERS_PATH}/records/modify"), &body)
            .await?;
        check_ck_modify_errors(&resp, "create reminder")?;
        Ok(resp)
    }

    /// Mark a reminder as completed (or uncompleted).
    pub async fn set_completed(&self, reminder_id: &str, completed: bool) -> Result<Value> {
        let record_name = normalize_reminder_record_name(reminder_id);
        let change_tag = self.find_record_change_tag(&record_name).await?;
        let now_ms = Utc::now().timestamp_millis();
        let token_map = generate_resolution_token_map(&[
            "completed",
            "completionDate",
            "lastModifiedDate",
        ]);
        let mut record = json!({
            "recordName": record_name,
            "recordType": "Reminder",
            "fields": {
                "Completed": { "type": "INT64", "value": if completed { 1 } else { 0 } },
                "CompletionDate": { "type": "TIMESTAMP", "value": if completed { json!(now_ms) } else { Value::Null } },
                "LastModifiedDate": { "type": "TIMESTAMP", "value": now_ms },
                "ResolutionTokenMap": { "type": "STRING", "value": token_map }
            }
        });
        if let Some(tag) = change_tag {
            record["recordChangeTag"] = json!(tag);
        }
        let body = json!({
            "zoneID": { "zoneName": "Reminders", "zoneType": "REGULAR_CUSTOM_ZONE" },
            "atomic": false,
            "operations": [{
                "operationType": "update",
                "record": record
            }]
        });
        let resp = self
            .ck
            .post(&format!("{REMINDERS_PATH}/records/modify"), &body)
            .await?;
        check_ck_modify_errors(&resp, "update reminder")?;
        Ok(resp)
    }

    /// Soft-delete a reminder (`Deleted: 1`).
    pub async fn delete(&self, reminder_id: &str) -> Result<Value> {
        let record_name = normalize_reminder_record_name(reminder_id);
        let change_tag = self.find_record_change_tag(&record_name).await?;
        let now_ms = Utc::now().timestamp_millis();
        let token_map = generate_resolution_token_map(&["deleted", "lastModifiedDate"]);
        let mut record = json!({
            "recordName": record_name,
            "recordType": "Reminder",
            "fields": {
                "Deleted": { "type": "INT64", "value": 1 },
                "LastModifiedDate": { "type": "TIMESTAMP", "value": now_ms },
                "ResolutionTokenMap": { "type": "STRING", "value": token_map }
            }
        });
        if let Some(tag) = change_tag {
            record["recordChangeTag"] = json!(tag);
        }
        let body = json!({
            "zoneID": { "zoneName": "Reminders", "zoneType": "REGULAR_CUSTOM_ZONE" },
            "atomic": false,
            "operations": [{
                "operationType": "update",
                "record": record
            }]
        });
        let resp = self
            .ck
            .post(&format!("{REMINDERS_PATH}/records/modify"), &body)
            .await?;
        check_ck_modify_errors(&resp, "delete reminder")?;
        Ok(resp)
    }
}

fn normalize_reminder_record_name(id: &str) -> String {
    if id.starts_with("Reminder/") {
        id.to_string()
    } else {
        format!("Reminder/{id}")
    }
}

fn parse_due_date_ms(input: &str) -> Result<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(input) {
        return Ok(dt.timestamp_millis());
    }
    if let Ok(d) = NaiveDate::parse_from_str(input, "%Y-%m-%d")
        && let Some(dt) = d.and_hms_opt(9, 0, 0)
    {
        return Ok(dt.and_utc().timestamp_millis());
    }
    Err(IcloudError::Other(format!(
        "invalid due date '{input}' (expected YYYY-MM-DD or RFC3339 like 2026-12-20T14:00:00Z)"
    )))
}

fn check_ck_modify_errors(resp: &Value, op: &str) -> Result<()> {
    if let Some(arr) = resp.get("records").and_then(Value::as_array) {
        for rec in arr {
            if let Some(code) = rec.get("serverErrorCode").and_then(Value::as_str) {
                let reason = rec
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err(IcloudError::Other(format!(
                    "CloudKit {op} failed ({code}): {reason}"
                )));
            }
        }
    }
    Ok(())
}

fn generate_resolution_token_map(fields: &[&str]) -> String {
    let apple_epoch = Utc::now().timestamp() as f64 - 978_307_200.0;
    let mut map = serde_json::Map::new();
    for f in fields {
        map.insert(
            (*f).to_string(),
            json!({
                "counter": 1,
                "modificationTime": apple_epoch,
                "replicaID": Uuid::new_v4().to_string().to_uppercase(),
            }),
        );
    }
    json!({ "map": map }).to_string()
}

fn pb_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn pb_field_varint(buf: &mut Vec<u8>, field: u32, v: u64) {
    pb_varint(buf, ((field as u64) << 3) | 0);
    pb_varint(buf, v);
}

fn pb_field_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_varint(buf, ((field as u64) << 3) | 2);
    pb_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

/// Encode plain text into Apple's zlib-compressed versioned topotext CRDT document (base64).
pub fn encode_crdt_document(text: &str) -> String {
    let utf16_len = text.encode_utf16().count() as u64;
    let replica_uuid: [u8; 16] = [
        0xd4, 0x6b, 0xca, 0xe4, 0x1b, 0x87, 0x66, 0xc1, 0x8d, 0x75, 0xef, 0xe3, 0x5c, 0x91, 0x45,
        0xc3,
    ];
    let clock_max: u64 = 0xFFFF_FFFF;

    let encode_char_id = |replica: u64, clock: u64| {
        let mut b = Vec::new();
        pb_field_varint(&mut b, 1, replica);
        pb_field_varint(&mut b, 2, clock);
        b
    };

    let mut string_msg = Vec::new();
    pb_field_bytes(&mut string_msg, 2, text.as_bytes());

    // Sentinel substring
    let mut sentinel = Vec::new();
    let cid0 = encode_char_id(0, 0);
    pb_field_bytes(&mut sentinel, 1, &cid0);
    pb_field_varint(&mut sentinel, 2, 0);
    pb_field_bytes(&mut sentinel, 3, &cid0);
    pb_field_varint(&mut sentinel, 5, 1);
    pb_field_bytes(&mut string_msg, 3, &sentinel);

    if utf16_len > 0 {
        let mut content = Vec::new();
        let cid1 = encode_char_id(1, 0);
        pb_field_bytes(&mut content, 1, &cid1);
        pb_field_varint(&mut content, 2, utf16_len);
        pb_field_bytes(&mut content, 3, &cid1);
        pb_field_varint(&mut content, 5, 2);
        pb_field_bytes(&mut string_msg, 3, &content);
    }

    // Terminal substring
    let mut terminal = Vec::new();
    let cid_max = encode_char_id(0, clock_max);
    pb_field_bytes(&mut terminal, 1, &cid_max);
    pb_field_varint(&mut terminal, 2, 0);
    pb_field_bytes(&mut terminal, 3, &cid_max);
    pb_field_bytes(&mut string_msg, 3, &terminal);

    // VectorTimestamp
    let mut rc_content = Vec::new();
    pb_field_varint(&mut rc_content, 1, utf16_len);
    let mut rc_sentinel = Vec::new();
    pb_field_varint(&mut rc_sentinel, 1, 1);
    let mut clock = Vec::new();
    pb_field_bytes(&mut clock, 1, &replica_uuid);
    pb_field_bytes(&mut clock, 2, &rc_content);
    pb_field_bytes(&mut clock, 2, &rc_sentinel);
    let mut vts = Vec::new();
    pb_field_bytes(&mut vts, 1, &clock);
    pb_field_bytes(&mut string_msg, 4, &vts);

    if utf16_len > 0 {
        let mut attr = Vec::new();
        pb_field_varint(&mut attr, 1, utf16_len);
        pb_field_bytes(&mut string_msg, 5, &attr);
    }

    // versioned_document.Version
    let mut version = Vec::new();
    pb_field_varint(&mut version, 1, 0);
    pb_field_varint(&mut version, 2, 0);
    pb_field_bytes(&mut version, 3, &string_msg);

    // versioned_document.Document
    let mut doc = Vec::new();
    pb_field_varint(&mut doc, 1, 0);
    pb_field_bytes(&mut doc, 2, &version);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(&doc);
    let compressed = enc.finish().unwrap_or(doc);
    B64.encode(compressed)
}

fn ck_text_field(fields: &Value, plain_key: &str, enc_key: &str) -> Option<String> {
    if let Some(s) = fields
        .get(plain_key)
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)
    {
        return decode_maybe_crdt_doc(s);
    }
    let raw = fields
        .get(enc_key)
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)?;
    decode_maybe_crdt_doc(raw)
}

fn decode_maybe_crdt_doc(raw: &str) -> Option<String> {
    let bytes = match B64.decode(raw) {
        Ok(b) if !b.is_empty() => b,
        _ => return Some(raw.to_string()),
    };
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut dec = GzDecoder::new(bytes.as_slice());
        let mut inflated = Vec::new();
        if dec.read_to_end(&mut inflated).is_ok()
            && let Some(text) = extract_crdt_string(&inflated)
        {
            return Some(text);
        }
    }
    if bytes.len() >= 2 && bytes[0] == 0x78 {
        let mut dec = ZlibDecoder::new(bytes.as_slice());
        let mut inflated = Vec::new();
        if dec.read_to_end(&mut inflated).is_ok()
            && let Some(text) = extract_crdt_string(&inflated)
        {
            return Some(text);
        }
    }
    String::from_utf8(bytes).ok().or_else(|| Some(raw.to_string()))
}

fn extract_crdt_string(data: &[u8]) -> Option<String> {
    fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
        let mut res = 0u64;
        let mut shift = 0u32;
        while *pos < buf.len() && shift < 64 {
            let b = buf[*pos];
            *pos += 1;
            res |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                return Some(res);
            }
            shift += 7;
        }
        None
    }
    fn get_bytes_field<'a>(buf: &'a [u8], wanted: u32) -> Option<&'a [u8]> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let tag = read_varint(buf, &mut pos)?;
            let field = (tag >> 3) as u32;
            let wire = (tag & 0x07) as u8;
            match wire {
                0 => {
                    read_varint(buf, &mut pos)?;
                }
                2 => {
                    let len = read_varint(buf, &mut pos)? as usize;
                    if pos + len > buf.len() {
                        return None;
                    }
                    let slice = &buf[pos..pos + len];
                    pos += len;
                    if field == wanted {
                        return Some(slice);
                    }
                }
                1 => pos = pos.checked_add(8)?,
                5 => pos = pos.checked_add(4)?,
                _ => return None,
            }
        }
        None
    }

    if let Some(doc) = get_bytes_field(data, 2) {
        for sub_field in [2u32, 3u32] {
            if let Some(sub) = get_bytes_field(doc, sub_field) {
                if let Some(txt) = get_bytes_field(sub, 2)
                    && let Ok(s) = std::str::from_utf8(txt)
                    && !s.trim().is_empty()
                {
                    return Some(s.to_string());
                }
                if let Ok(s) = std::str::from_utf8(sub)
                    && !s.trim().is_empty()
                    && s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
                {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

pub fn parse_lists(val: &Value) -> Vec<ReminderList> {
    let mut out = Vec::new();
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return out;
    };
    for rec in arr {
        if rec.get("recordType").and_then(Value::as_str) != Some("List") {
            continue;
        }
        let id = rec
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = rec.get("fields").unwrap_or(&Value::Null);
        if fields
            .get("Deleted")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            == Some(1)
        {
            continue;
        }
        let name = ck_text_field(fields, "Name", "NameEncrypted").unwrap_or_else(|| id.clone());
        let color = fields
            .get("Color")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        out.push(ReminderList { id, name, color });
    }
    out
}

pub fn parse_reminders(val: &Value) -> Vec<ReminderItem> {
    let mut out = Vec::new();
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return out;
    };
    for rec in arr {
        if rec.get("recordType").and_then(Value::as_str) != Some("Reminder") {
            continue;
        }
        let id = rec
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = rec.get("fields").unwrap_or(&Value::Null);
        if fields
            .get("Deleted")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            == Some(1)
        {
            continue;
        }
        let title = ck_text_field(fields, "Title", "TitleEncrypted")
            .or_else(|| ck_text_field(fields, "TitleDocument", "TitleDocumentEncrypted"))
            .unwrap_or_else(|| "(untitled)".to_string());
        let notes = ck_text_field(fields, "Notes", "NotesEncrypted");
        let completed = fields
            .get("Completed")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .map(|v| v != 0)
            .unwrap_or(false);
        let priority = fields
            .get("Priority")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let list_id = fields
            .get("List")
            .and_then(|v| v.get("value"))
            .and_then(|v| v.get("recordName"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let due_date_ms = fields
            .get("DueDate")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64);
        out.push(ReminderItem {
            id,
            list_id,
            title,
            notes,
            completed,
            priority,
            due_date_ms,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_reminder_records() {
        let sample = json!({
            "records": [{
                "recordName": "r1",
                "recordType": "Reminder",
                "fields": {
                    "Title": { "value": "Buy milk" },
                    "Completed": { "value": 0 },
                    "Priority": { "value": 1 }
                }
            }]
        });
        let rows = parse_reminders(&sample);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].title, "Buy milk");
        assert!(!rows[0].completed);
    }

    #[test]
    fn crdt_document_roundtrips_utf8() {
        let encoded = encode_crdt_document("Tej vásárlás — árvíztűrő");
        let decoded = decode_maybe_crdt_doc(&encoded);
        assert_eq!(decoded.as_deref(), Some("Tej vásárlás — árvíztűrő"));
    }
}
