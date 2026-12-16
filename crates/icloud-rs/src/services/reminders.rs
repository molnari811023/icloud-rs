//! iCloud Reminders service (CloudKit `com.apple.reminders`, zone `Reminders`).

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
}
