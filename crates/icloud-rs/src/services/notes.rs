//! iCloud Notes service (CloudKit `com.apple.notes`, zone `Notes`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cloudkit::CloudKitClient;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

const NOTES_PATH: &str = "database/1/com.apple.notes/production/private";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteFolder {
    pub id: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteSummary {
    pub id: String,
    pub title: String,
    pub snippet: Option<String>,
    pub folder_id: Option<String>,
    pub modified_ms: Option<i64>,
    pub is_deleted: bool,
    pub is_locked: bool,
}

pub struct NotesService<'a> {
    ck: CloudKitClient<'a>,
}

impl<'a> NotesService<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            ck: CloudKitClient::new(http, ckdatabase_root, params),
        }
    }

    async fn fetch_zone_records(&self) -> Result<Value> {
        let body = json!({
            "zones": [{
                "zoneID": { "zoneName": "Notes" },
                "resultsLimit": 200
            }]
        });
        match self
            .ck
            .post(&format!("{NOTES_PATH}/changes/zone"), &body)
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

    pub async fn folders(&self) -> Result<Vec<NoteFolder>> {
        let zone = self.fetch_zone_records().await?;
        Ok(parse_folders(&zone))
    }

    pub async fn list(&self, include_deleted: bool, limit: usize) -> Result<Vec<NoteSummary>> {
        let zone = self.fetch_zone_records().await?;
        let mut notes = parse_notes(&zone);
        if !include_deleted {
            notes.retain(|n| !n.is_deleted);
        }
        notes.truncate(limit);
        Ok(notes)
    }
}

fn decode_b64_text(fields: &Value, key: &str) -> Option<String> {
    let raw = fields
        .get(key)
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)?;
    B64.decode(raw)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .or_else(|| Some(raw.to_string()))
}

pub fn parse_folders(val: &Value) -> Vec<NoteFolder> {
    let mut out = Vec::new();
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return out;
    };
    for rec in arr {
        if rec.get("recordType").and_then(Value::as_str) != Some("Folder") {
            continue;
        }
        let id = rec
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = rec.get("fields").unwrap_or(&Value::Null);
        let title = decode_b64_text(fields, "TitleEncrypted").unwrap_or_else(|| id.clone());
        out.push(NoteFolder { id, title });
    }
    out
}

pub fn parse_notes(val: &Value) -> Vec<NoteSummary> {
    let mut out = Vec::new();
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return out;
    };
    for rec in arr {
        if rec.get("recordType").and_then(Value::as_str) != Some("Note") {
            continue;
        }
        let id = rec
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = rec.get("fields").unwrap_or(&Value::Null);
        let title = decode_b64_text(fields, "TitleEncrypted")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "(untitled note)".to_string());
        let snippet = decode_b64_text(fields, "SnippetEncrypted").filter(|s| !s.trim().is_empty());
        let folder_id = fields
            .get("Folders")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|r| r.get("recordName"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let modified_ms = fields
            .get("ModificationDate")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .or_else(|| {
                rec.get("modified")
                    .and_then(|m| m.get("timestamp"))
                    .and_then(Value::as_i64)
            });
        let is_deleted = fields
            .get("Deleted")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .map(|v| v != 0)
            .unwrap_or(false);
        let is_locked = fields
            .get("IsPasswordProtected")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .map(|v| v != 0)
            .unwrap_or(false);
        out.push(NoteSummary {
            id,
            title,
            snippet,
            folder_id,
            modified_ms,
            is_deleted,
            is_locked,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_encrypted_note_titles() {
        let sample = json!({
            "records": [{
                "recordName": "n1",
                "recordType": "Note",
                "fields": {
                    "TitleEncrypted": { "value": B64.encode("Shopping List") },
                    "SnippetEncrypted": { "value": B64.encode("Bread, Coffee") },
                    "Deleted": { "value": 0 }
                }
            }]
        });
        let notes = parse_notes(&sample);
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].title, "Shopping List");
        assert_eq!(notes[0].snippet.as_deref(), Some("Bread, Coffee"));
    }
}
