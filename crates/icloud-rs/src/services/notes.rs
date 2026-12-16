//! iCloud Notes service (CloudKit `com.apple.notes`, zone `Notes`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use flate2::Compression;
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::cloudkit::CloudKitClient;
use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

const NOTES_PATH: &str = "database/1/com.apple.notes/production/private";
const TRASH_FOLDER_ID: &str = "TrashFolder-CloudKit";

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteDetail {
    pub id: String,
    pub title: String,
    pub body: String,
    pub folder_id: Option<String>,
    pub modified_ms: Option<i64>,
    pub is_locked: bool,
}

#[derive(Debug, Clone)]
pub struct InlineAttachmentSpec {
    pub attachment_id: String,
    pub uti: String,
}

struct UploadedNoteMedia {
    media_id: String,
    attachment_id: String,
    filename: String,
    uti: String,
    asset_receipt: Value,
}

pub struct NotesService<'a> {
    http: &'a IcloudHttp,
    ck: CloudKitClient<'a>,
}

impl<'a> NotesService<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            http,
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

    /// Read full decoded body text of a note by its record ID or exact/prefix title.
    pub async fn read(&self, id_or_title: &str) -> Result<NoteDetail> {
        let zone = self.fetch_zone_records().await?;
        let arr = zone
            .get("records")
            .and_then(Value::as_array)
            .ok_or_else(|| IcloudError::Other("no note records returned".into()))?;

        let needle = id_or_title.trim();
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
            if id != needle && !title.eq_ignore_ascii_case(needle) && !title.starts_with(needle) {
                continue;
            }
            let is_locked = fields
                .get("IsPasswordProtected")
                .and_then(|v| v.get("value"))
                .and_then(Value::as_i64)
                .map(|v| v != 0)
                .unwrap_or(false);
            let body = if is_locked {
                "[Locked note — password-protected on iCloud]".to_string()
            } else {
                fields
                    .get("TextDataEncrypted")
                    .and_then(|v| v.get("value"))
                    .and_then(Value::as_str)
                    .and_then(decode_note_text_data)
                    .or_else(|| decode_b64_text(fields, "SnippetEncrypted"))
                    .unwrap_or_default()
            };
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
                .and_then(Value::as_i64);
            return Ok(NoteDetail {
                id,
                title,
                body,
                folder_id,
                modified_ms,
                is_locked,
            });
        }
        Err(IcloudError::Other(format!("note '{id_or_title}' not found")))
    }

    /// Upload a local image, audio, or document file as a CloudKit `Media` asset.
    async fn upload_media_asset(&self, local_path: &Path) -> Result<UploadedNoteMedia> {
        let data = std::fs::read(local_path)?;
        if data.is_empty() {
            return Err(IcloudError::Other(format!(
                "attachment file '{}' is empty",
                local_path.display()
            )));
        }
        let filename = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IcloudError::Other(format!("invalid attachment path: {}", local_path.display()))
            })?
            .to_string();
        let uti = guess_apple_uti(local_path).to_string();
        let media_id = Uuid::new_v4().to_string();
        let attachment_id = Uuid::new_v4().to_string();

        let token_body = json!({
            "zoneID": { "zoneName": "Notes" },
            "tokens": [{
                "recordName": media_id,
                "recordType": "Media",
                "fieldName": "Asset"
            }]
        });
        let token_resp = self
            .ck
            .post(&format!("{NOTES_PATH}/assets/upload"), &token_body)
            .await?;
        let upload_url = token_resp
            .get("tokens")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|t| t.get("url"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IcloudError::Other(format!(
                    "CloudKit assets/upload did not return an upload URL: {token_resp}"
                ))
            })?;

        dlog!("notes", "Uploading {} bytes for '{filename}' (uti={uti}) to CloudKit asset URL", data.len());
        let put_resp = self
            .http
            .post_bytes(upload_url, &[], Some("application/octet-stream"), data)
            .await?;
        let put_status = put_resp.status().as_u16();
        let put_text = put_resp.text().await?;
        dlog!("notes", "Asset upload status={put_status} body={put_text}");
        if put_status >= 400 {
            return Err(IcloudError::Api {
                status: put_status,
                message: put_text,
            });
        }
        let put_val: Value = serde_json::from_str(&put_text)?;
        let receipt = put_val
            .get("singleFile")
            .cloned()
            .ok_or_else(|| {
                IcloudError::Other(format!(
                    "CloudKit asset upload did not return singleFile receipt: {put_text}"
                ))
            })?;

        Ok(UploadedNoteMedia {
            media_id,
            attachment_id,
            filename,
            uti,
            asset_receipt: receipt,
        })
    }

    /// Create a new note in the given folder (defaults to `DefaultFolder-CloudKit`),
    /// optionally embedding one or more image/audio/file attachments.
    pub async fn create(
        &self,
        title: &str,
        body: &str,
        folder_id: Option<&str>,
        attachments: &[PathBuf],
    ) -> Result<Value> {
        let resolved_folder = match folder_id {
            Some(f) if !f.trim().is_empty() => f.trim().to_string(),
            _ => {
                let folders = self.folders().await?;
                folders
                    .iter()
                    .find(|f| f.id == "DefaultFolder-CloudKit")
                    .or_else(|| folders.iter().find(|f| f.id != TRASH_FOLDER_ID))
                    .map(|f| f.id.clone())
                    .unwrap_or_else(|| "DefaultFolder-CloudKit".to_string())
            }
        };

        let mut uploaded = Vec::with_capacity(attachments.len());
        for path in attachments {
            uploaded.push(self.upload_media_asset(path).await?);
        }

        let now_ms = Utc::now().timestamp_millis();
        let note_id = Uuid::new_v4().to_string();
        let snippet_src = body.split_whitespace().collect::<Vec<_>>().join(" ");
        let snippet = if snippet_src.is_empty() {
            " ".to_string()
        } else {
            snippet_src.chars().take(200).collect()
        };
        let inline_specs: Vec<InlineAttachmentSpec> = uploaded
            .iter()
            .map(|u| InlineAttachmentSpec {
                attachment_id: u.attachment_id.clone(),
                uti: u.uti.clone(),
            })
            .collect();
        let encoded_body = encode_note_with_attachments(title, body, &inline_specs);
        let folder_ref = json!({
            "recordName": resolved_folder,
            "zoneID": { "zoneName": "Notes" }
        });
        let note_ref = json!({
            "recordName": note_id,
            "zoneID": { "zoneName": "Notes" }
        });

        let mut note_fields = serde_json::Map::new();
        note_fields.insert("CreationDate".into(), json!({ "value": now_ms }));
        note_fields.insert("ModificationDate".into(), json!({ "value": now_ms }));
        note_fields.insert("TitleEncrypted".into(), json!({ "value": B64.encode(title.as_bytes()) }));
        note_fields.insert("SnippetEncrypted".into(), json!({ "value": B64.encode(snippet.as_bytes()) }));
        note_fields.insert("TextDataEncrypted".into(), json!({ "value": encoded_body }));
        note_fields.insert("Folder".into(), json!({ "value": folder_ref }));
        note_fields.insert("Folders".into(), json!({ "value": [folder_ref] }));
        if let Some(first) = uploaded.first() {
            note_fields.insert(
                "FirstAttachmentUTIEncrypted".into(),
                json!({ "value": B64.encode(first.uti.as_bytes()) }),
            );
        }

        // Step 1: Create the Note record first so Attachment records can reference it as parent.
        let note_payload = json!({
            "zoneID": { "zoneName": "Notes" },
            "atomic": false,
            "operations": [{
                "operationType": "create",
                "record": {
                    "recordName": note_id,
                    "recordType": "Note",
                    "createShortGUID": true,
                    "parent": { "recordName": resolved_folder },
                    "fields": Value::Object(note_fields)
                }
            }]
        });
        let note_resp = self
            .ck
            .post(&format!("{NOTES_PATH}/records/modify"), &note_payload)
            .await?;
        check_notes_ck_errors(&note_resp, "create note")?;

        // Step 2: Create Media + Attachment records linked to the Note.
        if !uploaded.is_empty() {
            let mut ops = Vec::with_capacity(uploaded.len() * 2);
            for u in &uploaded {
                ops.push(build_media_create_op(u));
                ops.push(build_attachment_create_op(u, &note_id, &note_ref, now_ms));
            }
            let att_payload = json!({
                "zoneID": { "zoneName": "Notes" },
                "atomic": false,
                "operations": ops
            });
            let att_resp = self
                .ck
                .post(&format!("{NOTES_PATH}/records/modify"), &att_payload)
                .await?;
            check_notes_ck_errors(&att_resp, "create note attachments")?;
        }

        Ok(json!({
            "note_id": note_id,
            "title": title,
            "attachments": uploaded.iter().map(|u| json!({
                "attachment_id": u.attachment_id,
                "media_id": u.media_id,
                "filename": u.filename,
                "uti": u.uti,
            })).collect::<Vec<_>>(),
            "response": note_resp
        }))
    }

    /// Attach a local image, audio, or file to an existing plain-text note.
    pub async fn attach(&self, note_id: &str, local_path: &Path) -> Result<Value> {
        let detail = self.read(note_id).await?;
        let zone = self.fetch_zone_records().await?;
        let rec = zone
            .get("records")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|r| {
                    r.get("recordType").and_then(Value::as_str) == Some("Note")
                        && r.get("recordName").and_then(Value::as_str) == Some(detail.id.as_str())
                })
            })
            .ok_or_else(|| IcloudError::Other(format!("note '{note_id}' not found")))?;
        let change_tag = rec
            .get("recordChangeTag")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let uploaded = self.upload_media_asset(local_path).await?;
        let now_ms = Utc::now().timestamp_millis();
        let note_ref = json!({
            "recordName": detail.id,
            "zoneID": { "zoneName": "Notes" }
        });

        // Create Media + Attachment records
        let att_payload = json!({
            "zoneID": { "zoneName": "Notes" },
            "atomic": false,
            "operations": [
                build_media_create_op(&uploaded),
                build_attachment_create_op(&uploaded, &detail.id, &note_ref, now_ms),
            ]
        });
        let att_resp = self
            .ck
            .post(&format!("{NOTES_PATH}/records/modify"), &att_payload)
            .await?;
        check_notes_ck_errors(&att_resp, "create attachment")?;

        // Rebuild body text with existing content + newly appended inline attachment placeholder.
        let body_without_title = detail
            .body
            .strip_prefix(&detail.title)
            .map(|s| s.trim_start_matches('\n'))
            .unwrap_or(&detail.body);
        let encoded_body = encode_note_with_attachments(
            &detail.title,
            body_without_title,
            &[InlineAttachmentSpec {
                attachment_id: uploaded.attachment_id.clone(),
                uti: uploaded.uti.clone(),
            }],
        );
        let mut record = json!({
            "recordName": detail.id,
            "recordType": "Note",
            "fields": {
                "ModificationDate": { "value": now_ms },
                "TextDataEncrypted": { "value": encoded_body },
                "FirstAttachmentUTIEncrypted": { "value": B64.encode(uploaded.uti.as_bytes()) }
            }
        });
        if let Some(tag) = change_tag {
            record["recordChangeTag"] = json!(tag);
        }
        let upd_payload = json!({
            "zoneID": { "zoneName": "Notes" },
            "atomic": false,
            "operations": [{
                "operationType": "update",
                "record": record
            }]
        });
        let upd_resp = self
            .ck
            .post(&format!("{NOTES_PATH}/records/modify"), &upd_payload)
            .await?;
        check_notes_ck_errors(&upd_resp, "update note with attachment")?;

        Ok(json!({
            "note_id": detail.id,
            "attachment_id": uploaded.attachment_id,
            "media_id": uploaded.media_id,
            "filename": uploaded.filename,
            "uti": uploaded.uti
        }))
    }

    /// Move a note to Recently Deleted (or mark `Deleted: 1` when `permanent` is true).
    pub async fn delete(&self, note_id: &str, permanent: bool) -> Result<Value> {
        let zone = self.fetch_zone_records().await?;
        let rec = zone
            .get("records")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find(|r| {
                    r.get("recordType").and_then(Value::as_str) == Some("Note")
                        && r.get("recordName").and_then(Value::as_str) == Some(note_id)
                })
            })
            .ok_or_else(|| IcloudError::Other(format!("note '{note_id}' not found")))?;

        let change_tag = rec
            .get("recordChangeTag")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let now_ms = Utc::now().timestamp_millis();

        let trash_ref = json!({
            "recordName": TRASH_FOLDER_ID,
            "zoneID": { "zoneName": "Notes" }
        });

        let mut fields = serde_json::Map::new();
        fields.insert("ModificationDate".into(), json!({ "value": now_ms }));
        fields.insert("Folder".into(), json!({ "value": trash_ref }));
        fields.insert("Folders".into(), json!({ "value": [trash_ref] }));
        if permanent {
            fields.insert("Deleted".into(), json!({ "value": 1 }));
        }

        let mut record = json!({
            "recordName": note_id,
            "recordType": "Note",
            "parent": { "recordName": TRASH_FOLDER_ID },
            "fields": Value::Object(fields)
        });
        if let Some(tag) = change_tag {
            record["recordChangeTag"] = json!(tag);
        }

        let payload = json!({
            "zoneID": { "zoneName": "Notes" },
            "atomic": false,
            "operations": [{
                "operationType": "update",
                "record": record
            }]
        });
        let resp = self
            .ck
            .post(&format!("{NOTES_PATH}/records/modify"), &payload)
            .await?;
        check_notes_ck_errors(&resp, "delete note")?;
        Ok(resp)
    }
}

fn check_notes_ck_errors(resp: &Value, op: &str) -> Result<()> {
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

fn build_media_create_op(u: &UploadedNoteMedia) -> Value {
    json!({
        "operationType": "create",
        "record": {
            "recordName": u.media_id,
            "recordType": "Media",
            "fields": {
                "Asset": { "value": u.asset_receipt },
                "FilenameEncrypted": { "value": B64.encode(u.filename.as_bytes()) }
            }
        }
    })
}

fn build_attachment_create_op(
    u: &UploadedNoteMedia,
    note_id: &str,
    note_ref: &Value,
    now_ms: i64,
) -> Value {
    let media_ref = json!({
        "recordName": u.media_id,
        "zoneID": { "zoneName": "Notes" }
    });
    let mut fields = serde_json::Map::new();
    fields.insert("Note".into(), json!({ "value": note_ref }));
    fields.insert("Media".into(), json!({ "value": media_ref }));
    fields.insert("UTI".into(), json!({ "value": u.uti }));
    fields.insert(
        "TitleEncrypted".into(),
        json!({ "value": B64.encode(u.filename.as_bytes()) }),
    );
    fields.insert("CreationDate".into(), json!({ "value": now_ms }));
    json!({
        "operationType": "create",
        "record": {
            "recordName": u.attachment_id,
            "recordType": "Attachment",
            "parent": { "recordName": note_id },
            "fields": Value::Object(fields)
        }
    })
}

fn guess_apple_uti(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jpg" | "jpeg") => "public.jpeg",
        Some("png") => "public.png",
        Some("heic" | "heif") => "public.heic",
        Some("gif") => "com.compuserve.gif",
        Some("webp") => "org.webmproject.webp",
        Some("m4a" | "aac") => "public.mpeg-4-audio",
        Some("mp3") => "public.mp3",
        Some("wav") => "com.microsoft.waveform-audio",
        Some("caf") => "com.apple.coreaudio-format",
        Some("mp4" | "m4v") => "public.mpeg-4",
        Some("mov") => "com.apple.quicktime-movie",
        Some("pdf") => "com.adobe.pdf",
        Some("txt" | "md") => "public.plain-text",
        _ => "public.data",
    }
}

/// Encode title + plain body into Apple Notes `TextDataEncrypted` (base64 zlib NoteStoreProto).
pub fn encode_note_text_data(title: &str, body: &str) -> String {
    encode_note_with_attachments(title, body, &[])
}

/// Encode title + plain body + inline attachments (`\u{FFFC}` + `AttributeRun.attachment_info`)
/// into Apple Notes `TextDataEncrypted` (base64 zlib NoteStoreProto).
pub fn encode_note_with_attachments(
    title: &str,
    body: &str,
    attachments: &[InlineAttachmentSpec],
) -> String {
    let mut content = if body.is_empty() {
        title.to_string()
    } else {
        format!("{title}\n{body}")
    };
    let mut runs: Vec<(u64, u64, Option<&InlineAttachmentSpec>)> = Vec::new();
    let title_utf16 = title.encode_utf16().count() as u64;
    if body.is_empty() && attachments.is_empty() {
        if title_utf16 > 0 {
            runs.push((title_utf16, 0, None)); // STYLE_TYPE_TITLE
        }
    } else if body.is_empty() {
        content.push('\n');
        runs.push((title_utf16 + 1, 0, None));
    } else {
        runs.push((title_utf16 + 1, 0, None));
        let body_utf16 = body.encode_utf16().count() as u64;
        if attachments.is_empty() {
            if body_utf16 > 0 {
                runs.push((body_utf16, 3, None)); // STYLE_TYPE_BODY
            }
        } else {
            content.push('\n');
            runs.push((body_utf16 + 1, 3, None));
        }
    }

    for (idx, att) in attachments.iter().enumerate() {
        content.push('\u{FFFC}');
        runs.push((1, 3, Some(att)));
        if idx + 1 < attachments.len() {
            content.push('\n');
            runs.push((1, 3, None));
        }
    }

    let total_utf16 = content.encode_utf16().count() as u64;

    let encode_id = |replica: u64, clock: u64| {
        let mut b = Vec::new();
        pb_field_varint(&mut b, 1, replica);
        pb_field_varint(&mut b, 2, clock);
        b
    };

    let mut note_msg = Vec::new();
    pb_field_bytes(&mut note_msg, 2, content.as_bytes());

    // Substrings: start (0,0)->[1], content (1,0)->[2], end (0,0xFFFF_FFFF)->[]
    for (rep, clk, len, child) in [
        (0u64, 0u64, 0u64, Some(1u64)),
        (1u64, 0u64, total_utf16, Some(2u64)),
        (0u64, 0xFFFF_FFFFu64, 0u64, None),
    ] {
        let mut sub = Vec::new();
        let id = encode_id(rep, clk);
        pb_field_bytes(&mut sub, 1, &id);
        pb_field_varint(&mut sub, 2, len);
        pb_field_bytes(&mut sub, 3, &id);
        if let Some(c) = child {
            pb_field_varint(&mut sub, 5, c);
        }
        pb_field_bytes(&mut note_msg, 3, &sub);
    }

    // TextVectorTimestamp
    let replica_uuid = *Uuid::new_v4().as_bytes();
    let mut rc1 = Vec::new();
    pb_field_varint(&mut rc1, 1, total_utf16);
    let mut rc2 = Vec::new();
    pb_field_varint(&mut rc2, 1, 1);
    let mut replica = Vec::new();
    pb_field_bytes(&mut replica, 1, &replica_uuid);
    pb_field_bytes(&mut replica, 2, &rc1);
    pb_field_bytes(&mut replica, 2, &rc2);
    let mut vts = Vec::new();
    pb_field_bytes(&mut vts, 1, &replica);
    pb_field_bytes(&mut note_msg, 4, &vts);

    // AttributeRuns (including field 12 attachment_info for inline attachments)
    for (run_len, style_type, att_opt) in runs {
        if run_len == 0 {
            continue;
        }
        let mut pstyle = Vec::new();
        pb_field_varint(&mut pstyle, 1, style_type);
        pb_field_varint(&mut pstyle, 2, 4); // ALIGNMENT_NATURAL
        let mut run = Vec::new();
        pb_field_varint(&mut run, 1, run_len);
        pb_field_bytes(&mut run, 2, &pstyle);
        if let Some(att) = att_opt {
            let mut att_info = Vec::new();
            pb_field_bytes(&mut att_info, 1, att.attachment_id.as_bytes());
            pb_field_bytes(&mut att_info, 2, att.uti.as_bytes());
            pb_field_bytes(&mut run, 12, &att_info);
        }
        pb_field_bytes(&mut note_msg, 5, &run);
    }

    // Document { serialization_version=0, version=0, note }
    let mut doc = Vec::new();
    pb_field_varint(&mut doc, 1, 0);
    pb_field_varint(&mut doc, 2, 0);
    pb_field_bytes(&mut doc, 3, &note_msg);

    // NoteStoreProto { serialization_version=0, document }
    let mut proto = Vec::new();
    pb_field_varint(&mut proto, 1, 0);
    pb_field_bytes(&mut proto, 2, &doc);

    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = enc.write_all(&proto);
    let compressed = enc.finish().unwrap_or(proto);
    B64.encode(compressed)
}

/// Decode Apple Notes `TextDataEncrypted` (base64 -> gzip/zlib -> NoteStoreProto protobuf).
pub fn decode_note_text_data(b64: &str) -> Option<String> {
    let raw = B64.decode(b64).ok()?;
    let inflated = if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut dec = GzDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        dec.read_to_end(&mut out).ok()?;
        out
    } else if raw.len() >= 2 && raw[0] == 0x78 {
        let mut dec = ZlibDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        dec.read_to_end(&mut out).ok()?;
        out
    } else {
        raw
    };
    extract_note_proto_text(&inflated)
}

fn extract_note_proto_text(data: &[u8]) -> Option<String> {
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

    // NoteStoreProto -> field 2 (Document) -> field 3 (Note) -> field 2 (note_text UTF-8)
    let doc = get_bytes_field(data, 2)?;
    let note = get_bytes_field(doc, 3)?;
    let text = get_bytes_field(note, 2)?;
    String::from_utf8(text.to_vec()).ok()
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

    #[test]
    fn note_protobuf_roundtrips_utf8() {
        let encoded = encode_note_text_data("Teszt cím", "Első sor\nÁrvíztűrő tükörfúrógép");
        let decoded = decode_note_text_data(&encoded);
        assert_eq!(
            decoded.as_deref(),
            Some("Teszt cím\nElső sor\nÁrvíztűrő tükörfúrógép")
        );
    }
}
