//! iCloud Mail service (`mccgateway` `/mailws2/v1/*`): folders, messages, read (with QP/RFC2047/ISO-8859-2 decoding), flag, delete, and send.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::{CLIENT_BUILD_NUMBER, IcloudHttp};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailFolder {
    pub id: String,
    pub name: String,
    pub message_count: u64,
    pub uid_validity: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailMessage {
    pub id: String,
    pub uid: i64,
    pub folder_id: String,
    pub subject: String,
    pub from: String,
    pub date_sent: Option<i64>,
    pub unread: bool,
    pub flagged: bool,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailContent {
    pub folder_name: String,
    pub uid: i64,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub date: Option<String>,
    pub body_text: String,
    pub raw_rfc822: String,
}

pub struct MailService<'a> {
    http: &'a IcloudHttp,
    apple_id: String,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> MailService<'a> {
    pub fn new(
        http: &'a IcloudHttp,
        apple_id: &str,
        service_root: &str,
        params: Vec<(String, String)>,
    ) -> Self {
        Self {
            http,
            apple_id: apple_id.to_string(),
            service_root: service_root.trim_end_matches('/').to_string(),
            params,
        }
    }

    fn dsid(&self) -> Result<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == "dsid")
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| IcloudError::AuthRequired("missing dsid for Mail write".into()))
    }

    fn query_refs(&self) -> Vec<(&str, &str)> {
        self.params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    pub async fn folders(&self) -> Result<Vec<MailFolder>> {
        let url = format!("{}/mailws2/v1/geqs/query", self.service_root);
        let payload = json!({
            "domain": "mailbox",
            "includeLabels": true,
            "properties": ["identifier", "name", "uidValidity", "messageCount"],
            "predicate": {
                "type": "eq",
                "expression": { "type": "property", "property": "isMboxDeleted" },
                "value": false
            }
        });
        let resp = self
            .http
            .send(
                Method::POST,
                &url,
                &self.query_refs(),
                None,
                Some(&payload),
                None,
            )
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let val: Value = serde_json::from_str(&text)?;
        Ok(parse_folders(&val))
    }

    pub async fn messages(&self, folder_id: &str, limit: usize) -> Result<Vec<MailMessage>> {
        let url = format!("{}/mailws2/v1/message/list", self.service_root);
        let payload = json!({
            "domain": "email",
            "limit": limit.clamp(1, 100),
            "properties": [
                "identifier",
                "uid",
                "mboxRef",
                "flags",
                "stateInternalDate",
                "rfc822Size",
                "hasAttachment",
                { "type": "fieldOf", "property": "rfc822HeaderBytes", "value": "From", "alias": "from", "decoder": "encodedWords" },
                { "type": "fieldOf", "property": "rfc822HeaderBytes", "value": "To", "alias": "to", "decoder": "encodedWords" },
                { "type": "fieldOf", "property": "rfc822HeaderBytes", "value": "Subject", "alias": "subject", "decoder": "encodedWords" }
            ],
            "predicate": {
                "type": "eq",
                "expression": { "type": "property", "property": "mboxRef" },
                "value": folder_id
            }
        });
        let resp = self
            .http
            .send(
                Method::POST,
                &url,
                &self.query_refs(),
                None,
                Some(&payload),
                None,
            )
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let val: Value = serde_json::from_str(&text)?;
        Ok(parse_messages(&val, folder_id))
    }

    /// Download and parse a full RFC822 message by folder name (or ID) and UID.
    pub async fn read(&self, folder_id_or_name: &str, uid: i64) -> Result<MailContent> {
        let folder_name = if folder_id_or_name.chars().all(|c| c.is_ascii_digit()) {
            let folders = self.folders().await?;
            folders
                .into_iter()
                .find(|f| f.id == folder_id_or_name)
                .map(|f| f.name)
                .unwrap_or_else(|| folder_id_or_name.to_string())
        } else {
            folder_id_or_name.to_string()
        };

        let mut params = self.params.clone();
        params.push(("guid".into(), format!("message:{folder_name}/{uid}")));
        params.push(("filename".into(), "message.eml".into()));
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let url = format!("{}/mailws2/v1/message/download", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &q, None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let raw = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: raw,
            });
        }
        Ok(parse_rfc822_summary(&folder_name, uid, raw))
    }

    /// Set or clear a message flag (`seen` or `flagged`) by message identifier.
    pub async fn set_flag(&self, message_id: &str, flag: &str, enable: bool) -> Result<Value> {
        let dsid = self.dsid()?;
        let intent = if enable {
            "setMessageFlag"
        } else {
            "clearMessageFlag"
        };
        let mut params = self.params.clone();
        params.push(("clientIntent".into(), intent.into()));
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let flags_delta = if enable {
            json!({ "set": [flag] })
        } else {
            json!({ "clear": [flag] })
        };
        let payload = json!({
            "domain": "email",
            "accountId": dsid,
            "update": [{
                "ids": [message_id],
                "patch": { "flags": flags_delta }
            }]
        });
        let url = format!("{}/mailws2/v1/email/set", self.service_root);
        let resp = self
            .http
            .send(Method::POST, &url, &q, None, Some(&payload), None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Delete a message by its identifier (moves to Trash when `permanent == false`, or destroys permanently).
    pub async fn delete_message(&self, message_id: &str, permanent: bool) -> Result<Value> {
        let dsid = self.dsid()?;
        let payload = if permanent {
            json!({
                "domain": "email",
                "accountId": dsid,
                "destroy": [message_id]
            })
        } else {
            let folders = self.folders().await?;
            let trash = folders
                .iter()
                .find(|f| {
                    f.name.eq_ignore_ascii_case("Deleted Messages")
                        || f.name.eq_ignore_ascii_case("Trash")
                })
                .ok_or_else(|| IcloudError::Other("Trash folder not found".into()))?;
            json!({
                "domain": "email",
                "accountId": dsid,
                "update": [{
                    "ids": [message_id],
                    "patch": { "mboxRef": trash.id }
                }]
            })
        };
        let url = format!("{}/mailws2/v1/email/set", self.service_root);
        let resp = self
            .http
            .send(
                Method::POST,
                &url,
                &self.query_refs(),
                None,
                Some(&payload),
                None,
            )
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Upload a local file as a draft attachment via `POST /mailws2/v1/message/part`.
    pub async fn upload_attachment(&self, local_path: &Path) -> Result<Value> {
        const MAX_ATTACHMENT_BYTES: usize = 20 * 1024 * 1024;
        let data = std::fs::read(local_path)?;
        if data.len() > MAX_ATTACHMENT_BYTES {
            return Err(IcloudError::Other(format!(
                "attachment '{}' exceeds 20 MiB standard iCloud Mail limit ({} bytes)",
                local_path.display(),
                data.len()
            )));
        }
        let filename = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IcloudError::Other(format!("invalid attachment path: {}", local_path.display()))
            })?;
        let content_type = guess_mime_type(local_path);
        let upload_id = Uuid::new_v4().to_string();
        let size_str = data.len().to_string();

        let mut query: Vec<(&str, &str)> = self
            .params
            .iter()
            .filter(|(k, _)| k != "clientIntent")
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        query.push(("X-id", &upload_id));
        query.push(("X-type", content_type));
        query.push(("X-size", &size_str));
        query.push(("X-name", filename));

        let url = format!("{}/mailws2/v1/message/part", self.service_root);
        let resp = self
            .http
            .post_bytes(&url, &query, Some(content_type), data)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        dlog!("mail", "message/part upload status={status} body={text}");
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let val: Value = serde_json::from_str(&text)?;
        let part = val.get("messagePart").ok_or_else(|| {
            IcloudError::Other(format!(
                "attachment upload response missing messagePart: {text}"
            ))
        })?;
        let guid = part
            .get("guid")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("attachment response missing guid".into()))?;
        let part_url = part
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("attachment response missing url".into()))?;
        let part_name = part
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(filename);
        let part_size = part.get("size").and_then(Value::as_u64).unwrap_or(0);
        let part_type = part
            .get("datatype")
            .and_then(Value::as_str)
            .unwrap_or(content_type);

        Ok(json!({
            "guid": guid,
            "name": part_name,
            "url": part_url,
            "contentID": guid,
            "size": part_size,
            "mailDropExpirationDate": Value::Null,
            "isMailDropThumbnail": false,
            "datatype": part_type
        }))
    }

    /// Save a draft (with optional uploaded attachments) and immediately send it via
    /// `message/savedraft` -> `draft/send`.
    pub async fn send(
        &self,
        from: Option<&str>,
        to: &[String],
        cc: &[String],
        subject: &str,
        body: &str,
        attachments: &[PathBuf],
    ) -> Result<Value> {
        if to.is_empty() {
            return Err(IcloudError::Other("at least one recipient (--to) is required".into()));
        }
        let mut uploaded_refs = Vec::with_capacity(attachments.len());
        for path in attachments {
            uploaded_refs.push(self.upload_attachment(path).await?);
        }

        let sender = from.unwrap_or(&self.apple_id);
        let date_rfc2822 = Utc::now().format("%a, %d %b %Y %H:%M:%S -0000").to_string();
        let session_headers = json!({
            "folder": Value::Null,
            "modseq": Value::Null,
            "threadmodseq": Value::Null,
            "condstore": 1,
            "qresync": 1,
            "threadmode": 1
        });

        let html_body = format!(
            "<div>{}</div>",
            body.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace("\r\n", "\n")
                .replace('\n', "<br>")
        );

        let draft_payload = json!({
            "date": date_rfc2822,
            "from": sender,
            "to": to,
            "cc": cc,
            "bcc": [],
            "subject": subject,
            "textBody": body,
            "htmlBody": html_body,
            "attachments": uploaded_refs,
            "webmailClientBuild": CLIENT_BUILD_NUMBER,
            "isHME": false,
            "sessionHeaders": session_headers
        });

        let save_url = format!("{}/mailws2/v1/message/savedraft", self.service_root);
        let save_resp = self
            .http
            .send(
                Method::POST,
                &save_url,
                &self.query_refs(),
                None,
                Some(&draft_payload),
                None,
            )
            .await?;
        let save_status = save_resp.status().as_u16();
        let save_text = save_resp.text().await?;
        dlog!("mail", "savedraft status={save_status} body={save_text}");
        if save_status >= 400 {
            return Err(IcloudError::Api {
                status: save_status,
                message: save_text,
            });
        }
        let save_val: Value = serde_json::from_str(&save_text)?;
        let message_guid = extract_draft_guid(&save_val).ok_or_else(|| {
            IcloudError::Other(format!("savedraft did not return a draft UID/guid: {save_text}"))
        })?;

        let send_payload = json!({
            "messageGuid": message_guid,
            "sessionHeaders": session_headers
        });
        let send_url = format!("{}/mailws2/v1/draft/send", self.service_root);
        let send_resp = self
            .http
            .send(
                Method::POST,
                &send_url,
                &self.query_refs(),
                None,
                Some(&send_payload),
                None,
            )
            .await?;
        let send_status = send_resp.status().as_u16();
        let send_text = send_resp.text().await?;
        dlog!("mail", "draft/send status={send_status} body={send_text}");
        if send_status >= 400 {
            return Err(IcloudError::Api {
                status: send_status,
                message: send_text,
            });
        }
        Ok(serde_json::from_str(&send_text)?)
    }
}

fn guess_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt" | "log" | "md" | "rs" | "toml" | "sh") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("svg") => "image/svg+xml",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("wav") => "audio/wav",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("doc") => "application/msword",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xls") => "application/vnd.ms-excel",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => "application/octet-stream",
    }
}

fn extract_draft_guid(val: &Value) -> Option<String> {
    if let Some(g) = val.get("messageGuid").and_then(Value::as_str) {
        return Some(g.to_string());
    }
    if let Some(g) = val.get("draftGuid").and_then(Value::as_str) {
        return Some(g.to_string());
    }
    if let Some(uid) = val.get("uid").and_then(Value::as_str)
        && !uid.is_empty()
    {
        return Some(format!("Drafts/{uid}"));
    }
    if let Some(uid) = val.get("uid").and_then(Value::as_i64) {
        return Some(format!("Drafts/{uid}"));
    }
    if let Some(uid) = val
        .get("message")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_i64)
    {
        return Some(format!("Drafts/{uid}"));
    }
    None
}

pub fn parse_rfc822_summary(folder_name: &str, uid: i64, raw: String) -> MailContent {
    let normalized = raw.replace("\r\n", "\n");
    let (header_block, body_block) = normalized
        .split_once("\n\n")
        .unwrap_or((normalized.as_str(), ""));

    let mut subject = None;
    let mut from = None;
    let mut date = None;
    let mut top_charset = String::from("utf-8");
    let mut top_encoding = String::new();
    for line in header_block.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "subject" if subject.is_none() => subject = Some(decode_rfc2047(val)),
                "from" if from.is_none() => from = Some(decode_rfc2047(val)),
                "date" if date.is_none() => date = Some(val.to_string()),
                "content-type" => {
                    if let Some(cs) = extract_charset(val) {
                        top_charset = cs;
                    }
                }
                "content-transfer-encoding" => top_encoding = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }

    let body_text = extract_readable_body(body_block, &top_charset, &top_encoding);
    MailContent {
        folder_name: folder_name.to_string(),
        uid,
        subject,
        from,
        date,
        body_text,
        raw_rfc822: raw,
    }
}

fn extract_charset(header_val: &str) -> Option<String> {
    let lower = header_val.to_ascii_lowercase();
    let idx = lower.find("charset=")?;
    let rest = &header_val[idx + 8..];
    let cleaned = rest
        .split(|c: char| c == ';' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .trim_matches('\'');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_ascii_lowercase())
    }
}

fn extract_readable_body(body: &str, default_charset: &str, default_encoding: &str) -> String {
    let lower = body.to_ascii_lowercase();
    if let Some(pos) = lower.find("content-type: text/plain")
        && let Some((part_hdr, after_hdr)) = body[pos..].split_once("\n\n")
    {
        let charset = extract_charset(part_hdr).unwrap_or_else(|| default_charset.to_string());
        let encoding = part_hdr
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-transfer-encoding") {
                    Some(v.trim().to_ascii_lowercase())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| default_encoding.to_string());
        let end = after_hdr.find("\n--").unwrap_or(after_hdr.len());
        let slice = after_hdr[..end].trim();
        return decode_transfer_and_charset(slice, &encoding, &charset);
    }
    decode_transfer_and_charset(body.trim(), default_encoding, default_charset)
}

fn decode_transfer_and_charset(raw: &str, encoding: &str, charset: &str) -> String {
    let bytes = match encoding {
        "quoted-printable" => decode_quoted_printable(raw, false),
        "base64" => {
            let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            B64.decode(compact).unwrap_or_else(|_| raw.as_bytes().to_vec())
        }
        _ => raw.as_bytes().to_vec(),
    };
    decode_bytes_with_charset(&bytes, charset)
}

/// Decode RFC 2047 encoded words such as `=?ISO-8859-2?Q?=DCdv=F6zli_az_iCloud_Mail?=`.
pub fn decode_rfc2047(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(q1) = after_start.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let charset = after_start[..q1].to_ascii_lowercase();
        let after_q1 = &after_start[q1 + 1..];
        let Some(q2) = after_q1.find('?') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let enc = after_q1[..q2].to_ascii_uppercase();
        let after_q2 = &after_q1[q2 + 1..];
        let Some(end) = after_q2.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let payload = &after_q2[..end];
        let decoded_bytes = match enc.as_str() {
            "Q" => decode_quoted_printable(payload, true),
            "B" => B64
                .decode(payload)
                .unwrap_or_else(|_| payload.as_bytes().to_vec()),
            _ => payload.as_bytes().to_vec(),
        };
        out.push_str(&decode_bytes_with_charset(&decoded_bytes, &charset));
        rest = &after_q2[end + 2..];
    }
    out.push_str(rest);
    out
}

fn decode_quoted_printable(s: &str, q_header: bool) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if q_header && b[i] == b'_' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if b[i] == b'=' && i + 1 < b.len() {
            if b[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if b[i + 1] == b'\r' && i + 2 < b.len() && b[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 2 < b.len()
                && let Ok(hex_str) = std::str::from_utf8(&b[i + 1..i + 3])
                && let Ok(byte) = u8::from_str_radix(hex_str, 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn decode_bytes_with_charset(bytes: &[u8], charset: &str) -> String {
    match charset {
        "iso-8859-2" | "latin2" | "latin-2" => bytes.iter().map(|&b| iso8859_2_to_char(b)).collect(),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" => {
            bytes.iter().map(|&b| b as char).collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Complete ISO-8859-2 (Central European / Hungarian) byte -> Unicode mapping.
fn iso8859_2_to_char(b: u8) -> char {
    if b < 0xA0 {
        return b as char;
    }
    const TABLE: [char; 96] = [
        '\u{00A0}', 'Ą', '˘', 'Ł', '¤', 'Ľ', 'Ś', '§', '¨', 'Š', 'Ş', 'Ť', 'Ź', '\u{00AD}', 'Ž', 'Ż',
        '°', 'ą', '˛', 'ł', '´', 'ľ', 'ś', 'ˇ', '¸', 'š', 'ş', 'ť', 'ź', '˝', 'ž', 'ż',
        'Ŕ', 'Á', 'Â', 'Ă', 'Ä', 'Ĺ', 'Ć', 'Ç', 'Č', 'É', 'Ę', 'Ë', 'Ě', 'Í', 'Î', 'Ď',
        'Đ', 'Ń', 'Ň', 'Ó', 'Ô', 'Ő', 'Ö', '×', 'Ř', 'Ů', 'Ú', 'Ű', 'Ü', 'Ý', 'Ţ', 'ß',
        'ŕ', 'á', 'â', 'ă', 'ä', 'ĺ', 'ć', 'ç', 'č', 'é', 'ę', 'ë', 'ě', 'í', 'î', 'ď',
        'đ', 'ń', 'ň', 'ó', 'ô', 'ő', 'ö', '÷', 'ř', 'ů', 'ú', 'ű', 'ü', 'ý', 'ţ', '˙',
    ];
    TABLE[(b - 0xA0) as usize]
}

pub fn parse_folders(val: &Value) -> Vec<MailFolder> {
    let mut out = Vec::new();
    let arr = val
        .get("domainObjects")
        .or_else(|| val.get("records"))
        .or_else(|| val.get("results"))
        .or_else(|| val.get("mailboxes"))
        .and_then(Value::as_array);
    let Some(arr) = arr else {
        return out;
    };
    for f in arr {
        out.push(MailFolder {
            id: f
                .get("identifier")
                .or_else(|| f.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            name: f
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string(),
            message_count: f
                .get("messageCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            uid_validity: f.get("uidValidity").and_then(Value::as_i64),
        });
    }
    out
}

pub fn parse_messages(val: &Value, default_folder: &str) -> Vec<MailMessage> {
    let mut out = Vec::new();
    let arr = val
        .get("domainObjects")
        .or_else(|| val.get("records"))
        .or_else(|| val.get("results"))
        .or_else(|| val.get("messages"))
        .and_then(Value::as_array);
    let Some(arr) = arr else {
        return out;
    };
    for m in arr {
        let from = match m.get("from") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(a)) => a
                .first()
                .and_then(|v| {
                    v.as_str()
                        .map(ToOwned::to_owned)
                        .or_else(|| v.get("email").and_then(Value::as_str).map(ToOwned::to_owned))
                })
                .unwrap_or_default(),
            Some(Value::Object(o)) => o
                .get("email")
                .or_else(|| o.get("address"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            _ => String::new(),
        };
        let flags = m.get("flags").and_then(Value::as_i64);
        let is_read = m
            .get("read")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| flags.map(|f| (f & 1) != 0).unwrap_or(true));
        let flagged = m
            .get("flagged")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| flags.map(|f| (f & 2) != 0).unwrap_or(false));
        let date_sent = m
            .get("stateInternalDate")
            .and_then(Value::as_f64)
            .map(|v| v as i64)
            .or_else(|| {
                m.get("sentAt")
                    .or_else(|| m.get("receivedAt"))
                    .and_then(Value::as_i64)
            });
        out.push(MailMessage {
            id: m
                .get("identifier")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            uid: m.get("uid").and_then(Value::as_i64).unwrap_or(0),
            folder_id: m
                .get("mboxRef")
                .and_then(Value::as_str)
                .unwrap_or(default_folder)
                .to_string(),
            subject: m
                .get("subject")
                .and_then(Value::as_str)
                .unwrap_or("(no subject)")
                .to_string(),
            from,
            date_sent,
            unread: !is_read,
            flagged,
            snippet: m
                .get("preview")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_mail_folders_and_messages() {
        let f_sample = json!({
            "domainObjects": [{ "identifier": "INBOX", "name": "Inbox", "messageCount": 5 }]
        });
        let folders = parse_folders(&f_sample);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].name, "Inbox");
        assert_eq!(folders[0].message_count, 5);

        let m_sample = json!({
            "domainObjects": [{
                "identifier": "m1",
                "uid": 42,
                "mboxRef": "INBOX",
                "subject": "Welcome",
                "from": "apple@icloud.com",
                "flags": 0
            }]
        });
        let msgs = parse_messages(&m_sample, "INBOX");
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].unread);
        assert_eq!(msgs[0].subject, "Welcome");
    }

    #[test]
    fn decodes_hungarian_rfc2047_and_quoted_printable() {
        assert_eq!(
            decode_rfc2047("=?ISO-8859-2?Q?=DCdv=F6zli_az_iCloud_Mail?="),
            "Üdvözli az iCloud Mail"
        );
        let qp = decode_transfer_and_charset(
            "Istv=E1n, =FCdv=F6zli az iCloud Mail!",
            "quoted-printable",
            "iso-8859-2",
        );
        assert_eq!(qp, "István, üdvözli az iCloud Mail!");
    }
}
