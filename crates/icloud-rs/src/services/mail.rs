//! iCloud Mail service (`mccgateway` `/mailws2/v1/*`).

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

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

pub struct MailService<'a> {
    http: &'a IcloudHttp,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> MailService<'a> {
    pub fn new(http: &'a IcloudHttp, service_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            http,
            service_root: service_root.trim_end_matches('/').to_string(),
            params,
        }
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
}
