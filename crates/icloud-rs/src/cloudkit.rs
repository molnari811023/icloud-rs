//! Shared CloudKit database client (used by Photos, Reminders, Notes, Invites).

use reqwest::Method;
use serde_json::Value;

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

pub struct CloudKitClient<'a> {
    http: &'a IcloudHttp,
    base_url: String,
    params: Vec<(String, String)>,
}

impl<'a> CloudKitClient<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            http,
            base_url: ckdatabase_root.trim_end_matches('/').to_string(),
            params,
        }
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let url = format!("{}/{}", self.base_url, path.trim_start_matches('/'));
        let query: Vec<(&str, &str)> = self
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let resp = self
            .http
            .send(Method::POST, &url, &query, None, Some(body), None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        dlog!("cloudkit", "POST {path} -> HTTP {status} ({} bytes)", text.len());

        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            if let Some(code) = val.get("serverErrorCode").and_then(Value::as_str) {
                if code == "ZONE_NOT_FOUND" {
                    let reason = val
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("zone not found");
                    return Err(IcloudError::ZoneNotFound(reason.to_string()));
                }
                if code == "AUTHENTICATION_FAILED" || code == "ACCESS_DENIED" {
                    return Err(IcloudError::AuthRequired(format!(
                        "CloudKit {code}: {}",
                        val.get("reason").and_then(Value::as_str).unwrap_or("")
                    )));
                }
            }
            if status < 400 {
                return Ok(val);
            }
        }

        Err(IcloudError::Api {
            status,
            message: text,
        })
    }
}
