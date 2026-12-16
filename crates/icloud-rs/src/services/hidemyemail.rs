//! Hide My Email service (`/v2/hme/list`, `/v1/hme/generate`, `reserve`, `deactivate`, `reactivate`, `delete`).

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HideMyEmailAlias {
    pub anonymous_id: String,
    pub hme: String,
    pub label: String,
    pub note: String,
    pub is_active: bool,
    pub domain: Option<String>,
    pub create_timestamp: Option<i64>,
}

pub struct HideMyEmailService<'a> {
    http: &'a IcloudHttp,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> HideMyEmailService<'a> {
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

    pub async fn list(&self) -> Result<Vec<HideMyEmailAlias>> {
        let url = format!("{}/v2/hme/list", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &self.query_refs(), None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        Ok(parse_aliases(&body))
    }

    pub async fn generate(&self) -> Result<String> {
        let url = format!("{}/v1/hme/generate", self.service_root);
        let resp = self
            .http
            .send(Method::POST, &url, &self.query_refs(), None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        body.get("result")
            .and_then(|r| r.get("hme"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| IcloudError::Other(format!("unexpected generate response: {text}")))
    }

    pub async fn reserve(&self, hme: &str, label: &str, note: &str) -> Result<Value> {
        let url = format!("{}/v1/hme/reserve", self.service_root);
        let payload = json!({ "hme": hme, "label": label, "note": note });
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
        let body: Value = serde_json::from_str(&text)?;
        Ok(body.get("result").cloned().unwrap_or(body))
    }

    pub async fn set_active(&self, anonymous_id: &str, active: bool) -> Result<Value> {
        let op = if active { "reactivate" } else { "deactivate" };
        let url = format!("{}/v1/hme/{op}", self.service_root);
        let payload = json!({ "anonymousId": anonymous_id });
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
        let body: Value = serde_json::from_str(&text)?;
        Ok(body.get("result").cloned().unwrap_or(body))
    }

    pub async fn delete(&self, anonymous_id: &str) -> Result<Value> {
        let url = format!("{}/v1/hme/delete", self.service_root);
        let payload = json!({ "anonymousId": anonymous_id });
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
        let body: Value = serde_json::from_str(&text)?;
        Ok(body.get("result").cloned().unwrap_or(body))
    }
}

pub fn parse_aliases(val: &Value) -> Vec<HideMyEmailAlias> {
    let mut out = Vec::new();
    let Some(arr) = val
        .get("result")
        .and_then(|r| r.get("hmeEmails"))
        .and_then(Value::as_array)
    else {
        return out;
    };
    for item in arr {
        out.push(HideMyEmailAlias {
            anonymous_id: item
                .get("anonymousId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            hme: item
                .get("hme")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            label: item
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            note: item
                .get("note")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            is_active: item
                .get("isActive")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            domain: item
                .get("domain")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            create_timestamp: item.get("createTimestamp").and_then(Value::as_i64),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_hme_list() {
        let sample = json!({
            "result": {
                "hmeEmails": [{
                    "anonymousId": "a1",
                    "hme": "alias@icloud.com",
                    "label": "Shop",
                    "note": "Test",
                    "isActive": true
                }]
            }
        });
        let list = parse_aliases(&sample);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].hme, "alias@icloud.com");
        assert!(list[0].is_active);
    }
}
