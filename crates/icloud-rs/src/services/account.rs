//! Account service: storage usage, paired account devices, and family members.

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub used_percent: f64,
    pub media_breakdown: Vec<StorageCategory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageCategory {
    pub key: String,
    pub display_label: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDevice {
    pub name: String,
    pub model_display_name: String,
    pub model: String,
    pub os_version: Option<String>,
    pub serial_number: Option<String>,
    pub udid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyMember {
    pub full_name: String,
    pub apple_id: String,
    pub dsid: String,
    pub is_organizer: bool,
    pub age_classification: Option<String>,
}

pub struct AccountService<'a> {
    http: &'a IcloudHttp,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> AccountService<'a> {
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

    pub async fn storage_usage(&self) -> Result<StorageUsage> {
        let url = format!("{}/setup/ws/1/storageUsageInfo", self.service_root);
        let resp = self
            .http
            .send(Method::POST, &url, &self.query_refs(), None, None, None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        dlog!("account", "storageUsageInfo status={status} len={}", text.len());
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let val: Value = serde_json::from_str(&text)?;
        parse_storage_usage(&val)
    }

    pub async fn devices(&self) -> Result<Vec<AccountDevice>> {
        let url = format!("{}/setup/web/device/getDevices", self.service_root);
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
        let val: Value = serde_json::from_str(&text)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("devices").and_then(Value::as_array) {
            for d in arr {
                out.push(AccountDevice {
                    name: d
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("Unknown")
                        .to_string(),
                    model_display_name: d
                        .get("modelDisplayName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    model: d
                        .get("model")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    os_version: d
                        .get("swVersion")
                        .or_else(|| d.get("osVersion"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    serial_number: d
                        .get("serialNumber")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    udid: d
                        .get("udid")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                });
            }
        }
        Ok(out)
    }

    pub async fn family(&self) -> Result<Vec<FamilyMember>> {
        let url = format!("{}/setup/web/family/getFamilyDetails", self.service_root);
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
        let val: Value = serde_json::from_str(&text)?;
        let mut out = Vec::new();
        if let Some(arr) = val.get("familyMembers").and_then(Value::as_array) {
            for m in arr {
                out.push(FamilyMember {
                    full_name: m
                        .get("fullName")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    apple_id: m
                        .get("appleId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    dsid: m
                        .get("dsid")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    is_organizer: m
                        .get("isOrganizer")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    age_classification: m
                        .get("ageClassification")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                });
            }
        }
        Ok(out)
    }
}

pub fn parse_storage_usage(val: &Value) -> Result<StorageUsage> {
    let info = val
        .get("storageUsageInfo")
        .ok_or_else(|| IcloudError::Other("missing storageUsageInfo in response".into()))?;
    let total = info
        .get("totalStorageInBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let used = info
        .get("usedStorageInBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let available = total.saturating_sub(used);
    let used_percent = if total > 0 {
        (used as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    let mut media_breakdown = Vec::new();
    if let Some(arr) = val.get("storageUsageByMedia").and_then(Value::as_array) {
        for item in arr {
            media_breakdown.push(StorageCategory {
                key: item
                    .get("mediaKey")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                display_label: item
                    .get("displayLabel")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                bytes: item
                    .get("usageInBytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            });
        }
    }

    Ok(StorageUsage {
        total_bytes: total,
        used_bytes: used,
        available_bytes: available,
        used_percent,
        media_breakdown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_storage_usage_info() {
        let sample = json!({
            "storageUsageInfo": {
                "totalStorageInBytes": 5368709120u64,
                "usedStorageInBytes": 1073741824u64
            },
            "storageUsageByMedia": [
                { "mediaKey": "photos", "displayLabel": "Photos", "usageInBytes": 500000000u64 }
            ]
        });
        let usage = parse_storage_usage(&sample).unwrap();
        assert_eq!(usage.total_bytes, 5368709120);
        assert_eq!(usage.used_bytes, 1073741824);
        assert_eq!(usage.available_bytes, 4294967296);
        assert!((usage.used_percent - 20.0).abs() < 0.01);
        assert_eq!(usage.media_breakdown.len(), 1);
        assert_eq!(usage.media_breakdown[0].key, "photos");
    }
}
