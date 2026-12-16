//! iCloud Photos service (CloudKit `com.apple.photos.cloud` / `PrimarySync`).

use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cloudkit::CloudKitClient;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

const PHOTOS_CONTAINER_PATH: &str = "database/1/com.apple.photos.cloud/production/private";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoAlbum {
    pub id: String,
    pub title: String,
    pub album_type: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoAsset {
    pub id: String,
    pub master_id: String,
    pub filename: String,
    pub size: Option<u64>,
    pub asset_date_ms: Option<i64>,
    pub is_favorite: bool,
    pub download_url: Option<String>,
}

pub struct PhotosService<'a> {
    http: &'a IcloudHttp,
    ck: CloudKitClient<'a>,
}

impl<'a> PhotosService<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, mut params: Vec<(String, String)>) -> Self {
        params.push(("remapEnums".into(), "true".into()));
        params.push(("getCurrentSyncToken".into(), "true".into()));
        let ck = CloudKitClient::new(http, ckdatabase_root, params);
        Self { http, ck }
    }

    pub async fn albums(&self) -> Result<Vec<PhotoAlbum>> {
        let body = json!({
            "query": { "recordType": "CPLAlbumByPositionLive" },
            "zoneID": { "zoneName": "PrimarySync" },
            "resultsLimit": 100,
        });
        let val = self
            .ck
            .post(&format!("{PHOTOS_CONTAINER_PATH}/records/query"), &body)
            .await?;
        Ok(parse_albums(&val))
    }

    pub async fn list(&self, limit: usize) -> Result<Vec<PhotoAsset>> {
        let results_limit = (limit.max(1) * 2).min(200);
        let body = json!({
            "query": {
                "recordType": "CPLAssetAndMasterByAssetDateWithoutHiddenOrDeleted",
                "filterBy": [{
                    "fieldName": "startRank",
                    "fieldValue": { "value": 0, "type": "INT64" },
                    "comparator": "EQUALS"
                }, {
                    "fieldName": "direction",
                    "fieldValue": { "value": "DESCENDING", "type": "STRING" },
                    "comparator": "EQUALS"
                }],
            },
            "zoneID": { "zoneName": "PrimarySync" },
            "resultsLimit": results_limit,
            "desiredKeys": [
                "filenameEnc",
                "resOriginalRes",
                "resOriginalFileType",
                "assetDate",
                "isFavorite",
                "masterRef",
                "isDeleted"
            ],
        });
        let val = self
            .ck
            .post(&format!("{PHOTOS_CONTAINER_PATH}/records/query"), &body)
            .await?;
        let mut assets = parse_photo_assets(&val);
        assets.truncate(limit);
        Ok(assets)
    }

    pub async fn download(&self, download_url: &str, dest: &Path) -> Result<u64> {
        let resp = self
            .http
            .send(Method::GET, download_url, &[], None, None, None)
            .await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: format!("photo download failed (HTTP {status})"),
            });
        }
        let bytes = resp.bytes().await?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }
}

fn decode_b64_utf8(s: &str) -> String {
    B64.decode(s)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| s.to_string())
}

pub fn parse_albums(val: &Value) -> Vec<PhotoAlbum> {
    let mut out = Vec::new();
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return out;
    };
    for rec in arr {
        let id = rec
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = rec.get("fields");
        let title = fields
            .and_then(|f| f.get("albumNameEnc"))
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .map(decode_b64_utf8)
            .unwrap_or_else(|| id.clone());
        let album_type = fields
            .and_then(|f| f.get("albumType"))
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64);
        out.push(PhotoAlbum {
            id,
            title,
            album_type,
        });
    }
    out
}

pub fn parse_photo_assets(val: &Value) -> Vec<PhotoAsset> {
    let Some(arr) = val.get("records").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut masters: HashMap<String, &Value> = HashMap::new();
    let mut asset_recs: Vec<&Value> = Vec::new();

    for rec in arr {
        match rec.get("recordType").and_then(Value::as_str) {
            Some("CPLMaster") => {
                if let Some(name) = rec.get("recordName").and_then(Value::as_str) {
                    masters.insert(name.to_string(), rec);
                }
            }
            Some("CPLAsset") => asset_recs.push(rec),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for a in asset_recs {
        let id = a
            .get("recordName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fields = a.get("fields");
        let master_id = fields
            .and_then(|f| f.get("masterRef"))
            .and_then(|v| v.get("value"))
            .and_then(|v| v.get("recordName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let master_fields = masters.get(&master_id).and_then(|m| m.get("fields"));

        let filename = master_fields
            .and_then(|f| f.get("filenameEnc"))
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
            .map(decode_b64_utf8)
            .unwrap_or_else(|| format!("{id}.jpg"));

        let orig_res = master_fields
            .and_then(|f| f.get("resOriginalRes"))
            .and_then(|v| v.get("value"));
        let size = orig_res.and_then(|r| r.get("size")).and_then(Value::as_u64);
        let download_url = orig_res
            .and_then(|r| r.get("downloadURL"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let asset_date_ms = fields
            .and_then(|f| f.get("assetDate"))
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64);
        let is_favorite = fields
            .and_then(|f| f.get("isFavorite"))
            .and_then(|v| v.get("value"))
            .and_then(Value::as_i64)
            .map(|v| v != 0)
            .unwrap_or(false);

        out.push(PhotoAsset {
            id,
            master_id,
            filename,
            size,
            asset_date_ms,
            is_favorite,
            download_url,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pairs_cpl_master_and_asset() {
        let sample = json!({
            "records": [
                {
                    "recordName": "M1",
                    "recordType": "CPLMaster",
                    "fields": {
                        "filenameEnc": { "value": B64.encode("IMG_0001.HEIC") },
                        "resOriginalRes": { "value": { "size": 2048000, "downloadURL": "https://cvws.icloud-content.com/x" } }
                    }
                },
                {
                    "recordName": "A1",
                    "recordType": "CPLAsset",
                    "fields": {
                        "masterRef": { "value": { "recordName": "M1" } },
                        "assetDate": { "value": 1700000000000i64 },
                        "isFavorite": { "value": 1 }
                    }
                }
            ]
        });
        let assets = parse_photo_assets(&sample);
        assert_eq!(assets.len(), 1);
        assert_eq!(assets[0].filename, "IMG_0001.HEIC");
        assert_eq!(assets[0].size, Some(2048000));
        assert!(assets[0].is_favorite);
    }
}
