//! iCloud Photos service (CloudKit `com.apple.photos.cloud` / `PrimarySync`).

use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::{Body, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cloudkit::CloudKitClient;
use crate::debug_log::sanitize_error_body;
use crate::error::{IcloudError, Result};
use crate::http::{IcloudHttp, stream_to_file};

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
    photosupload_root: Option<String>,
    params: Vec<(String, String)>,
}

impl<'a> PhotosService<'a> {
    pub fn new(
        http: &'a IcloudHttp,
        ckdatabase_root: &str,
        photosupload_root: Option<String>,
        mut params: Vec<(String, String)>,
    ) -> Self {
        params.push(("remapEnums".into(), "true".into()));
        params.push(("getCurrentSyncToken".into(), "true".into()));
        let ck = CloudKitClient::new(http, ckdatabase_root, params.clone());
        Self {
            http,
            ck,
            photosupload_root: photosupload_root.map(|s| s.trim_end_matches('/').to_string()),
            params,
        }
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
        let resp = self.http.get_transfer(download_url).await?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: format!("photo download failed (HTTP {status})"),
            });
        }
        stream_to_file(resp, dest).await
    }

    /// List photos belonging to a specific user album (by album ID or title).
    pub async fn list_in_album(&self, album_id_or_title: &str, limit: usize) -> Result<Vec<PhotoAsset>> {
        let albums = self.albums().await?;
        let album_id = albums
            .iter()
            .find(|a| a.id == album_id_or_title || a.title.eq_ignore_ascii_case(album_id_or_title))
            .map(|a| a.id.clone())
            .unwrap_or_else(|| album_id_or_title.to_string());

        let results_limit = (limit.max(1) * 2).min(200);
        let body = json!({
            "query": {
                "recordType": "CPLContainerRelationLiveByAssetDate",
                "filterBy": [{
                    "fieldName": "parentId",
                    "fieldValue": { "value": album_id, "type": "STRING" },
                    "comparator": "EQUALS"
                }, {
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

    /// Soft-delete a photo asset (moves to Recently Deleted) via CloudKit `records/modify`.
    pub async fn delete(&self, record_id: &str) -> Result<Value> {
        // Fetch recordChangeTag first via records/lookup
        let lookup_body = json!({
            "records": [{ "recordName": record_id }],
            "zoneID": { "zoneName": "PrimarySync" },
            "desiredKeys": ["recordChangeTag", "isDeleted"],
        });
        let lookup = self
            .ck
            .post(&format!("{PHOTOS_CONTAINER_PATH}/records/lookup"), &lookup_body)
            .await?;
        let change_tag = lookup
            .get("records")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|r| r.get("recordChangeTag"))
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other(format!("photo '{record_id}' not found or missing recordChangeTag")))?;

        let modify_body = json!({
            "atomic": true,
            "zoneID": { "zoneName": "PrimarySync" },
            "operations": [{
                "operationType": "update",
                "record": {
                    "recordName": record_id,
                    "recordType": "CPLAsset",
                    "recordChangeTag": change_tag,
                    "fields": {
                        "isDeleted": { "value": 1 }
                    }
                }
            }]
        });
        self.ck
            .post(&format!("{PHOTOS_CONTAINER_PATH}/records/modify"), &modify_body)
            .await
    }

    /// Upload a local photo/video to iCloud Photos via `photosupload` (`createUploadUrl` -> raw POST -> `putAsset`).
    pub async fn upload(&self, local_path: &Path) -> Result<Value> {
        let upload_root = self.photosupload_root.as_deref().ok_or_else(|| {
            IcloudError::ServiceNotAvailable("photosupload".into())
        })?;
        let meta = tokio::fs::metadata(local_path).await?;
        let file_size = meta.len();
        let file_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| IcloudError::Other("invalid photo filename".into()))?;
        let mtime_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64
            });

        let client_uuid = uuid::Uuid::new_v4().to_string().to_uppercase();
        let q: Vec<(&str, &str)> = self
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // Step 1: createUploadUrl
        let create_url = format!("{upload_root}/photosupload/createUploadUrl");
        let create_payload = json!({
            "zoneName": "PrimarySync",
            "assets": { &client_uuid: file_size }
        });
        let resp1 = self
            .http
            .send(Method::POST, &create_url, &q, None, Some(&create_payload), None)
            .await?;
        let st1 = resp1.status().as_u16();
        let txt1 = resp1.text().await?;
        if st1 >= 400 {
            return Err(IcloudError::Api {
                status: st1,
                message: sanitize_error_body(&txt1),
            });
        }
        let val1: Value = serde_json::from_str(&txt1)?;
        let target_url = val1
            .get("uploadUrls")
            .and_then(|m| m.get(&client_uuid))
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other(format!("createUploadUrl missing URL: {txt1}")))?;
        if !target_url.starts_with("https://") {
            return Err(IcloudError::Other("refusing non-HTTPS photos upload URL".into()));
        }

        // Step 2: stream raw file bytes without buffering in RAM
        let file = tokio::fs::File::open(local_path).await?;
        let resp2 = self
            .http
            .post_body(
                target_url,
                &[],
                Some("application/octet-stream"),
                Body::from(file),
                Some(file_size),
            )
            .await?;
        let st2 = resp2.status().as_u16();
        let txt2 = resp2.text().await?;
        if st2 >= 400 {
            return Err(IcloudError::Api {
                status: st2,
                message: sanitize_error_body(&txt2),
            });
        }
        let val2: Value = serde_json::from_str(&txt2)?;
        let single_file = val2
            .get("singleFile")
            .cloned()
            .ok_or_else(|| IcloudError::Other(format!("upload response missing singleFile: {txt2}")))?;

        // Step 3: putAsset
        let put_url = format!("{upload_root}/photosupload/putAsset");
        let import_group = uuid::Uuid::new_v4().to_string().to_uppercase();
        let put_payload = json!({
            "zoneName": "PrimarySync",
            "localTimeZoneId": "UTC",
            "importGroup": import_group,
            "files": [{
                "fileName": file_name,
                "lastModDate": mtime_ms,
                "timeZoneOffset": 0,
                "singleFileUploadRequest": single_file,
            }]
        });
        let resp3 = self
            .http
            .send(Method::POST, &put_url, &q, None, Some(&put_payload), None)
            .await?;
        let st3 = resp3.status().as_u16();
        let txt3 = resp3.text().await?;
        if st3 >= 400 {
            return Err(IcloudError::Api {
                status: st3,
                message: sanitize_error_body(&txt3),
            });
        }
        Ok(serde_json::from_str(&txt3)?)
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
