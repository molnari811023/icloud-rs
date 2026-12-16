//! iCloud Drive service (`drivews` folder metadata + `docws` file download/trash/mkdir).

use std::path::Path;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

pub const DRIVE_ROOT_ID: &str = "FOLDER::com.apple.CloudDocs::root";
pub const CLOUD_DOCS_ZONE: &str = "com.apple.CloudDocs";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveItem {
    pub name: String,
    pub item_type: String,
    pub drivewsid: String,
    pub docwsid: Option<String>,
    pub zone: String,
    pub etag: Option<String>,
    pub size: Option<u64>,
    pub date_modified: Option<String>,
    pub extension: Option<String>,
}

pub struct DriveService<'a> {
    http: &'a IcloudHttp,
    drivews_root: String,
    docws_root: String,
    params: Vec<(String, String)>,
}

impl<'a> DriveService<'a> {
    pub fn new(
        http: &'a IcloudHttp,
        drivews_root: &str,
        docws_root: &str,
        params: Vec<(String, String)>,
    ) -> Self {
        Self {
            http,
            drivews_root: drivews_root.trim_end_matches('/').to_string(),
            docws_root: docws_root.trim_end_matches('/').to_string(),
            params,
        }
    }

    fn query_refs(&self) -> Vec<(&str, &str)> {
        self.params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    pub async fn get_node_raw(&self, drivewsid: &str) -> Result<Value> {
        let url = format!("{}/retrieveItemDetailsInFolders", self.drivews_root);
        let payload = json!([{
            "drivewsid": drivewsid,
            "partialData": false,
        }]);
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
        let arr: Value = serde_json::from_str(&text)?;
        arr.as_array()
            .and_then(|a| a.first())
            .cloned()
            .ok_or_else(|| IcloudError::Other(format!("empty response for drive node {drivewsid}")))
    }

    pub async fn resolve_path(&self, path: &str) -> Result<DriveItem> {
        let trimmed = path.trim().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(DriveItem {
                name: "/".into(),
                item_type: "FOLDER".into(),
                drivewsid: DRIVE_ROOT_ID.into(),
                docwsid: None,
                zone: CLOUD_DOCS_ZONE.into(),
                etag: None,
                size: None,
                date_modified: None,
                extension: None,
            });
        }

        let mut current_id = DRIVE_ROOT_ID.to_string();
        let mut last_item: Option<DriveItem> = None;

        for segment in trimmed.split('/').filter(|s| !s.is_empty()) {
            let node = self.get_node_raw(&current_id).await?;
            let items = parse_drive_items(&node);
            let found = items
                .into_iter()
                .find(|it| it.name == segment)
                .ok_or_else(|| IcloudError::Other(format!("Drive path not found: '{path}' (missing '{segment}')")))?;
            current_id = found.drivewsid.clone();
            last_item = Some(found);
        }

        last_item.ok_or_else(|| IcloudError::Other(format!("Drive path not found: '{path}'")))
    }

    pub async fn list(&self, path: &str) -> Result<Vec<DriveItem>> {
        let target = self.resolve_path(path).await?;
        let node = self.get_node_raw(&target.drivewsid).await?;
        Ok(parse_drive_items(&node))
    }

    pub async fn download(&self, remote_path: &str, dest: &Path) -> Result<u64> {
        let item = self.resolve_path(remote_path).await?;
        let doc_id = item
            .docwsid
            .as_deref()
            .ok_or_else(|| IcloudError::Other(format!("'{remote_path}' is not a downloadable file")))?;

        let mut params = self.params.clone();
        params.push(("document_id".into(), doc_id.to_string()));
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let meta_url = format!("{}/ws/{}/download/by_id", self.docws_root, item.zone);
        let resp = self
            .http
            .send(Method::GET, &meta_url, &q, None, None, None)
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
        let dl_url = val
            .get("data_token")
            .and_then(|t| t.get("url"))
            .or_else(|| val.get("package_token").and_then(|t| t.get("url")))
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("missing data_token/package_token URL".into()))?;

        let file_resp = self
            .http
            .send(Method::GET, dl_url, &[], None, None, None)
            .await?;
        let dl_status = file_resp.status().as_u16();
        if dl_status >= 400 {
            return Err(IcloudError::Api {
                status: dl_status,
                message: format!("Drive file download failed (HTTP {dl_status})"),
            });
        }
        let bytes = file_resp.bytes().await?;
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }

    pub async fn mkdir(&self, parent_path: &str, name: &str) -> Result<Value> {
        let parent = self.resolve_path(parent_path).await?;
        let url = format!("{}/createFolders", self.drivews_root);
        let payload = json!({
            "destinationDrivewsId": parent.drivewsid,
            "folders": [{
                "clientId": self.http.client_id(),
                "name": name,
            }],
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
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn delete(&self, remote_path: &str) -> Result<Value> {
        let item = self.resolve_path(remote_path).await?;
        let etag = item
            .etag
            .as_deref()
            .ok_or_else(|| IcloudError::Other("item missing etag for delete".into()))?;
        let url = format!("{}/moveItemsToTrash", self.drivews_root);
        let payload = json!({
            "items": [{
                "drivewsid": item.drivewsid,
                "etag": etag,
                "clientId": item.drivewsid,
            }]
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
        Ok(serde_json::from_str(&text)?)
    }
}

pub fn parse_drive_items(node: &Value) -> Vec<DriveItem> {
    let mut out = Vec::new();
    let Some(arr) = node.get("items").and_then(Value::as_array) else {
        return out;
    };
    for it in arr {
        let base_name = it
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let ext = it
            .get("extension")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let name = match &ext {
            Some(e) if !base_name.ends_with(&format!(".{e}")) => format!("{base_name}.{e}"),
            _ => base_name,
        };
        let drivewsid = it
            .get("drivewsid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let item_type = it
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("FILE")
            .to_string();
        out.push(DriveItem {
            name,
            item_type,
            drivewsid,
            docwsid: it
                .get("docwsid")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            zone: it
                .get("zone")
                .and_then(Value::as_str)
                .unwrap_or(CLOUD_DOCS_ZONE)
                .to_string(),
            etag: it.get("etag").and_then(Value::as_str).map(ToOwned::to_owned),
            size: it.get("size").and_then(Value::as_u64),
            date_modified: it
                .get("dateModified")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            extension: ext,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_drive_items_with_extension() {
        let node = json!({
            "items": [
                {
                    "name": "Report",
                    "extension": "pdf",
                    "type": "FILE",
                    "drivewsid": "FILE::com.apple.CloudDocs::123",
                    "docwsid": "123",
                    "size": 4096
                },
                {
                    "name": "Photos",
                    "type": "FOLDER",
                    "drivewsid": "FOLDER::com.apple.CloudDocs::456"
                }
            ]
        });
        let items = parse_drive_items(&node);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Report.pdf");
        assert_eq!(items[0].size, Some(4096));
        assert_eq!(items[1].item_type, "FOLDER");
    }
}
