//! iCloud Drive service (`drivews` folder metadata + `docws` file download/trash/mkdir).

use std::path::Path;

use reqwest::{Body, Method};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

use crate::debug_log::sanitize_error_body;
use crate::error::{IcloudError, Result};
use crate::http::{IcloudHttp, stream_to_file};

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
                message: sanitize_error_body(&text),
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
                .ok_or_else(|| {
                    IcloudError::NotFound(format!(
                        "Drive path not found: '{path}' (missing '{segment}')"
                    ))
                })?;
            current_id = found.drivewsid.clone();
            last_item = Some(found);
        }

        last_item.ok_or_else(|| IcloudError::NotFound(format!("Drive path not found: '{path}'")))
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
                message: sanitize_error_body(&text),
            });
        }
        let val: Value = serde_json::from_str(&text)?;
        let dl_url = val
            .get("data_token")
            .and_then(|t| t.get("url"))
            .or_else(|| val.get("package_token").and_then(|t| t.get("url")))
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("missing data_token/package_token URL".into()))?;

        let file_resp = self.http.get_transfer(dl_url).await?;
        let dl_status = file_resp.status().as_u16();
        if dl_status >= 400 {
            return Err(IcloudError::Api {
                status: dl_status,
                message: format!("Drive file download failed (HTTP {dl_status})"),
            });
        }
        stream_to_file(file_resp, dest).await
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
                message: sanitize_error_body(&text),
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
                message: sanitize_error_body(&text),
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Upload a local file to a remote iCloud Drive folder path (e.g. `/` or `/Documents`).
    pub async fn upload(&self, local_path: &Path, remote_folder: &str) -> Result<Value> {
        let file_size = tokio::fs::metadata(local_path).await?.len();
        let file_name = local_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| IcloudError::Other("invalid local filename".into()))?;
        let safe_header_name = file_name.replace(['"', '\r', '\n'], "_");
        let folder = self.resolve_path(remote_folder).await?;
        let folder_doc_id = folder
            .docwsid
            .clone()
            .or_else(|| {
                folder
                    .drivewsid
                    .rsplit("::")
                    .next()
                    .map(ToOwned::to_owned)
            })
            .ok_or_else(|| IcloudError::Other("unable to resolve destination folder id".into()))?;

        let token = extract_validate_token(self.http)?;
        let mut upload_params = self.params.clone();
        upload_params.push(("token".into(), token));
        let q: Vec<(&str, &str)> = upload_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // Step 1: request upload URL + document_id
        let init_url = format!("{}/ws/{}/upload/web", self.docws_root, folder.zone);
        let init_payload = json!({
            "filename": file_name,
            "type": "FILE",
            "content_type": guess_mime_type(file_name),
            "size": file_size,
        });
        let resp = self
            .http
            .post_bytes(
                &init_url,
                &q,
                Some("text/plain"),
                init_payload.to_string().into_bytes(),
            )
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: sanitize_error_body(&text),
            });
        }
        let init_arr: Value = serde_json::from_str(&text)?;
        let first = init_arr
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| IcloudError::Other("empty upload/web response".into()))?;
        let document_id = first
            .get("document_id")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("missing document_id in upload/web".into()))?
            .to_string();
        let content_url = first
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| IcloudError::Other("missing url in upload/web".into()))?
            .to_string();

        // Step 2: stream multipart/form-data to content_url without buffering entire file in RAM
        let boundary = format!("----icloudrs{}", uuid::Uuid::new_v4().simple());
        let header_bytes = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{safe_header_name}\"; filename=\"{safe_header_name}\"\r\nContent-Type: {}\r\n\r\n",
            guess_mime_type(file_name)
        )
        .into_bytes();
        let trailer_bytes = format!("\r\n--{boundary}--\r\n").into_bytes();
        let total_len = header_bytes.len() as u64 + file_size + trailer_bytes.len() as u64;

        let file = tokio::fs::File::open(local_path).await?;
        let header_stream = futures_util::stream::once(async move {
            Ok::<Vec<u8>, std::io::Error>(header_bytes)
        });
        let file_stream = futures_util::stream::unfold(file, |mut f| async move {
            let mut buf = vec![0u8; 64 * 1024];
            match f.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok(buf), f))
                }
                Err(e) => Some((Err(e), f)),
            }
        });
        let trailer_stream = futures_util::stream::once(async move {
            Ok::<Vec<u8>, std::io::Error>(trailer_bytes)
        });
        let body_stream = futures_util::StreamExt::chain(
            futures_util::StreamExt::chain(header_stream, file_stream),
            trailer_stream,
        );

        let ct = format!("multipart/form-data; boundary={boundary}");
        let up_resp = self
            .http
            .post_body(
                &content_url,
                &[],
                Some(&ct),
                Body::wrap_stream(body_stream),
                Some(total_len),
            )
            .await?;
        let up_status = up_resp.status().as_u16();
        let up_text = up_resp.text().await?;
        if up_status >= 400 {
            return Err(IcloudError::Api {
                status: up_status,
                message: sanitize_error_body(&up_text),
            });
        }
        let up_val: Value = serde_json::from_str(&up_text)?;
        let single_file = up_val
            .get("singleFile")
            .ok_or_else(|| IcloudError::Other("missing singleFile in upload response".into()))?;

        // Step 3: register document in folder via /update/documents
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        let mut data_obj = json!({
            "signature": single_file.get("fileChecksum").cloned().unwrap_or(Value::Null),
            "wrapping_key": single_file.get("wrappingKey").cloned().unwrap_or(Value::Null),
            "reference_signature": single_file.get("referenceChecksum").cloned().unwrap_or(Value::Null),
            "size": single_file.get("size").cloned().unwrap_or(json!(file_size)),
        });
        if let Some(receipt) = single_file.get("receipt").filter(|v| !v.is_null()) {
            data_obj["receipt"] = receipt.clone();
        }
        let commit_payload = json!({
            "data": data_obj,
            "command": "add_file",
            "create_short_guid": true,
            "document_id": document_id,
            "path": {
                "starting_document_id": folder_doc_id,
                "path": file_name,
            },
            "allow_conflict": true,
            "file_flags": {
                "is_writable": true,
                "is_executable": false,
                "is_hidden": false,
            },
            "mtime": now_ms,
            "btime": now_ms,
        });
        let commit_url = format!("{}/ws/{}/update/documents", self.docws_root, folder.zone);
        let c_resp = self
            .http
            .post_bytes(
                &commit_url,
                &q,
                Some("text/plain"),
                commit_payload.to_string().into_bytes(),
            )
            .await?;
        let c_status = c_resp.status().as_u16();
        let c_text = c_resp.text().await?;
        if c_status >= 400 {
            return Err(IcloudError::Api {
                status: c_status,
                message: sanitize_error_body(&c_text),
            });
        }
        Ok(serde_json::from_str(&c_text)?)
    }
}

fn extract_validate_token(http: &IcloudHttp) -> Result<String> {
    let raw = http
        .cookie_value("X-APPLE-WEBAUTH-VALIDATE")
        .ok_or_else(|| IcloudError::AuthRequired("missing X-APPLE-WEBAUTH-VALIDATE cookie".into()))?;
    for part in raw.split(':') {
        let trimmed = part.trim();
        if let Some(tok) = trimmed.strip_prefix("t=")
            && !tok.is_empty()
        {
            return Ok(tok.to_string());
        }
    }
    if let Some(idx) = raw.find("t=") {
        let rest = &raw[idx + 2..];
        let tok = rest.split(':').next().unwrap_or("").trim();
        if !tok.is_empty() {
            return Ok(tok.to_string());
        }
    }
    Err(IcloudError::Other(
        "could not extract 't=' token from X-APPLE-WEBAUTH-VALIDATE cookie".into(),
    ))
}

fn guess_mime_type(name: &str) -> &'static str {
    match Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("pdf") => "application/pdf",
        Some("txt" | "md" | "log") => "text/plain",
        Some("json") => "application/json",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("heic") => "image/heic",
        Some("mp3") => "audio/mpeg",
        Some("mp4" | "m4v") => "video/mp4",
        Some("epub") => "application/epub+zip",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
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
