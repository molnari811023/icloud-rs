//! Find My devices service (`initClient`, `refreshClient`, `playSound`).

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindMyLocation {
    pub latitude: f64,
    pub longitude: f64,
    pub horizontal_accuracy: Option<f64>,
    pub timestamp: Option<i64>,
    pub is_old: bool,
    pub position_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindMyDevice {
    pub id: String,
    pub name: String,
    pub model_display_name: String,
    pub device_class: String,
    pub device_status: String,
    pub battery_level: Option<f64>,
    pub battery_status: Option<String>,
    pub location: Option<FindMyLocation>,
}

pub struct DevicesService<'a> {
    http: &'a IcloudHttp,
    apple_id: String,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> DevicesService<'a> {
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

    fn query_refs(&self) -> Vec<(&str, &str)> {
        self.params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    pub async fn list(&self, with_family: bool, locate: bool) -> Result<Vec<FindMyDevice>> {
        let client_ctx = json!({
            "appName": "iCloud Find (Web)",
            "appVersion": "2.0",
            "apiVersion": "3.0",
            "deviceListVersion": 1,
            "fmly": with_family,
            "timezone": "UTC",
            "inactiveTime": 0,
        });
        let init_json = json!({ "clientContext": client_ctx });

        let init_url = format!("{}/fmipservice/client/web/initClient", self.service_root);
        let mut resp = self
            .http
            .send(
                Method::POST,
                &init_url,
                &self.query_refs(),
                None,
                Some(&init_json),
                None,
            )
            .await?;
        let mut status = resp.status().as_u16();
        if status == 450 {
            dlog!("devices", "Find My returned HTTP 450; refreshing session via accountLogin");
            if let Err(err) = crate::auth::account_login_with_token(self.http, true).await {
                dlog!("devices", "accountLogin refresh failed ({err}); trying keyring silent re-auth");
                let pw = crate::session::get_keyring_password(&self.apple_id)
                    .ok()
                    .flatten();
                match pw {
                    Some(pw) => {
                        match crate::auth::authenticate(self.http, &self.apple_id, Some(&pw), true)
                            .await?
                        {
                            crate::auth::LoginOutcome::Authenticated(_) => {}
                            crate::auth::LoginOutcome::TwoFactorRequired { delivery, .. } => {
                                return Err(IcloudError::TwoFactorRequired { delivery });
                            }
                        }
                    }
                    None => {
                        return Err(IcloudError::AuthRequired(format!(
                            "Find My session expired — run 'icloud-rs -u {} auth login --force --save-password' for automatic renewal",
                            self.apple_id
                        )));
                    }
                }
            }
            resp = self
                .http
                .send(
                    Method::POST,
                    &init_url,
                    &self.query_refs(),
                    None,
                    Some(&init_json),
                    None,
                )
                .await?;
            status = resp.status().as_u16();
        }
        let text = resp.text().await?;
        if status == 450 || status == 401 || status == 403 {
            return Err(IcloudError::AuthRequired(format!(
                "Find My rejected session (HTTP {status})"
            )));
        }
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        let mut val: Value = serde_json::from_str(&text)?;

        if locate && val.get("serverContext").is_some() {
            let mut loc_ctx = client_ctx;
            loc_ctx["shouldLocate"] = json!(true);
            loc_ctx["selectedDevice"] = json!("all");
            let refresh_url = format!("{}/fmipservice/client/web/refreshClient", self.service_root);

            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                let Some(server_ctx) = val.get("serverContext").cloned() else {
                    break;
                };
                let refresh_json = json!({
                    "clientContext": loc_ctx,
                    "serverContext": server_ctx,
                    "isUpdatingAllLocations": true,
                });
                let resp2 = self
                    .http
                    .send(
                        Method::POST,
                        &refresh_url,
                        &self.query_refs(),
                        None,
                        Some(&refresh_json),
                        None,
                    )
                    .await?;
                let status2 = resp2.status().as_u16();
                let text2 = resp2.text().await?;
                if status2 < 400
                    && let Ok(v2) = serde_json::from_str::<Value>(&text2)
                {
                    val = v2;
                } else {
                    break;
                }
                let devices = parse_findmy_devices(&val);
                let all_fresh = !devices.is_empty()
                    && devices.iter().all(|d| {
                        d.device_status == "200"
                            && d.location.as_ref().is_some_and(|l| !l.is_old)
                    });
                if all_fresh {
                    dlog!("devices", "Find My locate returned fresh data on attempt {}", attempt + 1);
                    break;
                }
                dlog!("devices", "Find My locate attempt {} still stale; polling...", attempt + 1);
            }
        }

        Ok(parse_findmy_devices(&val))
    }

    pub async fn play_sound(&self, device_id: &str, subject: &str) -> Result<()> {
        let payload = json!({
            "device": device_id,
            "subject": subject,
            "clientContext": { "fmly": true }
        });
        let url = format!("{}/fmipservice/client/web/playSound", self.service_root);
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
        Ok(())
    }
}

pub fn parse_findmy_devices(val: &Value) -> Vec<FindMyDevice> {
    let mut out = Vec::new();
    let Some(arr) = val.get("content").and_then(Value::as_array) else {
        return out;
    };
    for d in arr {
        let location = d.get("location").and_then(|loc| {
            let lat = loc.get("latitude").and_then(Value::as_f64)?;
            let lon = loc.get("longitude").and_then(Value::as_f64)?;
            Some(FindMyLocation {
                latitude: lat,
                longitude: lon,
                horizontal_accuracy: loc.get("horizontalAccuracy").and_then(Value::as_f64),
                timestamp: loc.get("timeStamp").and_then(Value::as_i64),
                is_old: loc.get("isOld").and_then(Value::as_bool).unwrap_or(false),
                position_type: loc
                    .get("positionType")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            })
        });
        out.push(FindMyDevice {
            id: d
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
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
            device_class: d
                .get("deviceClass")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            device_status: d
                .get("deviceStatus")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            battery_level: d.get("batteryLevel").and_then(Value::as_f64),
            battery_status: d
                .get("batteryStatus")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            location,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_findmy_content() {
        let sample = json!({
            "content": [{
                "id": "dev-123",
                "name": "iPhone",
                "modelDisplayName": "iPhone 15 Pro",
                "deviceClass": "iPhone",
                "deviceStatus": "200",
                "batteryLevel": 0.87,
                "batteryStatus": "NotCharging",
                "location": {
                    "latitude": 47.4979,
                    "longitude": 19.0402,
                    "horizontalAccuracy": 12.5,
                    "timeStamp": 1700000000000i64,
                    "isOld": false,
                    "positionType": "GPS"
                }
            }]
        });
        let devices = parse_findmy_devices(&sample);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "iPhone");
        assert_eq!(devices[0].battery_level, Some(0.87));
        let loc = devices[0].location.as_ref().unwrap();
        assert!((loc.latitude - 47.4979).abs() < 1e-4);
    }
}
