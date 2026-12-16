//! Apple Invites service (CloudKit `com.apple.icloud.events`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cloudkit::CloudKitClient;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

const INVITES_PRIVATE_PATH: &str = "database/1/com.apple.icloud.events/production/private";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteEvent {
    pub id: String,
    pub title: String,
    pub start_date_ms: Option<i64>,
    pub location: Option<String>,
}

pub struct InvitesService<'a> {
    ck: CloudKitClient<'a>,
}

impl<'a> InvitesService<'a> {
    pub fn new(http: &'a IcloudHttp, ckdatabase_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            ck: CloudKitClient::new(http, ckdatabase_root, params),
        }
    }

    pub async fn list(&self) -> Result<Vec<InviteEvent>> {
        let zones_val = match self
            .ck
            .post(&format!("{INVITES_PRIVATE_PATH}/zones/list"), &json!({}))
            .await
        {
            Ok(v) => v,
            Err(IcloudError::ZoneNotFound(_)) => return Ok(Vec::new()),
            Err(IcloudError::Api { status: 404, .. }) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };

        let mut events = Vec::new();
        let Some(zones) = zones_val.get("zones").and_then(Value::as_array) else {
            return Ok(events);
        };

        for z in zones {
            let Some(zone_name) = z
                .get("zoneID")
                .and_then(|zid| zid.get("zoneName"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if zone_name == "_defaultZone" {
                continue;
            }
            let body = json!({
                "query": { "recordType": "EventDetails" },
                "zoneID": { "zoneName": zone_name },
                "resultsLimit": 5,
            });
            if let Ok(rec_val) = self
                .ck
                .post(&format!("{INVITES_PRIVATE_PATH}/records/query"), &body)
                .await
                && let Some(ev) = parse_invite_event(zone_name, &rec_val)
            {
                events.push(ev);
            }
        }
        Ok(events)
    }
}

pub fn parse_invite_event(zone_name: &str, val: &Value) -> Option<InviteEvent> {
    let rec = val.get("records")?.as_array()?.first()?;
    let fields = rec.get("fields")?;
    let title = fields
        .get("title")
        .or_else(|| fields.get("eventTitle"))
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)
        .unwrap_or(zone_name)
        .to_string();
    let start_date_ms = fields
        .get("startDate")
        .and_then(|v| v.get("value"))
        .and_then(Value::as_i64);
    let location = fields
        .get("locationName")
        .or_else(|| fields.get("location"))
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Some(InviteEvent {
        id: zone_name.to_string(),
        title,
        start_date_ms,
        location,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_invite_event_details() {
        let sample = json!({
            "records": [{
                "recordName": "EventDetails:1",
                "fields": {
                    "title": { "value": "Birthday Party" },
                    "locationName": { "value": "Budapest" }
                }
            }]
        });
        let ev = parse_invite_event("zone-1", &sample).unwrap();
        assert_eq!(ev.title, "Birthday Party");
        assert_eq!(ev.location.as_deref(), Some("Budapest"));
    }
}
