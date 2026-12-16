//! Calendar service (`/ca/allcollections`, `/ca/events`).

use chrono::{Datelike, Duration, Local, NaiveDate, NaiveDateTime, Timelike};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::http::IcloudHttp;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarCollection {
    pub guid: String,
    pub title: String,
    pub color: Option<String>,
    pub read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalendarEvent {
    pub guid: String,
    pub pguid: String,
    pub title: String,
    pub location: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub all_day: bool,
}

pub struct CalendarService<'a> {
    http: &'a IcloudHttp,
    service_root: String,
    params: Vec<(String, String)>,
}

impl<'a> CalendarService<'a> {
    pub fn new(http: &'a IcloudHttp, service_root: &str, params: Vec<(String, String)>) -> Self {
        Self {
            http,
            service_root: service_root.trim_end_matches('/').to_string(),
            params,
        }
    }

    fn build_params(&self, start_date: &str, end_date: &str) -> Vec<(String, String)> {
        let mut p = self.params.clone();
        p.push(("lang".into(), "en-us".into()));
        p.push(("usertz".into(), "UTC".into()));
        p.push(("startDate".into(), start_date.to_string()));
        p.push(("endDate".into(), end_date.to_string()));
        p
    }

    pub async fn calendars(&self) -> Result<Vec<CalendarCollection>> {
        let today = Local::now().date_naive();
        let start = today.format("%Y-%m-%d").to_string();
        let end = (today + Duration::days(30)).format("%Y-%m-%d").to_string();
        let params = self.build_params(&start, &end);
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = format!("{}/ca/allcollections", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &q, None, None, None)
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
        Ok(parse_calendars(&body))
    }

    pub async fn events(&self, days: i64) -> Result<Vec<CalendarEvent>> {
        let today = Local::now().date_naive();
        let start = today.format("%Y-%m-%d").to_string();
        let end = (today + Duration::days(days.max(1)))
            .format("%Y-%m-%d")
            .to_string();
        let params = self.build_params(&start, &end);
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = format!("{}/ca/events", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &q, None, None, None)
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
        Ok(parse_events(&body))
    }

    async fn fetch_collections_raw(&self) -> Result<Value> {
        let today = Local::now().date_naive();
        let start = today.format("%Y-%m-%d").to_string();
        let end = (today + Duration::days(30)).format("%Y-%m-%d").to_string();
        let params = self.build_params(&start, &end);
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = format!("{}/ca/allcollections", self.service_root);
        let resp = self
            .http
            .send(Method::GET, &url, &q, None, None, None)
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

    async fn resolve_calendar(&self, calendar_guid: Option<&str>) -> Result<(String, String)> {
        let raw = self.fetch_collections_raw().await?;
        let arr = raw
            .get("Collection")
            .and_then(Value::as_array)
            .ok_or_else(|| IcloudError::Other("no calendars found".into()))?;
        let chosen = if let Some(target) = calendar_guid {
            arr.iter()
                .find(|c| {
                    c.get("guid").and_then(Value::as_str) == Some(target)
                        || c.get("title")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.eq_ignore_ascii_case(target))
                })
                .ok_or_else(|| IcloudError::Other(format!("calendar '{target}' not found")))?
        } else {
            arr.iter()
                .find(|c| !c.get("readOnly").and_then(Value::as_bool).unwrap_or(false))
                .or_else(|| arr.first())
                .ok_or_else(|| IcloudError::Other("no writable calendar found".into()))?
        };
        let guid = chosen
            .get("guid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let ctag = chosen
            .get("ctag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok((guid, ctag))
    }

    /// Add a new calendar event.
    /// `start` / `end` accept `YYYY-MM-DD HH:MM`, `YYYY-MM-DDTHH:MM`, or `YYYY-MM-DD` (all-day).
    pub async fn add_event(
        &self,
        title: &str,
        start: &str,
        end: Option<&str>,
        calendar: Option<&str>,
        location: Option<&str>,
        all_day: bool,
    ) -> Result<Value> {
        let (pguid, ctag) = self.resolve_calendar(calendar).await?;
        let (start_dt, parsed_all_day) = parse_calendar_datetime(start)?;
        let is_all_day = all_day || parsed_all_day;
        let end_dt = match end {
            Some(e) => parse_calendar_datetime(e)?.0,
            None if is_all_day => start_dt + Duration::days(1),
            None => start_dt + Duration::hours(1),
        };
        let duration_mins = ((end_dt - start_dt).num_minutes()).max(1);
        let now_dt = Local::now().naive_local();
        let guid = Uuid::new_v4().to_string().to_uppercase();

        let start_arr = dt_to_apple_array(start_dt);
        let end_arr = dt_to_apple_array(end_dt);
        let now_arr = dt_to_apple_array(now_dt);

        let payload = json!({
            "Event": {
                "title": title,
                "tz": "UTC",
                "icon": 0,
                "duration": duration_mins,
                "allDay": is_all_day,
                "pGuid": pguid,
                "guid": guid,
                "startDate": start_arr,
                "endDate": end_arr,
                "localStartDate": start_arr,
                "localEndDate": end_arr,
                "createdDate": now_arr,
                "lastModifiedDate": now_arr,
                "extendedDetailsAreIncluded": true,
                "recurrenceException": false,
                "recurrenceMaster": false,
                "hasAttachments": false,
                "shouldShowJunkUIWhenAppropriate": true,
                "location": location.unwrap_or(""),
                "etag": "",
                "alarms": [],
                "invitees": [],
                "changeRecurring": Value::Null
            },
            "Invitee": [],
            "Alarm": [],
            "ClientState": {
                "Collection": [{ "guid": pguid, "ctag": ctag }]
            }
        });

        let start_q = start_dt.date().format("%Y-%m-%d").to_string();
        let end_q = (end_dt.date() + Duration::days(1))
            .format("%Y-%m-%d")
            .to_string();
        let params = self.build_params(&start_q, &end_q);
        let q: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let url = format!("{}/ca/events/{}/{}", self.service_root, pguid, guid);
        let resp = self
            .http
            .send(Method::POST, &url, &q, None, Some(&payload), None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        dlog!("calendar", "add_event status={status} body={text}");
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// Delete a calendar event by calendar `pguid` and event `guid`.
    pub async fn delete_event(&self, pguid: &str, guid: &str) -> Result<Value> {
        let (resolved_pguid, ctag) = self.resolve_calendar(Some(pguid)).await?;
        let today = Local::now().date_naive();
        let start_q = (today - Duration::days(30)).format("%Y-%m-%d").to_string();
        let end_q = (today + Duration::days(365)).format("%Y-%m-%d").to_string();

        // Fetch etag via /ca/eventdetail/{pguid}/{guid}
        let detail_params = self.build_params(&start_q, &end_q);
        let detail_q: Vec<(&str, &str)> = detail_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let detail_url = format!(
            "{}/ca/eventdetail/{}/{}",
            self.service_root, resolved_pguid, guid
        );
        let detail_resp = self
            .http
            .send(Method::GET, &detail_url, &detail_q, None, None, None)
            .await?;
        let detail_text = detail_resp.text().await?;
        let etag = serde_json::from_str::<Value>(&detail_text)
            .ok()
            .and_then(|v| {
                v.get("Event")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(|e| e.get("etag"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_default();

        let mut del_params = self.build_params(&start_q, &end_q);
        del_params.push(("methodOverride".into(), "DELETE".into()));
        if !etag.is_empty() {
            del_params.push(("ifMatch".into(), etag));
        }
        let q: Vec<(&str, &str)> = del_params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let payload = json!({
            "Event": {},
            "Invitee": [],
            "Alarm": [],
            "ClientState": {
                "Collection": [{ "guid": resolved_pguid, "ctag": ctag }]
            }
        });
        let url = format!("{}/ca/events/{}/{}", self.service_root, resolved_pguid, guid);
        let resp = self
            .http
            .send(Method::POST, &url, &q, None, Some(&payload), None)
            .await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        dlog!("calendar", "delete_event status={status} body={text}");
        if status >= 400 {
            return Err(IcloudError::Api {
                status,
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }
}

fn dt_to_apple_array(dt: NaiveDateTime) -> Value {
    let ymd: i64 = (dt.year() as i64) * 10000 + (dt.month() as i64) * 100 + (dt.day() as i64);
    let mins = dt.hour() * 60 + dt.minute();
    json!([ymd, dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), mins])
}

fn parse_calendar_datetime(input: &str) -> Result<(NaiveDateTime, bool)> {
    let s = input.trim();
    for fmt in ["%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Ok((dt, false));
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(dt) = d.and_hms_opt(0, 0, 0)
    {
        return Ok((dt, true));
    }
    Err(IcloudError::Other(format!(
        "invalid date/time '{input}' (expected 'YYYY-MM-DD HH:MM', 'YYYY-MM-DDTHH:MM', or 'YYYY-MM-DD')"
    )))
}

fn format_apple_date_array(val: Option<&Value>) -> Option<String> {
    let arr = val?.as_array()?;
    if arr.len() >= 6 {
        let y = arr[1].as_i64()?;
        let m = arr[2].as_i64()?;
        let d = arr[3].as_i64()?;
        let hh = arr[4].as_i64()?;
        let mm = arr[5].as_i64()?;
        return Some(format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}"));
    }
    None
}

pub fn parse_calendars(val: &Value) -> Vec<CalendarCollection> {
    let mut out = Vec::new();
    let Some(arr) = val.get("Collection").and_then(Value::as_array) else {
        return out;
    };
    for c in arr {
        out.push(CalendarCollection {
            guid: c
                .get("guid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            title: c
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("Untitled")
                .to_string(),
            color: c
                .get("color")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            read_only: c
                .get("readOnly")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    }
    out
}

pub fn parse_events(val: &Value) -> Vec<CalendarEvent> {
    let mut out = Vec::new();
    let Some(arr) = val.get("Event").and_then(Value::as_array) else {
        return out;
    };
    for e in arr {
        out.push(CalendarEvent {
            guid: e
                .get("guid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            pguid: e
                .get("pGuid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            title: e
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("(no title)")
                .to_string(),
            location: e
                .get("location")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            start_date: format_apple_date_array(e.get("startDate")),
            end_date: format_apple_date_array(e.get("endDate")),
            all_day: e.get("allDay").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_calendar_events() {
        let sample = json!({
            "Event": [{
                "guid": "ev1",
                "pGuid": "cal1",
                "title": "Standup",
                "startDate": [20261216, 2026, 12, 16, 9, 30, 570],
                "endDate": [20261216, 2026, 12, 16, 10, 0, 600],
                "allDay": false
            }]
        });
        let events = parse_events(&sample);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].start_date.as_deref(), Some("2026-12-16 09:30"));
    }
}
