//! Calendar service (`/ca/allcollections`, `/ca/events`).

use chrono::{Duration, Local};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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
