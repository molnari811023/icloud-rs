//! Doctor diagnostics: inspect local session, debug log path, and Apple's advertised webservices.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthStatus;
use crate::debug_log;
use crate::http::IcloudHttp;

pub const KNOWN_WEBSERVICES: &[(&str, &str, bool)] = &[
    ("account", "Account details, storage, family", true),
    ("calendar", "Calendars and events", true),
    ("ckdatabasews", "CloudKit (Photos, Reminders, Notes, Invites)", true),
    ("contacts", "Contacts and MeCard", true),
    ("docws", "iCloud Drive upload/download", true),
    ("drivews", "iCloud Drive folder metadata", true),
    ("findme", "Find My devices and location", true),
    ("mcc", "Mail sender preferences", false),
    ("mccgateway", "iCloud Mail folders and messages", false),
    ("photosupload", "CloudKit Photos upload", true),
    ("premiummailsettings", "Hide My Email aliases", true),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebserviceDiag {
    pub key: String,
    pub description: String,
    pub required: bool,
    pub status: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub session_dir: String,
    pub session_file_exists: bool,
    pub cookie_file_exists: bool,
    pub debug_log_path: String,
    pub auth: AuthStatus,
    pub webservices: Vec<WebserviceDiag>,
}

pub fn build_doctor_report(
    http: &IcloudHttp,
    auth: AuthStatus,
    account_data: Option<&Value>,
) -> DoctorReport {
    let ws_map = account_data
        .and_then(|d| d.get("webservices"))
        .and_then(Value::as_object);

    let mut webservices = Vec::new();
    for (key, desc, required) in KNOWN_WEBSERVICES {
        let entry = ws_map.and_then(|m| m.get(*key));
        let status = entry
            .and_then(|e| e.get("status"))
            .and_then(Value::as_str)
            .unwrap_or(if entry.is_some() { "active" } else { "missing" })
            .to_string();
        let url = entry
            .and_then(|e| e.get("url"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        webservices.push(WebserviceDiag {
            key: (*key).to_string(),
            description: (*desc).to_string(),
            required: *required,
            status,
            url,
        });
    }

    DoctorReport {
        session_dir: http.paths.dir.display().to_string(),
        session_file_exists: http.paths.session_file.exists(),
        cookie_file_exists: http.paths.cookie_file.exists(),
        debug_log_path: debug_log::log_path().display().to_string(),
        auth,
        webservices,
    }
}
