//! Shared HTTP client with persistent cookie jar, Apple header capture, and debug tracing.

use std::fs;
use std::io::BufReader;
use std::sync::{Arc, Mutex};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ORIGIN, REFERER, USER_AGENT};
use reqwest::{Client, Method, Response};
use reqwest_cookie_store::{CookieStore, CookieStoreMutex};
use serde_json::Value;

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::session::{CAPTURED_HEADERS, SessionData, SessionPaths, atomic_write_0600};

pub const SAFARI_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) \
    AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3.1 Safari/605.1.15";

pub const OAUTH_CLIENT_ID: &str =
    "d39ba9916b7251055b22c7f910e2ea796ee65e98b2ddecea8f5dde8d9d1a815d";

pub const CLIENT_BUILD_NUMBER: &str = "2534Project66";
pub const CLIENT_MASTERING_NUMBER: &str = "2534B22";

pub struct IcloudHttp {
    pub client: Client,
    pub cookie_store: Arc<CookieStoreMutex>,
    pub session_data: Mutex<SessionData>,
    pub paths: SessionPaths,
    pub home_endpoint: String,
    pub idmsa_endpoint: String,
    pub auth_endpoint: String,
    pub setup_endpoint: String,
}

impl IcloudHttp {
    pub fn new(
        apple_id: &str,
        china_mainland: bool,
        custom_session_dir: Option<&std::path::Path>,
    ) -> Result<Self> {
        let suffix = if china_mainland { ".cn" } else { "" };
        let home_endpoint = format!("https://www.icloud.com{suffix}");
        let idmsa_endpoint = "https://idmsa.apple.com".to_string();
        let auth_endpoint = format!("{idmsa_endpoint}/appleauth/auth");
        let setup_endpoint = format!("https://setup.icloud.com{suffix}/setup/ws/1");

        let paths = SessionPaths::for_account(apple_id, custom_session_dir)?;
        let fallback_client_id = uuid::Uuid::new_v4().to_string().to_lowercase();
        let session_data = paths.load_session_data(&fallback_client_id);

        let loaded_cookies = if paths.cookie_file.exists() {
            fs::File::open(&paths.cookie_file)
                .ok()
                .map(BufReader::new)
                .and_then(|r| cookie_store::serde::json::load_all(r).ok())
                .unwrap_or_default()
        } else {
            CookieStore::default()
        };
        let cookie_store = Arc::new(CookieStoreMutex::new(loaded_cookies));

        let mut default_headers = HeaderMap::new();
        default_headers.insert(USER_AGENT, HeaderValue::from_static(SAFARI_USER_AGENT));
        default_headers.insert(
            ORIGIN,
            HeaderValue::from_str(&home_endpoint)
                .map_err(|e| IcloudError::Other(e.to_string()))?,
        );
        default_headers.insert(
            REFERER,
            HeaderValue::from_str(&format!("{home_endpoint}/"))
                .map_err(|e| IcloudError::Other(e.to_string()))?,
        );

        let client = Client::builder()
            .default_headers(default_headers)
            .cookie_provider(Arc::clone(&cookie_store))
            .build()?;

        Ok(Self {
            client,
            cookie_store,
            session_data: Mutex::new(session_data),
            paths,
            home_endpoint,
            idmsa_endpoint,
            auth_endpoint,
            setup_endpoint,
        })
    }

    pub fn client_id(&self) -> String {
        self.session_data
            .lock()
            .map(|g| g.client_id.clone())
            .unwrap_or_default()
    }

    pub fn session_field(&self, key: &str) -> Option<String> {
        self.session_data
            .lock()
            .ok()
            .and_then(|g| g.get(key).map(ToOwned::to_owned))
    }

    pub fn has_webauth_cookie(&self) -> bool {
        self.cookie_value("X-APPLE-WEBAUTH-TOKEN")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    pub fn cookie_value(&self, name: &str) -> Option<String> {
        let store = self.cookie_store.lock().ok()?;
        store
            .iter_any()
            .find(|c| c.name() == name && !c.value().is_empty())
            .map(|c| c.value().to_string())
    }

    /// Execute a POST with raw bytes and an explicit Content-Type header (used for Drive/Photos uploads).
    pub async fn post_bytes(
        &self,
        url: &str,
        query: &[(&str, &str)],
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Response> {
        dlog!("http", "--> POST {} ({} bytes)", url, body.len());
        let mut req = self.client.post(url);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(ct) = content_type {
            req = req.header("Content-Type", ct);
        }
        let resp = req.body(body).send().await?;
        let status = resp.status();
        dlog!("http", "<-- POST {} ({})", url, status.as_u16());
        self.capture_response_headers(resp.headers());
        self.persist()?;
        Ok(resp)
    }

    pub fn build_auth_headers(&self, overrides: &[(&str, &str)]) -> Result<HeaderMap> {
        let client_id = self.client_id();
        let fd_info = serde_json::json!({
            "U": SAFARI_USER_AGENT,
            "L": "en-US",
            "Z": "GMT+00:00",
            "V": "1.1",
            "F": "",
        })
        .to_string();

        let mut map = HeaderMap::new();
        let base: &[(&str, &str)] = &[
            ("Accept", "application/json, text/javascript"),
            ("Content-Type", "application/json"),
            ("Referer", &self.idmsa_endpoint),
            ("X-Apple-OAuth-Client-Id", OAUTH_CLIENT_ID),
            ("X-Apple-OAuth-Client-Type", "firstPartyAuth"),
            ("X-Apple-OAuth-Redirect-URI", &self.home_endpoint),
            ("X-Apple-OAuth-Require-Grant-Code", "true"),
            ("X-Apple-OAuth-Response-Mode", "web_message"),
            ("X-Apple-OAuth-Response-Type", "code"),
            ("X-Apple-OAuth-State", &client_id),
            ("X-Apple-Frame-Id", &client_id),
            ("X-Apple-Widget-Key", OAUTH_CLIENT_ID),
            ("X-Apple-FD-Client-Info", &fd_info),
        ];

        for (k, v) in base {
            insert_header(&mut map, k, v)?;
        }

        if let Ok(data) = self.session_data.lock() {
            if let Some(v) = data.get("scnt") {
                insert_header(&mut map, "scnt", v)?;
            }
            if let Some(v) = data.get("session_id") {
                insert_header(&mut map, "X-Apple-ID-Session-Id", v)?;
            }
            if let Some(v) = data.get("auth_attributes") {
                insert_header(&mut map, "X-Apple-Auth-Attributes", v)?;
            }
        }

        for (k, v) in overrides {
            insert_header(&mut map, k, v)?;
        }

        Ok(map)
    }

    pub async fn send(
        &self,
        method: Method,
        url: &str,
        query: &[(&str, &str)],
        headers: Option<HeaderMap>,
        json_body: Option<&Value>,
        raw_body: Option<String>,
    ) -> Result<Response> {
        dlog!("http", "--> {} {}", method, url);
        if let Some(body) = json_body {
            dlog!("http", "    json: {}", body);
        }

        let mut req = self.client.request(method.clone(), url);
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(h) = headers {
            req = req.headers(h);
        }
        if let Some(body) = json_body {
            req = req.json(body);
        } else if let Some(raw) = raw_body {
            req = req.body(raw);
        }

        let resp = req.send().await?;
        let status = resp.status();
        dlog!("http", "<-- {} {} ({})", method, url, status.as_u16());

        self.capture_response_headers(resp.headers());
        self.persist()?;
        Ok(resp)
    }

    fn capture_response_headers(&self, headers: &HeaderMap) {
        let Ok(mut data) = self.session_data.lock() else {
            return;
        };
        for (header_name, field_key) in CAPTURED_HEADERS {
            if let Some(val) = headers.get(*header_name).and_then(|v| v.to_str().ok()) {
                data.set(*field_key, val);
                dlog!("session", "Captured header {header_name} -> {field_key}");
            }
        }
    }

    pub fn persist(&self) -> Result<()> {
        if let Ok(data) = self.session_data.lock() {
            self.paths.save_session_data(&data)?;
        }
        if let Ok(store) = self.cookie_store.lock() {
            let mut buf = Vec::new();
            cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, &mut buf)
                .map_err(|e| IcloudError::Other(format!("failed to serialize cookies: {e}")))?;
            atomic_write_0600(&self.paths.cookie_file, &buf)?;
        }
        Ok(())
    }

    pub fn clear_persistence(&self) -> Result<()> {
        if let Ok(mut data) = self.session_data.lock() {
            data.clear_tokens();
        }
        if let Ok(mut store) = self.cookie_store.lock() {
            *store = CookieStore::default();
        }
        self.paths.clear_files()
    }
}

fn insert_header(map: &mut HeaderMap, key: &str, value: &str) -> Result<()> {
    let name = HeaderName::from_bytes(key.as_bytes())
        .map_err(|e| IcloudError::Other(format!("invalid header name '{key}': {e}")))?;
    let val = HeaderValue::from_str(value)
        .map_err(|e| IcloudError::Other(format!("invalid header value for '{key}': {e}")))?;
    map.insert(name, val);
    Ok(())
}
