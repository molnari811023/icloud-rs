//! Session metadata, cookie persistence (0600), and system keyring integration.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dlog;
use crate::error::{IcloudError, Result};

const KEYRING_SERVICE: &str = "icloud-rs";

pub const CAPTURED_HEADERS: &[(&str, &str)] = &[
    ("X-Apple-ID-Account-Country", "account_country"),
    ("X-Apple-ID-Session-Id", "session_id"),
    ("X-Apple-Auth-Attributes", "auth_attributes"),
    ("X-Apple-Session-Token", "session_token"),
    ("X-Apple-TwoSV-Trust-Token", "trust_token"),
    ("X-Apple-TwoSV-Trust-Eligible", "trust_eligible"),
    ("X-Apple-OAuth-Grant-Code", "grant_code"),
    ("X-Apple-I-Rscd", "apple_rscd"),
    ("X-Apple-I-Ercd", "apple_ercd"),
    ("scnt", "scnt"),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionData {
    pub client_id: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

impl SessionData {
    pub fn new(client_id: String) -> Self {
        Self {
            client_id,
            fields: BTreeMap::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|s| s.as_str())
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.fields.insert(key.into(), value.into());
    }

    pub fn clear_tokens(&mut self) {
        self.fields.clear();
    }
}

pub fn default_session_dir() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("icloud-rs").join("sessions")
}

pub fn sanitize_apple_id(apple_id: &str) -> String {
    apple_id
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

pub struct SessionPaths {
    pub dir: PathBuf,
    pub session_file: PathBuf,
    pub cookie_file: PathBuf,
}

impl SessionPaths {
    pub fn for_account(apple_id: &str, custom_dir: Option<&Path>) -> Result<Self> {
        let dir = custom_dir
            .map(PathBuf::from)
            .unwrap_or_else(default_session_dir);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let stem = sanitize_apple_id(apple_id);
        let stem = if stem.is_empty() {
            "default".to_string()
        } else {
            stem
        };
        Ok(Self {
            session_file: dir.join(format!("{stem}.session.json")),
            cookie_file: dir.join(format!("{stem}.cookies.json")),
            dir,
        })
    }

    pub fn load_session_data(&self, fallback_client_id: &str) -> SessionData {
        if let Ok(raw) = fs::read_to_string(&self.session_file)
            && let Ok(parsed) = serde_json::from_str::<SessionData>(&raw)
            && !parsed.client_id.is_empty()
        {
            dlog!(
                "session",
                "Loaded session from {} (has_token={}, has_trust={})",
                self.session_file.display(),
                parsed.get("session_token").is_some(),
                parsed.get("trust_token").is_some()
            );
            return parsed;
        }
        SessionData::new(fallback_client_id.to_string())
    }

    pub fn save_session_data(&self, data: &SessionData) -> Result<()> {
        let json = serde_json::to_string_pretty(data)?;
        atomic_write_0600(&self.session_file, json.as_bytes())
    }

    pub fn clear_files(&self) -> Result<()> {
        if self.session_file.exists() {
            fs::remove_file(&self.session_file)?;
        }
        if self.cookie_file.exists() {
            fs::remove_file(&self.cookie_file)?;
        }
        Ok(())
    }
}

pub fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn get_keyring_password(apple_id: &str) -> Result<Option<String>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, apple_id)
        .map_err(|e| IcloudError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(pw) => Ok(Some(pw)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(IcloudError::Keyring(e.to_string())),
    }
}

pub fn set_keyring_password(apple_id: &str, password: &str) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, apple_id)
        .map_err(|e| IcloudError::Keyring(e.to_string()))?;
    entry
        .set_password(password)
        .map_err(|e| IcloudError::Keyring(e.to_string()))
}

pub fn delete_keyring_password(apple_id: &str) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, apple_id)
        .map_err(|e| IcloudError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(IcloudError::Keyring(e.to_string())),
    }
}
