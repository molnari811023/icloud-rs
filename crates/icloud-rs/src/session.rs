//! Session metadata, cookie persistence (0600), and system keyring integration.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

pub fn default_session_dir() -> Result<PathBuf> {
    let base = dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/share")))
        .ok_or_else(|| {
            IcloudError::Other(
                "cannot determine user data directory (set XDG_DATA_HOME, HOME, or --session-dir)"
                    .into(),
            )
        })?;
    Ok(base.join("icloud-rs").join("sessions"))
}

/// Produce a collision-free, filesystem-safe stem for an Apple ID using SHA-256.
pub fn sanitize_apple_id(apple_id: &str) -> String {
    let canonical = apple_id.trim().to_lowercase();
    let digest = Sha256::digest(canonical.as_bytes());
    let hash_hex = hex::encode(&digest[..12]);
    let prefix: String = canonical
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect();
    if prefix.is_empty() {
        hash_hex
    } else {
        format!("{prefix}_{hash_hex}")
    }
}

pub struct SessionPaths {
    pub dir: PathBuf,
    pub session_file: PathBuf,
    pub cookie_file: PathBuf,
}

impl SessionPaths {
    pub fn for_account(apple_id: &str, custom_dir: Option<&Path>) -> Result<Self> {
        let dir = match custom_dir {
            Some(d) => d.to_path_buf(),
            None => default_session_dir()?,
        };
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let stem = sanitize_apple_id(apple_id);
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
        let mut first_err: Option<std::io::Error> = None;
        for file in [&self.session_file, &self.cookie_file] {
            if let Err(e) = fs::remove_file(file)
                && e.kind() != std::io::ErrorKind::NotFound
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        if let Some(e) = first_err {
            return Err(IcloudError::Io(e));
        }
        Ok(())
    }
}

pub fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let nonce = uuid::Uuid::new_v4().simple();
    let tmp = parent.join(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(IcloudError::Io(e));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(IcloudError::Io(e));
    }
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
