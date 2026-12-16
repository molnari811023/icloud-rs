use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use chrono::Local;

/// Opt-in debug logger for `icloud-rs`.
///
/// Disabled by default. Enabled only when `-v`/`--verbose` or `ICLOUD_DEBUG=1` is set;
/// writes redacted traces to `~/.local/share/icloud-rs/logs/debug.log` (0600) and stderr.
static LOGGER: OnceLock<DebugLogger> = OnceLock::new();

struct DebugLogger {
    enabled: bool,
    stderr_echo: Mutex<bool>,
    file: Mutex<Option<fs::File>>,
    path: PathBuf,
}

pub fn default_log_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("icloud-rs").join("logs").join("debug.log")
}

pub fn init(verbose: bool) {
    let logger = LOGGER.get_or_init(|| {
        let env_enabled = std::env::var("ICLOUD_DEBUG")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let enabled = verbose || env_enabled;
        let path = default_log_path();
        let file = if enabled {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let opened = OpenOptions::new().create(true).append(true).open(&path).ok();
            #[cfg(unix)]
            if opened.is_some() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            opened
        } else {
            None
        };
        DebugLogger {
            enabled,
            stderr_echo: Mutex::new(enabled),
            file: Mutex::new(file),
            path,
        }
    });
    if verbose
        && let Ok(mut guard) = logger.stderr_echo.lock()
    {
        *guard = true;
    }
}

pub fn log_path() -> PathBuf {
    LOGGER
        .get()
        .map(|l| l.path.clone())
        .unwrap_or_else(default_log_path)
}

/// Redact sensitive secrets before writing to logs.
pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for key in [
        "password",
        "dsWebAuthToken",
        "trustToken",
        "trustTokens",
        "session_token",
        "X-Apple-Session-Token",
        "X-Apple-TwoSV-Trust-Token",
        "X-APPLE-WEBAUTH-TOKEN",
        "scnt",
        "m1",
        "m2",
    ] {
        if out.contains(key) {
            out = mask_json_key(&out, key);
        }
    }
    out
}

fn mask_json_key(s: &str, key: &str) -> String {
    let needle = format!("\"{key}\":");
    let mut result = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find(&needle) {
        result.push_str(&rest[..idx + needle.len()]);
        rest = &rest[idx + needle.len()..];
        let trimmed = rest.trim_start();
        let ws_len = rest.len() - trimmed.len();
        result.push_str(&rest[..ws_len]);
        rest = trimmed;
        if let Some(after_quote) = rest.strip_prefix('"') {
            if let Some(end_q) = after_quote.find('"') {
                result.push_str("\"<REDACTED>\"");
                rest = &after_quote[end_q + 1..];
            }
        } else if let Some(after_bracket) = rest.strip_prefix('[') {
            if let Some(end_b) = after_bracket.find(']') {
                result.push_str("[\"<REDACTED>\"]");
                rest = &after_bracket[end_b + 1..];
            }
        }
    }
    result.push_str(rest);
    result
}

pub fn log(scope: &str, msg: &str) {
    init(false);
    let Some(logger) = LOGGER.get() else {
        return;
    };
    if !logger.enabled {
        return;
    }
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let safe = redact(msg);
    let line = format!("[{ts}] [{scope}] {safe}\n");
    if let Ok(mut guard) = logger.file.lock()
        && let Some(ref mut f) = *guard
    {
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
    if let Ok(echo) = logger.stderr_echo.lock()
        && *echo
    {
        eprint!("{line}");
    }
}

#[macro_export]
macro_rules! dlog {
    ($scope:expr, $($arg:tt)*) => {
        $crate::debug_log::log($scope, &format!($($arg)*))
    };
}
