//! Two-way incremental iCloud Drive folder sync engine (inspired by `ic-sync`).
//!
//! Tracks a 3-way sync state in `<local_root>/.icloud-rs-sync.json` (SHA-256 + mtime + remote etag)
//! so it can distinguish local edits, remote edits, deletions, and true two-sided conflicts
//! without requiring FUSE or SQLite.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dlog;
use crate::error::{IcloudError, Result};
use crate::services::drive::{DriveItem, DriveService};
use crate::session::atomic_write_0600;

pub const STATE_FILENAME: &str = ".icloud-rs-sync.json";
const DEFAULT_GRACE_SECS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncDirection {
    Both,
    Up,
    Down,
}

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub direction: SyncDirection,
    pub delete: bool,
    pub dry_run: bool,
    pub excludes: Vec<String>,
    pub grace_secs: i64,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            direction: SyncDirection::Both,
            delete: false,
            dry_run: false,
            excludes: Vec::new(),
            grace_secs: DEFAULT_GRACE_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncEntry {
    pub is_dir: bool,
    pub remote_etag: Option<String>,
    pub remote_drivewsid: Option<String>,
    pub size: u64,
    pub local_mtime: i64,
    pub local_sha256: Option<String>,
    pub last_synced_ts: i64,
    pub seen_remotely: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncStateFile {
    pub version: u32,
    pub remote_root: String,
    pub entries: BTreeMap<String, SyncEntry>,
}

impl SyncStateFile {
    pub fn load(local_root: &Path, remote_root: &str) -> Self {
        let path = local_root.join(STATE_FILENAME);
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut parsed) = serde_json::from_str::<Self>(&raw)
        {
            parsed.entries.retain(|k, _| is_safe_rel_path(k));
            return parsed;
        }
        Self {
            version: 1,
            remote_root: remote_root.to_string(),
            entries: BTreeMap::new(),
        }
    }

    pub fn save(&self, local_root: &Path) -> Result<()> {
        let path = local_root.join(STATE_FILENAME);
        let json = serde_json::to_string_pretty(self)?;
        atomic_write_0600(&path, json.as_bytes())
    }
}

/// Validate that a relative sync path cannot escape `local_root` or `remote_root`.
pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return false;
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return false;
                }
                has_normal = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return false;
            }
        }
    }
    has_normal
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub dry_run: bool,
    pub uploaded: Vec<String>,
    pub downloaded: Vec<String>,
    pub created_local_dirs: Vec<String>,
    pub created_remote_dirs: Vec<String>,
    pub deleted_local: Vec<String>,
    pub deleted_remote: Vec<String>,
    pub conflicts: Vec<String>,
    pub unchanged: usize,
    pub errors: Vec<String>,
}

impl SyncReport {
    pub fn has_changes(&self) -> bool {
        !self.uploaded.is_empty()
            || !self.downloaded.is_empty()
            || !self.created_local_dirs.is_empty()
            || !self.created_remote_dirs.is_empty()
            || !self.deleted_local.is_empty()
            || !self.deleted_remote.is_empty()
            || !self.conflicts.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct LocalNode {
    pub rel_path: String,
    pub full_path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone)]
pub struct RemoteSnap {
    pub rel_path: String,
    pub is_dir: bool,
    pub drivewsid: String,
    pub etag: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncAction {
    Noop,
    Upload,
    Download,
    Conflict,
    DeleteLocal,
    DeleteRemote,
    CreateLocalDir,
    CreateRemoteDir,
}

/// Pure 3-way decision function (unit-tested independently of network/FS).
#[allow(clippy::too_many_arguments)]
pub fn decide_action(
    local: Option<&LocalNode>,
    local_sha: Option<&str>,
    remote: Option<&RemoteSnap>,
    prev: Option<&SyncEntry>,
    opts: &SyncOptions,
    now_ts: i64,
) -> SyncAction {
    let allow_up = matches!(opts.direction, SyncDirection::Both | SyncDirection::Up);
    let allow_down = matches!(opts.direction, SyncDirection::Both | SyncDirection::Down);

    match (local, remote, prev) {
        // Exists on both sides
        (Some(l), Some(r), Some(p)) => {
            if l.is_dir && r.is_dir {
                return SyncAction::Noop;
            }
            if l.is_dir != r.is_dir {
                return SyncAction::Conflict;
            }
            let local_changed = match (local_sha, p.local_sha256.as_deref()) {
                (Some(cur), Some(old)) => cur != old,
                _ => l.size != p.size || l.mtime != p.local_mtime,
            };
            let remote_changed = match (r.etag.as_deref(), p.remote_etag.as_deref()) {
                (Some(cur), Some(old)) => cur != old,
                (Some(_), None) if !p.seen_remotely && r.size == p.size => false,
                (None, None) => r.size != p.size,
                _ => true,
            };
            match (local_changed, remote_changed) {
                (false, false) => SyncAction::Noop,
                (true, false) if allow_up => SyncAction::Upload,
                (false, true) if allow_down => SyncAction::Download,
                (true, true) => {
                    if allow_up && allow_down {
                        SyncAction::Conflict
                    } else if allow_up {
                        SyncAction::Upload
                    } else {
                        SyncAction::Download
                    }
                }
                _ => SyncAction::Noop,
            }
        }
        // Exists on both sides, first sync (no previous state)
        (Some(l), Some(r), None) => {
            if l.is_dir && r.is_dir {
                return SyncAction::Noop;
            }
            if l.is_dir != r.is_dir {
                return SyncAction::Conflict;
            }
            if l.size == r.size {
                SyncAction::Noop
            } else if allow_down && allow_up {
                SyncAction::Conflict
            } else if allow_up {
                SyncAction::Upload
            } else {
                SyncAction::Download
            }
        }
        // Local only
        (Some(l), None, Some(p)) => {
            // Was previously synced & seen remotely; if grace expired and --delete is on, delete locally.
            let grace_expired = now_ts - p.last_synced_ts >= opts.grace_secs;
            if opts.delete && allow_down && p.seen_remotely && grace_expired {
                SyncAction::DeleteLocal
            } else if allow_up && !p.seen_remotely {
                if l.is_dir {
                    SyncAction::CreateRemoteDir
                } else {
                    SyncAction::Upload
                }
            } else if allow_up && !opts.delete {
                if l.is_dir {
                    SyncAction::CreateRemoteDir
                } else {
                    SyncAction::Upload
                }
            } else {
                SyncAction::Noop
            }
        }
        (Some(l), None, None) => {
            if !allow_up {
                return SyncAction::Noop;
            }
            if l.is_dir {
                SyncAction::CreateRemoteDir
            } else {
                SyncAction::Upload
            }
        }
        // Remote only
        (None, Some(r), Some(_p)) => {
            if opts.delete && allow_up {
                SyncAction::DeleteRemote
            } else if allow_down && !opts.delete {
                if r.is_dir {
                    SyncAction::CreateLocalDir
                } else {
                    SyncAction::Download
                }
            } else {
                SyncAction::Noop
            }
        }
        (None, Some(r), None) => {
            if !allow_down {
                return SyncAction::Noop;
            }
            if r.is_dir {
                SyncAction::CreateLocalDir
            } else {
                SyncAction::Download
            }
        }
        (None, None, _) => SyncAction::Noop,
    }
}

/// Run one full two-way incremental sync pass between `local_root` and `remote_root`.
pub async fn sync_once(
    drive: &DriveService<'_>,
    local_root: &Path,
    remote_root: &str,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let remote_norm = normalize_remote_root(remote_root);
    if !opts.dry_run {
        fs::create_dir_all(local_root)?;
    }

    let mut state = SyncStateFile::load(local_root, &remote_norm);
    state.remote_root = remote_norm.clone();
    let now_ts = Utc::now().timestamp();

    // Ensure remote root exists (if not `/`, try resolving it; create only on NotFound).
    if remote_norm != "/" {
        match drive.resolve_path(&remote_norm).await {
            Ok(_) => {}
            Err(IcloudError::NotFound(_)) => {
                if !opts.dry_run
                    && matches!(opts.direction, SyncDirection::Both | SyncDirection::Up)
                {
                    ensure_remote_dir_chain(drive, &remote_norm).await?;
                } else if opts.dry_run {
                    dlog!(
                        "drive_sync",
                        "Remote root '{remote_norm}' does not exist yet (dry-run)"
                    );
                }
            }
            Err(e) => return Err(e),
        }
    }

    let local_map = if local_root.exists() {
        crawl_local(local_root, &opts.excludes)?
    } else {
        BTreeMap::new()
    };
    let remote_map = crawl_remote(drive, &remote_norm, &opts.excludes).await?;

    // Collect union of all relative paths (sorted shallow-first so parent dirs run before files).
    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    all_paths.extend(local_map.keys().cloned());
    all_paths.extend(remote_map.keys().cloned());
    all_paths.extend(state.entries.keys().cloned());

    let mut ordered: Vec<String> = all_paths.into_iter().collect();
    ordered.sort_by(|a, b| {
        let da = a.matches('/').count();
        let db = b.matches('/').count();
        da.cmp(&db).then_with(|| a.cmp(b))
    });

    let mut report = SyncReport {
        dry_run: opts.dry_run,
        ..Default::default()
    };

    for rel in &ordered {
        if !is_safe_rel_path(rel) {
            report
                .errors
                .push(format!("rejected unsafe relative path '{rel}'"));
            continue;
        }
        if is_excluded(rel, &opts.excludes) {
            continue;
        }
        let local = local_map.get(rel);
        let remote = remote_map.get(rel);
        let prev = state.entries.get(rel).cloned();

        // Only hash local file if it exists, is not a dir, and mtime/size changed or no prev hash.
        let local_sha = match (local, prev.as_ref()) {
            (Some(l), Some(p))
                if !l.is_dir && l.size == p.size && l.mtime == p.local_mtime && p.local_sha256.is_some() =>
            {
                p.local_sha256.clone()
            }
            (Some(l), _) if !l.is_dir => sha256_file(&l.full_path).ok(),
            _ => None,
        };

        let action = decide_action(local, local_sha.as_deref(), remote, prev.as_ref(), opts, now_ts);
        dlog!("drive_sync", "{rel} -> {action:?}");

        let remote_full = join_remote(&remote_norm, rel);
        let local_full = local_root.join(rel);

        match action {
            SyncAction::Noop => {
                report.unchanged += 1;
                if let (Some(l), Some(r)) = (local, remote) {
                    state.entries.insert(
                        rel.clone(),
                        SyncEntry {
                            is_dir: l.is_dir,
                            remote_etag: r.etag.clone(),
                            remote_drivewsid: Some(r.drivewsid.clone()),
                            size: l.size,
                            local_mtime: l.mtime,
                            local_sha256: local_sha,
                            last_synced_ts: now_ts,
                            seen_remotely: true,
                        },
                    );
                } else if local.is_none() && remote.is_none() {
                    state.entries.remove(rel);
                }
            }
            SyncAction::CreateLocalDir => {
                if !opts.dry_run {
                    if let Err(e) = fs::create_dir_all(&local_full) {
                        report.errors.push(format!("mkdir local '{rel}': {e}"));
                        continue;
                    }
                    if let Some(r) = remote {
                        state.entries.insert(
                            rel.clone(),
                            SyncEntry {
                                is_dir: true,
                                remote_etag: r.etag.clone(),
                                remote_drivewsid: Some(r.drivewsid.clone()),
                                size: 0,
                                local_mtime: file_mtime(&local_full),
                                local_sha256: None,
                                last_synced_ts: now_ts,
                                seen_remotely: true,
                            },
                        );
                    }
                }
                report.created_local_dirs.push(rel.clone());
            }
            SyncAction::CreateRemoteDir => {
                if !opts.dry_run {
                    let (parent_rel, name) = split_parent(rel);
                    let parent_remote = join_remote(&remote_norm, parent_rel);
                    if let Err(e) = drive.mkdir(&parent_remote, name).await {
                        report.errors.push(format!("mkdir remote '{rel}': {e}"));
                        continue;
                    }
                    state.entries.insert(
                        rel.clone(),
                        SyncEntry {
                            is_dir: true,
                            remote_etag: None,
                            remote_drivewsid: None,
                            size: 0,
                            local_mtime: local.map(|l| l.mtime).unwrap_or(now_ts),
                            local_sha256: None,
                            last_synced_ts: now_ts,
                            seen_remotely: false,
                        },
                    );
                }
                report.created_remote_dirs.push(rel.clone());
            }
            SyncAction::Upload => {
                if !opts.dry_run {
                    let (parent_rel, _) = split_parent(rel);
                    let parent_remote = join_remote(&remote_norm, parent_rel);
                    if let Err(e) = drive.upload(&local_full, &parent_remote).await {
                        report.errors.push(format!("upload '{rel}': {e}"));
                        continue;
                    }
                    if let Some(l) = local {
                        // Refresh remote metadata after upload so next pass sees the new etag/drivewsid.
                        let fresh = drive.resolve_path(&remote_full).await.ok();
                        let new_etag = fresh
                            .as_ref()
                            .and_then(|f| f.etag.clone())
                            .or_else(|| remote.and_then(|r| r.etag.clone()));
                        let new_drivewsid = fresh
                            .as_ref()
                            .map(|f| f.drivewsid.clone())
                            .or_else(|| remote.map(|r| r.drivewsid.clone()));
                        state.entries.insert(
                            rel.clone(),
                            SyncEntry {
                                is_dir: false,
                                remote_etag: new_etag,
                                remote_drivewsid: new_drivewsid,
                                size: l.size,
                                local_mtime: l.mtime,
                                local_sha256: local_sha,
                                last_synced_ts: now_ts,
                                seen_remotely: fresh.is_some() || remote.is_some(),
                            },
                        );
                    }
                }
                report.uploaded.push(rel.clone());
            }
            SyncAction::Download => {
                if !opts.dry_run {
                    if let Some(parent) = local_full.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    match drive.download(&remote_full, &local_full).await {
                        Ok(bytes) => {
                            let new_sha = sha256_file(&local_full).ok();
                            if let Some(r) = remote {
                                state.entries.insert(
                                    rel.clone(),
                                    SyncEntry {
                                        is_dir: false,
                                        remote_etag: r.etag.clone(),
                                        remote_drivewsid: Some(r.drivewsid.clone()),
                                        size: bytes,
                                        local_mtime: file_mtime(&local_full),
                                        local_sha256: new_sha,
                                        last_synced_ts: now_ts,
                                        seen_remotely: true,
                                    },
                                );
                            }
                        }
                        Err(e) => {
                            report.errors.push(format!("download '{rel}': {e}"));
                            continue;
                        }
                    }
                }
                report.downloaded.push(rel.clone());
            }
            SyncAction::Conflict => {
                let conflict_rel = make_conflict_name(rel);
                if !opts.dry_run {
                    let conflict_full = local_root.join(&conflict_rel);
                    let mut conflict_preserved = false;
                    if local_full.is_file() {
                        // Copy first so the original file remains intact if conflict upload or download fails.
                        if let Err(e) = fs::copy(&local_full, &conflict_full) {
                            report.errors.push(format!("conflict backup copy '{rel}': {e}"));
                            continue;
                        }
                        let (parent_rel, _) = split_parent(&conflict_rel);
                        let parent_remote = join_remote(&remote_norm, parent_rel);
                        if let Err(e) = drive.upload(&conflict_full, &parent_remote).await {
                            report
                                .errors
                                .push(format!("conflict upload '{conflict_rel}' failed (kept local copy): {e}"));
                            continue;
                        }
                        let conflict_sha = sha256_file(&conflict_full).ok();
                        let conflict_size = fs::metadata(&conflict_full).map(|m| m.len()).unwrap_or(0);
                        state.entries.insert(
                            conflict_rel.clone(),
                            SyncEntry {
                                is_dir: false,
                                remote_etag: None,
                                remote_drivewsid: None,
                                size: conflict_size,
                                local_mtime: file_mtime(&conflict_full),
                                local_sha256: conflict_sha,
                                last_synced_ts: now_ts,
                                seen_remotely: false,
                            },
                        );
                        conflict_preserved = true;
                    }
                    if let Some(r) = remote
                        && !r.is_dir
                    {
                        match drive.download(&remote_full, &local_full).await {
                            Ok(bytes) => {
                                let new_sha = sha256_file(&local_full).ok();
                                state.entries.insert(
                                    rel.clone(),
                                    SyncEntry {
                                        is_dir: false,
                                        remote_etag: r.etag.clone(),
                                        remote_drivewsid: Some(r.drivewsid.clone()),
                                        size: bytes,
                                        local_mtime: file_mtime(&local_full),
                                        local_sha256: new_sha,
                                        last_synced_ts: now_ts,
                                        seen_remotely: true,
                                    },
                                );
                            }
                            Err(e) => {
                                report.errors.push(format!(
                                    "conflict download '{rel}' failed (original local preserved={conflict_preserved}): {e}"
                                ));
                                continue;
                            }
                        }
                    }
                }
                report.conflicts.push(format!("{rel} -> {conflict_rel}"));
            }
            SyncAction::DeleteLocal => {
                if !opts.dry_run {
                    let res = if local_full.is_dir() {
                        fs::remove_dir_all(&local_full)
                    } else {
                        fs::remove_file(&local_full)
                    };
                    if let Err(e) = res {
                        report.errors.push(format!("delete local '{rel}': {e}"));
                        continue;
                    }
                    state.entries.remove(rel);
                }
                report.deleted_local.push(rel.clone());
            }
            SyncAction::DeleteRemote => {
                if !opts.dry_run {
                    if let Err(e) = drive.delete(&remote_full).await {
                        report.errors.push(format!("delete remote '{rel}': {e}"));
                        continue;
                    }
                    state.entries.remove(rel);
                }
                report.deleted_remote.push(rel.clone());
            }
        }
    }

    if !opts.dry_run {
        state.save(local_root)?;
    }

    Ok(report)
}

/// Continuously run `sync_once` every `interval_secs` seconds until Ctrl-C.
pub async fn watch_sync<F, E>(
    drive: &DriveService<'_>,
    local_root: &Path,
    remote_root: &str,
    opts: &SyncOptions,
    interval_secs: u64,
    mut on_report: F,
    mut on_error: E,
) -> Result<()>
where
    F: FnMut(&SyncReport),
    E: FnMut(&IcloudError),
{
    let interval = Duration::from_secs(interval_secs.max(5));
    loop {
        match sync_once(drive, local_root, remote_root, opts).await {
            Ok(rep) => on_report(&rep),
            Err(e) => on_error(&e),
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }
    Ok(())
}

async fn ensure_remote_dir_chain(drive: &DriveService<'_>, remote_root: &str) -> Result<()> {
    let mut current = String::from("/");
    for seg in remote_root.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
        let next = join_remote(&current, seg);
        match drive.resolve_path(&next).await {
            Ok(_) => {}
            Err(IcloudError::NotFound(_)) => {
                drive.mkdir(&current, seg).await?;
            }
            Err(e) => return Err(e),
        }
        current = next;
    }
    Ok(())
}

fn crawl_local(root: &Path, excludes: &[String]) -> Result<BTreeMap<String, LocalNode>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for ent in entries.flatten() {
            let path = ent.path();
            let Ok(rel_os) = path.strip_prefix(root) else {
                continue;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            if is_excluded(&rel, excludes) {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            let is_dir = meta.is_dir();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.insert(
                rel.clone(),
                LocalNode {
                    rel_path: rel,
                    full_path: path.clone(),
                    is_dir,
                    size: if is_dir { 0 } else { meta.len() },
                    mtime,
                },
            );
            if is_dir {
                stack.push(path);
            }
        }
    }
    Ok(out)
}

async fn crawl_remote(
    drive: &DriveService<'_>,
    remote_root: &str,
    excludes: &[String],
) -> Result<BTreeMap<String, RemoteSnap>> {
    let mut out = BTreeMap::new();
    let root_item = match drive.resolve_path(remote_root).await {
        Ok(it) => it,
        Err(IcloudError::NotFound(_)) => return Ok(out),
        Err(e) => return Err(e),
    };
    let mut queue: Vec<(String, String)> = vec![(String::new(), root_item.drivewsid)];
    while let Some((prefix, drivewsid)) = queue.pop() {
        let raw = drive.get_node_raw(&drivewsid).await?;
        let items: Vec<DriveItem> = crate::services::drive::parse_drive_items(&raw);
        for it in items {
            let rel = if prefix.is_empty() {
                it.name.clone()
            } else {
                format!("{prefix}/{}", it.name)
            };
            if is_excluded(&rel, excludes) {
                continue;
            }
            let is_dir = it.item_type.eq_ignore_ascii_case("FOLDER")
                || it.item_type.eq_ignore_ascii_case("APP_LIBRARY");
            out.insert(
                rel.clone(),
                RemoteSnap {
                    rel_path: rel.clone(),
                    is_dir,
                    drivewsid: it.drivewsid.clone(),
                    etag: it.etag.clone(),
                    size: it.size.unwrap_or(0),
                },
            );
            if is_dir {
                queue.push((rel, it.drivewsid));
            }
        }
    }
    Ok(out)
}

pub fn is_excluded(rel_path: &str, user_excludes: &[String]) -> bool {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    if base == STATE_FILENAME
        || base == format!("{STATE_FILENAME}.tmp")
        || base == ".DS_Store"
        || base.starts_with("._")
        || rel_path == ".git"
        || rel_path.starts_with(".git/")
        || rel_path.contains("/.git/")
    {
        return true;
    }
    for pat in user_excludes {
        let p = pat.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(suffix) = p.strip_prefix('*') {
            if base.ends_with(suffix) || rel_path.ends_with(suffix) {
                return true;
            }
        } else if base == p || rel_path == p || rel_path.starts_with(&format!("{p}/")) {
            return true;
        }
    }
    false
}

fn make_conflict_name(rel_path: &str) -> String {
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let (parent, name) = split_parent(rel_path);
    let conflict_base = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem}.conflict-{ts}.{ext}"),
        _ => format!("{name}.conflict-{ts}"),
    };
    if parent.is_empty() {
        conflict_base
    } else {
        format!("{parent}/{conflict_base}")
    }
}

fn normalize_remote_root(p: &str) -> String {
    let trimmed = p.trim().trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn join_remote(base: &str, rel: &str) -> String {
    let r = rel.trim_matches('/');
    if r.is_empty() {
        return normalize_remote_root(base);
    }
    let b = base.trim_end_matches('/');
    if b.is_empty() {
        format!("/{r}")
    } else {
        format!("{b}/{r}")
    }
}

fn split_parent(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((p, n)) => (p, n),
        None => ("", rel),
    }
}

fn file_mtime(path: &Path) -> i64 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(IcloudError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(IcloudError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_local(size: u64, mtime: i64) -> LocalNode {
        LocalNode {
            rel_path: "a.txt".into(),
            full_path: PathBuf::from("/tmp/a.txt"),
            is_dir: false,
            size,
            mtime,
        }
    }

    fn mk_remote(etag: &str, size: u64) -> RemoteSnap {
        RemoteSnap {
            rel_path: "a.txt".into(),
            is_dir: false,
            drivewsid: "FILE::1".into(),
            etag: Some(etag.into()),
            size,
        }
    }

    fn mk_prev(etag: &str, sha: &str, size: u64, mtime: i64, ts: i64) -> SyncEntry {
        SyncEntry {
            is_dir: false,
            remote_etag: Some(etag.into()),
            remote_drivewsid: Some("FILE::1".into()),
            size,
            local_mtime: mtime,
            local_sha256: Some(sha.into()),
            last_synced_ts: ts,
            seen_remotely: true,
        }
    }

    #[test]
    fn three_way_sync_decisions() {
        let opts = SyncOptions::default();
        let l = mk_local(10, 100);
        let r = mk_remote("e1", 10);
        let p = mk_prev("e1", "sha1", 10, 100, 1000);

        // Unchanged
        assert_eq!(decide_action(Some(&l), Some("sha1"), Some(&r), Some(&p), &opts, 2000), SyncAction::Noop);
        // Only local changed -> Upload
        assert_eq!(decide_action(Some(&l), Some("sha2"), Some(&r), Some(&p), &opts, 2000), SyncAction::Upload);
        // Only remote changed -> Download
        let r2 = mk_remote("e2", 12);
        assert_eq!(decide_action(Some(&l), Some("sha1"), Some(&r2), Some(&p), &opts, 2000), SyncAction::Download);
        // Both changed -> Conflict
        assert_eq!(decide_action(Some(&l), Some("sha2"), Some(&r2), Some(&p), &opts, 2000), SyncAction::Conflict);
        // New local file -> Upload
        assert_eq!(decide_action(Some(&l), Some("sha1"), None, None, &opts, 2000), SyncAction::Upload);
        // New remote file -> Download
        assert_eq!(decide_action(None, None, Some(&r), None, &opts, 2000), SyncAction::Download);
        // Just-uploaded file appearing remotely for the first time with same size -> Noop
        let p_uploaded = SyncEntry {
            remote_etag: None,
            seen_remotely: false,
            ..p
        };
        assert_eq!(
            decide_action(Some(&l), Some("sha1"), Some(&r), Some(&p_uploaded), &opts, 2000),
            SyncAction::Noop
        );
    }

    #[test]
    fn deletion_respects_grace_window_and_flag() {
        let l = mk_local(10, 100);
        let p = mk_prev("e1", "sha1", 10, 100, 1000);
        let del_opts = SyncOptions {
            delete: true,
            grace_secs: 120,
            ..Default::default()
        };
        // Within grace window -> do NOT delete locally
        assert_eq!(decide_action(Some(&l), Some("sha1"), None, Some(&p), &del_opts, 1050), SyncAction::Noop);
        // Past grace window -> delete locally
        assert_eq!(decide_action(Some(&l), Some("sha1"), None, Some(&p), &del_opts, 1200), SyncAction::DeleteLocal);
    }

    #[test]
    fn excludes_internal_and_user_globs() {
        assert!(is_excluded(".icloud-rs-sync.json", &[]));
        assert!(is_excluded(".DS_Store", &[]));
        assert!(is_excluded(".git/config", &[]));
        assert!(is_excluded("build/app.tmp", &["*.tmp".into()]));
        assert!(!is_excluded("Docs/report.pdf", &["*.tmp".into()]));
    }
}
