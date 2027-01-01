// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded projection of published snapshot metadata, not content verification.
use super::{local_file, metadata_unchanged, read_manifest_file, Directory, DISK, MANIFEST, MAX_MANIFEST};
use crate::api::{json_err, meta_of, AppState};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use ironcell_core::{validate::validate_cell_name, Config};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::atomic::Ordering,
};

const MAX_GROUPS: usize = 256;
const MAX_SNAPSHOTS: usize = 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RESPONSE: usize = 256 * 1024;
// Never round aggregate counters in JavaScript.
const MAX_LOGICAL_BYTES: u64 = (1 << 53) - 1;

#[derive(Debug, Serialize)]
struct Inventory {
    schema_version: u32,
    snapshot_count: usize,
    logical_bytes: u64,
    recovery_copies: &'static str,
    staged_imports: &'static str,
    cells: Vec<Group>,
}

#[derive(Debug, Serialize)]
struct Group {
    cell_name: String,
    registered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cell_created_at: Option<Option<DateTime<Utc>>>,
    snapshot_count: usize,
    logical_bytes: u64,
    newest_at: Option<DateTime<Utc>>,
    snapshots: Vec<Item>,
}

impl Group {
    fn new(cell_name: String, created_at: Option<DateTime<Utc>>, schema: u32) -> Self {
        Self {
            cell_name,
            registered: created_at.is_some(),
            cell_created_at: (schema == 2).then_some(created_at),
            snapshot_count: 0,
            logical_bytes: 0,
            newest_at: None,
            snapshots: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Item {
    snapshot_id: String,
    created_at: DateTime<Utc>,
    disk_bytes: u64,
    incarnation: &'static str,
}

// Do not collect unbounded names or discard incomplete publication entries.
fn bounded_entries(dir: &Directory, limit: usize) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.0.as_raw_fd()))? {
        ensure!(names.len() < limit, "inventory entry limit");
        names.push(entry?.file_name().into_string().ok().context("invalid entry")?);
    }
    names.sort();
    Ok(names)
}

fn private_regular_stat(dir: &Directory, name: &str) -> Result<(File, Metadata)> {
    // O_PATH does not open file data or activate devices. fstat checks
    // the object itself, including symlinks, under O_NOFOLLOW.
    let fd = dir.open_os(OsStr::new(name), libc::O_PATH, 0)?;
    local_file(&fd)?;
    let stat = fd.metadata()?;
    ensure!(
        stat.is_file() && stat.nlink() == 1 && stat.uid() == super::uid()
            && stat.mode() & 0o077 == 0,
        "unsafe managed file"
    );
    Ok((fd, stat))
}

fn checked_bytes(total: u64, amount: u64) -> Result<u64> {
    let sum = total.checked_add(amount).context("logical byte overflow")?;
    ensure!(sum <= MAX_LOGICAL_BYTES, "logical byte limit");
    Ok(sum)
}

fn scan(cfg: &Config, registered: &BTreeMap<String, DateTime<Utc>>, schema: u32) -> Result<Inventory> {
    ensure!(registered.len() <= MAX_GROUPS, "registered cell count limit");
    let mut groups = BTreeMap::new();
    for (name, created_at) in registered {
        validate_cell_name(name)?;
        groups.insert(name.clone(), Group::new(name.clone(), Some(*created_at), schema));
    }
    let mut count = 0usize;
    let mut logical = 0u64;
    let mut manifest_bytes = 0u64;
    let state = Directory::open_absolute(&cfg.state_dir)?;
    local_file(&state.0)?;
    let state_stat = state.0.metadata()?;
    let parent = match state.child("snapshots", true) {
        Ok(dir) => Some(dir),
        Err(error) if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => None,
        Err(error) => return Err(error),
    };
    if let Some(parent) = parent {
        local_file(&parent.0)?;
        let parent_stat = parent.0.metadata()?;
        for name in bounded_entries(&parent, MAX_GROUPS)? {
            validate_cell_name(&name)?;
            if !groups.contains_key(&name) {
                ensure!(groups.len() < MAX_GROUPS, "cell group limit");
                groups.insert(name.clone(), Group::new(name.clone(), None, schema));
            }
            let group = groups.get_mut(&name).context("missing group")?;
            let dir = parent.child(&name, true)?;
            local_file(&dir.0)?;
            let dir_stat = dir.0.metadata()?;
            for id in bounded_entries(&dir, MAX_SNAPSHOTS - count)? {
                validate_cell_name(&id)?;
                let item = dir.child(&id, true)?;
                local_file(&item.0)?;
                let item_stat = item.0.metadata()?;
                let names = bounded_entries(&item, 2)?;
                ensure!(names.len() == 2 && names[0] == MANIFEST && names[1] == DISK, "unexpected snapshot entries");
                let (manifest_fd, manifest_stat) = private_regular_stat(&item, MANIFEST)?;
                let (disk_fd, disk_stat) = private_regular_stat(&item, DISK)?;
                ensure!(manifest_stat.len() <= MAX_MANIFEST, "manifest limit");
                manifest_bytes = manifest_bytes.checked_add(manifest_stat.len()).context("manifest byte overflow")?;
                ensure!(manifest_bytes <= MAX_MANIFEST_BYTES, "manifest byte limit");
                // Reopen the already pinned manifest, not an attacker-swapped
                // path. The file is known regular, private and singly linked.
                let manifest = File::open(format!("/proc/self/fd/{}", manifest_fd.as_raw_fd()))?;
                local_file(&manifest)?;
                ensure!(metadata_unchanged(&manifest_stat, &manifest.metadata()?), "manifest changed");
                let meta = read_manifest_file(&manifest, &name, &id)?;
                ensure!(meta.disk_bytes == disk_stat.len(), "disk length mismatch");
                ensure!(metadata_unchanged(&manifest_stat, &manifest_fd.metadata()?)
                    && metadata_unchanged(&disk_stat, &disk_fd.metadata()?)
                    && metadata_unchanged(&item_stat, &item.0.metadata()?), "snapshot changed");
                let incarnation = match registered.get(&name) {
                    Some(current) if *current == meta.cell_created_at => "current",
                    Some(current) if meta.cell_created_at < *current => "previous",
                    _ => "unknown",
                };
                count += 1;
                logical = checked_bytes(logical, meta.disk_bytes)?;
                group.logical_bytes = checked_bytes(group.logical_bytes, meta.disk_bytes)?;
                group.snapshot_count += 1;
                group.newest_at = Some(group.newest_at.map_or(meta.created_at, |old| old.max(meta.created_at)));
                group.snapshots.push(Item { snapshot_id: id, created_at: meta.created_at, disk_bytes: meta.disk_bytes, incarnation });
            }
            ensure!(metadata_unchanged(&dir_stat, &dir.0.metadata()?), "snapshot group changed");
        }
        ensure!(metadata_unchanged(&parent_stat, &parent.0.metadata()?), "snapshot root changed");
    }
    ensure!(metadata_unchanged(&state_stat, &state.0.metadata()?), "state root changed");
    Ok(Inventory {
        schema_version: schema,
        snapshot_count: count,
        logical_bytes: logical,
        recovery_copies: "excluded_unknown",
        staged_imports: "excluded_unknown",
        cells: groups.into_values().collect(),
    })
}

pub(in crate::api) async fn get(State(state): State<AppState>, req: Request) -> Response {
    let meta = meta_of(req.extensions());
    // Existing unversioned consumers retain the exact v1 shape.
    let schema = match req.uri().query() {
        None => 1,
        Some("schema=2") => 2,
        _ => return json_err(StatusCode::BAD_REQUEST, "unsupported snapshot inventory schema", &meta.request_id),
    };
    // Do not queue behind a destructive action or another inventory scan.
    let Ok(_guard) = state.mutation_lock.try_lock() else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "snapshot inventory unavailable while node busy", &meta.request_id);
    };
    if state.persistence_failed.load(Ordering::Acquire) {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "snapshot inventory persistence unhealthy", &meta.request_id);
    }
    let store = state.store.read().await;
    if store.cells.len() > MAX_GROUPS || store.validate_schema_marker().is_err()
        || store.cells.iter().any(|(name, cell)| name != &cell.name) {
        return json_err(StatusCode::CONFLICT, "snapshot inventory unavailable", &meta.request_id);
    }
    let registered = store.cells.iter().map(|(name, cell)| (name.clone(), cell.created_at)).collect();
    let result = tokio::task::block_in_place(|| {
        let result = scan(&state.cfg, &registered, schema)?;
        let bytes = serde_json::to_vec(&result)?;
        ensure!(bytes.len() <= MAX_RESPONSE, "response limit");
        Ok::<_, anyhow::Error>(bytes)
    });
    drop(store);
    if state.persistence_failed.load(Ordering::Acquire) {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "snapshot inventory persistence unhealthy", &meta.request_id);
    }
    match result {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(_) => json_err(StatusCode::CONFLICT, "snapshot inventory unavailable", &meta.request_id),
    }
}

pub(in crate::api) async fn no_store(req: Request, next: Next) -> Response {
    let own = req.uri().path() == "/v1/snapshots/inventory";
    let mut response = next.run(req).await;
    if own {
        response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_procfs_descriptor_is_not_supported_local_snapshot_storage() {
        // This is a read-only Linux descriptor, not a mount operation. The
        // existing local-filesystem allowlist must reject procfs.
        let proc = File::open("/proc/self").unwrap();
        assert!(local_file(&proc).is_err());
    }

    #[test]
    fn exact_counter_bounds() {
        assert_eq!(checked_bytes(MAX_LOGICAL_BYTES - 1, 1).unwrap(), MAX_LOGICAL_BYTES);
        assert!(checked_bytes(MAX_LOGICAL_BYTES, 1).is_err());
        assert!(checked_bytes(u64::MAX, 1).is_err());
    }
}
