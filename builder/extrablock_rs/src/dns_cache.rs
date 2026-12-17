use crate::error::Result;
use crate::ui::CliStyle;
use crc32fast::Hasher as Crc32;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::fmt::Write as FmtWrite;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DNS_CACHE_VERSION: u32 = 1;
pub const DNS_CACHE_TTL_SPREAD: f64 = 0.25;
pub const DNS_CACHE_MAX_CLOCK_SKEW_SECONDS: f64 = 300.0;

/// Current Unix timestamp in seconds as `i64`.
fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Stable per-domain TTL multiplier in `[1 - DNS_CACHE_TTL_SPREAD, 1.0]`.
pub fn cache_ttl_factor(domain: &str) -> f64 {
    let mut hasher = Crc32::new();
    hasher.update(domain.as_bytes());
    let frac = hasher.finalize() as f64 / 4_294_967_296.0;
    1.0 - DNS_CACHE_TTL_SPREAD * frac
}

/// Filter raw `(domain -> timestamp)` entries keeping only those within their spread TTL.
fn fresh_cache_entries(
    raw: Option<HashMap<String, serde_json::Value>>,
    ttl_seconds: f64,
    now: f64,
) -> HashMap<String, i64> {
    let Some(map) = raw else {
        return HashMap::new();
    };
    if ttl_seconds <= 0.0 {
        return HashMap::new();
    }
    let mut fresh = HashMap::new();
    for (domain, val) in map {
        let Some(ts) = val.as_i64() else {
            continue;
        };
        let age = now - ts as f64;
        if age >= -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS && age <= ttl_seconds && age <= ttl_seconds * cache_ttl_factor(&domain)
        {
            fresh.insert(domain, ts);
        }
    }
    fresh
}

/// Atomically replace `dst` with `src`, retrying briefly on transient Windows-style locks.
pub fn atomic_replace(src: &Path, dst: &Path, attempts: usize, delay: Duration) -> std::io::Result<()> {
    let tries = attempts.max(1);
    for attempt in 0..tries {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err)
                if attempt + 1 < tries
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::AlreadyExists
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
            {
                thread::sleep(delay);
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

#[derive(Debug, Deserialize)]
struct RawDnsCacheFile {
    version: Option<u32>,
    alive: Option<HashMap<String, serde_json::Value>>,
    dead: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Serialize)]
struct SnapshotDnsCacheFile<'a> {
    version: u32,
    alive: &'a HashMap<String, i64>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    dead: &'a HashMap<String, i64>,
}

#[derive(Debug, Default)]
struct CacheInner {
    alive: HashMap<String, i64>,
    dead: HashMap<String, i64>,
    wal_alive: HashMap<String, i64>,
    wal_dead: HashMap<String, i64>,
    has_wal: bool,
    dirty: bool,
    last_save: Option<Instant>,
}

/// Persistent JSON + WAL-journaled cache of live and confirmed-dead DNS verdicts.
pub struct DnsCache {
    path: Option<PathBuf>,
    wal_path: Option<PathBuf>,
    ttl_seconds: f64,
    dead_ttl_seconds: f64,
    pub enabled: bool,
    pub dead_enabled: bool,
    save_interval: Duration,
    inner: Arc<Mutex<CacheInner>>,
    io_lock: Arc<Mutex<()>>,
    bg_thread: Mutex<Option<JoinHandle<()>>>,
}

impl DnsCache {
    /// Create or load a `DnsCache` at `path` with the given TTLs in days.
    pub fn new(
        path: Option<PathBuf>,
        ttl_days: f64,
        save_interval_secs: f64,
        dead_ttl_days: f64,
    ) -> Self {
        let ttl_seconds = if ttl_days.is_finite() {
            ttl_days.max(0.0) * 86_400.0
        } else {
            0.0
        };
        let dead_ttl_seconds = if dead_ttl_days.is_finite() {
            dead_ttl_days.max(0.0) * 86_400.0
        } else {
            0.0
        };
        let enabled = path.is_some() && ttl_seconds > 0.0;
        let dead_enabled = enabled && dead_ttl_seconds > 0.0;
        let wal_path = path.as_ref().map(|p| {
            let name = p
                .file_name()
                .map(|n| format!("{}.wal", n.to_string_lossy()))
                .unwrap_or_else(|| "dns_cache.json.wal".to_string());
            p.with_file_name(name)
        });
        let has_wal = wal_path.as_ref().is_some_and(|p| p.is_file());

        let inner = CacheInner {
            has_wal,
            last_save: Some(Instant::now()),
            ..Default::default()
        };

        let cache = Self {
            path,
            wal_path,
            ttl_seconds,
            dead_ttl_seconds,
            enabled,
            dead_enabled,
            save_interval: Duration::from_secs_f64(if save_interval_secs.is_finite() {
                save_interval_secs.clamp(0.1, 86_400.0)
            } else {
                30.0
            }),
            inner: Arc::new(Mutex::new(inner)),
            io_lock: Arc::new(Mutex::new(())),
            bg_thread: Mutex::new(None),
        };
        if cache.enabled {
            cache.load();
        }
        cache
    }

    fn load(&self) {
        let Some(path) = &self.path else { return };
        let now = now_unix_secs() as f64;
        if path.is_file() {
            match fs::read_to_string(path) {
                Ok(text) => match serde_json::from_str::<RawDnsCacheFile>(&text) {
                    Ok(raw) if raw.version == Some(DNS_CACHE_VERSION) => {
                        let mut alive = fresh_cache_entries(raw.alive, self.ttl_seconds, now);
                        let mut dead = if self.dead_enabled {
                            fresh_cache_entries(raw.dead, self.dead_ttl_seconds, now)
                        } else {
                            HashMap::new()
                        };
                        if self.dead_enabled && !alive.is_empty() && !dead.is_empty() {
                            let overlap: Vec<String> = if dead.len() <= alive.len() {
                                dead.keys()
                                    .filter(|k| alive.contains_key(*k))
                                    .cloned()
                                    .collect()
                            } else {
                                alive
                                    .keys()
                                    .filter(|k| dead.contains_key(*k))
                                    .cloned()
                                    .collect()
                            };
                            for d in overlap {
                                if alive.get(&d).copied().unwrap_or(0)
                                    >= dead.get(&d).copied().unwrap_or(0)
                                {
                                    dead.remove(&d);
                                } else {
                                    alive.remove(&d);
                                }
                            }
                        }
                        if let Ok(mut guard) = self.inner.lock() {
                            guard.alive = alive;
                            guard.dead = dead;
                        }
                    }
                    Ok(_) => {
                        self.warn_unusable("has an unknown format");
                    }
                    Err(exc) => {
                        self.warn_unusable(&format!("could not be read ({exc})"));
                    }
                },
                Err(exc) => {
                    self.warn_unusable(&format!("could not be read ({exc})"));
                }
            }
        }
        self.replay_wal(now);
    }

    fn replay_wal(&self, now: f64) {
        let Some(wal_path) = &self.wal_path else {
            return;
        };
        if !wal_path.is_file() {
            return;
        }
        let Ok(file) = fs::File::open(wal_path) else {
            return;
        };
        let reader = BufReader::new(file);
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        for line in reader.lines().map_while(std::result::Result::ok) {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let mut parts = trimmed.split('\t');
            let (Some(kind), Some(ts_str), Some(dom), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let Ok(ts) = ts_str.parse::<i64>() else {
                continue;
            };
            let age = now - ts as f64;
            let cur_alive = guard.alive.get(dom).copied().unwrap_or(i64::MIN);
            let cur_dead = guard.dead.get(dom).copied().unwrap_or(i64::MIN);
            if ts < cur_alive || ts < cur_dead {
                continue;
            }
            if kind == "A" {
                guard.dead.remove(dom);
                if age >= -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS
                    && age <= self.ttl_seconds * cache_ttl_factor(dom)
                {
                    guard.alive.insert(dom.to_string(), ts);
                } else {
                    guard.alive.remove(dom);
                }
            } else if kind == "D" {
                guard.alive.remove(dom);
                if self.dead_enabled
                    && age >= -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS
                    && age <= self.dead_ttl_seconds * cache_ttl_factor(dom)
                {
                    guard.dead.insert(dom.to_string(), ts);
                } else {
                    guard.dead.remove(dom);
                }
            }
        }
    }

    fn warn_unusable(&self, reason: &str) {
        let Some(path) = &self.path else { return };
        let bad_name = path
            .file_name()
            .map(|n| format!("{}.bad", n.to_string_lossy()))
            .unwrap_or_else(|| "dns_cache.json.bad".to_string());
        let bad_path = path.with_file_name(&bad_name);
        let kept_as = if fs::rename(path, &bad_path).is_ok() {
            format!(" The old file was kept as {bad_name}.")
        } else {
            String::new()
        };
        let style = CliStyle::detect();
        eprintln!(
            "  {} DNS cache {} {}; starting with an empty cache, so this run re-checks every domain and will take much longer.{}",
            style.yellow("[WARN]"),
            path.display(),
            reason,
            kept_as
        );
    }

    /// Number of cached alive domains.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.alive.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of cached dead domains.
    pub fn dead_count(&self) -> usize {
        self.inner.lock().map(|g| g.dead.len()).unwrap_or(0)
    }

    /// Partition `domains` into `(fresh_alive, confirmed_dead, needs_check)` in one lock pass.
    pub fn split_cached(&self, domains: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
        if !self.enabled {
            return (Vec::new(), Vec::new(), domains.to_vec());
        }
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return (Vec::new(), Vec::new(), domains.to_vec()),
        };
        let check_dead = self.dead_enabled && !guard.dead.is_empty();
        if guard.alive.is_empty() && !check_dead {
            return (Vec::new(), Vec::new(), domains.to_vec());
        }
        let mut fresh = Vec::with_capacity(domains.len() / 2);
        let mut dead_hit = Vec::new();
        let mut unknown = Vec::with_capacity(domains.len() / 2);
        for d in domains {
            if guard.alive.contains_key(d) {
                fresh.push(d.clone());
            } else if check_dead && guard.dead.contains_key(d) {
                dead_hit.push(d.clone());
            } else {
                unknown.push(d.clone());
            }
        }
        (fresh, dead_hit, unknown)
    }

    /// Partition `domains` into `(fresh_alive, needs_check)`, preserving input order.
    pub fn split(&self, domains: &[String]) -> (Vec<String>, Vec<String>) {
        if !self.enabled {
            return (Vec::new(), domains.to_vec());
        }
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return (Vec::new(), domains.to_vec()),
        };
        if guard.alive.is_empty() {
            return (Vec::new(), domains.to_vec());
        }
        let mut fresh = Vec::with_capacity(domains.len() / 2);
        let mut stale = Vec::with_capacity(domains.len() / 2);
        for d in domains {
            if guard.alive.contains_key(d) {
                fresh.push(d.clone());
            } else {
                stale.push(d.clone());
            }
        }
        (fresh, stale)
    }

    /// Partition `domains` into `(confirmed_dead, needs_check)`, preserving input order.
    pub fn split_dead(&self, domains: &[String]) -> (Vec<String>, Vec<String>) {
        if !self.dead_enabled {
            return (Vec::new(), domains.to_vec());
        }
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return (Vec::new(), domains.to_vec()),
        };
        if guard.dead.is_empty() {
            return (Vec::new(), domains.to_vec());
        }
        let mut dead_hit = Vec::with_capacity(domains.len() / 2);
        let mut rest = Vec::with_capacity(domains.len() / 2);
        for d in domains {
            if guard.dead.contains_key(d) {
                dead_hit.push(d.clone());
            } else {
                rest.push(d.clone());
            }
        }
        (dead_hit, rest)
    }

    /// Record domains as alive and trigger periodic WAL flush if due.
    pub fn mark_alive<I>(&self, domains: I)
    where
        I: IntoIterator<Item = String>,
    {
        if !self.enabled {
            return;
        }
        let now = now_unix_secs();
        let mut changed = false;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for d in domains {
                if d.is_empty() || d.bytes().any(|b| matches!(b, b'\t' | b'\r' | b'\n' | 0)) {
                    continue;
                }
                guard.alive.insert(d.clone(), now);
                if !guard.wal_dead.is_empty() {
                    guard.wal_dead.remove(&d);
                }
                if !guard.dead.is_empty() {
                    guard.dead.remove(&d);
                }
                guard.wal_alive.insert(d, now);
                changed = true;
            }
            if changed {
                guard.dirty = true;
            }
        }
        if changed {
            let _ = self.save(false);
        }
    }

    /// Record domains as confirmed dead and trigger periodic WAL flush if due.
    pub fn mark_dead<I>(&self, domains: I)
    where
        I: IntoIterator<Item = String>,
    {
        if !self.dead_enabled {
            return;
        }
        let now = now_unix_secs();
        let mut changed = false;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for d in domains {
                if d.is_empty() || d.bytes().any(|b| matches!(b, b'\t' | b'\r' | b'\n' | 0)) {
                    continue;
                }
                guard.dead.insert(d.clone(), now);
                if !guard.wal_alive.is_empty() {
                    guard.wal_alive.remove(&d);
                }
                if !guard.alive.is_empty() {
                    guard.alive.remove(&d);
                }
                guard.wal_dead.insert(d, now);
                changed = true;
            }
            if changed {
                guard.dirty = true;
            }
        }
        if changed {
            let _ = self.save(false);
        }
    }

    /// Return a cloned set of currently cached alive domain names.
    pub fn alive_keys_set(&self) -> HashSet<String> {
        self.inner
            .lock()
            .map(|g| g.alive.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn write_snapshot(
        path: &Path,
        wal_path: Option<&Path>,
        io_lock: &Mutex<()>,
        inner: &Mutex<CacheInner>,
        alive_snap: &HashMap<String, i64>,
        dead_snap: &HashMap<String, i64>,
        attempts: usize,
    ) -> Result<()> {
        let doc = SnapshotDnsCacheFile {
            version: DNS_CACHE_VERSION,
            alive: alive_snap,
            dead: dead_snap,
        };
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_path = crate::fetch::unique_tmp_path(path, "dns_cache");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let write_res = (|| -> std::io::Result<()> {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            let mut writer = std::io::BufWriter::with_capacity(128 * 1024, file);
            serde_json::to_writer(&mut writer, &doc)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            drop(writer);
            atomic_replace(&tmp_path, path, attempts, Duration::from_millis(300))
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            if let Ok(mut guard) = inner.lock() {
                guard.dirty = true;
            }
            return Err(err.into());
        }
        if let Some(wal) = wal_path {
            if let Err(err) = fs::remove_file(wal) {
                if err.kind() != std::io::ErrorKind::NotFound {
                    if let Err(terr) = OpenOptions::new().write(true).truncate(true).open(wal) {
                        eprintln!("  [WARN] Could not remove or truncate DNS cache WAL {}: {}", wal.display(), terr);
                    }
                }
            }
        }
        Ok(())
    }

    fn append_wal(
        wal_path: &Path,
        io_lock: &Mutex<()>,
        inner: &Mutex<CacheInner>,
        wal_alive: &HashMap<String, i64>,
        wal_dead: &HashMap<String, i64>,
    ) {
        if wal_alive.is_empty() && wal_dead.is_empty() {
            return;
        }
        let mut payload = String::with_capacity((wal_alive.len() + wal_dead.len()) * 32);
        for (d, ts) in wal_alive {
            let _ = writeln!(payload, "A\t{ts}\t{d}");
        }
        for (d, ts) in wal_dead {
            let _ = writeln!(payload, "D\t{ts}\t{d}");
        }
        let _io = io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> std::io::Result<()> {
            let mut fh = match OpenOptions::new().create(true).append(true).open(wal_path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = wal_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    OpenOptions::new().create(true).append(true).open(wal_path)?
                }
                Err(e) => return Err(e),
            };
            fh.write_all(payload.as_bytes())?;
            fh.sync_data()?;
            Ok(())
        })();
        if let Err(err) = res {
            eprintln!("  [WARN] DNS cache WAL append failed ({}): {}", wal_path.display(), err);
            if let Ok(mut guard) = inner.lock() {
                for (d, ts) in wal_alive {
                    let cur_a = guard.wal_alive.get(d).copied().unwrap_or(i64::MIN);
                    let cur_d = guard.wal_dead.get(d).copied().unwrap_or(i64::MIN);
                    if *ts > cur_a && *ts >= cur_d {
                        guard.wal_dead.remove(d);
                        guard.wal_alive.insert(d.clone(), *ts);
                    }
                }
                for (d, ts) in wal_dead {
                    let cur_a = guard.wal_alive.get(d).copied().unwrap_or(i64::MIN);
                    let cur_d = guard.wal_dead.get(d).copied().unwrap_or(i64::MIN);
                    if *ts > cur_d && *ts >= cur_a {
                        guard.wal_alive.remove(d);
                        guard.wal_dead.insert(d.clone(), *ts);
                    }
                }
                guard.dirty = true;
            }
        }
    }

    /// Persist cache state: periodic saves append to `.wal`; `force = true` compacts into JSON.
    pub fn save(&self, force: bool) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        if force {
            let handle = {
                let mut bg = self.bg_thread.lock().unwrap_or_else(|e| e.into_inner());
                bg.take()
            };
            if let Some(h) = handle {
                let _ = h.join();
            }
        } else {
            let bg = self.bg_thread.lock().unwrap_or_else(|e| e.into_inner());
            if bg.as_ref().is_some_and(|h| !h.is_finished()) {
                return Ok(());
            }
        }

        let (alive_snap, dead_snap, wal_alive_snap, wal_dead_snap) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| crate::error::CombinerError::Runtime("Cache mutex poisoned".into()))?;
            if !guard.dirty && !(force && guard.has_wal) {
                return Ok(());
            }
            if !force {
                if let Some(last) = guard.last_save {
                    if last.elapsed() < self.save_interval {
                        return Ok(());
                    }
                }
            }
            guard.dirty = false;
            guard.last_save = Some(Instant::now());
            if force {
                let alive = guard.alive.clone();
                let dead = guard.dead.clone();
                guard.wal_alive.clear();
                guard.wal_dead.clear();
                guard.has_wal = false;
                (Some(alive), Some(dead), None, None)
            } else {
                guard.has_wal = true;
                let wa = std::mem::take(&mut guard.wal_alive);
                let wd = std::mem::take(&mut guard.wal_dead);
                (None, None, Some(wa), Some(wd))
            }
        };

        if force {
            let alive = alive_snap.unwrap_or_default();
            let dead = dead_snap.unwrap_or_default();
            Self::write_snapshot(
                path,
                self.wal_path.as_deref(),
                &self.io_lock,
                &self.inner,
                &alive,
                &dead,
                10,
            )?;
        } else if let (Some(wal_path), Some(wa), Some(wd)) =
            (self.wal_path.clone(), wal_alive_snap, wal_dead_snap)
        {
            let io_lock = Arc::clone(&self.io_lock);
            let inner = Arc::clone(&self.inner);
            let handle = thread::spawn(move || {
                Self::append_wal(&wal_path, &io_lock, &inner, &wa, &wd);
            });
            {
                let mut bg = self.bg_thread.lock().unwrap_or_else(|e| e.into_inner());
                *bg = Some(handle);
            }
        }
        Ok(())
    }
}

impl Drop for DnsCache {
    fn drop(&mut self) {
        let handle = {
            let mut bg = self.bg_thread.lock().unwrap_or_else(|e| e.into_inner());
            bg.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
        if self.enabled {
            if let Some(wal_path) = &self.wal_path {
                let (wa, wd) = {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        std::mem::take(&mut guard.wal_alive),
                        std::mem::take(&mut guard.wal_dead),
                    )
                };
                if !wa.is_empty() || !wd.is_empty() {
                    Self::append_wal(wal_path, &self.io_lock, &self.inner, &wa, &wd);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ttl_factor_within_bounds_and_deterministic() {
        let f1 = cache_ttl_factor("example.com");
        let f2 = cache_ttl_factor("example.com");
        assert!((f1 - f2).abs() < f64::EPSILON);
        assert!(f1 >= 1.0 - DNS_CACHE_TTL_SPREAD && f1 <= 1.0);
    }

    #[test]
    fn wal_append_and_compaction_roundtrip() {
        let dir = TempDir::new().unwrap();
        let cache_path = dir.path().join("dns_cache.json");
        let cache = DnsCache::new(Some(cache_path.clone()), 7.0, 0.0, 2.0);
        cache.mark_alive(["a.com".to_string(), "b.com".to_string()]);
        cache.mark_dead(["dead.com".to_string()]);
        // Trigger a periodic save -> writes WAL
        thread::sleep(Duration::from_millis(120));
        cache.save(false).unwrap();
        if let Ok(mut bg) = cache.bg_thread.lock() {
            if let Some(h) = bg.take() {
                let _ = h.join();
            }
        }
        let wal_path = dir.path().join("dns_cache.json.wal");
        assert!(wal_path.is_file());

        // Reload from WAL before compaction
        let reloaded = DnsCache::new(Some(cache_path.clone()), 7.0, 30.0, 2.0);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.dead_count(), 1);

        // Compact via force=true -> removes WAL and writes JSON snapshot
        reloaded.save(true).unwrap();
        assert!(cache_path.is_file());
        assert!(!wal_path.is_file());

        let final_cache = DnsCache::new(Some(cache_path), 7.0, 30.0, 2.0);
        let (alive, stale) = final_cache.split(&["a.com".into(), "unknown.com".into()]);
        assert_eq!(alive, vec!["a.com"]);
        assert_eq!(stale, vec!["unknown.com"]);
        let (dead, rest) = final_cache.split_dead(&["dead.com".into(), "unknown.com".into()]);
        assert_eq!(dead, vec!["dead.com"]);
        assert_eq!(rest, vec!["unknown.com"]);
    }

    #[test]
    fn corrupt_cache_moves_to_bad_backup() {
        let dir = TempDir::new().unwrap();
        let cache_path = dir.path().join("dns_cache.json");
        fs::write(&cache_path, "{not valid json").unwrap();
        let cache = DnsCache::new(Some(cache_path.clone()), 7.0, 30.0, 2.0);
        assert!(cache.is_empty());
        assert!(dir.path().join("dns_cache.json.bad").is_file());
    }
}
