//! Private user state shared across working directories.

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use crate::{
    host,
    score::{Evidence, WEEK},
};

fn user_path(explicit: Option<&Path>, relative: &str) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    Ok(std::env::home_dir()
        .context("无法确定用户目录，请指定数据库路径")?
        .join(relative))
}

pub fn marks_path(explicit: Option<&Path>) -> Result<PathBuf> {
    user_path(explicit, "Library/Application Support/SurgeLens/marks.db")
}

pub fn cache_path(explicit: Option<&Path>) -> Result<PathBuf> {
    user_path(explicit, "Library/Caches/SurgeLens/probe_cache.db")
}

fn read_only(path: &Path) -> Result<Option<Connection>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let open = |flags| -> rusqlite::Result<Connection> {
        let conn = Connection::open_with_flags(path, flags)?;
        conn.pragma_update(None, "query_only", true)?;
        // SQLite may defer opening WAL sidecars until the first schema read.
        conn.query_row("PRAGMA schema_version", [], |_| Ok(()))?;
        Ok(conn)
    };
    let db = open(OpenFlags::SQLITE_OPEN_READ_ONLY)
        .or_else(|err| {
            if err.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen) {
                // macOS needs directory write access to recreate missing -shm/-wal files.
                // Do not use immutable=1: it would ignore uncheckpointed marks.
                open(OpenFlags::SQLITE_OPEN_READ_WRITE)
            } else {
                Err(err)
            }
        })
        .with_context(|| format!("不能读取 {}", path.display()))?;
    Ok(Some(db))
}

fn writable(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // These files contain browsing information. Apply private permissions on creation only.
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?)
}

pub fn marks(path: &Path) -> Result<Vec<String>> {
    let Some(db) = read_only(path)? else {
        return Ok(Vec::new());
    };
    let mut stmt = db.prepare("SELECT domain FROM domain_decisions")?;
    let domains = stmt.query_map([], |r| r.get::<_, String>(0))?;
    domains
        .map(|domain| host::normalize(&domain?).context("无效域名标记，请先检查 --db"))
        .collect()
}

pub fn list_marks(path: &Path) -> Result<String> {
    let Some(db) = read_only(path)? else {
        return Ok(String::new());
    };
    let mut stmt =
        db.prepare("SELECT domain, action, note FROM domain_decisions ORDER BY domain")?;
    let mut lines = Vec::new();
    for row in stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })? {
        let (name, action, note) = row?;
        let safe = |s: &str| s.replace(char::is_control, " ");
        lines.push(format!(
            "{}\t{}\t{}",
            safe(&name),
            safe(&action),
            safe(&note)
        ));
    }
    Ok(lines.join("\n"))
}

pub fn mark(path: &Path, name: &str, action: Option<&str>, note: &str) -> Result<String> {
    let name = host::normalize(name).context("请输入有效的完整域名")?;
    if action.is_none() && !path.try_exists()? {
        return Ok(format!("未找到 {name}"));
    }
    let db = writable(path)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS domain_decisions (
        domain TEXT PRIMARY KEY, action TEXT NOT NULL, note TEXT DEFAULT '', updated_at TEXT NOT NULL
    )")?;
    if let Some(action) = action {
        db.execute("INSERT INTO domain_decisions(domain, action, note, updated_at)
            VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%S','now','localtime'))
            ON CONFLICT(domain) DO UPDATE SET action=excluded.action, note=excluded.note, updated_at=excluded.updated_at",
            params![name,action,note])?;
        return Ok(format!("已标记 {name} → {action}"));
    }
    let removed = db.execute("DELETE FROM domain_decisions WHERE domain=?1", [&name])?;
    Ok(if removed == 1 {
        format!("已移除 {name}")
    } else {
        format!("未找到 {name}")
    })
}

pub struct History(Option<Connection>);

impl History {
    pub fn open(path: &Path, write: bool) -> Result<Self> {
        if !write {
            return Ok(Self(read_only(path)?));
        }
        let db = writable(path)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS probe_cache (
            hostname TEXT NOT NULL, backend TEXT NOT NULL, payload_json TEXT NOT NULL,
            probed_at REAL NOT NULL, PRIMARY KEY(hostname, backend)
        )",
        )?;
        Ok(Self(Some(db)))
    }

    pub fn get(&self, host: &str, now: f64) -> Result<Option<(f64, Evidence)>> {
        let Some(db) = &self.0 else { return Ok(None) };
        let row: Option<(f64, String)> = db
            .query_row(
                "SELECT probed_at, payload_json FROM probe_cache
                 WHERE hostname=?1 AND backend='audit-doh'",
                [host],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((at, json)) = row else {
            return Ok(None);
        };
        if !(0.0..=WEEK).contains(&(now - at)) {
            return Ok(None);
        }
        // Treat a damaged or incomplete entry as a miss, never as a prior successful sample.
        Ok(serde_json::from_str::<Evidence>(&json)
            .ok()
            .filter(Evidence::complete)
            .map(|e| (at, e)))
    }

    pub fn save(&self, host: &str, at: f64, evidence: &Evidence) -> Result<()> {
        ensure!(evidence.complete(), "拒绝缓存不完整的查询结果");
        let db = self.0.as_ref().context("未打开探测缓存")?;
        db.execute(
            "INSERT INTO probe_cache(hostname,backend,payload_json,probed_at)
            VALUES (?1,'audit-doh',?2,?3)
            ON CONFLICT(hostname,backend) DO UPDATE SET
                payload_json=excluded.payload_json, probed_at=excluded.probed_at
            WHERE excluded.probed_at > probe_cache.probed_at",
            params![host, serde_json::to_string(evidence)?, at],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_wal_copy_and_live_wal_are_readable_but_query_only() {
        let temp = tempfile::tempdir().unwrap();
        let src = temp.path().join("db");
        let dst = temp.path().join("snapshot");
        mark(&src, "example.com", Some("keep_proxy"), "").unwrap();
        let connection = writable(&src).unwrap();
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .unwrap();
        fs::copy(&src, &dst).unwrap();
        connection
            .execute(
                "INSERT INTO domain_decisions VALUES('example.org','ignore','','')",
                [],
            )
            .unwrap();
        assert_eq!(marks(&src).unwrap().len(), 2);
        assert_eq!(marks(&dst).unwrap(), ["example.com"]);
        let ro = read_only(&dst).unwrap().unwrap();
        assert!(ro.execute("DELETE FROM domain_decisions", []).is_err());
    }
}
