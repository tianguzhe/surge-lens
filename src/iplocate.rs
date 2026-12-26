//! Optional local IPLocate data. Only static database URLs leave the machine here.
use std::{
    fs::{self, File},
    net::IpAddr,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, bail, ensure};
use maxminddb::{Reader, path};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::score::Geo;

const ROOT: &str = "https://media.githubusercontent.com/media/iplocate/ip-address-databases/main";
const INTERVAL: Duration = Duration::from_secs(7 * 86400);
const MAX_SIZE: u64 = 200 * 1024 * 1024;
type Database = Reader<Vec<u8>>;

#[derive(Clone, Copy)]
enum Kind {
    Country,
    Asn,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Country => "ip-to-country",
            Self::Asn => "ip-to-asn",
        }
    }

    fn validate(self, bytes: Vec<u8>) -> Result<Database> {
        let db = Reader::from_source(bytes)?;
        ensure!(
            db.metadata()
                .database_type
                .starts_with(&format!("iplocate {}-", self.name())),
            "MMDB 类型与文件名不符"
        );
        // Probe the actual schema, not just a file extension or an HTTP status.
        let ip = IpAddr::from([8, 8, 8, 8]);
        let valid = match self {
            Self::Country => country(&db, ip).is_some(),
            Self::Asn => asn(&db, ip).is_some(),
        };
        ensure!(valid, "MMDB 字段校验失败");
        Ok(db)
    }
}

fn country(db: &Database, ip: IpAddr) -> Option<String> {
    let record = db.lookup(ip.to_canonical()).ok()?;
    let code: &str = record.decode_path(&path!["country_code"]).ok()??;
    (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())).then(|| code.to_owned())
}

fn asn(db: &Database, ip: IpAddr) -> Option<u32> {
    let record = db.lookup(ip.to_canonical()).ok()?;
    let field = path!["asn"];
    // IPLocate encodes the number as text. Its country_code refers to the ASN holder.
    record
        .decode_path::<&str>(&field)
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .or_else(|| record.decode_path::<u32>(&field).ok().flatten())
        .filter(|n| *n > 0)
}

#[derive(Default)]
pub struct Databases {
    country: Option<Database>,
    asn: Option<Database>,
}

impl Databases {
    pub fn open(dir: Option<&Path>, offline: bool) -> Self {
        let Some(dir) = dir
            .map(PathBuf::from)
            .or_else(|| std::env::home_dir().map(|p| p.join("Library/Caches/SurgeLens")))
        else {
            eprintln!("找不到用户缓存目录，使用 Surge GeoIP");
            return Self::default();
        };
        Self {
            country: load(&dir, Kind::Country, offline, download),
            asn: load(&dir, Kind::Asn, offline, download),
        }
    }

    pub fn available(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    pub fn locate(&self, ip: IpAddr, surge: impl FnOnce() -> Option<Geo>) -> Option<Geo> {
        let region = self.country.as_ref().and_then(|db| country(db, ip));
        let network = self.asn.as_ref().and_then(|db| asn(db, ip));
        combine(ip, region, network, surge)
    }
}

fn combine(
    ip: IpAddr,
    country: Option<String>,
    asn: Option<u32>,
    surge: impl FnOnce() -> Option<Geo>,
) -> Option<Geo> {
    // Overseas addresses need no extra process when both fields are available.
    let check = country.as_deref().is_none_or(|cc| cc == "CN") || asn.is_none();
    let other = if check { surge() } else { None };
    if country.as_deref() == Some("CN") && other.is_none() {
        return None;
    }
    let country_code = country.or_else(|| other.as_ref().map(|g| g.country_code.clone()))?;
    let conflict = other
        .as_ref()
        .is_some_and(|g| (g.country_code == "CN") != (country_code == "CN"));
    Some(Geo {
        ip,
        country_code,
        asn: asn.or_else(|| other.and_then(|g| g.asn)),
        conflict,
    })
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn load(
    dir: &Path,
    kind: Kind,
    offline: bool,
    fetch: impl FnOnce(&str, &Path, Option<&str>) -> Result<Option<String>>,
) -> Option<Database> {
    let name = kind.name();
    let path = dir.join(format!("{name}.mmdb"));
    let meta = path.metadata().ok();
    let fresh = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age < INTERVAL);
    let mut previous_hash = None;
    let existing = meta.filter(|m| m.len() <= MAX_SIZE).and_then(|_| {
        let bytes = fs::read(&path).ok()?;
        let hash = (!fresh && !offline).then(|| digest(&bytes));
        match kind.validate(bytes) {
            Ok(db) => {
                previous_hash = hash;
                Some(db)
            }
            Err(e) => {
                eprintln!("IPLocate {name} 本地文件无效，{e}");
                None
            }
        }
    });
    if offline || (fresh && existing.is_some()) {
        return existing;
    }

    eprintln!(
        "IPLocate · {} {name}.mmdb",
        if existing.is_some() {
            "检查更新"
        } else {
            "首次下载或修复"
        }
    );
    let refresh = || -> Result<Option<Database>> {
        fs::create_dir_all(dir)?;
        let staged = NamedTempFile::new_in(dir)?;
        let url = format!("{ROOT}/{name}/{name}.mmdb");
        let Some(hash) = fetch(&url, staged.path(), previous_hash.as_deref())? else {
            ensure!(existing.is_some(), "首次下载没有返回文件");
            File::open(&path)?.set_modified(SystemTime::now())?;
            return Ok(None);
        };
        let bytes = fs::read(staged.path())?;
        ensure!(digest(&bytes) == hash, "SHA-256 校验失败");
        let db = kind.validate(bytes)?;
        if let Some(old) = &existing {
            ensure!(
                db.metadata().build_epoch >= old.metadata().build_epoch,
                "忽略更早的数据库版本"
            );
        }
        staged.as_file().sync_all()?;
        staged.persist(&path)?;
        Ok(Some(db))
    };
    match refresh() {
        Ok(Some(new)) => Some(new),
        Ok(None) => existing,
        Err(e) => {
            let fallback = if existing.is_some() {
                "保留旧库"
            } else {
                "使用 Surge 补充"
            };
            eprintln!("IPLocate {name} 更新失败，{fallback}。{e}");
            existing
        }
    }
}

// GitHub Media's strong ETag for a Git LFS object is its SHA-256 digest.
fn download(url: &str, target: &Path, previous: Option<&str>) -> Result<Option<String>> {
    let mut curl = Command::new("/usr/bin/curl");
    curl.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-redirs",
        "3",
        "--connect-timeout",
        "8",
        "--max-time",
        "150",
        "--max-filesize",
        &MAX_SIZE.to_string(),
        "--output",
    ])
    .arg(target)
    .args(["--write-out", "%{http_code}\\n%header{etag}"]);
    if let Some(hash) = previous {
        curl.args(["--header", &format!("If-None-Match: \"{hash}\"")]);
    }
    let result = curl.arg(url).output().context("无法启动系统 curl")?;
    ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    let response = std::str::from_utf8(&result.stdout)?;
    let (status, etag) = response.split_once('\n').context("下载响应不完整")?;
    match status {
        "304" if previous.is_some() => Ok(None),
        "200" => Ok(Some(etag.trim().trim_matches('"').to_owned())),
        _ => bail!("HTTP {status}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::{Action, Evidence};

    fn forbidden_fetch(_: &str, _: &Path, _: Option<&str>) -> Result<Option<String>> {
        panic!("unexpected database download")
    }

    #[test]
    fn offline_does_not_create_a_directory_or_fetch() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("missing");
        assert!(load(&dir, Kind::Country, true, forbidden_fetch).is_none());
        assert!(!dir.exists());
    }

    #[test]
    fn failed_checks_never_replace_a_local_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ip-to-country.mmdb");
        fs::write(&path, b"not a database").unwrap();
        for bad_hash in [true, false] {
            let result = load(tmp.path(), Kind::Country, false, |url, staging, old| {
                assert!(url.ends_with("/ip-to-country/ip-to-country.mmdb"));
                assert!(old.is_none());
                fs::write(staging, b"an HTML error page")?;
                Ok(Some(if bad_hash {
                    "wrong".into()
                } else {
                    digest(b"an HTML error page")
                }))
            });
            assert!(result.is_none());
            assert_eq!(fs::read(&path).unwrap(), b"not a database");
            assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn complete_overseas_record_avoids_subprocess_and_partial_data_falls_back() {
        let ip = IpAddr::from([8, 8, 8, 8]);
        let geo = combine(ip, Some("US".into()), Some(15169), || {
            panic!("unnecessary GeoIP call")
        })
        .unwrap();
        assert_eq!(geo.country_code, "US");
        assert_eq!(geo.asn, Some(15169));
        for (country, asn) in [(None, Some(15169)), (Some("US".into()), None), (None, None)] {
            let combined = combine(ip, country, asn, || Some(geo.clone())).unwrap();
            assert_eq!(combined.country_code, "US");
            assert_eq!(combined.asn, Some(15169));
        }
    }

    #[test]
    fn missing_surge_confirmation_never_proves_mainland_location() {
        let ip = IpAddr::from([223, 5, 5, 5]);
        assert!(combine(ip, Some("CN".into()), Some(45102), || None).is_none());
    }

    #[test]
    fn country_disagreement_blocks_an_otherwise_eligible_rule() {
        let ip = IpAddr::from([223, 5, 5, 5]);
        let record = combine(ip, Some("CN".into()), Some(45102), || {
            Some(Geo {
                ip,
                country_code: "US".into(),
                asn: Some(45102),
                conflict: false,
            })
        })
        .unwrap();
        let evidence = Evidence {
            ips: [ip].into(),
            cnames: ["edge.cdngslb.com".into()].into(),
            geo_records: vec![record],
            ..Default::default()
        };
        assert_eq!(evidence.assess(0.).action, Action::Review);
        assert!(evidence.assess(0.).reason.contains("冲突"));
        assert!(!evidence.complete());
    }

    // Run explicitly with a local copy of the two real databases. No network, no bundled fixtures.
    #[test]
    #[ignore = "set SURGELENS_TEST_MMDB to a directory of IPLocate MMDB files"]
    fn external_database_lifecycle() {
        let source = PathBuf::from(std::env::var_os("SURGELENS_TEST_MMDB").unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        for kind in [Kind::Country, Kind::Asn] {
            let file = format!("{}.mmdb", kind.name());
            let path = dir.join(&file);
            let install = |_: &str, stage: &Path, _: Option<&str>| {
                fs::copy(source.join(&file), stage)?;
                Ok(Some(digest(&fs::read(stage)?)))
            };
            assert!(load(dir, kind, false, install).is_some());
            assert!(load(dir, kind, false, forbidden_fetch).is_some());
            let expire = || {
                File::open(&path)
                    .unwrap()
                    .set_modified(SystemTime::now() - INTERVAL - Duration::from_secs(1))
                    .unwrap()
            };
            expire();
            assert!(load(dir, kind, true, forbidden_fetch).is_some());
            let unchanged = load(dir, kind, false, |_, _, hash| {
                assert_eq!(hash, Some(digest(&fs::read(&path)?).as_str()));
                Ok(None)
            });
            assert!(unchanged.is_some());
            assert!(load(dir, kind, false, forbidden_fetch).is_some());
            expire();
            assert!(load(dir, kind, false, |_, _, _| bail!("timeout")).is_some());
            assert!(
                load(dir, kind, false, |_, stage, _| {
                    fs::write(stage, b"partial")?;
                    Ok(Some("wrong".into()))
                })
                .is_some()
            );
            assert!(load(dir, kind, false, install).is_some());
            assert!(load(dir, kind, true, forbidden_fetch).is_some());
        }
        let db = Databases::open(Some(dir), true);
        for ip in ["8.8.8.8", "2606:4700:4700::1111"] {
            let record = db
                .locate(ip.parse().unwrap(), || panic!("unexpected fallback"))
                .unwrap();
            assert!(record.asn.is_some());
        }
        let ip = "223.5.5.5".parse().unwrap();
        let mainland = db
            .locate(ip, || {
                Some(Geo {
                    ip,
                    country_code: "CN".into(),
                    asn: None,
                    conflict: false,
                })
            })
            .unwrap();
        assert_eq!(mainland.country_code, "CN");
        assert_eq!(mainland.asn, Some(45102));
    }
}
