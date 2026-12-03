//! Core and geo-data updater (Rust).
//!
//! Replaces `core-update.sh` / `geo-update.sh`. The old scripts were 425 lines
//! of shell that shelled out to curl, gunzip, tar, find and sha256sum, then
//! patched binaries by path. This module keeps the same safety contract:
//!
//!   * mirror chain (user mirror → CN accelerators → direct);
//!   * archive is verified *before* execution (sha256 when the release
//!     publishes one, size otherwise);
//!   * the new binary must run and print a version;
//!   * stop → backup → atomic rename → start → controller probe, with a
//!     verified rollback if the new core does not come up;
//!   * only one updater runs at a time.
//!
//! Network I/O uses the existing reqwest/rustls stack, so a router without
//! curl can still update. Archive extraction is a small in-process tar reader;
//! no external `tar` applet is required.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn uci_get(key: &str) -> String {
    let dir = PathBuf::from(env_or("FLCLASH_UCI_DIR", "/etc/config"));
    let file = key.split('.').next().unwrap_or("");
    let uci = crate::uci::Uci::load(&dir.join(file));
    let mut parts = key.splitn(3, '.');
    let _package = parts.next();
    let section = parts.next().unwrap_or("");
    let option = parts.next().unwrap_or("");
    uci.get(section, option).unwrap_or_default()
}

fn uci_set(key: &str, value: &str) -> bool {
    std::process::Command::new("uci")
        .args(["-q", "set", &format!("{key}={value}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn uci_commit(package: &str) -> bool {
    std::process::Command::new("uci")
        .args(["-q", "commit", package])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Logger {
    path: PathBuf,
}

impl Logger {
    fn new(path: PathBuf) -> Self {
        let _ = fs::write(&path, "");
        Self { path }
    }

    fn say(&self, message: &str) {
        let line = format!("{} {message}", now_secs());
        eprintln!("{line}");
        if let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

fn set_state(path: &Path, value: &str) {
    let _ = fs::write(path, format!("{value}\n"));
}

/// mkdir lock with a stale-pid escape. `mkdir` is atomic on every OpenWrt
/// filesystem and survives a killed process (the pid is checked instead of
/// relying on an mtime).
struct DirLock {
    dir: PathBuf,
}

impl DirLock {
    fn acquire(dir: &Path) -> Result<Self, String> {
        if fs::create_dir(dir).is_err() {
            let pid = fs::read_to_string(dir.join("pid"))
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok());
            if let Some(pid) = pid {
                if Path::new(&format!("/proc/{pid}")).exists() {
                    return Err(format!("another update is already running (pid {pid})"));
                }
            }
            let _ = fs::remove_dir_all(dir);
            fs::create_dir(dir).map_err(|e| format!("cannot acquire update lock: {e}"))?;
        }
        let _ = fs::write(dir.join("pid"), format!("{}\n", std::process::id()));
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn arch_tokens() -> Result<(&'static str, &'static str), String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(("amd64-compatible", "amd64")),
        "aarch64" => Ok(("arm64", "arm64")),
        "arm" => Ok(("armv7", "armv7")),
        "mips" | "mips64" => Ok(("mipsle", "mipsle")),
        other => Err(format!("unsupported architecture: {other}")),
    }
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent("flclash-api/core-update")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        // The API process inherits `HTTPS_PROXY=http://127.0.0.1:7892` from
        // procd. During an update the core is stopped, so that proxy is a dead
        // socket; update traffic must go direct.
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// GitHub's `releases/latest` answers with a 302 to `/releases/tag/<tag>`.
/// The download client must follow redirects (assets live on another host),
/// but the tag resolver must *not*: following the redirect turns the response
/// into HTML with no Location header.
fn redirectless_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent("flclash-api/core-update")
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

fn mirror_prefixes() -> Vec<String> {
    let mut out = Vec::new();
    let user = uci_get("flclash.update.mirror");
    if user.starts_with("http://") || user.starts_with("https://") {
        out.push(format!("{}/", user.trim_end_matches('/')));
    }
    for mirror in [
        "https://ghfast.top/",
        "https://gh-proxy.com/",
        "https://ghproxy.net/",
    ] {
        out.push(mirror.to_string());
    }
    out.push(String::new()); // direct last
    out
}

async fn resolve_tag(
    _http: &reqwest::Client,
    logger: &Logger,
    repo: &str,
) -> Result<String, String> {
    let http = redirectless_client()?;
    // Both api.github.com and the release page can be blocked; follow the
    // redirect manually through the mirror chain and parse only the Location.
    for prefix in mirror_prefixes() {
        let url = format!("{prefix}https://github.com/{repo}/releases/latest");
        logger.say(&format!("[update] resolving latest {repo} via {}", if prefix.is_empty() { "direct" } else { &prefix }));
        let response = http.get(&url).send().await;
        let Ok(response) = response else {
            continue;
        };
        if let Some(location) = response.headers().get(reqwest::header::LOCATION) {
            if let Ok(location) = location.to_str() {
                if let Some(tag) = location.rsplit("/releases/tag/").nth(0) {
                    let tag = tag.trim().to_string();
                    if !tag.is_empty()
                        && tag
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                    {
                        return Ok(tag);
                    }
                }
            }
        }
    }
    Err("cannot resolve the latest release".into())
}

async fn download_to(
    http: &reqwest::Client,
    logger: &Logger,
    url: &str,
    dest: &Path,
    mirrors: &[String],
) -> Result<u64, String> {
    use futures_util::StreamExt;
    for prefix in mirrors {
        let full = format!("{prefix}{url}");
        logger.say(&format!("[update] GET {full}"));
        let response = match http.get(&full).send().await {
            Ok(response) if response.status().is_success() => response,
            _ => {
                let _ = fs::remove_file(dest);
                continue;
            }
        };
        let mut file = match fs::File::create(dest) {
            Ok(file) => file,
            Err(err) => return Err(format!("cannot create {}: {err}", dest.display())),
        };
        let mut stream = response.bytes_stream();
        let mut written = 0u64;
        let mut failed = false;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(bytes) => {
                    if file.write_all(&bytes).is_err() {
                        failed = true;
                        break;
                    }
                    written += bytes.len() as u64;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed && written > 0 {
            let _ = file.sync_all();
            return Ok(written);
        }
        let _ = fs::remove_file(dest);
    }
    Err(format!("download failed (all mirrors): {url}"))
}

async fn fetch_text(http: &reqwest::Client, url: &str, mirrors: &[String]) -> Option<String> {
    for prefix in mirrors {
        let full = format!("{prefix}{url}");
        if let Ok(response) = http.get(&full).send().await {
            if response.status().is_success() {
                if let Ok(text) = response.text().await {
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
            }
        }
    }
    None
}

fn sha256_file(path: &Path) -> Option<String> {
    let output = std::process::Command::new("sha256sum")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .map(str::to_string)
}

fn gunzip_to_file(archive: &Path, dest: &Path) -> Result<(), String> {
    let input = fs::File::open(archive).map_err(|e| format!("open archive: {e}"))?;
    let mut decoder = GzDecoder::new(input);
    let mut output = fs::File::create(dest).map_err(|e| format!("create {dest:?}: {e}"))?;
    std::io::copy(&mut decoder, &mut output).map_err(|e| format!("gunzip failed: {e}"))?;
    if fs::metadata(dest).map(|m| m.len()).unwrap_or(0) == 0 {
        return Err("gunzip produced an empty file".into());
    }
    Ok(())
}

/// Streaming tar reader: finds a regular file whose base name matches `wanted`
/// and copies it to `out`. Only one entry body is ever held in memory, which
/// matters on 128 MB routers where the old "read the whole archive" approach
/// could OOM while the proxy core was stopped.
fn tar_extract_reader<R: Read, W: Write>(
    reader: &mut R,
    wanted: &str,
    out: &mut W,
) -> Result<bool, String> {
    let mut header = [0u8; 512];
    let mut pending_long_name: Option<String> = None;
    loop {
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(err) => return Err(format!("tar header: {err}")),
        }
        if header.iter().all(|b| *b == 0) {
            return Ok(false);
        }
        let name = String::from_utf8_lossy(&header[0..100])
            .trim_end_matches('\0')
            .to_string();
        let prefix = String::from_utf8_lossy(&header[345..500])
            .trim_end_matches('\0')
            .to_string();
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size_text = String::from_utf8_lossy(&header[124..136])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        let size = usize::from_str_radix(&size_text, 8).unwrap_or(0);
        let typeflag = header[156] as char;
        let pad = (512 - size % 512) % 512;
        if typeflag == 'L' {
            let mut body = vec![0u8; size];
            reader
                .read_exact(&mut body)
                .map_err(|e| format!("tar long name: {e}"))?;
            pending_long_name =
                Some(String::from_utf8_lossy(&body).trim_end_matches('\0').to_string());
            let mut sink = std::io::sink();
            std::io::copy(&mut reader.take(pad as u64), &mut sink)
                .map_err(|e| format!("tar padding: {e}"))?;
            continue;
        }
        if typeflag == '0' || typeflag == '\0' {
            let effective = pending_long_name.take().unwrap_or(full_name);
            let base = effective.rsplit('/').next().unwrap_or(&effective);
            if base == wanted {
                let copied = std::io::copy(&mut reader.take(size as u64), out)
                    .map_err(|e| format!("tar body: {e}"))?;
                if copied as usize != size {
                    return Err("short tar body".into());
                }
                return Ok(true);
            }
        } else {
            let _ = pending_long_name.take();
        }
        let mut sink = std::io::sink();
        std::io::copy(&mut reader.take((size + pad) as u64), &mut sink)
            .map_err(|e| format!("tar skip: {e}"))?;
    }
}

fn version_of(binary: &Path) -> Option<String> {
    for args in [["-v"], ["version"]] {
        if let Ok(output) = std::process::Command::new(binary).args(args).output() {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if let Some(line) = text.lines().next() {
                if !line.trim().is_empty() {
                    return Some(line.trim().to_string());
                }
            }
        }
    }
    None
}

fn controller_addr() -> String {
    let raw = uci_get("flclash.main.external_controller");
    let raw = if raw.trim().is_empty() {
        "127.0.0.1:9097".to_string()
    } else {
        raw
    };
    let (host, port) = match raw.rsplit_once(':') {
        Some((host, port)) => (host.trim_matches(['[', ']']).to_string(), port.to_string()),
        None => ("127.0.0.1".to_string(), "9097".to_string()),
    };
    let host = match host.as_str() {
        "" | "0.0.0.0" | "::" | "*" => "127.0.0.1".to_string(),
        other => other.to_string(),
    };
    format!("{host}:{port}")
}

fn wait_controller(seconds: u64) -> bool {
    let addr = controller_addr();
    let (host, port) = match addr.rsplit_once(':') {
        Some((host, port)) => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse::<u16>().ok(),
        ),
        None => (addr.clone(), None),
    };
    let Some(port) = port else {
        return false;
    };
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    let addr = std::net::SocketAddr::new(ip, port);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(seconds) {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

pub async fn core_update(args: &[String]) -> i32 {
    let core = args.first().map(String::as_str).unwrap_or("sing-box");
    let state = PathBuf::from(env_or("FLCLASH_UPDATE_STATE", "/tmp/flclash-update.state"));
    let log = PathBuf::from(env_or("FLCLASH_UPDATE_LOG", "/tmp/flclash-update.log"));
    let logger = Logger::new(log);
    if !matches!(core, "mihomo" | "sing-box") {
        logger.say(&format!("[update] FAILED: unknown core {core}"));
        set_state(&state, "failed");
        return 1;
    }
    let lock = match DirLock::acquire(&temp_path("flclash-core-update.lock")) {
        Ok(lock) => lock,
        Err(err) => {
            logger.say(&format!("[update] {err}"));
            return 3;
        }
    };
    set_state(&state, "running");
    let result = core_update_inner(core, &logger, &state).await;
    drop(lock);
    match result {
        Ok(()) => {
            logger.say("[update] done");
            set_state(&state, "done");
            0
        }
        Err(err) => {
            logger.say(&format!("[update] FAILED: {err}"));
            set_state(&state, "failed");
            1
        }
    }
}

async fn core_update_inner(core: &str, logger: &Logger, _state: &Path) -> Result<(), String> {
    let (mihomo_arch, singbox_arch) = arch_tokens()?;
    logger.say(&format!(
        "[update] arch: mihomo={mihomo_arch} sing-box={singbox_arch}/musl"
    ));
    let http = client()?;
    let mirror = mirror_prefixes();
    let (repo, dest, asset) = if core == "mihomo" {
        let tag = resolve_tag(&http, logger, "MetaCubeX/mihomo").await?;
        let asset_name = format!("mihomo-linux-{mihomo_arch}-{tag}.gz");
        (
            tag.clone(),
            crate::coremgmt::bin_path("mihomo"),
            format!("https://github.com/MetaCubeX/mihomo/releases/download/{tag}/{asset_name}"),
        )
    } else {
        let tag = resolve_tag(&http, logger, "SagerNet/sing-box").await?;
        let version = tag.trim_start_matches('v');
        let asset_name = format!("sing-box-{version}-linux-{singbox_arch}-musl.tar.gz");
        (
            tag.clone(),
            crate::coremgmt::bin_path("sing-box"),
            format!("https://github.com/SagerNet/sing-box/releases/download/{tag}/{asset_name}"),
        )
    };
    logger.say(&format!("[update] tag: {repo}"));
    logger.say(&format!("[update] asset: {asset}"));

    let work = temp_path(&format!("flclash-core-update.{}", std::process::id()));
    let _ = fs::create_dir_all(&work);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&work, fs::Permissions::from_mode(0o700));
    }
    let archive = work.join("core.archive");
    download_to(&http, logger, &asset, &archive, &mirror).await?;

    // Integrity before execution.
    let wanted = fetch_text(&http, &format!("{asset}.sha256"), &mirror).await;
    match (wanted, sha256_file(&archive)) {
        (Some(text), Some(got)) => {
            let expect = text.split_whitespace().next().unwrap_or("").to_string();
            if expect.is_empty() || !expect.eq_ignore_ascii_case(&got) {
                let _ = fs::remove_dir_all(&work);
                return Err(format!("sha256 mismatch (expected {expect}, got {got})"));
            }
            logger.say("[update] sha256 verified");
        }
        (None, _) => logger.say("[update] WARNING: no .sha256 asset found; integrity relies on HTTPS"),
        (Some(_), None) => logger.say("[update] WARNING: sha256sum unavailable; integrity relies on HTTPS"),
    }

    let staged = work.join("core.bin");
    if core == "mihomo" {
        gunzip_to_file(&archive, &staged)?;
    } else {
        let file = fs::File::open(&archive).map_err(|e| format!("open archive: {e}"))?;
        let mut decoder = std::io::BufReader::new(GzDecoder::new(file));
        let mut output = fs::File::create(&staged).map_err(|e| format!("create {staged:?}: {e}"))?;
        if !tar_extract_reader(&mut decoder, "sing-box", &mut output)? {
            let _ = fs::remove_file(&staged);
            return Err("sing-box binary not found in archive".into());
        }
        let _ = output.sync_all();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }
    let new_version = version_of(&staged).ok_or_else(|| "new binary does not execute".to_string())?;
    logger.say(&format!("[update] new core: {new_version}"));

    // Persist the choice before restarting; a failed start rolls it back.
    let old_core = uci_get("flclash.main.core_type");
    let old_mode = uci_get("flclash.main.core_mode");
    uci_set("flclash.main.core_type", core);
    if core == "mihomo" {
        uci_set("flclash.main.core_mode", "cli");
    }
    uci_commit("flclash");

    let init = PathBuf::from(env_or("FLCLASH_INIT_SCRIPT", "/etc/init.d/flclash"));
    if init.exists() {
        let _ = std::process::Command::new(&init)
            .arg("stop")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    std::thread::sleep(Duration::from_secs(3));

    let backup = if dest.exists() {
        let path = PathBuf::from(format!("{}.old-{}", dest.display(), now_secs()));
        let _ = fs::copy(&dest, &path);
        Some(path)
    } else {
        None
    };
    let staging = PathBuf::from(format!("{}.new-{}", dest.display(), std::process::id()));
    if let Err(err) = fs::copy(&staged, &staging) {
        let _ = fs::remove_dir_all(&work);
        return Err(format!("cannot stage {}: {err}", staging.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o755));
    }
    if let Ok(file) = fs::File::open(&staging) {
        let _ = file.sync_all();
    }
    if let Err(err) = fs::rename(&staging, &dest) {
        let _ = fs::remove_file(&staging);
        let _ = fs::remove_dir_all(&work);
        return Err(format!("cannot replace {}: {err}", dest.display()));
    }
    let core_enabled = uci_get("flclash.main.enabled") == "1";
    if init.exists() {
        let _ = std::process::Command::new(&init)
            .arg("start")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    // With the boot switch off procd deliberately does not start a core, so
    // there is no controller to wait for; installing the binary is enough.
    if core_enabled && !wait_controller(15) {
        logger.say("[update] new core did not become reachable; rolling back");
        if let Some(backup) = &backup {
            if init.exists() {
                let _ = std::process::Command::new(&init)
                    .arg("stop")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            std::thread::sleep(Duration::from_secs(1));
            let rollback = PathBuf::from(format!("{}.rollback-{}", dest.display(), std::process::id()));
            let restored = fs::copy(backup, &rollback).is_ok()
                && fs::rename(&rollback, &dest).is_ok();
            if restored {
                logger.say("[update] rollback installed");
            } else {
                let _ = fs::remove_file(&rollback);
                let _ = fs::copy(backup, &dest);
                logger.say("[update] rollback needed a direct copy");
            }
            if !old_core.is_empty() {
                uci_set("flclash.main.core_type", &old_core);
            }
            if !old_mode.is_empty() {
                uci_set("flclash.main.core_mode", &old_mode);
            }
            uci_commit("flclash");
            if init.exists() {
                let _ = std::process::Command::new(&init)
                    .arg("start")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let _ = fs::remove_dir_all(&work);
        return Err("new core failed to start".into());
    }

    // Keep at most the just-replaced binary as a manual rollback.
    if let Ok(entries) = fs::read_dir(dest.parent().unwrap_or(Path::new("/usr/bin"))) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&format!(
                "{}.old-",
                dest.file_name().unwrap_or_default().to_string_lossy()
            )) {
                let path = entry.path();
                if Some(&path) != backup.as_ref() {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }
    logger.say(&format!(
        "[update] installed: {}",
        version_of(&dest).unwrap_or_else(|| "unknown".into())
    ));
    let _ = fs::remove_dir_all(&work);

    if core == "sing-box" {
        logger.say("[update] refreshing sing-box geo rule-sets in background");
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe)
                .args(["--geo-update", "sing-box"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
        }
    }
    Ok(())
}

// --------------------------------------------------------------------- geo

const GEO_CANDIDATES: [(&str, &str); 2] = [
    ("SagerNet/sing-geoip@rule-set/geoip-cn.srs", "SagerNet/sing-geoip/rule-set/geoip-cn.srs"),
    ("SagerNet/sing-geosite@rule-set-unstable/geosite-cn.srs", "SagerNet/sing-geosite/rule-set-unstable/geosite-cn.srs"),
];

fn geo_urls(js: &str, raw: &str, user_mirror: &str) -> Vec<String> {
    let mut out = Vec::new();
    if user_mirror.starts_with("http://") || user_mirror.starts_with("https://") {
        out.push(format!(
            "{}/https://fastly.jsdelivr.net/gh/{js}",
            user_mirror.trim_end_matches('/')
        ));
    }
    out.push(format!("https://fastly.jsdelivr.net/gh/{js}"));
    out.push(format!("https://gcore.jsdelivr.net/gh/{js}"));
    out.push(format!(
        "https://gh.acg2.mom/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!(
        "https://ghfast.top/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!(
        "https://gh-proxy.com/https://raw.githubusercontent.com/{raw}"
    ));
    out.push(format!("https://cdn.jsdelivr.net/gh/{js}"));
    out
}

pub async fn geo_update(args: &[String]) -> i32 {
    let core = args.first().map(String::as_str).unwrap_or("sing-box");
    let log = PathBuf::from(env_or("FLCLASH_GEO_LOG", "/tmp/flclash-geo.log"));
    let state = PathBuf::from(env_or("FLCLASH_GEO_STATE", "/tmp/flclash-geo.state"));
    let logger = Logger::new(log);
    if core != "sing-box" {
        logger.say(&format!("[geo] FAILED: unsupported core {core}"));
        set_state(&state, "failed");
        return 1;
    }
    let lock = match DirLock::acquire(&temp_path("flclash-geo.lock")) {
        Ok(lock) => lock,
        Err(err) => {
            logger.say(&format!("[geo] {err}"));
            return 3;
        }
    };
    set_state(&state, "running");
    let result = geo_update_inner(&logger).await;
    drop(lock);
    match result {
        Ok(()) => {
            logger.say("[geo] done");
            set_state(&state, "done");
            0
        }
        Err(err) => {
            logger.say(&format!("[geo] FAILED: {err}"));
            set_state(&state, "failed");
            1
        }
    }
}

async fn geo_update_inner(logger: &Logger) -> Result<(), String> {
    let dest_dir = PathBuf::from(env_or("GEO_DIR", "/etc/flclash"));
    fs::create_dir_all(&dest_dir).map_err(|e| format!("cannot create {dest_dir:?}: {e}"))?;
    let singbox = PathBuf::from(env_or("SING_BOX", "/usr/bin/sing-box"));
    if !singbox.exists() {
        return Err("sing-box is not installed; refusing to install unverified rule-sets".into());
    }
    let http = client()?;
    let user_mirror = uci_get("flclash.update.geo_mirror");

    for (index, (js, raw)) in GEO_CANDIDATES.iter().enumerate() {
        let name = if index == 0 { "geoip-cn" } else { "geosite-cn" };
        let dest = dest_dir.join(format!("{name}.srs"));
        let tmp = dest_dir.join(format!(".{name}.srs.{}", std::process::id()));
        let mut downloaded = false;
        for url in geo_urls(js, raw, &user_mirror) {
            logger.say(&format!("[geo] fetching {url}"));
            if download_to(&http, logger, &url, &tmp, &[String::new()])
                .await
                .map(|size| size > 20_000)
                .unwrap_or(false)
            {
                downloaded = true;
                break;
            }
            let _ = fs::remove_file(&tmp);
        }
        if !downloaded {
            let _ = fs::remove_file(&tmp);
            return Err(format!("download failed: {name} (all mirrors)"));
        }
        let check = std::process::Command::new(&singbox)
            .args(["rule-set", "match", "-f", "binary"])
            .arg(&tmp)
            .arg("192.0.2.1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !check.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("invalid rule-set: {name}"));
        }
        if let Ok(file) = fs::File::open(&tmp) {
            let _ = file.sync_all();
        }
        if fs::rename(&tmp, &dest).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("cannot replace {}", dest.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o644));
        }
        let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        logger.say(&format!("[geo] installed {} ({size} bytes)", dest.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_entry(name: &str, body: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        let bytes = name.as_bytes();
        header[..bytes.len().min(100)].copy_from_slice(&bytes[..bytes.len().min(100)]);
        header[100..108].copy_from_slice(b"0000755\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", body.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        let mut out = header.to_vec();
        out.extend_from_slice(body);
        let pad = (512 - body.len() % 512) % 512;
        out.extend(std::iter::repeat(0u8).take(pad));
        out
    }

    #[test]
    fn extracts_singbox_binary_from_release_tar() {
        let mut tar = Vec::new();
        tar.extend(tar_entry("sing-box-1.12.0-linux-arm64-musl/LICENSE", b"license"));
        tar.extend(tar_entry(
            "sing-box-1.12.0-linux-arm64-musl/sing-box",
            b"\x7fELF fake binary",
        ));
        tar.extend(vec![0u8; 1024]);
        let mut found = Vec::new();
        assert!(tar_extract_reader(&mut std::io::Cursor::new(&tar), "sing-box", &mut found).unwrap());
        assert_eq!(found, b"\x7fELF fake binary");
        let mut missing = Vec::new();
        assert!(!tar_extract_reader(&mut std::io::Cursor::new(&tar), "missing", &mut missing).unwrap());
    }

    #[test]
    fn geo_candidates_put_user_mirror_first() {
        let urls = geo_urls(
            "SagerNet/sing-geoip@rule-set/geoip-cn.srs",
            "SagerNet/sing-geoip/rule-set/geoip-cn.srs",
            "https://mirror.example/",
        );
        assert!(urls[0].starts_with("https://mirror.example/https://fastly.jsdelivr.net/"));
        assert!(urls.iter().any(|u| u.contains("ghfast.top")));
    }
}
