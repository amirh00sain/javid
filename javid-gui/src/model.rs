//! Non-GUI plumbing: locating the javid-client/javid-server binaries and config file next to
//! this app, loading/saving Javid's own ClientCfg so Javid edits the exact same JSON that
//! `javid-client setup` would, and the background reader thread that turns a running
//! javid-client process's stdout into log lines + live stats the UI can poll.

use anyhow::{Context, Result};
use javid::ClientCfg;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub const MAX_LOG_LINES: usize = 600;

/// Directory the running Javid executable lives in -- javid-client/javid-server and
/// javid-client.json are expected alongside it, matching javid-client's own "next to the
/// binary" default so the two tools share one config without extra setup.
pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn binary_name(stem: &str) -> String {
    if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    }
}

/// Finds a sibling binary (same folder as Javid), then falls back to PATH.
pub fn find_binary(stem: &str) -> Option<PathBuf> {
    let name = binary_name(stem);
    let sibling = exe_dir().join(&name);
    if sibling.is_file() {
        return Some(sibling);
    }
    // Fall back to PATH (e.g. installed system-wide by start.sh on the server side,
    // or a dev build run from `cargo run` where the sibling lookup above won't hit).
    which_in_path(&name)
}

fn which_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

pub fn config_path() -> PathBuf {
    exe_dir().join("javid-client.json")
}

pub fn load_config(path: &Path) -> Result<ClientCfg> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("config not found: {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("invalid config: {}", path.display()))
}

pub fn save_config(path: &Path, cfg: &ClientCfg) -> Result<()> {
    let text = serde_json::to_string_pretty(cfg)?;
    std::fs::write(path, text).with_context(|| format!("cannot write {}", path.display()))
}

/// A brand-new config with sane placeholders; every field is editable on the
/// Connection/Protocol tabs before the first Save.
pub fn blank_config() -> ClientCfg {
    ClientCfg {
        public_ip: String::new(),
        ip_spoof: false,
        sni_spoof: false,
        protocol: "https".to_string(),
        fake_src_ip: String::new(),
        sni: None,
        token: String::new(),
        server: String::new(),
        mode: "return-via-server".to_string(),
        proxy_listen: javid::CLIENT_PROXY.to_string(),
        ca_cert_pem: None,
        ca_key_pem: None,
    }
}

/// Shared state the background reader thread fills in as the child process talks; the UI
/// thread only ever reads it (behind the mutex) once per frame.
#[derive(Default)]
pub struct LiveStats {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub exit_ip: String,
}

pub struct RunningProcess {
    pub child: Child,
    pub log: Arc<Mutex<VecDeque<String>>>,
    pub stats: Arc<Mutex<LiveStats>>,
    pub started_at: Instant,
}

/// Spawns `program args...`, piping stdout+stderr, and starts a thread that appends every
/// line to `log` (keeping the last MAX_LOG_LINES) while quietly diverting the two control
/// lines javid-client/javid-server print -- "STAT <up> <down>" and "EXITIP <ip>" -- into `stats`
/// instead of showing them verbatim (they are polling output, not events the person
/// asked to see).
pub fn spawn_logged(program: &Path, args: &[&str]) -> Result<RunningProcess> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to start {}", program.display()))?;

    let log: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
    let stats = Arc::new(Mutex::new(LiveStats::default()));

    for (name, stream) in [
        ("out", child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)),
        ("err", child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)),
    ] {
        if let Some(stream) = stream {
            let log = log.clone();
            let stats = stats.clone();
            let tag = name.to_string();
            std::thread::spawn(move || {
                let reader = BufReader::new(stream);
                for line in reader.lines().map_while(|l| l.ok()) {
                    if let Some(rest) = line.strip_prefix("STAT ") {
                        let mut parts = rest.split_whitespace();
                        if let (Some(u), Some(d)) = (parts.next(), parts.next()) {
                            if let (Ok(u), Ok(d)) = (u.parse::<u64>(), d.parse::<u64>()) {
                                let mut s = stats.lock().unwrap();
                                s.up_bytes = u;
                                s.down_bytes = d;
                            }
                        }
                        continue;
                    }
                    if let Some(ip) = line.strip_prefix("EXITIP ") {
                        stats.lock().unwrap().exit_ip = ip.trim().to_string();
                        continue;
                    }
                    let mut log = log.lock().unwrap();
                    let _ = &tag; // stdout and stderr are interleaved as-is; javid already prefixes its own lines like "[mode] host:port"
                    log.push_back(line);
                    while log.len() > MAX_LOG_LINES {
                        log.pop_front();
                    }
                }
            });
        }
    }

    Ok(RunningProcess { child, log, stats, started_at: Instant::now() })
}

/// Runs `program args...` to completion (used for quick one-shot commands such as
/// `ca status` or `check`) and returns its combined, line-joined output.
pub fn run_once(program: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {}", program.display()))?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(text)
}

pub fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
}

pub fn format_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec.round() as u64))
}

pub fn format_uptime(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        // Best-effort: Javid only ever needs elevation on Windows if a future build adds
        // raw-socket spoof support there; today javid-client's own `start` check is what
        // actually enforces this. We report "true" so the button is never falsely greyed
        // out on Windows, where the OS will prompt via the manifest instead.
        true
    }
}
