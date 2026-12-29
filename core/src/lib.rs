//! Shared protocol, configuration and helper utilities for javid-client / javid-server.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Bumped whenever the client/server wire format changes. Both sides must match.
pub const PROTO_VERSION: u8 = 2;
pub const SERVER_LISTEN: &str = "0.0.0.0:1234";
pub const CLIENT_PROXY: &str = "127.0.0.1:1819";

// ---------------------------------------------------------------------------
// Traffic counters. Shared by javid-client and javid-server (and read by the GUI
// through the "STAT <up> <down>" lines each process prints periodically).
// ---------------------------------------------------------------------------
static BYTES_UP: AtomicU64 = AtomicU64::new(0);
static BYTES_DOWN: AtomicU64 = AtomicU64::new(0);

pub fn add_up(n: u64) {
    BYTES_UP.fetch_add(n, Ordering::Relaxed);
}

pub fn add_down(n: u64) {
    BYTES_DOWN.fetch_add(n, Ordering::Relaxed);
}

/// (bytes sent toward the origin, bytes received from the origin) since the process started.
pub fn traffic_totals() -> (u64, u64) {
    (BYTES_UP.load(Ordering::Relaxed), BYTES_DOWN.load(Ordering::Relaxed))
}

/// Prints "STAT <up> <down>" to stdout every `interval`, forever. Spawn this once from
/// `start`; the GUI (or any supervisor reading the process's stdout/journal) parses it.
pub fn spawn_stat_printer(interval: Duration) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let (up, down) = traffic_totals();
            println!("STAT {} {}", up, down);
            let _ = io::stdout().flush();
        }
    });
}

/// Bidirectional copy that adds every chunk moved to the global traffic counters as it
/// happens (not just when the connection ends), so live stats stay accurate for
/// long-lived tunnels. `a` is the browser/client side, `b` is the origin/server side:
/// a->b counts as "up", b->a counts as "down".
pub async fn copy_bidirectional_counted<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf_a = [0u8; 8192];
    let mut buf_b = [0u8; 8192];
    let mut up = 0u64;
    let mut down = 0u64;
    loop {
        tokio::select! {
            r = a.read(&mut buf_a) => {
                match r {
                    Ok(0) => { let _ = b.shutdown().await; break; }
                    Ok(n) => { b.write_all(&buf_a[..n]).await?; up += n as u64; add_up(n as u64); }
                    Err(e) => return Err(e),
                }
            }
            r = b.read(&mut buf_b) => {
                match r {
                    Ok(0) => { let _ = a.shutdown().await; break; }
                    Ok(n) => { a.write_all(&buf_b[..n]).await?; down += n as u64; add_down(n as u64); }
                    Err(e) => return Err(e),
                }
            }
        }
    }
    Ok((up, down))
}

fn default_kind() -> String {
    "request".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    /// Protocol version; the server refuses any other value.
    #[serde(default)]
    pub proto: u8,
    /// "request": one HTTP request follows, client half-closes, server returns the response.
    /// "tunnel": raw bytes both ways after the Ack (plain CONNECT only).
    /// "check": handshake only, no origin is contacted.
    #[serde(default = "default_kind")]
    pub kind: String,
    pub token: String,
    /// Real source IP of the client, as declared by the client (server cross-checks peer addr).
    pub client_real_ip: String,
    /// Source IP the user configured as "fake IP source" (lab spoof probe / replaced by server).
    pub spoofed_src_ip: Option<String>,
    pub target_ip: String,
    pub target_port: u16,
    /// "http" | "https"
    pub scheme: String,
    /// SNI placed in the TLS ClientHello sent to the origin (allowed domain, YouTube-method).
    pub sni: String,
    /// HTTP Host header sent to the origin (automatically derived from the request).
    pub host: String,
    /// "return-via-server" or "direct" (direct is lab-only).
    pub mode: String,
    /// true = mutual IP-spoof mode; false = SNI-spoof mode (current working proxy).
    pub ip_spoof: bool,
    /// true = SNI spoof is active (fake SNI in `sni`, https only).
    #[serde(default)]
    pub sni_spoof: bool,
    pub restore_client_src: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ack {
    pub ok: bool,
    pub message: String,
    /// Source IP actually used toward the origin (real, routable IP).
    pub effective_src_ip: String,
    pub origin_sni: String,
    pub mode: String,
    pub restored_client_src: String,
    pub ip_spoof: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCfg {
    pub listen: String,
    pub real_client_ip: String,
    pub token: String,
    pub mode: String,
    pub outbound_ip: Option<String>,
    pub allow_direct: bool,
    /// Ignored since protocol 2: a raw packet cannot deliver bytes to the client's TCP socket,
    /// so responses always return over the TCP connection. Kept so old configs still load.
    #[serde(default)]
    pub direct_reply: bool,
    /// true = mutual IP-spoof tunnel; false = SNI-spoof proxy.
    #[serde(default)]
    pub ip_spoof: bool,
    /// true = SNI spoof is active (used together with sni_from_host).
    #[serde(default)]
    pub sni_spoof: bool,
    /// In SNI spoof: true = replace fake SNI with the real HTTP Host; false = keep client's fake SNI.
    #[serde(default = "default_sni_from_host")]
    pub sni_from_host: bool,
    /// Source IP the server claims when sending spoofed replies directly to the client (IP-spoof mode).
    #[serde(default)]
    pub server_spoof_ip: Option<String>,
}

fn default_sni_from_host() -> bool { true }

/// Numbered spoof choice used by setup and start: 1 = SNI spoof, 2 = IP spoof, 3 = both.
/// Returns (ip_spoof, sni_spoof).
pub fn flags_from_choice(n: u8) -> Option<(bool, bool)> {
    match n {
        1 => Some((false, true)),
        2 => Some((true, false)),
        3 => Some((true, true)),
        _ => None,
    }
}

/// Configs written before SNI spoof had its own flag: neither flag set means SNI spoof.
pub fn normalize_flags(ip_spoof: bool, sni_spoof: bool) -> (bool, bool) {
    if !ip_spoof && !sni_spoof { (false, true) } else { (ip_spoof, sni_spoof) }
}

pub fn spoof_label(ip_spoof: bool, sni_spoof: bool) -> &'static str {
    match normalize_flags(ip_spoof, sni_spoof) {
        (true, true) => "both (IP spoof + SNI spoof)",
        (true, false) => "IP spoof",
        _ => "SNI spoof",
    }
}

/// Numbered menu. The user types a number, never a mode name.
/// Empty input selects `default` (0-based). Returns the chosen 0-based index.
pub fn choose(label: &str, options: &[&str], default: usize) -> Result<usize> {
    println!("{}", label);
    for (i, opt) in options.iter().enumerate() {
        println!("  {}) {}", i + 1, opt);
    }
    loop {
        print!("enter number [{}]: ", default + 1);
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let line = line.trim();
        if line.is_empty() {
            return Ok(default);
        }
        match line.parse::<usize>() {
            Ok(n) if (1..=options.len()).contains(&n) => return Ok(n - 1),
            _ => println!("  please enter a number from 1 to {}", options.len()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCfg {
    /// Public source IP of this client as seen from the Internet.
    pub public_ip: String,
    /// true = mutual IP-spoof tunnel; false = SNI-spoof proxy.
    #[serde(default)]
    pub ip_spoof: bool,
    /// true = SNI spoof is active (https only).
    #[serde(default)]
    pub sni_spoof: bool,
    pub protocol: String,
    pub fake_src_ip: String,
    pub sni: Option<String>,
    pub token: String,
    pub server: String,
    pub mode: String,
    pub proxy_listen: String,
    pub ca_cert_pem: Option<String>,
    pub ca_key_pem: Option<String>,
}

pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub async fn write_frame<T: Serialize, W: tokio::io::AsyncWriteExt + Unpin>(
    w: &mut W,
    value: &T,
) -> Result<()> {
    w.write_all(&encode_frame(value)?).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<T: for<'de> Deserialize<'de>, R: tokio::io::AsyncReadExt + Unpin>(
    r: &mut R,
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 64 * 1024 {
        bail!("frame too large: {}", len);
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// True for RFC1918 / loopback / link-local lab ranges.
pub fn is_lab_ip(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            let o = v.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 127)
                || (o[0] == 169 && o[1] == 254)
        }
        _ => false,
    }
}

/// Detect the local source IP that will be used when talking to `server` (host or host:port).
/// A connected UDP socket only selects the route; no packet is sent.
pub fn detect_client_ip(server: &str) -> Result<String> {
    let host = server
        .rsplit_once(':')
        .map(|(h, p)| if p.parse::<u16>().is_ok() { h } else { server })
        .unwrap_or(server)
        .trim_matches(|c| c == '[' || c == ']');
    let port = server
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(1234);
    let addr = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve server {}", server))?
        .next()
        .context("no address for server")?;
    let s = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    s.connect(addr)?;
    Ok(s.local_addr()?.ip().to_string())
}

/// Hostname check. Anything that passes is safe to put in a URL or hand to TLS.
/// IP literals pass too; callers that need a DNS name must check that themselves.
pub fn valid_host(h: &str) -> bool {
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    h.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

/// Parse a lab override list, e.g. `JAVID_RESOLVE="site.test=127.0.0.1,other.test=10.0.0.2"`.
pub fn parse_resolve_overrides(spec: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (host, ip) = item
            .split_once('=')
            .with_context(|| format!("JAVID_RESOLVE entry {:?} must look like host=ip", item))?;
        let host = host.trim().to_ascii_lowercase();
        let ip = ip.trim();
        if host.parse::<IpAddr>().is_ok() || !valid_host(&host) {
            bail!("JAVID_RESOLVE host {:?} is not a valid DNS name", host);
        }
        ip.parse::<IpAddr>()
            .with_context(|| format!("JAVID_RESOLVE address {:?} is not an IP", ip))?;
        out.push((host, ip.to_string()));
    }
    Ok(out)
}

type DnsCache = Mutex<HashMap<String, (String, Instant)>>;
static DNS_CACHE: OnceLock<DnsCache> = OnceLock::new();

/// Turn a host name into the IP address to connect to.
/// Order: IP literal as-is, then the JAVID_RESOLVE lab override, then a cached DoH answer,
/// then a fresh DoH query. Invalid names are refused before anything is sent.
pub async fn resolve_target(host: &str) -> Result<String> {
    let host = host.trim().to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host);
    }
    if !valid_host(&host) {
        bail!("invalid host name {:?}", host);
    }
    if let Ok(spec) = std::env::var("JAVID_RESOLVE") {
        if let Some((_, ip)) = parse_resolve_overrides(&spec)?.into_iter().find(|(h, _)| *h == host) {
            return Ok(ip);
        }
    }
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let hit = cache.lock().unwrap().get(&host).cloned();
    if let Some((ip, until)) = hit {
        if Instant::now() < until {
            return Ok(ip);
        }
    }
    let (ip, ttl) = doh_lookup(&host).await?;
    let ttl = ttl.clamp(30, 3600);
    cache
        .lock()
        .unwrap()
        .insert(host, (ip.clone(), Instant::now() + Duration::from_secs(ttl)));
    Ok(ip)
}

/// One DNS-over-HTTPS A lookup via 8.8.8.8 (curl sends the literal address as SNI).
/// Returns the address and the record TTL in seconds.
async fn doh_lookup(host: &str) -> Result<(String, u64)> {
    // `host` has passed valid_host(), so it cannot change the query string.
    let url = format!("https://8.8.8.8/resolve?name={}&type=A", host);
    let out = tokio::process::Command::new("curl")
        .args(["-sS", "-m", "8", "-H", "accept: application/dns-json", &url])
        .output()
        .await
        .context("failed to run curl for DoH")?;
    if !out.status.success() {
        bail!("DoH curl failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("DoH response for {} was not JSON", host))?;
    let status = json["Status"].as_i64().unwrap_or(0);
    if status != 0 {
        bail!("DoH status {} for {}", status, host);
    }
    let rec = json["Answer"]
        .as_array()
        .and_then(|arr| arr.iter().find(|a| a["type"] == 1))
        .with_context(|| format!("no A record for {}", host))?;
    let ip = rec["data"].as_str().context("DoH A record has no data")?;
    ip.parse::<IpAddr>()
        .with_context(|| format!("DoH returned a non-IP answer {:?}", ip))?;
    Ok((ip.to_string(), rec["TTL"].as_u64().unwrap_or(300)))
}

/// Detect the public source IP as seen by an external host (icanhazip.com).
pub fn detect_public_ip() -> Result<String> {
    let out = std::process::Command::new("curl")
        .args(["-sS", "-m", "6", "https://icanhazip.com"])
        .output()
        .context("failed to run curl for public IP detection")?;
    if !out.status.success() {
        bail!("public IP lookup failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if ip.parse::<IpAddr>().is_err() {
        bail!("public IP lookup returned invalid IP: {}", ip);
    }
    Ok(ip)
}


/// Split PEM text into certificate blocks (BEGIN/END inclusive).
fn pem_cert_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            cur = Some(format!("{}\n", line));
        } else if let Some(buf) = cur.as_mut() {
            buf.push_str(line);
            buf.push('\n');
            if line.starts_with("-----END CERTIFICATE-----") {
                blocks.push(cur.take().unwrap());
            }
        }
    }
    blocks
}

/// Minimal base64 decoder to inspect certificate DER bytes (for filtering stale CAs).
fn decode_pem_block_der(block: &str) -> Option<Vec<u8>> {
    let b64: Vec<u8> = block
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(|l| l.bytes())
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b64.len() * 3 / 4);
    for chunk in b64.chunks(4) {
        if chunk.len() < 4 { return None; }
        let (a, b, c, d) = (val(chunk[0])?, val(chunk[1])?, val(chunk[2])?, val(chunk[3])?);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' { out.push((b << 4) | (c >> 2)); }
        if chunk[3] != b'=' { out.push((c << 6) | d); }
    }
    Some(out)
}

fn is_javid_ca_block(block: &str) -> bool {
    // Matches the current subject ("Javid Local CA") and the legacy "DF Local CA" name so
    // certificates installed by earlier builds are still found and replaced cleanly.
    decode_pem_block_der(block)
        .map(|der| {
            der.windows(14).any(|w| w == b"Javid Local CA")
                || der.windows(11).any(|w| w == b"DF Local CA")
        })
        .unwrap_or(false)
}

/// Install a CA certificate into the local trust stores, replacing any previous Javid CA
/// (all earlier generations share the same subject, which makes OpenSSL pick the wrong one).
pub fn install_ca(pem: &str) -> Result<Vec<String>> {
    let mut actions = Vec::new();
    let pem = pem.trim();
    let dest = CA_DEBIAN_PATH;
    std::fs::create_dir_all("/usr/local/share/ca-certificates")?;
    std::fs::write(dest, format!("{}\n", pem))?;
    actions.push(format!("wrote {}", dest));

    // Arch / Omarchy / p11-kit distros: one managed anchor + regenerate the bundle.
    if std::path::Path::new("/usr/bin/update-ca-trust").exists() {
        let trust_dir = "/etc/ca-certificates/trust-source";
        let anchors_dir = format!("{}/anchors", trust_dir);
        std::fs::create_dir_all(&anchors_dir)?;
        for dir in [trust_dir, anchors_dir.as_str()] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if name.starts_with("Javid_Local_CA") || name.starts_with("javid-ca") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
        std::fs::write(CA_ARCH_ANCHOR_PATH, format!("{}\n", pem))?;
        match std::process::Command::new("update-ca-trust").arg("extract").output() {
            Ok(out) if out.status.success() => {
                actions.push("update-ca-trust extract ok".into());
                return Ok(actions);
            }
            Ok(out) => actions.push(format!(
                "update-ca-trust extract returned {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => actions.push(format!("update-ca-trust extract failed: {}", e)),
        }
    }

    // Debian / Ubuntu style.
    if let Some(update) = ["/usr/bin/update-ca-certificates", "/usr/sbin/update-ca-certificates"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
    {
        match std::process::Command::new(update).output() {
            Ok(out) if out.status.success() => {
                actions.push("update-ca-certificates ok".into());
                return Ok(actions);
            }
            Ok(out) => actions.push(format!(
                "update-ca-certificates returned {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => actions.push(format!("update-ca-certificates failed: {}", e)),
        }
    }

    // Fallback: rewrite the OpenSSL bundle, removing every stale Javid CA block.
    let bundle = CA_FALLBACK_BUNDLE;
    let existing = std::fs::read_to_string(bundle).unwrap_or_default();
    let mut out = String::new();
    let mut removed = 0usize;
    for block in pem_cert_blocks(&existing) {
        if is_javid_ca_block(&block) {
            removed += 1;
        } else {
            out.push_str(&block);
            if !out.ends_with('\n') { out.push('\n'); }
        }
    }
    out.push_str(pem);
    out.push('\n');
    std::fs::write(bundle, out)?;
    actions.push(format!(
        "installed CA into {} (removed {} stale Javid CA entries)",
        bundle, removed
    ));
    Ok(actions)
}

/// The file paths `install_ca` writes to, checked by `ca_status` and removed by `uninstall_ca`.
const CA_DEBIAN_PATH: &str = "/usr/local/share/ca-certificates/javid-ca.crt";
const CA_ARCH_ANCHOR_PATH: &str = "/etc/ca-certificates/trust-source/anchors/javid-ca.crt";
const CA_FALLBACK_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Human-readable lines describing whether the local CA is installed into the system trust
/// store, and where. Checks the same locations `install_ca` writes to; does not require root.
pub fn ca_status() -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for path in [CA_DEBIAN_PATH, CA_ARCH_ANCHOR_PATH] {
        if std::path::Path::new(path).exists() {
            lines.push(format!("installed: {}", path));
        }
    }
    if let Ok(existing) = std::fs::read_to_string(CA_FALLBACK_BUNDLE) {
        let n = pem_cert_blocks(&existing).iter().filter(|b| is_javid_ca_block(b)).count();
        if n > 0 {
            lines.push(format!(
                "installed: {} ({} entr{})",
                CA_FALLBACK_BUNDLE,
                n,
                if n == 1 { "y" } else { "ies" }
            ));
        }
    }
    if lines.is_empty() {
        lines.push("not installed in any known trust store".to_string());
    }
    Ok(lines)
}

/// Remove the local CA from every trust-store location `install_ca` may have written to,
/// and regenerate each distro's bundle the same way `install_ca` does. Requires root for the
/// system paths; returns what it found and removed (or that nothing was found).
pub fn uninstall_ca() -> Result<Vec<String>> {
    let mut actions = Vec::new();

    if std::path::Path::new(CA_DEBIAN_PATH).exists() {
        std::fs::remove_file(CA_DEBIAN_PATH)?;
        actions.push(format!("removed {}", CA_DEBIAN_PATH));
        if let Some(update) = ["/usr/bin/update-ca-certificates", "/usr/sbin/update-ca-certificates"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        {
            match std::process::Command::new(update).output() {
                Ok(out) if out.status.success() => actions.push("update-ca-certificates ok".into()),
                Ok(out) => actions.push(format!(
                    "update-ca-certificates returned {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => actions.push(format!("update-ca-certificates failed: {}", e)),
            }
        }
    }

    if std::path::Path::new(CA_ARCH_ANCHOR_PATH).exists() {
        std::fs::remove_file(CA_ARCH_ANCHOR_PATH)?;
        actions.push(format!("removed {}", CA_ARCH_ANCHOR_PATH));
        if std::path::Path::new("/usr/bin/update-ca-trust").exists() {
            match std::process::Command::new("update-ca-trust").arg("extract").output() {
                Ok(out) if out.status.success() => actions.push("update-ca-trust extract ok".into()),
                Ok(out) => actions.push(format!(
                    "update-ca-trust extract returned {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => actions.push(format!("update-ca-trust extract failed: {}", e)),
            }
        }
    }

    // Fallback bundle: strip any Javid CA block regardless of how it got there (covers systems
    // with neither update helper, where install_ca wrote straight into the bundle).
    if let Ok(existing) = std::fs::read_to_string(CA_FALLBACK_BUNDLE) {
        let mut out = String::new();
        let mut removed = 0usize;
        for block in pem_cert_blocks(&existing) {
            if is_javid_ca_block(&block) {
                removed += 1;
            } else {
                out.push_str(&block);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        if removed > 0 {
            std::fs::write(CA_FALLBACK_BUNDLE, out)?;
            actions.push(format!("removed {} Javid CA entr{} from {}", removed, if removed == 1 { "y" } else { "ies" }, CA_FALLBACK_BUNDLE));
        }
    }

    if actions.is_empty() {
        actions.push("no Javid CA found in any known trust store".to_string());
    }
    Ok(actions)
}

/// Write a file that holds secrets (token, CA key). Created as 0600 from the start,
/// and tightened if the file already existed with looser permissions.
/// Unix-only (relies on POSIX file-mode bits); javid-server/javid-client, the only
/// callers, are built for Linux only.
#[cfg(unix)]
pub fn write_secret_file(path: &std::path::Path, contents: &str) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

/// Plain-language limits of the spoof modes, printed at start so nobody assumes a mode
/// does more than it can.
pub fn spoof_notes(ip_spoof: bool, sni_spoof: bool) -> Vec<String> {
    let mut notes = Vec::new();
    if ip_spoof {
        notes.push(
            "IP spoof only sends the fake source toward private/lab addresses. For public sites the \
             server replaces it with its own public IP, so IP spoof has no effect on real internet \
             traffic. It needs a lab network whose routers accept spoofed sources."
                .to_string(),
        );
    }
    if sni_spoof {
        notes.push(
            "SNI spoof: the fake SNI travels inside the client-to-server Hello, not in a TLS \
             ClientHello, so the network between you and javid-server never sees it. With sni_from_host \
             on (the default) the server swaps it for the real host before contacting the origin, so \
             the fake SNI reaches no network at all. It cannot hide the real hostname from a filter \
             on your side."
                .to_string(),
        );
    }
    notes.push(
        "The client-to-server link is plain TCP: the token and the target host are visible to anyone \
         on that path. Use it only on a network you trust."
            .to_string(),
    );
    notes
}

pub fn csum(data: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        s += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        s += b as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Build a single IPv4 TCP SYN with an arbitrary source IP.
pub fn build_syn(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, seq: u32) -> Vec<u8> {
    let tcp = {
        let mut t = Vec::with_capacity(20);
        t.extend_from_slice(&sport.to_be_bytes());
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes()); // ack
        t.push(0x50); // data offset = 5 words
        t.push(0x02); // SYN
        t.extend_from_slice(&64240u16.to_be_bytes()); // window
        t.extend_from_slice(&[0, 0]); // checksum placeholder
        t.extend_from_slice(&[0, 0]); // urgent ptr
        let mut pseudo = Vec::with_capacity(12 + t.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6); // TCP
        pseudo.extend_from_slice(&(t.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&t);
        let c = csum(&pseudo);
        t[16..18].copy_from_slice(&c.to_be_bytes());
        t
    };
    let mut ip = Vec::with_capacity(20 + tcp.len());
    ip.extend_from_slice(&[0x45, 0x00]);
    ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x01]); // id
    ip.extend_from_slice(&[0x00, 0x00]); // flags/frag
    ip.push(64); // ttl
    ip.push(6); // TCP
    ip.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    let c = csum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&tcp);
    ip
}

/// True for RFC1918 / loopback / RFC5737 documentation ranges (no real owner on the Internet).
pub fn is_safe_spoof_src(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v)) => {
            let o = v.octets();
            is_lab_ip(ip)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        }
        _ => false,
    }
}

/// Send a raw IPv4 TCP SYN with a spoofed source IP (requires CAP_NET_RAW).
/// `allow_public_dst` is only for controlled empirical tests with a reserved/private source.
#[cfg(unix)]
pub fn send_spoofed_syn(spoof_src: &str, dst: &str, dport: u16, allow_public_dst: bool) -> Result<()> {
    if !is_safe_spoof_src(spoof_src) {
        bail!(
            "refusing spoofed source {}: only private/lab or RFC5737 documentation IPs \
             are permitted (no impersonation of real third-party public IPs)",
            spoof_src
        );
    }
    if !allow_public_dst && !is_lab_ip(dst) {
        bail!(
            "refusing source-IP spoofing toward public IP {}: a spoofed source cannot complete \
             a TCP handshake on the Internet and would attribute traffic to a third party. \
             Use a private/lab destination (10/8, 172.16/12, 192.168/16, 127/8).",
            dst
        );
    }
    let src: Ipv4Addr = spoof_src.parse()?;
    let dst: Ipv4Addr = dst.parse()?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        bail!("SOCK_RAW failed (need root / CAP_NET_RAW): {}", std::io::Error::last_os_error());
    }
    let on: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let pkt = build_syn(src, dst, 44444, dport, 1000);
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: dport.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(dst).to_be() },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if rc < 0 {
        bail!("sendto failed: {}", err);
    }
    Ok(())
}

/// Experimental, not used by the data path: craft a raw IPv4 TCP PSH+ACK toward a client
/// IP:port (lab only). A kernel drops segments that match no socket, so this cannot deliver
/// a response to the client's TCP connection. Kept as a lab diagnostic only.
#[cfg(unix)]
pub fn send_raw_reply(
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Result<()> {
    if !is_lab_ip(dst) || !is_lab_ip(src) {
        bail!("raw direct reply is only permitted between private/lab IPs");
    }
    let s = src.parse::<Ipv4Addr>()?;
    let d = dst.parse::<Ipv4Addr>()?;
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(0x18); // PSH+ACK
    tcp.extend_from_slice(&64240u16.to_be_bytes());
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(&[0, 0]);
    tcp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&s.octets());
    pseudo.extend_from_slice(&d.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let c = csum(&pseudo);
    tcp[16..18].copy_from_slice(&c.to_be_bytes());

    let mut ip = Vec::with_capacity(20 + tcp.len());
    ip.extend_from_slice(&[0x45, 0x00]);
    ip.extend_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0x00, 0x01]);
    ip.extend_from_slice(&[0x00, 0x00]);
    ip.push(64);
    ip.push(6);
    ip.extend_from_slice(&[0x00, 0x00]);
    ip.extend_from_slice(&s.octets());
    ip.extend_from_slice(&d.octets());
    let c = csum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    ip.extend_from_slice(&tcp);

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    if fd < 0 {
        bail!("SOCK_RAW failed: {}", std::io::Error::last_os_error());
    }
    let on: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: dport.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from(d).to_be() },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::sendto(
            fd,
            ip.as_ptr() as *const libc::c_void,
            ip.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if rc < 0 {
        bail!("sendto failed: {}", err);
    }
    Ok(())
}
