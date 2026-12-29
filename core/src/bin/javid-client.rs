//! javid-client: local HTTP/HTTPS proxy on 127.0.0.1:1819 that relays through javid-server.
//!
//!   sudo ./javid-client setup                    # interactive setup, writes javid-client.json (0600)
//!   sudo ./javid-client start                    # runs the proxy
//!   ./javid-client check [--host example.com]    # tests the link to javid-server (no root needed);
//!                                             # with --host also fetches HEAD / end to end

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use javid::{
    ca_status, choose, detect_client_ip, flags_from_choice, install_ca, normalize_flags,
    parse_resolve_overrides, read_frame, resolve_target, send_spoofed_syn, spoof_label,
    spoof_notes, uninstall_ca, valid_host, write_frame, write_secret_file, Ack, ClientCfg, Hello,
    CLIENT_PROXY, PROTO_VERSION,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Largest request head we accept (request line + headers).
const MAX_HEAD: usize = 128 * 1024;
/// Largest request body we buffer before forwarding.
const MAX_BODY: usize = 512 * 1024 * 1024;
/// How long to wait for the origin's complete response.
const ORIGIN_TIMEOUT: Duration = Duration::from_secs(600);
/// How long to wait for javid-server to accept the TCP connection.
const SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on cached leaf certificates before the cache is reset.
const LEAF_CACHE_MAX: usize = 4096;

#[derive(Parser, Debug)]
#[command(name = "javid-client", about = "Local proxy that relays through javid-server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    #[arg(long, global = true)]
    config: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Interactive initial setup
    Setup,
    /// Start the proxy on 127.0.0.1:1819 (run with sudo)
    Start {
        /// Experimental: inject one raw SYN with the fake source toward the server.
        /// Only works when the server is a lab (private) address; public targets are refused.
        #[arg(long)]
        try_spoof: bool,
        /// Override setup mode: 1 = SNI spoof, 2 = IP spoof, 3 = both
        #[arg(long, value_name = "1|2|3")]
        spoof: Option<u8>,
    },
    /// Test the link to javid-server: reachability, protocol, token, mode, client IP.
    /// With --host, also fetch HEAD / for that host through the server.
    Check {
        #[arg(long)]
        host: Option<String>,
    },
    /// Manage the local CA used to intercept https (protocol=https): check whether it is
    /// installed into the system trust store, install it, or remove it.
    Ca {
        #[command(subcommand)]
        action: CaCmd,
    },
}

#[derive(Subcommand, Debug)]
enum CaCmd {
    /// Show whether the CA from javid-client.json is installed, and where.
    Status,
    /// Install the CA from javid-client.json into the system trust store (run as root).
    Install,
    /// Remove the CA from every trust-store location it may have been installed into
    /// (run as root). The CA stays in javid-client.json; `ca install` puts it back.
    Uninstall,
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config.clone().unwrap_or_else(|| {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("javid-client"));
        exe.with_file_name("javid-client.json")
    })
}

fn load_cfg(path: &Path) -> Result<ClientCfg> {
    serde_json::from_str(&std::fs::read_to_string(path)?)
        .with_context(|| format!("run 'setup' first (missing/invalid {})", path.display()))
}

fn prompt(label: &str, default: Option<&str>) -> Result<String> {
    print!("{}", label);
    if let Some(d) = default {
        print!(" [{}]", d);
    }
    print!(": ");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    let s = s.trim().to_string();
    Ok(if s.is_empty() { default.unwrap_or("").to_string() } else { s })
}

fn ca_params() -> Result<rcgen::CertificateParams> {
    let mut params = rcgen::CertificateParams::new(vec!["javid-local-ca".to_string()])?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Javid Local CA");
    Ok(params)
}

fn generate_ca() -> Result<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let cert = ca_params()?.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn do_setup(path: &PathBuf) -> Result<()> {
    println!("=== javid-client setup ===");
    let server = prompt("server IP or domain", Some("127.0.0.1"))?;
    let local_ip = detect_client_ip(&server)?;
    let public_ip = javid::detect_public_ip().unwrap_or_else(|_| local_ip.clone());
    println!(
        "\n>>> YOUR PUBLIC CLIENT IP: {}\n>>> (local LAN IP: {})\n>>> Enter the PUBLIC IP in 'javid-server setup' on the server.\n",
        public_ip, local_ip
    );

    let spoof = choose(
        "spoof mode:",
        &[
            "SNI spoof (https only)",
            "IP spoof (http or https)",
            "both: IP spoof + SNI spoof (https only)",
        ],
        0,
    )?;
    let (ip_spoof, sni_spoof) = flags_from_choice(spoof as u8 + 1).context("invalid choice")?;
    println!("  -> mode: {}", spoof_label(ip_spoof, sni_spoof));

    let protocol = if sni_spoof {
        println!("  -> protocol: https (required for SNI spoof)");
        "https".to_string()
    } else {
        let idx = choose("protocol:", &["http", "https"], 0)?;
        ["http", "https"][idx].to_string()
    };

    let fake_src_ip = if ip_spoof {
        let ip = prompt("fake public ip source (client spoof IP)", None)?;
        if ip.parse::<std::net::IpAddr>().is_err() {
            bail!("invalid fake source IP: {}", ip);
        }
        ip
    } else {
        String::new()
    };

    let sni = if sni_spoof {
        let s = prompt("SNI (allowed domain, e.g. time.ir)", None)?;
        if s.is_empty() || !valid_host(&s) {
            bail!("SNI must be a valid host name");
        }
        Some(s)
    } else {
        None
    };

    let token = prompt("token", None)?;
    if token.is_empty() {
        bail!("token is required");
    }

    let mode = match choose("forwarding mode:", &["return-via-server", "direct (lab only)"], 0)? {
        0 => "return-via-server".to_string(),
        _ => "direct".to_string(),
    };

    let install = prompt("install CA into system trust store? [y/N]", Some("N"))?
        .to_lowercase()
        .starts_with('y');

    let (ca_cert_pem, ca_key_pem) = if install || protocol == "https" {
        let (cert, key) = generate_ca()?;
        if install {
            println!("\nCA install:");
            for line in install_ca(&cert)? {
                println!("  - {}", line);
            }
        } else {
            println!("\nCA generated but NOT installed; browser will warn on https.");
        }
        (Some(cert), Some(key))
    } else {
        (None, None)
    };

    let cfg = ClientCfg {
        public_ip: public_ip.clone(),
        ip_spoof,
        sni_spoof,
        protocol,
        fake_src_ip,
        sni,
        token,
        server,
        mode,
        proxy_listen: CLIENT_PROXY.to_string(),
        ca_cert_pem,
        ca_key_pem,
    };
    // Holds the token and the CA private key: created 0600.
    write_secret_file(path, &serde_json::to_string_pretty(&cfg)?)?;
    println!("\nSaved config: {}", path.display());
    println!("  server          : {}", cfg.server);
    println!("  public client IP: {}", public_ip);
    println!("  spoof mode      : {}", spoof_label(cfg.ip_spoof, cfg.sni_spoof));
    println!("  protocol        : {}", cfg.protocol);
    if cfg.ip_spoof {
        println!("  fake source IP  : {}", cfg.fake_src_ip);
    }
    if cfg.sni_spoof {
        println!("  SNI             : {}", cfg.sni.clone().unwrap_or_default());
    }
    println!("  mode            : {}", cfg.mode);
    println!("  proxy           : {}", cfg.proxy_listen);
    println!("\nRun 'javid-client check' to test the link, then:");
    println!("Start with: sudo {} start\n", std::env::current_exe()?.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// Local CA and per-host leaf certificates (CA loaded once, leaves cached).
// ---------------------------------------------------------------------------

struct MitmCa {
    ca: Mutex<(rcgen::Certificate, rcgen::KeyPair)>,
    leaves: Mutex<HashMap<String, Arc<rustls::ServerConfig>>>,
}

impl MitmCa {
    fn new(cfg: &ClientCfg) -> Result<Self> {
        let key_pem = cfg
            .ca_key_pem
            .as_deref()
            .context("no CA key in config; run setup with the https protocol")?;
        let key = rcgen::KeyPair::from_pem(key_pem)?;
        let cert = ca_params()?.self_signed(&key)?;
        Ok(Self {
            ca: Mutex::new((cert, key)),
            leaves: Mutex::new(HashMap::new()),
        })
    }

    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>> {
        let hit = self.leaves.lock().unwrap().get(host).cloned();
        if let Some(sc) = hit {
            return Ok(sc);
        }
        let (cert, key) = {
            let guard = self.ca.lock().unwrap();
            let (ca_cert, ca_key) = &*guard;
            let mut params = rcgen::CertificateParams::new(vec![host.to_string()])?;
            params.distinguished_name.push(rcgen::DnType::CommonName, host);
            params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let leaf_key = rcgen::KeyPair::generate()?;
            let leaf = params.signed_by(&leaf_key, ca_cert, ca_key)?;
            (
                CertificateDer::from(leaf.der().to_vec()),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
        };
        let mut sc = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)?;
        sc.alpn_protocols = vec![b"http/1.1".to_vec()];
        let sc = Arc::new(sc);
        let mut leaves = self.leaves.lock().unwrap();
        if leaves.len() >= LEAF_CACHE_MAX {
            leaves.clear();
        }
        leaves.insert(host.to_string(), sc.clone());
        Ok(sc)
    }
}

struct Ctx {
    cfg: ClientCfg,
    mitm: Option<MitmCa>,
}

// ---------------------------------------------------------------------------
// HTTP parsing helpers. Requests are framed exactly, so bodies are never lost.
// ---------------------------------------------------------------------------

/// Read a request head (request line + headers, through the blank line).
/// Returns None when the browser closes before sending anything.
async fn read_head<S: AsyncRead + Unpin>(br: &mut BufReader<S>) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        if br.read_until(b'\n', &mut head).await? == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            bail!("browser closed inside the request head");
        }
        if head.len() > MAX_HEAD {
            bail!("request head too large");
        }
        let blank = head[start..].iter().all(|b| b.is_ascii_whitespace());
        if start > 0 && blank {
            return Ok(Some(head));
        }
    }
}

/// Split a head into its request line and header lines (without CRLF).
fn split_head(head: &[u8]) -> (String, Vec<String>) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("").to_string();
    let headers = lines.take_while(|l| !l.is_empty()).map(str::to_string).collect();
    (first, headers)
}

fn parse_request_line(line: &str) -> Result<(String, String, String)> {
    let mut it = line.split_whitespace();
    let method = it.next().context("empty request line")?;
    let target = it.next().context("request line has no target")?;
    let version = it.next().unwrap_or("HTTP/1.1");
    Ok((method.to_string(), target.to_string(), version.to_string()))
}

/// Case-insensitive header lookup.
fn header_value(headers: &[String], name: &str) -> Option<String> {
    headers.iter().find_map(|h| {
        let (n, v) = h.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// Split "host", "host:port", "[v6]" or "[v6]:port". The host is lowercased and validated.
fn parse_authority(s: &str) -> Result<(String, Option<u16>)> {
    let s = s.trim();
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').context("unclosed '[' in host")?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().context("bad port")?),
            None if after.is_empty() => None,
            None => bail!("unexpected text after IPv6 address"),
        };
        (h.to_string(), port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => {
                (h.to_string(), Some(p.parse::<u16>().context("bad port")?))
            }
            _ => (s.to_string(), None),
        }
    };
    let host = host.to_ascii_lowercase();
    if !valid_host(&host) {
        bail!("invalid host {:?}", host);
    }
    Ok((host, port))
}

/// Work out (host, explicit port, origin-form path) from a non-CONNECT request target.
/// Handles absolute URIs (`http://host:8080/x?y`) and origin-form (`/x`, with a Host header).
fn parse_target(target: &str, host_header: Option<&str>) -> Result<(String, Option<u16>, String)> {
    // get() instead of slicing: a slice could split a multi-byte character and panic.
    let rest = if target.get(..7).map_or(false, |p| p.eq_ignore_ascii_case("http://")) {
        Some(&target[7..])
    } else if target.get(..8).map_or(false, |p| p.eq_ignore_ascii_case("https://")) {
        Some(&target[8..])
    } else {
        None
    };
    if let Some(rest) = rest {
        let cut = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(cut);
        let path = if tail.is_empty() {
            "/".to_string()
        } else if tail.starts_with('?') {
            format!("/{}", tail)
        } else {
            tail.to_string()
        };
        let (host, port) = parse_authority(authority)?;
        return Ok((host, port, path));
    }
    let authority = host_header.context("request has no Host header")?;
    let (host, port) = parse_authority(authority)?;
    Ok((host, port, target.to_string()))
}

/// "host" or "host:port" for the Host header, bracketing IPv6 literals.
fn host_port(host: &str, port: u16, default: u16) -> String {
    let h = if host.contains(':') { format!("[{}]", host) } else { host.to_string() };
    if port == default {
        h
    } else {
        format!("{}:{}", h, port)
    }
}

/// Rebuild the head for the origin: origin-form request line, hop-by-hop headers removed,
/// Host added if missing, and `Connection: close` so the origin ends the response.
fn rewrite_head(method: &str, path: &str, version: &str, headers: &[String], host_line: &str) -> Vec<u8> {
    const HOP_BY_HOP: [&str; 8] = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "upgrade",
        "expect",
    ];
    let mut out = format!("{} {} {}\r\n", method, path, version);
    let mut have_host = false;
    for h in headers {
        let name = h.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }
        if name == "host" {
            have_host = true;
        }
        out.push_str(h);
        out.push_str("\r\n");
    }
    if !have_host {
        out.push_str(&format!("Host: {}\r\n", host_line));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

enum Framing {
    Empty,
    Length(usize),
    Chunked,
}

/// How the request body is delimited (RFC 9112 section 6).
fn framing(headers: &[String]) -> Result<Framing> {
    if header_value(headers, "transfer-encoding")
        .map_or(false, |v| v.to_ascii_lowercase().contains("chunked"))
    {
        return Ok(Framing::Chunked);
    }
    if let Some(cl) = header_value(headers, "content-length") {
        let n: usize = cl
            .parse()
            .with_context(|| format!("bad Content-Length {:?}", cl))?;
        if n > MAX_BODY {
            bail!("request body too large ({} bytes)", n);
        }
        return Ok(Framing::Length(n));
    }
    Ok(Framing::Empty)
}

/// Read the whole request body and return it exactly as sent (chunk framing included,
/// so it can be forwarded unchanged).
async fn read_body<S: AsyncRead + Unpin>(br: &mut BufReader<S>, framing: Framing) -> Result<Vec<u8>> {
    match framing {
        Framing::Empty => Ok(Vec::new()),
        Framing::Length(n) => {
            let mut body = vec![0u8; n];
            br.read_exact(&mut body)
                .await
                .context("browser closed before the request body ended")?;
            Ok(body)
        }
        Framing::Chunked => {
            let mut raw = Vec::new();
            loop {
                let start = raw.len();
                if br.read_until(b'\n', &mut raw).await? == 0 {
                    bail!("browser closed inside a chunked body");
                }
                let line = String::from_utf8_lossy(&raw[start..]).trim().to_string();
                let size_hex = line.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_hex, 16)
                    .with_context(|| format!("bad chunk size line {:?}", line))?;
                if size == 0 {
                    // Trailer section, ends at the first blank line.
                    loop {
                        let s = raw.len();
                        if br.read_until(b'\n', &mut raw).await? == 0 {
                            bail!("browser closed inside chunk trailers");
                        }
                        if raw[s..].iter().all(|b| b.is_ascii_whitespace()) {
                            break;
                        }
                    }
                    return Ok(raw);
                }
                if raw.len() + size > MAX_BODY {
                    bail!("request body too large");
                }
                let mut chunk = vec![0u8; size + 2]; // data plus its CRLF
                br.read_exact(&mut chunk)
                    .await
                    .context("browser closed inside a chunk")?;
                raw.extend_from_slice(&chunk);
            }
        }
    }
}

/// Write a small plain-text HTTP response to the browser. Errors are ignored:
/// the browser may already be gone.
async fn reply<W: AsyncWrite + Unpin>(w: &mut W, status: &str, msg: &str) {
    let body = format!("{}\n", msg);
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = w.write_all(resp.as_bytes()).await;
    let _ = w.flush().await;
}

// ---------------------------------------------------------------------------
// Talking to javid-server.
// ---------------------------------------------------------------------------

fn server_addr(server: &str) -> String {
    if server.rsplit_once(':').map(|(_, p)| p.parse::<u16>().is_ok()).unwrap_or(false) {
        server.to_string()
    } else {
        format!("{}:1234", server)
    }
}

/// Connect to javid-server, send a Hello and read the Ack. On success the returned stream is
/// positioned right after the Ack; on refusal the error carries javid-server's message.
async fn open_session(
    ctx: &Ctx,
    kind: &str,
    host: &str,
    target_ip: &str,
    port: u16,
    tls: bool,
) -> Result<(TcpStream, Ack)> {
    let cfg = &ctx.cfg;
    if !cfg.fake_src_ip.is_empty() && javid::is_lab_ip(target_ip) {
        match send_spoofed_syn(&cfg.fake_src_ip, target_ip, port, false) {
            Ok(_) => eprintln!(
                "[lab] raw SYN with fake src={} -> {}:{}",
                cfg.fake_src_ip, target_ip, port
            ),
            Err(e) => eprintln!("[lab] fake-src probe skipped: {}", e),
        }
    }
    let addr = server_addr(&cfg.server);
    let mut up = tokio::time::timeout(SERVER_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .context("timed out connecting to javid-server")?
        .with_context(|| format!("cannot connect to javid-server {}", addr))?;
    let hello = Hello {
        proto: PROTO_VERSION,
        kind: kind.to_string(),
        token: cfg.token.clone(),
        client_real_ip: cfg.public_ip.clone(),
        spoofed_src_ip: (!cfg.fake_src_ip.is_empty()).then(|| cfg.fake_src_ip.clone()),
        target_ip: target_ip.to_string(),
        target_port: port,
        scheme: if tls { "https" } else { "http" }.to_string(),
        sni: if cfg.sni_spoof { cfg.sni.clone().unwrap_or_default() } else { String::new() },
        host: host.to_string(),
        mode: cfg.mode.clone(),
        ip_spoof: cfg.ip_spoof,
        sni_spoof: cfg.sni_spoof,
        restore_client_src: true,
    };
    write_frame(&mut up, &hello).await?;
    let ack: Ack = read_frame(&mut up).await?;
    if !ack.ok {
        bail!("javid-server refused: {}", ack.message);
    }
    Ok((up, ack))
}

/// Send one complete request through javid-server and return the complete origin response.
async fn relay_request(
    ctx: &Ctx,
    host: &str,
    target_ip: &str,
    port: u16,
    tls: bool,
    request: Vec<u8>,
) -> Result<Vec<u8>> {
    let (mut up, ack) = open_session(ctx, "request", host, target_ip, port, tls).await?;
    up.write_all(&request).await?;
    up.shutdown().await?; // tells javid-server the request is complete
    let mut response = Vec::new();
    let read = tokio::time::timeout(ORIGIN_TIMEOUT, up.read_to_end(&mut response)).await;
    match read {
        Err(_) => eprintln!("[timeout] {}:{} response cut off after {} bytes", host, port, response.len()),
        Ok(Ok(_)) => {}
        // Peers often close without a TLS close_notify; the bytes are still the full response.
        Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Ok(Err(e)) if !response.is_empty() => eprintln!("[warn] {}:{} read ended: {}", host, port, e),
        Ok(Err(e)) => return Err(e.into()),
    }
    if response.is_empty() {
        bail!("origin {}:{} returned no data (javid-server: {})", host, port, ack.message);
    }
    javid::add_up(request.len() as u64);
    javid::add_down(response.len() as u64);
    eprintln!(
        "[{}] {}:{} -> {} bytes (server src {})",
        ctx.cfg.mode,
        host,
        port,
        response.len(),
        ack.effective_src_ip
    );
    if !ack.effective_src_ip.is_empty() {
        println!("EXITIP {}", ack.effective_src_ip);
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// Browser-side handling.
// ---------------------------------------------------------------------------

/// Forward one plain or intercepted request and return the origin's response bytes.
async fn forward<S: AsyncRead + AsyncWrite + Unpin>(
    ctx: &Ctx,
    br: &mut BufReader<S>,
    method: &str,
    target: &str,
    version: &str,
    headers: &[String],
    mitm: Option<(&str, u16)>,
) -> Result<Vec<u8>> {
    let tls = ctx.cfg.protocol == "https";
    let (host, explicit_port, path) = match mitm {
        // Intercepted CONNECT: the host and port come from the CONNECT line.
        Some((h, p)) if target.starts_with('/') => (h.to_string(), Some(p), target.to_string()),
        Some((h, p)) => {
            let (_, _, path) = parse_target(target, None)?;
            (h.to_string(), Some(p), path)
        }
        None => {
            let host_header = header_value(headers, "host");
            parse_target(target, host_header.as_deref())?
        }
    };
    let default_port = if tls { 443 } else { 80 };
    let port = explicit_port.unwrap_or(default_port);

    if header_value(headers, "expect").map_or(false, |v| v.eq_ignore_ascii_case("100-continue")) {
        let w = br.get_mut();
        w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        w.flush().await?;
    }
    let body = read_body(br, framing(headers)?).await?;

    let mut request = rewrite_head(method, &path, version, headers, &host_port(&host, port, default_port));
    request.extend_from_slice(&body);
    let target_ip = resolve_target(&host).await?;
    relay_request(ctx, &host, &target_ip, port, tls, request).await
}

/// Handle one request on a browser-side stream. Every outcome, success or failure, is
/// answered: the browser gets the origin's response or a 502 with the reason.
async fn serve_request<S: AsyncRead + AsyncWrite + Unpin>(
    ctx: &Ctx,
    br: &mut BufReader<S>,
    head: Vec<u8>,
    mitm: Option<(&str, u16)>,
) -> Result<()> {
    let (first, headers) = split_head(&head);
    let (method, target, version) = match parse_request_line(&first) {
        Ok(v) => v,
        Err(e) => {
            reply(br.get_mut(), "400 Bad Request", &format!("{:#}", e)).await;
            return Ok(());
        }
    };
    match forward(ctx, br, &method, &target, &version, &headers, mitm).await {
        Ok(response) => {
            let w = br.get_mut();
            w.write_all(&response).await?;
            w.flush().await?;
        }
        Err(e) => {
            eprintln!("[proxy error] {} {}: {:#}", method, target, e);
            reply(br.get_mut(), "502 Bad Gateway", &format!("javid-client: {:#}", e)).await;
        }
    }
    Ok(())
}

/// Plain CONNECT (protocol http): a raw byte tunnel to host:port through javid-server.
/// The 200 is sent only after javid-server accepts, so failures show up as a 502.
async fn tunnel(ctx: &Ctx, mut br: BufReader<TcpStream>, host: &str, port: u16) -> Result<()> {
    let session = async {
        let ip = resolve_target(host).await?;
        open_session(ctx, "tunnel", host, &ip, port, false).await
    }
    .await;
    let (mut up, _ack) = match session {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[tunnel error] {}:{}: {:#}", host, port, e);
            reply(br.get_mut(), "502 Bad Gateway", &format!("javid-client: {:#}", e)).await;
            return Ok(());
        }
    };
    // Bytes the browser sent right after the CONNECT head must go to the origin too.
    let leftover = br.buffer().to_vec();
    let mut local = br.into_inner();
    local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    local.flush().await?;
    if !leftover.is_empty() {
        up.write_all(&leftover).await?;
    }
    eprintln!("[tunnel] {}:{}", host, port);
    let _ = javid::copy_bidirectional_counted(&mut local, &mut up).await;
    Ok(())
}

/// Intercepted CONNECT (protocol https): present a local-CA certificate for the host, then
/// serve the decrypted request through javid-server.
async fn mitm_connect(ctx: &Ctx, br: BufReader<TcpStream>, host: &str, port: u16) -> Result<()> {
    let mitm = ctx.mitm.as_ref().context("local CA is not loaded")?;
    if !br.buffer().is_empty() {
        bail!("browser sent data before the TLS handshake");
    }
    let server_cfg = mitm.server_config(host)?;
    let mut local = br.into_inner();
    local.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    local.flush().await?;
    let tls = TlsAcceptor::from(server_cfg)
        .accept(local)
        .await
        .context("TLS handshake with the browser failed (is the Javid CA installed?)")?;
    let mut tls_br = BufReader::new(tls);
    let head = match read_head(&mut tls_br).await? {
        Some(h) => h,
        None => return Ok(()),
    };
    serve_request(ctx, &mut tls_br, head, Some((host, port))).await
}

async fn handle_connection(ctx: &Ctx, local: TcpStream) -> Result<()> {
    let mut br = BufReader::new(local);
    let head = match read_head(&mut br).await? {
        Some(h) => h,
        None => return Ok(()),
    };
    let (first, _) = split_head(&head);
    let (method, target, _) = match parse_request_line(&first) {
        Ok(v) => v,
        Err(e) => {
            reply(br.get_mut(), "400 Bad Request", &format!("{:#}", e)).await;
            return Ok(());
        }
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        // CONNECT target is authority-form: host[:port]. The port defaults to 443.
        let (host, port) = match parse_authority(&target) {
            Ok((h, p)) => (h, p.unwrap_or(443)),
            Err(e) => {
                reply(br.get_mut(), "400 Bad Request", &format!("{:#}", e)).await;
                return Ok(());
            }
        };
        if ctx.cfg.protocol == "https" {
            mitm_connect(ctx, br, &host, port).await
        } else {
            tunnel(ctx, br, &host, port).await
        }
    } else {
        serve_request(ctx, &mut br, head, None).await
    }
}

async fn run_proxy(ctx: Ctx) -> Result<()> {
    let listener = TcpListener::bind(&ctx.cfg.proxy_listen)
        .await
        .with_context(|| format!("cannot bind {}", ctx.cfg.proxy_listen))?;
    let detected_ip = detect_client_ip(&ctx.cfg.server).unwrap_or_else(|_| "?".into());
    println!(
        "javid-client proxy on {} (mode={}, protocol={}, SNI={:?}, fake_src={}, forwarding={})",
        ctx.cfg.proxy_listen,
        spoof_label(ctx.cfg.ip_spoof, ctx.cfg.sni_spoof),
        ctx.cfg.protocol,
        ctx.cfg.sni,
        ctx.cfg.fake_src_ip,
        ctx.cfg.mode
    );
    for note in spoof_notes(ctx.cfg.ip_spoof, ctx.cfg.sni_spoof) {
        println!("NOTE: {}", note);
    }
    println!("YOUR PUBLIC CLIENT IP: {}  <- enter this in 'javid-server setup'", ctx.cfg.public_ip);
    println!("(local LAN IP: {})", detected_ip);
    println!("Point your browser / curl to http://{}", ctx.cfg.proxy_listen);
    javid::spawn_stat_printer(Duration::from_secs(1));
    let ctx = Arc::new(ctx);
    loop {
        let (local, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(&ctx, local).await {
                eprintln!("[proxy error] {:#}", e);
            }
        });
    }
}

/// `check`: proves each step of the path and names the step that fails.
async fn run_check(cfg: ClientCfg, host: Option<String>) -> Result<()> {
    println!("javid-client check -> javid-server {}", cfg.server);
    let ctx = Ctx { cfg, mitm: None };
    let (_session, ack) = open_session(&ctx, "check", "", "", 0, false)
        .await
        .context("handshake with javid-server failed")?;
    println!("  [ok] reachable; {}", ack.message);
    if !ack.effective_src_ip.is_empty() {
        println!("EXITIP {}", ack.effective_src_ip);
    }

    if let Some(h) = host {
        let ip = resolve_target(&h)
            .await
            .with_context(|| format!("DNS for {} failed", h))?;
        println!("  [ok] DNS {} -> {}", h, ip);
        let tls = ctx.cfg.protocol == "https";
        let port = if tls { 443 } else { 80 };
        let req = format!(
            "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: javid-check\r\nConnection: close\r\n\r\n",
            h
        )
        .into_bytes();
        let resp = relay_request(&ctx, &h, &ip, port, tls, req)
            .await
            .context("end-to-end request through javid-server failed")?;
        let status = String::from_utf8_lossy(&resp).lines().next().unwrap_or("").to_string();
        println!("  [ok] end to end {}:{} -> {}", h, port, status);
    }
    for note in spoof_notes(ctx.cfg.ip_spoof, ctx.cfg.sni_spoof) {
        println!("  note: {}", note);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("failed to install rustls ring provider"))?;
    let cli = Cli::parse();
    let path = config_path(&cli);
    match cli.cmd {
        Cmd::Setup => do_setup(&path),
        Cmd::Check { host } => {
            let cfg = load_cfg(&path)?;
            run_check(cfg, host).await
        }
        Cmd::Ca { action } => {
            let cfg = load_cfg(&path)?;
            match action {
                CaCmd::Status => {
                    println!(
                        "CA in config ({}): {}",
                        path.display(),
                        if cfg.ca_cert_pem.is_some() { "present" } else { "not generated (protocol is http)" }
                    );
                    println!("System trust store:");
                    for line in ca_status()? {
                        println!("  {}", line);
                    }
                }
                CaCmd::Install => {
                    if unsafe { libc::geteuid() } != 0 {
                        bail!("ca install must run as root: sudo {} ca install", std::env::current_exe()?.display());
                    }
                    let pem = cfg.ca_cert_pem.as_deref().context(
                        "no CA in config; run setup with protocol https (or answer y to install CA) first",
                    )?;
                    println!("Installing CA from {}:", path.display());
                    for line in install_ca(pem)? {
                        println!("  - {}", line);
                    }
                }
                CaCmd::Uninstall => {
                    if unsafe { libc::geteuid() } != 0 {
                        bail!("ca uninstall must run as root: sudo {} ca uninstall", std::env::current_exe()?.display());
                    }
                    println!("Removing CA from the system trust store:");
                    for line in uninstall_ca()? {
                        println!("  - {}", line);
                    }
                    println!("(javid-client.json is unchanged; 'ca install' reinstalls the same CA.)");
                }
            }
            Ok(())
        }
        Cmd::Start { try_spoof, spoof } => {
            if unsafe { libc::geteuid() } != 0 {
                bail!("start must run as root: sudo {} start", std::env::current_exe()?.display());
            }
            let mut cfg = load_cfg(&path)?;
            if let Some(n) = spoof {
                let (ip, sni) = flags_from_choice(n).context("--spoof must be 1 (SNI), 2 (IP) or 3 (both)")?;
                cfg.ip_spoof = ip;
                cfg.sni_spoof = sni;
            }
            let (ip, sni) = normalize_flags(cfg.ip_spoof, cfg.sni_spoof);
            cfg.ip_spoof = ip;
            cfg.sni_spoof = sni;
            if cfg.sni_spoof && cfg.protocol != "https" {
                bail!("SNI spoof requires https; run 'sudo {} setup' again", std::env::current_exe()?.display());
            }
            if cfg.sni_spoof && cfg.sni.is_none() {
                bail!("SNI spoof needs an SNI; run setup again");
            }
            if cfg.ip_spoof && cfg.fake_src_ip.is_empty() {
                bail!("IP spoof needs a fake source IP; run setup again");
            }
            if let Ok(spec) = std::env::var("JAVID_RESOLVE") {
                let overrides = parse_resolve_overrides(&spec)?;
                println!("JAVID_RESOLVE lab override active (DoH skipped for): {:?}", overrides);
            }
            if try_spoof {
                if cfg.fake_src_ip.is_empty() {
                    bail!("--try-spoof needs a fake source IP (IP spoof mode)");
                }
                let (host, port) = parse_authority(&cfg.server)?;
                let ip = resolve_target(&host).await?;
                match send_spoofed_syn(&cfg.fake_src_ip, &ip, port.unwrap_or(1234), false) {
                    Ok(_) => println!("[try-spoof] injected SYN src={} -> {}", cfg.fake_src_ip, ip),
                    Err(e) => println!("[try-spoof] refused/failed: {}", e),
                }
            }
            let mitm = if cfg.protocol == "https" { Some(MitmCa::new(&cfg)?) } else { None };
            run_proxy(Ctx { cfg, mitm }).await
        }
    }
}
