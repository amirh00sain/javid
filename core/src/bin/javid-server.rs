//! javid-server: setup + start, authenticated origin forwarder.
//!
//!   sudo ./javid-server setup   # interactive: client's real IP, spoof mode, token (0600 config)
//!   sudo ./javid-server start   # listens on 0.0.0.0:1234

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use javid::{
    choose, flags_from_choice, is_lab_ip, normalize_flags, read_frame, send_spoofed_syn,
    spoof_label, spoof_notes, valid_host, write_frame, write_secret_file, Ack, Hello, ServerCfg,
    PROTO_VERSION, SERVER_LISTEN,
};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const ORIGIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ORIGIN_IO_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Parser, Debug)]
#[command(name = "javid-server", about = "Authenticated origin forwarder with initial setup")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Config file path (default: next to the binary)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Interactive initial setup: client's real IP, spoof mode, issues a token
    Setup,
    /// Start the server (run with sudo)
    Start {
        /// Override setup mode: 1 = SNI spoof, 2 = IP spoof, 3 = both
        #[arg(long, value_name = "1|2|3")]
        spoof: Option<u8>,
        /// In SNI-spoof mode: replace the client's fake SNI with the real HTTP Host
        #[arg(long, conflicts_with = "sni_keep")]
        sni_from_host: bool,
        /// In SNI-spoof mode: keep the client's fake SNI
        #[arg(long)]
        sni_keep: bool,
        /// Override the listen address from the config file (e.g. for `javid` -> change port).
        #[arg(long)]
        listen: Option<String>,
    },
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config.clone().unwrap_or_else(|| {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("javid-server"));
        exe.with_file_name("javid-server.json")
    })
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn roots() -> Arc<rustls::RootCertStore> {
    let mut r = rustls::RootCertStore::empty();
    r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(r)
}

/// Verifies the origin cert chain against public roots, checking the hostname against
/// the real HTTP Host instead of the spoofed SNI.
#[derive(Debug)]
struct HostVerifier {
    expected: ServerName<'static>,
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl ServerCertVerifier for HostVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        self.inner.verify_server_cert(end_entity, intermediates, &self.expected, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn tls_config(host: &str) -> Result<Arc<ClientConfig>> {
    let expected = ServerName::try_from(host.to_string())
        .map_err(|e| anyhow!("invalid Host for cert check: {}", e))?;
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(HostVerifier {
            expected,
            inner: rustls::client::WebPkiServerVerifier::builder(roots()).build()?,
        }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn do_setup(path: &PathBuf) -> Result<()> {
    println!("=== javid-server setup ===");
    let real_client_ip = prompt("real client PUBLIC IP (copy from 'javid-client setup')", None)?;
    if real_client_ip.parse::<IpAddr>().is_err() {
        bail!("invalid IP address: {}", real_client_ip);
    }
    let outbound = prompt("outbound source IP (empty = auto)", Some(""))?;
    let outbound_ip = if outbound.is_empty() { None } else { Some(outbound) };

    let spoof = choose(
        "spoof mode (must match the client):",
        &["SNI spoof", "IP spoof", "both: IP spoof + SNI spoof"],
        0,
    )?;
    let (ip_spoof, sni_spoof) = flags_from_choice(spoof as u8 + 1).context("invalid choice")?;
    println!("  -> mode: {}", spoof_label(ip_spoof, sni_spoof));

    let server_spoof_ip = if ip_spoof {
        let s = prompt("server spoof source IP (source for replies to client)", Some(""))?;
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    };

    let sni_from_host = if sni_spoof {
        choose(
            "SNI: replace the client's fake SNI with the real Host, or keep it?",
            &["replace with real Host", "keep client's fake SNI"],
            0,
        )? == 0
    } else {
        true
    };

    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();

    let cfg = ServerCfg {
        listen: SERVER_LISTEN.to_string(),
        real_client_ip: real_client_ip.clone(),
        token: token.clone(),
        mode: "return-via-server".to_string(),
        outbound_ip,
        allow_direct: false,
        direct_reply: false,
        ip_spoof,
        sni_spoof,
        sni_from_host,
        server_spoof_ip,
    };
    // Holds the token: created 0600 so other local users cannot read it.
    write_secret_file(path, &serde_json::to_string_pretty(&cfg)?)?;
    println!("\nSaved config: {}", path.display());
    println!("  listen          : {}", cfg.listen);
    println!("  real client IP  : {}", real_client_ip);
    println!("  token           : {}", token);
    println!("  spoof mode      : {}", spoof_label(cfg.ip_spoof, cfg.sni_spoof));
    if cfg.sni_spoof {
        println!(
            "  SNI policy      : {}",
            if cfg.sni_from_host { "replace fake SNI with real Host" } else { "keep client's fake SNI" }
        );
    }
    if cfg.ip_spoof {
        println!("  server spoof IP : {:?}", cfg.server_spoof_ip);
    }
    println!("\nIMPORTANT: client and server must choose the SAME spoof mode (1/2/3) to connect.");
    println!("Start with: sudo {} start\n", std::env::current_exe()?.display());
    Ok(())
}

/// Origin connection. Plain TCP, or TLS for https sessions.
enum Origin {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Origin {
    /// Send the request and read the origin's response until it closes.
    async fn request(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        match self {
            Origin::Plain(s) => roundtrip(s, req).await,
            Origin::Tls(s) => roundtrip(s.as_mut(), req).await,
        }
    }
}

async fn roundtrip<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: &[u8]) -> Result<Vec<u8>> {
    s.write_all(req).await?;
    s.flush().await?;
    let mut response = Vec::new();
    let res = tokio::time::timeout(ORIGIN_IO_TIMEOUT, s.read_to_end(&mut response)).await;
    match res {
        Err(_) => eprintln!("[origin] timed out after {} bytes", response.len()),
        Ok(Ok(_)) => {}
        // TLS peers often close without close_notify; the response is still complete.
        Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        Ok(Err(e)) if !response.is_empty() => eprintln!("[origin] read ended early: {}", e),
        Ok(Err(e)) => return Err(e.into()),
    }
    Ok(response)
}

/// Check everything about a Hello before any origin is contacted. Returns the SNI to use
/// for the origin handshake (empty for "check" sessions).
fn check_hello(hello: &Hello, cfg: &ServerCfg, peer: &str) -> Result<String> {
    if hello.proto != PROTO_VERSION {
        bail!(
            "protocol version mismatch: client {} server {} (rebuild both sides)",
            hello.proto,
            PROTO_VERSION
        );
    }
    if !constant_time_eq(hello.token.as_bytes(), cfg.token.as_bytes()) {
        bail!("invalid token");
    }
    let (c_ip, c_sni) = normalize_flags(hello.ip_spoof, hello.sni_spoof);
    let (s_ip, s_sni) = normalize_flags(cfg.ip_spoof, cfg.sni_spoof);
    if (c_ip, c_sni) != (s_ip, s_sni) {
        bail!(
            "mode mismatch: client mode={} but server mode={} (both sides must choose the same spoof mode)",
            spoof_label(c_ip, c_sni),
            spoof_label(s_ip, s_sni)
        );
    }
    let declared_ok = hello.client_real_ip == cfg.real_client_ip;
    if !declared_ok && peer != cfg.real_client_ip {
        bail!(
            "client IP mismatch: configured {} but got declared={} peer={}",
            cfg.real_client_ip,
            hello.client_real_ip,
            peer
        );
    }
    match hello.kind.as_str() {
        "check" => return Ok(String::new()),
        "request" | "tunnel" => {}
        other => bail!("unknown session kind {:?}", other),
    }
    if hello.mode == "direct" && !cfg.allow_direct {
        bail!("direct mode is disabled on this server");
    }
    if hello.mode != "return-via-server" && hello.mode != "direct" {
        bail!("unknown mode {:?}", hello.mode);
    }
    if !matches!(hello.scheme.as_str(), "http" | "https") {
        bail!("unknown scheme {:?}", hello.scheme);
    }
    if hello.kind == "tunnel" && hello.scheme != "http" {
        bail!("tunnel sessions are plain TCP only");
    }
    if hello.host.is_empty() || !valid_host(&hello.host) {
        bail!("invalid host {:?}", hello.host);
    }
    if hello.target_port == 0 {
        bail!("target port 0 is not valid");
    }
    hello
        .target_ip
        .parse::<IpAddr>()
        .map_err(|_| anyhow!("invalid target_ip {:?}", hello.target_ip))?;
    // SNI spoof: the fake SNI is replaced with the real Host, or kept.
    // Otherwise the origin gets its real hostname.
    Ok(if !cfg.sni_spoof || cfg.sni_from_host || hello.sni.is_empty() {
        hello.host.clone()
    } else {
        hello.sni.clone()
    })
}

/// Connect to the origin (and finish the TLS handshake for https). Returns the origin
/// and the local source IP used.
async fn connect_origin(hello: &Hello, cfg: &ServerCfg, sni: &str) -> Result<(Origin, String)> {
    let target = SocketAddr::new(hello.target_ip.parse::<IpAddr>()?, hello.target_port);
    let outbound = cfg.outbound_ip.clone();
    let connect = async move {
        match outbound {
            Some(ip) => {
                let local: IpAddr = ip.parse().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid outbound_ip: {}", e))
                })?;
                let sock = if target.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
                sock.bind(SocketAddr::new(local, 0))?;
                sock.connect(target).await
            }
            None => TcpStream::connect(target).await,
        }
    };
    let tcp = tokio::time::timeout(ORIGIN_CONNECT_TIMEOUT, connect)
        .await
        .context("connect timed out")?
        .context("connect failed")?;
    let local_ip = tcp.local_addr()?.ip().to_string();

    if hello.scheme == "https" {
        let name = ServerName::try_from(sni.to_string())
            .map_err(|e| anyhow!("invalid SNI {:?}: {}", sni, e))?;
        let connector = TlsConnector::from(tls_config(&hello.host)?);
        let tls = tokio::time::timeout(ORIGIN_CONNECT_TIMEOUT, connector.connect(name, tcp))
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake with origin failed")?;
        Ok((Origin::Tls(Box::new(tls)), local_ip))
    } else {
        Ok((Origin::Plain(tcp), local_ip))
    }
}

/// Send a refusal (ok=false) with the reason, so the client can show it.
async fn refuse(stream: &mut TcpStream, ack: &mut Ack, msg: String) -> Result<()> {
    eprintln!("[refused] {}", msg);
    ack.ok = false;
    ack.message = msg;
    write_frame(stream, ack).await?;
    Ok(())
}

async fn handle_client(mut stream: TcpStream, cfg: &ServerCfg, server_public_ip: &str) -> Result<()> {
    let peer = stream.peer_addr()?.ip().to_string();
    let hello: Hello = read_frame(&mut stream).await?;
    let mut ack = Ack {
        ok: false,
        message: String::new(),
        effective_src_ip: String::new(),
        origin_sni: hello.sni.clone(),
        mode: hello.mode.clone(),
        restored_client_src: hello.client_real_ip.clone(),
        ip_spoof: hello.ip_spoof,
    };

    let sni = match check_hello(&hello, cfg, &peer) {
        Ok(s) => s,
        Err(e) => return refuse(&mut stream, &mut ack, format!("{:#}", e)).await,
    };

    if hello.kind == "check" {
        ack.ok = true;
        ack.message = format!(
            "server protocol {}, token accepted, mode {}, server sees client IP {}, server public source {}",
            PROTO_VERSION,
            spoof_label(cfg.ip_spoof, cfg.sni_spoof),
            peer,
            server_public_ip
        );
        write_frame(&mut stream, &ack).await?;
        return Ok(());
    }

    eprintln!(
        "[{}] {} -> {}:{} scheme={} SNI={} Host={} fake_src={:?}",
        hello.kind, peer, hello.target_ip, hello.target_port, hello.scheme, sni, hello.host,
        hello.spoofed_src_ip
    );

    if hello.mode == "direct" {
        // Lab-only probe. It sends one spoofed SYN and returns no HTTP response.
        let result = if !is_lab_ip(&hello.target_ip) {
            Err("direct mode is restricted to private/lab destinations".to_string())
        } else {
            send_spoofed_syn(&cfg.real_client_ip, &hello.target_ip, hello.target_port, false)
                .map(|_| ())
                .map_err(|e| format!("direct probe failed: {}", e))
        };
        let msg = match result {
            Ok(()) => "direct mode only sends a lab SYN probe and returns no HTTP response; use return-via-server"
                .to_string(),
            Err(e) => e,
        };
        return refuse(&mut stream, &mut ack, msg).await;
    }

    let (mut origin, local_ip) = match connect_origin(&hello, cfg, &sni).await {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("origin {}:{} unreachable: {:#}", hello.target_ip, hello.target_port, e);
            return refuse(&mut stream, &mut ack, msg).await;
        }
    };

    // Ack only after the origin is connected (and TLS is up), so the client knows to proceed.
    ack.ok = true;
    ack.effective_src_ip = local_ip.clone();
    ack.origin_sni = sni.clone();
    ack.message = format!(
        "origin {}:{} reached from source {} (SNI={}, Host={}); server public source {}",
        hello.target_ip, hello.target_port, local_ip, sni, hello.host, server_public_ip
    );
    write_frame(&mut stream, &ack).await?;

    if hello.kind == "tunnel" {
        if let Origin::Plain(tcp) = &mut origin {
            let _ = javid::copy_bidirectional_counted(&mut stream, tcp).await;
        }
        return Ok(());
    }

    // Request session: the client writes the whole request, then half-closes.
    let mut request = Vec::new();
    stream.read_to_end(&mut request).await?;
    if request.is_empty() {
        bail!("empty request from client {}", peer);
    }
    javid::add_up(request.len() as u64);
    let response = match origin.request(&request).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[origin error] {:#}", e);
            Vec::new()
        }
    };
    javid::add_down(response.len() as u64);
    eprintln!("[done] {} bytes back to {}", response.len(), peer);
    stream.write_all(&response).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow!("failed to install rustls ring provider"))?;
    let cli = Cli::parse();
    let path = config_path(&cli);
    match cli.cmd {
        Cmd::Setup => do_setup(&path),
        Cmd::Start { spoof, sni_from_host, sni_keep, listen } => {
            if unsafe { libc::geteuid() } != 0 {
                bail!("start must run as root: sudo {} start", std::env::current_exe()?.display());
            }
            let mut cfg: ServerCfg = serde_json::from_str(&std::fs::read_to_string(&path)?)
                .with_context(|| format!("run 'setup' first (missing/invalid {})", path.display()))?;
            if let Some(n) = spoof {
                let (ip, sni) = flags_from_choice(n).context("--spoof must be 1 (SNI), 2 (IP) or 3 (both)")?;
                cfg.ip_spoof = ip;
                cfg.sni_spoof = sni;
            }
            let (ip, sni) = normalize_flags(cfg.ip_spoof, cfg.sni_spoof);
            cfg.ip_spoof = ip;
            cfg.sni_spoof = sni;
            if sni_from_host {
                cfg.sni_from_host = true;
            }
            if sni_keep {
                cfg.sni_from_host = false;
            }
            if let Some(addr) = listen {
                cfg.listen = addr;
            }
            if cfg.direct_reply {
                println!("NOTE: direct_reply in the config is ignored; responses always return over the TCP connection.");
            }
            for note in spoof_notes(cfg.ip_spoof, cfg.sni_spoof) {
                println!("NOTE: {}", note);
            }
            let server_public_ip = javid::detect_public_ip().unwrap_or_else(|_| "unknown (local IP used)".into());
            let listener = TcpListener::bind(&cfg.listen).await?;
            println!(
                "javid-server started on {} (mode={}, protocol={}, client public IP={}, server public source={})",
                cfg.listen,
                spoof_label(cfg.ip_spoof, cfg.sni_spoof),
                PROTO_VERSION,
                cfg.real_client_ip,
                server_public_ip
            );
            javid::spawn_stat_printer(Duration::from_secs(30));
            let cfg = Arc::new(cfg);
            let server_public_ip = Arc::new(server_public_ip);
            loop {
                let (stream, _) = listener.accept().await?;
                let cfg = cfg.clone();
                let server_public_ip = server_public_ip.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, &cfg, &server_public_ip).await {
                        eprintln!("[session error] {:#}", e);
                    }
                });
            }
        }
    }
}
