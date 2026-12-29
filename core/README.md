# javid-client / javid-server

Rust proxy pair with initial interactive setup, token auth, SNI rewriting
(domain-fronting style), and an optional mutual IP-spoof mode.

## Build
```
cargo build --release --offline
```
Binaries: `javid-client`, `javid-server` (copied next to the sources as well).

## Testing the link
```
./javid-client check                    # handshake only: reachability, token, protocol version
./javid-client check --host example.com # also fetches HEAD / for that host through javid-server
```
`check` needs no root and does not touch the proxy port. Use it after `setup`, before
`start`, and whenever something looks wrong.

## CA menu (protocol=https)
`setup` can install the local CA into the system trust store right away (the `[y/N]`
prompt), or just generate it and leave installing for later. Manage it any time with:
```
./javid-client ca status     # is it installed, and where (no root needed)
sudo ./javid-client ca install    # install the CA from javid-client.json
sudo ./javid-client ca uninstall  # remove it from every trust-store location it was put in
```
`uninstall` only touches the system trust store; it never edits `javid-client.json`, so
`ca install` puts the same CA right back. Installing again (after `setup` or after a
previous `ca install`) replaces any older Javid CA already in the store instead of adding a
second one.

## Lab-only DNS override
Set `JAVID_RESOLVE` on `javid-client start` (or `check`) to skip DoH for chosen hosts, e.g. when
testing against a local origin that has no public DNS entry:
```
JAVID_RESOLVE="site.test=127.0.0.1,other.test=10.0.0.2" sudo ./javid-client start
```
Each entry is `host=ip`; the host must be a DNS name (not an IP) and the address must parse.
Real DoH lookups for every other host are unaffected and are now cached per the record's TTL
(30s-1h), instead of a fresh lookup on every request.

## Current limits (read before relying on spoofing)
- **IP spoof** only ever puts the fake source on the wire toward a private/lab destination;
  toward a public site the server always substitutes its own real public source, because a
  spoofed public source cannot complete a TCP handshake on the internet. It changes nothing
  about public-internet traffic unless you have a lab network whose routers accept spoofed
  sources.
- **SNI spoof** travels inside the client→server Hello frame, not inside a TLS ClientHello,
  so nothing on the network between your client and your javid-server ever sees the fake SNI.
  With the default `sni_from_host=true` the server replaces it with the real Host before
  talking to the origin, so the fake value reaches no network at all. It does not hide the
  real hostname from anything on the client's own side.
- The client↔server link is **plain TCP**: the token and the target host travel in the clear
  on that hop. Run it only over a link you trust (localhost, a VPN, an SSH tunnel, etc.).
Both binaries print these notes at `start`, and `check` repeats them.

## Spoof modes (chosen by number)
| # | Mode | Protocol | Setup asks for |
|---|------|----------|----------------|
| 1 | SNI spoof | **https only** | SNI domain (e.g. `time.ir`), token, forwarding mode |
| 2 | IP spoof | http **or** https (numbered) | fake public IP source, token, forwarding mode |
| 3 | both (IP + SNI) | **https only** | fake public IP source + SNI domain, token, forwarding mode |

Server setup asks only what its mode needs: the server spoof source IP (modes 2/3) and
replace-vs-keep fake SNI (modes 1/3). Client and server must pick the **same** mode number.

## First-time setup (interactive)

Server:
```
sudo ./javid-server setup
```
1. real client PUBLIC IP (printed by `javid-client setup`)
2. outbound source IP (empty = auto)
3. spoof mode: `1) SNI spoof  2) IP spoof  3) both`
4. modes 2/3: server spoof source IP
5. modes 1/3: SNI `1) replace with real Host  2) keep client's fake SNI`

Client:
```
sudo ./javid-client setup
```
1. server IP or domain (prints your public client IP)
2. spoof mode: `1) SNI spoof (https)  2) IP spoof  3) both (https)`
3. protocol (only for mode 2): `1) http  2) https`
4. modes 2/3: fake public IP source
5. modes 1/3: SNI domain
6. token
7. forwarding mode: `1) return-via-server  2) direct (lab only)`
8. install CA? `[y/N]`

Saves `javid-server.json` / `javid-client.json`. Every choice is a number; a wrong number is re-asked.

## Start (always with `start`, as root)
```
sudo ./javid-server start
sudo ./javid-client start
```
Runtime overrides (toggle without re-running setup):
```
sudo ./javid-server start --spoof 1|2|3          # 1 SNI, 2 IP, 3 both
sudo ./javid-server start --sni-from-host | --sni-keep
sudo ./javid-client start --spoof 1|2|3
```
`javid-client` opens the proxy on **127.0.0.1:1819**. Point a browser or curl at it:

```
curl -x http://127.0.0.1:1819 https://www.youtube.com/
curl -x http://127.0.0.1:1819 http://www.youtube.com/   # only works in mode 2 (IP spoof, http)
```
Both plain HTTP proxy requests and HTTPS `CONNECT` (with local CA-signed certs) work.
Origin IPs are resolved via DoH (`https://8.8.8.8/resolve`) to bypass the local DNS sinkhole.

## SNI-spoof mode (`ip_spoof=false`)
- Client sends the configured fake SNI (e.g. `time.ir`) in `Hello.sni` and the real
  domain as `Hello.host` (derived from the request/`Host` header).
- Server default `sni_from_host=true` (`--sni-from-host` / setup `replace`): replaces the
  fake SNI with the real `Host` before the TLS handshake to the origin — this is the
  working configuration (e.g. `www.youtube.com` runs at its IP with `SNI=www.youtube.com`
  from the AWS server, bypassing local DPI).
- `sni_from_host=false` (`--sni-keep` / setup `keep`): sends the client's fake SNI as-is
  to the real destination IP (origin usually rejects or serves the wrong cert).

## IP-spoof mode (`ip_spoof=true`)
- Both setups accept the spoof IPs and both `start` commands log `ip_spoof=true`.
- Actual raw-packet delivery requires an upstream/VPS that allows source-IP spoofing
  (this network and AWS drop spoofed public sources); the protocol/Hello/Ack fields and
  `send_raw_reply` path are in place for such a setup.

## Public source IP
- All client/server identity uses the **public** IP (currently `69.194.120.121`), not the LAN IP;
  the origin sees the server's real public source IP (NAT translates the local socket IP).
- The configured `fake public ip source` (e.g. `10.10.98.1` / `95.156.237.20`) is sent in the Hello and
  replaced by the server with the **real public source IP** before contacting the origin.
- A raw TCP SYN carrying that spoofed source is **never injected toward a public target**
  (a spoofed source cannot complete a TCP handshake on the Internet and would attribute
  traffic to a third party). It is only permitted toward private/lab ranges
  (`10/8`, `172.16/12`, `192.168/16`, `127/8`); `direct` mode additionally requires
  `allow_direct: true` in `javid-server.json`, and even then it only fires a lab SYN probe —
  it returns no HTTP response, so `return-via-server` is the only mode that works for
  normal browsing.

## Changelog (bug-fix pass)
- CONNECT tunnels (plain `http` protocol) now stream real bytes both ways end to end;
  the server no longer writes its Ack frame into the tunnel.
- CONNECT without a `Host` header works; the port comes from the CONNECT authority
  (`host:port`), defaulting to 443 only when none is given.
- Absolute-URI ports are honored (`http://host:8080/` now reaches port 8080, not 80).
- Request bodies (Content-Length and chunked, including trailers) are read in full and
  forwarded; large uploads and POSTs no longer get silently truncated.
- Absolute-form request lines are rewritten to origin-form before reaching the origin.
- A failure anywhere after the Hello (origin unreachable, TLS handshake failure, timeout)
  now returns a `502 Bad Gateway` with the reason, instead of closing silently.
- Config files holding secrets (`javid-server.json`'s token, `javid-client.json`'s token and CA
  key) are written 0600 from the start, and tightened on top of an existing looser file.
- The raw-packet `direct_reply` path is removed from the response path: the client only
  ever reads the response over TCP, so a reply delivered any other way could never arrive.
  The config flag is read for backward compatibility and ignored with a start-up notice.
- The DoH hostname is validated (`valid_host`) before it goes into a URL, closing off
  injection through a crafted Host header or CONNECT target.
- DoH answers are cached per their DNS TTL, and the client's per-host TLS leaf certificates
  are cached and reused instead of being regenerated on every request.
- New `javid-client check [--host H]`: tests the handshake with javid-server (protocol version,
  token, mode) without starting the proxy, and optionally does one real end-to-end fetch.
- New `JAVID_RESOLVE` lab override for pointing chosen hostnames at a local IP without DNS.
- Clearer start-up warnings on what IP spoof and SNI spoof can and cannot do on a real
  network, repeated by `check`.
- New `javid-client ca status|install|uninstall`: inspect, install or remove the local CA from
  the system trust store independently of `setup`, without generating a new CA each time.
