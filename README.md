<p align="center">
  <img src="assets/readme-banner.svg" alt="Javid" width="720">
</p>

<h3 align="center">A simple, fast, no-hassle tunnel</h3>

<p align="center">
  <img src="https://img.shields.io/badge/privacy-protected-2cb67d?style=for-the-badge" alt="privacy">
  <img src="https://img.shields.io/badge/speed-high-7f5af0?style=for-the-badge" alt="speed">
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-1b1f3b?style=for-the-badge" alt="platforms">
</p>

<p align="center">
  <a href="https://github.com/amith00sain/javid">github.com/amith00sain/javid</a> ·
  author <a href="https://github.com/amith00sain">amith00sain</a> ·
  <a href="https://t.me/amirh00sain">Telegram: @amirh00sain</a>
</p>

---

## What is Javid?

**Javid** is a small tunnel written in pure Rust: a desktop control panel (`javid`, native
egui app — no Electron, no webview) plus two tiny binaries, `javid-client` and
`javid-server`. Instead of complicated configuration, it focuses on simplicity and speed:
connect with one click and get a stable, transparent connection between your computer and
the open internet.

<p align="center">
  <img src="https://img.shields.io/badge/-🔒_Fully_private-141830?style=flat-square" alt="">
  <img src="https://img.shields.io/badge/-⚡_Fast_connection-141830?style=flat-square" alt="">
  <img src="https://img.shields.io/badge/-🌐_Open_access-141830?style=flat-square" alt="">
  <img src="https://img.shields.io/badge/-🎨_Clean_desktop_app-141830?style=flat-square" alt="">
</p>

## Why Javid?

| | |
|---|---|
| 🔒 **Private** | Your traffic stays yours. |
| ⚡ **Fast** | Connect and go — no wasted time. |
| 🌐 **Open** | Any site you want is within reach. |
| 🖥️ **Clean** | A tidy, lightweight desktop app with nothing extra. |
| 🧩 **Simple** | No complicated settings; just turn it on. |

## Get started

### On the server, with one command:

```bash
curl -fsSL https://raw.githubusercontent.com/amith00sain/javid/main/deploy/start.sh | sudo bash
```

This installs `javid-server` to `/usr/local/bin`, sets up a systemd service
(`javid-server.service`, listening on `0.0.0.0:1234`), and installs the `javid` management
menu (reinstall / uninstall / log / status / turn off / turn on / change port).

Config lives in `/etc/javid-server/javid-server.json` — change the default token before
going live.

### On your own computer:

1. Download the latest build from **[Releases](https://github.com/amith00sain/javid/releases)**.
2. Run the app as your normal user — **do not run it with `sudo`** (a root GUI cannot reach
   your X11/Wayland display, and starting the tunnel asks for your password on its own via
   `pkexec`).
3. Open **Settings**, fill in the server address, token and the fields for your spoof mode,
   save, then press **Start tunnel** on the Home tab. 🎉

The desktop app keeps its config in a per-user folder (it may live on a read-only mount,
e.g. an AppImage): `~/.config/javid/javid-client.json` on Linux,
`~/Library/Application Support/Javid/javid-client.json` on macOS, `%APPDATA%\Javid\javid-client.json`
on Windows. `javid-client` is bundled next to the app in the AppImage and `.deb`.

### Command line

```bash
javid-server setup            # interactive server setup (saves javid-server.json)
javid-client setup            # interactive client setup (saves javid-client.json)
javid-client check            # handshake test against the server
sudo javid-client start       # local proxy on 127.0.0.1:1819 + CA-signed HTTPS
```

See [`core/README.md`](core/README.md) for the protocol details, spoof modes and honest
notes on what SNI/IP spoof can and cannot do.

## How it works

- The client → server link is plain TCP: a length-prefixed JSON `Hello` (protocol version,
  token, target host/port, spoof flags) followed by raw bytes in both directions.
- The client runs a local HTTP/CONNECT proxy on `127.0.0.1:1819` and signs HTTPS
  certificates with a local CA (managed with `javid-client ca status|install|uninstall`).
- `javid-server` can spoof SNI (and, on lab networks, source IPs) as configured.

## Build

```bash
cargo build --release          # workspace: core (javid-client, javid-server) + javid-gui (javid)
```

Linux build dependencies (for the egui desktop app):
`libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libssl-dev`.

GitHub Actions — [`.github/workflows/build.yml`](.github/workflows/build.yml):

- Push a `v*` tag → builds everything and publishes a GitHub Release.
- **Actions → build → Run workflow** → `release` checkbox chooses whether a release is
  published (`false` = build only, files appear under the run's Artifacts; `true` = also
  publish a release, with the `tag` you provide).

Artifacts: `Javid-x86_64.AppImage`, `.deb` (Linux), `Javid.exe` (Windows),
`javid-server-linux-x86_64`, `javid-client-linux-x86_64`, `javid-server-linux-aarch64`,
`javid-client-linux-aarch64`.

## Contributing

Have an idea or a suggestion? Open an issue or a pull request — contributions are welcome.

## License

Built with care for a free internet. 💚

<p align="center">
  <sub>Made with 💚 for a free internet</sub>
</p>
