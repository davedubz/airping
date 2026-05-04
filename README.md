# ✦ AirPing

A terminal-based network scanner with a rich, interactive TUI built with [Textual](https://github.com/Textualize/textual) and [nmap](https://nmap.org/).

Discover every device on your network — IPs, hostnames, MAC addresses, hardware vendors, operating systems, open ports, and running services — all in a live-updating terminal interface.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

---

## Features

- **5 scan modes** selectable from an in-app menu
- **Live row updates** — devices appear the moment they're found, details fill in as scanning continues
- **Animated spinner** with phase/progress feedback
- **Device detail popup** — press Enter on any row for full info
- **Auto-detects your current subnet** — works on any network you connect to

---

## Scan Modes

| Mode | Description | Speed |
|---|---|---|
| ⚡ Ping Sweep | Fast ICMP/ARP host discovery only | ~5–15 s |
| 🔬 Deep Scan | Ports / services / OS on already-found hosts | varies |
| ✦ Full Scan | Ping Sweep → Deep Scan *(recommended)* | ~1–3 min |
| 🕵 Isolated Scan | Skips ping (`-Pn`), TCP-probes every IP — finds devices that block ICMP (phones, IoT on guest/isolated WiFi) | ~5–15 min |
| 🎯 Single IP Scan | Full deep scan on one specific IP you enter | ~30–60 s |

---

## Requirements

- Python 3.10+
- [nmap](https://nmap.org/) (system package)
- Python packages: `python-nmap`, `textual`

### Arch / CachyOS

```bash
sudo pacman -S nmap python-textual
yay -S python-nmap
```

### Debian / Ubuntu

```bash
sudo apt install nmap python3-pip
pip install textual python-nmap
```

### Fedora

```bash
sudo dnf install nmap python3-pip
pip install textual python-nmap
```

---

## Usage

```bash
# Recommended — sudo enables OS detection and MAC/vendor info
sudo python3 airping.py

# Without sudo — still works, some info may be limited
python3 airping.py
```

### Keybindings

| Key | Action |
|---|---|
| `R` | Open scan mode menu / rescan |
| `↵ Enter` | Open device detail popup |
| `↑ / ↓` | Navigate device list |
| `Q` | Quit |
| `ESC` | Close modal / cancel |

---

## Notes

- **Sudo is recommended.** Without it, OS fingerprinting and MAC/vendor lookups may not work.
- **Isolated networks** (e.g. hotel WiFi, guest networks, some mobile hotspots) block ICMP between clients. Use **Isolated Scan** mode in these cases.
- **Single IP Scan** is useful for testing or targeting a specific known device.
- Scan times vary depending on network size, device count, and whether you're running as root.

---

## License

MIT — see [LICENSE](LICENSE)
