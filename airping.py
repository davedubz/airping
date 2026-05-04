#!/usr/bin/env python3
"""
airping — Network device scanner with a fancy Textual TUI.
Run with: sudo python3 airping.py   (sudo needed for OS detection & MAC info)

Scan modes
──────────
  Ping Sweep    : fast ICMP/ARP sweep, finds live hosts in seconds
  Deep Scan     : service / port / OS on already-discovered hosts
  Full Scan     : Ping Sweep → Deep Scan  (recommended)
  Isolated Scan : skips ping (-Pn), TCP-probes every IP;
                  finds devices that block ICMP (phones on isolated WiFi)
  Single IP     : full deep scan on one specific IP you enter
"""

import os
import re
import socket
import subprocess
import threading
from datetime import datetime

import nmap
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, Static

SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

PORTS = (
    "21-23,25,53,80,110,135,139,143,443,445,"
    "515,548,631,3000,3306,3389,5000,5900,7000,"
    "8080,8443,9100,62078"
)

ISOLATED_PORTS = "22,80,443,445,8080,5000,7000,62078,3389,5900"


# ─── Helpers ─────────────────────────────────────────────────────────────────

def get_local_subnet() -> str:
    try:
        out = subprocess.check_output(["ip", "route"], text=True)
        for line in out.splitlines():
            parts = line.split()
            if parts and "/" in parts[0]:
                first = int(parts[0].split(".")[0])
                if first in (10, 172, 192):
                    return parts[0]
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ".".join(ip.split(".")[:3]) + ".0/24"
    except Exception:
        return "192.168.1.0/24"


def is_valid_ip(value: str) -> bool:
    pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if not re.match(pattern, value):
        return False
    return all(0 <= int(o) <= 255 for o in value.split("."))


def empty_device(ip: str) -> dict:
    return {
        "ip": ip,
        "hostname": "…",
        "mac": "…",
        "vendor": "…",
        "os": "…",
        "status": "up",
        "ports": "scanning…",
        "service_list": [],
        "last_seen": datetime.now().strftime("%H:%M:%S"),
    }


def parse_host(nm: nmap.PortScanner, host: str) -> dict:
    info = nm[host]
    hostname = info.hostname() or "Unknown"
    mac = info.get("addresses", {}).get("mac", "N/A")
    vendor = info.get("vendor", {}).get(mac, "N/A") if mac != "N/A" else "N/A"

    os_name = "N/A"
    if info.get("osmatch"):
        best = info["osmatch"][0]
        acc = best.get("accuracy", "")
        os_name = best.get("name", "N/A")
        if acc:
            os_name = f"{os_name} ({acc}%)"

    open_ports: list[str] = []
    service_list: list[str] = []
    for proto in info.all_protocols():
        for port in sorted(info[proto].keys()):
            p = info[proto][port]
            if p["state"] == "open":
                open_ports.append(str(port))
                label = (
                    f"{port}/{proto}  {p.get('name', '')}  "
                    f"{p.get('product', '')} {p.get('version', '')}".strip()
                )
                service_list.append(label)

    return {
        "ip": host,
        "hostname": hostname,
        "mac": mac,
        "vendor": vendor,
        "os": os_name,
        "status": info.state(),
        "ports": ", ".join(open_ports) or "None",
        "service_list": service_list,
        "last_seen": datetime.now().strftime("%H:%M:%S"),
    }


# ─── Scan Mode Picker ─────────────────────────────────────────────────────────

SCAN_MODES = [
    ("ping",     "⚡  Ping Sweep",              "Fast ICMP/ARP host discovery  (~5–15 s)"),
    ("deep",     "🔬  Deep Scan",               "Ports / services / OS on already-found hosts"),
    ("full",     "✦   Full Scan  [recommended]", "Ping Sweep → Deep Scan  (~1–3 min)"),
    ("isolated", "🕵   Isolated Network Scan",   "Skip ping, TCP-probe every IP  (~5–15 min)\n"
                                                  "  Finds devices blocking ICMP — phones on guest WiFi"),
    ("single",   "🎯  Single IP Scan",           "Deep scan one specific IP address"),
]


class ScanModeModal(ModalScreen):
    BINDINGS = [Binding("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="mode-box"):
            yield Static("[bold white]  Select Scan Mode  [/]", id="mode-title")
            for key, label, desc in SCAN_MODES:
                with Vertical(classes="mode-row"):
                    yield Button(label, id=f"mode-{key}", classes="mode-btn")
                    yield Static(f"  [dim]{desc}[/]", classes="mode-desc")
            yield Static("[dim]  ESC to cancel[/]", id="mode-cancel-hint")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id.removeprefix("mode-"))


# ─── Single IP Input Modal ────────────────────────────────────────────────────

class SingleIPModal(ModalScreen):
    BINDINGS = [Binding("escape", "dismiss", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(id="ip-box"):
            yield Static("[bold white]  Enter Target IP Address  [/]", id="ip-title")
            yield Static(
                "[dim]  Enter a single IPv4 address to deep-scan, e.g. [bold]192.168.1.50[/][/]",
                id="ip-hint",
            )
            yield Input(placeholder="e.g. 192.168.1.50", id="ip-input")
            yield Static("", id="ip-error")
            with Horizontal(id="ip-buttons"):
                yield Button("Scan", variant="success", id="ip-scan-btn")
                yield Button("Cancel", variant="default", id="ip-cancel-btn")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "ip-cancel-btn":
            self.dismiss(None)
        elif event.button.id == "ip-scan-btn":
            self._submit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def _submit(self) -> None:
        value = self.query_one(Input).value.strip()
        if is_valid_ip(value):
            self.dismiss(value)
        else:
            self.query_one("#ip-error", Static).update(
                "[red]  ✗  Invalid IP address — use format 1.2.3.4[/]"
            )


# ─── Device Detail Modal ──────────────────────────────────────────────────────

class DeviceDetail(ModalScreen):
    BINDINGS = [Binding("escape", "dismiss", "Close"), Binding("q", "dismiss", "Close")]

    def __init__(self, device: dict) -> None:
        super().__init__()
        self.device = device

    def compose(self) -> ComposeResult:
        d = self.device
        lines = [
            f"[bold cyan]IP Address :[/]  {d.get('ip', 'N/A')}",
            f"[bold cyan]Hostname   :[/]  {d.get('hostname', 'N/A')}",
            f"[bold cyan]MAC Address:[/]  {d.get('mac', 'N/A')}",
            f"[bold cyan]Vendor     :[/]  {d.get('vendor', 'N/A')}",
            f"[bold cyan]OS         :[/]  {d.get('os', 'N/A')}",
            f"[bold cyan]Status     :[/]  {d.get('status', 'N/A')}",
            "",
            f"[bold cyan]Open Ports :[/]  {d.get('ports', 'None')}",
            "",
            "[bold cyan]Services   :[/]",
        ]
        for svc in d.get("service_list", []):
            lines.append(f"  [dim]•[/] {svc}")
        if not d.get("service_list"):
            lines.append("  None detected")
        lines += ["", f"[bold cyan]Last Seen  :[/]  {d.get('last_seen', 'N/A')}"]

        with Vertical(id="detail-box"):
            yield Static(f"[bold white on $primary]  ⬡  {d.get('ip')}  [/]", id="detail-title")
            yield Static("\n".join(lines), id="detail-content")
            yield Button("  Close  [ESC / Q]", variant="primary", id="close-btn")

    def on_button_pressed(self, _: Button.Pressed) -> None:
        self.dismiss()


# ─── Main App ─────────────────────────────────────────────────────────────────

class AirPing(App):
    TITLE = "✦ AirPing"
    SUB_TITLE = "Network Scanner"

    CSS = """
    Screen { background: $surface; }

    /* toolbar */
    #toolbar {
        height: 3;
        background: $panel;
        border-bottom: solid $primary;
        padding: 0 2;
        align: left middle;
    }
    #subnet-label { color: $text-muted; width: auto; margin-right: 1; }
    #subnet-value { color: $warning;    width: auto; margin-right: 3; }
    #status-label { color: $success;    width: 1fr; }

    DataTable { height: 1fr; }

    /* bottom bar */
    #bottom-bar {
        height: 3;
        background: $panel;
        border-top: solid $primary;
        padding: 0 2;
        align: right middle;
    }
    #scan-btn { margin-right: 1; }

    /* scan mode modal */
    ScanModeModal { align: center middle; }
    #mode-box {
        background: $surface;
        border: double $primary;
        padding: 1 2;
        width: 66;
        height: auto;
    }
    #mode-title { background: $primary; padding: 0 1; margin-bottom: 1; text-align: center; }
    .mode-row   { height: auto; margin-bottom: 1; }
    .mode-btn   { width: 100%; }
    .mode-desc  { color: $text-muted; }
    #mode-cancel-hint { margin-top: 1; text-align: right; }

    /* single IP modal */
    SingleIPModal { align: center middle; }
    #ip-box {
        background: $surface;
        border: double $accent;
        padding: 1 2;
        width: 60;
        height: auto;
    }
    #ip-title   { background: $accent; padding: 0 1; margin-bottom: 1; text-align: center; }
    #ip-hint    { color: $text-muted; margin-bottom: 1; }
    #ip-input   { margin-bottom: 0; }
    #ip-error   { height: 1; }
    #ip-buttons { height: auto; margin-top: 1; align: right middle; }
    #ip-scan-btn   { margin-right: 1; }

    /* device detail modal */
    DeviceDetail { align: center middle; }
    #detail-box {
        background: $surface;
        border: double $primary;
        padding: 1 3;
        width: 74;
        height: auto;
        max-height: 80vh;
    }
    #detail-title   { background: $primary; padding: 0 1; margin-bottom: 1; text-align: center; }
    #detail-content { margin: 1 0; }
    #close-btn      { margin-top: 1; width: 100%; }
    """

    BINDINGS = [
        Binding("r", "scan", "Rescan", show=True),
        Binding("enter", "show_detail", "Details", show=True),
        Binding("q", "quit", "Quit", show=True),
    ]

    scanning: reactive[bool] = reactive(False)

    def __init__(self) -> None:
        super().__init__()
        self.devices: dict[str, dict] = {}
        self._subnet = get_local_subnet()
        self._spin_idx = 0
        self._spin_timer = None
        self._phase = ""
        self._found = 0
        self._done = 0
        self._mode = "full"

    # ── Layout ────────────────────────────────────────────────────────────

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="toolbar"):
            yield Label("Subnet:", id="subnet-label")
            yield Static(self._subnet, id="subnet-value")
            yield Static(
                "[dim]Press [bold]Scan[/] or [bold]R[/] to start  •  ↵ Details  Q Quit[/]",
                id="status-label",
            )
        yield DataTable(id="device-table", zebra_stripes=True, cursor_type="row")
        with Horizontal(id="bottom-bar"):
            yield Button("⟳  Scan / Rescan", variant="success", id="scan-btn")
            yield Button("✕  Quit",           variant="error",   id="quit-btn")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one(DataTable).add_columns(
            "  IP Address", "Hostname", "MAC", "Vendor", "OS", "Open Ports", "Last Seen"
        )

    # ── Events ────────────────────────────────────────────────────────────

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "scan-btn":
            self.action_scan()
        elif event.button.id == "quit-btn":
            self.action_quit()

    def action_show_detail(self) -> None:
        t = self.query_one(DataTable)
        if self.devices and t.cursor_row is not None:
            keys = sorted(self.devices, key=lambda ip: [int(o) for o in ip.split(".")])
            if 0 <= t.cursor_row < len(keys):
                self.push_screen(DeviceDetail(self.devices[keys[t.cursor_row]]))

    def action_scan(self) -> None:
        if not self.scanning:
            self.push_screen(ScanModeModal(), self._on_mode_selected)

    def _on_mode_selected(self, mode: str | None) -> None:
        if not mode:
            return
        self._mode = mode
        if mode == "single":
            self.push_screen(SingleIPModal(), self._on_ip_entered)
        else:
            self._subnet = get_local_subnet()
            self.query_one("#subnet-value", Static).update(self._subnet)
            self._begin_scan(mode, target=self._subnet)

    def _on_ip_entered(self, ip: str | None) -> None:
        if not ip:
            return
        self._begin_scan("single", target=ip)

    # ── Spinner ───────────────────────────────────────────────────────────

    def _start_spinner(self) -> None:
        self._spin_timer = self.set_interval(0.1, self._tick_spinner)

    def _stop_spinner(self) -> None:
        if self._spin_timer:
            self._spin_timer.stop()
            self._spin_timer = None

    def _tick_spinner(self) -> None:
        self._spin_idx = (self._spin_idx + 1) % len(SPINNER)
        sp = SPINNER[self._spin_idx]
        msgs = {
            "ping":     f"[yellow]{sp}  Ping sweep — {self._subnet} …[/]",
            "detail":   f"[yellow]{sp}  Deep scan — {self._done}/{self._found} hosts …[/]",
            "isolated": f"[yellow]{sp}  Isolated scan — {self._subnet} … (may take several minutes)[/]",
            "single":   f"[yellow]{sp}  Scanning {self._target} …[/]",
        }
        self.query_one("#status-label", Static).update(msgs.get(self._phase, f"[yellow]{sp}  Scanning…[/]"))

    # ── Scan dispatcher ───────────────────────────────────────────────────

    def _begin_scan(self, mode: str, target: str) -> None:
        self.scanning = True
        self._target = target
        self.devices.clear()
        self.query_one(DataTable).clear()
        self._found = 0
        self._done = 0
        self._start_spinner()

        if mode == "ping":
            self._phase = "ping"
            threading.Thread(target=self._run_ping_sweep, args=(False,), daemon=True).start()

        elif mode == "deep":
            known = list(self.devices.keys())
            if known:
                self._found = len(known)
                self._phase = "detail"
                threading.Thread(target=self._run_deep_scan, args=(known,), daemon=True).start()
            else:
                # No known hosts — do a silent ping sweep first, then deep
                self._phase = "ping"
                threading.Thread(target=self._run_ping_sweep, args=(True,), daemon=True).start()

        elif mode == "full":
            self._phase = "ping"
            threading.Thread(target=self._run_ping_sweep, args=(True,), daemon=True).start()

        elif mode == "isolated":
            self._phase = "isolated"
            threading.Thread(target=self._run_isolated_scan, daemon=True).start()

        elif mode == "single":
            self._phase = "single"
            threading.Thread(target=self._run_single_ip_scan, args=(target,), daemon=True).start()

    # ── Phase 1: ping sweep ───────────────────────────────────────────────

    def _run_ping_sweep(self, proceed_to_deep: bool) -> None:
        nm = nmap.PortScanner()
        try:
            nm.scan(hosts=self._subnet, arguments="-sn -T4")
            hosts = sorted(nm.all_hosts(), key=lambda ip: [int(o) for o in ip.split(".")])
            self._found = len(hosts)
            self.call_from_thread(self._show_ping_results, hosts, proceed_to_deep)
        except Exception as exc:
            self.call_from_thread(self._show_error, f"Ping sweep failed: {exc}")

    def _show_ping_results(self, hosts: list[str], proceed_to_deep: bool) -> None:
        t = self.query_one(DataTable)
        t.clear()
        self.devices.clear()

        if not hosts:
            self._stop_spinner()
            self.scanning = False
            self.query_one("#status-label", Static).update(
                f"[red]✗  No hosts found on {self._subnet}.  "
                "Try [bold]Isolated Scan[/] for client-isolated networks, or run with sudo.[/]"
            )
            return

        for ip in hosts:
            d = empty_device(ip)
            self.devices[ip] = d
            t.add_row(
                Text(ip, style="bold cyan"),
                Text("…", style="dim"), Text("…", style="dim"),
                Text("…", style="dim"), Text("…", style="dim"),
                Text("scanning…" if proceed_to_deep else "—", style="yellow" if proceed_to_deep else "dim"),
                Text(d["last_seen"], style="dim"),
                key=ip,
            )

        if proceed_to_deep:
            self._phase = "detail"
            threading.Thread(target=self._run_deep_scan, args=(hosts,), daemon=True).start()
        else:
            self._scan_complete(ping_only=True)

    # ── Phase 2: deep scan ────────────────────────────────────────────────

    def _run_deep_scan(self, hosts: list[str]) -> None:
        sudo = os.geteuid() == 0
        os_flag = "-O --osscan-guess" if sudo else ""
        for ip in hosts:
            nm = nmap.PortScanner()
            try:
                nm.scan(hosts=ip, arguments=f"-T4 -sV {os_flag} -p {PORTS}")
                d = parse_host(nm, ip) if ip in nm.all_hosts() else {**empty_device(ip), "ports": "None", "hostname": "Unknown"}
            except Exception as exc:
                d = {**empty_device(ip), "ports": f"err", "hostname": "Unknown", "os": str(exc)[:40]}
            self._done += 1
            self.call_from_thread(self._update_row, ip, d)
        self.call_from_thread(self._scan_complete)

    # ── Isolated scan (-Pn) ───────────────────────────────────────────────

    def _run_isolated_scan(self) -> None:
        """Skip ping entirely (-Pn). TCP-probes every IP — finds ICMP-blocking devices."""
        sudo = os.geteuid() == 0
        os_flag = "-O --osscan-guess" if sudo else ""
        nm = nmap.PortScanner()
        try:
            nm.scan(
                hosts=self._subnet,
                arguments=f"-Pn -T4 -sV {os_flag} --open -p {ISOLATED_PORTS}",
            )
            hosts = sorted(nm.all_hosts(), key=lambda ip: [int(o) for o in ip.split(".")])
            self._found = len(hosts)
            results = []
            for ip in hosts:
                results.append(parse_host(nm, ip))
            self.call_from_thread(self._populate_isolated_results, results)
        except Exception as exc:
            self.call_from_thread(self._show_error, f"Isolated scan failed: {exc}")

    def _populate_isolated_results(self, results: list[dict]) -> None:
        t = self.query_one(DataTable)
        t.clear()
        self.devices.clear()
        for d in results:
            self.devices[d["ip"]] = d
            self._add_row(t, d)
        self._scan_complete()

    # ── Single IP scan ────────────────────────────────────────────────────

    def _run_single_ip_scan(self, ip: str) -> None:
        sudo = os.geteuid() == 0
        os_flag = "-O --osscan-guess" if sudo else ""
        nm = nmap.PortScanner()
        try:
            nm.scan(hosts=ip, arguments=f"-Pn -T4 -sV {os_flag} -p {PORTS}")
            if ip in nm.all_hosts():
                d = parse_host(nm, ip)
            else:
                d = {**empty_device(ip), "hostname": "No response", "ports": "None", "status": "unknown"}
        except Exception as exc:
            d = {**empty_device(ip), "hostname": "Error", "ports": "None", "os": str(exc)[:60]}

        self.call_from_thread(self._populate_single_result, ip, d)

    def _populate_single_result(self, ip: str, d: dict) -> None:
        t = self.query_one(DataTable)
        t.clear()
        self.devices.clear()
        self.devices[ip] = d
        self._add_row(t, d)
        # Update subnet label to show target
        self.query_one("#subnet-value", Static).update(f"[cyan]{ip}[/]")
        self._scan_complete()

    # ── Shared row helpers ────────────────────────────────────────────────

    def _add_row(self, t: DataTable, d: dict) -> None:
        ip = d["ip"]
        t.add_row(
            Text(ip, style="bold cyan"),
            Text(d["hostname"], style="bright_green" if d["hostname"] not in ("Unknown", "…", "No response") else "dim"),
            Text(d["mac"],    style="yellow"),
            Text(d["vendor"], style="magenta"),
            Text((d["os"][:32] + "…") if len(d["os"]) > 33 else d["os"], style="bright_blue"),
            Text(d["ports"],  style="bright_red" if d["ports"] not in ("None", "…") else "dim"),
            Text(d["last_seen"], style="dim"),
            key=ip,
        )

    def _update_row(self, ip: str, d: dict) -> None:
        self.devices[ip] = d
        t = self.query_one(DataTable)
        try:
            t.update_cell(ip, 1, Text(d["hostname"], style="bright_green" if d["hostname"] not in ("Unknown","…") else "dim"))
            t.update_cell(ip, 2, Text(d["mac"],    style="yellow"))
            t.update_cell(ip, 3, Text(d["vendor"], style="magenta"))
            t.update_cell(ip, 4, Text((d["os"][:32]+"…") if len(d["os"])>33 else d["os"], style="bright_blue"))
            t.update_cell(ip, 5, Text(d["ports"],  style="bright_red" if d["ports"] not in ("None","…") else "dim"))
            t.update_cell(ip, 6, Text(d["last_seen"], style="dim"))
        except Exception:
            pass

    def _scan_complete(self, ping_only: bool = False) -> None:
        self._stop_spinner()
        self.scanning = False
        count = len(self.devices)
        suffix = " (ping only — select Deep or Full scan for details)" if ping_only else ""
        self.query_one("#status-label", Static).update(
            f"[green]✓  Found [bold]{count}[/] device{'s' if count != 1 else ''}"
            f"{suffix}  —  {datetime.now().strftime('%H:%M:%S')}[/]  "
            "[dim]  ↵ Details  R Rescan  Q Quit[/]"
        )

    def _show_error(self, msg: str) -> None:
        self._stop_spinner()
        self.scanning = False
        self.query_one("#status-label", Static).update(f"[red bold]✗  {msg}[/]")


# ─── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    AirPing().run()
