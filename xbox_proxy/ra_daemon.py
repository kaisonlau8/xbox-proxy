"""Pure-stdlib unicast ICMPv6 Router Advertisement daemon & macOS gateway controller.

Sends RFC 4861 / RFC 4191 / RFC 8106 unicast RAs exclusively to the Xbox link-local
address so zero other LAN devices are affected.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from xbox_proxy.config import (
    AppConfig,
    BACKUP_DIR,
    DATA_DIR,
    LOCAL_CONFIG_PATH,
    RA_PID_PATH,
    RA_STATE_PATH,
    atomic_write_text,
    is_redacted_mac,
    load_config,
    normalize_mac,
)

PF_ANCHOR_NAME = "xbox-proxy"
PF_ANCHOR_PATH = Path(f"/etc/pf.anchors/{PF_ANCHOR_NAME}")
PF_CONF_PATH = Path("/etc/pf.conf")
RA_LOG_PATH = DATA_DIR / "ra_daemon.log"

HIGH_BDP_TCP_SYSCTLS: dict[str, int] = {
    "net.inet.tcp.autorcvbufmax": 16777216,
    "net.inet.tcp.autosndbufmax": 16777216,
    "net.inet.tcp.recvspace": 524288,
    "net.inet.tcp.sendspace": 524288,
}

_STOP_REQUESTED = False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_zone(ip_str: str) -> str:
    return (ip_str or "").split("%", 1)[0].strip()


def build_pio(
    prefix_cidr: str,
    vltime: int = 1800,
    pltime: int = 1800,
    on_link: bool = True,
    autonomous: bool = True,
) -> bytes:
    """Build RFC 4861 Prefix Information Option (Type 3, Length 4, 32 bytes)."""
    net = ipaddress.IPv6Network(prefix_cidr, strict=False)
    flags = 0
    if on_link:
        flags |= 0x80
    if autonomous:
        flags |= 0x40
    return struct.pack(
        "!BBBBIII16s",
        3,
        4,
        net.prefixlen,
        flags,
        max(0, int(vltime)),
        max(0, int(pltime)),
        0,
        net.network_address.packed,
    )


def build_rio(prefix_cidr: str, lifetime: int = 1800, prf: int = 1) -> bytes:
    """Build RFC 4191 Route Information Option (Type 24)."""
    net = ipaddress.IPv6Network(prefix_cidr, strict=False)
    plen = net.prefixlen
    raw = net.network_address.packed
    if plen == 0:
        length, pbytes = 1, b""
    elif plen <= 64:
        length, pbytes = 2, raw[:8]
    else:
        length, pbytes = 3, raw
    flags = (prf & 0x03) << 3  # Prf=01 (High) -> 0x08
    return struct.pack("!BBBBI", 24, length, plen, flags, max(0, int(lifetime))) + pbytes


def build_rdnss(dns_ips: list[str], lifetime: int = 1800) -> bytes:
    """Build RFC 8106 Recursive DNS Server Option (Type 25)."""
    cleaned = [_strip_zone(ip) for ip in dns_ips if _strip_zone(ip)]
    if not cleaned:
        return b""
    length = 1 + 2 * len(cleaned)
    packed = b"".join(socket.inet_pton(socket.AF_INET6, ip) for ip in cleaned)
    return struct.pack("!BBHI", 25, length, 0, max(0, int(lifetime))) + packed


def build_ra(
    mac_hex: str,
    pio_prefixes: list[str],
    rio_prefixes: list[str],
    dns_ips: list[str],
    lifetime: int = 1800,
    prf: int = 1,
) -> bytes:
    """Build complete ICMPv6 Router Advertisement packet (checksum=0 for kernel fill)."""
    norm_mac = normalize_mac(mac_hex).replace(":", "")
    mac_bytes = bytes.fromhex(norm_mac)
    if len(mac_bytes) != 6:
        raise ValueError(f"Invalid MAC address for SLLAO: {mac_hex!r}")

    life = max(0, int(lifetime))
    flags = (prf & 0x03) << 3  # M=0, O=0, Prf=High (0x08)
    hdr = struct.pack("!BBHBBHII", 134, 0, 0, 64, flags, life, 0, 0)
    sllao = struct.pack("!BB6s", 1, 1, mac_bytes)
    pios = b"".join(build_pio(p, vltime=life, pltime=life) for p in pio_prefixes)
    rios = b"".join(build_rio(p, lifetime=life, prf=prf) for p in rio_prefixes)
    rdnss = build_rdnss(dns_ips, lifetime=life)
    pkt = hdr + sllao + pios + rios + rdnss
    assert len(pkt) % 8 == 0, f"ICMPv6 RA length must be a multiple of 8 bytes, got {len(pkt)}"
    return pkt


def _write_state(state: dict[str, Any]) -> None:
    payload = json.dumps(state, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(RA_STATE_PATH, payload, mode=0o644)


def _run_cmd(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _read_mac_via_networksetup(iface: str) -> str:
    rc, out, _ = _run_cmd(["networksetup", "-listallhardwareports"], timeout=3.0)
    if rc != 0:
        return ""
    current_dev = ""
    current_mac = ""
    for line in out.splitlines():
        s = line.strip()
        if not s:
            if current_dev == iface and current_mac and not is_redacted_mac(current_mac):
                return current_mac
            current_dev = ""
            current_mac = ""
            continue
        m_dev = re.match(r"Device:\s*(\S+)", s)
        if m_dev:
            current_dev = m_dev.group(1).strip()
            continue
        m_addr = re.match(r"Ethernet Address:\s*([0-9a-fA-F:]+)", s)
        if m_addr:
            current_mac = normalize_mac(m_addr.group(1))
            continue
    if current_dev == iface and current_mac and not is_redacted_mac(current_mac):
        return current_mac
    return ""


def _resolve_usable_mac(cfg_mac: str, live_mac: str) -> str:
    """Prefer a non-redacted live MAC; otherwise accept cfg_mac only if non-redacted."""
    live = normalize_mac(live_mac)
    if live and not is_redacted_mac(live):
        return live
    configured = normalize_mac(cfg_mac)
    if configured and not is_redacted_mac(configured):
        return configured
    return ""


def _read_iface_mac_and_ll6(iface: str) -> tuple[str, str]:
    rc, out, _ = _run_cmd(["ifconfig", iface], timeout=3.0)
    mac = ""
    ll6 = ""
    if rc == 0:
        for line in out.splitlines():
            s = line.strip()
            m_e = re.match(r"ether\s+([0-9a-fA-F:]+)", s)
            if m_e:
                cand = normalize_mac(m_e.group(1))
                if not is_redacted_mac(cand):
                    mac = cand
            m_6 = re.match(r"inet6\s+(fe80:[^\s%]+)", s, re.IGNORECASE)
            if m_6 and not ll6:
                ll6 = m_6.group(1).lower()
    if not mac:
        mac = _read_mac_via_networksetup(iface)
    return mac, ll6


def _discover_xbox_ll6(iface: str, xbox_mac: str) -> str:
    want = normalize_mac(xbox_mac)
    if not want or is_redacted_mac(want):
        return ""

    # 1) Wake NDP cache with link-local multicast ping
    _run_cmd(["ping6", "-c", "2", "-i", "0.2", f"ff02::1%{iface}"], timeout=2.5)
    _, ndp_out, _ = _run_cmd(["ndp", "-an"], timeout=2.5)
    for line in ndp_out.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        addr_raw, mac_raw = parts[0], parts[1]
        if mac_raw.lower() in ("(incomplete)", "linklayer"):
            continue
        norm_mac = normalize_mac(mac_raw)
        if is_redacted_mac(norm_mac):
            continue
        if norm_mac == want:
            addr = _strip_zone(addr_raw).lower()
            if addr.startswith("fe80:"):
                return addr

    # 2) Bounded 5s tcpdump capture for any IPv6 frame from Xbox MAC
    rc, td_out, _ = _run_cmd(
        ["tcpdump", "-c", "1", "-l", "-i", iface, "-n", f"ether src {want} and ip6"],
        timeout=5.5,
    )
    if rc == 0 and td_out:
        m = re.search(r"(fe80::[0-9a-fA-F:]+)", td_out, re.IGNORECASE)
        if m:
            return m.group(1).lower()
    return ""


def _install_pf_nat(iface: str, xbox_ip: str) -> None:
    if not iface or not xbox_ip:
        return
    rule_text = f"nat on {iface} inet from {xbox_ip} to any -> ({iface})\n"
    PF_ANCHOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(PF_ANCHOR_PATH, rule_text, mode=0o644)

    # Ensure main /etc/pf.conf references the anchor cleanly (backed up once)
    if PF_CONF_PATH.exists():
        conf_text = PF_CONF_PATH.read_text(encoding="utf-8")
        nat_line = f'nat-anchor "{PF_ANCHOR_NAME}"'
        load_line = f'load anchor "{PF_ANCHOR_NAME}" from "{PF_ANCHOR_PATH}"'
        if nat_line not in conf_text or load_line not in conf_text:
            BACKUP_DIR.mkdir(parents=True, exist_ok=True)
            backup_path = BACKUP_DIR / "pf.conf.orig"
            if not backup_path.exists():
                atomic_write_text(backup_path, conf_text, mode=0o644)

            lines = conf_text.splitlines()
            if nat_line not in conf_text:
                idx = next((i + 1 for i, l in enumerate(lines) if 'nat-anchor "com.apple/*"' in l), len(lines))
                lines.insert(idx, nat_line)
            if load_line not in conf_text:
                idx = next((i + 1 for i, l in enumerate(lines) if 'load anchor "com.apple"' in l), len(lines))
                lines.insert(idx, load_line)
            new_conf = "\n".join(lines) + "\n"
            tmp_conf = DATA_DIR / "pf.conf.test"
            atomic_write_text(tmp_conf, new_conf, mode=0o644)
            chk_rc, _, chk_err = _run_cmd(["pfctl", "-n", "-f", str(tmp_conf)], timeout=5.0)
            tmp_conf.unlink(missing_ok=True)
            if chk_rc == 0:
                atomic_write_text(PF_CONF_PATH, new_conf, mode=0o644)
                _run_cmd(["pfctl", "-E", "-f", str(PF_CONF_PATH)], timeout=5.0)
            else:
                raise RuntimeError(f"pf.conf validation failed: {chk_err.strip()}")

    _run_cmd(["pfctl", "-a", PF_ANCHOR_NAME, "-f", str(PF_ANCHOR_PATH)], timeout=5.0)
    _run_cmd(["pfctl", "-E"], timeout=5.0)


def _send_ra_packet(iface: str, src_ll6: str, target_ll6: str, pkt: bytes) -> None:
    if_idx = socket.if_nametoindex(iface)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.bind((_strip_zone(src_ll6), 0, 0, if_idx))
        sock.sendto(pkt, (_strip_zone(target_ll6), 0, 0, if_idx))
    finally:
        sock.close()


def _ra_lists_from_cfg(cfg: AppConfig) -> tuple[list[str], list[str], list[str]]:
    pio = [cfg.ula_prefix]
    rio = [cfg.fake_ip6_range, "2000::/3", "::/0"]
    dns_ips = [ip for ip in [cfg.dns_v6, cfg.ula_gw] if ip]
    return pio, rio, dns_ips


def _stop_existing_daemon() -> None:
    if not RA_PID_PATH.exists():
        return
    try:
        old_pid = int(RA_PID_PATH.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        RA_PID_PATH.unlink(missing_ok=True)
        return
    if old_pid == os.getpid() or not _is_pid_alive(old_pid):
        RA_PID_PATH.unlink(missing_ok=True)
        return
    try:
        os.kill(old_pid, signal.SIGTERM)
    except OSError:
        pass
    deadline = time.monotonic() + 3.5
    while time.monotonic() < deadline and _is_pid_alive(old_pid):
        time.sleep(0.1)
    if _is_pid_alive(old_pid):
        try:
            os.kill(old_pid, signal.SIGKILL)
        except OSError:
            pass
    RA_PID_PATH.unlink(missing_ok=True)


def _load_saved_tcp_sysctls() -> dict[str, int]:
    if not RA_STATE_PATH.exists():
        return {}
    try:
        state = json.loads(RA_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    raw = state.get("prev_tcp_sysctls")
    if not isinstance(raw, dict):
        return {}
    saved: dict[str, int] = {}
    for key in HIGH_BDP_TCP_SYSCTLS:
        val = raw.get(key)
        if isinstance(val, int) and val > 0:
            saved[key] = val
    return saved


def _capture_current_tcp_sysctls() -> dict[str, int]:
    captured: dict[str, int] = {}
    for key in HIGH_BDP_TCP_SYSCTLS:
        rc, out, _ = _run_cmd(["sysctl", "-n", key], timeout=2.0)
        if rc == 0:
            txt = out.strip()
            if txt.isdigit() and int(txt) > 0:
                captured[key] = int(txt)
    return captured


def _setup_system_networking(cfg: AppConfig) -> dict[str, int]:
    prev_tcp = _load_saved_tcp_sysctls() or _capture_current_tcp_sysctls()
    sysctl_args = [
        "sysctl",
        "-w",
        "net.inet.ip.forwarding=1",
        "net.inet.ip.redirect=0",
        "net.inet6.ip6.forwarding=1",
        "net.inet6.ip6.redirect=0",
    ]
    for key, val in HIGH_BDP_TCP_SYSCTLS.items():
        sysctl_args.append(f"{key}={val}")
    _run_cmd(sysctl_args, timeout=5.0)
    if cfg.iface and cfg.ula_gw:
        _run_cmd(
            ["ifconfig", cfg.iface, "inet6", _strip_zone(cfg.ula_gw), "prefixlen", "64", "alias"],
            timeout=5.0,
        )
    if cfg.enable_pf_nat and cfg.iface and cfg.xbox_ip:
        _install_pf_nat(cfg.iface, cfg.xbox_ip)
    return prev_tcp


def _run_daemon_loop(
    cfg: AppConfig,
    interval: int = 30,
    prev_tcp_sysctls: dict[str, int] | None = None,
) -> int:
    global _STOP_REQUESTED
    _STOP_REQUESTED = False
    saved_tcp = dict(prev_tcp_sysctls) if prev_tcp_sysctls is not None else _load_saved_tcp_sysctls()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        global _STOP_REQUESTED
        _STOP_REQUESTED = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    iface = cfg.iface or "en0"
    det_mac, det_ll6 = _read_iface_mac_and_ll6(iface)
    mac_ether = _resolve_usable_mac(cfg.mac_ether, det_mac)
    src_ll6 = _strip_zone(cfg.mac_ll6 or det_ll6)
    pio, rio, dns_ips = _ra_lists_from_cfg(cfg)

    atomic_write_text(RA_PID_PATH, f"{os.getpid()}\n", mode=0o644)

    target_ll6 = _strip_zone(cfg.xbox_ll6)
    packets_sent = 0
    last_sent_at: str | None = None
    last_err: str | None = None
    did_burst = False

    def _flush_state(error: str | None = None) -> None:
        _write_state(
            {
                "running": not _STOP_REQUESTED,
                "pid": os.getpid(),
                "iface": iface,
                "src_ll6": src_ll6,
                "target_ll6": target_ll6 or None,
                "prefixes": pio + rio,
                "dns_ips": dns_ips,
                "packets_sent": packets_sent,
                "last_sent_at": last_sent_at,
                "error": error,
                "prev_tcp_sysctls": saved_tcp,
            }
        )

    _flush_state(None)

    try:
        while not _STOP_REQUESTED:
            if not mac_ether or is_redacted_mac(mac_ether):
                det_mac, det_ll6 = _read_iface_mac_and_ll6(iface)
                mac_ether = _resolve_usable_mac(cfg.mac_ether, det_mac)
                if not src_ll6 and det_ll6:
                    src_ll6 = _strip_zone(det_ll6)
                if not mac_ether or is_redacted_mac(mac_ether):
                    last_err = (
                        f"Refusing to send ICMPv6 RA: interface {iface} MAC is missing or "
                        "privacy-redacted (02:00:00:00:00:00)."
                    )
                    _flush_state(last_err)
                    for _ in range(10):
                        if _STOP_REQUESTED:
                            break
                        time.sleep(0.5)
                    continue

            if not target_ll6:
                target_ll6 = _discover_xbox_ll6(iface, cfg.xbox_mac)
                if not target_ll6:
                    last_err = "Waiting for Xbox IPv6 link-local (fe80::) via NDP/tcpdump."
                    _flush_state(last_err)
                    for _ in range(10):
                        if _STOP_REQUESTED:
                            break
                        time.sleep(0.5)
                    continue

            try:
                pkt = build_ra(mac_ether, pio, rio, dns_ips, lifetime=1800, prf=1)
                burst = 3 if not did_burst else 1
                for i in range(burst):
                    if _STOP_REQUESTED:
                        break
                    _send_ra_packet(iface, src_ll6, target_ll6, pkt)
                    packets_sent += 1
                    last_sent_at = _utc_now_iso()
                    last_err = None
                    _flush_state(None)
                    if burst > 1 and i < burst - 1:
                        time.sleep(1.0)
                did_burst = True
            except Exception as exc:  # pragma: no cover - runtime socket guard
                last_err = str(exc)
                _flush_state(last_err)

            for _ in range(max(1, interval * 2)):
                if _STOP_REQUESTED:
                    break
                time.sleep(0.5)
    finally:
        if target_ll6 and mac_ether and not is_redacted_mac(mac_ether) and src_ll6:
            try:
                wd_pkt = build_ra(mac_ether, pio, rio, dns_ips, lifetime=0, prf=1)
                for _ in range(2):
                    _send_ra_packet(iface, src_ll6, target_ll6, wd_pkt)
                    time.sleep(0.2)
            except Exception:
                pass
        _write_state(
            {
                "running": False,
                "pid": None,
                "iface": iface,
                "src_ll6": src_ll6,
                "target_ll6": target_ll6 or None,
                "prefixes": pio + rio,
                "dns_ips": dns_ips,
                "packets_sent": packets_sent,
                "last_sent_at": last_sent_at,
                "error": None,
                "prev_tcp_sysctls": saved_tcp,
            }
        )
        RA_PID_PATH.unlink(missing_ok=True)
    return 0


def cmd_up(cfg: AppConfig, daemonize: bool = False, interval: int = 30) -> int:
    if os.geteuid() != 0:
        print("Error: gateway-up / ra_daemon up requires root (run with sudo).", file=sys.stderr)
        return 1

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    _stop_existing_daemon()
    prev_tcp = _setup_system_networking(cfg)

    if daemonize:
        pid = os.fork()
        if pid > 0:
            # Parent returns promptly after child starts writing PID/state
            time.sleep(0.25)
            return 0
        os.setsid()
        log_fd = os.open(str(RA_LOG_PATH), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        devnull = os.open(os.devnull, os.O_RDONLY)
        os.dup2(devnull, 0)
        os.dup2(log_fd, 1)
        os.dup2(log_fd, 2)
        os.close(devnull)
        os.close(log_fd)

    return _run_daemon_loop(cfg, interval=interval, prev_tcp_sysctls=prev_tcp)


def cmd_down(cfg: AppConfig) -> int:
    if os.geteuid() != 0:
        print("Error: gateway-down / ra_daemon down requires root (run with sudo).", file=sys.stderr)
        return 1

    iface = cfg.iface or "en0"
    det_mac, det_ll6 = _read_iface_mac_and_ll6(iface)
    mac_ether = _resolve_usable_mac(cfg.mac_ether, det_mac)
    src_ll6 = _strip_zone(cfg.mac_ll6 or det_ll6)
    target_ll6 = _strip_zone(cfg.xbox_ll6)
    prev_tcp = _load_saved_tcp_sysctls()

    if not target_ll6 and RA_STATE_PATH.exists():
        try:
            prev = json.loads(RA_STATE_PATH.read_text(encoding="utf-8"))
            target_ll6 = _strip_zone(prev.get("target_ll6") or "")
        except (OSError, json.JSONDecodeError):
            pass

    _stop_existing_daemon()
    if not prev_tcp:
        prev_tcp = _load_saved_tcp_sysctls()

    pio, rio, dns_ips = _ra_lists_from_cfg(cfg)
    if target_ll6 and mac_ether and not is_redacted_mac(mac_ether) and src_ll6:
        try:
            wd_pkt = build_ra(mac_ether, pio, rio, dns_ips, lifetime=0, prf=1)
            for _ in range(2):
                _send_ra_packet(iface, src_ll6, target_ll6, wd_pkt)
                time.sleep(0.2)
        except Exception:
            pass

    if iface and cfg.ula_gw:
        _run_cmd(["ifconfig", iface, "inet6", _strip_zone(cfg.ula_gw), "-alias"], timeout=5.0)
    _run_cmd(["pfctl", "-a", PF_ANCHOR_NAME, "-F", "all"], timeout=5.0)
    restore_args = [
        "sysctl",
        "-w",
        "net.inet.ip.forwarding=0",
        "net.inet.ip.redirect=1",
        "net.inet6.ip6.redirect=1",
    ]
    for key, val in prev_tcp.items():
        if key in HIGH_BDP_TCP_SYSCTLS and isinstance(val, int) and val > 0:
            restore_args.append(f"{key}={val}")
    _run_cmd(restore_args, timeout=5.0)
    _write_state(
        {
            "running": False,
            "pid": None,
            "iface": iface,
            "src_ll6": src_ll6,
            "target_ll6": target_ll6 or None,
            "prefixes": [],
            "dns_ips": [],
            "packets_sent": 0,
            "last_sent_at": None,
            "error": None,
            "prev_tcp_sysctls": {},
        }
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="xbox-proxy unicast ICMPv6 RA daemon")
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("up", help="Enable forwarding, ULA alias, pf NAT, and start RA daemon")
    p_up.add_argument("--config", default=str(LOCAL_CONFIG_PATH))
    p_up.add_argument("--daemon", action="store_true")
    p_up.add_argument("--interval", type=int, default=30)

    p_down = sub.add_parser("down", help="Withdraw RAs, stop daemon, and restore macOS networking")
    p_down.add_argument("--config", default=str(LOCAL_CONFIG_PATH))

    args = parser.parse_args(argv)
    cfg = load_config(Path(args.config))
    if args.command == "up":
        return cmd_up(cfg, daemonize=args.daemon, interval=args.interval)
    return cmd_down(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
