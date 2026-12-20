"""Read-only macOS network, ARP/NDP, Clash Verge, and daemon status detection."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from .config import AppConfig, RA_PID_PATH, RA_STATE_PATH, is_redacted_mac, normalize_mac


def is_pid_alive(pid: int) -> bool:
    """Return True if process exists. EPERM means root-owned process is alive."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return False


def _run_cmd(argv: list[str], timeout: float = 3.0) -> tuple[int, str, str]:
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


def _read_sysctl_bool(name: str) -> bool:
    rc, out, _ = _run_cmd(["sysctl", "-n", name], timeout=2.0)
    return rc == 0 and out.strip() == "1"


def _hex_mask_to_dotted(mask_str: str) -> str:
    raw = mask_str.strip()
    if raw.lower().startswith("0x"):
        try:
            return str(ipaddress.IPv4Address(int(raw, 16)))
        except ValueError:
            return "255.255.255.0"
    return raw


def _parse_default_route() -> tuple[str, str]:
    """Return (gateway_ip, interface_name) from `route -n get default`."""
    rc, out, _ = _run_cmd(["route", "-n", "get", "default"], timeout=2.0)
    if rc != 0:
        return "", ""
    gw = ""
    iface = ""
    for line in out.splitlines():
        m_gw = re.search(r"^\s*gateway:\s*(\S+)", line)
        if m_gw:
            gw = m_gw.group(1).strip()
        m_if = re.search(r"^\s*interface:\s*(\S+)", line)
        if m_if:
            iface = m_if.group(1).strip()
    return gw, iface


def _parse_networksetup_mac(text: str, iface: str) -> str:
    """Extract Ethernet Address for Device: <iface> from `networksetup -listallhardwareports`."""
    if not iface or not text:
        return ""
    current_dev = ""
    current_mac = ""
    for line in text.splitlines():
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


def _read_mac_via_networksetup(iface: str) -> str:
    rc, out, _ = _run_cmd(["networksetup", "-listallhardwareports"], timeout=3.0)
    if rc != 0:
        return ""
    return _parse_networksetup_mac(out, iface)


def _parse_ifconfig(iface: str, ula_gw: str) -> dict[str, Any]:
    rc, out, _ = _run_cmd(["ifconfig", iface], timeout=2.0)
    info: dict[str, Any] = {
        "mac_ip": "",
        "mac_netmask": "",
        "mac_ether": "",
        "mac_ll6": "",
        "media": "",
        "is_fast_ethernet_bottleneck": False,
        "ula_alias_active": False,
    }
    if rc != 0:
        fallback_mac = _read_mac_via_networksetup(iface)
        if fallback_mac:
            info["mac_ether"] = fallback_mac
        return info

    target_ula = ula_gw.split("%", 1)[0].strip().lower() if ula_gw else ""
    for line in out.splitlines():
        stripped = line.strip()
        m_ether = re.match(r"ether\s+([0-9a-fA-F:]+)", stripped)
        if m_ether:
            mac = normalize_mac(m_ether.group(1))
            if not is_redacted_mac(mac):
                info["mac_ether"] = mac
            continue

        m_inet = re.match(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(\S+)", stripped)
        if m_inet and not info["mac_ip"]:
            info["mac_ip"] = m_inet.group(1)
            info["mac_netmask"] = _hex_mask_to_dotted(m_inet.group(2))
            continue

        m_inet6 = re.match(r"inet6\s+([^\s%]+)(?:%\S+)?\s+prefixlen\s+(\d+)", stripped)
        if m_inet6:
            addr = m_inet6.group(1).strip().lower()
            if addr.startswith("fe80:") and not info["mac_ll6"]:
                info["mac_ll6"] = addr
            if target_ula and addr == target_ula:
                info["ula_alias_active"] = True
            continue

        m_media = re.match(r"media:\s*(.+)", stripped)
        if m_media:
            media = m_media.group(1).strip()
            info["media"] = media
            if "100basetx" in media.lower():
                info["is_fast_ethernet_bottleneck"] = True

    if not info["mac_ether"]:
        fallback_mac = _read_mac_via_networksetup(iface)
        if fallback_mac:
            info["mac_ether"] = fallback_mac

    return info


def has_arp_entry_for_ip(arp_text: str, target_ip: str) -> bool:
    """Return True if target_ip has a non-incomplete ARP entry (even if MAC is redacted)."""
    if not target_ip or not arp_text:
        return False
    pattern = re.compile(
        rf"\({re.escape(target_ip)}\)\s+at\s+(\S+)",
    )
    for line in arp_text.splitlines():
        m = pattern.search(line)
        if m:
            mac = m.group(1).strip().lower()
            if mac not in ("(incomplete)", "ff:ff:ff:ff:ff:ff"):
                return True
    return False


def parse_arp_for_ip(arp_text: str, target_ip: str) -> str:
    """Parse `arp -an` output and return normalized MAC for target_ip if present."""
    if not target_ip:
        return ""
    pattern = re.compile(
        rf"\({re.escape(target_ip)}\)\s+at\s+([0-9a-fA-F:]{{7,17}})",
    )
    for line in arp_text.splitlines():
        m = pattern.search(line)
        if m:
            mac = m.group(1).strip()
            if mac.lower() in ("(incomplete)", "ff:ff:ff:ff:ff:ff"):
                continue
            norm = normalize_mac(mac)
            if not is_redacted_mac(norm):
                return norm
    return ""


def parse_ndp_for_mac(ndp_text: str, target_mac: str) -> tuple[str, list[str]]:
    """Parse `ndp -an` output for target_mac -> (link_local_ip6, sorted_gua_list)."""
    want = normalize_mac(target_mac)
    if not want or is_redacted_mac(want):
        return "", []
    ll6 = ""
    guas: list[str] = []
    global_net = ipaddress.IPv6Network("2000::/3")
    for line in ndp_text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        addr_raw, mac_raw = parts[0], parts[1]
        if mac_raw.lower() in ("(incomplete)", "linklayer"):
            continue
        norm_mac = normalize_mac(mac_raw)
        if is_redacted_mac(norm_mac) or norm_mac != want:
            continue
        addr = addr_raw.split("%", 1)[0].strip().lower()
        try:
            ip_obj = ipaddress.IPv6Address(addr)
        except ValueError:
            continue
        if ip_obj.is_link_local and not ll6:
            ll6 = str(ip_obj)
        elif ip_obj in global_net and str(ip_obj) not in guas:
            guas.append(str(ip_obj))
    return ll6, sorted(guas)


def _detect_clash_paths() -> tuple[str, str]:
    home = Path.home()
    verge_candidates = [
        home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
        home / "Library/Application Support/clash-verge",
    ]
    verge_dir = ""
    for cand in verge_candidates:
        if cand.is_dir():
            verge_dir = str(cand)
            break

    uid = os.getuid()
    sock_candidates = [
        Path(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
        Path("/var/run/clash-verge-service/verge-mihomo.sock"),
        Path("/tmp/verge/verge-mihomo.sock"),
    ]
    sock_path = ""
    for cand in sock_candidates:
        if cand.exists():
            sock_path = str(cand)
            break

    return verge_dir, sock_path


def detect_environment(cfg: AppConfig, active_probe: bool = False) -> dict[str, Any]:
    """Perform read-only macOS network, ARP/NDP, and Clash environment discovery."""
    router_ip, default_iface = _parse_default_route()
    iface = cfg.iface or default_iface or "en0"
    if not cfg.iface and default_iface:
        iface = default_iface

    if active_probe:
        if cfg.xbox_ip:
            _run_cmd(["ping", "-c", "1", "-W", "500", cfg.xbox_ip], timeout=1.5)
        if iface:
            _run_cmd(["ping6", "-c", "2", "-i", "0.2", f"ff02::1%{iface}"], timeout=2.5)

    if_info = _parse_ifconfig(iface, cfg.ula_gw)

    _, arp_out, _ = _run_cmd(["arp", "-an"], timeout=2.0)
    xbox_mac = parse_arp_for_ip(arp_out, cfg.xbox_ip)
    xbox_arp_present = bool(xbox_mac) or has_arp_entry_for_ip(arp_out, cfg.xbox_ip)
    effective_xbox_mac = xbox_mac or normalize_mac(cfg.xbox_mac)

    _, ndp_out, _ = _run_cmd(["ndp", "-an"], timeout=2.0)
    xbox_ll6, xbox_guas = parse_ndp_for_mac(ndp_out, effective_xbox_mac)
    xbox_ndp_present = bool(xbox_ll6 or xbox_guas)

    if not xbox_ll6:
        ra_status = get_ra_daemon_status()
        ra_target = (ra_status.get("target_ll6") or "").split("%", 1)[0].strip().lower()
        if ra_status.get("running") and ra_target:
            try:
                if ipaddress.IPv6Address(ra_target).is_link_local:
                    xbox_ll6 = ra_target
                    xbox_ndp_present = True
            except ValueError:
                pass

    verge_dir, sock_path = _detect_clash_paths()

    updates: dict[str, Any] = {}
    if iface:
        updates["iface"] = iface
    if router_ip:
        updates["router_ip"] = router_ip
    if if_info["mac_ip"]:
        updates["mac_ip"] = if_info["mac_ip"]
    if if_info["mac_netmask"]:
        updates["mac_netmask"] = if_info["mac_netmask"]
    if if_info["mac_ether"] and not is_redacted_mac(if_info["mac_ether"]):
        updates["mac_ether"] = if_info["mac_ether"]
    if if_info["mac_ll6"]:
        updates["mac_ll6"] = if_info["mac_ll6"]
    if xbox_mac and not is_redacted_mac(xbox_mac):
        updates["xbox_mac"] = xbox_mac
    if xbox_ll6:
        updates["xbox_ll6"] = xbox_ll6
    if xbox_guas:
        updates["xbox_guas"] = xbox_guas
    if verge_dir and not cfg.clash_verge_dir:
        updates["clash_verge_dir"] = verge_dir
    if sock_path and not cfg.mihomo_socket:
        updates["mihomo_socket"] = sock_path

    network: dict[str, Any] = {
        "iface_media": if_info["media"],
        "is_fast_ethernet_bottleneck": if_info["is_fast_ethernet_bottleneck"],
        "ipv4_forwarding": _read_sysctl_bool("net.inet.ip.forwarding"),
        "ipv4_redirect": _read_sysctl_bool("net.inet.ip.redirect"),
        "ipv6_forwarding": _read_sysctl_bool("net.inet6.ip6.forwarding"),
        "ipv6_redirect": _read_sysctl_bool("net.inet6.ip6.redirect"),
        "ula_alias_active": if_info["ula_alias_active"],
        "xbox_arp_present": xbox_arp_present,
        "xbox_ndp_present": xbox_ndp_present,
    }

    return {
        "config_updates": updates,
        "network": network,
    }


def get_ra_daemon_status() -> dict[str, Any]:
    """Read RA daemon PID & state files and verify liveness (EPERM-safe)."""
    pid: int | None = None
    running = False
    if RA_PID_PATH.exists():
        try:
            pid_text = RA_PID_PATH.read_text(encoding="utf-8").strip()
            if pid_text.isdigit():
                cand = int(pid_text)
                if is_pid_alive(cand):
                    pid = cand
                    running = True
        except OSError:
            pass

    state: dict[str, Any] = {}
    if RA_STATE_PATH.exists():
        try:
            loaded = json.loads(RA_STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except (OSError, json.JSONDecodeError):
            state = {}

    if not running and isinstance(state.get("pid"), int):
        if is_pid_alive(int(state["pid"])):
            pid = int(state["pid"])
            running = True

    return {
        "running": running,
        "pid": pid,
        "packets_sent": int(state.get("packets_sent", 0) or 0),
        "last_sent_at": state.get("last_sent_at") or None,
        "target_ll6": state.get("target_ll6") or None,
        "prefixes": list(state.get("prefixes") or []),
        "error": state.get("error") or None,
    }
