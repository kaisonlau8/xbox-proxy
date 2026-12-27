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


def _parse_ndp_entries(ndp_text: str, iface: str = "") -> list[dict[str, str]]:
    """Parse `ndp -an` lines into structured neighbor dicts, optionally scoped to iface."""
    entries: list[dict[str, str]] = []
    for line in (ndp_text or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_raw, mac_raw, entry_if = parts[0], parts[1], parts[2]
        if addr_raw.lower() == "neighbor" or mac_raw.lower() == "linklayer":
            continue
        zone_if = addr_raw.split("%", 1)[1].strip() if "%" in addr_raw else ""
        if iface and entry_if != iface and zone_if != iface:
            continue
        addr = _strip_zone(addr_raw).lower()
        try:
            addr = str(ipaddress.IPv6Address(addr))
        except ValueError:
            continue
        state = parts[4].strip().upper() if len(parts) >= 5 else ""
        mac = "" if mac_raw.lower() == "(incomplete)" else normalize_mac(mac_raw)
        entries.append(
            {
                "addr": addr,
                "mac_raw": mac_raw,
                "mac": mac,
                "iface": entry_if,
                "state": state,
            }
        )
    return entries


def _check_target_ndp_status(
    ndp_text: str,
    iface: str,
    target_ll6: str,
    xbox_mac: str,
) -> tuple[bool, str, list[str]]:
    """Return (target_reachable, discovered_ll6_for_mac, sorted_guas_for_mac)."""
    want_mac = normalize_mac(xbox_mac)
    has_want_mac = bool(want_mac and not is_redacted_mac(want_mac))
    want_target = _strip_zone(target_ll6).lower()
    if want_target:
        try:
            want_target = str(ipaddress.IPv6Address(want_target))
        except ValueError:
            pass
    global_net = ipaddress.IPv6Network("2000::/3")
    target_reachable = False
    ll6_candidates: list[tuple[int, str]] = []
    guas: list[str] = []

    for entry in _parse_ndp_entries(ndp_text, iface=iface):
        mac = entry["mac"]
        state = entry["state"]
        if not mac or is_redacted_mac(mac) or state in ("I", "W", "N"):
            continue
        addr = entry["addr"]
        if want_target and addr == want_target:
            if not has_want_mac or mac == want_mac:
                target_reachable = True
        if has_want_mac and mac == want_mac:
            ip_obj = ipaddress.IPv6Address(addr)
            if ip_obj.is_link_local:
                prio = 0 if state == "R" else (1 if state in ("S", "D", "P", "") else 2)
                tie = 0 if addr == want_target else 1
                ll6_candidates.append((prio * 10 + tie, addr))
            elif ip_obj in global_net and addr not in guas:
                guas.append(addr)

    ll6_candidates.sort(key=lambda item: (item[0], item[1]))
    discovered_ll6 = ll6_candidates[0][1] if ll6_candidates else ""
    return target_reachable, discovered_ll6, sorted(guas)


def build_mldv2_query(max_resp_ms: int = 500) -> bytes:
    """Build RFC 3810 MLDv2 General Query ICMPv6 message (Type 130, 28 bytes)."""
    mrc = max(1, min(32767, int(max_resp_ms)))
    return struct.pack("!BBHHH16sBBH", 130, 0, 0, mrc, 0, b"\x00" * 16, 0x02, 125, 0)


def _send_mldv2_query(iface: str, src_ll6: str) -> bool:
    """Send RFC 3810 MLDv2 General Query to ff02::1%iface with Router Alert option.

    Prompts LAN IPv6 hosts (including Xbox, which ignores multicast ping6 echo) to
    respond with an MLDv2 Report sourced from their link-local fe80:: address without
    modifying routing or configuration on any LAN device.
    """
    if not iface or not src_ll6:
        return False
    try:
        if_idx = socket.if_nametoindex(iface)
        sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("I", if_idx))
            hopopts_opt = getattr(socket, "IPV6_HOPOPTS", 49 if sys.platform == "darwin" else None)
            if hopopts_opt is not None:
                # RFC 2711 / RFC 3542 Hop-by-Hop Router Alert (MLD=0x0000), padded to 8 bytes
                try:
                    sock.setsockopt(
                        socket.IPPROTO_IPV6,
                        hopopts_opt,
                        bytes([0, 0, 5, 2, 0, 0, 1, 0]),
                    )
                except OSError:
                    pass
            sock.bind((_strip_zone(src_ll6), 0, 0, if_idx))
            sock.sendto(build_mldv2_query(500), ("ff02::1", 0, 0, if_idx))
            return True
        finally:
            sock.close()
    except OSError:
        return False


def _parse_tcpdump_src_ll6(td_out: str) -> str:
    """Extract IPv6 link-local source address from tcpdump -n output."""
    if not td_out:
        return ""
    m = re.search(
        r"\bIP6\s+(?:\([^)]*\)\s+)?(fe80:[0-9a-fA-F:]+)(?:\.\d+)?\s+>",
        td_out,
        re.IGNORECASE,
    )
    if not m:
        return ""
    try:
        ip_obj = ipaddress.IPv6Address(m.group(1))
        return str(ip_obj) if ip_obj.is_link_local else ""
    except ValueError:
        return ""


def _parse_tcpdump_src_ipv4(td_out: str) -> str:
    """Extract IPv4 source address from tcpdump -n output."""
    if not td_out:
        return ""
    m = re.search(
        r"\bIP\s+(?:\([^)]*\)\s+)?(\d+\.\d+\.\d+\.\d+)(?:\.\d+)?\s+>",
        td_out,
    )
    if not m:
        return ""
    try:
        ip_obj = ipaddress.IPv4Address(m.group(1))
        return str(ip_obj) if not ip_obj.is_unspecified else ""
    except ValueError:
        return ""


def _parse_arp_for_mac(arp_text: str, target_mac: str, iface: str = "") -> str:
    """Parse `arp -an` output and return IPv4 address for target_mac (preferring iface)."""
    want = normalize_mac(target_mac)
    if not want or is_redacted_mac(want) or not arp_text:
        return ""
    preferred = ""
    fallback = ""
    pattern = re.compile(
        r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{7,17})\s+on\s+(\S+)"
    )
    for line in arp_text.splitlines():
        m = pattern.search(line)
        if not m:
            continue
        ip_str, mac_raw, entry_if = m.group(1), m.group(2), m.group(3)
        norm = normalize_mac(mac_raw)
        if is_redacted_mac(norm) or norm != want:
            continue
        if iface and entry_if == iface:
            preferred = ip_str
            break
        if not fallback:
            fallback = ip_str
    return preferred or fallback


def _discover_xbox_ipv4(iface: str, xbox_mac: str, current_ip: str = "") -> str:
    """Verify or rediscover Xbox IPv4 address by MAC via ARP cache / passive capture."""
    want = normalize_mac(xbox_mac)
    if not want or is_redacted_mac(want):
        return current_ip

    _, arp_out, _ = _run_cmd(["arp", "-an"], timeout=2.5)
    found = _parse_arp_for_mac(arp_out, want, iface=iface)
    if found:
        return found

    if current_ip:
        _run_cmd(["ping", "-c", "1", "-W", "400", current_ip], timeout=1.5)
        _, arp_out, _ = _run_cmd(["arp", "-an"], timeout=2.5)
        found = _parse_arp_for_mac(arp_out, want, iface=iface)
        if found:
            return found

    # Passive 2s capture for any IPv4 packet sourced from Xbox MAC (catches DHCP IP changes)
    rc, td_out, _ = _run_cmd(
        ["tcpdump", "-c", "1", "-l", "-i", iface, "-n", f"ether src {want} and ip"],
        timeout=2.5,
    )
    if rc == 0 and td_out:
        captured = _parse_tcpdump_src_ipv4(td_out)
        if captured:
            return captured
    return ""


def _discover_xbox_ll6(
    iface: str,
    xbox_mac: str,
    hint_ll6: str = "",
    src_ll6: str = "",
) -> str:
    want = normalize_mac(xbox_mac)
    if not want or is_redacted_mac(want):
        return ""

    # 0) Check current NDP table first (instant when Xbox is already present)
    _, ndp_out, _ = _run_cmd(["ndp", "-an"], timeout=2.5)
    _, found_ll6, _ = _check_target_ndp_status(ndp_out, iface, hint_ll6, want)
    if found_ll6:
        return found_ll6

    # 1) Start tcpdump BEFORE firing active probes (MLDv2 General Query + ping6) so we never
    # miss fast link-local replies (Xbox drops multicast ping6 echo, but answers MLDv2 queries!)
    td_argv = [
        "tcpdump",
        "-c",
        "1",
        "-l",
        "-i",
        iface,
        "-n",
        f"ether src {want} and ip6 and src net fe80::/10",
    ]
    td_out = ""
    if os.geteuid() == 0:
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                td_argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.15)
            if src_ll6:
                _send_mldv2_query(iface, src_ll6)
            _run_cmd(["ping6", "-c", "2", "-i", "0.2", f"ff02::1%{iface}"], timeout=2.0)
            clean_hint = _strip_zone(hint_ll6)
            if clean_hint:
                _run_cmd(["ping6", "-c", "1", "-W", "500", f"{clean_hint}%{iface}"], timeout=1.2)
            td_out, _ = proc.communicate(timeout=4.0)
        except subprocess.TimeoutExpired:
            if proc is not None:
                proc.terminate()
                try:
                    td_out, _ = proc.communicate(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
        except OSError:
            pass
    else:
        _run_cmd(["ping6", "-c", "2", "-i", "0.2", f"ff02::1%{iface}"], timeout=2.5)
        clean_hint = _strip_zone(hint_ll6)
        if clean_hint:
            _run_cmd(["ping6", "-c", "1", "-W", "500", f"{clean_hint}%{iface}"], timeout=1.5)
        rc, out, _ = _run_cmd(td_argv, timeout=5.5)
        if rc == 0:
            td_out = out

    captured = _parse_tcpdump_src_ll6(td_out)
    if captured:
        return captured

    # 2) Re-check NDP table in case probes populated neighbor cache
    _, ndp_out, _ = _run_cmd(["ndp", "-an"], timeout=2.5)
    _, found_ll6, _ = _check_target_ndp_status(ndp_out, iface, hint_ll6, want)
    if found_ll6:
        return found_ll6
    return ""


def _ula_network_and_probe(ula_prefix: str, ula_gw: str) -> tuple[ipaddress.IPv6Network | None, str]:
    """Return (IPv6Network, probe_host_ip) where probe_host_ip != ula_gw."""
    gw_clean = _strip_zone(ula_gw).lower()
    net: ipaddress.IPv6Network | None = None
    if ula_prefix:
        try:
            net = ipaddress.IPv6Network(ula_prefix.strip(), strict=False)
        except ValueError:
            net = None
    if net is None and gw_clean:
        try:
            net = ipaddress.IPv6Network(f"{gw_clean}/64", strict=False)
        except ValueError:
            return None, ""
    if net is None:
        return None, ""
    try:
        gw_addr = ipaddress.IPv6Address(gw_clean) if gw_clean else None
    except ValueError:
        gw_addr = None
    offset = 2 if net.prefixlen <= 126 else 1
    probe = net.network_address + offset
    if gw_addr is not None and probe == gw_addr and net.prefixlen <= 125:
        probe = net.network_address + offset + 1
    return net, str(probe)


def _is_ula_route_on_iface(iface: str, ula_prefix: str, ula_gw: str) -> bool:
    """Verify kernel routes a host inside ula_prefix directly out of iface (not utun)."""
    if not iface:
        return False
    _, probe_ip = _ula_network_and_probe(ula_prefix, ula_gw)
    if not probe_ip:
        return False
    rc, out, _ = _run_cmd(["route", "-n", "get", "-inet6", probe_ip], timeout=3.0)
    if rc != 0:
        return False
    for line in out.splitlines():
        m = re.match(r"^\s*interface:\s*(\S+)", line)
        if m:
            return m.group(1).strip() == iface
    return False


def _iface_has_inet6(iface: str, addr: str) -> bool:
    target = _strip_zone(addr).lower()
    if not iface or not target:
        return False
    rc, out, _ = _run_cmd(["ifconfig", iface], timeout=3.0)
    if rc != 0:
        return False
    for line in out.splitlines():
        m = re.match(r"^\s*inet6\s+([^\s%]+)", line)
        if m and m.group(1).strip().lower() == target:
            return True
    return False


def _ensure_ula_alias_and_route(iface: str, ula_prefix: str, ula_gw: str) -> bool:
    """Ensure ula_gw alias exists on iface AND ula_prefix routes directly via iface."""
    gw = _strip_zone(ula_gw)
    if not iface or not gw:
        return False
    net, _ = _ula_network_and_probe(ula_prefix, gw)
    plen = str(net.prefixlen if net is not None else 64)

    if _iface_has_inet6(iface, gw) and _is_ula_route_on_iface(iface, ula_prefix, gw):
        return True

    # Bounce alias cleanly so macOS rebuilds the LSO prefix & UC cloning route
    _run_cmd(["ifconfig", iface, "inet6", gw, "-alias"], timeout=5.0)
    _run_cmd(["ifconfig", iface, "inet6", gw, "prefixlen", plen, "alias"], timeout=5.0)
    if _is_ula_route_on_iface(iface, ula_prefix, gw):
        return True

    # Fallback: explicitly install cloning on-link route to beat utun 8000::/1
    if net is not None:
        rc, _, _ = _run_cmd(
            ["route", "-n", "add", "-inet6", str(net), "-interface", iface, "-cloning"],
            timeout=5.0,
        )
        if rc != 0:
            _run_cmd(
                ["route", "-n", "change", "-inet6", str(net), "-interface", iface, "-cloning"],
                timeout=5.0,
            )
    return _is_ula_route_on_iface(iface, ula_prefix, gw)


def _persist_config_fields(cfg_path: Path | None, updates: dict[str, Any]) -> None:
    """Persist discovered fields (e.g. xbox_ll6 / xbox_ip) to config.local.json preserving owner."""
    if not cfg_path or not updates or not cfg_path.exists():
        return
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return
        changed = False
        for key, val in updates.items():
            if val is None or val == "":
                continue
            cur = raw.get(key)
            if cur != val:
                raw[key] = val
                changed = True
        if not changed:
            return
        st = cfg_path.stat()
        atomic_write_text(cfg_path, json.dumps(raw, indent=2, ensure_ascii=False) + "\n", mode=0o644)
        if os.geteuid() == 0:
            try:
                os.chown(cfg_path, st.st_uid, st.st_gid)
            except OSError:
                pass
    except (OSError, json.JSONDecodeError):
        pass


def _persist_xbox_ll6(cfg_path: Path | None, new_ll6: str) -> None:
    """Persist a newly discovered Xbox fe80:: back to config.local.json preserving owner."""
    clean = _strip_zone(new_ll6).lower()
    if clean:
        _persist_config_fields(cfg_path, {"xbox_ll6": clean})


def _ensure_forwarding_sysctls() -> None:
    """Verify IPv4/IPv6 forwarding & redirect sysctls (self-heal after macOS sleep/wake)."""
    desired = (
        ("net.inet.ip.forwarding", "1"),
        ("net.inet.ip.redirect", "0"),
        ("net.inet6.ip6.forwarding", "1"),
        ("net.inet6.ip6.redirect", "0"),
    )
    to_fix: list[str] = []
    for key, want in desired:
        rc, out, _ = _run_cmd(["sysctl", "-n", key], timeout=2.0)
        if rc == 0 and out.strip() != want:
            to_fix.append(f"{key}={want}")
    if to_fix:
        _run_cmd(["sysctl", "-w", *to_fix], timeout=5.0)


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
        _ensure_ula_alias_and_route(cfg.iface, cfg.ula_prefix, cfg.ula_gw)
    if cfg.enable_pf_nat and cfg.iface and cfg.xbox_ip:
        _install_pf_nat(cfg.iface, cfg.xbox_ip)
    return prev_tcp


_UNREACHABLE_REDISCOVER_THRESHOLD = 2


def _run_daemon_loop(
    cfg: AppConfig,
    interval: int = 30,
    prev_tcp_sysctls: dict[str, int] | None = None,
    cfg_path: Path | None = LOCAL_CONFIG_PATH,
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
    last_known_ll6 = target_ll6
    active_xbox_ip = (cfg.xbox_ip or "").strip()
    target_reachable = False
    xbox_guas: list[str] = []
    ula_route_active = _is_ula_route_on_iface(iface, cfg.ula_prefix, cfg.ula_gw) if (iface and cfg.ula_gw) else True
    unreachable_streak = 0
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
                "xbox_ip": active_xbox_ip or None,
                "target_ll6": target_ll6 or None,
                "target_reachable": target_reachable,
                "xbox_guas": xbox_guas,
                "ula_route_active": ula_route_active,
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
            # Self-heal kernel forwarding/redirect sysctls (e.g. after sleep/wake)
            _ensure_forwarding_sysctls()

            # Refresh local interface MAC / link-local if missing or changed
            det_mac, det_ll6 = _read_iface_mac_and_ll6(iface)
            if det_ll6:
                src_ll6 = _strip_zone(det_ll6)
            if not mac_ether or is_redacted_mac(mac_ether):
                mac_ether = _resolve_usable_mac(cfg.mac_ether, det_mac)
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

            # Track Xbox IPv4 changes (DHCP lease change) via MAC and refresh pf NAT rule
            if cfg.xbox_mac and not is_redacted_mac(cfg.xbox_mac):
                _, arp_out, _ = _run_cmd(["arp", "-an"], timeout=2.0)
                live_ip = _parse_arp_for_mac(arp_out, cfg.xbox_mac, iface=iface)
                if not live_ip and not target_reachable:
                    live_ip = _discover_xbox_ipv4(iface, cfg.xbox_mac, current_ip=active_xbox_ip)
                if live_ip and live_ip != active_xbox_ip:
                    active_xbox_ip = live_ip
                    if cfg.enable_pf_nat and iface:
                        try:
                            _install_pf_nat(iface, active_xbox_ip)
                        except Exception:
                            pass
                    _persist_config_fields(cfg_path, {"xbox_ip": active_xbox_ip})

            if iface and cfg.ula_gw:
                ula_route_active = _is_ula_route_on_iface(iface, cfg.ula_prefix, cfg.ula_gw)
                if not ula_route_active:
                    ula_route_active = _ensure_ula_alias_and_route(iface, cfg.ula_prefix, cfg.ula_gw)

            if not target_ll6:
                target_ll6 = _discover_xbox_ll6(
                    iface, cfg.xbox_mac, hint_ll6=last_known_ll6, src_ll6=src_ll6
                )
                if not target_ll6:
                    target_reachable = False
                    last_err = "Waiting for Xbox IPv6 link-local (fe80::) via MLDv2/NDP/tcpdump."
                    _flush_state(last_err)
                    for _ in range(10):
                        if _STOP_REQUESTED:
                            break
                        time.sleep(0.5)
                    continue
                last_known_ll6 = target_ll6
                did_burst = False
                unreachable_streak = 0
                _persist_xbox_ll6(cfg_path, target_ll6)

            burst = 3 if not did_burst else 1
            send_ok = False
            try:
                pkt = build_ra(mac_ether, pio, rio, dns_ips, lifetime=1800, prf=1)
                for i in range(burst):
                    if _STOP_REQUESTED:
                        break
                    _send_ra_packet(iface, src_ll6, target_ll6, pkt)
                    packets_sent += 1
                    last_sent_at = _utc_now_iso()
                    last_err = None
                    send_ok = True
                    _flush_state(None)
                    if burst > 1 and i < burst - 1:
                        time.sleep(1.0)
                did_burst = True
            except Exception as exc:  # pragma: no cover - runtime socket guard
                last_err = str(exc)
                target_reachable = False
                _flush_state(last_err)

            if send_ok and not _STOP_REQUESTED:
                time.sleep(0.5 if burst > 1 else 1.0)
                _, ndp_out, _ = _run_cmd(["ndp", "-an"], timeout=2.5)
                reachable, mac_ll6, found_guas = _check_target_ndp_status(
                    ndp_out, iface, target_ll6, cfg.xbox_mac
                )
                if found_guas:
                    xbox_guas = found_guas
                if reachable:
                    target_reachable = True
                    unreachable_streak = 0
                    last_err = None
                    _persist_xbox_ll6(cfg_path, target_ll6)
                    _flush_state(None)
                elif mac_ll6 and mac_ll6 != target_ll6:
                    target_ll6 = mac_ll6
                    last_known_ll6 = mac_ll6
                    target_reachable = True
                    unreachable_streak = 0
                    did_burst = False
                    last_err = None
                    _persist_xbox_ll6(cfg_path, target_ll6)
                    _flush_state(None)
                    continue
                else:
                    target_reachable = False
                    unreachable_streak = (
                        _UNREACHABLE_REDISCOVER_THRESHOLD
                        if burst > 1
                        else unreachable_streak + 1
                    )
                    if cfg.xbox_mac and not is_redacted_mac(cfg.xbox_mac):
                        if unreachable_streak >= _UNREACHABLE_REDISCOVER_THRESHOLD:
                            rediscovered = _discover_xbox_ll6(
                                iface, cfg.xbox_mac, hint_ll6=last_known_ll6, src_ll6=src_ll6
                            )
                            if rediscovered:
                                changed = rediscovered != target_ll6
                                target_ll6 = rediscovered
                                last_known_ll6 = rediscovered
                                target_reachable = True
                                unreachable_streak = 0
                                last_err = None
                                _persist_xbox_ll6(cfg_path, target_ll6)
                                if changed:
                                    did_burst = False
                                    _flush_state(None)
                                    continue
                                _flush_state(None)
                            else:
                                last_known_ll6 = target_ll6
                                target_ll6 = ""
                                did_burst = False
                                last_err = (
                                    f"Xbox link-local {last_known_ll6} unreachable in NDP; "
                                    f"re-discovering via MAC {cfg.xbox_mac}."
                                )
                                _flush_state(last_err)
                        else:
                            last_err = (
                                f"Xbox link-local {target_ll6} unreachable in NDP "
                                f"({unreachable_streak}/{_UNREACHABLE_REDISCOVER_THRESHOLD})."
                            )
                            _flush_state(last_err)
                    else:
                        last_err = f"Xbox link-local {target_ll6} unreachable in NDP."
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
                "xbox_ip": active_xbox_ip or None,
                "target_ll6": target_ll6 or None,
                "target_reachable": False,
                "xbox_guas": [],
                "ula_route_active": False,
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


def cmd_up(
    cfg: AppConfig,
    daemonize: bool = False,
    interval: int = 30,
    cfg_path: Path | None = LOCAL_CONFIG_PATH,
) -> int:
    if os.geteuid() != 0:
        print("Error: gateway-up / ra_daemon up requires root (run with sudo).", file=sys.stderr)
        return 1

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if daemonize:
        try:
            from xbox_proxy.launchd import start_launchd_gateway_if_installed

            if start_launchd_gateway_if_installed():
                return 0
        except Exception:
            pass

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

    return _run_daemon_loop(cfg, interval=interval, prev_tcp_sysctls=prev_tcp, cfg_path=cfg_path)


def cmd_down(cfg: AppConfig) -> int:
    if os.geteuid() != 0:
        print("Error: gateway-down / ra_daemon down requires root (run with sudo).", file=sys.stderr)
        return 1

    # Unload launchd KeepAlive daemon first so it won't immediately respawn ra_daemon
    try:
        from xbox_proxy.launchd import stop_launchd_gateway_if_loaded

        stop_launchd_gateway_if_loaded()
    except Exception:
        pass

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
        net, _ = _ula_network_and_probe(cfg.ula_prefix, cfg.ula_gw)
        if net is not None:
            _run_cmd(["route", "-n", "delete", "-inet6", str(net)], timeout=5.0)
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
            "target_reachable": False,
            "xbox_guas": [],
            "ula_route_active": False,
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
    cfg_path = Path(args.config)
    cfg = load_config(cfg_path)
    if args.command == "up":
        return cmd_up(cfg, daemonize=args.daemon, interval=args.interval, cfg_path=cfg_path)
    return cmd_down(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
