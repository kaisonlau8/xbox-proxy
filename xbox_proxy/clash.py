"""Clash/Mihomo controller client, config transforms, and Verge persistence."""

from __future__ import annotations

import copy
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
from typing import Any
import urllib.parse

import yaml

from .config import (
    BACKUP_DIR,
    AppConfig,
    atomic_write_text,
)

XBOX_GROUP_NAME = "Xbox"
XBOX_TURBO_GROUP_NAME = "Xbox-Turbo"
SCRIPT_BEGIN_MARKER = "/* BEGIN XBOX-PROXY */"
SCRIPT_END_MARKER = "/* END XBOX-PROXY */"

_EXCLUDED_PROXY_SUBSTRINGS: tuple[str, ...] = (
    "剩余",
    "流量",
    "到期",
    "过期",
    "官网",
    "网址",
    "地址",
    "重置",
    "套餐",
    "群",
    "频道",
    "通知",
    "公告",
    "expire",
    "traffic",
    "website",
    "plan",
)

_HIGH_MULTIPLIER_RE = re.compile(
    r"(?i)(?:^|[^0-9.])([2-9]\d*|[1-9]\.[5-9])\s*(?:x|倍)|高倍"
)

_REGION_PRIORITY_KEYWORDS: tuple[tuple[int, tuple[str, ...]], ...] = (
    (0, ("hk", "hong kong", "hongkong", "香港", "深港", "沪港")),
    (1, ("tw", "taiwan", "台湾", "台北", "台")),
    (2, ("sg", "singapore", "新加坡", "狮城")),
    (3, ("jp", "japan", "日本", "东京", "大阪")),
)


def is_excluded_auto_proxy(name: str) -> bool:
    """Return True for subscription info banners or high-multiplier nodes."""
    if not isinstance(name, str) or not name.strip():
        return True
    lowered = name.strip().lower()
    if any(tok in lowered for tok in _EXCLUDED_PROXY_SUBSTRINGS):
        return True
    if _HIGH_MULTIPLIER_RE.search(name):
        return True
    return False


def _region_rank(name: str) -> int:
    low = (name or "").lower()
    for rank, keys in _REGION_PRIORITY_KEYWORDS:
        if any(k in low for k in keys):
            return rank
    return 99


def select_turbo_proxy_names(
    raw_cfg: dict[str, Any],
    app_cfg: AppConfig,
    delay_map: dict[str, int] | None = None,
) -> list[str]:
    """Select distinct low-latency, non-dummy, low-multiplier proxies for Xbox-Turbo."""
    max_nodes = max(2, min(32, int(getattr(app_cfg, "turbo_max_nodes", 10) or 10)))
    max_delay = max(20, min(500, int(getattr(app_cfg, "turbo_max_delay_ms", 80) or 80)))
    delays = delay_map or {}

    candidates: list[dict[str, Any]] = []
    for p in raw_cfg.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "").strip()
        if not name or is_excluded_auto_proxy(name):
            continue
        server = str(p.get("server") or "").strip().lower()
        try:
            port = int(p.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        sni = str(p.get("servername") or p.get("sni") or "").strip().lower()
        endpoint_key = (server, port, sni) if server else (name, 0, "")
        raw_d = delays.get(name)
        delay = int(raw_d) if isinstance(raw_d, (int, float)) and raw_d > 0 else 0
        candidates.append(
            {
                "name": name,
                "key": endpoint_key,
                "delay": delay,
                "region": _region_rank(name),
            }
        )

    if not candidates:
        return ["DIRECT"]

    has_delays = any(c["delay"] > 0 for c in candidates)
    if has_delays:
        fast = [c for c in candidates if 0 < c["delay"] <= max_delay]
        fast.sort(key=lambda c: (c["delay"], c["region"], c["name"]))
        others = [c for c in candidates if c not in fast]
        others.sort(key=lambda c: (0 if c["delay"] > 0 else 1, c["delay"] if c["delay"] > 0 else 999999, c["region"], c["name"]))
        # Only fall back to slower nodes if we didn't find enough within max_delay
        ordered = fast if len(fast) >= 2 else [*fast, *others]
    else:
        ordered = sorted(candidates, key=lambda c: (c["region"], c["name"]))

    selected: list[str] = []
    seen_endpoints: set[tuple[str, int, str]] = set()
    for item in ordered:
        if len(selected) >= max_nodes:
            break
        if item["key"] in seen_endpoints:
            continue
        seen_endpoints.add(item["key"])
        selected.append(item["name"])

    return selected or ["DIRECT"]

XBOX_FAKE_IP_FILTER: tuple[str, ...] = (
    "+.msftconnecttest.com",
    "*.msftncsi.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "ntp.*.com",
    "*.ipv6.microsoft.com",
    "teredo.ipv6.microsoft.com",
    "xbox.ipv6.microsoft.com",
    "xbox.*.microsoft.com",
    "stun.*.*",
    "stun.*.*.*",
    "+.stun.*.*",
    "+.stun.*.*.*",
)

XBOX_SERVICE_DIRECT_SUFFIXES: tuple[str, ...] = (
    "ipv6.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "time.windows.com",
)

XBOX_CDN_DIRECT_SUFFIXES: tuple[str, ...] = (
    "dlassets.xboxlive.com",
    "assets1.xboxlive.com",
    "assets2.xboxlive.com",
    "d1.xboxlive.com",
    "d2.xboxlive.com",
    "xvcf1.xboxlive.com",
    "xvcf2.xboxlive.com",
    "dl.delivery.mp.microsoft.com",
    "update.xboxlive.com",
)

_LEGACY_DIRECT_SUFFIXES: tuple[str, ...] = (
    "tlu.dl.delivery.mp.microsoft.com",
)

XBOX_SMART_DIRECT_SUFFIXES: tuple[str, ...] = (
    *XBOX_SERVICE_DIRECT_SUFFIXES,
    *XBOX_CDN_DIRECT_SUFFIXES,
)

XBOX_CDN_DOH_SERVERS: tuple[str, ...] = (
    "https://223.5.5.5/dns-query#DIRECT",
)

XBOX_SNIFFER_SKIP_DOMAINS: tuple[str, ...] = (
    "Mijia Cloud",
    "+.push.apple.com",
    "+.lan",
    "+.local",
    "+.internal",
    "+.ts.net",
    "+.tailscale.com",
)

_PREFERRED_GROUPS: tuple[str, ...] = (
    "PROXY",
    "Proxy",
    "AUTO",
    "auto",
)

VALID_TUN_STACKS = frozenset({"mixed", "system", "gvisor", "mips"})


def _normalize_tun_stack(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    return val if val in VALID_TUN_STACKS else ""

_BUILTIN_PROXY_TYPES = frozenset(
    {
        "Direct",
        "Reject",
        "RejectDrop",
        "Pass",
        "Compatible",
        "Selector",
        "URLTest",
        "Fallback",
        "LoadBalance",
        "Relay",
    }
)

DEFAULT_CLASH_VERGE_DIR = Path(
    "~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
).expanduser()

_BACKUP_META_NAME = "backup_meta.json"
_SCRIPT_BLOCK_RE = re.compile(
    r"\s*/\* BEGIN XBOX-PROXY \*/.*?/\* END XBOX-PROXY \*/\s*",
    re.DOTALL,
)


class MihomoError(RuntimeError):
    """Raised when communicating with the Mihomo controller fails."""


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection over a local Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _discover_default_socket() -> str:
    """Return the default Clash Verge Rev Unix socket if it exists."""
    uid = os.getuid()
    candidates = [
        Path(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
        Path("/var/run/verge-mihomo.sock"),
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return ""


def _resolve_clash_verge_dir(app_cfg: AppConfig) -> Path:
    if app_cfg.clash_verge_dir:
        return Path(app_cfg.clash_verge_dir).expanduser()
    return DEFAULT_CLASH_VERGE_DIR


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _clean_ip(raw: str) -> str:
    if not raw:
        return ""
    return raw.split("%", 1)[0].split("/", 1)[0].strip().lower()


def _valid_ipv4(raw: str) -> str:
    cleaned = _clean_ip(raw)
    if not cleaned:
        return ""
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError:
        return ""


def _valid_ipv6(raw: str) -> str:
    cleaned = _clean_ip(raw)
    if not cleaned:
        return ""
    try:
        return str(ipaddress.IPv6Address(cleaned))
    except ValueError:
        return ""


def _valid_ipv6_net(raw: str) -> ipaddress.IPv6Network | None:
    if not raw:
        return None
    try:
        return ipaddress.IPv6Network(raw.strip(), strict=False)
    except ValueError:
        return None


def _valid_ipv4_net(raw: str) -> ipaddress.IPv4Network | None:
    if not raw:
        return None
    try:
        return ipaddress.IPv4Network(raw.strip(), strict=False)
    except ValueError:
        return None


class MihomoClient:
    """Synchronous controller client for Mihomo Unix socket or HTTP API."""

    def __init__(
        self,
        socket_path: str = "",
        http_url: str = "",
        secret: str = "",
        timeout: float = 5.0,
    ) -> None:
        self.socket_path = (socket_path or "").strip()
        self.http_url = (http_url or "").strip().rstrip("/")
        self.secret = (secret or "").strip()
        self.timeout = timeout

    @classmethod
    def from_config(cls, app_cfg: AppConfig, timeout: float = 5.0) -> "MihomoClient":
        sock = app_cfg.mihomo_socket or _discover_default_socket()
        return cls(
            socket_path=sock,
            http_url=app_cfg.mihomo_http,
            secret=app_cfg.mihomo_secret,
            timeout=timeout,
        )

    @property
    def endpoint_label(self) -> str:
        if self.socket_path:
            return f"unix://{self.socket_path}"
        if self.http_url:
            return self.http_url
        return "unconfigured"

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        eff_timeout = self.timeout if timeout is None else timeout
        headers: dict[str, str] = {"Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        conn: http.client.HTTPConnection
        req_path = path
        if self.socket_path:
            conn = _UnixHTTPConnection(self.socket_path, timeout=eff_timeout)
        elif self.http_url:
            parsed = urllib.parse.urlparse(self.http_url)
            if not parsed.hostname:
                raise MihomoError(f"Invalid Mihomo HTTP URL: {self.http_url}")
            if self.secret:
                headers["Authorization"] = f"Bearer {self.secret}"
            if parsed.scheme == "https":
                conn = http.client.HTTPSConnection(
                    parsed.hostname, parsed.port or 443, timeout=eff_timeout
                )
            else:
                conn = http.client.HTTPConnection(
                    parsed.hostname, parsed.port or 80, timeout=eff_timeout
                )
            if parsed.path and parsed.path != "/":
                req_path = parsed.path.rstrip("/") + path
        else:
            raise MihomoError("No Mihomo Unix socket or HTTP controller configured")

        try:
            conn.request(method, req_path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            raise MihomoError(f"{method} {path} failed: {exc}") from exc
        finally:
            conn.close()

        text = raw.decode("utf-8", errors="replace") if raw else ""
        if resp.status >= 400:
            raise MihomoError(f"{method} {path} returned HTTP {resp.status}: {text[:240]}")
        if resp.status == 204 or not text.strip():
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise MihomoError(f"{method} {path} returned invalid JSON: {exc}") from exc

    def get_version(self) -> dict[str, Any]:
        data = self._request("GET", "/version")
        return data if isinstance(data, dict) else {}

    def get_configs(self) -> dict[str, Any]:
        data = self._request("GET", "/configs")
        return data if isinstance(data, dict) else {}

    def get_proxies(self) -> dict[str, Any]:
        data = self._request("GET", "/proxies")
        return data if isinstance(data, dict) else {}

    def select_proxy(self, group: str, name: str) -> None:
        encoded_group = urllib.parse.quote(group, safe="")
        self._request("PUT", f"/proxies/{encoded_group}", body={"name": name})

    def test_proxy_delay(
        self,
        name: str,
        url: str = "https://www.gstatic.com/generate_204",
        timeout: int = 4000,
    ) -> int | None:
        encoded_name = urllib.parse.quote(name, safe="")
        query = urllib.parse.urlencode({"url": url, "timeout": str(timeout)})
        req_timeout = max(self.timeout, timeout / 1000.0 + 2.0)
        data = self._request("GET", f"/proxies/{encoded_name}/delay?{query}", timeout=req_timeout)
        if isinstance(data, dict) and isinstance(data.get("delay"), (int, float)):
            return int(data["delay"])
        return None

    def get_connections(self) -> dict[str, Any]:
        data = self._request("GET", "/connections")
        return data if isinstance(data, dict) else {}

    def close_connection(self, conn_id: str) -> None:
        encoded_id = urllib.parse.quote(conn_id, safe="")
        self._request("DELETE", f"/connections/{encoded_id}")

    def get_rules(self) -> dict[str, Any]:
        data = self._request("GET", "/rules")
        return data if isinstance(data, dict) else {}

    def reload_config_payload(self, yaml_str: str) -> None:
        self._request("PUT", "/configs?force=true", body={"payload": yaml_str}, timeout=10.0)

    def flush_fakeip_cache(self) -> None:
        self._request("POST", "/cache/fakeip/flush")


def _xbox_source_cidrs(app_cfg: AppConfig) -> list[str]:
    cidrs: list[str] = []
    v4 = _valid_ipv4(app_cfg.xbox_ip)
    if v4:
        cidrs.append(f"{v4}/32")
    ula_net = _valid_ipv6_net(app_cfg.ula_prefix)
    if ula_net:
        cidrs.append(str(ula_net))
    for raw_gua in app_cfg.xbox_guas or []:
        v6 = _valid_ipv6(raw_gua)
        if v6:
            cidrs.append(f"{v6}/128")
    return _dedupe(cidrs)


def build_xbox_rules(app_cfg: AppConfig) -> list[str]:
    """Build top-priority dual-stack Mihomo rules for Xbox traffic."""
    rules: list[str] = []
    v4 = _valid_ipv4(app_cfg.xbox_ip)
    lan_cidr = app_cfg.lan_cidr()
    ula_net = _valid_ipv6_net(app_cfg.ula_prefix)
    src_cidrs = _xbox_source_cidrs(app_cfg)

    # 1) LAN & link-local safety guards (never send LAN/fe80 traffic to proxy)
    if v4 and lan_cidr:
        rules.append(
            f"AND,((SRC-IP-CIDR,{v4}/32),(IP-CIDR,{lan_cidr},no-resolve)),DIRECT"
        )
    if ula_net:
        rules.append(
            f"AND,((SRC-IP-CIDR,{ula_net}),(IP-CIDR6,fe80::/10,no-resolve)),DIRECT"
        )

    # 2) Optional UDP:443 QUIC fallback (forces YouTube/streaming over TCP cleanly)
    if getattr(app_cfg, "block_quic", True) and src_cidrs:
        for cidr in src_cidrs:
            rules.append(
                f"AND,((SRC-IP-CIDR,{cidr}),(NETWORK,udp),(DST-PORT,443)),REJECT"
            )

    # 3) In turbo mode, stripe Xbox CDN/:80 downloads across Xbox-Turbo round-robin
    if app_cfg.mode == "turbo" and src_cidrs:
        for cidr in src_cidrs:
            for suffix in XBOX_CDN_DIRECT_SUFFIXES:
                rules.append(
                    f"AND,((SRC-IP-CIDR,{cidr}),(DOMAIN-SUFFIX,{suffix})),{XBOX_TURBO_GROUP_NAME}"
                )
            rules.append(
                f"AND,((SRC-IP-CIDR,{cidr}),(NETWORK,tcp),(DST-PORT,80)),{XBOX_TURBO_GROUP_NAME}"
            )

    # 4) In smart mode, scope Xbox CDN/NCSI/NTP/Teredo DIRECT rules strictly to Xbox sources
    if app_cfg.mode == "smart" and src_cidrs:
        for cidr in src_cidrs:
            for suffix in XBOX_SMART_DIRECT_SUFFIXES:
                rules.append(
                    f"AND,((SRC-IP-CIDR,{cidr}),(DOMAIN-SUFFIX,{suffix})),DIRECT"
                )

    # 5) Catch-all dual-stack rules routing all remaining Xbox IPv4 + IPv6 to Xbox group
    for cidr in src_cidrs:
        rules.append(f"SRC-IP-CIDR,{cidr},{XBOX_GROUP_NAME},no-resolve")

    return _dedupe(rules)


def is_xbox_rule(rule_str: str, app_cfg: AppConfig | None = None) -> bool:
    """Return True if a Mihomo rule string is managed by xbox-proxy."""
    if not isinstance(rule_str, str):
        return False
    s = rule_str.strip()
    if not s:
        return False

    # Any catch-all rule targeting the Xbox or Xbox-Turbo group
    if s.startswith("SRC-IP-CIDR,") and (
        s.endswith(f",{XBOX_GROUP_NAME},no-resolve")
        or s.endswith(f",{XBOX_GROUP_NAME}")
        or s.endswith(f",{XBOX_TURBO_GROUP_NAME},no-resolve")
        or s.endswith(f",{XBOX_TURBO_GROUP_NAME}")
    ):
        return True

    if s.startswith("AND,((SRC-IP-CIDR,"):
        if (
            s.endswith(f",{XBOX_GROUP_NAME}")
            or s.endswith(f",{XBOX_GROUP_NAME},no-resolve")
            or s.endswith(f",{XBOX_TURBO_GROUP_NAME}")
            or s.endswith(f",{XBOX_TURBO_GROUP_NAME},no-resolve")
        ):
            return True
        if "(NETWORK,udp),(DST-PORT,443)" in s and (
            s.endswith(",REJECT") or s.endswith(",REJECT-DROP")
        ):
            ula_str = (
                str(_valid_ipv6_net(app_cfg.ula_prefix))
                if app_cfg and _valid_ipv6_net(app_cfg.ula_prefix)
                else "fd58:626f:7836::/64"
            )
            if f"SRC-IP-CIDR,{ula_str}" in s:
                return True
            if app_cfg:
                v4 = _valid_ipv4(app_cfg.xbox_ip)
                if v4 and f"SRC-IP-CIDR,{v4}/32" in s:
                    return True
                for raw_gua in app_cfg.xbox_guas or []:
                    gua = _valid_ipv6(raw_gua)
                    if gua and f"SRC-IP-CIDR,{gua}/128" in s:
                        return True
            else:
                return True
        if s.endswith(",DIRECT"):
            known_direct_suffixes = (*XBOX_SMART_DIRECT_SUFFIXES, *_LEGACY_DIRECT_SUFFIXES)
            # Matches our ULA fe80:: guard
            ula_str = (
                str(_valid_ipv6_net(app_cfg.ula_prefix))
                if app_cfg and _valid_ipv6_net(app_cfg.ula_prefix)
                else "fd58:626f:7836::/64"
            )
            if f"SRC-IP-CIDR,{ula_str}" in s:
                if "IP-CIDR6,fe80::/10" in s:
                    return True
                for suffix in known_direct_suffixes:
                    if f"(DOMAIN-SUFFIX,{suffix})" in s:
                        return True
            if app_cfg:
                v4 = _valid_ipv4(app_cfg.xbox_ip)
                lan_cidr = app_cfg.lan_cidr()
                if v4 and f"SRC-IP-CIDR,{v4}/32" in s:
                    if lan_cidr and f"IP-CIDR,{lan_cidr}" in s:
                        return True
                    for suffix in known_direct_suffixes:
                        if f"(DOMAIN-SUFFIX,{suffix})" in s:
                            return True
                for raw_gua in app_cfg.xbox_guas or []:
                    gua = _valid_ipv6(raw_gua)
                    if gua and f"SRC-IP-CIDR,{gua}/128" in s:
                        for suffix in known_direct_suffixes:
                            if f"(DOMAIN-SUFFIX,{suffix})" in s:
                                return True
            else:
                if "IP-CIDR6,fe80::/10" in s:
                    return True
                for suffix in known_direct_suffixes:
                    if f"(DOMAIN-SUFFIX,{suffix})" in s:
                        return True
    return False


def _build_xbox_group_proxies(raw_cfg: dict[str, Any]) -> list[str]:
    """Choose candidate proxies/groups for the Xbox select group."""
    existing_groups = [
        g.get("name")
        for g in (raw_cfg.get("proxy-groups") or [])
        if isinstance(g, dict)
        and isinstance(g.get("name"), str)
        and g.get("name") not in (XBOX_GROUP_NAME, XBOX_TURBO_GROUP_NAME)
    ]
    preferred: list[str] = []
    for name in _PREFERRED_GROUPS:
        if name in existing_groups:
            preferred.append(name)
    for name in existing_groups:
        if name not in preferred and name not in ("DIRECT", "REJECT", "REJECT-DROP", "PASS"):
            preferred.append(name)

    leaf_names = [
        p.get("name")
        for p in (raw_cfg.get("proxies") or [])
        if isinstance(p, dict) and isinstance(p.get("name"), str)
    ]
    candidates = _dedupe([*preferred, *leaf_names, "DIRECT"])
    return candidates or ["DIRECT"]


def _host_matches_suffixes(host: str, suffixes: tuple[str, ...]) -> bool:
    h = (host or "").strip().lower().strip(".")
    if not h:
        return False
    return any(h == s or h.endswith("." + s) for s in suffixes)


def _clean_cdn_hosts(raw_hosts: Any) -> dict[str, str]:
    if not isinstance(raw_hosts, dict):
        return {}
    cleaned: dict[str, str] = {}
    for k, v in raw_hosts.items():
        if isinstance(k, str) and isinstance(v, str):
            hk = k.strip().lower().strip(".")
            hv = v.strip()
            if hk and hv:
                cleaned[hk] = hv
    return cleaned


def transform_mihomo_config(
    raw_cfg: dict[str, Any],
    app_cfg: AppConfig,
    delay_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Idempotently transform a Mihomo YAML config dict for dual-stack Xbox proxying."""
    cfg = copy.deepcopy(raw_cfg) if isinstance(raw_cfg, dict) else {}
    cfg["allow-lan"] = True
    if getattr(app_cfg, "tcp_concurrent", True):
        cfg["tcp-concurrent"] = True

    # DNS fake-ip-range6 (align with ULA RA RIO so Xbox chooses ULA source via RFC 6724)
    # and fake-ip-filter (deduplicated + Xbox NCSI/NTP/Teredo/STUN)
    dns = cfg.get("dns")
    if not isinstance(dns, dict):
        dns = {}
        cfg["dns"] = dns
    fake_ip6_net = _valid_ipv6_net(getattr(app_cfg, "fake_ip6_range", ""))
    if fake_ip6_net is not None:
        dns["fake-ip-range6"] = str(fake_ip6_net)
    existing_filter = [str(x) for x in (dns.get("fake-ip-filter") or []) if x]
    dns["fake-ip-filter"] = _dedupe([*existing_filter, *XBOX_FAKE_IP_FILTER])

    # Direct AliDNS DoH policy for Xbox CDN suffixes (avoids overseas Akamai routing)
    if getattr(app_cfg, "cdn_doh_policy", True):
        ns_policy = dns.get("nameserver-policy")
        if not isinstance(ns_policy, dict):
            ns_policy = {}
            dns["nameserver-policy"] = ns_policy
        for suffix in XBOX_CDN_DIRECT_SUFFIXES:
            ns_policy[f"+.{suffix}"] = list(XBOX_CDN_DOH_SERVERS)

    # Strip previous Xbox CDN pinned hosts, then merge current cdn_hosts if non-empty
    hosts = cfg.get("hosts")
    if isinstance(hosts, dict):
        hosts = {
            k: v
            for k, v in hosts.items()
            if not _host_matches_suffixes(str(k), XBOX_CDN_DIRECT_SUFFIXES)
        }
    else:
        hosts = {}
    cdn_hosts = _clean_cdn_hosts(getattr(app_cfg, "cdn_hosts", None))
    if cdn_hosts:
        dns["use-hosts"] = True
        hosts.update(cdn_hosts)
    if hosts or "hosts" in cfg:
        cfg["hosts"] = hosts

    # TUN dns-hijack (UDP + TCP port 53), Endpoint-Independent NAT (Full-Cone for Xbox
    # Teredo/QoS/MTU probes), safe MTU cap (<=1500), and optional stack override
    tun = cfg.get("tun")
    if not isinstance(tun, dict):
        tun = {}
        cfg["tun"] = tun
    existing_hijack = [str(x) for x in (tun.get("dns-hijack") or []) if x]
    tun["dns-hijack"] = _dedupe([*existing_hijack, "any:53", "tcp://any:53"])
    tun_stack = _normalize_tun_stack(getattr(app_cfg, "tun_stack", ""))
    if tun_stack:
        tun["stack"] = tun_stack
    tun["endpoint-independent-nat"] = True
    try:
        cur_mtu = int(tun.get("mtu") or 0)
    except (TypeError, ValueError):
        cur_mtu = 0
    if cur_mtu <= 0 or cur_mtu > 1500:
        tun["mtu"] = 1500
    tun["processors-per-channel"] = 4

    # AnyTLS parallel stream unlock (disable outer TLS multiplexing across concurrent streams)
    if getattr(app_cfg, "anytls_disable_reuse", True) and isinstance(cfg.get("proxies"), list):
        for proxy in cfg["proxies"]:
            if isinstance(proxy, dict) and str(proxy.get("type") or "").lower() == "anytls":
                proxy["disable-reuse"] = True

    # SNI sniffer override (guards against leaked/poisoned DNS answers)
    if getattr(app_cfg, "enable_sniffer", True):
        existing_sniffer = cfg.get("sniffer") if isinstance(cfg.get("sniffer"), dict) else {}
        existing_skip = [str(x) for x in (existing_sniffer.get("skip-domain") or []) if x]
        cfg["sniffer"] = {
            **existing_sniffer,
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "override-destination": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
            "skip-domain": _dedupe([*existing_skip, *XBOX_SNIFFER_SKIP_DOMAINS]),
        }

    # Xbox select proxy group
    groups = cfg.get("proxy-groups")
    if not isinstance(groups, list):
        groups = []
        cfg["proxy-groups"] = groups
    xbox_proxies = _build_xbox_group_proxies(cfg)
    xbox_group = {
        "name": XBOX_GROUP_NAME,
        "type": "select",
        "proxies": xbox_proxies,
    }
    existing_idx = next(
        (i for i, g in enumerate(groups) if isinstance(g, dict) and g.get("name") == XBOX_GROUP_NAME),
        -1,
    )
    if existing_idx >= 0:
        groups[existing_idx] = xbox_group
    else:
        groups.insert(0, xbox_group)

    # Xbox-Turbo round-robin load-balance group for multi-line CDN striping
    turbo_proxies = select_turbo_proxy_names(cfg, app_cfg, delay_map=delay_map)
    turbo_group = {
        "name": XBOX_TURBO_GROUP_NAME,
        "type": "load-balance",
        "strategy": "round-robin",
        "url": "https://www.gstatic.com/generate_204",
        "interval": 120,
        "lazy": False,
        "proxies": turbo_proxies,
    }
    turbo_idx = next(
        (i for i, g in enumerate(groups) if isinstance(g, dict) and g.get("name") == XBOX_TURBO_GROUP_NAME),
        -1,
    )
    if turbo_idx >= 0:
        groups[turbo_idx] = turbo_group
    else:
        groups.insert(1, turbo_group)

    # Prepend dual-stack Xbox rules cleanly (idempotent)
    existing_rules = [str(r) for r in (cfg.get("rules") or []) if r]
    cleaned_rules = [r for r in existing_rules if not is_xbox_rule(r, app_cfg)]
    xbox_rules = build_xbox_rules(app_cfg)
    cfg["rules"] = [*xbox_rules, *cleaned_rules]

    return cfg


def remove_script_js(existing_js: str) -> str:
    """Strip any xbox-proxy injected marker block from a Clash Verge script."""
    if not existing_js:
        return ""
    if SCRIPT_BEGIN_MARKER not in existing_js:
        return existing_js
    stripped = _SCRIPT_BLOCK_RE.sub("\n", existing_js).strip()
    return (stripped + "\n") if stripped else ""


def inject_script_js(
    existing_js: str,
    app_cfg: AppConfig,
    delay_map: dict[str, int] | None = None,
) -> str:
    """Idempotently inject dual-stack Xbox mutation logic into Clash Verge Script.js."""
    base = remove_script_js(existing_js).rstrip()
    xbox_rules_json = json.dumps(build_xbox_rules(app_cfg), ensure_ascii=False, indent=4)
    fake_ip_json = json.dumps(list(XBOX_FAKE_IP_FILTER), ensure_ascii=False, indent=4)
    preferred_json = json.dumps(list(_PREFERRED_GROUPS), ensure_ascii=False)
    direct_suffixes_json = json.dumps(
        list((*XBOX_SMART_DIRECT_SUFFIXES, *_LEGACY_DIRECT_SUFFIXES)),
        ensure_ascii=False,
    )
    cdn_suffixes_json = json.dumps(list(XBOX_CDN_DIRECT_SUFFIXES), ensure_ascii=False)
    cdn_doh_json = json.dumps(list(XBOX_CDN_DOH_SERVERS), ensure_ascii=False)
    tcp_concurrent_json = json.dumps(bool(getattr(app_cfg, "tcp_concurrent", True)))
    cdn_doh_policy_json = json.dumps(bool(getattr(app_cfg, "cdn_doh_policy", True)))
    cdn_hosts_json = json.dumps(
        _clean_cdn_hosts(getattr(app_cfg, "cdn_hosts", None)),
        ensure_ascii=False,
    )
    ula_str = (
        str(_valid_ipv6_net(app_cfg.ula_prefix))
        if _valid_ipv6_net(app_cfg.ula_prefix)
        else "fd58:626f:7836::/64"
    )
    fake_ip6_net = _valid_ipv6_net(getattr(app_cfg, "fake_ip6_range", ""))
    fake_ip6_range_str = str(fake_ip6_net) if fake_ip6_net is not None else ""
    v4_str = _valid_ipv4(app_cfg.xbox_ip)
    lan_cidr_str = app_cfg.lan_cidr()
    guas_json = json.dumps(
        [_valid_ipv6(g) for g in (app_cfg.xbox_guas or []) if _valid_ipv6(g)],
        ensure_ascii=False,
    )
    enable_sniffer_json = json.dumps(bool(getattr(app_cfg, "enable_sniffer", True)))
    skip_domains_json = json.dumps(list(XBOX_SNIFFER_SKIP_DOMAINS), ensure_ascii=False)
    anytls_disable_reuse_json = json.dumps(bool(getattr(app_cfg, "anytls_disable_reuse", True)))
    tun_stack_json = json.dumps(_normalize_tun_stack(getattr(app_cfg, "tun_stack", "")))
    turbo_max_nodes_json = json.dumps(max(2, min(32, int(getattr(app_cfg, "turbo_max_nodes", 10) or 10))))
    excluded_substrings_json = json.dumps(list(_EXCLUDED_PROXY_SUBSTRINGS), ensure_ascii=False)
    turbo_delay_hint_json = json.dumps(
        {k: int(v) for k, v in (delay_map or {}).items() if isinstance(v, (int, float)) and v > 0},
        ensure_ascii=False,
    )

    block = f"""{SCRIPT_BEGIN_MARKER}
(function () {{
  const prevMain = typeof main === "function" ? main : null;
  const xboxGroupName = {json.dumps(XBOX_GROUP_NAME)};
  const xboxTurboGroupName = {json.dumps(XBOX_TURBO_GROUP_NAME)};
  const xboxRules = {xbox_rules_json};
  const xboxFakeIp = {fake_ip_json};
  const xboxHijack = ["any:53", "tcp://any:53"];
  const enableSniffer = {enable_sniffer_json};
  const snifferSkipDomains = {skip_domains_json};
  const tcpConcurrent = {tcp_concurrent_json};
  const anytlsDisableReuse = {anytls_disable_reuse_json};
  const tunStack = {tun_stack_json};
  const turboMaxNodes = {turbo_max_nodes_json};
  const excludedSubstrings = {excluded_substrings_json};
  const delayHints = {turbo_delay_hint_json};
  const cdnDohPolicy = {cdn_doh_policy_json};
  const cdnSuffixes = {cdn_suffixes_json};
  const cdnDohServers = {cdn_doh_json};
  const cdnHosts = {cdn_hosts_json};
  const preferredGroups = {preferred_json};
  const directSuffixes = {direct_suffixes_json};
  const ulaPrefix = {json.dumps(ula_str)};
  const fakeIp6Range = {json.dumps(fake_ip6_range_str)};
  const xboxIp = {json.dumps(v4_str)};
  const lanCidr = {json.dumps(lan_cidr_str)};
  const xboxGuas = {guas_json};

  function dedupe(arr) {{
    return Array.from(new Set((arr || []).filter(Boolean)));
  }}

  function matchesSuffix(host, suffixes) {{
    const h = String(host || "").trim().toLowerCase().replace(/\\.+$/, "");
    if (!h) return false;
    return suffixes.some((s) => h === s || h.endsWith("." + s));
  }}

  function isExcludedProxy(name) {{
    const raw = String(name || "").trim();
    if (!raw) return true;
    const low = raw.toLowerCase();
    if (excludedSubstrings.some((t) => low.indexOf(t) >= 0)) return true;
    if (/(?:^|[^0-9.])([2-9]\\d*|[1-9]\\.[5-9])\\s*(?:x|倍)|高倍/i.test(raw)) return true;
    return false;
  }}

  function isXboxRule(r) {{
    if (typeof r !== "string") return false;
    const s = r.trim();
    if (s.startsWith("SRC-IP-CIDR,") && (
      s.endsWith("," + xboxGroupName + ",no-resolve") ||
      s.endsWith("," + xboxGroupName) ||
      s.endsWith("," + xboxTurboGroupName + ",no-resolve") ||
      s.endsWith("," + xboxTurboGroupName)
    )) {{
      return true;
    }}
    if (s.startsWith("AND,((SRC-IP-CIDR,")) {{
      if (
        s.endsWith("," + xboxGroupName) ||
        s.endsWith("," + xboxGroupName + ",no-resolve") ||
        s.endsWith("," + xboxTurboGroupName) ||
        s.endsWith("," + xboxTurboGroupName + ",no-resolve")
      ) return true;
      if (s.indexOf("(NETWORK,udp),(DST-PORT,443)") >= 0 && (s.endsWith(",REJECT") || s.endsWith(",REJECT-DROP"))) {{
        if (ulaPrefix && s.indexOf("SRC-IP-CIDR," + ulaPrefix) >= 0) return true;
        if (xboxIp && s.indexOf("SRC-IP-CIDR," + xboxIp + "/32") >= 0) return true;
        for (const gua of xboxGuas) {{
          if (s.indexOf("SRC-IP-CIDR," + gua + "/128") >= 0) return true;
        }}
      }}
      if (s.endsWith(",DIRECT")) {{
        if (ulaPrefix && s.indexOf("SRC-IP-CIDR," + ulaPrefix) >= 0) {{
          if (s.indexOf("IP-CIDR6,fe80::/10") >= 0) return true;
          if (directSuffixes.some((d) => s.indexOf("(DOMAIN-SUFFIX," + d + ")") >= 0)) return true;
        }}
        if (xboxIp && s.indexOf("SRC-IP-CIDR," + xboxIp + "/32") >= 0) {{
          if (lanCidr && s.indexOf("IP-CIDR," + lanCidr) >= 0) return true;
          if (directSuffixes.some((d) => s.indexOf("(DOMAIN-SUFFIX," + d + ")") >= 0)) return true;
        }}
        for (const gua of xboxGuas) {{
          if (s.indexOf("SRC-IP-CIDR," + gua + "/128") >= 0) {{
            if (directSuffixes.some((d) => s.indexOf("(DOMAIN-SUFFIX," + d + ")") >= 0)) return true;
          }}
        }}
      }}
    }}
    return false;
  }}

  function applyXboxProxy(config) {{
    const cfg = config || {{}};
    cfg["allow-lan"] = true;
    if (tcpConcurrent) {{
      cfg["tcp-concurrent"] = true;
    }}

    cfg.dns = cfg.dns || {{}};
    if (fakeIp6Range) {{
      cfg.dns["fake-ip-range6"] = fakeIp6Range;
    }}
    cfg.dns["fake-ip-filter"] = dedupe([...(cfg.dns["fake-ip-filter"] || []), ...xboxFakeIp]);

    if (cdnDohPolicy) {{
      const prevPolicy = cfg.dns["nameserver-policy"] && typeof cfg.dns["nameserver-policy"] === "object"
        ? cfg.dns["nameserver-policy"]
        : {{}};
      const nextPolicy = Object.assign({{}}, prevPolicy);
      for (const s of cdnSuffixes) {{
        nextPolicy["+." + s] = cdnDohServers.slice();
      }}
      cfg.dns["nameserver-policy"] = nextPolicy;
    }}

    const nextHosts = {{}};
    if (cfg.hosts && typeof cfg.hosts === "object") {{
      for (const key of Object.keys(cfg.hosts)) {{
        if (!matchesSuffix(key, cdnSuffixes)) {{
          nextHosts[key] = cfg.hosts[key];
        }}
      }}
    }}
    const pinnedKeys = Object.keys(cdnHosts);
    if (pinnedKeys.length > 0) {{
      cfg.dns["use-hosts"] = true;
      for (const key of pinnedKeys) {{
        nextHosts[key] = cdnHosts[key];
      }}
    }}
    if (Object.keys(nextHosts).length > 0 || Object.prototype.hasOwnProperty.call(cfg, "hosts")) {{
      cfg.hosts = nextHosts;
    }}

    cfg.tun = cfg.tun || {{}};
    cfg.tun["dns-hijack"] = dedupe([...(cfg.tun["dns-hijack"] || []), ...xboxHijack]);
    if (tunStack) {{
      cfg.tun["stack"] = tunStack;
    }}
    cfg.tun["endpoint-independent-nat"] = true;
    const curMtu = Number(cfg.tun["mtu"] || 0);
    if (!Number.isFinite(curMtu) || curMtu <= 0 || curMtu > 1500) {{
      cfg.tun["mtu"] = 1500;
    }}
    cfg.tun["processors-per-channel"] = 4;

    if (anytlsDisableReuse && Array.isArray(cfg.proxies)) {{
      for (const p of cfg.proxies) {{
        if (p && typeof p === "object" && String(p.type || "").toLowerCase() === "anytls") {{
          p["disable-reuse"] = true;
        }}
      }}
    }}

    if (enableSniffer) {{
      const prevSniffer = cfg.sniffer && typeof cfg.sniffer === "object" ? cfg.sniffer : {{}};
      cfg.sniffer = Object.assign({{}}, prevSniffer, {{
        enable: true,
        "force-dns-mapping": true,
        "parse-pure-ip": true,
        "override-destination": true,
        sniff: {{
          HTTP: {{ ports: [80, "8080-8880"], "override-destination": true }},
          TLS: {{ ports: [443, 8443] }},
          QUIC: {{ ports: [443, 8443] }},
        }},
        "skip-domain": dedupe([...(prevSniffer["skip-domain"] || []), ...snifferSkipDomains]),
      }});
    }}

    cfg["proxy-groups"] = Array.isArray(cfg["proxy-groups"]) ? cfg["proxy-groups"] : [];
    const existingGroupNames = cfg["proxy-groups"]
      .map((g) => (g && typeof g.name === "string" ? g.name : ""))
      .filter((n) => n && n !== xboxGroupName && n !== xboxTurboGroupName);
    const orderedGroups = [
      ...preferredGroups.filter((n) => existingGroupNames.indexOf(n) >= 0),
      ...existingGroupNames.filter((n) => ["DIRECT", "REJECT", "REJECT-DROP", "PASS"].indexOf(n) < 0),
    ];
    const leafNames = (cfg.proxies || [])
      .map((p) => (p && typeof p.name === "string" ? p.name : ""))
      .filter(Boolean);
    const groupProxies = dedupe([...orderedGroups, ...leafNames, "DIRECT"]);
    const xboxGroup = {{
      name: xboxGroupName,
      type: "select",
      proxies: groupProxies.length ? groupProxies : ["DIRECT"],
    }};
    const idx = cfg["proxy-groups"].findIndex((g) => g && g.name === xboxGroupName);
    if (idx >= 0) {{
      cfg["proxy-groups"][idx] = xboxGroup;
    }} else {{
      cfg["proxy-groups"].unshift(xboxGroup);
    }}

    // Build Xbox-Turbo round-robin group (distinct endpoints, no dummy/high-multiplier nodes)
    const turboCands = (cfg.proxies || [])
      .filter((p) => p && typeof p.name === "string" && !isExcludedProxy(p.name))
      .map((p) => ({{
        name: p.name,
        key: String(p.server || "").toLowerCase() + ":" + String(p.port || 0) + ":" + String(p.servername || p.sni || "").toLowerCase(),
        delay: delayHints[p.name] || 0,
      }}));
    turboCands.sort((a, b) => {{
      const da = a.delay > 0 ? a.delay : 999999;
      const db = b.delay > 0 ? b.delay : 999999;
      return da - db;
    }});
    const turboProxies = [];
    const seenEp = new Set();
    for (const c of turboCands) {{
      if (turboProxies.length >= turboMaxNodes) break;
      if (seenEp.has(c.key)) continue;
      seenEp.add(c.key);
      turboProxies.push(c.name);
    }}
    const turboGroup = {{
      name: xboxTurboGroupName,
      type: "load-balance",
      strategy: "round-robin",
      url: "https://www.gstatic.com/generate_204",
      interval: 120,
      lazy: false,
      proxies: turboProxies.length ? turboProxies : ["DIRECT"],
    }};
    const tIdx = cfg["proxy-groups"].findIndex((g) => g && g.name === xboxTurboGroupName);
    if (tIdx >= 0) {{
      cfg["proxy-groups"][tIdx] = turboGroup;
    }} else {{
      cfg["proxy-groups"].splice(1, 0, turboGroup);
    }}

    const existingRules = Array.isArray(cfg.rules) ? cfg.rules : [];
    cfg.rules = [...xboxRules, ...existingRules.filter((r) => !isXboxRule(r))];
    return cfg;
  }}

  const wrappedMain = function (config, profileName) {{
    const updated = prevMain ? (prevMain(config, profileName) || config) : config;
    return applyXboxProxy(updated);
  }};

  if (typeof main === "function") {{
    main = wrappedMain;
  }} else {{
    globalThis.main = wrappedMain;
  }}
}})();
{SCRIPT_END_MARKER}
"""
    if base:
        return base + "\n\n" + block
    return block


def _find_all_profile_scripts(verge_dir: Path) -> list[Path]:
    """Return all existing type=='script' profile files referenced in profiles.yaml."""
    profiles_yaml = verge_dir / "profiles.yaml"
    if not profiles_yaml.exists():
        return []
    try:
        data = yaml.safe_load(profiles_yaml.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[Path] = []
    seen: set[Path] = set()
    for item in data.get("items") or []:
        if not isinstance(item, dict) or item.get("type") != "script":
            continue
        file_name = item.get("file")
        if not file_name:
            continue
        sp = verge_dir / "profiles" / str(file_name)
        if sp.exists() and sp not in seen:
            seen.add(sp)
            out.append(sp)
    return out


def _find_active_profile_script(verge_dir: Path) -> Path | None:
    profiles_yaml = verge_dir / "profiles.yaml"
    if not profiles_yaml.exists():
        return None
    try:
        data = yaml.safe_load(profiles_yaml.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(data, dict):
        return None
    current_uid = data.get("current")
    items = data.get("items") or []
    cur_item = next(
        (it for it in items if isinstance(it, dict) and it.get("uid") == current_uid),
        None,
    )
    if not cur_item:
        return None
    option = cur_item.get("option") or {}
    script_uid = option.get("script") if isinstance(option, dict) else None
    if not script_uid:
        return None
    script_item = next(
        (it for it in items if isinstance(it, dict) and it.get("uid") == script_uid),
        None,
    )
    if not script_item or not script_item.get("file"):
        return None
    script_path = verge_dir / "profiles" / str(script_item["file"])
    return script_path if script_path.exists() else None


def _script_backup_name(script_path: Path) -> str:
    digest = hashlib.sha1(str(script_path).encode("utf-8")).hexdigest()[:10]
    return f"profile_script_{digest}.orig"


def _load_backup_meta() -> dict[str, Any]:
    meta_path = BACKUP_DIR / _BACKUP_META_NAME
    if not meta_path.exists():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_backup_meta(meta: dict[str, Any]) -> None:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    atomic_write_text(BACKUP_DIR / _BACKUP_META_NAME, json.dumps(meta, indent=2) + "\n", mode=0o600)


def _backup_once(src: Path, backup_name: str) -> bool:
    """Copy src to BACKUP_DIR/<backup_name> only if the backup does not already exist."""
    if not src.exists():
        return False
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = BACKUP_DIR / backup_name
    if dst.exists():
        return False
    shutil.copy2(src, dst)
    try:
        os.chmod(dst, 0o600)
    except OSError:
        pass
    return True


def is_script_persisted(app_cfg: AppConfig) -> bool:
    """Return True if Script.js or any profile script contains xbox-proxy markers."""
    verge_dir = _resolve_clash_verge_dir(app_cfg)
    candidates = [verge_dir / "profiles" / "Script.js"]
    for sp in _find_all_profile_scripts(verge_dir):
        if sp not in candidates:
            candidates.append(sp)
    for path in candidates:
        try:
            if path.exists() and SCRIPT_BEGIN_MARKER in path.read_text(encoding="utf-8"):
                return True
        except OSError:
            continue
    return False


def _update_dns_config_yaml(dns_path: Path, app_cfg: AppConfig | None = None) -> bool:
    if not dns_path.exists():
        return False
    raw = yaml.safe_load(dns_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return False
    dns_block = raw.get("dns")
    if not isinstance(dns_block, dict):
        dns_block = {}
        raw["dns"] = dns_block
    changed = False
    if app_cfg is not None:
        fake_ip6_net = _valid_ipv6_net(getattr(app_cfg, "fake_ip6_range", ""))
        if fake_ip6_net is not None:
            existing_range6 = _valid_ipv6_net(str(dns_block.get("fake-ip-range6") or ""))
            if existing_range6 != fake_ip6_net:
                dns_block["fake-ip-range6"] = str(fake_ip6_net)
                changed = True
    existing_filter = [str(x) for x in (dns_block.get("fake-ip-filter") or []) if x]
    updated_filter = _dedupe([*existing_filter, *XBOX_FAKE_IP_FILTER])
    if updated_filter != existing_filter:
        dns_block["fake-ip-filter"] = updated_filter
        changed = True
    if app_cfg is None or getattr(app_cfg, "cdn_doh_policy", True):
        ns_policy = dns_block.get("nameserver-policy")
        if not isinstance(ns_policy, dict):
            ns_policy = {}
            dns_block["nameserver-policy"] = ns_policy
        for suffix in XBOX_CDN_DIRECT_SUFFIXES:
            key = f"+.{suffix}"
            target_val = list(XBOX_CDN_DOH_SERVERS)
            if ns_policy.get(key) != target_val:
                ns_policy[key] = target_val
                changed = True
    if not changed:
        return True
    dumped = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)
    atomic_write_text(dns_path, dumped, mode=0o644)
    return True


def flush_xbox_cdn_connections(
    client: MihomoClient,
    app_cfg: AppConfig,
    force_all_cdn: bool = False,
) -> int:
    """Close stale Xbox connections that do not match the active routing strategy.

    Always preserves Teredo (UDP 3544) and Xbox RTA keepalive (rta.xboxlive.com:443).
    """
    conns_payload = client.get_connections()
    raw_conns = conns_payload.get("connections") or []
    all_cdn_suffixes = (*XBOX_SMART_DIRECT_SUFFIXES, *_LEGACY_DIRECT_SUFFIXES)
    lan_net = _valid_ipv4_net(app_cfg.lan_cidr())
    closed = 0

    for item in raw_conns:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "")
        if not cid:
            continue
        meta = item.get("metadata") or {}
        src_ip = str(meta.get("sourceIP") or "")
        if not _is_xbox_source_ip(src_ip, app_cfg):
            continue

        network = str(meta.get("network") or "").lower()
        dst_port = str(meta.get("destinationPort") or "")
        dst_ip = str(meta.get("destinationIP") or "")
        host = str(meta.get("host") or meta.get("sniffHost") or "").lower().strip(".")

        # Preserve Teredo NAT traversal & Xbox RTA signaling keepalive
        if network == "udp" and dst_port == "3544":
            continue
        if dst_port == "443" and (host == "rta.xboxlive.com" or host.endswith(".rta.xboxlive.com")):
            continue

        chains = item.get("chains") or []
        first_chain = str(chains[0]) if chains else ""
        is_cdn_or_http80 = _host_matches_suffixes(host, all_cdn_suffixes) or dst_port == "80"

        should_close = False
        if force_all_cdn:
            should_close = is_cdn_or_http80
        elif app_cfg.mode == "turbo":
            should_close = is_cdn_or_http80 and (XBOX_TURBO_GROUP_NAME not in chains)
        elif app_cfg.mode == "smart":
            should_close = is_cdn_or_http80 and first_chain != "DIRECT"
        else:
            # Global mode: close external DIRECT connections (skip LAN/link-local)
            is_local = False
            if dst_ip:
                try:
                    d_addr = ipaddress.ip_address(_clean_ip(dst_ip))
                    if d_addr.version == 4 and lan_net and d_addr in lan_net:
                        is_local = True
                    elif d_addr.version == 6 and d_addr.is_link_local:
                        is_local = True
                except ValueError:
                    pass
            should_close = (first_chain == "DIRECT") and not is_local

        if not should_close:
            continue
        try:
            client.close_connection(cid)
            closed += 1
        except MihomoError:
            continue
    return closed


def _extract_delay_map(proxies_payload: dict[str, Any]) -> dict[str, int]:
    delays: dict[str, int] = {}
    for name, info in (proxies_payload.get("proxies") or {}).items():
        if not isinstance(info, dict):
            continue
        history = info.get("history") or []
        if history and isinstance(history[-1], dict):
            val = history[-1].get("delay")
            if isinstance(val, (int, float)) and val > 0:
                delays[str(name)] = int(val)
    return delays


def apply_clash_integration(
    app_cfg: AppConfig,
    client: MihomoClient | None = None,
    delay_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Persist Clash Verge Rev scripts/DNS settings and hot-reload Mihomo in-memory."""
    verge_dir = _resolve_clash_verge_dir(app_cfg)
    mihomo = client or MihomoClient.from_config(app_cfg)
    warnings: list[str] = []
    meta = _load_backup_meta()

    # Harvest cached proxy delay history from Mihomo if caller didn't pass delay_map
    eff_delay_map: dict[str, int] = dict(delay_map or {})
    if not eff_delay_map:
        try:
            eff_delay_map = _extract_delay_map(mihomo.get_proxies())
        except MihomoError:
            eff_delay_map = {}

    script_updated = False
    profile_script_updated = False
    dns_config_updated = False
    reloaded = False
    xbox_rules_count = len(build_xbox_rules(app_cfg))
    xbox_group_now: str | None = None

    # 1) Global profiles/Script.js
    global_script = verge_dir / "profiles" / "Script.js"
    if (verge_dir / "profiles").is_dir():
        if global_script.exists():
            _backup_once(global_script, "Script.js.orig")
            existing_text = global_script.read_text(encoding="utf-8")
        else:
            existing_text = ""
        meta["global_script_path"] = str(global_script)
        atomic_write_text(global_script, inject_script_js(existing_text, app_cfg, delay_map=eff_delay_map), mode=0o644)
        script_updated = True
    else:
        warnings.append(f"Clash Verge profiles dir not found: {verge_dir / 'profiles'}")

    # 2) All type=='script' profile files (so switching subscriptions keeps Xbox rules!)
    profile_script_backups = meta.get("profile_script_backups")
    if not isinstance(profile_script_backups, dict):
        profile_script_backups = {}
    all_profile_scripts = _find_all_profile_scripts(verge_dir)
    updated_profile_scripts = 0
    for sp in all_profile_scripts:
        if sp == global_script:
            continue
        bak_name = _script_backup_name(sp)
        _backup_once(sp, bak_name)
        profile_script_backups[bak_name] = str(sp)
        existing_text = sp.read_text(encoding="utf-8")
        atomic_write_text(sp, inject_script_js(existing_text, app_cfg, delay_map=eff_delay_map), mode=0o644)
        updated_profile_scripts += 1
    if profile_script_backups:
        meta["profile_script_backups"] = profile_script_backups
    profile_script_updated = updated_profile_scripts > 0

    # 3) dns_config.yaml
    dns_path = verge_dir / "dns_config.yaml"
    if dns_path.exists():
        _backup_once(dns_path, "dns_config.yaml.orig")
        meta["dns_config_path"] = str(dns_path)
        dns_config_updated = _update_dns_config_yaml(dns_path, app_cfg=app_cfg)

    # 4) Transform clash-verge.yaml in-memory & hot-reload via Mihomo controller
    flushed_connections = 0
    fakeip_cache_flushed = False
    cv_yaml_path = verge_dir / "clash-verge.yaml"
    if cv_yaml_path.exists():
        _backup_once(cv_yaml_path, "clash-verge.yaml.orig")
        meta["clash_verge_yaml_path"] = str(cv_yaml_path)
        try:
            raw_cfg = yaml.safe_load(cv_yaml_path.read_text(encoding="utf-8")) or {}
            raw_dns = raw_cfg.get("dns") if isinstance(raw_cfg.get("dns"), dict) else {}
            raw_range6 = _valid_ipv6_net(str(raw_dns.get("fake-ip-range6") or ""))
            want_range6 = _valid_ipv6_net(getattr(app_cfg, "fake_ip6_range", ""))
            transformed = transform_mihomo_config(raw_cfg, app_cfg, delay_map=eff_delay_map)
            dumped = yaml.safe_dump(transformed, sort_keys=False, allow_unicode=True)
            mihomo.reload_config_payload(dumped)
            reloaded = True
            if want_range6 is not None and raw_range6 != want_range6:
                flush_fn = getattr(mihomo, "flush_fakeip_cache", None)
                if callable(flush_fn):
                    try:
                        flush_fn()
                        fakeip_cache_flushed = True
                    except MihomoError as exc:
                        warnings.append(f"Fake-IP cache flush skipped: {exc}")
            proxies_data = mihomo.get_proxies()
            xbox_info = (proxies_data.get("proxies") or {}).get(XBOX_GROUP_NAME)
            if isinstance(xbox_info, dict):
                xbox_group_now = xbox_info.get("now")
                # Auto-switch away from excluded subscription info dummy banners
                if xbox_group_now and is_excluded_auto_proxy(xbox_group_now):
                    turbo_choices = select_turbo_proxy_names(raw_cfg, app_cfg, delay_map=eff_delay_map)
                    if turbo_choices and turbo_choices[0] != "DIRECT":
                        try:
                            mihomo.select_proxy(XBOX_GROUP_NAME, turbo_choices[0])
                            xbox_group_now = turbo_choices[0]
                        except MihomoError:
                            pass
            try:
                flushed_connections = flush_xbox_cdn_connections(mihomo, app_cfg, force_all_cdn=False)
            except MihomoError as exc:
                warnings.append(f"Connection flush skipped: {exc}")
        except (OSError, yaml.YAMLError, MihomoError) as exc:
            warnings.append(f"Mihomo hot-reload failed: {exc}")
    else:
        warnings.append(f"clash-verge.yaml not found at {cv_yaml_path}")

    if meta:
        _save_backup_meta(meta)

    return {
        "ok": reloaded or script_updated or profile_script_updated,
        "mode": app_cfg.mode,
        "script_updated": script_updated,
        "profile_script_updated": profile_script_updated,
        "profile_scripts_updated_count": updated_profile_scripts,
        "dns_config_updated": dns_config_updated,
        "reloaded": reloaded,
        "fakeip_cache_flushed": fakeip_cache_flushed,
        "flushed_connections": flushed_connections,
        "xbox_rules_count": xbox_rules_count,
        "xbox_group_now": xbox_group_now,
        "warnings": warnings,
    }


def restore_clash_integration(
    app_cfg: AppConfig,
    client: MihomoClient | None = None,
) -> dict[str, Any]:
    """Restore original Clash Verge scripts/DNS config and hot-reload original YAML."""
    verge_dir = _resolve_clash_verge_dir(app_cfg)
    mihomo = client or MihomoClient.from_config(app_cfg)
    meta = _load_backup_meta()
    warnings: list[str] = []

    script_restored = False
    profile_script_restored = False
    dns_restored = False
    reloaded = False

    # 1) Global Script.js
    global_script = Path(meta.get("global_script_path") or (verge_dir / "profiles" / "Script.js"))
    global_bak = BACKUP_DIR / "Script.js.orig"
    if global_bak.exists():
        atomic_write_text(global_script, global_bak.read_text(encoding="utf-8"), mode=0o644)
        script_restored = True
    elif global_script.exists():
        cleaned = remove_script_js(global_script.read_text(encoding="utf-8"))
        atomic_write_text(global_script, cleaned, mode=0o644)
        script_restored = True

    # 2) All profile script files (restore from backups or strip markers)
    restored_paths: set[Path] = set()
    profile_script_backups = meta.get("profile_script_backups")
    cleanup_extra_backups: list[str] = []
    if isinstance(profile_script_backups, dict):
        for bak_name, path_str in profile_script_backups.items():
            sp = Path(path_str)
            bak_path = BACKUP_DIR / bak_name
            cleanup_extra_backups.append(bak_name)
            if sp == global_script:
                continue
            if bak_path.exists():
                atomic_write_text(sp, bak_path.read_text(encoding="utf-8"), mode=0o644)
                profile_script_restored = True
                restored_paths.add(sp)
            elif sp.exists():
                atomic_write_text(sp, remove_script_js(sp.read_text(encoding="utf-8")), mode=0o644)
                profile_script_restored = True
                restored_paths.add(sp)

    # Legacy single active_profile_script.orig support
    active_path_str = meta.get("active_script_path")
    active_script = Path(active_path_str) if active_path_str else _find_active_profile_script(verge_dir)
    active_bak = BACKUP_DIR / "active_profile_script.orig"
    if active_script and active_script != global_script and active_script not in restored_paths:
        if active_bak.exists():
            atomic_write_text(active_script, active_bak.read_text(encoding="utf-8"), mode=0o644)
            profile_script_restored = True
            restored_paths.add(active_script)
        elif active_script.exists():
            atomic_write_text(active_script, remove_script_js(active_script.read_text(encoding="utf-8")), mode=0o644)
            profile_script_restored = True
            restored_paths.add(active_script)

    # Strip markers from any remaining profile scripts discovered in profiles.yaml
    for sp in _find_all_profile_scripts(verge_dir):
        if sp != global_script and sp not in restored_paths:
            cleaned = remove_script_js(sp.read_text(encoding="utf-8"))
            atomic_write_text(sp, cleaned, mode=0o644)
            profile_script_restored = True

    # 3) dns_config.yaml
    dns_path = Path(meta.get("dns_config_path") or (verge_dir / "dns_config.yaml"))
    dns_bak = BACKUP_DIR / "dns_config.yaml.orig"
    if dns_bak.exists():
        atomic_write_text(dns_path, dns_bak.read_text(encoding="utf-8"), mode=0o644)
        dns_restored = True

    # 4) Hot-reload original clash-verge.yaml
    cv_bak = BACKUP_DIR / "clash-verge.yaml.orig"
    cv_path = Path(meta.get("clash_verge_yaml_path") or (verge_dir / "clash-verge.yaml"))
    reload_src = cv_bak if cv_bak.exists() else cv_path
    if reload_src.exists():
        try:
            mihomo.reload_config_payload(reload_src.read_text(encoding="utf-8"))
            reloaded = True
        except (OSError, MihomoError) as exc:
            warnings.append(f"Mihomo restore reload failed: {exc}")
    else:
        warnings.append(f"No clash-verge.yaml available to reload at {reload_src}")

    # Clean up backups after successful restore so future applies snapshot cleanly
    if not warnings:
        for name in (
            "Script.js.orig",
            "active_profile_script.orig",
            "dns_config.yaml.orig",
            "clash-verge.yaml.orig",
            _BACKUP_META_NAME,
            *cleanup_extra_backups,
        ):
            fp = BACKUP_DIR / name
            if fp.exists():
                try:
                    fp.unlink()
                except OSError:
                    pass

    return {
        "ok": reloaded or script_restored or profile_script_restored or dns_restored,
        "script_restored": script_restored,
        "profile_script_restored": profile_script_restored,
        "dns_restored": dns_restored,
        "reloaded": reloaded,
        "warnings": warnings,
    }


def _detect_ip_version(ip_str: str) -> int:
    cleaned = _clean_ip(ip_str)
    if not cleaned:
        return 0
    try:
        return ipaddress.ip_address(cleaned).version
    except ValueError:
        return 0


def _is_xbox_source_ip(ip_str: str, app_cfg: AppConfig) -> bool:
    cleaned = _clean_ip(ip_str)
    if not cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if addr.version == 4:
        xbox_v4 = _valid_ipv4(app_cfg.xbox_ip)
        return bool(xbox_v4 and str(addr) == xbox_v4)

    ula_net = _valid_ipv6_net(app_cfg.ula_prefix)
    if ula_net and addr in ula_net:
        return True
    for raw_gua in app_cfg.xbox_guas or []:
        gua = _valid_ipv6(raw_gua)
        if gua and str(addr) == gua:
            return True
    return False


def filter_xbox_connections(
    conns_payload: dict[str, Any],
    app_cfg: AppConfig,
    scope: str = "xbox",
) -> dict[str, Any]:
    """Filter and normalize Mihomo /connections payload with IPv4/IPv6 counts."""
    raw_conns = conns_payload.get("connections") or []
    use_all = scope == "all"
    filtered: list[dict[str, Any]] = []
    ipv4_count = 0
    ipv6_count = 0
    upload_total = 0
    download_total = 0

    for item in raw_conns:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") or {}
        src_ip = str(meta.get("sourceIP") or "")
        dst_ip = str(meta.get("destinationIP") or "")
        host = str(meta.get("host") or meta.get("sniffHost") or "")
        dst_port = str(meta.get("destinationPort") or "")
        is_xbox = _is_xbox_source_ip(src_ip, app_cfg)
        if not use_all and not is_xbox:
            continue

        ip_version = _detect_ip_version(src_ip) or _detect_ip_version(dst_ip)
        if ip_version == 4:
            ipv4_count += 1
        elif ip_version == 6:
            ipv6_count += 1

        up = int(item.get("upload") or 0)
        down = int(item.get("download") or 0)
        upload_total += up
        download_total += down

        chains = item.get("chains") or []
        node = str(chains[0]) if chains else ""
        target_host = host or dst_ip
        target = f"{target_host}:{dst_port}" if target_host and dst_port else target_host

        filtered.append(
            {
                "id": str(item.get("id") or ""),
                "network": str(meta.get("network") or ""),
                "type": str(meta.get("type") or ""),
                "sourceIP": src_ip,
                "sourcePort": str(meta.get("sourcePort") or ""),
                "destinationIP": dst_ip,
                "destinationPort": dst_port,
                "host": host,
                "target": target,
                "rule": str(item.get("rule") or ""),
                "rulePayload": str(item.get("rulePayload") or ""),
                "chains": [str(c) for c in chains],
                "node": node,
                "upload": up,
                "download": down,
                "start": str(item.get("start") or ""),
                "ipVersion": ip_version,
                "isXbox": is_xbox,
            }
        )

    return {
        "scope": "all" if use_all else "xbox",
        "ipv4Count": ipv4_count,
        "ipv6Count": ipv6_count,
        "uploadTotal": upload_total,
        "downloadTotal": download_total,
        "connections": filtered,
    }


def extract_xbox_group_info(
    proxies_payload: dict[str, Any],
    delays: dict[str, int | None] | None = None,
) -> dict[str, Any]:
    """Build sanitized Xbox group proxy list for the API."""
    proxies_map = proxies_payload.get("proxies") or {}
    group = proxies_map.get(XBOX_GROUP_NAME)
    if not isinstance(group, dict):
        return {"group": XBOX_GROUP_NAME, "exists": False, "now": None, "all": []}

    delay_map = delays or {}
    entries: list[dict[str, Any]] = []
    for name in group.get("all") or []:
        info = proxies_map.get(name) or {}
        if name in delay_map:
            delay = delay_map[name]
        else:
            history = info.get("history") or []
            delay = (
                int(history[-1]["delay"])
                if history and isinstance(history[-1], dict) and isinstance(history[-1].get("delay"), (int, float))
                else None
            )
            if delay == 0:
                delay = None
        entries.append(
            {
                "name": str(name),
                "type": str(info.get("type") or "Unknown"),
                "udp": bool(info.get("udp", False)),
                "delay": delay,
            }
        )
    return {
        "group": XBOX_GROUP_NAME,
        "exists": True,
        "now": group.get("now"),
        "all": entries,
    }


def extract_xbox_rules(
    rules_payload: dict[str, Any],
    app_cfg: AppConfig,
) -> list[dict[str, Any]]:
    """Extract Xbox-relevant rules with live hitCount and hitAt from Mihomo /rules."""
    out: list[dict[str, Any]] = []
    v4 = _valid_ipv4(app_cfg.xbox_ip)
    ula_net = _valid_ipv6_net(app_cfg.ula_prefix)
    ula_str = str(ula_net) if ula_net else "fd58:626f:7836::/64"
    guas = [_valid_ipv6(g) for g in (app_cfg.xbox_guas or []) if _valid_ipv6(g)]

    for idx, item in enumerate(rules_payload.get("rules") or []):
        if not isinstance(item, dict):
            continue
        r_type = str(item.get("type") or "")
        payload = str(item.get("payload") or "")
        proxy = str(item.get("proxy") or "")

        relevant = proxy in (XBOX_GROUP_NAME, XBOX_TURBO_GROUP_NAME)
        if not relevant and r_type == "AND":
            if (
                (v4 and f"{v4}/32" in payload)
                or ula_str in payload
                or any(f"{g}/128" in payload for g in guas)
            ):
                relevant = True
        if not relevant and r_type == "SrcIPCIDR":
            if (
                (v4 and payload == f"{v4}/32")
                or payload == ula_str
                or any(payload == f"{g}/128" for g in guas)
            ):
                relevant = True
        if not relevant:
            continue

        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        raw_hit_count = extra.get("hitCount") if "hitCount" in extra else item.get("hitCount")
        hit_count = int(raw_hit_count or 0)
        raw_hit_at = extra.get("hitAt") if "hitAt" in extra else item.get("hitAt")
        hit_at = str(raw_hit_at or "")
        if hit_count == 0 or hit_at.startswith("1970-01-01"):
            hit_at = ""

        out.append(
            {
                "index": idx,
                "type": r_type,
                "payload": payload,
                "proxy": proxy,
                "hitCount": hit_count,
                "hitAt": hit_at,
            }
        )
    return out
