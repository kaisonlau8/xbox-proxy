"""Configuration schema, paths, and atomic persistence for xbox-proxy."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

def _resolve_data_dir() -> Path:
    env_dir = os.environ.get("XBOX_PROXY_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    if ".app/Contents/" in str(PROJECT_ROOT):
        return Path.home() / "Library" / "Application Support" / "xbox-proxy"
    return PROJECT_ROOT / "data"


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = _resolve_data_dir()
LOCAL_CONFIG_PATH = DATA_DIR / "config.local.json"
RA_STATE_PATH = DATA_DIR / "ra_state.json"
RA_PID_PATH = DATA_DIR / "ra_daemon.pid"
SERVER_PID_PATH = DATA_DIR / "server.pid"
SERVER_LOG_PATH = DATA_DIR / "server.log"
BACKUP_DIR = DATA_DIR / "backups"
BENCHMARK_STATE_PATH = DATA_DIR / "benchmark_state.json"

_MAC_SPLIT_RE = re.compile(r"[:\-]")
REDACTED_MAC = "02:00:00:00:00:00"
VALID_TUN_STACKS = frozenset({"mixed", "system", "gvisor", "mips", ""})
VALID_MODES = ("global", "turbo", "smart")


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase colon-separated zero-padded hex.

    Example: '4:0A:1:ff:2:3' -> '04:0a:01:ff:02:03'.
    Returns empty string if input is empty, or stripped lowercase text if not 6 octets.
    """
    if not mac:
        return ""
    raw = mac.strip().lower()
    parts = _MAC_SPLIT_RE.split(raw)
    if len(parts) == 6 and all(re.fullmatch(r"[0-9a-f]{1,2}", p) for p in parts):
        return ":".join(p.zfill(2) for p in parts)
    hex_only = re.sub(r"[^0-9a-f]", "", raw)
    if len(hex_only) == 12:
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))
    return raw


def is_redacted_mac(mac: str) -> bool:
    """Return True if mac is macOS privacy-redacted placeholder 02:00:00:00:00:00."""
    return normalize_mac(mac) == REDACTED_MAC


@dataclass
class AppConfig:
    mode: str = "global"
    iface: str = "en0"
    mac_ip: str = ""
    mac_netmask: str = "255.255.255.0"
    mac_ether: str = ""
    mac_ll6: str = ""
    router_ip: str = ""
    xbox_ip: str = "192.168.1.103"
    xbox_mac: str = ""
    xbox_ll6: str = ""
    xbox_guas: list[str] = field(default_factory=list)
    ula_prefix: str = "fd58:626f:7836::/64"
    ula_gw: str = "fd58:626f:7836::1"
    fake_ip6_range: str = "fdfe:dcba:9876::/64"
    dns_v4: list[str] = field(default_factory=lambda: ["223.5.5.5", "119.29.29.29"])
    dns_v6: str = "2400:3200::1"
    enable_pf_nat: bool = True
    enable_sniffer: bool = True
    block_quic: bool = True
    tcp_concurrent: bool = True
    cdn_doh_policy: bool = True
    cdn_hosts: dict[str, str] = field(default_factory=dict)
    anytls_disable_reuse: bool = True
    tun_stack: str = "mixed"
    turbo_max_nodes: int = 10
    turbo_max_delay_ms: int = 80
    listen_host: str = "127.0.0.1"
    listen_port: int = 9640
    mihomo_socket: str = ""
    mihomo_http: str = ""
    mihomo_secret: str = ""
    clash_verge_dir: str = ""

    def __post_init__(self) -> None:
        mode = str(self.mode or "").strip().lower()
        self.mode = mode if mode in VALID_MODES else "global"
        self.mac_ether = normalize_mac(self.mac_ether)
        self.xbox_mac = normalize_mac(self.xbox_mac)
        if self.mac_ll6:
            self.mac_ll6 = self.mac_ll6.split("%", 1)[0].strip().lower()
        if self.xbox_ll6:
            self.xbox_ll6 = self.xbox_ll6.split("%", 1)[0].strip().lower()
        self.xbox_guas = [
            g.split("%", 1)[0].split("/", 1)[0].strip().lower()
            for g in (self.xbox_guas or [])
            if g and g.strip()
        ]
        if not self.dns_v4:
            self.dns_v4 = ["223.5.5.5", "119.29.29.29"]
        stack = str(self.tun_stack or "").strip().lower()
        self.tun_stack = stack if stack in VALID_TUN_STACKS else "mixed"
        try:
            nodes_val = int(self.turbo_max_nodes)
        except (TypeError, ValueError):
            nodes_val = 10
        self.turbo_max_nodes = max(2, min(32, nodes_val))
        try:
            delay_val = int(self.turbo_max_delay_ms)
        except (TypeError, ValueError):
            delay_val = 80
        self.turbo_max_delay_ms = max(20, min(500, delay_val))
        cleaned_hosts: dict[str, str] = {}
        if isinstance(self.cdn_hosts, dict):
            for k, v in self.cdn_hosts.items():
                ks = str(k).strip().lower()
                vs = str(v).strip()
                if ks and vs:
                    cleaned_hosts[ks] = vs
        self.cdn_hosts = cleaned_hosts

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AppConfig":
        if not isinstance(data, dict):
            return cls()
        allowed = set(cls.__dataclass_fields__.keys())
        filtered: dict[str, Any] = {}
        for key, value in data.items():
            if key in allowed and value is not None:
                if key == "cdn_hosts":
                    if isinstance(value, dict):
                        filtered[key] = {
                            str(k).strip().lower(): str(v).strip()
                            for k, v in value.items()
                            if str(k).strip() and str(v).strip()
                        }
                    else:
                        filtered[key] = {}
                else:
                    filtered[key] = value
        return cls(**filtered)

    def lan_cidr(self) -> str:
        """Compute LAN IPv4 CIDR (e.g. '192.168.1.0/24') from mac_ip/xbox_ip + mac_netmask."""
        ip_str = (self.mac_ip or self.router_ip or self.xbox_ip or "").strip()
        mask_str = (self.mac_netmask or "255.255.255.0").strip()
        if not ip_str:
            return ""
        # Handle hex netmask such as '0xffffff00' if supplied
        if mask_str.lower().startswith("0x"):
            try:
                mask_int = int(mask_str, 16)
                mask_str = str(ipaddress.IPv4Address(mask_int))
            except ValueError:
                mask_str = "255.255.255.0"
        try:
            net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
            return str(net)
        except ValueError:
            return ""


def atomic_write_text(path: Path, text: str, mode: int | None = None) -> None:
    """Atomically write UTF-8 text to path via temp file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_config(path: Path = LOCAL_CONFIG_PATH) -> AppConfig:
    """Load AppConfig from JSON file, returning defaults if missing or unreadable."""
    if not path.exists():
        return AppConfig()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return AppConfig.from_dict(raw)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return AppConfig()


def save_config(cfg: AppConfig, path: Path = LOCAL_CONFIG_PATH) -> None:
    """Atomically persist AppConfig JSON with readable permissions."""
    payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(path, payload, mode=0o644)
