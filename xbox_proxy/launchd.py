"""macOS launchd keep-alive and boot/login auto-start management for xbox-proxy."""

from __future__ import annotations

import os
from pathlib import Path
import plistlib
import re
import shlex
import subprocess
import sys
from typing import Any

from .config import (
    DATA_DIR,
    LOCAL_CONFIG_PATH,
    PROJECT_ROOT,
    SERVER_LOG_PATH,
    AppConfig,
    atomic_write_text,
    load_config,
)
from .privilege import run_with_osascript

GATEWAY_LABEL = "io.github.kaisonlau8.xbox-proxy.gateway"
SERVER_LABEL = "io.github.kaisonlau8.xbox-proxy.server"
APP_LABEL = "io.github.kaisonlau8.xbox-proxy.app"

GATEWAY_PLIST_PATH = Path("/Library/LaunchDaemons") / f"{GATEWAY_LABEL}.plist"
SERVER_PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / f"{SERVER_LABEL}.plist"
APP_PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / f"{APP_LABEL}.plist"
DEFAULT_APP_BUNDLE = Path("/Applications/Xbox Proxy.app")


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


def _gui_domain() -> str:
    return f"gui/{os.getuid()}"


def _launchctl_service_info(domain: str, label: str) -> tuple[bool, int | None]:
    """Return (loaded, pid_or_none) from `launchctl print <domain>/<label>`."""
    rc, out, _ = _run_cmd(["launchctl", "print", f"{domain}/{label}"], timeout=3.0)
    if rc != 0:
        return False, None
    pid: int | None = None
    m = re.search(r"^\s*pid\s*=\s*(\d+)", out, re.MULTILINE)
    if m:
        val = int(m.group(1))
        if val > 0:
            pid = val
    return True, pid


def resolve_backend_paths(app_bundle: Path = DEFAULT_APP_BUNDLE) -> tuple[Path, str, str]:
    """Return (backend_root, server_python, gateway_python).

    Prefers the installed macOS .app bundle when present so auto-start remains stable
    even if a source checkout moves, while falling back cleanly to the current checkout.
    """
    app_backend = app_bundle / "Contents" / "Resources" / "backend"
    for rel_py in (
        Path("Contents/Resources/python/bin/python3"),
        Path("Contents/Resources/venv/bin/python3"),
    ):
        cand_py = app_bundle / rel_py
        if (app_backend / "xbox_proxy").is_dir() and cand_py.exists():
            backend_root = app_backend
            server_py = str(cand_py)
            gateway_py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else str(cand_py)
            return backend_root, server_py, gateway_py

    backend_root = PROJECT_ROOT
    server_py = sys.executable
    gateway_py = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
    return backend_root, server_py, gateway_py


def build_server_plist(
    cfg: AppConfig,
    backend_root: Path,
    server_python: str,
    data_dir: Path = DATA_DIR,
) -> dict[str, Any]:
    """Build LaunchAgent plist dict for the user-level web console & auto-sync watcher."""
    host = cfg.listen_host or "127.0.0.1"
    port = str(int(cfg.listen_port or 9640))
    log_path = str(data_dir / "server.log")
    return {
        "Label": SERVER_LABEL,
        "ProgramArguments": [
            server_python,
            "-m",
            "xbox_proxy",
            "serve",
            "--host",
            host,
            "--port",
            port,
        ],
        "EnvironmentVariables": {
            "PYTHONPATH": str(backend_root),
            "XBOX_PROXY_DATA_DIR": str(data_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "WorkingDirectory": str(backend_root),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
    }


def build_gateway_plist(
    backend_root: Path,
    gateway_python: str,
    data_dir: Path = DATA_DIR,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Build root LaunchDaemon plist dict for boot-time & KeepAlive RA/NAT gateway."""
    eff_cfg = config_path if config_path is not None else (data_dir / "config.local.json")
    log_path = str(data_dir / "ra_daemon.log")
    return {
        "Label": GATEWAY_LABEL,
        "ProgramArguments": [
            gateway_python,
            "-m",
            "xbox_proxy.ra_daemon",
            "up",
            "--config",
            str(eff_cfg),
            "--interval",
            "30",
        ],
        "EnvironmentVariables": {
            "PYTHONPATH": str(backend_root),
            "XBOX_PROXY_DATA_DIR": str(data_dir),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        },
        "WorkingDirectory": str(backend_root),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
    }


def build_app_plist(app_bundle: Path = DEFAULT_APP_BUNDLE, data_dir: Path = DATA_DIR) -> dict[str, Any]:
    """Build Login LaunchAgent plist dict for launching Xbox Proxy.app in menu bar mode."""
    exe = app_bundle / "Contents" / "MacOS" / "XboxProxy"
    return {
        "Label": APP_LABEL,
        "ProgramArguments": [str(exe), "--background"],
        "EnvironmentVariables": {
            "XBOX_PROXY_DATA_DIR": str(data_dir),
        },
        "RunAtLoad": True,
        "KeepAlive": False,
        "LimitLoadToSessionType": "Aqua",
    }


def _dump_plist(data: dict[str, Any]) -> str:
    return plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True).decode("utf-8")


def get_autostart_status(
    server_plist: Path = SERVER_PLIST_PATH,
    gateway_plist: Path = GATEWAY_PLIST_PATH,
    app_plist: Path = APP_PLIST_PATH,
    app_bundle: Path = DEFAULT_APP_BUNDLE,
) -> dict[str, Any]:
    """Inspect installation and live launchd state of all xbox-proxy services."""
    gui = _gui_domain()
    srv_loaded, srv_pid = _launchctl_service_info(gui, SERVER_LABEL)
    gw_loaded, gw_pid = _launchctl_service_info("system", GATEWAY_LABEL)
    app_loaded, app_pid = _launchctl_service_info(gui, APP_LABEL)

    return {
        "server": {
            "label": SERVER_LABEL,
            "plist_path": str(server_plist),
            "installed": server_plist.exists(),
            "loaded": srv_loaded,
            "pid": srv_pid,
            "keep_alive": server_plist.exists(),
        },
        "gateway": {
            "label": GATEWAY_LABEL,
            "plist_path": str(gateway_plist),
            "installed": gateway_plist.exists(),
            "loaded": gw_loaded,
            "pid": gw_pid,
            "keep_alive": gateway_plist.exists(),
        },
        "app": {
            "label": APP_LABEL,
            "plist_path": str(app_plist),
            "app_bundle_path": str(app_bundle),
            "app_bundle_exists": (app_bundle / "Contents" / "MacOS" / "XboxProxy").exists(),
            "installed": app_plist.exists(),
            "loaded": app_loaded,
            "pid": app_pid,
        },
        "data_dir": str(DATA_DIR),
    }


def start_launchd_gateway_if_installed(gateway_plist: Path = GATEWAY_PLIST_PATH) -> bool:
    """If the root LaunchDaemon plist is installed, start/kickstart it under launchd."""
    if os.geteuid() != 0 or not gateway_plist.exists():
        return False
    _run_cmd(["launchctl", "enable", f"system/{GATEWAY_LABEL}"], timeout=5.0)
    loaded, _ = _launchctl_service_info("system", GATEWAY_LABEL)
    if not loaded:
        rc, _, _ = _run_cmd(["launchctl", "bootstrap", "system", str(gateway_plist)], timeout=8.0)
        if rc != 0:
            return False
    rc_k, _, _ = _run_cmd(["launchctl", "kickstart", "-k", f"system/{GATEWAY_LABEL}"], timeout=8.0)
    return rc_k == 0


def stop_launchd_gateway_if_loaded(gateway_plist: Path = GATEWAY_PLIST_PATH) -> bool:
    """Bootout the root LaunchDaemon so KeepAlive does not respawn during gateway-down."""
    if os.geteuid() != 0:
        return False
    loaded, _ = _launchctl_service_info("system", GATEWAY_LABEL)
    if not loaded:
        return False
    if gateway_plist.exists():
        _run_cmd(["launchctl", "bootout", "system", str(gateway_plist)], timeout=8.0)
    else:
        _run_cmd(["launchctl", "bootout", f"system/{GATEWAY_LABEL}"], timeout=8.0)
    return True


def stop_launchd_server_if_loaded(server_plist: Path = SERVER_PLIST_PATH) -> bool:
    """Bootout the user web-console LaunchAgent so KeepAlive does not respawn on serve --stop."""
    gui = _gui_domain()
    loaded, _ = _launchctl_service_info(gui, SERVER_LABEL)
    if not loaded:
        return False
    if server_plist.exists():
        _run_cmd(["launchctl", "bootout", gui, str(server_plist)], timeout=8.0)
    else:
        _run_cmd(["launchctl", "bootout", f"{gui}/{SERVER_LABEL}"], timeout=8.0)
    return True


def install_autostart(
    cfg: AppConfig | None = None,
    include_gateway: bool = True,
    include_app: bool = True,
    app_bundle: Path = DEFAULT_APP_BUNDLE,
    data_dir: Path = DATA_DIR,
    server_plist: Path = SERVER_PLIST_PATH,
    gateway_plist: Path = GATEWAY_PLIST_PATH,
    app_plist: Path = APP_PLIST_PATH,
    use_osascript: bool = True,
) -> dict[str, Any]:
    """Install and load launchd KeepAlive services for console, root gateway, and macOS app."""
    eff_cfg = cfg if cfg is not None else load_config(data_dir / "config.local.json")
    data_dir.mkdir(parents=True, exist_ok=True)
    backend_root, server_py, gateway_py = resolve_backend_paths(app_bundle=app_bundle)
    gui = _gui_domain()
    warnings: list[str] = []

    # 1) User LaunchAgent for web console + auto-sync watcher (KeepAlive=true, RunAtLoad=true)
    server_plist.parent.mkdir(parents=True, exist_ok=True)
    srv_xml = _dump_plist(build_server_plist(eff_cfg, backend_root, server_py, data_dir=data_dir))
    atomic_write_text(server_plist, srv_xml, mode=0o644)
    _run_cmd(["launchctl", "bootout", gui, str(server_plist)], timeout=5.0)
    rc_srv, _, err_srv = _run_cmd(["launchctl", "bootstrap", gui, str(server_plist)], timeout=8.0)
    if rc_srv != 0:
        warnings.append(f"LaunchAgent bootstrap warning: {err_srv.strip()}")
    else:
        _run_cmd(["launchctl", "kickstart", "-k", f"{gui}/{SERVER_LABEL}"], timeout=8.0)

    # 2) Optional Login LaunchAgent for Xbox Proxy.app (--background menu bar)
    app_installed = False
    if include_app and (app_bundle / "Contents" / "MacOS" / "XboxProxy").exists():
        app_plist.parent.mkdir(parents=True, exist_ok=True)
        app_xml = _dump_plist(build_app_plist(app_bundle=app_bundle, data_dir=data_dir))
        atomic_write_text(app_plist, app_xml, mode=0o644)
        _run_cmd(["launchctl", "bootout", gui, str(app_plist)], timeout=5.0)
        rc_app, _, err_app = _run_cmd(["launchctl", "bootstrap", gui, str(app_plist)], timeout=8.0)
        if rc_app != 0:
            warnings.append(f"App LaunchAgent warning: {err_app.strip()}")
        else:
            app_installed = True

    # 3) Root LaunchDaemon for boot-time & KeepAlive RA/NAT/forwarding gateway
    gateway_installed = False
    cancelled = False
    if include_gateway:
        gw_xml = _dump_plist(
            build_gateway_plist(
                backend_root,
                gateway_py,
                data_dir=data_dir,
                config_path=data_dir / "config.local.json",
            )
        )
        staging = data_dir / f".{GATEWAY_LABEL}.plist.staging"
        atomic_write_text(staging, gw_xml, mode=0o644)
        try:
            if os.geteuid() == 0:
                _install_gateway_plist_as_root(staging, gateway_plist)
                gateway_installed = True
            elif use_osascript:
                cmd_str = (
                    f"/bin/cp {shlex.quote(str(staging))} {shlex.quote(str(gateway_plist))} && "
                    f"/usr/sbin/chown root:wheel {shlex.quote(str(gateway_plist))} && "
                    f"/bin/chmod 644 {shlex.quote(str(gateway_plist))} && "
                    f"/bin/launchctl bootout system {shlex.quote(str(gateway_plist))} >/dev/null 2>&1 || true; "
                    f"/bin/launchctl enable system/{GATEWAY_LABEL} >/dev/null 2>&1 || true; "
                    f"/bin/launchctl bootstrap system {shlex.quote(str(gateway_plist))} && "
                    f"/bin/launchctl kickstart -k system/{GATEWAY_LABEL}"
                )
                res = run_with_osascript(["/bin/sh", "-c", cmd_str], timeout=90)
                if res.get("ok"):
                    gateway_installed = True
                else:
                    cancelled = bool(res.get("cancelled"))
                    warnings.append(res.get("stderr") or "Root LaunchDaemon installation failed.")
            else:
                warnings.append("Root privileges required to install /Library/LaunchDaemons plist.")
        finally:
            staging.unlink(missing_ok=True)

    return {
        "ok": rc_srv == 0 and (not include_gateway or gateway_installed),
        "cancelled": cancelled,
        "server_installed": rc_srv == 0,
        "gateway_installed": gateway_installed,
        "app_installed": app_installed,
        "warnings": warnings,
        "status": get_autostart_status(
            server_plist=server_plist,
            gateway_plist=gateway_plist,
            app_plist=app_plist,
            app_bundle=app_bundle,
        ),
    }


def _install_gateway_plist_as_root(staging: Path, gateway_plist: Path) -> None:
    gateway_plist.parent.mkdir(parents=True, exist_ok=True)
    _run_cmd(["/bin/cp", str(staging), str(gateway_plist)], timeout=5.0)
    _run_cmd(["/usr/sbin/chown", "root:wheel", str(gateway_plist)], timeout=5.0)
    _run_cmd(["/bin/chmod", "644", str(gateway_plist)], timeout=5.0)
    _run_cmd(["/bin/launchctl", "bootout", "system", str(gateway_plist)], timeout=8.0)
    _run_cmd(["/bin/launchctl", "enable", f"system/{GATEWAY_LABEL}"], timeout=5.0)
    rc, _, err = _run_cmd(["/bin/launchctl", "bootstrap", "system", str(gateway_plist)], timeout=8.0)
    if rc != 0:
        raise RuntimeError(f"launchctl bootstrap system failed: {err.strip()}")
    _run_cmd(["/bin/launchctl", "kickstart", "-k", f"system/{GATEWAY_LABEL}"], timeout=8.0)


def uninstall_autostart(
    include_gateway: bool = True,
    server_plist: Path = SERVER_PLIST_PATH,
    gateway_plist: Path = GATEWAY_PLIST_PATH,
    app_plist: Path = APP_PLIST_PATH,
    app_bundle: Path = DEFAULT_APP_BUNDLE,
    use_osascript: bool = True,
) -> dict[str, Any]:
    """Unload and remove launchd services cleanly."""
    gui = _gui_domain()
    warnings: list[str] = []
    cancelled = False

    if server_plist.exists():
        _run_cmd(["launchctl", "bootout", gui, str(server_plist)], timeout=8.0)
        server_plist.unlink(missing_ok=True)
    else:
        _run_cmd(["launchctl", "bootout", f"{gui}/{SERVER_LABEL}"], timeout=5.0)

    if app_plist.exists():
        _run_cmd(["launchctl", "bootout", gui, str(app_plist)], timeout=8.0)
        app_plist.unlink(missing_ok=True)
    else:
        _run_cmd(["launchctl", "bootout", f"{gui}/{APP_LABEL}"], timeout=5.0)

    if include_gateway and gateway_plist.exists():
        if os.geteuid() == 0:
            _run_cmd(["/bin/launchctl", "bootout", "system", str(gateway_plist)], timeout=8.0)
            gateway_plist.unlink(missing_ok=True)
        elif use_osascript:
            cmd_str = (
                f"/bin/launchctl bootout system {shlex.quote(str(gateway_plist))} >/dev/null 2>&1 || true; "
                f"/bin/rm -f {shlex.quote(str(gateway_plist))}"
            )
            res = run_with_osascript(["/bin/sh", "-c", cmd_str], timeout=90)
            if not res.get("ok"):
                cancelled = bool(res.get("cancelled"))
                warnings.append(res.get("stderr") or "Root LaunchDaemon removal failed.")
        else:
            warnings.append("Root privileges required to remove /Library/LaunchDaemons plist.")

    return {
        "ok": len(warnings) == 0,
        "cancelled": cancelled,
        "warnings": warnings,
        "status": get_autostart_status(
            server_plist=server_plist,
            gateway_plist=gateway_plist,
            app_plist=app_plist,
            app_bundle=app_bundle,
        ),
    }
