"""Command-line interface for xbox-proxy."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from . import __version__
from . import ra_daemon
from .config import (
    DATA_DIR,
    LOCAL_CONFIG_PATH,
    SERVER_LOG_PATH,
    SERVER_PID_PATH,
    AppConfig,
    load_config,
    save_config,
)
from .detector import detect_environment, get_ra_daemon_status, is_pid_alive


def _merge_updates(cfg: AppConfig, updates: dict) -> AppConfig:
    data = cfg.to_dict()
    for key, val in updates.items():
        if key not in data or val is None:
            continue
        if key == "xbox_guas" and isinstance(val, list):
            existing = list(data.get("xbox_guas") or [])
            data[key] = list(dict.fromkeys([*existing, *[str(x) for x in val if x]]))
        else:
            data[key] = val
    return AppConfig.from_dict(data)


def _stop_server_daemon() -> int:
    try:
        from .launchd import stop_launchd_server_if_loaded

        if stop_launchd_server_if_loaded():
            print("Stopped launchd web console service.")
    except Exception:
        pass
    if not SERVER_PID_PATH.exists():
        print("Web console is not running (no PID file).")
        return 0
    try:
        pid = int(SERVER_PID_PATH.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        SERVER_PID_PATH.unlink(missing_ok=True)
        print("Removed stale server PID file.")
        return 0
    if not is_pid_alive(pid):
        SERVER_PID_PATH.unlink(missing_ok=True)
        print(f"Removed stale PID {pid}.")
        return 0
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        print(f"Failed to stop server PID {pid}: {exc}", file=sys.stderr)
        return 1
    for _ in range(20):
        if not is_pid_alive(pid):
            break
        time.sleep(0.1)
    SERVER_PID_PATH.unlink(missing_ok=True)
    print(f"Stopped web console (PID {pid}).")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    if args.stop:
        return _stop_server_daemon()

    cfg = load_config(LOCAL_CONFIG_PATH)
    host = args.host or cfg.listen_host or "127.0.0.1"
    port = int(args.port or cfg.listen_port or 9640)

    if args.daemon:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if SERVER_PID_PATH.exists():
            try:
                old_pid = int(SERVER_PID_PATH.read_text(encoding="utf-8").strip())
                if is_pid_alive(old_pid):
                    print(f"Web console already running (PID {old_pid}) at http://{host}:{port}")
                    return 0
            except (OSError, ValueError):
                pass
            SERVER_PID_PATH.unlink(missing_ok=True)

        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
        cmd = [
            sys.executable,
            "-m",
            "xbox_proxy",
            "serve",
            "--host",
            host,
            "--port",
            str(port),
        ]
        log_fh = open(SERVER_LOG_PATH, "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                env=env,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            log_fh.close()
        SERVER_PID_PATH.write_text(f"{proc.pid}\n", encoding="utf-8")
        time.sleep(0.35)
        if not is_pid_alive(proc.pid):
            print(f"Web console failed to start. Check {SERVER_LOG_PATH}", file=sys.stderr)
            return 1
        print(f"Started xbox-proxy web console (PID {proc.pid}): http://{host}:{port}")
        return 0

    from aiohttp import web
    from .server import create_app

    SERVER_PID_PATH.parent.mkdir(parents=True, exist_ok=True)
    SERVER_PID_PATH.write_text(f"{os.getpid()}\n", encoding="utf-8")
    app = create_app(cfg=cfg, config_path=LOCAL_CONFIG_PATH, enable_watcher=True)
    try:
        print(f"Serving xbox-proxy web console on http://{host}:{port}")
        web.run_app(app, host=host, port=port, print=None)
    finally:
        try:
            if SERVER_PID_PATH.exists() and SERVER_PID_PATH.read_text(encoding="utf-8").strip() == str(os.getpid()):
                SERVER_PID_PATH.unlink(missing_ok=True)
        except OSError:
            pass
    return 0


def _cmd_discover(_args: argparse.Namespace) -> int:
    cfg = load_config(LOCAL_CONFIG_PATH)
    env = detect_environment(cfg, active_probe=True)
    updated = _merge_updates(cfg, env.get("config_updates") or {})
    save_config(updated, LOCAL_CONFIG_PATH)
    out = {
        "ok": True,
        "config_path": str(LOCAL_CONFIG_PATH),
        "config": {**updated.to_dict(), "mihomo_secret": "" if updated.mihomo_secret else ""},
        "network": env.get("network") or {},
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    from .clash import MihomoClient
    from .server import _collect_clash_snapshot

    cfg = load_config(LOCAL_CONFIG_PATH)
    env = detect_environment(cfg, active_probe=False)
    ra_status = get_ra_daemon_status()
    client = MihomoClient.from_config(cfg)
    clash_status, _, _, _ = _collect_clash_snapshot(cfg, client)
    payload = {
        "ok": True,
        "mode": cfg.mode,
        "config": {**cfg.to_dict(), "mihomo_secret": ""},
        "network": env.get("network") or {},
        "ra_daemon": ra_status,
        "clash": clash_status,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    net = payload["network"]
    print(f"xbox-proxy v{__version__} (mode={cfg.mode})")
    print(f"  Interface : {cfg.iface} ({cfg.mac_ip or 'unset'}) media={net.get('iface_media') or 'unknown'}")
    print(f"  Xbox      : {cfg.xbox_ip} mac={cfg.xbox_mac or 'unknown'} ll6={cfg.xbox_ll6 or 'unknown'} guas={len(cfg.xbox_guas)}")
    print(f"  Forwarding: v4={net.get('ipv4_forwarding')} v4_redir={net.get('ipv4_redirect')} v6={net.get('ipv6_forwarding')} v6_redir={net.get('ipv6_redirect')} ula_alias={net.get('ula_alias_active')} ula_route={net.get('ula_route_active')}")
    print(f"  RA Daemon : running={ra_status['running']} pid={ra_status['pid']} packets={ra_status['packets_sent']} target={ra_status.get('target_ll6') or 'none'} reachable={ra_status.get('target_reachable')}" + (f" error={ra_status['error']}" if ra_status.get('error') else ""))
    print(f"  Mihomo    : connected={clash_status['connected']} version={clash_status['version']} tun={clash_status['tun_enabled']}({clash_status['tun_device']}) xbox_group={clash_status['xbox_group_exists']}({clash_status['xbox_group_now']}) rules={clash_status['xbox_rules_count']}")
    return 0


def _cmd_apply_clash(args: argparse.Namespace) -> int:
    from .clash import apply_clash_integration

    cfg = load_config(LOCAL_CONFIG_PATH)
    if args.mode in ("global", "turbo", "smart"):
        data = cfg.to_dict()
        data["mode"] = args.mode
        cfg = AppConfig.from_dict(data)
        save_config(cfg, LOCAL_CONFIG_PATH)
    result = apply_clash_integration(cfg)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


def _cmd_restore_clash(_args: argparse.Namespace) -> int:
    from .clash import restore_clash_integration

    cfg = load_config(LOCAL_CONFIG_PATH)
    result = restore_clash_integration(cfg)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result.get("ok") else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from .benchmark import run_benchmark
    from .clash import MihomoClient

    cfg = load_config(LOCAL_CONFIG_PATH)
    client = MihomoClient.from_config(cfg)

    def _progress(state: dict) -> None:
        if args.json:
            return
        if state.get("phase") == "benchmarking" and state.get("current_strategy"):
            print(
                f"  [{state.get('progress_pct', 0):3d}%] {state['current_strategy']}  "
                f"live={state.get('live_MBps', 0.0):.3f} MB/s",
                flush=True,
            )

    if not args.json:
        print(
            f"Starting Xbox CDN & 2-stage tournament benchmark "
            f"(duration={args.duration}s, warmup={args.warmup}s, "
            f"top_nodes={args.top_nodes}, tune_stack={not args.no_stack_tune})..."
        )
    final = run_benchmark(
        cfg,
        client,
        cfg_path=LOCAL_CONFIG_PATH,
        sample_seconds=args.duration,
        warmup_seconds=args.warmup,
        top_nodes_limit=args.top_nodes,
        tune_tun_stack=not args.no_stack_tune,
        on_state=_progress,
    )
    if args.json:
        print(json.dumps(final, indent=2, ensure_ascii=False))
        return 0 if final.get("phase") == "done" else 1

    print("\n=== Results ===")
    for row in final.get("results") or []:
        mark = "  <-- WINNER" if final.get("winner") and row["id"] == final["winner"]["id"] else ""
        print(
            f"  [R{row.get('round', 1)}] {row['id']:28s}  stack={row.get('tun_stack', '-'):6s}  "
            f"avg={row['avg_MBps']:.3f} MB/s ({row['avg_mbps']:.2f} Mbps)  "
            f"p50={row.get('p50_mbps', 0.0):.2f}  min={row.get('min_mbps', 0.0):.2f}  "
            f"peak={row['peak_MBps']:.3f} MB/s  dl={row['downloaded_MB']:.2f} MB  "
            f"conns={row['active_conns']}{mark}"
        )
    if final.get("xbox_idle"):
        print("\nNote: Xbox appeared idle (<0.02 MB/s); selected default fast-TTFB strategy.")
    if final.get("error"):
        print(f"\nError: {final['error']}", file=sys.stderr)
        return 1
    return 0


def _cmd_gateway_up(_args: argparse.Namespace) -> int:
    cfg = load_config(LOCAL_CONFIG_PATH)
    return ra_daemon.cmd_up(cfg, daemonize=True, cfg_path=LOCAL_CONFIG_PATH)


def _cmd_gateway_down(_args: argparse.Namespace) -> int:
    cfg = load_config(LOCAL_CONFIG_PATH)
    return ra_daemon.cmd_down(cfg)


def _cmd_autostart(args: argparse.Namespace) -> int:
    from .launchd import get_autostart_status, install_autostart, uninstall_autostart

    action = args.autostart_action
    if action == "status":
        st = get_autostart_status()
        if args.json:
            print(json.dumps({"ok": True, "autostart": st}, indent=2, ensure_ascii=False))
            return 0
        srv = st["server"]
        gw = st["gateway"]
        app = st["app"]
        print(f"xbox-proxy autostart & KeepAlive (data_dir={st['data_dir']})")
        print(f"  Server  (LaunchAgent) : installed={srv['installed']} loaded={srv['loaded']} pid={srv['pid']}")
        print(f"  Gateway (LaunchDaemon): installed={gw['installed']} loaded={gw['loaded']} pid={gw['pid']}")
        print(f"  App     (Login Agent) : installed={app['installed']} loaded={app['loaded']} bundle={app['app_bundle_exists']}")
        return 0

    if action == "install":
        cfg = load_config(LOCAL_CONFIG_PATH)
        res = install_autostart(
            cfg=cfg,
            include_gateway=not args.no_gateway,
            include_app=not args.no_app,
            data_dir=DATA_DIR,
            use_osascript=not args.no_gui,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    res = uninstall_autostart(
        include_gateway=not args.keep_gateway,
        use_osascript=not args.no_gui,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="xbox-proxy",
        description="macOS Dual-Stack (IPv4 + IPv6) Transparent Clash/Mihomo Gateway & Console for Xbox",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the live visual web console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=9640)
    p_serve.add_argument("--daemon", action="store_true")
    p_serve.add_argument("--stop", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    p_status = sub.add_parser("status", help="Print current network, RA, and Clash status")
    p_status.add_argument("--json", action="store_true")
    p_status.set_defaults(func=_cmd_status)

    p_disc = sub.add_parser("discover", help="Auto-detect local LAN, Xbox, and Clash paths")
    p_disc.set_defaults(func=_cmd_discover)

    p_apply = sub.add_parser("apply-clash", help="Inject Xbox rules/group into Clash Verge & hot-reload")
    p_apply.add_argument("--mode", choices=["global", "turbo", "smart"], default=None)
    p_apply.set_defaults(func=_cmd_apply_clash)

    p_restore = sub.add_parser("restore-clash", help="Restore original Clash Verge scripts & config")
    p_restore.set_defaults(func=_cmd_restore_clash)

    p_bench = sub.add_parser("benchmark", help="Probe CDN edges and benchmark Xbox download strategies")
    p_bench.add_argument("--duration", type=int, default=10)
    p_bench.add_argument("--warmup", type=int, default=2)
    p_bench.add_argument("--top-nodes", type=int, default=4)
    p_bench.add_argument("--no-stack-tune", action="store_true")
    p_bench.add_argument("--json", action="store_true")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_up = sub.add_parser("gateway-up", help="Enable forwarding, ULA alias, pf NAT, and RA daemon (requires root)")
    p_up.set_defaults(func=_cmd_gateway_up)

    p_down = sub.add_parser("gateway-down", help="Withdraw RAs, stop daemon, and rollback macOS networking (requires root)")
    p_down.set_defaults(func=_cmd_gateway_down)

    p_auto = sub.add_parser("autostart", help="Manage macOS launchd KeepAlive and boot/login auto-start")
    auto_sub = p_auto.add_subparsers(dest="autostart_action", required=True)
    p_auto_st = auto_sub.add_parser("status", help="Show launchd KeepAlive and auto-start status")
    p_auto_st.add_argument("--json", action="store_true")
    p_auto_st.set_defaults(func=_cmd_autostart)

    p_auto_in = auto_sub.add_parser("install", help="Install LaunchAgent/LaunchDaemon KeepAlive & boot auto-start")
    p_auto_in.add_argument("--no-gateway", action="store_true", help="Skip root LaunchDaemon for RA gateway")
    p_auto_in.add_argument("--no-app", action="store_true", help="Skip macOS App login LaunchAgent")
    p_auto_in.add_argument("--no-gui", action="store_true", help="Disable osascript elevation prompt")
    p_auto_in.set_defaults(func=_cmd_autostart)

    p_auto_un = auto_sub.add_parser("uninstall", help="Unload and remove launchd auto-start services")
    p_auto_un.add_argument("--keep-gateway", action="store_true", help="Keep root LaunchDaemon installed")
    p_auto_un.add_argument("--no-gui", action="store_true", help="Disable osascript elevation prompt")
    p_auto_un.set_defaults(func=_cmd_autostart)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
