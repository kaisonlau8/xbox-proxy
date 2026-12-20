"""aiohttp REST + SSE server and NDP watcher for the xbox-proxy web console."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import time
from typing import Any

from aiohttp import web

from .clash import (
    XBOX_GROUP_NAME,
    MihomoClient,
    MihomoError,
    apply_clash_integration,
    extract_xbox_group_info,
    extract_xbox_rules,
    filter_xbox_connections,
    is_script_persisted,
    restore_clash_integration,
)
from .config import (
    LOCAL_CONFIG_PATH,
    PROJECT_ROOT,
    AppConfig,
    load_config,
    save_config,
)
from .detector import detect_environment, get_ra_daemon_status
from .privilege import build_sudo_command, run_with_osascript

logger = logging.getLogger(__name__)

WEB_DIR = PROJECT_ROOT / "xbox_proxy" / "web"

_APP_STATE_KEY: web.AppKey[dict[str, Any]] = web.AppKey("state", dict)
_APP_CLIENT_KEY: web.AppKey[MihomoClient | None] = web.AppKey("client", object)
_APP_CFG_PATH_KEY: web.AppKey[Path] = web.AppKey("cfg_path", Path)
_APP_RATE_STATE_KEY: web.AppKey[dict[str, Any]] = web.AppKey("rate_state", dict)
_APP_DELAYS_KEY: web.AppKey[dict[str, int | None]] = web.AppKey("delays", dict)
_APP_WATCHER_KEY: web.AppKey[asyncio.Task[None] | None] = web.AppKey("watcher", object)
_APP_EVENT_INTERVAL_KEY: web.AppKey[float] = web.AppKey("event_interval", float)
_APP_APPLY_LOCK_KEY: web.AppKey[asyncio.Lock] = web.AppKey("apply_lock", asyncio.Lock)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _get_cfg(app: web.Application) -> AppConfig:
    return app[_APP_STATE_KEY]["cfg"]


def _set_cfg(app: web.Application, cfg: AppConfig) -> None:
    app[_APP_STATE_KEY]["cfg"] = cfg


def _get_client(app: web.Application) -> MihomoClient:
    custom = app[_APP_CLIENT_KEY]
    if custom is not None:
        return custom
    return MihomoClient.from_config(_get_cfg(app))


def _safe_config_dict(cfg: AppConfig) -> dict[str, Any]:
    data = cfg.to_dict()
    if data.get("mihomo_secret"):
        data["mihomo_secret"] = ""
    return data


def _merge_config_updates(cfg: AppConfig, updates: dict[str, Any]) -> AppConfig:
    merged = cfg.to_dict()
    for key, val in updates.items():
        if key not in merged or val is None:
            continue
        if key == "mihomo_secret" and val == "":
            continue
        if key == "xbox_guas" and isinstance(val, list):
            existing = list(merged.get("xbox_guas") or [])
            combined = list(dict.fromkeys([*existing, *[str(x) for x in val if x]]))
            merged[key] = combined
        else:
            merged[key] = val
    return AppConfig.from_dict(merged)


def _collect_clash_snapshot(
    cfg: AppConfig,
    client: MihomoClient,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    clash_status: dict[str, Any] = {
        "connected": False,
        "version": None,
        "controller": client.endpoint_label,
        "tun_enabled": False,
        "tun_device": None,
        "tun_stack": None,
        "dns_hijack": [],
        "sniffing": False,
        "xbox_group_exists": False,
        "xbox_group_now": None,
        "xbox_rules_installed": False,
        "xbox_rules_count": 0,
        "script_persisted": is_script_persisted(cfg),
    }
    proxies_data: dict[str, Any] | None = None
    rules_data: dict[str, Any] | None = None
    conns_data: dict[str, Any] | None = None

    try:
        ver = client.get_version()
        clash_status["connected"] = True
        clash_status["version"] = ver.get("version")
    except MihomoError:
        return clash_status, None, None, None

    try:
        live_cfg = client.get_configs()
        tun = live_cfg.get("tun") if isinstance(live_cfg.get("tun"), dict) else {}
        clash_status["tun_enabled"] = bool(tun.get("enable", False))
        clash_status["tun_device"] = tun.get("device") or None
        clash_status["tun_stack"] = tun.get("stack") or None
        clash_status["dns_hijack"] = list(tun.get("dns-hijack") or [])
        clash_status["sniffing"] = bool(live_cfg.get("sniffing"))
    except MihomoError:
        pass

    try:
        proxies_data = client.get_proxies()
        xbox_info = (proxies_data.get("proxies") or {}).get(XBOX_GROUP_NAME)
        if isinstance(xbox_info, dict):
            clash_status["xbox_group_exists"] = True
            clash_status["xbox_group_now"] = xbox_info.get("now")
    except MihomoError:
        proxies_data = None

    try:
        rules_data = client.get_rules()
        xb_rules = extract_xbox_rules(rules_data, cfg)
        clash_status["xbox_rules_installed"] = len(xb_rules) > 0
        clash_status["xbox_rules_count"] = len(xb_rules)
    except MihomoError:
        rules_data = None

    try:
        conns_data = client.get_connections()
    except MihomoError:
        conns_data = None

    return clash_status, proxies_data, rules_data, conns_data


async def _build_status(
    app: web.Application,
    active_probe: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any] | None]:
    cfg = _get_cfg(app)
    client = _get_client(app)

    env_task = asyncio.to_thread(detect_environment, cfg, active_probe)
    ra_task = asyncio.to_thread(get_ra_daemon_status)
    clash_task = asyncio.to_thread(_collect_clash_snapshot, cfg, client)
    env, ra_status, clash_tuple = await asyncio.gather(env_task, ra_task, clash_task)
    clash_status, _proxies_data, rules_data, conns_data = clash_tuple

    # Return a fresh status snapshot without mutating unrelated user fields during read-only polls
    status = {
        "ok": True,
        "timestamp": _utc_now_iso(),
        "mode": cfg.mode,
        "config": _safe_config_dict(cfg),
        "network": env.get("network") or {},
        "ra_daemon": ra_status,
        "clash": clash_status,
        "commands": {
            "gateway_up": build_sudo_command("gateway-up"),
            "gateway_down": build_sudo_command("gateway-down"),
        },
    }
    return status, rules_data, conns_data


def _compute_connections_response(
    app: web.Application,
    conns_payload: dict[str, Any],
    scope: str = "xbox",
) -> dict[str, Any]:
    cfg = _get_cfg(app)
    filtered = filter_xbox_connections(conns_payload, cfg, scope=scope)
    now = time.monotonic()

    rate_state = app[_APP_RATE_STATE_KEY]
    scope_key = filtered["scope"]
    prev_entry = rate_state.get(scope_key)
    curr_map: dict[str, tuple[int, int]] = {
        str(c["id"]): (int(c["upload"]), int(c["download"]))
        for c in filtered["connections"]
        if c.get("id")
    }

    up_bps = 0.0
    down_bps = 0.0
    if prev_entry is not None:
        prev_ts, prev_map = prev_entry
        dt = max(now - prev_ts, 0.25)
        delta_up = 0
        delta_down = 0
        for cid, (up, down) in curr_map.items():
            if cid in prev_map:
                old_up, old_down = prev_map[cid]
                delta_up += max(0, up - old_up)
                delta_down += max(0, down - old_down)
            else:
                delta_up += max(0, up)
                delta_down += max(0, down)
        up_bps = round(delta_up / dt, 1)
        down_bps = round(delta_down / dt, 1)

    rate_state[scope_key] = (now, curr_map)

    return {
        "ok": True,
        "scope": scope_key,
        "upBps": up_bps,
        "downBps": down_bps,
        "uploadTotal": filtered["uploadTotal"],
        "downloadTotal": filtered["downloadTotal"],
        "ipv4Count": filtered["ipv4Count"],
        "ipv6Count": filtered["ipv6Count"],
        "connections": filtered["connections"],
    }


async def handle_status(request: web.Request) -> web.Response:
    status, _, _ = await _build_status(request.app, active_probe=False)
    return web.json_response(status)


async def handle_config_update(request: web.Request) -> web.Response:
    app = request.app
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"ok": False, "error": "Invalid JSON body"}, status=400)
    if not isinstance(body, dict):
        return web.json_response({"ok": False, "error": "JSON object required"}, status=400)

    cfg = _get_cfg(app)
    new_data = cfg.to_dict()
    for key, val in body.items():
        if key not in new_data:
            continue
        if key == "mihomo_secret" and (val is None or val == ""):
            continue
        if key in ("enable_sniffer", "block_quic", "enable_pf_nat"):
            new_data[key] = bool(val)
            continue
        if key == "listen_port":
            try:
                new_data[key] = int(val)
            except (TypeError, ValueError):
                return web.json_response({"ok": False, "error": "Invalid listen_port"}, status=400)
            continue
        new_data[key] = val

    updated_cfg = AppConfig.from_dict(new_data)
    _set_cfg(app, updated_cfg)
    save_config(updated_cfg, app[_APP_CFG_PATH_KEY])

    # Re-apply Clash rules if already installed
    client = _get_client(app)
    clash_status, _, _, _ = await asyncio.to_thread(_collect_clash_snapshot, updated_cfg, client)
    if clash_status["xbox_rules_installed"] or clash_status["script_persisted"]:
        async with app[_APP_APPLY_LOCK_KEY]:
            await asyncio.to_thread(apply_clash_integration, updated_cfg, client)

    status, _, _ = await _build_status(app, active_probe=False)
    return web.json_response(status)


async def handle_discover(request: web.Request) -> web.Response:
    app = request.app
    cfg = _get_cfg(app)
    old_guas = set(cfg.xbox_guas)
    env = await asyncio.to_thread(detect_environment, cfg, True)
    updates = env.get("config_updates") or {}
    updated_cfg = _merge_config_updates(cfg, updates)
    _set_cfg(app, updated_cfg)
    save_config(updated_cfg, app[_APP_CFG_PATH_KEY])

    new_guas = set(updated_cfg.xbox_guas) - old_guas
    client = _get_client(app)
    if new_guas:
        clash_status, _, _, _ = await asyncio.to_thread(_collect_clash_snapshot, updated_cfg, client)
        if clash_status["xbox_rules_installed"] or clash_status["script_persisted"]:
            async with app[_APP_APPLY_LOCK_KEY]:
                await asyncio.to_thread(apply_clash_integration, updated_cfg, client)

    status, _, _ = await _build_status(app, active_probe=False)
    return web.json_response(status)


async def handle_clash_apply(request: web.Request) -> web.Response:
    app = request.app
    try:
        body = await request.json() if request.can_read_body else {}
    except json.JSONDecodeError:
        body = {}
    if not isinstance(body, dict):
        body = {}

    cfg = _get_cfg(app)
    mode = body.get("mode")
    if mode in ("global", "smart") and mode != cfg.mode:
        cfg_data = cfg.to_dict()
        cfg_data["mode"] = mode
        cfg = AppConfig.from_dict(cfg_data)
        _set_cfg(app, cfg)
        save_config(cfg, app[_APP_CFG_PATH_KEY])

    client = _get_client(app)
    async with app[_APP_APPLY_LOCK_KEY]:
        result = await asyncio.to_thread(apply_clash_integration, cfg, client)

    status, _, _ = await _build_status(app, active_probe=False)
    return web.json_response({"ok": bool(result.get("ok")), "result": result, "status": status})


async def handle_clash_restore(request: web.Request) -> web.Response:
    app = request.app
    cfg = _get_cfg(app)
    client = _get_client(app)
    async with app[_APP_APPLY_LOCK_KEY]:
        result = await asyncio.to_thread(restore_clash_integration, cfg, client)

    status, _, _ = await _build_status(app, active_probe=False)
    return web.json_response({"ok": bool(result.get("ok")), "result": result, "status": status})


async def handle_proxies(request: web.Request) -> web.Response:
    app = request.app
    client = _get_client(app)
    try:
        payload = await asyncio.to_thread(client.get_proxies)
    except MihomoError as exc:
        return web.json_response({"ok": False, "error": str(exc), "group": XBOX_GROUP_NAME, "now": None, "all": []}, status=502)

    info = extract_xbox_group_info(payload, delays=app[_APP_DELAYS_KEY])
    return web.json_response({"ok": True, "group": info["group"], "now": info["now"], "all": info["all"], "exists": info["exists"]})


async def handle_proxies_select(request: web.Request) -> web.Response:
    app = request.app
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return web.json_response({"ok": False, "error": "Invalid JSON body"}, status=400)
    name = body.get("name") if isinstance(body, dict) else None
    if not isinstance(name, str) or not name.strip():
        return web.json_response({"ok": False, "error": "Proxy name is required"}, status=400)

    client = _get_client(app)
    try:
        await asyncio.to_thread(client.select_proxy, XBOX_GROUP_NAME, name.strip())
        payload = await asyncio.to_thread(client.get_proxies)
    except MihomoError as exc:
        return web.json_response({"ok": False, "error": str(exc)}, status=502)

    info = extract_xbox_group_info(payload, delays=app[_APP_DELAYS_KEY])
    return web.json_response({"ok": True, "group": info["group"], "now": info["now"], "all": info["all"]})


async def handle_proxies_delay(request: web.Request) -> web.Response:
    app = request.app
    try:
        body = await request.json() if request.can_read_body else {}
    except json.JSONDecodeError:
        body = {}
    target_name = body.get("name") if isinstance(body, dict) else None
    test_url = (body.get("url") if isinstance(body, dict) else None) or "https://www.gstatic.com/generate_204"
    timeout_ms = int((body.get("timeout") if isinstance(body, dict) else None) or 4000)

    client = _get_client(app)
    try:
        payload = await asyncio.to_thread(client.get_proxies)
    except MihomoError as exc:
        return web.json_response({"ok": False, "error": str(exc)}, status=502)

    info = extract_xbox_group_info(payload, delays=app[_APP_DELAYS_KEY])
    names = [target_name.strip()] if isinstance(target_name, str) and target_name.strip() else [item["name"] for item in info["all"]]

    async def _probe_one(node_name: str) -> tuple[str, int | None]:
        try:
            delay = await asyncio.to_thread(client.test_proxy_delay, node_name, test_url, timeout_ms)
            return node_name, delay
        except MihomoError:
            return node_name, None

    results = await asyncio.gather(*(_probe_one(n) for n in names))
    delays = app[_APP_DELAYS_KEY]
    for node_name, delay in results:
        delays[node_name] = delay

    updated = extract_xbox_group_info(payload, delays=delays)
    return web.json_response({"ok": True, "group": updated["group"], "now": updated["now"], "all": updated["all"]})


async def handle_connections(request: web.Request) -> web.Response:
    app = request.app
    scope = request.query.get("scope", "xbox")
    if scope not in ("xbox", "all"):
        scope = "xbox"
    client = _get_client(app)
    try:
        payload = await asyncio.to_thread(client.get_connections)
    except MihomoError as exc:
        return web.json_response(
            {
                "ok": False,
                "error": str(exc),
                "scope": scope,
                "upBps": 0.0,
                "downBps": 0.0,
                "uploadTotal": 0,
                "downloadTotal": 0,
                "ipv4Count": 0,
                "ipv6Count": 0,
                "connections": [],
            },
            status=502,
        )
    return web.json_response(_compute_connections_response(app, payload, scope=scope))


async def handle_connections_close(request: web.Request) -> web.Response:
    app = request.app
    try:
        body = await request.json() if request.can_read_body else {}
    except json.JSONDecodeError:
        body = {}
    if not isinstance(body, dict):
        body = {}

    client = _get_client(app)
    closed: list[str] = []
    errors: list[str] = []

    conn_id = body.get("id")
    if isinstance(conn_id, str) and conn_id.strip():
        try:
            await asyncio.to_thread(client.close_connection, conn_id.strip())
            closed.append(conn_id.strip())
        except MihomoError as exc:
            errors.append(str(exc))
    else:
        scope = body.get("scope", "xbox")
        if scope not in ("xbox", "all"):
            scope = "xbox"
        try:
            payload = await asyncio.to_thread(client.get_connections)
            filtered = filter_xbox_connections(payload, _get_cfg(app), scope=scope)
            for item in filtered["connections"]:
                cid = item.get("id")
                if not cid:
                    continue
                try:
                    await asyncio.to_thread(client.close_connection, cid)
                    closed.append(cid)
                except MihomoError as exc:
                    errors.append(str(exc))
        except MihomoError as exc:
            return web.json_response({"ok": False, "error": str(exc), "closed": closed}, status=502)

    return web.json_response({"ok": len(errors) == 0, "closedCount": len(closed), "closed": closed, "errors": errors})


async def handle_rules(request: web.Request) -> web.Response:
    app = request.app
    client = _get_client(app)
    try:
        payload = await asyncio.to_thread(client.get_rules)
    except MihomoError as exc:
        return web.json_response({"ok": False, "error": str(exc), "rules": []}, status=502)
    rules = extract_xbox_rules(payload, _get_cfg(app))
    return web.json_response({"ok": True, "rules": rules})


async def _handle_gateway_action(request: web.Request, subcmd: str) -> web.Response:
    app = request.app
    launcher = str(PROJECT_ROOT / "bin" / "xbox-proxy")
    result = await asyncio.to_thread(run_with_osascript, [launcher, subcmd], 90)
    status, _, _ = await _build_status(app, active_probe=False)
    return web.json_response(
        {
            "ok": bool(result.get("ok")),
            "cancelled": bool(result.get("cancelled")),
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
            "sudo_cmd": result.get("sudo_cmd", build_sudo_command(subcmd)),
            "status": status,
        }
    )


async def handle_gateway_up(request: web.Request) -> web.Response:
    return await _handle_gateway_action(request, "gateway-up")


async def handle_gateway_down(request: web.Request) -> web.Response:
    return await _handle_gateway_action(request, "gateway-down")


async def handle_events(request: web.Request) -> web.StreamResponse:
    app = request.app
    scope = request.query.get("scope", "xbox")
    if scope not in ("xbox", "all"):
        scope = "xbox"

    response = web.StreamResponse(
        status=200,
        reason="OK",
        headers={
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
    await response.prepare(request)

    interval = max(0.2, float(app[_APP_EVENT_INTERVAL_KEY]))
    max_ticks_param = request.query.get("max_ticks")
    max_ticks = int(max_ticks_param) if max_ticks_param and max_ticks_param.isdigit() else 0
    ticks = 0

    try:
        while True:
            status, rules_data, conns_data = await _build_status(app, active_probe=False)
            conns_obj = (
                _compute_connections_response(app, conns_data, scope=scope)
                if conns_data is not None
                else {
                    "ok": False,
                    "scope": scope,
                    "upBps": 0.0,
                    "downBps": 0.0,
                    "uploadTotal": 0,
                    "downloadTotal": 0,
                    "ipv4Count": 0,
                    "ipv6Count": 0,
                    "connections": [],
                }
            )
            rules_list = extract_xbox_rules(rules_data, _get_cfg(app)) if rules_data is not None else []
            payload = json.dumps(
                {"status": status, "connections": conns_obj, "rules": rules_list},
                ensure_ascii=False,
            )
            await response.write(f"event: tick\ndata: {payload}\n\n".encode("utf-8"))
            ticks += 1
            if max_ticks and ticks >= max_ticks:
                break
            await asyncio.sleep(interval)
    except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
        pass
    return response


async def _ndp_watcher_loop(app: web.Application) -> None:
    """Every 10s check NDP for newly observed Xbox GUA IPv6 addresses and sync to Mihomo."""
    while True:
        await asyncio.sleep(10.0)
        try:
            cfg = _get_cfg(app)
            old_guas = set(cfg.xbox_guas)
            env = await asyncio.to_thread(detect_environment, cfg, False)
            updates = env.get("config_updates") or {}
            detected_guas = set(updates.get("xbox_guas") or [])
            new_guas = detected_guas - old_guas
            new_ll6 = updates.get("xbox_ll6")
            if not new_guas and (not new_ll6 or new_ll6 == cfg.xbox_ll6):
                continue

            updated_cfg = _merge_config_updates(cfg, updates)
            _set_cfg(app, updated_cfg)
            save_config(updated_cfg, app[_APP_CFG_PATH_KEY])

            if new_guas:
                client = _get_client(app)
                clash_status, _, _, _ = await asyncio.to_thread(
                    _collect_clash_snapshot, updated_cfg, client
                )
                if clash_status["xbox_rules_installed"] or clash_status["script_persisted"]:
                    async with app[_APP_APPLY_LOCK_KEY]:
                        await asyncio.to_thread(apply_clash_integration, updated_cfg, client)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - background loop guard
            logger.debug("NDP watcher error: %s", exc)


async def handle_index(request: web.Request) -> web.StreamResponse:
    index_path = WEB_DIR / "index.html"
    if index_path.exists():
        return web.FileResponse(index_path)
    return web.Response(text="xbox-proxy web console assets not found.", status=404)


@web.middleware
async def _static_no_cache_middleware(
    request: web.Request,
    handler: Any,
) -> web.StreamResponse:
    """Prevent stale browser caching for HTML/CSS/JS/SVG static assets."""
    response = await handler(request)
    if (
        not request.path.startswith("/api/")
        and not response.prepared
        and (
            request.path == "/"
            or request.path.lower().endswith((".html", ".css", ".js", ".svg"))
        )
    ):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


def create_app(
    cfg: AppConfig | None = None,
    client: MihomoClient | None = None,
    config_path: Path = LOCAL_CONFIG_PATH,
    enable_watcher: bool = True,
    event_interval: float = 1.0,
) -> web.Application:
    """Create configured aiohttp web application for xbox-proxy."""
    app = web.Application(middlewares=[_static_no_cache_middleware])
    app[_APP_STATE_KEY] = {"cfg": cfg if cfg is not None else load_config(config_path)}
    app[_APP_CLIENT_KEY] = client
    app[_APP_CFG_PATH_KEY] = config_path
    app[_APP_RATE_STATE_KEY] = {}
    app[_APP_DELAYS_KEY] = {}
    app[_APP_WATCHER_KEY] = None
    app[_APP_EVENT_INTERVAL_KEY] = event_interval
    app[_APP_APPLY_LOCK_KEY] = asyncio.Lock()

    app.router.add_get("/api/status", handle_status)
    app.router.add_post("/api/config", handle_config_update)
    app.router.add_post("/api/discover", handle_discover)
    app.router.add_post("/api/clash/apply", handle_clash_apply)
    app.router.add_post("/api/clash/restore", handle_clash_restore)
    app.router.add_get("/api/proxies", handle_proxies)
    app.router.add_post("/api/proxies/select", handle_proxies_select)
    app.router.add_post("/api/proxies/delay", handle_proxies_delay)
    app.router.add_get("/api/connections", handle_connections)
    app.router.add_post("/api/connections/close", handle_connections_close)
    app.router.add_get("/api/rules", handle_rules)
    app.router.add_post("/api/gateway/up", handle_gateway_up)
    app.router.add_post("/api/gateway/down", handle_gateway_down)
    app.router.add_get("/api/events", handle_events)

    app.router.add_get("/", handle_index)
    if WEB_DIR.is_dir():
        app.router.add_static("/", WEB_DIR, show_index=False)

    async def _on_startup(a: web.Application) -> None:
        if enable_watcher:
            a[_APP_WATCHER_KEY] = asyncio.create_task(_ndp_watcher_loop(a))

    async def _on_cleanup(a: web.Application) -> None:
        task = a[_APP_WATCHER_KEY]
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            a[_APP_WATCHER_KEY] = None

    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app
