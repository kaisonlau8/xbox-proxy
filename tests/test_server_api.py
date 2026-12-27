"""Integration tests for xbox_proxy.server REST and SSE API with mocked Mihomo."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from aiohttp.test_utils import TestClient, TestServer
import pytest

from xbox_proxy.config import AppConfig
from xbox_proxy.server import create_app


class FakeMihomoClient:
    def __init__(self) -> None:
        self.endpoint_label = "unix:///tmp/fake-mihomo.sock"
        self.selected: tuple[str, str] | None = None
        self.closed_ids: list[str] = []
        self.reloaded_payloads: list[str] = []
        self._now = "Node-Alpha"
        self._tick = 0

    def get_version(self) -> dict[str, Any]:
        return {"meta": True, "version": "v1.19.35"}

    def get_configs(self) -> dict[str, Any]:
        return {
            "sniffing": True,
            "tcp-concurrent": True,
            "tun": {
                "enable": True,
                "device": "utun4",
                "stack": "Mips",
                "dns-hijack": ["any:53", "tcp://any:53"],
            },
        }

    def get_proxies(self) -> dict[str, Any]:
        return {
            "proxies": {
                "Xbox": {
                    "type": "Selector",
                    "now": self._now,
                    "all": ["Node-Alpha", "Node-Beta", "DIRECT"],
                },
                "Node-Alpha": {"type": "AnyTLS", "udp": True, "history": [{"delay": 42}]},
                "Node-Beta": {"type": "AnyTLS", "udp": True, "history": [{"delay": 88}]},
                "DIRECT": {"type": "Direct", "udp": True, "history": []},
            }
        }

    def select_proxy(self, group: str, name: str) -> None:
        self.selected = (group, name)
        self._now = name

    def test_proxy_delay(self, name: str, url: str = "", timeout: int = 4000) -> int | None:
        return {"Node-Alpha": 35, "Node-Beta": 77, "DIRECT": 12}.get(name)

    def get_connections(self) -> dict[str, Any]:
        self._tick += 1
        return {
            "connections": [
                {
                    "id": "xb-v4",
                    "metadata": {
                        "network": "tcp",
                        "type": "Tun",
                        "sourceIP": "192.168.1.103",
                        "destinationPort": "443",
                        "host": "xboxlive.com",
                    },
                    "rule": "SrcIPCIDR",
                    "rulePayload": "192.168.1.103/32",
                    "chains": [self._now, "Xbox"],
                    "upload": 100 * self._tick,
                    "download": 500 * self._tick,
                },
                {
                    "id": "xb-v6",
                    "metadata": {
                        "network": "udp",
                        "type": "Tun",
                        "sourceIP": "fd58:626f:7836::1234",
                        "destinationIP": "fdfe:dcba:9876::10",
                        "destinationPort": "3074",
                    },
                    "rule": "SrcIPCIDR",
                    "rulePayload": "fd58:626f:7836::/64",
                    "chains": [self._now, "Xbox"],
                    "upload": 50 * self._tick,
                    "download": 200 * self._tick,
                },
            ]
        }

    def close_connection(self, conn_id: str) -> None:
        self.closed_ids.append(conn_id)

    def get_rules(self) -> dict[str, Any]:
        return {
            "rules": [
                {"type": "SrcIPCIDR", "payload": "192.168.1.103/32", "proxy": "Xbox", "hitCount": 12, "hitAt": "2026-12-20T12:00:00Z"},
                {"type": "SrcIPCIDR", "payload": "fd58:626f:7836::/64", "proxy": "Xbox", "hitCount": 4, "hitAt": "2026-12-20T12:00:01Z"},
                {"type": "Match", "payload": "", "proxy": "DIRECT", "hitCount": 99, "hitAt": ""},
            ]
        }

    def reload_config_payload(self, yaml_str: str) -> None:
        self.reloaded_payloads.append(yaml_str)


@pytest.fixture
def server_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        "xbox_proxy.server.detect_environment",
        lambda cfg, active_probe=False: {
            "config_updates": {"mac_ip": "192.168.1.4", "xbox_mac": "00:53:00:aa:bb:02", "xbox_ll6": "fe80::1234"},
            "network": {
                "iface_media": "autoselect (100baseTX <full-duplex>)",
                "is_fast_ethernet_bottleneck": True,
                "ipv4_forwarding": True,
                "ipv4_redirect": False,
                "ipv6_forwarding": True,
                "ipv6_redirect": False,
                "ula_alias_active": True,
                "xbox_arp_present": True,
                "xbox_ndp_present": True,
            },
        },
    )
    monkeypatch.setattr(
        "xbox_proxy.server.get_ra_daemon_status",
        lambda: {"running": True, "pid": 1234, "packets_sent": 5, "last_sent_at": "2026-12-20T12:00:00Z", "target_ll6": "fe80::1234", "prefixes": ["fd58:626f:7836::/64"], "error": None},
    )
    monkeypatch.setattr(
        "xbox_proxy.server.run_with_osascript",
        lambda argv, timeout=90: {"ok": True, "cancelled": False, "stdout": "ok", "stderr": "", "sudo_cmd": f"sudo {' '.join(argv)}"},
    )
    monkeypatch.setattr(
        "xbox_proxy.server.get_autostart_status",
        lambda: {
            "server": {"installed": True, "loaded": True, "pid": 111},
            "gateway": {"installed": True, "loaded": True, "pid": 222},
            "app": {"installed": True, "loaded": False, "app_bundle_exists": True},
        },
    )
    monkeypatch.setattr(
        "xbox_proxy.server.install_autostart",
        lambda **kw: {"ok": True, "server_installed": True, "gateway_installed": True, "app_installed": True, "warnings": []},
    )
    monkeypatch.setattr(
        "xbox_proxy.server.uninstall_autostart",
        lambda **kw: {"ok": True, "warnings": []},
    )
    cfg = AppConfig(
        mode="global",
        mac_ip="192.168.1.4",
        xbox_ip="192.168.1.103",
        clash_verge_dir=str(tmp_path / "missing-verge"),
        mihomo_secret="should-never-leak",
    )
    fake_client = FakeMihomoClient()
    app = create_app(
        cfg=cfg,
        client=fake_client,
        config_path=tmp_path / "config.local.json",
        enable_watcher=False,
        event_interval=0.2,
    )
    return app, fake_client


def test_api_status_proxies_connections_rules_and_sse(server_env) -> None:
    app, fake_client = server_env

    async def _run() -> None:
        async with TestClient(TestServer(app)) as tc:
            # GET /api/status (secret must be redacted)
            resp = await tc.get("/api/status")
            assert resp.status == 200
            st = await resp.json()
            assert st["ok"] is True
            assert st["config"]["mihomo_secret"] == ""
            assert st["network"]["is_fast_ethernet_bottleneck"] is True
            assert st["clash"]["connected"] is True
            assert st["clash"]["sniffing"] is True
            assert st["clash"]["tcp_concurrent"] is True
            assert st["clash"]["xbox_group_exists"] is True
            assert st["clash"]["xbox_rules_count"] == 2
            assert "gateway_up" in st["commands"]

            # GET /api/proxies + select + delay
            pr = await (await tc.get("/api/proxies")).json()
            assert pr["ok"] is True
            assert pr["now"] == "Node-Alpha"
            assert len(pr["all"]) == 3

            sel = await (await tc.post("/api/proxies/select", json={"name": "Node-Beta"})).json()
            assert sel["ok"] is True
            assert fake_client.selected == ("Xbox", "Node-Beta")
            assert sel["now"] == "Node-Beta"

            dly = await (await tc.post("/api/proxies/delay", json={})).json()
            assert dly["ok"] is True
            by_name = {x["name"]: x["delay"] for x in dly["all"]}
            assert by_name["Node-Alpha"] == 35
            assert by_name["Node-Beta"] == 77

            # GET /api/connections (two samples -> non-zero bps deltas)
            c1 = await (await tc.get("/api/connections?scope=xbox")).json()
            assert c1["ipv4Count"] == 1
            assert c1["ipv6Count"] == 1
            c2 = await (await tc.get("/api/connections?scope=xbox")).json()
            assert c2["upBps"] > 0
            assert c2["downBps"] > 0

            # POST /api/connections/close
            cl = await (await tc.post("/api/connections/close", json={"scope": "xbox"})).json()
            assert cl["ok"] is True
            assert cl["closedCount"] == 2
            assert set(fake_client.closed_ids) == {"xb-v4", "xb-v6"}

            # GET /api/rules
            ru = await (await tc.get("/api/rules")).json()
            assert ru["ok"] is True
            assert len(ru["rules"]) == 2
            assert ru["rules"][0]["hitCount"] == 12

            # POST /api/discover & POST /api/config
            disc = await (await tc.post("/api/discover")).json()
            assert disc["config"]["xbox_mac"] == "00:53:00:aa:bb:02"
            assert disc["config"]["xbox_ll6"] == "fe80::1234"

            upd = await (await tc.post(
                "/api/config",
                json={
                    "mode": "smart",
                    "enable_sniffer": False,
                    "block_quic": False,
                    "tcp_concurrent": False,
                    "cdn_doh_policy": False,
                    "anytls_disable_reuse": False,
                    "tun_stack": "system",
                    "cdn_hosts": {"assets1.xboxlive.com": "198.51.100.42"},
                },
            )).json()
            assert upd["mode"] == "smart"
            assert upd["config"]["enable_sniffer"] is False
            assert upd["config"]["block_quic"] is False
            assert upd["config"]["tcp_concurrent"] is False
            assert upd["config"]["cdn_doh_policy"] is False
            assert upd["config"]["anytls_disable_reuse"] is False
            assert upd["config"]["tun_stack"] == "system"
            assert upd["config"]["cdn_hosts"] == {"assets1.xboxlive.com": "198.51.100.42"}

            bad_stack = await tc.post("/api/config", json={"tun_stack": "invalid_stack"})
            assert bad_stack.status == 400

            turbo_upd = await (await tc.post(
                "/api/config",
                json={"mode": "turbo", "turbo_max_nodes": 12, "turbo_max_delay_ms": 60},
            )).json()
            assert turbo_upd["mode"] == "turbo"
            assert turbo_upd["config"]["turbo_max_nodes"] == 12
            assert turbo_upd["config"]["turbo_max_delay_ms"] == 60

            bad_mode = await tc.post("/api/config", json={"mode": "invalid_mode"})
            assert bad_mode.status == 400

            # POST /api/gateway/up & down (mocked osascript, no popup!)
            up = await (await tc.post("/api/gateway/up")).json()
            assert up["ok"] is True
            down = await (await tc.post("/api/gateway/down")).json()
            assert down["ok"] is True

            # launchd autostart API routes
            as_st = await (await tc.get("/api/autostart/status")).json()
            assert as_st["ok"] is True
            assert as_st["autostart"]["gateway"]["loaded"] is True
            as_in = await (await tc.post("/api/autostart/install", json={"include_gateway": True})).json()
            assert as_in["ok"] is True
            as_un = await (await tc.post("/api/autostart/uninstall", json={"include_gateway": True})).json()
            assert as_un["ok"] is True

            # GET /api/events SSE (bounded via max_ticks=1)
            sse_resp = await tc.get("/api/events?max_ticks=1")
            assert sse_resp.status == 200
            assert "text/event-stream" in sse_resp.headers["Content-Type"]
            body = await sse_resp.text()
            assert body.startswith("event: tick\ndata: ")
            payload_line = body.splitlines()[1][len("data: "):]
            event_data = json.loads(payload_line)
            assert "status" in event_data
            assert "connections" in event_data
            assert "rules" in event_data
            assert "benchmark" in event_data

            # Benchmark API routes
            bst = await (await tc.get("/api/benchmark/status")).json()
            assert bst["ok"] is True
            assert "results" in bst
            stop_res = await (await tc.post("/api/benchmark/stop")).json()
            assert stop_res["ok"] is True

    asyncio.run(_run())


def test_detect_environment_cached_and_invalidated(server_env, monkeypatch: pytest.MonkeyPatch) -> None:
    app, _ = server_env
    calls = {"n": 0}

    def _counting_detect(cfg, active_probe=False):
        calls["n"] += 1
        return {
            "config_updates": {},
            "network": {"iface_media": "1000baseT", "is_fast_ethernet_bottleneck": False},
        }

    monkeypatch.setattr("xbox_proxy.server.detect_environment", _counting_detect)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as tc:
            await tc.get("/api/status")
            await tc.get("/api/status")
            assert calls["n"] == 1
            await tc.post("/api/config", json={"mode": "global"})
            assert calls["n"] == 2

    asyncio.run(_run())


def test_config_auto_reloads_on_disk_mtime_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    from xbox_proxy.config import save_config

    cfg_path = tmp_path / "config.local.json"
    init_cfg = AppConfig(mode="smart", xbox_ip="192.168.1.103", clash_verge_dir=str(tmp_path / "missing"))
    save_config(init_cfg, cfg_path)
    monkeypatch.setattr(
        "xbox_proxy.server.detect_environment",
        lambda cfg, active_probe=False: {"config_updates": {}, "network": {}},
    )
    monkeypatch.setattr(
        "xbox_proxy.server.get_ra_daemon_status",
        lambda: {"running": False, "pid": None, "packets_sent": 0, "last_sent_at": None, "target_ll6": None, "prefixes": [], "error": None},
    )
    app = create_app(cfg=init_cfg, client=FakeMihomoClient(), config_path=cfg_path, enable_watcher=False)

    async def _run() -> None:
        async with TestClient(TestServer(app)) as tc:
            st1 = await (await tc.get("/api/status")).json()
            assert st1["mode"] == "smart"
            # Simulate external CLI update with a distinct mtime
            time.sleep(0.02)
            ext_cfg = AppConfig(mode="global", tun_stack="system", xbox_ip="192.168.1.103", clash_verge_dir=str(tmp_path / "missing"))
            save_config(ext_cfg, cfg_path)
            st2 = await (await tc.get("/api/status")).json()
            assert st2["mode"] == "global"
            assert st2["config"]["tun_stack"] == "system"

    asyncio.run(_run())


def test_static_assets_have_no_cache_headers(server_env) -> None:
    app, _ = server_env

    async def _run() -> None:
        async with TestClient(TestServer(app)) as tc:
            for path in ("/", "/styles.css?v=1.0.1", "/app.js?v=1.0.1"):
                resp = await tc.get(path)
                assert resp.status == 200, f"{path} returned {resp.status}"
                assert resp.headers.get("Cache-Control") == "no-cache, must-revalidate"

            head_resp = await tc.head("/styles.css?v=1.0.1")
            assert head_resp.status == 200
            assert head_resp.headers.get("Cache-Control") == "no-cache, must-revalidate"

            # API JSON responses remain unaffected by static cache header middleware
            api_resp = await tc.get("/api/status")
            assert api_resp.status == 200
            assert "Cache-Control" not in api_resp.headers

    asyncio.run(_run())
