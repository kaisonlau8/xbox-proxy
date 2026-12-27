"""Unit tests for xbox_proxy.clash pure transforms, JS injection, and backups."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from unittest.mock import MagicMock

import pytest
import yaml

from xbox_proxy import benchmark, clash
from xbox_proxy.config import AppConfig


def _sample_cfg(mode: str = "global") -> AppConfig:
    return AppConfig(
        mode=mode,
        iface="en0",
        mac_ip="192.168.1.4",
        mac_netmask="255.255.255.0",
        mac_ether="00:53:00:aa:bb:01",
        mac_ll6="fe80::1",
        router_ip="192.168.1.1",
        xbox_ip="192.168.1.103",
        xbox_mac="00:53:00:aa:bb:02",
        xbox_ll6="fe80::1234",
        xbox_guas=["2001:db8::103"],
        ula_prefix="fd58:626f:7836::/64",
        ula_gw="fd58:626f:7836::1",
    )


def _sample_mihomo_yaml() -> dict:
    return {
        "mixed-port": 7897,
        "allow-lan": False,
        "mode": "rule",
        "tun": {
            "enable": True,
            "stack": "mips",
            "mtu": 9000,
            "dns-hijack": ["any:53"],
        },
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range6": "2001:2::0/64",
            "fake-ip-filter": ["*.lan", "time.*.com", "time.*.com"],
        },
        "proxies": [
            {"name": "Node-Alpha", "type": "anytls", "udp": True},
            {"name": "Node-Beta", "type": "anytls", "udp": True},
        ],
        "proxy-groups": [
            {"name": "AUTO", "type": "url-test", "proxies": ["Node-Alpha", "Node-Beta"]},
            {"name": "PROXY", "type": "select", "proxies": ["AUTO", "Node-Alpha", "Node-Beta"]},
        ],
        "rules": [
            "RULE-SET,cn-domains,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ],
    }


def test_build_xbox_rules_global_order_and_guards() -> None:
    rules = clash.build_xbox_rules(_sample_cfg("global"))
    assert rules[0] == "AND,((SRC-IP-CIDR,192.168.1.103/32),(IP-CIDR,192.168.1.0/24,no-resolve)),DIRECT"
    assert rules[1] == "AND,((SRC-IP-CIDR,fd58:626f:7836::/64),(IP-CIDR6,fe80::/10,no-resolve)),DIRECT"
    assert rules[2] == "AND,((SRC-IP-CIDR,192.168.1.103/32),(NETWORK,udp),(DST-PORT,443)),REJECT"
    assert rules[3] == "AND,((SRC-IP-CIDR,fd58:626f:7836::/64),(NETWORK,udp),(DST-PORT,443)),REJECT"
    assert rules[4] == "AND,((SRC-IP-CIDR,2001:db8::103/128),(NETWORK,udp),(DST-PORT,443)),REJECT"
    assert "SRC-IP-CIDR,192.168.1.103/32,Xbox,no-resolve" in rules
    assert "SRC-IP-CIDR,fd58:626f:7836::/64,Xbox,no-resolve" in rules
    assert "SRC-IP-CIDR,2001:db8::103/128,Xbox,no-resolve" in rules
    assert not any("dlassets.xboxlive.com" in r for r in rules)


def test_build_xbox_rules_smart_scopes_cdn_direct_above_catchall() -> None:
    rules = clash.build_xbox_rules(_sample_cfg("smart"))
    quic_idx = rules.index("AND,((SRC-IP-CIDR,192.168.1.103/32),(NETWORK,udp),(DST-PORT,443)),REJECT")
    cdn_idx = next(
        i for i, r in enumerate(rules)
        if "192.168.1.103/32" in r and "dlassets.xboxlive.com" in r and r.endswith(",DIRECT")
    )
    catch_idx = rules.index("SRC-IP-CIDR,192.168.1.103/32,Xbox,no-resolve")
    assert quic_idx < cdn_idx < catch_idx
    assert any("fd58:626f:7836::/64" in r and "msftconnecttest.com" in r and r.endswith(",DIRECT") for r in rules)
    assert any("2001:db8::103/128" in r and "xvcf1.xboxlive.com" in r and r.endswith(",DIRECT") for r in rules)


def test_transform_mihomo_config_idempotent_and_preserves_existing() -> None:
    cfg = _sample_cfg("global")
    raw = _sample_mihomo_yaml()
    raw["sniffer"] = {"skip-domain": ["+.example.invalid", "+.lan"]}
    raw["dns"]["nameserver-policy"] = {"rule-set:cn-domains": ["https://223.6.6.6/dns-query#DIRECT"]}
    raw["hosts"] = {"assets1.xboxlive.com": "198.51.100.1", "router.lan": "192.168.1.1"}
    raw["rules"].insert(0, "AND,((SRC-IP-CIDR,192.168.1.103/32),(DOMAIN-SUFFIX,tlu.dl.delivery.mp.microsoft.com)),DIRECT")

    once = clash.transform_mihomo_config(raw, cfg)
    twice = clash.transform_mihomo_config(once, cfg)

    assert once == twice
    assert once["allow-lan"] is True
    assert once["tcp-concurrent"] is True
    assert once["tun"]["dns-hijack"] == ["any:53", "tcp://any:53"]
    assert once["tun"]["stack"] == "mixed"
    assert once["tun"]["endpoint-independent-nat"] is True
    assert once["tun"]["mtu"] == 1500
    assert once["tun"]["processors-per-channel"] == 4
    assert all(p.get("disable-reuse") is True for p in once["proxies"] if p["type"] == "anytls")
    turbo_group = next(g for g in once["proxy-groups"] if g["name"] == "Xbox-Turbo")
    assert turbo_group["type"] == "load-balance"
    assert turbo_group["strategy"] == "round-robin"
    assert turbo_group["lazy"] is False
    assert once["sniffer"]["enable"] is True
    assert once["sniffer"]["force-dns-mapping"] is True
    assert once["sniffer"]["parse-pure-ip"] is True
    assert once["sniffer"]["override-destination"] is True
    assert once["sniffer"]["sniff"]["HTTP"] == {"ports": [80, "8080-8880"], "override-destination": True}
    assert once["sniffer"]["sniff"]["TLS"] == {"ports": [443, 8443]}
    assert once["sniffer"]["sniff"]["QUIC"] == {"ports": [443, 8443]}
    assert "+.example.invalid" in once["sniffer"]["skip-domain"]
    assert "+.ts.net" in once["sniffer"]["skip-domain"]
    assert once["sniffer"]["skip-domain"].count("+.lan") == 1
    assert once["dns"]["fake-ip-range6"] == "fdfe:dcba:9876::/64"
    assert once["dns"]["fake-ip-filter"].count("time.*.com") == 1
    assert "+.msftconnecttest.com" in once["dns"]["fake-ip-filter"]
    assert "teredo.ipv6.microsoft.com" in once["dns"]["fake-ip-filter"]
    assert once["dns"]["nameserver-policy"]["rule-set:cn-domains"] == ["https://223.6.6.6/dns-query#DIRECT"]
    assert once["dns"]["nameserver-policy"]["+.assets1.xboxlive.com"] == ["https://223.5.5.5/dns-query#DIRECT"]
    assert once["dns"]["nameserver-policy"]["+.dl.delivery.mp.microsoft.com"] == ["https://223.5.5.5/dns-query#DIRECT"]
    # Prior pinned CDN host stripped when cdn_hosts is empty; unrelated host kept
    assert "assets1.xboxlive.com" not in once["hosts"]
    assert once["hosts"]["router.lan"] == "192.168.1.1"
    # Legacy tlu.dl rule stripped cleanly
    assert not any("tlu.dl.delivery.mp.microsoft.com" in r for r in once["rules"])

    # Xbox group prefers PROXY / AUTO then leaf nodes + DIRECT
    xb_group = once["proxy-groups"][0]
    assert xb_group["name"] == "Xbox"
    assert xb_group["type"] == "select"
    assert xb_group["proxies"][:2] == ["PROXY", "AUTO"]
    assert "Node-Alpha" in xb_group["proxies"]
    assert "DIRECT" in xb_group["proxies"]

    # Rules preserve all original rules after Xbox rules
    assert once["rules"][-3:] == ["RULE-SET,cn-domains,DIRECT", "GEOIP,CN,DIRECT", "MATCH,PROXY"]
    # Original input dict not mutated
    assert raw["allow-lan"] is False


def test_cdn_hosts_pin_and_flush_xbox_cdn_connections() -> None:
    cfg = _sample_cfg("smart")
    cfg.cdn_hosts = {"assets1.xboxlive.com": "198.51.100.42"}
    raw = _sample_mihomo_yaml()
    transformed = clash.transform_mihomo_config(raw, cfg)
    assert transformed["dns"]["use-hosts"] is True
    assert transformed["hosts"]["assets1.xboxlive.com"] == "198.51.100.42"

    # Flush test: preserves UDP 3544 Teredo & rta.xboxlive.com:443 always
    conns = {
        "connections": [
            {"id": "teredo", "metadata": {"network": "udp", "sourceIP": "192.168.1.103", "destinationPort": "3544", "destinationIP": "198.51.100.9"}, "chains": ["Node-Alpha"]},
            {"id": "rta", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "443", "host": "rta.xboxlive.com"}, "chains": ["Node-Alpha"]},
            {"id": "cdn-proxy", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "80", "host": "assets1.xboxlive.com"}, "chains": ["Node-Alpha"]},
            {"id": "cdn-direct", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "80", "host": "dlassets.xboxlive.com"}, "chains": ["DIRECT"]},
            {"id": "lan-direct", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "445", "destinationIP": "192.168.1.10"}, "chains": ["DIRECT"]},
        ]
    }
    fc = MagicMock()
    fc.get_connections.return_value = conns
    assert clash.flush_xbox_cdn_connections(fc, cfg, force_all_cdn=True) == 2
    closed_force = [c.args[0] for c in fc.close_connection.call_args_list]
    assert set(closed_force) == {"cdn-proxy", "cdn-direct"}

    fc.reset_mock()
    assert clash.flush_xbox_cdn_connections(fc, cfg, force_all_cdn=False) == 1
    assert [c.args[0] for c in fc.close_connection.call_args_list] == ["cdn-proxy"]

    fc.reset_mock()
    gcfg = _sample_cfg("global")
    assert clash.flush_xbox_cdn_connections(fc, gcfg, force_all_cdn=False) == 1
    assert [c.args[0] for c in fc.close_connection.call_args_list] == ["cdn-direct"]

    # Turbo mode flushes only CDN/:80 connections NOT chaining through Xbox-Turbo
    fc.reset_mock()
    tcfg = _sample_cfg("turbo")
    fc.get_connections.return_value = {
        "connections": [
            {"id": "cdn-turbo", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "80", "host": "assets1.xboxlive.com"}, "chains": ["Node-Alpha", "Xbox-Turbo"]},
            {"id": "cdn-single", "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationPort": "80", "host": "assets1.xboxlive.com"}, "chains": ["Node-Alpha", "Xbox"]},
            {"id": "teredo", "metadata": {"network": "udp", "sourceIP": "192.168.1.103", "destinationPort": "3544"}, "chains": ["Node-Alpha", "Xbox"]},
        ]
    }
    assert clash.flush_xbox_cdn_connections(fc, tcfg, force_all_cdn=False) == 1
    assert [c.args[0] for c in fc.close_connection.call_args_list] == ["cdn-single"]


def test_excluded_dummy_and_turbo_selection_and_rules() -> None:
    assert clash.is_excluded_auto_proxy("剩余流量：100 GB") is True
    assert clash.is_excluded_auto_proxy("套餐到期 2027-01-01") is True
    assert clash.is_excluded_auto_proxy("官网 example.invalid") is True
    assert clash.is_excluded_auto_proxy("HK-Premium 2x") is True
    assert clash.is_excluded_auto_proxy("HK-Fast 1.5倍") is True
    assert clash.is_excluded_auto_proxy("TW-Node 高倍") is True
    assert clash.is_excluded_auto_proxy("HK-Line-01") is False
    assert clash.is_excluded_auto_proxy("SG-Lite 0.5x") is False

    raw = {
        "proxies": [
            {"name": "剩余流量：100 GB", "type": "anytls", "server": "info.example.invalid", "port": 443},
            {"name": "HK-2x-Expensive", "type": "anytls", "server": "hk2x.example.invalid", "port": 443},
            {"name": "HK-01", "type": "anytls", "server": "hk1.example.invalid", "port": 443},
            {"name": "HK-01-Alias", "type": "anytls", "server": "hk1.example.invalid", "port": 443},
            {"name": "TW-01", "type": "anytls", "server": "tw1.example.invalid", "port": 443},
            {"name": "US-Slow", "type": "anytls", "server": "us1.example.invalid", "port": 443},
        ]
    }
    cfg = _sample_cfg("turbo")
    cfg.turbo_max_delay_ms = 80
    cfg.turbo_max_nodes = 10
    delays = {"HK-01": 28, "HK-01-Alias": 30, "TW-01": 55, "US-Slow": 180}
    picked = clash.select_turbo_proxy_names(raw, cfg, delay_map=delays)
    assert picked == ["HK-01", "TW-01"]

    transformed = clash.transform_mihomo_config(raw, cfg, delay_map=delays)
    rules = transformed["rules"]
    assert any("assets1.xboxlive.com" in r and r.endswith(",Xbox-Turbo") for r in rules)
    assert any("(NETWORK,tcp),(DST-PORT,80)),Xbox-Turbo" in r for r in rules)
    assert any("SRC-IP-CIDR,192.168.1.103/32,Xbox,no-resolve" in r for r in rules)
    # Switching back to global strips all Xbox-Turbo rules cleanly
    global_cfg = clash.transform_mihomo_config(transformed, _sample_cfg("global"))
    assert not any("Xbox-Turbo" in r for r in global_cfg["rules"])


def test_transform_mihomo_config_block_quic_toggle_idempotent() -> None:
    raw = _sample_mihomo_yaml()
    with_quic = clash.transform_mihomo_config(raw, _sample_cfg("global"))
    assert any("(NETWORK,udp),(DST-PORT,443)),REJECT" in r for r in with_quic["rules"])

    cfg_no_quic = _sample_cfg("global")
    cfg_no_quic.block_quic = False
    without_quic = clash.transform_mihomo_config(with_quic, cfg_no_quic)
    assert not any("(NETWORK,udp),(DST-PORT,443)),REJECT" in r for r in without_quic["rules"])
    assert without_quic["rules"][-3:] == raw["rules"]


def test_transform_mihomo_config_switches_smart_to_global_cleanly() -> None:
    raw = _sample_mihomo_yaml()
    smart_cfg = clash.transform_mihomo_config(raw, _sample_cfg("smart"))
    global_cfg = clash.transform_mihomo_config(smart_cfg, _sample_cfg("global"))

    assert not any("dlassets.xboxlive.com" in r for r in global_cfg["rules"])
    assert global_cfg["rules"][-3:] == raw["rules"]


def test_script_js_inject_remove_idempotent_and_executes_in_node() -> None:
    original = (
        "// Define main function (script entry)\n"
        "function main(config, profileName) {\n"
        "  config.customTag = profileName || 'default';\n"
        "  return config;\n"
        "}\n"
    )
    cfg = _sample_cfg("smart")
    injected = clash.inject_script_js(original, cfg)
    injected_twice = clash.inject_script_js(injected, cfg)

    assert injected.count(clash.SCRIPT_BEGIN_MARKER) == 1
    assert injected == injected_twice
    assert clash.remove_script_js(injected) == original

    if shutil.which("node"):
        runner = (
            injected
            + "\nconst res = main("
            + json.dumps(_sample_mihomo_yaml())
            + ", 'demo');\n"
            + "console.log(JSON.stringify(res));\n"
        )
        proc = subprocess.run(["node", "-e", runner], capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout)
        assert out["customTag"] == "demo"
        assert out["allow-lan"] is True
        assert out["tcp-concurrent"] is True
        assert out["tun"]["stack"] == "mixed"
        assert out["tun"]["endpoint-independent-nat"] is True
        assert out["tun"]["mtu"] == 1500
        assert out["tun"]["processors-per-channel"] == 4
        assert any(g["name"] == "Xbox-Turbo" and g["strategy"] == "round-robin" for g in out["proxy-groups"])
        assert all(p.get("disable-reuse") is True for p in out["proxies"] if p["type"] == "anytls")
        assert out["dns"]["fake-ip-range6"] == "fdfe:dcba:9876::/64"
        assert out["dns"]["nameserver-policy"]["+.assets1.xboxlive.com"] == ["https://223.5.5.5/dns-query#DIRECT"]
        assert out["proxy-groups"][0]["name"] == "Xbox"
        assert out["tun"]["dns-hijack"] == ["any:53", "tcp://any:53"]
        assert out["sniffer"]["enable"] is True
        assert out["sniffer"]["parse-pure-ip"] is True
        assert out["sniffer"]["override-destination"] is True
        assert any("(NETWORK,udp),(DST-PORT,443)),REJECT" in r for r in out["rules"])
        assert out["rules"][-1] == "MATCH,PROXY"


def test_apply_and_restore_clash_integration_backups(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    verge_dir = tmp_path / "verge"
    profiles_dir = verge_dir / "profiles"
    profiles_dir.mkdir(parents=True)
    backup_dir = tmp_path / "backups"
    monkeypatch.setattr(clash, "BACKUP_DIR", backup_dir)

    orig_script = "function main(config, profileName) { return config; }\n"
    orig_profile_script = "function main(config, profileName) { config.p = 1; return config; }\n"
    orig_other_script = "function main(config, profileName) { config.p = 2; return config; }\n"
    (profiles_dir / "Script.js").write_text(orig_script, encoding="utf-8")
    (profiles_dir / "active.js").write_text(orig_profile_script, encoding="utf-8")
    (profiles_dir / "other.js").write_text(orig_other_script, encoding="utf-8")
    (verge_dir / "profiles.yaml").write_text(
        yaml.safe_dump(
            {
                "current": "prof1",
                "items": [
                    {"uid": "prof1", "type": "remote", "option": {"script": "scr1"}},
                    {"uid": "scr1", "type": "script", "file": "active.js"},
                    {"uid": "scr2", "type": "script", "file": "other.js"},
                ],
            }
        ),
        encoding="utf-8",
    )
    orig_dns = {"dns": {"enable": True, "fake-ip-filter": ["*.lan"]}}
    (verge_dir / "dns_config.yaml").write_text(yaml.safe_dump(orig_dns), encoding="utf-8")
    orig_cv = _sample_mihomo_yaml()
    (verge_dir / "clash-verge.yaml").write_text(yaml.safe_dump(orig_cv), encoding="utf-8")

    cfg = _sample_cfg("global")
    cfg.clash_verge_dir = str(verge_dir)

    fake_client = MagicMock()
    fake_client.get_proxies.return_value = {"proxies": {"Xbox": {"now": "PROXY"}}}

    res = clash.apply_clash_integration(cfg, client=fake_client)
    assert res["ok"] is True
    assert res["script_updated"] is True
    assert res["profile_script_updated"] is True
    assert res["dns_config_updated"] is True
    assert res["reloaded"] is True
    assert res["xbox_group_now"] == "PROXY"
    assert clash.is_script_persisted(cfg) is True
    assert clash.SCRIPT_BEGIN_MARKER in (profiles_dir / "Script.js").read_text(encoding="utf-8")
    assert clash.SCRIPT_BEGIN_MARKER in (profiles_dir / "active.js").read_text(encoding="utf-8")
    assert clash.SCRIPT_BEGIN_MARKER in (profiles_dir / "other.js").read_text(encoding="utf-8")
    assert res["profile_scripts_updated_count"] == 2
    updated_dns = yaml.safe_load((verge_dir / "dns_config.yaml").read_text(encoding="utf-8"))
    assert updated_dns["dns"]["fake-ip-range6"] == "fdfe:dcba:9876::/64"
    assert "+.msftconnecttest.com" in updated_dns["dns"]["fake-ip-filter"]
    # Original clash-verge.yaml on disk stays untouched while hot-reload sends transformed payload
    assert yaml.safe_load((verge_dir / "clash-verge.yaml").read_text(encoding="utf-8"))["allow-lan"] is False
    reloaded_yaml = yaml.safe_load(fake_client.reload_config_payload.call_args.args[0])
    assert reloaded_yaml["allow-lan"] is True
    assert reloaded_yaml["dns"]["fake-ip-range6"] == "fdfe:dcba:9876::/64"
    assert reloaded_yaml["proxy-groups"][0]["name"] == "Xbox"
    # Changing fake-ip-range6 from 2001:2::0/64 -> fdfe:dcba:9876::/64 flushes stale Fake-IP cache
    assert res["fakeip_cache_flushed"] is True
    assert fake_client.flush_fakeip_cache.call_count == 1

    # Re-applying must NOT overwrite original backup files
    clash.apply_clash_integration(cfg, client=fake_client)
    assert (backup_dir / "Script.js.orig").read_text(encoding="utf-8") == orig_script

    # Restore brings back exact originals and clears backups
    rest = clash.restore_clash_integration(cfg, client=fake_client)
    assert rest["ok"] is True
    assert rest["reloaded"] is True
    assert (profiles_dir / "Script.js").read_text(encoding="utf-8") == orig_script
    assert (profiles_dir / "active.js").read_text(encoding="utf-8") == orig_profile_script
    assert (profiles_dir / "other.js").read_text(encoding="utf-8") == orig_other_script
    assert yaml.safe_load((verge_dir / "dns_config.yaml").read_text(encoding="utf-8")) == orig_dns
    assert clash.is_script_persisted(cfg) is False


def test_filter_xbox_connections_dual_stack() -> None:
    cfg = _sample_cfg("global")
    payload = {
        "connections": [
            {
                "id": "c1",
                "metadata": {"network": "tcp", "type": "Tun", "sourceIP": "192.168.1.103", "destinationPort": "443", "host": "xboxlive.com"},
                "rule": "SrcIPCIDR",
                "rulePayload": "192.168.1.103/32",
                "chains": ["Node-Alpha", "Xbox"],
                "upload": 100,
                "download": 500,
            },
            {
                "id": "c2",
                "metadata": {"network": "udp", "type": "Tun", "sourceIP": "fd58:626f:7836::abcd", "destinationIP": "fdfe:dcba:9876::5", "destinationPort": "3074"},
                "rule": "SrcIPCIDR",
                "rulePayload": "fd58:626f:7836::/64",
                "chains": ["Node-Alpha", "Xbox"],
                "upload": 200,
                "download": 300,
            },
            {
                "id": "c3",
                "metadata": {"network": "tcp", "type": "Tun", "sourceIP": "2001:db8::103", "destinationIP": "2001:db8::99", "destinationPort": "443"},
                "rule": "SrcIPCIDR",
                "rulePayload": "2001:db8::103/128",
                "chains": ["Node-Alpha", "Xbox"],
                "upload": 50,
                "download": 150,
            },
            {
                "id": "c4",
                "metadata": {"network": "tcp", "type": "HTTP", "sourceIP": "192.168.1.50", "destinationPort": "443", "host": "example.com"},
                "rule": "Match",
                "chains": ["DIRECT"],
                "upload": 999,
                "download": 999,
            },
        ]
    }
    xb = clash.filter_xbox_connections(payload, cfg, scope="xbox")
    assert xb["ipv4Count"] == 1
    assert xb["ipv6Count"] == 2
    assert xb["uploadTotal"] == 350
    assert xb["downloadTotal"] == 950
    assert [c["id"] for c in xb["connections"]] == ["c1", "c2", "c3"]

    all_c = clash.filter_xbox_connections(payload, cfg, scope="all")
    assert len(all_c["connections"]) == 4
    assert all_c["ipv4Count"] == 2
    assert all_c["ipv6Count"] == 2


def test_filter_connections_sniff_host_fallback_and_extract_extra_hits() -> None:
    cfg = _sample_cfg("global")
    conns = {
        "connections": [
            {
                "id": "sniff-1",
                "metadata": {
                    "network": "tcp",
                    "type": "Tun",
                    "sourceIP": "192.168.1.103",
                    "destinationIP": "198.51.100.10",
                    "destinationPort": "443",
                    "host": "",
                    "sniffHost": "video.example.com",
                },
                "chains": ["Node-Alpha", "Xbox"],
                "upload": 10,
                "download": 20,
            }
        ]
    }
    res = clash.filter_xbox_connections(conns, cfg, scope="xbox")
    assert res["connections"][0]["host"] == "video.example.com"
    assert res["connections"][0]["target"] == "video.example.com:443"

    rules_payload = {
        "rules": [
            {
                "type": "AND",
                "payload": "((SRC-IP-CIDR,192.168.1.103/32),(NETWORK,udp),(DST-PORT,443))",
                "proxy": "REJECT",
                "extra": {"hitCount": 7, "hitAt": "2026-12-20T14:00:00Z"},
            },
            {
                "type": "SrcIPCIDR",
                "payload": "fd58:626f:7836::/64",
                "proxy": "Xbox",
                "extra": {"hitCount": 0, "hitAt": "1970-01-01T00:00:00Z"},
            },
            {
                "type": "SrcIPCIDR",
                "payload": "192.168.1.103/32",
                "proxy": "Xbox",
                "extra": {"hitCount": 3, "hitAt": "1970-01-01T00:00:00Z"},
            },
            {
                "type": "Match",
                "payload": "",
                "proxy": "DIRECT",
                "extra": {"hitCount": 99, "hitAt": "2026-12-20T14:00:00Z"},
            },
        ]
    }
    extracted = clash.extract_xbox_rules(rules_payload, cfg)
    assert len(extracted) == 3
    assert extracted[0]["proxy"] == "REJECT"
    assert extracted[0]["hitCount"] == 7
    assert extracted[0]["hitAt"] == "2026-12-20T14:00:00Z"
    assert extracted[1]["hitCount"] == 0
    assert extracted[1]["hitAt"] == ""
    assert extracted[2]["hitCount"] == 3
    assert extracted[2]["hitAt"] == ""


def test_benchmark_delta_and_run_winner_selection(tmp_path: Path) -> None:
    # Per-connection delta handles new connections and closed connections without negatives
    delta, cmap = benchmark.compute_per_conn_delta(
        {"a": 1000, "closed": 5000},
        [{"id": "a", "download": 1500}, {"id": "new", "download": 800}],
    )
    assert delta == 1300
    assert cmap == {"a": 1500, "new": 800}

    cfg = _sample_cfg("global")
    tick_counter = {"n": 0}
    applied_history: list[tuple[str, dict[str, str], str]] = []

    class _BenchClient:
        def get_configs(self):
            return {"tun": {"enable": True, "stack": applied_history[-1][2] if applied_history else "mixed"}}

        def get_proxies(self):
            return {
                "proxies": {
                    "Xbox": {"type": "Selector", "now": "剩余流量：100 GB", "all": ["剩余流量：100 GB", "Node-A", "Node-B", "Node-C", "DIRECT"]},
                    "剩余流量：100 GB": {"type": "AnyTLS", "udp": True},
                    "Node-A": {"type": "AnyTLS", "udp": True},
                    "Node-B": {"type": "AnyTLS", "udp": True},
                    "Node-C": {"type": "AnyTLS", "udp": True},
                    "DIRECT": {"type": "Direct", "udp": True},
                }
            }

        def test_proxy_delay(self, name: str, url: str = "", timeout: int = 2500):
            return {"剩余流量：100 GB": 10, "Node-A": 30, "Node-B": 40, "Node-C": 50}.get(name)

        def select_proxy(self, group: str, name: str):
            return None

        def get_connections(self):
            tick_counter["n"] += 1
            mode_now, hosts_now, stack_now = applied_history[-1] if applied_history else ("smart", {}, "mixed")
            # Make Round-2 gvisor beat mixed on the Round-1 winning turbo strategy
            if mode_now == "turbo" and stack_now == "gvisor":
                step = 10 * 1024 * 1024
            elif mode_now == "turbo":
                step = 6 * 1024 * 1024
            elif mode_now == "global":
                step = 4 * 1024 * 1024
            else:
                step = 1 * 1024 * 1024
            return {
                "connections": [
                    {
                        "id": "dl-1",
                        "metadata": {"network": "tcp", "sourceIP": "192.168.1.103", "destinationIP": "198.51.100.42", "destinationPort": "80", "host": "assets1.xboxlive.com"},
                        "chains": ["DIRECT" if mode_now == "smart" else "Node-A"],
                        "download": tick_counter["n"] * step,
                        "upload": 0,
                    }
                ]
            }

    # Verify dummy excluded + cluster diversity picks Node-A (cluster 1) and Node-C (cluster 2)
    verge_dir = tmp_path / "verge-clusters"
    verge_dir.mkdir()
    (verge_dir / "clash-verge.yaml").write_text(
        yaml.safe_dump(
            {
                "proxies": [
                    {"name": "剩余流量：100 GB", "server": "info.example.invalid", "port": 443},
                    {"name": "Node-A", "server": "s1.example.invalid", "port": 443},
                    {"name": "Node-B", "server": "s1.example.invalid", "port": 443},
                    {"name": "Node-C", "server": "s2.example.invalid", "port": 443},
                ]
            }
        ),
        encoding="utf-8",
    )
    _, diversified, delay_map = benchmark._select_top_leaf_nodes(_BenchClient(), limit=2, clash_verge_dir=str(verge_dir))
    assert [name for name, _ in diversified] == ["Node-A", "Node-C"]
    assert "剩余流量：100 GB" not in delay_map

    state_file = tmp_path / "benchmark_state.json"
    cfg_file = tmp_path / "config.local.json"
    fake_edges = {
        "domain": "assets1.xboxlive.com",
        "ipv4_edges": [],
        "ipv6_edges": [{"ip": "2001:db8::42", "ip_version": 6, "http_code": 404, "tcp_ms": 20.0, "ttfb_ms": 55.0, "ok": True}],
        "best_ipv4": None,
        "best_ipv6": {"ip": "2001:db8::42", "ip_version": 6, "http_code": 404, "tcp_ms": 20.0, "ttfb_ms": 55.0, "ok": True},
    }
    res = benchmark.run_benchmark(
        cfg,
        _BenchClient(),
        cfg_path=cfg_file,
        sample_seconds=2,
        warmup_seconds=0,
        top_nodes_limit=2,
        tune_tun_stack=True,
        ramp_wait_s=0.0,
        settle_s=0.0,
        state_path=state_file,
        probe_fn=lambda iface, domain: fake_edges,
        apply_fn=lambda c, cl, **kw: applied_history.append((c.mode, dict(c.cdn_hosts), c.tun_stack)) or {"ok": True},
        flush_fn=lambda cl, c, force_all_cdn=True: 1,
        sleep_fn=lambda _: None,
    )
    assert res["phase"] == "done"
    assert res["xbox_idle"] is False
    # Never tests frozen macOS 'system' stack!
    assert not any(r["tun_stack"] == "system" for r in res["results"])
    assert res["results"][0]["id"] == "turbo_multi_line"
    assert any(r["round"] == 2 and r["tun_stack"] == "gvisor" for r in res["results"])
    assert res["winner"]["mode"] == "turbo"
    assert res["winner"]["tun_stack"] == "gvisor"
    assert res["winner"]["anytls_disable_reuse"] is True
    assert len(res["winner"]["samples_mbps"]) == 2
    assert res["winner"]["p50_mbps"] > 0
    assert state_file.exists()
