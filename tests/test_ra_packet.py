"""Unit tests for config helpers, PID liveness, and RFC 4861/4191/8106 RA packet builders."""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from unittest import mock

import pytest

from xbox_proxy.config import BENCHMARK_STATE_PATH, VALID_MODES, AppConfig, is_redacted_mac, normalize_mac
from xbox_proxy.detector import (
    _check_ula_route_active,
    _parse_ifconfig,
    _parse_networksetup_mac,
    detect_environment,
    has_arp_entry_for_ip,
    is_pid_alive,
    parse_arp_for_ip,
    parse_arp_for_mac,
    parse_ndp_for_mac,
)
from xbox_proxy import ra_daemon
from xbox_proxy.ra_daemon import (
    HIGH_BDP_TCP_SYSCTLS,
    _check_target_ndp_status,
    _discover_xbox_ll6,
    _ensure_forwarding_sysctls,
    _ensure_ula_alias_and_route,
    _parse_arp_for_mac,
    _parse_tcpdump_src_ipv4,
    _parse_tcpdump_src_ll6,
    _resolve_usable_mac,
    _setup_system_networking,
    build_mldv2_query,
    build_pio,
    build_ra,
    build_rdnss,
    build_rio,
    cmd_down,
)


def test_normalize_mac() -> None:
    assert normalize_mac("0:53:0:aa:b:c") == "00:53:00:aa:0b:0c"
    assert normalize_mac("00-53-00-AA-BB-CC") == "00:53:00:aa:bb:cc"
    assert normalize_mac("") == ""


def test_app_config_lan_cidr_and_roundtrip() -> None:
    cfg = AppConfig(
        mac_ip="192.168.1.10",
        mac_netmask="0xffffff00",
        mac_ether="0:53:0:aa:bb:1",
        xbox_ip="192.168.1.103",
        xbox_mac="0:53:0:aa:bb:cc",
        xbox_ll6="fe80::5678%en0",
        xbox_guas=["2001:db8::103/128"],
    )
    assert cfg.lan_cidr() == "192.168.1.0/24"
    assert cfg.mac_ether == "00:53:00:aa:bb:01"
    assert cfg.xbox_mac == "00:53:00:aa:bb:cc"
    assert cfg.xbox_ll6 == "fe80::5678"
    assert cfg.xbox_guas == ["2001:db8::103"]

    reloaded = AppConfig.from_dict(cfg.to_dict())
    assert reloaded == cfg
    assert reloaded.enable_sniffer is True
    assert reloaded.block_quic is True
    assert reloaded.tcp_concurrent is True
    assert reloaded.cdn_doh_policy is True
    assert reloaded.cdn_hosts == {}
    assert BENCHMARK_STATE_PATH.name == "benchmark_state.json"
    custom = AppConfig.from_dict(
        {
            "enable_sniffer": False,
            "block_quic": False,
            "tcp_concurrent": False,
            "cdn_doh_policy": False,
            "cdn_hosts": {"Assets1.XboxLive.com": " 198.51.100.10 ", "": "bad"},
        }
    )
    assert custom.enable_sniffer is False
    assert custom.block_quic is False
    assert custom.tcp_concurrent is False
    assert custom.cdn_doh_policy is False
    assert custom.cdn_hosts == {"assets1.xboxlive.com": "198.51.100.10"}
    assert AppConfig.from_dict({"cdn_hosts": ["not-a-dict"]}).cdn_hosts == {}
    assert reloaded.anytls_disable_reuse is True
    assert reloaded.tun_stack == "mixed"
    assert AppConfig.from_dict({"tun_stack": "SYSTEM"}).tun_stack == "system"
    assert AppConfig.from_dict({"tun_stack": "invalid"}).tun_stack == "mixed"
    assert AppConfig.from_dict({"tun_stack": ""}).tun_stack == ""
    assert AppConfig.from_dict({"anytls_disable_reuse": False}).anytls_disable_reuse is False
    assert VALID_MODES == ("global", "turbo", "smart")
    assert reloaded.turbo_max_nodes == 10
    assert reloaded.turbo_max_delay_ms == 80
    assert AppConfig.from_dict({"mode": "TURBO"}).mode == "turbo"
    assert AppConfig.from_dict({"mode": "bogus"}).mode == "global"
    assert AppConfig.from_dict({"turbo_max_nodes": 1}).turbo_max_nodes == 2
    assert AppConfig.from_dict({"turbo_max_nodes": 99}).turbo_max_nodes == 32
    assert AppConfig.from_dict({"turbo_max_nodes": "bad"}).turbo_max_nodes == 10
    assert AppConfig.from_dict({"turbo_max_delay_ms": 5}).turbo_max_delay_ms == 20
    assert AppConfig.from_dict({"turbo_max_delay_ms": 9999}).turbo_max_delay_ms == 500
    assert AppConfig.from_dict({"turbo_max_delay_ms": "bad"}).turbo_max_delay_ms == 80


def test_build_pio_layout() -> None:
    pio = build_pio("fd58:626f:7836::/64", vltime=1800, pltime=900, on_link=True, autonomous=True)
    assert len(pio) == 32
    opt_type, opt_len, plen, flags, vltime, pltime, reserved, prefix = struct.unpack("!BBBBIII16s", pio)
    assert opt_type == 3
    assert opt_len == 4
    assert plen == 64
    assert flags == 0xC0
    assert vltime == 1800
    assert pltime == 900
    assert reserved == 0
    assert ipaddress.IPv6Address(prefix) == ipaddress.IPv6Address("fd58:626f:7836::")


def test_build_rio_lengths() -> None:
    rio_default = build_rio("::/0", lifetime=1800, prf=1)
    assert len(rio_default) == 8
    assert rio_default[:4] == bytes([24, 1, 0, 0x08])

    rio_64 = build_rio("fdfe:dcba:9876::/64", lifetime=1800, prf=1)
    assert len(rio_64) == 16
    assert rio_64[:4] == bytes([24, 2, 64, 0x08])
    assert rio_64[8:16] == ipaddress.IPv6Address("fdfe:dcba:9876::").packed[:8]

    rio_3 = build_rio("2000::/3", lifetime=1800, prf=1)
    assert len(rio_3) == 16
    assert rio_3[:4] == bytes([24, 2, 3, 0x08])
    assert rio_3[8:10] == b"\x20\x00"

    rio_128 = build_rio("2001:db8::103/128", lifetime=1800, prf=1)
    assert len(rio_128) == 24
    assert rio_128[:4] == bytes([24, 3, 128, 0x08])


def test_build_rdnss_layout() -> None:
    rdnss = build_rdnss(["2400:3200::1", "fd58:626f:7836::1"], lifetime=1800)
    assert len(rdnss) == 40
    opt_type, opt_len, reserved, lifetime = struct.unpack("!BBHI", rdnss[:8])
    assert opt_type == 25
    assert opt_len == 5
    assert reserved == 0
    assert lifetime == 1800
    assert socket.inet_ntop(socket.AF_INET6, rdnss[8:24]) == "2400:3200::1"
    assert socket.inet_ntop(socket.AF_INET6, rdnss[24:40]) == "fd58:626f:7836::1"
    assert build_rdnss([]) == b""


def test_build_ra_and_withdraw() -> None:
    pkt = build_ra(
        "00:53:00:aa:bb:01",
        pio_prefixes=["fd58:626f:7836::/64"],
        rio_prefixes=["fdfe:dcba:9876::/64", "2000::/3", "::/0"],
        dns_ips=["2400:3200::1", "fd58:626f:7836::1"],
        lifetime=1800,
        prf=1,
    )
    # hdr(16) + sllao(8) + pio(32) + rio64(16) + rio3(16) + rio0(8) + rdnss(40) = 136
    assert len(pkt) == 136
    assert len(pkt) % 8 == 0
    ra_type, code, csum, hl, flags, life, reachable, retrans = struct.unpack("!BBHBBHII", pkt[:16])
    assert (ra_type, code, csum, hl, flags, life, reachable, retrans) == (134, 0, 0, 64, 0x08, 1800, 0, 0)
    assert pkt[16:24] == bytes([1, 1]) + bytes.fromhex("005300aabb01")

    wd = build_ra(
        "00:53:00:aa:bb:01",
        pio_prefixes=["fd58:626f:7836::/64"],
        rio_prefixes=["fdfe:dcba:9876::/64", "2000::/3", "::/0"],
        dns_ips=["2400:3200::1", "fd58:626f:7836::1"],
        lifetime=0,
        prf=1,
    )
    assert len(wd) == 136
    # Router lifetime = 0
    assert struct.unpack("!H", wd[6:8])[0] == 0
    # PIO vltime & pltime = 0
    assert struct.unpack("!II", wd[28:36]) == (0, 0)
    # RDNSS lifetime = 0
    assert struct.unpack("!I", wd[100:104])[0] == 0


def test_is_pid_alive_eperm_and_errors() -> None:
    assert is_pid_alive(0) is False
    assert is_pid_alive(-1) is False
    with mock.patch.object(os, "kill", side_effect=PermissionError("Operation not permitted")):
        assert is_pid_alive(99999) is True
    with mock.patch.object(os, "kill", side_effect=ProcessLookupError("No such process")):
        assert is_pid_alive(99999) is False
    assert is_pid_alive(os.getpid()) is True


def test_arp_and_ndp_parsers() -> None:
    arp = "? (192.168.1.103) at 0:53:0:aa:bb:cc on en0 ifscope [ethernet]\n"
    assert parse_arp_for_ip(arp, "192.168.1.103") == "00:53:00:aa:bb:cc"
    assert parse_arp_for_ip(arp, "192.168.1.200") == ""

    ndp = (
        "fe80::5678%en0   0:53:0:aa:bb:cc   en0   1h2m   R\n"
        "2001:db8::103    00:53:00:aa:bb:cc en0   1h2m   S\n"
        "2001:db8::104    00:53:00:aa:bb:cc en0   1h2m   S\n"
    )
    ll6, guas = parse_ndp_for_mac(ndp, "00:53:00:aa:bb:cc")
    assert ll6 == "fe80::5678"
    assert guas == ["2001:db8::103", "2001:db8::104"]


def test_redacted_mac_filtering_and_fallback() -> None:
    assert is_redacted_mac("02:00:00:00:00:00") is True
    assert is_redacted_mac("2:0:0:0:0:0") is True
    assert is_redacted_mac("00:53:00:aa:bb:01") is False

    # ARP & NDP ignore macOS privacy-redacted MACs
    arp_redacted = "? (192.168.1.103) at 2:0:0:0:0:0 on en0 ifscope [ethernet]\n"
    assert parse_arp_for_ip(arp_redacted, "192.168.1.103") == ""

    ndp_redacted = "fe80::5678%en0 2:0:0:0:0:0 en0 1h2m R\n"
    assert parse_ndp_for_mac(ndp_redacted, "02:00:00:00:00:00") == ("", [])

    # networksetup parser returns real MAC for matching Device
    hw_ports = (
        "Hardware Port: Ethernet\n"
        "Device: en0\n"
        "Ethernet Address: 00:53:00:aa:bb:01\n\n"
        "Hardware Port: Wi-Fi\n"
        "Device: en1\n"
        "Ethernet Address: 00:53:00:aa:bb:02\n"
    )
    assert _parse_networksetup_mac(hw_ports, "en0") == "00:53:00:aa:bb:01"
    assert _parse_networksetup_mac(hw_ports, "en9") == ""

    # _parse_ifconfig ignores redacted ether and falls back to networksetup
    fake_ifconfig = (
        "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n"
        "\tether 02:00:00:00:00:00\n"
        "\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n"
        "\tinet6 fe80::1234%en0 prefixlen 64 scopeid 0x6\n"
        "\tmedia: autoselect (1000baseT <full-duplex>)\n"
    )
    with mock.patch("xbox_proxy.detector._run_cmd", return_value=(0, fake_ifconfig, "")), mock.patch(
        "xbox_proxy.detector._read_mac_via_networksetup", return_value="00:53:00:aa:bb:01"
    ):
        info = _parse_ifconfig("en0", "fd58:626f:7836::1")
        assert info["mac_ether"] == "00:53:00:aa:bb:01"

    # ra_daemon refuses redacted cfg.mac_ether and prefers non-redacted live_mac
    assert _resolve_usable_mac("02:00:00:00:00:00", "00:53:00:aa:bb:01") == "00:53:00:aa:bb:01"
    assert _resolve_usable_mac("02:00:00:00:00:00", "2:0:0:0:0:0") == ""
    assert _resolve_usable_mac("00:53:00:aa:bb:01", "02:00:00:00:00:00") == "00:53:00:aa:bb:01"


def test_has_arp_entry_and_ra_daemon_ll6_fallback() -> None:
    arp_redacted = "? (192.168.1.103) at 2:0:0:0:0:0 on en0 ifscope [ethernet]\n"
    arp_incomplete = "? (192.168.1.103) at (incomplete) on en0 ifscope [ethernet]\n"
    arp_bcast = "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
    assert has_arp_entry_for_ip(arp_redacted, "192.168.1.103") is True
    assert has_arp_entry_for_ip(arp_incomplete, "192.168.1.103") is False
    assert has_arp_entry_for_ip(arp_bcast, "192.168.1.255") is False
    assert has_arp_entry_for_ip(arp_redacted, "192.168.1.200") is False

    def fake_run(argv: list[str], timeout: float = 3.0) -> tuple[int, str, str]:
        if argv[:2] == ["arp", "-an"]:
            return 0, arp_redacted, ""
        if argv[:2] == ["ndp", "-an"]:
            return 0, "", ""
        if argv[:3] == ["route", "-n", "get"]:
            return 0, "   gateway: 192.168.1.1\n interface: en0\n", ""
        if argv[:1] == ["ifconfig"]:
            return (
                0,
                "en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n"
                "\tether 02:00:00:00:00:00\n"
                "\tinet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255\n"
                "\tinet6 fe80::1234%en0 prefixlen 64 scopeid 0x6\n"
                "\tmedia: autoselect (1000baseT <full-duplex>)\n",
                "",
            )
        if argv[:1] == ["networksetup"]:
            return (
                0,
                "Hardware Port: Ethernet\nDevice: en0\nEthernet Address: 00:53:00:aa:bb:01\n",
                "",
            )
        return 0, "0\n", ""

    cfg = AppConfig(iface="en0", xbox_ip="192.168.1.103", xbox_mac="00:53:00:aa:bb:cc")
    # Verified reachable target_ll6 + GUAs from root ra_daemon are trusted under MAC redaction
    with mock.patch("xbox_proxy.detector._run_cmd", side_effect=fake_run), mock.patch(
        "xbox_proxy.detector.get_ra_daemon_status",
        return_value={
            "running": True,
            "target_ll6": "fe80::5678%en0",
            "target_reachable": True,
            "xbox_guas": ["2001:db8::103"],
            "error": None,
        },
    ):
        res = detect_environment(cfg, active_probe=False)

    assert res["network"]["xbox_arp_present"] is True
    assert res["network"]["xbox_ndp_present"] is True
    assert res["config_updates"]["xbox_ll6"] == "fe80::5678"
    assert res["config_updates"]["xbox_guas"] == ["2001:db8::103"]
    assert res["config_updates"]["mac_ether"] == "00:53:00:aa:bb:01"
    assert "xbox_mac" not in res["config_updates"]

    # Unreachable or legacy unverified ra_state must NOT forge xbox_ndp_present=True
    for bad_status in (
        {"running": True, "target_ll6": "fe80::5678", "target_reachable": False, "error": "unreachable"},
        {"running": True, "target_ll6": "fe80::5678"},
        {"running": False, "target_ll6": "fe80::5678", "target_reachable": True},
    ):
        with mock.patch("xbox_proxy.detector._run_cmd", side_effect=fake_run), mock.patch(
            "xbox_proxy.detector.get_ra_daemon_status",
            return_value=bad_status,
        ):
            res_bad = detect_environment(cfg, active_probe=False)
        assert res_bad["network"]["xbox_arp_present"] is True
        assert res_bad["network"]["xbox_ndp_present"] is False
        assert "xbox_ll6" not in res_bad["config_updates"]


def test_ula_route_detection_and_self_heal() -> None:
    with mock.patch(
        "xbox_proxy.detector._run_cmd",
        return_value=(0, "   route to: fd58:626f:7836::2\n  interface: utun4\n", ""),
    ):
        assert _check_ula_route_active("en0", "fd58:626f:7836::/64", "fd58:626f:7836::1") is False

    with mock.patch(
        "xbox_proxy.detector._run_cmd",
        return_value=(0, "   route to: fd58:626f:7836::2\n  interface: en0\n", ""),
    ):
        assert _check_ula_route_active("en0", "fd58:626f:7836::/64", "fd58:626f:7836::1") is True

    # Simulate broken ULA route (initially hitting utun4, alias bounce still utun4, then route add fixes to en0)
    calls: list[list[str]] = []
    route_fixed = {"ok": False}

    def fake_run(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        calls.append(list(argv))
        if argv[:2] == ["ifconfig", "en0"] and len(argv) == 2:
            return 0, "\tinet6 fd58:626f:7836::1 prefixlen 64\n", ""
        if argv[:4] == ["route", "-n", "get", "-inet6"]:
            iface_out = "en0" if route_fixed["ok"] else "utun4"
            return 0, f"  interface: {iface_out}\n", ""
        if argv[:4] == ["route", "-n", "add", "-inet6"]:
            route_fixed["ok"] = True
            return 0, "", ""
        return 0, "", ""

    with mock.patch.object(ra_daemon, "_run_cmd", side_effect=fake_run):
        assert _ensure_ula_alias_and_route("en0", "fd58:626f:7836::/64", "fd58:626f:7836::1") is True

    assert ["ifconfig", "en0", "inet6", "fd58:626f:7836::1", "-alias"] in calls
    assert ["ifconfig", "en0", "inet6", "fd58:626f:7836::1", "prefixlen", "64", "alias"] in calls
    assert ["route", "-n", "add", "-inet6", "fd58:626f:7836::/64", "-interface", "en0", "-cloning"] in calls


def test_ndp_reachability_and_discover_source_only() -> None:
    ndp_sample = (
        "Neighbor                         Linklayer Address  Netif Expire    St Flgs Prbs\n"
        "fe80::1111%en0                   (incomplete)         en0 1s        I      2\n"
        "fe80::2222%en0                   0:53:0:aa:bb:cc      en0 41s       R\n"
        "2001:db8::103                    0:53:0:aa:bb:cc      en0 12m       S\n"
        "fe80::9999%en1                   0:53:0:aa:bb:cc      en1 10s       R\n"
    )
    reachable, found_ll6, guas = _check_target_ndp_status(
        ndp_sample, "en0", "fe80::1111", "00:53:00:aa:bb:cc"
    )
    assert reachable is False
    assert found_ll6 == "fe80::2222"
    assert guas == ["2001:db8::103"]

    reachable2, found_ll6_2, _ = _check_target_ndp_status(
        ndp_sample, "en0", "fe80::2222", "00:53:00:aa:bb:cc"
    )
    assert reachable2 is True
    assert found_ll6_2 == "fe80::2222"

    # tcpdump capture must only accept source fe80:: (never router destination fe80::)
    def fake_td_dst_only(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        if argv[0] == "tcpdump":
            return 0, "21:11:01.100 IP6 2001:db8::1 > fe80::1: ICMP6\n", ""
        return 0, "", ""

    with mock.patch.object(ra_daemon, "_run_cmd", side_effect=fake_td_dst_only):
        assert _discover_xbox_ll6("en0", "00:53:00:aa:bb:cc") == ""

    def fake_td_src_ll6(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        if argv[0] == "tcpdump":
            return 0, "21:11:01.200 IP6 fe80::abcd:1234.546 > ff02::1:2.547: dhcp6 solicit\n", ""
        return 0, "", ""

    with mock.patch.object(ra_daemon, "_run_cmd", side_effect=fake_td_src_ll6), mock.patch(
        "os.geteuid", return_value=501
    ):
        assert _discover_xbox_ll6("en0", "00:53:00:aa:bb:cc") == "fe80::abcd:1234"


def test_mldv2_query_tcpdump_parsers_arp_mac_and_sysctl_heal() -> None:
    pkt = build_mldv2_query(500)
    assert len(pkt) == 28
    m_type, code, csum, mrc, resv, mcast, qrv, qqic, nsrc = struct.unpack("!BBHHH16sBBH", pkt)
    assert (m_type, code, csum, mrc, resv, qrv, qqic, nsrc) == (130, 0, 0, 500, 0, 2, 125, 0)
    assert mcast == b"\x00" * 16

    assert _parse_tcpdump_src_ll6("21:11:01.100 IP6 (hlim 1) fe80::cafe:1 > ff02::16: HBH ICMP6") == "fe80::cafe:1"
    assert _parse_tcpdump_src_ll6("21:11:01.100 IP6 2001:db8::1 > fe80::1: ICMP6") == ""
    assert _parse_tcpdump_src_ipv4("21:11:01.100 IP 192.168.1.108.53214 > 223.5.5.5.53: UDP") == "192.168.1.108"

    arp_out = (
        "? (192.168.1.1) at 00:53:00:00:00:01 on en0 ifscope [ethernet]\n"
        "? (192.168.1.108) at 0:53:0:aa:bb:cc on en0 ifscope [ethernet]\n"
        "? (192.168.1.109) at 0:53:0:aa:bb:cc on en1 ifscope [ethernet]\n"
    )
    assert parse_arp_for_mac(arp_out, "00:53:00:aa:bb:cc", iface="en0") == "192.168.1.108"
    assert _parse_arp_for_mac(arp_out, "00:53:00:aa:bb:cc", iface="en0") == "192.168.1.108"

    writes: list[list[str]] = []

    def fake_sysctl(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        if argv[:2] == ["sysctl", "-n"]:
            return 0, ("0\n" if argv[2] == "net.inet.ip.forwarding" else "1\n" if "redirect" in argv[2] else "1\n"), ""
        if argv[:2] == ["sysctl", "-w"]:
            writes.append(list(argv))
        return 0, "", ""

    with mock.patch.object(ra_daemon, "_run_cmd", side_effect=fake_sysctl):
        _ensure_forwarding_sysctls()

    assert len(writes) == 1
    assert "net.inet.ip.forwarding=1" in writes[0]
    assert "net.inet.ip.redirect=0" in writes[0]
    assert "net.inet6.ip6.redirect=0" in writes[0]


def test_ra_daemon_loop_auto_rediscovers_unreachable_target(tmp_path) -> None:
    import json

    cfg_path = tmp_path / "config.local.json"
    state_path = tmp_path / "ra_state.json"
    pid_path = tmp_path / "ra_daemon.pid"

    cfg = AppConfig(
        iface="en0",
        mac_ether="00:53:00:aa:bb:01",
        mac_ll6="fe80::1234",
        xbox_mac="00:53:00:aa:bb:cc",
        xbox_ll6="fe80::dead",
        ula_prefix="fd58:626f:7836::/64",
        ula_gw="fd58:626f:7836::1",
    )
    cfg_path.write_text(json.dumps(cfg.to_dict(), indent=2), encoding="utf-8")

    sent_targets: list[str] = []
    ndp_calls = {"n": 0}

    def fake_send(iface: str, src_ll6: str, target_ll6: str, pkt: bytes) -> None:
        sent_targets.append(target_ll6)

    def fake_run(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        if argv[:4] == ["route", "-n", "get", "-inet6"]:
            return 0, "  interface: en0\n", ""
        if argv[:2] == ["ndp", "-an"]:
            ndp_calls["n"] += 1
            if ndp_calls["n"] == 1:
                # Old address is incomplete on first check after burst
                return 0, "fe80::dead%en0 (incomplete) en0 1s I 3\n", ""
            # After switching to fe80::beef, Xbox is reachable and then stop loop
            ra_daemon._STOP_REQUESTED = True
            return 0, "fe80::beef%en0 0:53:0:aa:bb:cc en0 30s R\n", ""
        return 0, "", ""

    with mock.patch.object(ra_daemon, "RA_STATE_PATH", state_path), mock.patch.object(
        ra_daemon, "RA_PID_PATH", pid_path
    ), mock.patch.object(ra_daemon, "_read_iface_mac_and_ll6", return_value=("00:53:00:aa:bb:01", "fe80::1234")), mock.patch.object(
        ra_daemon, "_send_ra_packet", side_effect=fake_send
    ), mock.patch.object(ra_daemon, "_run_cmd", side_effect=fake_run), mock.patch.object(
        ra_daemon, "_discover_xbox_ll6", return_value="fe80::beef"
    ), mock.patch.object(ra_daemon.time, "sleep", return_value=None):
        rc = ra_daemon._run_daemon_loop(cfg, interval=1, prev_tcp_sysctls={}, cfg_path=cfg_path)

    assert rc == 0
    # First burst sent to fe80::dead, then rediscovered fe80::beef and sent new burst (+ withdraw on exit)
    assert "fe80::dead" in sent_targets
    assert "fe80::beef" in sent_targets
    persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert persisted["xbox_ll6"] == "fe80::beef"


def test_tcp_buffer_tuning_save_and_restore(tmp_path) -> None:
    state_file = tmp_path / "ra_state.json"
    calls: list[list[str]] = []

    original_values = {
        "net.inet.tcp.autorcvbufmax": "4194304",
        "net.inet.tcp.autosndbufmax": "4194304",
        "net.inet.tcp.recvspace": "131072",
        "net.inet.tcp.sendspace": "131072",
    }

    def fake_run(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        calls.append(list(argv))
        if argv[:2] == ["sysctl", "-n"]:
            return 0, original_values.get(argv[2], "0") + "\n", ""
        return 0, "", ""

    cfg = AppConfig(iface="en0", xbox_ip="192.168.1.103", enable_pf_nat=False, ula_gw="")
    with mock.patch.object(ra_daemon, "RA_STATE_PATH", state_file), mock.patch.object(
        ra_daemon, "_run_cmd", side_effect=fake_run
    ):
        prev = _setup_system_networking(cfg)

    assert prev == {k: int(v) for k, v in original_values.items()}
    write_call = next(c for c in calls if c[:2] == ["sysctl", "-w"])
    for key, val in HIGH_BDP_TCP_SYSCTLS.items():
        assert f"{key}={val}" in write_call

    # Save state and verify cmd_down restores original TCP sysctls
    state_file.write_text(
        '{"running": true, "prev_tcp_sysctls": {"net.inet.tcp.autorcvbufmax": 4194304, '
        '"net.inet.tcp.autosndbufmax": 4194304, "net.inet.tcp.recvspace": 131072, '
        '"net.inet.tcp.sendspace": 131072}}\n',
        encoding="utf-8",
    )
    calls.clear()
    with mock.patch.object(ra_daemon, "RA_STATE_PATH", state_file), mock.patch.object(
        ra_daemon, "_run_cmd", side_effect=fake_run
    ), mock.patch.object(ra_daemon, "_stop_existing_daemon"), mock.patch.object(
        ra_daemon, "_read_iface_mac_and_ll6", return_value=("", "")
    ), mock.patch("os.geteuid", return_value=0):
        rc = cmd_down(cfg)

    assert rc == 0
    restore_call = next(c for c in calls if c[:2] == ["sysctl", "-w"])
    assert "net.inet.ip.forwarding=0" in restore_call
    for key, val in original_values.items():
        assert f"{key}={val}" in restore_call
