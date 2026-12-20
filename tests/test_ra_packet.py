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
    _parse_ifconfig,
    _parse_networksetup_mac,
    detect_environment,
    has_arp_entry_for_ip,
    is_pid_alive,
    parse_arp_for_ip,
    parse_ndp_for_mac,
)
from xbox_proxy import ra_daemon
from xbox_proxy.ra_daemon import (
    HIGH_BDP_TCP_SYSCTLS,
    _resolve_usable_mac,
    _setup_system_networking,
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
    with mock.patch("xbox_proxy.detector._run_cmd", side_effect=fake_run), mock.patch(
        "xbox_proxy.detector.get_ra_daemon_status",
        return_value={"running": True, "target_ll6": "fe80::5678%en0"},
    ):
        res = detect_environment(cfg, active_probe=False)

    assert res["network"]["xbox_arp_present"] is True
    assert res["network"]["xbox_ndp_present"] is True
    assert res["config_updates"]["xbox_ll6"] == "fe80::5678"
    assert res["config_updates"]["mac_ether"] == "00:53:00:aa:bb:01"
    assert "xbox_mac" not in res["config_updates"]

    # When ra_daemon is NOT running, fallback does not trigger
    with mock.patch("xbox_proxy.detector._run_cmd", side_effect=fake_run), mock.patch(
        "xbox_proxy.detector.get_ra_daemon_status",
        return_value={"running": False, "target_ll6": "fe80::5678"},
    ):
        res_stopped = detect_environment(cfg, active_probe=False)
    assert res_stopped["network"]["xbox_arp_present"] is True
    assert res_stopped["network"]["xbox_ndp_present"] is False
    assert "xbox_ll6" not in res_stopped["config_updates"]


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
