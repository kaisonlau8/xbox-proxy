"""Unit tests for xbox_proxy.launchd plist generation and KeepAlive management."""

from __future__ import annotations

from pathlib import Path
import plistlib
from unittest import mock

from xbox_proxy import launchd
from xbox_proxy.config import AppConfig


def test_plist_builders_and_xml_roundtrip(tmp_path: Path) -> None:
    cfg = AppConfig(listen_host="127.0.0.1", listen_port=9640)
    backend = tmp_path / "backend"
    data_dir = tmp_path / "data"

    srv = launchd.build_server_plist(cfg, backend, "/opt/py/python3", data_dir=data_dir)
    assert srv["Label"] == launchd.SERVER_LABEL
    assert srv["RunAtLoad"] is True
    assert srv["KeepAlive"] is True
    assert srv["ThrottleInterval"] == 5
    assert srv["EnvironmentVariables"]["XBOX_PROXY_DATA_DIR"] == str(data_dir)
    assert srv["EnvironmentVariables"]["PYTHONDONTWRITEBYTECODE"] == "1"
    assert srv["ProgramArguments"] == [
        "/opt/py/python3",
        "-m",
        "xbox_proxy",
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        "9640",
    ]

    gw = launchd.build_gateway_plist(backend, "/usr/bin/python3", data_dir=data_dir)
    assert gw["Label"] == launchd.GATEWAY_LABEL
    assert gw["RunAtLoad"] is True
    assert gw["KeepAlive"] is True
    assert "--daemon" not in gw["ProgramArguments"]
    assert gw["ProgramArguments"][:4] == [
        "/usr/bin/python3",
        "-m",
        "xbox_proxy.ra_daemon",
        "up",
    ]
    assert gw["EnvironmentVariables"]["XBOX_PROXY_DATA_DIR"] == str(data_dir)

    app_bundle = tmp_path / "Xbox Proxy.app"
    app_p = launchd.build_app_plist(app_bundle=app_bundle, data_dir=data_dir)
    assert app_p["Label"] == launchd.APP_LABEL
    assert app_p["RunAtLoad"] is True
    assert app_p["KeepAlive"] is False
    assert app_p["ProgramArguments"] == [str(app_bundle / "Contents/MacOS/XboxProxy"), "--background"]

    # All plists serialize cleanly to XML and parse back identically
    for p in (srv, gw, app_p):
        xml_bytes = launchd._dump_plist(p).encode("utf-8")
        assert plistlib.loads(xml_bytes) == p


def test_install_status_and_uninstall_autostart(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    srv_plist = tmp_path / "LaunchAgents" / f"{launchd.SERVER_LABEL}.plist"
    app_plist = tmp_path / "LaunchAgents" / f"{launchd.APP_LABEL}.plist"
    gw_plist = tmp_path / "LaunchDaemons" / f"{launchd.GATEWAY_LABEL}.plist"
    app_bundle = tmp_path / "Xbox Proxy.app"
    (app_bundle / "Contents/MacOS").mkdir(parents=True)
    (app_bundle / "Contents/MacOS/XboxProxy").write_text("#!/bin/sh\n", encoding="utf-8")

    loaded_services: set[str] = set()

    def fake_run(argv: list[str], timeout: float = 10.0) -> tuple[int, str, str]:
        if argv[:2] == ["launchctl", "bootstrap"]:
            plist_file = Path(argv[3])
            label = plist_file.stem
            loaded_services.add(label)
            return 0, "", ""
        if argv[:2] == ["launchctl", "bootout"]:
            target = argv[3] if len(argv) >= 4 else argv[2]
            for lbl in list(loaded_services):
                if lbl in target:
                    loaded_services.discard(lbl)
            return 0, "", ""
        if argv[:2] == ["launchctl", "print"]:
            target = argv[2]
            for lbl in loaded_services:
                if target.endswith(f"/{lbl}"):
                    return 0, f"service {{\n    pid = 4242\n}}\n", ""
            return 113, "", "Could not find service"
        return 0, "", ""

    def fake_osascript(argv: list[str], timeout: int = 90) -> dict:
        cmd = argv[-1]
        if "/bin/cp" in cmd:
            gw_plist.parent.mkdir(parents=True, exist_ok=True)
            gw_plist.write_text("<plist/>", encoding="utf-8")
            loaded_services.add(launchd.GATEWAY_LABEL)
        elif "/bin/rm" in cmd:
            gw_plist.unlink(missing_ok=True)
            loaded_services.discard(launchd.GATEWAY_LABEL)
        return {"ok": True, "cancelled": False, "stdout": "", "stderr": ""}

    cfg = AppConfig(listen_host="127.0.0.1", listen_port=9640)
    with mock.patch.object(launchd, "_run_cmd", side_effect=fake_run), mock.patch.object(
        launchd, "run_with_osascript", side_effect=fake_osascript
    ), mock.patch("os.geteuid", return_value=501):
        res = launchd.install_autostart(
            cfg=cfg,
            include_gateway=True,
            include_app=True,
            app_bundle=app_bundle,
            data_dir=data_dir,
            server_plist=srv_plist,
            gateway_plist=gw_plist,
            app_plist=app_plist,
            use_osascript=True,
        )
        assert res["ok"] is True
        assert res["server_installed"] is True
        assert res["gateway_installed"] is True
        assert res["app_installed"] is True
        assert srv_plist.exists()
        assert app_plist.exists()
        assert gw_plist.exists()
        assert res["status"]["server"]["loaded"] is True
        assert res["status"]["server"]["pid"] == 4242
        assert res["status"]["gateway"]["loaded"] is True

        un = launchd.uninstall_autostart(
            include_gateway=True,
            server_plist=srv_plist,
            gateway_plist=gw_plist,
            app_plist=app_plist,
            app_bundle=app_bundle,
            use_osascript=True,
        )
        assert un["ok"] is True
        assert not srv_plist.exists()
        assert not app_plist.exists()
        assert not gw_plist.exists()
        assert un["status"]["server"]["loaded"] is False
        assert un["status"]["gateway"]["loaded"] is False
