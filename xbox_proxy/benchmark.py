"""Xbox CDN edge probing and live multi-strategy download speed auto-tuner."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.parse
import urllib.request

from .clash import (
    XBOX_GROUP_NAME,
    MihomoClient,
    MihomoError,
    _BUILTIN_PROXY_TYPES,
    apply_clash_integration,
    filter_xbox_connections,
    flush_xbox_cdn_connections,
)
from .config import (
    BENCHMARK_STATE_PATH,
    LOCAL_CONFIG_PATH,
    AppConfig,
    atomic_write_text,
    save_config,
)

XBOX_PINNABLE_CDN_HOSTS: tuple[str, ...] = (
    "assets1.xboxlive.com",
    "assets2.xboxlive.com",
    "dlassets.xboxlive.com",
    "d1.xboxlive.com",
    "d2.xboxlive.com",
    "xvcf1.xboxlive.com",
    "xvcf2.xboxlive.com",
)

_DOH_ECS_REGIONS: tuple[tuple[str, str], ...] = (
    ("CN", ""),
    ("KR", "168.126.63.1/24"),
    ("HK", "203.80.96.10/24"),
    ("JP", "210.130.1.1/24"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def empty_benchmark_state() -> dict[str, Any]:
    return {
        "running": False,
        "started_at": None,
        "finished_at": None,
        "phase": "idle",
        "current_strategy": None,
        "progress_pct": 0,
        "live_MBps": 0.0,
        "edges": {"domain": "assets1.xboxlive.com", "ipv4_edges": [], "ipv6_edges": [], "best_ipv4": None, "best_ipv6": None},
        "results": [],
        "winner": None,
        "xbox_idle": False,
        "error": None,
    }


def load_benchmark_state(path: Path = BENCHMARK_STATE_PATH) -> dict[str, Any]:
    if not path.exists():
        return empty_benchmark_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            base = empty_benchmark_state()
            base.update(raw)
            return base
    except (OSError, json.JSONDecodeError):
        pass
    return empty_benchmark_state()


def save_benchmark_state(state: dict[str, Any], path: Path = BENCHMARK_STATE_PATH) -> None:
    payload = json.dumps(state, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(path, payload, mode=0o644)


def _query_doh_ips(url: str, qtype_num: int, timeout: float = 3.5) -> list[str]:
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return []
    out: list[str] = []
    for ans in data.get("Answer") or []:
        if not isinstance(ans, dict) or ans.get("type") != qtype_num:
            continue
        raw_ip = str(ans.get("data") or "").strip()
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if (qtype_num == 1 and ip_obj.version == 4) or (qtype_num == 28 and ip_obj.version == 6):
            ip_str = str(ip_obj)
            if ip_str not in out:
                out.append(ip_str)
    return out


def _probe_single_edge(iface: str, domain: str, ip_str: str) -> dict[str, Any]:
    ip_obj = ipaddress.ip_address(ip_str)
    ip_ver = ip_obj.version
    resolve_ip = f"[{ip_str}]" if ip_ver == 6 else ip_str
    cmd = [
        "curl",
        "--silent",
        "--interface",
        iface,
        "--resolve",
        f"{domain}:80:{resolve_ip}",
        "--max-time",
        "2.5",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{time_connect} %{time_starttransfer}",
        f"http://{domain}/",
    ]
    http_code = 0
    tcp_ms = 0.0
    ttfb_ms = 0.0
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3.5, check=False)
        parts = (proc.stdout or "").strip().split()
        if len(parts) == 3:
            http_code = int(parts[0])
            tcp_ms = round(float(parts[1]) * 1000.0, 1)
            ttfb_ms = round(float(parts[2]) * 1000.0, 1)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    ok = 0 < http_code < 500 and ttfb_ms > 0.0
    return {
        "ip": ip_str,
        "ip_version": ip_ver,
        "http_code": http_code,
        "tcp_ms": tcp_ms,
        "ttfb_ms": ttfb_ms,
        "ok": ok,
    }


def probe_cdn_edges(
    iface: str = "en0",
    domain: str = "assets1.xboxlive.com",
) -> dict[str, Any]:
    """Query DoH (with regional ECS) and measure direct HTTP TTFB per CDN edge IP."""
    unique_v4: list[str] = []
    unique_v6: list[str] = []

    def _add(target: list[str], items: list[str]) -> None:
        for item in items:
            if item not in target:
                target.append(item)

    # Query AliDNS JSON API (default + ECS KR/HK/JP) for A and AAAA
    for _region, ecs in _DOH_ECS_REGIONS:
        for qtype, qnum, bucket in (("A", 1, unique_v4), ("AAAA", 28, unique_v6)):
            params: dict[str, str] = {"name": domain, "type": qtype}
            if ecs:
                params["edns_client_subnet"] = ecs
            url = "https://223.5.5.5/resolve?" + urllib.parse.urlencode(params)
            _add(bucket, _query_doh_ips(url, qnum))

    # Also query DNSPod AAAA JSON for Akamai IPv6 edge discovery (probe-only, never put in policy)
    dnspod_url = "https://1.12.12.12/dns-query?" + urllib.parse.urlencode({"name": domain, "type": "AAAA"})
    _add(unique_v6, _query_doh_ips(dnspod_url, 28))

    all_ips = [*unique_v4, *unique_v6]
    probed: list[dict[str, Any]] = []
    if all_ips:
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(_probe_single_edge, iface, domain, ip_s) for ip_s in all_ips]
            for fut in as_completed(futs):
                try:
                    probed.append(fut.result())
                except Exception:
                    continue

    sort_key = lambda e: (not e["ok"], e["ttfb_ms"] if e["ok"] else 999999.0, e["tcp_ms"])
    ipv4_edges = sorted([e for e in probed if e["ip_version"] == 4], key=sort_key)
    ipv6_edges = sorted([e for e in probed if e["ip_version"] == 6], key=sort_key)
    best_ipv4 = next((e for e in ipv4_edges if e["ok"]), None)
    best_ipv6 = next((e for e in ipv6_edges if e["ok"]), None)

    return {
        "domain": domain,
        "ipv4_edges": ipv4_edges,
        "ipv6_edges": ipv6_edges,
        "best_ipv4": best_ipv4,
        "best_ipv6": best_ipv6,
    }


def compute_per_conn_delta(
    prev_map: dict[str, int],
    curr_conns: list[dict[str, Any]],
) -> tuple[int, dict[str, int]]:
    """Compute non-negative download byte delta across active connections.

    Newly opened connections contribute their full current download bytes;
    closed connections never cause negative deltas.
    """
    curr_map: dict[str, int] = {}
    delta_bytes = 0
    for conn in curr_conns:
        cid = str(conn.get("id") or "")
        if not cid:
            continue
        dl = max(0, int(conn.get("download") or 0))
        curr_map[cid] = dl
        if cid in prev_map:
            delta_bytes += max(0, dl - prev_map[cid])
        else:
            delta_bytes += dl
    return delta_bytes, curr_map


def _select_top_leaf_nodes(client: MihomoClient, limit: int = 2) -> tuple[str | None, list[tuple[str, int]]]:
    """Return (original_xbox_now, [(node_name, delay_ms), ...]) sorted fastest first."""
    try:
        payload = client.get_proxies()
    except MihomoError:
        return None, []
    proxies_map = payload.get("proxies") or {}
    group = proxies_map.get(XBOX_GROUP_NAME)
    orig_now = str(group.get("now")) if isinstance(group, dict) and group.get("now") else None

    leaf_names: list[str] = []
    if isinstance(group, dict):
        for name in group.get("all") or []:
            info = proxies_map.get(name) or {}
            ptype = str(info.get("type") or "")
            if ptype and ptype not in _BUILTIN_PROXY_TYPES:
                leaf_names.append(str(name))
    else:
        for name, info in proxies_map.items():
            if not isinstance(info, dict):
                continue
            ptype = str(info.get("type") or "")
            if ptype and ptype not in _BUILTIN_PROXY_TYPES:
                leaf_names.append(str(name))

    scored: list[tuple[str, int]] = []
    if leaf_names:
        with ThreadPoolExecutor(max_workers=min(6, len(leaf_names))) as pool:
            futs = {pool.submit(client.test_proxy_delay, n, "https://www.gstatic.com/generate_204", 3500): n for n in leaf_names}
            for fut in as_completed(futs):
                node_name = futs[fut]
                try:
                    delay = fut.result()
                except MihomoError:
                    delay = None
                if isinstance(delay, int) and delay > 0:
                    scored.append((node_name, delay))

    scored.sort(key=lambda pair: pair[1])
    return orig_now, scored[:limit]


def _make_strategy_cfg(base_cfg: AppConfig, mode: str, cdn_hosts: dict[str, str]) -> AppConfig:
    data = base_cfg.to_dict()
    data["mode"] = mode
    data["tcp_concurrent"] = True
    data["cdn_doh_policy"] = True
    data["cdn_hosts"] = dict(cdn_hosts)
    return AppConfig.from_dict(data)


def _sleep_interruptible(
    seconds: float,
    stop_event: threading.Event | None,
    sleep_fn: Callable[[float], None],
) -> bool:
    """Sleep in <=1s chunks. Return True if stop_event was triggered."""
    remaining = float(seconds)
    while remaining > 0:
        if stop_event is not None and stop_event.is_set():
            return True
        step = min(1.0, remaining)
        sleep_fn(step)
        remaining -= step
    return bool(stop_event is not None and stop_event.is_set())


def _sample_xbox_conns(client: MihomoClient, cfg: AppConfig) -> list[dict[str, Any]]:
    try:
        raw = client.get_connections()
    except MihomoError:
        return []
    return filter_xbox_connections(raw, cfg, scope="xbox").get("connections") or []


def _format_remote_dests(conns: list[dict[str, Any]], limit: int = 6) -> list[str]:
    seen: list[str] = []
    for c in conns:
        dst_ip = str(c.get("destinationIP") or "").strip()
        host = str(c.get("host") or "").strip()
        label = dst_ip or host
        if host and dst_ip and host != dst_ip:
            label = f"{host} ({dst_ip})"
        if label and label not in seen:
            seen.append(label)
        if len(seen) >= limit:
            break
    return seen


def run_benchmark(
    cfg: AppConfig,
    client: MihomoClient,
    cfg_path: Path = LOCAL_CONFIG_PATH,
    sample_seconds: int = 8,
    warmup_seconds: int = 2,
    stop_event: threading.Event | None = None,
    state_path: Path | None = None,
    probe_fn: Callable[..., dict[str, Any]] | None = None,
    apply_fn: Callable[[AppConfig, MihomoClient], dict[str, Any]] | None = None,
    flush_fn: Callable[..., int] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    save_cfg_fn: Callable[[AppConfig, Path], None] | None = None,
    update_cfg_cb: Callable[[AppConfig], None] | None = None,
    on_state: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Probe CDN edges, empirically benchmark candidate strategies, and apply the winner."""
    eff_state_path = state_path or BENCHMARK_STATE_PATH
    do_probe = probe_fn or probe_cdn_edges
    do_apply = apply_fn or apply_clash_integration
    do_flush = flush_fn or flush_xbox_cdn_connections
    do_save_cfg = save_cfg_fn or save_config

    sample_seconds = max(1, int(sample_seconds))
    warmup_seconds = max(0, int(warmup_seconds))

    state = empty_benchmark_state()
    state["running"] = True
    state["started_at"] = _utc_now_iso()
    state["phase"] = "probing_edges"
    state["progress_pct"] = 5

    def _publish() -> None:
        save_benchmark_state(state, eff_state_path)
        if on_state is not None:
            on_state(dict(state))

    _publish()

    orig_xbox_now: str | None = None
    try:
        # Step 1: Probe CDN edges
        edges = do_probe(cfg.iface or "en0", "assets1.xboxlive.com")
        state["edges"] = edges
        state["progress_pct"] = 15
        state["phase"] = "probing_proxies"
        _publish()

        if stop_event is not None and stop_event.is_set():
            state["running"] = False
            state["phase"] = "stopped"
            state["finished_at"] = _utc_now_iso()
            _publish()
            return state

        # Step 2: Rank top 2 lowest-delay leaf nodes
        orig_xbox_now, top_nodes = _select_top_leaf_nodes(client, limit=2)

        # Step 3: Build candidate strategies
        candidates: list[dict[str, Any]] = [
            {
                "id": "smart_alidns",
                "label": "智能分流 · AliDNS 直连",
                "mode": "smart",
                "cdn_hosts": {},
                "proxy_node": None,
            }
        ]
        best_v4 = edges.get("best_ipv4")
        if isinstance(best_v4, dict) and best_v4.get("ip"):
            candidates.append(
                {
                    "id": "smart_pin_v4",
                    "label": f"智能分流 · 锁定 IPv4 ({best_v4['ip']})",
                    "mode": "smart",
                    "cdn_hosts": {h: str(best_v4["ip"]) for h in XBOX_PINNABLE_CDN_HOSTS},
                    "proxy_node": None,
                }
            )
        best_v6 = edges.get("best_ipv6")
        if isinstance(best_v6, dict) and best_v6.get("ip"):
            candidates.append(
                {
                    "id": "smart_pin_v6",
                    "label": f"智能分流 · 锁定 IPv6 ({best_v6['ip']})",
                    "mode": "smart",
                    "cdn_hosts": {h: str(best_v6["ip"]) for h in XBOX_PINNABLE_CDN_HOSTS},
                    "proxy_node": None,
                }
            )
        for idx, (node_name, delay_ms) in enumerate(top_nodes, start=1):
            candidates.append(
                {
                    "id": f"global_node_{idx}",
                    "label": f"全局代理 · {node_name} ({delay_ms}ms)",
                    "mode": "global",
                    "cdn_hosts": {},
                    "proxy_node": node_name,
                }
            )

        total_steps = max(1, len(candidates))
        results: list[dict[str, Any]] = []
        stopped = False

        # Step 4: Benchmark each strategy sequentially
        for i, cand in enumerate(candidates):
            if stop_event is not None and stop_event.is_set():
                stopped = True
                break

            base_pct = 20 + int((i / total_steps) * 70)
            span_pct = max(1, int(70 / total_steps))
            state["phase"] = "benchmarking"
            state["current_strategy"] = cand["id"]
            state["progress_pct"] = base_pct
            state["live_MBps"] = 0.0
            _publish()

            cand_cfg = _make_strategy_cfg(cfg, cand["mode"], cand["cdn_hosts"])
            do_apply(cand_cfg, client)

            target_node = cand["proxy_node"] or orig_xbox_now
            if target_node:
                try:
                    client.select_proxy(XBOX_GROUP_NAME, target_node)
                except MihomoError:
                    pass

            try:
                do_flush(client, cand_cfg, force_all_cdn=True)
            except MihomoError:
                pass

            if _sleep_interruptible(warmup_seconds, stop_event, sleep_fn):
                stopped = True
                break

            # Initial baseline map so pre-existing cumulative bytes don't spike tick 1
            baseline_conns = _sample_xbox_conns(client, cand_cfg)
            prev_map: dict[str, int] = {
                str(c["id"]): max(0, int(c.get("download") or 0))
                for c in baseline_conns
                if c.get("id")
            }
            all_seen_conns: list[dict[str, Any]] = list(baseline_conns)
            total_bytes = 0
            peak_mbps = 0.0
            max_active = len(baseline_conns)

            for s_idx in range(sample_seconds):
                if _sleep_interruptible(1.0, stop_event, sleep_fn):
                    stopped = True
                    break
                curr_conns = _sample_xbox_conns(client, cand_cfg)
                delta_b, prev_map = compute_per_conn_delta(prev_map, curr_conns)
                total_bytes += delta_b
                all_seen_conns.extend(curr_conns)
                if len(curr_conns) > max_active:
                    max_active = len(curr_conns)

                sample_MBps = delta_b / (1024.0 * 1024.0)
                if sample_MBps > peak_mbps:
                    peak_mbps = sample_MBps

                state["live_MBps"] = round(sample_MBps, 3)
                state["progress_pct"] = min(90, base_pct + int(((s_idx + 1) / sample_seconds) * span_pct))
                _publish()

            if stopped:
                break

            avg_MBps = (total_bytes / (1024.0 * 1024.0)) / float(sample_seconds)
            avg_mbps = avg_MBps * 8.0
            downloaded_MB = total_bytes / (1024.0 * 1024.0)
            entry = {
                "id": cand["id"],
                "label": cand["label"],
                "mode": cand["mode"],
                "avg_MBps": round(avg_MBps, 3),
                "avg_mbps": round(avg_mbps, 2),
                "peak_MBps": round(peak_mbps, 3),
                "downloaded_MB": round(downloaded_MB, 3),
                "active_conns": max_active,
                "remote_destinations": _format_remote_dests(all_seen_conns),
                "cdn_hosts": cand["cdn_hosts"],
                "proxy_node": cand["proxy_node"],
            }
            results.append(entry)
            state["results"] = list(results)
            _publish()

        if stopped:
            # Restore original config cleanly when user cancels
            do_apply(cfg, client)
            if orig_xbox_now:
                try:
                    client.select_proxy(XBOX_GROUP_NAME, orig_xbox_now)
                except MihomoError:
                    pass
            state["running"] = False
            state["phase"] = "stopped"
            state["current_strategy"] = None
            state["live_MBps"] = 0.0
            state["finished_at"] = _utc_now_iso()
            _publish()
            return state

        # Step 5: Choose winning strategy
        max_avg = max((r["avg_MBps"] for r in results), default=0.0)
        xbox_idle = max_avg < 0.02
        state["xbox_idle"] = xbox_idle

        if xbox_idle:
            best_v4_ok = isinstance(best_v4, dict) and best_v4.get("ok") and float(best_v4.get("ttfb_ms") or 9999) < 300.0
            target_id = "smart_pin_v4" if best_v4_ok else "smart_alidns"
            winner = next((r for r in results if r["id"] == target_id), results[0])
        else:
            winner = max(results, key=lambda r: (r["avg_MBps"], r["peak_MBps"]))

        state["phase"] = "applying_winner"
        state["current_strategy"] = winner["id"]
        state["winner"] = winner
        state["progress_pct"] = 95
        _publish()

        winner_cfg = _make_strategy_cfg(cfg, winner["mode"], winner["cdn_hosts"])
        do_save_cfg(winner_cfg, cfg_path)
        if update_cfg_cb is not None:
            update_cfg_cb(winner_cfg)
        do_apply(winner_cfg, client)
        final_node = winner["proxy_node"] or orig_xbox_now
        if final_node:
            try:
                client.select_proxy(XBOX_GROUP_NAME, final_node)
            except MihomoError:
                pass
        try:
            do_flush(client, winner_cfg, force_all_cdn=True)
        except MihomoError:
            pass

        state["running"] = False
        state["phase"] = "done"
        state["current_strategy"] = None
        state["progress_pct"] = 100
        state["finished_at"] = _utc_now_iso()
        _publish()
        return state
    except Exception as exc:
        state["running"] = False
        state["phase"] = "error"
        state["error"] = str(exc)
        state["current_strategy"] = None
        state["finished_at"] = _utc_now_iso()
        _publish()
        return state
