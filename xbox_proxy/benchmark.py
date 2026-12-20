"""Xbox CDN edge probing and 2-stage multi-cluster download speed auto-tuner."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import statistics
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.parse
import urllib.request

import yaml

from .clash import (
    DEFAULT_CLASH_VERGE_DIR,
    XBOX_GROUP_NAME,
    MihomoClient,
    MihomoError,
    _BUILTIN_PROXY_TYPES,
    _normalize_tun_stack,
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

_STACK_CANDIDATES: tuple[str, ...] = ("system", "mixed", "mips")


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
        "edges": {
            "domain": "assets1.xboxlive.com",
            "ipv4_edges": [],
            "ipv6_edges": [],
            "best_ipv4": None,
            "best_ipv6": None,
        },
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

    for _region, ecs in _DOH_ECS_REGIONS:
        for qtype, qnum, bucket in (("A", 1, unique_v4), ("AAAA", 28, unique_v6)):
            params: dict[str, str] = {"name": domain, "type": qtype}
            if ecs:
                params["edns_client_subnet"] = ecs
            url = "https://223.5.5.5/resolve?" + urllib.parse.urlencode(params)
            _add(bucket, _query_doh_ips(url, qnum))

    # DNSPod AAAA JSON for Akamai IPv6 edge discovery (probe-only)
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


def _load_proxy_clusters(clash_verge_dir: str = "") -> dict[str, tuple[str, int]]:
    """Map proxy name -> (server, port) in memory from clash-verge.yaml for cluster diversity."""
    verge_dir = Path(clash_verge_dir).expanduser() if clash_verge_dir else DEFAULT_CLASH_VERGE_DIR
    cv_path = verge_dir / "clash-verge.yaml"
    if not cv_path.exists():
        return {}
    try:
        raw = yaml.safe_load(cv_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return {}
    clusters: dict[str, tuple[str, int]] = {}
    for proxy in raw.get("proxies") or []:
        if not isinstance(proxy, dict):
            continue
        name = proxy.get("name")
        server = proxy.get("server")
        if not isinstance(name, str) or not isinstance(server, str):
            continue
        try:
            port = int(proxy.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        clusters[name] = (server.strip().lower(), port)
    return clusters


def _select_top_leaf_nodes(
    client: MihomoClient,
    limit: int = 6,
    clash_verge_dir: str = "",
) -> tuple[str | None, list[tuple[str, int]]]:
    """Screen all leaf nodes concurrently and return cluster-diverse fastest nodes."""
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
        workers = min(16, len(leaf_names))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = {
                pool.submit(
                    client.test_proxy_delay,
                    n,
                    "https://www.gstatic.com/generate_204",
                    2500,
                ): n
                for n in leaf_names
            }
            for fut in as_completed(futs):
                node_name = futs[fut]
                try:
                    delay = fut.result()
                except MihomoError:
                    delay = None
                if isinstance(delay, int) and delay > 0:
                    scored.append((node_name, delay))

    scored.sort(key=lambda pair: pair[1])
    if limit <= 0:
        return orig_now, []

    clusters = _load_proxy_clusters(clash_verge_dir)
    selected: list[tuple[str, int]] = []
    seen_clusters: set[tuple[str, int]] = set()
    picked_names: set[str] = set()

    # Pass 1: one fastest node per distinct (server, port) physical cluster
    for name, delay in scored:
        if len(selected) >= limit:
            break
        key = clusters.get(name)
        if key is not None:
            if key in seen_clusters:
                continue
            seen_clusters.add(key)
        selected.append((name, delay))
        picked_names.add(name)

    # Pass 2: fill remaining slots if fewer distinct clusters responded
    if len(selected) < limit:
        for name, delay in scored:
            if len(selected) >= limit:
                break
            if name not in picked_names:
                selected.append((name, delay))
                picked_names.add(name)

    return orig_now, selected


def _make_strategy_cfg(
    base_cfg: AppConfig,
    mode: str,
    cdn_hosts: dict[str, str],
    tun_stack: str = "",
    anytls_disable_reuse: bool = True,
) -> AppConfig:
    data = base_cfg.to_dict()
    data["mode"] = mode
    data["tcp_concurrent"] = True
    data["cdn_doh_policy"] = True
    data["cdn_hosts"] = dict(cdn_hosts)
    if "tun_stack" in data:
        data["tun_stack"] = _normalize_tun_stack(tun_stack) or "mixed"
    if "anytls_disable_reuse" in data:
        data["anytls_disable_reuse"] = bool(anytls_disable_reuse)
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


def _evaluate_candidate(
    cand: dict[str, Any],
    base_cfg: AppConfig,
    client: MihomoClient,
    orig_xbox_now: str | None,
    sample_seconds: int,
    warmup_seconds: int,
    stop_event: threading.Event | None,
    do_apply: Callable[[AppConfig, MihomoClient], dict[str, Any]],
    do_flush: Callable[..., int],
    sleep_fn: Callable[[float], None],
    on_tick: Callable[[float, int], None],
    verify_tun: bool = False,
) -> tuple[dict[str, Any] | None, bool]:
    """Run warmup + sample loop for a single candidate strategy."""
    cand_cfg = _make_strategy_cfg(
        base_cfg,
        cand["mode"],
        cand["cdn_hosts"],
        tun_stack=cand["tun_stack"],
        anytls_disable_reuse=cand["anytls_disable_reuse"],
    )
    do_apply(cand_cfg, client)

    if verify_tun:
        try:
            live_cfg = client.get_configs()
            tun = live_cfg.get("tun") if isinstance(live_cfg.get("tun"), dict) else {}
            if not tun.get("enable", False):
                return None, False
        except MihomoError:
            pass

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
        return None, True

    baseline_conns = _sample_xbox_conns(client, cand_cfg)
    prev_map: dict[str, int] = {
        str(c["id"]): max(0, int(c.get("download") or 0))
        for c in baseline_conns
        if c.get("id")
    }
    all_seen_conns: list[dict[str, Any]] = list(baseline_conns)
    total_bytes = 0
    peak_MBps = 0.0
    max_active = len(baseline_conns)
    samples_mbps: list[float] = []

    for s_idx in range(sample_seconds):
        if _sleep_interruptible(1.0, stop_event, sleep_fn):
            return None, True
        curr_conns = _sample_xbox_conns(client, cand_cfg)
        delta_b, prev_map = compute_per_conn_delta(prev_map, curr_conns)
        total_bytes += delta_b
        all_seen_conns.extend(curr_conns)
        if len(curr_conns) > max_active:
            max_active = len(curr_conns)

        sample_MBps = delta_b / (1024.0 * 1024.0)
        samples_mbps.append(round(sample_MBps * 8.0, 2))
        if sample_MBps > peak_MBps:
            peak_MBps = sample_MBps

        on_tick(sample_MBps, s_idx + 1)

    avg_MBps = (total_bytes / (1024.0 * 1024.0)) / float(sample_seconds)
    avg_mbps = avg_MBps * 8.0
    downloaded_MB = total_bytes / (1024.0 * 1024.0)
    p50_mbps = round(float(statistics.median(samples_mbps)), 2) if samples_mbps else 0.0
    min_mbps = round(float(min(samples_mbps)), 2) if samples_mbps else 0.0

    entry = {
        "id": cand["id"],
        "label": cand["label"],
        "mode": cand["mode"],
        "round": cand.get("round", 1),
        "tun_stack": cand["tun_stack"],
        "anytls_disable_reuse": cand["anytls_disable_reuse"],
        "avg_MBps": round(avg_MBps, 3),
        "avg_mbps": round(avg_mbps, 2),
        "peak_MBps": round(peak_MBps, 3),
        "p50_mbps": p50_mbps,
        "min_mbps": min_mbps,
        "samples_mbps": samples_mbps,
        "downloaded_MB": round(downloaded_MB, 3),
        "active_conns": max_active,
        "remote_destinations": _format_remote_dests(all_seen_conns),
        "cdn_hosts": cand["cdn_hosts"],
        "proxy_node": cand["proxy_node"],
    }
    return entry, False


def run_benchmark(
    cfg: AppConfig,
    client: MihomoClient,
    cfg_path: Path = LOCAL_CONFIG_PATH,
    sample_seconds: int = 8,
    warmup_seconds: int = 2,
    top_nodes_limit: int = 5,
    tune_tun_stack: bool = True,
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
    """Run 2-stage cluster-diverse tournament + TUN stack A/B self-tuning."""
    eff_state_path = state_path or BENCHMARK_STATE_PATH
    do_probe = probe_fn or probe_cdn_edges
    do_apply = apply_fn or apply_clash_integration
    do_flush = flush_fn or flush_xbox_cdn_connections
    do_save_cfg = save_cfg_fn or save_config

    sample_seconds = max(1, int(sample_seconds))
    warmup_seconds = max(0, int(warmup_seconds))
    top_nodes_limit = max(1, int(top_nodes_limit))

    base_stack = _normalize_tun_stack(getattr(cfg, "tun_stack", "")) or "mixed"
    base_disable_reuse = bool(getattr(cfg, "anytls_disable_reuse", True))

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
        state["progress_pct"] = 12
        state["phase"] = "probing_proxies"
        _publish()

        if stop_event is not None and stop_event.is_set():
            state["running"] = False
            state["phase"] = "stopped"
            state["finished_at"] = _utc_now_iso()
            _publish()
            return state

        # Step 2: Screen all leaf proxies concurrently and pick cluster-diverse fastest nodes
        orig_xbox_now, top_nodes = _select_top_leaf_nodes(
            client,
            limit=top_nodes_limit,
            clash_verge_dir=cfg.clash_verge_dir,
        )

        # Step 3: Build Round-1 qualification candidates
        r1_candidates: list[dict[str, Any]] = []
        best_v6 = edges.get("best_ipv6")
        if isinstance(best_v6, dict) and best_v6.get("ip"):
            r1_candidates.append(
                {
                    "id": "smart_pin_v6",
                    "label": f"智能分流 · 锁定 IPv6 ({best_v6['ip']})",
                    "mode": "smart",
                    "round": 1,
                    "tun_stack": base_stack,
                    "anytls_disable_reuse": base_disable_reuse,
                    "cdn_hosts": {h: str(best_v6["ip"]) for h in XBOX_PINNABLE_CDN_HOSTS},
                    "proxy_node": None,
                }
            )
        else:
            r1_candidates.append(
                {
                    "id": "smart_alidns",
                    "label": "智能分流 · AliDNS 直连",
                    "mode": "smart",
                    "round": 1,
                    "tun_stack": base_stack,
                    "anytls_disable_reuse": base_disable_reuse,
                    "cdn_hosts": {},
                    "proxy_node": None,
                }
            )

        for idx, (node_name, delay_ms) in enumerate(top_nodes, start=1):
            r1_candidates.append(
                {
                    "id": f"global_node_{idx}",
                    "label": f"全局代理 · {node_name} ({delay_ms}ms)",
                    "mode": "global",
                    "round": 1,
                    "tun_stack": base_stack,
                    "anytls_disable_reuse": base_disable_reuse,
                    "cdn_hosts": {},
                    "proxy_node": node_name,
                }
            )

        alt_stacks = [s for s in _STACK_CANDIDATES if s != base_stack] if tune_tun_stack else []
        est_total = max(1, len(r1_candidates) + len(alt_stacks))
        results: list[dict[str, Any]] = []
        stopped = False
        done_steps = 0

        # Round 1: Qualification
        for cand in r1_candidates:
            if stop_event is not None and stop_event.is_set():
                stopped = True
                break
            base_pct = 15 + int((done_steps / est_total) * 78)
            span_pct = max(1, int(78 / est_total))
            state["phase"] = "benchmarking_round1"
            state["current_strategy"] = cand["id"]
            state["progress_pct"] = base_pct
            state["live_MBps"] = 0.0
            _publish()

            def _tick(mbps_val: float, s_done: int, _bp=base_pct, _sp=span_pct) -> None:
                state["live_MBps"] = round(mbps_val, 3)
                state["progress_pct"] = min(93, _bp + int((s_done / sample_seconds) * _sp))
                _publish()

            entry, stopped = _evaluate_candidate(
                cand, cfg, client, orig_xbox_now,
                sample_seconds, warmup_seconds, stop_event,
                do_apply, do_flush, sleep_fn, _tick, verify_tun=False,
            )
            if stopped:
                break
            if entry is not None:
                results.append(entry)
                state["results"] = list(results)
                _publish()
            done_steps += 1

        # Round 2: Self-Iteration TUN stack A/B on Round-1 winner
        r1_max = max((r["avg_MBps"] for r in results), default=0.0)
        xbox_idle = r1_max < 0.02
        if not stopped and tune_tun_stack and not xbox_idle and results:
            r1_winner = max(results, key=lambda r: (r["avg_MBps"], r["p50_mbps"], r["peak_MBps"]))
            for alt_stack in alt_stacks:
                if stop_event is not None and stop_event.is_set():
                    stopped = True
                    break
                cand2 = {
                    "id": f"{r1_winner['id']}_stack_{alt_stack}",
                    "label": f"{r1_winner['label']} [{alt_stack}]",
                    "mode": r1_winner["mode"],
                    "round": 2,
                    "tun_stack": alt_stack,
                    "anytls_disable_reuse": r1_winner["anytls_disable_reuse"],
                    "cdn_hosts": dict(r1_winner["cdn_hosts"]),
                    "proxy_node": r1_winner["proxy_node"],
                }
                base_pct = 15 + int((done_steps / est_total) * 78)
                span_pct = max(1, int(78 / est_total))
                state["phase"] = "benchmarking_round2_stack"
                state["current_strategy"] = cand2["id"]
                state["progress_pct"] = base_pct
                state["live_MBps"] = 0.0
                _publish()

                def _tick2(mbps_val: float, s_done: int, _bp=base_pct, _sp=span_pct) -> None:
                    state["live_MBps"] = round(mbps_val, 3)
                    state["progress_pct"] = min(93, _bp + int((s_done / sample_seconds) * _sp))
                    _publish()

                entry2, stopped = _evaluate_candidate(
                    cand2, cfg, client, orig_xbox_now,
                    sample_seconds, warmup_seconds, stop_event,
                    do_apply, do_flush, sleep_fn, _tick2, verify_tun=True,
                )
                if stopped:
                    break
                if entry2 is not None:
                    results.append(entry2)
                    state["results"] = list(results)
                    _publish()
                done_steps += 1

        if stopped:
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

        # Final winner selection
        max_avg = max((r["avg_MBps"] for r in results), default=0.0)
        xbox_idle = max_avg < 0.02
        state["xbox_idle"] = xbox_idle

        if xbox_idle:
            best_v6_ok = isinstance(best_v6, dict) and best_v6.get("ok")
            target_id = "smart_pin_v6" if best_v6_ok else "smart_alidns"
            winner = next((r for r in results if r["id"] == target_id), results[0])
        else:
            winner = max(results, key=lambda r: (r["avg_MBps"], r["p50_mbps"], r["peak_MBps"]))

        state["phase"] = "applying_winner"
        state["current_strategy"] = winner["id"]
        state["winner"] = winner
        state["progress_pct"] = 96
        _publish()

        winner_cfg = _make_strategy_cfg(
            cfg,
            winner["mode"],
            winner["cdn_hosts"],
            tun_stack=winner["tun_stack"],
            anytls_disable_reuse=winner["anytls_disable_reuse"],
        )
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
