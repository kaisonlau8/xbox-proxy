const CHART_SAMPLES = 60;
const POLL_INTERVAL_MS = 2000;

const state = {
  status: null,
  proxies: { group: "Xbox", now: "", all: [] },
  connections: {
    scope: "xbox",
    upBps: 0,
    downBps: 0,
    uploadTotal: 0,
    downloadTotal: 0,
    ipv4Count: 0,
    ipv6Count: 0,
    connections: [],
  },
  allConnections: null,
  rules: [],
  benchmark: null,
  scope: "xbox",
  ipFilter: "all",
  search: "",
  activeTab: "connections",
  historyDown: new Array(CHART_SAMPLES).fill(0),
  historyUp: new Array(CHART_SAMPLES).fill(0),
  configDirty: false,
  formSeeded: false,
  sseConnected: false,
  pollTimer: null,
  toastTimer: null,
  eventSource: null,
  delayTesting: false,
};

const $ = (id) => document.getElementById(id);

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

function fmtBps(bps) {
  const n = Number(bps) || 0;
  if (n < 1024) return `${Math.round(n)} B/s`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB/s`;
  return `${(n / 1024 ** 2).toFixed(2)} MB/s`;
}

function fmtTime(iso) {
  if (!iso) return "--";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  if (d.getFullYear() < 2000) return "--";
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}

function shortText(str, max = 20) {
  const s = String(str || "");
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function showToast(message, kind = "info") {
  const el = $("toast");
  el.textContent = message;
  el.dataset.kind = kind;
  el.hidden = false;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 3600);
}

async function apiFetch(url, options = {}) {
  const opts = {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  };
  const resp = await fetch(url, opts);
  const text = await resp.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { ok: false, error: text || `HTTP ${resp.status}` };
  }
  if (!resp.ok) {
    const err = new Error(data.error || data.stderr || `请求失败 (${resp.status})`);
    err.data = data;
    err.status = resp.status;
    throw err;
  }
  return data;
}

async function copyText(text, label = "内容") {
  if (!text || text === "--") {
    showToast(`${label}为空，暂无可复制内容`, "err");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(`已复制${label}`, "ok");
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(`已复制${label}`, "ok");
    } catch {
      showToast("复制失败，请手动选中复制", "err");
    }
    ta.remove();
  }
}

function setPill(id, stateName, text) {
  const el = $(id);
  if (!el) return;
  el.dataset.state = stateName;
  const label = el.querySelector(".pill-text");
  if (label && text) label.textContent = text;
}

function setLinkState(id, cls, marker) {
  const el = $(id);
  if (!el) return;
  el.setAttribute("class", cls ? `topo-link ${cls}` : "topo-link");
  el.setAttribute("marker-end", `url(#${marker})`);
}

function setNodeState(id, cls) {
  const el = $(id);
  if (!el) return;
  el.setAttribute("class", cls ? `topo-node ${cls}` : "topo-node");
}

function updateThroughputHistory(downBps, upBps) {
  state.historyDown.push(Math.max(0, Number(downBps) || 0));
  state.historyUp.push(Math.max(0, Number(upBps) || 0));
  if (state.historyDown.length > CHART_SAMPLES) state.historyDown.shift();
  if (state.historyUp.length > CHART_SAMPLES) state.historyUp.shift();
}

function renderChart() {
  const maxVal = Math.max(
    64 * 1024,
    ...state.historyDown,
    ...state.historyUp
  );
  $("chart-max-label").textContent = `峰值 ${fmtBps(maxVal)}`;

  const width = 360;
  const height = 98;
  const step = width / (CHART_SAMPLES - 1);

  const toPoints = (arr) =>
    arr.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (height - (Math.min(v, maxVal) / maxVal) * (height - 8) - 2).toFixed(1);
      return `${x},${y}`;
    });

  const downPts = toPoints(state.historyDown);
  const upPts = toPoints(state.historyUp);

  $("chart-down-line").setAttribute("d", `M ${downPts.join(" L ")}`);
  $("chart-down-area").setAttribute(
    "d",
    `M 0,${height} L ${downPts.join(" L ")} L ${width},${height} Z`
  );
  $("chart-up-line").setAttribute("d", `M ${upPts.join(" L ")}`);
}

function renderStatus() {
  const st = state.status;
  if (!st) return;

  const cfg = st.config || {};
  const net = st.network || {};
  const ra = st.ra_daemon || {};
  const clash = st.clash || {};
  const cmds = st.commands || {};

  // Top status pills
  if (clash.connected && clash.tun_enabled) {
    setPill("pill-mihomo", "ok", `Mihomo ${clash.tun_device || "TUN"}`);
  } else if (clash.connected) {
    setPill("pill-mihomo", "warn", "Mihomo (TUN 未开)");
  } else {
    setPill("pill-mihomo", "err", "Mihomo 未连接");
  }

  if (net.ipv4_forwarding && !net.ipv4_redirect) {
    setPill("pill-v4", "ok", "IPv4 转发");
  } else if (net.ipv4_forwarding) {
    setPill("pill-v4", "warn", "IPv4 (redirect=1)");
  } else {
    setPill("pill-v4", "idle", "IPv4 未转发");
  }

  const ulaRouteOk = net.ula_alias_active && net.ula_route_active !== false;
  if (ra.running && ulaRouteOk && !ra.error && net.xbox_ndp_present) {
    setPill("pill-v6", "ok", "IPv6 单播 RA");
  } else if (ra.running || net.ula_alias_active) {
    const reason = !net.ula_alias_active
      ? "RA 运行中 (缺 ULA)"
      : net.ula_route_active === false
      ? "ULA 路由异常 (回环 TUN)"
      : ra.error
      ? "RA 运行中 (NDP 失联)"
      : !ra.running
      ? "ULA 已添加 (RA 未启)"
      : "RA 运行中 (等待 Xbox NDP)";
    setPill("pill-v6", "warn", reason);
  } else {
    setPill("pill-v6", "idle", "IPv6 RA 未运行");
  }

  // Mode segmented toggle
  const mode = st.mode || cfg.mode || "global";
  $("mode-global").setAttribute("aria-pressed", String(mode === "global"));
  $("mode-turbo").setAttribute("aria-pressed", String(mode === "turbo"));
  $("mode-smart").setAttribute("aria-pressed", String(mode === "smart"));
  const modeLabels = {
    global: "global (100%)",
    turbo: "turbo (聚合)",
    smart: "smart (分流)",
  };
  $("meta-mode").textContent = modeLabels[mode] || mode;

  // Banners
  $("banner-fast-eth").hidden = !net.is_fast_ethernet_bottleneck;
  if (cmds.gateway_up) $("sudo-cmd-up").textContent = cmds.gateway_up;
  if (cmds.gateway_down) $("sudo-cmd-down").textContent = cmds.gateway_down;

  // Topology SVG nodes
  const xboxReady = Boolean(net.xbox_arp_present);
  const v6Ready = Boolean(net.xbox_ndp_present);
  const guaCount = Array.isArray(cfg.xbox_guas) ? cfg.xbox_guas.length : 0;

  setNodeState("node-xbox", xboxReady ? "active" : "");
  $("topo-xbox-ip").textContent = cfg.xbox_ip || "--";
  $("topo-xbox-mac").textContent = `MAC: ${cfg.xbox_mac || "未探测"}`;
  $("topo-xbox-v6").textContent = `ULA + ${guaCount} 个 GUA`;
  $("topo-xbox-arp").textContent = `ARP:${xboxReady ? "在线" : "离线"} NDP:${v6Ready ? "已获" : "等待"}`;

  const macReady = Boolean(net.ipv4_forwarding && ra.running);
  const macPartial = Boolean(net.ipv4_forwarding || ra.running);
  setNodeState("node-mac", macReady ? "active" : macPartial ? "warn" : "");
  $("topo-mac-ip").textContent = cfg.mac_ip || "--";
  $("topo-mac-iface").textContent = `NIC: ${cfg.iface || "en0"} ${net.is_fast_ethernet_bottleneck ? "(100M)" : ""}`.trim();
  $("topo-mac-fwd").textContent = `v4:${net.ipv4_forwarding ? "开" : "关"} v6:${net.ipv6_forwarding ? "开" : "关"}`;
  $("topo-mac-ra").textContent = ra.running ? `RA: 运行 (${ra.packets_sent || 0})` : "RA: 未运行";

  const mihomoReady = Boolean(clash.connected && clash.tun_enabled && clash.xbox_rules_installed);
  setNodeState("node-mihomo", mihomoReady ? "active" : clash.connected ? "warn" : "");
  $("topo-mihomo-ver").textContent = clash.version ? `v${clash.version.replace(/^v/i, "")}` : "未连接";
  $("topo-mihomo-stack").textContent = `栈: ${clash.tun_stack || "--"}`;
  $("topo-mihomo-dns").textContent = `DNS: ${(clash.dns_hijack || []).length > 0 ? "劫持就绪" : "未开启"}`;
  $("topo-mihomo-rules").textContent = `Xbox 规则: ${clash.xbox_rules_installed ? `${clash.xbox_rules_count || 0} 条` : "未同步"}`;
  $("topo-tun-label").textContent = clash.tun_device || "utun";

  const selectedName = clash.xbox_group_now || state.proxies.now || "";
  const selectedObj = (state.proxies.all || []).find((p) => p.name === selectedName);
  const totalConns = (state.connections.ipv4Count || 0) + (state.connections.ipv6Count || 0);
  setNodeState("node-egress", selectedName ? "active" : "");
  $("topo-node-name").textContent = shortText(selectedName || "未选择", 16);
  $("topo-node-type").textContent = `类型: ${selectedObj ? selectedObj.type : "--"}`;
  $("topo-node-delay").textContent = `延迟: ${selectedObj && selectedObj.delay ? `${selectedObj.delay} ms` : "--"}`;
  $("topo-node-conns").textContent = `活跃连接: ${totalConns}`;

  // Topology connectors
  const v4Active = Boolean(net.ipv4_forwarding && xboxReady);
  const v6Active = Boolean(ra.running && v6Ready);
  setLinkState("link-v4", v4Active ? "active-v4" : "", v4Active ? "arrow-v4" : "arrow-muted");
  setLinkState("link-v6", v6Active ? "active-v6" : "", v6Active ? "arrow-v6" : "arrow-muted");
  setLinkState("link-tun", clash.connected && clash.tun_enabled ? "active-ok" : "", clash.connected && clash.tun_enabled ? "arrow-ok" : "arrow-muted");
  setLinkState("link-egress", mihomoReady && selectedName ? "active-ok" : "", mihomoReady && selectedName ? "arrow-ok" : "arrow-muted");

  $("stat-ra-sent").textContent = String(ra.packets_sent || 0);

  // Xbox manual config card
  const dnsList = Array.isArray(cfg.dns_v4) ? cfg.dns_v4 : [];
  $("copy-xbox-ip").textContent = cfg.xbox_ip || "--";
  $("copy-xbox-mask").textContent = cfg.mac_netmask || "--";
  $("copy-xbox-gw").textContent = cfg.mac_ip || "--";
  $("copy-xbox-dns1").textContent = dnsList[0] || "223.5.5.5";
  $("copy-xbox-dns2").textContent = dnsList[1] || "119.29.29.29";

  // Script persist note
  $("script-persist-note").textContent = clash.script_persisted
    ? "Clash Verge Script.js 持久化已就绪，重启 Clash Verge 仍保留 Xbox 规则。"
    : "尚未检测到持久化标记，点击顶部「同步 Clash 规则」即可写入 Script.js 与热加载。";

  // Preflight checklist
  const checks = [
    {
      label: "Mihomo 控制接口已连接",
      state: clash.connected ? "ok" : "err",
      detail: clash.controller || "未检测到 socket/HTTP",
    },
    {
      label: "Mihomo TUN 模式已开启",
      state: clash.tun_enabled ? "ok" : "err",
      detail: clash.tun_enabled ? `${clash.tun_device || "utun"} (${clash.tun_stack || "--"})` : "请在 Clash Verge 开启 TUN",
    },
    {
      label: "Xbox 策略组与双栈规则已加载",
      state: clash.xbox_rules_installed ? "ok" : "warn",
      detail: clash.xbox_rules_installed ? `${clash.xbox_rules_count || 0} 条规则生效` : "点击「同步 Clash 规则」",
    },
    {
      label: "SNI 域名嗅探 (防 DNS 污染)",
      state: clash.sniffing ? "ok" : "warn",
      detail: clash.sniffing ? "已开启 (parse-pure-ip / override)" : "未开启，点击「同步 Clash 规则」",
    },
    {
      label: "TCP 并发竞速 (tcp-concurrent)",
      state: clash.tcp_concurrent ? "ok" : "warn",
      detail: clash.tcp_concurrent ? "已开启多 IP 竞速" : "未开启，点击「同步 Clash 规则」",
    },
    {
      label: "IPv4 转发开启 / ICMP Redirect 关闭",
      state: net.ipv4_forwarding && !net.ipv4_redirect ? "ok" : net.ipv4_forwarding ? "warn" : "err",
      detail: `forwarding=${net.ipv4_forwarding ? 1 : 0}, redirect=${net.ipv4_redirect ? 1 : 0}`,
    },
    {
      label: "IPv6 转发开启 / Redirect 关闭",
      state: net.ipv6_forwarding && !net.ipv6_redirect ? "ok" : net.ipv6_forwarding ? "warn" : "err",
      detail: `forwarding=${net.ipv6_forwarding ? 1 : 0}, redirect=${net.ipv6_redirect ? 1 : 0}`,
    },
    {
      label: "专属 ULA 网关别名与直连路由",
      state: net.ula_alias_active && net.ula_route_active !== false ? "ok" : "warn",
      detail: !net.ula_alias_active
        ? "启动双栈网关后自动添加"
        : net.ula_route_active === false
        ? `${cfg.ula_gw || ""} (警告: ${cfg.ula_prefix || "ULA"} 未直连 ${cfg.iface || "en0"})`
        : `${cfg.ula_gw || ""} -> ${cfg.iface || "en0"}`,
    },
    {
      label: "单播 RA 守护进程运行中",
      state: ra.running && !ra.error ? "ok" : "warn",
      detail: ra.running
        ? ra.error
          ? `PID ${ra.pid} · ${ra.error}`
          : `PID ${ra.pid} · 已发 ${ra.packets_sent || 0} 包`
        : ra.error || "未启动",
    },
    {
      label: "Xbox 在线探测 (ARP / NDP)",
      state: xboxReady && v6Ready ? "ok" : xboxReady ? "warn" : "err",
      detail: `ARP:${xboxReady ? "就绪" : "缺失"} · NDP fe80:${v6Ready ? "就绪" : "未见"}`,
    },
    {
      label: "物理网卡链路速率",
      state: net.is_fast_ethernet_bottleneck ? "warn" : "ok",
      detail: net.iface_media || cfg.iface || "--",
    },
  ];

  $("preflight-list").innerHTML = checks
    .map(
      (c) => `
      <li class="check-item" data-state="${esc(c.state)}">
        <span class="check-label"><span class="check-dot" aria-hidden="true"></span>${esc(c.label)}</span>
        <span class="check-detail mono">${esc(c.detail)}</span>
      </li>`
    )
    .join("");

  if (!state.formSeeded && !state.configDirty) {
    seedConfigForm(cfg);
    state.formSeeded = true;
  }
}

function seedConfigForm(cfg) {
  $("cfg-iface").value = cfg.iface || "";
  $("cfg-mac-ip").value = cfg.mac_ip || "";
  $("cfg-netmask").value = cfg.mac_netmask || "255.255.255.0";
  $("cfg-router-ip").value = cfg.router_ip || "";
  $("cfg-xbox-ip").value = cfg.xbox_ip || "";
  $("cfg-xbox-mac").value = cfg.xbox_mac || "";
  $("cfg-xbox-ll6").value = cfg.xbox_ll6 || "";
  $("cfg-xbox-guas").value = Array.isArray(cfg.xbox_guas) ? cfg.xbox_guas.join(", ") : "";
  $("cfg-ula-prefix").value = cfg.ula_prefix || "fd58:626f:7836::/64";
  $("cfg-ula-gw").value = cfg.ula_gw || "fd58:626f:7836::1";
  $("cfg-dns-v4").value = Array.isArray(cfg.dns_v4) ? cfg.dns_v4.join(", ") : "223.5.5.5, 119.29.29.29";
  $("cfg-dns-v6").value = cfg.dns_v6 || "2400:3200::1";
  $("cfg-pf-nat").checked = cfg.enable_pf_nat !== false;
  $("cfg-enable-sniffer").checked = cfg.enable_sniffer !== false;
  $("cfg-block-quic").checked = cfg.block_quic !== false;
  $("cfg-tcp-concurrent").checked = cfg.tcp_concurrent !== false;
  $("cfg-anytls-disable-reuse").checked = cfg.anytls_disable_reuse !== false;
  $("cfg-tun-stack").value = cfg.tun_stack || "mixed";
  $("cfg-turbo-max-nodes").value = cfg.turbo_max_nodes ?? 10;
}

function renderProxies() {
  const { now, all } = state.proxies;
  $("proxy-group-current").textContent = `当前: ${now || "--"}`;

  const container = $("proxy-list");
  if (!Array.isArray(all) || all.length === 0) {
    container.innerHTML = `<div class="empty-inline">暂未获取到 <code>Xbox</code> 策略组节点。请确认 Mihomo 已运行并点击「同步 Clash 规则」。</div>`;
    return;
  }

  container.innerHTML = all
    .map((p) => {
      const active = p.name === now;
      const delayNum = Number(p.delay);
      let delayTag = `<span class="tag mono">--</span>`;
      if (delayNum > 0) {
        const cls = delayNum < 150 ? "tag-delay-good" : delayNum < 320 ? "tag-delay-mid" : "tag-delay-bad";
        delayTag = `<span class="tag mono ${cls}">${delayNum} ms</span>`;
      } else if (p.delay === 0) {
        delayTag = `<span class="tag mono tag-delay-bad">超时</span>`;
      }
      const udpTag = p.udp
        ? `<span class="tag tag-udp-on">UDP</span>`
        : `<span class="tag">无 UDP</span>`;
      return `
        <button type="button" class="node-item" role="radio" aria-checked="${active}" data-node="${esc(p.name)}">
          <div class="node-top">
            <span class="node-name" title="${esc(p.name)}">${esc(p.name)}</span>
            <svg class="node-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>
          </div>
          <div class="node-meta">
            <span class="tag">${esc(p.type || "proxy")}</span>
            ${udpTag}
            ${delayTag}
          </div>
        </button>`;
    })
    .join("");
}

function renderConnections() {
  const xboxPayload = state.connections || {};
  $("stat-down-bps").textContent = fmtBps(xboxPayload.downBps);
  $("stat-up-bps").textContent = fmtBps(xboxPayload.upBps);
  $("stat-v4-count").textContent = String(xboxPayload.ipv4Count || 0);
  $("stat-v6-count").textContent = String(xboxPayload.ipv6Count || 0);
  $("stat-down-total").textContent = fmtBytes(xboxPayload.downloadTotal);
  $("stat-up-total").textContent = fmtBytes(xboxPayload.uploadTotal);

  const activeData =
    state.scope === "all" && state.allConnections ? state.allConnections : xboxPayload;
  const rows = Array.isArray(activeData.connections) ? activeData.connections : [];
  $("count-tab-conns").textContent = String(rows.length);

  const q = state.search.trim().toLowerCase();
  const filtered = rows.filter((c) => {
    if (state.ipFilter !== "all" && String(c.ipVersion || "") !== state.ipFilter) {
      return false;
    }
    if (!q) return true;
    const meta = c.metadata || {};
    const hay = [
      meta.host,
      meta.destinationIP,
      meta.sourceIP,
      c.rule,
      c.rulePayload,
      Array.isArray(c.chains) ? c.chains.join(" ") : "",
      meta.network,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });

  const tbody = $("conn-tbody");
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${
      rows.length === 0
        ? "暂无匹配的活跃连接。启动 Xbox 或运行「测试网络连接」后，流量会实时出现在这里。"
        : "当前过滤条件下没有连接，请清空搜索词或切换 IPv4/IPv6 过滤。"
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .slice(0, 200)
    .map((c) => {
      const meta = c.metadata || {};
      const ver = Number(c.ipVersion) === 6 ? 6 : 4;
      const netName = String(meta.network || "tcp").toUpperCase();
      const target = meta.host || meta.destinationIP || "--";
      const targetPort = meta.destinationPort ? `:${meta.destinationPort}` : "";
      const targetSub = meta.host && meta.destinationIP ? meta.destinationIP : "";
      const src = meta.sourceIP || "--";
      const srcPort = meta.sourcePort ? `:${meta.sourcePort}` : "";
      const ruleText = c.rule ? `${c.rule}${c.rulePayload ? ` · ${c.rulePayload}` : ""}` : "--";
      const chain = Array.isArray(c.chains) && c.chains.length > 0 ? c.chains[0] : "--";

      return `
        <tr>
          <td>
            <span class="tag ${ver === 6 ? "tag-v6" : "tag-v4"} mono">IPv${ver}</span>
            <span class="cell-sub mono">${esc(netName)}</span>
          </td>
          <td class="mono">${esc(src)}${esc(srcPort)}</td>
          <td class="cell-target">
            <span class="mono" title="${esc(target + targetPort)}">${esc(target)}${esc(targetPort)}</span>
            ${targetSub ? `<span class="cell-sub mono">${esc(targetSub)}</span>` : ""}
          </td>
          <td><span class="mono" title="${esc(ruleText)}">${esc(shortText(ruleText, 38))}</span></td>
          <td><span class="tag">${esc(chain)}</span></td>
          <td class="num mono">${esc(fmtBytes(c.upload))} / ${esc(fmtBytes(c.download))}</td>
          <td class="actions-col">
            <button type="button" class="btn btn-sm btn-ghost" data-close-conn="${esc(c.id)}" aria-label="断开连接">断开</button>
          </td>
        </tr>`;
    })
    .join("");
}

function renderRules() {
  const list = Array.isArray(state.rules) ? state.rules : [];
  $("count-tab-rules").textContent = String(list.length);

  const tbody = $("rules-tbody");
  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">尚未加载规则数据。点击「同步 Clash 规则」后即可查看 Xbox 双栈规则与实时命中计数。</td></tr>`;
    return;
  }

  tbody.innerHTML = list
    .map(
      (r) => `
      <tr>
        <td class="num mono">${esc(r.index ?? "--")}</td>
        <td><span class="tag mono">${esc(r.type || "--")}</span></td>
        <td class="mono">${esc(r.payload || "--")}</td>
        <td><span class="tag ${r.proxy === "Xbox" ? "tag-udp-on" : ""}">${esc(r.proxy || "--")}</span></td>
        <td class="num mono">${esc(r.hitCount ?? 0)}</td>
        <td class="mono">${esc(fmtTime(r.hitAt))}</td>
      </tr>`
    )
    .join("");
}

function renderBenchmark() {
  const b = state.benchmark || {};
  const running = Boolean(b.running);
  const progress = Number(b.progress) || 0;
  const totalSteps = Number(b.total_steps) || 0;
  const pct = totalSteps > 0 ? Math.min(100, Math.round((progress / totalSteps) * 100)) : running ? 5 : (Array.isArray(b.results) && b.results.length > 0 ? 100 : 0);

  $("btn-bench-start").disabled = running;
  $("btn-bench-stop").disabled = !running;
  $("bench-progress-fill").style.width = `${pct}%`;
  $("bench-progress-bar").setAttribute("aria-valuenow", String(pct));
  $("bench-progress-text").textContent = `${pct}%`;

  const liveSpeed = Number(b.live_MBps) || 0;
  $("bench-live-speed").textContent = `实时 ${liveSpeed.toFixed(2)} MB/s`;

  const phaseText = b.error
    ? `出错：${b.error}`
    : running
      ? `正在运行：${b.phase || "测速中…"}`
      : b.winner
        ? `已完成 · 最佳策略已自动应用`
        : "空闲 · 点击开始对直连 DoH / 边缘固定 / 代理节点做实测对比";
  $("bench-phase-label").textContent = phaseText;
  $("bench-current-strategy").textContent = b.current_strategy
    ? `当前测试策略：${b.current_strategy}`
    : (b.winner && b.winner.label ? `当前生效最佳：${b.winner.label}` : "当前测试策略：--");

  $("bench-idle-banner").hidden = !Boolean(b.xbox_idle);

  const results = Array.isArray(b.results) ? b.results : [];
  $("count-tab-bench").textContent = String(results.length);

  const winnerId = b.winner && (b.winner.id || b.winner.strategy || b.winner.label);
  $("bench-winner-badge").textContent = b.winner && b.winner.label ? `最佳: ${b.winner.label}` : "最佳: --";

  const cdnHosts = (state.status && state.status.config && state.status.config.cdn_hosts) || {};
  const pinnedCount = Object.keys(cdnHosts).length;
  $("bench-cdn-hosts-note").textContent = pinnedCount > 0
    ? `当前已固定 ${pinnedCount} 个 CDN 域名`
    : "当前未固定 CDN Hosts";

  const resTbody = $("bench-results-tbody");
  if (results.length === 0) {
    resTbody.innerHTML = `<tr><td colspan="6" class="empty-cell">尚无测速记录。点击「开始自动测速择优」将自动探测 CDN 边缘并对比多套直连/代理策略。</td></tr>`;
  } else {
    const sorted = [...results].sort((a, z) => (Number(z.avg_MBps) || 0) - (Number(a.avg_MBps) || 0));
    resTbody.innerHTML = sorted
      .map((r) => {
        const isWin = winnerId && (r.id === winnerId || r.label === winnerId);
        const avgMB = Number(r.avg_MBps) || 0;
        const avgMb = Number(r.avg_mbps) || avgMB * 8;
        const peakMB = Number(r.peak_MBps) || 0;
        const dlMB = Number(r.downloaded_MB) || 0;
        const dests = Array.isArray(r.remote_destinations)
          ? r.remote_destinations.slice(0, 3).join(", ")
          : String(r.remote_destinations || "--");
        const modeTag = r.mode === "turbo"
          ? `<span class="tag tag-udp-on">turbo</span>`
          : r.mode === "global"
            ? `<span class="tag tag-v6">global</span>`
            : `<span class="tag tag-v4">smart</span>`;
        const statusTag = isWin
          ? `<span class="tag tag-udp-on">最佳</span>`
          : r.error
            ? `<span class="tag tag-delay-bad">${esc(shortText(r.error, 14))}</span>`
            : `<span class="tag">已测</span>`;
        const p50Mb = Number(r.p50_mbps);
        const minMb = Number(r.min_mbps);
        const stackTag = r.tun_stack
          ? ` <span class="tag mono">${esc(r.tun_stack)}</span>`
          : "";
        const stabilitySub = Number.isFinite(p50Mb) && p50Mb > 0
          ? `<span class="cell-sub mono">P50 ${p50Mb.toFixed(1)} · 最低 ${Number.isFinite(minMb) ? minMb.toFixed(1) : "0.0"} Mbps</span>`
          : "";
        return `
          <tr>
            <td>
              <strong>${esc(r.label || r.id || "--")}</strong>
              <span class="cell-sub">${modeTag}${stackTag}${r.proxy_node ? ` <span class="mono">${esc(shortText(r.proxy_node, 22))}</span>` : ""}</span>
            </td>
            <td class="num mono">${avgMB.toFixed(2)} MB/s · ${avgMb.toFixed(1)} Mbps${stabilitySub}</td>
            <td class="num mono">${peakMB.toFixed(2)} MB/s</td>
            <td class="num mono">${dlMB.toFixed(2)} MB</td>
            <td class="cell-target mono" title="${esc(dests)}">${esc(dests || "--")}</td>
            <td>${statusTag}</td>
          </tr>`;
      })
      .join("");
  }

  const edgesObj = b.edges || {};
  const v4Edges = Array.isArray(edgesObj.ipv4_edges) ? edgesObj.ipv4_edges : [];
  const v6Edges = Array.isArray(edgesObj.ipv6_edges) ? edgesObj.ipv6_edges : [];
  const allEdges = [
    ...v4Edges.map((e) => ({ ...e, _ver: 4 })),
    ...v6Edges.map((e) => ({ ...e, _ver: 6 })),
  ];
  const bestV4Ip = edgesObj.best_ipv4 && edgesObj.best_ipv4.ip;
  const bestV6Ip = edgesObj.best_ipv6 && edgesObj.best_ipv6.ip;

  const edgesTbody = $("bench-edges-tbody");
  if (allEdges.length === 0) {
    edgesTbody.innerHTML = `<tr><td colspan="5" class="empty-cell">尚未执行边缘探测。测速时会自动通过 AliDNS / DNSPod 解析并测速各 CDN 边缘 IP。</td></tr>`;
  } else {
    edgesTbody.innerHTML = allEdges
      .map((e) => {
        const ver = Number(e.ip_version || e.ipVersion || e._ver) === 6 ? 6 : 4;
        const tcpMs = Number(e.connect_ms ?? e.tcp_ms);
        const ttfbMs = Number(e.ttfb_ms);
        const ok = e.ok !== false && Number.isFinite(ttfbMs) && ttfbMs > 0 && Number(e.http_code || 200) > 0;
        const isBest = (ver === 4 && e.ip === bestV4Ip) || (ver === 6 && e.ip === bestV6Ip);
        const statusBadge = isBest
          ? `<span class="tag tag-udp-on">首选 (${esc(e.http_code || "OK")})</span>`
          : ok
            ? `<span class="tag tag-delay-good">可用 (${esc(e.http_code || "OK")})</span>`
            : `<span class="tag tag-delay-bad">${esc(e.error || "超时")}</span>`;
        return `
          <tr>
            <td class="mono">${esc(e.ip || "--")}</td>
            <td><span class="tag ${ver === 6 ? "tag-v6" : "tag-v4"} mono">IPv${ver}</span></td>
            <td class="num mono">${Number.isFinite(tcpMs) && tcpMs > 0 ? `${Math.round(tcpMs)} ms` : "--"}</td>
            <td class="num mono">${Number.isFinite(ttfbMs) && ttfbMs > 0 ? `${Math.round(ttfbMs)} ms` : "--"}</td>
            <td>${statusBadge}</td>
          </tr>`;
      })
      .join("");
  }
}

function applyTickPayload(payload) {
  if (payload.status) {
    state.status = payload.status;
    if (payload.status.clash && payload.status.clash.xbox_group_now) {
      state.proxies.now = payload.status.clash.xbox_group_now;
    }
    renderStatus();
  }
  if (payload.connections) {
    state.connections = payload.connections;
    updateThroughputHistory(payload.connections.downBps, payload.connections.upBps);
    renderChart();
    renderConnections();
  }
  if (payload.rules) {
    state.rules = Array.isArray(payload.rules) ? payload.rules : payload.rules.rules || [];
    renderRules();
  }
  if (payload.benchmark) {
    state.benchmark = payload.benchmark;
    renderBenchmark();
  }
}

async function fetchInitial() {
  try {
    const [statusRes, proxiesRes, connsRes, rulesRes, benchRes] = await Promise.all([
      apiFetch("/api/status"),
      apiFetch("/api/proxies").catch(() => ({ group: "Xbox", now: "", all: [] })),
      apiFetch("/api/connections?scope=xbox").catch(() => state.connections),
      apiFetch("/api/rules").catch(() => ({ rules: [] })),
      apiFetch("/api/benchmark/status").catch(() => null),
    ]);
    state.status = statusRes;
    state.proxies = {
      group: proxiesRes.group || "Xbox",
      now: proxiesRes.now || "",
      all: proxiesRes.all || [],
    };
    state.connections = connsRes;
    state.rules = Array.isArray(rulesRes) ? rulesRes : rulesRes.rules || [];
    state.benchmark = benchRes;
    updateThroughputHistory(connsRes.downBps, connsRes.upBps);
    renderStatus();
    renderProxies();
    renderConnections();
    renderChart();
    renderRules();
    renderBenchmark();
  } catch (err) {
    showToast(`初始化失败：${err.message}`, "err");
  }
}

async function refreshAllScopeIfNeeded() {
  if (state.scope !== "all") return;
  try {
    state.allConnections = await apiFetch("/api/connections?scope=all");
    renderConnections();
  } catch {
    // keep previous snapshot
  }
}

function startPollingFallback() {
  if (state.pollTimer) return;
  state.pollTimer = setInterval(async () => {
    try {
      const [statusRes, connsRes, rulesRes] = await Promise.all([
        apiFetch("/api/status"),
        apiFetch("/api/connections?scope=xbox"),
        apiFetch("/api/rules").catch(() => ({ rules: state.rules })),
      ]);
      applyTickPayload({ status: statusRes, connections: connsRes, rules: rulesRes });
      await refreshAllScopeIfNeeded();
    } catch {
      // keep retrying silently
    }
  }, POLL_INTERVAL_MS);
}

function stopPollingFallback() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function connectSSE() {
  if (state.eventSource) {
    state.eventSource.close();
  }
  const es = new EventSource("/api/events");
  state.eventSource = es;

  es.addEventListener("open", () => {
    state.sseConnected = true;
    $("banner-sse").hidden = true;
    $("meta-stream").textContent = "SSE 实时";
    stopPollingFallback();
  });

  es.addEventListener("tick", (ev) => {
    try {
      const data = JSON.parse(ev.data);
      applyTickPayload(data);
      if (state.scope === "all") refreshAllScopeIfNeeded();
    } catch {
      // ignore malformed tick
    }
  });

  es.addEventListener("error", () => {
    state.sseConnected = false;
    $("meta-stream").textContent = "轮询回退";
    $("banner-sse").hidden = false;
    startPollingFallback();
  });
}

function revealSudoBanner(title, desc, res) {
  $("sudo-banner-title").textContent = title;
  $("sudo-banner-desc").textContent = desc;
  if (res && res.sudo_cmd) {
    if (res.sudo_cmd.includes("gateway-down")) {
      $("sudo-cmd-down").textContent = res.sudo_cmd;
    } else {
      $("sudo-cmd-up").textContent = res.sudo_cmd;
    }
  }
  $("banner-sudo").hidden = false;
}

async function handleApplyClash(targetMode) {
  const mode = targetMode || (state.status && state.status.mode) || "global";
  const btn = $("btn-apply-clash");
  btn.disabled = true;
  try {
    const res = await apiFetch("/api/clash/apply", {
      method: "POST",
      body: JSON.stringify({ mode }),
    });
    if (res.status) state.status = res.status;
    const proxiesRes = await apiFetch("/api/proxies").catch(() => null);
    if (proxiesRes) state.proxies = { group: proxiesRes.group || "Xbox", now: proxiesRes.now || "", all: proxiesRes.all || [] };
    const rulesRes = await apiFetch("/api/rules").catch(() => null);
    if (rulesRes) state.rules = Array.isArray(rulesRes) ? rulesRes : rulesRes.rules || [];
    renderStatus();
    renderProxies();
    renderRules();
    const toastLabels = {
      global: "全局代理 100%",
      turbo: "多节点聚合 Turbo",
      smart: "智能分流",
    };
    showToast(`已同步 Clash 规则（模式：${toastLabels[mode] || mode}）`, "ok");
  } catch (err) {
    showToast(`同步失败：${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
}

async function handleGateway(action) {
  const btn = $(action === "up" ? "btn-gateway-up" : "btn-gateway-down");
  const label = action === "up" ? "启动双栈网关" : "停止并回滚";
  btn.disabled = true;
  try {
    const res = await apiFetch(`/api/gateway/${action}`, { method: "POST" });
    if (res.ok) {
      $("banner-sudo").hidden = true;
      showToast(`${label}完成`, "ok");
      const st = await apiFetch("/api/status");
      state.status = st;
      renderStatus();
    } else {
      revealSudoBanner(
        res.cancelled ? "管理员授权已取消" : `${label}需要手动执行`,
        res.stderr || "请在 Terminal 中复制并执行下方 sudo 命令完成操作：",
        res
      );
      showToast(res.cancelled ? "已取消授权弹窗，可复制命令在终端执行" : `${label}失败，请查看内联命令`, "err");
    }
  } catch (err) {
    const d = err.data || {};
    revealSudoBanner(
      `${label}需要手动执行`,
      err.message || "请在 Terminal 中执行下方管理员命令：",
      d
    );
    showToast(`${label}失败：${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
}

function bindEvents() {
  // Theme toggle
  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const next = cur ? (cur === "dark" ? "light" : "dark") : sysDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("xbox-proxy-theme", next);
    } catch {}
  });

  // Routing mode toggle
  [$("mode-global"), $("mode-turbo"), $("mode-smart")].forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextMode = btn.dataset.mode;
      handleApplyClash(nextMode);
    });
  });

  // Topbar primary buttons
  $("btn-apply-clash").addEventListener("click", () => handleApplyClash());
  $("btn-gateway-up").addEventListener("click", () => handleGateway("up"));
  $("btn-gateway-down").addEventListener("click", () => handleGateway("down"));
  $("btn-close-sudo").addEventListener("click", () => {
    $("banner-sudo").hidden = true;
  });

  // Proxy list selection
  $("proxy-list").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-node]");
    if (!btn) return;
    const name = btn.dataset.node;
    btn.disabled = true;
    try {
      await apiFetch("/api/proxies/select", {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      state.proxies.now = name;
      renderProxies();
      renderStatus();
      showToast(`已切换 Xbox 出口节点：${name}`, "ok");
    } catch (err) {
      showToast(`切换节点失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  });

  // Delay test all
  $("btn-delay-all").addEventListener("click", async () => {
    if (state.delayTesting) return;
    state.delayTesting = true;
    const btn = $("btn-delay-all");
    const span = btn.querySelector("span");
    const orig = span.textContent;
    btn.disabled = true;
    span.textContent = "测速中…";
    try {
      const res = await apiFetch("/api/proxies/delay", {
        method: "POST",
        body: JSON.stringify({}),
      });
      state.proxies = {
        group: res.group || "Xbox",
        now: res.now || state.proxies.now,
        all: res.all || state.proxies.all,
      };
      renderProxies();
      renderStatus();
      showToast("节点延迟测速完成", "ok");
    } catch (err) {
      showToast(`测速失败：${err.message}`, "err");
    } finally {
      state.delayTesting = false;
      btn.disabled = false;
      span.textContent = orig;
    }
  });

  // Tabs
  document.querySelectorAll("[role='tab']").forEach((tab) => {
    tab.addEventListener("click", () => {
      const target = tab.dataset.tab;
      state.activeTab = target;
      document.querySelectorAll("[role='tab']").forEach((t) => {
        t.setAttribute("aria-selected", String(t === tab));
      });
      ["connections", "rules", "benchmark", "setup"].forEach((name) => {
        $(`tab-${name}`).hidden = name !== target;
      });
    });
  });

  // Connection scope toggle
  [$("scope-xbox"), $("scope-all")].forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.scope = btn.dataset.scope;
      $("scope-xbox").setAttribute("aria-pressed", String(state.scope === "xbox"));
      $("scope-all").setAttribute("aria-pressed", String(state.scope === "all"));
      if (state.scope === "all") {
        await refreshAllScopeIfNeeded();
      }
      renderConnections();
    });
  });

  // IPv4/IPv6 filter pills
  document.querySelectorAll(".filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.ipFilter = pill.dataset.ipver;
      document.querySelectorAll(".filter-pill").forEach((p) => {
        p.setAttribute("aria-pressed", String(p === pill));
      });
      renderConnections();
    });
  });

  // Connection search
  $("conn-search").addEventListener("input", (ev) => {
    state.search = ev.target.value;
    renderConnections();
  });

  // Close individual connection
  $("conn-tbody").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-close-conn]");
    if (!btn) return;
    const id = btn.dataset.closeConn;
    btn.disabled = true;
    try {
      await apiFetch("/api/connections/close", {
        method: "POST",
        body: JSON.stringify({ id }),
      });
      showToast("已断开该连接", "ok");
    } catch (err) {
      showToast(`断开失败：${err.message}`, "err");
      btn.disabled = false;
    }
  });

  // Close all Xbox connections
  $("btn-close-xbox-conns").addEventListener("click", async () => {
    const btn = $("btn-close-xbox-conns");
    btn.disabled = true;
    try {
      await apiFetch("/api/connections/close", {
        method: "POST",
        body: JSON.stringify({ scope: "xbox" }),
      });
      showToast("已断开全部 Xbox 连接", "ok");
    } catch (err) {
      showToast(`操作失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  });

  // Benchmark controls
  $("btn-bench-start").addEventListener("click", async () => {
    const btn = $("btn-bench-start");
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/benchmark/start", {
        method: "POST",
        body: JSON.stringify({ duration: 8, top_nodes: 6 }),
      });
      if (res && typeof res === "object") {
        state.benchmark = res.benchmark || res;
        renderBenchmark();
      }
      showToast("已启动自动下载测速择优", "ok");
    } catch (err) {
      btn.disabled = false;
      showToast(`启动测速失败：${err.message}`, "err");
    }
  });

  $("btn-bench-stop").addEventListener("click", async () => {
    const btn = $("btn-bench-stop");
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/benchmark/stop", { method: "POST" });
      if (res && typeof res === "object") {
        state.benchmark = res.benchmark || res;
        renderBenchmark();
      }
      showToast("已请求停止测速", "info");
    } catch (err) {
      showToast(`停止失败：${err.message}`, "err");
    }
  });

  $("btn-clear-cdn-hosts").addEventListener("click", async () => {
    const btn = $("btn-clear-cdn-hosts");
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/config", {
        method: "POST",
        body: JSON.stringify({ cdn_hosts: {} }),
      });
      state.status = res;
      renderStatus();
      renderBenchmark();
      showToast("已清除固定 CDN Hosts 并热同步 Clash", "ok");
    } catch (err) {
      showToast(`清除失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  });

  // Refresh rules
  $("btn-refresh-rules").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/rules");
      state.rules = Array.isArray(res) ? res : res.rules || [];
      renderRules();
      showToast("已刷新规则命中统计", "ok");
    } catch (err) {
      showToast(`刷新失败：${err.message}`, "err");
    }
  });

  // Copy buttons (delegated)
  document.body.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-copy-target]");
    if (!btn) return;
    const target = $(btn.dataset.copyTarget);
    if (target) copyText(target.textContent.trim(), "字段");
  });

  // Copy all Xbox manual settings
  $("btn-copy-xbox-all").addEventListener("click", () => {
    const summary = [
      `IP 地址: ${$("copy-xbox-ip").textContent}`,
      `子网掩码: ${$("copy-xbox-mask").textContent}`,
      `网关: ${$("copy-xbox-gw").textContent}`,
      `主 DNS: ${$("copy-xbox-dns1").textContent}`,
      `备用 DNS: ${$("copy-xbox-dns2").textContent}`,
    ].join("\n");
    copyText(summary, "全部 Xbox 网络参数");
  });

  // Discover LAN / Xbox IPv6
  $("btn-discover").addEventListener("click", async () => {
    const btn = $("btn-discover");
    btn.disabled = true;
    const orig = btn.textContent;
    btn.textContent = "正在探测…";
    try {
      const res = await apiFetch("/api/discover", { method: "POST" });
      state.status = res;
      state.configDirty = false;
      seedConfigForm(res.config || {});
      renderStatus();
      showToast("局域网扫描完成，已同步最新 ARP / NDP 信息", "ok");
    } catch (err) {
      showToast(`探测失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = orig;
    }
  });

  // Restore Clash original config
  $("btn-restore-clash").addEventListener("click", async () => {
    const btn = $("btn-restore-clash");
    btn.disabled = true;
    try {
      const res = await apiFetch("/api/clash/restore", { method: "POST" });
      if (res.status) state.status = res.status;
      renderStatus();
      showToast("已还原 Clash 原始配置", "ok");
    } catch (err) {
      showToast(`还原失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  });

  // launchd KeepAlive & Boot Auto-Start controls
  async function refreshAutostartStatus() {
    const note = $("autostart-status-note");
    if (!note) return;
    try {
      const res = await apiFetch("/api/autostart/status");
      const as = (res && res.autostart) || {};
      const srv = as.server || {};
      const gw = as.gateway || {};
      const app = as.app || {};
      const parts = [
        `控制台:${srv.installed ? (srv.loaded ? "保活中" : "已安装") : "未启用"}`,
        `双栈网关:${gw.installed ? (gw.loaded ? "开机保活中" : "已安装") : "未启用"}`,
      ];
      if (app.app_bundle_exists) {
        parts.push(`桌面应用:${app.installed ? "登录自启" : "未启用"}`);
      }
      note.textContent = parts.join(" · ");
    } catch (_) {
      note.textContent = "无法读取 launchd 状态";
    }
  }
  refreshAutostartStatus();

  if ($("btn-autostart-install")) {
    $("btn-autostart-install").addEventListener("click", async () => {
      const btn = $("btn-autostart-install");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/autostart/install", {
          method: "POST",
          body: JSON.stringify({ include_gateway: true, include_app: true }),
        });
        await refreshAutostartStatus();
        if (res.ok) {
          showToast("已启用 launchd 进程保活与开机自启动", "ok");
        } else if (res.cancelled) {
          showToast("已取消管理员授权，仅启用了用户级保活", "warn");
        } else {
          showToast(`部分启用失败：${(res.warnings || []).join("; ") || "未知错误"}`, "warn");
        }
      } catch (err) {
        showToast(`启用开机自启失败：${err.message}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
  }

  if ($("btn-autostart-uninstall")) {
    $("btn-autostart-uninstall").addEventListener("click", async () => {
      const btn = $("btn-autostart-uninstall");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/autostart/uninstall", {
          method: "POST",
          body: JSON.stringify({ include_gateway: true }),
        });
        await refreshAutostartStatus();
        if (res.ok) {
          showToast("已关闭所有 launchd 保活与开机自启动服务", "ok");
        } else {
          showToast(`关闭未完全成功：${(res.warnings || []).join("; ") || "请检查权限"}`, "warn");
        }
      } catch (err) {
        showToast(`关闭开机自启失败：${err.message}`, "err");
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Config form dirty tracking & submit
  const form = $("config-form");
  form.addEventListener("input", () => {
    state.configDirty = true;
  });
  form.addEventListener("change", () => {
    state.configDirty = true;
  });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = $("btn-save-config");
    btn.disabled = true;
    const splitList = (v) =>
      String(v || "")
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);

    const payload = {
      iface: $("cfg-iface").value.trim(),
      mac_ip: $("cfg-mac-ip").value.trim(),
      mac_netmask: $("cfg-netmask").value.trim(),
      router_ip: $("cfg-router-ip").value.trim(),
      xbox_ip: $("cfg-xbox-ip").value.trim(),
      xbox_mac: $("cfg-xbox-mac").value.trim(),
      xbox_ll6: $("cfg-xbox-ll6").value.trim(),
      xbox_guas: splitList($("cfg-xbox-guas").value),
      ula_prefix: $("cfg-ula-prefix").value.trim(),
      ula_gw: $("cfg-ula-gw").value.trim(),
      dns_v4: splitList($("cfg-dns-v4").value),
      dns_v6: $("cfg-dns-v6").value.trim(),
      enable_pf_nat: $("cfg-pf-nat").checked,
      enable_sniffer: $("cfg-enable-sniffer").checked,
      block_quic: $("cfg-block-quic").checked,
      tcp_concurrent: $("cfg-tcp-concurrent").checked,
      anytls_disable_reuse: $("cfg-anytls-disable-reuse").checked,
      tun_stack: $("cfg-tun-stack").value,
      turbo_max_nodes: Math.max(2, Math.min(32, parseInt($("cfg-turbo-max-nodes").value, 10) || 10)),
    };

    try {
      const res = await apiFetch("/api/config", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.status = res;
      state.configDirty = false;
      seedConfigForm(res.config || payload);
      renderStatus();
      showToast("配置已保存并热同步", "ok");
    } catch (err) {
      showToast(`保存失败：${err.message}`, "err");
    } finally {
      btn.disabled = false;
    }
  });
}

bindEvents();
fetchInitial().then(connectSSE);
