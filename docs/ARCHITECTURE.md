# Architecture — xbox-proxy Dual-Stack Design

本文档说明 `xbox-proxy` 如何在 macOS + Clash/Mihomo 环境下实现 **仅针对 Xbox 的 100% IPv4 + IPv6 透明代理**，以及它解决的几个关键协议陷阱。

---

## 1. 为什么传统方案无法完整接管 Xbox

1. **Xbox OS 无 HTTP/SOCKS 代理 UI**：仅允许手动配置 IPv4 地址、掩码、网关、主/备 DNS；因此只开 `mixed-port` 无法工作。
2. **macOS `pf` 没有 Linux `TPROXY`**：`pf rdr` 配合 `redir-port` 只能代理 TCP，无法处理 Xbox Live 必需的 UDP DNS、Teredo（UDP 3544）、派对语音及联机流量。
3. **Xbox OS 无手动 IPv6 网关/DNS UI**：Xbox 的 IPv6 路由与前缀完全依赖路由器下发的 ICMPv6 Router Advertisement（RA）与 DHCPv6。
4. **Fake-IPv6 黑洞陷阱**：当 Mihomo 开启 `dns.ipv6: true` 时，域名 AAAA 查询会返回 `fdfe:dcba:9876::/64`（Fake-IPv6）。若 Xbox 收到该地址但 IPv6 默认路由仍指向家用主路由，流量会被主路由直接丢弃。
5. **家用路由器自带 `pref=high`**：很多光猫/路由器默认在 RA 中广播 `Prf=High` 与 `M=1,O=1`。单纯发送同样 `Prf=High` 的 `::/0` RA 只会形成平局，无法稳定夺取 Xbox 的 IPv6 流量。

---

## 2. 双栈数据包路径

```mermaid
sequenceDiagram
  autonumber
  participant X as Xbox (192.168.1.103 / fd58::iid)
  participant M as macOS (en0: 192.168.1.4 / fd58::1)
  participant R as ra_daemon.py (root)
  participant T as Mihomo TUN (utun)
  participant P as Xbox 策略组节点

  R-->>X: Unicast ICMPv6 RA (HopLimit=255, Prf=High)<br/>PIO fd58:626f:7836::/64<br/>RIO fdfe:dcba:9876::/64, 2000::/3, ::/0<br/>RDNSS 2400:3200::1, fd58:626f:7836::1

  Note over X: RFC 6724 Rule 5: 访问 Fake-IPv6 时<br/>优先选择 ULA 源地址 fd58:626f:7836::iid

  X->>M: DNS Query (223.5.5.5:53 或 2400:3200::1:53)
  M->>T: 内核转发进入 utun
  T-->>X: Fake-IPv4 / Fake-IPv6 应答 (dns-hijack: any:53)

  X->>M: IPv4 / IPv6 业务包 (源地址保留)
  M->>T: utun 路由匹配 (198.18/16, fdfe::/64, 公网分片)
  T->>P: 命中顶置 SRC-IP-CIDR 规则 → 经 auto-detect-interface 出站
  P-->>T: 响应流量
  T-->>M: 写回 utun
  M-->>X: 转发回 Xbox
```

---

## 3. IPv6 零泄漏双层机制

### 3.1 单播 RA（不污染局域网其他设备）
- 不使用会向 `ff02::1` 广播的 `/usr/sbin/rtadvd`。
- `ra_daemon.py` 使用纯 Python 标准库 `socket.AF_INET6 / socket.SOCK_RAW / socket.IPPROTO_ICMPV6`，直接把 ICMPv6 Type `134` 报文（`Hop Limit = 255`）单播发往 Xbox 的链路本地地址（如 `fe80::1234`）。
- 退出时发送 2 次 `lifetime = 0, vltime = 0, pltime = 0` 的撤回 RA，Xbox 立即恢复至主路由器默认路由。

### 3.2 RFC 4191 Route Information Option (RIO) 最长前缀胜出
即使主路由器已广播 `pref=high` 的 `::/0`，我们同时下发：
- `fdfe:dcba:9876::/64`（Fake-IPv6 段）
- `2000::/3`（全球单播 IPv6 地址空间）
- `::/0`（兜底默认路由）

依据最长前缀匹配（Longest Prefix Match），`fdfe:dcba:9876::/64` 与 `2000::/3` 会严格优先于主路由的 `::/0`，而局域网链路本地 `fe80::/10` 与主路由同网段前缀（如 `2001:db8::/64`）保持直连。

### 3.3 RFC 6724 Rule 5 专属 ULA 前缀
ISP 下发的 IPv6 前缀可能动态变化，Xbox 也会轮换 SLAAC 临时地址。`xbox-proxy` 在 Mac 网卡上绑定专属 ULA 地址 `fd58:626f:7836::1/64`，并在单播 RA 中向 Xbox 下发 PIO `fd58:626f:7836::/64`（`L=1, A=1`）：
- 只有 Xbox 会配置 `fd58:626f:7836::<iid>`；
- 按 RFC 6724 源地址选择规则（Rule 5 相同前缀/ULA 标签优先），访问 `fdfe:dcba:9876::/64` Fake-IPv6 时 Xbox 会稳定选用 `fd58:626f:7836::<iid>` 作为源地址；
- Mihomo 仅需一条恒定不变的 `SRC-IP-CIDR,fd58:626f:7836::/64,Xbox,no-resolve` 规则即可长期命中全部 Fake-IPv6 流量。

### 3.4 动态 NDP MAC 监控（覆盖原始 GUA 字面量）
对于不经过 DNS、直接连接公网 IPv6 字面量（`2000::/3`）且源地址为 ISP 前缀（如 `2001:db8::103`）的流量，控制台后台每 10 秒读取 `ndp -an`（按归一化后的 Xbox MAC 匹配），自动把新出现的 `/128` GUA 加入 `data/config.local.json` 并热同步至 Mihomo `SRC-IP-CIDR,<gua>/128,Xbox,no-resolve` 规则。

---

## 4. 关键 DNS 设计对比

| Xbox DNS 配置 | 数据包路径 | 结果 |
|---|---|---|
| **外部公网 IP（推荐）**：如 `223.5.5.5` / `119.29.29.29` | `Xbox → Mac 内核转发 → utun → dns-hijack: ["any:53", "tcp://any:53"]` | 无论 Mihomo 是否绑定本地 `:53` 端口，都可稳定拦截并返回 Fake-IP |
| **Mac 自身 IP**（如 `192.168.1.4`） | 直达 Mac 本地接口（绕过 `utun` 路由） | 仅在 Mihomo 以 `root` 绑定 `0.0.0.0:53` 且无端口冲突时可用 |
| **主路由器 IP**（如 `192.168.1.1`） | 局域网直连主路由（完全绕过 Mac） | **禁止**：会导致 Fake-IP 失效与分流泄漏 |

---

## 5. Mihomo 规则顺序与模式

### `mode: "global"`（默认 — 100% 走代理）
在 `rules` 数组索引 `0`（所有 `cn-domains` / `GEOIP,CN` 之前）注入：
1. LAN / 链路本地直连安全守卫：
   - `AND,((SRC-IP-CIDR,<xbox_ip>/32),(IP-CIDR,<lan_cidr>,no-resolve)),DIRECT`
   - `AND,((SRC-IP-CIDR,fd58:626f:7836::/64),(IP-CIDR6,fe80::/10,no-resolve)),DIRECT`
2. Xbox 全量捕获规则：
   - `SRC-IP-CIDR,<xbox_ip>/32,Xbox,no-resolve`
   - `SRC-IP-CIDR,fd58:626f:7836::/64,Xbox,no-resolve`
   - `SRC-IP-CIDR,<gua>/128,Xbox,no-resolve`（每个已探测到的 GUA）

### `mode: "turbo"`（多节点聚合下载，控制面粘性）
Xbox 游戏下载会并发打开 10–15 条无状态 HTTP `:80` Range 请求，单节点带宽受限时可通过 `Xbox-Turbo`（Mihomo `type: load-balance`, `strategy: round-robin`）横向叠加多条低延迟线路：
1. LAN / `fe80::/10` `DIRECT` 安全守卫；
2. `UDP 443 -> REJECT`（若启用 `block_quic`）；
3. 针对每个 Xbox 源 CIDR，将 `XBOX_CDN_DIRECT_SUFFIXES` 与 `(NETWORK,tcp),(DST-PORT,80)` 下载流指向 `Xbox-Turbo`（自动剔除订阅信息占位项与高倍率节点，按 `(server, port, sni)` 物理端点去重，默认最多聚合 `turbo_max_nodes=10` 个低延迟节点）；
4. 其余流量（Xbox Live 认证、商店、Teredo `UDP 3544`、YouTube `:443`）通过 `SRC-IP-CIDR,<cidr>,Xbox,no-resolve` 粘性保持在单个高速节点上。

同时注入 `tun.processors-per-channel: 4` 以提升多核 TUN 吞吐。

### `mode: "smart"`（可选 — 下载直连、服务代理）
在 Xbox 兜底捕获规则之前，将以下域名限定为 `DIRECT`：
- 游戏下载 CDN：`dlassets.xboxlive.com`、`assets1.xboxlive.com`、`assets2.xboxlive.com`、`xvcf1.xboxlive.com`、`xvcf2.xboxlive.com`、`tlu.dl.delivery.mp.microsoft.com`
- 连通性探测/时间/Teredo：`ipv6.microsoft.com`、`msftconnecttest.com`、`msftncsi.com`、`time.windows.com`

### 5.2 SNI 域名嗅探覆写与 `UDP:443` QUIC 回落（免疫 DHCPv6 DNS 污染）
许多家用光猫/路由器在广播 IPv6 RA 时会携带 `M=1,O=1` 并通过 DHCPv6 下发运营商 DNS。即使单播 RA 携带了 RDNSS，Xbox 仍可能优先使用 DHCPv6 DNS 解析出被污染的公网 IP（绕过 Fake-IP），尤其是 YouTube 等使用 QUIC（`UDP:443`）的流媒体应用。

为此，`xbox-proxy` 在 `global` 与 `smart` 模式下默认同时启用两项防护：
1. **Mihomo SNI `sniffer` 覆写**（`enable_sniffer: true`）：
   - 开启 `force-dns-mapping: true`、`parse-pure-ip: true`、`override-destination: true`；
   - 监听 `HTTP`（`80`, `8080-8880`）、`TLS`（`443`, `8443`）、`QUIC`（`443`, `8443`）；
   - 从纯 IP 流量中嗅探真实 SNI/Host 并覆写目标域名，交由代理节点在远端重新解析，免疫上游 DHCPv6 DNS 污染；同时保留 `skip-domain` 白名单避免影响本地/系统推送域名。
2. **Xbox `UDP:443` QUIC 拦截回落**（`block_quic: true`）：
   - 在局域网/`fe80::/10` `DIRECT` 安全守卫之后、`Xbox` 策略规则之前，针对 `<xbox_ip>/32`、`fd58:626f:7836::/64` 及每个已发现的 `<gua>/128` 注入：
     ```text
     AND,((SRC-IP-CIDR,<cidr>),(NETWORK,udp),(DST-PORT,443)),REJECT
     ```
   - 强制 YouTube 等流媒体从易受丢包与污染影响的 QUIC 快速回落至 TCP/TLS（HTTPS），确保在双栈透明代理下稳定播放。

### 5.3 下载测速择优与 CDN 边缘优化
在 `smart` 模式下，如果 `sniffer` 覆写了目标域名且上游 DNS 使用海外公共解析器，游戏下载 CDN（如 `assets1.xboxlive.com`）可能被调度至跨洲高延迟边缘节点。`xbox-proxy` 结合以下机制保障下载吞吐：
1. **CDN 定向 DoH 策略 (`cdn_doh_policy: true`)**：将常见 Xbox 下载 CDN 后缀写入 Mihomo `dns.nameserver-policy`，仅使用国内直连 `https://223.5.5.5/dns-query#DIRECT` 解析，避免跨境 CDN 调度偏差。
2. **TCP 并发竞速 (`tcp_concurrent: true`)**：启用 `tcp-concurrent: true`，在多 IP 应答时并发发起连接并保留最快响应链路。
3. **两阶段多集群测速与栈自迭代 (`benchmark.py` / 控制台「下载测速择优」)**：
   - 并发探测 AliDNS（含 ECS 区域提示）与 DNSPod 返回的 IPv4/IPv6 边缘节点，测量 TCP 握手与首包 TTFB；
   - **第一阶段（资格赛）**：剔除订阅信息占位节点与高倍率节点，按 `(server, port)` 物理集群去重后将 `turbo_multi_line`（`Xbox-Turbo` 并发聚合）作为首选候选，与延迟最低的多集群单节点及最佳 `smart` CDN 策略同场对比；
   - **爬坡感知等待（Ramp-Aware Wait）**：切换/断流后轮询等待 Xbox 恢复真实下载吞吐并完成 TCP `cwnd` 爬坡，再启动正式采样并记录 `samples_mbps`、`p50_mbps`、`min_mbps`；
   - **第二阶段（TUN 协议栈 A/B 自迭代）**：在活跃下载时，对第一阶段胜出策略仅对比 `mixed` 与 `gvisor`（避免 macOS 转发场景下 `system` 栈冻结 LAN TCP），保留持续平均带宽最高的组合；
   - 自动将最佳策略写入 `data/config.local.json` 并热同步 Clash（`server.py` 通过 `mtime` 自动热加载配置变更），同时断开旧下载连接平滑切换。
4. **高吞吐传输调优**：
   - **`anytls_disable_reuse: true`**：对 `type == "anytls"` 节点自动注入 `disable-reuse: true`，避免多条 Xbox Range 并发流挤在同一条外层 TLS 连接内形成队头阻塞；
   - **`tun_stack` 可配（默认 `mixed`）**：支持在控制台与配置中切换 `mixed` / `system` / `gvisor` / `mips`，降低用户态协议栈 CPU 瓶颈；
   - **macOS 16 MB 高 BDP TCP 缓冲**：`ra_daemon.py up` 临时将 `autorcvbufmax`/`autosndbufmax` 调至 `16777216`（`recvspace`/`sendspace` `524288`），`down` 时从 `ra_state.json` 完整恢复原值；
   - **全量 Script 持久化**：`apply_clash_integration()` 会同步备份并注入 `profiles.yaml` 中所有 `type == "script"` 的配置脚本，在 Clash Verge 切换订阅时不丢失 Xbox 优化与规则；
   - **探针缓存**：Web 控制台对 `detect_environment()` 增加 5 秒缓存（在配置/发现/网关操作时立即失效），降低空闲状态 CPU 占用。

---

## 6. 单臂 `pf` NAT 的作用范围

当开启 `enable_pf_nat` 时，`ra_daemon.py` 仅在物理网卡（如 `en0`）加载独立 anchor `xbox-proxy`：

```pf
nat on en0 inet from 192.168.1.103 to any -> (en0)
```

- **绝不在 `utun` 上做 NAT**，否则 Mihomo 会丢失真实的 Xbox 源 IP，`SRC-IP-CIDR` 将完全失效。
- 该 NAT 仅用于未被 `utun` 捕获、需从 `en0` 转发回主路由器的少量报文（如 ICMP 或例外网段），避免主路由直接回包给 Xbox 造成同网段不对称路由。

---

## 7. 安全与本地状态隔离

- Web 控制台默认仅监听 `127.0.0.1:9640`（本机回环）。
- 运行时配置文件（`data/config.local.json`）、RA 状态/PID、控制台日志与 Clash 原始备份（`data/backups/`）全部位于已被 `.gitignore` 排除的 `data/` 目录。
- 所有公开代码、示例配置与文档仅使用 RFC 文档保留地址与占位 MAC（如 `192.168.1.103`、`2001:db8::/64`、`00:53:00:aa:bb:cc`）。
