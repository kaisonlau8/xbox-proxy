# xbox-proxy

**macOS Dual-Stack (IPv4 + IPv6) Transparent Clash/Mihomo Side-Gateway, CLI & Live Visual Console for Xbox.**

将运行 Clash / Mihomo（如 Clash Verge Rev）TUN 模式的 macOS 电脑变成仅针对 Xbox 的 **100% 双栈（IPv4 + IPv6）透明旁路由网关**，并提供零构建依赖的实时可视化控制台（`http://127.0.0.1:9640`）。

> *Zero LAN disruption: IPv6 Router Advertisements are sent **unicast** exclusively to the Xbox link-local address (`fe80::...`), never multicast (`ff02::1`). Phones, TVs, and PCs on the same network are completely untouched.*

## 核心特性 / Highlights

- **macOS 原生桌面应用 (`Xbox Proxy.app`)**：内置可重定位 Python 运行时、Apple HIG 圆角图标、原生 `WKWebView` 浏览器控制台窗口与菜单栏状态常驻；支持使用本机 Xcode 开发者证书一键编译深度签名（`./macos/build_app.sh --sign auto --install`）。
- **进程保活与开机自启动 (`launchd`)**：通过 `LaunchAgent`（控制台 + 自动同步监听）与 `LaunchDaemon`（root 双栈旁路由网关）实现 `KeepAlive` 崩溃自动拉起与开机自启；控制台与 CLI 均支持一键启停。
- **全场景自愈适配**：
  - **Xbox 重启 / 换 IPv6**：`ra_daemon` 发包后主动校验 NDP 可达性，失联时发送 RFC 3810 **MLDv2 General Query** 主动唤醒 Xbox IPv6 协议栈并并发抓包捕获新 `fe80::`，无需手动在 Xbox 切换脱机/上线。
  - **Xbox DHCP 换 IPv4**：自动按 MAC 跟踪最新 IPv4，热更新 `pf` NAT 规则并由监听协程同步 Mihomo `SRC-IP-CIDR`。
  - **休眠唤醒 / Clash 重载自愈**：定时校验 `sysctl` 转发参数与 `fd58:626f:7836::/64 -> en0` 直连路由（防止回环 `utun`），并在 Clash Verge 重启或切订阅时自动补回规则与 `fake-ip-range6`。
  - **上传速度与 MTU 兼容**：Mihomo TUN 自动开启 `endpoint-independent-nat: true`（Full-Cone NAT）与 `mtu: 1500` 安全上限，并强制对齐 `dns.fake-ip-range6` 与清理旧 Fake-IP 缓存。
- **完整双栈透明代理 (IPv4 + IPv6)**：无需在 Xbox 上折腾不支持的代理设置，IPv4 走手动旁路由网关 + `dns-hijack`，IPv6 通过单播 RFC 4861/4191/8106 ICMPv6 RA + 专属 ULA 前缀（`fd58:626f:7836::/64`）与动态 NDP `/128` 同步全量接管。
- **零侵入 Clash Verge Rev 集成**：通过 Unix socket 热加载 `PUT /configs?force=true` 立即生效，同时在 `Script.js` 中使用标记块安全持久化（不破坏既有规则），支持一键还原原始备份。
- **三种路由模式**：
  - `global`（默认）：Xbox 全部 IPv4 与 IPv6 流量 100% 走 `Xbox` 策略组（仅保留局域网/链路本地直连安全守卫）。
  - `turbo`（多节点聚合加速）：通过 `Xbox-Turbo`（Mihomo `load-balance` `round-robin`）将 Xbox 多条无状态 HTTP `:80` / CDN 下载流分摊至多个低延迟、非占位符、低倍率物理端点并发拉流，同时保持登录、商店、Teredo `UDP 3544` 和 YouTube `:443` 粘性锁定在 `Xbox` 主节点。
  - `smart`（可选）：将 Xbox 游戏下载 CDN 与 NCSI/NTP/Teredo 探测分流至 `DIRECT`，商店/登录/联机等走 `Xbox` 策略组。
- **实时可视化控制台 (`127.0.0.1:9640`)**：基于 SSE 实时推送双栈转发拓扑、60 秒吞吐折线图、节点延迟测速与一键切换、IPv4/IPv6 连接筛选与断开、规则命中计数、复制式 Xbox 配置卡片及诊断清单。
- **一键回滚**：停止守护进程时会发送 `lifetime=0` 的撤回 RA，清除 ULA 别名与 `pf` anchor，恢复系统 `sysctl` 参数。

## 架构总览

```mermaid
flowchart LR
  Xbox["Xbox Console\nIPv4 + ULA/GUA IPv6"]
  Mac["macOS Side-Gateway\nIP Forwarding + Unicast RA"]
  TUN["Clash/Mihomo TUN\n(utun + dns-hijack:53)"]
  Node["Xbox 策略组出口节点\n(AnyTLS / Trojan / etc.)"]

  Xbox -- "IPv4 (手动网关)" --> Mac
  Xbox -- "IPv6 (单播 RIO/PIO RA)" --> Mac
  Mac -- "内核路由转发" --> TUN
  TUN -- "SRC-IP-CIDR / ULA / GUA" --> Node
```

更详细的 RFC 4191 / RFC 6724 原理与排障说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 快速开始 / Quick Start

### 方式 A：直接安装 macOS 应用（推荐）

1. 从 [GitHub Releases](https://github.com/kaisonlau8/xbox-proxy/releases) 下载 `XboxProxy-v1.1.0-arm64.dmg`，将 `Xbox Proxy.app` 拖入 `/Applications`。
   - 开源 Release 产物使用 ad-hoc 签名（不含任何个人证书信息），首次运行前可在终端执行 `xattr -cr "/Applications/Xbox Proxy.app"` 放行，或按下方命令使用自己的 Xcode 开发者证书本地重签：
   ```bash
   ./macos/build_app.sh --sign auto --install
   ```
2. 打开 `Xbox Proxy.app`（首次打开可在控制台「Xbox 配置与诊断」标签页点击 **「启用保活与开机自启」**）。

### 方式 B：从源码运行

### 环境要求
- macOS（已验证支持 Apple Silicon / Intel）
- 已安装并开启 TUN 模式的 Clash Verge Rev / Mihomo（运行于 `root` 特权服务模式）
- Python 3.9+（依赖：`aiohttp>=3.9`、`PyYAML>=6.0`）

### 1. 安装依赖

```bash
git clone https://github.com/kaisonlau8/xbox-proxy.git
cd xbox-proxy
python3 -m pip install -r requirements.txt
```

### 2. 自动探测局域网环境（无需 root）

```bash
./bin/xbox-proxy discover
```

探测结果仅写入已被 `.gitignore` 忽略的 `data/config.local.json`。你也可以参考 [config.example.json](config.example.json) 手动编辑。

### 3. 同步 Clash/Mihomo 规则（无需 root）

```bash
./bin/xbox-proxy apply-clash --mode global
```

该命令会自动备份原始文件到 `data/backups/`，注入持久化 `Script.js` 标记块并通过 Unix socket 热加载 `Xbox` 策略组与双栈规则。

### 4. 启动实时控制台（无需 root）

```bash
./bin/xbox-proxy serve --daemon
```

打开浏览器访问：<http://127.0.0.1:9640>

### 5. 启动双栈旁路由网关（需要管理员权限）

可在控制台右上角点击 **「启动双栈网关」**，或在终端直接执行：

```bash
sudo ./bin/xbox-proxy gateway-up
```

该步骤会：
1. 开启 `net.inet.ip.forwarding=1`、`net.inet6.ip6.forwarding=1`，关闭 IPv4/IPv6 ICMP Redirect；
2. 在网卡（如 `en0`）绑定专属 ULA 网关别名 `fd58:626f:7836::1/64`；
3. （可选）加载 `pf` anchor `xbox-proxy`，防止非 TUN 流量出现同网段不对称路由；
4. 启动纯标准库 `ra_daemon.py`，每 30 秒仅向 Xbox 的 `fe80::` 单播发送高优先级 RFC 4191 RIO/PIO/RDNSS RA。

### 6. 配置 Xbox 网络

进入 **Xbox 设置 → 常规 → 网络设置 → 高级设置**：
- **IP 设置 → 手动**（直接从控制台「Xbox 配置与诊断」标签页一键复制）：
  - IPv4 地址：`192.168.1.103`（示例，以控制台显示为准）
  - 子网掩码：`255.255.255.0`
  - 网关：`192.168.1.4`（你的 Mac 局域网 IP）
- **DNS 设置 → 手动**：
  - 主 DNS：`223.5.5.5`
  - 备用 DNS：`119.29.29.29`（**切勿填主路由器 IP**，否则会绕过 Mihomo Fake-IP 劫持）
- **IPv6**：Xbox 无需手动设置，打开「测试网络连接」触发邻居发现后，`ra_daemon.py` 会自动下发单播 RA。

## CLI 命令一览

| 命令 | 需要 `sudo` | 说明 |
|---|---|---|
| `./bin/xbox-proxy discover` | 否 | 扫描默认网卡、ARP/NDP、Clash socket 并写入 `data/config.local.json` |
| `./bin/xbox-proxy status [--json]` | 否 | 输出当前双栈网关、RA、Mihomo 状态摘要 |
| `./bin/xbox-proxy apply-clash --mode global\|turbo\|smart` | 否 | 备份并同步 Clash Verge 所有 `script` 文件与热加载 Mihomo |
| `./bin/xbox-proxy benchmark [--duration 10] [--top-nodes 4] [--no-stack-tune] [--json]` | 否 | 探测 CDN 边缘并对比 `turbo` 多线聚合、单节点与 `mixed`/`gvisor` 栈 |
| `./bin/xbox-proxy restore-clash` | 否 | 还原 `data/backups/` 中的原始 Clash 配置并热加载 |
| `./bin/xbox-proxy serve [--host 127.0.0.1] [--port 9640] [--daemon\|--stop]` | 否 | 启停本地实时可视化控制台 |
| `sudo ./bin/xbox-proxy gateway-up` | 是 | 开启内核转发、ULA 别名与直连路由、`pf` NAT 与单播 IPv6 RA 守护进程 |
| `sudo ./bin/xbox-proxy gateway-down` | 是 | 发送撤回 RA、停止守护进程（含卸载 LaunchDaemon）、移除别名并恢复系统参数 |
| `./bin/xbox-proxy autostart status [--json]` | 否 | 查看 `launchd` 控制台保活、root 网关开机自启与桌面应用登录自启状态 |
| `./bin/xbox-proxy autostart install` | root 项弹窗 | 安装并启用 `launchd` `KeepAlive` 保活与开机/登录自启动 |
| `./bin/xbox-proxy autostart uninstall` | root 项弹窗 | 卸载并清理全部 `launchd` 保活与自启动服务 |
| `./macos/build_app.sh [--sign auto\|adhoc] [--install] [--dmg]` | 否 | 编译打包原生 Swift `Xbox Proxy.app`、生成图标、代码签名并构建 `.dmg` |

## 一键回滚 / Rollback

```bash
# 1. 停止双栈网关并撤回 RA / 恢复 sysctl
sudo ./bin/xbox-proxy gateway-down

# 2. 还原 Clash 原始配置（如需）
./bin/xbox-proxy restore-clash

# 3. 停止 Web 控制台
./bin/xbox-proxy serve --stop
```

并在 Xbox 高级网络设置中将 IP 与 DNS 改回 **自动**。

## 常见问题 / Troubleshooting

- **为什么 Xbox「详细网络统计信息」显示「上传速度不可用 / MTU 不可用」？**
  常见于两个原因：① Mihomo TUN 默认关闭 Endpoint-Independent NAT（Full-Cone）或 `mtu` 过大（如 `9000`），导致 Xbox Teredo/QoS/MTU 探测回包被丢弃；② `ra_daemon` 尚未拿到 Xbox `fe80::` 导致 `speedtest.xboxlive.com` 的 Fake-IPv6 掉入主路由黑洞。`v1.1.0` 起已默认开启 `tun.endpoint-independent-nat: true`、`tun.mtu <= 1500`、`fake-ip-range6` 同步及 **MLDv2 General Query** 主动唤醒探测。
- **为什么 Xbox 上 YouTube 等流媒体打不开或一直转圈？**
  当主路由器通过 DHCPv6 下发 DNS 时，Xbox 仍可能拿到被污染的公网 IP 并尝试直连 UDP 443（QUIC）。`xbox-proxy` 默认同时开启：
  1. Mihomo **SNI 域名嗅探覆写**（`sniffer`: `parse-pure-ip` + `override-destination`），从 TLS/HTTP/QUIC 握手还原真实域名并覆盖目标地址交给代理节点远端解析；
  2. Xbox **`UDP:443` QUIC 拦截回落**（`REJECT`），强制 YouTube 等流媒体回落至 TCP/TLS（HTTPS）稳定播放。
  两者均可在控制台「Xbox 配置与诊断」标签页中随时开关。
- **为什么终端 `ping` Xbox 提示 `No route to host`（errno 65）？**
  macOS 本地网络隐私权限（TCC）可能阻止未授权的终端/进程访问局域网 IP。请在 **系统设置 → 隐私与安全性 → 本地网络** 允许你的终端应用。
- **为什么 Xbox 下载速度只有约 11–12 MB/s？**
  检查控制台顶部是否提示 `100baseTX`。如果 Mac 有线网卡协商在百兆，请更换超五类/六类网线或检查交换机/路由器端口速率。
- **联机 NAT 显示「中等 / 严格」怎么办？**
  UDP-over-TCP 协议（如 AnyTLS）通常适合商店、认证与 Game Pass；若竞技 P2P 联机需要稳定 Open/FullCone NAT，建议使用支持原生 FullCone UDP 的节点，或在「智能分流」模式下让部分探测直连。
- **如何彻底避免个人隐私泄露？**
  所有本地探测配置、日志、PID 与 Clash 备份都存储在 `data/` 目录并默认被 `.gitignore` 忽略。本仓库示例代码与文档均仅使用 RFC 保留地址占位符。

## License

[MIT](LICENSE)
