# PRODUCT.md — xbox-proxy

## Product Purpose
`xbox-proxy` is a local macOS **Dual-Stack (IPv4 + IPv6) Transparent Side-Gateway** and **Live Visual Operations Console** for Xbox consoles running behind a Clash/Mihomo core (such as Clash Verge Rev).

Because Xbox OS provides no HTTP/SOCKS proxy settings and no manual IPv6 gateway/DNS UI, `xbox-proxy` solves both stacks cleanly without touching other devices on the LAN:
- **IPv4**: Xbox points its manual gateway at the Mac LAN IP; public DNS queries are intercepted by Mihomo TUN `dns-hijack`.
- **IPv6**: A pure-stdlib root daemon advertises **unicast** RFC 4861/4191/8106 ICMPv6 Router Advertisements exclusively to the Xbox link-local address (`fe80::...`), combining a dedicated ULA `/64` prefix (`fd58:626f:7836::/64`) with longest-prefix Route Information Options (`fdfe:dcba:9876::/64`, `2000::/3`, `::/0`) and a dynamic NDP watcher for global unicast `/128`s.

## Primary Users & Usage Scene
- Home Xbox players and macOS power users already running Clash Verge Rev / Mihomo in TUN mode on macOS.
- Used in desktop browser windows (`1280px`–`1440px+`, plus narrow split-screen windows down to `390px`) during setup, node switching, latency checks, live traffic debugging, and instant rollback.
- Both **Light** and **Dark** ambient room contexts matter (bright daytime desk vs dim living-room TV session); the console respects `prefers-color-scheme` and offers a manual theme toggle.

## Surface Mode
- **Web Console (`xbox_proxy/web/`)**: **Operate** — precision, scanability, native-feeling controls, high data legibility, instant state feedback, zero decorative clutter.
- **Docs (`README.md`, `docs/ARCHITECTURE.md`)**: **Read** — clear structure, exact commands, Mermaid architecture diagrams, troubleshooting tables, RFC placeholders only.

## Core Capabilities Exposed in Console
1. **Top Control Bar**: Live status indicators (Mihomo TUN, IPv4 forwarding, IPv6 unicast RA), routing mode switch (`全局代理 100%` / `智能分流`), theme switch, and primary lifecycle actions (`同步 Clash 规则`, `启动双栈网关`, `停止并回滚`).
2. **Inline Privilege Fallback**: When macOS password prompt is cancelled or unavailable, reveal copyable `sudo` commands directly inline — never browser `alert()` dialogs.
3. **Dual-Stack Topology & Live Throughput**: Crisp SVG flow path (`Xbox [IPv4 + IPv6]` → `Mac 旁路由 [NIC + RA]` → `Mihomo TUN` → `Xbox 节点`) highlighting active hops, live down/up speeds, 60-sample dual-line SVG throughput chart, IPv4/IPv6 active session counters, and automatic `100baseTX` link-speed bottleneck notice.
4. **Xbox Node Selector**: Lists all nodes in the `Xbox` group with UDP capability indicator, latency (`ms`) readout, concurrent delay testing (`全部测速`), and one-click selection.
5. **Tabbed Live Inspector**:
   - **实时连接**: Scope toggle (`Xbox 流量` / `全部连接`), stack filter (`全部` / `IPv4` / `IPv6`), live text search, sortable/scannable connection table, per-connection close, and bulk `断开全部 Xbox 连接`.
   - **规则命中**: Live `hitCount` and `hitAt` readouts from Mihomo `/rules` for every Xbox IPv4/IPv6 rule.
   - **Xbox 配置与诊断**: Copy-ready Xbox manual IP/Mask/Gateway/DNS fields, preflight checklist, `重新扫描局域网 / 探测 Xbox IPv6` trigger, Clash restore button, and editable config form persisted via `POST /api/config`.

## Privacy & Security Constraints
- Console binds to `127.0.0.1:9640` by default.
- Zero real personal MAC addresses, ISP IPv6 prefixes, link-local addresses, Clash profile IDs, or proxy credentials appear in any committed file, doc, screenshot fixture, or placeholder.
- Runtime configuration lives strictly inside gitignored `data/`.
