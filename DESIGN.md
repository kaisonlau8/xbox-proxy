# DESIGN.md — xbox-proxy Web Console

## Aesthetic Direction
**Precision Network Workbench** (Impeccable **Operate** mode).
Calm, utilitarian, high-contrast neutral surfaces inspired by macOS System Settings and disciplined observability consoles. Zero neon halos, zero glassmorphism, zero gradient text, zero emoji icon substitutes, zero nested card boxes.

## Theme System
Follows `@media (prefers-color-scheme: dark)` by default with an explicit `[data-theme="light" | "dark"]` attribute toggled from the top bar and persisted in `localStorage`.

### Color Tokens

| Token | Light | Dark | Usage |
|---|---|---|---|
| `--bg-canvas` | `#f3f4f6` | `#0d1117` | Page background |
| `--bg-surface` | `#ffffff` | `#161b22` | Primary panels, top bar, tables |
| `--bg-subtle` | `#f8f9fb` | `#1c222b` | Toolbars, table header, sunken tracks |
| `--bg-hover` | `#eef0f4` | `#232a35` | Row/button hover |
| `--border` | `#dde1e7` | `#2b3340` | Crisp 1px hairlines |
| `--border-strong` | `#c5cbd4` | `#3d4757` | Control borders, focus base |
| `--text-primary` | `#14181f` | `#e8edf3` | Headings, values, primary labels |
| `--text-secondary` | `#4c5563` | `#9aa5b4` | Secondary labels, descriptions |
| `--text-muted` | `#636d7c` | `#8490a1` | Placeholders, timestamps (≥4.5:1) |
| `--accent` | `#107c41` | `#3fb975` | Xbox-aligned emerald for primary CTA, active hops, OK state |
| `--accent-soft` | `#e7f4ec` | `rgba(63, 185, 117, 0.14)` | Selected node row / active pill fill |
| `--accent-text` | `#0d6836` | `#65d494` | High-contrast text on `--accent-soft` |
| `--accent-hover` | `#0c6635` | `#52c986` | Primary button hover |
| `--ipv4` | `#475569` | `#94a3b8` | IPv4 badge & chart series |
| `--ipv6` | `#1d4ed8` | `#60a5fa` | IPv6 badge, download series & ULA/GUA tag |
| `--ipv6-soft` | `#e8f0fe` | `rgba(96, 165, 250, 0.14)` | IPv6 pill surface |
| `--warn` | `#a14b07` | `#f59e0b` | Fast Ethernet 100M / partial state warning |
| `--warn-soft` | `#fef4e6` | `rgba(245, 158, 11, 0.14)` | Warning banner surface |
| `--danger` | `#b91c1c` | `#f87171` | Destructive action / error state |
| `--danger-soft` | `#fdecec` | `rgba(248, 113, 113, 0.14)` | Error banner surface |

## Typography
- **UI Sans**: `-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif`
- **Data Mono**: `ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Monaco, monospace` — used **only** for IP addresses, MACs, CIDRs, ports, shell commands, latency (`ms`), rule payloads, and throughput (`bps`/`B`). Always paired with `font-variant-numeric: tabular-nums`.
- **Fixed `rem` scale** (1.125–1.2 steps):
  - `1.0625rem` (17px) / 600 — App brand title
  - `0.9375rem` (15px) / 600 — Panel headings
  - `0.8125rem` (13px) / 500–400 — Body, table cells, controls
  - `0.75rem` (12px) / 500 — Badges, headers, metadata, helper text
  - `1.25rem` (20px) / 600 mono — Live throughput readouts (tabular)

## Layout Structure
- Max container width `1400px`, outer padding `16px`–`24px`, sticky `56px` top bar with bottom hairline.
- **No nested cards**: top-level panels use `1px solid var(--border)` + `8px` radius on `--bg-surface`; internal divisions use `1px` horizontal/vertical hairlines and `--bg-subtle` tracks.
- Main desktop grid (`>= 1024px`):
  1. Optional inline alert bar (Fast Ethernet `100baseTX` warning, SSE disconnect notice, or inline `sudo` command recovery drawer).
  2. Primary band: **Dual-Stack Topology + Live Throughput Panel** (fluid full width, two-column interior divided by a vertical hairline: SVG hop diagram left, rolling 60-sample dual-line chart & stats right).
  3. Secondary band: **Xbox 代理节点** horizontal/grid panel (single clean container with hairline-separated node tiles).
  4. Main workspace band: **Tabbed Live Inspector** (`实时连接` / `规则命中` / `Xbox 配置与诊断`) with full-width responsive table scroll container.
- Responsive breakpoints:
  - `<= 1023px`: topology interior stacks vertically; top bar wraps cleanly into two rows.
  - `<= 640px`: controls stay ≥36px tap height; tabs scroll horizontally; tables scroll horizontally without clipping page width.

## Component Rules
- **Buttons**: `32px` height (desktop), `6px` radius, `1px` border, `150ms` ease transition on `background-color` / `border-color` / `color`. Primary uses solid `--accent` with crisp white/dark-ink contrast; secondary uses `--bg-surface`; destructive uses subtle outline shifting to `--danger-soft` on hover.
- **Icons**: Authored inline SVG icons (`14px`–`16px`, `stroke-width="1.75"`, `fill="none"`, `stroke-linecap="round"`, `stroke-linejoin="round"`). Zero emojis.
- **States**: Every interactive surface handles default, hover, `:focus-visible`, active, disabled, loading (subtle pulsing bar / button label), empty (actionable guidance), and error (names cause + inline recovery action).
- **Browser Surfaces**: Explicit `color-scheme`, themed `::selection`, `caret-color`, `:focus-visible` ring, `text-underline-offset`, and subtle thin scrollbars.
- **No Kicker / Eyebrow Labels**: Section headings carry their own weight directly.
- **No Colored Side Stripes**: Alerts and callouts use `1px` neutral/semantic border + tinted surface + inline SVG icon, never thick `border-left`.
- **Motion**: `150ms–200ms` state transitions only; active topology dashes animate gently (`@media (prefers-reduced-motion: reduce)` disables all animations).
