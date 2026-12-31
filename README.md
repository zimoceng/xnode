# xnode (xiaov2b-node)

超轻量、完全脱离 `sing-box` 与 `sagernet/*` 依赖的 Go 原生多协议 UniProxy 节点后端，专为 `xiaoV2b` / `NewV2board` / `Xboard` 面板及小内存（1C1G / 1C2G）高吞吐 VPS 打造。

## 核心特性

- **100% 零 `sing-box` / 零 `sagernet/*` 依赖**：CI 强制门禁校验 `go list -m all` 零 `sing` 依赖，仅引入官方上游核心协议库 + 纯 Go 精简协议实现。
- **单进程原生支持 6 大现代协议**：
  | 协议 (`node_type`) | 核心实现 | 关键能力 |
  | :--- | :--- | :--- |
  | **VLESS + Vision + REALITY/TLS** (`vless`) | 官方 `xtls/reality` + 纯 Go Vision 状态机 | 支持 `X25519` & 后量子 `X25519MLKEM768`、未授权探测透明回落、无限速用户 Linux `splice(2)` 零拷贝、VLESS UDP |
  | **AnyTLS v2** (`anytls`) | 纯 Go 实现 | `sha256` O(1) 多用户鉴权、PaddingScheme 动态下发、单 TLS 多路复用、UDP-over-TCP v2、未授权回落 |
  | **Hysteria2** (`hysteria2`) | 官方 `apernet/hysteria/core/v2 v2.14.1` + `extras/v2` | Salamander 混淆、原生 `RequestInfo` 单用户精确限速与账单、热踢线不断其余用户、BT/SNI 首包审计 |
  | **Mieru** (`mieru`) | 官方 `enfein/mieru/v3 v3.40.0` | 嵌入式原生引擎、TCP/UDP、单进程零重启用户热更新 |
  | **Shadowsocks 2022** (`shadowsocks`) | 纯 Go SIP022 (`lukechampine.com/blake3`) | `aes-128-gcm` / `aes-256-gcm`、多用户 O(1) EIH 鉴权、抗重放 Salt 过滤器、TCP+UDP |
  | **Trojan** (`trojan`) | 纯 Go 实现 | TLS + TCP/UDP Associate + 首包缓冲透明回落伪装站点 |
- **生产级稳定性与运维体验**：
  - **Soga 风格多节点简写**：同面板同协议直接写 `node_id: "39,37,38"`，自动展开为独立隔离节点实例。
  - **面板宕机冷启动自愈**：将上次有效配置与用户列表以 `0600` 权限原子缓存在 `/var/lib/xiaov2b-node/cache`，即便面板返回 5xx/522 重启节点也能秒级恢复接客，待面板恢复后零丢账补报流量。
  - **流媒体 / AI 域名分流 DNS 解锁**：原生 UDP DNS 路由器，遵循上游 TTL、支持外部 Clash/Mihomo 规则文件修改自动热重载，附带 `xnode dns-test <domain>` 一键诊断。
  - **可选 SOCKS5 链式出站**：支持将指定流媒体域名通过外部家宽 SOCKS5 代理（含账密认证）转发。
  - **安全防护与资源护栏**：全量 Bogon/IPv4-mapped IPv6 Post-DNS SSRF 防护、首包 TLS SNI / HTTP Host 嗅探、明文 BT/DHT 拦截、面板路由规则与本地审计规则无损合并、单进程/单用户连接与 UDP 会话硬上限、默认 `warn` 日志彻底杜绝 `journald` 日志风暴。
  - **VLESS REALITY 本机覆盖与内置伪装**：支持面板自动下发或 `nodes[].reality` 本机覆盖（附 `xnode reality-key` 一键生成 X25519 密钥对与 ShortID）；`VLESS+TLS` / `AnyTLS` / `Trojan` 支持 `fallback_addr: "builtin"`（零 Nginx 内置标准 404 伪装回落）或外部 `127.0.0.1:80`。
  - **纯 Go 内置自动证书（零 `lego` 臃肿依赖）**：基于 `golang.org/x/crypto/acme` 原生支持 `cert_mode: http`（HTTP-01）与 `cert_mode: dns`（原生 Cloudflare v4 REST API DNS-01，支持泛域名与无 80 端口环境），支持 `cert_domain` / `cert_key_length` (`ec-256`/`ec-384`/`2048`/`4096`)，到期前 30 天后台零停机自动热续签。
  - **内置 `xnode` 终端交互控制面板**：支持仪表盘、向导式新增节点、保存前 `-check` 防呆校验、`cert` 证书状态、`dns-test`、Hysteria2 端口跳跃规则助手与一键升级。

## 快速安装

```bash
installer=$(mktemp) &&
trap 'rm -f -- "$installer"' EXIT &&
curl -qfsSL --proto '=https' -o "$installer" \
  'https://raw.githubusercontent.com/zimoceng/xnode/main/scripts/install.sh' &&
bash "$installer"
```

安装完成后，在终端直接输入 `xnode` 即可打开交互控制面板，或使用快捷子命令：

```bash
xnode status                  # 查看运行状态、RSS 内存、监听端口、NTP 与 BBR 自检
xnode add                     # 向导式新增/追加节点（支持 6 协议及 node_id: 39,37,38）
xnode edit                    # 编辑配置（保存前自动 -check 校验并备份 .bak）
xnode restart                 # 防呆安全重启（配置有误不中断现网）
xnode cert                    # 查看自动申请/托管的 TLS 证书状态与剩余有效期
xnode reality-key             # 一键生成 VLESS REALITY X25519 密钥对与 ShortID
xnode dns-test netflix.com    # 实时测试域名解锁 DNS 命中规则与解析 IP
xnode porthop 20000-30000 443 # 生成或配置 Hysteria2 UDP 端口跳跃 DNAT 规则
xnode report                  # 查看最近流量上报、热更新与告警记录
xnode update                  # 检查并一键升级至 GitHub 最新 Release
```

## 开源许可证

本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，详见 [LICENSE](LICENSE)。

致谢上游开源协议组件：
- [enfein/mieru](https://github.com/enfein/mieru) (GPL-3.0)
- [apernet/hysteria](https://github.com/apernet/hysteria) (MIT)
- [XTLS/REALITY](https://github.com/XTLS/REALITY) (MPL-2.0)
