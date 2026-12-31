#!/usr/bin/env bash
set -euo pipefail

# xiaov2b-node 生产级一键安装与升级脚本 (Zero sing-box / 6 协议原生 Go 引擎)
# 支持: GitHub Releases 按架构自动下载 + SHA-256 校验 / 自定义 URL / 本地二进制

SERVICE_NAME="xiaov2b-node"
BIN_PATH="/usr/local/bin/xiaov2b-node"
CLI_PATH="/usr/local/bin/xnode"
CONF_DIR="/etc/xiaov2b-node"
CONF_FILE="${CONF_DIR}/config.yml"
CACHE_DIR="/var/lib/xiaov2b-node/cache"
CERT_DIR="/var/lib/xiaov2b-node/certs"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

DEFAULT_REPO="zimoceng/xnode"
GH_REPO="${DEFAULT_REPO}"
VERSION="latest"
GH_TOKEN=""
DOWNLOAD_URL=""
LOCAL_BINARY=""
CONFIG_SOURCE=""

usage() {
  cat <<EOF
用法:
  # 1. 从 GitHub Releases 自动下载最新版本（公开仓库免 Token）
  bash install.sh [--repo owner/repo] [--version latest|v1.0.0]

  # 2. 从私有 GitHub 仓库下载
  bash install.sh --repo owner/repo --gh-token ghp_xxx [--version latest|v1.0.0]

  # 3. 从指定 HTTPS 链接或本地二进制安装
  bash install.sh --url https://your-host/xiaov2b-node-linux-amd64
  bash install.sh --binary /path/to/xiaov2b-node-linux-amd64

可选参数:
  --repo <owner/repo>  GitHub 仓库（默认: ${DEFAULT_REPO}）
  --version <tag>      版本标签，例如 latest 或 v1.0.0（默认: latest）
  --gh-token <token>   私有仓库下载用只读 GitHub Token（或设置环境变量 GH_TOKEN）
  --url <https://>     直接指定二进制下载地址
  --binary <file>      直接安装本地二进制文件
  --config <file>      可选，自动复制指定配置文件到 ${CONF_FILE}
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)     GH_REPO="${2:-}"; shift 2 ;;
    --version)  VERSION="${2:-}"; shift 2 ;;
    --gh-token) GH_TOKEN="${2:-}"; shift 2 ;;
    --url)      DOWNLOAD_URL="${2:-}"; shift 2 ;;
    --binary)   LOCAL_BINARY="${2:-}"; shift 2 ;;
    --config)   CONFIG_SOURCE="${2:-}"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *) echo "[ERROR] 未知参数: $1"; usage; exit 1 ;;
  esac
done

GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] 请使用 root 权限运行本脚本"
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "[ERROR] 不支持的 CPU 架构: $ARCH"; exit 1 ;;
esac

ASSET_NAME="xiaov2b-node-linux-${GOARCH}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT
TMP_BIN="${TMP_DIR}/${ASSET_NAME}"

download_from_github() {
  local api_url release_json asset_id sha_asset_id expected_sha actual_sha
  if [[ "$VERSION" == "latest" ]]; then
    api_url="https://api.github.com/repos/${GH_REPO}/releases/latest"
  else
    api_url="https://api.github.com/repos/${GH_REPO}/releases/tags/${VERSION}"
  fi

  if [[ -n "$GH_TOKEN" ]]; then
    echo "正在通过 GitHub API（鉴权模式）获取 ${GH_REPO} (${VERSION})..."
    release_json="$(curl -qfsSL --retry 3 --connect-timeout 15 \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      "$api_url")"
    asset_id="$(printf '%s' "$release_json" | awk -v name="\"name\": \"${ASSET_NAME}\"" '
      /"id":/ { id=$2; gsub(/,/, "", id) }
      $0 ~ name { print id; exit }
    ')"
    if [[ -z "$asset_id" ]]; then
      echo "[ERROR] 未在 ${GH_REPO} (${VERSION}) Release 中找到附件 ${ASSET_NAME}"
      exit 1
    fi
    curl -qfsSL --retry 3 --connect-timeout 15 \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "$TMP_BIN" \
      "https://api.github.com/repos/${GH_REPO}/releases/assets/${asset_id}"

    sha_asset_id="$(printf '%s' "$release_json" | awk '
      /"id":/ { id=$2; gsub(/,/, "", id) }
      /"name": "sha256sums.txt"/ { print id; exit }
    ')"
    if [[ -n "$sha_asset_id" ]]; then
      curl -qfsSL --retry 3 --connect-timeout 15 \
        -H "Authorization: Bearer ${GH_TOKEN}" \
        -H "Accept: application/octet-stream" \
        -o "${TMP_DIR}/sha256sums.txt" \
        "https://api.github.com/repos/${GH_REPO}/releases/assets/${sha_asset_id}" || true
    fi
  else
    local base_url
    if [[ "$VERSION" == "latest" ]]; then
      base_url="https://github.com/${GH_REPO}/releases/latest/download"
    else
      base_url="https://github.com/${GH_REPO}/releases/download/${VERSION}"
    fi
    echo "正在下载 ${base_url}/${ASSET_NAME} ..."
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -o "$TMP_BIN" "${base_url}/${ASSET_NAME}"
    curl -qfsSL --retry 2 --connect-timeout 10 --proto '=https' \
      -o "${TMP_DIR}/sha256sums.txt" "${base_url}/sha256sums.txt" 2>/dev/null || true
  fi

  if [[ -s "${TMP_DIR}/sha256sums.txt" ]] && command -v sha256sum >/dev/null 2>&1; then
    expected_sha="$(awk -v f="$ASSET_NAME" '$2 == f {print $1}' "${TMP_DIR}/sha256sums.txt" | head -n 1)"
    if [[ -n "$expected_sha" ]]; then
      actual_sha="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
      if [[ "$expected_sha" != "$actual_sha" ]]; then
        echo "[ERROR] SHA-256 校验失败! 期望=${expected_sha} 实际=${actual_sha}"
        exit 1
      fi
      echo "SHA-256 完整性校验通过: ${actual_sha}"
    fi
  fi
}

echo "=== 1. 获取并安装 xiaov2b-node (${GOARCH}) ==="
if [[ -n "$LOCAL_BINARY" ]]; then
  if [[ ! -f "$LOCAL_BINARY" ]]; then
    echo "[ERROR] 找不到本地二进制文件: $LOCAL_BINARY"
    exit 1
  fi
  cp "$LOCAL_BINARY" "$TMP_BIN"
elif [[ -n "$DOWNLOAD_URL" ]]; then
  echo "正在下载: $DOWNLOAD_URL"
  curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' -o "$TMP_BIN" "$DOWNLOAD_URL"
else
  download_from_github
fi

chmod 0755 "$TMP_BIN"
if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
  systemctl stop "$SERVICE_NAME"
fi
install -m 0755 "$TMP_BIN" "$BIN_PATH"
"$BIN_PATH" -v

install_cli_panel() {
  local script_dir cli_tmp cli_url src_path
  cli_tmp="${TMP_DIR}/xnode.sh"
  src_path="${BASH_SOURCE[0]:-}"
  script_dir=""
  if [[ -n "$src_path" && -f "$src_path" ]]; then
    script_dir="$(cd "$(dirname "$src_path")" 2>/dev/null && pwd || true)"
  fi

  if [[ -n "$script_dir" && -f "${script_dir}/xnode.sh" ]]; then
    cp "${script_dir}/xnode.sh" "$cli_tmp"
  elif [[ -n "$GH_TOKEN" ]]; then
    local api_url release_json cli_asset_id
    if [[ "$VERSION" == "latest" ]]; then
      api_url="https://api.github.com/repos/${GH_REPO}/releases/latest"
    else
      api_url="https://api.github.com/repos/${GH_REPO}/releases/tags/${VERSION}"
    fi
    release_json="$(curl -qfsSL --retry 2 --connect-timeout 10 \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      "$api_url" 2>/dev/null || true)"
    cli_asset_id="$(printf '%s' "$release_json" | awk '
      /"id":/ { id=$2; gsub(/,/, "", id) }
      /"name": "xnode.sh"/ { print id; exit }
    ')"
    if [[ -n "$cli_asset_id" ]]; then
      curl -qfsSL --retry 2 --connect-timeout 10 \
        -H "Authorization: Bearer ${GH_TOKEN}" \
        -H "Accept: application/octet-stream" \
        -o "$cli_tmp" \
        "https://api.github.com/repos/${GH_REPO}/releases/assets/${cli_asset_id}" 2>/dev/null || true
    fi
  else
    if [[ "$VERSION" == "latest" ]]; then
      cli_url="https://raw.githubusercontent.com/${GH_REPO}/main/scripts/xnode.sh"
    else
      cli_url="https://github.com/${GH_REPO}/releases/download/${VERSION}/xnode.sh"
    fi
    curl -qfsSL --retry 2 --connect-timeout 10 --proto '=https' -o "$cli_tmp" "$cli_url" 2>/dev/null \
      || curl -qfsSL --retry 2 --connect-timeout 10 --proto '=https' -o "$cli_tmp" "https://raw.githubusercontent.com/${GH_REPO}/main/scripts/xnode.sh" 2>/dev/null \
      || true
  fi

  if [[ -s "$cli_tmp" ]]; then
    tr -d '\r' < "$cli_tmp" > "${cli_tmp}.lf"
    install -m 0755 "${cli_tmp}.lf" "$CLI_PATH"
    echo "已安装终端控制面板命令: ${CLI_PATH}（输入 xnode 即可呼出）"
  else
    echo "[WARN] 未能下载 xnode.sh 控制面板（不影响核心服务正常运行）"
  fi
}

install_cli_panel

echo "=== 2. 创建系统运行用户、配置与冷启动缓存目录 ==="
if ! id -u "$SERVICE_NAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_NAME"
fi
mkdir -p "${CONF_DIR}/rules" "${CONF_DIR}/certs" "${CACHE_DIR}" "${CERT_DIR}"
chown -R root:"$SERVICE_NAME" "$CONF_DIR"
chmod 0750 "$CONF_DIR" "${CONF_DIR}/rules" "${CONF_DIR}/certs"
chown -R "${SERVICE_NAME}:${SERVICE_NAME}" "/var/lib/xiaov2b-node"
chmod 0750 "/var/lib/xiaov2b-node" "${CACHE_DIR}" "${CERT_DIR}"

if [[ ! -f "${CONF_DIR}/rules/streaming.example.list" ]]; then
  cat > "${CONF_DIR}/rules/streaming.example.list" <<'EOF'
# xiaov2b-node 流媒体 / AI 解锁规则模板（兼容 Clash/Mihomo 与纯域名列表，修改后自动热加载）
DOMAIN-SUFFIX,netflix.com
DOMAIN-SUFFIX,nflxvideo.net
DOMAIN-SUFFIX,disneyplus.com
DOMAIN-SUFFIX,bamgrid.com
DOMAIN-SUFFIX,openai.com
DOMAIN-SUFFIX,chatgpt.com
DOMAIN-SUFFIX,claude.ai
DOMAIN-SUFFIX,anthropic.com
EOF
  chown root:"$SERVICE_NAME" "${CONF_DIR}/rules/streaming.example.list"
  chmod 0640 "${CONF_DIR}/rules/streaming.example.list"
fi

if [[ -n "$CONFIG_SOURCE" && -f "$CONFIG_SOURCE" ]]; then
  cp "$CONFIG_SOURCE" "$CONF_FILE"
  chown root:"$SERVICE_NAME" "$CONF_FILE"
  chmod 0640 "$CONF_FILE"
elif [[ ! -f "$CONF_FILE" ]]; then
  cat > "$CONF_FILE" <<'EOF'
# xiaov2b-node 多协议配置文件（运行 `xnode add` 可用向导交互添加节点，`xnode reality-key` 生成 REALITY 密钥）
# 协议选择 (node_type): vless | anytls | hysteria2 | mieru | shadowsocks | trojan
# 证书模式 (cert_mode): reality (VLESS免证书) | http (80端口自动申请) | dns (Cloudflare自动申请) | file | selfsigned

log:
  level: warn
  format: text

cache_dir: /var/lib/xiaov2b-node/cache
cert_dir: /var/lib/xiaov2b-node/certs

runtime:
  gomemlimit: 512MiB
  gogc: 80
  max_conns: 8192
  max_conns_per_user: 256
  max_udp_sessions_per_user: 64
  handshake_timeout: 10s

dns:
  strategy: prefer_ipv4
  min_ttl: 30s
  max_ttl: 300s
  negative_ttl: 15s
  timeout: 5s
  # 如需流媒体/AI DNS 解锁，取消注释以下配置并用 `xnode dns-test netflix.com` 验证：
  # unlock_rules:
  #   - name: "streaming-unlock"
  #     dns: "10.0.0.53:53"
  #     rule_files:
  #       - "/etc/xiaov2b-node/rules/streaming.example.list"

audit:
  sniff: true

nodes:
  # ===== 默认示例: VLESS + Vision + REALITY（免申请证书）=====
  # 若需切换协议，直接改 node_type 或取消下方对应协议块注释；同面板多节点可写 node_id: "39,37,38"
  - name: "vless-reality"
    panel_url: "https://panel.example.com"
    panel_token: "REPLACE_WITH_YOUR_TOKEN"
    node_id: "1"
    node_type: "vless"
    report_mode: auto
    pull_interval: 60
    push_interval: 60
    cert_mode: reality
    flow: "xtls-rprx-vision"
    # 若面板未填 REALITY 参数，可取消以下注释覆盖（用 `xnode reality-key` 生成）：
    # reality:
    #   dest: "gateway.icloud.com:443"
    #   server_names: ["gateway.icloud.com"]
    #   private_key: "REPLACE_WITH_PRIVATE_KEY"
    #   short_ids: ["a1b2c3d4"]
    tcp_idle_timeout: 5m
    udp_idle_timeout: 2m
    block_private_ip: true
    block_bt: true
    enforce_device_limit: true

  # ===== 可选示例: VLESS + TLS / AnyTLS / Trojan 自动证书 (http 或 dns Cloudflare) =====
  # - name: "vless-tls-auto"
  #   panel_url: "https://panel.example.com"
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: "2"
  #   node_type: "vless"            # 或 anytls / trojan / hysteria2
  #   flow: "xtls-rprx-vision"
  #   cert_mode: "dns"              # http (80端口) | dns (Cloudflare DNS-01) | file | selfsigned
  #   cert_domain: "jp1.example.com"
  #   cert_key_length: "ec-256"     # ec-256 | ec-384 | 2048 | 4096
  #   dns_provider: "cloudflare"
  #   dns_env:
  #     CF_DNS_API_TOKEN: "REPLACE_WITH_CF_TOKEN"
  #   fallback_addr: "builtin"      # 内置 Nginx 404 伪装，或填 127.0.0.1:80

  # ===== 可选示例: Hysteria2 / Mieru / Shadowsocks 2022 =====
  # - name: "hy2-main"
  #   panel_url: "https://panel.example.com"
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: "3"
  #   node_type: "hysteria2"
  #   cert_mode: "selfsigned"
  # - name: "mieru-main"
  #   panel_url: "https://panel.example.com"
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: "4"
  #   node_type: "mieru"
  #   mtu: 1400
  # - name: "ss2022-main"
  #   panel_url: "https://panel.example.com"
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: "5"
  #   node_type: "shadowsocks"
EOF
  chown root:"$SERVICE_NAME" "$CONF_FILE"
  chmod 0640 "$CONF_FILE"
  echo "[TIP] 已生成多协议模板配置 ${CONF_FILE}，请输入 xnode 进入交互向导或运行 xnode edit 编辑"
fi

echo "=== 3. 写入高可用 Systemd 安全沙箱单元 ==="
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=xiaoV2b-Node Zero-Sing Ultra-Lightweight Multi-Protocol Backend
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=${SERVICE_NAME}
Group=${SERVICE_NAME}
ExecStart=${BIN_PATH} -c ${CONF_FILE}
Restart=always
RestartSec=3s
LimitNOFILE=1048576
TasksMax=infinity
StateDirectory=xiaov2b-node
StateDirectoryMode=0750
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=${CONF_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"

echo "=== 4. 关键运行环境自检（NTP 与 BBR） ==="
if command -v timedatectl >/dev/null 2>&1; then
  SYNCED="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
  echo "NTP 时钟同步状态: ${SYNCED}"
  if [[ "$SYNCED" != "yes" ]]; then
    echo "[WARN] 系统时钟尚未完成 NTP 同步！REALITY/Mieru/SS-2022 均依赖准确时间戳，请尽快启用 chrony 或 systemd-timesyncd。"
  fi
fi
CC="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
QDISC="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)"
echo "内核拥塞控制: ${CC} / 队列调度: ${QDISC}"
if [[ "$CC" != "bbr" || "$QDISC" != "fq" ]]; then
  echo "[WARN] 建议开启 BBR + FQ 以获得最佳高延迟单线程吞吐。"
fi

echo "=== 5. 校验配置并启动服务 ==="
if grep -q "REPLACE_WITH_YOUR_TOKEN" "$CONF_FILE"; then
  echo "[INFO] 检测到模板占位配置，暂不启动服务。您可以直接输入 xnode 进入向导配置，或编辑 ${CONF_FILE} 后执行："
  echo "  xnode restart"
else
  "$BIN_PATH" -check -c "$CONF_FILE"
  systemctl restart "$SERVICE_NAME"
  sleep 2
  systemctl status "$SERVICE_NAME" --no-pager -l
fi

echo ""
echo "=========================================================="
echo " 安装完成！终端直接输入 xnode 即可呼出交互控制面板"
echo " 常用命令: xnode status | add | edit | restart | dns-test | update"
echo "=========================================================="
