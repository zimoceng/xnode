#!/usr/bin/env bash
set -euo pipefail

# xnode - xiaov2b-node 多协议节点终端交互控制面板与快捷管理命令
# 用法: 直接运行 `xnode` 进入交互菜单，或使用:
#   xnode status|start|stop|restart|log|report|add|edit|config|check|cert|reality-key|dns-test|porthop|update|uninstall

SERVICE_NAME="xiaov2b-node"
BIN_PATH="/usr/local/bin/xiaov2b-node"
CLI_PATH="/usr/local/bin/xnode"
CONF_DIR="/etc/xiaov2b-node"
CONF_FILE="${CONF_DIR}/config.yml"
CACHE_DIR="/var/lib/xiaov2b-node/cache"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
DEFAULT_REPO="zimoceng/xnode"
GH_REPO="${XNODE_REPO:-${DEFAULT_REPO}}"

RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
CYAN="\033[36m"
BOLD="\033[1m"
DIM="\033[2m"
PLAIN="\033[0m"

info()  { echo -e "${CYAN}[INFO]${PLAIN} $*"; }
ok()    { echo -e "${GREEN}[OK]${PLAIN} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${PLAIN} $*" >&2; }
err()   { echo -e "${RED}[ERROR]${PLAIN} $*" >&2; }

# 使用 Go 解析生效 YAML 字段判断是否存在占位密钥（忽略注释，兼容 <=v1.1.4 旧二进制回退，P1-1）
# 返回码: 0=已配置, 2=存在生效占位符, 1=解析失败
check_config_placeholder() {
  local cfg="${1:-${CONF_FILE}}"
  local err_out rc=0
  err_out="$("${BIN_PATH}" -check-placeholder -c "${cfg}" 2>&1)" || rc=$?
  if [[ "${rc}" -eq 2 && "${err_out}" == *"flag provided but not defined"* ]]; then
    if grep -Ev '^[[:space:]]*#' "${cfg}" 2>/dev/null | grep -q "REPLACE_WITH_YOUR_TOKEN"; then
      return 2
    fi
    return 0
  fi
  return "${rc}"
}

# 脚本级临时文件清理器（捕获 EXIT/INT/TERM 且信号处理显式退出，杜绝 Ctrl+C 遗留明文密钥临时文件，H-3/H-4）
CLEANUP_PATHS=()
register_cleanup() {
  CLEANUP_PATHS+=("$1")
}
cleanup_all() {
  local p
  for p in "${CLEANUP_PATHS[@]+"${CLEANUP_PATHS[@]}"}"; do
    if [[ -n "${p}" && -e "${p}" ]]; then
      rm -rf -- "${p}" 2>/dev/null || true
    fi
  done
}
install_cleanup_traps() {
  trap cleanup_all EXIT
  trap 'cleanup_all; exit 130' INT
  trap 'cleanup_all; exit 143' TERM
}
install_cleanup_traps

if [[ ! "${GH_REPO}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  err "非法的 XNODE_REPO 环境变量: ${GH_REPO}（必须为 owner/repo 格式）"
  exit 1
fi

require_root() {
  if [[ ${EUID} -ne 0 ]]; then
    err "请使用 root 权限运行 xnode（例如 sudo xnode）"
    exit 1
  fi
}

require_bin() {
  if [[ ! -x "${BIN_PATH}" ]]; then
    err "未检测到 ${BIN_PATH}，请先执行安装或升级（xnode update）"
    return 1
  fi
}

get_local_version() {
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" -v 2>/dev/null || echo "unknown"
  else
    echo "未安装"
  fi
}

get_local_tag() {
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" -v 2>/dev/null | awk '{print $2}' || echo ""
  fi
}

yaml_escape() {
  local s="$1"
  # 剔除换行与控制字符，转义反斜杠与双引号，彻底杜绝 YAML 注入
  s="$(printf '%s' "$s" | tr -d '\000-\037\177')"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

show_dashboard() {
  local ver_line state_raw state_str pid rss_kb rss_mb etime
  local check_out nodes_str listen_str conn_cnt ntp_sync cc qdisc

  ver_line="$(get_local_version)"

  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    pid="$(systemctl show -p MainPID --value "${SERVICE_NAME}" 2>/dev/null || true)"
    if [[ -n "${pid}" && "${pid}" != "0" ]]; then
      rss_kb="$(ps -o rss= -p "${pid}" 2>/dev/null | awk '{print $1}' || echo 0)"
      etime="$(ps -o etime= -p "${pid}" 2>/dev/null | awk '{print $1}' || echo "-")"
      rss_mb="$(awk -v k="${rss_kb:-0}" 'BEGIN { printf "%.1f", k/1024.0 }')"
      state_str="${GREEN}运行中${PLAIN} (PID: ${pid} | 运行: ${etime} | 内存: ${rss_mb} MiB)"
    else
      state_str="${GREEN}运行中${PLAIN}"
    fi
  else
    state_raw="$(systemctl is-active "${SERVICE_NAME}" 2>/dev/null || echo "inactive")"
    state_str="${RED}未运行 (${state_raw})${PLAIN}"
  fi

  if [[ -x "${BIN_PATH}" && -f "${CONF_FILE}" ]]; then
    if check_out="$("${BIN_PATH}" -check -c "${CONF_FILE}" 2>/dev/null)"; then
      local ph_rc=0
      check_config_placeholder "${CONF_FILE}" || ph_rc=$?
      if [[ "${ph_rc}" -eq 2 ]]; then
        nodes_str="${YELLOW}模板未配置（请选 5 进入配置向导）${PLAIN}"
      else
        check_out="${check_out%%$'\n'*}"
        nodes_str="${GREEN}${check_out#config OK }${PLAIN}"
      fi
    else
      check_out="$("${BIN_PATH}" -check -c "${CONF_FILE}" 2>&1 || true)"
      nodes_str="${RED}配置校验失败: ${check_out}${PLAIN}"
    fi
  else
    nodes_str="${YELLOW}缺少配置文件 ${CONF_FILE}${PLAIN}"
  fi

  if command -v ss >/dev/null 2>&1; then
    listen_str="$(ss -tulnp 2>/dev/null | awk '/xiaov2b-node/ {
      proto=toupper($1); addr=$5;
      if (seen[addr"/"proto]++ == 0) {
        out = (out ? out ", " : "") addr "/" proto
      }
    } END { print out }')"
    conn_cnt="$(ss -tnp state established 2>/dev/null | grep -c 'xiaov2b-node' || true)"
  else
    listen_str=""
    conn_cnt="0"
  fi
  if [[ -z "${listen_str}" ]]; then
    listen_str="${DIM}无监听端口${PLAIN}"
  else
    listen_str="${CYAN}${listen_str}${PLAIN} (活跃 TCP: ${conn_cnt})"
  fi

  ntp_sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "unknown")"
  cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")"
  qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "unknown")"

  local ntp_badge cc_badge
  if [[ "${ntp_sync}" == "yes" ]]; then
    ntp_badge="${GREEN}NTP=yes${PLAIN}"
  else
    ntp_badge="${RED}NTP=${ntp_sync}${PLAIN}"
  fi
  if [[ "${cc}" == "bbr" && "${qdisc}" == "fq" ]]; then
    cc_badge="${GREEN}${cc}/${qdisc}${PLAIN}"
  else
    cc_badge="${YELLOW}${cc}/${qdisc}${PLAIN}"
  fi

  echo -e "${CYAN}${BOLD}================ xnode 控制面板 =================${PLAIN}"
  echo -e " 版本信息 : ${ver_line}"
  echo -e " 运行状态 : ${state_str}"
  echo -e " 节点清单 : ${nodes_str}"
  echo -e " 监听端口 : ${listen_str}"
  echo -e " 环境自检 : ${ntp_badge} | 拥塞队列: ${cc_badge}"
  echo -e "${CYAN}-------------------------------------------------${PLAIN}"
}

cmd_check() {
  require_bin || return 1
  if [[ ! -f "${CONF_FILE}" ]]; then
    err "找不到配置文件: ${CONF_FILE}"
    return 1
  fi
  local ph_rc=0
  check_config_placeholder "${CONF_FILE}" || ph_rc=$?
  if [[ "${ph_rc}" -eq 2 ]]; then
    warn "配置文件存在未替换的生效占位密钥 REPLACE_WITH_YOUR_TOKEN，请先填入真实密钥"
    return 1
  fi
  local out
  if out="$("${BIN_PATH}" -check -c "${CONF_FILE}" 2>&1)"; then
    ok "${out}"
    return 0
  else
    err "配置校验未通过：${out}"
    return 1
  fi
}

cmd_dns_test() {
  require_bin || return 1
  local domain="${1:-}"
  if [[ -z "${domain}" ]]; then
    read -rp "请输入要测试的域名（例如 netflix.com / api.openai.com）: " domain
  fi
  domain="$(echo "${domain}" | tr -d '[:space:]')"
  if [[ -z "${domain}" ]]; then
    err "域名不能为空"
    return 1
  fi
  if [[ ! -f "${CONF_FILE}" ]]; then
    err "找不到配置文件: ${CONF_FILE}"
    return 1
  fi
  info "正在使用 ${CONF_FILE} 测试域名解析与解锁分流: ${domain}"
  "${BIN_PATH}" -c "${CONF_FILE}" -dns-test "${domain}"
}

cmd_cert() {
  require_bin || return 1
  if [[ ! -f "${CONF_FILE}" ]]; then
    err "找不到配置文件: ${CONF_FILE}"
    return 1
  fi
  info "当前节点 TLS / ACME 自动证书状态："
  "${BIN_PATH}" -c "${CONF_FILE}" -cert-status
}

cmd_reality_key() {
  require_bin || return 1
  info "正在生成全新的 VLESS REALITY X25519 密钥对与 ShortID："
  echo -e "${DIM}-------------------------------------------------${PLAIN}"
  "${BIN_PATH}" -gen-reality
  echo -e "${DIM}-------------------------------------------------${PLAIN}"
  echo -e "${DIM}提示: PrivateKey 填入节点或面板服务端，PublicKey 与 ShortID 填入客户端/面板下发项。${PLAIN}"
}

cmd_porthop() {
  local range="${1:-}"
  local target_port="${2:-}"
  if [[ -z "${range}" ]]; then
    read -rp "请输入 Hysteria2 UDP 跳跃端口段（例如 20000-30000）: " range
  fi
  if [[ -z "${target_port}" ]]; then
    read -rp "请输入 Hysteria2 实际监听端口（例如 443）: " target_port
  fi
  # 严格禁止前导零，避免 Bash 八进制解析崩溃（08/09）
  if [[ ! "${range}" =~ ^[1-9][0-9]*-[1-9][0-9]*$ || ! "${target_port}" =~ ^[1-9][0-9]*$ ]]; then
    err "格式错误（不允许前导零）！示例: xnode porthop 20000-30000 443"
    return 1
  fi
  local start_p=$(( 10#${range%-*} ))
  local end_p=$(( 10#${range#*-} ))
  local tgt_p=$(( 10#${target_port} ))
  if (( start_p < 1 || end_p > 65535 || start_p >= end_p || tgt_p < 1 || tgt_p > 65535 )); then
    err "端口范围不合法: ${range} -> ${target_port}"
    return 1
  fi

  local iface=""
  iface="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
  if [[ -z "${iface}" ]]; then
    iface="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
  fi
  if [[ -z "${iface}" || ! "${iface}" =~ ^[A-Za-z0-9._:@-]+$ ]]; then
    err "无法自动识别合法默认出站网卡名（获取到: '${iface}'），请检查路由表。"
    return 1
  fi

  echo -e "${BOLD}推荐的 Hysteria2 UDP 端口跳跃规则（网卡: ${iface}，${start_p}-${end_p} -> ${tgt_p}）：${PLAIN}"
  echo ""
  echo -e "${CYAN}[方式 A: nftables (同时覆盖 IPv4/IPv6，按目标端口分链不覆盖其余节点)]${PLAIN}"
  echo "  nft -f - <<'NFT'"
  echo "  table inet xnode_hy2 {"
  echo "    chain hop_${tgt_p} {"
  echo "      iifname \"${iface}\" udp dport ${start_p}-${end_p} redirect to :${tgt_p}"
  echo "    }"
  echo "    chain prerouting {"
  echo "      type nat hook prerouting priority dstnat; policy accept;"
  echo "      jump hop_${tgt_p}"
  echo "    }"
  echo "  }"
  echo "  NFT"
  echo ""
  echo -e "${CYAN}[方式 B: iptables + ip6tables]${PLAIN}"
  echo "  iptables -t nat -A PREROUTING -i ${iface} -p udp --dport ${start_p}:${end_p} -m comment --comment \"xnode-hy2-${tgt_p}\" -j REDIRECT --to-ports ${tgt_p}"
  echo "  ip6tables -t nat -A PREROUTING -i ${iface} -p udp --dport ${start_p}:${end_p} -m comment --comment \"xnode-hy2-${tgt_p}\" -j REDIRECT --to-ports ${tgt_p}"
  echo ""

  if [[ ${EUID} -eq 0 ]]; then
    read -rp "是否立即通过 nftables/iptables 应用上述规则？[y/N]: " apply_ans
    if [[ "${apply_ans}" =~ ^[Yy]$ ]]; then
      if command -v nft >/dev/null 2>&1; then
        # 使用按端口独立子链 + 正确双引号的 iifname，避免覆盖同机其它 Hysteria2 节点并兼容含 -/./:/@ 的网卡名 (M-2)
        local hop_chain="hop_${tgt_p}"
        nft -f - <<EOF
add table inet xnode_hy2
add chain inet xnode_hy2 prerouting { type nat hook prerouting priority dstnat; policy accept; }
add chain inet xnode_hy2 ${hop_chain}
flush chain inet xnode_hy2 ${hop_chain}
add rule inet xnode_hy2 ${hop_chain} iifname "${iface}" udp dport ${start_p}-${end_p} redirect to :${tgt_p}
EOF
        if ! nft list chain inet xnode_hy2 prerouting 2>/dev/null | grep -Eq "(^|[[:space:]])jump[[:space:]]+${hop_chain}([[:space:]]|\$)"; then
          nft add rule inet xnode_hy2 prerouting jump "${hop_chain}"
        fi
        ok "已通过 nftables 幂等应用双栈 Hysteria2 UDP 端口跳跃规则 (${start_p}-${end_p} -> ${tgt_p}，独立链 ${hop_chain})"
        info "重启持久化提示: 可按发行版需要执行 nft list ruleset > /etc/nftables.conf 并启用 nftables 服务。"
      elif command -v iptables >/dev/null 2>&1; then
        local ipt_comment="xnode-hy2-${tgt_p}"
        iptables -t nat -C PREROUTING -i "${iface}" -p udp --dport "${start_p}:${end_p}" -m comment --comment "${ipt_comment}" -j REDIRECT --to-ports "${tgt_p}" 2>/dev/null \
          || iptables -t nat -A PREROUTING -i "${iface}" -p udp --dport "${start_p}:${end_p}" -m comment --comment "${ipt_comment}" -j REDIRECT --to-ports "${tgt_p}"
        if command -v ip6tables >/dev/null 2>&1; then
          ip6tables -t nat -C PREROUTING -i "${iface}" -p udp --dport "${start_p}:${end_p}" -m comment --comment "${ipt_comment}" -j REDIRECT --to-ports "${tgt_p}" 2>/dev/null \
            || ip6tables -t nat -A PREROUTING -i "${iface}" -p udp --dport "${start_p}:${end_p}" -m comment --comment "${ipt_comment}" -j REDIRECT --to-ports "${tgt_p}" || true
        fi
        ok "已通过 iptables/ip6tables 应用 Hysteria2 UDP 端口跳跃规则 (${start_p}-${end_p} -> ${tgt_p})"
        info "重启持久化提示: 请使用 iptables-persistent / netfilter-persistent save 保存规则。"
      else
        err "系统未安装 nft 或 iptables"
        return 1
      fi
    fi
  fi
}

cmd_start() {
  require_root
  cmd_check || return 1
  systemctl start "${SERVICE_NAME}"
  sleep 1
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    ok "${SERVICE_NAME} 已启动"
  else
    err "${SERVICE_NAME} 启动失败，最近日志："
    journalctl -u "${SERVICE_NAME}" -n 20 --no-pager
    return 1
  fi
}

cmd_stop() {
  require_root
  systemctl stop "${SERVICE_NAME}"
  ok "${SERVICE_NAME} 已停止"
}

cmd_restart() {
  require_root
  info "重启前正在执行安全配置校验 (-check)..."
  if ! cmd_check; then
    err "已中止重启，保留现网正在运行的服务不受影响！请修正配置后重试。"
    return 1
  fi
  systemctl restart "${SERVICE_NAME}"
  sleep 1.5
  if systemctl is-active --quiet "${SERVICE_NAME}"; then
    ok "${SERVICE_NAME} 安全重启成功"
    show_dashboard
  else
    err "${SERVICE_NAME} 重启后未能进入 active 状态，最近日志："
    journalctl -u "${SERVICE_NAME}" -n 25 --no-pager
    return 1
  fi
}

cmd_status() {
  show_dashboard
  echo ""
  systemctl status "${SERVICE_NAME}" --no-pager -l || true
}

cmd_log() {
  local lines="${1:-}"
  if [[ -n "${lines}" && "${lines}" =~ ^[0-9]+$ ]]; then
    journalctl -u "${SERVICE_NAME}" -n "${lines}" --no-pager
  else
    info "正在跟踪实时日志（按 Ctrl+C 退出返回）..."
    journalctl -u "${SERVICE_NAME}" -n 40 -f --no-pager || true
  fi
}

cmd_report() {
  info "最近 20 条上报 / 热更新 / 冷启动缓存 / 告警记录："
  journalctl -u "${SERVICE_NAME}" -n 300 --no-pager 2>/dev/null \
    | grep -E 'node started|report pushed|users hot-updated|cold-started|level=WARN|level=ERROR|"level":"WARN"|"level":"ERROR"' \
    | tail -n 20 || warn "暂无相关日志记录"
}

cmd_config() {
  require_bin || return 1
  if [[ ! -f "${CONF_FILE}" ]]; then
    err "找不到配置文件: ${CONF_FILE}"
    return 1
  fi
  info "当前配置文件（${CONF_FILE}，由 Go YAML AST 结构化脱敏）："
  echo -e "${DIM}-------------------------------------------------${PLAIN}"
  "${BIN_PATH}" -c "${CONF_FILE}" -show-config
  echo -e "${DIM}-------------------------------------------------${PLAIN}"
}

resolve_safe_editor() {
  local req="${EDITOR:-}"
  local base=""
  if [[ -n "${req}" ]]; then
    # 拒绝包含空白或 Shell 元字符的 EDITOR，仅允许白名单编辑器名
    if [[ "${req}" =~ ^[A-Za-z0-9._/-]+$ ]]; then
      base="$(basename "${req}")"
      case "${base}" in
        nano|vim|vi|nvim|micro|joe|emacs)
          if command -v "${base}" >/dev/null 2>&1; then
            echo "${base}"
            return 0
          fi
          ;;
      esac
    fi
    warn "忽略不在安全白名单中的 EDITOR 环境变量，将自动选用系统默认编辑器"
  fi
  for cand in nano vim vi; do
    if command -v "${cand}" >/dev/null 2>&1; then
      echo "${cand}"
      return 0
    fi
  done
  err "未找到可用文本编辑器 (nano/vim/vi)"
  return 1
}

cmd_edit() {
  require_root
  require_bin || return 1
  if [[ ! -f "${CONF_FILE}" ]]; then
    err "找不到配置文件: ${CONF_FILE}"
    return 1
  fi
  local editor
  editor="$(resolve_safe_editor)" || return 1

  local tmp_copy=""
  tmp_copy="$(mktemp "${CONF_DIR}/.config.edit.XXXXXX")"
  register_cleanup "${tmp_copy}"
  install -m 0600 -o root -g root "${CONF_FILE}" "${tmp_copy}"

  "${editor}" "${tmp_copy}"

  if cmp -s "${CONF_FILE}" "${tmp_copy}"; then
    rm -f -- "${tmp_copy}"
    info "配置内容未变更。"
    return 0
  fi

  if "${BIN_PATH}" -check -c "${tmp_copy}"; then
    install -m 0640 -o root -g "${SERVICE_NAME}" "${CONF_FILE}" "${CONF_FILE}.bak"
    install -m 0640 -o root -g "${SERVICE_NAME}" "${tmp_copy}" "${CONF_FILE}"
    rm -f -- "${tmp_copy}"
    ok "配置已保存并通过校验（旧配置已备份至 ${CONF_FILE}.bak）"
    read -rp "是否立即安全重启 ${SERVICE_NAME} 使新配置生效？[Y/n]: " ans
    if [[ ! "${ans}" =~ ^[Nn]$ ]]; then
      cmd_restart
    fi
  else
    rm -f -- "${tmp_copy}"
    err "新配置校验失败，未覆盖线上配置！原配置保持不变。"
    return 1
  fi
}

validate_node_ids_input() {
  local raw="$1"
  raw="${raw//，/,}"
  raw="${raw//[[:space:]]/}"
  if [[ -z "${raw}" ]]; then
    return 1
  fi
  if [[ ! "${raw}" =~ ^[1-9][0-9]*(,[1-9][0-9]*)*$ ]]; then
    return 1
  fi
  echo "${raw}"
}

detect_gomemlimit() {
  local mem_mb
  mem_mb="$(free -m 2>/dev/null | awk '/^Mem:/ {print $2}' || echo 2048)"
  if [[ ! "${mem_mb}" =~ ^[0-9]+$ ]]; then
    echo "512MiB"
  elif (( mem_mb <= 1200 )); then
    echo "320MiB"
  elif (( mem_mb <= 2500 )); then
    echo "512MiB"
  else
    echo "1024MiB"
  fi
}

# 将节点块安全插入到现有 YAML 的 nodes: 段末尾（兼容 nodes: []、0/2/4/任意空格缩进及 nodes: 不在文件末尾，#08）
append_node_block_safely() {
  local src_file="$1"
  local block_file="$2"
  local dst_file="$3"
  awk -v blk="$block_file" '
    function emit_blk(prefix,    line, stripped) {
      while ((getline line < blk) > 0) {
        if (line == "") {
          print ""
          continue
        }
        stripped = line
        if (substr(stripped, 1, 2) == "  ") {
          stripped = substr(stripped, 3)
        }
        print prefix stripped
      }
      close(blk)
    }
    BEGIN { in_nodes = 0; inserted = 0; item_indent = "  "; saw_item = 0 }
    /^nodes:[[:space:]]*\[\][[:space:]]*(#.*)?$/ {
      print "nodes:"
      emit_blk("  ")
      inserted = 1
      next
    }
    /^nodes:[[:space:]]*(#.*)?$/ {
      in_nodes = 1
      print
      next
    }
    in_nodes && !saw_item && /^[[:space:]]*-[[:space:]]/ {
      match($0, /^[[:space:]]*/)
      item_indent = substr($0, 1, RLENGTH)
      saw_item = 1
    }
    in_nodes && /^[^[:space:]#-]/ {
      emit_blk(item_indent)
      inserted = 1
      in_nodes = 0
    }
    { print }
    END {
      if (in_nodes && !inserted) {
        emit_blk(item_indent)
        inserted = 1
      }
      if (!inserted) {
        print ""
        print "nodes:"
        emit_blk("  ")
      }
    }
  ' "$src_file" > "$dst_file"
}

cmd_wizard() {
  require_root
  require_bin || return 1
  mkdir -p "${CONF_DIR}"

  local mode="init"
  if [[ -f "${CONF_FILE}" ]]; then
    local ph_rc=0
    check_config_placeholder "${CONF_FILE}" || ph_rc=$?
    if [[ "${ph_rc}" -eq 0 ]]; then
      echo ""
      echo -e "${BOLD}请选择向导模式：${PLAIN}"
      echo -e "  ${GREEN}1.${PLAIN} 在现有配置下追加新的面板/节点块（保留已有节点）"
      echo -e "  ${GREEN}2.${PLAIN} 重新初始化整个 config.yml（旧配置自动备份至 .bak）"
      echo -e "  ${GREEN}0.${PLAIN} 取消返回"
      read -rp "请输入选项 [1]: " wchoice
      wchoice="${wchoice:-1}"
      case "${wchoice}" in
        1) mode="append" ;;
        2) mode="init" ;;
        0) return 0 ;;
        *) err "无效选项"; return 1 ;;
      esac
    elif [[ "${ph_rc}" -eq 2 ]]; then
      echo ""
      warn "现有 ${CONF_FILE} 包含未替换的生效占位密钥 REPLACE_WITH_YOUR_TOKEN（可能为初始模板或混合配置）"
      echo -e "  ${GREEN}1.${PLAIN} 在现有配置下追加新的节点块（保留已有节点与全局配置）"
      echo -e "  ${YELLOW}2.${PLAIN} 备份旧配置至 .bak 并重新初始化全新 config.yml"
      echo -e "  ${GREEN}0.${PLAIN} 取消返回（不修改现有配置）"
      read -rp "请输入选项 [0]: " wchoice
      wchoice="${wchoice:-0}"
      case "${wchoice}" in
        1) mode="append" ;;
        2) mode="init" ;;
        0) info "已取消，原配置文件未被改动"; return 0 ;;
        *) err "无效选项"; return 1 ;;
      esac
    else
      err "现有配置文件 ${CONF_FILE} 解析或校验失败，已拒绝自动覆盖（#8）！"
      "${BIN_PATH}" -check -c "${CONF_FILE}" >&2 || true
      warn "请先运行 \`xnode edit\` 修复原配置，或手动备份后删除 ${CONF_FILE} 再运行向导。"
      return 1
    fi
  else
    info "未发现现有配置，将为您生成全新的 ${CONF_FILE}"
  fi

  echo ""
  echo -e "${BOLD}请选择协议类型 (node_type)：${PLAIN}"
  echo -e "  ${GREEN}1.${PLAIN} vless        (VLESS + Vision + REALITY / TLS)"
  echo -e "  ${GREEN}2.${PLAIN} anytls       (AnyTLS v2 多路复用 + UoT v2)"
  echo -e "  ${GREEN}3.${PLAIN} hysteria2    (Hysteria2 v2.14.1 + Salamander)"
  echo -e "  ${GREEN}4.${PLAIN} mieru        (Mieru v3 原生嵌入式)"
  echo -e "  ${GREEN}5.${PLAIN} shadowsocks  (Shadowsocks 2022 SIP022)"
  echo -e "  ${GREEN}6.${PLAIN} trojan       (Trojan TLS + 透明回落)"
  local proto_choice node_type
  read -rp "请输入协议编号 [1-6，默认 1]: " proto_choice
  proto_choice="${proto_choice:-1}"
  case "${proto_choice}" in
    1) node_type="vless" ;;
    2) node_type="anytls" ;;
    3) node_type="hysteria2" ;;
    4) node_type="mieru" ;;
    5) node_type="shadowsocks" ;;
    6) node_type="trojan" ;;
    *) err "无效协议编号"; return 1 ;;
  esac

  local default_name="${node_type}-main"
  [[ "${mode}" == "append" ]] && default_name="${node_type}-extra"

  local node_name panel_url panel_token node_ids_raw node_ids
  local cert_mode="" cert_file="" key_file="" cert_domain="" cert_key_length="" dns_provider="" cf_token="" fallback_addr="" mtu="1400"
  local vless_flow="" reality_dest="" reality_sni="" reality_priv="" reality_sid=""

  read -rp "节点标识名称 [回车默认 ${default_name}]: " node_name
  node_name="${node_name:-${default_name}}"

  while true; do
    read -rp "面板地址 panel_url (例如 https://panel.example.com): " panel_url
    panel_url="${panel_url%/}"
    if [[ "${panel_url}" =~ ^https?://[^[:space:]]+$ ]]; then
      break
    fi
    err "面板地址需以 http:// 或 https:// 开头，请重新输入"
  done

  while true; do
    read -rsp "面板通信密钥 panel_token（输入不回显）: " panel_token
    echo ""
    if [[ -n "${panel_token}" ]]; then
      break
    fi
    err "panel_token 不能为空"
  done

  while true; do
    read -rp "节点 ID（单节点填数字如 12；同面板同协议多节点逗号分隔如 39,37,38）: " node_ids_raw
    if node_ids="$(validate_node_ids_input "${node_ids_raw}")"; then
      break
    fi
    err "格式无效：请输入正整数或逗号分隔的正整数列表（例如 12 或 39,37,38）"
  done

  if [[ "${node_type}" == "vless" ]]; then
    echo ""
    echo -e "${BOLD}请选择 VLESS 传输与安全组合：${PLAIN}"
    echo -e "  ${GREEN}1.${PLAIN} VLESS + Vision + REALITY（推荐，免申请证书）"
    echo -e "  ${GREEN}2.${PLAIN} VLESS + Vision + TLS（ACME HTTP-01 自动申请证书，需 80 端口）"
    echo -e "  ${GREEN}3.${PLAIN} VLESS + Vision + TLS（ACME Cloudflare DNS-01 自动申请，无需 80 端口）"
    echo -e "  ${GREEN}4.${PLAIN} VLESS + TLS（使用已有 PEM 证书 file）"
    echo -e "  ${GREEN}5.${PLAIN} VLESS + TLS（自签证书 selfsigned）"
    read -rp "请输入组合编号 [1-5，默认 1]: " vmode
    vmode="${vmode:-1}"
    vless_flow="xtls-rprx-vision"
    case "${vmode}" in
      1) cert_mode="reality" ;;
      2) cert_mode="http" ;;
      3) cert_mode="dns" ;;
      4) cert_mode="file" ;;
      5) cert_mode="selfsigned" ;;
      *) err "无效选项"; return 1 ;;
    esac

    if [[ "${cert_mode}" == "reality" ]]; then
      read -rp "REALITY 参数是否直接跟随面板下发？[Y/n，选 n 可在本机生成/自定义 REALITY 参数]: " use_panel_r
      if [[ "${use_panel_r}" =~ ^[Nn]$ ]]; then
        read -rp "伪装目标站 reality.dest [默认 gateway.icloud.com:443]: " reality_dest
        reality_dest="${reality_dest:-gateway.icloud.com:443}"
        reality_sni="${reality_dest%%:*}"
        read -rp "允许的 SNI (server_names) [默认 ${reality_sni}]: " input_sni
        reality_sni="${input_sni:-${reality_sni}}"
        read -rp "是否现在自动生成 X25519 密钥对与 ShortID？[Y/n]: " gen_r
        if [[ ! "${gen_r}" =~ ^[Nn]$ ]]; then
          local gen_out pub_out
          gen_out="$("${BIN_PATH}" -gen-reality)"
          reality_priv="$(printf '%s\n' "${gen_out}" | awk '/^PrivateKey:/ {print $2}')"
          pub_out="$(printf '%s\n' "${gen_out}" | awk '/^PublicKey:/ {print $2}')"
          reality_sid="$(printf '%s\n' "${gen_out}" | awk '/^ShortID:/ {print $2}')"
          ok "已自动生成 REALITY 密钥对（请把下方 PublicKey 和 ShortID 填到面板节点配置中）："
          echo -e "  ${YELLOW}PublicKey:${PLAIN} ${pub_out}"
          echo -e "  ${YELLOW}ShortID:${PLAIN}   ${reality_sid}"
        else
          read -rsp "请输入 PrivateKey（输入不回显）: " reality_priv
          echo ""
          read -rp "请输入 ShortID (16位以内十六进制，可留空): " reality_sid
        fi
      fi
    fi
  elif [[ "${node_type}" == "anytls" || "${node_type}" == "hysteria2" || "${node_type}" == "trojan" ]]; then
    read -rp "证书模式 [http / dns / file / selfsigned，默认 selfsigned]: " cert_mode
    cert_mode="${cert_mode:-selfsigned}"
  fi

  if [[ "${cert_mode}" == "file" ]]; then
    read -rp "PEM 证书路径 cert_file (例如 /etc/xiaov2b-node/certs/fullchain.pem): " cert_file
    read -rp "PEM 私钥路径 key_file  (例如 /etc/xiaov2b-node/certs/privkey.pem): " key_file
  elif [[ "${cert_mode}" == "http" || "${cert_mode}" == "dns" ]]; then
    read -rp "证书域名 cert_domain [回车留空自动跟随面板 server_name/host]: " cert_domain
    read -rp "密钥类型 cert_key_length [ec-256 / ec-384 / 2048 / 4096，默认 ec-256]: " cert_key_length
    cert_key_length="${cert_key_length:-ec-256}"
    if [[ "${cert_mode}" == "dns" ]]; then
      read -rp "DNS 服务商 dns_provider [默认 cloudflare]: " dns_provider
      dns_provider="${dns_provider:-cloudflare}"
      read -rsp "Cloudflare API Token (CF_DNS_API_TOKEN，输入不回显，可留空稍后编辑): " cf_token
      echo ""
    fi
  fi

  if [[ "${node_type}" == "anytls" || "${node_type}" == "trojan" || ( "${node_type}" == "vless" && "${cert_mode}" != "reality" ) ]]; then
    read -rp "未授权探测回落 fallback_addr [builtin (内置伪装) / 127.0.0.1:80 / 回车跳过，默认 builtin]: " fallback_addr
    fallback_addr="${fallback_addr:-builtin}"
  fi

  if [[ "${node_type}" == "mieru" ]]; then
    while true; do
      read -rp "Mieru MTU 大小 [1280-1500，回车默认 1400]: " mtu
      mtu="${mtu:-1400}"
      if [[ "${mtu}" =~ ^[1-9][0-9]*$ ]] && (( 10#${mtu} >= 1280 && 10#${mtu} <= 1500 )); then
        mtu=$(( 10#${mtu} ))
        break
      fi
      err "MTU 必须为 1280 到 1500 之间的整数"
    done
  fi

  # 转义所有字符串字段，彻底防御 YAML 注入
  local esc_name esc_url esc_tok esc_cert_mode esc_flow esc_r_dest esc_r_sni esc_r_priv esc_r_sid
  local esc_cert_file esc_key_file esc_cert_dom esc_cert_kl esc_dns_prov esc_cf_tok esc_fb
  esc_name="$(yaml_escape "${node_name}")"
  esc_url="$(yaml_escape "${panel_url}")"
  esc_tok="$(yaml_escape "${panel_token}")"
  esc_cert_mode="$(yaml_escape "${cert_mode}")"
  esc_flow="$(yaml_escape "${vless_flow}")"
  esc_r_dest="$(yaml_escape "${reality_dest}")"
  esc_r_sni="$(yaml_escape "${reality_sni}")"
  esc_r_priv="$(yaml_escape "${reality_priv}")"
  esc_r_sid="$(yaml_escape "${reality_sid}")"
  esc_cert_file="$(yaml_escape "${cert_file}")"
  esc_key_file="$(yaml_escape "${key_file}")"
  esc_cert_dom="$(yaml_escape "${cert_domain}")"
  esc_cert_kl="$(yaml_escape "${cert_key_length}")"
  esc_dns_prov="$(yaml_escape "${dns_provider}")"
  esc_cf_tok="$(yaml_escape "${cf_token}")"
  esc_fb="$(yaml_escape "${fallback_addr}")"

  local extra_lines=""
  [[ -n "${esc_cert_mode}" ]] && extra_lines+=$'\n'"    cert_mode: \"${esc_cert_mode}\""
  [[ -n "${esc_flow}" ]] && extra_lines+=$'\n'"    flow: \"${esc_flow}\""
  if [[ -n "${esc_r_dest}" || -n "${esc_r_priv}" ]]; then
    extra_lines+=$'\n'"    reality:"
    [[ -n "${esc_r_dest}" ]] && extra_lines+=$'\n'"      dest: \"${esc_r_dest}\""
    [[ -n "${esc_r_sni}" ]] && extra_lines+=$'\n'"      server_names:"$'\n'"        - \"${esc_r_sni}\""
    [[ -n "${esc_r_priv}" ]] && extra_lines+=$'\n'"      private_key: \"${esc_r_priv}\""
    [[ -n "${esc_r_sid}" ]] && extra_lines+=$'\n'"      short_ids:"$'\n'"        - \"${esc_r_sid}\""
  fi
  [[ -n "${esc_cert_file}" ]] && extra_lines+=$'\n'"    cert_file: \"${esc_cert_file}\""
  [[ -n "${esc_key_file}" ]] && extra_lines+=$'\n'"    key_file: \"${esc_key_file}\""
  [[ -n "${esc_cert_dom}" ]] && extra_lines+=$'\n'"    cert_domain: \"${esc_cert_dom}\""
  [[ -n "${esc_cert_kl}" ]] && extra_lines+=$'\n'"    cert_key_length: \"${esc_cert_kl}\""
  [[ -n "${esc_dns_prov}" ]] && extra_lines+=$'\n'"    dns_provider: \"${esc_dns_prov}\""
  if [[ -n "${esc_cf_tok}" ]]; then
    extra_lines+=$'\n'"    dns_env:"$'\n'"      CF_DNS_API_TOKEN: \"${esc_cf_tok}\""
  fi
  [[ -n "${esc_fb}" ]] && extra_lines+=$'\n'"    fallback_addr: \"${esc_fb}\""
  [[ "${node_type}" == "mieru" ]] && extra_lines+=$'\n'"    mtu: ${mtu}"

  local tmp_cfg="" tmp_blk="" mem_limit
  tmp_cfg="$(mktemp "${CONF_DIR}/.config.wizard.XXXXXX")"
  tmp_blk="$(mktemp "${CONF_DIR}/.config.nodeblk.XXXXXX")"
  register_cleanup "${tmp_cfg}"
  register_cleanup "${tmp_blk}"
  chmod 0600 "${tmp_cfg}" "${tmp_blk}"
  mem_limit="$(detect_gomemlimit)"

  cat > "${tmp_blk}" <<EOF
  - name: "${esc_name}"
    panel_url: "${esc_url}"
    panel_token: "${esc_tok}"
    node_id: "${node_ids}"
    node_type: "${node_type}"
    report_mode: auto
    pull_interval: 60
    push_interval: 60${extra_lines}
    tcp_idle_timeout: 5m
    udp_idle_timeout: 2m
    block_private_ip: true
    block_bt: true
    enforce_device_limit: true
EOF

  if [[ "${mode}" == "init" ]]; then
    cat > "${tmp_cfg}" <<EOF
log:
  level: warn
  format: text

cache_dir: ${CACHE_DIR}
cache_max_age: 24h

runtime:
  gomemlimit: ${mem_limit}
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

audit:
  sniff: true

nodes:
EOF
    cat "${tmp_blk}" >> "${tmp_cfg}"
  else
    append_node_block_safely "${CONF_FILE}" "${tmp_blk}" "${tmp_cfg}"
    chmod 0600 "${tmp_cfg}"
  fi

  info "正在离线校验生成的新配置..."
  local check_out
  if check_out="$("${BIN_PATH}" -check -c "${tmp_cfg}" 2>&1)"; then
    ok "校验通过：${check_out}"
    if [[ -f "${CONF_FILE}" ]]; then
      install -m 0640 -o root -g "${SERVICE_NAME}" "${CONF_FILE}" "${CONF_FILE}.bak"
    fi
    install -m 0640 -o root -g "${SERVICE_NAME}" "${tmp_cfg}" "${CONF_FILE}"
    rm -f -- "${tmp_cfg}" "${tmp_blk}"
    ok "已写入 ${CONF_FILE}"
    read -rp "是否立即启动 / 重启 ${SERVICE_NAME}？[Y/n]: " ans
    if [[ ! "${ans}" =~ ^[Nn]$ ]]; then
      cmd_restart
    fi
  else
    rm -f -- "${tmp_cfg}" "${tmp_blk}"
    err "生成配置校验失败：${check_out}"
    err "线上配置未被修改，请检查输入（例如是否与已有节点 node_id 重复）。"
    return 1
  fi
}

cmd_update() {
  require_root
  local target_version="latest"
  local auto_yes="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version) target_version="${2:-latest}"; shift 2 ;;
      -y|--yes)  auto_yes="true"; shift ;;
      *) shift ;;
    esac
  done

  if [[ "${target_version}" != "latest" && ! "${target_version}" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
    err "非法的目标版本标签: ${target_version}"
    return 1
  fi

  local local_tag resolved_tag
  local_tag="$(get_local_tag)"
  info "当前本地版本: ${local_tag:-未安装}"

  if [[ "${target_version}" == "latest" ]]; then
    info "正在解析 GitHub (${GH_REPO}) 最新不可变 Release 标签..."
    local eff_url
    eff_url="$(curl -qfsSLI --retry 3 --connect-timeout 15 --proto '=https' -o /dev/null -w '%{url_effective}' "https://github.com/${GH_REPO}/releases/latest" 2>/dev/null || true)"
    resolved_tag="${eff_url##*/}"
    if [[ -z "${resolved_tag}" || "${resolved_tag}" == "latest" || "${resolved_tag}" == "releases" ]]; then
      resolved_tag="$(curl -qfsSL --connect-timeout 10 --proto '=https' "https://api.github.com/repos/${GH_REPO}/releases/latest" 2>/dev/null \
        | awk -F'"' '/"tag_name":/ {print $4; exit}' || true)"
    fi
    if [[ -z "${resolved_tag}" || ! "${resolved_tag}" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
      err "无法解析 ${GH_REPO} 最新正式版标签，拒绝从可变分支下载升级脚本！"
      return 1
    fi
    info "GitHub 最新正式版: ${resolved_tag}"
    if [[ "${local_tag}" == "${resolved_tag}" && "${auto_yes}" != "true" ]]; then
      ok "当前已是最新版本 (${resolved_tag})！"
      read -rp "是否仍要强制重新下载覆盖安装？[y/N]: " ans
      [[ ! "${ans}" =~ ^[Yy]$ ]] && return 0
    fi
  else
    resolved_tag="${target_version}"
    info "目标指定版本: ${resolved_tag}"
  fi

  if [[ "${auto_yes}" != "true" ]]; then
    read -rp "确认保留现有配置并升级到 ${resolved_tag}？[Y/n]: " ans
    [[ "${ans}" =~ ^[Nn]$ ]] && return 0
  fi

  local tmp_dir="" base_url expected_sha actual_sha
  tmp_dir="$(mktemp -d)"
  register_cleanup "${tmp_dir}"

  base_url="https://github.com/${GH_REPO}/releases/download/${resolved_tag}"
  info "正在从不可变发布页 ${resolved_tag} 下载并校验 install.sh..."
  if ! curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' -o "${tmp_dir}/install.sh" "${base_url}/install.sh"; then
    err "下载 ${base_url}/install.sh 失败"
    return 1
  fi
  if ! curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' -o "${tmp_dir}/sha256sums.txt" "${base_url}/sha256sums.txt"; then
    err "下载 ${base_url}/sha256sums.txt 失败（Fail-Closed，中止升级）"
    return 1
  fi

  # 强制校验 install.sh 的 SHA-256（若发布页包含 install.sh 记录则必须 100% 匹配，Fail-Closed）
  expected_sha="$(awk '($2 == "install.sh" || $2 == "*install.sh") {print $1; exit}' "${tmp_dir}/sha256sums.txt")"
  if [[ -z "${expected_sha}" || ! "${expected_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    err "sha256sums.txt 中缺少 install.sh 校验和，拒绝执行未经校验的安装脚本（Fail-Closed）！"
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual_sha="$(sha256sum "${tmp_dir}/install.sh" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_sha="$(shasum -a 256 "${tmp_dir}/install.sh" | awk '{print $1}')"
  else
    err "缺少 sha256sum / shasum，无法校验 install.sh"
    return 1
  fi
  if [[ "${expected_sha,,}" != "${actual_sha,,}" ]]; then
    err "install.sh SHA-256 校验失败! 期望=${expected_sha} 实际=${actual_sha}"
    return 1
  fi
  ok "install.sh SHA-256 校验通过: ${actual_sha}"

  bash "${tmp_dir}/install.sh" --repo "${GH_REPO}" --version "${resolved_tag}"
}

cmd_uninstall() {
  require_root
  warn "即将卸载 ${SERVICE_NAME} 服务、二进制 (${BIN_PATH}) 与控制面板 (${CLI_PATH})！"
  read -rp "确认继续卸载？[y/N]: " ans
  [[ ! "${ans}" =~ ^[Yy]$ ]] && { info "已取消卸载"; return 0; }

  systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
  rm -f "${UNIT_FILE}"
  systemctl daemon-reload 2>/dev/null || true
  rm -f "${BIN_PATH}" "${BIN_PATH}.prev" "${CLI_PATH}"

  if command -v nft >/dev/null 2>&1; then
    nft delete table inet xnode_hy2 2>/dev/null || true
  fi
  # 清理 iptables / ip6tables 中带 xnode-hy2- 标记的端口跳跃规则 (M-2)
  local ipt_bin rule_line del_args
  for ipt_bin in iptables ip6tables; do
    if command -v "${ipt_bin}" >/dev/null 2>&1; then
      while IFS= read -r rule_line; do
        [[ -z "${rule_line}" ]] && continue
        del_args="${rule_line#-A }"
        # shellcheck disable=SC2086
        "${ipt_bin}" -t nat -D ${del_args} 2>/dev/null || true
      done < <("${ipt_bin}" -t nat -S PREROUTING 2>/dev/null | grep 'xnode-hy2-' || true)
    fi
  done

  if [[ -d "${CONF_DIR}" ]]; then
    read -rp "是否同时删除配置目录 ${CONF_DIR} 与缓存目录 /var/lib/xiaov2b-node？[y/N，默认保留]: " del_conf
    if [[ "${del_conf}" =~ ^[Yy]$ ]]; then
      rm -rf "${CONF_DIR}" "/var/lib/xiaov2b-node"
      ok "已删除配置与缓存目录"
    else
      info "已保留配置目录 ${CONF_DIR}"
    fi
  fi
  ok "${SERVICE_NAME} 卸载完成。"
  exit 0
}

show_help() {
  cat <<EOF
xnode - xiaov2b-node 零 sing-box 多协议节点控制面板

用法:
  xnode                         打开交互式控制面板
  xnode status                  查看实时仪表盘与服务状态
  xnode start | stop            启动 / 停止服务
  xnode restart                 安全重启（重启前自动 -check 防呆校验）
  xnode log [N]                 实时跟踪日志（或指定行数 N）
  xnode report                  查看最近上报 / 热更新 / 冷启动 / 告警摘要
  xnode add                     向导式配置或追加节点（支持 6 协议与 39,37,38）
  xnode edit                    使用编辑器修改 config.yml（保存前自动校验）
  xnode config                  查看脱敏后的当前配置文件（Go YAML AST 脱敏）
  xnode check                   离线校验配置文件并列出全部节点
  xnode cert                    查看自动申请/托管的 TLS 证书有效期与状态
  xnode reality-key             一键生成 VLESS REALITY X25519 密钥对与 ShortID
  xnode dns-test <domain>       测试流媒体/AI 域名解锁 DNS 命中与解析结果
  xnode porthop <a-b> <port>    生成/应用 Hysteria2 UDP 端口跳跃 DNAT 规则
  xnode update [--version v]    从不可变 Release Tag 验签升级至最新版本
  xnode uninstall               卸载服务、控制面板与端口跳跃规则
  xnode version                 查看当前版本
EOF
}

pause_menu() {
  echo ""
  read -rp "按回车键返回控制面板..." _
}

# 在隔离的子 Shell 内重新开启 set -euo pipefail 并挂载独立清理 trap；
# 函数本身恒返回 0 且调用方不套 "|| true"，确保 GNU Bash 下子 Shell 内 set -e 真正生效 (H-4)
run_menu_action() {
  set +e
  (
    set -euo pipefail
    CLEANUP_PATHS=()
    install_cleanup_traps
    "$@"
  )
  set -e
  return 0
}

interactive_menu() {
  require_root
  while true; do
    clear 2>/dev/null || true
    show_dashboard
    echo -e "  ${GREEN}1.${PLAIN} 启动服务                  ${GREEN}2.${PLAIN} 停止服务"
    echo -e "  ${GREEN}3.${PLAIN} 安全重启（自动校验）      ${GREEN}4.${PLAIN} 查看实时日志"
    echo -e "  ${GREEN}5.${PLAIN} 向导式新增节点（6 协议）  ${GREEN}6.${PLAIN} 手动编辑 config.yml"
    echo -e "  ${GREEN}7.${PLAIN} 查看配置摘要（自动脱敏）  ${GREEN}8.${PLAIN} 离线校验配置 (-check)"
    echo -e "  ${GREEN}9.${PLAIN} 测试域名 DNS 解锁分流    ${GREEN}10.${PLAIN} 查看 TLS / ACME 证书状态"
    echo -e " ${GREEN}11.${PLAIN} 生成 REALITY 密钥对       ${GREEN}12.${PLAIN} Hysteria2 端口跳跃助手"
    echo -e " ${GREEN}13.${PLAIN} 查看最近上报与告警记录   ${GREEN}14.${PLAIN} 检查并一键升级最新版"
    echo -e " ${RED}15.${PLAIN} 卸载 xiaov2b-node         ${DIM}0.${PLAIN} 退出"
    echo -e "${CYAN}=================================================${PLAIN}"
    read -rp "请输入功能编号 [0-15]: " choice
    echo ""
    case "${choice}" in
      1)  run_menu_action cmd_start; pause_menu ;;
      2)  run_menu_action cmd_stop; pause_menu ;;
      3)  run_menu_action cmd_restart; pause_menu ;;
      4)  run_menu_action cmd_log; pause_menu ;;
      5)  run_menu_action cmd_wizard; pause_menu ;;
      6)  run_menu_action cmd_edit; pause_menu ;;
      7)  run_menu_action cmd_config; pause_menu ;;
      8)  run_menu_action cmd_check; pause_menu ;;
      9)  run_menu_action cmd_dns_test; pause_menu ;;
      10) run_menu_action cmd_cert; pause_menu ;;
      11) run_menu_action cmd_reality_key; pause_menu ;;
      12) run_menu_action cmd_porthop; pause_menu ;;
      13) run_menu_action cmd_report; pause_menu ;;
      14) run_menu_action cmd_update; pause_menu ;;
      15) run_menu_action cmd_uninstall; [[ ! -x "${BIN_PATH}" ]] && exit 0; pause_menu ;;
      0)  exit 0 ;;
      *)  warn "无效选项: ${choice}"; sleep 1 ;;
    esac
  done
}

main() {
  if [[ $# -eq 0 ]]; then
    interactive_menu
    exit 0
  fi

  local sub="$1"
  shift
  case "${sub}" in
    status)          cmd_status ;;
    start)           cmd_start ;;
    stop)            cmd_stop ;;
    restart)         cmd_restart ;;
    log|logs)        cmd_log "$@" ;;
    report|stats)    cmd_report ;;
    add|wizard)      cmd_wizard ;;
    edit)            cmd_edit ;;
    config|show)     cmd_config ;;
    check|test)      cmd_check ;;
    cert|certs)      cmd_cert ;;
    reality-key|rkey) cmd_reality_key ;;
    dns-test|dnstest) cmd_dns_test "$@" ;;
    porthop|hop)     cmd_porthop "$@" ;;
    update|upgrade)  cmd_update "$@" ;;
    uninstall)       cmd_uninstall ;;
    version|-v|--version) get_local_version ;;
    help|-h|--help)  show_help ;;
    *)
      err "未知子命令: ${sub}"
      show_help
      exit 1
      ;;
  esac
}

main "$@"
