#!/usr/bin/env bash
set -euo pipefail

# xiaov2b-node 生产级一键安装与安全升级脚本 (Zero sing-box / 6 协议原生 Go 引擎)
# 特性: 不可变 Release Tag 锁定 + Fail-Closed SHA-256 校验 + 预检(-v/-check) + 失败自动回滚

SERVICE_NAME="xiaov2b-node"
TEST_SANDBOX="false"
if [[ -n "${XNODE_TEST_ROOT:-}" ]]; then
  if [[ $EUID -eq 0 ]]; then
    echo "[ERROR] XNODE_TEST_ROOT 仅限非 root 隔离测试环境使用，禁止 root 生产环境设置" >&2
    exit 1
  fi
  TEST_SANDBOX="true"
  BIN_PATH="${XNODE_TEST_ROOT}/usr/local/bin/xiaov2b-node"
  CLI_PATH="${XNODE_TEST_ROOT}/usr/local/bin/xnode"
  CONF_DIR="${XNODE_TEST_ROOT}/etc/xiaov2b-node"
  CONF_FILE="${CONF_DIR}/config.yml"
  CACHE_DIR="${XNODE_TEST_ROOT}/var/lib/xiaov2b-node/cache"
  CERT_DIR="${XNODE_TEST_ROOT}/var/lib/xiaov2b-node/certs"
  UNIT_FILE="${XNODE_TEST_ROOT}/etc/systemd/system/${SERVICE_NAME}.service"
  LOCK_FILE="${XNODE_TEST_ROOT}/run/${SERVICE_NAME}-upgrade.lock"
  READY_SLEEP="${XNODE_TEST_READY_SLEEP:-0}"
else
  BIN_PATH="/usr/local/bin/xiaov2b-node"
  CLI_PATH="/usr/local/bin/xnode"
  CONF_DIR="/etc/xiaov2b-node"
  CONF_FILE="${CONF_DIR}/config.yml"
  CACHE_DIR="/var/lib/xiaov2b-node/cache"
  CERT_DIR="/var/lib/xiaov2b-node/certs"
  UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
  LOCK_FILE="/run/${SERVICE_NAME}-upgrade.lock"
  READY_SLEEP="1"
fi

DEFAULT_REPO="zimoceng/xnode"
GH_REPO="${DEFAULT_REPO}"
VERSION="latest"
# 保留调用方设置的 GH_TOKEN；优先级: --gh-token > GH_TOKEN > GITHUB_TOKEN
GH_TOKEN="${GH_TOKEN:-}"
DOWNLOAD_URL=""
LOCAL_BINARY=""
CONFIG_SOURCE=""
RESOLVED_TAG=""

usage() {
  cat <<EOF
用法:
  # 1. 从 GitHub Releases 自动下载最新版本（公开仓库免 Token，强制 SHA-256 校验）
  bash install.sh [--repo owner/repo] [--version latest|v1.1.0]

  # 2. 从私有 GitHub 仓库下载
  bash install.sh --repo owner/repo --gh-token ghp_xxx [--version latest|v1.1.0]

  # 3. 从指定 HTTPS 链接或本地二进制安装
  bash install.sh --url https://your-host/xiaov2b-node-linux-amd64
  bash install.sh --binary /path/to/xiaov2b-node-linux-amd64

可选参数:
  --repo <owner/repo>  GitHub 仓库（默认: ${DEFAULT_REPO}）
  --version <tag>      版本标签，例如 latest 或 v1.1.0（默认: latest）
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
    *) echo "[ERROR] 未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"

if [[ "$TEST_SANDBOX" != "true" && $EUID -ne 0 ]]; then
  echo "[ERROR] 请使用 root 权限运行本脚本" >&2
  exit 1
fi

# 获取独占升级锁，防止并发安装/升级交错覆盖文件
mkdir -p "$(dirname "$LOCK_FILE")"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    echo "[ERROR] 检测到另一个 ${SERVICE_NAME} 安装/升级进程正在运行，已中止以防并发覆盖。" >&2
    exit 1
  fi
fi

if [[ ! "$GH_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "[ERROR] 非法的 GitHub 仓库名: ${GH_REPO}（必须为 owner/repo 格式）" >&2
  exit 1
fi

if [[ "$VERSION" != "latest" && ! "$VERSION" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
  echo "[ERROR] 非法的版本标签: ${VERSION}" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "[ERROR] 不支持的 CPU 架构: $ARCH" >&2; exit 1 ;;
esac

ASSET_NAME="xiaov2b-node-linux-${GOARCH}"
TMP_DIR="$(mktemp -d)"
TMP_BIN="${TMP_DIR}/${ASSET_NAME}"
TMP_SUMS="${TMP_DIR}/sha256sums.txt"
TMP_CLI_READY=""

# 事务状态标记：确保从首次修改现网文件起到就绪确认前任何步骤出错（含 daemon-reload/enable）均自动回滚（#7）
MUTATION_STARTED="false"
UPGRADE_COMMITTED="false"
IN_ROLLBACK="false"
HAS_PREV_BIN="false"
HAS_PREV_CLI="false"
HAS_PREV_CONF="false"
HAS_PREV_UNIT="false"
BIN_CREATED_NEW="false"
CLI_CREATED_NEW="false"
CONF_CREATED_NEW="false"
UNIT_CREATED_NEW="false"
PRE_ENABLE_STATE=""
WAS_ACTIVE_BEFORE="false"
LAST_READY_STATUS=""
EXPECTED_NODE_COUNT=""

service_is_ready() {
  if ! systemctl is-active --quiet "$SERVICE_NAME"; then
    return 1
  fi
  local sub=""
  sub="$(systemctl show -p SubState --value "$SERVICE_NAME" 2>/dev/null || true)"
  if [[ -n "$sub" && "$sub" != "running" ]]; then
    return 1
  fi
  return 0
}

# 升级验收要求严格读取 SubState=running 与明确全就绪 StatusText ("ready (N/N nodes listening)")，
# 状态为空、读取命令失败、unknown、degraded、节点数不符或预期节点数未解析均视为未就绪并触发自动回滚（v1.1.8 P1-2 / v1.1.9）
service_is_fully_ready() {
  LAST_READY_STATUS=""
  if ! systemctl is-active --quiet "$SERVICE_NAME"; then
    LAST_READY_STATUS="inactive"
    return 1
  fi
  local sub="" sub_rc=0
  sub="$(systemctl show -p SubState --value "$SERVICE_NAME" 2>/dev/null)" || sub_rc=$?
  if [[ "$sub_rc" -ne 0 || "$sub" != "running" ]]; then
    LAST_READY_STATUS="substate=${sub:-read-error}"
    return 1
  fi
  local st="" st_rc=0
  st="$(systemctl show -p StatusText --value "$SERVICE_NAME" 2>/dev/null)" || st_rc=$?
  if [[ "$st_rc" -ne 0 ]]; then
    LAST_READY_STATUS="read-error"
    return 1
  fi
  LAST_READY_STATUS="$st"
  if [[ "$st" =~ ^ready\ \(([1-9][0-9]*)/([1-9][0-9]*)\ nodes\ listening\)$ ]]; then
    local started_n="${BASH_REMATCH[1]}"
    local total_n="${BASH_REMATCH[2]}"
    if [[ "$started_n" != "$total_n" ]]; then
      return 1
    fi
    if [[ -n "${EXPECTED_NODE_COUNT+x}" ]]; then
      if [[ ! "${EXPECTED_NODE_COUNT}" =~ ^[1-9][0-9]*$ || "$total_n" != "${EXPECTED_NODE_COUNT}" ]]; then
        return 1
      fi
    fi
    return 0
  fi
  return 1
}

is_valid_unit_file_state() {
  case "${1:-}" in
    enabled|enabled-runtime|disabled|static|indirect|linked|linked-runtime|alias|masked|masked-runtime|generated|transient)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# 升级已有服务前严格采集 UnitFileState 与 ActiveState（有限重试，读错时在修改任何现网文件前安全中止，v1.1.9 P2）
capture_pre_upgrade_service_state() {
  PRE_ENABLE_STATE=""
  WAS_ACTIVE_BEFORE="false"
  if [[ ! -f "$UNIT_FILE" && ! -L "$UNIT_FILE" ]]; then
    return 0
  fi

  local attempt en_state en_rc act_state act_rc
  for attempt in 1 2 3; do
    en_state=""
    en_rc=0
    en_state="$(systemctl show -p UnitFileState --value "$SERVICE_NAME" 2>/dev/null)" || en_rc=$?
    if [[ "$en_rc" -eq 0 && -z "$en_state" ]]; then
      # 兼容刚写入但尚未 daemon-reload 的本地 unit 文件：回退至 is-enabled 并仍执行白名单校验
      en_state="$(systemctl is-enabled "$SERVICE_NAME" 2>/dev/null || true)"
    fi
    if [[ "$en_rc" -eq 0 ]] && is_valid_unit_file_state "$en_state"; then
      PRE_ENABLE_STATE="$en_state"
      break
    fi
    if [[ "$attempt" -lt 3 ]]; then
      sleep "$READY_SLEEP"
    fi
  done

  if ! is_valid_unit_file_state "$PRE_ENABLE_STATE"; then
    echo "[ERROR] 升级前无法可靠读取已有服务 ${SERVICE_NAME} 的开机自启状态 (UnitFileState)，已中止升级，现网文件与服务未受任何影响！" >&2
    return 1
  fi
  if [[ "$PRE_ENABLE_STATE" == "masked" || "$PRE_ENABLE_STATE" == "masked-runtime" ]]; then
    echo "[ERROR] 检测到服务 ${SERVICE_NAME} 当前处于 ${PRE_ENABLE_STATE} 状态，请先人工确认并 unmask 后再执行升级！" >&2
    return 1
  fi

  local active_ok="false"
  for attempt in 1 2 3; do
    act_state=""
    act_rc=0
    act_state="$(systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null)" || act_rc=$?
    if [[ "$act_rc" -eq 0 ]]; then
      case "$act_state" in
        active|reloading|activating)
          WAS_ACTIVE_BEFORE="true"
          active_ok="true"
          break
          ;;
        inactive|failed|deactivating|maintenance)
          WAS_ACTIVE_BEFORE="false"
          active_ok="true"
          break
          ;;
      esac
    fi
    if [[ "$attempt" -lt 3 ]]; then
      sleep "$READY_SLEEP"
    fi
  done

  if [[ "$active_ok" != "true" ]]; then
    echo "[ERROR] 升级前无法可靠读取已有服务 ${SERVICE_NAME} 的运行状态 (ActiveState)，已中止升级，现网文件与服务未受任何影响！" >&2
    return 1
  fi
  return 0
}

rollback_all_files_and_service() {
  if [[ "$IN_ROLLBACK" == "true" ]]; then
    return 0
  fi
  IN_ROLLBACK="true"
  set +e
  echo "[ERROR] 升级中途或服务就绪校验失败！正在打印最近日志并还原全部升级前文件（二进制/CLI/Unit/配置）..." >&2
  journalctl -u "$SERVICE_NAME" -n 25 --no-pager || true
  if [[ "$HAS_PREV_BIN" == "true" && -f "${BIN_PATH}.prev" ]]; then
    mv -f "${BIN_PATH}.prev" "$BIN_PATH"
  elif [[ "$BIN_CREATED_NEW" == "true" ]]; then
    rm -f "$BIN_PATH"
  fi
  if [[ "$HAS_PREV_CLI" == "true" && -f "${CLI_PATH}.prev" ]]; then
    mv -f "${CLI_PATH}.prev" "$CLI_PATH"
  elif [[ "$CLI_CREATED_NEW" == "true" ]]; then
    rm -f "$CLI_PATH"
  fi
  if [[ "$HAS_PREV_UNIT" == "true" && -f "${UNIT_FILE}.prev" ]]; then
    # 若原 unit 无独立持久 [Install] 段（static/indirect/alias/generated/transient），
    # 先在覆盖新版 unit 前撤销本次新增的持久 .wants 软链
    case "$PRE_ENABLE_STATE" in
      static|indirect|alias|generated|transient)
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        ;;
    esac
    mv -f "${UNIT_FILE}.prev" "$UNIT_FILE"
    systemctl daemon-reload || true
  elif [[ "$UNIT_CREATED_NEW" == "true" ]]; then
    # 全新安装失败回滚：必须在删除 unit 文件前先 stop + disable，避免真实 systemd 残留 .wants 悬空软链
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload || true
  fi
  if [[ "$HAS_PREV_CONF" == "true" && -f "${CONF_FILE}.prev" ]]; then
    mv -f "${CONF_FILE}.prev" "$CONF_FILE"
  elif [[ "$CONF_CREATED_NEW" == "true" ]]; then
    rm -f "$CONF_FILE"
  fi
  # 精确还原升级前的 enabled / enabled-runtime / disabled 与 active 独立状态（v1.1.8 P2-3）
  if [[ "$HAS_PREV_UNIT" == "true" ]]; then
    case "$PRE_ENABLE_STATE" in
      enabled)
        if ! systemctl enable "$SERVICE_NAME" >/dev/null 2>&1; then
          echo "[ERROR] 回滚警告：恢复开机自启 (systemctl enable ${SERVICE_NAME}) 失败，请人工检查！" >&2
        fi
        ;;
      enabled-runtime)
        if ! systemctl disable "$SERVICE_NAME" >/dev/null 2>&1; then
          echo "[ERROR] 回滚警告：撤销升级新增持久启用 (systemctl disable ${SERVICE_NAME}) 失败，请人工检查！" >&2
        fi
        if ! systemctl enable --runtime "$SERVICE_NAME" >/dev/null 2>&1; then
          echo "[ERROR] 回滚警告：恢复临时启用 (systemctl enable --runtime ${SERVICE_NAME}) 失败，请人工检查！" >&2
        fi
        ;;
      disabled)
        if ! systemctl disable "$SERVICE_NAME" >/dev/null 2>&1; then
          echo "[ERROR] 回滚警告：恢复禁用开机自启 (systemctl disable ${SERVICE_NAME}) 失败，请人工检查！" >&2
        fi
        ;;
      static|indirect|alias|generated|transient)
        ;;
      linked|linked-runtime)
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        ;;
      *)
        echo "[ERROR] 回滚警告：升级前启用状态未知 (${PRE_ENABLE_STATE:-<empty>})，已跳过修改开机自启状态，请人工检查！" >&2
        ;;
    esac
  fi
  echo "[WARN] 文件恢复完成：已还原升级前的二进制/CLI/Unit/配置文件。" >&2

  if [[ "$HAS_PREV_BIN" == "true" ]]; then
    if [[ "$WAS_ACTIVE_BEFORE" == "true" ]]; then
      local rb_ok="false"
      if systemctl restart "$SERVICE_NAME"; then
        sleep "$READY_SLEEP"
        if service_is_ready; then
          rb_ok="true"
        fi
      fi
      if [[ "$rb_ok" == "true" ]]; then
        echo "[WARN] 节点就绪确认：上一版本服务已重新拉起并处于 running 就绪状态（本次升级已中止）。" >&2
      else
        echo "[ERROR] 节点未就绪：文件已还原，但上一版本服务未能恢复运行！请立即人工排查 journalctl -u ${SERVICE_NAME}！" >&2
      fi
    else
      if systemctl stop "$SERVICE_NAME" >/dev/null 2>&1; then
        echo "[WARN] 原服务状态已恢复：升级前服务处于停止状态，回滚后已保持停止（未意外启动）。" >&2
      else
        echo "[ERROR] 回滚警告：升级前服务原为停止状态，但执行 systemctl stop ${SERVICE_NAME} 失败，请人工排查！" >&2
      fi
    fi
  elif [[ "$UNIT_CREATED_NEW" != "true" ]]; then
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
}

on_exit() {
  local rc=$?
  if [[ "$MUTATION_STARTED" == "true" && "$UPGRADE_COMMITTED" != "true" && "$IN_ROLLBACK" != "true" ]]; then
    rollback_all_files_and_service
  fi
  rm -rf -- "$TMP_DIR" 2>/dev/null || true
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

safe_install() {
  local mode="$1" owner="$2" group="$3" src="$4" dst="$5"
  mkdir -p "$(dirname "$dst")"
  if [[ "$TEST_SANDBOX" == "true" ]]; then
    install -m "$mode" "$src" "$dst"
  else
    install -m "$mode" -o "$owner" -g "$group" "$src" "$dst"
  fi
}

# 使用 Go 解析生效 YAML 字段判断是否存在未替换的占位密钥（忽略所有注释行，P1-1）
# 返回码: 0=已配置真实密钥, 2=存在生效占位符, 1=配置文件解析或校验出错
check_config_placeholder() {
  local bin="$1" cfg="$2"
  local err_out rc=0
  err_out="$("$bin" -check-placeholder -c "$cfg" 2>&1)" || rc=$?
  if [[ "$rc" -eq 2 && "$err_out" == *"flag provided but not defined"* ]]; then
    if grep -Ev '^[[:space:]]*#' "$cfg" 2>/dev/null | grep -q "REPLACE_WITH_YOUR_TOKEN"; then
      return 2
    fi
    return 0
  fi
  return "$rc"
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "[ERROR] 缺少 sha256sum / shasum 工具，无法执行完整性校验（Fail-Closed）" >&2
    return 1
  fi
}

verify_sha256_strict() {
  local file="$1"
  local asset="$2"
  local sums_file="$3"
  local expected_sha actual_sha

  if [[ ! -s "$sums_file" ]]; then
    echo "[ERROR] 缺少或空的 sha256sums.txt，拒绝跳过校验（Fail-Closed）！" >&2
    exit 1
  fi
  expected_sha="$(awk -v f="$asset" '($2 == f || $2 == ("*" f)) {print $1; exit}' "$sums_file")"
  if [[ -z "$expected_sha" || ! "$expected_sha" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[ERROR] sha256sums.txt 中未找到 ${asset} 的有效 SHA-256 记录（Fail-Closed）！" >&2
    exit 1
  fi
  actual_sha="$(compute_sha256 "$file")"
  if [[ "${expected_sha,,}" != "${actual_sha,,}" ]]; then
    echo "[ERROR] ${asset} SHA-256 校验失败! 期望=${expected_sha} 实际=${actual_sha}" >&2
    exit 1
  fi
  echo "SHA-256 校验通过 (${asset}): ${actual_sha}"
}

resolve_release_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    RESOLVED_TAG="$VERSION"
    return 0
  fi
  local eff_url tag
  eff_url="$(curl -qfsSLI --retry 3 --connect-timeout 15 --proto '=https' -o /dev/null -w '%{url_effective}' "https://github.com/${GH_REPO}/releases/latest" 2>/dev/null || true)"
  tag="${eff_url##*/}"
  if [[ -z "$tag" || "$tag" == "latest" || "$tag" == "releases" ]]; then
    tag="$(curl -qfsSL --retry 2 --connect-timeout 15 --proto '=https' "https://api.github.com/repos/${GH_REPO}/releases/latest" \
      | awk -F'"' '/"tag_name":/ {print $4; exit}')"
  fi
  if [[ -z "$tag" || ! "$tag" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
    echo "[ERROR] 无法解析 ${GH_REPO} 的最新不可变 Release 标签" >&2
    exit 1
  fi
  RESOLVED_TAG="$tag"
}

detect_gomemlimit() {
  local mem_mb
  mem_mb="$(free -m 2>/dev/null | awk '/^Mem:/ {print $2}' || echo 2048)"
  if [[ ! "$mem_mb" =~ ^[0-9]+$ ]]; then
    echo "512MiB"
  elif (( mem_mb <= 1200 )); then
    echo "320MiB"
  elif (( mem_mb <= 2500 )); then
    echo "512MiB"
  else
    echo "1024MiB"
  fi
}

# Extract tag_name or release asset ID resiliently on both pretty and minified JSON (M-4)
extract_json_tag() {
  printf '%s' "$1" | tr ',{}' '\n' | awk -F'"' '/"tag_name"[[:space:]]*:/ {print $4; exit}'
}

extract_json_asset_id() {
  local json="$1"
  local target_name="$2"
  printf '%s' "$json" | tr ',{}[]' '\n' | awk -v tgt="$target_name" '
    /"id"[[:space:]]*:/ {
      sub(/.*"id"[[:space:]]*:[[:space:]]*/, "")
      gsub(/[^0-9].*/, "")
      if ($0 ~ /^[0-9]+$/) id = $0
    }
    /"name"[[:space:]]*:/ {
      line = $0
      sub(/.*"name"[[:space:]]*:[[:space:]]*"/, "", line)
      sub(/".*/, "", line)
      if (line == tgt && id != "") { print id; exit }
    }
  '
}

is_trusted_local_dir() {
  local dir="$1"
  local owner perm
  if ! owner="$(stat -c '%u' "$dir" 2>/dev/null)"; then
    return 1
  fi
  if ! perm="$(stat -c '%a' "$dir" 2>/dev/null)"; then
    return 1
  fi
  # Refuse local sibling scripts unless directory is owned by root (uid 0) and NOT group/world-writable (H-8)
  if [[ "$owner" != "0" ]]; then
    return 1
  fi
  local perm_oct=$(( 8#${perm} ))
  if (( (perm_oct & 0022) != 0 )); then
    return 1
  fi
  return 0
}

download_from_github() {
  local api_url release_json asset_id sha_asset_id
  if [[ -n "$GH_TOKEN" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      api_url="https://api.github.com/repos/${GH_REPO}/releases/latest"
    else
      api_url="https://api.github.com/repos/${GH_REPO}/releases/tags/${VERSION}"
    fi
    echo "正在通过 GitHub API（鉴权模式）获取 ${GH_REPO} (${VERSION})..."
    release_json="$(curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      "$api_url")"
    RESOLVED_TAG="$(extract_json_tag "$release_json")"
    if [[ -z "$RESOLVED_TAG" || ! "$RESOLVED_TAG" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
      echo "[ERROR] 无法从 GitHub API 响应解析合法的 Release 标签（got: '${RESOLVED_TAG}'）" >&2
      exit 1
    fi
    asset_id="$(extract_json_asset_id "$release_json" "$ASSET_NAME")"
    sha_asset_id="$(extract_json_asset_id "$release_json" "sha256sums.txt")"
    if [[ -z "$asset_id" || -z "$sha_asset_id" ]]; then
      echo "[ERROR] 未在 ${GH_REPO} (${RESOLVED_TAG}) Release 中找到 ${ASSET_NAME} 或 sha256sums.txt（Fail-Closed）" >&2
      exit 1
    fi
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "$TMP_BIN" \
      "https://api.github.com/repos/${GH_REPO}/releases/assets/${asset_id}"
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "$TMP_SUMS" \
      "https://api.github.com/repos/${GH_REPO}/releases/assets/${sha_asset_id}"
  else
    resolve_release_tag
    local base_url="https://github.com/${GH_REPO}/releases/download/${RESOLVED_TAG}"
    echo "正在下载不可变发布版 ${RESOLVED_TAG}: ${base_url}/${ASSET_NAME} ..."
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -o "$TMP_BIN" "${base_url}/${ASSET_NAME}"
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -o "$TMP_SUMS" "${base_url}/sha256sums.txt"
  fi

  verify_sha256_strict "$TMP_BIN" "$ASSET_NAME" "$TMP_SUMS"
}

echo "=== 1. 暂存并离线预检整套发布资产 (${GOARCH}，切换前不修改任何现网文件) ==="
if [[ -n "$LOCAL_BINARY" ]]; then
  if [[ ! -f "$LOCAL_BINARY" ]]; then
    echo "[ERROR] 找不到本地二进制文件: $LOCAL_BINARY" >&2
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

# 在触碰任何现网文件之前，先完整暂存并校验 xnode.sh（杜绝 CLI 下载失败导致新主程序+旧CLI混用，P1-1）
stage_cli_panel() {
  local script_dir cli_tmp src_path
  cli_tmp="${TMP_DIR}/xnode.sh"
  src_path="${BASH_SOURCE[0]:-}"
  script_dir=""
  if [[ -n "$src_path" && -f "$src_path" ]]; then
    script_dir="$(cd "$(dirname "$src_path")" 2>/dev/null && pwd || true)"
  fi

  if [[ "$TEST_SANDBOX" != "true" && -n "$script_dir" && -f "${script_dir}/xnode.sh" && ! -L "${script_dir}/xnode.sh" ]]; then
    if is_trusted_local_dir "$script_dir"; then
      cp "${script_dir}/xnode.sh" "$cli_tmp"
    else
      echo "[WARN] 忽略非 root 属主或可写目录 (${script_dir}) 中的本地 xnode.sh，改从 Release 校验下载" >&2
    fi
  fi

  if [[ ! -s "$cli_tmp" && -n "$GH_TOKEN" && -n "$RESOLVED_TAG" ]]; then
    local api_url release_json cli_asset_id
    api_url="https://api.github.com/repos/${GH_REPO}/releases/tags/${RESOLVED_TAG}"
    release_json="$(curl -qfsSL --retry 2 --connect-timeout 15 --proto '=https' \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/vnd.github+json" \
      "$api_url")"
    cli_asset_id="$(extract_json_asset_id "$release_json" "xnode.sh")"
    if [[ -z "$cli_asset_id" ]]; then
      echo "[ERROR] 未在 ${GH_REPO} (${RESOLVED_TAG}) Release 中找到 xnode.sh（Fail-Closed）" >&2
      exit 1
    fi
    curl -qfsSL --retry 2 --connect-timeout 15 --proto '=https' \
      -H "Authorization: Bearer ${GH_TOKEN}" \
      -H "Accept: application/octet-stream" \
      -o "$cli_tmp" \
      "https://api.github.com/repos/${GH_REPO}/releases/assets/${cli_asset_id}"
    verify_sha256_strict "$cli_tmp" "xnode.sh" "$TMP_SUMS"
  elif [[ ! -s "$cli_tmp" && -n "$RESOLVED_TAG" ]]; then
    # 严格从同一 Release Tag 下载并无条件 Fail-Closed SHA-256 校验（H-8）
    curl -qfsSL --retry 3 --connect-timeout 15 --proto '=https' \
      -o "$cli_tmp" "https://github.com/${GH_REPO}/releases/download/${RESOLVED_TAG}/xnode.sh"
    verify_sha256_strict "$cli_tmp" "xnode.sh" "$TMP_SUMS"
  fi

  if [[ -s "$cli_tmp" ]]; then
    tr -d '\r' < "$cli_tmp" > "${cli_tmp}.lf"
    bash -n "${cli_tmp}.lf"
    TMP_CLI_READY="${cli_tmp}.lf"
  else
    echo "[WARN] 未安装/更新 xnode.sh 控制面板（本地安装模式请手动复制 scripts/xnode.sh）" >&2
  fi
}

stage_cli_panel

# 停服/覆盖前必须先在临时路径执行 -v 与实际目标配置的 -check 预检，防止损坏包或非法配置影响现网！
if ! "$TMP_BIN" -v; then
  echo "[ERROR] 新二进制预检 (-v) 失败，已中止安装，现网服务与文件未受任何影响！" >&2
  exit 1
fi

EFFECTIVE_PREFLIGHT_CONF=""
if [[ -n "$CONFIG_SOURCE" ]]; then
  if [[ ! -f "$CONFIG_SOURCE" ]]; then
    echo "[ERROR] 找不到 --config 指定的配置文件: ${CONFIG_SOURCE}" >&2
    exit 1
  fi
  EFFECTIVE_PREFLIGHT_CONF="$CONFIG_SOURCE"
elif [[ -f "$CONF_FILE" ]]; then
  EFFECTIVE_PREFLIGHT_CONF="$CONF_FILE"
fi

if [[ -n "$EFFECTIVE_PREFLIGHT_CONF" ]]; then
  preflight_ph_rc=0
  check_config_placeholder "$TMP_BIN" "$EFFECTIVE_PREFLIGHT_CONF" || preflight_ph_rc=$?
  if [[ "$preflight_ph_rc" -eq 0 ]]; then
    echo "正在使用新二进制离线预检目标配置 (${EFFECTIVE_PREFLIGHT_CONF})..."
    if ! "$TMP_BIN" -check -c "$EFFECTIVE_PREFLIGHT_CONF"; then
      echo "[ERROR] 新版本二进制校验目标配置失败！已中止升级，现网文件与服务未受任何影响。" >&2
      exit 1
    fi
  elif [[ "$preflight_ph_rc" -eq 2 ]]; then
    echo "[INFO] 目标配置 (${EFFECTIVE_PREFLIGHT_CONF}) 仍包含生效模板占位密钥，跳过预检。"
  else
    echo "[ERROR] 目标配置 (${EFFECTIVE_PREFLIGHT_CONF}) YAML 解析失败！详细错误如下：" >&2
    "$TMP_BIN" -check -c "$EFFECTIVE_PREFLIGHT_CONF" || true
    exit 1
  fi
fi

echo "=== 2. 备份现网文件、准备目录并原子切换 ==="
# 在触碰任何目录、权限或现网文件前，先严格采集已有服务的启用方式与运行状态（v1.1.9 P2）
if ! capture_pre_upgrade_service_state; then
  exit 1
fi
if [[ "$TEST_SANDBOX" != "true" ]]; then
  if ! id -u "$SERVICE_NAME" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_NAME"
  fi
fi
mkdir -p "$(dirname "$BIN_PATH")" "$(dirname "$CLI_PATH")" "$(dirname "$UNIT_FILE")" \
  "${CONF_DIR}/rules" "${CONF_DIR}/certs" "${CACHE_DIR}" "${CERT_DIR}"
if [[ "$TEST_SANDBOX" != "true" ]]; then
  chown -R root:"$SERVICE_NAME" "$CONF_DIR"
  chmod 0750 "$CONF_DIR" "${CONF_DIR}/rules" "${CONF_DIR}/certs"
  chown -R "${SERVICE_NAME}:${SERVICE_NAME}" "/var/lib/xiaov2b-node"
  chmod 0750 "/var/lib/xiaov2b-node" "${CACHE_DIR}" "${CERT_DIR}"
fi

# 统一备份全部四类现网文件（二进制 / CLI / 配置文件 / Systemd 单元）
if [[ -f "$BIN_PATH" ]]; then
  safe_install 0755 root root "$BIN_PATH" "${BIN_PATH}.prev"
  HAS_PREV_BIN="true"
else
  BIN_CREATED_NEW="true"
fi
if [[ -n "$TMP_CLI_READY" ]]; then
  if [[ -f "$CLI_PATH" ]]; then
    safe_install 0755 root root "$CLI_PATH" "${CLI_PATH}.prev"
    HAS_PREV_CLI="true"
  else
    CLI_CREATED_NEW="true"
  fi
fi
if [[ -f "$CONF_FILE" ]]; then
  safe_install 0640 root "$SERVICE_NAME" "$CONF_FILE" "${CONF_FILE}.prev"
  HAS_PREV_CONF="true"
fi
if [[ -f "$UNIT_FILE" ]]; then
  safe_install 0644 root root "$UNIT_FILE" "${UNIT_FILE}.prev"
  HAS_PREV_UNIT="true"
else
  UNIT_CREATED_NEW="true"
fi

# 从此处起进入原子切换事务：任何后续步骤失败（写 Unit / daemon-reload / enable / 重启）均由 EXIT 处理器自动回滚（#7）
MUTATION_STARTED="true"

# 原子切换二进制与控制面板
safe_install 0755 root root "$TMP_BIN" "${BIN_PATH}.new"
mv -f "${BIN_PATH}.new" "$BIN_PATH"
if [[ -n "$TMP_CLI_READY" ]]; then
  safe_install 0755 root root "$TMP_CLI_READY" "${CLI_PATH}.new"
  mv -f "${CLI_PATH}.new" "$CLI_PATH"
  echo "已安装终端控制面板命令: ${CLI_PATH}（输入 xnode 即可呼出）"
fi

if [[ ! -f "${CONF_DIR}/rules/streaming.example.list" ]]; then
  cat > "${TMP_DIR}/streaming.example.list" <<'EOF'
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
  safe_install 0640 root "$SERVICE_NAME" "${TMP_DIR}/streaming.example.list" "${CONF_DIR}/rules/streaming.example.list"
fi

if [[ -n "$CONFIG_SOURCE" && -f "$CONFIG_SOURCE" ]]; then
  if [[ "$HAS_PREV_CONF" != "true" ]]; then
    CONF_CREATED_NEW="true"
  fi
  safe_install 0640 root "$SERVICE_NAME" "$CONFIG_SOURCE" "${CONF_FILE}.new"
  mv -f "${CONF_FILE}.new" "$CONF_FILE"
elif [[ ! -f "$CONF_FILE" ]]; then
  CONF_CREATED_NEW="true"
  MEM_LIMIT="$(detect_gomemlimit)"
  cat > "${TMP_DIR}/config.yml" <<EOF
# xiaov2b-node 多协议配置文件（运行 \`xnode add\` 可用向导交互添加节点，\`xnode reality-key\` 生成 REALITY 密钥）
# 协议选择 (node_type): vless | anytls | hysteria2 | mieru | shadowsocks | trojan
# 证书模式 (cert_mode): reality (VLESS免证书) | http (80端口自动申请) | dns (Cloudflare自动申请) | file | selfsigned

log:
  level: warn
  format: text

cache_dir: /var/lib/xiaov2b-node/cache
cache_max_age: 24h
cert_dir: /var/lib/xiaov2b-node/certs

runtime:
  gomemlimit: ${MEM_LIMIT}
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
  # 如需流媒体/AI DNS 解锁，取消注释以下配置并用 \`xnode dns-test netflix.com\` 验证：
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
    # 若面板未填 REALITY 参数，可取消以下注释覆盖（用 \`xnode reality-key\` 生成）：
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
EOF
  safe_install 0640 root "$SERVICE_NAME" "${TMP_DIR}/config.yml" "${CONF_FILE}.new"
  mv -f "${CONF_FILE}.new" "$CONF_FILE"
  echo "[TIP] 已生成多协议模板配置 ${CONF_FILE}（已根据本机内存自动设为 gomemlimit=${MEM_LIMIT}），请输入 xnode 进入交互向导"
fi

echo "=== 3. 写入高可用 Systemd 安全沙箱单元 ==="
cat > "${TMP_DIR}/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=xiaoV2b-Node Zero-Sing Ultra-Lightweight Multi-Protocol Backend
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec=180s
User=${SERVICE_NAME}
Group=${SERVICE_NAME}
ExecStart=${BIN_PATH} -c ${CONF_FILE}
Restart=always
RestartSec=3s
LimitNOFILE=1048576
TasksMax=1024
UMask=0077
StateDirectory=xiaov2b-node
StateDirectoryMode=0750
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
RestrictNamespaces=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictRealtime=true
MemoryDenyWriteExecute=true
ReadOnlyPaths=${CONF_DIR}

[Install]
WantedBy=multi-user.target
EOF
safe_install 0644 root root "${TMP_DIR}/${SERVICE_NAME}.service" "${UNIT_FILE}.new"
mv -f "${UNIT_FILE}.new" "$UNIT_FILE"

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

echo "=== 5. 校验配置并安全启动服务（Type=notify 真实就绪确认，失败自动回滚四类文件） ==="
post_ph_rc=0
check_config_placeholder "$BIN_PATH" "$CONF_FILE" || post_ph_rc=$?
if [[ "$post_ph_rc" -eq 2 ]]; then
  UPGRADE_COMMITTED="true"
  rm -f "${BIN_PATH}.prev" "${CLI_PATH}.prev" "${UNIT_FILE}.prev" "${CONF_FILE}.prev"
  echo "[INFO] 检测到生效节点包含模板占位密钥，暂不启动服务。您可以直接输入 xnode 进入向导配置，或编辑 ${CONF_FILE} 后执行："
  echo "  xnode restart"
elif [[ "$post_ph_rc" -ne 0 ]]; then
  exit 1
else
  check_out=""
  if ! check_out="$("$BIN_PATH" -check -c "$CONF_FILE")"; then
    exit 1
  fi
  printf '%s\n' "$check_out"
  EXPECTED_NODE_COUNT=""
  if [[ "$check_out" =~ config\ OK\ \(([1-9][0-9]*)\ node\(s\)\ configured: ]]; then
    EXPECTED_NODE_COUNT="${BASH_REMATCH[1]}"
  else
    echo "[ERROR] 升级验收前置失败：无法从 -check 输出解析预期节点数，拒绝继续启动并触发自动回滚！" >&2
    exit 1
  fi
  restart_ok="false"
  if systemctl restart "$SERVICE_NAME"; then
    ready_hits=0
    for _ in 1 2 3 4 5; do
      sleep "$READY_SLEEP"
      if service_is_fully_ready; then
        ready_hits=$((ready_hits + 1))
        if (( ready_hits >= 2 )); then
          restart_ok="true"
          break
        fi
      else
        ready_hits=0
      fi
    done
  fi

  if [[ "$restart_ok" != "true" ]]; then
    echo "[ERROR] 升级验收未通过：未能确认全部节点就绪状态 (StatusText=${LAST_READY_STATUS:-<empty>}, expected=${EXPECTED_NODE_COUNT:-any})，触发自动回滚！" >&2
    exit 1
  fi
  UPGRADE_COMMITTED="true"
  rm -f "${BIN_PATH}.prev" "${CLI_PATH}.prev" "${UNIT_FILE}.prev" "${CONF_FILE}.prev"
  systemctl status "$SERVICE_NAME" --no-pager -l
fi

echo ""
echo "=========================================================="
echo " 安装完成！终端直接输入 xnode 即可呼出交互控制面板"
echo " 常用命令: xnode status | add | edit | restart | dns-test | update"
echo "=========================================================="
