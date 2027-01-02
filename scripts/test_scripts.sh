#!/usr/bin/env bash
set -euo pipefail

# Automated verification harness for scripts/install.sh and scripts/xnode.sh.
# Exercises ALL 19 install/rollback/CLI scenarios, plus token env precedence,
# flock concurrency lock, 0/2/4-space YAML appending, comment-placeholder handling, and JSON logs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REAL_BIN="${1:-}"
if [[ -z "$REAL_BIN" || ! -x "$REAL_BIN" ]]; then
  echo "Usage: bash scripts/test_scripts.sh /path/to/compiled/xiaov2b-node" >&2
  exit 1
fi
REAL_BIN="$(cd "$(dirname "$REAL_BIN")" && pwd)/$(basename "$REAL_BIN")"

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

assert_eq() {
  local got="$1" want="$2" msg="$3"
  if [[ "$got" != "$want" ]]; then
    fail "${msg}: got='${got}' want='${want}'"
  fi
}

assert_file_contains() {
  local file="$1" needle="$2" msg="$3"
  if ! grep -Fq -- "$needle" "$file"; then
    fail "${msg}: file '${file}' missing '${needle}'"
  fi
}

assert_file_not_contains() {
  local file="$1" needle="$2" msg="$3"
  if grep -Fq -- "$needle" "$file"; then
    fail "${msg}: file '${file}' unexpectedly contains '${needle}'"
  fi
}

# Build a clean sandbox with mock curl/systemctl/journalctl/timedatectl/sysctl and
# TWO real executable wrappers around the real Go binary (distinct bytes = distinct SHA-256!)
# so we can tell with 100% certainty whether disk holds OLD vs NEW binary while running real -check!
make_tagged_bin() {
  local dst="$1" tag="$2"
  cat > "$dst" <<EOF
#!/usr/bin/env bash
# XNODE_BIN_TAG=${tag}
exec "${REAL_BIN}" "\$@"
EOF
  chmod 0755 "$dst"
}

make_tagged_cli() {
  local dst="$1" tag="$2"
  cat > "$dst" <<EOF
#!/usr/bin/env bash
# XNODE_CLI_TAG=${tag}
echo "cli-${tag}"
EOF
  chmod 0755 "$dst"
}

bin_tag() {
  awk -F= '/^# XNODE_BIN_TAG=/ {print $2; exit}' "$1"
}

cli_tag() {
  awk -F= '/^# XNODE_CLI_TAG=/ {print $2; exit}' "$1"
}

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) fail "Unsupported arch: $ARCH" ;;
esac
ASSET_NAME="xiaov2b-node-linux-${GOARCH}"

# Prepare mock release assets directory
REL_DIR="${WORK}/release"
mkdir -p "$REL_DIR"
make_tagged_bin "${REL_DIR}/${ASSET_NAME}" "NEW"
make_tagged_cli "${REL_DIR}/xnode.sh" "NEW"
(
  cd "$REL_DIR" || exit 1
  sha256sum "$ASSET_NAME" xnode.sh > sha256sums.txt
)

# Common valid / invalid / commented / placeholder YAML fixtures
VALID_CONF="${WORK}/valid.yml"
cat > "$VALID_CONF" <<'EOF'
# CONF_TAG=ORIG
dns:
  strategy: prefer_ipv4
nodes:
  - name: orig-node
    panel_url: "https://panel.example.com"
    panel_token: "live-orig-token-001"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
EOF

NEW_VALID_CONF="${WORK}/new_valid.yml"
cat > "$NEW_VALID_CONF" <<'EOF'
# CONF_TAG=NEW
dns:
  strategy: prefer_ipv4
nodes:
  - name: new-node
    panel_url: "https://panel.example.com"
    panel_token: "live-new-token-002"
    node_id: 2
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
EOF

INVALID_CONF="${WORK}/invalid.yml"
cat > "$INVALID_CONF" <<'EOF'
# CONF_TAG=INVALID
dns:
  strategy: prefer_ipv4
  unlock_rules:
    - name: bad-rule
      dns: "10.0.0.53:53"
      strategy: system
      domain_suffix: ["netflix.com"]
nodes:
  - name: bad-node
    panel_url: "https://panel.example.com"
    panel_token: "live-token-003"
    node_id: 3
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
EOF

COMMENTED_PH_CONF="${WORK}/commented_ph.yml"
cat > "$COMMENTED_PH_CONF" <<'EOF'
# CONF_TAG=COMMENTED_PH
nodes:
  - name: prod-vless
    panel_url: "https://panel.example.com"
    panel_token: "real-prod-secret-token"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
  # - name: commented-example
  #   panel_token: "REPLACE_WITH_YOUR_TOKEN"
  #   node_id: 2
  #   node_type: anytls
EOF

ACTIVE_PH_CONF="${WORK}/active_ph.yml"
cat > "$ACTIVE_PH_CONF" <<'EOF'
# CONF_TAG=ACTIVE_PH
nodes:
  - name: unconfigured-node
    panel_url: "https://panel.example.com"
    panel_token: "REPLACE_WITH_YOUR_TOKEN"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
EOF

setup_sandbox() {
  local name="$1"
  local sbox="${WORK}/sbox_${name}"
  local mockbin="${sbox}/mockbin"
  rm -rf "$sbox"
  mkdir -p "$mockbin" \
    "${sbox}/usr/local/bin" \
    "${sbox}/etc/xiaov2b-node" \
    "${sbox}/etc/systemd/system" \
    "${sbox}/var/lib/xiaov2b-node/cache" \
    "${sbox}/var/lib/xiaov2b-node/certs" \
    "${sbox}/run"

  make_tagged_bin "${sbox}/usr/local/bin/xiaov2b-node" "ORIG"
  make_tagged_cli "${sbox}/usr/local/bin/xnode" "ORIG"
  cp "$VALID_CONF" "${sbox}/etc/xiaov2b-node/config.yml"
  printf '# UNIT_TAG=ORIG\n[Unit]\nDescription=old\n' > "${sbox}/etc/systemd/system/xiaov2b-node.service"

  # Mock curl serving from $REL_DIR and logging Authorization header & URLs
  cat > "${mockbin}/curl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
auth=""
write_out=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -H)
      if [[ "\$2" == Authorization:* ]]; then
        auth="\$2"
      fi
      shift 2
      ;;
    -w) write_out="\$2"; shift 2 ;;
    --retry|--connect-timeout|--proto) shift 2 ;;
    -*) shift ;;
    *) url="\$1"; shift ;;
  esac
done
printf '%s | %s\n' "\$auth" "\$url" >> "${sbox}/curl.log"

if [[ "\$write_out" == "%{url_effective}" ]]; then
  printf 'https://github.com/zimoceng/xnode/releases/tag/v1.1.5'
  exit 0
fi

if [[ "\${MOCK_CURL_FAIL_CLI:-0}" == "1" && ( "\$url" == *"/xnode.sh" || "\$url" == *"/assets/102" ) ]]; then
  exit 22
fi

case "\$url" in
  *"/releases/tags/"*|*"/releases/latest")
    printf '{"tag_name":"v1.1.5","assets":[{"id":101,"name":"%s"},{"id":102,"name":"xnode.sh"},{"id":103,"name":"sha256sums.txt"}]}' "${ASSET_NAME}"
    ;;
  *"/assets/101"|*"/${ASSET_NAME}")
    cp "${REL_DIR}/${ASSET_NAME}" "\$out"
    ;;
  *"/assets/102"|*"/xnode.sh")
    cp "${REL_DIR}/xnode.sh" "\$out"
    ;;
  *"/assets/103"|*"/sha256sums.txt")
    cp "${REL_DIR}/sha256sums.txt" "\$out"
    ;;
  *)
    echo "mock curl unexpected URL: \$url" >&2
    exit 22
    ;;
esac
EOF
  chmod 0755 "${mockbin}/curl"

  # Mock systemctl tracking stateful permanent/runtime enabled & active flags, StatusText & configurable failures
  cat > "${mockbin}/systemctl" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "\$*" >> "${sbox}/systemctl.log"
cmd="\${1:-}"
count_file="${sbox}/restart_count"
en_file="${sbox}/svc_enabled"
perm_file="${sbox}/svc_en_perm"
rt_file="${sbox}/svc_en_rt"
act_file="${sbox}/svc_active"

sync_en_state() {
  local p r base
  p="\$(cat "\$perm_file")"
  r="\$(cat "\$rt_file")"
  base="\$(cat "${sbox}/svc_en_base")"
  if [[ "\$base" == "masked" || "\$base" == "masked-runtime" ]]; then
    echo "\$base" > "\$en_file"
  elif [[ "\$p" == "1" ]]; then
    echo "enabled" > "\$en_file"
  elif [[ "\$r" == "1" ]]; then
    echo "enabled-runtime" > "\$en_file"
  else
    echo "\$base" > "\$en_file"
  fi
}

if [[ ! -f "\$perm_file" ]]; then
  echo "disabled" > "${sbox}/svc_en_base"
  case "\${MOCK_INIT_ENABLED:-1}" in
    1|enabled)
      echo "1" > "\$perm_file"
      echo "0" > "\$rt_file"
      ;;
    enabled-runtime)
      echo "0" > "\$perm_file"
      echo "1" > "\$rt_file"
      ;;
    static|masked|masked-runtime)
      echo "\${MOCK_INIT_ENABLED}" > "${sbox}/svc_en_base"
      echo "0" > "\$perm_file"
      echo "0" > "\$rt_file"
      ;;
    *)
      echo "0" > "\$perm_file"
      echo "0" > "\$rt_file"
      ;;
  esac
  sync_en_state
fi
if [[ ! -f "\$act_file" ]]; then
  echo "\${MOCK_INIT_ACTIVE:-1}" > "\$act_file"
fi
case "\$cmd" in
  restart)
    cnt=0
    if [[ -f "\$count_file" ]]; then
      cnt="\$(cat "\$count_file")"
    fi
    cnt=\$((cnt + 1))
    echo "\$cnt" > "\$count_file"
    mode="\${MOCK_SYSTEMCTL_MODE:-ok}"
    if [[ "\$mode" == "fail_first" && "\$cnt" -eq 1 ]]; then
      echo "0" > "\$act_file"
      exit 1
    fi
    if [[ "\$mode" == "fail_both" ]]; then
      echo "0" > "\$act_file"
      exit 1
    fi
    echo "1" > "\$act_file"
    exit 0
    ;;
  stop)
    echo "0" > "\$act_file"
    exit 0
    ;;
  is-active)
    mode="\${MOCK_SYSTEMCTL_MODE:-ok}"
    cnt=0
    if [[ -f "\$count_file" ]]; then
      cnt="\$(cat "\$count_file")"
    fi
    if [[ "\$mode" == "fail_both" && "\$cnt" -ge 1 ]]; then
      exit 3
    fi
    if [[ "\$mode" == "fail_first_inactive" && "\$cnt" -eq 1 ]]; then
      exit 3
    fi
    if [[ "\$(cat "\$act_file")" == "1" ]]; then
      exit 0
    fi
    exit 3
    ;;
  daemon-reload)
    if [[ "\${MOCK_SYSTEMCTL_FAIL_CMD:-}" == "daemon-reload" && ! -f "${sbox}/failed_once" ]]; then
      touch "${sbox}/failed_once"
      exit 1
    fi
    exit 0
    ;;
  enable)
    if [[ "\${MOCK_SYSTEMCTL_FAIL_CMD:-}" == "enable" && ! -f "${sbox}/failed_once" ]]; then
      touch "${sbox}/failed_once"
      exit 1
    fi
    if [[ "\$*" == *"--runtime"* ]]; then
      echo "1" > "\$rt_file"
    else
      echo "1" > "\$perm_file"
    fi
    sync_en_state
    exit 0
    ;;
  disable)
    if [[ "\${MOCK_REQUIRE_UNIT_ON_DISABLE:-0}" == "1" && ! -f "${sbox}/etc/systemd/system/xiaov2b-node.service" ]]; then
      echo "mock systemctl disable called AFTER unit file was deleted!" >&2
      exit 1
    fi
    if [[ "\$*" == *"--runtime"* ]]; then
      echo "0" > "\$rt_file"
    else
      echo "0" > "\$perm_file"
    fi
    sync_en_state
    exit 0
    ;;
  is-enabled)
    st="\$(cat "\$en_file")"
    echo "\$st"
    if [[ "\$st" == "enabled" || "\$st" == "enabled-runtime" ]]; then
      exit 0
    fi
    exit 1
    ;;
  show)
    mode="\${MOCK_SYSTEMCTL_MODE:-ok}"
    pre_fault="\${MOCK_PRE_STATE_FAULT:-none}"
    cnt=0
    if [[ -f "\$count_file" ]]; then
      cnt="\$(cat "\$count_file")"
    fi
    if [[ "\$*" == *"UnitFileState"* ]]; then
      if [[ "\$pre_fault" == "enable_always" ]]; then
        exit 1
      fi
      if [[ "\$pre_fault" == "enable_once" && ! -f "${sbox}/pre_en_faulted" ]]; then
        touch "${sbox}/pre_en_faulted"
        exit 1
      fi
      cat "\$en_file"
      exit 0
    fi
    if [[ "\$*" == *"ActiveState"* ]]; then
      if [[ "\$pre_fault" == "active_always" ]]; then
        exit 1
      fi
      if [[ "\$pre_fault" == "active_once" && ! -f "${sbox}/pre_act_faulted" ]]; then
        touch "${sbox}/pre_act_faulted"
        exit 1
      fi
      if [[ "\$(cat "\$act_file")" == "1" ]]; then
        echo "active"
      else
        echo "inactive"
      fi
      exit 0
    fi
    if [[ "\$*" == *"StatusText"* ]]; then
      if [[ "\$cnt" -eq 1 ]]; then
        case "\$mode" in
          degraded)
            echo "degraded (1/2 nodes listening; retrying: node-2)"
            exit 0
            ;;
          starting)
            echo "starting (0/1 ready, 1 initializing, 0 failed)"
            exit 0
            ;;
          ready_partial)
            echo "ready (1/2 nodes listening)"
            exit 0
            ;;
          status_empty)
            echo ""
            exit 0
            ;;
          status_unknown)
            echo "unknown"
            exit 0
            ;;
          status_read_error)
            exit 1
            ;;
          status_wrong_count)
            echo "ready (2/2 nodes listening)"
            exit 0
            ;;
        esac
      fi
      echo "ready (1/1 nodes listening)"
      exit 0
    fi
    if [[ "\$mode" == "stuck_activating" && "\$cnt" -eq 1 ]]; then
      echo "activating"
      exit 0
    fi
    echo "running"
    exit 0
    ;;
  status)
    exit 0
    ;;
esac
exit 0
EOF
  chmod 0755 "${mockbin}/systemctl"

  cat > "${mockbin}/journalctl" <<'EOF'
#!/usr/bin/env bash
echo "mock journalctl output"
EOF
  cat > "${mockbin}/timedatectl" <<'EOF'
#!/usr/bin/env bash
echo "yes"
EOF
  cat > "${mockbin}/sysctl" <<'EOF'
#!/usr/bin/env bash
case "${2:-}" in
  *congestion*) echo "bbr" ;;
  *qdisc*) echo "fq" ;;
  *) echo "ok" ;;
esac
EOF
  chmod 0755 "${mockbin}/journalctl" "${mockbin}/timedatectl" "${mockbin}/sysctl"
  echo "$sbox"
}

run_install() {
  local sbox="$1"
  shift
  local out_file="${sbox}/install.out"
  local rc=0
  PATH="${sbox}/mockbin:${PATH}" \
    XNODE_TEST_ROOT="$sbox" \
    XNODE_TEST_READY_SLEEP="0" \
    bash "${ROOT_DIR}/scripts/install.sh" "$@" >"$out_file" 2>&1 || rc=$?
  return "$rc"
}

# --- Scenario 1: Normal upgrade preserving config ---
S1="$(setup_sandbox s1)"
run_install "$S1" --version v1.1.5 || fail "S1 failed"
assert_eq "$(bin_tag "${S1}/usr/local/bin/xiaov2b-node")" "NEW" "S1 bin"
assert_eq "$(cli_tag "${S1}/usr/local/bin/xnode")" "NEW" "S1 cli"
assert_file_contains "${S1}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S1 conf preserved"
assert_file_not_contains "${S1}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S1 unit updated"
assert_file_contains "${S1}/systemctl.log" "restart xiaov2b-node" "S1 restarted"
assert_file_contains "${S1}/systemctl.log" "is-active --quiet xiaov2b-node" "S1 readiness checked"
pass "Scenario 1: Normal upgrade preserving config"

# --- Scenario 2: CLI download failure -> main binary MUST stay ORIG! ---
S2="$(setup_sandbox s2)"
rc=0
MOCK_CURL_FAIL_CLI=1 run_install "$S2" --version v1.1.5 || rc=$?
if [[ "$rc" -eq 0 ]]; then fail "S2 expected non-zero exit"; fi
assert_eq "$(bin_tag "${S2}/usr/local/bin/xiaov2b-node")" "ORIG" "S2 main bin untouched"
assert_eq "$(cli_tag "${S2}/usr/local/bin/xnode")" "ORIG" "S2 cli untouched"
assert_file_contains "${S2}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S2 unit untouched"
assert_file_contains "${S2}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S2 conf untouched"
pass "Scenario 2: CLI download failure leaves zero live files mutated"

# --- Scenario 3: --config fails -check -> zero live files mutated! ---
S3="$(setup_sandbox s3)"
rc=0
run_install "$S3" --version v1.1.5 --config "$INVALID_CONF" || rc=$?
if [[ "$rc" -eq 0 ]]; then fail "S3 expected non-zero exit"; fi
assert_eq "$(bin_tag "${S3}/usr/local/bin/xiaov2b-node")" "ORIG" "S3 bin untouched"
assert_eq "$(cli_tag "${S3}/usr/local/bin/xnode")" "ORIG" "S3 cli untouched"
assert_file_contains "${S3}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S3 unit untouched"
assert_file_contains "${S3}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S3 conf untouched"
pass "Scenario 3: Invalid --config aborts preflight before touching live files"

# --- Scenario 4: Valid --config, first restart fails, rollback restart succeeds -> ALL 4 restored! ---
S4="$(setup_sandbox s4)"
rc=0
MOCK_SYSTEMCTL_MODE=fail_first run_install "$S4" --version v1.1.5 --config "$NEW_VALID_CONF" || rc=$?
assert_eq "$rc" "1" "S4 exit code"
assert_eq "$(bin_tag "${S4}/usr/local/bin/xiaov2b-node")" "ORIG" "S4 bin rolled back"
assert_eq "$(cli_tag "${S4}/usr/local/bin/xnode")" "ORIG" "S4 cli rolled back"
assert_file_contains "${S4}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S4 unit rolled back"
assert_file_contains "${S4}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S4 conf rolled back"
assert_file_contains "${S4}/install.out" "文件恢复完成" "S4 reports file restore"
assert_file_contains "${S4}/install.out" "节点就绪确认" "S4 reports old service ready"
pass "Scenario 4: First restart failure rolls back ALL 4 files and confirms old service ready"

# --- Scenario 5: Double restart failure -> ALL 4 restored, MUST NOT report service recovered! ---
S5="$(setup_sandbox s5)"
rc=0
MOCK_SYSTEMCTL_MODE=fail_both run_install "$S5" --version v1.1.5 --config "$NEW_VALID_CONF" || rc=$?
assert_eq "$rc" "1" "S5 exit code"
assert_eq "$(bin_tag "${S5}/usr/local/bin/xiaov2b-node")" "ORIG" "S5 bin rolled back"
assert_eq "$(cli_tag "${S5}/usr/local/bin/xnode")" "ORIG" "S5 cli rolled back"
assert_file_contains "${S5}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S5 unit rolled back"
assert_file_contains "${S5}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S5 conf rolled back"
assert_file_contains "${S5}/install.out" "文件恢复完成" "S5 reports file restore"
assert_file_contains "${S5}/install.out" "节点未就绪" "S5 reports service NOT ready"
assert_file_not_contains "${S5}/install.out" "节点就绪确认" "S5 must NOT claim ready"
assert_file_not_contains "${S5}/install.out" "已自动回滚至上一可用版本" "S5 must NOT claim old false message"
pass "Scenario 5: Double restart failure restores all 4 files and reports node NOT ready"

# --- Scenario 6: Valid token + commented-out example REPLACE_WITH_YOUR_TOKEN -> MUST restart! ---
S6="$(setup_sandbox s6)"
cp "$COMMENTED_PH_CONF" "${S6}/etc/xiaov2b-node/config.yml"
run_install "$S6" --version v1.1.5 || fail "S6 failed"
assert_eq "$(bin_tag "${S6}/usr/local/bin/xiaov2b-node")" "NEW" "S6 bin updated"
assert_file_contains "${S6}/systemctl.log" "restart xiaov2b-node" "S6 MUST restart service"
assert_file_contains "${S6}/systemctl.log" "is-active --quiet xiaov2b-node" "S6 MUST verify active"
assert_file_not_contains "${S6}/install.out" "暂不启动服务" "S6 must NOT skip start"
pass "Scenario 6: Commented placeholder tokens do NOT skip -check or systemctl restart"

# --- Scenario 7: Old config invalid, valid replacement --config provided -> succeeds! ---
S7="$(setup_sandbox s7)"
cp "$INVALID_CONF" "${S7}/etc/xiaov2b-node/config.yml"
run_install "$S7" --version v1.1.5 --config "$NEW_VALID_CONF" || fail "S7 failed"
assert_eq "$(bin_tag "${S7}/usr/local/bin/xiaov2b-node")" "NEW" "S7 bin updated"
assert_file_contains "${S7}/etc/xiaov2b-node/config.yml" "CONF_TAG=NEW" "S7 replaced invalid conf"
assert_file_contains "${S7}/systemctl.log" "restart xiaov2b-node" "S7 restarted"
pass "Scenario 7: Valid --config succeeds even when old on-disk config is incompatible"

# --- Scenario 8: Active uncommented placeholder -> installs cleanly and pauses startup ---
S8="$(setup_sandbox s8)"
cp "$ACTIVE_PH_CONF" "${S8}/etc/xiaov2b-node/config.yml"
run_install "$S8" --version v1.1.5 || fail "S8 failed"
assert_file_contains "${S8}/install.out" "暂不启动服务" "S8 pauses startup on active placeholder"
assert_file_not_contains "${S8}/systemctl.log" "restart xiaov2b-node" "S8 does not restart unconfigured node"
pass "Scenario 8: Active placeholder token cleanly pauses service startup"

# --- Scenario 9: GH_TOKEN / GITHUB_TOKEN / --gh-token precedence ---
S9A="$(setup_sandbox s9a)"
GH_TOKEN="env-gh-secret" GITHUB_TOKEN="env-github-fallback" run_install "$S9A" --version v1.1.5 || fail "S9A failed"
assert_file_contains "${S9A}/curl.log" "Authorization: Bearer env-gh-secret" "S9A preserves GH_TOKEN"

S9B="$(setup_sandbox s9b)"
GITHUB_TOKEN="env-github-fallback" run_install "$S9B" --version v1.1.5 || fail "S9B failed"
assert_file_contains "${S9B}/curl.log" "Authorization: Bearer env-github-fallback" "S9B falls back to GITHUB_TOKEN"

S9C="$(setup_sandbox s9c)"
GH_TOKEN="env-gh-secret" run_install "$S9C" --version v1.1.5 --gh-token "cli-override-tok" || fail "S9C failed"
assert_file_contains "${S9C}/curl.log" "Authorization: Bearer cli-override-tok" "S9C --gh-token overrides env"
pass "Scenario 9: Token precedence (--gh-token > GH_TOKEN > GITHUB_TOKEN)"

# --- Scenario 10: Exclusive upgrade lock (flock) rejects concurrent run ---
if command -v flock >/dev/null 2>&1; then
  S10="$(setup_sandbox s10)"
  (
    exec 9>"${S10}/run/xiaov2b-node-upgrade.lock"
    flock -n 9
    rc=0
    run_install "$S10" --version v1.1.5 || rc=$?
    assert_eq "$rc" "1" "S10 locked exit code"
    assert_file_contains "${S10}/install.out" "安装/升级进程正在运行" "S10 lock error message"
  )
  pass "Scenario 10: Exclusive flock prevents concurrent upgrade race"
fi

# --- Scenario 11: xnode.sh append_node_block_safely across 0, 2, 4 space indents (EOF + trailing key) ---
XNODE_HELPER="${WORK}/xnode_funcs.sh"
# Source only function definitions from xnode.sh by stripping the final main dispatch call
sed '/^main "\$@"$/d' "${ROOT_DIR}/scripts/xnode.sh" > "$XNODE_HELPER"

NEW_BLK="${WORK}/append_blk.yml"
cat > "$NEW_BLK" <<'EOF'
  - name: appended-node
    panel_url: "https://panel.example.com"
    panel_token: "live-appended-token"
    node_id: 99
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["deadbeef"]
EOF

for indent_case in "0:" "2:  " "4:    "; do
  lbl="${indent_case%%:*}"
  pad="${indent_case#*:}"
  for placement in "eof" "mid"; do
    src="${WORK}/indent_${lbl}_${placement}_src.yml"
    dst="${WORK}/indent_${lbl}_${placement}_dst.yml"
    cat > "$src" <<EOF
dns:
  strategy: prefer_ipv4
nodes:
${pad}- name: existing-node
${pad}  panel_url: "https://panel.example.com"
${pad}  panel_token: "live-existing-token"
${pad}  node_id: 1
${pad}  node_type: vless
${pad}  reality:
${pad}    dest: "example.com:443"
${pad}    short_ids: ["a1b2c3d4"]
EOF
    if [[ "$placement" == "mid" ]]; then
      cat >> "$src" <<'EOF'
audit:
  sniff: true
EOF
    fi
    (
      # shellcheck source=/dev/null
      source "$XNODE_HELPER"
      append_node_block_safely "$src" "$NEW_BLK" "$dst"
    )
    "$REAL_BIN" -check -c "$dst" >/dev/null || fail "S11 YAML check failed for indent=${lbl} placement=${placement}"
    assert_file_contains "$dst" "appended-node" "S11 appended node present (${lbl}/${placement})"
  done
done
pass "Scenario 11: xnode.sh append_node_block_safely valid for 0/2/4-space indents (EOF & mid-file)"

# --- Scenario 12: xnode.sh cmd_check (commented placeholder) & cmd_report (text + JSON WARN/ERROR) ---
(
  # shellcheck source=/dev/null
  source "$XNODE_HELPER"
  # shellcheck disable=SC2034
  BIN_PATH="$REAL_BIN"
  # shellcheck disable=SC2034
  CONF_FILE="$COMMENTED_PH_CONF"
  cmd_check >/dev/null || fail "S12 cmd_check failed on commented-out placeholder config"
)
JSON_MOCKBIN="${WORK}/json_mockbin"
mkdir -p "$JSON_MOCKBIN"
cat > "${JSON_MOCKBIN}/journalctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' \
  '{"time":"2027-01-01T00:00:01Z","level":"INFO","msg":"ignored"}' \
  '{"time":"2027-01-01T00:00:02Z","level":"WARN","msg":"json-warn-sample"}' \
  'time=2027-01-01T00:00:03Z level=ERROR msg="text-error-sample"'
EOF
chmod 0755 "${JSON_MOCKBIN}/journalctl"
REPORT_OUT="$(
  PATH="${JSON_MOCKBIN}:${PATH}" bash -c 'source "$1"; cmd_report' _ "${XNODE_HELPER}" 2>&1
)"
printf '%s\n' "$REPORT_OUT" > "${WORK}/report.out"
assert_file_contains "${WORK}/report.out" "json-warn-sample" "S12 cmd_report matches JSON WARN"
assert_file_contains "${WORK}/report.out" "text-error-sample" "S12 cmd_report matches text ERROR"
pass "Scenario 12: xnode.sh cmd_check ignores comments and cmd_report matches text + JSON logs"

# --- Scenario 13 (#6): Unit uses Type=notify & process stuck in 'activating' (not listening) triggers rollback ---
S13="$(setup_sandbox s13)"
rc=0
MOCK_SYSTEMCTL_MODE=stuck_activating run_install "$S13" --version v1.1.6 --config "$NEW_VALID_CONF" || rc=$?
assert_eq "$rc" "1" "S13 exit code on activating/not-ready service"
assert_eq "$(bin_tag "${S13}/usr/local/bin/xiaov2b-node")" "ORIG" "S13 bin rolled back"
assert_eq "$(cli_tag "${S13}/usr/local/bin/xnode")" "ORIG" "S13 cli rolled back"
assert_file_contains "${S13}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S13 unit rolled back"
assert_file_contains "${S13}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S13 conf rolled back"
assert_file_contains "${S1}/etc/systemd/system/xiaov2b-node.service" "Type=notify" "Unit uses Type=notify"
pass "Scenario 13: Type=notify unit + stuck 'activating' service fails readiness and rolls back all 4 files"

# --- Scenario 14 (#7): Mid-upgrade daemon-reload / enable failure under set -e STILL runs EXIT rollback ---
for fail_cmd in daemon-reload enable; do
  S14="$(setup_sandbox "s14_${fail_cmd}")"
  rc=0
  MOCK_SYSTEMCTL_FAIL_CMD="$fail_cmd" run_install "$S14" --version v1.1.6 --config "$NEW_VALID_CONF" || rc=$?
  if [[ "$rc" -eq 0 ]]; then fail "S14(${fail_cmd}) expected non-zero exit"; fi
  assert_eq "$(bin_tag "${S14}/usr/local/bin/xiaov2b-node")" "ORIG" "S14(${fail_cmd}) bin restored"
  assert_eq "$(cli_tag "${S14}/usr/local/bin/xnode")" "ORIG" "S14(${fail_cmd}) cli restored"
  assert_file_contains "${S14}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S14(${fail_cmd}) unit restored"
  assert_file_contains "${S14}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S14(${fail_cmd}) conf restored"
  assert_file_contains "${S14}/install.out" "文件恢复完成" "S14(${fail_cmd}) logged rollback"
done
pass "Scenario 14: Mid-upgrade daemon-reload / enable failures trigger automatic EXIT 4-file rollback"

# --- Scenario 15 (#7 fresh install): Fresh install failure (enable & degraded restart) stops/disables BEFORE rm unit ---
for fresh_mode in "fail_enable" "degraded_restart"; do
  S15="$(setup_sandbox "s15_${fresh_mode}")"
  rm -f "${S15}/usr/local/bin/xiaov2b-node" "${S15}/usr/local/bin/xnode" \
    "${S15}/etc/systemd/system/xiaov2b-node.service" "${S15}/etc/xiaov2b-node/config.yml"
  rc=0
  if [[ "$fresh_mode" == "fail_enable" ]]; then
    MOCK_INIT_ENABLED=0 MOCK_INIT_ACTIVE=0 MOCK_REQUIRE_UNIT_ON_DISABLE=1 MOCK_SYSTEMCTL_FAIL_CMD=enable \
      run_install "$S15" --version v1.1.7 --config "$NEW_VALID_CONF" || rc=$?
  else
    MOCK_INIT_ENABLED=0 MOCK_INIT_ACTIVE=0 MOCK_REQUIRE_UNIT_ON_DISABLE=1 MOCK_SYSTEMCTL_MODE=degraded \
      run_install "$S15" --version v1.1.7 --config "$NEW_VALID_CONF" || rc=$?
  fi
  if [[ "$rc" -eq 0 ]]; then fail "S15(${fresh_mode}) expected non-zero exit"; fi
  for p in "${S15}/usr/local/bin/xiaov2b-node" "${S15}/usr/local/bin/xnode" \
    "${S15}/etc/systemd/system/xiaov2b-node.service" "${S15}/etc/xiaov2b-node/config.yml"; do
    if [[ -e "$p" ]]; then fail "S15(${fresh_mode}) fresh-install rollback left file behind: $p"; fi
  done
  assert_eq "$(cat "${S15}/svc_enabled")" "disabled" "S15(${fresh_mode}) disabled cleanly before unit removal"
  assert_eq "$(cat "${S15}/svc_active")" "0" "S15(${fresh_mode}) stopped cleanly before unit removal"
done
pass "Scenario 15: Failed fresh install (enable & degraded restart) stops/disables before removing unit and cleans all files"

# --- Scenario 16 (#8): xnode add refuses corrupt config and cancels safely on mixed placeholder ---
CORRUPT_CONF="${WORK}/corrupt_wizard.yml"
printf 'nodes:\n  - name: [broken yaml\n' > "$CORRUPT_CONF"
CORRUPT_BEFORE="$(sha256sum "$CORRUPT_CONF" | awk '{print $1}')"
rc=0
(
  # shellcheck source=/dev/null
  source "$XNODE_HELPER"
  # shellcheck disable=SC2329
  require_root() { return 0; }
  # shellcheck disable=SC2034
  BIN_PATH="$REAL_BIN"
  # shellcheck disable=SC2034
  CONF_DIR="$WORK"
  # shellcheck disable=SC2034
  CONF_FILE="$CORRUPT_CONF"
  cmd_wizard </dev/null >/dev/null 2>&1
) || rc=$?
if [[ "$rc" -eq 0 ]]; then fail "S16 expected cmd_wizard to reject corrupt YAML"; fi
assert_eq "$(sha256sum "$CORRUPT_CONF" | awk '{print $1}')" "$CORRUPT_BEFORE" "S16 corrupt config unchanged"

MIXED_CONF="${WORK}/mixed_wizard.yml"
cat > "$MIXED_CONF" <<'EOF'
nodes:
  - name: live-node
    panel_url: "https://panel.example.com"
    panel_token: "live-real-token"
    node_id: 1
    node_type: vless
    reality:
      dest: "example.com:443"
      short_ids: ["a1b2c3d4"]
  - name: draft-node
    panel_url: "https://panel.example.com"
    panel_token: "REPLACE_WITH_YOUR_TOKEN"
    node_id: 2
    node_type: anytls
EOF
MIXED_BEFORE="$(sha256sum "$MIXED_CONF" | awk '{print $1}')"
(
  # shellcheck source=/dev/null
  source "$XNODE_HELPER"
  # shellcheck disable=SC2329
  require_root() { return 0; }
  # shellcheck disable=SC2034
  BIN_PATH="$REAL_BIN"
  # shellcheck disable=SC2034
  CONF_DIR="$WORK"
  # shellcheck disable=SC2034
  CONF_FILE="$MIXED_CONF"
  # Pressing Enter selects default [0] Cancel and must NOT overwrite mixed config!
  printf '\n' | cmd_wizard >/dev/null 2>&1
) || fail "S16 expected default cancel to exit 0 cleanly"
assert_eq "$(sha256sum "$MIXED_CONF" | awk '{print $1}')" "$MIXED_BEFORE" "S16 mixed config unchanged on cancel"
pass "Scenario 16: xnode add refuses corrupt YAML and defaults to non-destructive cancel on mixed placeholder"

# --- Scenario 17 (v1.1.8 P1-2): Upgrade strictly requires positive "ready (N/N nodes listening)" matching expected node count ---
assert_file_contains "${S1}/etc/systemd/system/xiaov2b-node.service" "TimeoutStartSec=180s" "S17 TimeoutStartSec=180s"
for bad_st in "degraded" "starting" "ready_partial" "status_empty" "status_unknown" "status_read_error" "status_wrong_count"; do
  S17="$(setup_sandbox "s17_${bad_st}")"
  rc=0
  MOCK_SYSTEMCTL_MODE="$bad_st" run_install "$S17" --version v1.1.8 --config "$NEW_VALID_CONF" || rc=$?
  assert_eq "$rc" "1" "S17(${bad_st}) exit code on non-ready upgrade"
  assert_eq "$(bin_tag "${S17}/usr/local/bin/xiaov2b-node")" "ORIG" "S17(${bad_st}) bin rolled back"
  assert_eq "$(cli_tag "${S17}/usr/local/bin/xnode")" "ORIG" "S17(${bad_st}) cli rolled back"
  assert_file_contains "${S17}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S17(${bad_st}) unit rolled back"
  assert_file_contains "${S17}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S17(${bad_st}) conf rolled back"
  assert_file_contains "${S17}/install.out" "升级验收未通过" "S17(${bad_st}) reported non-ready rejection"
done
pass "Scenario 17: Upgrade rejects degraded/empty/unknown/read-error/wrong-count StatusText with full rollback and TimeoutStartSec=180s"

# --- Scenario 18 (v1.1.8 P2-3): Rollback preserves exact pre-upgrade (disabled/enabled/enabled-runtime x active) matrix ---
for rb_mode in "fail_first" "degraded"; do
  for combo in "disabled:0" "enabled:0" "enabled-runtime:0" "disabled:1" "enabled:1" "enabled-runtime:1"; do
    init_en="${combo%%:*}"
    init_act="${combo##*:}"
    S18="$(setup_sandbox "s18_${rb_mode}_${init_en}_${init_act}")"
    rc=0
    MOCK_INIT_ENABLED="$init_en" MOCK_INIT_ACTIVE="$init_act" MOCK_SYSTEMCTL_MODE="$rb_mode" \
      run_install "$S18" --version v1.1.8 --config "$NEW_VALID_CONF" || rc=$?
    assert_eq "$rc" "1" "S18(${rb_mode}/${combo}) exit code"
    assert_eq "$(bin_tag "${S18}/usr/local/bin/xiaov2b-node")" "ORIG" "S18(${rb_mode}/${combo}) bin rolled back"
    assert_eq "$(cli_tag "${S18}/usr/local/bin/xnode")" "ORIG" "S18(${rb_mode}/${combo}) cli rolled back"
    assert_file_contains "${S18}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S18(${rb_mode}/${combo}) unit rolled back"
    assert_file_contains "${S18}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S18(${rb_mode}/${combo}) conf rolled back"
    assert_eq "$(cat "${S18}/svc_enabled")" "$init_en" "S18(${rb_mode}/${combo}) enabled state preserved"
    assert_eq "$(cat "${S18}/svc_active")" "$init_act" "S18(${rb_mode}/${combo}) active state preserved"
  done
done
pass "Scenario 18: Rollback faithfully restores all 6 (disabled/enabled/enabled-runtime x active) states under fail_first and degraded"

# --- Scenario 19 (v1.1.9 P2 & Low): Pre-upgrade state read faults (transient retry vs persistent abort), masked guard & fail-closed -check node count ---
# 19a: Transient single read fault on UnitFileState / ActiveState retries and preserves original enabled+active across rollback
for t_fault in "enable_once" "active_once"; do
  S19T="$(setup_sandbox "s19_${t_fault}")"
  rc=0
  MOCK_INIT_ENABLED=enabled MOCK_INIT_ACTIVE=1 MOCK_PRE_STATE_FAULT="$t_fault" MOCK_SYSTEMCTL_MODE=fail_first \
    run_install "$S19T" --version v1.1.9 --config "$NEW_VALID_CONF" || rc=$?
  assert_eq "$rc" "1" "S19(${t_fault}) exit code"
  assert_eq "$(bin_tag "${S19T}/usr/local/bin/xiaov2b-node")" "ORIG" "S19(${t_fault}) bin rolled back"
  assert_eq "$(cat "${S19T}/svc_enabled")" "enabled" "S19(${t_fault}) enabled preserved after retry"
  assert_eq "$(cat "${S19T}/svc_active")" "1" "S19(${t_fault}) active preserved after retry"
done

# 19b: Persistent UnitFileState / ActiveState read failure aborts BEFORE mutating any live file or calling enable/restart
for p_fault in "enable_always" "active_always"; do
  S19P="$(setup_sandbox "s19_${p_fault}")"
  rc=0
  MOCK_INIT_ENABLED=enabled MOCK_INIT_ACTIVE=1 MOCK_PRE_STATE_FAULT="$p_fault" \
    run_install "$S19P" --version v1.1.9 --config "$NEW_VALID_CONF" || rc=$?
  assert_eq "$rc" "1" "S19(${p_fault}) exit code"
  assert_eq "$(bin_tag "${S19P}/usr/local/bin/xiaov2b-node")" "ORIG" "S19(${p_fault}) live bin untouched"
  assert_eq "$(cli_tag "${S19P}/usr/local/bin/xnode")" "ORIG" "S19(${p_fault}) live cli untouched"
  assert_file_contains "${S19P}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S19(${p_fault}) live unit untouched"
  assert_file_contains "${S19P}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S19(${p_fault}) live conf untouched"
  assert_eq "$(cat "${S19P}/svc_enabled")" "enabled" "S19(${p_fault}) enabled untouched"
  assert_eq "$(cat "${S19P}/svc_active")" "1" "S19(${p_fault}) active untouched"
  assert_file_not_contains "${S19P}/systemctl.log" "restart xiaov2b-node" "S19(${p_fault}) did not restart"
  assert_file_not_contains "${S19P}/systemctl.log" "enable xiaov2b-node" "S19(${p_fault}) did not enable"
done

# 19c: Masked service aborts cleanly before modifying live files
S19M="$(setup_sandbox s19_masked)"
rc=0
MOCK_INIT_ENABLED=masked MOCK_INIT_ACTIVE=0 \
  run_install "$S19M" --version v1.1.9 --config "$NEW_VALID_CONF" || rc=$?
assert_eq "$rc" "1" "S19(masked) exit code"
assert_eq "$(bin_tag "${S19M}/usr/local/bin/xiaov2b-node")" "ORIG" "S19(masked) live bin untouched"
assert_eq "$(cli_tag "${S19M}/usr/local/bin/xnode")" "ORIG" "S19(masked) live cli untouched"
assert_file_contains "${S19M}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S19(masked) live unit untouched"
assert_file_contains "${S19M}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S19(masked) live conf untouched"
assert_file_not_contains "${S19M}/systemctl.log" "restart xiaov2b-node" "S19(masked) did not restart"
assert_file_not_contains "${S19M}/systemctl.log" "enable xiaov2b-node" "S19(masked) did not enable"
assert_file_contains "${S19M}/install.out" "masked" "S19(masked) reported masked state"

# 19d: -check succeeds with unexpected format missing node count -> fail-closed rollback
BAD_CHECK_BIN="${WORK}/bad_check_bin"
cat > "$BAD_CHECK_BIN" <<EOF
#!/usr/bin/env bash
# XNODE_BIN_TAG=BADCHK
if [[ "\${1:-}" == "-check" ]]; then
  echo "config OK"
  exit 0
fi
exec "${REAL_BIN}" "\$@"
EOF
chmod 0755 "$BAD_CHECK_BIN"
S19C="$(setup_sandbox s19_badcheck)"
rc=0
run_install "$S19C" --binary "$BAD_CHECK_BIN" --config "$NEW_VALID_CONF" || rc=$?
assert_eq "$rc" "1" "S19(badcheck) exit code"
assert_eq "$(bin_tag "${S19C}/usr/local/bin/xiaov2b-node")" "ORIG" "S19(badcheck) bin rolled back"
assert_file_contains "${S19C}/etc/systemd/system/xiaov2b-node.service" "UNIT_TAG=ORIG" "S19(badcheck) unit rolled back"
assert_file_contains "${S19C}/etc/xiaov2b-node/config.yml" "CONF_TAG=ORIG" "S19(badcheck) conf rolled back"
assert_file_contains "${S19C}/install.out" "无法从 -check 输出解析预期节点数" "S19(badcheck) reported parse failure"
pass "Scenario 19: Pre-upgrade state retry/abort, masked unit protection, and fail-closed -check node-count parsing"

echo "ALL 19 SCRIPT & ROLLBACK SCENARIOS PASSED!"
