#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=./test_stubs.sh
source "${REPO_ROOT}/tests/test_stubs.sh"

test_require_tools curl flock jq openssl python3

tmp_dir=""
test_init_sandbox

# Provide deterministic wg stub when wireguard-tools is not installed.
stub_wg_keygen_fallback

# Start mock Windscribe API server.
ws_port_file="${tmp_dir}/ws.port"
WS_PORT_NUM=""
test_start_mock_server WS_PORT_NUM "" "${ws_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    windscribe \
    --port-file "${ws_port_file}"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

# 1. Login (gcm login / gcm p2p login / gcm app login) does NOT hold
#    GCM_RECONCILE_LOCK, state.lock, or GCM_APPS_LOCK across TTY prompts.
login_cfg="${tmp_dir}/login_cfg"
login_st="${tmp_dir}/login_st"
rec_lock="${tmp_dir}/reconcile.lock"
st_lock="${login_st}/state.lock"
create_directory "${login_cfg}" "${login_st}"

login_fifo="${tmp_dir}/login.fifo"
mkfifo "${login_fifo}"

(
    gcm_init_traps
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck disable=SC2034
    GCM_DRY_RUN=0
    config_set_defaults
    ws_login_interactive "${login_cfg}" "${login_st}" "user_captcha" 0 \
        "${rec_lock}" "${st_lock}" <"${login_fifo}"
) >/dev/null 2>&1 &
login_pid="$!"

# Keep FIFO write-end open so login blocks waiting at password prompt.
exec {fifo_fd}>"${login_fifo}"
sleep 0.25

t0="$(_now_ms)"
flock --nonblock "${rec_lock}" true ||
    die "GCM_RECONCILE_LOCK was held while login waited at TTY prompt"
flock --nonblock "${st_lock}" true ||
    die "state.lock was held while login waited at TTY prompt"
t1="$(_now_ms)"
reconcile_wait_ms=$((t1 - t0))
((reconcile_wait_ms < 500)) ||
    die "Reconcile lock check took too long: ${reconcile_wait_ms}ms"

# Now feed password + CAPTCHA and let login commit atomically.
printf 'goodpass\n9421\n' >&"${fifo_fd}"
exec {fifo_fd}>&-
wait "${login_pid}"

_assert_eq "600" "$(_mode_of "${login_cfg}/auth.env")" "auth.env mode"
_assert_eq "600" "$(_mode_of "${login_cfg}/wg_inet.key")" "wg_inet.key mode"
_assert_eq "644" "$(_mode_of "${login_cfg}/wg_inet.pub")" "wg_inet.pub mode"
_assert_eq "600" "$(_mode_of "${login_cfg}/wg_inet.psk")" "wg_inet.psk mode"
printf 'PASS: login keeps reconcile.lock/state.lock free during TTY prompt'
printf ' (lock check=%dms).\n' "${reconcile_wait_ms}"

# 2. p2p_register_device does NOT hold reconcile.lock, state.lock, or
#    p2p_sync.lock during HTTPS /v1/register.
ctrl_port_file="${tmp_dir}/ctrl.port"
inflight_f="${tmp_dir}/reg.inflight"
ctrl_port=""
test_start_mock_server ctrl_port "" "${ctrl_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    slow_p2p_register \
    --inflight-file "${inflight_f}" \
    --port-file "${ctrl_port_file}"
CTRL_URL="http://127.0.0.1:${ctrl_port}"

p2p_cfg="${tmp_dir}/p2p_cfg"
p2p_st="${tmp_dir}/p2p_st"
p2p_rec_lock="${tmp_dir}/p2p_reconcile.lock"
p2p_sync_lock="${tmp_dir}/p2p_sync.lock"
create_directory "${p2p_cfg}" "${p2p_st}"
printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' >"${p2p_cfg}/config.env"
printf 'boot-sec\n' >"${p2p_cfg}/bootstrap.secret"
printf 'ctrl-sec\n' >"${p2p_cfg}/control.secret"
set_permissions 0600 "${p2p_cfg}/bootstrap.secret" "${p2p_cfg}/control.secret"

(
    gcm_init_traps
    export GCM_P2P_REQUIRE_INET=0
    export GCM_RECONCILE_LOCK="${p2p_rec_lock}"
    export GCM_P2P_SYNC_LOCK="${p2p_sync_lock}"
    export GCM_SYNC_STATE_DIR="${tmp_dir}/sync_st"
    export GCM_SYNC_RUN_DIR="${tmp_dir}/sync_run"
    create_directory "${GCM_SYNC_STATE_DIR}" "${GCM_SYNC_RUN_DIR}"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/p2p_control.sh
    source "${REPO_ROOT}/lib/p2p_control.sh"
    # shellcheck disable=SC2034
    GCM_DRY_RUN=0
    p2p_register_device "${p2p_cfg}" "${p2p_st}" "${CTRL_URL}" "host-lock"
) >/dev/null 2>&1 &
reg_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${inflight_f}" ]] && break
    sleep 0.05
done
[[ -e "${inflight_f}" ]] || die "Register request did not reach server"

flock --nonblock "${p2p_rec_lock}" true ||
    die "reconcile.lock was held during /v1/register HTTPS call"
flock --nonblock "${p2p_st}/state.lock" true ||
    die "state.lock was held during /v1/register HTTPS call"
flock --nonblock "${p2p_sync_lock}" true ||
    die "p2p_sync.lock was held during /v1/register HTTPS call"
wait "${reg_pid}"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/p2p.token")" "p2p.token mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.key")" "wg_p2p.key mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.pub")" "wg_p2p.pub mode"
printf 'PASS: p2p_register_device keeps locks free during HTTPS call.\n'

printf 'All test_auth_register_locks.sh tests passed.\n'
