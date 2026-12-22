#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools curl flock jq python3

tmp_dir=""
test_init_sandbox

# Start mock slow logout/unregister server.
lu_port_f="${tmp_dir}/lu.port"
lu_inflight="${tmp_dir}/lu.inflight"
lu_port=""
test_start_mock_server lu_port "" "${lu_port_f}" \
    python3 "${REPO_ROOT}/tests/mock_http_server.py" \
    --inflight-file "${lu_inflight}" \
    --mode slow_logout_unregister \
    --port-file "${lu_port_f}"
lu_url="http://127.0.0.1:${lu_port}"

# 1. ws_cmd_logout holds neither reconcile.lock nor state.lock during HTTP.
lo_cfg="${tmp_dir}/lo_cfg"
lo_st="${tmp_dir}/lo_st"
lo_rec_l="${tmp_dir}/lo_rec.lock"
lo_st_l="${lo_st}/state.lock"
create_directory "${lo_cfg}" "${lo_st}"
printf 'SESSION_AUTH_HASH=1001:3:1700000000:lo-tok\n' >"${lo_cfg}/auth.env"
printf 'dummy-key\n' >"${lo_cfg}/wg_inet.key"
printf 'dummy-pub\n' >"${lo_cfg}/wg_inet.pub"
printf 'dummy-psk\n' >"${lo_cfg}/wg_inet.psk"
rm --force -- "${lu_inflight}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" cfg_d="$2" st_d="$3" rec_l="$4" api_url="$5"
    export GCM_RECONCILE_LOCK="${rec_l}"
    export WS_API_BASE="${api_url}"
    export WS_RETRY_SLEEP_SEC=0
    export GCM_DRY_RUN=0
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/ws_auth.sh"
    gcm_init_traps
    require_root() { return 0; }
    require_commands() { return 0; }
    ws_cmd_logout "Usage: gcm logout" "purge" "${cfg_d}" "${st_d}" -p
' _ "${REPO_ROOT}" "${lo_cfg}" "${lo_st}" "${lo_rec_l}" "${lu_url}" \
    >/dev/null 2>&1 &
p_lo="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -e "${lu_inflight}" ]] && break
    sleep 0.05
done
[[ -e "${lu_inflight}" ]] || die "ws_cmd_logout did not reach DELETE Session"
flock --nonblock "${lo_rec_l}" true ||
    die "reconcile.lock was held during ws_cmd_logout DELETE Session"
flock --nonblock "${lo_st_l}" true ||
    die "state.lock was held during ws_cmd_logout DELETE Session"
[[ ! -e "${lo_cfg}/auth.env" && ! -e "${lo_cfg}/wg_inet.key" ]] ||
    die "ws_cmd_logout did not clear local files before HTTP call"
wait "${p_lo}"
printf 'PASS: ws_cmd_logout keeps reconcile/state locks free during HTTP.\n'

# 2. _app_logout holds none of its 4 locks during DELETE Session HTTP.
alo_cfg="${tmp_dir}/alo_cfg"
alo_st="${tmp_dir}/alo_st"
alo_run="${tmp_dir}/alo_run"
alo_rec_l="${tmp_dir}/alo_rec.lock"
alo_st_l="${alo_st}/state.lock"
alo_app_l="${tmp_dir}/alo_apps.lock"
create_directory "${alo_cfg}/apps.d/box" "${alo_st}" "${alo_run}"
printf 'SESSION_AUTH_HASH=1001:3:1700000000:alo-tok\n' \
    >"${alo_cfg}/apps.d/box/auth.env"
printf 'dummy-key\n' >"${alo_cfg}/apps.d/box/wg_inet.key"
printf 'dummy-pub\n' >"${alo_cfg}/apps.d/box/wg_inet.pub"
printf 'dummy-psk\n' >"${alo_cfg}/apps.d/box/wg_inet.psk"
rm --force -- "${lu_inflight}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" app_l="$6" url="$7"
    export GCM_CONFIG_DIR="${cfg_d}"
    export GCM_STATE_DIR="${st_d}"
    export GCM_APPS_RUN_DIR="${run_d}"
    export GCM_RECONCILE_LOCK="${rec_l}"
    export GCM_APPS_LOCK="${app_l}"
    export WS_API_BASE="${url}"
    export WS_RETRY_SLEEP_SEC=0
    export GCM_DRY_RUN=0
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_lifecycle.sh"
    gcm_init_traps
    require_root() { return 0; }
    require_commands() { return 0; }
    _ns_exists() { return 1; }
    _app_logout box -p
' _ "${REPO_ROOT}" "${alo_cfg}" "${alo_st}" "${alo_run}" "${alo_rec_l}" \
    "${alo_app_l}" "${lu_url}" >/dev/null 2>&1 &
p_alo="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -e "${lu_inflight}" ]] && break
    sleep 0.05
done
[[ -e "${lu_inflight}" ]] || die "_app_logout did not reach DELETE Session"
flock --nonblock "${alo_run}/box.lock" true ||
    die "box.lock was held during _app_logout DELETE Session"
flock --nonblock "${alo_rec_l}" true ||
    die "reconcile.lock was held during _app_logout DELETE Session"
flock --nonblock "${alo_st_l}" true ||
    die "state.lock was held during _app_logout DELETE Session"
flock --nonblock "${alo_app_l}" true ||
    die "apps.lock was held during _app_logout DELETE Session"
[[ ! -e "${alo_cfg}/apps.d/box/auth.env" &&
    ! -e "${alo_cfg}/apps.d/box/wg_inet.key" ]] ||
    die "_app_logout did not clear local app files before HTTP call"
wait "${p_alo}"

# Active app must still fail _app_logout without touching auth.env.
printf 'SESSION_AUTH_HASH=1001:3:1700000000:active-tok\n' \
    >"${alo_cfg}/apps.d/box/auth.env"
: >"${alo_run}/box.json"
alo_active_rc=0
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" app_l="$6" url="$7"
    export GCM_CONFIG_DIR="${cfg_d}"
    export GCM_STATE_DIR="${st_d}"
    export GCM_APPS_RUN_DIR="${run_d}"
    export GCM_RECONCILE_LOCK="${rec_l}"
    export GCM_APPS_LOCK="${app_l}"
    export WS_API_BASE="${url}"
    export GCM_DRY_RUN=0
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_lifecycle.sh"
    gcm_init_traps
    require_root() { return 0; }
    require_commands() { return 0; }
    _ns_exists() { return 1; }
    _app_logout box
' _ "${REPO_ROOT}" "${alo_cfg}" "${alo_st}" "${alo_run}" "${alo_rec_l}" \
    "${alo_app_l}" "${lu_url}" >/dev/null 2>&1 &
wait "$!" || alo_active_rc=$?
((alo_active_rc != 0)) || die "Expected _app_logout to fail for active app"
[[ -e "${alo_cfg}/apps.d/box/auth.env" ]] ||
    die "Active app _app_logout removed auth.env"
printf 'PASS: _app_logout keeps all 4 locks free during HTTP.\n'

# 3. _p2p_cmd_unregister holds none of the 4 locks during /v1/unregister,
#    preserves local credentials on remote failure, and aborts teardown if
#    p2p.token changes concurrently during the unlocked HTTP window.
_setup_unreg_env() {
    local cfg_d="$1" st_d="$2" run_d="$3" url="$4" tok="$5"
    create_directory "${cfg_d}" "${st_d}" "${run_d}" \
        "${st_d}/sync" "${run_d}/sync" "${run_d}/apps"
    printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' \
        >"${cfg_d}/config.env"
    cat >"${cfg_d}/p2p.env" <<EOF
CONTROL_URL=${url}
P2P_DEVICE_ID=host-lock
P2P_ASSIGNED_IP=198.19.240.2
EOF
    printf 'ctrl-sec\n' >"${cfg_d}/control.secret"
    printf '%s\n' "${tok}" >"${cfg_d}/p2p.token"
    printf 'dummy-key\n' >"${cfg_d}/wg_p2p.key"
    printf '198.51.100.10:51820\n' >"${st_d}/p2p_endpoint"
    printf '1\n' >"${st_d}/p2p_endpoint.refresh"
}

_run_mocked_p2p_unregister() {
    local cfg_d="$1" st_d="$2" run_d="$3"
    local rec_l="$4" app_l="$5" sync_l="$6"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
        export GCM_RECONCILE_LOCK="$5" GCM_APPS_LOCK="$6"
        export GCM_P2P_SYNC_LOCK="$7"
        export GCM_APPS_RUN_DIR="$4/apps" GCM_SYNC_STATE_DIR="$3/sync"
        export GCM_SYNC_RUN_DIR="$4/sync" GCM_UNBOUND_CONF="$4/unbound.conf"
        export GCM_DRY_RUN=0
        source "${repo}/lib/common.sh"
        source "${repo}/lib/p2p_lifecycle.sh"
        gcm_init_traps
        require_root() { return 0; }
        require_commands() { return 0; }
        _wg_link_exists() { return 1; }
        _run_ip() { return 0; }
        _del_rules_for_prefs() { return 0; }
        dns_revert() { return 0; }
        systemctl() { return 0; }
        _p2p_cmd_unregister
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" \
        "${rec_l}" "${app_l}" "${sync_l}"
}

un_cfg="${tmp_dir}/un_cfg"
un_st="${tmp_dir}/un_st"
un_run="${tmp_dir}/un_run"
un_rec_l="${tmp_dir}/un_rec.lock"
un_st_l="${un_st}/state.lock"
un_app_l="${tmp_dir}/un_apps.lock"
un_sync_l="${tmp_dir}/un_sync.lock"
_setup_unreg_env "${un_cfg}" "${un_st}" "${un_run}" "${lu_url}" "ok-tok"
rm --force -- "${lu_inflight}"

_run_mocked_p2p_unregister "${un_cfg}" "${un_st}" "${un_run}" \
    "${un_rec_l}" "${un_app_l}" "${un_sync_l}" >/dev/null 2>&1 &
p_un="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -e "${lu_inflight}" ]] && break
    sleep 0.05
done
[[ -e "${lu_inflight}" ]] ||
    die "_p2p_cmd_unregister did not reach /v1/unregister"
flock --nonblock "${un_rec_l}" true ||
    die "reconcile.lock was held during /v1/unregister"
flock --nonblock "${un_st_l}" true ||
    die "state.lock was held during /v1/unregister"
flock --nonblock "${un_app_l}" true ||
    die "apps.lock was held during /v1/unregister"
flock --nonblock "${un_sync_l}" true ||
    die "p2p_sync.lock was held during /v1/unregister"
wait "${p_un}"
[[ ! -e "${un_cfg}/p2p.token" && ! -e "${un_cfg}/p2p.env" &&
    ! -e "${un_cfg}/wg_p2p.key" && ! -e "${un_st}/p2p_endpoint" &&
    ! -e "${un_st}/p2p_endpoint.refresh" ]] ||
    die "_p2p_cmd_unregister left local P2P files behind"
printf 'PASS: _p2p_cmd_unregister keeps all 4 locks free during HTTP.\n'

# Remote failure preserves local credentials.
unf_cfg="${tmp_dir}/unf_cfg"
unf_st="${tmp_dir}/unf_st"
unf_run="${tmp_dir}/unf_run"
_setup_unreg_env "${unf_cfg}" "${unf_st}" "${unf_run}" "${lu_url}" "fail-tok"
rm --force -- "${lu_inflight}"
unf_rc=0
_run_mocked_p2p_unregister "${unf_cfg}" "${unf_st}" "${unf_run}" \
    "${un_rec_l}" "${un_app_l}" "${un_sync_l}" >/dev/null 2>&1 &
wait "$!" || unf_rc=$?
((unf_rc != 0)) || die "Expected _p2p_cmd_unregister to fail on HTTP 500"
[[ -e "${unf_cfg}/p2p.token" && -e "${unf_cfg}/p2p.env" &&
    -e "${unf_cfg}/wg_p2p.key" ]] ||
    die "Remote unregister failure did not preserve local credentials"
printf 'PASS: _p2p_cmd_unregister preserves local credentials on HTTP 500.\n'

# Concurrent p2p.token change during unlocked HTTP aborts local teardown.
unr_cfg="${tmp_dir}/unr_cfg"
unr_st="${tmp_dir}/unr_st"
unr_run="${tmp_dir}/unr_run"
_setup_unreg_env "${unr_cfg}" "${unr_st}" "${unr_run}" "${lu_url}" "old-tok"
rm --force -- "${lu_inflight}"
_run_mocked_p2p_unregister "${unr_cfg}" "${unr_st}" "${unr_run}" \
    "${un_rec_l}" "${un_app_l}" "${un_sync_l}" >/dev/null 2>&1 &
p_unr="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -e "${lu_inflight}" ]] && break
    sleep 0.05
done
[[ -e "${lu_inflight}" ]] ||
    die "Concurrent token-race unregister did not reach /v1/unregister"
printf 'new-registered-tok\n' >"${unr_cfg}/p2p.token"
unr_rc=0
wait "${p_unr}" || unr_rc=$?
((unr_rc != 0)) ||
    die "Expected _p2p_cmd_unregister to abort when p2p.token changed"
_assert_eq "new-registered-tok" "$(<"${unr_cfg}/p2p.token")" \
    "newer p2p.token preserved after concurrent registration"
[[ -e "${unr_cfg}/p2p.env" && -e "${unr_cfg}/wg_p2p.key" ]] ||
    die "Local teardown ran despite concurrent p2p.token change"
printf 'PASS: _p2p_cmd_unregister aborts teardown on concurrent token swap.\n'

printf 'All test_logout_unregister_locks.sh tests passed.\n'
