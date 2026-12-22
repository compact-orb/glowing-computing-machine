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

stub_wg_keygen_fallback

ws_port_file="${tmp_dir}/ws.port"
WS_PORT_NUM=""
test_start_mock_server WS_PORT_NUM "" "${ws_port_file}" \
    python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
    --port-file "${ws_port_file}"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0

_setup_app_env() {
    local cfg_d="$1" app_name="$2" slot="$3" ports="$4"
    create_directory "${cfg_d}/apps.d/${app_name}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
EOF
    cat >"${cfg_d}/apps.d/${app_name}.conf" <<EOF
APP_SLOT=${slot}
APP_LOCAL_PORTS=${ports}
WS_LOCATION=US
EOF
    cat >"${cfg_d}/apps.d/${app_name}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-sess-hash
DEVICE_ID_INET=dev-reconcile-lock
WS_IS_PREMIUM=1
EOF
    (
        umask 077
        wg genkey >"${cfg_d}/apps.d/${app_name}/wg_inet.key"
        wg pubkey <"${cfg_d}/apps.d/${app_name}/wg_inet.key" \
            >"${cfg_d}/apps.d/${app_name}/wg_inet.pub"
    )
}

# Helper to write minimal active app state JSON for delta reconcile tests.
_write_active_app_json() {
    local run_d="$1" app_n="$2" slot="$3" ports="$4"
    cat >"${run_d}/${app_n}.json" <<EOF
{
    "name": "${app_n}",
    "ns": "ns_app_${app_n}",
    "vp_if": "vp_${slot}",
    "host_ip": "169.254.240.$((slot * 4 + 1))",
    "app_ip": "169.254.240.$((slot * 4 + 2))",
    "allow_p2p": "0",
    "ports": "${ports}",
    "endpoint": "198.51.100.10:443",
    "protocol": "wireguard",
    "awg_s4": 0,
    "config_hash": ""
}
EOF
}

# Helper harness for running gcm_cmd_reconcile --delta with mocked netns/wg/nft.
_run_mocked_delta_reconcile() {
    local cfg_d="$1" st_d="$2" run_d="$3" rec_l="$4" app_l="$5"
    local mode="$6" hs_sleep="$7" entered_f="$8" count_log="$9"
    local conc="${10:-4}" timing_f="${11:-}"
    local -a _exec=()
    [[ "${BASHPID}" != "$$" ]] && _exec=(exec)
    "${_exec[@]}" bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" app_l="$6"
        mode="$7" hs_sleep="$8" entered_f="$9" count_log="${10}"
        conc="${11}" timing_f="${12}"
        netns_root="${run_d}/fake_netns"
        etc_netns="${run_d}/fake_etc_netns"

        export GCM_CONFIG_DIR="${cfg_d}"
        export GCM_STATE_DIR="${st_d}"
        export GCM_RUN_DIR="${run_d}"
        export GCM_APPS_RUN_DIR="${run_d}"
        export GCM_RECONCILE_LOCK="${rec_l}"
        export GCM_APPS_LOCK="${app_l}"
        export GCM_APP_RESTART_CONCURRENCY="${conc}"
        export GCM_DRY_RUN=0

        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
        gcm_init_traps

        require_root() { return 0; }
        require_commands() { return 0; }
        _orig_create_directory() {
            local d
            for d in "$@"; do
                d="${d/#\/run\/netns/${netns_root}}"
                d="${d/#\/etc\/netns/${etc_netns}}"
                [[ -d "${d}" ]] || mkdir --parents -- "${d}"
            done
        }
        create_directory() { _orig_create_directory "$@"; }
        _orig_wfa="$(declare -f write_file_atomic)"
        eval "_real_${_orig_wfa}"
        write_file_atomic() {
            local dest="$1"
            shift
            dest="${dest/#\/etc\/netns/${etc_netns}}"
            _real_write_file_atomic "${dest}" "$@"
        }
        force_remove() {
            local p
            for p in "$@"; do
                p="${p/#\/run\/netns/${netns_root}}"
                p="${p/#\/etc\/netns/${etc_netns}}"
                rm --force --recursive -- "${p}"
            done
        }
        ip() { return 0; }
        nsenter() { return 1; }
        sysctl() { return 0; }
        nft() { return 0; }
        _ns_ip() { return 0; }
        _apply_outer_wg_link() { return 0; }
        _app_apply_ns_nft() { return 0; }
        _app_sync_root_nft() { return 0; }
        fw_sync_dns_guard() { return 0; }
        dns_apply() { return 0; }
        find_peers_json() { return 0; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        _wg_link_exists() {
            [[ "$1" == "ws-inet" ]] && return 0
            return 1
        }
        _wg_link_kind() {
            if [[ "$1" == "ws-inet" ]]; then
                printf "wireguard\n"
            elif [[ "$1" == "ws-pf" ]]; then
                printf "wireguard\n"
            fi
        }
        wg_has_stale_handshake() {
            local iface="$2"
            if [[ "${iface}" == "ws-pf" ]]; then
                return 0
            fi
            return 1
        }
        if [[ "${mode}" == "real_app_up" ]]; then
            wg_wait_handshake() {
                local ns="$3"
                if [[ -n "${entered_f}" ]]; then
                    printf "%s\n" "${ns}" >>"${entered_f}"
                fi
                sleep "${hs_sleep}" &
                wait "$!"
                return 0
            }
        elif [[ "${mode}" == "fast_mock" ]]; then
            _app_up() {
                local app_n="$1"
                if [[ -n "${entered_f}" ]]; then
                    printf "%s\n" "${app_n}" >>"${entered_f}"
                fi
                if [[ -n "${count_log}" ]]; then
                    printf "%s\n" "${app_n}" >>"${count_log}"
                fi
                sleep "${hs_sleep}" &
                wait "$!"
                if [[ "${app_n}" == fail* ]]; then
                    return 1
                fi
                return 0
            }
        fi

        t0_s="${EPOCHREALTIME}"
        gcm_cmd_reconcile --delta
        t1_s="${EPOCHREALTIME}"
        if [[ -n "${timing_f}" ]]; then
            python3 - "${t0_s}" "${t1_s}" >"${timing_f}" <<'"'"'PY'"'"'
import sys
print(int((float(sys.argv[2]) - float(sys.argv[1])) * 1000))
PY
        fi
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${rec_l}" "${app_l}" \
        "${mode}" "${hs_sleep}" "${entered_f}" "${count_log}" "${conc}" \
        "${timing_f}"
}

# 6. gcm reconcile --delta keeps GCM_RECONCILE_LOCK and GCM_APPS_LOCK free
#    while stale apps wait in wg_wait_handshake.
rec_cfg="${tmp_dir}/rec_cfg"
rec_st="${tmp_dir}/rec_st"
rec_run="${tmp_dir}/rec_run"
rec_l="${tmp_dir}/delta_rec.lock"
rec_app_l="${tmp_dir}/delta_app.lock"
rec_ent="${tmp_dir}/delta_hs.entered"
create_directory "${rec_cfg}" "${rec_st}" "${rec_run}"
_setup_app_env "${rec_cfg}" "rec1" 11 "9101"
_write_active_app_json "${rec_run}" "rec1" 11 "9101"

_run_mocked_delta_reconcile "${rec_cfg}" "${rec_st}" "${rec_run}" \
    "${rec_l}" "${rec_app_l}" "real_app_up" "0.6" "${rec_ent}" "" 4 \
    >/dev/null 2>&1 &
p_rec="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rec_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rec_ent}" ]] || die "rec1 did not enter wg_wait_handshake"

flock --nonblock "${rec_l}" true ||
    die "GCM_RECONCILE_LOCK was held during stale app wg_wait_handshake"
flock --nonblock "${rec_app_l}" true ||
    die "GCM_APPS_LOCK was held during stale app wg_wait_handshake"
wait "${p_rec}"
printf 'PASS: delta reconcile frees reconcile.lock and apps.lock'
printf ' during handshake.\n'

# 7. Three stale apps simulating 0.50s restarts run in parallel (< 1200ms)
#    and respect GCM_APP_RESTART_CONCURRENCY.
tim_cfg="${tmp_dir}/tim_cfg"
tim_st="${tmp_dir}/tim_st"
tim_run="${tmp_dir}/tim_run"
tim_l="${tmp_dir}/tim_rec.lock"
tim_app_l="${tmp_dir}/tim_app.lock"
tim_log="${tmp_dir}/tim.log"
tim_ms_f="${tmp_dir}/tim.ms"
create_directory "${tim_cfg}" "${tim_st}" "${tim_run}"
_setup_app_env "${tim_cfg}" "par1" 12 "9111"
_setup_app_env "${tim_cfg}" "par2" 13 "9112"
_setup_app_env "${tim_cfg}" "par3" 14 "9113"
_write_active_app_json "${tim_run}" "par1" 12 "9111"
_write_active_app_json "${tim_run}" "par2" 13 "9112"
_write_active_app_json "${tim_run}" "par3" 14 "9113"

_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.50" "" "${tim_log}" 4 \
    "${tim_ms_f}" >/dev/null 2>&1
tim_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "3 stale apps restarted"
((tim_ms < 1200)) ||
    die "Three 0.50s stale restarts took ${tim_ms}ms (>= 1200ms)"

: >"${tim_log}"
_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.50" "" "${tim_log}" 2 \
    "${tim_ms_f}" >/dev/null 2>&1
bnd_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "bounded concurrency restarted 3 apps"
((bnd_ms >= 900)) ||
    die "Expected concurrency=2 to take >=900ms for 3x0.50s, got ${bnd_ms}ms"
printf 'PASS: 3 stale restarts overlapped (%dms < 1200ms; cap=2: %dms).\n' \
    "${tim_ms}" "${bnd_ms}"

# 8. Overlapping restart for the same app name skips cleanly.
ov_cfg="${tmp_dir}/ov_cfg"
ov_st="${tmp_dir}/ov_st"
ov_run="${tmp_dir}/ov_run"
ov_l="${tmp_dir}/ov_rec.lock"
ov_app_l="${tmp_dir}/ov_app.lock"
ov_ent="${tmp_dir}/ov.entered"
ov_log="${tmp_dir}/ov.log"
create_directory "${ov_cfg}" "${ov_st}" "${ov_run}"
_setup_app_env "${ov_cfg}" "ov1" 15 "9121"
_write_active_app_json "${ov_run}" "ov1" 15 "9121"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0.60" "${ov_ent}" "${ov_log}" 4 \
    >/dev/null 2>&1 &
p_ov1="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${ov_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ov_ent}" ]] || die "ov1 did not enter first restart"

_run_mocked_delta_reconcile "${ov_cfg}" "${ov_st}" "${ov_run}" \
    "${ov_l}" "${ov_app_l}" "fast_mock" "0.60" "" "${ov_log}" 4 \
    >/dev/null 2>&1
wait "${p_ov1}"
_assert_eq "1" "$(wc -l <"${ov_log}")" "overlapping restart skipped"
printf 'PASS: overlapping restart for same app skips cleanly.\n'

# 9. Concurrent gcm app down after GCM_RECONCILE_LOCK release prevents
#    queued and in-flight restarts from recreating the stopped app.
dn_cfg="${tmp_dir}/dn_cfg"
dn_st="${tmp_dir}/dn_st"
dn_run="${tmp_dir}/dn_run"
dn_l="${tmp_dir}/dn_rec.lock"
dn_app_l="${tmp_dir}/dn_app.lock"
dn_ent="${tmp_dir}/dn.entered"
dn_log="${tmp_dir}/dn.log"
create_directory "${dn_cfg}" "${dn_st}" "${dn_run}"
_setup_app_env "${dn_cfg}" "dn1" 16 "9131"
_setup_app_env "${dn_cfg}" "dn2" 17 "9132"
_write_active_app_json "${dn_run}" "dn1" 16 "9131"
_write_active_app_json "${dn_run}" "dn2" 17 "9132"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "fast_mock" "0.40" "${dn_ent}" "${dn_log}" 1 \
    >/dev/null 2>&1 &
p_dn="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${dn_ent}" ]] && break
    sleep 0.05
done
[[ -s "${dn_ent}" ]] || die "dn1 did not enter restart"

# Simulate gcm app down dn2 under GCM_APPS_LOCK while dn2 is queued.
with_flock "${dn_app_l}" force_remove "${dn_run}/dn2.json"
wait "${p_dn}"
_assert_eq "1" "$(wc -l <"${dn_log}")" "queued dn2 skipped after app down"
[[ ! -e "${dn_run}/dn2.json" ]] ||
    die "dn2.json was recreated after concurrent app down"

# Also verify in-flight app down during wg_wait_handshake does not recreate.
dn3_ent="${tmp_dir}/dn3.entered"
_setup_app_env "${dn_cfg}" "dn3" 18 "9133"
force_remove "${dn_run}/dn1.json"
_write_active_app_json "${dn_run}" "dn3" 18 "9133"

_run_mocked_delta_reconcile "${dn_cfg}" "${dn_st}" "${dn_run}" \
    "${dn_l}" "${dn_app_l}" "real_app_up" "0.50" "${dn3_ent}" "" 4 \
    >/dev/null 2>&1 &
p_dn3="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${dn3_ent}" ]] && break
    sleep 0.05
done
[[ -s "${dn3_ent}" ]] || die "dn3 did not enter wg_wait_handshake"

with_flock "${dn_app_l}" force_remove "${dn_run}/dn3.json"
wait "${p_dn3}"
[[ ! -e "${dn_run}/dn3.json" && ! -e "${dn_run}/dn3.pending" ]] ||
    die "dn3 state recreated after in-flight app down"
printf 'PASS: concurrent app down prevents queued/in-flight recreation.\n'

# 10. A failing app restart logs a warning without aborting other restarts.
fl_cfg="${tmp_dir}/fl_cfg"
fl_st="${tmp_dir}/fl_st"
fl_run="${tmp_dir}/fl_run"
fl_l="${tmp_dir}/fl_rec.lock"
fl_app_l="${tmp_dir}/fl_app.lock"
fl_log="${tmp_dir}/fl.log"
fl_err="${tmp_dir}/fl.err"
create_directory "${fl_cfg}" "${fl_st}" "${fl_run}"
_setup_app_env "${fl_cfg}" "fail1" 19 "9141"
_setup_app_env "${fl_cfg}" "ok1" 20 "9142"
_write_active_app_json "${fl_run}" "fail1" 19 "9141"
_write_active_app_json "${fl_run}" "ok1" 20 "9142"

_run_mocked_delta_reconcile "${fl_cfg}" "${fl_st}" "${fl_run}" \
    "${fl_l}" "${fl_app_l}" "fast_mock" "0.10" "" "${fl_log}" 4 \
    >/dev/null 2>"${fl_err}"
_assert_eq "2" "$(wc -l <"${fl_log}")" "both fail1 and ok1 attempted"
grep -q "Failed to restart app 'fail1'" "${fl_err}" ||
    die "Expected warning for failed app restart"
printf 'PASS: failed app restart logs warning without aborting others.\n'

# Helper to seed a minimal P2P delta reconcile environment.
_setup_p2p_delta_env() {
    local cfg_d="$1"
    local st_d="$2"
    local run_d="$3"
    create_directory "${cfg_d}" "${st_d}" "${run_d}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${cfg_d}/p2p.env" <<'EOF'
CONTROL_URL=https://control.example.test
P2P_DEVICE_ID=lock-test-dev
P2P_ASSIGNED_IP=198.18.0.10
EOF
    printf 'dummy-key\n' >"${cfg_d}/wg_p2p.key"
    printf 'ctrl-secret\n' >"${cfg_d}/control.secret"
    printf 'bearer-tok\n' >"${cfg_d}/p2p.token"
    cat >"${run_d}/peers.json" <<'EOF'
{
  "p2p_port": 51820,
  "dns_upstreams": ["1.1.1.1@853#cloudflare-dns.com"],
  "peers": [
    {
      "device_id": "lock-test-dev",
      "assigned_ip": "198.18.0.10",
      "wg_p2p_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "p2p_port": 51820,
      "endpoint": "198.51.100.10:51820"
    }
  ]
}
EOF
    cat >"${st_d}/tunnels.json" <<'EOF'
{
  "config_hash": "",
  "ws_inet": {
    "endpoint_ip": "203.0.113.1",
    "ipv6": "",
    "dns": "10.255.255.1"
  },
  "ws_p2p": {
    "endpoint_ip": "203.0.113.2",
    "awg_s4": 0
  },
  "awg": {"s4": 0}
}
EOF
}

_run_mocked_p2p_delta() {
    local cfg_d="$1"
    local st_d="$2"
    local run_d="$3"
    local rec_l="$4"
    local sync_l="$5"
    local force_ep="$6"
    local io_sleep="$7"
    local entered_f="$8"
    local log_f="$9"
    local dns_done_f="${10:-}"
    local link_flag="${11:-}"
    local exit_ip="${12:-198.51.100.55}"
    local fail_mode="${13:-0}"

    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2"
        export GCM_STATE_DIR="$3"
        export GCM_RUN_DIR="$4"
        export GCM_RECONCILE_LOCK="$5"
        export GCM_P2P_SYNC_LOCK="$6"
        export GCM_APPS_RUN_DIR="$4/apps"
        export GCM_APPS_LOCK="$4/apps.lock"
        export GCM_DRY_RUN=0
        export GCM_FORCE_REFRESH="$7"
        io_sleep="$8"
        entered_f="$9"
        log_f="${10}"
        dns_done_f="${11}"
        link_flag="${12}"
        mock_exit_ip="${13}"
        fail_mode="${14}"
        mock_peers_f="$4/peers.json"

        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"

        require_root() { return 0; }
        require_commands() { return 0; }
        find_peers_json() { printf "%s\n" "${mock_peers_f}"; }
        _wg_link_exists() {
            if [[ -n "${link_flag}" && "$1" == "${GCM_IF_P2P}" ]]; then
                [[ -e "${link_flag}" ]]
                return $?
            fi
            return 0
        }
        _wg_link_kind() { printf "wireguard\n"; }
        wg_has_stale_handshake() { return 1; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        wg_compute_inner_mtu() { printf "1340\n"; }
        _run_ip() { return 0; }
        _wg_get_iface_mtu() { printf -v "$3" "%s" "1420"; }
        _refresh_ws_p2p_mtu() { return 0; }
        wg_apply_peers() { return 0; }
        fw_sync_dns_guard() {
            if [[ -n "${dns_done_f}" ]]; then
                printf "dns_ok\n" >"${dns_done_f}"
            fi
            return 0
        }
        dns_apply() { return 0; }
        _app_reconcile_active() { return 0; }
        fw_resolve_api_ips() { printf "203.0.113.10\n"; }
        ws_myip() {
            if [[ -n "${entered_f}" ]]; then
                printf "entered\n" >>"${entered_f}"
            fi
            if [[ -n "${log_f}" ]]; then
                printf "myip:%s\n" "${GCM_FORCE_REFRESH}" >>"${log_f}"
            fi
            sleep "${io_sleep}" &
            wait "$!"
            if [[ "${fail_mode}" == "myip" ]]; then
                return 1
            fi
            printf "%s\n" "${mock_exit_ip}"
        }
        p2p_publish_endpoint() {
            if [[ -n "${log_f}" ]]; then
                printf "pub:%s:%s\n" "$2" "$3" >>"${log_f}"
            fi
            if [[ "${fail_mode}" == "publish" ]]; then
                return 1
            fi
            return 0
        }

        gcm_cmd_reconcile --delta
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${rec_l}" "${sync_l}" \
        "${force_ep}" "${io_sleep}" "${entered_f}" "${log_f}" "${dns_done_f}" \
        "${link_flag}" "${exit_ip}" "${fail_mode}"
}

# 11. gcm reconcile --delta releases GCM_RECONCILE_LOCK and runs
#     fw_sync_dns_guard before slow deferred _p2p_sync_endpoint finishes.
p2p_cfg="${tmp_dir}/p2p_cfg"
p2p_st="${tmp_dir}/p2p_st"
p2p_run="${tmp_dir}/p2p_run"
p2p_rec_l="${tmp_dir}/p2p_rec.lock"
p2p_sync_l="${tmp_dir}/p2p_sync.lock"
p2p_ent="${tmp_dir}/p2p.entered"
p2p_dns="${tmp_dir}/p2p.dns"
p2p_log="${tmp_dir}/p2p.log"
_setup_p2p_delta_env "${p2p_cfg}" "${p2p_st}" "${p2p_run}"

_run_mocked_p2p_delta "${p2p_cfg}" "${p2p_st}" "${p2p_run}" \
    "${p2p_rec_l}" "${p2p_sync_l}" 1 "0.6" "${p2p_ent}" "${p2p_log}" \
    "${p2p_dns}" >/dev/null 2>&1 &
p_p2p="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${p2p_ent}" ]] && break
    sleep 0.05
done
[[ -s "${p2p_ent}" ]] || die "deferred _p2p_sync_endpoint did not enter I/O"
[[ -s "${p2p_dns}" ]] ||
    die "fw_sync_dns_guard did not run before deferred P2P I/O"

flock --nonblock "${p2p_rec_l}" true ||
    die "GCM_RECONCILE_LOCK was held during deferred _p2p_sync_endpoint I/O"
wait "${p_p2p}"
_assert_eq "198.51.100.55:51820" "$(<"${p2p_st}/p2p_endpoint")" \
    "deferred sync wrote p2p_endpoint"
printf 'PASS: delta reconcile frees reconcile.lock during P2P endpoint I/O.\n'

# 12. Overlapping force_refresh=0 delta syncs skip under GCM_P2P_SYNC_LOCK,
#     while force_refresh=1 waits outside GCM_RECONCILE_LOCK and runs next.
ovp_cfg="${tmp_dir}/ovp_cfg"
ovp_st="${tmp_dir}/ovp_st"
ovp_run="${tmp_dir}/ovp_run"
ovp_rec_l="${tmp_dir}/ovp_rec.lock"
ovp_sync_l="${tmp_dir}/ovp_sync.lock"
ovp_ent="${tmp_dir}/ovp.entered"
ovp_log="${tmp_dir}/ovp.log"
ovp3_dns="${tmp_dir}/ovp3.dns"
_setup_p2p_delta_env "${ovp_cfg}" "${ovp_st}" "${ovp_run}"

_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 0 "0.8" "${ovp_ent}" "${ovp_log}" \
    "" "" "198.51.100.61" >/dev/null 2>&1 &
p_ovp1="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ovp_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ovp_ent}" ]] || die "first routine P2P sync did not start"

# Second routine tick (force_refresh=0) must skip immediately.
_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 0 "0.8" "" "${ovp_log}" \
    "" "" "198.51.100.62" >/dev/null 2>&1

# Concurrent force_refresh=1 tick waits for GCM_P2P_SYNC_LOCK without holding
# GCM_RECONCILE_LOCK, then publishes the updated IP.
_run_mocked_p2p_delta "${ovp_cfg}" "${ovp_st}" "${ovp_run}" \
    "${ovp_rec_l}" "${ovp_sync_l}" 1 "0.05" "" "${ovp_log}" \
    "${ovp3_dns}" "" "198.51.100.63" >/dev/null 2>&1 &
p_ovp3="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ovp3_dns}" ]] && break
    sleep 0.05
done
[[ -s "${ovp3_dns}" ]] || die "force_refresh=1 tick did not finish delta lock"
sleep 0.05
flock --nonblock "${ovp_rec_l}" true ||
    die "GCM_RECONCILE_LOCK held while force_refresh=1 waited on sync lock"

wait "${p_ovp1}"
wait "${p_ovp3}"
_assert_eq "2" "$(grep -c '^myip:' "${ovp_log}")" \
    "routine overlap skipped and forced refresh ran"
_assert_eq "198.51.100.63:51820" "$(<"${ovp_st}/p2p_endpoint")" \
    "forced refresh updated endpoint after routine sync"
printf 'PASS: routine P2P overlap skips; force_refresh=1 waits lock-free.\n'

# 13. Failed force_refresh=1 preserves p2p_endpoint, writes refresh marker,
#     and next routine tick retries and clears the marker.
cp_cfg="${tmp_dir}/cp_cfg"
cp_st="${tmp_dir}/cp_st"
cp_run="${tmp_dir}/cp_run"
cp_rec_l="${tmp_dir}/cp_rec.lock"
cp_sync_l="${tmp_dir}/cp_sync.lock"
cp_log="${tmp_dir}/cp.log"
_setup_p2p_delta_env "${cp_cfg}" "${cp_st}" "${cp_run}"
printf '198.51.100.10:51820\n' >"${cp_st}/p2p_endpoint"

_run_mocked_p2p_delta "${cp_cfg}" "${cp_st}" "${cp_run}" \
    "${cp_rec_l}" "${cp_sync_l}" 1 "0.05" "" "${cp_log}" \
    "" "" "198.51.100.70" "myip" >/dev/null 2>&1
_assert_eq "198.51.100.10:51820" "$(<"${cp_st}/p2p_endpoint")" \
    "p2p_endpoint preserved after failed force_refresh=1"
[[ -e "${cp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh marker missing after failed force_refresh=1"

_run_mocked_p2p_delta "${cp_cfg}" "${cp_st}" "${cp_run}" \
    "${cp_rec_l}" "${cp_sync_l}" 0 "0.05" "" "${cp_log}" \
    "" "" "198.51.100.71" "0" >/dev/null 2>&1
_assert_eq "198.51.100.71:51820" "$(<"${cp_st}/p2p_endpoint")" \
    "routine tick retried pending refresh and updated p2p_endpoint"
[[ ! -e "${cp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh marker not cleared after successful publish"
printf 'PASS: failed force_refresh=1 preserves cache and retries on tick.\n'

# 14. Concurrent wg-p2p removal during in-flight P2P sync prevents writing
#     a stale p2p_endpoint cache file.
td_cfg="${tmp_dir}/td_cfg"
td_st="${tmp_dir}/td_st"
td_run="${tmp_dir}/td_run"
td_rec_l="${tmp_dir}/td_rec.lock"
td_sync_l="${tmp_dir}/td_sync.lock"
td_ent="${tmp_dir}/td.entered"
td_link="${tmp_dir}/td.wg_p2p.up"
_setup_p2p_delta_env "${td_cfg}" "${td_st}" "${td_run}"
: >"${td_link}"

_run_mocked_p2p_delta "${td_cfg}" "${td_st}" "${td_run}" \
    "${td_rec_l}" "${td_sync_l}" 1 "0.5" "${td_ent}" "" \
    "" "${td_link}" "198.51.100.80" >/dev/null 2>&1 &
p_td="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${td_ent}" ]] && break
    sleep 0.05
done
[[ -s "${td_ent}" ]] || die "teardown race sync did not enter I/O"

# Simulate gcm disconnect --system removing wg-p2p and p2p_endpoint.
force_remove "${td_link}" "${td_st}/p2p_endpoint" \
    "${td_st}/p2p_endpoint.refresh"
wait "${p_td}"
[[ ! -e "${td_st}/p2p_endpoint" && ! -e "${td_st}/p2p_endpoint.refresh" ]] ||
    die "stale p2p_endpoint written after concurrent wg-p2p removal"
printf 'PASS: concurrent wg-p2p removal prevents stale p2p_endpoint.\n'

# 15. _p2p_detect_exit_ip bounds attempts and wall-clock deadline when
#     fw_resolve_api_ips returns four failing IPs, passing timeout overrides.
bnd_log="${tmp_dir}/p2p_probe_bounds.log"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    st_d="$2"
    log_f="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/windscribe_api.sh"
    source "${repo}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    WS_P2P_ENABLED=1
    WS_INET_ENABLED=1
    fw_resolve_api_ips() {
        printf "203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n"
    }
    ws_myip() {
        printf "%s|%s|%s\n" "${WS_CURL_RESOLVE:-}" \
            "${WS_CURL_CONNECT_TIMEOUT:-}" "${WS_CURL_MAX_TIME:-}" >>"${log_f}"
        return 1
    }

    GCM_P2P_PROBE_MAX_ATTEMPTS=2 \
        GCM_P2P_PROBE_BUDGET_SEC=10 \
        GCM_P2P_PROBE_CONNECT_TIMEOUT=3 \
        GCM_P2P_PROBE_MAX_TIME=4 \
        _p2p_detect_exit_ip "${st_d}" && exit 1 || true
' _ "${REPO_ROOT}" "${p2p_st}" "${bnd_log}" >/dev/null 2>&1
_assert_eq "2" "$(wc -l <"${bnd_log}")" "attempt cap stopped at 2 of 4 IPs"
grep -q '|3|4$' "${bnd_log}" ||
    die "Expected per-call WS_CURL timeout overrides (3/4) in ws_myip"

bnd_dl_log="${tmp_dir}/p2p_probe_deadline.log"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    st_d="$2"
    log_f="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/windscribe_api.sh"
    source "${repo}/lib/netns_wg.sh"

    unset WS_API_BASE WS_CURL_RESOLVE
    WS_P2P_ENABLED=1
    WS_INET_ENABLED=1
    fw_resolve_api_ips() {
        printf "203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n"
    }
    ws_myip() {
        printf "%s|%s|%s\n" "${WS_CURL_RESOLVE:-}" \
            "${WS_CURL_CONNECT_TIMEOUT:-}" "${WS_CURL_MAX_TIME:-}" >>"${log_f}"
        sleep 1.1
        return 1
    }

    GCM_P2P_PROBE_MAX_ATTEMPTS=4 \
        GCM_P2P_PROBE_BUDGET_SEC=1 \
        GCM_P2P_PROBE_CONNECT_TIMEOUT=5 \
        GCM_P2P_PROBE_MAX_TIME=8 \
        _p2p_detect_exit_ip "${st_d}" && exit 1 || true
' _ "${REPO_ROOT}" "${p2p_st}" "${bnd_dl_log}" >/dev/null 2>&1
_assert_eq "1" "$(wc -l <"${bnd_dl_log}")" "deadline cap stopped after 1s"
grep -q '|1|1$' "${bnd_dl_log}" ||
    die "Expected remaining budget clamp (1/1) in ws_myip"
printf 'PASS: _p2p_detect_exit_ip bounds attempts, deadline, and timeouts.\n'

# 16. Concurrent gcm reconcile --delta and gcm app down serialize on
#     GCM_APPS_LOCK with zero set -e aborts and no inet gcm_apps resurrection.
ad_cfg="${tmp_dir}/ad_cfg"
ad_st="${tmp_dir}/ad_st"
ad_run="${tmp_dir}/ad_run"
ad_apps="${ad_run}/apps"
ad_rec_l="${tmp_dir}/ad_rec.lock"
ad_app_l="${tmp_dir}/ad_app.lock"
ad_nft_state="${tmp_dir}/ad_nft.present"
ad_down_ent="${tmp_dir}/ad_down.entered"
ad_delta_ent="${tmp_dir}/ad_delta.entered"
create_directory "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}"
_setup_app_env "${ad_cfg}" "app1" 21 "9151"
_write_active_app_json "${ad_apps}" "app1" 21 "9151"
: >"${ad_nft_state}"
printf 'stale-fp\n' >"${ad_run}/fp_apps_nft"

_run_app_down_race() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" app_l="$5"
    local nft_f="$6" hold_s="$7" ent_f="$8"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
        export GCM_APPS_RUN_DIR="$5" GCM_APPS_LOCK="$6" GCM_DRY_RUN=0
        nft_f="$7" hold_s="$8" ent_f="$9"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        _app_teardown_ns() {
            if [[ -n "${ent_f}" ]]; then
                printf "down_locked\n" >"${ent_f}"
            fi
            if [[ "${hold_s}" != "0" ]]; then
                sleep "${hold_s}" &
                wait "$!"
            fi
            force_remove "${GCM_APPS_RUN_DIR}/$1.json"
        }
        _run_nft() {
            if [[ "$1" == "list" ]]; then
                [[ -e "${nft_f}" ]]
                return $?
            elif [[ "$1" == "delete" ]]; then
                rm --force -- "${nft_f}"
                return 0
            fi
            cat >/dev/null
            : >"${nft_f}"
        }
        gcm_cmd_app down app1
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${apps_d}" "${app_l}" \
        "${nft_f}" "${hold_s}" "${ent_f}"
}

_run_delta_real_apps() {
    local cfg_d="$1" st_d="$2" run_d="$3" apps_d="$4" rec_l="$5" app_l="$6"
    local nft_f="$7" nft_log="$8" hold_s="${9:-0}" ent_f="${10:-}"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
        export GCM_APPS_RUN_DIR="$5" GCM_RECONCILE_LOCK="$6"
        export GCM_APPS_LOCK="$7" GCM_DRY_RUN=0
        nft_f="$8" nft_log="$9" hold_s="${10}" ent_f="${11}"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        find_peers_json() { return 0; }
        _wg_link_exists() { [[ "$1" == "ws-inet" ]]; }
        _wg_link_kind() { printf "wireguard\n"; }
        wg_has_stale_handshake() { return 1; }
        wg_compute_outer_mtu() {
            if [[ -n "${4:-}" ]]; then
                printf -v "$4" "%s" "1420"
            else
                printf "1420\n"
            fi
        }
        _wg_host_links_snapshot() { :; }
        _wg_host_links_clear() { :; }
        _wg_link_kind_mtu() {
            printf -v "$3" "%s" "wireguard"
            printf -v "$4" "%s" "1420"
        }
        fw_sync_dns_guard() { return 0; }
        dns_apply() { return 0; }
        _run_ip() { return 0; }
        _ns_ip() { return 0; }
        _run_nft() {
            if [[ -n "${nft_log}" ]]; then
                printf "%s\n" "$1" >>"${nft_log}"
            fi
            if [[ -n "${ent_f}" && "$1" == "-f" ]]; then
                printf "delta_nft\n" >"${ent_f}"
            fi
            if [[ "${hold_s}" != "0" && "$1" == "-f" ]]; then
                sleep "${hold_s}" &
                wait "$!"
            fi
            if [[ "$1" == "list" ]]; then
                [[ -e "${nft_f}" ]]
                return $?
            elif [[ "$1" == "delete" ]]; then
                rm --force -- "${nft_f}"
                return 0
            fi
            cat >/dev/null
            : >"${nft_f}"
        }
        gcm_cmd_reconcile --delta
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${apps_d}" "${rec_l}" \
        "${app_l}" "${nft_f}" "${nft_log}" "${hold_s}" "${ent_f}"
}

# 16a: gcm app down holds apps.lock while reconcile --delta waits.
_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0.4" "${ad_down_ent}" >/dev/null 2>&1 &
p_ad_down="$!"
for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ad_down_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ad_down_ent}" ]] || die "gcm app down did not acquire apps.lock"

_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0" "" >/dev/null 2>&1
wait "${p_ad_down}"
[[ ! -e "${ad_apps}/app1.json" && ! -e "${ad_nft_state}" &&
    ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "reconcile --delta resurrected inet gcm_apps after gcm app down"

# 16b: reconcile --delta holds apps.lock in _app_sync_root_nft while
#      gcm app down waits and then removes table inet gcm_apps cleanly.
_write_active_app_json "${ad_apps}" "app1" 21 "9151"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "" "0.4" "${ad_delta_ent}" \
    >/dev/null 2>&1 &
p_ad_delta="$!"
for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${ad_delta_ent}" ]] && break
    sleep 0.05
done
[[ -s "${ad_delta_ent}" ]] || die "reconcile --delta did not enter nft sync"

_run_app_down_race "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_app_l}" "${ad_nft_state}" "0" "" >/dev/null 2>&1
wait "${p_ad_delta}"
[[ ! -e "${ad_apps}/app1.json" && ! -e "${ad_nft_state}" &&
    ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "concurrent gcm app down left stale inet gcm_apps or fp_apps_nft"
printf 'PASS: concurrent delta reconcile and app down serialize cleanly.\n'

# 17. Orphaned fp_apps_nft triggers cleanup in full_tunnel mode; subsequent
#     idle ticks with no apps and no fp_apps_nft do not spawn nft.
orph_nft_log="${tmp_dir}/orph_nft.log"
: >"${ad_nft_state}"
printf 'orphan-fp\n' >"${ad_run}/fp_apps_nft"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "${orph_nft_log}" \
    >/dev/null 2>&1
[[ ! -e "${ad_nft_state}" && ! -e "${ad_run}/fp_apps_nft" ]] ||
    die "orphaned inet gcm_apps / fp_apps_nft not cleaned on full_tunnel delta"
grep -q '^delete$' "${orph_nft_log}" ||
    die "expected nft delete table on orphaned fp_apps_nft cleanup"

: >"${orph_nft_log}"
_run_delta_real_apps "${ad_cfg}" "${ad_st}" "${ad_run}" "${ad_apps}" \
    "${ad_rec_l}" "${ad_app_l}" "${ad_nft_state}" "${orph_nft_log}" \
    >/dev/null 2>&1
_assert_eq "0" "$(wc -l <"${orph_nft_log}")" \
    "idle host with no apps and no fp_apps_nft skips nft spawns"
printf 'PASS: orphaned fp_apps_nft cleaned and idle host avoids nft spawns.\n'

# 18. _app_reconcile_active tolerates missing namespace/device on ws-pf MTU set.
van_run="${tmp_dir}/van_run"
create_directory "${van_run}"
_write_active_app_json "${van_run}" "vanish" 22 "9152"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_APPS_RUN_DIR="$2"
    export WS_PROTOCOL="wireguard"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/apps_pf.sh"
    _wg_host_links_snapshot() { :; }
    _wg_host_links_clear() { :; }
    _wg_link_kind_mtu() {
        printf -v "$3" "%s" "wireguard"
        printf -v "$4" "%s" "1400"
    }
    wg_has_stale_handshake() { return 1; }
    wg_compute_outer_mtu() { printf -v "$4" "%s" "1420"; }
    _ns_ip() { return 1; }
    _app_reconcile_active
' _ "${REPO_ROOT}" "${van_run}" >/dev/null 2>&1
printf 'PASS: _app_reconcile_active tolerates missing ws-pf namespace.\n'

# Helper to seed direct_wan P2P environment for rotate-port / refresh tests.
_setup_direct_wan_env() {
    local cfg_d="$1" st_d="$2" run_d="$3" port="$4"
    create_directory "${cfg_d}" "${st_d}" "${run_d}"
    cat >"${cfg_d}/config.env" <<'EOF'
WS_INET_ENABLED=0
WS_P2P_ENABLED=0
P2P_DIRECT_WAN=1
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${cfg_d}/p2p.env" <<'EOF'
CONTROL_URL=https://control.example.test
P2P_DEVICE_ID=direct-lock-dev
P2P_ASSIGNED_IP=198.18.0.20
EOF
    printf 'dummy-key\n' >"${cfg_d}/wg_p2p.key"
    printf 'ctrl-secret\n' >"${cfg_d}/control.secret"
    printf 'bearer-tok\n' >"${cfg_d}/p2p.token"
    printf '%s\n' "${port}" >"${st_d}/p2p_port"
    cat >"${st_d}/tunnels.json" <<'EOF'
{
  "p2p_mode": "direct_wan",
  "config_hash": "",
  "ws_inet": null,
  "ws_p2p": null,
  "awg": null
}
EOF
}

# 19. Concurrent gcm p2p rotate-port with slow delta sync:
#     reconcile.lock and state.lock stay free during publish I/O,
#     p2p_endpoint.refresh is marked before releasing locks, and new port wins.
rp_cfg="${tmp_dir}/rp_cfg"
rp_st="${tmp_dir}/rp_st"
rp_run="${tmp_dir}/rp_run"
rp_rec_l="${tmp_dir}/rp_rec.lock"
rp_sync_l="${tmp_dir}/rp_sync.lock"
rp_d_ent="${tmp_dir}/rp_delta.entered"
rp_r_ent="${tmp_dir}/rp_rot.entered"
rp_pub_log="${tmp_dir}/rp_pub.log"
rp_mk_chk="${tmp_dir}/rp_marker.chk"
_setup_direct_wan_env "${rp_cfg}" "${rp_st}" "${rp_run}" "41111"

# Start slow direct_wan delta sync holding GCM_P2P_SYNC_LOCK.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_APPS_RUN_DIR="$4/apps" GCM_APPS_LOCK="$4/apps.lock"
    export GCM_DRY_RUN=0 GCM_FORCE_REFRESH=0
    ent_f="$7" pub_log="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/netns_wg.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { return 0; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    wg_compute_direct_wan_mtu() { printf "1420\n"; }
    wg_apply_peers() { return 0; }
    _wg_get_iface_mtu() { printf -v "$3" "%s" "1420"; }
    dns_apply() { return 0; }
    _app_reconcile_active() { return 0; }
    p2p_publish_endpoint() {
        printf "delta_entered\n" >"${ent_f}"
        sleep 0.6 &
        wait "$!"
        printf "delta:%s\n" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        return 0
    }
    gcm_cmd_reconcile --delta
' _ "${REPO_ROOT}" "${rp_cfg}" "${rp_st}" "${rp_run}" "${rp_rec_l}" \
    "${rp_sync_l}" "${rp_d_ent}" "${rp_pub_log}" >/dev/null 2>&1 &
p_rp_delta="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_d_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rp_d_ent}" ]] || die "slow direct_wan delta did not enter publish"

# Start rotate-port concurrently while slow delta holds GCM_P2P_SYNC_LOCK.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_DRY_RUN=0
    ent_f="$7" pub_log="$8" mk_chk="$9"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { return 0; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    _run_wg() { return 0; }
    p2p_pick_random_port() { printf "42222\n"; }
    p2p_publish_endpoint() {
        printf "rot_entered\n" >"${ent_f}"
        sleep 0.3 &
        wait "$!"
        printf "rotate:%s\n" "$3" >>"${pub_log}"
        printf -v "$5" "%s" "203.0.113.50"
        return 0
    }
    _orig_deferred="$(declare -f _p2p_sync_endpoint_deferred)"
    eval "_real_${_orig_deferred}"
    _p2p_sync_endpoint_deferred() {
        if [[ -e "${GCM_STATE_DIR}/p2p_endpoint.refresh" ]]; then
            printf "marked\n" >"${mk_chk}"
        fi
        _real__p2p_sync_endpoint_deferred "$@"
    }
    gcm_cmd_p2p rotate-port
' _ "${REPO_ROOT}" "${rp_cfg}" "${rp_st}" "${rp_run}" "${rp_rec_l}" \
    "${rp_sync_l}" "${rp_r_ent}" "${rp_pub_log}" "${rp_mk_chk}" \
    >/dev/null 2>&1 &
p_rp_rot="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_mk_chk}" ]] && break
    sleep 0.05
done
[[ -s "${rp_mk_chk}" ]] ||
    die "rotate-port did not mark p2p_endpoint.refresh before sync wait"
flock --nonblock "${rp_rec_l}" true ||
    die "reconcile.lock held while rotate-port waited on GCM_P2P_SYNC_LOCK"
flock --nonblock "${rp_st}/state.lock" true ||
    die "state.lock held while rotate-port waited on GCM_P2P_SYNC_LOCK"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rp_r_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rp_r_ent}" ]] || die "rotate-port did not enter publish I/O"
flock --nonblock "${rp_rec_l}" true ||
    die "reconcile.lock held during rotate-port publish HTTP I/O"
flock --nonblock "${rp_st}/state.lock" true ||
    die "state.lock held during rotate-port publish HTTP I/O"

wait "${p_rp_delta}"
wait "${p_rp_rot}"
_assert_eq "rotate:42222" "$(tail -n 1 "${rp_pub_log}")" \
    "rotate-port published new port last"
_assert_eq "203.0.113.50:42222" "$(<"${rp_st}/p2p_endpoint")" \
    "p2p_endpoint has rotated port after concurrent delta"
[[ ! -e "${rp_st}/p2p_endpoint.refresh" ]] ||
    die "p2p_endpoint.refresh not cleared after rotate-port publish"
printf 'PASS: rotate-port defers publish under sync lock without lock hold.\n'

# 20. Concurrent gcm p2p refresh-endpoint with slow delta sync:
#     reconcile.lock and state.lock stay free during I/O and fresh IP wins.
rf_cfg="${tmp_dir}/rf_cfg"
rf_st="${tmp_dir}/rf_st"
rf_run="${tmp_dir}/rf_run"
rf_rec_l="${tmp_dir}/rf_rec.lock"
rf_sync_l="${tmp_dir}/rf_sync.lock"
rf_d_ent="${tmp_dir}/rf_delta.entered"
rf_r_ent="${tmp_dir}/rf_ref.entered"
rf_pub_log="${tmp_dir}/rf_pub.log"
_setup_p2p_delta_env "${rf_cfg}" "${rf_st}" "${rf_run}"

_run_mocked_p2p_delta "${rf_cfg}" "${rf_st}" "${rf_run}" \
    "${rf_rec_l}" "${rf_sync_l}" 0 "0.6" "${rf_d_ent}" "${rf_pub_log}" \
    "" "" "198.51.100.11" >/dev/null 2>&1 &
p_rf_delta="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rf_d_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rf_d_ent}" ]] || die "slow delta for refresh-endpoint did not start"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_P2P_SYNC_LOCK="$6"
    export GCM_DRY_RUN=0
    ent_f="$7" pub_log="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    find_peers_json() { printf "%s/peers.json\n" "${GCM_RUN_DIR}"; }
    _wg_link_exists() { [[ "$1" == "wg-p2p" ]]; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() {
        printf "ref_entered\n" >"${ent_f}"
        sleep 0.3 &
        wait "$!"
        printf "198.51.100.22\n"
    }
    p2p_publish_endpoint() {
        printf "pub:%s:%s\n" "$2" "$3" >>"${pub_log}"
        return 0
    }
    gcm_cmd_p2p refresh-endpoint
' _ "${REPO_ROOT}" "${rf_cfg}" "${rf_st}" "${rf_run}" "${rf_rec_l}" \
    "${rf_sync_l}" "${rf_r_ent}" "${rf_pub_log}" >/dev/null 2>&1 &
p_rf_cmd="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${rf_r_ent}" ]] && break
    sleep 0.05
done
[[ -s "${rf_r_ent}" ]] || die "refresh-endpoint did not enter ws_myip I/O"
flock --nonblock "${rf_rec_l}" true ||
    die "reconcile.lock held during refresh-endpoint I/O"
flock --nonblock "${rf_st}/state.lock" true ||
    die "state.lock held during refresh-endpoint I/O"

wait "${p_rf_delta}"
wait "${p_rf_cmd}"
_assert_eq "pub:198.51.100.22:51820" "$(tail -n 1 "${rf_pub_log}")" \
    "refresh-endpoint published fresh IP last"
_assert_eq "198.51.100.22:51820" "$(<"${rf_st}/p2p_endpoint")" \
    "p2p_endpoint reflects refresh-endpoint IP"
printf 'PASS: refresh-endpoint serializes on sync lock without lock hold.\n'

# 21. Concurrent gcm reconcile --init and --inet-only with slow delta sync:
#     reconcile.lock and state.lock stay free during P2P I/O, refresh marker
#     is set before releasing reconcile.lock, and fresh exit IP wins.
_run_mocked_reconcile_mode() {
    local mode_flag="$1" cfg_d="$2" st_d="$3" run_d="$4" rec_l="$5" sync_l="$6"
    local ent_f="$7" pub_log="$8" mk_chk="$9" exit_ip="${10}"
    bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" mode_flag="$2"
        export GCM_CONFIG_DIR="$3" GCM_STATE_DIR="$4" GCM_RUN_DIR="$5"
        export GCM_RECONCILE_LOCK="$6" GCM_P2P_SYNC_LOCK="$7"
        export GCM_APPS_RUN_DIR="$5/apps" GCM_APPS_LOCK="$5/apps.lock"
        export GCM_DRY_RUN=0
        ent_f="$8" pub_log="$9" mk_chk="${10}" mock_exit_ip="${11}"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
        require_root() { return 0; }
        require_commands() { return 0; }
        dns_require_resolved() { return 0; }
        _recover_begin() { return 0; }
        _recover_end() { return 0; }
        fw_apply_ruleset() { return 0; }
        rules_install() { return 0; }
        dns_apply() { return 0; }
        wg_wait_handshake_or_die() { return 0; }
        _reconcile_persist_state() { return 0; }
        _build_ws_inet_json() { printf "{}\n"; }
        _reconcile_check_p2p_collision() { return 0; }
        _setup_wg_p2p_overlay() { return 0; }
        wg_compute_inner_mtu() { printf "1340\n"; }
        _wg_get_iface_mtu() { printf -v "$3" "%s" "1340"; }
        _run_ip() { return 0; }
        _wg_link_exists() { return 0; }
        find_peers_json() { printf "%s/peers.json\n" "${GCM_RUN_DIR}"; }
        _reconcile_provision_ws_inet() {
            local -n _dev_out="$1"
            _dev_out=(
                ["cidr_v4"]="100.64.0.0/16" ["dns"]="10.255.255.1"
                ["ip_v4"]="100.64.0.2/32" ["ip_v6"]=""
                ["peer_key"]="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            )
            printf "{}\n" >"$5/node_inet.json"
        }
        fw_resolve_api_ips() { printf "203.0.113.10\n"; }
        ws_myip() {
            printf "entered\n" >"${ent_f}"
            sleep 0.3 &
            wait "$!"
            printf "%s\n" "${mock_exit_ip}"
        }
        p2p_publish_endpoint() {
            printf "pub:%s:%s\n" "$2" "$3" >>"${pub_log}"
            return 0
        }
        _orig_deferred="$(declare -f _p2p_sync_endpoint_deferred)"
        eval "_real_${_orig_deferred}"
        _p2p_sync_endpoint_deferred() {
            if [[ -e "${GCM_STATE_DIR}/p2p_endpoint.refresh" ]]; then
                printf "marked\n" >"${mk_chk}"
            fi
            _real__p2p_sync_endpoint_deferred "$@"
        }
        gcm_cmd_reconcile "${mode_flag}"
    ' _ "${REPO_ROOT}" "${mode_flag}" "${cfg_d}" "${st_d}" "${run_d}" \
        "${rec_l}" "${sync_l}" "${ent_f}" "${pub_log}" "${mk_chk}" "${exit_ip}"
}

for _rc_mode in "--init" "--inet-only"; do
    _rc_tag="${_rc_mode#--}"
    rc_cfg="${tmp_dir}/rc_${_rc_tag}_cfg"
    rc_st="${tmp_dir}/rc_${_rc_tag}_st"
    rc_run="${tmp_dir}/rc_${_rc_tag}_run"
    rc_rec_l="${tmp_dir}/rc_${_rc_tag}_rec.lock"
    rc_sync_l="${tmp_dir}/rc_${_rc_tag}_sync.lock"
    rc_d_ent="${tmp_dir}/rc_${_rc_tag}_d.ent"
    rc_m_ent="${tmp_dir}/rc_${_rc_tag}_m.ent"
    rc_mk="${tmp_dir}/rc_${_rc_tag}.mk"
    rc_log="${tmp_dir}/rc_${_rc_tag}.log"
    _setup_p2p_delta_env "${rc_cfg}" "${rc_st}" "${rc_run}"
    cat >"${rc_cfg}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=0
P2P_SUBNET=198.18.0.0/16
EOF
    cat >"${rc_cfg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-sess-hash
DEVICE_ID_INET=dev-rec-p2p
WS_IS_PREMIUM=1
EOF
    printf 'dummy-inet-key\n' >"${rc_cfg}/wg_inet.key"

    _run_mocked_p2p_delta "${rc_cfg}" "${rc_st}" "${rc_run}" \
        "${rc_rec_l}" "${rc_sync_l}" 0 "0.6" "${rc_d_ent}" "${rc_log}" \
        "" "" "198.51.100.31" >/dev/null 2>&1 &
    p_rc_d="$!"
    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_d_ent}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_d_ent}" ]] || die "slow delta for ${_rc_mode} did not start"

    _run_mocked_reconcile_mode "${_rc_mode}" "${rc_cfg}" "${rc_st}" \
        "${rc_run}" "${rc_rec_l}" "${rc_sync_l}" "${rc_m_ent}" "${rc_log}" \
        "${rc_mk}" "198.51.100.32" >/dev/null 2>&1 &
    p_rc_m="$!"

    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_mk}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_mk}" ]] ||
        die "${_rc_mode} did not mark p2p_endpoint.refresh before sync"
    flock --nonblock "${rc_rec_l}" true ||
        die "reconcile.lock held while ${_rc_mode} waited on sync lock"
    flock --nonblock "${rc_st}/state.lock" true ||
        die "state.lock held while ${_rc_mode} waited on sync lock"

    for ((_i = 0; _i < 60; _i++)); do
        [[ -s "${rc_m_ent}" ]] && break
        sleep 0.05
    done
    [[ -s "${rc_m_ent}" ]] || die "${_rc_mode} did not enter P2P ws_myip I/O"
    flock --nonblock "${rc_rec_l}" true ||
        die "reconcile.lock held during ${_rc_mode} P2P I/O"

    wait "${p_rc_d}"
    wait "${p_rc_m}"
    _assert_eq "pub:198.51.100.32:51820" "$(tail -n 1 "${rc_log}")" \
        "${_rc_mode} published fresh IP last"
    _assert_eq "198.51.100.32:51820" "$(<"${rc_st}/p2p_endpoint")" \
        "${_rc_mode} wrote fresh p2p_endpoint"
    [[ ! -e "${rc_st}/p2p_endpoint.refresh" ]] ||
        die "${_rc_mode} left stale p2p_endpoint.refresh"
done
printf 'PASS: reconcile --init and --inet-only defer P2P sync under lock.\n'

# 22. Concurrent gcm p2p unregister drains in-flight GCM_P2P_SYNC_LOCK holder
#     before remote unregister and cleans both p2p_endpoint and .refresh.
un_cfg="${tmp_dir}/un_cfg"
un_st="${tmp_dir}/un_st"
un_run="${tmp_dir}/un_run"
un_rec_l="${tmp_dir}/un_rec.lock"
un_app_l="${tmp_dir}/un_app.lock"
un_sync_l="${tmp_dir}/un_sync.lock"
un_ent="${tmp_dir}/un.entered"
un_ord="${tmp_dir}/un.order"
_setup_p2p_delta_env "${un_cfg}" "${un_st}" "${un_run}"
printf '198.51.100.10:51820\n' >"${un_st}/p2p_endpoint"
printf '1\n' >"${un_st}/p2p_endpoint.refresh"

# Hold GCM_P2P_SYNC_LOCK simulating an in-flight deferred sync.
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" sync_l="$2" ent_f="$3" ord_f="$4"
    source "${repo}/lib/common.sh"
    _hold_sync() {
        printf "sync_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.5 &
        wait "$!"
        printf "sync_end\n" >>"${ord_f}"
    }
    with_flock "${sync_l}" _hold_sync
' _ "${REPO_ROOT}" "${un_sync_l}" "${un_ent}" "${un_ord}" &
p_un_sync="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${un_ent}" ]] && break
    sleep 0.05
done
[[ -s "${un_ent}" ]] || die "in-flight sync did not acquire GCM_P2P_SYNC_LOCK"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_RECONCILE_LOCK="$5" GCM_APPS_LOCK="$6" GCM_P2P_SYNC_LOCK="$7"
    export GCM_APPS_RUN_DIR="$4/apps" GCM_SYNC_STATE_DIR="$3/sync"
    export GCM_SYNC_RUN_DIR="$4/sync" GCM_UNBOUND_CONF="$4/unbound.conf"
    export GCM_DRY_RUN=0
    ord_f="$8"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_control.sh"
    require_root() { return 0; }
    require_commands() { return 0; }
    _wg_link_exists() { return 1; }
    _run_ip() { return 0; }
    _del_rules_for_prefs() { return 0; }
    dns_revert() { return 0; }
    _p2p_unregister_remote() {
        printf "unreg_remote\n" >>"${ord_f}"
        return 0
    }
    gcm_cmd_p2p unregister
' _ "${REPO_ROOT}" "${un_cfg}" "${un_st}" "${un_run}" "${un_rec_l}" \
    "${un_app_l}" "${un_sync_l}" "${un_ord}" >/dev/null 2>&1
wait "${p_un_sync}"
_assert_eq $'sync_start\nsync_end\nunreg_remote' "$(<"${un_ord}")" \
    "unregister waited for in-flight sync before remote unregister"
[[ ! -e "${un_st}/p2p_endpoint" && ! -e "${un_st}/p2p_endpoint.refresh" ]] ||
    die "unregister left p2p_endpoint or p2p_endpoint.refresh behind"
printf 'PASS: unregister drains GCM_P2P_SYNC_LOCK and cleans refresh marker.\n'

# 23. _reconcile_queue_p2p_sync direct fallback uses GCM_P2P_SYNC_LOCK.
fb_cfg="${tmp_dir}/fb_cfg"
fb_st="${tmp_dir}/fb_st"
fb_run="${tmp_dir}/fb_run"
fb_sync_l="${tmp_dir}/fb_sync.lock"
fb_ent="${tmp_dir}/fb.entered"
fb_ord="${tmp_dir}/fb.order"
_setup_p2p_delta_env "${fb_cfg}" "${fb_st}" "${fb_run}"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1" sync_l="$2" ent_f="$3" ord_f="$4"
    source "${repo}/lib/common.sh"
    _hold_fb() {
        printf "hold_start\n" >>"${ord_f}"
        printf "1\n" >"${ent_f}"
        sleep 0.4 &
        wait "$!"
        printf "hold_end\n" >>"${ord_f}"
    }
    with_flock "${sync_l}" _hold_fb
' _ "${REPO_ROOT}" "${fb_sync_l}" "${fb_ent}" "${fb_ord}" &
p_fb_hold="$!"

for ((_i = 0; _i < 60; _i++)); do
    [[ -s "${fb_ent}" ]] && break
    sleep 0.05
done
[[ -s "${fb_ent}" ]] || die "fallback lock holder did not acquire lock"

bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_P2P_SYNC_LOCK="$5" GCM_DRY_RUN=0
    ord_f="$6"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/p2p_endpoint.sh"
    config_load "${GCM_CONFIG_DIR}"
    _wg_link_exists() { return 0; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() { printf "198.51.100.99\n"; }
    p2p_publish_endpoint() {
        printf "fb_pub\n" >>"${ord_f}"
        return 0
    }
    _reconcile_queue_p2p_sync "" "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${GCM_RUN_DIR}/peers.json" 1
' _ "${REPO_ROOT}" "${fb_cfg}" "${fb_st}" "${fb_run}" "${fb_sync_l}" \
    "${fb_ord}" >/dev/null 2>&1
wait "${p_fb_hold}"
_assert_eq $'hold_start\nhold_end\nfb_pub' "$(<"${fb_ord}")" \
    "_reconcile_queue_p2p_sync fallback waited on GCM_P2P_SYNC_LOCK"
printf 'PASS: _reconcile_queue_p2p_sync fallback serializes on sync lock.\n'

# 24. Lock and runtime path defaults derive from GCM_RUN_DIR across modules
#     when individual override env vars are unset.
rd_cfg="${tmp_dir}/rd_cfg"
rd_st="${tmp_dir}/rd_st"
rd_run="${tmp_dir}/rd_run"
rd_log="${tmp_dir}/rd_locks.log"
_setup_p2p_delta_env "${rd_cfg}" "${rd_st}" "${rd_run}"

env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_DRY_RUN=0
    export GCM_NETNS_RUN_DIR="$4/netns" GCM_NETNS_ETC_DIR="$4/etc_netns"
    lock_log="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/reconciler.sh"
    source "${repo}/lib/apps_pf.sh"
    source "${repo}/lib/p2p_lifecycle.sh"
    [[ "${GCM_RECONCILE_LOCK}" == "${GCM_RUN_DIR}/reconcile.lock" ]]
    [[ "${GCM_P2P_SYNC_LOCK}" == "${GCM_RUN_DIR}/p2p_sync.lock" ]]
    [[ "${GCM_APPS_RUN_DIR}" == "${GCM_RUN_DIR}/apps" ]]
    [[ "${GCM_UNBOUND_CONF}" == "${GCM_RUN_DIR}/unbound.conf" ]]
    config_load "${GCM_CONFIG_DIR}"
    _reconcile_delta_sync_wg_p2p() {
        local -n _r="$7"
        _r=0
    }
    fw_sync_dns_guard() { return 0; }
    dns_apply() { return 0; }
    _app_reconcile_active() { return 0; }
    _app_sync_root_nft() {
        printf "sync_nft\n" >>"${lock_log}"
    }
    _wg_link_exists() { return 0; }
    fw_resolve_api_ips() { printf "203.0.113.10\n"; }
    ws_myip() { printf "198.51.100.77\n"; }
    p2p_publish_endpoint() { return 0; }
    create_directory "${GCM_RUN_DIR}/apps"
    printf "{}\n" >"${GCM_RUN_DIR}/apps/demo.json"
    printf "server:\n" >"${GCM_RUN_DIR}/unbound.conf"

    # reconciler.sh + p2p_endpoint.sh
    _reconcile_delta_p2p_and_apps "full_tunnel" "${GCM_CONFIG_DIR}" \
        "${GCM_STATE_DIR}" "" "" 0 "" "" 0 ""
    _reconcile_queue_p2p_sync "" "${GCM_CONFIG_DIR}" "${GCM_STATE_DIR}" \
        "${GCM_RUN_DIR}/peers.json" 1

    # p2p_lifecycle.sh: _p2p_sync_apps_root_nft + unregister + rotate-port
    _p2p_sync_apps_root_nft "${GCM_CONFIG_DIR}" 1
    require_root() { return 0; }
    require_commands() { return 0; }
    _p2p_unregister_impl() {
        local u_conf=""
        gcm_unbound_conf_path u_conf
        force_remove "${u_conf}"
    }
    _p2p_cmd_unregister --local-only
    [[ ! -e "${GCM_RUN_DIR}/unbound.conf" ]]
    _p2p_rotate_port_local() {
        local -n _out="$3"
        _out=([new_port]="51821" [old_port]="51820" [p2p_up]="0")
    }
    _p2p_cmd_rotate_port

    # apps_ops.sh + apps_lifecycle.sh (re-entrant _app_teardown_ns)
    _run_ip() { return 0; }
    _ns_exists() { return 1; }
    printf "{\"name\":\"demo\"}\n" >"${GCM_RUN_DIR}/apps/demo.pending"
    gcm_cmd_app down demo
    [[ ! -e "${GCM_RUN_DIR}/apps/demo.pending" ]]
    [[ ! -e "${GCM_RUN_DIR}/apps/demo.json" ]]
' _ "${REPO_ROOT}" "${rd_cfg}" "${rd_st}" "${rd_run}" "${rd_log}" \
    >/dev/null 2>&1
[[ -e "${rd_run}/reconcile.lock" && -e "${rd_run}/apps.lock" &&
    -e "${rd_run}/p2p_sync.lock" ]] ||
    die "expected reconcile/apps/p2p_sync locks under GCM_RUN_DIR"
_assert_eq "3" "$(grep -c '^sync_nft$' "${rd_log}")" \
    "reconciler, p2p_lifecycle, and apps_ops synced apps under GCM_RUN_DIR"

# Verify ws_auth.sh locks under GCM_RUN_DIR without sourcing reconciler.sh.
rd_ws_run="${tmp_dir}/rd_ws_run"
rd_ws_cfg="${tmp_dir}/rd_ws_cfg"
rd_ws_st="${tmp_dir}/rd_ws_st"
create_directory "${rd_ws_cfg}" "${rd_ws_st}" "${rd_ws_run}"
env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_RUN_DIR="$2" GCM_DRY_RUN=0
    cfg_d="$3" st_d="$4"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_auth.sh"
    [[ -z "${_GCM_RECONCILE_LOADED:-}" ]]
    require_root() { return 0; }
    require_commands() { return 0; }
    ws_login_interactive() {
        [[ "$5" == "${GCM_RUN_DIR}/reconcile.lock" ]]
    }
    ws_logout_session() {
        [[ -n "${_GCM_HELD_LOCKS[${GCM_RUN_DIR}/reconcile.lock]:-}" ]]
    }
    ws_cmd_login "usage" "desc" "${cfg_d}" "${st_d}" "${st_d}" "none"
    ws_cmd_logout "usage" "desc" "${cfg_d}" "${st_d}"
' _ "${REPO_ROOT}" "${rd_ws_run}" "${rd_ws_cfg}" "${rd_ws_st}" >/dev/null 2>&1
[[ -e "${rd_ws_run}/reconcile.lock" ]] ||
    die "ws_cmd_logout did not lock reconcile.lock under GCM_RUN_DIR"

# Verify concurrent _app_up and _reconcile_delta_p2p_and_apps serialize on
# ${GCM_RUN_DIR}/apps.lock when only GCM_RUN_DIR is set.
rd_ser_run="${tmp_dir}/rd_ser_run"
rd_ser_ord="${tmp_dir}/rd_ser.ord"
rd_ser_rdy="${tmp_dir}/rd_ser.rdy"
create_directory "${rd_ser_run}/apps"
: >"${rd_ser_ord}"
(
    env -u GCM_APPS_LOCK -u GCM_APPS_RUN_DIR \
        bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1"
        export GCM_RUN_DIR="$2" GCM_DRY_RUN=0
        ord="$3" rdy="$4"
        source "${repo}/lib/common.sh"
        source "${repo}/lib/apps_lifecycle.sh"
        apps_lock=""
        gcm_apps_lock_path apps_lock
        _hold() {
            printf "app_hold_start\n" >>"${ord}"
            : >"${rdy}"
            sleep 0.4
            printf "app_hold_end\n" >>"${ord}"
        }
        with_flock "${apps_lock}" _hold
    ' _ "${REPO_ROOT}" "${rd_ser_run}" "${rd_ser_ord}" "${rd_ser_rdy}"
) &
p_rd_hold="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${rd_ser_rdy}" ]] && break
    sleep 0.05
done
[[ -e "${rd_ser_rdy}" ]] || die "rd_ser holder did not acquire apps.lock"

env -u GCM_RECONCILE_LOCK -u GCM_APPS_LOCK -u GCM_P2P_SYNC_LOCK \
    -u GCM_APPS_RUN_DIR -u GCM_UNBOUND_CONF \
    bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    export GCM_CONFIG_DIR="$2" GCM_STATE_DIR="$3" GCM_RUN_DIR="$4"
    export GCM_DRY_RUN=0
    ord="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/config.sh"
    source "${repo}/lib/reconciler.sh"
    config_load "${GCM_CONFIG_DIR}"
    _reconcile_delta_sync_wg_p2p() {
        local -n _r="$7"
        _r=0
    }
    _app_reconcile_active() { printf "delta_apps\n" >>"${ord}"; }
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${GCM_CONFIG_DIR}" \
        "${GCM_STATE_DIR}" "" "" 0 "" "" 0 ""
' _ "${REPO_ROOT}" "${rd_cfg}" "${rd_st}" "${rd_ser_run}" "${rd_ser_ord}" \
    >/dev/null 2>&1
wait "${p_rd_hold}"
_assert_eq $'app_hold_start\napp_hold_end\ndelta_apps' "$(<"${rd_ser_ord}")" \
    "apps_lifecycle and reconciler serialize on GCM_RUN_DIR/apps.lock"
printf 'PASS: lock and runtime defaults derive from GCM_RUN_DIR.\n'

printf 'All test_reconcile_lock_contention.sh tests passed.\n'
