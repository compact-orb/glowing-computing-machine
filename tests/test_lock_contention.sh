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
ws_pid=""
ctrl_port_file="${tmp_dir}/ctrl.port"
ctrl_pid=""

_stop_servers() {
    if [[ -n "${ws_pid}" ]]; then
        kill "${ws_pid}" 2>/dev/null || true
        wait "${ws_pid}" 2>/dev/null || true
    fi
    if [[ -n "${ctrl_pid}" ]]; then
        kill "${ctrl_pid}" 2>/dev/null || true
        wait "${ctrl_pid}" 2>/dev/null || true
    fi
}
gcm_push_trap "_stop_servers"

python3 "${REPO_ROOT}/tests/mock_windscribe_api.py" \
    --port-file "${ws_port_file}" &
ws_pid="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${ws_port_file}" ]] && break
    sleep 0.1
done
[[ -s "${ws_port_file}" ]] || die "Mock Windscribe API failed to start"
WS_PORT_NUM="$(<"${ws_port_file}")"
export WS_API_BASE="http://127.0.0.1:${WS_PORT_NUM}"
export WS_RETRY_SLEEP_SEC=0
export GCM_FORCE_STDIN=1

_mode_of() {
    stat --format='%a' "$1"
}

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

# 2. p2p_register_device does NOT hold state.lock during HTTPS /v1/register.
cat >"${tmp_dir}/slow_ctrl.py" <<'PY'
import http.server
import json
import sys
import time
from pathlib import Path

PORT_FILE = Path(sys.argv[1])
INFLIGHT_FILE = Path(sys.argv[2])


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        INFLIGHT_FILE.write_text("1", encoding="utf-8")
        time.sleep(0.6)
        resp = {
            "schema_version": 1,
            "device_id": body["device_id"],
            "assigned_ip": "198.19.240.2",
            "bearer_token": "devtok-lock-test",
            "revision": 1,
            "peers": [{
                "device_id": body["device_id"],
                "wg_p2p_pubkey": body["wg_p2p_pubkey"],
                "assigned_ip": "198.19.240.2",
                "endpoint_ip": None,
                "endpoint_port": None,
            }],
        }
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", "req-slow")
        self.end_headers()
        self.wfile.write(raw)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
PORT_FILE.write_text(str(srv.server_address[1]), encoding="utf-8")
srv.serve_forever()
PY

inflight_f="${tmp_dir}/reg.inflight"
python3 "${tmp_dir}/slow_ctrl.py" "${ctrl_port_file}" "${inflight_f}" &
ctrl_pid="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -s "${ctrl_port_file}" ]] && break
    sleep 0.1
done
[[ -s "${ctrl_port_file}" ]] || die "Slow control server failed to start"
CTRL_URL="http://127.0.0.1:$(<"${ctrl_port_file}")"

p2p_cfg="${tmp_dir}/p2p_cfg"
p2p_st="${tmp_dir}/p2p_st"
create_directory "${p2p_cfg}" "${p2p_st}"
printf 'P2P_SUBNET=198.19.240.0/24\nWS_P2P_ENABLED=0\n' >"${p2p_cfg}/config.env"
printf 'boot-sec\n' >"${p2p_cfg}/bootstrap.secret"
printf 'ctrl-sec\n' >"${p2p_cfg}/control.secret"
set_permissions 0600 "${p2p_cfg}/bootstrap.secret" "${p2p_cfg}/control.secret"

(
    gcm_init_traps
    export GCM_P2P_REQUIRE_INET=0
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

flock --nonblock "${p2p_st}/state.lock" true ||
    die "state.lock was held during /v1/register HTTPS call"
wait "${reg_pid}"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/p2p.token")" "p2p.token mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.key")" "wg_p2p.key mode"
_assert_eq "600" "$(_mode_of "${p2p_cfg}/wg_p2p.pub")" "wg_p2p.pub mode"
printf 'PASS: p2p_register_device keeps state.lock free during HTTPS call.\n'

# Helper harness for running _app_up unprivileged with mocked netns/wg/nft.
_run_mocked_app_up() {
    local cfg_d="$1" st_d="$2" run_d="$3" lock_f="$4" app_name="$5"
    local hs_sleep="$6" hs_log="$7" hs_entered="$8" cleanup_log="$9"
    local -a _exec=()
    [[ "${BASHPID}" != "$$" ]] && _exec=(exec)
    "${_exec[@]}" bash -c '
        set -euo pipefail
        IFS=$'\''\n\t'\''
        repo="$1" cfg_d="$2" st_d="$3" run_d="$4" lock_f="$5" app_n="$6"
        hs_sleep="$7" hs_log="$8" hs_entered="$9" cleanup_log="${10}"
        netns_root="${run_d}/fake_netns"
        etc_netns="${run_d}/fake_etc_netns"

        export GCM_CONFIG_DIR="${cfg_d}"
        export GCM_STATE_DIR="${st_d}"
        export GCM_APPS_RUN_DIR="${run_d}"
        export GCM_APPS_LOCK="${lock_f}"
        export GCM_DRY_RUN=0

        source "${repo}/lib/common.sh"
        source "${repo}/lib/config.sh"
        source "${repo}/lib/windscribe_api.sh"
        source "${repo}/lib/netns_wg.sh"
        source "${repo}/lib/apps_pf.sh"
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
        ip() {
            local IFS=" "
            if [[ -n "${cleanup_log}" && "$1" == "link" &&
                "$2" == "del" ]]; then
                printf "ip %s\n" "$*" >>"${cleanup_log}"
            elif [[ -n "${cleanup_log}" && "$1" == "netns" &&
                "$2" == "del" ]]; then
                printf "ip %s\n" "$*" >>"${cleanup_log}"
            fi
            return 0
        }
        nsenter() { return 1; }
        sysctl() { return 0; }
        nft() { return 0; }
        _ns_ip() { return 0; }
        _apply_outer_wg_link() { return 0; }
        _app_apply_ns_nft() { return 0; }
        _app_sync_root_nft() { return 0; }
        wg_compute_outer_mtu() { printf "1420\n"; }
        wg_wait_handshake() {
            local ns="$3"
            local t_start t_end
            t_start="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ -n "${hs_entered}" ]]; then
                printf "%s\n" "${ns}" >"${hs_entered}"
            fi
            sleep "${hs_sleep}" &
            wait "$!"
            t_end="$(
                python3 -c "import time; print(int(time.monotonic()*1000))"
            )"
            if [[ -n "${hs_log}" ]]; then
                printf "%s %s %s\n" "${ns}" "${t_start}" "${t_end}" \
                    >>"${hs_log}"
            fi
            return 0
        }

        _app_up "${app_n}"
    ' _ "${REPO_ROOT}" "${cfg_d}" "${st_d}" "${run_d}" "${lock_f}" \
        "${app_name}" "${hs_sleep}" "${hs_log}" "${hs_entered}" "${cleanup_log}"
}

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
    copy_file "${login_cfg}/auth.env" "${cfg_d}/apps.d/${app_name}/auth.env"
    copy_file "${login_cfg}/wg_inet.key" \
        "${cfg_d}/apps.d/${app_name}/wg_inet.key"
    copy_file "${login_cfg}/wg_inet.pub" \
        "${cfg_d}/apps.d/${app_name}/wg_inet.pub"
}

# 3. Two concurrent _app_up invocations overlap wg_wait_handshake waits.
app_cfg="${tmp_dir}/app_cfg"
app_st="${tmp_dir}/app_st"
app_run="${tmp_dir}/app_run"
app_lock="${tmp_dir}/apps_parallel.lock"
hs_log="${tmp_dir}/hs.log"
hs_ent1="${tmp_dir}/hs1.entered"
create_directory "${app_cfg}" "${app_st}" "${app_run}"

_setup_app_env "${app_cfg}" "app1" 1 "8081"
_setup_app_env "${app_cfg}" "app2" 2 "8082"

t_par_start="$(_now_ms)"
_run_mocked_app_up "${app_cfg}" "${app_st}" "${app_run}" "${app_lock}" \
    "app1" "1.5" "${hs_log}" "${hs_ent1}" "" >/dev/null 2>&1 &
p1="$!"
_run_mocked_app_up "${app_cfg}" "${app_st}" "${app_run}" "${app_lock}" \
    "app2" "1.5" "${hs_log}" "" "" >/dev/null 2>&1 &
p2="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${hs_ent1}" ]] && break
    sleep 0.05
done
[[ -e "${hs_ent1}" ]] || die "app1 did not enter wg_wait_handshake"

# Verify GCM_APPS_LOCK is free while apps wait in wg_wait_handshake.
flock --nonblock "${app_lock}" true ||
    die "GCM_APPS_LOCK was held during wg_wait_handshake"

wait "${p1}"
wait "${p2}"
t_par_end="$(_now_ms)"
par_elapsed_ms=$((t_par_end - t_par_start))

# Two 1.5s waits in parallel must finish well under 2.8s (serial would be >=3s).
((par_elapsed_ms < 2800)) ||
    die "Concurrent _app_up serialized (${par_elapsed_ms}ms >= 2800ms)"
[[ -r "${app_run}/app1.json" && -r "${app_run}/app2.json" ]] ||
    die "Expected both app1.json and app2.json after commit"
[[ ! -e "${app_run}/app1.pending" && ! -e "${app_run}/app2.pending" ]] ||
    die "Pending markers should be removed after commit"
_assert_eq "644" "$(_mode_of "${app_run}/app1.json")" "app1.json mode"
printf 'PASS: concurrent _app_up overlapped handshakes (%dms for 2x1500ms).\n' \
    "${par_elapsed_ms}"

# 4. Concurrent collision on APP_SLOT and APP_LOCAL_PORTS via pending marker.
col_run="${tmp_dir}/col_run"
col_lock="${tmp_dir}/col.lock"
col_cfg1="${tmp_dir}/col_cfg1"
col_cfg2="${tmp_dir}/col_cfg2"
col_cfg3="${tmp_dir}/col_cfg3"
col_ent="${tmp_dir}/col1.entered"
create_directory "${col_run}" "${col_cfg1}" "${col_cfg2}" "${col_cfg3}"

_setup_app_env "${col_cfg1}" "alpha" 5 "9001"
_setup_app_env "${col_cfg2}" "beta" 5 "9002"
_setup_app_env "${col_cfg3}" "gamma" 6 "9001"

_run_mocked_app_up "${col_cfg1}" "${app_st}" "${col_run}" "${col_lock}" \
    "alpha" "1.0" "" "${col_ent}" "" >/dev/null 2>&1 &
p_alpha="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${col_ent}" ]] && break
    sleep 0.05
done
[[ -e "${col_run}/alpha.pending" ]] ||
    die "Expected alpha.pending while alpha is waiting for handshake"

if _run_mocked_app_up "${col_cfg2}" "${app_st}" "${col_run}" "${col_lock}" \
    "beta" "0.1" "" "" "" >/dev/null 2>&1; then
    die "Expected duplicate APP_SLOT=5 to fail against alpha.pending"
fi
if _run_mocked_app_up "${col_cfg3}" "${app_st}" "${col_run}" "${col_lock}" \
    "gamma" "0.1" "" "" "" >/dev/null 2>&1; then
    die "Expected duplicate APP_LOCAL_PORTS=9001 to fail against alpha.pending"
fi

wait "${p_alpha}"
[[ -r "${col_run}/alpha.json" && ! -e "${col_run}/alpha.pending" ]] ||
    die "alpha should commit cleanly after colliding starts fail"
printf 'PASS: pending reservation rejects duplicate APP_SLOT and ports.\n'

# 5. Interrupting _app_up during wg_wait_handshake cleans up pending + netns.
sig_run="${tmp_dir}/sig_run"
sig_lock="${tmp_dir}/sig.lock"
sig_cfg="${tmp_dir}/sig_cfg"
sig_ent="${tmp_dir}/sig.entered"
sig_log="${tmp_dir}/sig.cleanup"
create_directory "${sig_run}" "${sig_cfg}"
_setup_app_env "${sig_cfg}" "delta" 7 "9007"

_run_mocked_app_up "${sig_cfg}" "${app_st}" "${sig_run}" "${sig_lock}" \
    "delta" "10" "" "${sig_ent}" "${sig_log}" >/dev/null 2>&1 &
p_delta="$!"

for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${sig_ent}" ]] && break
    sleep 0.05
done
[[ -e "${sig_run}/delta.pending" ]] ||
    die "Expected delta.pending before SIGTERM"

kill -TERM "${p_delta}"
rc_delta=0
wait "${p_delta}" || rc_delta=$?
((rc_delta != 0)) || die "Expected SIGTERM to exit non-zero"

[[ ! -e "${sig_run}/delta.pending" ]] ||
    die "delta.pending was not cleaned up on SIGTERM"
[[ ! -e "${sig_run}/delta.json" ]] ||
    die "delta.json should not exist after interrupted startup"
grep -q "ip link del vp_7" "${sig_log}" ||
    die "Expected vp_7 cleanup on SIGTERM"
grep -q "ip netns del ns_app_delta" "${sig_log}" ||
    die "Expected ns_app_delta cleanup on SIGTERM"

# Retry after interruption must succeed cleanly.
_run_mocked_app_up "${sig_cfg}" "${app_st}" "${sig_run}" "${sig_lock}" \
    "delta" "0.1" "" "" "" >/dev/null 2>&1
[[ -r "${sig_run}/delta.json" && ! -e "${sig_run}/delta.pending" ]] ||
    die "Retry after interrupted _app_up should succeed cleanly"
printf 'PASS: SIGTERM during handshake cleans up and retry succeeds.\n'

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

# 16. _app_restart_batch reaps immediate-exit, mixed-failure, and SIGKILLed
#     workers without wait -n errors at concurrency caps 4 and 2.
rb_err="${tmp_dir}/reap_batch.err"
for rb_cap in 4 2; do
    for ((rb_i = 0; rb_i < 10; rb_i++)); do
        : >"${rb_err}"
        bash -c '
            set -euo pipefail
            IFS=$'\''\n\t'\''
            repo="$1"
            cap="$2"
            source "${repo}/lib/common.sh"
            source "${repo}/lib/apps_ops.sh"
            _app_restart_one() {
                case "$1" in
                fail7) return 7 ;;
                fail9) return 9 ;;
                killme) kill -KILL "${BASHPID}" ;;
                *) return 0 ;;
                esac
            }
            GCM_APP_RESTART_CONCURRENCY="${cap}" \
                _app_restart_batch fail7 ok1 fail9 ok2 killme ok3
            ((${#_GCM_APP_RESTART_PIDS[@]} == 0)) || exit 91
        ' _ "${REPO_ROOT}" "${rb_cap}" >/dev/null 2>"${rb_err}"
        grep -q "Failed to restart app 'fail7' (rc=7)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing fail7 rc=7 warning"
        grep -q "Failed to restart app 'fail9' (rc=9)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing fail9 rc=9 warning"
        grep -q "Failed to restart app 'killme' (rc=137)." "${rb_err}" ||
            die "cap=${rb_cap} iter=${rb_i}: missing killme rc=137 warning"
        if grep -q "Failed to restart app 'ok" "${rb_err}"; then
            die "cap=${rb_cap} iter=${rb_i}: unexpected ok worker warn"
        fi
    done
done
printf 'PASS: _app_restart_batch reaps mixed/immediate/SIGKILL workers.\n'

# 17. SIGTERM during active _app_restart_batch terminates all workers.
rt_pids_f="${tmp_dir}/reap_term.pids"
: >"${rt_pids_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    pids_f="$2"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/apps_ops.sh"
    gcm_init_traps
    _app_restart_one() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        exec sleep 30
    }
    GCM_APP_RESTART_CONCURRENCY=3 \
        _app_restart_batch term1 term2 term3 term4
' _ "${REPO_ROOT}" "${rt_pids_f}" >/dev/null 2>&1 &
p_rt="$!"

for ((_i = 0; _i < 60; _i++)); do
    (($(wc -l <"${rt_pids_f}") >= 3)) && break
    sleep 0.05
done
_assert_eq "3" "$(wc -l <"${rt_pids_f}")" \
    "3 concurrent workers started before SIGTERM"

kill -TERM "${p_rt}"
rt_rc=0
wait "${p_rt}" || rt_rc=$?
((rt_rc != 0)) || die "Expected non-zero exit after SIGTERM"

while IFS= read -r rt_wpid; do
    [[ -n "${rt_wpid}" ]] || continue
    for ((_i = 0; _i < 40; _i++)); do
        kill -0 "${rt_wpid}" 2>/dev/null || break
        sleep 0.05
    done
    if kill -0 "${rt_wpid}" 2>/dev/null; then
        kill -KILL "${rt_wpid}" 2>/dev/null || true
        die "Worker PID ${rt_wpid} survived _app_restart_batch SIGTERM"
    fi
done <"${rt_pids_f}"
printf 'PASS: SIGTERM during _app_restart_batch terminates all workers.\n'

# 18. with_flock --nonblock skips busy locks with --busy-msg, creates missing
#     parent directories, and disarms traps safely in subshells without
#     gcm_init_traps.
nb_lock="${tmp_dir}/nb.lock"
nb_ready="${tmp_dir}/nb.ready"
nb_ran="${tmp_dir}/nb.ran"
nb_out="${tmp_dir}/nb.out"
(
    exec {fd}>"${nb_lock}"
    flock "${fd}"
    : >"${nb_ready}"
    sleep 1
) &
p_nb_hold="$!"
for ((_i = 0; _i < 50; _i++)); do
    [[ -e "${nb_ready}" ]] && break
    sleep 0.05
done
[[ -e "${nb_ready}" ]] || die "nb lock holder did not acquire lock"

with_flock --busy-msg "nb lock busy; skipping" --nonblock \
    "${nb_lock}" touch "${nb_ran}" >"${nb_out}" 2>&1
[[ ! -e "${nb_ran}" ]] || die "with_flock --nonblock ran command while busy"
grep -q "nb lock busy; skipping" "${nb_out}" ||
    die "with_flock --nonblock did not log --busy-msg"
kill "${p_nb_hold}" 2>/dev/null || true
wait "${p_nb_hold}" 2>/dev/null || true

nb_sub_lock="${tmp_dir}/missing_dir/sub.lock"
nb_sub_ran="${tmp_dir}/nb_sub.ran"
nb_sub_err="${tmp_dir}/nb_sub.err"
(
    export GCM_STRICT_TRAPS=1
    with_flock --nonblock "${nb_sub_lock}" touch "${nb_sub_ran}"
    [[ -z "${_GCM_HELD_LOCKS[${nb_sub_lock}]:-}" ]] ||
        die "_GCM_HELD_LOCKS not cleared after with_flock --nonblock"
) 2>"${nb_sub_err}"
[[ -e "${nb_sub_ran}" ]] || die "with_flock --nonblock did not run when free"
[[ -d "${tmp_dir}/missing_dir" ]] ||
    die "with_flock did not create missing lock parent directory"
[[ ! -s "${nb_sub_err}" ]] ||
    die "Unexpected stderr without gcm_init_traps: $(<"${nb_sub_err}")"
flock --nonblock "${nb_sub_lock}" true ||
    die "nb_sub_lock remained locked after with_flock --nonblock"
printf 'PASS: with_flock --nonblock skips busy, creates dirs, subshell-safe.\n'

# 19. with_flock preserves set -e inside guarded commands and cleans up
#     _GCM_HELD_LOCKS and lock FD via trap on set -e abort.
ab_lock="${tmp_dir}/abort.lock"
ab_clean="${tmp_dir}/abort.clean"
ab_unreach="${tmp_dir}/abort.unreach"
ab_rc=0
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    lock_f="$2"
    clean_f="$3"
    unreach_f="$4"
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _check_outer() {
        if [[ -z "${_GCM_HELD_LOCKS[${lock_f}]:-}" ]] &&
            flock --nonblock "${lock_f}" true; then
            printf "cleaned\n" >"${clean_f}"
        fi
    }
    _fail_inside() {
        false
        printf "unreachable\n" >"${unreach_f}"
    }
    gcm_push_trap "_check_outer"
    with_flock "${lock_f}" _fail_inside
' _ "${REPO_ROOT}" "${ab_lock}" "${ab_clean}" "${ab_unreach}" &
wait "$!" || ab_rc=$?
((ab_rc != 0)) ||
    die "Expected non-zero exit on set -e abort inside with_flock"
[[ ! -e "${ab_unreach}" ]] ||
    die "set -e was disabled inside with_flock guarded command"
_assert_eq "cleaned" "$(<"${ab_clean}")" \
    "with_flock trap unset _GCM_HELD_LOCKS and unlocked FD on set -e abort"
printf 'PASS: with_flock preserves set -e and releases lock on abort.\n'

# 20. gcm_cleanup_tmp removes temp path before disarming trap and handles
#     empty arguments safely.
ct_order="${tmp_dir}/ct.order"
ct_dir_f="${tmp_dir}/ct.dir"
ct_err="${tmp_dir}/ct.err"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    order_f="$2"
    dir_f="$3"
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf "remove\n" >>"${order_f}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf "disarm\n" >>"${order_f}"
        _real_gcm_disarm_trap "$@"
    }

    d="" h=""
    gcm_mktemp_dir d h
    printf "%s\n" "${d}" >"${dir_f}"
    gcm_cleanup_tmp "${d}" "${h}"
    gcm_cleanup_tmp "" ""
' _ "${REPO_ROOT}" "${ct_order}" "${ct_dir_f}" 2>"${ct_err}"
ct_created="$(<"${ct_dir_f}")"
[[ ! -e "${ct_created}" ]] || die "gcm_cleanup_tmp did not remove temp dir"
_assert_eq $'remove\ndisarm' "$(<"${ct_order}")" \
    "gcm_cleanup_tmp removes path before disarming trap"
[[ ! -s "${ct_err}" ]] ||
    die "Unexpected stderr from gcm_cleanup_tmp: $(<"${ct_err}")"
printf 'PASS: gcm_cleanup_tmp removes temp path before disarming trap.\n'

# 21. write_file_atomic error path removes temp file before disarming trap
#     and leaves no leaked temp files.
wf_dir="${tmp_dir}/wf_err"
wf_dest="${wf_dir}/target.conf"
wf_order="${tmp_dir}/wf.order"
wf_err="${tmp_dir}/wf.err"
create_directory "${wf_dir}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    dest="$2"
    order_f="$3"
    export GCM_STRICT_TRAPS=1
    source "${repo}/lib/common.sh"
    gcm_init_traps

    _orig_fr="$(declare -f force_remove)"
    _orig_dt="$(declare -f gcm_disarm_trap)"
    eval "${_orig_fr/force_remove/_real_force_remove}"
    eval "${_orig_dt/gcm_disarm_trap/_real_gcm_disarm_trap}"
    force_remove() {
        printf "remove\n" >>"${order_f}"
        _real_force_remove "$@"
    }
    gcm_disarm_trap() {
        printf "disarm\n" >>"${order_f}"
        _real_gcm_disarm_trap "$@"
    }
    set_permissions() { return 1; }

    if write_file_atomic "${dest}" "0600" "payload"; then
        exit 1
    fi
' _ "${REPO_ROOT}" "${wf_dest}" "${wf_order}" 2>"${wf_err}"
[[ ! -e "${wf_dest}" ]] || die "write_file_atomic created dest on error"
if compgen -G "${wf_dest}.tmp.*" >/dev/null; then
    die "write_file_atomic leaked temp file on error"
fi
_assert_eq $'remove\ndisarm' "$(<"${wf_order}")" \
    "write_file_atomic removes temp file before disarming trap on error"
[[ ! -s "${wf_err}" ]] ||
    die "Unexpected stderr from write_file_atomic error: $(<"${wf_err}")"
printf 'PASS: write_file_atomic cleans up temp file before disarming trap.\n'

# 22. SIGTERM during ws_prefetch_tunnel_api with p2p_init_pid under with_flock
#     and gcm_mktemp_dir terminates all 6 workers and releases both locks.
pf_rec_lock="${tmp_dir}/pf_reconcile.lock"
pf_state="${tmp_dir}/pf_state"
pf_pids_f="${tmp_dir}/pf_workers.pids"
pf_tmp_f="${tmp_dir}/pf_tmp.path"
create_directory "${pf_state}"
: >"${pf_pids_f}"
: >"${pf_tmp_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    rec_lock="$2"
    st_dir="$3"
    pids_f="$4"
    tmp_f="$5"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_awg.sh"
    gcm_init_traps

    ws_http_call() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        sleep 30
    }

    _run_prefetch() {
        local run_tmp="" p2p_pid=""
        local pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        gcm_mktemp_dir run_tmp
        printf "%s\n" "${run_tmp}" >"${tmp_f}"
        (
            gcm_init_traps
            ws_wg_init "valid-sess-hash" "${pub}" "dev-p2p" 0 \
                "${run_tmp}/init_p2p.json" "gcm p2p login"
        ) &
        p2p_pid=$!
        ws_prefetch_tunnel_api "valid-sess-hash" "${run_tmp}/inv" "${pub}" \
            "dev-inet" "${run_tmp}/init_inet.json" "${st_dir}" \
            "${run_tmp}/awg_pre.json" "${run_tmp}/awg_meta.txt" "${p2p_pid}"
    }

    with_flock "${rec_lock}" _run_prefetch
' _ "${REPO_ROOT}" "${pf_rec_lock}" "${pf_state}" "${pf_pids_f}" \
    "${pf_tmp_f}" >/dev/null 2>&1 &
p_pf="$!"

for ((_i = 0; _i < 100; _i++)); do
    (($(wc -l <"${pf_pids_f}") >= 6)) && break
    sleep 0.05
done
_assert_eq "6" "$(wc -l <"${pf_pids_f}")" \
    "all 6 prefetch workers started before SIGTERM"
if flock --nonblock "${pf_state}/awg_presets.lock" true; then
    die "Expected awg_presets.lock to be held before SIGTERM"
fi

kill -TERM "${p_pf}"
pf_rc=0
wait "${p_pf}" || pf_rc=$?
((pf_rc != 0)) || die "Expected non-zero exit after prefetch SIGTERM"

while IFS= read -r pf_wpid; do
    [[ -n "${pf_wpid}" ]] || continue
    if kill -0 "${pf_wpid}" 2>/dev/null; then
        kill -KILL "${pf_wpid}" 2>/dev/null || true
        die "Prefetch worker PID ${pf_wpid} survived SIGTERM"
    fi
done <"${pf_pids_f}"
flock --nonblock "${pf_rec_lock}" true ||
    die "reconcile.lock remained locked after prefetch SIGTERM"
flock --nonblock "${pf_state}/awg_presets.lock" true ||
    die "awg_presets.lock remained locked after prefetch SIGTERM"
pf_run_tmp="$(<"${pf_tmp_f}")"
[[ -n "${pf_run_tmp}" && ! -e "${pf_run_tmp}" ]] ||
    die "Prefetch tmp_dir '${pf_run_tmp}' was not removed on SIGTERM"
printf 'PASS: SIGTERM during ws_prefetch_tunnel_api cleans all 6 workers.\n'

# 23. SIGTERM during direct _ws_fetch_inventory terminates all 3 workers.
inv_pids_f="${tmp_dir}/inv_workers.pids"
inv_tmp_f="${tmp_dir}/inv_tmp.path"
: >"${inv_pids_f}"
: >"${inv_tmp_f}"
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    pids_f="$2"
    tmp_f="$3"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/ws_inventory.sh"
    gcm_init_traps

    ws_http_call() {
        printf "%s\n" "${BASHPID}" >>"${pids_f}"
        sleep 30
    }

    run_tmp=""
    gcm_mktemp_dir run_tmp
    printf "%s\n" "${run_tmp}" >"${tmp_f}"
    _ws_fetch_inventory "valid-sess-hash" "${run_tmp}/pmap.json" \
        "${run_tmp}/locs.json" "${run_tmp}/srvs.json"
' _ "${REPO_ROOT}" "${inv_pids_f}" "${inv_tmp_f}" >/dev/null 2>&1 &
p_inv="$!"

for ((_i = 0; _i < 100; _i++)); do
    (($(wc -l <"${inv_pids_f}") >= 3)) && break
    sleep 0.05
done
_assert_eq "3" "$(wc -l <"${inv_pids_f}")" \
    "all 3 _ws_fetch_inventory workers started before SIGTERM"

kill -TERM "${p_inv}"
inv_rc=0
wait "${p_inv}" || inv_rc=$?
((inv_rc != 0)) ||
    die "Expected non-zero exit after _ws_fetch_inventory SIGTERM"

while IFS= read -r inv_wpid; do
    [[ -n "${inv_wpid}" ]] || continue
    if kill -0 "${inv_wpid}" 2>/dev/null; then
        kill -KILL "${inv_wpid}" 2>/dev/null || true
        die "Inventory worker PID ${inv_wpid} survived SIGTERM"
    fi
done <"${inv_pids_f}"
inv_run_tmp="$(<"${inv_tmp_f}")"
[[ -n "${inv_run_tmp}" && ! -e "${inv_run_tmp}" ]] ||
    die "Inventory tmp_dir '${inv_run_tmp}' was not removed on SIGTERM"
printf 'PASS: SIGTERM during _ws_fetch_inventory terminates all 3 workers.\n'

# 24. Early error in _reconcile_init_impl after spawning p2p_init_pid cleans
#     up p2p_init_pid before releasing reconcile.lock.
ri_cfg="${tmp_dir}/ri_cfg"
ri_state="${tmp_dir}/ri_state"
ri_lock="${tmp_dir}/ri_reconcile.lock"
ri_pid_f="${tmp_dir}/ri_p2p.pid"
create_directory "${ri_cfg}/p2p" "${ri_state}"
cat >"${ri_cfg}/config.env" <<'EOF'
WS_INET_ENABLED=1
WS_P2P_ENABLED=1
WS_PROTOCOL=wireguard
EOF
cat >"${ri_cfg}/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-inet-hash
DEVICE_ID_INET=dev-inet
WS_IS_PREMIUM=1
EOF
cat >"${ri_cfg}/p2p/auth.env" <<'EOF'
SESSION_AUTH_HASH=valid-p2p-hash
DEVICE_ID_INET=dev-p2p
WS_IS_PREMIUM=1
EOF
printf 'dummy-key\n' >"${ri_cfg}/wg_inet.key"
printf 'dummy-p2p-key\n' >"${ri_cfg}/p2p/wg_inet.key"
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' \
    >"${ri_cfg}/p2p/wg_inet.pub"
: >"${ri_pid_f}"

ri_rc=0
bash -c '
    set -euo pipefail
    IFS=$'\''\n\t'\''
    repo="$1"
    cfg_dir="$2"
    state_dir="$3"
    rec_lock="$4"
    pid_f="$5"
    export GCM_CONFIG_DIR="${cfg_dir}"
    export GCM_STATE_DIR="${state_dir}"
    export GCM_RECONCILE_LOCK="${rec_lock}"
    source "${repo}/lib/common.sh"
    source "${repo}/lib/reconciler.sh"
    gcm_init_traps

    dns_require_resolved() { return 0; }
    _api_host_and_port() { printf "api.windscribe.com|443\n"; }
    _recover_begin() { return 0; }
    ws_wg_init() {
        printf "%s\n" "${BASHPID}" >"${pid_f}"
        sleep 30
    }
    _reconcile_provision_ws_inet() {
        local _k
        for ((_k = 0; _k < 100; _k++)); do
            [[ -s "${pid_f}" ]] && break
            sleep 0.05
        done
        die "simulated pre-prefetch failure"
    }

    with_flock "${rec_lock}" _reconcile_init_impl
' _ "${REPO_ROOT}" "${ri_cfg}" "${ri_state}" "${ri_lock}" "${ri_pid_f}" \
    >/dev/null 2>&1 &
wait "$!" || ri_rc=$?
((ri_rc != 0)) || die "Expected non-zero exit on _reconcile_init_impl error"
ri_p2p_pid="$(<"${ri_pid_f}")"
[[ "${ri_p2p_pid}" =~ ^[0-9]+$ ]] ||
    die "p2p_init_pid worker did not record PID before early error"
if kill -0 "${ri_p2p_pid}" 2>/dev/null; then
    kill -KILL "${ri_p2p_pid}" 2>/dev/null || true
    die "p2p_init_pid ${ri_p2p_pid} survived early _reconcile_init_impl error"
fi
flock --nonblock "${ri_lock}" true ||
    die "reconcile.lock remained locked after _reconcile_init_impl error"
printf 'PASS: early error in _reconcile_init_impl terminates p2p_init_pid.\n'

printf 'All test_lock_contention.sh tests passed.\n'
