#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

gcm_init_traps

missing_tools=()
for cmd in curl flock jq openssl python3; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        missing_tools+=("${cmd}")
    fi
done
if ((${#missing_tools[@]} > 0)); then
    printf 'SKIP: test_lock_contention.sh requires: %s\n' \
        "${missing_tools[*]}" >&2
    exit 77
fi

tmp_dir=""
gcm_mktemp_dir tmp_dir

# Provide deterministic wg stub when wireguard-tools is not installed.
if ! command -v wg >/dev/null 2>&1; then
    fake_wg="${tmp_dir}/fake_bin"
    create_directory "${fake_wg}"
    cat >"${fake_wg}/wg" <<'SH'
#!/usr/bin/env bash
if [[ "$1" == "genkey" || "$1" == "pubkey" ]]; then
    openssl rand -base64 32
fi
SH
    set_permissions 0755 "${fake_wg}/wg"
    export PATH="${fake_wg}:${PATH}"
fi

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

_now_ms() {
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

_assert_eq() {
    local expected="$1" actual="$2" label="$3"
    if [[ "${expected}" != "${actual}" ]]; then
        printf 'FAIL [%s]: expected=%s actual=%s\n' \
            "${label}" "${expected}" "${actual}" >&2
        exit 1
    fi
}

_mode_of() {
    stat --format='%a' "$1"
}

# 1. Login (gcm login / gcm p2p login / gcm app login) does NOT hold
#    GCM_RECONCILE_LOCK, state.lock, or GCM_APPS_LOCK across TTY prompts.
login_cfg="${tmp_dir}/login_cfg"
login_st="${tmp_dir}/login_st"
rec_lock="${tmp_dir}/reconcile.lock"
st_lock="${login_st}/state.lock"
apps_lock="${tmp_dir}/apps.lock"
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

# 7. Three stale apps simulating 0.30s restarts run in parallel (< 600ms)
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
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.30" "" "${tim_log}" 4 \
    "${tim_ms_f}" >/dev/null 2>&1
tim_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "3 stale apps restarted"
((tim_ms < 600)) ||
    die "Three 0.30s stale restarts took ${tim_ms}ms (>= 600ms)"

: >"${tim_log}"
_run_mocked_delta_reconcile "${tim_cfg}" "${tim_st}" "${tim_run}" \
    "${tim_l}" "${tim_app_l}" "fast_mock" "0.30" "" "${tim_log}" 2 \
    "${tim_ms_f}" >/dev/null 2>&1
bnd_ms="$(<"${tim_ms_f}")"
_assert_eq "3" "$(wc -l <"${tim_log}")" "bounded concurrency restarted 3 apps"
((bnd_ms >= 550)) ||
    die "Expected concurrency=2 to take >=550ms for 3x0.30s, got ${bnd_ms}ms"
printf 'PASS: 3 stale restarts overlapped (%dms < 600ms; cap=2: %dms).\n' \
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

printf 'All test_lock_contention.sh tests passed.\n'
