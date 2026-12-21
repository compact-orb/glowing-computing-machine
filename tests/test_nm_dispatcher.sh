#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

tmp_dir=""
test_init_sandbox

# 6) NetworkManager dispatcher hook behavior checks.
disp_log="${tmp_dir}/disp_systemctl.log"
disp_script="${REPO_ROOT}/systemd/90-gcm-dispatcher.sh"
(
    systemctl() {
        local IFS=' '
        printf '%s\n' "$*" >>"${TEST_DISP_LOG}"
        case "$1" in
        is-enabled)
            [[ "${TEST_GCM_ENABLED:-0}" == "1" ]]
            return
            ;;
        is-active)
            [[ "${TEST_GCM_ACTIVE:-0}" == "1" ]]
            return
            ;;
        show)
            if [[ -n "${TEST_GCM_STATE:-}" ]]; then
                printf '%s\n' "${TEST_GCM_STATE}"
            elif [[ "${TEST_GCM_ACTIVE:-0}" == "1" ]]; then
                printf 'active\n'
            else
                printf 'inactive\n'
            fi
            return 0
            ;;
        esac
        return 0
    }
    export -f systemctl
    _run_disp() {
        local en="$1" act="$2" iface="$3" action="$4" st="${5:-}"
        TEST_DISP_LOG="${disp_log}" TEST_GCM_ENABLED="${en}" \
            TEST_GCM_ACTIVE="${act}" TEST_GCM_STATE="${st}" \
            bash "${disp_script}" "${iface}" "${action}"
    }

    : >"${disp_log}"
    _run_disp 1 1 ws-inet up
    _run_disp 1 1 wg-p2p up
    _run_disp 1 1 lo up
    _run_disp 1 1 vp_1 up
    _run_disp 1 1 wlan0 pre-up
    _run_disp 0 0 wlan0 up
    _run_disp 1 0 wlan0 down
    _run_disp 1 0 wlan0 up activating
    if grep -Fq "start " "${disp_log}"; then
        die "Dispatcher unexpectedly started unit: $(<"${disp_log}")"
    fi

    : >"${disp_log}"
    _run_disp 1 0 wlan0 up
    grep -Fqx "start --no-block gcm-tunnel.service" "${disp_log}" ||
        die "Expected boot-offline tunnel start, got: $(<"${disp_log}")"

    : >"${disp_log}"
    _run_disp 1 1 eth0 down
    _run_disp 1 1 wlan0 up
    _run_disp 1 1 wlan0 dhcp6-change
    _run_disp 1 1 wlan0 connectivity-change
    n_rec="$(grep -cFx "start --no-block gcm-reconcile.service" "${disp_log}")"
    _assert_eq "1" "${n_rec}" "dispatcher reconcile starts on down"
    n_res="$(grep -cFx "start --no-block gcm-resume.service" "${disp_log}")"
    _assert_eq "3" "${n_res}" "dispatcher resume starts on link changes"
)

printf 'All test_nm_dispatcher.sh tests passed.\n'
