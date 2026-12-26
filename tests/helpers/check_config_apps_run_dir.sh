#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode="${1:?mode required}"
repo="${2:?repo required}"

case "${mode}" in
unique_slot)
    export GCM_APPS_RUN_DIR="${3:?apps_run_d required}"
    cfg_d="${4:?cfg_d required}"
    app_name="${5:?app_name required}"
    slot="${6:?slot required}"
    ports="${7:?ports required}"
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/config.sh
    source "${repo}/lib/config.sh"
    # shellcheck source=../../lib/apps_pf.sh
    source "${repo}/lib/apps_pf.sh"
    app_check_unique_slot "${cfg_d}" "${app_name}" "${slot}" "${ports}"
    ;;
app_up_cleanup)
    run_d="${3:?run_d required}"
    pend_f="${4:?pend_f required}"
    export GCM_APPS_RUN_DIR="${run_d}"
    export GCM_APPS_LOCK="${run_d}/apps.lock"
    # shellcheck source=../../lib/common.sh
    source "${repo}/lib/common.sh"
    # shellcheck source=../../lib/config.sh
    source "${repo}/lib/config.sh"
    # shellcheck source=../../lib/apps_pf.sh
    source "${repo}/lib/apps_pf.sh"
    ip() { return 0; }
    _GCM_APP_UP_CTX['committed']=0
    _GCM_APP_UP_CTX['name']="demo"
    _GCM_APP_UP_CTX['ns']="ns_app_demo"
    _GCM_APP_UP_CTX['slot']="3"
    _GCM_APP_UP_CTX['pending']="${pend_f}"
    _app_up_cleanup
    [[ ! -e "${pend_f}" ]] || exit 21
    [[ -z "${_GCM_APP_UP_CTX[name]}" ]] || exit 22
    [[ -z "${_GCM_APP_UP_CTX[ns]}" ]] || exit 23
    [[ -z "${_GCM_APP_UP_CTX[slot]}" ]] || exit 24
    [[ -z "${_GCM_APP_UP_CTX[pending]}" ]] || exit 25
    [[ "${_GCM_APP_UP_CTX[committed]}" == "0" ]] || exit 26
    # Second invocation must be a clean no-op.
    _app_up_cleanup
    [[ -z "${_GCM_APP_UP_CTX[name]}" ]] || exit 27
    ;;
*)
    printf 'Unknown check_config_apps_run_dir mode: %s\n' "${mode}" >&2
    exit 2
    ;;
esac
