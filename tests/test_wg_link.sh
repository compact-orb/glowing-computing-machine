#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq

tmp_dir=""
test_init_sandbox

# shellcheck source=../lib/config.sh
source "${REPO_ROOT}/lib/config.sh"

stage_dir="${tmp_dir}/wg_link"
create_directory "${stage_dir}"

# 14. Standalone domain module sourcing and shared AWG bounds validation.
bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_cidr.sh"
    declare -F derive_hashed_ip >/dev/null
    ! declare -F ws_http_call >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
' _ "${REPO_ROOT}"

bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_inventory.sh"
    declare -F ws_select_node >/dev/null
    declare -F ws_list_locations >/dev/null
    declare -F ws_http_call >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
    ! declare -F ws_login_interactive >/dev/null
' _ "${REPO_ROOT}"

bash -c '
    set -euo pipefail
    source "$1/lib/common.sh"
    source "$1/lib/ws_auth.sh"
    declare -F ws_login_interactive >/dev/null
    declare -F ws_logout_session >/dev/null
    ! declare -F ws_select_node >/dev/null
    ! declare -F ws_resolve_awg_preset >/dev/null
' _ "${REPO_ROOT}"

config_validate_awg_params 0 "WS_AWG_" "" "" "" "" "" "" "" ""
config_validate_awg_params 1 "AWG " 4 40 70 "<t>" "" "" "" "<c>"
if (config_validate_awg_params 1 "AWG " "" 40 70) 2>/dev/null; then
    die "config_validate_awg_params should require Jc when require_j=1"
fi
if (config_validate_awg_params 0 "WS_AWG_" 129 "" "") 2>/dev/null; then
    die "config_validate_awg_params should reject Jc > 128"
fi
if (config_validate_awg_params 0 "WS_AWG_" 4 80 40) 2>/dev/null; then
    die "config_validate_awg_params should reject Jmin > Jmax"
fi
if (config_validate_awg_params 0 "WS_AWG_" 4 40 70 $'bad\nline') \
    2>/dev/null; then
    die "config_validate_awg_params should reject non-printable I1"
fi

# _awg_load_and_validate_params: pre-mktemp validation in isolation
(
    gcm_init_traps
    # shellcheck source=../lib/wg_link.sh
    source "${REPO_ROOT}/lib/wg_link.sh"
    st_priv="${stage_dir}/priv.key"
    st_psk="${stage_dir}/psk.key"
    st_awg_json="${stage_dir}/awg_ok.json"
    printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n' >"${st_priv}"
    printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n' >"${st_psk}"
    printf '{"jc":4,"jmin":40,"jmax":70,"h1":"100-200","i1":"<t>"}\n' \
        >"${st_awg_json}"

    got_priv="" got_psk=""
    declare -A got_awg=()
    _awg_load_and_validate_params "ws-inet" "${st_priv}" "${st_psk}" \
        "${st_awg_json}" got_priv got_psk got_awg
    _assert_eq "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" "${got_priv}" \
        "_awg_load_and_validate_params trims private key"
    _assert_eq "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" "${got_psk}" \
        "_awg_load_and_validate_params trims preshared key"
    _assert_eq "100-200" "${got_awg[h1]}" \
        "_awg_load_and_validate_params populates awg map"

    st_bad_priv="${stage_dir}/bad_priv.key"
    printf 'not-a-valid-key\n' >"${st_bad_priv}"
    if (_awg_load_and_validate_params "ws-inet" "${st_bad_priv}" "${st_psk}" \
        "${st_awg_json}" got_priv got_psk got_awg) 2>/dev/null; then
        die "_awg_load_and_validate_params should reject invalid private key"
    fi

    st_bad_awg="${stage_dir}/awg_bad_ascii.json"
    printf '{"jc":4,"jmin":40,"jmax":70,"i1":"bad\\tval"}\n' >"${st_bad_awg}"
    if (_awg_load_and_validate_params "ws-inet" "${st_priv}" "${st_psk}" \
        "${st_bad_awg}" got_priv got_psk got_awg) 2>/dev/null; then
        die "_awg_load_and_validate_params should reject non-printable I1"
    fi
)

printf 'All test_wg_link.sh tests passed.\n'
