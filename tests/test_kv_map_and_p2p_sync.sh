#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

test_require_tools jq

test_init_sandbox

# === Test 6: Nameref maps, jq_read_kv_map, and non-clobbering config loads ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/ws_provision.sh
    source "${REPO_ROOT}/lib/ws_provision.sh"
    # shellcheck source=../lib/wg_recover.sh
    source "${REPO_ROOT}/lib/wg_recover.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir

    # 6a) jq_read_kv_map decodes multiline values and rejects malformed/NUL.
    declare -A kv_ok=()
    jq_read_kv_map kv_ok '.' \
        <<<$'{"a":"line1\\nline2","b":42,"c":false,"d":""}'
    _assert_eq $'line1\nline2' "${kv_ok[a]}" "jq_read_kv_map multiline value"
    _assert_eq "42" "${kv_ok[b]}" "jq_read_kv_map numeric value"
    _assert_eq "false" "${kv_ok[c]}" "jq_read_kv_map boolean value"
    _assert_eq "" "${kv_ok[d]}" "jq_read_kv_map empty string value"

    # shellcheck disable=SC2034
    declare -A kv_bad=()
    if jq_read_kv_map kv_bad '.' <<<'not-json' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject malformed JSON\n' >&2
        exit 1
    fi
    if jq_read_kv_map kv_bad '.' <<<'[]' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject non-object JSON\n' >&2
        exit 1
    fi
    if jq_read_kv_map kv_bad '.' <<<'{"x":"a\u0000b"}' 2>/dev/null; then
        printf 'FAIL: jq_read_kv_map should reject NUL in value\n' >&2
        exit 1
    fi

    # 6b) config_load_app & config_load_auth into maps do not clobber globals.
    app_dir="${tmp_dir}/cfg/apps/demo"
    create_directory "${app_dir}"
    printf 'APP_SLOT=9\nWS_LOCATION=DE\nWS_PORT=1194\nAPP_ALLOW_P2P=1\n' \
        >"${app_dir}/config.env"
    printf 'SESSION_AUTH_HASH=12345678:1:abcdef0123456789\n' \
        >"${app_dir}/auth.env"
    printf 'DEVICE_ID_INET=dev-app\nWS_IS_PREMIUM=1\n' >>"${app_dir}/auth.env"

    SESSION_AUTH_HASH="orig-sess"
    DEVICE_ID_INET="orig-dev"
    WS_IS_PREMIUM="0"
    APP_SLOT="1"
    WS_LOCATION="US"
    WS_PORT="443"
    APP_ALLOW_P2P="0"

    declare -A auth_m=()
    config_load_auth "${app_dir}" auth_m
    _assert_eq "12345678:1:abcdef0123456789" "${auth_m[SESSION_AUTH_HASH]}" \
        "config_load_auth map session"
    _assert_eq "dev-app" "${auth_m[DEVICE_ID_INET]}" \
        "config_load_auth map device_id"
    _assert_eq "1" "${auth_m[WS_IS_PREMIUM]}" \
        "config_load_auth map is_premium"
    _assert_eq "orig-sess" "${SESSION_AUTH_HASH}" \
        "config_load_auth map preserves global session"
    _assert_eq "orig-dev" "${DEVICE_ID_INET}" \
        "config_load_auth map preserves global device_id"
    _assert_eq "0" "${WS_IS_PREMIUM}" \
        "config_load_auth map preserves global is_premium"

    declare -A app_m=()
    config_load_app "${app_dir}/config.env" app_m
    _assert_eq "9" "${app_m[APP_SLOT]}" "config_load_app map slot"
    _assert_eq "DE" "${app_m[WS_LOCATION]}" "config_load_app map location"
    _assert_eq "1194" "${app_m[WS_PORT]}" "config_load_app map port"
    _assert_eq "1" "${app_m[APP_ALLOW_P2P]}" "config_load_app map allow_p2p"
    _assert_eq "1" "${APP_SLOT}" "config_load_app map preserves global slot"
    _assert_eq "US" "${WS_LOCATION}" \
        "config_load_app map preserves global location"
    _assert_eq "443" "${WS_PORT}" "config_load_app map preserves global port"
    _assert_eq "0" "${APP_ALLOW_P2P}" \
        "config_load_app map preserves global allow_p2p"

    # 6c) configure_ws_inet_dev and _configure_ws_p2p_dev emit zero stdout.
    config_set_defaults
    apply_outer_wg_link() { return 0; }
    wg_link_exists() { return 1; }
    run_ip() { return 0; }
    run_wg() { return 0; }
    ns_ip() { return 0; }
    nsenter() { return 0; }
    wg_compute_outer_mtu() { printf '1420\n'; }
    cfg_t="${tmp_dir}/t_cfg"
    create_directory "${cfg_t}"
    create_directory() {
        [[ "${1:-}" == "/run/netns" ]] && return 0
        mkdir -p -- "$@"
    }
    node_f="${tmp_dir}/node.json"
    init_f="${tmp_dir}/init.json"
    pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    printf '%s\n' "${pub}" >"${cfg_t}/wg_inet.pub"
    printf '{"endpoint_ip":"198.51.100.10","port":443,"wg_pubkey":"%s",' \
        "${pub}" >"${node_f}"
    printf '"srv_ipv6":0,"hostname":"us1.example","location":"US",' \
        >>"${node_f}"
    printf '"city":"NY"}\n' >>"${node_f}"
    printf '{"data":{"config":{"HashedCIDR":["100.64.0.0/10"],' >"${init_f}"
    printf '"DNS":"10.255.255.1","PresharedKey":"%s"}}}\n' \
        "${pub}" >>"${init_f}"

    declare -A inet_res=()
    out_file="${tmp_dir}/inet.stdout"
    configure_ws_inet_dev inet_res "${cfg_t}" "${node_f}" "${init_f}" \
        >"${out_file}"
    _assert_eq "" "$(<"${out_file}")" "configure_ws_inet_dev emits zero stdout"
    _assert_eq "198.51.100.10" "${inet_res[ep_ip]}" "inet_res ep_ip"
    _assert_eq "443" "${inet_res[ep_port]}" "inet_res ep_port"
    _assert_eq "10.255.255.1" "${inet_res[dns]}" "inet_res dns"
    _assert_eq "1420" "${inet_res[outer_mtu]}" "inet_res outer_mtu"

    declare -A p2p_res=()
    out_file="${tmp_dir}/p2p.stdout"
    _configure_ws_p2p_dev p2p_res "${cfg_t}" "${node_f}" "${init_f}" \
        >"${out_file}"
    _assert_eq "" "$(<"${out_file}")" "_configure_ws_p2p_dev emits zero stdout"
    _assert_eq "198.51.100.10" "${p2p_res[ep_ip]}" "p2p_res ep_ip"
    _assert_eq "443" "${p2p_res[ep_port]}" "p2p_res ep_port"
    if [[ "${p2p_res[ip_v4]}" != 100.*/32 ]]; then
        printf 'FAIL [p2p_res ip_v4]: %s\n' "${p2p_res[ip_v4]}" >&2
        exit 1
    fi

    # 6d) recover_begin uses nameref request map and outputs api_ips via ref.
    wg_link_kind() { printf 'wireguard\n'; }
    fw_cached_api_ips() { printf '198.51.100.1\n198.51.100.2\n'; }
    rules_suspend_catchall() { return 0; }
    dns_revert() { return 0; }
    fw_apply_ruleset() { return 0; }
    fw_flush_api_ips() { return 0; }
    # shellcheck disable=SC2034
    declare -A rec_req=(
        [has_wgp2p]="1"
        [prev_dns]="10.255.255.1"
        [prev_ep]="198.51.100.9"
        [prev_key]="test-key"
        [prev_mtu]="1420"
        [prev_port]="443"
        [prev_v4]="100.64.1.2/32"
        [prev_wgp2p]="198.19.240.1/24"
    )
    declare -a api_ips_out=()
    recover_begin api_ips_out "${tmp_dir}/st" rec_req
    _assert_eq "2" "${#api_ips_out[@]}" \
        "recover_begin populates api_ips_out array"
    _assert_eq "198.51.100.1" "${api_ips_out[0]}" \
        "recover_begin first api_ip"
    _assert_eq "198.51.100.9" "${_GCM_RECOVER_CTX[prev_ep]}" \
        "recover_begin stores prev_ep in context"
    _assert_eq "1" "${_GCM_RECOVER_CTX[has_wgp2p]}" \
        "recover_begin stores has_wgp2p in context"
    recover_end
)

# === Test 7: _reconcile_delta_p2p_and_apps, reconcile_persist_state, ===
# ===         and unified _p2p_sync_endpoint ===
(
    # shellcheck source=../lib/common.sh
    source "${REPO_ROOT}/lib/common.sh"
    # shellcheck source=../lib/config.sh
    source "${REPO_ROOT}/lib/config.sh"
    # shellcheck source=../lib/windscribe_api.sh
    source "${REPO_ROOT}/lib/windscribe_api.sh"
    # shellcheck source=../lib/reconciler.sh
    source "${REPO_ROOT}/lib/reconciler.sh"

    gcm_init_traps
    tmp_dir=""
    gcm_mktemp_dir tmp_dir
    cfg_dir="${tmp_dir}/cfg"
    state_dir="${tmp_dir}/state"
    apps_dir="${tmp_dir}/apps"
    create_directory "${cfg_dir}" "${state_dir}" "${apps_dir}"
    export GCM_RUN_DIR="${tmp_dir}/run"
    export GCM_APPS_RUN_DIR="${apps_dir}"
    export GCM_APPS_LOCK="${tmp_dir}/apps.lock"
    printf '{"name":"demo"}\n' >"${apps_dir}/demo.json"

    trace_log="${tmp_dir}/trace.log"
    find_peers_json() { printf '%s/peers.json\n' "${tmp_dir}"; }
    config_load_p2p() { printf 'load_p2p|%s\n' "$1" >>"${trace_log}"; }
    _mock_reinit=0
    reconcile_delta_sync_wg_p2p() {
        printf 'sync_wg|%s|%s\n' "$1" "$6" >>"${trace_log}"
        printf -v "$7" '%s' "${_mock_reinit}"
    }
    reconcile_init_p2p_only() {
        printf 'init_p2p_only|%s\n' "$1" >>"${trace_log}"
    }
    reconcile_init_impl() {
        printf 'init_impl\n' >>"${trace_log}"
    }
    fw_sync_dns_guard() { printf 'dns_guard|%s\n' "$1" >>"${trace_log}"; }
    dns_apply() {
        printf 'dns_apply|%s|%s|%s\n' "$1" "$2" "$3" >>"${trace_log}"
    }
    app_reconcile_active() {
        printf 'app_reconcile|%s\n' "${1:-}" >>"${trace_log}"
    }
    app_sync_root_nft() { printf 'app_nft|%s\n' "$1" >>"${trace_log}"; }

    # 7a) direct_wan normal + reinit
    : >"${trace_log}"
    _mock_reinit=0
    _reconcile_delta_p2p_and_apps "direct_wan" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 1
    _assert_eq "1" "$(grep -c '^sync_wg|direct_wan|1$' "${trace_log}")" \
        "delta tail direct_wan syncs wg-p2p"
    _assert_eq "1" "$(grep -c '^app_reconcile|r_apps$' "${trace_log}")" \
        "delta tail direct_wan reconciles apps"
    _assert_eq "0" "$(grep -c '^dns_guard|' "${trace_log}")" \
        "delta tail direct_wan skips dns_guard"

    : >"${trace_log}"
    _mock_reinit=1
    _reconcile_delta_p2p_and_apps "ws_p2p_only" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0
    _assert_eq "1" "$(grep -c "^init_p2p_only|${cfg_dir}$" "${trace_log}")" \
        "delta tail ws_p2p_only reinit calls reconcile_init_p2p_only"
    _assert_eq "0" "$(grep -c '^app_reconcile|' "${trace_log}")" \
        "delta tail stops on reinit"

    # 7b) full_tunnel normal + reinit
    : >"${trace_log}"
    _mock_reinit=0
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0 1 "10.255.255.2"
    _assert_eq "1" "$(grep -c '^dns_guard|1$' "${trace_log}")" \
        "delta tail full_tunnel syncs dns_guard"
    _assert_eq "1" "$(grep -c '^dns_apply|ws-inet|10.255.255.2|1$' \
        "${trace_log}")" "delta tail full_tunnel applies dns"
    _assert_eq "1" "$(grep -c "^app_nft|${cfg_dir}$" "${trace_log}")" \
        "delta tail full_tunnel syncs root app nft"

    : >"${trace_log}"
    _mock_reinit=1
    _reconcile_delta_p2p_and_apps "full_tunnel" "${cfg_dir}" "${state_dir}" \
        "r_apps" "p_sync" 0 0 "10.255.255.1"
    _assert_eq "1" "$(grep -c '^init_impl$' "${trace_log}")" \
        "delta tail full_tunnel reinit calls reconcile_init_impl"

    # 7c) reconcile_persist_state writes/removes awg_active.json & tunnels.json
    export WS_PROTOCOL="amneziawg"
    awg_src="${tmp_dir}/awg.json"
    printf '{"preset":"P1","jc":3,"jmin":40,"jmax":70,"s4":32}\n' >"${awg_src}"
    node_f="${tmp_dir}/node.json"
    printf '{"host":"us-nyc-1.windscribe.com"}\n' >"${node_f}"
    # shellcheck disable=SC2034
    declare -A inet_dev_t=(
        [cidr_v4]="100.64.0.0/16"
        [dns]="10.255.255.1"
        [effective_v6]="0"
        [ep_ip]="198.51.100.1"
        [ep_port]="443"
        [ip_v4]="100.64.0.2/32"
        [ip_v6]=""
        [outer_mtu]="1388"
        [peer_key]="k1"
    )
    inet_json="$(build_ws_inet_json "${node_f}" inet_dev_t)"
    reconcile_persist_state "${state_dir}" "full_tunnel" "hash123" \
        "${awg_src}" "${inet_json}" "null" "198.51.100.5" "198.51.100.6"
    _assert_eq "1" \
        "$([[ -r "${state_dir}/awg_active.json" ]] && echo 1 || echo 0)" \
        "persist_state writes awg_active.json"
    t_json="$(tunnels_state_read "${state_dir}")"
    _assert_eq "full_tunnel|amneziawg|hash123|us-nyc-1.windscribe.com|2" \
        "$(jq -r '[.p2p_mode, .protocol, .config_hash, .ws_inet.host,
            (.api_ips | length | tostring)] | join("|")' <<<"${t_json}")" \
        "persist_state writes full_tunnel tunnels.json schema"

    export WS_PROTOCOL="wireguard"
    reconcile_persist_state "${state_dir}" "direct_wan" "hash456" \
        "" "null" "null"
    _assert_eq "0" \
        "$([[ -e "${state_dir}/awg_active.json" ]] && echo 1 || echo 0)" \
        "persist_state removes stale awg_active.json when awg_json empty"
    t_json="$(tunnels_state_read "${state_dir}")"
    _assert_eq "direct_wan|null|null|null" \
        "$(jq -r '[.p2p_mode, (.awg | tostring), (.ws_inet | tostring),
            (.ws_p2p | tostring)] | join("|")' <<<"${t_json}")" \
        "persist_state writes direct_wan tunnels.json schema"

    # 7d) Unified _p2p_sync_endpoint across direct_wan and epf
    export GCM_DRY_RUN=0
    printf 'secret\n' >"${cfg_dir}/control.secret"
    printf 'token\n' >"${cfg_dir}/p2p.token"
    config_load_p2p() {
        # shellcheck disable=SC2034
        CONTROL_URL="https://ctrl.example"
        # shellcheck disable=SC2034
        P2P_DEVICE_ID="dev-1"
    }
    wg_link_exists() { return 0; }
    p2p_ensure_direct_port() { printf '51820\n'; }
    gcm_runtime_mode() { printf 'direct_wan\n'; }
    pub_calls=0
    p2p_publish_endpoint() {
        pub_calls=$((pub_calls + 1))
        if [[ "$4" == "direct" ]]; then
            printf -v "$5" '%s' "203.0.113.9"
        fi
        return 0
    }
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "" 0
    _assert_eq "1" "${pub_calls}" "direct_wan publishes when cache empty"
    _assert_eq "203.0.113.9:51820" "$(<"${state_dir}/p2p_endpoint")" \
        "direct_wan writes ep_cache"
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "" 0
    _assert_eq "1" "${pub_calls}" "direct_wan skips publish on cache hit"

    gcm_runtime_mode() { printf 'ws_p2p_only\n'; }
    peers_f="${tmp_dir}/epf_peers.json"
    printf '{"p2p_port":0}\n' >"${peers_f}"
    _p2p_sync_endpoint "${cfg_dir}" "${state_dir}" "${peers_f}" 0
    _assert_eq "0" \
        "$([[ -e "${state_dir}/p2p_endpoint" ]] && echo 1 || echo 0)" \
        "epf port=0 clears ep_cache"

    # 7e) reconcile_state_load & _reconcile_state_parse_json (NUL-delimited)
    declare -A st_map=()
    st_json='{"schema_version":1,"p2p_mode":"full_tunnel",'
    st_json+='"config_hash":"h|1","awg":{"s4":16},'
    st_json+='"ws_inet":{"ipv4":"100.64.0.2/32","ipv6":"","dns":"",'
    st_json+='"endpoint_ip":"198.51.100.1","port":443,"wg_pubkey":"pk|1",'
    st_json+='"mtu":1404},"ws_p2p":{"endpoint_ip":"198.51.100.2",'
    st_json+='"hashed_v4":"100.65.0.0/16"}}'
    tunnels_state_write "${state_dir}" "${st_json}"
    reconcile_state_load st_map "${state_dir}"
    _assert_eq "full_tunnel" "${st_map[p2p_mode]}" "state_load p2p_mode"
    _assert_eq "h|1" "${st_map[config_hash]}" "state_load preserves pipe char"
    _assert_eq "pk|1" "${st_map[ws_inet_wg_pubkey]}" \
        "state_load pubkey preserves pipe char"
    _assert_eq "10.255.255.1" "${st_map[ws_inet_dns]}" \
        "state_load defaults empty dns"
    _assert_eq "16" "${st_map[awg_s4]}" "state_load awg_s4"
    _assert_eq "16" "${st_map[ws_p2p_awg_s4]}" \
        "state_load ws_p2p_awg_s4 falls back to awg.s4"
    _assert_eq "198.51.100.2" "${st_map[ws_p2p_endpoint_ip]}" \
        "state_load ws_p2p_endpoint_ip"
    if _reconcile_state_parse_json st_map ""; then
        printf 'FAIL: empty json must fail _reconcile_state_parse_json\n' >&2
        exit 1
    fi

    # 7f) Shared _reconcile_protocol_drifted predicate
    if _reconcile_protocol_drifted "wireguard" "wireguard" "abc" "abc"; then
        printf 'FAIL: matching wireguard/hash must not drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "" "wireguard" "abc" "abc"; then
        printf 'FAIL: empty kind must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "wireguard" "amneziawg" "abc" "abc"; then
        printf 'FAIL: protocol mismatch must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "amneziawg" "amneziawg" "abc" "def"; then
        printf 'FAIL: hash mismatch must drift\n' >&2
        exit 1
    fi
    if ! _reconcile_protocol_drifted "amneziawg" "amneziawg" "" "def"; then
        printf 'FAIL: empty prev_hash with amneziawg must drift\n' >&2
        exit 1
    fi
    if _reconcile_protocol_drifted "wireguard" "wireguard" "" "def"; then
        printf 'FAIL: empty prev_hash with wireguard must not drift\n' >&2
        exit 1
    fi
)

# === Test 8: _p2p_sync_stop_pipe terminates subshell and descendants ===
(
    # shellcheck source=../lib/p2p_sync.sh
    source "${REPO_ROOT}/lib/p2p_sync.sh"

    gcm_init_traps
    pipe_child_f="${tmp_dir}/pipe_child.pid"
    rm -f "${pipe_child_f}"
    (
        sleep 30 &
        printf '%s\n' "$!" >"${pipe_child_f}"
        wait
    ) &
    pipe_pid="$!"
    gcm_push_trap "gcm_terminate_pids ${pipe_pid}"

    for ((i = 0; i < 40; i++)); do
        [[ -s "${pipe_child_f}" ]] && break
        sleep 0.02
    done
    [[ -s "${pipe_child_f}" ]] || {
        printf 'FAIL: pipeline child pid file not created\n' >&2
        exit 1
    }
    child_pid="$(<"${pipe_child_f}")"
    kill -0 "${pipe_pid}" 2>/dev/null || {
        printf 'FAIL: pipeline subshell not running before stop\n' >&2
        exit 1
    }
    kill -0 "${child_pid}" 2>/dev/null || {
        printf 'FAIL: pipeline child not running before stop\n' >&2
        exit 1
    }

    _real_gcd_def="$(declare -f gcm_collect_descendants)"
    eval "_real_${_real_gcd_def}"
    gcd_calls=0
    gcm_collect_descendants() {
        gcd_calls=$((gcd_calls + 1))
        _real_gcm_collect_descendants "$@"
    }

    GCM_TEST_FORCE_PROC_STAT=1 _p2p_sync_stop_pipe "${pipe_pid}"
    _assert_eq "1" "${gcd_calls}" \
        "_p2p_sync_stop_pipe calls gcm_collect_descendants once"
    for ((i = 0; i < 40; i++)); do
        kill -0 "${child_pid}" 2>/dev/null || break
        sleep 0.02
    done
    if kill -0 "${pipe_pid}" 2>/dev/null; then
        printf 'FAIL: _p2p_sync_stop_pipe left subshell %s alive\n' \
            "${pipe_pid}" >&2
        exit 1
    fi
    if kill -0 "${child_pid}" 2>/dev/null; then
        kill -KILL "${child_pid}" 2>/dev/null || true
        printf 'FAIL: _p2p_sync_stop_pipe left child %s alive\n' \
            "${child_pid}" >&2
        exit 1
    fi
)

# === p2p_sync_once: 200 snapshot, 304 If-None-Match, and 401 auth_error ===
(
    # shellcheck source=../lib/p2p_sync.sh
    source "${REPO_ROOT}/lib/p2p_sync.sh"

    po_dir="${tmp_dir}/p2p_once"
    po_cfg="${po_dir}/cfg"
    po_state="${po_dir}/state"
    po_run="${po_dir}/run"
    mkdir -p "${po_cfg}" "${po_state}" "${po_run}"

    own_pub="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    peer_pub="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
    printf 'ctrl-secret-1\n' >"${po_cfg}/control.secret"
    printf 'bearer-tok-1\n' >"${po_cfg}/p2p.token"
    printf '%s\n' "${own_pub}" >"${po_cfg}/wg_p2p.pub"
    printf 'P2P_SUBNET="198.19.240.0/24"\n' >"${po_cfg}/config.env"
    cat >"${po_cfg}/p2p.env" <<'EOF'
CONTROL_URL="https://ctrl.example.test"
P2P_DEVICE_ID="dev-1"
P2P_ASSIGNED_IP="198.19.240.2"
EOF
    chmod 0600 "${po_cfg}/control.secret" "${po_cfg}/p2p.token"

    export GCM_SYNC_STATE_DIR="${po_state}"
    export GCM_SYNC_RUN_DIR="${po_run}"
    export GCM_P2P_NO_NOTIFY=1

    mock_http_f="${po_dir}/mock_http"
    mock_body_f="${po_dir}/mock_body"
    mock_rc_f="${po_dir}/mock_rc"
    mock_cfg_cap="${po_dir}/mock_cfg_cap"
    printf '0\n' >"${mock_rc_f}"

    curl() {
        local out_f="" cfg_f=""
        while (($# > 0)); do
            case "$1" in
            --config)
                cfg_f="$2"
                shift 2
                ;;
            --output)
                out_f="$2"
                shift 2
                ;;
            *) shift ;;
            esac
        done
        [[ -n "${cfg_f}" ]] && cat "${cfg_f}" >"${mock_cfg_cap}"
        [[ -n "${out_f}" ]] && cat "${mock_body_f}" >"${out_f}"
        cat "${mock_http_f}"
        return "$(<"${mock_rc_f}")"
    }

    # 1. HTTP 200 applies snapshot and persists revision 7
    printf '200' >"${mock_http_f}"
    cat >"${mock_body_f}" <<EOF
{
  "schema_version": 1,
  "revision": 7,
  "p2p_port": 51820,
  "dns": {"mode": "robert", "domain": null, "upstreams": []},
  "peers": [
    {
      "device_id": "peer-2",
      "wg_p2p_pubkey": "${peer_pub}",
      "assigned_ip": "198.19.240.3",
      "endpoint_ip": "203.0.113.3",
      "endpoint_port": 51820
    }
  ]
}
EOF
    p2p_sync_once "${po_cfg}"
    _assert_contains "$(<"${mock_cfg_cap}")" "/v1/snapshot" \
        "p2p_sync_once targets /v1/snapshot"
    _assert_eq "7" "$(<"${po_state}/last_event_id")" \
        "p2p_sync_once persists snapshot revision"

    # 2. Warm HTTP 304 preserves peers.json inode, skips validation/write,
    #    and sends If-None-Match: "7"
    _real_val_def="$(declare -f p2p_validate_and_filter_snapshot)"
    eval "_real_${_real_val_def}"
    val_calls=0
    p2p_validate_and_filter_snapshot() {
        val_calls=$((val_calls + 1))
        _real_p2p_validate_and_filter_snapshot "$@"
    }
    _real_wfa_def="$(declare -f write_file_atomic)"
    eval "_real_${_real_wfa_def}"
    peers_wfa_calls=0
    write_file_atomic() {
        if [[ "${1:-}" == "${po_run}/peers.json" ]]; then
            peers_wfa_calls=$((peers_wfa_calls + 1))
        fi
        _real_write_file_atomic "$@"
    }
    jq_log="${po_dir}/jq_calls.log"
    : >"${jq_log}"
    jq() {
        printf '1\n' >>"${jq_log}"
        command jq "$@"
    }

    inode_before="$(stat -c '%i' "${po_run}/peers.json")"
    printf '304' >"${mock_http_f}"
    : >"${mock_body_f}"
    p2p_sync_once "${po_cfg}"
    inode_after="$(stat -c '%i' "${po_run}/peers.json")"
    _assert_eq "${inode_before}" "${inode_after}" \
        "warm 304 poll preserves run peers.json inode"
    _assert_eq "0" "${val_calls}" \
        "warm 304 poll skips p2p_validate_and_filter_snapshot"
    _assert_eq "0" "${peers_wfa_calls}" \
        "warm 304 poll skips write_file_atomic for peers.json"
    _assert_eq "0" "$(wc -l <"${jq_log}")" \
        "warm 304 poll invokes zero jq processes"
    _assert_contains "$(<"${mock_cfg_cap}")" 'If-None-Match: \"7\"' \
        "p2p_sync_once sends If-None-Match with last revision"
    _assert_eq "304" "$(command jq -r '.http_code' "${po_run}/state.json")" \
        "p2p_sync_once records 304 in state.json"

    # 3. _p2p_sync_bootstrap_cache cold fallbacks & skipping second jq
    # 3a) Missing run peers.json -> validates once, skips second jq
    rm -f "${po_run}/peers.json"
    val_calls=0
    peers_wfa_calls=0
    : >"${jq_log}"
    boot_rev=0
    _p2p_sync_bootstrap_cache "${po_state}" "${po_run}" "${own_pub}" \
        "198.19.240.0/24" boot_rev
    _assert_eq "7" "${boot_rev}" "cold missing run peers returns rev 7"
    _assert_eq "1" "${val_calls}" "cold missing run peers runs validation"
    _assert_eq "1" "${peers_wfa_calls}" "cold missing run peers writes file"
    _assert_eq "1" "$(wc -l <"${jq_log}")" \
        "cold bootstrap with valid last_event_id skips second jq call"

    # 3b) Empty run peers.json -> cold fallback
    : >"${po_run}/peers.json"
    val_calls=0
    boot_rev=0
    _p2p_sync_bootstrap_cache "${po_state}" "${po_run}" "${own_pub}" \
        "198.19.240.0/24" boot_rev
    _assert_eq "7" "${boot_rev}" "cold empty run peers returns rev 7"
    _assert_eq "1" "${val_calls}" "cold empty run peers runs validation"

    # 3c) Newer state peers.json -> cold fallback
    touch -d '+2 seconds' "${po_state}/peers.json"
    val_calls=0
    boot_rev=0
    _p2p_sync_bootstrap_cache "${po_state}" "${po_run}" "${own_pub}" \
        "198.19.240.0/24" boot_rev
    _assert_eq "7" "${boot_rev}" "newer state peers returns rev 7"
    _assert_eq "1" "${val_calls}" "newer state peers triggers validation"

    # 3d) Non-numeric or missing last_event_id -> cold fallback + jq rev
    printf 'not-a-num\n' >"${po_state}/last_event_id"
    val_calls=0
    : >"${jq_log}"
    boot_rev=0
    _p2p_sync_bootstrap_cache "${po_state}" "${po_run}" "${own_pub}" \
        "198.19.240.0/24" boot_rev
    _assert_eq "7" "${boot_rev}" "non-numeric last_event_id reads rev via jq"
    _assert_eq "1" "${val_calls}" "non-numeric last_event_id runs validation"
    _assert_eq "2" "$(wc -l <"${jq_log}")" \
        "non-numeric last_event_id runs second jq for revision"
    rm -f "${po_state}/last_event_id"
    val_calls=0
    boot_rev=0
    _p2p_sync_bootstrap_cache "${po_state}" "${po_run}" "${own_pub}" \
        "198.19.240.0/24" boot_rev
    _assert_eq "7" "${boot_rev}" "missing last_event_id reads rev via jq"
    _assert_eq "1" "${val_calls}" "missing last_event_id runs validation"
    printf '7\n' >"${po_state}/last_event_id"
    unset -f jq

    # 4. HTTP 401 exits 78 and records auth_error
    printf '401' >"${mock_http_f}"
    : >"${mock_body_f}"
    rc_401=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_401=$?
    _assert_eq "78" "${rc_401}" "p2p_sync_once returns 78 on HTTP 401"
    _assert_eq "auth_error" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records auth_error on 401"

    # 5. HTTP 403 device_revoked exits 78 and records auth_error
    printf '403' >"${mock_http_f}"
    printf '{"error":"device_revoked"}\n' >"${mock_body_f}"
    rc_403_rev=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_403_rev=$?
    _assert_eq "78" "${rc_403_rev}" \
        "p2p_sync_once returns 78 on HTTP 403 device_revoked"
    _assert_eq "auth_error" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records auth_error on 403 device_revoked"
    _assert_eq "403" "$(jq -r '.http_code' "${po_run}/state.json")" \
        "p2p_sync_once records http_code 403 on device_revoked"

    # 6. HTTP 403 without device_revoked exits 1 and records backoff
    printf '{"error":"forbidden"}\n' >"${mock_body_f}"
    rc_403=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_403=$?
    _assert_eq "1" "${rc_403}" \
        "p2p_sync_once returns 1 on non-revoked HTTP 403"
    _assert_eq "backoff" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records backoff on non-revoked 403"

    # 7. Corrupt HTTP 200 payload exits 1, records backoff, logs one warning
    printf '200' >"${mock_http_f}"
    printf '{not-valid-json\n' >"${mock_body_f}"
    bad_err="${po_dir}/bad_200.err"
    rc_bad200=0
    p2p_sync_once "${po_cfg}" 2>"${bad_err}" || rc_bad200=$?
    _assert_eq "1" "${rc_bad200}" \
        "p2p_sync_once returns 1 on corrupt HTTP 200 payload"
    _assert_eq "backoff" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records backoff on corrupt HTTP 200"
    _assert_eq "7" "$(<"${po_state}/last_event_id")" \
        "corrupt HTTP 200 preserves previous last_event_id"
    _assert_eq "1" "$(grep -c 'WARN' "${bad_err}")" \
        "corrupt HTTP 200 emits exactly one log_warn"

    # 7b. Unchanged HTTP 200 snapshot after backoff clears state.json to ok
    #     without rewriting peers.json.
    touch -r "${po_run}/peers.json" "${po_state}/peers.json"
    inode_before="$(stat -c '%i' "${po_run}/peers.json")"
    peers_wfa_calls=0
    cat >"${mock_body_f}" <<EOF
{
  "schema_version": 1,
  "revision": 7,
  "p2p_port": 51820,
  "dns": {"mode": "robert", "domain": null, "upstreams": []},
  "peers": [
    {
      "device_id": "peer-2",
      "wg_p2p_pubkey": "${peer_pub}",
      "assigned_ip": "198.19.240.3",
      "endpoint_ip": "203.0.113.3",
      "endpoint_port": 51820
    }
  ]
}
EOF
    p2p_sync_once "${po_cfg}"
    inode_after="$(stat -c '%i' "${po_run}/peers.json")"
    _assert_eq "ok" "$(jq -r '.status' "${po_run}/state.json")" \
        "unchanged HTTP 200 clears backoff status to ok"
    _assert_eq "200" "$(jq -r '.http_code' "${po_run}/state.json")" \
        "unchanged HTTP 200 records http_code 200 in state.json"
    _assert_eq "${inode_before}" "${inode_after}" \
        "unchanged HTTP 200 preserves run peers.json inode"
    _assert_eq "0" "${peers_wfa_calls}" \
        "unchanged HTTP 200 does not rewrite peers.json"

    # 7c. SSE consumer emits one warning on invalid snapshot payload.
    sse_tmp="${po_dir}/sse_invalid"
    mkdir -p "${sse_tmp}"
    printf '{bad-sse-json\n' >"${sse_tmp}/ev.1.json"
    sse_err="${po_dir}/sse_invalid.err"
    sse_rev=7
    sse_delay=4
    sse_ebody=""
    sse_fd=""
    exec {sse_fd}< <(printf 'EVENT 1\n')
    _p2p_sync_consume_stream "${sse_fd}" "${sse_tmp}/hdr" \
        "req-sse-1" "0" "${own_pub}" "198.19.240.0/24" "${po_state}" \
        "${po_run}" 262144 "${sse_tmp}" sse_rev sse_delay sse_ebody \
        2>"${sse_err}"
    { exec {sse_fd}<&-; } 2>/dev/null || true
    _assert_eq "1" "$(grep -c 'WARN' "${sse_err}")" \
        "SSE invalid snapshot emits exactly one log_warn"
    _assert_contains "$(<"${sse_err}")" "Rejected invalid snapshot payload" \
        "SSE invalid snapshot logs rejection warning"
    _assert_eq "7" "${sse_rev}" \
        "SSE invalid snapshot preserves last revision"
    _assert_eq "4" "${sse_delay}" \
        "SSE invalid snapshot preserves backoff delay"
    _assert_eq "" "${sse_ebody}" \
        "SSE invalid snapshot leaves error body empty"

    # 8. Oversized HTTP 200 payload (>262144 bytes) exits 1 and records backoff
    printf '200' >"${mock_http_f}"
    dd if=/dev/zero bs=1024 count=257 2>/dev/null | tr '\0' 'a' \
        >"${mock_body_f}"
    rc_big=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_big=$?
    _assert_eq "1" "${rc_big}" \
        "p2p_sync_once returns 1 on oversized HTTP 200 payload"
    _assert_eq "backoff" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records backoff on oversized payload"

    # 9. HTTP 500 error exits 1 and records backoff
    printf '500' >"${mock_http_f}"
    printf 'server error\n' >"${mock_body_f}"
    rc_500=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_500=$?
    _assert_eq "1" "${rc_500}" "p2p_sync_once returns 1 on HTTP 500"
    _assert_eq "backoff" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records backoff on HTTP 500"
    _assert_eq "500" "$(jq -r '.http_code' "${po_run}/state.json")" \
        "p2p_sync_once records http_code 500"

    # 10. curl failure exits 1 and records backoff
    printf '000' >"${mock_http_f}"
    printf '28\n' >"${mock_rc_f}"
    : >"${mock_body_f}"
    rc_curl=0
    p2p_sync_once "${po_cfg}" 2>/dev/null || rc_curl=$?
    _assert_eq "1" "${rc_curl}" "p2p_sync_once returns 1 on curl error"
    _assert_eq "backoff" "$(jq -r '.status' "${po_run}/state.json")" \
        "p2p_sync_once records backoff on curl error"
    printf '0\n' >"${mock_rc_f}"
)

printf 'PASS: jq_read_kv_map and _p2p_sync_endpoint unit tests verified.\n'
