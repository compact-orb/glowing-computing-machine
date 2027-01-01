#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"

tmp_dir=""
test_init_sandbox

REAL_REALPATH="$(command -v realpath)"
MAKE_BIN="$(command -v make)"

# Wrap realpath to record every invocation while preserving real behavior.
rp_bin="${tmp_dir}/rp-bin"
rp_log="${tmp_dir}/realpath.log"
create_directory "${rp_bin}"
cat >"${rp_bin}/realpath" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>'${rp_log}'
exec '${REAL_REALPATH}' "\$@"
EOF
chmod 0755 "${rp_bin}/realpath"

_trace_sources() {
    local label="$1" expected_unique="$2"
    shift 2
    local trace="" lines="" total=0 unique=0 redundant=0
    trace="$(PS4='+ ' "$@" 2>&1 >/dev/null)"
    lines="$(printf '%s\n' "${trace}" | sed -nE 's/^\++ source //p')"
    if [[ -n "${lines}" ]]; then
        total="$(printf '%s\n' "${lines}" | wc -l)"
        unique="$(printf '%s\n' "${lines}" | sort -u | wc -l)"
    fi
    redundant=$((total - unique))
    _assert_eq "0" "${redundant}" "${label} redundant source count"
    _assert_eq "${expected_unique}" "${unique}" "${label} unique source count"
    local and_mod=""
    for and_mod in android_net_discover.sh android_net.sh \
        android_fw_rules.sh android_fw.sh android_dns_phys.sh \
        android_dns.sh android_supervisor_sync.sh android_supervisor.sh; do
        _assert_not_contains "${lines}" "${and_mod}" \
            "${label} does not source ${and_mod} on linux"
    done
    printf '%s\n' "${lines}"
}

# === Test 1: Zero redundant source calls and module isolation ===
status_sources="$(
    _trace_sources "lib/status_doctor.sh" 14 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/status_doctor.sh'"
)"
for forbidden in apps_ p2p_ reconciler.sh reconcile_ routing_fw.sh \
    wg_recover.sh ws_auth.sh ws_http.sh netns_wg.sh; do
    _assert_not_contains "${status_sources}" "${forbidden}" \
        "status_doctor.sh does not source ${forbidden}"
done

_trace_sources "lib/netns_wg.sh" 40 \
    env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
    "source '${REPO_ROOT}/lib/netns_wg.sh'" \
    >/dev/null
_trace_sources "lib/apps_pf.sh" 24 \
    env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
    "source '${REPO_ROOT}/lib/apps_pf.sh'" \
    >/dev/null
_trace_sources "lib/p2p_control.sh" 22 \
    env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
    "source '${REPO_ROOT}/lib/p2p_control.sh'" \
    >/dev/null
_trace_sources "lib/windscribe_api.sh" 10 \
    env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
    "source '${REPO_ROOT}/lib/windscribe_api.sh'" \
    >/dev/null

apps_state_sources="$(
    _trace_sources "lib/apps_state.sh" 12 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/apps_state.sh'"
)"
_assert_contains "${apps_state_sources}" "net_exec.sh" \
    "apps_state.sh sources net_exec.sh"
for forbidden in routing_fw.sh unbound_dns.sh ws_http.sh; do
    _assert_not_contains "${apps_state_sources}" "${forbidden}" \
        "apps_state.sh does not source ${forbidden}"
done

wg_link_sources="$(
    _trace_sources "lib/wg_link.sh" 4 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/wg_link.sh'"
)"
_assert_contains "${wg_link_sources}" "net_exec.sh" \
    "wg_link.sh sources net_exec.sh"
for forbidden in routing_fw.sh unbound_dns.sh ws_http.sh; do
    _assert_not_contains "${wg_link_sources}" "${forbidden}" \
        "wg_link.sh does not source ${forbidden}"
done

reconciler_sources="$(
    _trace_sources "lib/reconciler.sh" 31 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/reconciler.sh'"
)"
_assert_contains "${reconciler_sources}" "p2p_proto.sh" \
    "reconciler.sh sources p2p_proto.sh"
for forbidden in p2p_control.sh p2p_sync.sh apps_pf.sh; do
    _assert_not_contains "${reconciler_sources}" "${forbidden}" \
        "reconciler.sh does not source ${forbidden}"
done

rec_td_sources="$(
    _trace_sources "lib/reconcile_teardown.sh" 16 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/reconcile_teardown.sh'"
)"
_assert_contains "${rec_td_sources}" "routing_fw.sh" \
    "reconcile_teardown.sh sources routing_fw.sh"
_assert_contains "${rec_td_sources}" "wg_link.sh" \
    "reconcile_teardown.sh sources wg_link.sh"
for forbidden in ws_provision.sh wg_recover.sh windscribe_api.sh \
    p2p_ apps_ reconcile_init.sh reconcile_delta.sh reconcile_cli.sh; do
    _assert_not_contains "${rec_td_sources}" "${forbidden}" \
        "reconcile_teardown.sh does not source ${forbidden}"
done

rec_init_sources="$(
    _trace_sources "lib/reconcile_init.sh" 28 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/reconcile_init.sh'"
)"
_assert_contains "${rec_init_sources}" "p2p_proto.sh" \
    "reconcile_init.sh sources p2p_proto.sh"
for forbidden in apps_ p2p_control.sh p2p_sync.sh reconcile_delta.sh \
    reconcile_cli.sh; do
    _assert_not_contains "${rec_init_sources}" "${forbidden}" \
        "reconcile_init.sh does not source ${forbidden}"
done

rec_delta_sources="$(
    _trace_sources "lib/reconcile_delta.sh" 29 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/reconcile_delta.sh'"
)"
_assert_contains "${rec_delta_sources}" "p2p_proto.sh" \
    "reconcile_delta.sh sources p2p_proto.sh"
for forbidden in apps_ p2p_control.sh p2p_sync.sh reconcile_cli.sh; do
    _assert_not_contains "${rec_delta_sources}" "${forbidden}" \
        "reconcile_delta.sh does not source ${forbidden}"
done

rec_cli_sources="$(
    _trace_sources "lib/reconcile_cli.sh" 12 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/reconcile_cli.sh'"
)"
for forbidden in routing_fw.sh wg_link.sh netns_wg.sh apps_ p2p_ \
    windscribe_api.sh reconcile_teardown.sh reconcile_init.sh \
    reconcile_delta.sh; do
    _assert_not_contains "${rec_cli_sources}" "${forbidden}" \
        "reconcile_cli.sh does not source ${forbidden}"
done

p2p_proto_sources="$(
    _trace_sources "lib/p2p_proto.sh" 12 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_proto.sh'"
)"
for forbidden in p2p_sync.sh p2p_api.sh p2p_endpoint.sh p2p_lifecycle.sh \
    windscribe_api.sh; do
    _assert_not_contains "${p2p_proto_sources}" "${forbidden}" \
        "p2p_proto.sh does not source ${forbidden}"
done

p2p_sync_sources="$(
    _trace_sources "lib/p2p_sync.sh" 13 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_sync.sh'"
)"
_assert_contains "${p2p_sync_sources}" "p2p_proto.sh" \
    "p2p_sync.sh sources p2p_proto.sh"

p2p_ep_sources="$(
    _trace_sources "lib/p2p_endpoint.sh" 18 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_endpoint.sh'"
)"
_assert_contains "${p2p_ep_sources}" "p2p_proto.sh" \
    "p2p_endpoint.sh sources p2p_proto.sh"
for forbidden in windscribe_api.sh p2p_sync.sh; do
    _assert_not_contains "${p2p_ep_sources}" "${forbidden}" \
        "p2p_endpoint.sh does not source ${forbidden}"
done

p2p_lc_sources="$(
    _trace_sources "lib/p2p_lifecycle.sh" 20 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_lifecycle.sh'"
)"
_assert_contains "${p2p_lc_sources}" "p2p_proto.sh" \
    "p2p_lifecycle.sh sources p2p_proto.sh"
for forbidden in windscribe_api.sh p2p_sync.sh; do
    _assert_not_contains "${p2p_lc_sources}" "${forbidden}" \
        "p2p_lifecycle.sh does not source ${forbidden}"
done

app_sources="$(
    _trace_sources "bin/gcm app --help" 23 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
        "${REPO_ROOT}/bin/gcm" app --help
)"
_assert_contains "${app_sources}" "apps_pf.sh" \
    "gcm app sources apps_pf.sh"
_assert_not_contains "${app_sources}" "netns_wg.sh" \
    "gcm app does not source netns_wg.sh"
_assert_not_contains "${app_sources}" "reconciler.sh" \
    "gcm app does not source reconciler.sh"
_assert_not_contains "${app_sources}" "routing_fw.sh" \
    "gcm app does not source routing_fw.sh"
_assert_not_contains "${app_sources}" "config_cli.sh" \
    "gcm app does not source config_cli.sh"

config_cli_sources="$(
    _trace_sources "bin/gcm config --help" 11 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
        "${REPO_ROOT}/bin/gcm" config --help
)"
_assert_contains "${config_cli_sources}" "config_cli.sh" \
    "gcm config --help sources config_cli.sh"
for forbidden in apps_pf.sh p2p_sync.sh reconcile_cli.sh status_doctor.sh \
    windscribe_api.sh; do
    _assert_not_contains "${config_cli_sources}" "${forbidden}" \
        "gcm config --help does not source ${forbidden}"
done

for diag_cmd in status doctor; do
    diag_sources="$(
        _trace_sources "bin/gcm ${diag_cmd} --help" 13 \
            env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
            "${REPO_ROOT}/bin/gcm" "${diag_cmd}" --help
    )"
    for forbidden in config_cli.sh routing_fw.sh ws_http.sh; do
        _assert_not_contains "${diag_sources}" "${forbidden}" \
            "gcm ${diag_cmd} --help does not source ${forbidden}"
    done
done
p2p_rot_sources="$(
    _trace_sources "bin/gcm p2p rotate-port --help" 19 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
        "${REPO_ROOT}/bin/gcm" p2p rotate-port --help
)"
_assert_contains "${p2p_rot_sources}" "p2p_proto.sh" \
    "gcm p2p rotate-port sources p2p_proto.sh"
for forbidden in windscribe_api.sh p2p_sync.sh; do
    _assert_not_contains "${p2p_rot_sources}" "${forbidden}" \
        "gcm p2p rotate-port does not source ${forbidden}"
done
p2p_reg_sources="$(
    _trace_sources "bin/gcm p2p register --help" 21 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
        "${REPO_ROOT}/bin/gcm" p2p register --help
)"
_assert_contains "${p2p_reg_sources}" "p2p_proto.sh" \
    "gcm p2p register sources p2p_proto.sh"
_assert_not_contains "${p2p_reg_sources}" "p2p_sync.sh" \
    "gcm p2p register does not source p2p_sync.sh"
p2p_sync_cli_sources="$(
    _trace_sources "bin/gcm --dry-run p2p sync" 12 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
        "${REPO_ROOT}/bin/gcm" --dry-run p2p sync
)"
_assert_contains "${p2p_sync_cli_sources}" "p2p_sync.sh" \
    "gcm p2p sync sources p2p_sync.sh"
_assert_contains "${p2p_sync_cli_sources}" "p2p_proto.sh" \
    "gcm p2p sync sources p2p_proto.sh"
for lc_cmd in reconcile disconnect switch connect; do
    lc_sources="$(
        _trace_sources "bin/gcm ${lc_cmd} --help" 11 \
            env -u GCM_LIB_DIR GCM_PLATFORM=linux bash -x \
            "${REPO_ROOT}/bin/gcm" "${lc_cmd}" --help
    )"
    _assert_contains "${lc_sources}" "reconcile_cli.sh" \
        "gcm ${lc_cmd} --help sources reconcile_cli.sh"
    for forbidden in netns_wg.sh apps_pf.sh p2p_control.sh \
        reconcile_teardown.sh reconcile_init.sh reconcile_delta.sh; do
        _assert_not_contains "${lc_sources}" "${forbidden}" \
            "gcm ${lc_cmd} --help does not source ${forbidden}"
    done
done

# Dry-run lazy CLI dispatch per lifecycle subcommand/flag.
lazy_bin="${tmp_dir}/lazy-bin"
lazy_cfg="${tmp_dir}/lazy-cfg"
lazy_st="${tmp_dir}/lazy-st"
lazy_run="${tmp_dir}/lazy-run"
create_directory "${lazy_bin}" "${lazy_cfg}" "${lazy_st}" "${lazy_run}/apps"
printf 'WS_INET_ENABLED=1\nWS_P2P_ENABLED=0\n' >"${lazy_cfg}/config.env"
printf 'SESSION_AUTH_HASH=stubhash\nDEVICE_ID_INET=stubdev\n' \
    >"${lazy_cfg}/auth.env"
for stub_cmd in ip nft wg nsenter; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"${lazy_bin}/${stub_cmd}"
    chmod 0755 "${lazy_bin}/${stub_cmd}"
done

for sd_cmd in connect disconnect; do
    sd_sources="$(
        _trace_sources "bin/gcm --dry-run ${sd_cmd}" 11 \
            env -u GCM_LIB_DIR GCM_PLATFORM=linux \
            "PATH=${lazy_bin}:${PATH}" \
            bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
            -c "${lazy_cfg}" -s "${lazy_st}" "${sd_cmd}"
    )"
    _assert_not_contains "${sd_sources}" "reconcile_teardown.sh" \
        "gcm --dry-run ${sd_cmd} skips reconcile_teardown.sh"
done

td_sys_sources="$(
    _trace_sources "bin/gcm --dry-run disconnect --system" 16 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" disconnect --system
)"
_assert_contains "${td_sys_sources}" "reconcile_teardown.sh" \
    "gcm disconnect --system sources reconcile_teardown.sh"
for forbidden in ws_provision.sh wg_recover.sh p2p_ apps_pf.sh \
    reconcile_init.sh reconcile_delta.sh; do
    _assert_not_contains "${td_sys_sources}" "${forbidden}" \
        "gcm disconnect --system does not source ${forbidden}"
done

boot_lock_sources="$(
    _trace_sources "bin/gcm --dry-run reconcile --boot-lock" 16 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" reconcile --boot-lock
)"
_assert_contains "${boot_lock_sources}" "reconcile_teardown.sh" \
    "gcm reconcile --boot-lock sources reconcile_teardown.sh"
for forbidden in ws_provision.sh wg_recover.sh p2p_ apps_pf.sh \
    reconcile_init.sh reconcile_delta.sh; do
    _assert_not_contains "${boot_lock_sources}" "${forbidden}" \
        "gcm reconcile --boot-lock does not source ${forbidden}"
done

init_cli_sources="$(
    _trace_sources "bin/gcm --dry-run reconcile --init" 28 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" reconcile --init
)"
_assert_contains "${init_cli_sources}" "reconcile_init.sh" \
    "gcm reconcile --init sources reconcile_init.sh"
_assert_contains "${init_cli_sources}" "p2p_proto.sh" \
    "gcm reconcile --init sources p2p_proto.sh"
for forbidden in apps_pf.sh p2p_control.sh p2p_sync.sh reconcile_delta.sh; do
    _assert_not_contains "${init_cli_sources}" "${forbidden}" \
        "gcm reconcile --init does not source ${forbidden}"
done

switch_cli_sources="$(
    _trace_sources "bin/gcm --dry-run switch -l US" 28 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" switch -l US
)"
_assert_contains "${switch_cli_sources}" "reconcile_init.sh" \
    "gcm switch sources reconcile_init.sh"
_assert_contains "${switch_cli_sources}" "p2p_proto.sh" \
    "gcm switch sources p2p_proto.sh"
for forbidden in apps_pf.sh p2p_control.sh p2p_sync.sh reconcile_delta.sh; do
    _assert_not_contains "${switch_cli_sources}" "${forbidden}" \
        "gcm switch does not source ${forbidden}"
done

delta_idle_sources="$(
    _trace_sources "bin/gcm --dry-run reconcile --delta (no apps)" 29 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" reconcile --delta
)"
_assert_contains "${delta_idle_sources}" "reconcile_delta.sh" \
    "gcm reconcile --delta sources reconcile_delta.sh"
_assert_contains "${delta_idle_sources}" "p2p_proto.sh" \
    "gcm reconcile --delta sources p2p_proto.sh"
_assert_not_contains "${delta_idle_sources}" "apps_pf.sh" \
    "gcm reconcile --delta skips apps_pf.sh when idle"
_assert_not_contains "${delta_idle_sources}" "p2p_sync.sh" \
    "gcm reconcile --delta skips p2p_sync.sh when idle"

printf '{}\n' >"${lazy_run}/apps/app1.json"
delta_json_sources="$(
    _trace_sources "bin/gcm --dry-run reconcile --delta (app json)" 34 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" reconcile --delta
)"
_assert_contains "${delta_json_sources}" "apps_pf.sh" \
    "gcm reconcile --delta loads apps_pf.sh when app json exists"
_assert_not_contains "${delta_json_sources}" "p2p_sync.sh" \
    "gcm reconcile --delta skips p2p_sync.sh when app json exists"
rm -f "${lazy_run}/apps/app1.json"

printf 'stale\n' >"${lazy_run}/fp_apps_nft"
delta_fp_sources="$(
    _trace_sources "bin/gcm --dry-run reconcile --delta (fp_apps_nft)" 34 \
        env -u GCM_LIB_DIR GCM_PLATFORM=linux \
        "PATH=${lazy_bin}:${PATH}" \
        "GCM_RUN_DIR=${lazy_run}" \
        bash -x "${REPO_ROOT}/bin/gcm" --dry-run \
        -c "${lazy_cfg}" -s "${lazy_st}" reconcile --delta
)"
_assert_contains "${delta_fp_sources}" "apps_pf.sh" \
    "gcm reconcile --delta loads apps_pf.sh when fp_apps_nft exists"
_assert_not_contains "${delta_fp_sources}" "p2p_sync.sh" \
    "gcm reconcile --delta skips p2p_sync.sh when fp_apps_nft exists"
rm -f "${lazy_run}/fp_apps_nft"

# === Test 2: Fast path skips realpath on absolute non-symlink paths ===
_count_realpath_calls() {
    local count=0
    if [[ -s "${rp_log}" ]]; then
        count="$(wc -l <"${rp_log}")"
    fi
    printf '%d\n' "${count}"
}

: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${REPO_ROOT}/bin/gcm" --help)"
_assert_contains "${out}" "Usage: gcm" "direct absolute gcm --help"
_assert_eq "0" "$(_count_realpath_calls)" "direct gcm --help skips realpath"

: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${REPO_ROOT}/bin/gcm" app --help)"
_assert_contains "${out}" "Usage: gcm app" "direct absolute gcm app --help"
_assert_eq "0" "$(_count_realpath_calls)" \
    "direct gcm app --help skips realpath"

: >"${rp_log}"
lib_dir_out="$(
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" \
        bash "${REPO_ROOT}/tests/helpers/check_lib_dir_resolve.sh" \
        "${REPO_ROOT}/lib/status_doctor.sh"
)"
_assert_eq "${REPO_ROOT}/lib" "${lib_dir_out}" \
    "direct lib/status_doctor.sh resolves GCM_LIB_DIR"
_assert_eq "0" "$(_count_realpath_calls)" \
    "direct lib/status_doctor.sh skips realpath"

# === Test 3: Relative, '..', and symlinked paths fall back to realpath ===
: >"${rp_log}"
out="$(
    cd "${REPO_ROOT}"
    PATH="${rp_bin}:${PATH}" ./bin/gcm --help
)"
_assert_contains "${out}" "Usage: gcm" "relative ./bin/gcm --help"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [relative path]: expected realpath fallback\n' >&2
    exit 1
fi

: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${REPO_ROOT}/bin/../bin/gcm" --help)"
_assert_contains "${out}" "Usage: gcm" "dotdot path gcm --help"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [dotdot path]: expected realpath fallback\n' >&2
    exit 1
fi

ln -s "${REPO_ROOT}/bin/gcm" "${tmp_dir}/gcm-link"
: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${tmp_dir}/gcm-link" --help)"
_assert_contains "${out}" "Usage: gcm" "symlinked gcm binary --help"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [symlinked binary]: expected realpath fallback\n' >&2
    exit 1
fi

ln -s "${REPO_ROOT}/bin" "${tmp_dir}/bin-link"
: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${tmp_dir}/bin-link/gcm" --help)"
_assert_contains "${out}" "Usage: gcm" "symlinked bin dir gcm --help"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [symlinked bin dir]: expected realpath fallback\n' >&2
    exit 1
fi

ln -s "${REPO_ROOT}/lib/windscribe_api.sh" "${tmp_dir}/ws_link.sh"
: >"${rp_log}"
lib_dir_out="$(
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" \
        bash "${REPO_ROOT}/tests/helpers/check_lib_dir_resolve.sh" \
        "${tmp_dir}/ws_link.sh" "ws_http_call"
)"
_assert_eq "${REPO_ROOT}/lib" "${lib_dir_out}" \
    "symlinked lib module resolves GCM_LIB_DIR"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [symlinked lib module]: expected realpath fallback\n' >&2
    exit 1
fi

ln -s "${REPO_ROOT}/lib" "${tmp_dir}/lib-link"
: >"${rp_log}"
lib_dir_out="$(
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" \
        bash "${REPO_ROOT}/tests/helpers/check_lib_dir_resolve.sh" \
        "${tmp_dir}/lib-link/windscribe_api.sh"
)"
_assert_eq "${REPO_ROOT}/lib" "${lib_dir_out}" \
    "symlinked lib dir resolves GCM_LIB_DIR"
if (($(wc -l <"${rp_log}") == 0)); then
    printf 'FAIL [symlinked lib dir]: expected realpath fallback\n' >&2
    exit 1
fi

# === Test 4: Staged make install tree (@LIBDIR@) works with fast path ===
stage_repo="${tmp_dir}/stage-repo"
create_directory "${stage_repo}/control-server"
ln -s "${REPO_ROOT}/Makefile" "${stage_repo}/Makefile"
ln -s "${REPO_ROOT}/bin" "${stage_repo}/bin"
ln -s "${REPO_ROOT}/lib" "${stage_repo}/lib"
ln -s "${REPO_ROOT}/systemd" "${stage_repo}/systemd"
ln -s "${REPO_ROOT}/examples" "${stage_repo}/examples"
printf 'all:\n\t@:\ntest:\n\t@:\n' >"${stage_repo}/control-server/Makefile"
printf '#!/bin/sh\nexit 0\n' >"${stage_repo}/control-server/gcm-control"
chmod 0755 "${stage_repo}/control-server/gcm-control"

inst_dest="${tmp_dir}/inst-dest"
prefix="${tmp_dir}/installed-prefix"
"${MAKE_BIN}" -C "${stage_repo}" \
    "DESTDIR=${inst_dest}" \
    "PREFIX=${prefix}" \
    "SYSCONFDIR=${tmp_dir}/inst-etc" \
    "LOCALSTATEDIR=${tmp_dir}/inst-var" \
    install >/dev/null
cp -a "${inst_dest}${prefix}" "${prefix}"

installed_gcm="${prefix}/bin/gcm"
: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${installed_gcm}" --help)"
_assert_contains "${out}" "Usage: gcm" "installed gcm --help"
_assert_eq "0" "$(_count_realpath_calls)" \
    "installed gcm --help skips realpath"

: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${installed_gcm}" app --help)"
_assert_contains "${out}" "Usage: gcm app" "installed gcm app --help"
_assert_eq "0" "$(_count_realpath_calls)" \
    "installed gcm app --help skips realpath"

ln -s "${installed_gcm}" "${tmp_dir}/installed-gcm-link"
: >"${rp_log}"
out="$(PATH="${rp_bin}:${PATH}" "${tmp_dir}/installed-gcm-link" app --help)"
_assert_contains "${out}" "Usage: gcm app" \
    "symlinked installed gcm app --help"

# === Test 5: Uniform _GCM_<MODULE>_LOADED guards & centralized lib_dir.sh ===
for mod_path in "${REPO_ROOT}"/lib/*.sh; do
    mod_file="${mod_path##*/}"
    mod_name="${mod_file%.sh}"
    exp_guard="_GCM_${mod_name^^}_LOADED"
    mod_text="$(<"${mod_path}")"
    _assert_contains "${mod_text}" \
        "[[ -n \"\${${exp_guard}:-}\" ]] && return 0" \
        "${mod_file} defines uniform guard check ${exp_guard}"
    _assert_contains "${mod_text}" \
        "readonly ${exp_guard}=1" \
        "${mod_file} marks ${exp_guard} readonly"
    if [[ "${mod_file}" != "lib_dir.sh" ]]; then
        _assert_not_contains "${mod_text}" \
            '"${_gcm_self}" == /*/*' \
            "${mod_file} does not duplicate lib_dir.sh path checks"
    fi
done

: >"${rp_log}"
lib_dir_leaf_out="$(
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" bash \
        "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
        lib_dir_leaf "${REPO_ROOT}"
)"
_assert_eq "${REPO_ROOT}/lib" "${lib_dir_leaf_out}" \
    "standalone lib/lib_dir.sh resolves GCM_LIB_DIR as a leaf module"
_assert_eq "0" "$(_count_realpath_calls)" \
    "standalone lib/lib_dir.sh skips realpath"

ws_guard_out="$(
    env -u GCM_LIB_DIR bash \
        "${REPO_ROOT}/tests/helpers/check_module_isolation.sh" \
        ws_guard "${REPO_ROOT}"
)"
_assert_eq "ok" "${ws_guard_out}" \
    "windscribe_api.sh sets _GCM_WINDSCRIBE_API_LOADED"

printf 'PASS: module loading, fast-path GCM_LIB_DIR, and gcm app verified.\n'
