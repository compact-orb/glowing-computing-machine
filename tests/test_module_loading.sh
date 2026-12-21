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
    printf '%s\n' "${lines}"
}

# === Test 1: Zero redundant source calls and module isolation ===
status_sources="$(
    _trace_sources "lib/status_doctor.sh" 14 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/status_doctor.sh'"
)"
for forbidden in apps_ p2p_ reconciler.sh reconcile_state.sh \
    wg_recover.sh ws_auth.sh netns_wg.sh; do
    _assert_not_contains "${status_sources}" "${forbidden}" \
        "status_doctor.sh does not source ${forbidden}"
done

_trace_sources "lib/netns_wg.sh" 33 \
    env -u GCM_LIB_DIR bash -x -c "source '${REPO_ROOT}/lib/netns_wg.sh'" \
    >/dev/null
_trace_sources "lib/apps_pf.sh" 22 \
    env -u GCM_LIB_DIR bash -x -c "source '${REPO_ROOT}/lib/apps_pf.sh'" \
    >/dev/null
_trace_sources "lib/p2p_control.sh" 19 \
    env -u GCM_LIB_DIR bash -x -c "source '${REPO_ROOT}/lib/p2p_control.sh'" \
    >/dev/null
_trace_sources "lib/windscribe_api.sh" 7 \
    env -u GCM_LIB_DIR bash -x -c \
    "source '${REPO_ROOT}/lib/windscribe_api.sh'" \
    >/dev/null

apps_state_sources="$(
    _trace_sources "lib/apps_state.sh" 10 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/apps_state.sh'"
)"
_assert_contains "${apps_state_sources}" "net_exec.sh" \
    "apps_state.sh sources net_exec.sh"
for forbidden in routing_fw.sh unbound_dns.sh ws_http.sh; do
    _assert_not_contains "${apps_state_sources}" "${forbidden}" \
        "apps_state.sh does not source ${forbidden}"
done

wg_link_sources="$(
    _trace_sources "lib/wg_link.sh" 2 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/wg_link.sh'"
)"
_assert_contains "${wg_link_sources}" "net_exec.sh" \
    "wg_link.sh sources net_exec.sh"
for forbidden in routing_fw.sh unbound_dns.sh ws_http.sh; do
    _assert_not_contains "${wg_link_sources}" "${forbidden}" \
        "wg_link.sh does not source ${forbidden}"
done

reconciler_sources="$(
    _trace_sources "lib/reconciler.sh" 25 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/reconciler.sh'"
)"
_assert_not_contains "${reconciler_sources}" "p2p_control.sh" \
    "reconciler.sh does not source p2p_control.sh"

p2p_ep_sources="$(
    _trace_sources "lib/p2p_endpoint.sh" 16 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_endpoint.sh'"
)"
_assert_not_contains "${p2p_ep_sources}" "windscribe_api.sh" \
    "p2p_endpoint.sh does not source windscribe_api.sh"

p2p_lc_sources="$(
    _trace_sources "lib/p2p_lifecycle.sh" 18 \
        env -u GCM_LIB_DIR bash -x -c \
        "source '${REPO_ROOT}/lib/p2p_lifecycle.sh'"
)"
_assert_not_contains "${p2p_lc_sources}" "windscribe_api.sh" \
    "p2p_lifecycle.sh does not source windscribe_api.sh"

app_sources="$(
    _trace_sources "bin/gcm app --help" 22 \
        env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" app --help
)"
_assert_contains "${app_sources}" "apps_pf.sh" \
    "gcm app sources apps_pf.sh"
_assert_not_contains "${app_sources}" "netns_wg.sh" \
    "gcm app does not source netns_wg.sh"
_assert_not_contains "${app_sources}" "reconciler.sh" \
    "gcm app does not source reconciler.sh"
_assert_not_contains "${app_sources}" "routing_fw.sh" \
    "gcm app does not source routing_fw.sh"

_trace_sources "bin/gcm status --help" 14 \
    env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" status --help \
    >/dev/null
_trace_sources "bin/gcm doctor --help" 14 \
    env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" doctor --help \
    >/dev/null
p2p_rot_sources="$(
    _trace_sources "bin/gcm p2p rotate-port --help" 18 \
        env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" \
        p2p rotate-port --help
)"
_assert_not_contains "${p2p_rot_sources}" "windscribe_api.sh" \
    "gcm p2p rotate-port does not source windscribe_api.sh"
_trace_sources "bin/gcm p2p register --help" 20 \
    env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" p2p register --help \
    >/dev/null
_trace_sources "bin/gcm reconcile --help" 33 \
    env -u GCM_LIB_DIR bash -x "${REPO_ROOT}/bin/gcm" reconcile --help \
    >/dev/null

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
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" bash -c \
        "source '${REPO_ROOT}/lib/status_doctor.sh' &&
         printf '%s' \"\${GCM_LIB_DIR}\""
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
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" bash -c \
        "source '${tmp_dir}/ws_link.sh' &&
         declare -F ws_http_call >/dev/null &&
         printf '%s' \"\${GCM_LIB_DIR}\""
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
    env -u GCM_LIB_DIR "PATH=${rp_bin}:${PATH}" bash -c \
        "source '${tmp_dir}/lib-link/windscribe_api.sh' &&
         printf '%s' \"\${GCM_LIB_DIR}\""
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

printf 'PASS: module loading, fast-path GCM_LIB_DIR, and gcm app verified.\n'
