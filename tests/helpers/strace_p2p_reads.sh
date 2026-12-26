#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

mode="${1:?mode required}"
p2p_sync_lib="${2:?p2p_sync_lib required}"

# shellcheck disable=SC1090
source "${p2p_sync_lib}"

case "${mode}" in
validate_snapshot)
    snap_f="${3:?snap_f required}"
    raw="$(<"${snap_f}")"
    p2p_validate_and_filter_snapshot "${raw}" "" "198.18.0.0/15" >/dev/null
    ;;
sse_frame)
    hdr="${3:?hdr required}"
    work="${4:?work required}"
    st="${5:?st required}"
    rn="${6:?rn required}"
    sse_in="${7:?sse_in required}"
    pub="${8:?pub required}"
    req_id="${9:?req_id required}"

    awk_bin=""
    awk_opts=""
    awk_chunked=0
    _p2p_sse_detect_awk awk_bin awk_opts awk_chunked
    fifo=""
    pid=""
    _p2p_sse_run_pipeline "${work}" "${hdr}" 262144 \
        "${awk_bin}" "${awk_opts}" "${awk_chunked}" \
        fifo pid --file "${sse_in}"
    last_rev=0
    # shellcheck disable=SC2034
    delay_sec=2
    # shellcheck disable=SC2034
    err_body=""
    exec {fd}<"${fifo}"
    _p2p_sync_consume_stream "${fd}" "${hdr}" "${req_id}" \
        "${pid}" "${pub}" "198.18.0.0/15" "${st}" "${rn}" \
        262144 "${work}" last_rev delay_sec err_body
    exec {fd}<&-
    gcm_terminate_pids "${pid}"
    [[ "${last_rev}" == "42" ]]
    ;;
*)
    printf 'Unknown strace_p2p_reads mode: %s\n' "${mode}" >&2
    exit 2
    ;;
esac
