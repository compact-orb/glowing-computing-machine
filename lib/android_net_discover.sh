# shellcheck shell=bash
# Read-only Android connectivity, routing-table, and IMS discovery.

[[ -n "${_GCM_ANDROID_NET_DISCOVER_LOADED:-}" ]] && return 0
readonly _GCM_ANDROID_NET_DISCOVER_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    if [[ ! -L "${BASH_SOURCE[0]}" &&
        -r "${BASH_SOURCE[0]%/*}/lib_dir.sh" ]]; then
        # shellcheck source=../lib/lib_dir.sh
        source "${BASH_SOURCE[0]%/*}/lib_dir.sh"
    else
        _gcm_self="$(realpath "${BASH_SOURCE[0]}")"
        GCM_LIB_DIR="${_gcm_self%/*}"
        unset _gcm_self
    fi
fi
if [[ -z "${_GCM_COMMON_LOADED:-}" ]]; then
    # shellcheck source=../lib/common.sh
    source "${GCM_LIB_DIR}/common.sh"
fi
if [[ -z "${_GCM_CONFIG_LOADED:-}" ]]; then
    # shellcheck source=../lib/config.sh
    source "${GCM_LIB_DIR}/config.sh"
fi
if [[ -z "${_GCM_NET_EXEC_LOADED:-}" ]]; then
    # shellcheck source=../lib/net_exec.sh
    source "${GCM_LIB_DIR}/net_exec.sh"
fi

_ANET_SNAP_ACTIVE=0
_ANET_SNAP_HAS_R4=0
_ANET_SNAP_R4=""
_ANET_SNAP_HAS_R6=0
_ANET_SNAP_R6=""
_ANET_SNAP_HAS_CONN=0
_ANET_SNAP_CONN=""
_ANET_SNAP_HAS_RT=0
declare -gA _ANET_SNAP_RT=()
declare -gA _ANET_SNAP_REV=()

android_net_snapshot_clear() {
    _ANET_SNAP_HAS_R4=0
    _ANET_SNAP_R4=""
    _ANET_SNAP_HAS_R6=0
    _ANET_SNAP_R6=""
    _ANET_SNAP_HAS_CONN=0
    _ANET_SNAP_CONN=""
    _ANET_SNAP_HAS_RT=0
    _ANET_SNAP_RT=()
    _ANET_SNAP_REV=()
}

# Cycle-scoped ip -4/-6 rule show, rt_tables, and dumpsys connectivity
# snapshot: caches lookups for a single reconcile/status cycle; mutating
# paths clear it via android_net_snapshot_clear, and callers end it with
# android_net_snapshot_end.
android_net_snapshot_begin() {
    _ANET_SNAP_ACTIVE=1
    android_net_snapshot_clear
}

android_net_snapshot_end() {
    _ANET_SNAP_ACTIVE=0
    android_net_snapshot_clear
}

android_net_get_rules() {
    local _agr_fam="${1:?missing family (-4|-6)}"
    local _agr_out="${2:?missing outvar}"
    if ((_ANET_SNAP_ACTIVE == 1)); then
        if [[ "${_agr_fam}" == "-4" ]]; then
            if ((_ANET_SNAP_HAS_R4 == 0)); then
                _ANET_SNAP_R4="$(run_ip -4 rule show 2>/dev/null || true)"
                _ANET_SNAP_HAS_R4=1
            fi
            printf -v "${_agr_out}" '%s' "${_ANET_SNAP_R4}"
        else
            if ((_ANET_SNAP_HAS_R6 == 0)); then
                _ANET_SNAP_R6="$(run_ip -6 rule show 2>/dev/null || true)"
                _ANET_SNAP_HAS_R6=1
            fi
            printf -v "${_agr_out}" '%s' "${_ANET_SNAP_R6}"
        fi
        return 0
    fi
    local _agr_val=""
    _agr_val="$(run_ip "${_agr_fam}" rule show 2>/dev/null || true)"
    printf -v "${_agr_out}" '%s' "${_agr_val}"
}

# Structurally anchors ni{[...]}, network{N}, lp{{...}}/lp{null}, and
# nc{[ ... ]} without trusting quote parity or <...> balance inside
# untrusted Wi-Fi SSID fields; ignores <=/>= comparison operators, fails
# closed on unclosed ni{[, truncates nc_blk before TransportInfo:/SSID:,
# and preserves def_nid fallback when Capabilities: cannot be parsed.
readonly _ANET_AWK_PARSE_CONNECTIVITY='
    function anet_valid_netid(nid,    nv) {
        if (nid == "") {
            return 0
        }
        nv = nid + 0
        return (nv >= 100 && nv <= 65535)
    }
    function anet_skip_ws(s, pos,    len) {
        len = length(s)
        while (pos <= len && substr(s, pos, 1) ~ /[ \t]/) {
            pos++
        }
        return pos
    }
    function anet_skip_ni(s, pos, has_nid,
        tail, len, next_re, aosp_re, fo_re, off, p, end_rel, ch) {
        len = length(s)
        tail = substr(s, pos + 4)
        aosp_re = ",[ \t]*failover:[ \t]*(true|false)"
        aosp_re = aosp_re ",[ \t]*available:[ \t]*(true|false)"
        aosp_re = aosp_re ",[ \t]*roaming:[ \t]*(true|false)\\]\\}"
        if (match(tail, aosp_re)) {
            end_rel = RSTART + RLENGTH
            ch = substr(tail, end_rel, 1)
            if (ch == "" || ch ~ /[ \t}]/) {
                return pos + 3 + end_rel
            }
        }
        if (has_nid) {
            next_re = "^[ \t]+((net)?handle\\{[0-9]+\\}[ \t]+)?"
            next_re = next_re "(lp\\{\\{|lp\\{null\\}|nc\\{\\[)"
        } else {
            next_re = "^[ \t]+([Nn]etwork\\{[0-9]+\\}|netId=[0-9]+)"
            next_re = next_re "[ \t]+((net)?handle\\{[0-9]+\\}[ \t]+)?"
            next_re = next_re "(lp\\{\\{|lp\\{null\\}|nc\\{\\[)"
        }
        fo_re = ",[ \t]*failover:[ \t]*(true|false)\\]\\}"
        if (match(tail, fo_re)) {
            end_rel = RSTART + RLENGTH
            if (substr(tail, end_rel) ~ next_re) {
                return pos + 3 + end_rel
            }
        }
        off = 0
        while ((p = index(substr(tail, off + 1), "]}")) > 0) {
            end_rel = off + p + 2
            if (substr(tail, end_rel) ~ next_re) {
                return pos + 3 + end_rel
            }
            off = off + p + 1
        }
        return len + 1
    }
    function anet_skip_ws_and_ni(s, pos, has_nid,    rest) {
        pos = anet_skip_ws(s, pos)
        if (has_nid) {
            rest = substr(s, pos)
            if (match(rest, /^(net)?handle\{[0-9]+\}/)) {
                pos = anet_skip_ws(s, pos + RLENGTH)
            }
        }
        if (substr(s, pos, 4) == "ni{[") {
            pos = anet_skip_ni(s, pos, has_nid)
            pos = anet_skip_ws(s, pos)
        } else if (substr(s, pos, 8) == "ni{null}") {
            pos = anet_skip_ws(s, pos + 8)
        }
        return pos
    }
    function anet_find_last_end(s,    off, p, last) {
        off = 0
        last = 0
        while ((p = index(substr(s, off + 1), "]}")) > 0) {
            last = off + p
            off = last + 1
        }
        return last
    }
    function anet_open_delim_mode(seg,    i, j, n, ch, prev) {
        n = length(seg)
        for (i = 1; i <= n; i++) {
            ch = substr(seg, i, 1)
            if (ch == "]" && substr(seg, i + 1, 1) == "}") {
                return 0
            }
            prev = (i > 1 ? substr(seg, i - 1, 1) : "")
            if (i == 1 || prev == " " || prev == "\t") {
                if (substr(seg, i, 14) == "TransportInfo:") {
                    j = anet_skip_ws(seg, i + 14)
                    if (j <= n && substr(seg, j, 1) == "<") {
                        return 1
                    }
                } else if (substr(seg, i, 5) == "SSID:") {
                    j = anet_skip_ws(seg, i + 5)
                    if (j <= n && substr(seg, j, 1) == "\"") {
                        return 2
                    }
                }
            }
        }
        return 0
    }
    function anet_lp_may_spoof(s, lp_pos, nc_pos,    lp_seg) {
        if (lp_pos == 0 || nc_pos <= lp_pos + 4) {
            return 0
        }
        lp_seg = substr(s, lp_pos + 4, nc_pos - lp_pos - 4)
        return (lp_seg ~ /(^|[ \t])(Domains|HttpProxy):/)
    }
    function anet_skip_ssid_quote(s, pos,
        j, n, ch, nxt, tail, last, dup_re) {
        n = length(s)
        last = 0
        dup_re = "^,[ \t]*BSSID:[^,]*\",[ \t]*BSSID:"
        for (j = pos + 1; j <= n; j++) {
            ch = substr(s, j, 1)
            if (ch == "\\") {
                nxt = substr(s, j + 1, 1)
                if (nxt == "\\") {
                    j++
                    continue
                }
                if (nxt == "\"" &&
                    substr(s, j + 2) !~ /^,[ \t]*BSSID:/) {
                    j++
                    continue
                }
            }
            if (ch == "\"") {
                tail = substr(s, j + 1)
                if (tail ~ /^,[ \t]*BSSID:/ || tail ~ /^[ \t]*>/) {
                    last = j
                    if (tail !~ dup_re) {
                        return j
                    }
                }
            }
        }
        return last
    }
    function anet_suf_closes_delim(suf, mode, may_lp,
        i, n, ti_depth, ch, prev, pre, post, ti_open, sp_open,
        ti_re, sp_re, q_end) {
        if (mode == 1) {
            n = length(suf)
            ti_depth = 1
            ti_open = "(^|[ \t])TransportInfo:[ \t]*$"
            sp_open = "(^|[ \t])Specifier:[ \t]*$"
            ti_re = "^(SSID:[ \t]*(\"|<unknown ssid>)"
            ti_re = ti_re "|VcnTransportInfo)"
            sp_re = "^([0-9]+>|[A-Za-z0-9_.]+[ \t]*\\[)"
            for (i = 1; i <= n; i++) {
                ch = substr(suf, i, 1)
                if ((ch == "<" || ch == ">") &&
                    substr(suf, i + 1, 1) == "=") {
                    i++
                    continue
                }
                if (ti_depth > 1 && ch == "S") {
                    prev = (i > 1 ? substr(suf, i - 1, 1) : "")
                    if ((i == 1 || prev == "<" || prev == " " ||
                        prev == "\t") &&
                        match(substr(suf, i), /^SSID:[ \t]*"/)) {
                        q_end = anet_skip_ssid_quote(suf,
                            i + RLENGTH - 1)
                        if (q_end > 0) {
                            i = q_end
                            continue
                        }
                    }
                }
                if (ch == "<") {
                    if (substr(suf, i, 14) == "<unknown ssid>") {
                        i += 13
                        continue
                    }
                    if (!may_lp) {
                        continue
                    }
                    pre = substr(suf, 1, i - 1)
                    if (pre ~ /(^|[ \t])Transports:[ \t]*[^ \t\]]+/ &&
                        pre ~ /(^|[ \t])Capabilities:[ \t]*[^ \t\]]+/) {
                        post = substr(suf, i + 1)
                        if ((pre ~ ti_open && post ~ ti_re) ||
                            (pre ~ sp_open && post ~ sp_re)) {
                            ti_depth++
                        }
                    }
                } else if (ch == ">") {
                    ti_depth--
                    if (ti_depth == 0) {
                        return 1
                    }
                }
            }
            return 0
        }
        if (mode == 2) {
            if (match(suf, /(^|[ \t<])SSID:[ \t]*"/)) {
                pre = substr(suf, 1, RSTART - 1)
                if (index(pre, "\"") > 0) {
                    return 1
                }
                if (pre ~ /(^|[ \t])Transports:[ \t]*[^ \t\]]+/ &&
                    pre ~ /(^|[ \t])Capabilities:[ \t]*[^ \t\]]+/) {
                    post = substr(suf, RSTART + RLENGTH)
                    if (post ~ /^"[ \t]*$/) {
                        return 1
                    }
                    return (index(post, "\"") == 0)
                }
            }
            if (may_lp &&
                match(suf, /(^|[ \t<])SSID:[ \t]*<unknown ssid>/)) {
                pre = substr(suf, 1, RSTART - 1)
                if (index(pre, "\"") > 0) {
                    return 1
                }
                if (pre ~ /(^|[ \t])Transports:[ \t]*[^ \t\]]+/ &&
                    pre ~ /(^|[ \t])Capabilities:[ \t]*[^ \t\]]+/) {
                    return 0
                }
            }
            return (index(suf, "\"") > 0)
        }
        return 0
    }
    function anet_in_open_delim(seg, suf, may_lp,    mode) {
        mode = anet_open_delim_mode(seg)
        if (mode == 0) {
            return 0
        }
        return anet_suf_closes_delim(suf, mode, may_lp)
    }
    function anet_extract_netid(s, cur, out,    rest, nid) {
        cur = anet_skip_ws_and_ni(s, cur, 0)
        if (cur > length(s)) {
            return 0
        }
        nid = ""
        rest = substr(s, cur)
        if (match(rest, /^[Nn]etwork\{[0-9]+\}/)) {
            nid = substr(rest, RSTART, RLENGTH)
            sub(/^[Nn]etwork\{/, "", nid)
            sub(/\}$/, "", nid)
            cur = cur + RLENGTH
        } else if (match(rest, /^netId=[0-9]+/)) {
            nid = substr(rest, 7, RLENGTH - 6)
            cur = cur + RLENGTH
        }
        if (!anet_valid_netid(nid)) {
            return 0
        }
        cur = anet_skip_ws_and_ni(s, cur, 1)
        if (cur > length(s)) {
            return 0
        }
        out["nid"] = nid
        out["cur"] = cur
        return 1
    }
    function anet_anchor_blocks(s, cur, out,
        last_end, lp_pos, rest, tok, tok_pos, scan_start,
        nc_re, nc_pos, off, m_end, cand, seg, suf) {
        last_end = anet_find_last_end(s)
        if (last_end == 0) {
            return 0
        }
        lp_pos = 0
        rest = substr(s, cur)
        if (match(rest, /(^|[ \t}])(lp\{\{|lp\{null\}|nc\{\[)/)) {
            tok = substr(rest, RSTART, RLENGTH)
            sub(/^[ \t}]+/, "", tok)
            tok_pos = cur + RSTART + RLENGTH - length(tok) - 1
            if (tok == "lp{{") {
                lp_pos = tok_pos
                scan_start = lp_pos + 4
                nc_re = "[}][}][ \t]+nc[{][[]"
            } else if (tok == "lp{null}") {
                scan_start = tok_pos + 7
                nc_re = "[}][ \t]+nc[{][[]"
            } else {
                if (tok_pos >= last_end) {
                    return 0
                }
                out["lp_pos"] = 0
                out["nc_pos"] = tok_pos
                return 1
            }
        } else {
            return 0
        }
        nc_pos = 0
        off = scan_start - 1
        while (match(substr(s, off + 1), nc_re)) {
            m_end = off + RSTART + RLENGTH - 1
            cand = m_end - 3
            if (cand >= last_end) {
                break
            }
            if (nc_pos > 0) {
                seg = substr(s, nc_pos + 4, cand - nc_pos - 4)
                suf = substr(s, cand, last_end - cand)
                if (anet_in_open_delim(seg, suf,
                    anet_lp_may_spoof(s, lp_pos, nc_pos))) {
                    break
                }
            }
            nc_pos = cand
            off = m_end
        }
        if (nc_pos == 0) {
            return 0
        }
        out["lp_pos"] = lp_pos
        out["nc_pos"] = nc_pos
        return 1
    }
    function anet_extract_nc_blk(s, nc_pos,    nc_tail, nc_end, nc_blk) {
        nc_tail = substr(s, nc_pos + 4)
        nc_end = index(nc_tail, "]}")
        if (nc_end == 0) {
            return ""
        }
        nc_blk = substr(nc_tail, 1, nc_end - 1)
        if (match(nc_blk, /(^|[ \t])(TransportInfo|SSID):/)) {
            nc_blk = substr(nc_blk, 1, RSTART - 1)
        }
        return nc_blk
    }
    function anet_record_network(s, nid, lp_pos, nc_pos, nc_blk,
        caps, tr, lp_blk, iface, key) {
        if (!match(nc_blk, /Capabilities:[ \t]*[^ \t\]]+/)) {
            return
        }
        parsed_caps[nid] = 1
        caps = substr(nc_blk, RSTART, RLENGTH)
        sub(/^Capabilities:[ \t]*/, "", caps)
        caps = "&" caps "&"
        if (index(caps, "&NOT_VPN&") == 0) {
            return
        }
        if (index(caps, "&INTERNET&") > 0 &&
            index(caps, "&NOT_RESTRICTED&") > 0) {
            if (!(nid in seen_inet)) {
                seen_inet[nid] = 1
                inet_ord[++inet_cnt] = nid
            }
            return
        }
        if (index(caps, "&INTERNET&") == 0 &&
            index(caps, "&NOT_RESTRICTED&") == 0 &&
            (index(caps, "&IMS&") > 0 ||
                index(caps, "&EIMS&") > 0)) {
            if (!match(nc_blk, /Transports:[ \t]*[^ \t\]]+/)) {
                return
            }
            tr = substr(nc_blk, RSTART, RLENGTH)
            sub(/^Transports:[ \t]*/, "", tr)
            tr = "|" tr "|"
            if (index(tr, "|CELLULAR|") == 0) {
                return
            }
            if (lp_pos == 0 || lp_pos + 4 >= nc_pos) {
                return
            }
            lp_blk = substr(s, lp_pos + 4, nc_pos - lp_pos - 4)
            if (!match(lp_blk, /InterfaceName:[ \t]*[^ \t,\}\]]+/)) {
                return
            }
            iface = substr(lp_blk, RSTART, RLENGTH)
            sub(/^InterfaceName:[ \t]*/, "", iface)
            if (iface == "" || iface == "null" || iface == "<none>") {
                return
            }
            key = nid "|" iface
            if (!(key in seen_ims)) {
                seen_ims[key] = 1
                ims_ord[++ims_cnt] = nid " " iface
            }
        }
    }
    BEGIN {
        def_nid = ""
        inet_cnt = 0
        ims_cnt = 0
        stop_re = "^(Status for known UIDs:|Network Requests:"
        stop_re = stop_re "|mLegacyTypeTracker:|Events"
        stop_re = stop_re "|Event log:|Log:)"
    }
    {
        sub(/\r$/, "")
        if ($0 ~ stop_re) {
            exit
        }
        if (/^[ \t]*Active default network:[ \t]*[0-9]+/) {
            line = $0
            sub(/^.*Active default network:[ \t]*/, "", line)
            sub(/[^0-9].*$/, "", line)
            def_nid = line
            next
        }
        if (/NetworkAgentInfo\{/) {
            cur = index($0, "NetworkAgentInfo{") + 17
            if (!anet_extract_netid($0, cur, st)) {
                next
            }
            if (!anet_anchor_blocks($0, st["cur"], st)) {
                next
            }
            nc_blk = anet_extract_nc_blk($0, st["nc_pos"])
            if (nc_blk == "") {
                next
            }
            anet_record_network($0, st["nid"], st["lp_pos"],
                st["nc_pos"], nc_blk)
        }
    }
    END {
        if (anet_valid_netid(def_nid)) {
            print "DEF", def_nid
        }
        for (i = 1; i <= inet_cnt; i++) {
            print "INET", inet_ord[i]
        }
        if (anet_valid_netid(def_nid) && !(def_nid in parsed_caps) &&
            !(def_nid in seen_inet)) {
            print "INET", def_nid
        }
        for (i = 1; i <= ims_cnt; i++) {
            print "IMS", ims_ord[i]
        }
    }
'

_anet_parse_connectivity() {
    awk "${_ANET_AWK_PARSE_CONNECTIVITY}" 2>/dev/null || true
}

_anet_get_connectivity() {
    local _agc_out="${1:?missing outvar}"
    if ((_ANET_SNAP_ACTIVE == 1)); then
        if ((_ANET_SNAP_HAS_CONN == 0)); then
            if command -v dumpsys >/dev/null 2>&1; then
                _ANET_SNAP_CONN="$(
                    dumpsys connectivity 2>/dev/null |
                        _anet_parse_connectivity || true
                )"
            else
                _ANET_SNAP_CONN=""
            fi
            _ANET_SNAP_HAS_CONN=1
        fi
        printf -v "${_agc_out}" '%s' "${_ANET_SNAP_CONN}"
        return 0
    fi
    local _agc_val=""
    if command -v dumpsys >/dev/null 2>&1; then
        _agc_val="$(
            dumpsys connectivity 2>/dev/null |
                _anet_parse_connectivity || true
        )"
    fi
    printf -v "${_agc_out}" '%s' "${_agc_val}"
}

android_net_phys_internet_netids() {
    local skip_nid="${1:-}"
    local conn="" tag="" nid=""
    _anet_get_connectivity conn
    [[ -n "${conn}" ]] || return 0
    while IFS=' ' read -r tag nid _; do
        [[ "${tag}" == "INET" && "${nid}" =~ ^[0-9]+$ ]] || continue
        [[ -n "${skip_nid}" && "${nid}" == "${skip_nid}" ]] && continue
        printf '%s\n' "${nid}"
    done <<<"${conn}"
}

android_net_default_phys_netid() {
    local skip_nid="${1:-}"
    local conn="" tag="" nid=""
    _anet_get_connectivity conn
    [[ -n "${conn}" ]] || return 0
    while IFS=' ' read -r tag nid _; do
        [[ "${tag}" == "DEF" && "${nid}" =~ ^[0-9]+$ ]] || continue
        if [[ -z "${skip_nid}" || "${nid}" != "${skip_nid}" ]]; then
            printf '%s\n' "${nid}"
        fi
        return 0
    done <<<"${conn}"
}

android_net_load_rt_tables() {
    local -n _alrt_map="${1:?missing map var}"
    _alrt_map=()
    local _alrt_rev_var="${2:-}"
    if [[ -n "${_alrt_rev_var}" ]]; then
        local -n _alrt_rev="${_alrt_rev_var}"
        # shellcheck disable=SC2034
        _alrt_rev=()
    fi
    local _alrt_k=""
    if ((_ANET_SNAP_ACTIVE == 1 && _ANET_SNAP_HAS_RT == 1)); then
        for _alrt_k in "${!_ANET_SNAP_RT[@]}"; do
            _alrt_map["${_alrt_k}"]="${_ANET_SNAP_RT[${_alrt_k}]}"
        done
        if [[ -n "${_alrt_rev_var}" ]]; then
            for _alrt_k in "${!_ANET_SNAP_REV[@]}"; do
                _alrt_rev["${_alrt_k}"]="${_ANET_SNAP_REV[${_alrt_k}]}"
            done
        fi
        return 0
    fi
    local rt_f="${GCM_ANDROID_RT_TABLES:-/data/misc/net/rt_tables}"
    if [[ -r "${rt_f}" ]]; then
        local line tid tname
        while IFS= read -r line || [[ -n "${line}" ]]; do
            line="${line%$'\r'}"
            line="${line%%#*}"
            trim_ws "${line}" line
            [[ -n "${line}" ]] || continue
            IFS=$' \t' read -r tid tname _ <<<"${line}" || true
            [[ "${tid}" =~ ^[0-9]+$ && -n "${tname}" ]] || continue
            _alrt_map["${tname}"]="${tid}"
            if [[ -n "${_alrt_rev_var}" ]]; then
                _alrt_rev["${tid}"]="${tname}"
            fi
            if ((_ANET_SNAP_ACTIVE == 1)); then
                _ANET_SNAP_RT["${tname}"]="${tid}"
                _ANET_SNAP_REV["${tid}"]="${tname}"
            fi
        done <"${rt_f}"
    fi
    if ((_ANET_SNAP_ACTIVE == 1)); then
        _ANET_SNAP_HAS_RT=1
    fi
}

_anet_iface_table_id() {
    local _ait_if="${1:?missing iface}"
    local _ait_out="${2:?missing outvar}"
    [[ -r "/sys/class/net/${_ait_if}/ifindex" ]] || return 1
    local _ait_idx=""
    IFS= read -r _ait_idx <"/sys/class/net/${_ait_if}/ifindex" || true
    _ait_idx="${_ait_idx//[$'\r\n\t ']/}"
    [[ "${_ait_idx}" =~ ^[0-9]+$ ]] || return 1
    printf -v "${_ait_out}" '%d' "$((1000 + 10#${_ait_idx}))"
}

android_net_build_excluded_set() {
    local _abes_rt_var="${1:-}"
    local _abes_rev_var="${2:-}"
    local -n _abes_out="${3:?missing out set}"
    _abes_out=()

    local -a _abes_ifaces=(
        dummy0 dummy0_local local_network
        "${GCM_IF_INET}" "${GCM_IF_WSP2P}" "${GCM_IF_P2P}"
        "${GCM_IF_INET}_local" "${GCM_IF_WSP2P}_local"
        "${GCM_IF_P2P}_local"
    )
    local -A _abes_if_set=()
    local _abes_tok="" _abes_tid="" _abes_lbase=""
    for _abes_tok in "${_abes_ifaces[@]}"; do
        [[ -n "${_abes_tok}" ]] || continue
        _abes_out["${_abes_tok}"]=1
        _abes_if_set["${_abes_tok}"]=1
    done
    # Table 97 is AOSP's built-in local_network routing table ID.
    for _abes_tok in local main default unspec 0 97 253 254 255 \
        "${TABLE_INET:-51801}" "${TABLE_P2P:-51802}" "${GCM_TABLE_WSP2P}"; do
        [[ -n "${_abes_tok}" ]] && _abes_out["${_abes_tok}"]=1
    done
    if [[ -n "${_abes_rt_var}" ]]; then
        local -n _abes_rt="${_abes_rt_var}"
        for _abes_tok in "${_abes_ifaces[@]}"; do
            _abes_tid="${_abes_rt[${_abes_tok}]:-}"
            [[ -n "${_abes_tid}" ]] && _abes_out["${_abes_tid}"]=1
        done
    fi
    if [[ -n "${_abes_rev_var}" ]]; then
        local -n _abes_rev="${_abes_rev_var}"
        for _abes_tid in "${!_abes_rev[@]}"; do
            if [[ -n "${_abes_if_set[${_abes_rev[${_abes_tid}]:-}]:-}" ]]; then
                _abes_out["${_abes_tid}"]=1
            fi
        done
    fi
    _abes_lbase="${GCM_ANDROID_LOCAL_TABLE_OFFSET}"
    for _abes_tok in dummy0 "${GCM_IF_INET}" "${GCM_IF_WSP2P}" \
        "${GCM_IF_P2P}"; do
        if _anet_iface_table_id "${_abes_tok}" _abes_tid; then
            _abes_out["${_abes_tid}"]=1
            _abes_out["$((_abes_lbase + 10#${_abes_tid} - 1000))"]=1
        fi
    done
}

_anet_resolve_table_token() {
    local _art_tok="${1:-}"
    local -n _art_rt="${2:?missing rt map}"
    local -n _art_ex="${3:?missing excluded set}"
    local _art_out="${4:?missing outvar}"
    [[ -n "${_art_tok}" && -z "${_art_ex[${_art_tok}]:-}" ]] || return 1

    local _art_res="" _art_if_tid=""
    if [[ "${_art_tok}" =~ ^[0-9]+$ ]]; then
        _art_res="${_art_tok}"
    elif [[ -n "${_art_rt[${_art_tok}]:-}" ]]; then
        _art_res="${_art_rt[${_art_tok}]}"
    elif _anet_iface_table_id "${_art_tok}" _art_if_tid; then
        _art_res="${_art_if_tid}"
    else
        _art_res="${_art_tok}"
    fi
    [[ -n "${_art_res}" && -z "${_art_ex[${_art_res}]:-}" ]] || return 1
    printf -v "${_art_out}" '%s' "${_art_res}"
}

_anet_rule_includes_uid0() {
    local line="${1:-}"
    local re='[[:space:]]uidrange[[:space:]]+([0-9]+)-([0-9]+)'
    if [[ "${line}" =~ ${re} ]]; then
        ((10#${BASH_REMATCH[1]} <= 0 && 10#${BASH_REMATCH[2]} >= 0)) ||
            return 1
    fi
    return 0
}

_anet_rule_matches_gcm_marks() {
    local line="${1:-}"
    local m_re='[[:space:]]fwmark[[:space:]]+(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+)'
    if [[ "${line}" =~ ${m_re} ]]; then
        local m_val="${BASH_REMATCH[1]}" m_mask="${BASH_REMATCH[2]}"
        (((GCM_ANDROID_MARK_INET & m_mask) == m_val)) &&
            (((GCM_ANDROID_MARK_P2P & m_mask) == m_val)) || return 1
    fi
    return 0
}

_anet_find_ims_rule_table() {
    local _afir_rules="${1:-}"
    local _afir_nid="${2:?missing netid}"
    local _afir_iface="${3:?missing iface}"
    local _afir_rt_var="${4:?missing rt var}"
    local _afir_ex_var="${5:?missing ex var}"
    local _afir_out="${6:?missing outvar}"
    printf -v "${_afir_out}" '%s' ""
    [[ -n "${_afir_rules}" ]] || return 1

    # AOSP RouteController bits: 0xd0000/0xdffff = explicitlySelected +
    # PERMISSION_SYSTEM + PERMISSION_NETWORK + 16-bit netId; 0xc0000/0xc0000
    # = PERMISSION_SYSTEM + PERMISSION_NETWORK.
    local _afir_imask="${GCM_ANDROID_IMS_MARK_MASK}"
    local _afir_pmark="${GCM_ANDROID_PERM_SYS_MARK}"
    local _afir_want_m=$((GCM_ANDROID_IMS_MARK_BASE | 10#${_afir_nid}))
    local _afir_mre='[[:space:]]fwmark[[:space:]]+'
    _afir_mre+='(0x[0-9a-fA-F]+)/(0x[0-9a-fA-F]+)'
    local _afir_lre='[[:space:]]lookup[[:space:]]+([^[:space:]]+)'
    local _afir_ore='[[:space:]]oif[[:space:]]+([^[:space:]]+)'
    local _afir_line="" _afir_pref="" _afir_mv="" _afir_mm="" _afir_res=""
    local _afir_fb=""

    while IFS= read -r _afir_line; do
        [[ -n "${_afir_line}" ]] || continue
        _afir_pref="${_afir_line%%:*}"
        _afir_pref="${_afir_pref//[$'\t ']/}"
        [[ "${_afir_line}" =~ ${_afir_mre} ]] || continue
        _afir_mv="${BASH_REMATCH[1]}"
        _afir_mm="${BASH_REMATCH[2]}"
        [[ "${_afir_line}" =~ ${_afir_lre} ]] || continue
        _afir_res=""
        _anet_resolve_table_token "${BASH_REMATCH[1]}" "${_afir_rt_var}" \
            "${_afir_ex_var}" _afir_res || continue
        if [[ "${_afir_pref}" == "16000" ]]; then
            if (((_afir_mv & _afir_imask) == _afir_want_m)) &&
                (((_afir_mm & _afir_imask) == _afir_imask)); then
                printf -v "${_afir_out}" '%s' "${_afir_res}"
                return 0
            fi
            # Reject immediately if netId has a non-restricted 16000 rule so
            # standard physical interfaces (e.g. wlan0) never match 17000.
            if (((_afir_mv & 0xffff) == 10#${_afir_nid})) &&
                (((_afir_mm & 0xffff) == 0xffff)); then
                return 1
            fi
        elif [[ "${_afir_pref}" == "17000" && -z "${_afir_fb}" ]]; then
            if (((_afir_mv & _afir_pmark) == _afir_pmark)) &&
                (((_afir_mm & _afir_pmark) == _afir_pmark)) &&
                [[ "${_afir_line}" =~ ${_afir_ore} &&
                    "${BASH_REMATCH[1]}" == "${_afir_iface}" ]]; then
                _afir_fb="${_afir_res}"
            fi
        fi
    done < <(
        awk '/^[ \t]*(16000|17000):/' <<<"${_afir_rules}" 2>/dev/null || true
    )

    if [[ -n "${_afir_fb}" ]]; then
        printf -v "${_afir_out}" '%s' "${_afir_fb}"
        return 0
    fi
    return 1
}

android_net_ims_networks() {
    local -n _anim_out="${1:?missing out array}"
    _anim_out=()

    local _anim_conn=""
    _anet_get_connectivity _anim_conn
    [[ -n "${_anim_conn}" ]] || return 0

    local _anim_r4="" _anim_r6="" _anim_rt_var="${4:-}" _anim_ex_var="${5:-}"
    if (($# >= 2)); then
        _anim_r4="$2"
    else
        android_net_get_rules -4 _anim_r4
    fi
    if (($# >= 3)); then
        _anim_r6="$3"
    else
        android_net_get_rules -6 _anim_r6
    fi
    if [[ -z "${_anim_rt_var}" || -z "${_anim_ex_var}" ]]; then
        # shellcheck disable=SC2034
        local -A _anim_lrt=() _anim_lrev=() _anim_lex=()
        android_net_load_rt_tables _anim_lrt _anim_lrev
        android_net_build_excluded_set _anim_lrt _anim_lrev _anim_lex
        _anim_rt_var="_anim_lrt"
        _anim_ex_var="_anim_lex"
    fi

    local _anim_if_re='^[a-zA-Z0-9_.:-]{1,15}$'
    local _anim_tag="" _anim_nid="" _anim_if="" _anim_t4="" _anim_t6=""
    while IFS=' ' read -r _anim_tag _anim_nid _anim_if _; do
        [[ "${_anim_tag}" == "IMS" && "${_anim_nid}" =~ ^[0-9]+$ ]] ||
            continue
        [[ "${_anim_if}" =~ ${_anim_if_re} ]] || continue
        case "${_anim_if}" in
        lo | dummy0 | "${GCM_IF_INET}" | "${GCM_IF_WSP2P}" | "${GCM_IF_P2P}")
            continue
            ;;
        esac
        _anim_t4=""
        _anim_t6=""
        _anet_find_ims_rule_table "${_anim_r4}" "${_anim_nid}" "${_anim_if}" \
            "${_anim_rt_var}" "${_anim_ex_var}" _anim_t4 || true
        _anet_find_ims_rule_table "${_anim_r6}" "${_anim_nid}" "${_anim_if}" \
            "${_anim_rt_var}" "${_anim_ex_var}" _anim_t6 || true
        if [[ -n "${_anim_t4}" || -n "${_anim_t6}" ]]; then
            _anim_out+=("${_anim_nid}|${_anim_if}|${_anim_t4}|${_anim_t6}")
        fi
    done <<<"${_anim_conn}"
}

# Pair discovered physical tables (default network first) with active
# Android 14+ *_local tables present in 25000/26000 rules so background
# cellular *_local tables never hijack Wi-Fi mDNS (224.0.0.0/24).
_anet_pair_local_tables() {
    local -n _apl_def="${1:?missing def arr}"
    local -n _apl_all="${2:?missing all arr}"
    local -n _apl_s_all="${3:?missing seen all map}"
    local -n _apl_s25="${4:?missing local map}"
    local -n _apl_rt="${5:?missing rt map}"
    local -n _apl_ex="${6:?missing ex map}"
    local _apl_rev_var="${7:-}"
    if [[ -n "${_apl_rev_var}" ]]; then
        local -n _apl_rev="${_apl_rev_var}"
    fi
    local -a _apl_ord=("${_apl_def[@]}" "${_apl_all[@]}")
    local _apl_t="" _apl_tn="" _apl_lt="" _apl_cid=""
    local _apl_lbase="${GCM_ANDROID_LOCAL_TABLE_OFFSET}"
    for _apl_t in "${_apl_ord[@]}"; do
        _apl_lt=""
        if [[ -n "${_apl_rev_var}" ]]; then
            _apl_tn="${_apl_rev[${_apl_t}]:-}"
            if [[ -n "${_apl_tn}" && "${_apl_tn}" != *_local &&
                -n "${_apl_rt[${_apl_tn}_local]:-}" ]]; then
                _apl_lt="${_apl_rt[${_apl_tn}_local]}"
            fi
        fi
        if [[ -z "${_apl_lt}" ]]; then
            if [[ "${_apl_t}" =~ ^[0-9]+$ ]] &&
                ((10#${_apl_t} >= 1000 && 10#${_apl_t} < 1000000)); then
                _apl_cid="$((_apl_lbase + 10#${_apl_t} - 1000))"
                [[ -n "${_apl_s25[${_apl_cid}]:-}" ]] &&
                    _apl_lt="${_apl_cid}"
            elif [[ "${_apl_t}" != *_local &&
                -n "${_apl_s25[${_apl_t}_local]:-}" ]]; then
                _apl_lt="${_apl_t}_local"
            fi
        fi
        if [[ -n "${_apl_lt}" && -n "${_apl_s25[${_apl_lt}]:-}" &&
            -z "${_apl_ex[${_apl_lt}]:-}" &&
            -z "${_apl_s_all[${_apl_lt}]:-}" ]]; then
            _apl_s_all["${_apl_lt}"]=1
            _apl_all+=("${_apl_lt}")
        fi
    done
}

_anet_is_local_table() {
    local _ailt_raw="${1:-}"
    local _ailt_res="${2:-}"
    local _ailt_rev_var="${3:-}"
    if [[ "${_ailt_raw}" == *_local ]]; then
        return 0
    fi
    if [[ -n "${_ailt_rev_var}" ]]; then
        local -n _ailt_rev="${_ailt_rev_var}"
        [[ "${_ailt_rev[${_ailt_res}]:-}" == *_local ]] && return 0
    fi
    [[ "${_ailt_res}" =~ ^[0-9]+$ ]] &&
        ((10#${_ailt_res} >= GCM_ANDROID_LOCAL_TABLE_OFFSET))
}

android_net_analyze_rules() {
    local _aar_rules="${1:-}"
    local _aar_rt_var="${2:?missing rt var}"
    local _aar_ex_var="${3:?missing ex var}"
    local -n _aar_def="${4:?missing def out}"
    local -n _aar_all="${5:?missing all out}"
    local _aar_hnd_out="${6:?missing has_netd out}"
    local _aar_rev_var="${7:-}"
    _aar_def=()
    _aar_all=()
    printf -v "${_aar_hnd_out}" '%d' 0
    [[ -n "${_aar_rules}" ]] || return 0

    # AOSP RouteController tiers: 31000 primary default, 29000 fallback,
    # 26000 non-default/local physical ("all" only), 25000 per-UID *_local
    # (paired with physical tables in "all"), 23000 legacy/OEM default.
    local -a _aar_t31=() _aar_t29=() _aar_t23=()
    # shellcheck disable=SC2034
    local -A _aar_s_all=() _aar_s31=() _aar_s29=() _aar_s23=() _aar_s25=()
    local _aar_lre='[[:space:]]lookup[[:space:]]+([^[:space:]]+)'
    local _aar_line="" _aar_pref="" _aar_raw="" _aar_res="" _aar_hnd=0

    while IFS= read -r _aar_line; do
        [[ -n "${_aar_line}" ]] || continue
        _aar_pref="${_aar_line%%:*}"
        _aar_pref="${_aar_pref//[$'\t ']/}"
        [[ "${_aar_line}" =~ ${_aar_lre} ]] || continue
        _aar_raw="${BASH_REMATCH[1]}"
        _anet_resolve_table_token "${_aar_raw}" "${_aar_rt_var}" \
            "${_aar_ex_var}" _aar_res || continue

        if [[ "${_aar_pref}" == "25000" || "${_aar_pref}" == "26000" ]]; then
            if _anet_is_local_table "${_aar_raw}" "${_aar_res}" \
                "${_aar_rev_var}"; then
                _aar_s25["${_aar_res}"]=1
                continue
            fi
            [[ "${_aar_pref}" == "25000" ]] && continue
        fi
        _anet_rule_includes_uid0 "${_aar_line}" || continue

        if [[ -z "${_aar_s_all[${_aar_res}]:-}" ]]; then
            _aar_s_all["${_aar_res}"]=1
            _aar_all+=("${_aar_res}")
        fi
        # For _aar_def, gate only tiers 31000 and 29000 on GCM's outer marks
        # so restricted default rules fall back to a reachable tier (23000).
        case "${_aar_pref}" in
        31000)
            _anet_rule_matches_gcm_marks "${_aar_line}" || continue
            _aar_hnd=1
            if [[ -z "${_aar_s31[${_aar_res}]:-}" ]]; then
                _aar_s31["${_aar_res}"]=1
                _aar_t31+=("${_aar_res}")
            fi
            ;;
        29000)
            _anet_rule_matches_gcm_marks "${_aar_line}" || continue
            _aar_hnd=1
            if [[ -z "${_aar_s29[${_aar_res}]:-}" ]]; then
                _aar_s29["${_aar_res}"]=1
                _aar_t29+=("${_aar_res}")
            fi
            ;;
        26000)
            # Non-local physical routes at 26000 belong in _aar_all only.
            ;;
        23000)
            if [[ -z "${_aar_s23[${_aar_res}]:-}" ]]; then
                _aar_s23["${_aar_res}"]=1
                _aar_t23+=("${_aar_res}")
            fi
            ;;
        esac
    done < <(
        awk '/^[ \t]*(31000|29000|26000|25000|23000):/' <<<"${_aar_rules}" \
            2>/dev/null || true
    )

    if ((${#_aar_t31[@]} > 0)); then
        _aar_def=("${_aar_t31[@]}")
    elif ((${#_aar_t29[@]} > 0)); then
        _aar_def=("${_aar_t29[@]}")
    elif ((${#_aar_t23[@]} > 0)); then
        _aar_def=("${_aar_t23[@]}")
    fi

    _anet_pair_local_tables _aar_def _aar_all _aar_s_all _aar_s25 \
        "${_aar_rt_var}" "${_aar_ex_var}" "${_aar_rev_var}"

    printf -v "${_aar_hnd_out}" '%d' "${_aar_hnd}"
}

android_net_phys_tables() {
    local _anpt_fam="${1:?missing family (-4|-6)}"
    local _anpt_mode="${2:-default}"
    local -n _anpt_out="${3:?missing out array}"
    _anpt_out=()

    local _anpt_rt_var="${5:-}" _anpt_rev_var="${6:-}"
    if [[ -z "${_anpt_rt_var}" ]]; then
        local -A _anpt_local_rt=() _anpt_local_rev=()
        android_net_load_rt_tables _anpt_local_rt _anpt_local_rev
        _anpt_rt_var="_anpt_local_rt"
        _anpt_rev_var="_anpt_local_rev"
    fi

    local _anpt_rules=""
    if (($# >= 4)); then
        _anpt_rules="$4"
    else
        android_net_get_rules "${_anpt_fam}" _anpt_rules
    fi
    [[ -n "${_anpt_rules}" ]] || return 0

    local -A _anpt_ex=()
    android_net_build_excluded_set "${_anpt_rt_var}" "${_anpt_rev_var}" \
        _anpt_ex
    local -a _anpt_def=() _anpt_all=()
    local _anpt_hnd=0
    android_net_analyze_rules "${_anpt_rules}" "${_anpt_rt_var}" _anpt_ex \
        _anpt_def _anpt_all _anpt_hnd "${_anpt_rev_var}"
    if [[ "${_anpt_mode}" == "all" ]]; then
        _anpt_out=("${_anpt_all[@]}")
    else
        _anpt_out=("${_anpt_def[@]}")
    fi
}

android_net_phys_has_v6() {
    local -a phys6=()
    android_net_phys_tables -6 default phys6
    local tbl=""
    for tbl in "${phys6[@]}"; do
        if run_ip -6 route show table "${tbl}" 2>/dev/null |
            grep -Eq '^default([[:space:]]|$)'; then
            return 0
        fi
    done
    return 1
}
