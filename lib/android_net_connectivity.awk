# Structurally anchors ni{[...]}, network{N}, lp{{...}}/lp{null}, and
# nc{[ ... ]} in Android `dumpsys connectivity` output without trusting
# quote parity or <...> balance inside untrusted Wi-Fi SSID/Passpoint
# fields. Uses linear-time backward tail lookup, single-split candidate
# anchoring, incremental LinkProperties spoof tracking, and lazy suffix
# delimiter indexing. Ignores <=/>= comparison operators, fails closed
# on unclosed ni{[, truncates nc_blk before TransportInfo:/SSID:, and
# preserves def_nid fallback when Transports: or Capabilities: cannot
# be parsed.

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

function anet_skip_ws_lim(s, pos, end_pos,    ch) {
    while (pos <= end_pos) {
        ch = substr(s, pos, 1)
        if (ch != " " && ch != "\t") {
            break
        }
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

function anet_find_last_end(s,    i) {
    for (i = length(s) - 1; i >= 1; i--) {
        if (substr(s, i, 2) == "]}") {
            return i
        }
    }
    return 0
}

function anet_has_nc_prefix(s, cand, min_pos, need_two,    j, ch) {
    j = cand - 1
    while (j >= min_pos) {
        ch = substr(s, j, 1)
        if (ch != " " && ch != "\t") {
            break
        }
        j--
    }
    if (j == cand - 1 || j < min_pos) {
        return 0
    }
    if (need_two) {
        return (j - 1 >= min_pos && substr(s, j - 1, 2) == "}}")
    }
    return (substr(s, j, 1) == "}")
}

function anet_has_transports_caps(s) {
    return (s ~ /(^|[ \t])Transports:[ \t]*[^ \t\]]+/ &&
        s ~ /(^|[ \t])Capabilities:[ \t]*[^ \t\]]+/)
}

function anet_open_delim_mode(seg,    p, p1, p2) {
    p = index(seg, "]}")
    if (p > 0) {
        seg = substr(seg, 1, p - 1)
    }
    if (index(seg, "TransportInfo:") == 0 && index(seg, "SSID:") == 0) {
        return 0
    }
    p1 = 0
    if (match(seg, /(^|[ \t])TransportInfo:[ \t]*</)) {
        p1 = RSTART
    }
    p2 = 0
    if (match(seg, /(^|[ \t])SSID:[ \t]*"/)) {
        p2 = RSTART
    }
    if (p1 > 0 && (p2 == 0 || p1 < p2)) {
        return 1
    }
    if (p2 > 0) {
        return 2
    }
    return 0
}

# Check whether the segment between a candidate nc{[ and the next nc{[
# still looks like a spoofed LinkProperties fragment (missing Transports:
# or Capabilities: before TransportInfo:/SSID:, containing trailing
# LinkProperties fields, or having an unclosed/invalid TransportInfo:).
function anet_seg_looks_spoofed(seg,    head, tok, tail, lp_re, ti_re) {
    head = seg
    tok = ""
    tail = ""
    if (match(seg, /(^|[ \t])(TransportInfo|SSID):/)) {
        head = substr(seg, 1, RSTART - 1)
        tok = substr(seg, RSTART, RLENGTH)
        sub(/^[ \t]+/, "", tok)
        tail = substr(seg, RSTART + RLENGTH)
        sub(/^[ \t]+/, "", tail)
    }
    if (!anet_has_transports_caps(head)) {
        return 1
    }
    lp_re = "(^|[ \t])(InterfaceName|LinkAddresses|DnsAddresses"
    lp_re = lp_re "|Domains|MTU|TcpBufferSizes|Routes|HttpProxy"
    lp_re = lp_re "|Stacked|Nat64Prefix|CaptivePortalApiUrl"
    lp_re = lp_re "|CaptivePortalData|PrivateDnsServerName"
    lp_re = lp_re "|PcscfAddresses|UsePrivateDns):"
    if (head ~ lp_re) {
        return 1
    }
    ti_re = "^<[ \t]*(SSID:[ \t]*(\"|<unknown ssid>)"
    ti_re = ti_re "|VcnTransportInfo[ \t]*\\{)"
    if (tok == "TransportInfo:") {
        if (tail !~ ti_re || tail ~ lp_re) {
            return 1
        }
        if (tail ~ /^<[ \t]*SSID:[ \t]*"[^"]*"[ \t]*[^,]/) {
            return 1
        }
    }
    return 0
}

function anet_http_proxy_balanced(tail,    s, re) {
    s = tail
    sub(/[ \t]*\}\}[ \t]*$/, "", s)
    re = "^[ \t]*\\[[^\\[\\] \t]+\\][ \t]+[0-9]+"
    re = re "([ \t]+xl=[^ \t]+)?[ \t]*$"
    if (s ~ re) {
        return 1
    }
    if (s ~ /^[ \t]*PAC([ \t]+Script)?:[ \t]*[^ \t\[\]]+[ \t]*$/) {
        return 1
    }
    if (s ~ /^[ \t]*\[ProxyProperties\.mHost == null\][ \t]*$/) {
        return 1
    }
    return 0
}

function anet_captive_portal_balanced(tail, after_re,
    s, i, n, depth, ch, rest) {
    s = tail
    sub(/[ \t]*\}\}[ \t]*$/, "", s)
    if (s ~ /^[ \t]*null[ \t]*$/) {
        return 1
    }
    if (!match(s, /^[ \t]*CaptivePortalData\{/)) {
        return 0
    }
    n = length(s)
    depth = 1
    for (i = RSTART + RLENGTH; i <= n; i++) {
        ch = substr(s, i, 1)
        if (ch == "{") {
            depth++
        } else if (ch == "}") {
            depth--
            if (depth == 0) {
                rest = substr(s, i + 1)
                return (rest ~ /^[ \t]*$/ || rest ~ after_re)
            }
        }
    }
    return 0
}

function anet_captive_portal_url_balanced(tail, after_head_re,
    s, rest) {
    s = tail
    sub(/[ \t]*\}\}[ \t]*$/, "", s)
    if (!match(s, /^[ \t]*(null|https?:\/\/[^ \t\{\}]+)/)) {
        return 0
    }
    rest = substr(s, RSTART + RLENGTH)
    if (rest == "") {
        return 1
    }
    return (rest ~ after_head_re)
}

# Untrusted LinkProperties string fields (Domains:, HttpProxy:,
# PrivateDnsServerName:, CaptivePortalApiUrl:, CaptivePortalData:) can
# spoof "}} nc{[" ahead of the real nc{[ block. Incrementally scan only
# the new s[scan_pos..nc_pos-1] delta into lp_st, keeping may_lp enabled
# when seg looks spoofed, while narrowing balanced HttpProxy:/
# CaptivePortalData:/CaptivePortalApiUrl: entries and Domains:/
# PrivateDnsServerName: followed by trusted LinkProperties fields.
function anet_lp_may_spoof(s, lp_pos, nc_pos, seg, lp_st,
    scan_pos, delta, n, k, cur_pos, kw, valid_b, kind, tail, parts) {
    if (lp_pos == 0 || nc_pos <= lp_pos + 4) {
        return 0
    }
    if (!("pos" in lp_st)) {
        lp_st["pos"] = lp_pos + 4
        lp_st["kind"] = ""
        lp_st["tail_pos"] = 0
        lp_st["has_after"] = 0
    }
    scan_pos = lp_st["pos"]
    if (scan_pos < nc_pos) {
        delta = substr(s, scan_pos, nc_pos - scan_pos)
        n = split(delta, parts, ":")
        cur_pos = scan_pos
        for (k = 1; k < n; k++) {
            kw = parts[k]
            cur_pos += length(kw) + 1
            if (sub(/^.*[ \t]/, "", kw)) {
                valid_b = 1
            } else {
                valid_b = (k == 1)
            }
            if (valid_b) {
                if (kw in UNTRUSTED_KW) {
                    lp_st["kind"] = kw ":"
                    lp_st["tail_pos"] = cur_pos
                    lp_st["has_after"] = 0
                } else if (kw in AFTER_KW) {
                    lp_st["has_after"] = 1
                }
            }
        }
        lp_st["pos"] = nc_pos
    }
    kind = lp_st["kind"]
    if (kind == "") {
        return 0
    }
    if (anet_seg_looks_spoofed(seg)) {
        return 1
    }
    if (kind == "HttpProxy:") {
        tail = substr(s, lp_st["tail_pos"], nc_pos - lp_st["tail_pos"])
        if (anet_http_proxy_balanced(tail)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalData:") {
        tail = substr(s, lp_st["tail_pos"], nc_pos - lp_st["tail_pos"])
        if (anet_captive_portal_balanced(tail, AFTER_RE)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalApiUrl:") {
        tail = substr(s, lp_st["tail_pos"], nc_pos - lp_st["tail_pos"])
        if (anet_captive_portal_url_balanced(tail, AFTER_HEAD_RE)) {
            return 0
        }
        return 1
    }
    if (lp_st["has_after"]) {
        return 0
    }
    return 1
}

function anet_match_bssid(s, pos, end_pos, need_tok,    p, v_end, c) {
    if (pos > end_pos || substr(s, pos, 1) != ",") {
        return 0
    }
    p = anet_skip_ws_lim(s, pos + 1, end_pos)
    if (p + 5 > end_pos || substr(s, p, 6) != "BSSID:") {
        return 0
    }
    p = anet_skip_ws_lim(s, p + 6, end_pos)
    v_end = 0
    if (p + 5 <= end_pos && substr(s, p, 6) == "<none>") {
        v_end = p + 6
    } else if (p + 3 <= end_pos && substr(s, p, 4) == "null") {
        v_end = p + 4
    } else if (p + 16 <= end_pos && substr(s, p, 17) ~ MAC_RE) {
        v_end = p + 17
    } else {
        return 0
    }
    if (!need_tok) {
        return v_end
    }
    p = anet_skip_ws_lim(s, v_end, end_pos)
    if (p <= end_pos) {
        c = substr(s, p, 1)
        if (c == "," || c == ">") {
            return p + 1
        }
    }
    return 0
}

function anet_match_gt(s, pos, end_pos,    p) {
    p = anet_skip_ws_lim(s, pos, end_pos)
    if (p > end_pos || substr(s, p, 1) != ">") {
        return 0
    }
    return (p == end_pos || substr(s, p + 1, 1) != "=")
}

function anet_match_ssid_end(s, pos, end_pos,    p) {
    p = anet_skip_ws_lim(s, pos, end_pos)
    if (p > end_pos) {
        return 1
    }
    if (p + 1 <= end_pos && substr(s, p, 2) == "]}") {
        return 1
    }
    if (substr(s, p, 1) !~ /[A-Za-z]/) {
        return 0
    }
    p++
    while (p <= end_pos && substr(s, p, 1) ~ /[A-Za-z0-9_]/) {
        p++
    }
    return (p <= end_pos && substr(s, p, 1) == ":")
}

# Scan from the opening quote of SSID: "..." to its real closing quote
# within [pos+1..end_pos]. Requires a valid BSSID token after ", BSSID:"
# and prefers the last valid terminator within the current TransportInfo
# span so crafted SSIDs such as "\">>", "\", BSSID:a,>>",
# "\", BSSID: 00:11:22:33:44:55,>>", or "\"> TransportInfo: <" cannot
# exit early. When allow_end is set (outside nested TransportInfo: <...>),
# also accepts trailing SSID terminators before end/]} or a subsequent
# field name; falls back to bare ">" only when no stronger terminator
# exists.
function anet_skip_ssid_quote(s, pos, end_pos, allow_end,
    j, k, ch, nxt, prev, last_bssid, last_end, last_gt) {
    last_bssid = 0
    last_end = 0
    last_gt = 0
    for (j = pos + 1; j <= end_pos; j++) {
        ch = substr(s, j, 1)
        if (last_bssid > 0 && ch == "T" && j + 13 <= end_pos) {
            prev = substr(s, j - 1, 1)
            if ((prev == " " || prev == "\t") &&
                substr(s, j, 14) == "TransportInfo:") {
                k = anet_skip_ws_lim(s, j + 14, end_pos)
                if (k <= end_pos && substr(s, k, 1) == "<") {
                    break
                }
            }
        }
        if (ch == "\\" && j + 1 <= end_pos) {
            nxt = substr(s, j + 1, 1)
            if (nxt == "\\") {
                j++
                continue
            }
            if (nxt == "\"") {
                if (!anet_match_bssid(s, j + 2, end_pos, 1) &&
                    !anet_match_gt(s, j + 2, end_pos) &&
                    (!allow_end ||
                        !anet_match_ssid_end(s, j + 2, end_pos))) {
                    j++
                    continue
                }
            }
        }
        if (ch == "\"") {
            if (anet_match_bssid(s, j + 1, end_pos, 1)) {
                last_bssid = j
            } else if (allow_end && last_bssid == 0 &&
                anet_match_ssid_end(s, j + 1, end_pos)) {
                last_end = j
            } else if (last_bssid == 0 &&
                anet_match_gt(s, j + 1, end_pos)) {
                last_gt = j
            }
        }
    }
    if (last_bssid > 0) {
        return last_bssid
    }
    if (last_end > 0) {
        return last_end
    }
    return last_gt
}

function anet_has_balanced_closers(s, start, end_pos, open_c, close_c,
    k, depth, c, q) {
    depth = 1
    for (k = start; k <= end_pos; k++) {
        c = substr(s, k, 1)
        if (c == open_c) {
            depth++
        } else if (c == close_c) {
            depth--
            if (depth == 0) {
                q = anet_skip_ws_lim(s, k + 1, end_pos)
                return (q <= end_pos && substr(s, q, 1) == ">")
            }
        }
    }
    return 0
}

function anet_placeholder_len(s, pos,    i, n) {
    for (i = 1; i <= PH_CNT; i++) {
        n = PH_LEN[i]
        if (substr(s, pos, n) == PH_STR[i]) {
            return n
        }
    }
    return 0
}

function anet_is_placeholder_gt(s, min_pos, pos,    i, n) {
    for (i = 1; i <= PH_CNT; i++) {
        n = PH_LEN[i]
        if (pos - n + 1 >= min_pos &&
            substr(s, pos - n + 1, n) == PH_STR[i]) {
            return 1
        }
    }
    return 0
}

function anet_wifi_info_closed(s, pos, end_pos, last_gt,    p, q, ch) {
    p = anet_skip_ws_lim(s, pos, end_pos)
    if (p > end_pos) {
        return 0
    }
    ch = substr(s, p, 1)
    if (ch == ">") {
        return (p == end_pos || substr(s, p + 1, 1) != "=")
    }
    if (ch != ",") {
        return 0
    }
    p = anet_skip_ws_lim(s, p + 1, end_pos)
    if (p > end_pos || substr(s, p, 1) !~ /[A-Za-z]/) {
        return 0
    }
    p++
    while (p <= end_pos && substr(s, p, 1) ~ /[A-Za-z0-9 _-]/) {
        p++
    }
    if (p > end_pos || substr(s, p, 1) != ":") {
        return 0
    }
    p = anet_skip_ws_lim(s, p + 1, end_pos)
    if (p > end_pos) {
        return 0
    }
    ch = substr(s, p, 1)
    if (ch == "," || ch == ">") {
        return 0
    }
    if (ch == "T" && p + 13 <= end_pos &&
        substr(s, p, 14) == "TransportInfo:") {
        q = anet_skip_ws_lim(s, p + 14, end_pos)
        if (q <= end_pos && substr(s, q, 1) == "<") {
            return 0
        }
    } else if (ch == "S" && p + 9 <= end_pos &&
        substr(s, p, 10) == "Specifier:") {
        q = anet_skip_ws_lim(s, p + 10, end_pos)
        if (q <= end_pos && substr(s, q, 1) == "<") {
            return 0
        }
    }
    return (last_gt >= p)
}

# Validate that a nested TransportInfo: <...> or Specifier: <...> tag has
# a complete, closed AOSP body before incrementing ti_depth, preventing
# unclosed forged headers inside Passpoint Provider friendly name from
# inflating ti_depth even when lp{{...}} contains a benign Domains: field.
function anet_valid_nested_tag(s, pos, end_pos, kind, last_gt,
    p, q, r, q_end, b_end) {
    if (kind == 1) {
        if (pos + 4 <= end_pos && substr(s, pos, 5) == "SSID:") {
            p = anet_skip_ws_lim(s, pos + 5, end_pos)
            if (p <= end_pos && substr(s, p, 1) == "\"") {
                q_end = anet_skip_ssid_quote(s, p, end_pos, 0)
                if (q_end == 0) {
                    return 0
                }
                if (anet_match_gt(s, q_end + 1, end_pos)) {
                    return 1
                }
                b_end = anet_match_bssid(s, q_end + 1, end_pos, 0)
                if (b_end > 0) {
                    return anet_wifi_info_closed(s, b_end, end_pos,
                        last_gt)
                }
                return 0
            }
            if (p + 13 <= end_pos &&
                substr(s, p, 14) == "<unknown ssid>") {
                r = anet_skip_ws_lim(s, p + 14, end_pos)
                b_end = anet_match_bssid(s, r, end_pos, 0)
                if (b_end > 0) {
                    return anet_wifi_info_closed(s, b_end, end_pos,
                        last_gt)
                }
                return 0
            }
            return 0
        }
        if (pos + 15 <= end_pos &&
            substr(s, pos, 16) == "VcnTransportInfo") {
            p = anet_skip_ws_lim(s, pos + 16, end_pos)
            if (p <= end_pos && substr(s, p, 1) == "{") {
                return anet_has_balanced_closers(s, p + 1, end_pos,
                    "{", "}")
            }
        }
        return 0
    }
    if (kind == 2) {
        p = pos
        while (p <= end_pos && substr(s, p, 1) ~ /[0-9]/) {
            p++
        }
        if (p > pos && p <= end_pos && substr(s, p, 1) == ">") {
            return 1
        }
        p = pos
        while (p <= end_pos && substr(s, p, 1) ~ /[A-Za-z0-9_.]/) {
            p++
        }
        if (p > pos) {
            q = anet_skip_ws_lim(s, p, end_pos)
            if (q <= end_pos && substr(s, q, 1) == "[") {
                return anet_has_balanced_closers(s, q + 1, end_pos,
                    "[", "]")
            }
        }
        return 0
    }
    return 0
}

function anet_index_kw_spans(s, span, scan_start, end_pos, kw,
    s_key, e_key, idx,    n, k, pos, prev, j, kw_len, cnt, parts) {
    cnt = 0
    kw_len = length(kw)
    n = split(span, parts, kw)
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        prev = (pos > scan_start ? substr(s, pos - 1, 1) : "")
        if (pos == scan_start || prev == " " || prev == "\t") {
            j = anet_skip_ws_lim(s, pos + kw_len, end_pos)
            if (j <= end_pos && substr(s, j, 1) != "]") {
                idx[s_key, ++cnt] = pos
                idx[e_key, cnt] = j
            }
        }
        pos += kw_len
    }
    return cnt
}

function anet_index_nested_lt(s, span, scan_start, end_pos, last_gt,
    idx,    n, k, pos, prev, tlen, kind, lt, lt_cnt, parts) {
    lt_cnt = 0
    if (last_gt <= 0) {
        return 0
    }
    n = split(span, parts, /(TransportInfo|Specifier):/)
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        if (substr(s, pos, 14) == "TransportInfo:") {
            tlen = 14
            kind = 1
        } else {
            tlen = 10
            kind = 2
        }
        prev = (pos > scan_start ? substr(s, pos - 1, 1) : "")
        if (pos == scan_start || prev == " " || prev == "\t") {
            lt = anet_skip_ws_lim(s, pos + tlen, end_pos)
            if (lt <= end_pos && substr(s, lt, 1) == "<") {
                if ((lt == end_pos || substr(s, lt + 1, 1) != "=") &&
                    anet_placeholder_len(s, lt) == 0 &&
                    anet_valid_nested_tag(s, lt + 1, end_pos, kind,
                        last_gt)) {
                    idx["ls", ++lt_cnt] = pos
                    idx["lt", lt_cnt] = lt
                }
            }
        }
        pos += tlen
    }
    return lt_cnt
}

# Lazily index real '>' positions (excluding >= and AOSP placeholders),
# Transports:/Capabilities: token ends, SSID:" starts, and validated
# nested TransportInfo:/Specifier: '<' positions across
# s[scan_start..last_end-1] once per line in linear time.
function anet_index_suffix(s, scan_start, last_end, idx,
    span, end_pos, n, k, pos, prev, j, last_gt, gt_cnt, ssid_cnt,
    parts) {
    end_pos = last_end - 1
    span = substr(s, scan_start, last_end - scan_start)
    gt_cnt = 0
    n = split(span, parts, ">")
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        if (!anet_is_placeholder_gt(s, scan_start, pos) &&
            (pos == end_pos || substr(s, pos + 1, 1) != "=")) {
            idx["g", ++gt_cnt] = pos
        }
        pos++
    }
    last_gt = (gt_cnt > 0 ? idx["g", gt_cnt] : 0)
    idx["tr_cnt"] = anet_index_kw_spans(s, span, scan_start, end_pos,
        "Transports:", "ts", "te", idx)
    idx["cap_cnt"] = anet_index_kw_spans(s, span, scan_start, end_pos,
        "Capabilities:", "cs", "ce", idx)
    ssid_cnt = 0
    n = split(span, parts, "SSID:")
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        prev = (pos > scan_start ? substr(s, pos - 1, 1) : "")
        if (pos == scan_start || prev == "<" || prev == " " ||
            prev == "\t") {
            j = anet_skip_ws_lim(s, pos + 5, end_pos)
            if (j <= end_pos && substr(s, j, 1) == "\"") {
                idx["ss", ++ssid_cnt] = pos
                idx["sq", ssid_cnt] = j
            }
        }
        pos += 5
    }
    idx["gt_cnt"] = gt_cnt
    idx["last_gt"] = last_gt
    idx["ssid_cnt"] = ssid_cnt
    idx["lt_cnt"] = anet_index_nested_lt(s, span, scan_start, end_pos,
        last_gt, idx)
    idx["gt_i"] = 1
    idx["tr_i"] = 1
    idx["cap_i"] = 1
    idx["ssid_i"] = 1
    idx["lt_i"] = 1
}

function anet_advance_idx(idx, i_key, cnt_key, arr_key, cand,
    i, cnt) {
    i = idx[i_key]
    cnt = idx[cnt_key]
    while (i <= cnt && idx[arr_key, i] < cand) {
        i++
    }
    idx[i_key] = i
    return i
}

function anet_suf_closes_ti(s, cand, last_end, may_lp, idx,
    end_pos, gt_i, gt_cnt, first_gt, tr_i, tr_cnt, tr_end,
    cap_i, cap_cnt, cap_end, tc_ready, ssid_i, ssid_cnt, first_ssid,
    lt_i, lt_cnt, pos, ti_depth, gi, li, si, next_g, next_lt,
    next_ss, ev, q_key, q_end) {
    if (idx["last_gt"] < cand) {
        return 0
    }
    if (!may_lp) {
        return 1
    }
    end_pos = last_end - 1
    gt_i = anet_advance_idx(idx, "gt_i", "gt_cnt", "g", cand)
    gt_cnt = idx["gt_cnt"]
    first_gt = idx["g", gt_i]
    tr_i = anet_advance_idx(idx, "tr_i", "tr_cnt", "ts", cand)
    tr_cnt = idx["tr_cnt"]
    cap_i = anet_advance_idx(idx, "cap_i", "cap_cnt", "cs", cand)
    cap_cnt = idx["cap_cnt"]
    if (tr_i <= tr_cnt && cap_i <= cap_cnt) {
        tr_end = idx["te", tr_i]
        cap_end = idx["ce", cap_i]
        tc_ready = (tr_end > cap_end ? tr_end : cap_end)
    } else {
        tc_ready = last_end
    }
    ssid_i = anet_advance_idx(idx, "ssid_i", "ssid_cnt", "ss", cand)
    ssid_cnt = idx["ssid_cnt"]
    first_ssid = (ssid_i <= ssid_cnt ? idx["ss", ssid_i] : 0)
    lt_i = anet_advance_idx(idx, "lt_i", "lt_cnt", "ls", cand)
    lt_cnt = idx["lt_cnt"]
    if (first_gt <= tc_ready &&
        (first_ssid == 0 || first_ssid > first_gt)) {
        return 1
    }
    pos = tc_ready + 1
    if (first_ssid > 0 && first_ssid <= tc_ready) {
        pos = first_ssid
    }
    ti_depth = 1
    gi = gt_i
    li = lt_i
    si = ssid_i
    while (pos <= end_pos) {
        while (gi <= gt_cnt && idx["g", gi] < pos) {
            gi++
        }
        next_g = (gi <= gt_cnt ? idx["g", gi] : end_pos + 1)
        if (next_g > end_pos) {
            return 0
        }
        if (ti_depth == 1) {
            while (li <= lt_cnt &&
                (idx["lt", li] < pos || idx["lt", li] <= tc_ready)) {
                li++
            }
            next_lt = (li <= lt_cnt ? idx["lt", li] : end_pos + 1)
        } else {
            next_lt = end_pos + 1
        }
        while (si <= ssid_cnt && idx["ss", si] < pos) {
            si++
        }
        next_ss = (si <= ssid_cnt ? idx["ss", si] : end_pos + 1)
        ev = next_g
        if (next_lt < ev) {
            ev = next_lt
        }
        if (next_ss < ev) {
            ev = next_ss
        }
        if (ev == next_ss) {
            q_key = (ti_depth == 1 ? "qe1" : "qe0")
            if ((q_key, si) in idx) {
                q_end = idx[q_key, si]
            } else {
                q_end = anet_skip_ssid_quote(s, idx["sq", si],
                    end_pos, ti_depth == 1)
                idx[q_key, si] = q_end
            }
            si++
            pos = (q_end > 0 ? q_end + 1 : next_ss + 1)
        } else if (ev == next_lt) {
            ti_depth++
            li++
            pos = next_lt + 1
        } else {
            ti_depth--
            gi++
            if (ti_depth == 0) {
                return 1
            }
            pos = next_g + 1
        }
    }
    return 0
}

function anet_suf_closes_ssid(s, cand, last_end, may_lp,
    suf, pre, post) {
    suf = substr(s, cand, last_end - cand)
    if (match(suf, /(^|[ \t<])SSID:[ \t]*"/)) {
        pre = substr(suf, 1, RSTART - 1)
        if (index(pre, "\"") > 0) {
            return 1
        }
        if (anet_has_transports_caps(pre)) {
            post = substr(suf, RSTART + RLENGTH)
            if (post ~ /^"[ \t]*$/) {
                return 1
            }
            return (index(post, "\"") == 0)
        }
    }
    if (may_lp && match(suf, /(^|[ \t<])SSID:[ \t]*<unknown ssid>/)) {
        pre = substr(suf, 1, RSTART - 1)
        if (index(pre, "\"") > 0) {
            return 1
        }
        if (anet_has_transports_caps(pre)) {
            return 0
        }
    }
    return (index(suf, "\"") > 0)
}

# Determine whether s[cand..last_end-1] closes an open TransportInfo: <
# (mode 1) or SSID: " (mode 2) delimiter from seg. Nested TransportInfo:/
# Specifier: and <unknown ssid> checks gate on may_lp so spoofed
# lp{{Domains:...}} blocks can advance to the real nc{[, while real
# Passpoint fields without a spoofable lp{{...}} cannot inflate ti_depth.
function anet_suf_closes_delim(s, cand, last_end, mode, may_lp, idx) {
    if (mode == 1) {
        return anet_suf_closes_ti(s, cand, last_end, may_lp, idx)
    }
    if (mode == 2) {
        return anet_suf_closes_ssid(s, cand, last_end, may_lp)
    }
    return 0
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

function anet_collect_nc_cands(s, scan_start, last_end, need_two,
    cands, cand_has_tc, meta,
    nparts, pi, pos, cand, nc_cnt, ci, seg_end, cseg,
    last_tc, last_after, parts) {
    nparts = split(substr(s, scan_start, last_end - scan_start),
        parts, /nc\{\[/)
    nc_cnt = 0
    pos = scan_start
    for (pi = 1; pi < nparts; pi++) {
        cand = pos + length(parts[pi])
        pos = cand + 4
        if (anet_has_nc_prefix(s, cand, scan_start, need_two)) {
            cands[++nc_cnt] = cand
        }
    }
    last_tc = 0
    last_after = 0
    for (ci = 1; ci <= nc_cnt; ci++) {
        seg_end = (ci < nc_cnt ? cands[ci + 1] : last_end)
        cseg = substr(s, cands[ci] + 4, seg_end - cands[ci] - 4)
        cand_has_tc[ci] = anet_has_transports_caps(cseg)
        if (cand_has_tc[ci]) {
            last_tc = ci
        }
        if (ci < nc_cnt && cseg ~ AFTER_RE) {
            last_after = ci + 1
        }
    }
    meta["nc_cnt"] = nc_cnt
    meta["last_tc"] = last_tc
    meta["last_after"] = last_after
    return nc_cnt
}

function anet_anchor_blocks(s, cur, out,
    last_end, lp_pos, rest, tok, tok_pos, scan_start,
    nc_pos, nc_cnt, ci, cand, seg, mode, may_lp, idx_ready,
    last_tc, last_after, cands, cand_has_tc, meta, lp_st, idx) {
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
        } else if (tok == "lp{null}") {
            scan_start = tok_pos + 7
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
    if (scan_start >= last_end) {
        return 0
    }
    nc_cnt = anet_collect_nc_cands(s, scan_start, last_end,
        lp_pos > 0, cands, cand_has_tc, meta)
    last_tc = meta["last_tc"]
    last_after = meta["last_after"]
    nc_pos = 0
    idx_ready = 0
    for (ci = 1; ci <= nc_cnt; ci++) {
        cand = cands[ci]
        if (nc_pos > 0) {
            seg = substr(s, nc_pos + 4, cand - nc_pos - 4)
            mode = anet_open_delim_mode(seg)
            if (mode > 0) {
                may_lp = anet_lp_may_spoof(s, lp_pos, nc_pos, seg,
                    lp_st)
                if ((may_lp || (mode == 2 && lp_pos > 0 &&
                    lp_st["kind"] != "")) && ci < last_tc &&
                    (ci < last_after || !cand_has_tc[ci])) {
                    nc_pos = cand
                    continue
                }
                if (mode == 1 && !idx_ready) {
                    anet_index_suffix(s, scan_start, last_end, idx)
                    idx_ready = 1
                }
                if (anet_suf_closes_delim(s, cand, last_end, mode,
                    may_lp, idx)) {
                    break
                }
            }
        }
        nc_pos = cand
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
    if (!anet_has_transports_caps(nc_blk)) {
        return
    }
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
    UNTRUSTED_KW["Domains"] = 1
    UNTRUSTED_KW["HttpProxy"] = 1
    UNTRUSTED_KW["PrivateDnsServerName"] = 1
    UNTRUSTED_KW["CaptivePortalApiUrl"] = 1
    UNTRUSTED_KW["CaptivePortalData"] = 1
    after_list = "MTU TcpBufferSizes Routes Stacked"
    after_list = after_list " Nat64Prefix PcscfAddresses UsePrivateDns"
    n_after = split(after_list, after_arr, " ")
    after_alt = ""
    for (i = 1; i <= n_after; i++) {
        AFTER_KW[after_arr[i]] = 1
        after_alt = (i == 1 ? after_arr[i] : after_alt "|" after_arr[i])
    }
    AFTER_RE = "(^|[ \t])(" after_alt "):"
    AFTER_HEAD_RE = "^[ \t]+(" after_alt "):"
    PH_CNT = 4
    PH_STR[1] = "<none>"
    PH_STR[2] = "<unknown ssid>"
    PH_STR[3] = "<redacted>"
    PH_STR[4] = "<empty>"
    for (i = 1; i <= PH_CNT; i++) {
        PH_LEN[i] = length(PH_STR[i])
    }
    hx = "[0-9A-Fa-f][0-9A-Fa-f]"
    MAC_RE = "^" hx ":" hx ":" hx ":" hx ":" hx ":" hx "$"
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
