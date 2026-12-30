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

function anet_skip_digits(s, pos, len) {
    while (pos <= len && index("0123456789", substr(s, pos, 1)) > 0) {
        pos++
    }
    return pos
}

function anet_ni_next_at(s, pos, has_nid,    len, p, q, ch) {
    len = length(s)
    p = anet_skip_ws_lim(s, pos, len)
    if (p == pos || p > len) {
        return 0
    }
    if (!has_nid) {
        ch = substr(s, p, 1)
        if ((ch == "N" || ch == "n") && p + 7 <= len &&
            substr(s, p + 1, 7) == "etwork{") {
            q = anet_skip_digits(s, p + 8, len)
            if (q == p + 8 || q > len || substr(s, q, 1) != "}") {
                return 0
            }
            p = q + 1
        } else if (p + 5 <= len && substr(s, p, 6) == "netId=") {
            q = anet_skip_digits(s, p + 6, len)
            if (q == p + 6) {
                return 0
            }
            p = q
        } else {
            return 0
        }
        q = anet_skip_ws_lim(s, p, len)
        if (q == p || q > len) {
            return 0
        }
        p = q
    }
    if (p + 9 <= len && substr(s, p, 10) == "nethandle{") {
        q = anet_skip_digits(s, p + 10, len)
        if (q == p + 10 || q > len || substr(s, q, 1) != "}") {
            return 0
        }
        p = q + 1
        q = anet_skip_ws_lim(s, p, len)
        if (q == p || q > len) {
            return 0
        }
        p = q
    } else if (p + 6 <= len && substr(s, p, 7) == "handle{") {
        q = anet_skip_digits(s, p + 7, len)
        if (q == p + 7 || q > len || substr(s, q, 1) != "}") {
            return 0
        }
        p = q + 1
        q = anet_skip_ws_lim(s, p, len)
        if (q == p || q > len) {
            return 0
        }
        p = q
    }
    if (p + 3 <= len && (substr(s, p, 4) == "lp{{" ||
        substr(s, p, 4) == "nc{[")) {
        return 1
    }
    return (p + 7 <= len && substr(s, p, 8) == "lp{null}")
}

function anet_skip_ni(s, pos, has_nid,
    tail, len, aosp_re, fo_re, end_rel, ch, n, k, parts) {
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
    fo_re = ",[ \t]*failover:[ \t]*(true|false)\\]\\}"
    if (match(tail, fo_re)) {
        end_rel = RSTART + RLENGTH
        if (anet_ni_next_at(tail, end_rel, has_nid)) {
            return pos + 3 + end_rel
        }
    }
    n = split(tail, parts, /\]\}/)
    end_rel = 1
    for (k = 1; k < n; k++) {
        end_rel += length(parts[k]) + 2
        if (anet_ni_next_at(tail, end_rel, has_nid)) {
            return pos + 3 + end_rel
        }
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

function anet_seg_is_inet(seg,    head, caps) {
    head = seg
    if (match(head, /(^|[ \t])(TransportInfo|SSID):/)) {
        head = substr(head, 1, RSTART - 1)
    }
    if (!anet_has_transports_caps(head)) {
        return 0
    }
    if (!match(head, /Capabilities:[ \t]*[^ \t\]]+/)) {
        return 0
    }
    caps = substr(head, RSTART, RLENGTH)
    sub(/^Capabilities:[ \t]*/, "", caps)
    caps = "&" caps "&"
    return (index(caps, "&NOT_VPN&") > 0 &&
        index(caps, "&INTERNET&") > 0 &&
        index(caps, "&NOT_RESTRICTED&") > 0)
}

# Check whether the segment between a candidate nc{[ and the next nc{[
# still looks like a spoofed LinkProperties fragment (missing Transports:
# or Capabilities: before TransportInfo:/SSID:, containing trailing
# LinkProperties fields, or having an unclosed/invalid TransportInfo:).
function anet_seg_looks_spoofed(seg,
    head, tok, tail, lp_re, ti_re, b_rest) {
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
        if (match(tail, BSSID_TOK_RE)) {
            b_rest = substr(tail, RSTART + RLENGTH)
            sub(/^[ \t]+/, "", b_rest)
            if (substr(b_rest, 1, 1) != ",") {
                return 1
            }
        }
    }
    return 0
}

function anet_lp_eff_end(s, start_pos, nc_pos,    p, ch) {
    p = nc_pos - 1
    while (p >= start_pos) {
        ch = substr(s, p, 1)
        if (ch != " " && ch != "\t") {
            break
        }
        p--
    }
    if (p - 1 >= start_pos && substr(s, p - 1, 2) == "}}") {
        p -= 2
        while (p >= start_pos) {
            ch = substr(s, p, 1)
            if (ch != " " && ch != "\t") {
                break
            }
            p--
        }
        return p
    }
    return nc_pos - 1
}

function anet_http_proxy_balanced(s,    re) {
    re = "^[ \t]*\\[[^][ \t]+\\][ \t]+[0-9]+"
    re = re "([ \t]+xl=[^ \t]+)?[ \t]*$"
    if (s ~ re) {
        return 1
    }
    if (s ~ /^[ \t]*PAC([ \t]+Script)?:[ \t]*[^][ \t]+[ \t]*$/) {
        return 1
    }
    if (s ~ /^[ \t]*\[ProxyProperties\.mHost == null\][ \t]*$/) {
        return 1
    }
    return 0
}

function anet_lp_cp_balanced(s, start_pos, nc_pos, lp_st,
    eff_end, len, p, scan, chunk, n, k, pos, depth, ps, a_start,
    parts) {
    if (!lp_st["cp_init"]) {
        lp_st["cp_init"] = 1
        lp_st["cp_mode"] = 0
        lp_st["cp_null_end"] = 0
        lp_st["cp_null_ws_end"] = 0
        lp_st["cp_depth"] = 0
        lp_st["cp_scan"] = 0
        lp_st["cp_close"] = 0
        lp_st["cp_nonws"] = 0
        lp_st["cp_after"] = 0
        lp_st["cp_post_scan"] = 0
        len = length(s)
        p = anet_skip_ws(s, start_pos)
        if (p + 3 <= len && substr(s, p, 4) == "null") {
            lp_st["cp_mode"] = 1
            lp_st["cp_null_end"] = p + 3
            lp_st["cp_null_ws_end"] = anet_skip_ws(s, p + 4) - 1
        } else if (p + 17 <= len &&
            substr(s, p, 18) == "CaptivePortalData{") {
            lp_st["cp_mode"] = 2
            lp_st["cp_depth"] = 1
            lp_st["cp_scan"] = p + 18
        }
    }
    if (lp_st["cp_mode"] == 0) {
        return 0
    }
    eff_end = anet_lp_eff_end(s, start_pos, nc_pos)
    if (lp_st["cp_mode"] == 1) {
        return (eff_end >= lp_st["cp_null_end"] &&
            eff_end <= lp_st["cp_null_ws_end"])
    }
    if (lp_st["cp_close"] == 0 && lp_st["cp_scan"] <= eff_end) {
        scan = lp_st["cp_scan"]
        chunk = substr(s, scan, eff_end - scan + 1)
        n = split(chunk, parts, /[{}]/)
        pos = scan
        depth = lp_st["cp_depth"]
        for (k = 1; k < n; k++) {
            pos += length(parts[k])
            if (substr(s, pos, 1) == "{") {
                depth++
            } else {
                depth--
                if (depth == 0) {
                    lp_st["cp_close"] = pos
                    lp_st["cp_post_scan"] = pos + 1
                    break
                }
            }
            pos++
        }
        lp_st["cp_depth"] = depth
        lp_st["cp_scan"] = eff_end + 1
    }
    if (lp_st["cp_close"] == 0) {
        return 0
    }
    ps = lp_st["cp_post_scan"]
    if (ps <= eff_end) {
        if (!lp_st["cp_nonws"] &&
            substr(s, ps, eff_end - ps + 1) ~ /[^ \t]/) {
            lp_st["cp_nonws"] = 1
        }
        if (!lp_st["cp_after"]) {
            a_start = (ps > lp_st["cp_close"] + 1 ? ps - 1 : ps)
            if (substr(s, a_start, eff_end - a_start + 1) ~ AFTER_RE) {
                lp_st["cp_after"] = 1
            }
        }
        lp_st["cp_post_scan"] = eff_end + 1
    }
    return (!lp_st["cp_nonws"] || lp_st["cp_after"])
}

function anet_lp_url_balanced(s, start_pos, nc_pos, lp_st,
    eff_end, len, p, q, pref, ch, tok) {
    if (!lp_st["url_init"]) {
        lp_st["url_init"] = 1
        lp_st["url_ok"] = 0
        lp_st["url_end"] = 0
        lp_st["url_kw_end"] = 0
        len = length(s)
        p = anet_skip_ws(s, start_pos)
        if (p + 3 <= len && substr(s, p, 4) == "null") {
            lp_st["url_ok"] = 1
            lp_st["url_end"] = p + 4
        } else {
            pref = 0
            if (p + 7 <= len && substr(s, p, 8) == "https://") {
                pref = 8
            } else if (p + 6 <= len && substr(s, p, 7) == "http://") {
                pref = 7
            }
            if (pref > 0) {
                q = p + pref
                while (q <= len) {
                    ch = substr(s, q, 1)
                    if (ch == " " || ch == "\t" || ch == "{" ||
                        ch == "}") {
                        break
                    }
                    q++
                }
                if (q > p + pref) {
                    lp_st["url_ok"] = 1
                    lp_st["url_end"] = q
                }
            }
        }
        if (lp_st["url_ok"]) {
            q = lp_st["url_end"]
            if (q <= len && (substr(s, q, 1) == " " ||
                substr(s, q, 1) == "\t")) {
                q = anet_skip_ws(s, q)
                if (q <= len) {
                    tok = substr(s, q, 16)
                    if (match(tok, AFTER_TOK_RE)) {
                        lp_st["url_kw_end"] = q + RLENGTH - 1
                    }
                }
            }
        }
    }
    if (!lp_st["url_ok"]) {
        return 0
    }
    eff_end = anet_lp_eff_end(s, start_pos, nc_pos)
    if (lp_st["url_end"] > eff_end) {
        return 1
    }
    return (lp_st["url_kw_end"] > 0 && lp_st["url_kw_end"] <= eff_end)
}

# Untrusted LinkProperties string fields (Domains:, HttpProxy:,
# PrivateDnsServerName:, CaptivePortalApiUrl:, CaptivePortalData:) can
# spoof "}} nc{[" ahead of the real nc{[ block. Incrementally scan only
# the new s[scan_pos..nc_pos-1] delta into lp_st, keeping may_lp enabled
# when seg looks spoofed, while narrowing balanced HttpProxy:/
# CaptivePortalData:/CaptivePortalApiUrl: entries and Domains:/
# PrivateDnsServerName: followed by trusted LinkProperties fields.
function anet_lp_may_spoof(s, lp_pos, nc_pos, seg, lp_st,
    scan_pos, delta, n, k, cur_pos, kw, valid_b, kind, eff_end, tail,
    parts) {
    if (lp_pos == 0 || nc_pos <= lp_pos + 4) {
        return 0
    }
    if (!("pos" in lp_st)) {
        lp_st["pos"] = lp_pos + 4
        lp_st["kind"] = ""
        lp_st["tail_pos"] = 0
        lp_st["has_after"] = 0
        lp_st["hp_done"] = 0
        lp_st["cp_init"] = 0
        lp_st["url_init"] = 0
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
                    lp_st["hp_done"] = 0
                    lp_st["cp_init"] = 0
                    lp_st["url_init"] = 0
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
        if (lp_st["hp_done"]) {
            return 1
        }
        lp_st["hp_done"] = 1
        eff_end = anet_lp_eff_end(s, lp_st["tail_pos"], nc_pos)
        if (eff_end >= lp_st["tail_pos"]) {
            tail = substr(s, lp_st["tail_pos"],
                eff_end - lp_st["tail_pos"] + 1)
        } else {
            tail = ""
        }
        if (anet_http_proxy_balanced(tail)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalData:") {
        if (anet_lp_cp_balanced(s, lp_st["tail_pos"], nc_pos, lp_st)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalApiUrl:") {
        if (anet_lp_url_balanced(s, lp_st["tail_pos"], nc_pos, lp_st)) {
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

function anet_lower_bound(idx, arr_key, lo, cnt, val,    hi, mid) {
    hi = cnt + 1
    while (lo < hi) {
        mid = int((lo + hi) / 2)
        if (idx[arr_key, mid] < val) {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    return lo
}

function anet_upper_bound(idx, arr_key, cnt, val,    lo, hi, mid) {
    lo = 1
    hi = cnt + 1
    while (lo < hi) {
        mid = int((lo + hi) / 2)
        if (idx[arr_key, mid] <= val) {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    return lo
}

function anet_ensure_q_idx(s, scan_start, end_pos, idx,
    span, n, k, pos, q_cnt, parts) {
    if ("q_ready" in idx) {
        return
    }
    idx["q_ready"] = 1
    span = substr(s, scan_start, end_pos - scan_start + 1)
    q_cnt = 0
    n = split(span, parts, "\"")
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        idx["q", ++q_cnt] = pos
        pos++
    }
    idx["q_cnt"] = q_cnt
    idx["q_i"] = 1
}

function anet_is_ti_header(s, scan_start, pos, end_pos, idx,    p) {
    pos = anet_skip_ws_lim(s, pos, end_pos)
    if (pos + 4 <= end_pos && substr(s, pos, 5) == "SSID:") {
        p = anet_skip_ws_lim(s, pos + 5, end_pos)
        if (p <= end_pos && substr(s, p, 1) == "\"") {
            return 1
        }
        return (p + 13 <= end_pos &&
            substr(s, p, 14) == "<unknown ssid>")
    }
    if (pos + 15 <= end_pos &&
        substr(s, pos, 16) == "VcnTransportInfo") {
        p = anet_skip_ws_lim(s, pos + 16, end_pos)
        if (p <= end_pos && substr(s, p, 1) == "{") {
            return (anet_match_balanced_closer(s, scan_start,
                end_pos, p, 1, idx) > 0)
        }
    }
    return 0
}

function anet_index_ssid_quotes(s, scan_start, end_pos, idx,
    q_cnt, k, q, qb_cnt, qend_last, qgt_last, span, n, pos, prev, j,
    tib_cnt, parts) {
    anet_ensure_q_idx(s, scan_start, end_pos, idx)
    q_cnt = idx["q_cnt"]
    qb_cnt = 0
    qend_last = 0
    qgt_last = 0
    for (k = 1; k <= q_cnt; k++) {
        q = idx["q", k]
        if (anet_match_bssid(s, q + 1, end_pos, 1)) {
            idx["qb", ++qb_cnt] = q
        } else if (anet_match_ssid_end(s, q + 1, end_pos)) {
            qend_last = q
        } else if (anet_match_gt(s, q + 1, end_pos)) {
            qgt_last = q
        }
    }
    idx["qb_cnt"] = qb_cnt
    idx["qend_last"] = qend_last
    idx["qgt_last"] = qgt_last
    span = substr(s, scan_start, end_pos - scan_start + 1)
    tib_cnt = 0
    n = split(span, parts, "TransportInfo:")
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        if (pos > scan_start) {
            prev = substr(s, pos - 1, 1)
            if (prev == " " || prev == "\t") {
                j = anet_skip_ws_lim(s, pos + 14, end_pos)
                if (j <= end_pos && substr(s, j, 1) == "<" &&
                    anet_is_ti_header(s, scan_start, j + 1, end_pos,
                        idx)) {
                    idx["tib", ++tib_cnt] = pos
                }
            }
        }
        pos += 14
    }
    idx["tib_cnt"] = tib_cnt
}

# Locate the closing quote of SSID: "..." within [pos+1..end_pos] using
# the lazily built quote terminator index in O(1)/O(log N). Prefers the
# last valid ", BSSID: <tok>" quote before any subsequent
# "TransportInfo: <" boundary; when allow_end is set, falls back to
# trailing SSID terminators before end/]} or a field name, then bare ">".
function anet_skip_ssid_quote_idx(s, scan_start, pos, end_pos,
    allow_end, idx,    qb_cnt, bi, tib_cnt, ti, lim) {
    if (!("qidx_ready" in idx)) {
        anet_index_ssid_quotes(s, scan_start, end_pos, idx)
        idx["qidx_ready"] = 1
    }
    tib_cnt = idx["tib_cnt"]
    ti = anet_upper_bound(idx, "tib", tib_cnt, pos)
    lim = (ti <= tib_cnt ? idx["tib", ti] : end_pos + 1)
    qb_cnt = idx["qb_cnt"]
    bi = anet_upper_bound(idx, "qb", qb_cnt, pos)
    if (bi <= qb_cnt && idx["qb", bi] < lim) {
        if (ti > tib_cnt) {
            return idx["qb", qb_cnt]
        }
        return idx["qb",
            anet_lower_bound(idx, "qb", bi, qb_cnt, lim) - 1]
    }
    if (allow_end && idx["qend_last"] > pos && idx["qend_last"] < lim) {
        return idx["qend_last"]
    }
    if (idx["qgt_last"] > pos && idx["qgt_last"] < lim) {
        return idx["qgt_last"]
    }
    return 0
}

function anet_index_brackets(s, scan_start, end_pos, is_brace, idx,
    span, n, k, pos, c, top, op, open_c, key, parts, stk) {
    span = substr(s, scan_start, end_pos - scan_start + 1)
    if (is_brace) {
        n = split(span, parts, /[{}]/)
        open_c = "{"
        key = "bm"
    } else {
        n = split(span, parts, /[][]/)
        open_c = "["
        key = "sm"
    }
    pos = scan_start
    top = 0
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        c = substr(s, pos, 1)
        if (c == open_c) {
            stk[++top] = pos
        } else if (top > 0) {
            op = stk[top--]
            idx[key, op] = pos
        }
        pos++
    }
}

function anet_match_balanced_closer(s, scan_start, end_pos, open_pos,
    is_brace, idx,    key, close_pos, q) {
    if (is_brace) {
        if (!("bm_ready" in idx)) {
            anet_index_brackets(s, scan_start, end_pos, 1, idx)
            idx["bm_ready"] = 1
        }
        key = "bm"
    } else {
        if (!("sm_ready" in idx)) {
            anet_index_brackets(s, scan_start, end_pos, 0, idx)
            idx["sm_ready"] = 1
        }
        key = "sm"
    }
    if (!((key, open_pos) in idx)) {
        return 0
    }
    close_pos = idx[key, open_pos]
    q = anet_skip_ws_lim(s, close_pos + 1, end_pos)
    if (q <= end_pos && substr(s, q, 1) == ">") {
        return q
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

function anet_is_nc_gt_end(s, gt_pos, end_pos,    p) {
    if (gt_pos < end_pos && substr(s, gt_pos + 1, 1) == "=") {
        return 0
    }
    p = anet_skip_ws_lim(s, gt_pos + 1, end_pos)
    if (p > end_pos) {
        return 1
    }
    if (p + 1 <= end_pos && substr(s, p, 2) == "]}") {
        return 1
    }
    if (p == gt_pos + 1) {
        return 0
    }
    return (substr(s, p, 24) ~ NC_FIELD_RE)
}

function anet_wifi_close_gt(s, scan_start, pos, end_pos, idx,
    tib_cnt, ti, lim, gi) {
    if (!("qidx_ready" in idx)) {
        anet_index_ssid_quotes(s, scan_start, end_pos, idx)
        idx["qidx_ready"] = 1
    }
    lim = end_pos
    tib_cnt = idx["tib_cnt"]
    ti = anet_upper_bound(idx, "tib", tib_cnt, pos)
    if (ti <= tib_cnt && idx["tib", ti] - 1 < lim) {
        lim = idx["tib", ti] - 1
    }
    gi = anet_upper_bound(idx, "g", idx["gt_cnt"], lim) - 1
    if (gi >= 1 && idx["g", gi] >= pos) {
        return idx["g", gi]
    }
    return 0
}

# Validate that a nested TransportInfo: <...> or Specifier: <...> tag has
# a complete, closed AOSP body and return its closing ">" position (or 0),
# preventing unclosed forged headers or bare Passpoint ">" characters from
# collapsing nested tag tracking.
function anet_valid_nested_tag(s, scan_start, pos, end_pos, kind,
    last_gt, idx,    p, q, r, q_end, b_end, res) {
    if (kind == 1) {
        if (pos + 4 <= end_pos && substr(s, pos, 5) == "SSID:") {
            p = anet_skip_ws_lim(s, pos + 5, end_pos)
            if (p <= end_pos && substr(s, p, 1) == "\"") {
                q_end = anet_skip_ssid_quote_idx(s, scan_start, p,
                    end_pos, 0, idx)
                if (q_end == 0) {
                    return 0
                }
                if (("wc", q_end) in idx) {
                    return idx["wc", q_end]
                }
                if (anet_match_gt(s, q_end + 1, end_pos)) {
                    r = anet_skip_ws_lim(s, q_end + 1, end_pos)
                    res = (anet_is_nc_gt_end(s, r, end_pos) ? r : 0)
                } else {
                    b_end = anet_match_bssid(s, q_end + 1, end_pos, 0)
                    if (b_end > 0 && anet_wifi_info_closed(s, b_end,
                        end_pos, last_gt)) {
                        res = anet_wifi_close_gt(s, scan_start, b_end,
                            end_pos, idx)
                    } else {
                        res = 0
                    }
                }
                idx["wc", q_end] = res
                return res
            }
            if (p + 13 <= end_pos &&
                substr(s, p, 14) == "<unknown ssid>") {
                r = anet_skip_ws_lim(s, p + 14, end_pos)
                b_end = anet_match_bssid(s, r, end_pos, 0)
                if (b_end > 0 && anet_wifi_info_closed(s, b_end,
                    end_pos, last_gt)) {
                    return anet_wifi_close_gt(s, scan_start, b_end,
                        end_pos, idx)
                }
                return 0
            }
            return 0
        }
        if (pos + 15 <= end_pos &&
            substr(s, pos, 16) == "VcnTransportInfo") {
            p = anet_skip_ws_lim(s, pos + 16, end_pos)
            if (p <= end_pos && substr(s, p, 1) == "{") {
                return anet_match_balanced_closer(s, scan_start,
                    end_pos, p, 1, idx)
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
            return p
        }
        p = pos
        while (p <= end_pos && substr(s, p, 1) ~ /[A-Za-z0-9_.]/) {
            p++
        }
        if (p > pos) {
            q = anet_skip_ws_lim(s, p, end_pos)
            if (q <= end_pos && substr(s, q, 1) == "[") {
                return anet_match_balanced_closer(s, scan_start,
                    end_pos, q, 0, idx)
            }
        }
        return 0
    }
    return 0
}

function anet_find_last_gt(s, scan_start, end_pos,    p) {
    for (p = end_pos; p >= scan_start; p--) {
        if (substr(s, p, 1) == ">" &&
            !anet_is_placeholder_gt(s, scan_start, p) &&
            anet_is_nc_gt_end(s, p, end_pos)) {
            return p
        }
    }
    return 0
}

function anet_find_last_q(s, scan_start, end_pos,    p) {
    for (p = end_pos; p >= scan_start; p--) {
        if (substr(s, p, 1) == "\"") {
            return p
        }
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

function anet_ensure_gt_idx(s, scan_start, end_pos, idx,
    span, gt_cnt, n, k, pos, parts) {
    if ("gt_ready" in idx) {
        return
    }
    idx["gt_ready"] = 1
    span = substr(s, scan_start, end_pos - scan_start + 1)
    gt_cnt = 0
    n = split(span, parts, ">")
    pos = scan_start
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        if (!anet_is_placeholder_gt(s, scan_start, pos) &&
            anet_is_nc_gt_end(s, pos, end_pos)) {
            idx["g", ++gt_cnt] = pos
        }
        pos++
    }
    idx["gt_cnt"] = gt_cnt
    idx["gt_i"] = 1
}

function anet_ensure_tc_idx(s, scan_start, end_pos, idx,
    span, n, k, pos, prev, j, ssid_cnt, unk_cnt, parts) {
    if ("tc_ready" in idx) {
        return
    }
    idx["tc_ready"] = 1
    span = substr(s, scan_start, end_pos - scan_start + 1)
    idx["tr_cnt"] = anet_index_kw_spans(s, span, scan_start, end_pos,
        "Transports:", "ts", "te", idx)
    idx["cap_cnt"] = anet_index_kw_spans(s, span, scan_start, end_pos,
        "Capabilities:", "cs", "ce", idx)
    ssid_cnt = 0
    unk_cnt = 0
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
            } else if (j + 13 <= end_pos &&
                substr(s, j, 14) == "<unknown ssid>") {
                idx["us", ++unk_cnt] = pos
            }
        }
        pos += 5
    }
    idx["ssid_cnt"] = ssid_cnt
    idx["unk_cnt"] = unk_cnt
    idx["tr_i"] = 1
    idx["cap_i"] = 1
    idx["ssid_i"] = 1
    idx["unk_i"] = 1
}

function anet_ensure_lt_idx(s, scan_start, end_pos, last_gt, idx,
    span, n, k, pos, prev, tlen, kind, lt, tag_end, lt_cnt, parts) {
    if ("lt_ready" in idx) {
        return
    }
    idx["lt_ready"] = 1
    lt_cnt = 0
    if (last_gt <= 0) {
        idx["lt_cnt"] = 0
        idx["lt_i"] = 1
        return
    }
    span = substr(s, scan_start, end_pos - scan_start + 1)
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
                    anet_placeholder_len(s, lt) == 0) {
                    tag_end = anet_valid_nested_tag(s, scan_start,
                        lt + 1, end_pos, kind, last_gt, idx)
                    if (tag_end > 0) {
                        idx["ls", ++lt_cnt] = pos
                        idx["lt", lt_cnt] = lt
                        idx["le", lt_cnt] = tag_end
                    }
                }
            }
        }
        pos += tlen
    }
    idx["lt_cnt"] = lt_cnt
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

function anet_tc_ready(idx, cand, last_end,
    tr_i, tr_cnt, cap_i, cap_cnt, tr_end, cap_end) {
    tr_i = anet_advance_idx(idx, "tr_i", "tr_cnt", "ts", cand)
    tr_cnt = idx["tr_cnt"]
    cap_i = anet_advance_idx(idx, "cap_i", "cap_cnt", "cs", cand)
    cap_cnt = idx["cap_cnt"]
    if (tr_i <= tr_cnt && cap_i <= cap_cnt) {
        tr_end = idx["te", tr_i]
        cap_end = idx["ce", cap_i]
        return (tr_end > cap_end ? tr_end : cap_end)
    }
    return last_end
}

function anet_suf_closes_ti(s, scan_start, cand, last_end, may_lp, idx,
    end_pos, gt_i, gt_cnt, first_gt, tc_ready, ssid_i, ssid_cnt,
    first_ssid, lt_i, lt_cnt, pos, gi, li, si, l_min, next_g,
    next_lt, next_ss, ev, q_end, v_cnt, vi, vis) {
    end_pos = last_end - 1
    if (!("last_gt" in idx)) {
        idx["last_gt"] = anet_find_last_gt(s, scan_start, end_pos)
    }
    if (idx["last_gt"] < cand) {
        return 0
    }
    if (!may_lp) {
        return 1
    }
    anet_ensure_gt_idx(s, scan_start, end_pos, idx)
    anet_ensure_tc_idx(s, scan_start, end_pos, idx)
    anet_ensure_lt_idx(s, scan_start, end_pos, idx["last_gt"], idx)
    gt_i = anet_advance_idx(idx, "gt_i", "gt_cnt", "g", cand)
    gt_cnt = idx["gt_cnt"]
    if (gt_i > gt_cnt) {
        return 0
    }
    first_gt = idx["g", gt_i]
    tc_ready = anet_tc_ready(idx, cand, last_end)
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
    gi = gt_i
    li = lt_i
    si = ssid_i
    v_cnt = 0
    while (pos <= end_pos) {
        if (pos > tc_ready) {
            if (("ti_dead", pos) in idx) {
                break
            }
            vis[++v_cnt] = pos
        }
        if (gi <= gt_cnt && idx["g", gi] < pos) {
            gi = anet_lower_bound(idx, "g", gi, gt_cnt, pos)
        }
        next_g = (gi <= gt_cnt ? idx["g", gi] : end_pos + 1)
        if (next_g > end_pos) {
            break
        }
        l_min = (pos > tc_ready + 1 ? pos : tc_ready + 1)
        if (li <= lt_cnt && idx["lt", li] < l_min) {
            li = anet_lower_bound(idx, "lt", li, lt_cnt, l_min)
        }
        next_lt = (li <= lt_cnt ? idx["lt", li] : end_pos + 1)
        if (si <= ssid_cnt && idx["ss", si] < pos) {
            si = anet_lower_bound(idx, "ss", si, ssid_cnt, pos)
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
            if (("qe", si) in idx) {
                q_end = idx["qe", si]
            } else {
                q_end = anet_skip_ssid_quote_idx(s, scan_start,
                    idx["sq", si], end_pos, 1, idx)
                idx["qe", si] = q_end
            }
            si++
            pos = (q_end > 0 ? q_end + 1 : next_ss + 1)
        } else if (ev == next_lt) {
            pos = idx["le", li] + 1
            li++
        } else {
            return 1
        }
    }
    for (vi = 1; vi <= v_cnt; vi++) {
        idx["ti_dead", vis[vi]] = 1
    }
    return 0
}

function anet_suf_closes_ssid(s, scan_start, cand, last_end, may_lp,
    idx,    end_pos, last_q, q_i, first_q, tc_ready, ssid_i, ss_pos,
    sq_pos, unk_i, u_pos) {
    end_pos = last_end - 1
    if (!("last_q" in idx)) {
        idx["last_q"] = anet_find_last_q(s, scan_start, end_pos)
    }
    last_q = idx["last_q"]
    if (last_q < cand) {
        return 0
    }
    anet_ensure_q_idx(s, scan_start, end_pos, idx)
    anet_ensure_tc_idx(s, scan_start, end_pos, idx)
    q_i = anet_advance_idx(idx, "q_i", "q_cnt", "q", cand)
    first_q = idx["q", q_i]
    tc_ready = anet_tc_ready(idx, cand, last_end)
    ssid_i = anet_advance_idx(idx, "ssid_i", "ssid_cnt", "ss", cand)
    if (ssid_i <= idx["ssid_cnt"]) {
        ss_pos = idx["ss", ssid_i]
        if (first_q < ss_pos) {
            return 1
        }
        if (tc_ready < ss_pos - 1) {
            sq_pos = idx["sq", ssid_i]
            if (sq_pos + 1 == last_q &&
                anet_skip_ws_lim(s, sq_pos + 2, end_pos) > end_pos) {
                return 1
            }
            return (last_q <= sq_pos)
        }
    }
    if (may_lp) {
        unk_i = anet_advance_idx(idx, "unk_i", "unk_cnt", "us", cand)
        if (unk_i <= idx["unk_cnt"]) {
            u_pos = idx["us", unk_i]
            if (first_q < u_pos) {
                return 1
            }
            if (tc_ready < u_pos - 1) {
                return 0
            }
        }
    }
    return 1
}

# Determine whether s[cand..last_end-1] closes an open TransportInfo: <
# (mode 1) or SSID: " (mode 2) delimiter from seg. Nested TransportInfo:/
# Specifier: and <unknown ssid> checks gate on may_lp so spoofed
# lp{{Domains:...}} blocks can advance to the real nc{[, while real
# Passpoint fields without a spoofable lp{{...}} cannot inflate ti_depth.
function anet_suf_closes_delim(s, scan_start, cand, last_end, mode,
    may_lp, idx) {
    if (mode == 1) {
        return anet_suf_closes_ti(s, scan_start, cand, last_end,
            may_lp, idx)
    }
    if (mode == 2) {
        return anet_suf_closes_ssid(s, scan_start, cand, last_end,
            may_lp, idx)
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
    cands, cand_has_tc, cand_is_inet, meta,
    nparts, pi, pos, cand, nc_cnt, ci, seg_end, cseg,
    last_tc, last_after, last_inet, parts) {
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
    last_inet = 0
    for (ci = 1; ci <= nc_cnt; ci++) {
        seg_end = (ci < nc_cnt ? cands[ci + 1] : last_end)
        cseg = substr(s, cands[ci] + 4, seg_end - cands[ci] - 4)
        cand_has_tc[ci] = anet_has_transports_caps(cseg)
        if (cand_has_tc[ci]) {
            last_tc = ci
            cand_is_inet[ci] = anet_seg_is_inet(cseg)
            if (cand_is_inet[ci]) {
                last_inet = ci
            }
        } else {
            cand_is_inet[ci] = 0
        }
        if (ci < nc_cnt && cseg ~ AFTER_RE) {
            last_after = ci + 1
        }
    }
    meta["nc_cnt"] = nc_cnt
    meta["last_tc"] = last_tc
    meta["last_after"] = last_after
    meta["last_inet"] = last_inet
    return nc_cnt
}

function anet_anchor_blocks(s, cur, out,
    last_end, lp_pos, rest, tok, tok_pos, scan_start,
    nc_pos, nc_ci, nc_cnt, ci, cand, seg, mode, may_lp,
    last_tc, last_after, last_inet, cands, cand_has_tc, cand_is_inet,
    meta, lp_st, idx) {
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
        lp_pos > 0, cands, cand_has_tc, cand_is_inet, meta)
    last_tc = meta["last_tc"]
    last_after = meta["last_after"]
    last_inet = meta["last_inet"]
    nc_pos = 0
    nc_ci = 0
    for (ci = 1; ci <= nc_cnt; ci++) {
        cand = cands[ci]
        if (nc_pos > 0) {
            seg = substr(s, nc_pos + 4, cand - nc_pos - 4)
            mode = anet_open_delim_mode(seg)
            if (mode > 0) {
                may_lp = anet_lp_may_spoof(s, lp_pos, nc_pos, seg,
                    lp_st)
                if (!may_lp && lp_pos > 0 && !cand_is_inet[nc_ci] &&
                    last_inet >= ci && (lp_st["kind"] == "HttpProxy:" ||
                    lp_st["kind"] == "CaptivePortalData:" ||
                    lp_st["kind"] == "CaptivePortalApiUrl:")) {
                    may_lp = 1
                }
                if ((may_lp || (mode == 2 && lp_pos > 0 &&
                    lp_st["kind"] != "")) && ci < last_tc &&
                    (ci < last_after || !cand_has_tc[ci])) {
                    nc_pos = cand
                    nc_ci = ci
                    continue
                }
                if (anet_suf_closes_delim(s, scan_start, cand,
                    last_end, mode, may_lp, idx)) {
                    break
                }
            }
        }
        nc_pos = cand
        nc_ci = ci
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
    AFTER_TOK_RE = "^(" after_alt "):"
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
    BSSID_TOK_RE = ",[ \t]*BSSID:[ \t]*(<none>|null|" hx ":" hx ":"
    BSSID_TOK_RE = BSSID_TOK_RE hx ":" hx ":" hx ":" hx ")"
    nc_list = "SignalStrength: AdministratorUids: RequestorUid:"
    nc_list = nc_list " RequestorPackageName: UnderlyingNetworks:"
    nc_list = nc_list " Specifier: TransportInfo: Uids: AllowedUids:"
    nc_list = nc_list " SSID: SubscriptionIds: EnterpriseIds: OwnerUid:"
    nc_list = nc_list " ReservationId: LinkUpBandwidth>= LinkDnBandwidth>="
    n_nc = split(nc_list, nc_arr, " ")
    nc_alt = ""
    for (i = 1; i <= n_nc; i++) {
        nc_alt = (i == 1 ? nc_arr[i] : nc_alt "|" nc_arr[i])
    }
    NC_FIELD_RE = "^(" nc_alt ")"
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
