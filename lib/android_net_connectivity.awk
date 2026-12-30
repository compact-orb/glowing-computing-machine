# Structurally anchors ni{[...]}, network{N}, lp{{...}}/lp{null}, and
# nc{[ ... ]} in Android `dumpsys connectivity` output without trusting
# quote parity or <...> balance inside untrusted Wi-Fi SSID/Passpoint
# fields. Uses linear-time backward tail lookup, single-split candidate
# anchoring, incremental LinkProperties spoof tracking, and lazy suffix
# delimiter indexing. Ignores <=/>= comparison operators, fails closed
# on unclosed ni{[, truncates nc_blk before TransportInfo:/SSID:, and
# preserves def_nid fallback when Transports: or Capabilities: cannot
# be parsed.
#
# State-key schema for lp_st[] (19 keys, per NetworkAgentInfo line):
#   Delta scan: pos, kind, tail_pos, has_after, hp_done
#   CaptivePortalData: cp_init, cp_mode, cp_null_end, cp_null_ws_end,
#     cp_depth, cp_scan, cp_close, cp_nonws, cp_after, cp_post_scan
#   CaptivePortalApiUrl: url_init, url_ok, url_end, url_kw_end
#
# State-key schema for idx[] (55 keys, lazy per-line suffix index):
#   Anchor config: need_two
#   Last-delim caches: last_gt, last_q
#   ">" index (gt_ready): g[i], gt_cnt, gt_i
#   Quote index (q_ready): q[i], q_cnt, q_i
#   SSID quote terminators (qidx_ready): qb[i], qb_cnt, qend_last,
#     qgt_last, tib[i], tib_cnt, ncb[i], ncb_cnt, rb[i], rb_cnt
#   Balanced closers (bm_ready, sm_ready): bm[open_pos], sm[open_pos]
#   Keyword spans (tc_ready): ts[i], te[i], tr_cnt, tr_i, cs[i], ce[i],
#     cap_cnt, cap_i, ss[i], sq[i], ssid_cnt, ssid_i, us[i], unk_cnt,
#     unk_i
#   Nested "<" tags (lt_ready): ls[i], lt[i], le[i], lt_cnt, lt_i
#   Per-position memoization: wc[q_end], wc_clamp[gt], qe[mode,si],
#     qgt_ok, ti_dead[pos], ti_dead_notc[pos], ti_dead_tc[tc_ready,pos]

function anet_valid_netid(nid,    nv) {
    if (nid == "") {
        return 0
    }
    nv = nid + 0
    return (nv >= 100 && nv <= 65535)
}

function anet_skip_ws(s, pos, end_pos,    ch) {
    if (end_pos == "") {
        end_pos = length(s)
    }
    while (pos <= end_pos) {
        ch = substr(s, pos, 1)
        if (ch != " " && ch != "\t") {
            break
        }
        pos++
    }
    return pos
}

function anet_rskip_ws(s, pos, min_pos,    ch) {
    while (pos >= min_pos) {
        ch = substr(s, pos, 1)
        if (ch != " " && ch != "\t") {
            break
        }
        pos--
    }
    return pos
}

function anet_skip_digits(s, pos, len) {
    while (pos <= len && index("0123456789", substr(s, pos, 1)) > 0) {
        pos++
    }
    return pos
}

function anet_find_offsets(s, start_pos, end_pos, pat, dlen, out,
    n, k, pos, parts) {
    if (end_pos < start_pos) {
        return 0
    }
    n = split(substr(s, start_pos, end_pos - start_pos + 1),
        parts, pat)
    pos = start_pos
    for (k = 1; k < n; k++) {
        pos += length(parts[k])
        out[k] = pos
        pos += dlen
    }
    return (n > 0 ? n - 1 : 0)
}

function anet_tag_lt_pos(s, pos, end_pos, allow_spec,    tlen, q) {
    if (pos + 13 <= end_pos && substr(s, pos, 14) == "TransportInfo:") {
        tlen = 14
    } else if (allow_spec && pos + 9 <= end_pos &&
        substr(s, pos, 10) == "Specifier:") {
        tlen = 10
    } else {
        return 0
    }
    q = anet_skip_ws(s, pos + tlen, end_pos)
    if (q <= end_pos && substr(s, q, 1) == "<") {
        return q
    }
    return 0
}

function anet_bsearch(idx, arr_key, lo, cnt, val, upper,    hi, mid) {
    hi = cnt + 1
    while (lo < hi) {
        mid = int((lo + hi) / 2)
        if (idx[arr_key, mid] < val ||
            (upper && idx[arr_key, mid] == val)) {
            lo = mid + 1
        } else {
            hi = mid
        }
    }
    return lo
}

function anet_ni_next_at(s, pos, has_nid,    len, p, q, ch) {
    len = length(s)
    p = anet_skip_ws(s, pos, len)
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
        q = anet_skip_ws(s, p, len)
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
        q = anet_skip_ws(s, p, len)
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
        q = anet_skip_ws(s, p, len)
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
    tail, len, aosp_re, end_rel, ch, n, k, offs) {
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
    if (match(tail, /,[ \t]*failover:[ \t]*(true|false)\]\}/)) {
        end_rel = RSTART + RLENGTH
        if (anet_ni_next_at(tail, end_rel, has_nid)) {
            return pos + 3 + end_rel
        }
    }
    n = anet_find_offsets(tail, 1, length(tail), "\\]\\}", 2, offs)
    for (k = 1; k <= n; k++) {
        end_rel = offs[k] + 2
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

function anet_has_nc_prefix(s, cand, min_pos, need_two,    j) {
    j = anet_rskip_ws(s, cand - 1, min_pos)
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

function anet_open_delim_mode(seg,    p, n, k, p1, p2, len, offs) {
    p = index(seg, "]}")
    if (p > 0) {
        seg = substr(seg, 1, p - 1)
    }
    if (index(seg, "TransportInfo:") == 0 && index(seg, "SSID:") == 0) {
        return 0
    }
    len = length(seg)
    p1 = 0
    n = anet_find_offsets(seg, 1, len, "TransportInfo:", 14, offs)
    for (k = 1; k <= n; k++) {
        p = offs[k]
        if ((p == 1 || substr(seg, p - 1, 1) ~ /[ \t]/) &&
            anet_tag_lt_pos(seg, p, len, 0) > 0) {
            p1 = p
            break
        }
    }
    p2 = 0
    if (match(seg, /(^|[ \t])SSID:[ \t]*"/)) {
        p2 = RSTART + (substr(seg, RSTART, 1) ~ /[ \t]/ ? 1 : 0)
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
# still looks like a spoofed LinkProperties fragment: missing Transports:
# or Capabilities: in head, LinkProperties fields in head, or an invalid
# TransportInfo: < opening header.
function anet_seg_looks_spoofed(seg,
    head, tok, tpos, lt, tail, lp_re, ti_re) {
    head = seg
    tok = ""
    tpos = 0
    if (match(seg, /(^|[ \t])(TransportInfo|SSID):/)) {
        head = substr(seg, 1, RSTART - 1)
        tok = substr(seg, RSTART, RLENGTH)
        tpos = RSTART
        if (sub(/^[ \t]+/, "", tok)) {
            tpos++
        }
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
        lt = anet_tag_lt_pos(seg, tpos, length(seg), 0)
        if (lt == 0) {
            return 1
        }
        tail = substr(seg, lt)
        if (tail !~ ti_re) {
            return 1
        }
    }
    return 0
}

function anet_lp_eff_end(s, start_pos, nc_pos,    p) {
    p = anet_rskip_ws(s, nc_pos - 1, start_pos)
    if (p - 1 >= start_pos && substr(s, p - 1, 2) == "}}") {
        return anet_rskip_ws(s, p - 2, start_pos)
    }
    return nc_pos - 1
}

function anet_http_proxy_balanced(s,    re, rest) {
    re = "^[ \t]*\\[[^][ \t]+\\][ \t]+[0-9]+([ \t]+xl=[^ \t]+)?"
    if (match(s, re) ||
        match(s, /^[ \t]*PAC([ \t]+Script)?:[ \t]*[^][ \t]+/) ||
        match(s, /^[ \t]*\[ProxyProperties\.mHost == null\]/)) {
        rest = substr(s, RLENGTH + 1)
        if (rest ~ /^[ \t]*$/) {
            return 1
        }
        if (sub(/^[ \t]+/, "", rest)) {
            return (rest ~ AFTER_TOK_RE)
        }
    }
    return 0
}

function anet_lp_cp_init(s, start_pos, lp_st,    len, p) {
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
    p = anet_skip_ws(s, start_pos, len)
    if (p + 3 <= len && substr(s, p, 4) == "null") {
        lp_st["cp_mode"] = 1
        lp_st["cp_null_end"] = p + 3
        lp_st["cp_null_ws_end"] = anet_skip_ws(s, p + 4, len) - 1
    } else if (p + 17 <= len &&
        substr(s, p, 18) == "CaptivePortalData{") {
        lp_st["cp_mode"] = 2
        lp_st["cp_depth"] = 1
        lp_st["cp_scan"] = p + 18
    }
}

function anet_lp_cp_scan_braces(s, eff_end, lp_st,
    n, k, pos, depth, offs) {
    n = anet_find_offsets(s, lp_st["cp_scan"], eff_end, "[{}]", 1, offs)
    depth = lp_st["cp_depth"]
    for (k = 1; k <= n; k++) {
        pos = offs[k]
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
    }
    lp_st["cp_depth"] = depth
    lp_st["cp_scan"] = eff_end + 1
}

function anet_lp_cp_balanced(s, start_pos, nc_pos, lp_st,
    eff_end, ps, a_start) {
    if (!lp_st["cp_init"]) {
        anet_lp_cp_init(s, start_pos, lp_st)
    }
    if (lp_st["cp_mode"] == 0) {
        return 0
    }
    eff_end = anet_lp_eff_end(s, start_pos, nc_pos)
    if (lp_st["cp_mode"] == 1) {
        if (eff_end >= lp_st["cp_null_end"] &&
            eff_end <= lp_st["cp_null_ws_end"]) {
            return 1
        }
        return (eff_end > lp_st["cp_null_ws_end"] &&
            lp_st["cp_null_ws_end"] > lp_st["cp_null_end"] &&
            substr(s, lp_st["cp_null_ws_end"] + 1, 16) ~ AFTER_TOK_RE)
    }
    if (lp_st["cp_close"] == 0 && lp_st["cp_scan"] <= eff_end) {
        anet_lp_cp_scan_braces(s, eff_end, lp_st)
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
        p = anet_skip_ws(s, start_pos, len)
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
                    if (ch == " " || ch == "\t" || (ch == "}" &&
                        q < len && substr(s, q + 1, 1) == "}" &&
                        (q + 2 > len || substr(s, q + 2, 1) != "}"))) {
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
                q = anet_skip_ws(s, q, len)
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

function anet_lp_scan_delta(s, nc_pos, lp_st,
    scan_pos, n, k, prev_pos, kw, valid_b, offs) {
    scan_pos = lp_st["pos"]
    if (scan_pos >= nc_pos) {
        return
    }
    n = anet_find_offsets(s, scan_pos, nc_pos - 1, ":", 1, offs)
    prev_pos = scan_pos
    for (k = 1; k <= n; k++) {
        kw = substr(s, prev_pos, offs[k] - prev_pos)
        prev_pos = offs[k] + 1
        if (sub(/^.*[ \t]/, "", kw)) {
            valid_b = 1
        } else {
            valid_b = (k == 1)
        }
        if (valid_b) {
            if (kw in UNTRUSTED_KW) {
                lp_st["kind"] = kw ":"
                lp_st["tail_pos"] = prev_pos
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

# Untrusted LinkProperties string fields (Domains:, HttpProxy:,
# PrivateDnsServerName:, CaptivePortalApiUrl:, CaptivePortalData:) can
# spoof "}} nc{[" ahead of the real nc{[ block. Incrementally scan only
# the new s[scan_pos..nc_pos-1] delta into lp_st, keeping may_lp enabled
# when seg looks spoofed, while narrowing balanced HttpProxy:/
# CaptivePortalData:/CaptivePortalApiUrl: entries and Domains:/
# PrivateDnsServerName: followed by trusted LinkProperties fields.
function anet_lp_may_spoof(s, lp_pos, nc_pos, seg, lp_st,
    kind, eff_end, tail) {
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
    anet_lp_scan_delta(s, nc_pos, lp_st)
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
        return !anet_http_proxy_balanced(tail)
    }
    if (kind == "CaptivePortalData:") {
        return !anet_lp_cp_balanced(s, lp_st["tail_pos"], nc_pos, lp_st)
    }
    if (kind == "CaptivePortalApiUrl:") {
        return !anet_lp_url_balanced(s, lp_st["tail_pos"], nc_pos,
            lp_st)
    }
    return !lp_st["has_after"]
}

function anet_match_bssid(s, pos, end_pos,    p, v_end) {
    if (pos > end_pos || substr(s, pos, 1) != ",") {
        return 0
    }
    p = anet_skip_ws(s, pos + 1, end_pos)
    if (p + 5 > end_pos || substr(s, p, 6) != "BSSID:") {
        return 0
    }
    p = anet_skip_ws(s, p + 6, end_pos)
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
    return v_end
}

function anet_match_gt(s, pos, end_pos,    p) {
    p = anet_skip_ws(s, pos, end_pos)
    if (p > end_pos || substr(s, p, 1) != ">") {
        return 0
    }
    return (p == end_pos || substr(s, p + 1, 1) != "=")
}

function anet_match_ssid_end(s, pos, end_pos,    p) {
    p = anet_skip_ws(s, pos, end_pos)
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

function anet_ensure_q_idx(s, scan_start, end_pos, idx,    n, k, offs) {
    if ("q_ready" in idx) {
        return
    }
    idx["q_ready"] = 1
    n = anet_find_offsets(s, scan_start, end_pos, "\"", 1, offs)
    for (k = 1; k <= n; k++) {
        idx["q", k] = offs[k]
    }
    idx["q_cnt"] = n
    idx["q_i"] = 1
}

function anet_is_ti_header(s, scan_start, pos, end_pos, idx,
    p, bi, q, b_end, last_gt) {
    last_gt = ("last_gt" in idx ? idx["last_gt"] : end_pos)
    pos = anet_skip_ws(s, pos, end_pos)
    if (pos + 4 <= end_pos && substr(s, pos, 5) == "SSID:") {
        p = anet_skip_ws(s, pos + 5, end_pos)
        if (p <= end_pos && substr(s, p, 1) == "\"") {
            bi = anet_bsearch(idx, "qb", 1, idx["qb_cnt"], p, 1)
            if (bi <= idx["qb_cnt"]) {
                return 1
            }
            q = idx["qgt_last"]
            if (q > p) {
                if ("qgt_ok" in idx) {
                    return idx["qgt_ok"]
                }
                q = anet_skip_ws(s, q + 1, end_pos)
                idx["qgt_ok"] = (q <= end_pos &&
                    substr(s, q, 1) == ">" &&
                    anet_is_nc_gt_end(s, q, end_pos))
                return idx["qgt_ok"]
            }
            return 0
        }
        if (p + 13 <= end_pos &&
            substr(s, p, 14) == "<unknown ssid>") {
            p = anet_skip_ws(s, p + 14, end_pos)
            b_end = anet_match_bssid(s, p, end_pos)
            return (b_end > 0 && anet_wifi_info_closed(s, b_end,
                end_pos, last_gt))
        }
        return 0
    }
    if (pos + 15 <= end_pos &&
        substr(s, pos, 16) == "VcnTransportInfo") {
        p = anet_skip_ws(s, pos + 16, end_pos)
        if (p <= end_pos && substr(s, p, 1) == "{") {
            q = anet_match_balanced_closer(s, scan_start,
                end_pos, p, 1, idx)
            return (q > 0 && anet_is_nc_gt_end(s, q, end_pos))
        }
    }
    return 0
}

function anet_index_ti_bounds(s, scan_start, end_pos, need_two, idx,
    n, k, pos, j, cnt, offs) {
    cnt = 0
    n = anet_find_offsets(s, scan_start, end_pos, "TransportInfo:",
        14, offs)
    for (k = 1; k <= n; k++) {
        pos = offs[k]
        if (pos > scan_start && substr(s, pos - 1, 1) ~ /[ \t]/) {
            j = anet_tag_lt_pos(s, pos, end_pos, 0)
            if (j > 0 && anet_is_ti_header(s, scan_start, j + 1,
                end_pos, idx)) {
                idx["tib", ++cnt] = pos
            }
        }
    }
    idx["tib_cnt"] = cnt
    cnt = 0
    n = anet_find_offsets(s, scan_start, end_pos, "nc\\{\\[", 4, offs)
    for (k = 1; k <= n; k++) {
        if (anet_has_nc_prefix(s, offs[k], scan_start, need_two)) {
            idx["ncb", ++cnt] = offs[k]
        }
    }
    idx["ncb_cnt"] = cnt
    n = anet_find_offsets(s, scan_start, end_pos, "\\]\\}", 2, offs)
    for (k = 1; k <= n; k++) {
        idx["rb", k] = offs[k]
    }
    idx["rb_cnt"] = n
}

function anet_index_ssid_quotes(s, scan_start, end_pos, need_two, idx,
    k, q, qb_cnt, qend_l, qgt_l, last_gt, b_end) {
    anet_ensure_q_idx(s, scan_start, end_pos, idx)
    last_gt = ("last_gt" in idx ? idx["last_gt"] : end_pos)
    qb_cnt = 0
    qend_l = 0
    qgt_l = 0
    for (k = 1; k <= idx["q_cnt"]; k++) {
        q = idx["q", k]
        b_end = anet_match_bssid(s, q + 1, end_pos)
        if (b_end > 0 && anet_wifi_info_closed(s, b_end, end_pos,
            last_gt)) {
            idx["qb", ++qb_cnt] = q
        } else if (anet_match_ssid_end(s, q + 1, end_pos)) {
            qend_l = q
        } else if (anet_match_gt(s, q + 1, end_pos)) {
            qgt_l = q
        }
    }
    idx["qb_cnt"] = qb_cnt
    idx["qend_last"] = qend_l
    idx["qgt_last"] = qgt_l
    anet_index_ti_bounds(s, scan_start, end_pos, need_two, idx)
}

function anet_pick_qb(idx, bi, lim,    q_first, gi, ri) {
    q_first = idx["qb", bi]
    if ("gt_ready" in idx && idx["gt_cnt"] > 0) {
        gi = anet_bsearch(idx, "g", 1, idx["gt_cnt"], q_first, 1)
        if (gi <= idx["gt_cnt"] && idx["g", gi] < lim) {
            lim = idx["g", gi]
        }
    }
    if (idx["rb_cnt"] > 0) {
        ri = anet_bsearch(idx, "rb", 1, idx["rb_cnt"], q_first, 1)
        if (ri <= idx["rb_cnt"] && idx["rb", ri] < lim) {
            lim = idx["rb", ri]
        }
    }
    return idx["qb", anet_bsearch(idx, "qb", bi, idx["qb_cnt"],
        lim, 0) - 1]
}

# Locate the closing quote of SSID: "..." within [pos+1..end_pos] using
# the lazily built quote terminator index in O(1)/O(log N). Prefers the
# last valid ", BSSID: <tok>" quote before any subsequent
# "TransportInfo: <", ">", or "]}" boundary (falling back past tib if
# an embedded "TransportInfo: <SSID:" inside an SSID creates a false
# boundary); when allow_end == 2 (standalone post-tc_ready SSID:),
# prefers trailing terminators over embedded ", BSSID:" markers.
function anet_skip_ssid_quote_idx(s, scan_start, pos, end_pos,
    allow_end, idx,    qb_cnt, bi, tib_cnt, ti, lim) {
    if (!("qidx_ready" in idx)) {
        anet_index_ssid_quotes(s, scan_start, end_pos,
            ("need_two" in idx ? idx["need_two"] : 0), idx)
        idx["qidx_ready"] = 1
    }
    tib_cnt = idx["tib_cnt"]
    ti = anet_bsearch(idx, "tib", 1, tib_cnt, pos, 1)
    lim = (ti <= tib_cnt ? idx["tib", ti] : end_pos + 1)
    if (allow_end == 2 && idx["qend_last"] > pos &&
        idx["qend_last"] < lim) {
        return idx["qend_last"]
    }
    qb_cnt = idx["qb_cnt"]
    bi = anet_bsearch(idx, "qb", 1, qb_cnt, pos, 1)
    if (bi <= qb_cnt && idx["qb", bi] < lim) {
        return anet_pick_qb(idx, bi, lim)
    }
    if (allow_end && idx["qend_last"] > pos && idx["qend_last"] < lim) {
        return idx["qend_last"]
    }
    # Embedded "TransportInfo: <SSID:" inside an SSID creates a false
    # tib boundary before the real ", BSSID:" quote; prefer qb over
    # fallback qgt_last when searching past tib.
    if (!allow_end && ti <= tib_cnt && bi <= qb_cnt) {
        ti = anet_bsearch(idx, "tib", ti, tib_cnt, idx["qb", bi], 1)
        lim = (ti <= tib_cnt ? idx["tib", ti] : end_pos + 1)
        return anet_pick_qb(idx, bi, lim)
    }
    if (idx["qgt_last"] > pos && idx["qgt_last"] < lim) {
        return idx["qgt_last"]
    }
    if (ti <= tib_cnt && (bi > qb_cnt || allow_end == 2)) {
        if (allow_end && idx["qend_last"] > pos) {
            return idx["qend_last"]
        }
        if (!allow_end && idx["qgt_last"] > pos) {
            return idx["qgt_last"]
        }
    }
    return 0
}

function anet_index_brackets(s, scan_start, end_pos, is_brace, idx,
    n, k, pos, top, key, offs, stk) {
    n = anet_find_offsets(s, scan_start, end_pos,
        (is_brace ? "[{}]" : "[][]"), 1, offs)
    key = (is_brace ? "bm" : "sm")
    top = 0
    for (k = 1; k <= n; k++) {
        pos = offs[k]
        if (substr(s, pos, 1) == (is_brace ? "{" : "[")) {
            stk[++top] = pos
        } else if (top > 0) {
            idx[key, stk[top--]] = pos
        }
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
    q = anet_skip_ws(s, close_pos + 1, end_pos)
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

function anet_wifi_info_closed(s, pos, end_pos, last_gt,    p, ch) {
    p = anet_skip_ws(s, pos, end_pos)
    if (p > end_pos) {
        return 0
    }
    ch = substr(s, p, 1)
    if (ch == ">") {
        return (last_gt >= p && (p == end_pos ||
            substr(s, p + 1, 1) != "="))
    }
    if (ch != ",") {
        return 0
    }
    p = anet_skip_ws(s, p + 1, end_pos)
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
    p = anet_skip_ws(s, p + 1, end_pos)
    if (p > end_pos) {
        return 0
    }
    ch = substr(s, p, 1)
    if (ch == "," || ch == ">") {
        return 0
    }
    if (anet_tag_lt_pos(s, p, end_pos, 1) > 0) {
        return 0
    }
    return (last_gt >= p)
}

function anet_is_nc_gt_end(s, gt_pos, end_pos,    p) {
    if (gt_pos < end_pos && substr(s, gt_pos + 1, 1) == "=") {
        return 0
    }
    p = anet_skip_ws(s, gt_pos + 1, end_pos)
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

function anet_ncb_next_tib(idx, lim, tib_cnt,    tsi, csi) {
    if ("tc_ready" in idx) {
        tsi = anet_bsearch(idx, "ts", 1, idx["tr_cnt"], lim, 1)
        csi = anet_bsearch(idx, "cs", 1, idx["cap_cnt"], lim, 1)
        if (tsi <= idx["tr_cnt"] && csi <= idx["cap_cnt"]) {
            if (idx["te", tsi] > idx["ce", csi]) {
                lim = idx["te", tsi]
            } else {
                lim = idx["ce", csi]
            }
            return anet_bsearch(idx, "tib", 1, tib_cnt, lim, 1)
        }
        return tib_cnt + 1
    }
    return anet_bsearch(idx, "tib", 1, tib_cnt, lim, 1)
}

function anet_wifi_close_gt(s, scan_start, pos, end_pos, idx,
    tib_cnt, ti, lim, gi, nci, rbi) {
    if (!("qidx_ready" in idx)) {
        anet_index_ssid_quotes(s, scan_start, end_pos,
            ("need_two" in idx ? idx["need_two"] : 0), idx)
        idx["qidx_ready"] = 1
    }
    tib_cnt = idx["tib_cnt"]
    nci = anet_bsearch(idx, "ncb", 1, idx["ncb_cnt"], pos, 1)
    if (nci <= idx["ncb_cnt"]) {
        lim = idx["ncb", nci]
        ti = anet_ncb_next_tib(idx, lim, tib_cnt)
        if (ti <= tib_cnt) {
            gi = anet_bsearch(idx, "g", 1, idx["gt_cnt"],
                lim - 1, 1) - 1
            if (gi >= 1 && idx["g", gi] >= pos) {
                rbi = anet_bsearch(idx, "rb", 1, idx["rb_cnt"],
                    idx["g", gi] + 1, 0)
                if (rbi <= idx["rb_cnt"] &&
                    idx["rb", rbi] + 1 < lim) {
                    idx["wc_clamp", idx["g", gi]] = 1
                    return idx["g", gi]
                }
            }
        }
    }
    gi = idx["gt_cnt"]
    if (gi >= 1 && idx["g", gi] >= pos) {
        return idx["g", gi]
    }
    return 0
}

function anet_valid_nested_ti(s, scan_start, pos, end_pos, last_gt, idx,
    p, q_end, b_end, res) {
    if (pos + 4 <= end_pos && substr(s, pos, 5) == "SSID:") {
        p = anet_skip_ws(s, pos + 5, end_pos)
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
                p = anet_skip_ws(s, q_end + 1, end_pos)
                res = (anet_is_nc_gt_end(s, p, end_pos) ? p : 0)
            } else {
                b_end = anet_match_bssid(s, q_end + 1, end_pos)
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
            p = anet_skip_ws(s, p + 14, end_pos)
            b_end = anet_match_bssid(s, p, end_pos)
            if (b_end > 0 && anet_wifi_info_closed(s, b_end,
                end_pos, last_gt)) {
                return anet_wifi_close_gt(s, scan_start, b_end,
                    end_pos, idx)
            }
        }
        return 0
    }
    if (pos + 15 <= end_pos &&
        substr(s, pos, 16) == "VcnTransportInfo") {
        p = anet_skip_ws(s, pos + 16, end_pos)
        if (p <= end_pos && substr(s, p, 1) == "{") {
            return anet_match_balanced_closer(s, scan_start,
                end_pos, p, 1, idx)
        }
    }
    return 0
}

function anet_valid_nested_spec(s, scan_start, pos, end_pos, idx,
    p, q) {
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
        q = anet_skip_ws(s, p, end_pos)
        if (q <= end_pos && substr(s, q, 1) == "[") {
            return anet_match_balanced_closer(s, scan_start,
                end_pos, q, 0, idx)
        }
    }
    return 0
}

# Validate that a nested TransportInfo: <...> or Specifier: <...> tag has
# a complete, closed AOSP body and return its closing ">" position (or 0),
# preventing unclosed forged headers or bare Passpoint ">" characters from
# collapsing nested tag tracking.
function anet_valid_nested_tag(s, scan_start, pos, end_pos, kind,
    last_gt, idx) {
    if (kind == 1) {
        return anet_valid_nested_ti(s, scan_start, pos, end_pos,
            last_gt, idx)
    }
    if (kind == 2) {
        return anet_valid_nested_spec(s, scan_start, pos, end_pos, idx)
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

function anet_index_kw_spans(s, scan_start, end_pos, kw, s_key, e_key,
    idx,    n, k, j, cnt, offs) {
    cnt = 0
    n = anet_find_offsets(s, scan_start, end_pos, kw, length(kw), offs)
    for (k = 1; k <= n; k++) {
        if (offs[k] == scan_start ||
            substr(s, offs[k] - 1, 1) ~ /[ \t]/) {
            j = anet_skip_ws(s, offs[k] + length(kw), end_pos)
            if (j <= end_pos && substr(s, j, 1) != "]") {
                idx[s_key, ++cnt] = offs[k]
                idx[e_key, cnt] = j
            }
        }
    }
    return cnt
}

function anet_ensure_gt_idx(s, scan_start, end_pos, idx,
    gt_cnt, n, k, pos, offs) {
    if ("gt_ready" in idx) {
        return
    }
    idx["gt_ready"] = 1
    gt_cnt = 0
    n = anet_find_offsets(s, scan_start, end_pos, ">", 1, offs)
    for (k = 1; k <= n; k++) {
        pos = offs[k]
        if (!anet_is_placeholder_gt(s, scan_start, pos) &&
            anet_is_nc_gt_end(s, pos, end_pos)) {
            idx["g", ++gt_cnt] = pos
        }
    }
    idx["gt_cnt"] = gt_cnt
    idx["gt_i"] = 1
}

function anet_ensure_tc_idx(s, scan_start, end_pos, idx,
    n, k, pos, j, sc, uc, offs) {
    if ("tc_ready" in idx) {
        return
    }
    idx["tc_ready"] = 1
    idx["tr_cnt"] = anet_index_kw_spans(s, scan_start, end_pos,
        "Transports:", "ts", "te", idx)
    idx["cap_cnt"] = anet_index_kw_spans(s, scan_start, end_pos,
        "Capabilities:", "cs", "ce", idx)
    sc = 0
    uc = 0
    n = anet_find_offsets(s, scan_start, end_pos, "SSID:", 5, offs)
    for (k = 1; k <= n; k++) {
        pos = offs[k]
        if (pos == scan_start ||
            substr(s, pos - 1, 1) ~ /[< \t]/) {
            j = anet_skip_ws(s, pos + 5, end_pos)
            if (j <= end_pos && substr(s, j, 1) == "\"") {
                idx["ss", ++sc] = pos
                idx["sq", sc] = j
            } else if (j + 13 <= end_pos &&
                substr(s, j, 14) == "<unknown ssid>") {
                idx["us", ++uc] = pos
            }
        }
    }
    idx["ssid_cnt"] = sc
    idx["unk_cnt"] = uc
    idx["tr_i"] = 1
    idx["cap_i"] = 1
    idx["ssid_i"] = 1
    idx["unk_i"] = 1
}

function anet_record_lt_tag(s, scan_start, pos, end_pos, mode, last_gt,
    idx,    lt, tag_end, cnt) {
    if (pos == scan_start || substr(s, pos - 1, 1) ~ /[ \t]/) {
        lt = anet_tag_lt_pos(s, pos, end_pos, 1)
        if (lt > 0 && (lt == end_pos ||
            substr(s, lt + 1, 1) != "=") &&
            anet_placeholder_len(s, lt) == 0) {
            tag_end = anet_valid_nested_tag(s, scan_start, lt + 1,
                end_pos, mode, last_gt, idx)
            if (tag_end > 0) {
                cnt = idx["lt_cnt"] + 1
                idx["lt_cnt"] = cnt
                idx["ls", cnt] = pos
                idx["lt", cnt] = lt
                idx["le", cnt] = tag_end
            }
        }
    }
}

function anet_ensure_lt_idx(s, scan_start, end_pos, last_gt, idx,
    nti, nsp, i, j, ti_offs, sp_offs) {
    if ("lt_ready" in idx) {
        return
    }
    idx["lt_ready"] = 1
    idx["lt_cnt"] = 0
    idx["lt_i"] = 1
    if (last_gt <= 0) {
        return
    }
    nti = anet_find_offsets(s, scan_start, end_pos,
        "TransportInfo:", 14, ti_offs)
    nsp = anet_find_offsets(s, scan_start, end_pos,
        "Specifier:", 10, sp_offs)
    i = 1
    j = 1
    while (i <= nti || j <= nsp) {
        if (j > nsp || (i <= nti && ti_offs[i] < sp_offs[j])) {
            anet_record_lt_tag(s, scan_start, ti_offs[i++], end_pos,
                1, last_gt, idx)
        } else {
            anet_record_lt_tag(s, scan_start, sp_offs[j++], end_pos,
                2, last_gt, idx)
        }
    }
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

function anet_ti_next_ev(idx, pos, tc_ready, end_pos, cur,
    l_min, g, lt, ss) {
    if (cur["g"] <= idx["gt_cnt"] && idx["g", cur["g"]] < pos) {
        cur["g"] = anet_bsearch(idx, "g", cur["g"], idx["gt_cnt"],
            pos, 0)
    }
    g = (cur["g"] <= idx["gt_cnt"] ? idx["g", cur["g"]] : end_pos + 1)
    if (g > end_pos) {
        cur["kind"] = 0
        return
    }
    l_min = (pos > tc_ready + 1 ? pos : tc_ready + 1)
    if (cur["l"] <= idx["lt_cnt"] && idx["lt", cur["l"]] < l_min) {
        cur["l"] = anet_bsearch(idx, "lt", cur["l"], idx["lt_cnt"],
            l_min, 0)
    }
    if (cur["l"] <= idx["lt_cnt"]) {
        lt = idx["lt", cur["l"]]
    } else {
        lt = end_pos + 1
    }
    if (cur["s"] <= idx["ssid_cnt"] && idx["ss", cur["s"]] < pos) {
        cur["s"] = anet_bsearch(idx, "ss", cur["s"], idx["ssid_cnt"],
            pos, 0)
    }
    if (cur["s"] <= idx["ssid_cnt"]) {
        ss = idx["ss", cur["s"]]
    } else {
        ss = end_pos + 1
    }
    if (ss <= lt && ss <= g) {
        cur["kind"] = 3
        cur["pos"] = ss
    } else if (lt <= g) {
        cur["kind"] = 2
        cur["pos"] = lt
    } else {
        cur["kind"] = 1
        cur["pos"] = g
    }
}

function anet_ti_walk(s, scan_start, pos, end_pos, tc_ready, idx,
    d_key, q_end, v_cnt, vi, cur, vis) {
    cur["g"] = idx["gt_i"]
    cur["l"] = idx["lt_i"]
    cur["s"] = idx["ssid_i"]
    d_key = (tc_ready > end_pos ? "ti_dead_notc" : "ti_dead")
    v_cnt = 0
    while (pos <= end_pos) {
        if (tc_ready > end_pos || pos > tc_ready) {
            if ((d_key, pos) in idx) {
                break
            }
        } else if (("ti_dead_tc", tc_ready, pos) in idx) {
            break
        }
        vis[++v_cnt] = pos
        anet_ti_next_ev(idx, pos, tc_ready, end_pos, cur)
        if (cur["kind"] == 0) {
            break
        }
        if (cur["kind"] == 1) {
            return 1
        }
        if (cur["kind"] == 2) {
            pos = idx["le", cur["l"]] + 1
            cur["l"]++
        } else {
            cur["m"] = (cur["pos"] > tc_ready ? 2 : 1)
            if (("qe", cur["m"], cur["s"]) in idx) {
                q_end = idx["qe", cur["m"], cur["s"]]
            } else {
                q_end = anet_skip_ssid_quote_idx(s, scan_start,
                    idx["sq", cur["s"]], end_pos, cur["m"], idx)
                idx["qe", cur["m"], cur["s"]] = q_end
            }
            cur["s"]++
            pos = (q_end > 0 ? q_end + 1 : cur["pos"] + 1)
        }
    }
    for (vi = 1; vi <= v_cnt; vi++) {
        if (tc_ready > end_pos || vis[vi] > tc_ready) {
            idx[d_key, vis[vi]] = 1
        } else {
            idx["ti_dead_tc", tc_ready, vis[vi]] = 1
        }
    }
    return 0
}

function anet_cand_ti_reaches_end(tc_ready, end_pos, gt_i, f_ssid,
    idx,    lt_i, lt) {
    if (tc_ready > end_pos) {
        return 0
    }
    lt_i = idx["lt_i"]
    if (lt_i > idx["lt_cnt"]) {
        return 0
    }
    lt = idx["lt", lt_i]
    if (lt <= tc_ready || idx["g", gt_i] <= lt) {
        return 0
    }
    if (f_ssid > 0 && f_ssid <= lt) {
        return 0
    }
    return (("wc_clamp", idx["le", lt_i]) in idx)
}

function anet_suf_closes_ti(s, scan_start, cand, last_end, may_lp, idx,
    end_pos, gt_i, tc_ready, ssid_i, f_ssid, pos) {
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
    if (gt_i > idx["gt_cnt"]) {
        return 0
    }
    tc_ready = anet_tc_ready(idx, cand, last_end)
    ssid_i = anet_advance_idx(idx, "ssid_i", "ssid_cnt", "ss", cand)
    f_ssid = (ssid_i <= idx["ssid_cnt"] ? idx["ss", ssid_i] : 0)
    anet_advance_idx(idx, "lt_i", "lt_cnt", "ls", cand)
    if (idx["g", gt_i] <= tc_ready &&
        (f_ssid == 0 || f_ssid > idx["g", gt_i])) {
        return 1
    }
    if (anet_cand_ti_reaches_end(tc_ready, end_pos, gt_i, f_ssid,
        idx)) {
        return 0
    }
    pos = (f_ssid > 0 && f_ssid <= tc_ready ? f_ssid : tc_ready + 1)
    return anet_ti_walk(s, scan_start, pos, end_pos, tc_ready, idx)
}

function anet_suf_closes_ssid(s, scan_start, cand, last_end, may_lp,
    idx,    end_pos, last_q, first_q, tc_ready, i, p) {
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
    i = anet_advance_idx(idx, "q_i", "q_cnt", "q", cand)
    first_q = idx["q", i]
    tc_ready = anet_tc_ready(idx, cand, last_end)
    i = anet_advance_idx(idx, "ssid_i", "ssid_cnt", "ss", cand)
    if (i <= idx["ssid_cnt"]) {
        p = idx["ss", i]
        if (first_q < p) {
            return 1
        }
        if (tc_ready < p - 1) {
            p = idx["sq", i]
            if (p + 1 == last_q &&
                anet_skip_ws(s, p + 2, end_pos) > end_pos) {
                return 1
            }
            return (last_q <= p)
        }
    }
    if (may_lp) {
        i = anet_advance_idx(idx, "unk_i", "unk_cnt", "us", cand)
        if (i <= idx["unk_cnt"]) {
            p = idx["us", i]
            if (first_q < p) {
                return 1
            }
            if (tc_ready < p - 1) {
                return 0
            }
        }
    }
    return 1
}

# Determine whether s[cand..last_end-1] closes an open TransportInfo: <
# (mode 1) or SSID: " (mode 2) delimiter from seg. Nested TransportInfo:/
# Specifier: (skipped atomically via idx["le", ...]) and <unknown ssid>
# checks gate on may_lp so spoofed lp{{Domains:...}} blocks advance to
# the real nc{[, while real Passpoint fields without a spoofable
# lp{{...}} cannot consume the closing ">" via nested tags.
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

function anet_classify_nc_cands(s, last_end, nc_cnt, cands,
    cand_has_tc, cand_is_inet, meta,    ci, seg_end, cseg) {
    meta["nc_cnt"] = nc_cnt
    meta["last_tc"] = 0
    meta["last_after"] = 0
    meta["last_inet"] = 0
    for (ci = 1; ci <= nc_cnt; ci++) {
        seg_end = (ci < nc_cnt ? cands[ci + 1] : last_end)
        cseg = substr(s, cands[ci] + 4, seg_end - cands[ci] - 4)
        cand_has_tc[ci] = anet_has_transports_caps(cseg)
        if (cand_has_tc[ci]) {
            meta["last_tc"] = ci
            cand_is_inet[ci] = anet_seg_is_inet(cseg)
            if (cand_is_inet[ci] && !anet_seg_looks_spoofed(cseg)) {
                meta["last_inet"] = ci
            }
        } else {
            cand_is_inet[ci] = 0
        }
        if (ci < nc_cnt && cseg ~ AFTER_RE) {
            meta["last_after"] = ci + 1
        }
    }
}

function anet_collect_nc_cands(s, scan_start, last_end, need_two,
    cands, cand_has_tc, cand_is_inet, meta,    n, k, cnt, offs) {
    n = anet_find_offsets(s, scan_start, last_end - 1, "nc\\{\\[",
        4, offs)
    cnt = 0
    for (k = 1; k <= n; k++) {
        if (anet_has_nc_prefix(s, offs[k], scan_start, need_two)) {
            cands[++cnt] = offs[k]
        }
    }
    anet_classify_nc_cands(s, last_end, cnt, cands, cand_has_tc,
        cand_is_inet, meta)
    return cnt
}

function anet_find_block_start(s, cur, out,    rest, tok, tok_pos) {
    out["lp_pos"] = 0
    rest = substr(s, cur)
    if (!match(rest, /(^|[ \t}])(lp\{\{|lp\{null\}|nc\{\[)/)) {
        return 0
    }
    tok = substr(rest, RSTART, RLENGTH)
    sub(/^[ \t}]+/, "", tok)
    tok_pos = cur + RSTART + RLENGTH - length(tok) - 1
    if (tok == "lp{{") {
        out["lp_pos"] = tok_pos
        out["scan_start"] = tok_pos + 4
        return 2
    }
    if (tok == "lp{null}") {
        out["scan_start"] = tok_pos + 7
        return 2
    }
    if (tok_pos >= out["last_end"]) {
        return 0
    }
    out["nc_pos"] = tok_pos
    return 1
}

function anet_check_nc_break(s, out, ci, cand, cand_has_tc,
    cand_is_inet, meta, lp_st, idx,    seg, mode, may_lp, spoofed) {
    seg = substr(s, out["nc_pos"] + 4, cand - out["nc_pos"] - 4)
    mode = anet_open_delim_mode(seg)
    if (mode == 0) {
        return 0
    }
    may_lp = anet_lp_may_spoof(s, out["lp_pos"], out["nc_pos"],
        seg, lp_st)
    spoofed = anet_seg_looks_spoofed(seg)
    # Re-enable may_lp for balanced-prefix HttpProxy:/CaptivePortalData:/
    # CaptivePortalApiUrl: or Domains:/PrivateDns* before a later INET nc{[.
    if (!may_lp && out["lp_pos"] > 0 && !cand_is_inet[out["nc_ci"]] &&
        meta["last_inet"] >= ci && lp_st["kind"] != "") {
        may_lp = 1
    }
    # Keep a valid non-spoofed INET nc{[ anchored so decoy INET or forged
    # nested TransportInfo: inside Passpoint cannot claim its ">".
    if (may_lp && mode == 1 && cand_is_inet[out["nc_ci"]] && !spoofed) {
        may_lp = 0
    }
    # Prevent double "}} nc{[ }} nc{[" inside TransportInfo: after
    # AFTER_RE fields or a valid non-spoofed nc{[ from returning 0 and
    # bypassing anet_suf_closes_delim.
    if (!(cand_has_tc[out["nc_ci"]] && (lp_st["has_after"] ||
        (!spoofed && (cand_is_inet[out["nc_ci"]] ||
        (mode == 1 && meta["last_inet"] < ci))))) &&
        (may_lp || (mode == 2 && out["lp_pos"] > 0 &&
        lp_st["kind"] != "")) && ci < meta["last_tc"] &&
        (ci < meta["last_after"] || !cand_has_tc[ci])) {
        return 0
    }
    return anet_suf_closes_delim(s, out["scan_start"], cand,
        out["last_end"], mode, may_lp, idx)
}

function anet_anchor_blocks(s, cur, out,
    rc, ci, cands, cand_has_tc, cand_is_inet, meta, lp_st, idx) {
    out["last_end"] = anet_find_last_end(s)
    if (out["last_end"] == 0) {
        return 0
    }
    rc = anet_find_block_start(s, cur, out)
    if (rc <= 1) {
        return rc
    }
    if (out["scan_start"] >= out["last_end"]) {
        return 0
    }
    anet_collect_nc_cands(s, out["scan_start"], out["last_end"],
        out["lp_pos"] > 0, cands, cand_has_tc, cand_is_inet, meta)
    idx["need_two"] = (out["lp_pos"] > 0)
    out["nc_pos"] = 0
    out["nc_ci"] = 0
    for (ci = 1; ci <= meta["nc_cnt"]; ci++) {
        if (out["nc_pos"] > 0 && anet_check_nc_break(s, out, ci,
            cands[ci], cand_has_tc, cand_is_inet, meta, lp_st, idx)) {
            break
        }
        out["nc_pos"] = cands[ci]
        out["nc_ci"] = ci
    }
    return (out["nc_pos"] > 0)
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
