# Structurally anchors ni{[...]}, network{N}, lp{{...}}/lp{null}, and
# nc{[ ... ]} in Android `dumpsys connectivity` output without trusting
# quote parity or <...> balance inside untrusted Wi-Fi SSID/Passpoint
# fields. Ignores <=/>= comparison operators, fails closed on unclosed
# ni{[, truncates nc_blk before TransportInfo:/SSID:, and preserves
# def_nid fallback when Transports: or Capabilities: cannot be parsed.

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

function anet_bssid_val_re(    hx, mac) {
    hx = "[0-9A-Fa-f][0-9A-Fa-f]"
    mac = hx ":" hx ":" hx ":" hx ":" hx ":" hx
    return "(" mac "|<none>|null)"
}

function anet_bssid_tok_re() {
    return anet_bssid_val_re() "([ \t]*[,>])"
}

function anet_has_transports_caps(s) {
    return (s ~ /(^|[ \t])Transports:[ \t]*[^ \t\]]+/ &&
        s ~ /(^|[ \t])Capabilities:[ \t]*[^ \t\]]+/)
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

# Check whether the segment between a candidate nc{[ and the next nc{[
# still looks like a spoofed LinkProperties fragment (missing Transports:
# or Capabilities: before TransportInfo:/SSID:, or containing trailing
# LinkProperties fields). Scope lp_re to head and inspect a TransportInfo:
# tail only when it does not start with a valid AOSP TransportInfo header.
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
    if (tok == "TransportInfo:" && tail !~ ti_re) {
        return (tail ~ lp_re)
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

function anet_captive_portal_url_balanced(tail,    s, rest, next_re) {
    s = tail
    sub(/\}\}[ \t]*$/, "", s)
    if (!match(s, /^[ \t]*(null|https?:\/\/[^ \t\{\}]+)/)) {
        return 0
    }
    rest = substr(s, RSTART + RLENGTH)
    if (rest == "") {
        return 1
    }
    next_re = "^[ \t]+(MTU|TcpBufferSizes|Routes|Stacked"
    next_re = next_re "|Nat64Prefix|PcscfAddresses|UsePrivateDns):"
    return (rest ~ next_re)
}

# Untrusted LinkProperties string fields (Domains:, HttpProxy:,
# PrivateDnsServerName:, CaptivePortalApiUrl:, CaptivePortalData:) can
# spoof "}} nc{[" ahead of the real nc{[ block. Keep may_lp enabled when
# seg looks spoofed, while narrowing balanced HttpProxy:/
# CaptivePortalData:/CaptivePortalApiUrl: entries and Domains:/
# PrivateDnsServerName: followed by trusted LinkProperties fields.
function anet_lp_may_spoof(s, lp_pos, nc_pos, seg,
    lp_seg, tail, found, kind, untrusted_re, after_re) {
    if (lp_pos == 0 || nc_pos <= lp_pos + 4) {
        return 0
    }
    lp_seg = substr(s, lp_pos + 4, nc_pos - lp_pos - 4)
    found = 0
    kind = ""
    tail = lp_seg
    untrusted_re = "(^|[ \t])(Domains|HttpProxy|PrivateDnsServerName"
    untrusted_re = untrusted_re "|CaptivePortalApiUrl|CaptivePortalData):"
    while (match(tail, untrusted_re)) {
        found = 1
        kind = substr(tail, RSTART, RLENGTH)
        sub(/^[ \t]+/, "", kind)
        tail = substr(tail, RSTART + RLENGTH)
    }
    if (!found) {
        return 0
    }
    if (anet_seg_looks_spoofed(seg)) {
        return 1
    }
    after_re = "(^|[ \t])(MTU|TcpBufferSizes|Routes|Stacked"
    after_re = after_re "|Nat64Prefix|PcscfAddresses|UsePrivateDns):"
    if (kind == "HttpProxy:") {
        if (anet_http_proxy_balanced(tail)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalData:") {
        if (anet_captive_portal_balanced(tail, after_re)) {
            return 0
        }
        return 1
    }
    if (kind == "CaptivePortalApiUrl:") {
        if (anet_captive_portal_url_balanced(tail)) {
            return 0
        }
        return 1
    }
    if (tail ~ after_re) {
        return 0
    }
    return 1
}

# Scan from the opening quote of SSID: "..." to its real closing quote.
# Requires a valid BSSID token after ", BSSID:" and prefers the last valid
# terminator within the current TransportInfo span so crafted SSIDs such as
# "\">>", "\", BSSID:a,>>", "\", BSSID: 00:11:22:33:44:55,>>", or
# "\"> TransportInfo: <" cannot exit early. When allow_end is set (outside
# nested TransportInfo: <...>), also accepts trailing SSID terminators
# before end/]} or a subsequent field name; falls back to bare ">" only
# when no stronger terminator exists.
function anet_skip_ssid_quote(s, pos, allow_end,
    j, n, ch, nxt, prev, tail, bssid_re, gt_re, end_re,
    last_bssid, last_end, last_gt) {
    n = length(s)
    bssid_re = "^,[ \t]*BSSID:[ \t]*" anet_bssid_tok_re()
    gt_re = "^[ \t]*>([^=]|$)"
    end_re = "^[ \t]*($|\\]\\}|[A-Za-z][A-Za-z0-9_]*:)"
    last_bssid = 0
    last_end = 0
    last_gt = 0
    for (j = pos + 1; j <= n; j++) {
        ch = substr(s, j, 1)
        if (last_bssid > 0 && ch == "T") {
            prev = (j > 1 ? substr(s, j - 1, 1) : "")
            if ((prev == " " || prev == "\t") &&
                substr(s, j) ~ /^TransportInfo:[ \t]*</) {
                break
            }
        }
        if (ch == "\\") {
            nxt = substr(s, j + 1, 1)
            if (nxt == "\\") {
                j++
                continue
            }
            if (nxt == "\"") {
                tail = substr(s, j + 2)
                if (tail !~ bssid_re && tail !~ gt_re &&
                    (!allow_end || tail !~ end_re)) {
                    j++
                    continue
                }
            }
        }
        if (ch == "\"") {
            tail = substr(s, j + 1)
            if (tail ~ bssid_re) {
                last_bssid = j
            } else if (allow_end && last_bssid == 0 &&
                tail ~ end_re) {
                last_end = j
            } else if (last_bssid == 0 && tail ~ gt_re) {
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

function anet_has_balanced_closers(s, start, open_c, close_c,
    k, len, depth, c) {
    len = length(s)
    depth = 1
    for (k = start; k <= len; k++) {
        c = substr(s, k, 1)
        if (c == open_c) {
            depth++
        } else if (c == close_c) {
            depth--
            if (depth == 0) {
                return (substr(s, k + 1) ~ /^[ \t]*>/)
            }
        }
    }
    return 0
}

function anet_placeholder_len(s, pos) {
    if (substr(s, pos, 6) == "<none>") {
        return 6
    }
    if (substr(s, pos, 14) == "<unknown ssid>") {
        return 14
    }
    if (substr(s, pos, 10) == "<redacted>") {
        return 10
    }
    if (substr(s, pos, 7) == "<empty>") {
        return 7
    }
    return 0
}

function anet_has_closing_gt(s,    i, n, ch, plen) {
    n = length(s)
    for (i = 1; i <= n; i++) {
        ch = substr(s, i, 1)
        if ((ch == "<" || ch == ">") && substr(s, i + 1, 1) == "=") {
            i++
            continue
        }
        if (ch == "<") {
            plen = anet_placeholder_len(s, i)
            if (plen > 0) {
                i += plen - 1
                continue
            }
        }
        if (ch == ">") {
            return 1
        }
    }
    return 0
}

function anet_wifi_info_closed(rest,    val) {
    if (rest ~ /^[ \t]*>([^=]|$)/) {
        return 1
    }
    if (match(rest, /^[ \t]*,[ \t]*[A-Za-z][A-Za-z0-9 _-]*:/)) {
        val = substr(rest, RSTART + RLENGTH)
        if (val ~ /^[ \t]*(,|>|$|(TransportInfo|Specifier):[ \t]*<)/) {
            return 0
        }
        return anet_has_closing_gt(val)
    }
    return 0
}

# Validate that a nested TransportInfo: <...> or Specifier: <...> tag has
# a complete, closed AOSP body before incrementing ti_depth, preventing
# unclosed forged headers inside Passpoint Provider friendly name from
# inflating ti_depth even when lp{{...}} contains a benign Domains: field.
function anet_valid_nested_tag(pre, post, ti_open, sp_open,
    q_end, tail, bssid_re, unk_re) {
    if (pre ~ ti_open) {
        if (match(post, /^SSID:[ \t]*"/)) {
            q_end = anet_skip_ssid_quote(post, RLENGTH, 0)
            if (q_end == 0) {
                return 0
            }
            tail = substr(post, q_end + 1)
            if (tail ~ /^[ \t]*>([^=]|$)/) {
                return 1
            }
            bssid_re = "^,[ \t]*BSSID:[ \t]*" anet_bssid_val_re()
            if (match(tail, bssid_re)) {
                return anet_wifi_info_closed(substr(tail,
                    RSTART + RLENGTH))
            }
            return 0
        }
        unk_re = "^SSID:[ \t]*<unknown ssid>[ \t]*,[ \t]*BSSID:[ \t]*"
        unk_re = unk_re anet_bssid_val_re()
        if (match(post, unk_re)) {
            return anet_wifi_info_closed(substr(post, RSTART + RLENGTH))
        }
        if (match(post, /^VcnTransportInfo[ \t]*\{/)) {
            return anet_has_balanced_closers(post, RSTART + RLENGTH,
                "{", "}")
        }
        return 0
    }
    if (pre ~ sp_open) {
        if (post ~ /^[0-9]+>/) {
            return 1
        }
        if (match(post, /^[A-Za-z0-9_.]+[ \t]*\[/)) {
            return anet_has_balanced_closers(post, RSTART + RLENGTH,
                "[", "]")
        }
        return 0
    }
    return 0
}

# Determine whether suf closes an open TransportInfo: < (mode 1) or
# SSID: " (mode 2) delimiter from seg. Nested TransportInfo:/Specifier:
# and <unknown ssid> checks gate on may_lp so spoofed lp{{Domains:...}}
# blocks can advance to the real nc{[, while real Passpoint fields without
# a spoofable lp{{...}} cannot inflate ti_depth.
function anet_suf_closes_delim(suf, mode, may_lp,
    i, n, ti_depth, ch, prev, pre, post, ti_open, sp_open, q_end, plen) {
    if (mode == 1) {
        n = length(suf)
        ti_depth = 1
        ti_open = "(^|[ \t])TransportInfo:[ \t]*$"
        sp_open = "(^|[ \t])Specifier:[ \t]*$"
        for (i = 1; i <= n; i++) {
            ch = substr(suf, i, 1)
            if ((ch == "<" || ch == ">") &&
                substr(suf, i + 1, 1) == "=") {
                i++
                continue
            }
            if ((ti_depth > 1 || may_lp) && ch == "S") {
                prev = (i > 1 ? substr(suf, i - 1, 1) : "")
                if ((i == 1 || prev == "<" || prev == " " ||
                    prev == "\t") &&
                    match(substr(suf, i), /^SSID:[ \t]*"/)) {
                    q_end = anet_skip_ssid_quote(suf,
                        i + RLENGTH - 1, ti_depth == 1)
                    if (q_end > 0) {
                        i = q_end
                        continue
                    }
                }
            }
            if (ch == "<") {
                plen = anet_placeholder_len(suf, i)
                if (plen > 0) {
                    i += plen - 1
                    continue
                }
                if (!may_lp || ti_depth != 1) {
                    continue
                }
                pre = substr(suf, 1, i - 1)
                if (anet_has_transports_caps(pre)) {
                    post = substr(suf, i + 1)
                    if (anet_valid_nested_tag(pre, post,
                        ti_open, sp_open)) {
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
            if (anet_has_transports_caps(pre)) {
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
            if (anet_has_transports_caps(pre)) {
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
                anet_lp_may_spoof(s, lp_pos, nc_pos, seg))) {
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
