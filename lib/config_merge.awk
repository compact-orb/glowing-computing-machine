# Three-way merger for gcm config.env upgrades (POSIX / BusyBox awk).
#
# Inputs via environment variables:
#   GCM_MERGE_USER      Existing user config.env (required).
#   GCM_MERGE_OLD_DIST  Previous template baseline (optional; empty = 2-way).
#   GCM_MERGE_NEW_DIST  New release template (required).
#   GCM_MERGE_REMOVED   Optional output path for dropped key names (1/line).
#
# Exits 0 when both GCM_MERGE_USER and GCM_MERGE_NEW_DIST are unset so
# syntax-check smoke runs (awk -f lib/config_merge.awk </dev/null) succeed.
#
# Renders from GCM_MERGE_NEW_DIST so new sections, comments, and keys appear
# in canonical order. For each active KEY=VALUE in the new template:
#   - If the user has KEY and no prior baseline exists, preserve user value.
#   - If the user has KEY and it matches the old baseline (unmodified default),
#     advance to the new template default.
#   - If the user has KEY and modified it from the old baseline, preserve it.
# Active keys present only in the user file are dropped from active output and
# recorded in GCM_MERGE_REMOVED (caller preserves full backup in .bak).

function trim_ws(s) {
    sub(/^[ \t]+/, "", s)
    sub(/[ \t]+$/, "", s)
    return s
}

function unquote(s, n, first, last, inner) {
    n = length(s)
    if (n >= 2) {
        first = substr(s, 1, 1)
        last = substr(s, n, 1)
        if ((first == "\"" && last == "\"") ||
            (first == "'" && last == "'")) {
            inner = substr(s, 2, n - 2)
            # Guard against stripping quotes from multi-token values that
            # contain internal quotes (e.g. "a" "b").
            if (index(inner, first) == 0) {
                return inner
            }
        }
    }
    return s
}

function parse_kv(line, out, trimmed, eq, k, v) {
    sub(/\r$/, "", line)
    trimmed = trim_ws(line)
    if (trimmed == "" || substr(trimmed, 1, 1) == "#") {
        return 0
    }
    eq = index(trimmed, "=")
    if (eq <= 1) {
        return -1
    }
    k = trim_ws(substr(trimmed, 1, eq - 1))
    if (k !~ /^[A-Za-z_][A-Za-z0-9_]*$/) {
        return -1
    }
    v = trim_ws(substr(trimmed, eq + 1))
    out["k"] = k
    out["v"] = v
    return 1
}

function load_env(path, raw_map, norm_map, order, line, rc, kv, k, n) {
    n = 0
    while ((rc = (getline line < path)) > 0) {
        if (parse_kv(line, kv) == 1) {
            k = kv["k"]
            if (!(k in raw_map)) {
                order[++n] = k
            }
            raw_map[k] = kv["v"]
            norm_map[k] = unquote(kv["v"])
        }
    }
    close(path)
    if (rc < 0) {
        print "config_merge.awk: failed to read " path > "/dev/stderr"
        return -1
    }
    return n
}

BEGIN {
    user_cfg = ENVIRON["GCM_MERGE_USER"]
    old_dist = ENVIRON["GCM_MERGE_OLD_DIST"]
    new_dist = ENVIRON["GCM_MERGE_NEW_DIST"]
    rem_path = ENVIRON["GCM_MERGE_REMOVED"]

    if (user_cfg == "" && new_dist == "") {
        exit 0
    }
    if (user_cfg == "" || new_dist == "") {
        print "config_merge.awk: missing required env paths" > "/dev/stderr"
        exit 1
    }

    user_n = load_env(user_cfg, user_raw, user_norm, user_order)
    if (user_n < 0) {
        exit 1
    }

    has_old_dist = 0
    if (old_dist != "") {
        dist_n = load_env(old_dist, dist_raw, dist_norm, dist_order)
        if (dist_n < 0) {
            exit 1
        }
        has_old_dist = 1
    }

    seen_any = 0
    while ((rc = (getline line < new_dist)) > 0) {
        seen_any = 1
        sub(/\r$/, "", line)
        if (parse_kv(line, kv) == 1) {
            k = kv["k"]
            if (k in new_keys) {
                continue
            }
            new_keys[k] = 1
            if (k in user_raw) {
                if (has_old_dist && (k in dist_norm) &&
                    user_norm[k] == dist_norm[k]) {
                    print k "=" kv["v"]
                } else {
                    print k "=" user_raw[k]
                }
            } else {
                print line
            }
        } else {
            print line
        }
    }
    close(new_dist)
    if (rc < 0 || !seen_any) {
        print "config_merge.awk: failed to read " new_dist > "/dev/stderr"
        exit 1
    }

    if (rem_path != "") {
        wrote_rem = 0
        for (i = 1; i <= user_n; i++) {
            k = user_order[i]
            if (!(k in new_keys)) {
                print k > rem_path
                wrote_rem = 1
            }
        }
        if (wrote_rem) {
            close(rem_path)
        }
    }
    exit 0
}
