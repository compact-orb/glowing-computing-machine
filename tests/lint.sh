#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self
REQUIRE_TOOLS=0
if [[ "${1:-}" == "--require-tools" ]]; then
    REQUIRE_TOOLS=1
fi

mapfile -t SHELL_FILES < <(
    {
        find "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/systemd" \
            -maxdepth 1 -type f \
            \( -name '*.sh' -o -path '*/bin/gcm' \)
        if [[ -d "${REPO_ROOT}/android" ]]; then
            find "${REPO_ROOT}/android" -maxdepth 1 -type f -name '*.sh'
        fi
        find "${REPO_ROOT}/tests" -maxdepth 2 -type f -name '*.sh'
    } | sort
)

POSIX_FILES=()
if [[ -d "${REPO_ROOT}/android/module" ]]; then
    mapfile -t POSIX_FILES < <(
        find "${REPO_ROOT}/android/module" -maxdepth 3 -type f \
            \( -name '*.sh' -o -name 'gcm' \) | sort
    )
fi

AWK_FILES=()
mapfile -t AWK_FILES < <(
    find "${REPO_ROOT}/lib" -maxdepth 1 -type f -name '*.awk' | sort
)

if ((${#SHELL_FILES[@]} == 0)); then
    printf 'No shell files found to lint.\n' >&2
    exit 1
fi

printf 'Checking bash syntax...\n'
for f in "${SHELL_FILES[@]}"; do
    bash -n "${f}"
done

if ((${#POSIX_FILES[@]} > 0)); then
    _sh_bin="$(command -v sh 2>/dev/null || printf '/bin/sh')"
    printf 'Checking POSIX sh syntax...\n'
    for f in "${POSIX_FILES[@]}"; do
        "${_sh_bin}" -n "${f}"
    done
fi

if ((${#AWK_FILES[@]} > 0)); then
    _awk_bin="$(command -v awk 2>/dev/null || true)"
    if [[ -z "${_awk_bin}" && -x /usr/bin/awk ]]; then
        _awk_bin="/usr/bin/awk"
    fi
    if [[ -n "${_awk_bin}" ]]; then
        printf 'Checking AWK syntax...\n'
        for f in "${AWK_FILES[@]}"; do
            "${_awk_bin}" -f "${f}" </dev/null >/dev/null
        done
    elif ((REQUIRE_TOOLS == 1)); then
        printf 'ERROR: awk is not installed\n' >&2
        exit 1
    else
        printf 'SKIP: awk is not installed\n'
    fi
fi

printf 'Checking line lengths (<=80), tabs, and sorted GNU long flags...\n'
python3 - "${REPO_ROOT}" "${SHELL_FILES[@]}" "${POSIX_FILES[@]}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])

SRC_DIRS = {root / "lib", root / "bin"}
LIB_DIR = root / "lib"
SKIP_KW = {
    "if",
    "elif",
    "!",
    "while",
    "local",
    "readonly",
    "export",
    "exec",
}
LOCK_RE = re.compile(r"/run/gcm/[^\s'\"{}]*\.lock\b")
FWMARK_RE = re.compile(
    r"\b(?:0x518[0-9a-f]{2}|0xfff00"
    r"|0x0?(?:5[0-6]20000|f020000))\b",
    re.IGNORECASE,
)
ROBERT_DNS_RE = re.compile(
    r"(?<![0-9.])10\.255\.255\.[0-9]+(?:/[0-9]+)?"
    r"|\b0x0?affff(?:00|ff)\b",
    re.IGNORECASE,
)
HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*$")
SQ_RE = re.compile(r"'[^']*'")
DQ_RE = re.compile(r'"[^"]*"')
SEG_SPLIT_RE = re.compile(r"[|;&()]|\bthen\b|\bdo\b")
LONG_FLAG_RE = re.compile(r"^--[a-z0-9][a-z0-9-]*(=.*)?$")

EXCLUDED_CMDS = {
    "awg", "awk", "docker", "flock", "ip", "ip6tables", "iptables", "jq",
    "mawk", "ndc", "nft", "ns_ip", "ns_nft", "ns_wg_kind", "nsenter", "od",
    "openssl", "resolvectl", "run_ip", "run_nft", "run_sysctl", "run_wg",
    "run_wg_kind", "ss", "wg",
}

TUNNEL_LIT = (
    r"(?<![A-Za-z0-9_-])"
    r"(?:ws-inet|ws-p2p|wg-p2p|ns_p2p)"
    r"(?![A-Za-z0-9_-])"
)
TUNNEL_FALLBACK_RE = re.compile(
    r"\$\{(?:GCM_IF_[A-Z0-9_]+|GCM_P2P_NS):-[^}]*\}"
)
LOG_OR_DIE_RE = re.compile(r"^\s*(?:log_[a-z]+|die)\b")
TUNNEL_EXEC_RES = (
    re.compile(r"(?:[io]ifname|\$\{if_dir\}).*" + TUNNEL_LIT),
    re.compile(
        r"(?:^|[;&|(]\s*)(?:!\s+)?(?:run_ip|ns_ip|ip)\b"
        r".*\b(?:dev|netns)\s+[\"']?" + TUNNEL_LIT
    ),
    re.compile(
        r"(?:^|[;&|(]\s*)(?:!\s+)?(?:run_wg|run_wg_kind|ns_wg_kind|"
        r"wg|awg)\b.*\b(?:set|show|setconf|syncconf)\s+[\"']?"
        + TUNNEL_LIT
    ),
    re.compile(
        r"(?:^|[;&|(]\s*)(?:!\s+)?(?:"
        r"wg_link_exists|wg_link_kind|wg_link_kind_mtu|"
        r"wg_get_iface_mtu|dns_apply|dns_revert|resolvectl|nsenter|"
        r"_doctor_check_awg_kind"
        r")\b.*" + TUNNEL_LIT
    ),
    re.compile(r"/run/netns/ns_p2p(?![A-Za-z0-9_-])"),
    re.compile(r"\[\[?.*(?:==|!=|=)\s*[\"']?" + TUNNEL_LIT),
    re.compile(r"\[\[?.*" + TUNNEL_LIT + r"[\"']?\s*(?:==|!=|=)"),
    re.compile(
        r"^\s*(?:[^#\n]*\|\s*)?[\"']?" + TUNNEL_LIT
        + r"[\"']?(?:\s*\|[^#\n]*)?\)"
    ),
    re.compile(r"\bcase\b.*\bin\b[^#\n]*" + TUNNEL_LIT + r"[^#\n]*\)"),
    re.compile(
        r"^\s*(?:[^#\n]*\|\s*)?[\"']?" + TUNNEL_LIT
        + r"[\"']?\s*\|\s*\\?\s*$"
    ),
    re.compile(
        r"^\s*(?:(?:local|readonly|export)\s+)*"
        r"[A-Za-z_][A-Za-z0-9_]*=[\"']?" + TUNNEL_LIT
        + r"[\"']?(?:\s|$|#)"
    ),
)

errors = []
file_lines_cache = {}
src_paths = []
test_paths = []
for raw_path in sys.argv[2:]:
    p = pathlib.Path(raw_path)
    raw = p.read_bytes()
    if raw.endswith(b"\n\n") or not raw.endswith(b"\n"):
        errors.append(f"{p}: must end with a single trailing newline")
    lines = raw.decode("utf-8").splitlines()
    file_lines_cache[p] = lines
    is_src_file = p.parent in SRC_DIRS
    if is_src_file:
        src_paths.append(p)
    if p.parent.name == "tests" or (
        p.parent.name == "helpers" and p.parent.parent.name == "tests"
    ):
        test_paths.append(p)
    is_not_net_exec = p.name != "net_exec.sh"
    for idx, line in enumerate(lines, 1):
        if "\t" in line:
            errors.append(f"{p}:{idx}: tab character found")
        if len(line) > 80 and not line.rstrip().endswith(
            "# gcm-lint: long-line"
        ):
            errors.append(f"{p}:{idx}: line length {len(line)} > 80")
        if is_src_file and not line.lstrip().startswith("#"):
            if "/run/gcm/" in line and LOCK_RE.search(line):
                errors.append(
                    f"{p}:{idx}: hardcoded /run/gcm/*.lock fallback; "
                    "use gcm_*_lock_path resolver"
                )
            if is_not_net_exec:
                has_hex = "0x" in line or "0X" in line
                if has_hex and FWMARK_RE.search(line):
                    errors.append(
                        f"{p}:{idx}: hardcoded fwmark literal; "
                        "use GCM_FWMARK_*/GCM_ANDROID_* constants in "
                        "lib/net_exec.sh"
                    )
                if (
                    "10.255.255." in line or has_hex
                ) and ROBERT_DNS_RE.search(line):
                    errors.append(
                        f"{p}:{idx}: hardcoded Robert DNS literal; "
                        "use GCM_ROBERT_DNS_* constants in lib/net_exec.sh"
                    )
                if "GCM_" in line and TUNNEL_FALLBACK_RE.search(line):
                    errors.append(
                        f"{p}:{idx}: redundant tunnel constant fallback; "
                        "use GCM_IF_*/GCM_P2P_NS directly from "
                        "lib/net_exec.sh"
                    )
                elif (
                    ("ws-" in line or "wg-p2p" in line or "ns_p2p" in line)
                    and not LOG_OR_DIE_RE.search(line)
                    and any(rx.search(line) for rx in TUNNEL_EXEC_RES)
                ):
                    errors.append(
                        f"{p}:{idx}: hardcoded tunnel interface/netns "
                        "literal; use GCM_IF_*/GCM_P2P_NS constants in "
                        "lib/net_exec.sh"
                    )

    # Join backslash continuations for command flag order checks.
    logical = []
    cur = []
    cur_start = 1
    in_heredoc = None
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_heredoc is not None:
            if stripped == in_heredoc:
                in_heredoc = None
            continue
        if "<<" in line and not stripped.startswith("#"):
            hd = HEREDOC_RE.search(line)
            if hd:
                in_heredoc = hd.group(1)
                continue
        if not cur:
            cur_start = idx
        if stripped.startswith("#") and not cur:
            continue
        if line.rstrip().endswith("\\"):
            cur.append(line.rstrip()[:-1])
        else:
            cur.append(line)
            logical.append((cur_start, " ".join(cur)))
            cur = []

    for lineno, stmt in logical:
        if "--" not in stmt:
            continue
        # Strip inline quoted strings superficially.
        cleaned = SQ_RE.sub(" '' ", stmt)
        cleaned = DQ_RE.sub(' "" ', cleaned)
        for seg in SEG_SPLIT_RE.split(cleaned):
            if "--" not in seg:
                continue
            tokens = seg.split()
            while tokens and (tokens[0] in SKIP_KW or "=" in tokens[0]):
                tokens.pop(0)
            if not tokens:
                continue
            cmd = tokens[0].rstrip("/").rsplit("/", 1)[-1].strip("\"'")
            if (
                not cmd
                or cmd.startswith("_")
                or cmd in EXCLUDED_CMDS
                or cmd == "gcm"
            ):
                continue
            long_flags = []
            for tok in tokens[1:]:
                if tok == "--":
                    break
                if tok.startswith("--") and LONG_FLAG_RE.match(tok):
                    long_flags.append(tok.split("=", 1)[0])
            if len(long_flags) >= 2 and long_flags != sorted(long_flags):
                errors.append(
                    f"{p}:{lineno}: unsorted GNU flags for '{cmd}': "
                    f"{long_flags} (expected {sorted(long_flags)})"
                )

# Private boundary check: underscore-prefixed functions defined in lib/*.sh
# must not be invoked or checked via declare -F outside their defining file.
PRIV_FUNC_DEF_RE = re.compile(
    r"^\s*(?:function\s+)?(_[A-Za-z0-9_]+)\s*\(\s*\)\s*\{"
)
PRIV_IDENT_RE = re.compile(r"(?<![A-Za-z0-9_])(_[A-Za-z0-9_]+)(?![A-Za-z0-9_])")
VAR_DECL_PREFIX_RE = re.compile(
    r"(?:^|[;&|(]\s*)(?:local|readonly|export|unset)(?:\s+-[A-Za-z]+)*\s+$"
)
VAR_EXPAND_PREFIX_RE = re.compile(r"\$\{[!#]?$")


def _iter_code_lines(file_lines):
    in_hd = None
    for idx, line in enumerate(file_lines, 1):
        st = line.strip()
        if in_hd is not None:
            if st == in_hd:
                in_hd = None
            continue
        if "<<" in line and not st.startswith("#"):
            hd = HEREDOC_RE.search(line)
            if hd:
                in_hd = hd.group(1)
                yield idx, line
                continue
        if st.startswith("#"):
            continue
        yield idx, line


def _strip_inline_comment(line):
    if "#" not in line:
        return line
    in_sq = False
    in_dq = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if i == 0 or line[i - 1] in (" ", "\t"):
                return line[:i]
    return line


private_funcs = {}
for p in src_paths:
    if p.parent != LIB_DIR:
        continue
    for _, line in _iter_code_lines(file_lines_cache[p]):
        m = PRIV_FUNC_DEF_RE.match(line)
        if m:
            private_funcs.setdefault(m.group(1), set()).add(p)

for p in src_paths:
    for idx, line in _iter_code_lines(file_lines_cache[p]):
        code = _strip_inline_comment(line)
        if "_" not in code:
            continue
        if PRIV_FUNC_DEF_RE.match(code):
            continue
        for m in PRIV_IDENT_RE.finditer(code):
            tok = m.group(1)
            owners = private_funcs.get(tok)
            if not owners or p in owners:
                continue
            s, e = m.span(1)
            if s > 0 and code[s - 1] == "$":
                continue
            if VAR_EXPAND_PREFIX_RE.search(code[:s]):
                continue
            if e < len(code) and (code[e] == "=" or code[e : e + 2] == "+="):
                continue
            if VAR_DECL_PREFIX_RE.search(code[:s]):
                continue
            owner_list = ", ".join(sorted(f"lib/{o.name}" for o in owners))
            errors.append(
                f"{p}:{idx}: cross-module call to private function '{tok}' "
                f"defined in {owner_list}"
            )

BASH_C_RE = re.compile(
    r"(?:^|[;&|(\s])bash(?:\s+(?:-[A-Za-z]*o\s+\S+|-[A-Za-z]+))*"
    r"\s+-[A-Za-z]*c(?=\s|$)"
)
BASH_C_VAR_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\})$")


def _in_quotes(text, pos):
    in_sq = False
    in_dq = False
    escaped = False
    for ch in text[:pos]:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_sq:
            escaped = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
    return in_sq or in_dq


def _find_closing_dq(text, start):
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            return i
    return -1


for p in test_paths:
    file_lines = file_lines_cache[p]
    prev_allow = False
    cur_parts = []
    cur_start = 1
    cur_allow = False
    in_hd = None
    for idx, line in enumerate(file_lines, 1):
        st = line.strip()
        if in_hd is not None:
            if st == in_hd:
                in_hd = None
            continue
        if "<<" in line and not st.startswith("#"):
            hd = HEREDOC_RE.search(line)
            if hd:
                in_hd = hd.group(1)
                prev_allow = False
                continue
        if st.startswith("#") and not cur_parts:
            prev_allow = "gcm-lint: allow-bash-c" in line
            continue
        if not cur_parts:
            cur_start = idx
            cur_allow = prev_allow
        prev_allow = False
        if "# gcm-lint: allow-bash-c" in line:
            cur_allow = True
        if line.rstrip().endswith("\\"):
            cur_parts.append(line.rstrip()[:-1])
            continue
        cur_parts.append(line)
        stmt = " ".join(cur_parts)
        allow = cur_allow
        lineno = cur_start
        cur_parts = []
        cur_allow = False
        if allow or "bash" not in stmt:
            continue
        code = _strip_inline_comment(stmt)
        for m in BASH_C_RE.finditer(code):
            if _in_quotes(code, m.start()):
                continue
            rest = code[m.end() :].lstrip()
            if not rest:
                continue
            if rest[0] == "'":
                if rest.find("'", 1) == -1:
                    errors.append(
                        f"{p}:{lineno}: multiline bash -c script; "
                        "use a subshell or tests/helpers/ script "
                        "(or '# gcm-lint: allow-bash-c')"
                    )
            elif rest[0] == '"':
                close = _find_closing_dq(rest, 1)
                if close == -1:
                    errors.append(
                        f"{p}:{lineno}: multiline bash -c script; "
                        "use a subshell or tests/helpers/ script "
                        "(or '# gcm-lint: allow-bash-c')"
                    )
                elif BASH_C_VAR_RE.match(rest[1:close].strip()):
                    errors.append(
                        f"{p}:{lineno}: variable-stored bash -c script; "
                        "use a subshell or tests/helpers/ script "
                        "(or '# gcm-lint: allow-bash-c')"
                    )
            elif rest[0] == "$":
                errors.append(
                    f"{p}:{lineno}: variable-stored bash -c script; "
                    "use a subshell or tests/helpers/ script "
                    "(or '# gcm-lint: allow-bash-c')"
                )

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)
PY

printf 'Checking systemd alphabetical sections and single newlines...\n'
python3 - "${REPO_ROOT}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
errors = []

check_files = sorted(
    [
        root / "AGENTS.md",
        root / "Makefile",
        root / ".gitignore",
        root / "README.md",
    ]
    + list((root / "examples").glob("*"))
    + list((root / "systemd").glob("*"))
    + [
        root / "EGM.md",
        root / "bin" / "EGM.md",
        root / "lib" / "EGM.md",
        root / "android" / "Makefile",
        root / "android" / "Dockerfile.ndk",
        root / "android" / "deps.manifest",
        root / "android" / "src" / "gcm_android_helper.c",
        root / "android" / "module" / "module.prop",
        root / "android" / "module" / "sepolicy.rule",
    ]
    + list((root / "android" / "tests").glob("*.c"))
    + list((root / "android" / "tests").glob("*.h"))
    + list((root / "control-server").glob("Makefile"))
    + list((root / "control-server" / "src").glob("*.hpp"))
    + list((root / "control-server" / "src").glob("*.cpp"))
    + list((root / "control-server" / "tests").glob("*.hpp"))
    + list((root / "control-server" / "tests").glob("*.cpp"))
    + list((root / "lib").glob("*.awk"))
    + list((root / "tests").rglob("*.py"))
)

NETNS_UNITS = {
    "gcm-app@.service",
    "gcm-boot-killswitch.service",
    "gcm-reconcile.service",
    "gcm-resume.service",
    "gcm-tunnel.service",
    "gcm-watchdog.service",
}
MOUNT_NS_DIRECTIVES = {
    "BindPaths",
    "BindReadOnlyPaths",
    "InaccessiblePaths",
    "MountFlags",
    "PrivateDevices",
    "PrivateTmp",
    "ProtectControlGroups",
    "ProtectHome",
    "ProtectKernelLogs",
    "ProtectKernelModules",
    "ProtectKernelTunables",
    "ProtectProc",
    "ProtectSystem",
    "ReadOnlyPaths",
    "ReadWritePaths",
    "TemporaryFileSystem",
}

UNIT_DEP_KEYS = ("After", "BindsTo", "Requires", "Requisite", "Wants")
REQUISITE_CONFLICTS = ("BindsTo", "Requires", "Wants")


def _record_unit_dep(unit_deps, key, val):
    tokens = val.split()
    if not tokens:
        unit_deps[key].clear()
    else:
        unit_deps[key].update(tokens)


for p in check_files:
    if not p.is_file():
        continue
    raw = p.read_bytes()
    if raw.endswith(b"\n\n") or not raw.endswith(b"\n"):
        errors.append(f"{p}: must end with a single trailing newline")
    check_len = (
        p.parent
        in {
            root / "android" / "tests",
            root / "control-server" / "src",
            root / "control-server" / "tests",
            root / "examples",
            root / "tests",
        }
        or p == root / "android" / "src" / "gcm_android_helper.c"
        or (p.parent == root / "lib" and p.suffix == ".awk")
        or (p.is_relative_to(root / "tests") and p.suffix == ".py")
        or (
            p.parent == root / "systemd"
            and p.suffix in {".service", ".path", ".timer"}
        )
    )
    if check_len:
        check_tabs = p.parent == root / "lib" and p.suffix == ".awk"
        for idx, line in enumerate(p.read_text().splitlines(), 1):
            if check_tabs and "\t" in line:
                errors.append(f"{p}:{idx}: tab character found")
            if len(line) > 80 and not line.rstrip().endswith(
                "# gcm-lint: long-line"
            ):
                errors.append(f"{p}:{idx}: line length {len(line)} > 80")
    if p.parent.name == "systemd" and (
        p.suffix in {".service", ".path", ".timer"} or p.name.endswith(".conf")
    ):
        section = None
        keys = []
        cont = False
        cont_key = None
        cont_val = []
        unit_deps = {k: set() for k in UNIT_DEP_KEYS}
        for idx, line in enumerate(p.read_text().splitlines(), 1):
            st = line.strip()
            if cont:
                if st.startswith(("#", ";")):
                    continue
                cont = line.rstrip().endswith("\\")
                if cont_key is not None:
                    piece = line.rstrip()[:-1] if cont else line
                    cont_val.append(piece)
                    if not cont:
                        _record_unit_dep(
                            unit_deps, cont_key, " ".join(cont_val)
                        )
                        cont_key = None
                        cont_val = []
                continue
            if not st or st.startswith(("#", ";")):
                continue
            if st.startswith("[") and st.endswith("]"):
                section = st
                keys = []
            elif "=" in line:
                k, v = line.split("=", 1)
                k = k.strip()
                cont = line.rstrip().endswith("\\")
                if section == "[Unit]" and k in unit_deps:
                    piece = v.rstrip()[:-1] if cont else v
                    if cont:
                        cont_key = k
                        cont_val = [piece]
                    else:
                        _record_unit_dep(unit_deps, k, piece)
                if p.name in NETNS_UNITS and k in MOUNT_NS_DIRECTIVES:
                    errors.append(
                        f"{p}:{idx}: '{k}' isolates mount ns and drops"
                        " /run/netns"
                    )
                if k == "keyfile":
                    continue
                if keys and k < keys[-1]:
                    errors.append(
                        f"{p}:{idx}: unsorted directive '{k}' after "
                        f"'{keys[-1]}' in {section}"
                    )
                keys.append(k)
        if cont_key is not None:
            _record_unit_dep(unit_deps, cont_key, " ".join(cont_val))
        for target in sorted(unit_deps["Requisite"]):
            for conflict in REQUISITE_CONFLICTS:
                if target in unit_deps[conflict]:
                    errors.append(
                        f"{p}: Requisite={target} conflicts with "
                        f"{conflict}={target} in [Unit]"
                    )
            if target not in unit_deps["After"]:
                errors.append(
                    f"{p}: Requisite={target} requires After={target} in [Unit]"
                )

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_REQ_KEYS = {
    "NDK_VER",
    "NDK_SHA256",
    "ANDROID_API",
    "CA_BUNDLE_FILE",
    "CA_BUNDLE_URL",
    "CA_BUNDLE_SHA256",
}
manifest_path = root / "android" / "deps.manifest"
if manifest_path.is_file():
    seen_meta = set()
    seen_pkgs = set()
    for idx, line in enumerate(manifest_path.read_text().splitlines(), 1):
        if "\t" in line:
            errors.append(f"{manifest_path}:{idx}: tab character found")
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        if st.startswith("PKG "):
            parts = st.split()
            if len(parts) != 5:
                errors.append(
                    f"{manifest_path}:{idx}: PKG entry must have 5 fields"
                )
                continue
            _, pkg_key, archive, url, sha = parts
            if pkg_key in seen_pkgs:
                errors.append(
                    f"{manifest_path}:{idx}: duplicate PKG key '{pkg_key}'"
                )
            seen_pkgs.add(pkg_key)
            if not SHA256_RE.match(sha):
                errors.append(
                    f"{manifest_path}:{idx}: invalid SHA-256 for '{pkg_key}'"
                )
            if not url.startswith("https://"):
                errors.append(
                    f"{manifest_path}:{idx}: non-HTTPS URL for '{pkg_key}'"
                )
        elif "=" in st:
            k, v = st.split("=", 1)
            if k in seen_meta:
                errors.append(
                    f"{manifest_path}:{idx}: duplicate metadata key '{k}'"
                )
            seen_meta.add(k)
            if not v:
                errors.append(
                    f"{manifest_path}:{idx}: empty value for '{k}'"
                )
            if k in {"NDK_SHA256", "CA_BUNDLE_SHA256"} and not SHA256_RE.match(
                v
            ):
                errors.append(
                    f"{manifest_path}:{idx}: invalid SHA-256 for '{k}'"
                )
        else:
            errors.append(f"{manifest_path}:{idx}: unrecognized manifest line")
    missing_meta = sorted(MANIFEST_REQ_KEYS - seen_meta)
    if missing_meta:
        errors.append(
            f"{manifest_path}: missing required keys: {', '.join(missing_meta)}"
        )
    if not seen_pkgs:
        errors.append(f"{manifest_path}: no PKG entries found")

HARDCODED_ANDROID_RE = re.compile(
    r"gcm-android-ndk:r[0-9]|android-ndk-r[0-9]|"
    r"[A-Za-z0-9._-]+\.tar\.(?:gz|xz|bz2)\b"
)
for rel_p in (
    root / "android" / "Dockerfile.ndk",
    root / "android" / "build_tools.sh",
    root / "android" / "Makefile",
):
    if not rel_p.is_file():
        continue
    for idx, line in enumerate(rel_p.read_text().splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if HARDCODED_ANDROID_RE.search(line):
            errors.append(
                f"{rel_p}:{idx}: hardcoded NDK tag or tarball literal; "
                "read from android/deps.manifest"
            )

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)
PY

if command -v shellcheck >/dev/null 2>&1; then
    printf 'Running shellcheck -S warning...\n'
    shellcheck -S warning "${SHELL_FILES[@]}" "${POSIX_FILES[@]}"
else
    if ((REQUIRE_TOOLS == 1)); then
        printf 'ERROR: shellcheck is not installed\n' >&2
        exit 1
    fi
    printf 'SKIP: shellcheck is not installed\n'
fi

if command -v shfmt >/dev/null 2>&1; then
    printf 'Running shfmt -i 4 -d...\n'
    shfmt -i 4 -d "${SHELL_FILES[@]}" "${POSIX_FILES[@]}"
else
    if ((REQUIRE_TOOLS == 1)); then
        printf 'ERROR: shfmt is not installed\n' >&2
        exit 1
    fi
    printf 'SKIP: shfmt is not installed\n'
fi

printf 'lint.sh finished cleanly.\n'
