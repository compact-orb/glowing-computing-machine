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
    find "${REPO_ROOT}/bin" "${REPO_ROOT}/lib" "${REPO_ROOT}/tests" \
        -maxdepth 1 -type f \( -name '*.sh' -o -path '*/bin/gcm' \) | sort
)
if [[ -f "${REPO_ROOT}/install.sh" ]]; then
    SHELL_FILES+=("${REPO_ROOT}/install.sh")
fi

if ((${#SHELL_FILES[@]} == 0)); then
    printf 'No shell files found to lint.\n' >&2
    exit 1
fi

printf 'Checking bash syntax...\n'
for f in "${SHELL_FILES[@]}"; do
    bash -n "${f}"
done

printf 'Checking line lengths (<=80), tabs, and sorted GNU long flags...\n'
python3 - "${SHELL_FILES[@]}" <<'PY'
import pathlib
import re
import sys

EXCLUDED_CMDS = {
    "awk", "flock", "ip", "jq", "mawk", "nft", "nsenter", "od",
    "openssl", "resolvectl", "wg",
}

errors = []
for raw_path in sys.argv[1:]:
    p = pathlib.Path(raw_path)
    lines = p.read_text().splitlines()
    for idx, line in enumerate(lines, 1):
        if "\t" in line:
            errors.append(f"{p}:{idx}: tab character found")
        if len(line) > 80 and not line.rstrip().endswith(
            "# gcm-lint: long-line"
        ):
            errors.append(f"{p}:{idx}: line length {len(line)} > 80")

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
        hd = re.search(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?\s*$", line)
        if hd and not stripped.startswith("#"):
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
        # Strip inline quoted strings superficially.
        cleaned = re.sub(r"'[^']*'", " '' ", stmt)
        cleaned = re.sub(r'"[^"]*"', ' "" ', cleaned)
        for seg in re.split(r"[|;&()]|\bthen\b|\bdo\b", cleaned):
            tokens = seg.split()
            while tokens and (
                tokens[0]
                in {"if", "elif", "!", "while", "local", "readonly", "export"}
                or "=" in tokens[0]
            ):
                tokens.pop(0)
            if not tokens:
                continue
            cmd = pathlib.Path(tokens[0]).name.strip("\"'")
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
                if re.match(r"^--[a-z0-9][a-z0-9-]*(=.*)?$", tok):
                    long_flags.append(tok.split("=", 1)[0])
            if len(long_flags) >= 2 and long_flags != sorted(long_flags):
                errors.append(
                    f"{p}:{lineno}: unsorted GNU flags for '{cmd}': "
                    f"{long_flags} (expected {sorted(long_flags)})"
                )

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)
PY

if command -v shellcheck >/dev/null 2>&1; then
    printf 'Running shellcheck -S warning...\n'
    shellcheck -S warning "${SHELL_FILES[@]}"
else
    msg="SKIP: shellcheck is not installed"
    if ((REQUIRE_TOOLS == 1)); then
        printf 'ERROR: %s\n' "${msg}" >&2
        exit 1
    fi
    printf '%s\n' "${msg}"
fi

if command -v shfmt >/dev/null 2>&1; then
    printf 'Running shfmt -i 4 -d...\n'
    shfmt -i 4 -d "${SHELL_FILES[@]}"
else
    msg="SKIP: shfmt is not installed"
    if ((REQUIRE_TOOLS == 1)); then
        printf 'ERROR: %s\n' "${msg}" >&2
        exit 1
    fi
    printf '%s\n' "${msg}"
fi

printf 'lint.sh finished cleanly.\n'
