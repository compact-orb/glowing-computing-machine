#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

target="${1:?target module path required}"
check_fn="${2:-}"

# shellcheck disable=SC1090
source "${target}"
if [[ -n "${check_fn}" ]]; then
    declare -F "${check_fn}" >/dev/null
fi
printf '%s' "${GCM_LIB_DIR}"
