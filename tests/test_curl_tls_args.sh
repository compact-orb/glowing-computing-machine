#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

# shellcheck source=./test_helpers.sh
source "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/test_helpers.sh"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"
# shellcheck source=../lib/p2p_control.sh
source "${REPO_ROOT}/lib/p2p_control.sh"

_assert_no_tls_flags() {
    local url="$1"
    local -a args=(--silent)
    curl_tls_args "${url}" args
    if ((${#args[@]} != 1)) || [[ "${args[0]}" != "--silent" ]]; then
        printf 'FAIL [loopback exempt]: url=%s args=(%s)\n' \
            "${url}" "${args[*]}" >&2
        exit 1
    fi
}

_assert_has_tls_flags() {
    local url="$1"
    local -a args=(--silent)
    local expected=$'--silent\n--proto\n=https\n--tlsv1.3'
    curl_tls_args "${url}" args
    if ((${#args[@]} != 4)) || [[ "${args[*]}" != "${expected}" ]]; then
        printf 'FAIL [tls required]: url=%s args=(%s)\n' \
            "${url}" "${args[*]}" >&2
        exit 1
    fi
}

loopback_urls=(
    "http://127.0.0.1:18080/v1/register"
    "http://localhost:18080/v1/register"
    "http://127.0.0.1"
    "http://127.0.0.1/"
    "http://127.0.0.1:80"
    "http://localhost"
    "http://localhost/"
    "http://localhost:8080"
)

for url in "${loopback_urls[@]}"; do
    _assert_no_tls_flags "${url}"
done

tls_required_urls=(
    "http://localhost.example.test/v1/register"
    "http://127.0.0.1.example.test/v1/endpoint"
    "http://localhost@example.test/v1/events"
    "http://127.0.0.1:80@example.test/v1/register"
    "http://127.0.0.1.nip.io/v1/register"
    "http://localhost:abc/v1/register"
    "http://127.0.0.1:/v1/register"
    "http://example.com/v1/register"
    "https://127.0.0.1:18080/v1/register"
    "https://localhost:18080/v1/register"
    "https://api.windscribe.com/Session"
    ""
)

for url in "${tls_required_urls[@]}"; do
    _assert_has_tls_flags "${url}"
done

# Verify _p2p_curl_common_args enforces TLS flags via curl_tls_args.
p2p_args=()
_p2p_curl_common_args p2p_args "http://127.0.0.1:18080/v1/register"
if ((${#p2p_args[@]} != 0)); then
    printf 'FAIL [_p2p_curl_common_args loopback]: args=(%s)\n' \
        "${p2p_args[*]}" >&2
    exit 1
fi

expected_p2p_tls=$'--proto\n=https\n--tlsv1.3'
for url in \
    "http://localhost.example.test/v1/register" \
    "http://127.0.0.1.example.test/v1/endpoint" \
    "http://localhost@example.test/v1/events" \
    "http://127.0.0.1:80@example.test/v1/register"; do
    p2p_args=()
    _p2p_curl_common_args p2p_args "${url}"
    if ((${#p2p_args[@]} != 3)) ||
        [[ "${p2p_args[*]}" != "${expected_p2p_tls}" ]]; then
        printf 'FAIL [_p2p_curl_common_args tls]: url=%s args=(%s)\n' \
            "${url}" "${p2p_args[*]}" >&2
        exit 1
    fi
done

# Verify curl_common_args honors GCM_CURL_* overrides and WS_CURL_* fallbacks.
(
    unset GCM_CURL_CA_FILE GCM_CURL_FORCE_IPV4 GCM_CURL_INTERFACE \
        GCM_CURL_RESOLVE WS_CURL_CA_FILE WS_CURL_FORCE_IPV4 \
        WS_CURL_INTERFACE WS_CURL_RESOLVE
    export WS_CURL_FORCE_IPV4=1
    export WS_CURL_CA_FILE="/tmp/ws.crt"
    export WS_CURL_INTERFACE="eth0"
    export WS_CURL_RESOLVE="api.test:443:198.51.100.1"
    args=(--silent)
    curl_common_args args "https://api.test/Session"
    exp=$'--silent\n--proto\n=https\n--tlsv1.3\n--ipv4\n--cacert\n/tmp/ws.crt'
    exp+=$'\n--interface\neth0\n--resolve\napi.test:443:198.51.100.1'
    if [[ "${args[*]}" != "${exp}" ]]; then
        printf 'FAIL [curl_common_args WS_CURL_* fallback]: args=(%s)\n' \
            "${args[*]}" >&2
        exit 1
    fi

    # GCM_CURL_* takes precedence over WS_CURL_* (including FORCE_IPV4=0).
    export GCM_CURL_FORCE_IPV4=0
    export GCM_CURL_CA_FILE="/tmp/gcm.crt"
    export GCM_CURL_INTERFACE="wg0"
    export GCM_CURL_RESOLVE="ctl.test:443:198.51.100.2"
    args=()
    curl_common_args args "http://127.0.0.1:8080/v1/events"
    exp=$'--cacert\n/tmp/gcm.crt\n--interface\nwg0\n--resolve'
    exp+=$'\nctl.test:443:198.51.100.2'
    if [[ "${args[*]}" != "${exp}" ]]; then
        printf 'FAIL [curl_common_args GCM_CURL_* precedence]: args=(%s)\n' \
            "${args[*]}" >&2
        exit 1
    fi

    # curl_append_config_entry escapes quotes/backslashes and rejects CR/LF.
    cfg_lines=()
    curl_append_config_entry cfg_lines url "https://ctl.test/v1/events"
    curl_append_config_entry cfg_lines header 'Authorization: Bearer a"b\c'
    curl_append_config_entry cfg_lines data-urlencode 'password=p"w'
    exp=$'url = "https://ctl.test/v1/events"\n'
    exp+=$'header = "Authorization: Bearer a\\"b\\\\c"\n'
    exp+=$'data-urlencode = "password=p\\"w"'
    if [[ "${cfg_lines[*]}" != "${exp}" ]]; then
        printf 'FAIL [curl_append_config_entry]: lines=(%s)\n' \
            "${cfg_lines[*]}" >&2
        exit 1
    fi
    if (curl_append_config_entry cfg_lines header $'bad\nline') \
        2>/dev/null; then
        printf 'FAIL [curl_append_config_entry]: allowed newline\n' >&2
        exit 1
    fi
)

printf 'All test_curl_tls_args.sh tests passed.\n'
