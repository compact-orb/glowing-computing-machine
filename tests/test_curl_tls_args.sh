#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

_gcm_self="$(realpath "${BASH_SOURCE[0]}")"
REPO_ROOT="${_gcm_self%/*/*}"
unset _gcm_self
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

printf 'All test_curl_tls_args.sh tests passed.\n'
