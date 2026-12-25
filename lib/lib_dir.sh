# shellcheck shell=bash
# Resolve GCM_LIB_DIR once from BASH_SOURCE[0] with realpath fallback.

[[ -n "${_GCM_LIB_DIR_LOADED:-}" ]] && return 0
readonly _GCM_LIB_DIR_LOADED=1

if [[ -z "${GCM_LIB_DIR:-}" ]]; then
    _gcm_self="${BASH_SOURCE[0]}"
    if [[ "${_gcm_self}" == /*/* && ! -L "${_gcm_self}" &&
        "${_gcm_self}" != */../* && "${_gcm_self}" != */.. &&
        "${_gcm_self}" != */./* && "${_gcm_self}" != */. &&
        ! -L "${_gcm_self%/*}" ]]; then
        # shellcheck disable=SC2034
        GCM_LIB_DIR="${_gcm_self%/*}"
    else
        _gcm_self="$(realpath "${_gcm_self}")"
        # shellcheck disable=SC2034
        GCM_LIB_DIR="${_gcm_self%/*}"
    fi
    unset _gcm_self
fi
