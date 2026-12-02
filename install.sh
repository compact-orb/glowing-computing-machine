#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

REPO_ROOT="$(realpath "$(dirname "$(realpath "${BASH_SOURCE[0]}")")")"
# shellcheck source=lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

_install_usage() {
    cat <<'EOF'
Usage: install.sh [--client] [--server] [--with-netns]

Options:
  --client      Install gcm CLI, libraries, client systemd units, and configs
  --help        Show this help message
  --server      Build/install gcm-control daemon and gcm-control.service
  --with-netns  Install netns.conf drop-ins (needed when WS_P2P_ENABLED=1)
EOF
}

_install_client() {
    local with_netns="${1:-0}"
    require_commands base64 curl flock ip jq nft nsenter od openssl \
        resolvectl systemctl wg

    install --directory --mode=0755 /usr/local/bin /usr/local/lib/gcm
    install --mode=0755 "${REPO_ROOT}/bin/gcm" /usr/local/bin/gcm

    local lib_f
    for lib_f in "${REPO_ROOT}/lib/"*.sh; do
        install --mode=0644 "${lib_f}" \
            "/usr/local/lib/gcm/$(basename "${lib_f}")"
    done

    local unit_dir="/etc/systemd/system"
    install --directory --mode=0755 "${unit_dir}"
    local unit
    for unit in gcm-tunnel.service gcm-reconcile.service \
        gcm-reconcile.path gcm-reconcile-watchdog.timer gcm-sync.service; do
        install --mode=0644 "${REPO_ROOT}/systemd/${unit}" \
            "${unit_dir}/${unit}"
    done

    local cfg_file="/etc/gcm/config.env"
    if ((with_netns == 1)) || {
        [[ -r "${cfg_file}" ]] &&
            grep --quiet --regexp='^WS_P2P_ENABLED=1' "${cfg_file}"
    }; then
        install --directory --mode=0755 \
            "${unit_dir}/gcm-tunnel.service.d" \
            "${unit_dir}/gcm-reconcile.service.d"
        install --mode=0644 \
            "${REPO_ROOT}/systemd/gcm-tunnel.service.d/netns.conf" \
            "${unit_dir}/gcm-tunnel.service.d/netns.conf"
        install --mode=0644 \
            "${REPO_ROOT}/systemd/gcm-reconcile.service.d/netns.conf" \
            "${unit_dir}/gcm-reconcile.service.d/netns.conf"
    fi

    install --directory --mode=0755 /etc/sysctl.d /etc/NetworkManager/conf.d
    install --mode=0644 "${REPO_ROOT}/systemd/90-gcm.conf" \
        /etc/sysctl.d/90-gcm.conf
    install --mode=0644 \
        "${REPO_ROOT}/systemd/90-glowing-computing-machine.conf" \
        /etc/NetworkManager/conf.d/90-glowing-computing-machine.conf

    install --directory --mode=0750 /etc/gcm
    install --directory --mode=0700 /var/lib/gcm
    if [[ ! -e /etc/gcm/config.env ]]; then
        install --mode=0640 "${REPO_ROOT}/examples/config.env.example" \
            /etc/gcm/config.env
    fi
    if [[ ! -e /etc/gcm/excludes.cidr ]]; then
        install --mode=0640 "${REPO_ROOT}/examples/excludes.cidr.example" \
            /etc/gcm/excludes.cidr
    fi

    if command -v sysctl >/dev/null 2>&1; then
        sysctl --load /etc/sysctl.d/90-gcm.conf >/dev/null 2>&1 || true
    fi
    if command -v nmcli >/dev/null 2>&1; then
        nmcli general reload >/dev/null 2>&1 || true
    fi
    systemctl daemon-reload
    log_info "Installed gcm client to /usr/local/bin/gcm and systemd units."
}

_install_server() {
    require_commands openssl systemctl
    local bin_src="${REPO_ROOT}/control-server/gcm-control"
    if [[ ! -x "${bin_src}" ]]; then
        if command -v make >/dev/null 2>&1 &&
            command -v g++ >/dev/null 2>&1; then
            make --directory="${REPO_ROOT}/control-server" all
        else
            die "Missing ${bin_src}; build control-server on Debian 12 first."
        fi
    fi

    if ! id --user gcm-control >/dev/null 2>&1; then
        useradd --no-create-home --shell=/usr/sbin/nologin --system \
            gcm-control
    fi
    if ! getent group www-data >/dev/null 2>&1; then
        log_warn "Group www-data absent; override Group= in" \
            "gcm-control.service if NGINX runs as another group."
    fi

    install --directory --mode=0755 /usr/local/bin /etc/systemd/system
    install --mode=0755 "${bin_src}" /usr/local/bin/gcm-control
    install --mode=0644 "${REPO_ROOT}/systemd/gcm-control.service" \
        /etc/systemd/system/gcm-control.service

    install --directory --mode=0750 /etc/gcm-control
    local sec_f
    for sec_f in edge.secret bootstrap.secret; do
        local dest="/etc/gcm-control/${sec_f}"
        if [[ ! -e "${dest}" ]]; then
            openssl rand -hex 32 | write_file_atomic "${dest}" "0600"
            log_info "Generated ${dest} (0600)"
        fi
    done

    systemctl daemon-reload
    log_info "Installed gcm-control to /usr/local/bin/gcm-control."
}

main() {
    local do_client=0 do_server=0 with_netns=0
    while (($# > 0)); do
        case "$1" in
        --client)
            do_client=1
            shift
            ;;
        --help)
            _install_usage
            return 0
            ;;
        --server)
            do_server=1
            shift
            ;;
        --with-netns)
            with_netns=1
            shift
            ;;
        *) die "Unknown install option: $1" ;;
        esac
    done

    if ((do_client == 0 && do_server == 0)); then
        _install_usage >&2
        return 2
    fi

    require_root
    if ((do_client == 1)); then
        _install_client "${with_netns}"
    fi
    if ((do_server == 1)); then
        _install_server
    fi
}

main "$@"
