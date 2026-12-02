#!/usr/bin/env bash
set -euo pipefail

# Defaults (opt-in via flags for heavier/persistent host changes)
WITH_OPTIONAL_DEBUG=0
WITH_LOOPBACK=0
WITH_UBUNTU_TWEAKS=0
WITH_NAMESPACES=0
WITH_SSH_PIDS=0
WITH_XDP_CAP=0
WITH_XDP_NET_CONF=0
WITH_TCPDUMP_CAP=0
WITH_CONFIGURE=0
REQUIREMENTS_FILE="requirements.txt"
XDP_WRAPPER_DIR="."

usage() {
  cat <<'EOF'
Usage: ./bootstrap.sh [options]

Core actions (run by default):
  - Install apt packages (python3, dnspython, psutil, bind9/utils, gnutls-bin,
    ldnsutils, lsof, gawk, binutils/objdump, softhsm2)
  - Install Python packages from requirements.txt (if present)

Optional flags:
  --with-debug          Also install valgrind and gdb
  --with-loopback       Add 127.0.1.1..64 and ::1:1..64 to lo
  --with-ubuntu-tweaks  Disable AppArmor for named and allow ptrace (persistent sysctl)
  --with-namespaces     Allow unprivileged user namespaces
  --with-ssh-pids       Raise ssh.service pids.max to 1000000 (runtime cgroup)
  --with-xdp            Prepare for XDP testing
  --with-xdp-setcap     Create ./xdp_setpriv and set XDP/BPF/ptrace capabilities
  --with-xdp-net-conf   Set net.ipv4.conf.lo.accept_local=1 on host (for XDP without --namespaces)
  --with-tcpdump-cap    Grant CAP_NET_RAW+ep to tcpdump (if installed)
  --with-configure      Run ./configure step
  --requirements PATH   Path to requirements.txt (default: ./requirements.txt)
  --xdp-dir DIR         Directory for xdp_setpriv wrapper (default: .)
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-debug)         WITH_OPTIONAL_DEBUG=1 ;;
    --with-loopback)      WITH_LOOPBACK=1 ;;
    --with-ubuntu-tweaks) WITH_UBUNTU_TWEAKS=1 ;;
    --with-namespaces)    WITH_NAMESPACES=1 ;;
    --with-ssh-pids)      WITH_SSH_PIDS=1 ;;
    --with-xdp)           WITH_XDP_CAP=1;WITH_XDP_NET_CONF=1 ;;
    --with-xdp-setcap)    WITH_XDP_CAP=1 ;;
    --with-xdp-net-conf)  WITH_XDP_NET_CONF=1 ;;
    --with-tcpdump-cap)   WITH_TCPDUMP_CAP=1 ;;
    --with-configure)     WITH_CONFIGURE=1 ;;
    --requirements)       REQUIREMENTS_FILE="$2"; shift ;;
    --xdp-dir)            XDP_WRAPPER_DIR="$2"; shift ;;
    -h|--help)            usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
  shift
done

log() { printf '\n==> %s\n' "$*"; }

require_sudo() {
  if [[ $EUID -ne 0 ]]; then
    sudo -v
  fi
}

install_system_packages() {
  log "Installing system packages via apt"
  require_sudo

  local pkgs=(
    python3
    python3-pip
    python3-dnspython
    python3-psutil
    bind9
    bind9-utils
    gnutls-bin
    ldnsutils
    lsof
    gawk
    binutils
    softhsm2
  )

  if [[ $WITH_OPTIONAL_DEBUG -eq 1 ]]; then
    pkgs+=(valgrind gdb)
  fi

  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
}

install_python_requirements() {
  if [[ -f "$REQUIREMENTS_FILE" ]]; then
    log "Installing Python dependencies from $REQUIREMENTS_FILE"
    python3 -m pip install -r "$REQUIREMENTS_FILE"
  else
    log "Skipping pip install ($REQUIREMENTS_FILE not found in current directory)"
  fi
}

run_configure() {
  [[ $WITH_CONFIGURE -eq 1 ]] || return 0

  if [[ ! -x "../configure" ]]; then
    echo "Error: ../configure not found or not executable" >&2
    exit 1
  fi

  log "Running configure"
  cd .. >/dev/null
  autoreconf -fi
  ./configure \
    --with-gc-interval=30 \
    --with-module-dnstap=yes \
    --enable-quic \
    --enable-redis
  make -j
  cd - >/dev/null
}

configure_loopback() {
  [[ $WITH_LOOPBACK -eq 1 ]] || return 0
  log "Configuring loopback IPv4 and IPv6 addresses"
  require_sudo

  for i in $(seq 1 64); do
    if ! ip -4 addr show dev lo | grep -qE "(^|[[:space:]])127\.0\.1\.${i}/32([[:space:]]|$)"; then
      sudo ip address add "127.0.1.${i}/32" dev lo
    fi

    if ! ip -6 addr show dev lo | grep -qE "(^|[[:space:]])(0:){0,6}:1:${i}/128([[:space:]]|$)"; then
      sudo ip address add "::1:${i}/128" dev lo
    fi
  done
}

apply_ubuntu_tweaks() {
  [[ $WITH_UBUNTU_TWEAKS -eq 1 ]] || return 0
  log "Applying Ubuntu AppArmor, ptrace, and user namespace settings"
  require_sudo

  if [[ -e /etc/apparmor.d/usr.sbin.named ]]; then
    sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.named || true
    mkdir -p /etc/apparmor.d/disable
    sudo ln -s /etc/apparmor.d/usr.sbin.named /etc/apparmor.d/disable/
    if [[ -x /etc/init.d/apparmor ]]; then
      sudo /etc/init.d/apparmor restart || true
    elif command -v systemctl >/dev/null 2>&1; then
      sudo systemctl restart apparmor || true
    fi
  fi

  echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope
  sudo sysctl -w kernel.yama.ptrace_scope=0
}

apply_namespaces() {
  [[ $WITH_NAMESPACES -eq 1 ]] || return 0
  log "Allowing unprivileged user namespaces"
  require_sudo

  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
}

apply_ssh_pids() {
  [[ $WITH_SSH_PIDS -eq 1 ]] || return 0
  log "Increasing ssh.service cgroup pids.max to 1000000"
  require_sudo

  local target="/sys/fs/cgroup/system.slice/ssh.service/pids.max"
  if [[ -w "$target" ]] || sudo test -e "$target"; then
    echo 1000000 | sudo tee "$target" >/dev/null
  else
    echo "Warning: $target not found; skipping ssh pids.max tweak" >&2
  fi
}

configure_xdp_and_tcpdump() {
  if [[ $WITH_XDP_CAP -eq 1 ]]; then
    log "Creating XDP capability wrapper in $XDP_WRAPPER_DIR"
    require_sudo
    mkdir -p "$XDP_WRAPPER_DIR"
    local wrapper="${XDP_WRAPPER_DIR%/}/xdp_setpriv"
    cp "$(readlink -f "$(command -v setpriv)")" "$wrapper"
    sudo setcap "cap_setpcap,cap_sys_admin,cap_net_admin,cap_net_raw,cap_bpf,cap_sys_resource,cap_ipc_lock,cap_sys_ptrace,cap_dac_override+eip" "$wrapper"
    echo "${wrapper} created with XDP/BPF capabilities"
  fi

  if [[ $WITH_XDP_NET_CONF -eq 1 ]]; then
    require_sudo

    log "Setting net.ipv4.conf.lo.accept_local=1"
    sudo sysctl -w net.ipv4.conf.lo.accept_local=1

    log "Setting net.ipv4.conf.lo.route_localnet=1"
    sudo sysctl -w net.ipv4.conf.lo.route_localnet=1
  fi

  if [[ $WITH_TCPDUMP_CAP -eq 1 ]]; then
    log "Setting CAP_NET_RAW+ep on tcpdump"
    require_sudo
    if command -v tcpdump >/dev/null 2>&1; then
      sudo setcap "CAP_NET_RAW+ep" "$(command -v tcpdump)"
    else
      echo "Warning: tcpdump not installed; skipping setcap" >&2
    fi
  fi
}

verify_setup() {
  log "Verifying installed tools"
  local cmds=(
    python3
    named
    dnssec-signzone
    dnssec-keygen
    dnssec-verify
    certtool
    lsof
    gawk
    objdump
    softhsm2-util
  )
  [[ $WITH_OPTIONAL_DEBUG -eq 1 ]] && cmds+=(valgrind gdb)

  for cmd in "${cmds[@]}"; do
    if command -v "$cmd" >/dev/null 2>&1; then
      printf '  [ok] %s -> %s\n' "$cmd" "$(command -v "$cmd")"
    else
      printf '  [missing] %s\n' "$cmd"
    fi
  done
}

install_system_packages
install_python_requirements

run_configure

configure_loopback
apply_ubuntu_tweaks
apply_namespaces
apply_ssh_pids
configure_xdp_and_tcpdump
verify_setup

log "Bootstrap complete"