#!/usr/bin/env bash

# If sourced, don't expand aliases of the calling shell in the functions below.
setup_aliases="$(shopt -p expand_aliases)"
shopt -u expand_aliases

setup_usage() {
  echo "Usage: source ${BASH_SOURCE[0]} [--asan] [--libknot <path>]" >&2
  echo "       ${BASH_SOURCE[0]}" >&2
  echo >&2
  echo "Prepare the host for running tests-extra with namespaces and XDP." >&2
  echo "Settings are not persistent, re-run after reboot." >&2
  echo >&2
  echo "  --asan            set the environment for ASAN/UBSAN builds (needs source)" >&2
  echo "  --libknot <path>  use libknot.so from <path> in the test framework" >&2
  echo "                    (KNOT_TEST_LIBKNOT, needs source)" >&2
}

setup_log() { printf '%s\n' "$*"; }
setup_err() { printf 'error: %s\n' "$*" >&2; rc=1; }

# Run a command with sudo. Ask for the password only once, and if it's not
# given (Ctrl+C or wrong password), continue without sudo: the command fails.
# The state is kept in sudo_state, a local variable of setup_main.
setup_sudo() {
  if [[ -z $sudo_state ]]; then
    if command sudo -n true 2>/dev/null; then
      sudo_state=ok
    else
      local int_trap
      int_trap="$(trap -p INT)"
      trap ':' INT
      if command sudo -v; then
        sudo_state=ok
      else
        sudo_state=no
      fi
      if [[ -n $int_trap ]]; then eval "$int_trap"; else trap - INT; fi
    fi
  fi
  # 'command' skips a possible shell function named sudo.
  [[ $sudo_state == ok ]] && command sudo "$@"
}

setup_system() {
  local -r PIDS_LIMIT=2000000
  local rc=0

  # Loaded profiles are listed (without root) as policy/profiles/<name>.<n>/name.
  if grep -qsx named /sys/kernel/security/apparmor/policy/profiles/*/name; then
    setup_log "Unloading AppArmor profile for named"
    setup_sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.named ||
      setup_err "failed to unload AppArmor profile for named"
  fi

  local ptrace_scope=/proc/sys/kernel/yama/ptrace_scope
  if [[ -e $ptrace_scope && $(<"$ptrace_scope") != 0 ]]; then
    setup_log "Allowing ptrace"
    setup_sudo tee "$ptrace_scope" <<< 0 >/dev/null || setup_err "failed to set $ptrace_scope"
  fi

  local userns
  userns="$(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null)"
  if [[ -n $userns && $userns != 0 ]]; then
    setup_log "Allowing unprivileged user namespaces"
    setup_sudo sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0 ||
      setup_err "failed to allow unprivileged user namespaces"
  fi

  # Raise only, never lower a higher limit or 'max' (unlimited).
  local pids_max=/sys/fs/cgroup/system.slice/ssh.service/pids.max cur
  [[ -e $pids_max ]] && cur="$(<"$pids_max")"
  if [[ $cur =~ ^[0-9]+$ ]] && (( cur < PIDS_LIMIT )); then
    setup_log "Raising ssh.service pids.max"
    setup_sudo tee "$pids_max" <<< "$PIDS_LIMIT" >/dev/null || setup_err "failed to set $pids_max"
  fi

  return $rc
}

setup_xdp_setpriv() {
  local -r XDP_KNOTD_CAPS="cap_sys_admin,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_sys_ptrace"
  local -r XDP_OTHER_CAPS="cap_setpcap,cap_bpf,cap_sys_resource,cap_dac_override"
  local rc=0 xdp_setpriv="$1" setpriv

  if [[ -e $xdp_setpriv ]]; then
    setup_log "Using existing $xdp_setpriv"
    return 0
  fi

  setup_log "Creating $xdp_setpriv with XDP capabilities"
  setpriv="$(command -v setpriv)" || { setup_err "setpriv not found"; return 1; }
  cp "$(readlink -f "$setpriv")" "$xdp_setpriv" || { setup_err "failed to create $xdp_setpriv"; return 1; }
  setup_sudo setcap "$XDP_KNOTD_CAPS,$XDP_OTHER_CAPS+eip" "$xdp_setpriv" ||
    { setup_err "failed to set capabilities on $xdp_setpriv"; rm -f "$xdp_setpriv"; return 1; }
}

setup_asan() {
  setup_log "Setting environment for ASAN/UBSAN"
  export KNOT_TEST_VALGRIND=""
  export UBSAN_OPTIONS=halt_on_error=1
}

setup_libknot() {
  local libknot="$1"

  # Absolute path, the tests don't run from the current directory.
  [[ $libknot == /* ]] || libknot="$PWD/$libknot"
  if [[ ! -f $libknot ]]; then
    setup_err "$1 not found"
    return 1
  fi

  setup_log "Using libknot $libknot"
  export KNOT_TEST_LIBKNOT="$libknot"
}

setup_main() {
  local rc=0 script_dir asan=0 libknot="" sudo_state=""
  # Use only system binaries, especially with sudo, not the ones from the user's
  # PATH. Local, so the PATH of the calling shell is kept if sourced.
  local PATH=/usr/sbin:/usr/bin:/sbin:/bin

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)   setup_usage; return 0 ;;
      --asan)      asan=1 ;;
      --libknot)   libknot="$2"; shift
                   [[ -n $libknot ]] || { setup_usage; return 1; } ;;
      --libknot=*) libknot="${1#--libknot=}"
                   [[ -n $libknot ]] || { setup_usage; return 1; } ;;
      *)           setup_usage; return 1 ;;
    esac
    shift
  done

  # Exported variables would be lost with the child shell.
  if [[ ( $asan == 1 || -n $libknot ) && "${BASH_SOURCE[0]}" == "$0" ]]; then
    setup_err "--asan and --libknot set environment variables, source the script instead"
    setup_usage
    return 1
  fi

  script_dir="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

  setup_system || rc=1
  setup_xdp_setpriv "$script_dir/xdp_setpriv" || rc=1
  if (( asan )); then
    setup_asan || rc=1
  fi
  if [[ -n $libknot ]]; then
    setup_libknot "$libknot" || rc=1
  fi

  return $rc
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  setup_main "$@"
  setup_rc=$?
  eval "$setup_aliases"
  # Don't leave the script's functions and variables in the sourcing shell.
  eval "unset -f setup_usage setup_log setup_err setup_sudo setup_system setup_xdp_setpriv setup_asan setup_libknot setup_main
        unset setup_aliases setup_rc; return $setup_rc"
else
  setup_main "$@"
  exit $?
fi
