#!/usr/bin/env bash
#
# Scenario 03 — injecting into a target that is already job-control stopped (SIGSTOP).
#
# This exercises T41: the injector must lift an external stop with SIGCONT so the shellcode can
# run, perform the injection, and then return the process to the stopped state it had before we
# attached. A payload that never ran, or a target left running (its operator stopped it on
# purpose), would both be bugs.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: may re-exec this script with ptrace capability.
gp_ensure_privilege "$@"

BUILD="${HERE}/.build"
LIB="${BUILD}/marker.so"
TARGET="${BUILD}/idle"
LOG="${BUILD}/marker.log"

gp_build_cli

mkdir -p "${BUILD}"
gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -o "${LIB}" "${HERE}/marker.c"
LIB="$(gp_abs "${LIB}")"

gp_log "building target ${TARGET}"
gcc -O2 -o "${TARGET}" "${HERE}/idle.c"

rm -f "${LOG}"
: >"${LOG}"
export GOPTRACE_MARKER_LOG="${LOG}"

gp_log "starting target"
gp_start_target "${TARGET}"

# Custom cleanup: a stopped target never handles SIGTERM, so resume it before the kill, or the
# reaping wait would hang forever.
gp_cleanup_target() {
	if [ -n "${GP_TARGET_PID}" ] && kill -0 "${GP_TARGET_PID}" 2>/dev/null; then
		kill -CONT "${GP_TARGET_PID}" 2>/dev/null || true
		kill "${GP_TARGET_PID}" 2>/dev/null || true
		wait "${GP_TARGET_PID}" 2>/dev/null || true
	fi
}

gp_log "stopping the target with SIGSTOP"
kill -STOP "${GP_TARGET_PID}"
if ! gp_wait_state "${GP_TARGET_PID}" "T" 30; then
	gp_die "target did not enter stopped state; state=$(gp_target_state "${GP_TARGET_PID}")"
fi
gp_log "target state before injection: $(gp_target_state "${GP_TARGET_PID}") (stopped)"

gp_log "injecting into stopped pid ${GP_TARGET_PID}"
"${GP_BIN}" --pid "${GP_TARGET_PID}" --so "${LIB}" --verbose --timeout 5s

if ! gp_wait_contains "${LOG}" "loaded" 30; then
	gp_die "constructor did not log to ${LOG}; expected 'loaded'"
fi

# The injector must hand the process back exactly as it found it: still stopped, no longer traced.
if ! gp_wait_state "${GP_TARGET_PID}" "T" 30; then
	gp_die "target was not restored to stopped state; state=$(gp_target_state "${GP_TARGET_PID}")"
fi
tracer="$(awk '/^TracerPid:/{print $2}' "/proc/${GP_TARGET_PID}/status")"
if [ "${tracer}" != "0" ]; then
	gp_die "target still traced after detach (TracerPid=${tracer})"
fi

gp_log "target log:"
sed 's/^/    /' "${LOG}" >&2
gp_log "target state after injection: $(gp_target_state "${GP_TARGET_PID}") (stopped, as before)"

gp_pass "marker.so injected into a SIGSTOP'ed target; constructor ran; stop restored on detach"
