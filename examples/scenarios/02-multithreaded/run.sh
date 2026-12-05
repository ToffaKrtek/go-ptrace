#!/usr/bin/env bash
#
# Scenario 02 — injection into a multi-threaded target.
#
# Build a threaded target and a payload whose constructor counts the live LWPs, inject the
# payload, and confirm it loaded in a process that genuinely had many threads. Then check that
# no LWP was left traced or stopped after detach.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: may re-exec this script with ptrace capability.
gp_ensure_privilege "$@"

BUILD="${HERE}/.build"
LIB="${BUILD}/threadmap.so"
SERVER="${BUILD}/server"
LOG="${BUILD}/threadmap.log"
THREADS=6

gp_build_cli

mkdir -p "${BUILD}"
gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -o "${LIB}" "${HERE}/threadmap.c"
LIB="$(gp_abs "${LIB}")"

gp_log "building target ${SERVER}"
gcc -pthread -O2 -o "${SERVER}" "${HERE}/server.c"

rm -f "${LOG}"
: >"${LOG}"

# Both the payload (log path) and the target (thread count) are configured via the environment,
# which the target inherits at exec and the injected library later reads.
export GOPTRACE_THREADMAP_LOG="${LOG}"
export GOPTRACE_SERVER_THREADS="${THREADS}"

gp_log "starting target with ${THREADS} worker threads"
gp_start_target "${SERVER}"

# The process must actually be multi-threaded before we inject.
LWPS=( "$(ls "/proc/${GP_TARGET_PID}/task" 2>/dev/null)" )
LWP_COUNT="$(ls "/proc/${GP_TARGET_PID}/task" | wc -l)"
gp_log "target has ${LWP_COUNT} LWP"
if [ "${LWP_COUNT}" -lt 3 ]; then
	gp_die "expected a multi-threaded target, found ${LWP_COUNT} LWP"
fi

gp_log "injecting into pid ${GP_TARGET_PID}"
"${GP_BIN}" --pid "${GP_TARGET_PID}" --so "${LIB}" --verbose --timeout 5s

if ! gp_wait_contains "${LOG}" "loaded" 30; then
	gp_die "constructor did not log to ${LOG}; expected 'loaded'"
fi

# The constructor must have seen at least the worker threads plus the main thread.
SEEN="$(sed -n 's/.*threads=\([0-9]*\).*/\1/p' "${LOG}" | head -1)"
gp_log "target log:"
sed 's/^/    /' "${LOG}" >&2
if [ -z "${SEEN}" ] || [ "${SEEN}" -lt $((THREADS + 1)) ]; then
	gp_die "constructor saw ${SEEN:-0} threads, expected at least $((THREADS + 1))"
fi

# Detach must have left every LWP untraced and running (none stuck in group-stop).
for tid in "${LWPS[@]}"; do
	[ -d "/proc/${GP_TARGET_PID}/task/${tid}" ] || continue
	tracer="$(awk '/^TracerPid:/{print $2}' "/proc/${GP_TARGET_PID}/task/${tid}/status")"
	state="$(awk '/^State:/{print $2}' "/proc/${GP_TARGET_PID}/task/${tid}/status")"
	if [ "${tracer}" != "0" ]; then
		gp_die "tid ${tid} still traced after detach (TracerPid=${tracer})"
	fi
	if [ "${state}" = "T" ]; then
		gp_die "tid ${tid} left stopped after detach"
	fi
done

gp_pass "threadmap.so loaded into a ${LWP_COUNT}-LWP target; constructor saw ${SEEN} threads; all LWPs released"
