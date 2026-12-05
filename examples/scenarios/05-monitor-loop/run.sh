#!/usr/bin/env bash
#
# Scenario 05 — a persistent background monitor.
#
# Inject a payload that starts a sampler thread which keeps running in the target after we have
# detached. The proof is not a single constructor line but that the heartbeat log KEEPS GROWING
# once the tracer is gone — i.e. the payload truly lives on inside the target.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: may re-exec this script with ptrace capability.
gp_ensure_privilege "$@"

BUILD="${HERE}/.build"
LIB="${BUILD}/monitor.so"
TARGET="${BUILD}/worker"
LOG="${BUILD}/monitor.log"

gp_build_cli

mkdir -p "${BUILD}"
gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -pthread -o "${LIB}" "${HERE}/monitor.c"
LIB="$(gp_abs "${LIB}")"

gp_log "building target ${TARGET}"
gcc -O2 -o "${TARGET}" "${HERE}/worker.c"

rm -f "${LOG}"
: >"${LOG}"

# A fast tick (100ms) keeps the scenario quick while still being a real periodic sampler.
export GOPTRACE_MONITOR_LOG="${LOG}"
export GOPTRACE_MONITOR_TICK_MS=100

gp_log "starting target"
gp_start_target "${TARGET}"

gp_log "injecting into pid ${GP_TARGET_PID}"
"${GP_BIN}" --pid "${GP_TARGET_PID}" --so "${LIB}" --verbose --timeout 5s

# The sampler must reach at least its third tick (constructor ran and the thread is looping).
if ! gp_wait_contains "${LOG}" "tick=3" 50; then
	gp_die "monitor thread did not reach tick=3 in ${LOG}"
fi

# The tracer has already detached. Count lines, wait, count again: growth proves the payload's
# thread is still alive inside a target we no longer control.
before="$(grep -cF '[monitor]' "${LOG}")"
sleep 0.5
after="$(grep -cF '[monitor]' "${LOG}")"

if [ "${after}" -le "${before}" ]; then
	gp_die "heartbeat stopped after detach (${before} -> ${after} lines); monitor did not persist"
fi

tracer="$(awk '/^TracerPid:/{print $2}' "/proc/${GP_TARGET_PID}/status")"
if [ "${tracer}" != "0" ]; then
	gp_die "target still traced after detach (TracerPid=${tracer})"
fi

gp_log "monitor log (first 5 lines):"
head -5 "${LOG}" | sed 's/^/    /' >&2
gp_log "heartbeats grew ${before} -> ${after} after detach; target untraced"

gp_pass "monitor.so keeps sampling pid ${GP_TARGET_PID} after detach (${after} heartbeats)"
