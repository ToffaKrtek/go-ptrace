#!/usr/bin/env bash
#
# Scenario 07 — a hotfix that a running process cannot get any other way.
#
# The target is a service that streams large responses. A client that hangs up mid-transfer makes
# its write() raise SIGPIPE, whose default action kills the process: one impatient user takes the
# service down for everybody. The fix is one signal disposition, but the service cannot be
# restarted and its binary cannot be replaced under it.
#
# The scenario first PROVES the bug is fatal (control run, no injection — the service dies), then
# injects the fix and shows the very same client behaviour only costs that one connection.
#
# Verified in Docker (../docker/Dockerfile, gp_ensure_docker in ../_lib.sh).
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: re-executes this script inside the scenario container.
gp_ensure_docker "$@"

# --------------------------------------------------------------------- inside the container now
BUILD="${TMPDIR:-/tmp}/go-ptrace-scenario07"
LIB="${BUILD}/sigpipe_fix.so"
SERVER="${BUILD}/server"
LOG="${BUILD}/sigpipe-fix.log"
PORT=$((20000 + RANDOM % 20000))
URL="http://127.0.0.1:${PORT}/health"

gp_build_cli

rm -rf "${BUILD}"
mkdir -p "${BUILD}"

gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -Wall -o "${LIB}" "${HERE}/sigpipe_fix.c"

gp_log "building target ${SERVER}"
gcc -O2 -Wall -o "${SERVER}" "${HERE}/server.c"

export GOPTRACE_SERVER_PORT="${PORT}"
export GOPTRACE_SIGPIPE_FIX_LOG="${LOG}"

start_server() {
	gp_start_target bash -c "exec '${SERVER}' >'${BUILD}/server.log' 2>&1"
	if ! gp_wait_url "${URL}" 50; then
		gp_die "the service did not start answering on ${URL}"
	fi
}

# A health sweep: how many of N requests the service answers. Used to show it is still working.
health_sweep() {
	local n="${1:-10}" ok=0 i
	for ((i = 0; i < n; i++)); do
		if gp_http_ok "${URL}"; then
			ok=$((ok + 1))
		fi
	done
	printf '%s' "${ok}"
}

# ------------------------------------------------------------------ phase 1: the bug, untreated
gp_log "=== control run: no injection, one client hangs up mid-download ==="
start_server
CONTROL_PID="${GP_TARGET_PID}"
python3 "${HERE}/abort_client.py" "${PORT}" /big

if ! gp_wait_dead "${CONTROL_PID}" 30; then
	gp_die "expected the unpatched service to be killed by SIGPIPE, but it survived (state=$(gp_target_state "${CONTROL_PID}"))"
fi
gp_log "confirmed: unpatched service pid ${CONTROL_PID} died from SIGPIPE"

# ----------------------------------------------------------------- phase 2: the same bug, fixed
gp_log "=== fixed run: inject the SIGPIPE disposition, then repeat the exact client behaviour ==="
: >"${LOG}"
start_server
SERVICE_PID="${GP_TARGET_PID}"

gp_log "injecting into the live service pid ${SERVICE_PID}"
"${GP_BIN}" --pid "${SERVICE_PID}" --so "${LIB}" --verbose --timeout 5s

if ! gp_wait_contains "${LOG}" "loaded" 30; then
	gp_die "payload did not log 'loaded' to ${LOG}"
fi

before_served="$(python3 -c "
import json,urllib.request
print(json.load(urllib.request.urlopen('${URL}', timeout=1))['served'])")"

python3 "${HERE}/abort_client.py" "${PORT}" /big

# The service must still be there, and must say why the connection was dropped.
if gp_wait_dead "${SERVICE_PID}" 10; then
	gp_die "the patched service still died from SIGPIPE"
fi
if ! gp_wait_contains "${LOG}" "suppressed" 30; then
	gp_die "no 'suppressed' line in ${LOG}; the handler never fired"
fi

OK="$(health_sweep 20)"
if [ "${OK}" -lt 20 ]; then
	gp_die "service answered only ${OK}/20 requests after the aborted download"
fi

after_served="$(python3 -c "
import json,urllib.request
print(json.load(urllib.request.urlopen('${URL}', timeout=1))['served'])")"
if [ "${after_served}" -le "${before_served}" ]; then
	gp_die "service stopped making progress (served ${before_served} -> ${after_served})"
fi

tracer="$(gp_tracer_pid "${SERVICE_PID}")"
if [ "${tracer}" != "0" ]; then
	gp_die "service still traced after detach (TracerPid=${tracer})"
fi

gp_log "payload log:"
sed 's/^/    /' "${LOG}" >&2
gp_log "server's own view:"
sed 's/^/    /' "${BUILD}/server.log" >&2
gp_log "same client behaviour: unpatched -> process dead; patched -> 1 connection lost, 20/20 served"

gp_pass "SIGPIPE hotfix injected into a live service: it survived a disconnect that killed the unpatched one (${OK}/20 requests served afterwards)"
