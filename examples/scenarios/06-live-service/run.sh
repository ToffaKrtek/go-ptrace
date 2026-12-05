#!/usr/bin/env bash
#
# Scenario 06 — a live service that may not be stopped (client-facing scenario).
#
# The target is an HTTP server already answering requests. It cannot be restarted and cannot be
# paused: every stall is a missed answer to a real client. We add self-observation to it by
# injecting healthprobe.so, while a load generator measures the damage. The scenario passes only
# if the service answered every single request correctly across attach → dlopen → detach.
#
# Verified in Docker (see ../docker/Dockerfile and gp_ensure_docker in ../_lib.sh): the container
# carries a known glibc/gcc/python3 and is granted CAP_SYS_PTRACE, so the run does not depend on
# the host's distro, yama setting or sudo policy.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: re-executes this script inside the scenario container.
gp_ensure_docker "$@"

# --------------------------------------------------------------------- inside the container now
BUILD="${TMPDIR:-/tmp}/go-ptrace-scenario06"
LIB="${BUILD}/healthprobe.so"
LOG="${BUILD}/healthprobe.log"
CSV="${BUILD}/requests.csv"
PORT=$((20000 + RANDOM % 20000))
URL="http://127.0.0.1:${PORT}/health"

gp_build_cli

for tool in gcc python3; do
	command -v "${tool}" >/dev/null 2>&1 || gp_die "${tool} is required inside the scenario image"
done

rm -rf "${BUILD}"
mkdir -p "${BUILD}"

gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -pthread -o "${LIB}" "${HERE}/healthprobe.c"

# The payload is configured through the target's environment: an injected library has no argv and
# no channel of its own.
export GOPTRACE_API_PORT="${PORT}"
export GOPTRACE_HEALTHPROBE_LOG="${LOG}"
export GOPTRACE_HEALTHPROBE_TICK_MS=200
export GOPTRACE_LOAD_SECONDS=8
export GOPTRACE_LOAD_INTERVAL_MS=10

# Cleanup also has to stop the load generator, not just the target.
gp_cleanup_target() {
	for pid in "${GP_TARGET_PID:-}" "${LOADGEN_PID:-}"; do
		if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
			kill "${pid}" 2>/dev/null || true
			wait "${pid}" 2>/dev/null || true
		fi
	done
}
trap gp_cleanup_target EXIT INT TERM

gp_log "starting the service (python3 api.py) on port ${PORT}"
gp_start_target python3 "${HERE}/api.py"

# gp_wait_url GETs until the service answers, so we never inject into a half-started process.
if ! gp_wait_url "${URL}"; then
	gp_die "the service did not start answering on ${URL}"
fi

gp_log "starting continuous client traffic against ${URL}"
python3 "${HERE}/loadgen.py" "${URL}" "${CSV}" &
LOADGEN_PID=$!

sleep 1
BASELINE="$(grep -c ',OK,' "${CSV}" || true)"
gp_log "baseline: ${BASELINE} requests already served before the injection"

gp_log "injecting into the live service pid ${GP_TARGET_PID}"
"${GP_BIN}" --pid "${GP_TARGET_PID}" --so "${LIB}" --verbose --timeout 5s

if ! gp_wait_contains "${LOG}" "loaded" 30; then
	gp_die "payload did not log 'loaded' to ${LOG}"
fi

# The diagnostics trigger the service never had. It must answer without the service dying.
gp_log "asking the injected probe for a snapshot (SIGUSR2)"
kill -USR2 "${GP_TARGET_PID}"
if ! gp_wait_contains "${LOG}" "diag " 30; then
	gp_die "SIGUSR2 produced no 'diag' line in ${LOG}; the probe's signal handler did not run"
fi

# The sampler must outlive the tracer: count probe lines, wait, count again.
before="$(grep -cF '[healthprobe] sample' "${LOG}" || true)"
sleep 0.6
after="$(grep -cF '[healthprobe] sample' "${LOG}" || true)"
if [ "${after}" -le "${before}" ]; then
	gp_die "sampler stopped reporting after detach (${before} -> ${after} lines)"
fi

# Let the load generator finish its window, then read the verdict.
wait "${LOADGEN_PID}"
LOADGEN_PID=""

OK="$(grep -c ',OK,' "${CSV}" || true)"
ERR="$(grep -c ',ERR,' "${CSV}" || true)"
MAX_MS="$(awk -F, '$2=="OK" { if ($3+0 > m) m = $3+0 } END { printf "%.1f", m }' "${CSV}")"

if [ "${ERR}" -ne 0 ]; then
	gp_die "clients saw ${ERR} failed request(s) during injection; the service must not have stalled"
fi
if [ "${OK}" -lt 10 ]; then
	gp_die "expected a meaningful amount of served requests, got ${OK}"
fi

tracer="$(gp_tracer_pid "${GP_TARGET_PID}")"
if [ "${tracer}" != "0" ]; then
	gp_die "service still traced after detach (TracerPid=${tracer})"
fi

gp_log "probe log (loaded / diag / first samples):"
grep -E 'loaded|diag|sample' "${LOG}" | head -6 | sed 's/^/    /' >&2
gp_log "served ${OK} requests with 0 failures, worst latency ${MAX_MS} ms; sampler kept reporting"

gp_pass "healthprobe.so added live monitoring + SIGUSR2 diagnostics to a serving process: ${OK} requests, 0 failures"
