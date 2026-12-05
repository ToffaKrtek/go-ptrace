#!/usr/bin/env bash
#
# Scenario 01 — basic injection.
#
# Build the watcher payload, start a long-lived dynamic target, inject watcher.so into it and
# confirm the constructor logged "loaded" from inside the target.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

# Must be first: may re-exec this script with ptrace capability.
gp_ensure_privilege "$@"

BUILD="${HERE}/.build"
LIB="${BUILD}/watcher.so"
LOG="${BUILD}/watch.log"

gp_build_cli

mkdir -p "${BUILD}"
gp_log "building payload ${LIB}"
gcc -shared -fPIC -O2 -o "${LIB}" "${HERE}/watcher.c"
LIB="$(gp_abs "${LIB}")"

rm -f "${LOG}"
: >"${LOG}"

# The payload reads its log path from the target's environment, so the target must be started
# with GOPTRACE_WATCH_LOG already set — an injected library has no other way to be configured.
gp_log "starting target (sleep 3600) with GOPTRACE_WATCH_LOG=${LOG}"
export GOPTRACE_WATCH_LOG="${LOG}"
gp_start_target sleep 3600

gp_log "injecting into pid ${GP_TARGET_PID}"
"${GP_BIN}" --pid "${GP_TARGET_PID}" --so "${LIB}" --verbose --timeout 5s

if ! gp_wait_contains "${LOG}" "loaded" 30; then
	gp_die "constructor did not log to ${LOG}; expected 'loaded'"
fi

gp_log "target log:"
sed 's/^/    /' "${LOG}" >&2

gp_pass "watcher.so loaded into pid ${GP_TARGET_PID}; constructor logged 'loaded'"
