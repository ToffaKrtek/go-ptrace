#!/usr/bin/env bash
#
# Scenario 04 — diagnostics and refusals.
#
# Everything here runs WITHOUT ptrace capability: --dry-run only reads /proc, and every
# rejection is caught during argument parsing or the read-only precheck, before we ever seize.
# That makes this the scenario to run first on a locked-down machine — it needs no root, no
# user namespace, and no live injection target.
set -euo pipefail

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../_lib.sh
source "${HERE}/../_lib.sh"

gp_build_cli

# A real .so to point the checks at (any shared object works; use the one we just built).
LIB="$(gp_abs "${GP_BIN}")"
# A pid that certainly exists and is dynamically linked to glibc: this very shell.
SELF_PID="$$"

# expect_ok CONTAINS CMD...  — command must exit 0 and its combined output must contain CONTAINS.
expect_ok() {
	local desc="$1" needle="$2"
	shift 2
	local out
	if ! out="$("$@" 2>&1)"; then
		gp_die "[${desc}] expected success, got exit!=0:\n${out}"
	fi
	grep -qF -- "${needle}" <<<"${out}" || gp_die "[${desc}] output missing '${needle}':\n${out}"
	gp_log "ok: ${desc}"
}

# expect_fail CONTAINS CMD...  — command must exit non-zero and print CONTAINS.
expect_fail() {
	local desc="$1" needle="$2"
	shift 2
	local out rc=0
	out="$("$@" 2>&1)" || rc=$?
	[ "${rc}" -ne 0 ] || gp_die "[${desc}] expected failure but exit was 0:\n${out}"
	grep -qF -- "${needle}" <<<"${out}" || gp_die "[${desc}] output missing '${needle}':\n${out}"
	gp_log "ok: ${desc}"
}

gp_log "1) --dry-run against a live pid (read-only, no ptrace)"
expect_ok "dry-run plans the injection" "no ptrace calls made" \
	"${GP_BIN}" --pid "${SELF_PID}" --so "${LIB}" --dry-run

gp_log "2) relative --so is rejected (it is resolved in the target's namespace)"
expect_fail "relative path rejected" "library path must be absolute" \
	"${GP_BIN}" --pid "${SELF_PID}" --so relative/path.so

gp_log "3) missing required flags"
expect_fail "--so required" "--so is required" "${GP_BIN}" --pid "${SELF_PID}"
expect_fail "--pid required" "--pid is required" "${GP_BIN}" --so "${LIB}"

gp_log "4) unknown flag"
expect_fail "unknown flag rejected" "unknown flag: --nope" \
	"${GP_BIN}" --pid "${SELF_PID}" --so "${LIB}" --nope

gp_log "5) target does not exist (dry-run reads /proc/<pid>/maps)"
expect_fail "dead pid, dry-run" "cannot resolve dlopen in pid" \
	"${GP_BIN}" --pid 2147483646 --so "${LIB}" --dry-run

gp_log "6) target does not exist (real run hits the precheck before any seize)"
expect_fail "dead pid, precheck" "does not exist" \
	"${GP_BIN}" --pid 2147483646 --so "${LIB}"

gp_log "7) library path longer than one page is rejected"
LONGPATH="/tmp/$(printf 'a%.0s' {1..5000}).so"
expect_fail "over-long path" "library path too long" \
	"${GP_BIN}" --pid "${SELF_PID}" --so "${LONGPATH}"

gp_pass "dry-run planned an injection and all 7 refusal paths reported the expected diagnosis"
