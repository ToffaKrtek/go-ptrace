# shellcheck shell=bash
#
# _lib.sh — shared helpers for the scenario run.sh scripts.
#
# Sourcing this file does nothing on its own; the run.sh scripts call the gp_* functions.
# It is deliberately POSIX-leaning bash and uses no project-specific assumptions beyond the
# repo layout, so a scenario can be run directly with `bash run.sh` from anywhere.
#
# Not a scenario itself: the leading underscore keeps it out of the numbered scenario list.

# Where this helper lives, and the repo root two levels up.
GP_SCENARIOS_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
GP_REPO_ROOT="$(cd -- "${GP_SCENARIOS_DIR}/../.." && pwd)"

# Inside the scenario container the repo is bind-mounted read-only at /src, so every path we
# hand to the injector has to be expressed against that mount instead of the host checkout.
# GP_CONTAINER_SRC is where the checkout is bind-mounted inside the container. It is
# overridable so the body of a container scenario can also be exercised outside Docker (inside
# a privileged sandbox), which is handy when the docker daemon itself is not reachable.
GP_IN_DOCKER="${GP_IN_DOCKER:-0}"
GP_CONTAINER_SRC="${GP_CONTAINER_SRC:-/src}"
if [ "${GP_IN_DOCKER}" = "1" ]; then
	GP_REPO_ROOT="${GP_CONTAINER_SRC}"
fi
GP_BIN="${GP_REPO_ROOT}/bin/go-ptrace"

# Tag of the scenario image. Bump it whenever Dockerfile changes in a way that matters.
GP_DOCKER_IMAGE="${GP_DOCKER_IMAGE:-go-ptrace-scenario:1}"

# gp_log prints a prefixed progress line to stderr, keeping stdout for the demo output.
gp_log() {
	printf '[go-ptrace] %s\n' "$*" >&2
}

# gp_die prints an error to stderr and exits non-zero.
gp_die() {
	printf '[go-ptrace] ERROR: %s\n' "$*" >&2
	exit 1
}

# gp_abs resolves a path to an absolute form (the injector requires absolute .so paths).
gp_abs() {
	readlink -f -- "$1"
}

# gp_build_cli compiles ./bin/go-ptrace once, quietly.
#
# Inside the container the checkout is mounted read-only, so the binary must already have been
# built on the host by the wrapper that started the container; there we only assert it is there.
gp_build_cli() {
	if [ "${GP_IN_DOCKER}" = "1" ]; then
		[ -x "${GP_BIN}" ] || gp_die "${GP_BIN} not found in the container: build it on the host with 'make build'"
		return 0
	fi
	gp_log "building ${GP_BIN}"
	make -C "${GP_REPO_ROOT}" build >/dev/null
	[ -x "${GP_BIN}" ] || gp_die "cli did not build: ${GP_BIN} missing"
}

# gp_docker_image makes sure the scenario image exists and prints its tag. The first call
# builds it, which needs network access to pull the base image and the apt packages.
gp_docker_image() {
	if ! docker image inspect "${GP_DOCKER_IMAGE}" >/dev/null 2>&1; then
		gp_log "building scenario image ${GP_DOCKER_IMAGE} (first run pulls the base image)"
		docker build -t "${GP_DOCKER_IMAGE}" \
			-f "${GP_SCENARIOS_DIR}/docker/Dockerfile" \
			"${GP_SCENARIOS_DIR}/docker" >/dev/null || gp_die "docker build of ${GP_DOCKER_IMAGE} failed"
	fi
	printf '%s' "${GP_DOCKER_IMAGE}"
}

# gp_ensure_docker re-executes the calling run.sh inside the scenario container.
#
# Why: the client-facing scenarios need a realistic, stop-forbidden service (an HTTP server
# under live traffic) plus ptrace rights. Doing that reproducibly means an image with a known
# glibc, gcc and python3, and a container granted CAP_SYS_PTRACE — the same environment every
# user gets regardless of their host's distro, yama setting or sudo policy.
#
# The container is started with:
#   --cap-add=SYS_PTRACE                 lets the injector seize a sibling process
#   --security-opt seccomp=unconfined    the default profile filters parts of ptrace(2)
#   -v <repo>:/src:ro                    the checkout, read-only: the run cannot write into it
#
# Call it as the FIRST statement of run.sh. Inside the container GP_IN_DOCKER=1 makes it a
# no-op, so the same script carries both the wrapper and the actual checks.
gp_ensure_docker() {
	if [ "${GP_IN_DOCKER}" = "1" ]; then
		return 0
	fi

	command -v docker >/dev/null 2>&1 ||
		gp_die "this scenario is verified in Docker, but docker is not installed"
	docker info >/dev/null 2>&1 ||
		gp_die "cannot reach the docker daemon (unix:///var/run/docker.sock): add your user to the 'docker' group (and re-login), or run 'sudo -E bash run.sh'"

	# The CLI is built on the host: the container mounts the checkout read-only and is kept free
	# of a Go toolchain. bin/go-ptrace is a CGO-free static binary, so it runs in any image.
	gp_build_cli

	local self rel
	self="$(readlink -f -- "${BASH_SOURCE[1]}")"
	rel="${self#"${GP_REPO_ROOT}/"}"

	local image
	image="$(gp_docker_image)"

	gp_log "running ${rel} in container ${image}"
	GP_IN_DOCKER=1 exec docker run --rm -i \
		--platform=linux/amd64 \
		--cap-add=SYS_PTRACE \
		--security-opt seccomp=unconfined \
		-v "${GP_REPO_ROOT}:${GP_CONTAINER_SRC}:ro" \
		-w "${GP_CONTAINER_SRC}" \
		-e GP_IN_DOCKER=1 \
		"${image}" bash "${GP_CONTAINER_SRC}/${rel}" "$@"
}

# gp_ensure_privilege re-executes the calling run.sh with ptrace capability.
#
# Why this exists: with kernel.yama.ptrace_scope=1 the kernel only lets a process trace its
# own descendant. go-ptrace is launched as a sibling of the target, so a real injection needs
# CAP_SYS_PTRACE. We obtain it without touching the host in this order:
#   1. already root, or ptrace_scope=0            -> nothing to do
#   2. unshare -Ur (unprivileged user namespace)  -> uid 0 with CAP_SYS_PTRACE over our own
#      processes, fully reproducible and reversible, no sudo, no sysctl change
#   3. sudo                                       -> last resort if user namespaces are off
#
# It re-execs the script that called it (BASH_SOURCE[1]) so the second pass runs the real
# body. Call it as the FIRST statement of run.sh, before building or launching anything.
gp_ensure_privilege() {
	local scope self
	scope="$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)"
	if [ "${EUID}" -eq 0 ] || [ "${scope}" = "0" ] || [ "${GP_PRIV:-}" = "1" ]; then
		return 0
	fi

	self="$(readlink -f -- "${BASH_SOURCE[1]}")"

	if command -v unshare >/dev/null 2>&1 && unshare -Ur true 2>/dev/null; then
		gp_log "ptrace_scope=${scope}: re-running inside an unprivileged user namespace (unshare -Ur)"
		GP_PRIV=1 exec unshare -Ur bash "${self}" "$@"
	fi

	if command -v sudo >/dev/null 2>&1; then
		gp_log "ptrace_scope=${scope}: user namespaces unavailable, re-running under sudo"
		GP_PRIV=1 exec sudo -E bash "${self}" "$@"
	fi

	gp_die "cannot obtain ptrace privileges: run as root, set kernel.yama.ptrace_scope=0, or install unshare/sudo"
}

# gp_wait_contains FILE NEEDLE [TRIES] polls FILE until NEEDLE appears (fixed-string grep).
# Default 30 tries at 100ms = 3s. Returns 0 on match, 1 on timeout.
gp_wait_contains() {
	local file="$1" needle="$2" tries="${3:-30}" i
	for ((i = 0; i < tries; i++)); do
		if grep -qF -- "${needle}" "${file}" 2>/dev/null; then
			return 0
		fi
		sleep 0.1
	done
	return 1
}

# gp_tracer_pid PID prints TracerPid from /proc/PID/status (0 when nobody traces it).
gp_tracer_pid() {
	awk '/^TracerPid:/{print $2; exit}' "/proc/${1}/status" 2>/dev/null
}

# gp_target_state PID prints the single-letter process state from /proc/PID/status (S/R/T/...).
gp_target_state() {
	local pid="$1" state
	state="$(awk '/^State:/{print $2; exit}' "/proc/${pid}/status" 2>/dev/null)"
	printf '%s' "${state:-?}"
}

# gp_wait_state PID WANT [TRIES] polls the process state until it starts with WANT.
gp_wait_state() {
	local pid="$1" want="$2" tries="${3:-30}" i
	for ((i = 0; i < tries; i++)); do
		case "$(gp_target_state "${pid}")" in
		"${want}"*) return 0 ;;
		esac
		sleep 0.1
	done
	return 1
}

# gp_wait_dead PID [TRIES] waits until PID is gone or a zombie (i.e. it has terminated). A dead
# child stays visible in /proc until its parent reaps it, so "kill -0" alone cannot tell.
gp_wait_dead() {
	local pid="$1" tries="${2:-30}" i state
	for ((i = 0; i < tries; i++)); do
		if [ ! -d "/proc/${pid}" ]; then
			return 0
		fi
		state="$(gp_target_state "${pid}")"
		[ "${state}" = "Z" ] && return 0
		sleep 0.1
	done
	return 1
}

# gp_http_ok URL — one GET request; success means HTTP 200 with a readable body.
gp_http_ok() {
	python3 -c 'import sys,urllib.request; urllib.request.urlopen(sys.argv[1], timeout=1).read()' "$1" 2>/dev/null
}

# gp_wait_url URL [TRIES] polls a URL until it answers, so a scenario never injects into a
# service that is still starting up. Default 50 tries at 100ms = 5s.
gp_wait_url() {
	local url="$1" tries="${2:-50}" i
	for ((i = 0; i < tries; i++)); do
		if gp_http_ok "${url}"; then
			return 0
		fi
		sleep 0.1
	done
	return 1
}

# gp_start_target CMD... launches a target in the background, records its pid in GP_TARGET_PID
# and installs an EXIT trap that kills it. The trap is registered here (after
# gp_ensure_privilege re-exec'd us) so cleanup always lives in the privileged pass.
GP_TARGET_PID=""
gp_start_target() {
	"$@" &
	GP_TARGET_PID=$!
	trap gp_cleanup_target EXIT INT TERM
	sleep 0.3
}

gp_cleanup_target() {
	if [ -n "${GP_TARGET_PID}" ] && kill -0 "${GP_TARGET_PID}" 2>/dev/null; then
		kill "${GP_TARGET_PID}" 2>/dev/null || true
		wait "${GP_TARGET_PID}" 2>/dev/null || true
	fi
}

# gp_pass prints the canonical success line.
gp_pass() {
	printf '\nPASS: %s\n' "$*"
}
