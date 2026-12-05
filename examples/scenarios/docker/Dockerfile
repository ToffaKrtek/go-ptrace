# Dockerfile — одноразовый образ, в котором прогоняются ptrace-сценарии go-ptrace.
#
# glibc here is not a preference but a hard requirement: go-ptrace locates dlopen inside the
# target's libc by parsing /proc/<pid>/maps and only understands glibc's layout. A musl base
# (Alpine) cannot work — the injector would fail to resolve dlopen.
FROM --platform=linux/amd64 debian:bookworm-slim

# gcc + libc6-dev  — build the scenario's C target and payload
# python3          — the "service that must not be stopped" target and its load generator
# mawk             /proc parsing helpers used by the checks (slim ships no awk)
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		gcc \
		libc6-dev \
		python3 \
		mawk \
	&& rm -rf /var/lib/apt/lists/*

# Nothing is configured here for ptrace itself: the capability and the seccomp filter are
# granted at `docker run` time (--cap-add=SYS_PTRACE --security-opt seccomp=unconfined), which
# keeps the image usable for non-privileged scenarios too.
CMD ["bash"]
