/*
 * marker.c — the library injected in scenario 03.
 *
 * A minimal payload: its constructor records that it ran. The point of scenario 03 is not the
 * payload but the target's state — this only has to prove the constructor executed even though
 * the target was SIGSTOP'ed when we attached.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -o bin/marker.so marker.c
 *
 * Configuration (read from the target's environment):
 *   GOPTRACE_MARKER_LOG   where to write (default /tmp/go-ptrace-marker.log)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MLOG_ENV "GOPTRACE_MARKER_LOG"
#define MLOG_DEFAULT "/tmp/go-ptrace-marker.log"

__attribute__((constructor))
static void marker_init(void)
{
	const char *path = getenv(MLOG_ENV);
	if (path == NULL || path[0] == '\0') {
		path = MLOG_DEFAULT;
	}

	FILE *fp = fopen(path, "a");
	if (fp == NULL) {
		return;
	}

	fprintf(fp, "[marker] loaded pid=%d tid=%ld\n", (int)getpid(), (long)syscall(SYS_gettid));
	fclose(fp);
}
