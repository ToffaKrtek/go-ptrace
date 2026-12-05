/*
 * watcher.c — the library injected in scenario 01.
 *
 * The smallest useful payload: it reports that it landed inside the target and records
 * which process it now lives in. Everything a real payload does goes through the same
 * two entry points, so this file doubles as the template for the other scenarios.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -o bin/watcher.so watcher.c
 *
 * Configuration is read from the target's environment, because the injected library has
 * no argv of its own and no other channel to the outside:
 *   GOPTRACE_WATCH_LOG   where to write (default /tmp/go-ptrace-watch.log)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#define WATCH_LOG_ENV "GOPTRACE_WATCH_LOG"
#define WATCH_LOG_DEFAULT "/tmp/go-ptrace-watch.log"

/* One line per event. O_APPEND plus a single fputs keeps concurrent writers from
 * interleaving half-written lines. */
static void watch_log(const char *event)
{
	const char *path = getenv(WATCH_LOG_ENV);
	if (path == NULL || path[0] == '\0') {
		path = WATCH_LOG_DEFAULT;
	}

	FILE *fp = fopen(path, "a");
	if (fp == NULL) {
		/* A constructor must not fail the injection: if the log is not writable the
		 * library still loads, it just stays quiet. */
		return;
	}

	fprintf(fp, "[watcher] pid=%d tid=%ld %s\n", (int)getpid(),
		(long)syscall(SYS_gettid), event);
	fclose(fp);
}

__attribute__((constructor))
static void watcher_init(void)
{
	watch_log("loaded");
}

__attribute__((destructor))
static void watcher_fini(void)
{
	watch_log("unloaded");
}
