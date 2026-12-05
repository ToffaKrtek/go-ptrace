/*
 * threadmap.c — the library injected in scenario 02.
 *
 * Its constructor counts the target's live threads by listing /proc/self/task and records the
 * result. Because the injector stopped every LWP before running dlopen, the constructor runs
 * in a fully-formed multi-threaded process, and the count it sees proves the payload landed in
 * a threaded target rather than a lone process.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -o bin/threadmap.so threadmap.c
 *
 * Configuration (read from the target's environment):
 *   GOPTRACE_THREADMAP_LOG   where to write (default /tmp/go-ptrace-threadmap.log)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#define TLOG_ENV "GOPTRACE_THREADMAP_LOG"
#define TLOG_DEFAULT "/tmp/go-ptrace-threadmap.log"

static int count_threads(void)
{
	DIR *dir = opendir("/proc/self/task");
	if (dir == NULL) {
		return -1;
	}

	int n = 0;
	struct dirent *ent;
	while ((ent = readdir(dir)) != NULL) {
		if (ent->d_name[0] != '.') {
			n++;
		}
	}
	closedir(dir);
	return n;
}

__attribute__((constructor))
static void threadmap_init(void)
{
	const char *path = getenv(TLOG_ENV);
	if (path == NULL || path[0] == '\0') {
		path = TLOG_DEFAULT;
	}

	FILE *fp = fopen(path, "a");
	if (fp == NULL) {
		return;
	}

	/* threads=<total LWPs seen at load time>, tid=<the LWP that ran the hijacked dlopen>. */
	fprintf(fp, "[threadmap] loaded pid=%d tid=%ld threads=%d\n", (int)getpid(),
		(long)syscall(SYS_gettid), count_threads());
	fclose(fp);
}
