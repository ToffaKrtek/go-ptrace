/*
 * monitor.c — the library injected in scenario 05.
 *
 * Unlike the one-shot payloads in the other scenarios, this one installs a background sampler
 * thread that keeps running in the target after injection: every tick it appends a heartbeat
 * (uptime counter + resident memory read from /proc/self/statm). This is the shape of a real
 * "attach a lightweight monitor to a live process" agent.
 *
 * It follows the two rules the injector cares about for payloads: it does NOT call dlopen
 * itself (it would contend for the dl_load_lock the hijacked dlopen is holding) and its
 * constructor does the minimum — spawn one thread and return, so dlopen returns promptly.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -pthread -o bin/monitor.so monitor.c
 *
 * Configuration (read from the target's environment):
 *   GOPTRACE_MONITOR_LOG     where to write (default /tmp/go-ptrace-monitor.log)
 *   GOPTRACE_MONITOR_TICK_MS tick period in milliseconds (default 200)
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define LOG_ENV "GOPTRACE_MONITOR_LOG"
#define LOG_DEFAULT "/tmp/go-ptrace-monitor.log"
#define TICK_ENV "GOPTRACE_MONITOR_TICK_MS"

static volatile int stop_flag;
static pthread_t sampler_tid;
static int sampler_started;

static long env_long(const char *name, long fallback)
{
	const char *v = getenv(name);
	if (v == NULL || v[0] == '\0') {
		return fallback;
	}
	return strtol(v, NULL, 10);
}

/* Resident size in KiB: field 2 of /proc/self/statm is RSS in pages. */
static long resident_kib(void)
{
	FILE *fp = fopen("/proc/self/statm", "r");
	if (fp == NULL) {
		return -1;
	}
	long size = 0, resident = 0;
	if (fscanf(fp, "%ld %ld", &size, &resident) != 2) {
		resident = -1;
	}
	fclose(fp);
	if (resident < 0) {
		return -1;
	}
	long page_kib = sysconf(_SC_PAGESIZE) / 1024;
	return resident * page_kib;
}

static void *sampler_main(void *arg)
{
	const char *path = getenv(LOG_ENV);
	long tick_ms = env_long(TICK_ENV, 200);
	if (path == NULL || path[0] == '\0') {
		path = LOG_DEFAULT;
	}
	if (tick_ms < 10) {
		tick_ms = 10;
	}

	struct timespec ts = {
		.tv_sec = tick_ms / 1000,
		.tv_nsec = (tick_ms % 1000) * 1000000L,
	};

	for (int tick = 1; !stop_flag; tick++) {
		FILE *fp = fopen(path, "a");
		if (fp != NULL) {
			fprintf(fp, "[monitor] pid=%d tick=%d rss_kib=%ld\n", (int)getpid(), tick,
				resident_kib());
			fclose(fp);
		}
		nanosleep(&ts, NULL);
	}
	return 0;
}

__attribute__((constructor))
static void monitor_init(void)
{
	/* dlopen may run the constructor more than once across a process lifetime; start the
	 * sampler exactly once. */
	if (sampler_started) {
		return;
	}
	if (pthread_create(&sampler_tid, NULL, sampler_main, NULL) != 0) {
		return;
	}
	sampler_started = 1;
}

__attribute__((destructor))
static void monitor_fini(void)
{
	stop_flag = 1;
	if (sampler_started) {
		pthread_join(sampler_tid, NULL);
	}
}
