/*
 * healthprobe.c — the library injected in scenario 06: a continuous health reporter plus an
 * on-demand diagnostics trigger, added to a process that may not be stopped or restarted.
 *
 * What the "client" gains without touching the service's source and without a restart:
 *   1. a background sampler thread that records the process's own state (RSS, thread count,
 *      open file descriptors);
 *   2. SIGUSR2, which the service did not handle at all, turned into a diagnostics trigger: it
 *      dumps to the same log the snapshot people usually ask for while triaging an incident.
 *
 * Both writers use write(2) only and format numbers by hand. stdio/fprintf is not
 * async-signal-safe: the SIGUSR2 handler runs on an arbitrary thread of the target at an
 * arbitrary moment — possibly inside malloc — where writing to an already open fd is all we may
 * do.
 *
 * Payload rules that matter to the injector: we never call dlopen ourselves (no contending for
 * the dl_load_lock the hijacked dlopen is holding) and the constructor does nothing slow —
 * open the fd, install the handler, start the thread, return.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -pthread -o bin/healthprobe.so healthprobe.c
 *
 * Configuration (read from the target's environment):
 *   GOPTRACE_HEALTHPROBE_LOG      where to write (default /tmp/go-ptrace-healthprobe.log)
 *   GOPTRACE_HEALTHPROBE_TICK_MS  sampler period in ms (default 250)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define LOG_ENV "GOPTRACE_HEALTHPROBE_LOG"
#define LOG_DEFAULT "/tmp/go-ptrace-healthprobe.log"
#define TICK_ENV "GOPTRACE_HEALTHPROBE_TICK_MS"

static int log_fd = -1;
static pthread_t sampler_tid;
static int sampler_started;
static struct timespec started_at;
static volatile sig_atomic_t stop_flag;
static volatile sig_atomic_t diag_requests;

/* --------------------------------------------------------------------------- output helpers */

/* Only write(2), so both the sampler thread and the signal handler can use them. */
static void w_mem(int fd, const char *data, size_t len)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n <= 0) {
			return;
		}
		off += (size_t)n;
	}
}

static void w_str(int fd, const char *s)
{
	w_mem(fd, s, strlen(s));
}

static void w_u64(int fd, unsigned long long v)
{
	char buf[24];
	int i = (int)sizeof(buf);

	do {
		buf[--i] = (char)('0' + (v % 10));
		v /= 10;
	} while (v);

	w_mem(fd, buf + i, (size_t)(sizeof(buf) - i));
}

/* " key=value" — one line per event keeps the log greppable and machine-readable. */
static void w_kv(int fd, const char *key, long long v)
{
	w_str(fd, " ");
	w_str(fd, key);
	w_str(fd, "=");
	if (v < 0) {
		w_str(fd, "-");
		w_u64(fd, (unsigned long long)(-v));
	} else {
		w_u64(fd, (unsigned long long)v);
	}
}

/* ----------------------------------------------------------------------------- measurements */

/* Resident size in KiB from /proc/self/statm, field 2 (pages). open/read/close plus a hand
 * written digit loop: everything here has to stay async-signal-safe. */
static long long rss_kib(void)
{
	int fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -1;
	}

	char buf[128];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		return -1;
	}
	buf[n] = '\0';

	ssize_t i = 0;
	while (i < n && buf[i] != ' ') {
		i++;
	}
	while (i < n && buf[i] == ' ') {
		i++;
	}

	long long pages = 0;
	int digits = 0;
	while (i < n && buf[i] >= '0' && buf[i] <= '9') {
		pages = pages * 10 + (buf[i] - '0');
		i++;
		digits++;
	}
	if (digits == 0) {
		return -1;
	}

	long long page_kib = sysconf(_SC_PAGESIZE) / 1024;
	return pages * (page_kib > 0 ? page_kib : 4);
}

static long long uptime_s(void)
{
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return -1;
	}
	return (long long)(now.tv_sec - started_at.tv_sec);
}

/* Entries of a /proc directory: /proc/self/task for the LWP count, /proc/self/fd for sockets.
 * Uses opendir, so it belongs to the sampler thread and never to the signal handler. */
static long long count_dir(const char *path)
{
	DIR *dir = opendir(path);
	if (dir == NULL) {
		return -1;
	}

	long long n = 0;
	struct dirent *ent;
	while ((ent = readdir(dir)) != NULL) {
		if (ent->d_name[0] != '.') {
			n++;
		}
	}
	closedir(dir);
	return n;
}

/* ------------------------------------------------------------------------- diagnostics hook */

/* SIGUSR2 handler: the on-demand half of the probe. It reports only what async-signal-safe calls
 * can obtain (getpid/gettid/open/read/write/clock_gettime/sysconf); the two figures that would
 * need opendir come from the counters the sampler already maintains. */
static void diag_handler(int signo)
{
	(void)signo;

	if (log_fd < 0) {
		return;
	}
	diag_requests++;

	w_str(log_fd, "[healthprobe] diag pid=");
	w_u64(log_fd, (unsigned long long)getpid());
	w_kv(log_fd, "tid", (long long)syscall(SYS_gettid));
	w_kv(log_fd, "rss_kib", rss_kib());
	w_kv(log_fd, "uptime_s", uptime_s());
	w_kv(log_fd, "diag_requests", (long long)diag_requests);
	w_str(log_fd, "\n");
}

/* --------------------------------------------------------------------------------- sampler */

static long env_long(const char *name, long fallback)
{
	const char *v = getenv(name);
	if (v == NULL || v[0] == '\0') {
		return fallback;
	}
	return strtol(v, NULL, 10);
}

static void *sampler_main(void *arg)
{
	(void)arg;

	long tick_ms = env_long(TICK_ENV, 250);
	if (tick_ms < 10) {
		tick_ms = 10;
	}

	struct timespec ts = {
		.tv_sec = tick_ms / 1000,
		.tv_nsec = (tick_ms % 1000) * 1000000L,
	};

	for (long long tick = 1; !stop_flag; tick++) {
		w_str(log_fd, "[healthprobe] sample pid=");
		w_u64(log_fd, (unsigned long long)getpid());
		w_kv(log_fd, "tick", tick);
		w_kv(log_fd, "rss_kib", rss_kib());
		w_kv(log_fd, "threads", count_dir("/proc/self/task"));
		w_kv(log_fd, "open_fds", count_dir("/proc/self/fd"));
		w_kv(log_fd, "diag_requests", (long long)diag_requests);
		w_kv(log_fd, "uptime_s", uptime_s());
		w_str(log_fd, "\n");

		nanosleep(&ts, NULL);
	}
	return 0;
}

/* ---------------------------------------------------------------------------- constructors */

__attribute__((constructor))
static void healthprobe_init(void)
{
	/* dlopen can end up running a constructor more than once in a process lifetime; the probe
	 * must install itself exactly once. */
	if (log_fd >= 0) {
		return;
	}

	const char *path = getenv(LOG_ENV);
	if (path == NULL || path[0] == '\0') {
		path = LOG_DEFAULT;
	}

	/* The fd is opened once, here, precisely so the signal handler never has to open anything.
	 * O_CLOEXEC keeps it out of any process the target may later exec. */
	log_fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
	if (log_fd < 0) {
		/* A constructor must not fail the injection; an unwritable log only makes us silent. */
		return;
	}

	clock_gettime(CLOCK_MONOTONIC, &started_at);

	w_str(log_fd, "[healthprobe] loaded pid=");
	w_u64(log_fd, (unsigned long long)getpid());
	w_kv(log_fd, "tid", (long long)syscall(SYS_gettid));
	w_str(log_fd, "\n");

	/* Give the target a hook it never had. SA_RESTART matters most: the target's own blocking
	 * syscalls (accept, read) resume instead of failing with EINTR, so the service does not
	 * notice the probe at all. */
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = diag_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;
	sigaction(SIGUSR2, &sa, NULL);

	if (pthread_create(&sampler_tid, NULL, sampler_main, NULL) == 0) {
		sampler_started = 1;
	}
}

__attribute__((destructor))
static void healthprobe_fini(void)
{
	stop_flag = 1;
	if (sampler_started) {
		pthread_join(sampler_tid, NULL);
	}
	if (log_fd >= 0) {
		w_str(log_fd, "[healthprobe] unloaded pid=");
		w_u64(log_fd, (unsigned long long)getpid());
		w_str(log_fd, "\n");
		close(log_fd);
		log_fd = -1;
	}
}
