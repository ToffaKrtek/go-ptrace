/*
 * sigpipe_fix.c — the library injected in scenario 07: a hotfix that a running process cannot
 * apply to itself without a restart.
 *
 * SIGPIPE's default action is to terminate the process. For a service that streams responses,
 * that means one client hanging up mid-download kills the service and everyone else using it.
 * The remedy is a single signal disposition, but changing it means changing the running process —
 * which is precisely what injecting a library can do and what patching a binary at rest cannot.
 *
 * The payload does two things:
 *   1. installs a SIGPIPE handler, so write() to a dead socket comes back as an error instead of
 *      killing the process. Deliberately WITHOUT SA_RESTART: we want the blocked write to fail
 *      with EINTR so the target's own error path runs and the connection is closed properly.
 *   2. logs every suppression, which also gives the operator the signal they were missing —
 *      "clients are hanging up on us this often".
 *
 * The handler writes with write(2) only. It runs on whichever thread happened to be in write(),
 * at an arbitrary moment, where printf/malloc are not fair game.
 *
 * Build:
 *   gcc -shared -fPIC -O2 -o bin/sigpipe_fix.so sigpipe_fix.c
 *
 * Configuration (read from the target's environment):
 *   GOPTRACE_SIGPIPE_FIX_LOG   where to write (default /tmp/go-ptrace-sigpipe-fix.log)
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define LOG_ENV "GOPTRACE_SIGPIPE_FIX_LOG"
#define LOG_DEFAULT "/tmp/go-ptrace-sigpipe-fix.log"

static int log_fd = -1;
static volatile sig_atomic_t suppressed;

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

/* Returning from this handler makes the interrupted write() fail with EINTR, which is what lets
 * the target's own "the client went away" branch run instead of the process dying. */
static void sigpipe_handler(int signo)
{
	(void)signo;

	if (log_fd < 0) {
		return;
	}
	suppressed++;

	w_str(log_fd, "[sigpipe-fix] suppressed pid=");
	w_u64(log_fd, (unsigned long long)getpid());
	w_kv(log_fd, "tid", (long long)syscall(SYS_gettid));
	w_kv(log_fd, "count", (long long)suppressed);
	w_str(log_fd, "\n");
}

__attribute__((constructor))
static void sigpipe_fix_init(void)
{
	if (log_fd >= 0) {
		return;
	}

	const char *path = getenv(LOG_ENV);
	if (path == NULL || path[0] == '\0') {
		path = LOG_DEFAULT;
	}

	log_fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
	if (log_fd < 0) {
		return;
	}

	/* Report the disposition we are about to change: without this the operator has no way to see
	 * what the previous owner of the process had configured. */
	struct sigaction old;
	memset(&old, 0, sizeof(old));
	sigaction(SIGPIPE, NULL, &old);

	w_str(log_fd, "[sigpipe-fix] loaded pid=");
	w_u64(log_fd, (unsigned long long)getpid());
	w_kv(log_fd, "sigpipe_was", old.sa_flags & SA_SIGINFO ? (long long)-2
														  : (old.sa_handler == SIG_IGN
																 ? 1
																 : (old.sa_handler == SIG_DFL ? 0
																 							 : (long long)-1)));
	w_str(log_fd, "\n");

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigpipe_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* no SA_RESTART: let the write fail so the target cleans up */
	sigaction(SIGPIPE, &sa, NULL);
}

__attribute__((destructor))
static void sigpipe_fix_fini(void)
{
	if (log_fd >= 0) {
		w_str(log_fd, "[sigpipe-fix] unloaded pid=");
		w_u64(log_fd, (unsigned long long)getpid());
		w_kv(log_fd, "suppressed_total", (long long)suppressed);
		w_str(log_fd, "\n");
		close(log_fd);
		log_fd = -1;
	}
}
