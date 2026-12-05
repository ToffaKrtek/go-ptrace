/*
 * server.c — a multi-threaded target for scenario 02.
 *
 * Injection into a threaded process is only safe when EVERY LWP is stopped before the
 * hijacked dlopen runs: a thread left running could take glibc's dl_load_lock (the same lock
 * our injected dlopen needs) and deadlock the target. This target keeps a fixed number of
 * worker threads parked in a futex sleep so the process is idle and easy to attach.
 *
 * Build:
 *   gcc -pthread -O2 -o bin/server server.c
 *
 * The thread count is taken from GOPTRACE_SERVER_THREADS (default 6) so run.sh can assert the
 * payload saw a genuinely multi-threaded process.
 */
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

static volatile int stop_flag;

static void *worker(void *arg)
{
	(void)arg;
	while (!stop_flag) {
		sleep(3600);
	}
	return 0;
}

int main(void)
{
	const char *env = getenv("GOPTRACE_SERVER_THREADS");
	int n = (env != NULL && env[0] != '\0') ? atoi(env) : 6;
	if (n < 1) {
		n = 1;
	}
	if (n > 128) {
		n = 128;
	}

	pthread_t *threads = calloc(n, sizeof(*threads));
	if (threads == NULL) {
		return 1;
	}

	for (int i = 0; i < n; i++) {
		if (pthread_create(&threads[i], NULL, worker, NULL) != 0) {
			return 1;
		}
	}

	while (!stop_flag) {
		sleep(3600);
	}

	for (int i = 0; i < n; i++) {
		pthread_join(threads[i], NULL);
	}
	free(threads);
	return 0;
}
