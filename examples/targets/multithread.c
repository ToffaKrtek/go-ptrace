/*
 * multithread.c — e2e target with several LWPs.
 *
 * Injection must work against a multi-threaded process: every LWP has to be stopped
 * before the shellcode runs, otherwise another thread can take glibc's dl_load_lock
 * while dlopen is hijacked and the target deadlocks.
 *
 * Each thread blocks in a futex wait so the process stays idle and easy to attach.
 */
#include <pthread.h>
#include <unistd.h>

static volatile int stop_flag;

static void *worker(void *arg) {
	(void)arg;
	while (!stop_flag) {
		sleep(3600);
	}
	return 0;
}

int main(void) {
	pthread_t threads[4];

	for (int i = 0; i < 4; i++) {
		if (pthread_create(&threads[i], 0, worker, 0) != 0) {
			return 1;
		}
	}
	while (!stop_flag) {
		sleep(3600);
	}
	for (int i = 0; i < 4; i++) {
		pthread_join(threads[i], 0);
	}
	return 0;
}
