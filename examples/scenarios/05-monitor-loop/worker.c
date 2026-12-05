/*
 * worker.c — the target for scenario 05.
 *
 * A single-threaded process that stays alive and idle so the injected monitor thread has
 * something to observe. It does nothing on purpose: the value in this scenario is entirely in
 * the payload's background thread reporting on the host process.
 *
 * Build:
 *   gcc -O2 -o bin/worker worker.c
 */
#include <unistd.h>

int main(void)
{
	for (;;) {
		sleep(3600);
	}
	return 0;
}
