/*
 * idle.c — a single-threaded target for scenario 03.
 *
 * It only sleeps, so the whole process is a single LWP that an external SIGSTOP parks cleanly
 * in a job-control stop (State T). That is the exact situation the injector must handle: lift
 * the stop with SIGCONT, inject, then put the process back into the stopped state it was in.
 *
 * Build:
 *   gcc -O2 -o bin/idle idle.c
 */
#include <unistd.h>

int main(void)
{
	for (;;) {
		sleep(3600);
	}
	return 0;
}
