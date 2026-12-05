/*
 * server.c — the target of scenario 07: a service that a disconnected client can kill.
 *
 * The bug is the classic one: the service answers a GET with a large body, chunk by chunk. When
 * the client hangs up mid-transfer, the next write() to the dead socket raises SIGPIPE, whose
 * default action is to terminate the process. One impatient client takes down every other client
 * with it, and the operator cannot simply redeploy the binary.
 *
 * The fix is one signal disposition — but it has to be installed in a process that is already
 * running, which is exactly what the injected payload does.
 *
 * Build:
 *   gcc -O2 -o bin/server server.c
 *
 * Configuration (environment):
 *   GOPTRACE_SERVER_PORT   port on 127.0.0.1 (default 8099)
 *   GOPTRACE_SERVER_BODY   size of the /big response in bytes (default 262144)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static long env_long(const char *name, long fallback)
{
	const char *v = getenv(name);
	if (v == NULL || v[0] == '\0') {
		return fallback;
	}
	return strtol(v, NULL, 10);
}

/* Streams a large body slowly enough that the client has time to disconnect while we write. */
static void serve_big(int conn, long body_size)
{
	char header[128];
	int n = snprintf(header, sizeof(header),
					 "HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n"
					 "Content-Length: %ld\r\n\r\n",
					 body_size);
	if (write(conn, header, (size_t)n) < 0) {
		return;
	}

	char chunk[4096];
	memset(chunk, 'x', sizeof(chunk));

	long sent = 0;
	while (sent < body_size) {
		size_t want = (size_t)((body_size - sent > (long)sizeof(chunk)) ? sizeof(chunk)
																	   : body_size - sent);
		/* No MSG_NOSIGNAL on purpose: letting SIGPIPE reach the process is the bug under test. */
		ssize_t written = write(conn, chunk, want);
		if (written <= 0) {
			/* Reached only once SIGPIPE no longer kills us: the payload turned it into an error. */
			fprintf(stderr, "[server] big response aborted after %ld bytes: %s\n", sent,
					strerror(errno));
			return;
		}
		sent += written;
		usleep(5000);
	}
}

static void serve_health(int conn)
{
	static long served;
	char body[128];
	char header[128];

	served++;
	int blen = snprintf(body, sizeof(body), "{\"ok\": true, \"served\": %ld}", served);
	int hlen = snprintf(header, sizeof(header),
						"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
						"Content-Length: %d\r\n\r\n",
						blen);
	if (write(conn, header, (size_t)hlen) < 0) {
		return;
	}
	write(conn, body, (size_t)blen);
}

int main(void)
{
	long port = env_long("GOPTRACE_SERVER_PORT", 8099);
	long body_size = env_long("GOPTRACE_SERVER_BODY", 262144);

	int listener = socket(AF_INET, SOCK_STREAM, 0);
	if (listener < 0) {
		return 1;
	}

	int one = 1;
	setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons((uint16_t)port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		perror("bind");
		return 1;
	}
	if (listen(listener, 16) != 0) {
		perror("listen");
		return 1;
	}

	printf("[server] pid=%d listening on 127.0.0.1:%ld\n", (int)getpid(), port);
	fflush(stdout);

	for (;;) {
		int conn = accept(listener, NULL, NULL);
		if (conn < 0) {
			continue;
		}

		char request[1024];
		ssize_t n = read(conn, request, sizeof(request) - 1);
		if (n > 0) {
			request[n] = '\0';
			if (strncmp(request, "GET /big", 8) == 0) {
				serve_big(conn, body_size);
			} else {
				serve_health(conn);
			}
		}
		close(conn);
	}
}
