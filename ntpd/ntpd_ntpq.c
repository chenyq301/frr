// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Small ntpq(1) client used by show commands.
 */

#include <zebra.h>

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "log.h"

#include "ntpd.h"

int ntpd_ntpq_run(const char *mode, const char *command, char *out,
		  size_t outlen)
{
	struct pollfd pfd;
	pid_t pid;
	int fds[2];
	int status;
	int i;
	ssize_t n;
	size_t used = 0;

	if (!ntpd || !mode || !out || outlen == 0)
		return -1;

	out[0] = '\0';
	if (pipe(fds) < 0)
		return -1;

	pid = fork();
	if (pid < 0) {
		close(fds[0]);
		close(fds[1]);
		return -1;
	}

	if (pid == 0) {
		close(fds[0]);
		dup2(fds[1], STDOUT_FILENO);
		dup2(fds[1], STDERR_FILENO);
		if (fds[1] > STDERR_FILENO)
			close(fds[1]);

		if (!strcmp(mode, "p"))
			execlp(ntpd->ntpq_path, ntpd->ntpq_path, "-n", "-p",
			       (char *)NULL);
		else
			execlp(ntpd->ntpq_path, ntpd->ntpq_path, "-n", "-c",
			       command ? command : "rv", (char *)NULL);
		_exit(127);
	}

	close(fds[1]);
	pfd.fd = fds[0];
	pfd.events = POLLIN;

	while (used + 1 < outlen) {
		int rc = poll(&pfd, 1, 2000);

		if (rc <= 0)
			break;
		n = read(fds[0], out + used, outlen - used - 1);
		if (n <= 0)
			break;
		used += (size_t)n;
	}
	out[used] = '\0';
	close(fds[0]);

	for (i = 0; i < 50; i++) {
		if (waitpid(pid, &status, WNOHANG) == pid)
			return used ? 0 : -1;
		usleep(20000);
	}

	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	return used ? 0 : -1;
}

int ntpd_ntpq_field(const char *buf, const char *key, char *out, size_t outlen)
{
	const char *p;
	size_t len = 0;

	if (!buf || !key || !out || outlen == 0)
		return -1;

	out[0] = '\0';
	p = strstr(buf, key);
	if (!p)
		return -1;

	p += strlen(key);
	while (*p == ' ' || *p == '\t' || *p == '=' || *p == ':')
		p++;
	while (*p && *p != '\r' && *p != '\n' && *p != ',' && len + 1 < outlen)
		out[len++] = *p++;
	while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t'))
		len--;
	out[len] = '\0';
	return len ? 0 : -1;
}
