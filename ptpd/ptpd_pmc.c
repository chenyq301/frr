// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Small pmc(8) client used for show commands.
 *
 * linuxptp does not expose a JSON status API.  For the first integration
 * we run pmc over the ptp4l UNIX socket and parse the key/value output.
 * The function is deliberately bounded by a short timeout so a stuck
 * pmc cannot block the FRR CLI.
 */

#include <zebra.h>

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include "log.h"

#include "ptpd.h"

int ptpd_pmc_query(const char *id, char *out, size_t outlen)
{
	struct pollfd pfd;
	pid_t pid;
	int fds[2];
	int status;
	int i;
	ssize_t n;
	size_t used = 0;

	if (!ptpd || !id || !out || outlen == 0)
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
		char cmd[128];

		close(fds[0]);
		dup2(fds[1], STDOUT_FILENO);
		dup2(fds[1], STDERR_FILENO);
		if (fds[1] > STDERR_FILENO)
			close(fds[1]);
		snprintf(cmd, sizeof(cmd), "GET %s", id);
		execlp(ptpd->pmc_path, ptpd->pmc_path, "-u", "-b", "0",
		       "-s", ptpd->uds_path, cmd, (char *)NULL);
		_exit(127);
	}

	close(fds[1]);
	pfd.fd = fds[0];
	pfd.events = POLLIN;

	while (used + 1 < outlen) {
		int rc = poll(&pfd, 1, 800);

		if (rc <= 0)
			break;
		n = read(fds[0], out + used, outlen - used - 1);
		if (n <= 0)
			break;
		used += (size_t)n;
	}
	out[used] = '\0';
	close(fds[0]);

	for (i = 0; i < 20; i++) {
		if (waitpid(pid, &status, WNOHANG) == pid)
			return used ? 0 : -1;
		usleep(20000);
	}

	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	return used ? 0 : -1;
}

int ptpd_pmc_field(const char *buf, const char *key, char *out, size_t outlen)
{
	const char *p;
	size_t len = 0;

	if (!buf || !key || !out || outlen == 0)
		return -1;

	out[0] = '\0';
	p = buf;
	while ((p = strstr(p, key)) != NULL) {
		const char *v;

		if (p != buf && p[-1] != '\n' && p[-1] != '\t' &&
		    p[-1] != ' ') {
			p += strlen(key);
			continue;
		}

		v = p + strlen(key);
		while (*v == ' ' || *v == '\t')
			v++;
		while (*v && *v != '\r' && *v != '\n' && len + 1 < outlen)
			out[len++] = *v++;
		out[len] = '\0';
		return len ? 0 : -1;
	}

	return -1;
}
