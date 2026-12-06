// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PTP platform HAL implementation (Linux host / linuxptp).
 */

#include <zebra.h>

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "log.h"

#include "ptpd.h"
#include "ptpd_hal.h"

bool ptpd_hal_link_is_up(const char *ifname)
{
	struct ifreq ifr;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return false;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return false;
	}
	close(fd);

	return !!(ifr.ifr_flags & IFF_UP);
}

pid_t ptpd_hal_spawn(char **argv, const char *log_path)
{
	pid_t pid;
	int fd;

	pid = fork();
	if (pid < 0) {
		zlog_err("PTP: fork failed: %s", safe_strerror(errno));
		return -1;
	}

	if (pid == 0) {
		setpgid(0, 0);
		prctl(PR_SET_PDEATHSIG, SIGTERM);

		fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > STDERR_FILENO)
				close(fd);
		}

		execvp(argv[0], argv);
		_exit(127);
	}

	return pid;
}

int ptpd_hal_pmc_query(const char *id, char *out, size_t outlen)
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
