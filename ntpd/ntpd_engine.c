// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ntpd engine lifecycle: fork/exec NTPsec ntpd and monitor the child.
 */

#include <zebra.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "log.h"

#include "ntpd.h"

static pid_t ntpd_spawn(char **argv, const char *log_path)
{
	pid_t pid;
	int fd;

	pid = fork();
	if (pid < 0) {
		zlog_err("NTP: fork failed: %s", safe_strerror(errno));
		return -1;
	}

	if (pid == 0) {
		setpgid(0, 0);
		prctl(PR_SET_PDEATHSIG, SIGTERM);

		fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0640);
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

int ntpd_engine_start(void)
{
	char *argv[16];
	int argc = 0;

	if (!ntpd)
		return -1;

	if (ntpd->cfg.clock_owner == NTP_OWNER_PTP) {
		snprintf(ntpd->last_error, sizeof(ntpd->last_error),
			 "clock owner is PTP");
		return -1;
	}

	if (access(ntpd->ntpd_path, X_OK) != 0) {
		snprintf(ntpd->last_error, sizeof(ntpd->last_error),
			 "ntpd not executable: %s", ntpd->ntpd_path);
		zlog_err("NTP: %s", ntpd->last_error);
		return -1;
	}

	argv[argc++] = ntpd->ntpd_path;
	argv[argc++] = "-n";
	argv[argc++] = "-g";
	argv[argc++] = "-c";
	argv[argc++] = ntpd->conf_path;
	argv[argc++] = "-f";
	argv[argc++] = ntpd->drift_path;
	argv[argc++] = "-p";
	argv[argc++] = ntpd->pid_path;
	argv[argc++] = "-l";
	argv[argc++] = ntpd->log_path;
	argv[argc] = NULL;

	ntpd->engine_pid = ntpd_spawn(argv, ntpd->log_path);
	if (ntpd->engine_pid < 0) {
		snprintf(ntpd->last_error, sizeof(ntpd->last_error),
			 "cannot start ntpd");
		return -1;
	}

	ntpd->last_error[0] = '\0';
	zlog_info("NTP: started NTPsec ntpd pid=%d", (int)ntpd->engine_pid);
	return 0;
}

static void ntpd_kill_child(pid_t *pid, const char *name)
{
	int i;

	if (!pid || *pid <= 0)
		return;

	kill(*pid, SIGTERM);
	for (i = 0; i < 30; i++) {
		if (waitpid(*pid, NULL, WNOHANG) == *pid) {
			*pid = -1;
			return;
		}
		usleep(100000);
	}

	zlog_warn("NTP: %s did not exit, killing", name);
	kill(*pid, SIGKILL);
	waitpid(*pid, NULL, 0);
	*pid = -1;
}

void ntpd_engine_stop(void)
{
	ntpd_kill_child(&ntpd->engine_pid, "ntpd");
	ntpd->state = NTP_ENGINE_STOPPED;
}

bool ntpd_engine_running(void)
{
	return ntpd && ntpd->engine_pid > 0;
}
