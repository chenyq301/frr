// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ptpd engine lifecycle: fork/exec linuxptp and monitor the children.
 */

#include <zebra.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "if.h"
#include "linklist.h"
#include "log.h"

#include "ptpd.h"

static pid_t ptpd_spawn(char **argv, const char *log_path)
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

static struct ptpd_port *ptpd_first_enabled_port(void)
{
	struct listnode *node;
	struct ptpd_port *port;

	if (!ptpd->cfg.ports)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port))
		if (port->enabled)
			return port;

	return NULL;
}

int ptpd_engine_start(void)
{
	struct listnode *node;
	struct ptpd_port *port;
	struct ptpd_port *first;
	char *argv[4 + (PTPD_MAX_PORTS * 2) + 8];
	char uds_opt[PATH_MAX + 32];
	char level[8];
	int argc = 0;
	int ports = 0;

	if (!ptpd || !ptpd->cfg.ports)
		return -1;

	if (access(ptpd->ptp4l_path, X_OK) != 0) {
		snprintf(ptpd->last_error, sizeof(ptpd->last_error),
			 "ptp4l not executable: %s", ptpd->ptp4l_path);
		zlog_err("PTP: %s", ptpd->last_error);
		return -1;
	}

	first = ptpd_first_enabled_port();
	if (!first) {
		snprintf(ptpd->last_error, sizeof(ptpd->last_error),
			 "no enabled PTP interface");
		return -1;
	}

	argv[argc++] = ptpd->ptp4l_path;
	argv[argc++] = "-f";
	argv[argc++] = ptpd->conf_path;

	for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port)) {
		if (!port->enabled)
			continue;
		if (++ports > PTPD_MAX_PORTS)
			break;
		argv[argc++] = "-i";
		argv[argc++] = port->ifname;
	}

	snprintf(uds_opt, sizeof(uds_opt), "--uds_address=%s",
		 ptpd->uds_path);
	argv[argc++] = "-m";
	argv[argc++] = uds_opt;
	snprintf(level, sizeof(level), "%d",
		 (ptpd->debug_all || ptpd->debug_bmc ||
		  ptpd->debug_communication || ptpd->debug_synchronization ||
		  ptpd->debug_timer || ptpd->debug_packet)
			 ? 7
			 : 6);
	argv[argc++] = "-l";
	argv[argc++] = level;
	argv[argc] = NULL;

	ptpd->ptp4l_pid = ptpd_spawn(argv, ptpd->log_path);
	if (ptpd->ptp4l_pid < 0) {
		snprintf(ptpd->last_error, sizeof(ptpd->last_error),
			 "cannot start ptp4l");
		return -1;
	}

	zlog_info("PTP: started ptp4l pid=%d (%d port%s)",
		  (int)ptpd->ptp4l_pid, ports, ports == 1 ? "" : "s");

	if (ptpd->cfg.sync_system_clock) {
		char *pargv[8];
		int parc = 0;

		if (access(ptpd->phc2sys_path, X_OK) != 0) {
			zlog_warn("PTP: phc2sys not executable: %s, skip",
				  ptpd->phc2sys_path);
		} else {
			pargv[parc++] = ptpd->phc2sys_path;
			pargv[parc++] = "-s";
			pargv[parc++] = first->ifname;
			pargv[parc++] = "-c";
			pargv[parc++] = "CLOCK_REALTIME";
			pargv[parc++] = "-w";
			pargv[parc++] = "-m";
			pargv[parc] = NULL;

			ptpd->phc2sys_pid = ptpd_spawn(
				pargv, ptpd->phc2sys_log_path);
			if (ptpd->phc2sys_pid < 0)
				zlog_warn("PTP: cannot start phc2sys");
			else
				zlog_info("PTP: started phc2sys pid=%d",
					  (int)ptpd->phc2sys_pid);
		}
	}

	ptpd->last_error[0] = '\0';
	return 0;
}

static void ptpd_kill_child(pid_t *pid, const char *name)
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

	zlog_warn("PTP: %s did not exit, killing", name);
	kill(*pid, SIGKILL);
	waitpid(*pid, NULL, 0);
	*pid = -1;
}

void ptpd_engine_stop(void)
{
	ptpd_kill_child(&ptpd->phc2sys_pid, "phc2sys");
	ptpd_kill_child(&ptpd->ptp4l_pid, "ptp4l");
	ptpd->state = PTPD_ENGINE_STOPPED;
}

bool ptpd_engine_running(void)
{
	return ptpd && ptpd->ptp4l_pid > 0;
}
