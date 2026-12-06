// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HAL command execution helper (no shell, no system(3)).
 */

#include <zebra.h>

#include <errno.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "zebra/zebra_switch_hal_util.h"

extern char **environ;

static bool hal_print_only(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *v = getenv("FRR_HAL_PRINT_ONLY");

		cached = (v && !strcmp(v, "1")) ? 1 : 0;
	}

	return cached == 1;
}

int zebra_switch_hal_exec(const char *cmd)
{
	char *copy;
	char *argv[64];
	char *p;
	int argc = 0;
	pid_t pid;
	int status;
	int rc;

	if (!cmd || !cmd[0])
		return -EINVAL;

	if (hal_print_only())
		return 0;

	copy = strdup(cmd);
	if (!copy)
		return -ENOMEM;

	for (p = strtok(copy, " \t\r\n"); p && argc < 63;
	     p = strtok(NULL, " \t\r\n"))
		argv[argc++] = p;
	argv[argc] = NULL;

	if (!argc) {
		free(copy);
		return -EINVAL;
	}

	rc = posix_spawnp(&pid, argv[0], NULL, NULL, argv, environ);
	if (rc) {
		free(copy);
		return -rc;
	}

	rc = waitpid(pid, &status, 0);
	free(copy);
	if (rc < 0)
		return -errno;
	if (!WIFEXITED(status))
		return -EIO;
	return WEXITSTATUS(status);
}
