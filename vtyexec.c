/*
 * Minimal FRR VTY socket client used by acl-qos-test.sh when vtysh cannot be
 * built (e.g. unrelated daemon compile failures in the working tree).
 *
 * Build in frr-build-compile:
 *   gcc -O2 -static -o /out/usr/bin/vtyexec vtyexec.c
 *
 * Usage:
 *   vtyexec /run/frr/mgmtd.vty enable "configure terminal" \
 *           "ip access-list ..." end
 *
 * FRR VTY sockets use NUL-terminated command lines and NUL-terminated
 * responses; this client sends each argv as one command and prints replies.
 */
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

int main(int argc, char **argv)
{
	int fd;
	struct sockaddr_un sa = {0};
	char buf[8192];

	if (argc < 3)
		return 2;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}

	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, argv[1], sizeof(sa.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		perror("connect");
		return 1;
	}

	for (int i = 2; i < argc; i++) {
		size_t len = strlen(argv[i]);
		char zero = 0;
		int nulls = 0;
		ssize_t n;

		if (write(fd, argv[i], len) != (ssize_t)len)
			break;
		if (write(fd, &zero, 1) != 1)
			break;

		while ((n = read(fd, buf, sizeof(buf))) > 0) {
			fwrite(buf, 1, n, stdout);
			for (ssize_t j = 0; j < n; j++) {
				if (buf[j] == 0) {
					if (++nulls >= 3)
						goto next;
				} else {
					nulls = 0;
				}
			}
		}
next:
		;
	}

	close(fd);
	return 0;
}
