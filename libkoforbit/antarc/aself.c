/*
 * aself.c - the Linux half of kof_self_running (kofself.h): the RUNNING image is /proc/self/exe opened (so a later
 * replace or delete of its path does not change what is captured), its identity by fstat, its content hashed from that
 * open file; the process key is getpid() and field 22 of /proc/self/stat (the start time antarc's walk reports).
 */
#define _GNU_SOURCE

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "afid.h"
#include "kofself.h"

/* Field 22 of /proc/self/stat: past the last ')' (comm may hold anything), the 20th field. */
static uint64_t own_start(void)
{
	char buf[1024], *p;
	FILE *f = fopen("/proc/self/stat", "r");
	size_t n;
	int k;

	if (!f)
		return 0;
	n = fread(buf, 1, sizeof buf - 1, f);
	fclose(f);
	buf[n] = 0;
	p = strrchr(buf, ')');
	if (!p)
		return 0;
	p++;
	for (k = 0; k < 19 && p; k++) {
		p = strchr(p + 1, ' ');
	}
	return p ? strtoull(p + 1, NULL, 10) : 0;
}

int kof_self_running(struct kof_self *out)
{
	struct kof_fid fid;
	uint8_t h[32];
	char path[4096];
	ssize_t pl;
	int fd, ok;
	FILE *f;

	memset(out, 0, sizeof *out);
	fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	if (!kof_fid_of_fd(fd, &fid)) {
		close(fd);
		return 0;
	}
	f = fdopen(fd, "rb");
	if (!f) {
		close(fd);
		return 0;
	}
	ok = kof_self_hash_stream(f, h);
	fclose(f);
	if (!ok)
		return 0;
	pl = readlink("/proc/self/exe", path, sizeof path - 1);
	path[pl > 0 ? pl : 0] = 0;
	/* A deleted image reads "<path> (deleted)": that path names nothing that is self any more. */
	if (pl > 10 && !strcmp(path + pl - 10, " (deleted)"))
		path[pl - 10] = 0;
	kof_self_set(out, &fid, h, path, (uint32_t)getpid(), own_start());
	return 1;
}
