/*
 * aspill.c - the Linux half of kofspill.h: a checked directory on disk where the engine's
 * spill files are made, unnamed and owner-only. The checks and why are in kofspill.h.
 *
 * Every file is made with openat() relative to the directory handle taken when the
 * directory was checked, so a later swap of the path (a symbolic link put in its place)
 * changes nothing that is made. O_TMPFILE gives a file that never had a name; where the
 * filesystem lacks it (EOPNOTSUPP, EISDIR on old kernels) a random name is created with
 * O_CREAT|O_EXCL|O_NOFOLLOW (which refuses an existing name and never follows a link) and
 * unlinked before the call returns.
 */

#define _GNU_SOURCE

#include "../spill/kofspill.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define TMPFS_MAGIC_ 0x01021994u
#define RAMFS_MAGIC_ 0x858458f6u

struct kof_spill_dir {
	int dfd;
	uint64_t free_at_open;
};

const char *kof_spill_dir_why(int why)
{
	switch (why) {
	case KOF_SPILL_DIR_OK:         return "ok";
	case KOF_SPILL_DIR_OPEN:       return "cannot be opened as a directory";
	case KOF_SPILL_DIR_LINK:       return "is a symbolic link";
	case KOF_SPILL_DIR_OWNER:      return "is owned by another account";
	case KOF_SPILL_DIR_SHARED:     return "others may write into it and it is not sticky";
	case KOF_SPILL_DIR_RAM:        return "is a RAM filesystem";
	case KOF_SPILL_DIR_UNWRITABLE: return "no file can be made in it";
	case KOF_SPILL_DIR_NOMEM:      return "out of memory";
	default:                       return "unknown";
	}
}

static int is_ram(int fd)
{
	struct statfs f;

	if (fstatfs(fd, &f) != 0)
		return 0;
	return (uint64_t)f.f_type == TMPFS_MAGIC_ || (uint64_t)f.f_type == RAMFS_MAGIC_;
}

/* A made file is what was asked for: a regular file of ours, no name, nobody else's bits. */
static int file_sound(int fd)
{
	struct stat st;

	return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
	       st.st_nlink == 0 && (st.st_mode & 077) == 0;
}

static int make_file(int dfd)
{
	int fd = openat(dfd, ".", O_TMPFILE | O_RDWR | O_EXCL | O_CLOEXEC, 0600);

	if (fd < 0 && (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL)) {
		unsigned k;

		for (k = 0; k < 16u && fd < 0; k++) {
			uint64_t r = 0;
			char name[32];

			if (getrandom(&r, sizeof r, 0) != (ssize_t)sizeof r)
				return -1;
			snprintf(name, sizeof name, "kof%016llx", (unsigned long long)r);
			fd = openat(dfd, name, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600);
			if (fd >= 0 && unlinkat(dfd, name, 0) != 0) {
				close(fd);
				return -1;
			}
			if (fd < 0 && errno != EEXIST)
				return -1;
		}
	}
	if (fd >= 0 && (fchmod(fd, 0600) != 0 || !file_sound(fd))) {
		close(fd);
		return -1;
	}
	return fd;
}

int kof_spill_dir_open(const char *path, struct kof_spill_dir **out)
{
	struct kof_spill_dir *d;
	struct stat st;
	struct statvfs v;
	uid_t me = geteuid();
	int dfd, fd;

	*out = NULL;
	if (!path)
		path = "/var/tmp";
	dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) {
		struct stat lst;

		return lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode) ? KOF_SPILL_DIR_LINK : KOF_SPILL_DIR_OPEN;
	}
	if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
		close(dfd);
		return KOF_SPILL_DIR_OPEN;
	}
	if (st.st_uid != me && st.st_uid != 0) {
		close(dfd);
		return KOF_SPILL_DIR_OWNER;
	}
	if ((st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX)) {
		close(dfd);
		return KOF_SPILL_DIR_SHARED;
	}
	if (is_ram(dfd)) {
		close(dfd);
		return KOF_SPILL_DIR_RAM;
	}
	fd = make_file(dfd);
	if (fd < 0) {
		close(dfd);
		return KOF_SPILL_DIR_UNWRITABLE;
	}
	close(fd);
	d = calloc(1, sizeof *d);
	if (!d) {
		close(dfd);
		return KOF_SPILL_DIR_NOMEM;
	}
	d->dfd = dfd;
	if (fstatvfs(dfd, &v) == 0)
		d->free_at_open = (uint64_t)v.f_bavail * (uint64_t)v.f_frsize;
	*out = d;
	return KOF_SPILL_DIR_OK;
}

uint64_t kof_spill_dir_free(const struct kof_spill_dir *d)
{
	return d ? d->free_at_open : 0u;
}

int kof_spill_dir_file(void *dir)
{
	const struct kof_spill_dir *d = dir;

	return d ? make_file(d->dfd) : -1;
}

int kof_spill_dir_space(void *dir, int fd, uint64_t *avail)
{
	struct statvfs v;

	(void)dir;
	if (fstatvfs(fd, &v) != 0)
		return 0;
	*avail = (uint64_t)v.f_bavail * (uint64_t)v.f_frsize;
	return 1;
}

void kof_spill_dir_close(struct kof_spill_dir *d)
{
	if (!d)
		return;
	close(d->dfd);
	free(d);
}
