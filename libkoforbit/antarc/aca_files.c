/*
 * aca_files.c - the metadata inventory of CA on Linux (collect_spec.md C6, design.md sec. 10.1 and 11).
 *
 * METADATA OF EVERY FILE, CONTENT OF FEW. Every entry under the roots gets a row with what statx says (the
 * four times, birth included when the filesystem keeps it, owner, mode, inode, links). The first 16 bytes
 * and the inode flags (FS_IOC_GETFLAGS: immutable, append-only ...) cost an open, so they are read only for
 * a regular file that has an execute bit or that no package owns - the files a rule can say something
 * about (design.md sec. 11, A-H1, A-H7) - and within max_magic.
 *
 * READING MUST NOT MOVE atime. The open asks for O_NOATIME, which the kernel grants to the owner and to a
 * caller with CAP_FOWNER; without it the read may update atime, and the run says so in a gap row once.
 *
 * The walk does not follow symbolic links and does not enter the procfs and sysfs roots of the request.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <linux/fs.h>

#include "aca.h"
#include "cautil.h"

#define ACA_PATH 4096

static int64_t ts_ns(const struct statx_timestamp *t)
{
	return (int64_t)t->tv_sec * 1000000000LL + (int64_t)t->tv_nsec;
}

/* The first bytes and the inode flags, in one open that leaves atime alone when the kernel allows it. */
static void read_content_meta(struct kof_ca_model *m, const char *full, struct kof_ca_file *f)
{
	int fd, flags = O_RDONLY | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK | O_CLOEXEC;
	ssize_t n;
	int iflags = 0;

	if (m->ledger.magic >= m->budget.max_magic) {
		kof_ca_gap(m, "files", "magic", KOF_CA_GAP_BUDGET, 1, "max_magic");
		return;
	}
	fd = open(full, flags | O_NOATIME);
	if (fd < 0 && errno == EPERM) {
		fd = open(full, flags);
		if (fd >= 0)
			kof_ca_gap(m, "files", "atime", KOF_CA_GAP_EPERM, 1,
				   "O_NOATIME refused: reading a file not owned may update its atime");
	}
	if (fd < 0) {
		kof_ca_gap(m, "files", "open", errno == EACCES || errno == EPERM ? KOF_CA_GAP_EPERM :
			   KOF_CA_GAP_ERROR, 1, "");
		return;
	}
	m->ledger.magic++;
	n = read(fd, f->magic, sizeof f->magic);
	if (n > 0)
		f->flags |= KOF_CA_FF_MAGIC;
	if (ioctl(fd, FS_IOC_GETFLAGS, &iflags) == 0) {
		f->attr = (uint32_t)iflags;
		f->attr_kind = KOF_CA_ATTR_LINUX_IFLAGS;
		f->flags |= KOF_CA_FF_ATTR;
	}
	close(fd);
}

int kofa_ca_stat_file(const struct kofa_ca_req *rq, uint32_t file)
{
	struct kof_ca_file *f = kof_ca_row_mut(rq->m, KOF_CA_E_FILE, file);
	char full[ACA_PATH];
	struct statx sx;

	if (!f || !kof_ca_join(full, sizeof full, rq->roots.fs, f->path))
		return 0;
	f->source = KOF_CA_SRC_FS;
	f->flags |= KOF_CA_FF_TRIED;
	if (statx(AT_FDCWD, full, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS | STATX_BTIME, &sx) != 0) {
		if (errno == EACCES || errno == EPERM)
			kof_ca_gap(rq->m, "files", "stat", KOF_CA_GAP_EPERM, 1, "");
		return 0;
	}
	f->flags |= KOF_CA_FF_EXISTS;
	f->size = sx.stx_size;
	f->ino = sx.stx_ino;
	f->dev = makedev(sx.stx_dev_major, sx.stx_dev_minor);
	f->mode = sx.stx_mode;
	f->uid = sx.stx_uid;
	f->gid = sx.stx_gid;
	f->nlink = sx.stx_nlink;
	f->atime_ns = ts_ns(&sx.stx_atime);
	f->mtime_ns = ts_ns(&sx.stx_mtime);
	f->ctime_ns = ts_ns(&sx.stx_ctime);
	if (sx.stx_mask & STATX_BTIME) {
		f->btime_ns = ts_ns(&sx.stx_btime);
		f->flags |= KOF_CA_FF_BTIME;
	}
	if (S_ISDIR(sx.stx_mode))
		f->flags |= KOF_CA_FF_DIR;
	if (S_ISLNK(sx.stx_mode))
		f->flags |= KOF_CA_FF_LINK;
	if (S_ISREG(sx.stx_mode) && ((sx.stx_mode & 0111) || f->package == KOF_CA_NONE)) {
		read_content_meta(rq->m, full, f);
		if ((sx.stx_mode & 0111) && lgetxattr(full, "security.capability", NULL, 0) >= 0)
			f->flags |= KOF_CA_FF_CAPS;
	}
	return 1;
}

/* A host path is the procfs or sysfs root of the request: not walked. */
static int is_pseudo(const struct kofa_ca_req *rq, const char *full)
{
	return (rq->roots.proc && !strcmp(full, rq->roots.proc)) || (rq->roots.sys && !strcmp(full, rq->roots.sys));
}

struct dstack {
	char   **path;
	uint32_t *row, *depth;
	uint32_t n, cap;
};

static int push(struct dstack *s, const char *p, uint32_t row, uint32_t depth)
{
	if (s->n == s->cap) {
		uint32_t nc = s->cap ? s->cap * 2u : 64u;
		char **np = realloc(s->path, (size_t)nc * sizeof *np);
		uint32_t *nr, *nd;

		if (!np)
			return 0;
		s->path = np;
		nr = realloc(s->row, (size_t)nc * sizeof *nr);
		if (!nr)
			return 0;
		s->row = nr;
		nd = realloc(s->depth, (size_t)nc * sizeof *nd);
		if (!nd)
			return 0;
		s->depth = nd;
		s->cap = nc;
	}
	s->path[s->n] = strdup(p);
	if (!s->path[s->n])
		return 0;
	s->row[s->n] = row;
	s->depth[s->n] = depth;
	s->n++;
	return 1;
}

static void walk_one(const struct kofa_ca_files_req *fq, const char *root_path, uint32_t *added)
{
	const struct kofa_ca_req *rq = &fq->base;
	struct dstack st;
	uint32_t root_row;

	memset(&st, 0, sizeof st);
	root_row = kof_ca_file_of(rq->m, root_path, "files");
	if (root_row == KOF_CA_NONE)
		return;
	if (!kofa_ca_stat_file(rq, root_row)) {
		kof_ca_gap(rq->m, "files", root_path, KOF_CA_GAP_ABSENT, 1, "root not found");
		return;
	}
	((struct kof_ca_file *)kof_ca_row_mut(rq->m, KOF_CA_E_FILE, root_row))->flags |= KOF_CA_FF_INVENTORY;
	if (!push(&st, root_path, root_row, 0))
		return;
	while (st.n) {
		char *dir;
		uint32_t drow, depth, i;
		char full[ACA_PATH];
		struct kof_ca_dir d;

		/* A directory is an item: its rows are written now, and a stop is seen between two of them. */
		kof_ca_flush(rq->m);
		if (kof_ca_stopped(rq->m)) {
			kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_STOPPED, st.n, "directories not walked");
			break;
		}
		dir = st.path[--st.n];
		drow = st.row[st.n];
		depth = st.depth[st.n];

		memset(&d, 0, sizeof d);
		if (!kof_ca_join(full, sizeof full, rq->roots.fs, dir) || kof_ca_list_dir(full, &d) != 0) {
			if (d.err == EACCES || d.err == EPERM)
				kof_ca_gap(rq->m, "files", "readdir", KOF_CA_GAP_EPERM, 1, "");
			kof_ca_dir_free(&d);
			free(dir);
			continue;
		}
		for (i = 0; i < d.n; i++) {
			char hp[ACA_PATH], hfull[ACA_PATH];
			uint32_t row;
			struct kof_ca_file *f;
			size_t dl = strlen(dir);

			if (rq->m->ledger.files >= rq->m->budget.max_files) {
				kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_BUDGET, d.n - i, "max_files");
				break;
			}
			if (snprintf(hp, sizeof hp, "%s%s%s", dir, dl && dir[dl - 1] == '/' ? "" : "/",
				     d.names[i]) >= (int)sizeof hp) {
				kof_ca_gap(rq->m, "files", "path", KOF_CA_GAP_ERROR, 1, "path too long");
				continue;
			}
			if (kof_ca_join(hfull, sizeof hfull, rq->roots.fs, hp) && is_pseudo(rq, hfull))
				continue;
			if (fq->skip && !strcmp(hfull, fq->skip)) {
				kof_ca_gap(rq->m, "files", hp, KOF_CA_GAP_SELF, 1, "this run's own report directory: not walked");
				continue;
			}
			row = kof_ca_file_of(rq->m, hp, "files");
			if (row == KOF_CA_NONE)
				break;
			rq->m->ledger.files++;
			(*added)++;
			if (!kofa_ca_stat_file(rq, row))
				continue;
			f = kof_ca_row_mut(rq->m, KOF_CA_E_FILE, row);
			f->flags |= KOF_CA_FF_INVENTORY;
			f->parent = drow;
			if ((f->flags & KOF_CA_FF_DIR) && !(f->flags & KOF_CA_FF_LINK)) {
				if (depth + 1 >= rq->m->budget.max_depth)
					kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_BUDGET, 1, "max_depth");
				else if (!push(&st, hp, row, depth + 1))
					kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_BUDGET, 1, "no memory");
			}
		}
		kof_ca_dir_free(&d);
		free(dir);
	}
	while (st.n)
		free(st.path[--st.n]);
	free(st.path);
	free(st.row);
	free(st.depth);
}

uint32_t kofa_ca_files(const struct kofa_ca_files_req *rq)
{
	static const char *const def[] = { "/" };
	const char *const *paths = rq->paths && rq->n_paths ? rq->paths : def;
	uint32_t n = rq->paths && rq->n_paths ? rq->n_paths : 1, i, added = 0;

	for (i = 0; i < n; i++)
		walk_one(rq, paths[i], &added);
	return added;
}
