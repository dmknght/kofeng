/*
 * ca_anom_fs.c - the file and attribute (F-*, X-8, A-H*) and timestamp (TS-*) anomaly APIs (ca_anom.h).
 *
 * Most of these are HOST-RELATIVE (class 3): a file is compared with its own siblings or with the files of
 * the same extension on this host, never with a list. The thresholds are struct kof_ca_params.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_int.h"
#include "cautil.h"
#include "kofevt.h"

#define NS 1000000000LL

/* The children of every directory row, built once: ord[start[d] .. start[d + 1]) are d's children. */
struct sibs {
	uint32_t *start, *ord;
	uint32_t  n;
};

static int sibs_build(const struct kof_ca_model *m, struct sibs *s)
{
	uint32_t n = kof_ca_count(m, KOF_CA_E_FILE), i, *fill;

	memset(s, 0, sizeof s[0]);
	s->n = n;
	s->start = calloc((size_t)n + 1, sizeof *s->start);
	s->ord = malloc((size_t)(n ? n : 1) * sizeof *s->ord);
	fill = calloc((size_t)n + 1, sizeof *fill);
	if (!s->start || !s->ord || !fill) {
		free(s->start);
		free(s->ord);
		free(fill);
		memset(s, 0, sizeof s[0]);
		return 0;
	}
	for (i = 0; i < n; i++) {
		uint32_t p = ((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, i))->parent;

		if (p < n)
			s->start[p + 1]++;
	}
	for (i = 0; i < n; i++)
		s->start[i + 1] += s->start[i];
	for (i = 0; i < n; i++) {
		uint32_t p = ((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, i))->parent;

		if (p < n)
			s->ord[s->start[p] + fill[p]++] = i;
	}
	free(fill);
	return 1;
}

static void sibs_free(struct sibs *s)
{
	free(s->start);
	free(s->ord);
}

static void fd_begin(struct ca_fd *f, const char *rule, const char *title, uint8_t cls, uint32_t id)
{
	memset(f, 0, sizeof *f);
	f->rule = rule;
	f->title = title;
	f->cls = cls;
	f->ent = KOF_CA_E_FILE;
	f->id = id;
}

static int is_reg(const struct kof_ca_file *f)
{
	if (!(f->flags & KOF_CA_FF_EXISTS) || (f->flags & (KOF_CA_FF_DIR | KOF_CA_FF_LINK)))
		return 0;
	return f->attr_kind == KOF_CA_ATTR_WIN || (f->mode & 0170000) == 0100000;
}

static int exec_magic(const struct kof_ca_file *f)
{
	return (f->flags & KOF_CA_FF_MAGIC) && kof_ca_magic_exec(f->magic);
}

static int hidden_attr(const struct kof_ca_file *f)
{
	if (f->attr_kind == KOF_CA_ATTR_WIN)
		return (f->attr & 0x6u) != 0;   /* FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM */
	return kof_ca_basename(f->path)[0] == '.';
}

/* ---- extensions (F-2) ------------------------------------------------------------------------------ */

struct ext_row {
	char     ext[16];
	uint32_t total, exec;
};

struct ext_tab {
	struct ext_row *r;
	uint32_t        cap;   /* a power of two */
};

static uint32_t ext_hash(const char *e)
{
	uint32_t h = 2166136261u;

	while (*e)
		h = (h ^ (uint8_t)*e++) * 16777619u;
	return h;
}

static struct ext_row *ext_slot(struct ext_tab *t, const char *e)
{
	uint32_t i;

	for (i = ext_hash(e) & (t->cap - 1);; i = (i + 1) & (t->cap - 1)) {
		if (!t->r[i].ext[0]) {
			snprintf(t->r[i].ext, sizeof t->r[i].ext, "%s", e);
			return &t->r[i];
		}
		if (!strcmp(t->r[i].ext, e))
			return &t->r[i];
	}
}

/* ---- files ------------------------------------------------------------------------------------------- */

uint32_t kof_ca_anom_file(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	const struct kof_ca_params *pa = &m->params;
	uint32_t n = kof_ca_count(m, KOF_CA_E_FILE), i, added = 0;
	int pk = ca_have_packages(m);
	struct sibs sb;
	struct ext_tab et;

	if (!sibs_build(m, &sb))
		return 0;
	/* The extension table: as many slots as twice the files with magic, at least 64. */
	et.cap = 64;
	while (et.cap < 2 * n && et.cap < (1u << 24))
		et.cap <<= 1;
	et.r = calloc(et.cap, sizeof *et.r);
	if (et.r) {
		uint32_t used = 0;

		for (i = 0; i < n && used + 1 < et.cap; i++) {
			const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);
			char e[16];
			struct ext_row *r;

			if (!is_reg(f) || !(f->flags & KOF_CA_FF_MAGIC))
				continue;
			ca_ext(kof_ca_basename(f->path), e, sizeof e);
			if (!e[0])
				continue;
			r = ext_slot(&et, e);
			if (r->total == 0)
				used++;
			r->total++;
			r->exec += exec_magic(f) ? 1u : 0u;
		}
	}
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);
		const char *base = kof_ca_basename(f->path);
		char why[128];
		struct ca_fd d;
		int unowned = pk ? f->package == KOF_CA_NONE : f->attr_kind == KOF_CA_ATTR_WIN;

		if (!(f->flags & KOF_CA_FF_EXISTS))
			continue;
		/* F-3: a name a listing does not show as it is. */
		if (base[0] && kof_ca_name_hidden(base, why, sizeof why)) {
			fd_begin(&d, "F-3", "file name hides characters", 2, i);
			d.technique = "T1036.002";
			snprintf(d.why, sizeof d.why, "%s: %s", f->path, why);
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "path");
			added += ca_fd_add(m, &d);
			/* X-8: a sibling whose visible name is the same. */
			if (f->parent < sb.n) {
				char vis[1024], vis2[1024];
				uint32_t k;

				kof_ca_name_visible(base, vis, sizeof vis);
				for (k = sb.start[f->parent]; k < sb.start[f->parent + 1]; k++) {
					uint32_t o = sb.ord[k];
					const char *b2;

					if (o == i)
						continue;
					b2 = kof_ca_basename(ca_file(m, o)->path);
					kof_ca_name_visible(b2, vis2, sizeof vis2);
					if (!strcmp(vis, vis2) && strcmp(base, b2)) {
						fd_begin(&d, "X-8", "two files read as one name in a directory", 2, i);
						d.technique = "T1036";
						snprintf(d.why, sizeof d.why, "'%s' beside '%s'", f->path, ca_file(m, o)->path);
						ca_fd_ev(&d, KOF_CA_E_FILE, i, "path");
						ca_fd_ev(&d, KOF_CA_E_FILE, o, "path");
						added += ca_fd_add(m, &d);
						break;
					}
				}
			}
		}
		if (!is_reg(f))
			continue;
		/* F-2: executable bytes under an extension this host otherwise uses for something else. */
		if (et.r && exec_magic(f)) {
			char e[16];

			ca_ext(base, e, sizeof e);
			if (e[0]) {
				struct ext_row *r = ext_slot(&et, e);

				if (r->total >= pa->ext_min && r->exec * 100u < (uint64_t)pa->ext_exec_pct_max * r->total) {
					fd_begin(&d, "F-2", "executable content behind another kind's extension", 3, i);
					d.technique = "T1036.008";
					d.prevalence = r->exec;
					snprintf(d.why, sizeof d.why, ".%s: %u of %u such files on this host are executable",
						 e, r->exec, r->total);
					ca_fd_ev(&d, KOF_CA_E_FILE, i, "magic");
					ca_fd_ev(&d, KOF_CA_E_FILE, i, "path");
					added += ca_fd_add(m, &d);
				}
			}
		}
		/* F-1: an executable no package owns, in a directory everyone may write. */
		if (pk && exec_magic(f) && f->package == KOF_CA_NONE) {
			const struct kof_ca_file *dir = ca_file(m, ca_dir_of(m, i));

			if (dir && dir->attr_kind != KOF_CA_ATTR_WIN && (dir->mode & 0002)) {
				fd_begin(&d, "F-1", "unowned executable in a world-writable directory", 3, i);
				d.technique = "T1036";
				snprintf(d.why, sizeof d.why, "%s", f->path);
				ca_fd_ev(&d, KOF_CA_E_FILE, i, "magic");
				ca_fd_ev(&d, KOF_CA_E_FILE, ca_dir_of(m, i), "mode");
				added += ca_fd_add(m, &d);
			}
		}
		/* F-5: set-id bits or file capabilities on a program no package owns. */
		if (pk && f->package == KOF_CA_NONE && f->attr_kind != KOF_CA_ATTR_WIN &&
		    ((f->mode & 06000) || (f->flags & KOF_CA_FF_CAPS))) {
			fd_begin(&d, "F-5", "set-id or capability program no package owns", 3, i);
			d.technique = "T1548.001";
			snprintf(d.why, sizeof d.why, "%s mode %o%s", f->path, f->mode & 07777,
				 (f->flags & KOF_CA_FF_CAPS) ? " + security.capability" : "");
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "mode");
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "package");
			added += ca_fd_add(m, &d);
		}
		/* A-H7: immutable or append-only (chattr +i / +a), which keeps a file from being removed. */
		if (pk && f->package == KOF_CA_NONE && f->attr_kind == KOF_CA_ATTR_LINUX_IFLAGS &&
		    (f->attr & 0x30u)) {
			fd_begin(&d, "A-H7", "immutable or append-only file no package owns", 3, i);
			d.technique = "T1222.002";
			snprintf(d.why, sizeof d.why, "%s flags 0x%x", f->path, f->attr);
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "attr");
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "package");
			added += ca_fd_add(m, &d);
		}
		/* A-H1: hidden (dot name, or Hidden/System) and executable, and nothing installed it. */
		if (exec_magic(f) && hidden_attr(f) && unowned) {
			fd_begin(&d, "A-H1", "hidden executable", 3, i);
			d.technique = "T1564.001";
			snprintf(d.why, sizeof d.why, "%s", f->path);
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "magic");
			ca_fd_ev(&d, KOF_CA_E_FILE, i, f->attr_kind == KOF_CA_ATTR_WIN ? "attr" : "path");
			added += ca_fd_add(m, &d);
		}
	}
	/* A-H2: Hidden + System together where the directory's other entries do not carry both. */
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);
		uint32_t k, sib = 0, hs = 0;
		struct ca_fd d;

		if (f->attr_kind != KOF_CA_ATTR_WIN || (f->attr & 0x6u) != 0x6u || f->parent >= sb.n)
			continue;
		for (k = sb.start[f->parent]; k < sb.start[f->parent + 1]; k++) {
			const struct kof_ca_file *o = ca_file(m, sb.ord[k]);

			if (sb.ord[k] == i)
				continue;
			sib++;
			hs += (o->attr & 0x6u) == 0x6u ? 1u : 0u;
		}
		if (sib < pa->sib_min || hs * 100u > (uint64_t)(100u - pa->sib_share_pct) * sib)
			continue;
		fd_begin(&d, "A-H2", "super-hidden entry among ordinary siblings", 3, i);
		d.technique = "T1564.001";
		d.prevalence = hs;
		snprintf(d.why, sizeof d.why, "%s: Hidden+System; %u of %u siblings are", f->path, hs, sib);
		ca_fd_ev(&d, KOF_CA_E_FILE, i, "attr");
		ca_fd_ev(&d, KOF_CA_E_FILE, f->parent, "path");
		added += ca_fd_add(m, &d);
	}
	free(et.r);
	sibs_free(&sb);
	return added;
}

/* ---- time ------------------------------------------------------------------------------------------- */

static int cmp_i64(const void *a, const void *b)
{
	int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;

	return x < y ? -1 : x > y;
}

uint32_t kof_ca_anom_time(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	const struct kof_ca_params *pa = &m->params;
	const struct kof_ca_host *h = kof_ca_row(m, KOF_CA_E_HOST, 0);
	uint32_t n = kof_ca_count(m, KOF_CA_E_FILE), i, added = 0;
	int64_t slack = (int64_t)pa->ts_slack_s * NS;
	int pk = ca_have_packages(m);
	struct sibs sb;
	int64_t *tmp = NULL;

	if (!sibs_build(m, &sb))
		return 0;
	tmp = malloc((size_t)(n ? n : 1) * sizeof *tmp);
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);
		int posix = f->attr_kind != KOF_CA_ATTR_WIN;
		struct ca_fd d;
		uint32_t k, sib = 0, same = 0;

		if (!(f->flags & KOF_CA_FF_EXISTS))
			continue;
		/* TS-3: a time later than the collection itself. */
		if (h && h->collected_ns) {
			int64_t lim = h->collected_ns + (int64_t)pa->future_slack_s * NS;
			const char *fld = f->mtime_ns > lim ? "mtime_ns" : f->ctime_ns > lim ? "ctime_ns" :
					  f->btime_ns > lim ? "btime_ns" : NULL;

			if (fld) {
				fd_begin(&d, "TS-3", "timestamp in the future", 1, i);
				d.technique = "T1070.006";
				snprintf(d.why, sizeof d.why, "%s: %s later than the collection", f->path, fld);
				ca_fd_ev(&d, KOF_CA_E_FILE, i, fld);
				ca_fd_ev(&d, KOF_CA_E_HOST, 0, "collected_ns");
				added += ca_fd_add(m, &d);
			}
		}
		if (!posix)
			continue;
		/* TS-1: a change of content sets ctime too, and nothing but the kernel sets ctime. */
		if (f->ctime_ns && f->mtime_ns > f->ctime_ns + slack) {
			fd_begin(&d, "TS-1", "modified after its last status change", 1, i);
			d.technique = "T1070.006";
			snprintf(d.why, sizeof d.why, "%s: mtime after ctime", f->path);
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "mtime_ns");
			ca_fd_ev(&d, KOF_CA_E_FILE, i, "ctime_ns");
			added += ca_fd_add(m, &d);
		}
		/* TS-4: a time only the system writes, before the system was installed. */
		if (h && h->install_ns && ((f->ctime_ns && f->ctime_ns + slack < h->install_ns) ||
					    ((f->flags & KOF_CA_FF_BTIME) && f->btime_ns + slack < h->install_ns))) {
			fd_begin(&d, "TS-4", "system-written time before the install", 2, i);
			d.technique = "T1070.006";
			snprintf(d.why, sizeof d.why, "%s", f->path);
			ca_fd_ev(&d, KOF_CA_E_FILE, i, f->ctime_ns + slack < h->install_ns ? "ctime_ns" : "btime_ns");
			ca_fd_ev(&d, KOF_CA_E_HOST, 0, "install_ns");
			added += ca_fd_add(m, &d);
		}
		if (f->parent >= sb.n || (f->flags & KOF_CA_FF_DIR))
			continue;
		/* TS-2: born after its displayed modification, where its siblings are not. */
		if ((f->flags & KOF_CA_FF_BTIME) && f->btime_ns > f->mtime_ns + slack && (!pk || f->package == KOF_CA_NONE)) {
			for (k = sb.start[f->parent]; k < sb.start[f->parent + 1]; k++) {
				const struct kof_ca_file *o = ca_file(m, sb.ord[k]);

				if (sb.ord[k] == i || !(o->flags & KOF_CA_FF_BTIME) || (o->flags & KOF_CA_FF_DIR))
					continue;
				sib++;
				same += o->btime_ns > o->mtime_ns + slack ? 1u : 0u;
			}
			if (sib >= pa->sib_min && same * 100u <= (uint64_t)(100u - pa->sib_share_pct) * sib) {
				fd_begin(&d, "TS-2", "created after its shown modification time", 2, i);
				d.technique = "T1070.006";
				d.prevalence = same;
				snprintf(d.why, sizeof d.why, "%s: btime after mtime; %u of %u siblings alike", f->path,
					 same, sib);
				ca_fd_ev(&d, KOF_CA_E_FILE, i, "btime_ns");
				ca_fd_ev(&d, KOF_CA_E_FILE, i, "mtime_ns");
				added += ca_fd_add(m, &d);
			}
		}
		/* TS-5: a whole-second mtime among neighbours whose times carry fractions. */
		if (f->mtime_ns && f->mtime_ns % NS == 0) {
			sib = same = 0;
			for (k = sb.start[f->parent]; k < sb.start[f->parent + 1]; k++) {
				const struct kof_ca_file *o = ca_file(m, sb.ord[k]);

				if (sb.ord[k] == i || !(o->flags & KOF_CA_FF_EXISTS))
					continue;
				sib++;
				same += o->mtime_ns % NS != 0 ? 1u : 0u;
			}
			if (sib >= pa->sib_min && same * 100u >= (uint64_t)pa->sib_share_pct * sib) {
				fd_begin(&d, "TS-5", "whole-second time among sub-second neighbours", 3, i);
				d.technique = "T1070.006";
				d.prevalence = sib - same;
				snprintf(d.why, sizeof d.why, "%s: %u of %u siblings have fractions", f->path, same, sib);
				ca_fd_ev(&d, KOF_CA_E_FILE, i, "mtime_ns");
				added += ca_fd_add(m, &d);
			}
		}
		/* TS-6: the newest inode of its directory showing a modification older than most siblings, on a
		 * filesystem without birth times (where TS-2 cannot speak). */
		if (tmp && !(f->flags & KOF_CA_FF_BTIME) && f->ino) {
			uint32_t c = 0, newest = 1;

			for (k = sb.start[f->parent]; k < sb.start[f->parent + 1]; k++) {
				const struct kof_ca_file *o = ca_file(m, sb.ord[k]);

				if (sb.ord[k] == i || !(o->flags & KOF_CA_FF_EXISTS) || o->dev != f->dev)
					continue;
				if (o->ino >= f->ino)
					newest = 0;
				tmp[c++] = o->mtime_ns;
			}
			if (newest && c >= pa->sib_min) {
				qsort(tmp, c, sizeof *tmp, cmp_i64);
				if (f->mtime_ns < tmp[c / 2] && f->ctime_ns > tmp[c - 1]) {
					fd_begin(&d, "TS-6", "newest inode with an old modification time", 3, i);
					d.technique = "T1070.006";
					snprintf(d.why, sizeof d.why, "%s: highest inode of %u siblings, mtime below their median",
						 f->path, c);
					ca_fd_ev(&d, KOF_CA_E_FILE, i, "ino");
					ca_fd_ev(&d, KOF_CA_E_FILE, i, "mtime_ns");
					ca_fd_ev(&d, KOF_CA_E_FILE, i, "ctime_ns");
					added += ca_fd_add(m, &d);
				}
			}
		}
	}
	free(tmp);
	sibs_free(&sb);
	return added;
}
