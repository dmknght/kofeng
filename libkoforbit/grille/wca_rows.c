/*
 * wca_rows.c - the W_ENDPOINT rows that are not startup: the process sweep's row makers (reading grille's
 * own words, KOFW_PF_* and KOFW_RGF_*, never re-deriving them - collect_spec.md C0), the user rows, a file's
 * metadata through the source, and the collect stage over a source. Host-pure.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wca.h"
#include "wca_int.h"
#include "wproc_proc.h"
#include "wproc_region.h"
#include "kofevt.h"
#include "kofproc.h"

static const char *dup_or_empty(struct kof_ca_model *m, const char *s)
{
	const char *r = kof_ca_str(m, s ? s : "");

	if (!r) {
		kof_ca_gap(m, "proc", "string", KOF_CA_GAP_BUDGET, 1, "max_arena");
		return "";
	}
	return r;
}

uint32_t kofw_ca_proc_row(const struct kof_ca_proc_req *rq)
{
	const struct kof_proc_build *b = rq->b;
	const struct kofw_proc *w = b->plat;
	struct kof_ca_process *p;
	uint32_t id;

	p = kof_ca_add(rq->m, KOF_CA_E_PROCESS, "proc", &id);
	if (!p)
		return KOF_CA_NONE;
	p->source = KOF_CA_SRC_USER_API;
	p->platform = KOF_PLAT_WINDOWS;
	p->pid = b->pid;
	p->ppid = b->ppid;
	p->start_time = b->start_time;
	p->exe = dup_or_empty(rq->m, b->exe);
	p->comm = dup_or_empty(rq->m, b->comm);
	p->cmdline = dup_or_empty(rq->m, b->cmdline);
	if (w) {
		p->plat_flags = w->flags;
		if (w->flags & KOFW_PF_ELEVATED)
			p->flags |= KOF_CA_PF_ELEVATED;
		if (w->flags & KOFW_PF_WOW64)
			p->flags |= KOF_CA_PF_WOW64;
	}
	if (b->flags & KOF_PROC_F_EXE_ON_DISK)
		p->flags |= KOF_CA_PF_EXE_ON_DISK;
	if (b->exe && b->exe[0] && (b->flags & KOF_PROC_F_EXE_ON_DISK))
		p->exe_file = kof_ca_file_of(rq->m, b->exe, "proc");
	/* No socket inodes on Windows: the owner join is the TCP table's owner pid (later phase). */
	rq->m->sock_owner_incomplete++;
	return id;
}

uint32_t kofw_ca_region_row(const struct kof_ca_region_req *rq)
{
	const struct kofw_region *g = rq->it->plat;
	struct kof_ca_region *r;
	uint32_t id;

	if (!g)
		return KOF_CA_NONE;
	r = kof_ca_add(rq->m, KOF_CA_E_REGION, "proc", &id);
	if (!r)
		return KOF_CA_NONE;
	r->source = KOF_CA_SRC_USER_API;
	r->proc = rq->proc;
	r->base = g->base;
	r->size = g->size;
	r->plat_flags = g->flags;
	if (g->flags & KOFW_RGF_EXEC)        r->flags |= KOF_CA_RG_EXEC;
	if (g->flags & KOFW_RGF_WRITE)       r->flags |= KOF_CA_RG_WRITE;
	if (g->flags & KOFW_RGF_RWX)         r->flags |= KOF_CA_RG_WX;
	if (g->flags & KOFW_RGF_UNBACKED)    r->flags |= KOF_CA_RG_UNBACKED;
	if (g->flags & KOFW_RGF_PE)          r->flags |= KOF_CA_RG_PE;
	if (g->flags & KOFW_RGF_DIRTY_IMAGE) r->flags |= KOF_CA_RG_DIRTY_CODE;
	if (g->flags & KOFW_RGF_DATA_EXEC)   r->flags |= KOF_CA_RG_DATA_EXEC;
	if (g->flags & KOFW_RGF_UNLINKED)    r->flags |= KOF_CA_RG_UNLINKED;
	if (g->flags & KOFW_RGF_THREAD)      r->flags |= KOF_CA_RG_THREAD;
	if (g->kind == KOFW_RGN_IMAGE)       r->flags |= KOF_CA_RG_IMAGE;
	r->path = dup_or_empty(rq->m, g->path);
	r->label = dup_or_empty(rq->m, rq->it->label);
	if (g->path && g->path[0])
		r->file = kof_ca_file_of(rq->m, g->path, "proc");
	return id;
}

uint32_t kofw_ca_users(const struct kofw_ca_req *rq)
{
	struct whives hv;
	uint32_t i, n = 0;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		struct kof_ca_user *u;
		uint32_t id;

		if (hv.h[i].kind != KOFW_CA_HIVE_USER)
			continue;
		u = kof_ca_add(rq->m, KOF_CA_E_USER, "users", &id);
		if (!u)
			break;
		u->source = KOF_CA_SRC_REGISTRY;
		u->name = dup_or_empty(rq->m, hv.h[i].user);
		u->sid = dup_or_empty(rq->m, hv.h[i].sid);
		u->home = dup_or_empty(rq->m, hv.h[i].profile);
		u->shell = dup_or_empty(rq->m, hv.h[i].how);
		u->hive = hv.h[i].id;
		n++;
	}
	return n;
}

int kofw_ca_stat_file(const struct kofw_ca_req *rq, uint32_t file)
{
	struct kof_ca_file *f = kof_ca_row_mut(rq->m, KOF_CA_E_FILE, file);
	struct kofw_ca_dirent e;

	if (!f || !rq->src->stat)
		return 0;
	f->flags |= KOF_CA_FF_TRIED;
	memset(&e, 0, sizeof e);
	if (rq->src->stat(rq->src->self, f->path, &e) != 0)
		return 0;
	f->source = KOF_CA_SRC_FS;
	f->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_ATTR;
	f->size = e.size;
	f->attr = e.attr;
	f->attr_kind = KOF_CA_ATTR_WIN;
	/* Windows' creation time is a birth time; there is no status-change time through this API. */
	f->btime_ns = e.ctime_ns;
	if (e.ctime_ns)
		f->flags |= KOF_CA_FF_BTIME;
	f->atime_ns = e.atime_ns;
	f->mtime_ns = e.mtime_ns;
	if (e.attr & 0x10u)
		f->flags |= KOF_CA_FF_DIR;
	if (e.owner_sid && e.owner_sid[0])
		f->owner_sid = dup_or_empty(rq->m, e.owner_sid);
	return 1;
}

/* ---- the metadata inventory through the source (API view; the raw $MFT view is a later phase) ---- */

struct inv_ctx {
	const struct kofw_ca_req *rq;
	uint32_t parent;
	uint32_t depth;
	struct wnames sub;
	uint32_t *sub_rows;
	uint32_t  sub_cap;
	int stop;
};

static int inv_cb(void *u, const struct kofw_ca_dirent *e)
{
	struct inv_ctx *c = u;
	struct kof_ca_model *m = c->rq->m;
	const struct kof_ca_file *d = kof_ca_row(m, KOF_CA_E_FILE, c->parent);
	char p[WCA_PATH];
	uint32_t row;
	struct kof_ca_file *f;

	if (!e->name || !strcmp(e->name, ".") || !strcmp(e->name, ".."))
		return 1;
	if (m->ledger.files >= m->budget.max_files) {
		kof_ca_gap(m, "files", "inventory", KOF_CA_GAP_BUDGET, 1, "max_files");
		c->stop = 1;
		return 0;
	}
	if (!d || !wca_keycat(p, sizeof p, d->path, e->name))
		return 1;
	/* Windows paths compare without case. */
	if (c->rq->skip && strlen(p) == strlen(c->rq->skip) && kof_ca_prefix_ci(p, strlen(p), c->rq->skip)) {
		kof_ca_gap(m, "files", p, KOF_CA_GAP_SELF, 1, "this run's own report directory: not walked");
		return 1;
	}
	row = kof_ca_file_of(m, p, "files");
	if (row == KOF_CA_NONE) {
		c->stop = 1;
		return 0;
	}
	m->ledger.files++;
	f = kof_ca_row_mut(m, KOF_CA_E_FILE, row);
	f->source = KOF_CA_SRC_FS;
	f->flags |= KOF_CA_FF_EXISTS | KOF_CA_FF_ATTR | KOF_CA_FF_INVENTORY | KOF_CA_FF_TRIED;
	f->attr_kind = KOF_CA_ATTR_WIN;
	f->attr = e->attr;
	f->size = e->size;
	f->atime_ns = e->atime_ns;
	f->mtime_ns = e->mtime_ns;
	f->btime_ns = e->ctime_ns;
	if (e->ctime_ns)
		f->flags |= KOF_CA_FF_BTIME;
	f->parent = c->parent;
	if (e->owner_sid && e->owner_sid[0])
		f->owner_sid = dup_or_empty(m, e->owner_sid);
	if (e->attr & 0x10u) {
		f->flags |= KOF_CA_FF_DIR;
		/* A reparse point (junction, symlink) is listed and not entered: no loop, no second copy. */
		if (!(e->attr & 0x400u)) {
			/* KNOWN DEFECT INVENTORY-SUBDIR (2026-12-15, R) [sev M]: inv_cb silently skips a subtree on allocation failure and grows an unused pointer array per directory.
			 * Trigger: either realloc fails. Returning success leaves the child out of the recursion list without recording a gap.
			 * Fix: Keep just a count and the geometrically grown sub_rows array. Record a gap if growing it fails. */
			if (c->sub.cnt == c->sub_cap) {
				uint32_t nc = c->sub_cap ? c->sub_cap * 2u : 16u;
				uint32_t *nr = realloc(c->sub_rows, (size_t)nc * sizeof *nr);

				if (!nr)
					return 1;
				c->sub_rows = nr;
				c->sub_cap = nc;
			}
			c->sub_rows[c->sub.cnt] = row;
			{
				char **nn = realloc(c->sub.n, (size_t)(c->sub.cnt + 1) * sizeof *nn);

				if (!nn)
					return 1;
				c->sub.n = nn;
				c->sub.n[c->sub.cnt] = NULL;
				c->sub.cnt++;
			}
		}
	}
	return 1;
}

static void inv_dir(const struct kofw_ca_req *rq, uint32_t row, uint32_t depth)
{
	struct inv_ctx c;
	const struct kof_ca_file *d = kof_ca_row(rq->m, KOF_CA_E_FILE, row);
	uint32_t i;
	int st;

	if (!d || !rq->src->list_dir)
		return;
	/* A directory is an item: its rows are written now, and a stop is seen between two of them. */
	kof_ca_flush(rq->m);
	if (kof_ca_stopped(rq->m)) {
		kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_STOPPED, 1, "directories not walked");
		return;
	}
	if (depth >= rq->m->budget.max_depth) {
		kof_ca_gap(rq->m, "files", "inventory", KOF_CA_GAP_BUDGET, 1, "max_depth");
		return;
	}
	memset(&c, 0, sizeof c);
	c.rq = rq;
	c.parent = row;
	c.depth = depth;
	st = rq->src->list_dir(rq->src->self, d->path, inv_cb, &c);
	if (st == KOFW_CA_EPERM)
		kof_ca_gap(rq->m, "files", "readdir", KOF_CA_GAP_EPERM, 1, "");
	for (i = 0; i < c.sub.cnt && !c.stop; i++)
		inv_dir(rq, c.sub_rows[i], depth + 1);
	free(c.sub.n);
	free(c.sub_rows);
}

uint32_t kofw_ca_files(const struct kofw_ca_req *rq, const char *const *roots, uint32_t n_roots)
{
	uint32_t before = kof_ca_count(rq->m, KOF_CA_E_FILE), i;

	for (i = 0; i < n_roots; i++) {
		uint32_t row = kof_ca_file_of(rq->m, roots[i], "files");

		if (row == KOF_CA_NONE)
			break;
		if (!kofw_ca_stat_file(rq, row)) {
			kof_ca_gap(rq->m, "files", roots[i], KOF_CA_GAP_ABSENT, 1, "root not found");
			continue;
		}
		((struct kof_ca_file *)kof_ca_row_mut(rq->m, KOF_CA_E_FILE, row))->flags |= KOF_CA_FF_INVENTORY;
		inv_dir(rq, row, 0);
	}
	return kof_ca_count(rq->m, KOF_CA_E_FILE) - before;
}

/*
 * The collect stage over a source. The order is collect_spec.md 0.1: the host row first, then (after the
 * sweep, which kof_ca_collect runs between the two calls) the accounts and the startup. The file inventory,
 * the sockets and the drivers of Windows are a later phase and say so in gap rows.
 */
int kofw_ca_collect_src(const struct kof_ca_collect_req *rq, const struct kofw_ca_src *src,
			struct kof_ca_collect_res *res)
{
	struct kofw_ca_req r;
	uint32_t want = rq->plan ? rq->plan->strategies : 0, only = rq->only ? rq->only : 0xffffffffu;

	want &= only;
	r.m = rq->m;
	r.src = src;
	r.skip = rq->skip;
	if ((want & KOF_CA_S_INVENTORY) && kof_ca_begin(rq->m, "host")) {
		struct kof_ca_host *h = kof_ca_add(rq->m, KOF_CA_E_HOST, "host", NULL);

		if (h) {
			h->platform = KOF_PLAT_WINDOWS;
			h->source = KOF_CA_SRC_REGISTRY;
		}
		res->ran |= KOF_CA_S_INVENTORY;
		kof_ca_stage(rq->m, "host", 1);
	}
	if (want & KOF_CA_S_NET)
		kof_ca_gap(rq->m, "sockets", "tcp/udp tables", KOF_CA_GAP_UNSUPPORTED, 1, "later phase on Windows");
	if (want & KOF_CA_S_KMOD)
		kof_ca_gap(rq->m, "kmods", "driver list", KOF_CA_GAP_UNSUPPORTED, 1,
			   "later phase on Windows (driver services are startup rows)");
	if (want & KOF_CA_S_PACKAGES)
		kof_ca_gap(rq->m, "packages", "Uninstall keys / MSI", KOF_CA_GAP_UNSUPPORTED, 1, "later phase");
	if ((want & KOF_CA_S_USERS) && kof_ca_begin(rq->m, "users")) {
		kofw_ca_users(&r);
		res->ran |= KOF_CA_S_USERS;
		kof_ca_stage(rq->m, "users", 1);
	}
	if ((want & KOF_CA_S_STARTUP) && kof_ca_begin(rq->m, "startup")) {
		kofw_ca_startup(&r);
		res->ran |= KOF_CA_S_STARTUP;
		kof_ca_stage(rq->m, "startup", 1);
	}
	if ((want & KOF_CA_S_FILES) && kof_ca_begin(rq->m, "files")) {
		static const char *const def[] = { "C:" };

		/* The API view. TODO(owner): the raw $MFT view (FN times, deleted records) is an engine parser of a
		 * later phase; the collector will only hand it the bytes. */
		kofw_ca_files(&r, rq->file_roots && rq->n_file_roots ? rq->file_roots : def,
			      rq->file_roots && rq->n_file_roots ? rq->n_file_roots : 1);
		kof_ca_gap(rq->m, "files", "$MFT", KOF_CA_GAP_UNSUPPORTED, 1, "later phase: raw NTFS view");
		res->ran |= KOF_CA_S_FILES;
		kof_ca_stage(rq->m, "files", 1);
	}
	return 0;
}
