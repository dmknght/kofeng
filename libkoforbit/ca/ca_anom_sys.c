/*
 * ca_anom_sys.c - the startup (S-*), socket (N-*), kernel module (K-*) and engine (E-*) anomaly APIs
 * (ca_anom.h).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_int.h"
#include "cautil.h"
#include "kofevt.h"

static void fd_begin(struct ca_fd *f, const char *rule, const char *title, uint8_t cls, uint8_t ent, uint32_t id)
{
	memset(f, 0, sizeof *f);
	f->rule = rule;
	f->title = title;
	f->cls = cls;
	f->ent = ent;
	f->id = id;
}

/* The entry runs for the machine (no user, or root), so what it runs runs privileged. */
static int machine_scope(const struct kof_ca_persist *p)
{
	return !(p->flags & KOF_CA_PER_USER_SCOPE) && (!p->user[0] || !strcmp(p->user, "root"));
}

/* Per directory row: how many regular files it holds and how many of them a package owns (one pass). */
struct dir_counts {
	uint32_t *sib, *owned;
};

static int dir_counts_build(const struct kof_ca_model *m, struct dir_counts *d)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_FILE);

	d->sib = calloc((size_t)n + 1, sizeof *d->sib);
	d->owned = calloc((size_t)n + 1, sizeof *d->owned);
	if (!d->sib || !d->owned) {
		free(d->sib);
		free(d->owned);
		d->sib = d->owned = NULL;
		return 0;
	}
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *o = kof_ca_row(m, KOF_CA_E_FILE, i);

		if (o->parent >= n || !(o->flags & KOF_CA_FF_EXISTS) || (o->flags & KOF_CA_FF_DIR))
			continue;
		d->sib[o->parent]++;
		d->owned[o->parent] += o->package != KOF_CA_NONE ? 1u : 0u;
	}
	return 1;
}

uint32_t kof_ca_anom_startup(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	const struct kof_ca_params *pa = &m->params;
	uint32_t n = kof_ca_count(m, KOF_CA_E_PERSIST), i, added = 0;
	int pk = ca_have_packages(m);
	struct dir_counts dc;

	if (!dir_counts_build(m, &dc))
		pk = 0;
	for (i = 0; i < n; i++) {
		const struct kof_ca_persist *p = kof_ca_row(m, KOF_CA_E_PERSIST, i);
		const struct kof_ca_file *t = ca_file(m, p->target_file), *c = ca_file(m, p->cfg_file);
		struct ca_fd f;

		if (p->flags & KOF_CA_PER_APPROVAL)
			continue;
		/* S-5: one source has the task, the other does not. */
		if (p->flags & KOF_CA_PER_NO_TWIN) {
			fd_begin(&f, "S-5", "scheduled task in one source only", 1, KOF_CA_E_PERSIST, i);
			f.technique = "T1053.005";
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s is in %s and not in the other", p->name, p->mech);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "flags");
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "name");
			added += ca_fd_add(m, &f);
		}
		if (p->flags & KOF_CA_PER_NO_SD) {
			fd_begin(&f, "S-5h", "scheduled task without a security descriptor", 1, KOF_CA_E_PERSIST, i);
			f.technique = "T1053.005";
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s: TaskCache tree entry has no SD (hidden from listings)", p->name);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "flags");
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "location");
			added += ca_fd_add(m, &f);
		}
		/* S-6: a user's class stands in for the machine's. */
		if (p->flags & KOF_CA_PER_SHADOW) {
			fd_begin(&f, "S-6", "per-user COM class shadows the machine's", 2, KOF_CA_E_PERSIST, i);
			f.technique = "T1546.015";
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s -> %s", p->name, p->cmdline);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "flags");
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "cmdline");
			added += ca_fd_add(m, &f);
		}
		if (p->flags & KOF_CA_PER_DISABLED)
			continue;
		/* S-1: the entry names a file that is not there. */
		if (t && (t->flags & KOF_CA_FF_TRIED) && !(t->flags & KOF_CA_FF_EXISTS)) {
			fd_begin(&f, "S-1", "startup entry points at a missing file", 2, KOF_CA_E_PERSIST, i);
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s: %s", p->location, t->path);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "target");
			ca_fd_ev(&f, KOF_CA_E_FILE, p->target_file, "flags");
			added += ca_fd_add(m, &f);
		}
		/* S-2: a machine entry whose program, or whose own file, a non-root principal may write. */
		if (machine_scope(p)) {
			uint32_t td = t ? ca_dir_of(m, p->target_file) : KOF_CA_NONE;
			int wt = t && ca_other_writes_file(t), wd = t && ca_other_writes_dir(ca_file(m, td));
			int wc = c && ca_other_writes_file(c);

			if (wt || wd || wc) {
				fd_begin(&f, "S-2", "privileged startup runs what others may write", 1, KOF_CA_E_PERSIST, i);
				f.technique = "T1574";
				f.att = p->att;
				snprintf(f.why, sizeof f.why, "%s: %s", p->location,
					 wc ? "the entry's own file is writable by non-root" :
					 wt ? "its program is writable by non-root" : "its program's directory is");
				ca_fd_ev(&f, KOF_CA_E_PERSIST, i, wc ? "location" : "target");
				if (wc)
					ca_fd_ev(&f, KOF_CA_E_FILE, p->cfg_file, "mode");
				if (wt)
					ca_fd_ev(&f, KOF_CA_E_FILE, p->target_file, "mode");
				if (wd)
					ca_fd_ev(&f, KOF_CA_E_FILE, td, "mode");
				added += ca_fd_add(m, &f);
			}
		}
		/* S-3: the program a machine entry runs is installed by no package. */
		if (pk && machine_scope(p) && t && (t->flags & KOF_CA_FF_EXISTS) && t->package == KOF_CA_NONE &&
		    p->target_file != p->cfg_file) {
			fd_begin(&f, "S-3", "startup program no package owns", 3, KOF_CA_E_PERSIST, i);
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s runs %s", p->location, t->path);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "target");
			ca_fd_ev(&f, KOF_CA_E_FILE, p->target_file, "package");
			added += ca_fd_add(m, &f);
		}
		/* S-4: the entry's own file is unowned in a directory whose other files packages own. */
		if (pk && c && (c->flags & KOF_CA_FF_EXISTS) && c->package == KOF_CA_NONE) {
			uint32_t dir = ca_dir_of(m, p->cfg_file), sib, owned;

			/* The entry's own file is one of the directory's: it is not its own sibling. */
			sib = dir != KOF_CA_NONE ? dc.sib[dir] : 0;
			if (sib && c->parent == dir)
				sib--;
			owned = dir != KOF_CA_NONE ? dc.owned[dir] : 0;
			if (dir != KOF_CA_NONE && sib >= pa->sib_min && owned * 100u >= (uint64_t)pa->sib_share_pct * sib) {
				fd_begin(&f, "S-4", "startup file among packaged siblings, itself unowned", 3,
					 KOF_CA_E_PERSIST, i);
				f.att = p->att;
				f.prevalence = sib - owned;
				snprintf(f.why, sizeof f.why, "%s: %u of %u siblings belong to packages", c->path, owned, sib);
				ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "location");
				ca_fd_ev(&f, KOF_CA_E_FILE, p->cfg_file, "package");
				added += ca_fd_add(m, &f);
			}
		}
		/* S-8: ld.so.preload loads its libraries into every program. */
		if (!strcmp(p->mech, "kofa_ca_st_ld_preload")) {
			fd_begin(&f, "S-8", "library preloaded into every process", 3, KOF_CA_E_PERSIST, i);
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "/etc/ld.so.preload names %s", p->name);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "name");
			added += ca_fd_add(m, &f);
		}
		/* S-9: a key that runs a forced command. */
		if (p->att == KOF_ATT_SSH_KEY && (p->flags & KOF_CA_PER_INLINE)) {
			fd_begin(&f, "S-9", "SSH key bound to a command", 3, KOF_CA_E_PERSIST, i);
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s %s: command=%.200s", p->location, p->name, p->cmdline);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "cmdline");
			added += ca_fd_add(m, &f);
		}
		/* S-10: a debugger or exit monitor attached to an image: what runs instead of, or after, it. */
		if (p->att == KOF_ATT_IFEO) {
			fd_begin(&f, "S-10", "image redirected or monitored (IFEO)", 3, KOF_CA_E_PERSIST, i);
			f.att = p->att;
			snprintf(f.why, sizeof f.why, "%s %s = %.200s", p->location, p->name, p->raw);
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "name");
			ca_fd_ev(&f, KOF_CA_E_PERSIST, i, "raw");
			added += ca_fd_add(m, &f);
		}
	}
	free(dc.sib);
	free(dc.owned);
	return added;
}

/* ---- sockets --------------------------------------------------------------------------------------- */

static int all_zero(const uint8_t *a, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (a[i])
			return 0;
	return 1;
}

uint32_t kof_ca_anom_net(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	uint32_t n = kof_ca_count(m, KOF_CA_E_SOCKET), i, added = 0;
	int pk = ca_have_packages(m);

	for (i = 0; i < n; i++) {
		const struct kof_ca_socket *s = kof_ca_row(m, KOF_CA_E_SOCKET, i);
		const struct kof_ca_process *p = s->proc != KOF_CA_NONE ? kof_ca_row(m, KOF_CA_E_PROCESS, s->proc) : NULL;
		const struct kof_ca_file *ef = p ? ca_file(m, p->exe_file) : NULL;
		int listening = (s->proto == KOF_CA_SK_TCP && s->state == 0x0a) ||
				(s->proto == KOF_CA_SK_UDP && s->state == 0x07 && !s->rport);
		struct ca_fd f;

		/* N-1: a listener whose inode no process holds, when every process's descriptors were read whole. */
		if (listening && s->inode && !p && !m->sock_owner_incomplete && kof_ca_count(m, KOF_CA_E_PROCESS)) {
			fd_begin(&f, "N-1", "listening socket no listed process holds", 1, KOF_CA_E_SOCKET, i);
			f.technique = "T1014";
			snprintf(f.why, sizeof f.why, "port %u inode %llu", s->lport, (unsigned long long)s->inode);
			ca_fd_ev(&f, KOF_CA_E_SOCKET, i, "inode");
			ca_fd_ev(&f, KOF_CA_E_SOCKET, i, "proc");
			added += ca_fd_add(m, &f);
		}
		if (!pk || !ef || ef->package != KOF_CA_NONE || !(ef->flags & KOF_CA_FF_EXISTS))
			continue;
		/* N-2: listening on every address, by a program nothing installed. */
		if (listening && all_zero(s->laddr, 16)) {
			fd_begin(&f, "N-2", "unowned program listens on every address", 3, KOF_CA_E_SOCKET, i);
			f.technique = "T1571";
			snprintf(f.why, sizeof f.why, "%s port %u", p->exe, s->lport);
			ca_fd_ev(&f, KOF_CA_E_SOCKET, i, "lport");
			ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, "package");
			added += ca_fd_add(m, &f);
		}
		/* N-3: a packet socket (sees every frame) held by a program nothing installed. */
		if (s->proto == KOF_CA_SK_PACKET || s->proto == KOF_CA_SK_RAW) {
			fd_begin(&f, "N-3", "unowned program holds a raw or packet socket", 3, KOF_CA_E_SOCKET, i);
			f.technique = "T1205.002";
			snprintf(f.why, sizeof f.why, "%s", p->exe);
			ca_fd_ev(&f, KOF_CA_E_SOCKET, i, "proto");
			ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, "package");
			added += ca_fd_add(m, &f);
		}
	}
	return added;
}

/* ---- kernel modules ------------------------------------------------------------------------------- */

uint32_t kof_ca_anom_kmod(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	uint32_t n = kof_ca_count(m, KOF_CA_E_KMOD), i, added = 0;
	int pk = ca_have_packages(m), sys_view = 0;

	/* The cross-view needs both views: if /sys/module was not read at all, nothing is "missing" from it. */
	for (i = 0; i < n; i++)
		sys_view |= (((const struct kof_ca_kmod *)kof_ca_row(m, KOF_CA_E_KMOD, i))->seen & KOF_CA_KM_SYSFS) != 0;
	for (i = 0; i < n; i++) {
		const struct kof_ca_kmod *k = kof_ca_row(m, KOF_CA_E_KMOD, i);
		const struct kof_ca_file *kf = ca_file(m, k->file);
		struct ca_fd f;
		uint32_t both = KOF_CA_KM_PROCFS | KOF_CA_KM_SYSFS;

		if (sys_view && (k->seen & both) != both && !(k->seen & KOF_CA_KM_DRIVER)) {
			fd_begin(&f, "K-1", "kernel module in one kernel view only", 1, KOF_CA_E_KMOD, i);
			f.technique = "T1014";
			snprintf(f.why, sizeof f.why, "%s listed by %s only", k->name,
				 (k->seen & KOF_CA_KM_PROCFS) ? "/proc/modules" : "/sys/module");
			ca_fd_ev(&f, KOF_CA_E_KMOD, i, "seen");
			ca_fd_ev(&f, KOF_CA_E_KMOD, i, "name");
			added += ca_fd_add(m, &f);
		}
		/* K-2: the kernel itself marks the module unsigned (E), out of tree (O) or force-loaded (F). */
		if (strpbrk(k->taint, "EOF")) {
			fd_begin(&f, "K-2", "kernel marks the module unsigned, out-of-tree or forced", 2, KOF_CA_E_KMOD, i);
			f.technique = "T1547.006";
			snprintf(f.why, sizeof f.why, "%s (%s)", k->name, k->taint);
			ca_fd_ev(&f, KOF_CA_E_KMOD, i, "taint");
			added += ca_fd_add(m, &f);
		}
		if (pk && kf && (kf->flags & KOF_CA_FF_EXISTS) && kf->package == KOF_CA_NONE) {
			fd_begin(&f, "K-3", "loaded module file no package owns", 3, KOF_CA_E_KMOD, i);
			f.technique = "T1547.006";
			snprintf(f.why, sizeof f.why, "%s", kf->path);
			ca_fd_ev(&f, KOF_CA_E_KMOD, i, "path");
			ca_fd_ev(&f, KOF_CA_E_FILE, k->file, "package");
			added += ca_fd_add(m, &f);
		}
	}
	return added;
}

/* ---- the engine's answers ------------------------------------------------------------------------- */

uint32_t kof_ca_anom_engine(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	uint32_t n = kof_ca_count(m, KOF_CA_E_ERESULT), i, added = 0;

	for (i = 0; i < n; i++) {
		const struct kof_ca_eres *e = kof_ca_row(m, KOF_CA_E_ERESULT, i);
		struct ca_fd f;

		/* E-1: the engine's database names it (a verdict) or a module marked it. Class 4: knowledge, reported
		 * as the scanner's detection. A module's NOTE (kof_debug) is a note row: evidence, not a finding. */
		if (e->verdict[0] || e->marks) {
			fd_begin(&f, "E-1", "engine detection", 4, KOF_CA_E_ERESULT, i);
			snprintf(f.why, sizeof f.why, "%s: %s (%u mark(s))", e->object, e->verdict[0] ? e->verdict : "no verdict",
				 e->marks);
			ca_fd_ev(&f, KOF_CA_E_ERESULT, i, e->verdict[0] ? "verdict" : "marks");
			if (e->id != KOF_CA_NONE)
				ca_fd_ev(&f, e->entity, e->id, kof_ca_fields((enum kof_ca_entity)e->entity)[0].name);
			added += ca_fd_add(m, &f);
		}
		/* E-2: the object's format contradicts itself (the engine's anomaly word), at ANY depth: a member of an
		 * archive or a PE carried inside a PE is the object most worth the word. */
		if (e->anomalies) {
			fd_begin(&f, "E-2", "format anomaly reported by the engine", 2, KOF_CA_E_ERESULT, i);
			f.technique = "T1027";
			snprintf(f.why, sizeof f.why, "%s: %s (word 0x%llx, format %u, depth %u)", e->object, e->anomaly_names,
				 (unsigned long long)e->anomalies, e->anomaly_fmt, e->depth);
			ca_fd_ev(&f, KOF_CA_E_ERESULT, i, "anomaly_names");
			ca_fd_ev(&f, KOF_CA_E_ERESULT, i, "anomalies");
			added += ca_fd_add(m, &f);
		}
	}
	return added;
}
