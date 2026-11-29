/*
 * ca_anom_proc.c - the process (P-*), memory (M-*) and thread (T-*) anomaly APIs (ca_anom.h).
 *
 * Every rule reads rows; the platform words were read into the rows by the collectors, never re-derived.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_int.h"
#include "cautil.h"
#include "kofevt.h"

static const struct kof_ca_process *prow(const struct kof_ca_model *m, uint32_t i)
{
	return kof_ca_row(m, KOF_CA_E_PROCESS, i);
}

static void fd_begin(struct ca_fd *f, const char *rule, const char *title, uint8_t cls, uint8_t ent, uint32_t id)
{
	memset(f, 0, sizeof *f);
	f->rule = rule;
	f->title = title;
	f->cls = cls;
	f->ent = ent;
	f->id = id;
}

/* comm against the basenames the process could legitimately be named after (15 bytes, the kernel's cut). */
static int name_matches(const char *comm, const char *cand)
{
	size_t n = strlen(comm), c = strlen(cand);

	if (!n || !c)
		return 0;
	/* The kernel keeps 15 bytes of the name: a longer name matches on those. */
	if (n >= 15)
		return c >= 15 && !strncmp(comm, cand, 15);
	return !strcmp(comm, cand);
}

static int comm_consistent(const struct kof_ca_process *p)
{
	const char *cur = p->cmdline, *end = p->cmdline + strlen(p->cmdline), *w;
	size_t wn;
	int k;

	if (name_matches(p->comm, kof_ca_basename(p->exe)))
		return 1;
	/* A script run through its interpreter is named after the script: argv[1] or argv[2]. */
	for (k = 0; k < 3 && kof_ca_next_word(&cur, end, &w, &wn); k++) {
		char tok[512];

		kof_ca_copy(tok, sizeof tok, w, wn);
		if (name_matches(p->comm, kof_ca_basename(tok)))
			return 1;
	}
	return 0;
}

/* How many process rows run this executable path (the host-relative prevalence of P-4 and M-1). */
static uint32_t exe_prevalence(const struct kof_ca_model *m, const char *exe)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_PROCESS), c = 0;

	for (i = 0; i < n; i++)
		if (!strcmp(prow(m, i)->exe, exe))
			c++;
	return c;
}

/* The executables packages own on this host (the candidates of P-4), built once per call. */
struct owned_exes {
	uint32_t *id;
	uint32_t  n;
};

static void owned_exes_build(const struct kof_ca_model *m, struct owned_exes *o)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_FILE);

	o->n = 0;
	o->id = malloc((size_t)(n ? n : 1) * sizeof *o->id);
	if (!o->id)
		return;
	for (i = 0; i < n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);

		if (f->package != KOF_CA_NONE && (f->mode & 0111) && (f->flags & KOF_CA_FF_EXISTS) &&
		    !(f->flags & KOF_CA_FF_DIR))
			o->id[o->n++] = i;
	}
}

/* P-4: the executable's name is within edit_max of the name of an executable a package owns on this host,
 * at another path, and no package owns this one (a name under 5 bytes: the same name only). Returns the
 * package file row, or NONE. */
static uint32_t look_alike(const struct kof_ca_model *m, const struct owned_exes *o,
			   const struct kof_ca_process *p, uint32_t *dist)
{
	const char *b = kof_ca_basename(p->exe);
	/* A short name is one edit from too many others ("ls", "cp"): below 5 bytes only the same name counts. */
	uint32_t i, best = KOF_CA_NONE, max = strlen(b) < 5 ? 0 : m->params.edit_max, bd = max + 1;

	if (!b[0])
		return KOF_CA_NONE;
	for (i = 0; i < o->n; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, o->id[i]);
		uint32_t d;

		if (!strcmp(f->path, p->exe))
			continue;
		d = kof_ca_edit_distance(b, kof_ca_basename(f->path), max);
		if (d < bd) {
			bd = d;
			best = o->id[i];
			if (!d)
				break;
		}
	}
	*dist = bd;
	return best;
}

uint32_t kof_ca_anom_process(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_PROCESS), added = 0;
	int pk = ca_have_packages(m);
	struct owned_exes oe;

	memset(&oe, 0, sizeof oe);
	if (pk)
		owned_exes_build(m, &oe);
	for (i = 0; i < n; i++) {
		const struct kof_ca_process *p = prow(m, i);
		const struct kof_ca_file *ef = ca_file(m, p->exe_file);
		struct ca_fd f;

		/* P-12: a process the second view found and readdir did not list. */
		if (p->source == KOF_CA_SRC_PROC_PROBE) {
			fd_begin(&f, "P-12", "process hidden from the process listing", 1, KOF_CA_E_PROCESS, i);
			f.technique = "T1014";
			snprintf(f.why, sizeof f.why, "pid %u (%s) opens by number and is not listed", p->pid, p->comm);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "source");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "pid");
			added += ca_fd_add(m, &f);
			continue;
		}
		/* P-1: the executable was unlinked while it runs, and nothing took its name (an upgrade would). */
		if ((p->flags & KOF_CA_PF_EXE_GONE) && !(p->flags & KOF_CA_PF_EXE_ON_DISK)) {
			fd_begin(&f, "P-1", "running executable deleted", 1, KOF_CA_E_PROCESS, i);
			f.technique = "T1070.004";
			snprintf(f.why, sizeof f.why, "%s is deleted and no file has its name", p->exe);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "flags");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "exe");
			added += ca_fd_add(m, &f);
		}
		if (p->flags & KOF_CA_PF_EXE_MEMFD) {
			fd_begin(&f, "P-1m", "running from an anonymous memory file", 1, KOF_CA_E_PROCESS, i);
			f.technique = "T1620";
			snprintf(f.why, sizeof f.why, "executable %s was never on a filesystem", p->exe);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "flags");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "exe");
			added += ca_fd_add(m, &f);
		}
		/* P-3k: a kernel thread has no executable; a process that has one and calls itself [..] is lying. */
		if (!(p->flags & KOF_CA_PF_KTHREAD) && p->exe[0] &&
		    ((p->cmdline[0] == '[' && strchr(p->cmdline, ']')) || p->comm[0] == '[')) {
			fd_begin(&f, "P-3k", "process presents itself as a kernel thread", 1, KOF_CA_E_PROCESS, i);
			f.technique = "T1036.004";
			snprintf(f.why, sizeof f.why, "command line '%.200s' but executable %.200s", p->cmdline, p->exe);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "cmdline");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "exe");
			added += ca_fd_add(m, &f);
		} else if (p->platform == KOF_PLAT_LINUX && p->exe[0] && p->comm[0] &&
			   !(p->flags & (KOF_CA_PF_EXE_MEMFD | KOF_CA_PF_KTHREAD)) && !comm_consistent(p)) {
			/* P-3: its own name is none of the names its executable and arguments give it. */
			fd_begin(&f, "P-3", "process name differs from its executable", 2, KOF_CA_E_PROCESS, i);
			f.technique = "T1036.004";
			snprintf(f.why, sizeof f.why, "comm '%s', executable %.200s", p->comm, p->exe);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "comm");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "exe");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "cmdline");
			added += ca_fd_add(m, &f);
		}
		/* P-2: root runs code that a principal other than root may rewrite or replace. */
		if (p->platform == KOF_PLAT_LINUX && p->uid == 0 && ef) {
			uint32_t dir = ca_dir_of(m, p->exe_file);
			int wf = ca_other_writes_file(ef), wd = ca_other_writes_dir(ca_file(m, dir));

			if (wf || wd) {
				fd_begin(&f, "P-2", "root process runs code others may write", 1, KOF_CA_E_PROCESS, i);
				f.technique = "T1574";
				snprintf(f.why, sizeof f.why, "%s: %s", p->exe,
					 wf ? "the file is writable by a non-root principal"
					    : "its directory lets a non-root principal replace it");
				ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "uid");
				ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, wf ? "mode" : "path");
				ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, "uid");
				if (wd)
					ca_fd_ev(&f, KOF_CA_E_FILE, dir, "mode");
				added += ca_fd_add(m, &f);
			}
		}
		/* P-4: looks like an executable a package installed here, is not it, and no package owns it. */
		if (pk && ef && ef->package == KOF_CA_NONE && (ef->flags & KOF_CA_FF_EXISTS)) {
			uint32_t d = 0, other = look_alike(m, &oe, p, &d);

			if (other != KOF_CA_NONE) {
				fd_begin(&f, "P-4", "executable named like a packaged one, at another path", 3,
					 KOF_CA_E_PROCESS, i);
				f.technique = "T1036.005";
				f.prevalence = exe_prevalence(m, p->exe);
				snprintf(f.why, sizeof f.why, "%s is %u edit(s) from packaged %s", p->exe, d,
					 ca_file(m, other)->path);
				ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "exe");
				ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, "package");
				ca_fd_ev(&f, KOF_CA_E_FILE, other, "path");
				added += ca_fd_add(m, &f);
			}
		}
		/* P-5: on Linux a child whose parent dies is re-parented, so its parent cannot be younger than it. */
		if (p->platform == KOF_PLAT_LINUX && p->parent != KOF_CA_NONE &&
		    prow(m, p->parent)->start_time > p->start_time) {
			fd_begin(&f, "P-5", "parent started after its child", 1, KOF_CA_E_PROCESS, i);
			snprintf(f.why, sizeof f.why, "pid %u started at %llu, its parent %u at %llu", p->pid,
				 (unsigned long long)p->start_time, p->ppid,
				 (unsigned long long)prow(m, p->parent)->start_time);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "start_time");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, p->parent, "start_time");
			added += ca_fd_add(m, &f);
		}
		/* P-7: traced by a process that is not its parent (an attach, not a debugger's own child). */
		if (p->tracer_pid && p->tracer_pid != p->ppid) {
			fd_begin(&f, "P-7", "process traced by a non-parent", 3, KOF_CA_E_PROCESS, i);
			f.technique = "T1055.008";
			snprintf(f.why, sizeof f.why, "pid %u traced by %u, parent %u", p->pid, p->tracer_pid, p->ppid);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "tracer_pid");
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "ppid");
			added += ca_fd_add(m, &f);
		}
		/* P-9: a non-root process holding capabilities, from a program no package owns. */
		if (pk && p->platform == KOF_PLAT_LINUX && p->uid != 0 && p->cap_eff && ef &&
		    ef->package == KOF_CA_NONE) {
			fd_begin(&f, "P-9", "unowned program holds capabilities", 3, KOF_CA_E_PROCESS, i);
			f.technique = "T1548";
			snprintf(f.why, sizeof f.why, "uid %u, CapEff 0x%llx, %s", p->uid, (unsigned long long)p->cap_eff,
				 p->exe);
			ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "cap_eff");
			ca_fd_ev(&f, KOF_CA_E_FILE, p->exe_file, "package");
			added += ca_fd_add(m, &f);
		}
		/* P-6: the environment names an ELF file that no package owns (LD_PRELOAD and its kin are just the
		 * common case: what matters is code the environment points at). */
		if (pk && p->env[0]) {
			const char *s = p->env;

			while (*s) {
				const char *e = s, *v;
				size_t l = 0;

				while (e[l] && e[l] != '\n')
					l++;
				v = memchr(s, '=', l);
				if (v) {
					const char *q = v + 1, *end = s + l;

					while (q < end) {
						char path[1024];
						size_t k = 0;
						uint32_t fr;
						const struct kof_ca_file *ff;

						while (q < end && (*q == ':' || *q == ' '))
							q++;
						while (q + k < end && q[k] != ':' && q[k] != ' ')
							k++;
						if (k && q[0] == '/' && k < sizeof path) {
							memcpy(path, q, k);
							path[k] = 0;
							fr = kof_ca_file_find(m, path);
							ff = ca_file(m, fr);
							if (ff && (ff->flags & KOF_CA_FF_MAGIC) && ff->package == KOF_CA_NONE &&
							    ff->magic[0] == 0x7f && ff->magic[1] == 'E') {
								fd_begin(&f, "P-6", "environment points at an unowned ELF", 3,
									 KOF_CA_E_PROCESS, i);
								f.technique = "T1574.006";
								snprintf(f.why, sizeof f.why, "%.*s", (int)(v - s), s);
								ca_fd_ev(&f, KOF_CA_E_PROCESS, i, "env");
								ca_fd_ev(&f, KOF_CA_E_FILE, fr, "path");
								ca_fd_ev(&f, KOF_CA_E_FILE, fr, "package");
								added += ca_fd_add(m, &f);
							}
						}
						q += k;
					}
				}
				s += l;
				if (*s == '\n')
					s++;
			}
		}
	}
	free(oe.id);
	return added;
}

/* ---- memory ------------------------------------------------------------------------------------------ */

static uint32_t wx_prevalence(const struct kof_ca_model *m, const char *exe)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_REGION), c = 0, last = KOF_CA_NONE;

	for (i = 0; i < n; i++) {
		const struct kof_ca_region *g = kof_ca_row(m, KOF_CA_E_REGION, i);
		const struct kof_ca_process *p = g->proc != KOF_CA_NONE ? prow(m, g->proc) : NULL;

		/* Counted once per process. */
		if (!p || !(g->flags & KOF_CA_RG_WX) || g->proc == last || strcmp(p->exe, exe))
			continue;
		last = g->proc;
		c++;
	}
	return c;
}

uint32_t kof_ca_anom_region(const struct kof_ca_region_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	const struct kof_ca_region *g = kof_ca_row(m, KOF_CA_E_REGION, rq->region);
	const struct kof_ca_process *p;
	uint32_t added = 0;
	struct ca_fd f;

	if (!g)
		return 0;
	p = g->proc != KOF_CA_NONE ? prow(m, g->proc) : NULL;
	if (g->flags & KOF_CA_RG_DIRTY_CODE) {
		fd_begin(&f, "M-4", "mapped code differs from its file", 1, KOF_CA_E_REGION, rq->region);
		f.technique = "T1055.012";
		snprintf(f.why, sizeof f.why, "%s at 0x%llx has private changed code pages", g->path,
			 (unsigned long long)g->base);
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "path");
		added += ca_fd_add(m, &f);
	}
	if ((g->flags & KOF_CA_RG_EXEC) && (g->flags & (KOF_CA_RG_DELETED | KOF_CA_RG_MEMFD))) {
		fd_begin(&f, "M-5", "code mapped from a deleted or anonymous file", 1, KOF_CA_E_REGION, rq->region);
		f.technique = "T1620";
		snprintf(f.why, sizeof f.why, "%s at 0x%llx", g->path, (unsigned long long)g->base);
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "path");
		added += ca_fd_add(m, &f);
	}
	if (g->flags & KOF_CA_RG_UNLINKED) {
		fd_begin(&f, "M-D1", "module unlinked from the loader's list", 1, KOF_CA_E_REGION, rq->region);
		f.technique = "T1055";
		snprintf(f.why, sizeof f.why, "image at 0x%llx is mapped and not listed", (unsigned long long)g->base);
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		added += ca_fd_add(m, &f);
	}
	/* M-3: an executable header at the start of memory that is not a mapped image. */
	if ((g->flags & (KOF_CA_RG_HDR_EXEC | KOF_CA_RG_PE)) && !(g->flags & KOF_CA_RG_IMAGE)) {
		fd_begin(&f, "M-3", "executable header in memory that is not an image", 2, KOF_CA_E_REGION, rq->region);
		f.technique = "T1620";
		snprintf(f.why, sizeof f.why, "header at 0x%llx (%s)", (unsigned long long)g->base, g->label);
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "base");
		added += ca_fd_add(m, &f);
	}
	/* M-1 / M-2: writable-and-executable, or executable with no file; JIT engines do both, so these are
	 * class 3 and carry how many processes of the same program do it on this host. */
	if (g->flags & KOF_CA_RG_WX) {
		fd_begin(&f, "M-1", "writable and executable memory", 3, KOF_CA_E_REGION, rq->region);
		f.technique = "T1055";
		f.prevalence = p ? wx_prevalence(m, p->exe) : 0;
		snprintf(f.why, sizeof f.why, "0x%llx +%llu in %s", (unsigned long long)g->base,
			 (unsigned long long)g->size, p ? p->exe : "?");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "base");
		added += ca_fd_add(m, &f);
	} else if ((g->flags & KOF_CA_RG_UNBACKED) || (g->flags & KOF_CA_RG_DATA_EXEC)) {
		fd_begin(&f, "M-2", "executable memory no file holds", 3, KOF_CA_E_REGION, rq->region);
		f.technique = "T1055";
		snprintf(f.why, sizeof f.why, "0x%llx +%llu in %s", (unsigned long long)g->base,
			 (unsigned long long)g->size, p ? p->exe : "?");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, rq->region, "base");
		added += ca_fd_add(m, &f);
	}
	return added;
}

uint32_t kof_ca_anom_thread(const struct kof_ca_anom_req *rq)
{
	struct kof_ca_model *m = rq->m;
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_REGION), added = 0;

	/* T-1: Windows records the thread start on the region (KOFW_RGF_THREAD); a start in memory no file
	 * holds is an injected thread's shape. Linux has no start address without ptrace (later phase). */
	for (i = 0; i < n; i++) {
		const struct kof_ca_region *g = kof_ca_row(m, KOF_CA_E_REGION, i);
		struct ca_fd f;

		if (!(g->flags & KOF_CA_RG_THREAD) || !(g->flags & (KOF_CA_RG_UNBACKED | KOF_CA_RG_DATA_EXEC)))
			continue;
		fd_begin(&f, "T-1", "thread starts in memory no file holds", 1, KOF_CA_E_REGION, i);
		f.technique = "T1055.003";
		snprintf(f.why, sizeof f.why, "region 0x%llx", (unsigned long long)g->base);
		ca_fd_ev(&f, KOF_CA_E_REGION, i, "flags");
		ca_fd_ev(&f, KOF_CA_E_REGION, i, "base");
		added += ca_fd_add(m, &f);
	}
	n = kof_ca_count(m, KOF_CA_E_THREAD);
	for (i = 0; i < n; i++) {
		const struct kof_ca_thread *t = kof_ca_row(m, KOF_CA_E_THREAD, i);
		struct ca_fd f;

		if (!(t->flags & KOF_CA_TF_UNBACKED_START))
			continue;
		fd_begin(&f, "T-1", "thread starts in memory no file holds", 1, KOF_CA_E_THREAD, i);
		f.technique = "T1055.003";
		snprintf(f.why, sizeof f.why, "tid %u start 0x%llx", t->tid, (unsigned long long)t->start);
		ca_fd_ev(&f, KOF_CA_E_THREAD, i, "flags");
		ca_fd_ev(&f, KOF_CA_E_THREAD, i, "start");
		added += ca_fd_add(m, &f);
	}
	return added;
}
