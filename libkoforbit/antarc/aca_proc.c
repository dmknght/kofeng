/*
 * aca_proc.c - process, region and thread rows of CA on Linux, and the P-12 pid probe.
 *
 * The process and its regions come from antarc's walk through kof_procscan_run; these functions only READ
 * antarc's own words (struct kofa_proc, KOFA_PF_*, struct kofa_region, KOFA_RGF_*) into the neutral rows.
 * What antarc does not read today (TracerPid, CapEff, the namespace inodes, cwd, the threads) is read here
 * from procfs under the root of the request.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "aca.h"
#include "aproc.h"
#include "cautil.h"
#include "kofevt.h"
#include "kofproc.h"

#define ACA_PATH 4096

static const char *dup_or_empty(struct kof_ca_model *m, const char *s)
{
	const char *r = kof_ca_str(m, s ? s : "");

	if (!r) {
		kof_ca_gap(m, "proc", "string", KOF_CA_GAP_BUDGET, 1, "max_arena");
		return "";
	}
	return r;
}

/* The value of "Key:\t..." of /proc/<pid>/status, as text. */
static int status_field(const struct kof_ca_text *t, const char *key, char *out, size_t cap)
{
	const char *cur = t->p, *end = t->p + t->n, *s;
	size_t n, kl = strlen(key);

	out[0] = 0;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		if (n > kl && !memcmp(s, key, kl) && s[kl] == ':') {
			s += kl + 1;
			n -= kl + 1;
			kof_ca_trim(&s, &n);
			kof_ca_copy(out, cap, s, n);
			return 1;
		}
	}
	return 0;
}

static uint64_t ns_inode(const char *procroot, uint32_t pid, const char *which)
{
	char rel[64], full[ACA_PATH], link[128];
	ssize_t n;
	const char *b;

	snprintf(rel, sizeof rel, "%u/ns/%s", (unsigned)pid, which);
	if (!kof_ca_join(full, sizeof full, procroot, rel))
		return 0;
	n = readlink(full, link, sizeof link - 1);
	if (n <= 0)
		return 0;
	link[n] = 0;
	b = strchr(link, '[');
	return b ? strtoull(b + 1, NULL, 10) : 0;
}

/* TracerPid, CapEff, the effective uid, the namespaces and cwd: what antarc does not read. */
static void proc_extra(struct kof_ca_model *m, const struct kof_ca_roots *roots, struct kof_ca_process *p)
{
	char rel[64], full[ACA_PATH], v[128];
	struct kof_ca_text t;

	snprintf(rel, sizeof rel, "%u/status", (unsigned)p->pid);
	if (!kof_ca_join(full, sizeof full, roots->proc, rel) || kof_ca_read_file(full, 65536, &t) != 0) {
		kof_ca_gap(m, "proc", "status", t.err == EACCES || t.err == EPERM ? KOF_CA_GAP_EPERM :
			   KOF_CA_GAP_ABSENT, 1, "");
		return;
	}
	if (status_field(&t, "TracerPid", v, sizeof v))
		p->tracer_pid = (uint32_t)strtoul(v, NULL, 10);
	if (status_field(&t, "CapEff", v, sizeof v))
		p->cap_eff = strtoull(v, NULL, 16);
	kof_ca_text_free(&t);
	p->ns_pid = ns_inode(roots->proc, p->pid, "pid");
	p->ns_mnt = ns_inode(roots->proc, p->pid, "mnt");
	p->ns_net = ns_inode(roots->proc, p->pid, "net");
	snprintf(rel, sizeof rel, "%u/cwd", (unsigned)p->pid);
	if (kof_ca_join(full, sizeof full, roots->proc, rel)) {
		char link[ACA_PATH];
		ssize_t n = readlink(full, link, sizeof link - 1);

		if (n > 0) {
			link[n] = 0;
			p->cwd = dup_or_empty(m, link);
		}
	}
	p->flags |= KOF_CA_PF_EXTRA;
}

/* The environment block keeps its NULs (kofa_proc.environ); the row's text form has a newline per variable. */
static const char *env_text(struct kof_ca_model *m, const char *env, uint32_t len)
{
	char *tmp;
	const char *r;
	uint32_t i;

	if (!env || !len)
		return "";
	tmp = malloc((size_t)len + 1);
	if (!tmp)
		return "";
	memcpy(tmp, env, len);
	for (i = 0; i < len; i++)
		if (!tmp[i])
			tmp[i] = '\n';
	while (len && tmp[len - 1] == '\n')
		len--;
	tmp[len] = 0;
	r = dup_or_empty(m, tmp);
	free(tmp);
	return r;
}

/*
 * The absolute paths the environment names (a value split at ':' and blanks) become file rows, so the
 * anomaly rule P-6 can ask what they are once their metadata is read. At most 64 per process: a cost bound,
 * the rest counted.
 */
static void env_paths(struct kof_ca_model *m, const char *env, uint32_t len)
{
	uint32_t i = 0, taken = 0, lost = 0;

	while (env && i < len) {
		uint32_t s = i, e;

		while (i < len && env[i])
			i++;
		e = i++;
		while (s < e && env[s] != '=')
			s++;
		while (s < e) {
			uint32_t k;

			s++;
			k = s;
			while (k < e && env[k] != ':' && env[k] != ' ')
				k++;
			if (k > s && env[s] == '/' && k - s < 1024) {
				char path[1024];

				if (taken >= 64) {
					lost++;
				} else {
					memcpy(path, env + s, k - s);
					path[k - s] = 0;
					(void)kof_ca_file_of(m, path, "proc");
					taken++;
				}
			}
			s = k;
		}
	}
	if (lost)
		kof_ca_gap(m, "proc", "environment paths", KOF_CA_GAP_BUDGET, lost, "64 per process");
}

uint32_t kofa_ca_proc_row(const struct kof_ca_proc_req *rq)
{
	const struct kof_proc_build *b = rq->b;
	const struct kofa_proc *a = b->plat;
	struct kof_ca_process *p;
	uint32_t id, i;

	p = kof_ca_add(rq->m, KOF_CA_E_PROCESS, "proc", &id);
	if (!p)
		return KOF_CA_NONE;
	p->source = KOF_CA_SRC_PROCFS;
	p->platform = KOF_PLAT_LINUX;
	p->pid = b->pid;
	p->ppid = b->ppid;
	p->start_time = b->start_time;
	p->exe = dup_or_empty(rq->m, b->exe);
	p->comm = dup_or_empty(rq->m, b->comm);
	p->cmdline = dup_or_empty(rq->m, b->cmdline);
	p->env = env_text(rq->m, b->env, b->env_len);
	/* The walk's own words, read and not re-derived (collect_spec.md C0). */
	if (a) {
		p->plat_flags = a->flags;
		p->uid = a->uid;
		p->gid = a->gid;
		if (a->flags & KOFA_PF_EXE_GONE)
			p->flags |= KOF_CA_PF_EXE_GONE;
		if (a->flags & KOFA_PF_EXE_MEMFD)
			p->flags |= KOF_CA_PF_EXE_MEMFD;
		if (a->exe_on_disk)
			p->flags |= KOF_CA_PF_EXE_ON_DISK;
		if (a->is_kthread)
			p->flags |= KOF_CA_PF_KTHREAD;
	}
	if (b->exe && b->exe[0] && !(p->flags & KOF_CA_PF_EXE_MEMFD))
		p->exe_file = kof_ca_file_of(rq->m, b->exe, "proc");
	env_paths(rq->m, b->env, b->env_len);
	proc_extra(rq->m, &rq->roots, p);
	/*
	 * THE OWNER OF EACH SOCKET, from the inodes antarc's descriptor walk read (kofa_proc.sock_ino). A process
	 * whose descriptors could not be read, or that has more sockets than antarc lists, leaves its sockets
	 * ownerless; that is counted, so an ownerless socket is not taken for a hidden one.
	 */
	p = kof_ca_row_mut(rq->m, KOF_CA_E_PROCESS, id);
	if (a) {
		if (!a->fds_read || a->n_sock_ino < a->n_socket)
			rq->m->sock_owner_incomplete++;
		for (i = 0; i < a->n_sock_ino; i++) {
			uint32_t k = kof_ca_socket_by_inode(rq->m, a->sock_ino[i]);

			for (; k != KOF_CA_NONE && k < kof_ca_count(rq->m, KOF_CA_E_SOCKET); k++) {
				const struct kof_ca_socket *s = kof_ca_row(rq->m, KOF_CA_E_SOCKET, k);

				if (s->inode != a->sock_ino[i])
					break;
				if (s->proc == KOF_CA_NONE)
					((struct kof_ca_socket *)kof_ca_row_mut(rq->m, KOF_CA_E_SOCKET, k))->proc = id;
			}
		}
	} else {
		rq->m->sock_owner_incomplete++;
	}
	(void)p;
	return id;
}

uint32_t kofa_ca_region_row(const struct kof_ca_region_req *rq)
{
	const struct kofa_region *g = rq->it->plat;
	struct kof_ca_region *r;
	uint32_t id;

	if (!g)
		return KOF_CA_NONE;
	r = kof_ca_add(rq->m, KOF_CA_E_REGION, "proc", &id);
	if (!r)
		return KOF_CA_NONE;
	r->source = KOF_CA_SRC_PROCFS;
	r->proc = rq->proc;
	r->base = g->base;
	r->size = g->size;
	r->plat_flags = g->flags;
	if (g->flags & KOFA_RGF_READ)       r->flags |= KOF_CA_RG_READ;
	if (g->flags & KOFA_RGF_WRITE)      r->flags |= KOF_CA_RG_WRITE;
	if (g->flags & KOFA_RGF_EXEC)       r->flags |= KOF_CA_RG_EXEC;
	if (g->flags & KOFA_RGF_WX)         r->flags |= KOF_CA_RG_WX;
	if (g->flags & KOFA_RGF_UNBACKED)   r->flags |= KOF_CA_RG_UNBACKED;
	if (g->flags & KOFA_RGF_DELETED)    r->flags |= KOF_CA_RG_DELETED;
	if (g->flags & KOFA_RGF_MEMFD)      r->flags |= KOF_CA_RG_MEMFD;
	if (g->flags & KOFA_RGF_DIRTY_CODE) r->flags |= KOF_CA_RG_DIRTY_CODE;
	if (g->use == KOFA_USE_IMAGE)       r->flags |= KOF_CA_RG_IMAGE;
	r->path = dup_or_empty(rq->m, g->path);
	r->label = dup_or_empty(rq->m, rq->it->label);
	if (g->inode && g->path && g->path[0] && !(g->flags & KOFA_RGF_MEMFD))
		r->file = kof_ca_file_of(rq->m, g->path, "proc");
	return id;
}

uint32_t kofa_ca_threads(const struct kofa_ca_req *rq, uint32_t proc)
{
	const struct kof_ca_process *p = kof_ca_row(rq->m, KOF_CA_E_PROCESS, proc);
	char rel[64], full[ACA_PATH];
	struct kof_ca_dir d;
	uint32_t i, added = 0, pid;

	if (!p)
		return 0;
	pid = p->pid;
	snprintf(rel, sizeof rel, "%u/task", (unsigned)pid);
	if (!kof_ca_join(full, sizeof full, rq->roots.proc, rel) || kof_ca_list_dir(full, &d) != 0) {
		kof_ca_dir_free(&d);
		return 0;
	}
	for (i = 0; i < d.n; i++) {
		struct kof_ca_text t;
		struct kof_ca_thread *th;
		char rel2[96];
		const char *s, *cur;
		size_t n;

		snprintf(rel2, sizeof rel2, "%u/task/%.20s/comm", (unsigned)pid, d.names[i]);
		if (!kof_ca_join(full, sizeof full, rq->roots.proc, rel2) || kof_ca_read_file(full, 256, &t) != 0)
			continue;
		th = kof_ca_add(rq->m, KOF_CA_E_THREAD, "threads", NULL);
		if (!th) {
			kof_ca_text_free(&t);
			break;
		}
		th->source = KOF_CA_SRC_PROCFS;
		th->proc = proc;
		th->tid = (uint32_t)strtoul(d.names[i], NULL, 10);
		cur = t.p;
		if (kof_ca_next_line(&cur, t.p + t.n, &s, &n))
			th->comm = kof_ca_strn(rq->m, s, n);
		if (!th->comm)
			th->comm = "";
		kof_ca_text_free(&t);
		added++;
	}
	kof_ca_dir_free(&d);
	return added;
}

/* ---- P-12: the second view of the process table ------------------------------------------------------ */

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return x < y ? -1 : x > y;
}

/* The pids readdir lists under the proc root, sorted. */
static uint32_t *listed_pids(const char *procroot, uint32_t *n_out)
{
	struct kof_ca_dir d;
	uint32_t *v, i, n = 0;

	*n_out = 0;
	if (kof_ca_list_dir(procroot && procroot[0] ? procroot : "/proc", &d) != 0) {
		kof_ca_dir_free(&d);
		return NULL;
	}
	v = malloc((size_t)(d.n ? d.n : 1) * sizeof *v);
	if (v) {
		for (i = 0; i < d.n; i++) {
			char *e;
			unsigned long x = strtoul(d.names[i], &e, 10);

			if (*e || e == d.names[i] || !x || x > 0xffffffffu)
				continue;
			v[n++] = (uint32_t)x;
		}
		qsort(v, n, sizeof *v, cmp_u32);
	}
	kof_ca_dir_free(&d);
	*n_out = n;
	return v;
}

static int listed(const uint32_t *v, uint32_t n, uint32_t pid)
{
	return v && bsearch(&pid, v, n, sizeof *v, cmp_u32) != NULL;
}

/* The first view: the caller's listing when it gave one, else readdir of the proc root. */
static uint32_t *first_view(const struct kofa_ca_pid_req *pq, uint32_t *n)
{
	uint32_t *v;

	if (!pq->listed)
		return listed_pids(pq->base.roots.proc, n);
	v = malloc((size_t)(pq->n_listed ? pq->n_listed : 1) * sizeof *v);
	if (!v)
		return NULL;
	memcpy(v, pq->listed, (size_t)pq->n_listed * sizeof *v);
	qsort(v, pq->n_listed, sizeof *v, cmp_u32);
	*n = pq->n_listed;
	return v;
}

uint32_t kofa_ca_pid_probe(const struct kofa_ca_pid_req *pq)
{
	const struct kofa_ca_req *rq = &pq->base;
	uint32_t n_list = 0, *list = first_view(pq, &n_list);
	uint64_t max = rq->m->budget.max_pid, pid;
	uint32_t added = 0;
	struct kof_ca_text t;
	char full[ACA_PATH];

	if (!list) {
		kof_ca_gap(rq->m, "pid_probe", "/proc", KOF_CA_GAP_ERROR, 1, "cannot list");
		return 0;
	}
	if (kof_ca_join(full, sizeof full, rq->roots.proc, "sys/kernel/pid_max") &&
	    kof_ca_read_file(full, 64, &t) == 0) {
		uint64_t pm = strtoull(t.p, NULL, 10);

		if (pm && pm < max)
			max = pm;
		else if (pm > max)
			kof_ca_gap(rq->m, "pid_probe", "pid_max", KOF_CA_GAP_BUDGET, pm - max, "max_pid");
		kof_ca_text_free(&t);
	}
	for (pid = 1; pid < max; pid++) {
		char rel[48], v[64];
		struct kof_ca_process *p;
		struct stat st;

		if (listed(list, n_list, (uint32_t)pid))
			continue;
		snprintf(rel, sizeof rel, "%llu", (unsigned long long)pid);
		if (!kof_ca_join(full, sizeof full, rq->roots.proc, rel) || stat(full, &st) != 0)
			continue;
		snprintf(rel, sizeof rel, "%llu/status", (unsigned long long)pid);
		if (!kof_ca_join(full, sizeof full, rq->roots.proc, rel) || kof_ca_read_file(full, 65536, &t) != 0)
			continue;
		/* A THREAD of a listed process opens by its tid and is not listed: that is the kernel's design, not
		 * hiding. Only a thread-group leader (Tgid == the number) is a process. */
		if (!status_field(&t, "Tgid", v, sizeof v) || strtoull(v, NULL, 10) != pid) {
			kof_ca_text_free(&t);
			continue;
		}
		/* A process born between the listing and this probe is not hidden: list again before saying so. */
		{
			uint32_t n2 = 0, *l2 = first_view(pq, &n2);
			int now_listed = listed(l2, n2, (uint32_t)pid);

			free(l2);
			if (now_listed) {
				kof_ca_text_free(&t);
				continue;
			}
		}
		p = kof_ca_add(rq->m, KOF_CA_E_PROCESS, "pid_probe", NULL);
		if (!p) {
			kof_ca_text_free(&t);
			break;
		}
		p->source = KOF_CA_SRC_PROC_PROBE;
		p->platform = KOF_PLAT_LINUX;
		p->pid = (uint32_t)pid;
		if (status_field(&t, "PPid", v, sizeof v))
			p->ppid = (uint32_t)strtoul(v, NULL, 10);
		if (status_field(&t, "Name", v, sizeof v))
			p->comm = dup_or_empty(rq->m, v);
		if (status_field(&t, "Uid", v, sizeof v))
			p->uid = (uint32_t)strtoul(v, NULL, 10);
		kof_ca_text_free(&t);
		added++;
	}
	free(list);
	return added;
}
