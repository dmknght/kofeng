/*
 * ca_resolve.c - P3: the joins between tables, made once and kept as indexes (collect_spec.md C11).
 *
 *   process -> parent     (pid, start_time): the parent row with that pid that started first and not after
 *   process -> executable done by the collector (exe_file); counted here
 *   socket  -> owner      done by the sweep from the descriptors; ownerless ones counted here
 *   persist -> target     the program of the command line (kof_ca_cmd_program), and the first argument that
 *                         names an existing file (the script, the DLL)
 *   file    -> package    done by the package collector; counted here
 *
 * A join that cannot be made is a count in the result, never a silent miss.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca.h"
#include "ca_int.h"
#include "cautil.h"

size_t kof_ca_cmd_program(const char *cmd, int (*exists)(void *, const char *), void *user,
			  char *out, size_t cap, size_t *args)
{
	const char *p = cmd, *e;
	size_t n;

	if (args)
		*args = 0;
	if (!cap)
		return 0;
	out[0] = 0;
	if (!cmd)
		return 0;
	while (*p == ' ' || *p == '\t')
		p++;
	if (!*p)
		return 0;
	if (*p == '"') {
		e = strchr(p + 1, '"');
		n = kof_ca_copy(out, cap, p + 1, e ? (size_t)(e - p - 1) : strlen(p + 1));
		if (args)
			*args = e ? (size_t)(e + 1 - cmd) : strlen(cmd);
		return n;
	}
	/*
	 * UNQUOTED: the OS tries the space-separated prefixes from the SHORTEST and runs the first one that
	 * exists ("C:\Program Files\a b.exe" runs C:\Program.exe when that exists - the unquoted path of
	 * T1574.009). The same order here; with no existence answer, the first word.
	 */
	e = p;
	for (;;) {
		const char *sp = e;

		while (*sp && *sp != ' ' && *sp != '\t')
			sp++;
		n = kof_ca_copy(out, cap, p, (size_t)(sp - p));
		if (exists && exists(user, out)) {
			if (args)
				*args = (size_t)(sp - cmd);
			return n;
		}
		if (!*sp)
			break;
		e = sp + 1;
	}
	/* None existed: the first word. */
	e = p;
	while (*e && *e != ' ' && *e != '\t')
		e++;
	if (args)
		*args = (size_t)(e - cmd);
	return kof_ca_copy(out, cap, p, (size_t)(e - p));
}

struct ex_ctx {
	struct kof_ca_model            *m;
	const struct kof_ca_resolve_req *rq;
};

/* Does a path exist: the row's answer when its metadata was read; else ask the caller (which reads it). */
static int ex_model(void *user, const char *path)
{
	struct ex_ctx *c = user;
	uint32_t f;
	const struct kof_ca_file *fr;

	if (!path[0])
		return 0;
	f = kof_ca_file_find(c->m, path);
	fr = ca_file(c->m, f);
	if (fr && (fr->flags & (KOF_CA_FF_EXISTS | KOF_CA_FF_TRIED)))
		return (fr->flags & KOF_CA_FF_EXISTS) != 0;
	if (c->rq->exists)
		return c->rq->exists(c->rq->user, path);
	/* Read it once, into the row: every later question about this path is answered by the row. */
	if (c->rq->plat && c->rq->plat->stat_file) {
		if (f == KOF_CA_NONE)
			f = kof_ca_file_of(c->m, path, "resolve");
		if (f == KOF_CA_NONE)
			return 0;
		return c->rq->plat->stat_file(c->m, &c->rq->roots, f);
	}
	return 0;
}

/* A Windows path is absolute when it has a drive or is UNC; a POSIX one when it starts with '/'. */
static int absolute(const char *p)
{
	return p[0] == '/' || p[0] == '\\' || (p[0] && p[1] == ':' && (p[2] == '\\' || p[2] == '/'));
}

static void resolve_persist(struct kof_ca_model *m, uint32_t i, struct ex_ctx *ec, struct kof_ca_resolve_res *res)
{
	struct kof_ca_persist *p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, i);
	char prog[4096];
	size_t args = 0;

	if (!p->target[0] && p->cmdline[0]) {
		if (kof_ca_cmd_program(p->cmdline, ex_model, ec, prog, sizeof prog, &args) && absolute(prog)) {
			const char *t = kof_ca_str(m, prog);

			p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, i);
			if (t)
				p->target = t;
		}
		/* The payload: the first argument that names an existing file, a ",Entry" suffix cut (rundll32). */
		{
			const char *cur = p->cmdline + args, *end = p->cmdline + strlen(p->cmdline), *w;
			size_t wn;

			while (kof_ca_next_word(&cur, end, &w, &wn)) {
				char a[4096];
				char *comma;

				if (wn >= 2 && w[0] == '"')
					kof_ca_copy(a, sizeof a, w + 1, wn - 2);
				else
					kof_ca_copy(a, sizeof a, w, wn);
				comma = strchr(a, ',');
				if (comma)
					*comma = 0;
				if (absolute(a) && ex_model(ec, a)) {
					const char *t = kof_ca_str(m, a);

					p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, i);
					if (t)
						p->payload = t;
					p->payload_file = kof_ca_file_of(m, a, "resolve");
					break;
				}
			}
		}
	}
	p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, i);
	if (p->target[0] && absolute(p->target) && p->target_file == KOF_CA_NONE) {
		uint32_t f = kof_ca_file_of(m, p->target, "resolve");

		p = kof_ca_row_mut(m, KOF_CA_E_PERSIST, i);
		p->target_file = f;
	}
	if (p->target_file != KOF_CA_NONE)
		res->persist_target++;
	if (p->twin != KOF_CA_NONE)
		res->persist_twin++;
}

int kof_ca_resolve(const struct kof_ca_resolve_req *rq, struct kof_ca_resolve_res *res)
{
	struct kof_ca_model *m = rq->m;
	struct ex_ctx ec;
	uint32_t i, j, n;

	memset(res, 0, sizeof *res);
	if (!m)
		return -1;
	ec.m = m;
	ec.rq = rq;
	kof_ca_stage(m, "resolve", 0);
	/* Parents: by pid, the one that started first and not after the child (a reused pid is younger). */
	n = kof_ca_count(m, KOF_CA_E_PROCESS);
	for (i = 0; i < n; i++) {
		const struct kof_ca_process *p = kof_ca_row(m, KOF_CA_E_PROCESS, i);
		uint32_t best = KOF_CA_NONE;

		if (!p->ppid)
			continue;
		for (j = 0; j < n; j++) {
			const struct kof_ca_process *q = kof_ca_row(m, KOF_CA_E_PROCESS, j);

			if (j == i || q->pid != p->ppid || q->source == KOF_CA_SRC_PROC_PROBE)
				continue;
			if (best == KOF_CA_NONE ||
			    q->start_time < ((const struct kof_ca_process *)kof_ca_row(m, KOF_CA_E_PROCESS, best))->start_time)
				best = j;
		}
		/* Taken mutable only to change it: a row written on the go is written again only when it moved. */
		if (p->parent != best)
			((struct kof_ca_process *)kof_ca_row_mut(m, KOF_CA_E_PROCESS, i))->parent = best;
		res->proc_parent += best != KOF_CA_NONE ? 1u : 0u;
		res->proc_exe += p->exe_file != KOF_CA_NONE ? 1u : 0u;
	}
	n = kof_ca_count(m, KOF_CA_E_SOCKET);
	for (i = 0; i < n; i++) {
		const struct kof_ca_socket *s = kof_ca_row(m, KOF_CA_E_SOCKET, i);

		if (s->proc != KOF_CA_NONE)
			res->sock_owner++;
		else if (s->inode)
			res->sock_orphan++;
	}
	n = kof_ca_count(m, KOF_CA_E_PERSIST);
	for (i = 0; i < n; i++)
		resolve_persist(m, i, &ec, res);
	/* Every row something names and nothing has read yet: read once. */
	n = kof_ca_count(m, KOF_CA_E_FILE);
	for (i = 0; i < n && rq->plat && rq->plat->stat_file; i++) {
		const struct kof_ca_file *f = kof_ca_row(m, KOF_CA_E_FILE, i);

		if (!(f->flags & (KOF_CA_FF_TRIED | KOF_CA_FF_EXISTS))) {
			(void)rq->plat->stat_file(m, &rq->roots, i);
			res->stated++;
		}
	}
	for (i = 0; i < n; i++)
		res->file_pkg += ((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, i))->package != KOF_CA_NONE ? 1u : 0u;
	kof_ca_stage(m, "resolve", 1);
	return 0;
}
