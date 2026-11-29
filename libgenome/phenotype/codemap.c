/*
 * codemap.c - kgenome_codemap_build. See codemap.h for what the table holds and what a syscall number means here.
 *
 * ONE READ OF THE CODE, and a window for each syscall's number. The read (kgenome_diag_code_run, no register model) finds the branches and so
 * the places that are branched to, and notes where each syscall's straight run begins (the instruction after the last branch, syscall or byte
 * that did not decode). The number register's value needs the register model, which must be dropped at every place branched to - and a place
 * is known only when the whole read is over (a backward jump names an address already passed). So the model is asked afterwards, for the
 * syscalls only, over the window from the run's start to the syscall (cm_number_at): the object is no longer read twice, and a window is
 * read again only because the value in a register is what the record of an instruction does not hold.
 */

#include "codemap.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <kofcmp.h>

#include "diag_private.h"
#include "../celllysis/celllysis.h"
#include "../celllysis/nucleo.h"
#include "../celllysis/space.h"
#include "../genotype/image/elf_image.h"
#include "../genotype/image/image_addr.h"

struct cm_ext {
	uint64_t at, len;
};

/* A syscall the read met: where it is, and where its straight run began (the window the register model is asked over). */
struct cm_sys {
	uint64_t at, run;
};

struct cm_build {
	struct kgenome_codemap *m;
	struct cm_sys *sys;
	struct kgenome_diag_walk *wk;
	uint32_t n_sys, cap_sys;
	uint32_t cap;
	const struct kgenome_elf_relocs *relocs;
	struct kgenome_cell_space sp;
	const struct kgenome_obj *obj;
	uint64_t size;
};

/* The code's extents: the object's own, else the whole buffer. Returns how many, in `ext` (malloc'd), 0 on no memory. */
static uint32_t cm_extents(const struct kgenome_obj *obj, uint64_t size, struct cm_ext **ext)
{
	uint32_t n = kgenome_diag_extent_count(obj), i, k = 0;
	struct cm_ext *v = malloc(((size_t)n + 1u) * sizeof *v);

	*ext = v;
	if (!v)
		return 0;
	for (i = 0; i < n; i++) {
		uint64_t at, have = kgenome_diag_extent(obj, i, size, &at);

		if (have) {
			v[k].at = at;
			v[k++].len = have;
		}
	}
	if (!k) {
		v[0].at = 0;
		v[0].len = size;
		k = 1;
	}
	return k;
}

static int cm_push(struct cm_build *b, const struct kgenome_codemap_ref *r)
{
	struct kgenome_codemap *m = b->m;

	if (m->n == b->cap) {
		uint32_t nc = kgenome_grow_cap(b->cap, 1024u);
		struct kgenome_codemap_ref *nv = nc ? realloc(m->v, (size_t)nc * sizeof *nv) : NULL;

		if (!nv)
			return 0;
		m->v = nv;
		b->cap = nc;
	}
	m->v[m->n++] = *r;
	return 1;
}

/* The kind of reference an instruction is, 0 when it is none. */
static unsigned cm_kind(const struct kgenome_cell_insn *in)
{
	switch (in->op) {
	case KGENOME_CELL_CALL:    return KGENOME_CM_CALL;
	case KGENOME_CELL_JMP:     return KGENOME_CM_JMP;
	case KGENOME_CELL_JCC:     return KGENOME_CM_JCC;
	case KGENOME_CELL_LOOP:    return KGENOME_CM_LOOP;
	case KGENOME_CELL_RET:     return KGENOME_CM_RET;
	case KGENOME_CELL_SYSCALL: return KGENOME_CM_SYSCALL;
	case KGENOME_CELL_INT:
		return in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == 0x80u ? KGENOME_CM_SYSCALL : 0u;
	default:                   return 0;
	}
}

static int cm_cmp_to(const void *a, const void *b, void *u)
{
	const struct kgenome_codemap_ref *v = u;
	const struct kgenome_codemap_ref *x = &v[*(const uint32_t *)a], *y = &v[*(const uint32_t *)b];

	if (x->to != y->to)
		return x->to < y->to ? -1 : 1;
	return x->at < y->at ? -1 : x->at > y->at;
}

/* ordered by (to, at): a shell sort, because qsort_r is not on every host this builds on. */
static void cm_sort_to(struct kgenome_codemap *m)
{
	uint32_t gap, i, j;

	for (gap = m->n_to / 2u; gap; gap /= 2u)
		for (i = gap; i < m->n_to; i++) {
			uint32_t t = m->by_to[i];

			for (j = i; j >= gap && cm_cmp_to(&t, &m->by_to[j - gap], m->v) < 0; j -= gap)
				m->by_to[j] = m->by_to[j - gap];
			m->by_to[j] = t;
		}
}

/*
 * THE OBSERVER of the engine's one reader of code (kgenome_diag_code_run): it serves an instruction from the object's trace when the diagnose walk
 * holds one and decodes it otherwise, and says the same either way, so this table is built from the same instructions the scan saw. It hands over
 * the target as an ADDRESS (target_va); the file offset of it is the image's to say.
 */
struct cm_obs {
	struct cm_build *b;
	int identity;   /* the object has no load address: the file is its own address space */
	int fail;
	int fresh;      /* the next instruction starts a straight run */
	uint64_t run;   /* where the current straight run began */
};

static int cm_push_sys(struct cm_build *b, uint64_t at, uint64_t run)
{
	if (b->n_sys == b->cap_sys) {
		uint32_t nc = kgenome_grow_cap(b->cap_sys, 64u);
		struct cm_sys *nv = nc ? realloc(b->sys, (size_t)nc * sizeof *nv) : NULL;

		if (!nv)
			return 0;
		b->sys = nv;
		b->cap_sys = nc;
	}
	b->sys[b->n_sys].at = at;
	b->sys[b->n_sys++].run = run;
	return 1;
}

static void cm_observe(void *user, const struct kgenome_cell_insn *in)
{
	struct cm_obs *o = user;
	struct kgenome_codemap_ref r;
	unsigned kind;

	if (o->fail)
		return;
	if (!in) {
		o->fresh = 1;   /* a byte that did not decode: nothing is known across it */
		return;
	}
	if (o->fresh) {
		o->run = in->at;
		o->fresh = 0;
	}
	kind = cm_kind(in);
	if (!kind)
		return;
	o->fresh = 1;   /* after a branch, a return or a syscall (which returns in the number register) */
	if (kind == KGENOME_CM_SYSCALL && !cm_push_sys(o->b, in->at, o->run)) {
		o->fail = 1;
		return;
	}
	memset(&r, 0, sizeof r);
	r.at = in->at;
	r.len = in->len;
	r.kind = (uint8_t)kind;
	r.to = KGENOME_BROKEN;
	if (in->flags & KGENOME_CELL_F_INDIRECT)
		r.flags |= KGENOME_CMF_INDIRECT;
	if (kind == KGENOME_CM_SYSCALL && in->op == KGENOME_CELL_INT)
		r.flags |= KGENOME_CMF_INT80;
	if (kind == KGENOME_CM_RET && in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM) {
		r.nr = (uint32_t)in->o[0].imm;
		r.flags |= KGENOME_CMF_POP;
	}
	const struct kgenome_elf_reloc *rl = o->b->relocs && kind != KGENOME_CM_SYSCALL && kind != KGENOME_CM_RET
					     ? kgenome_elf_reloc_in(o->b->relocs, in->at, in->len) : NULL;

	if (rl) {
		r.flags |= KGENOME_CMF_RELOC;
		/* A DIRECT BRANCH TO A SYMBOL THIS OBJECT DEFINES goes where the relocation says: S + A - P from the end of the instruction
		 * (a .o's `call f` is `e8 00000000` + R_X86_64_PLT32 f-4, so the target is f). Without it a relocatable object had no call graph:
		 * no summary reached a callee, every parameter was "no caller" (lgfix1: the ground truth's C9 on every .o). */
		if (rl->defined && !(in->flags & KGENOME_CELL_F_INDIRECT) && (kind == KGENOME_CM_CALL || kind == KGENOME_CM_JMP)) {
			const uint64_t t = rl->sym + (uint64_t)rl->addend + (in->at + in->len - rl->where);

			if (t < o->b->size) {
				r.to = t;
				if (r.to <= r.at)
					r.flags |= KGENOME_CMF_BACK;
			}
		}
	} else if (kind != KGENOME_CM_SYSCALL && kind != KGENOME_CM_RET && !(in->flags & KGENOME_CELL_F_INDIRECT) &&
		 in->target_va != KGENOME_BROKEN) {
		r.to = o->identity ? in->target_va : kgenome_image_addr_to_off(o->b->obj, in->target_va);
		if (r.to >= o->b->size)
			r.to = KGENOME_BROKEN;  /* outside the object: a place the file does not hold */
		if (r.to != KGENOME_BROKEN && r.to <= r.at)
			r.flags |= KGENOME_CMF_BACK;
	}
	if (!cm_push(o->b, &r))
		o->fail = 1;
}

/* One extent, read once through the shared reader. 0 when memory ran out. */
static int cm_read_extent(struct cm_build *b, const struct cm_ext *e, uint64_t size, const uint8_t *base)
{
	uint64_t va = kgenome_image_off_to_addr(b->obj, e->at);
	struct cm_obs o = { b, va == KGENOME_BROKEN, 0, 1, e->at };

	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){
		.obj = b->obj, .base = base, .size = size, .off = e->at, .n = e->len, .wk = b->wk,
		.va = o.identity ? e->at : va, .fn = cm_observe, .user = &o });
	return !o.fail;
}

/* The register that holds a syscall's number on this object, as the cursor numbers it. -1: none we can read. */
static int cm_sel(const struct kgenome_obj *obj)
{
	const struct kgenome_nucleo_abi *fx;

	if (obj->arch == KGENOME_ARCH_X86 || obj->arch == KGENOME_ARCH_X86_64)
		return KGENOME_CELL_REG_AX;
	fx = kgenome_nucleo_abi_of(obj->arch);
	return fx ? (int)fx->sel : -1;
}

/* The next place at or after `off` that is a branch target, from the by_to order; UINT64_MAX when none. */
static uint64_t cm_next_target(const struct kgenome_codemap *m, uint32_t *p, uint64_t off)
{
	while (*p < m->n_to && m->v[m->by_to[*p]].to < off)
		(*p)++;
	return *p < m->n_to ? m->v[m->by_to[*p]].to : UINT64_MAX;
}

/*
 * The number register at the syscall `sy`, by the register model over its straight run: dropped at every place branched to that the model
 * lands on (nothing is known across a join), read BEFORE the syscall runs. 0 when it holds no constant.
 */
static int cm_number_at(struct cm_build *b, const struct cm_sys *sy, int sel, uint64_t *nr)
{
	const struct kgenome_codemap *m = b->m;
	struct kgenome_cell_cur k;
	struct kgenome_cell_insn in;
	uint32_t tp;

	(void)kgenome_codemap_to(m, sy->run, &tp);
	memset(&k, 0, sizeof k);
	if (!kgenome_cell_seek(&k, sy->run, 0))
		return 0;
	while (k.at < sy->at) {
		if (cm_next_target(m, &tp, k.at) == k.at)
			(void)kgenome_cell_seek(&k, k.at, 0);
		if (!kgenome_cell_next(&k, &b->sp, &in))
			return 0;
	}
	if (k.at != sy->at || cm_next_target(m, &tp, k.at) == k.at)
		return 0;
	return kgenome_cell_reg(&k, (uint8_t)sel, nr) && *nr <= 0xffffu;
}

static int cm_index(struct kgenome_codemap *m)
{
	uint32_t i;

	m->by_to = malloc(((size_t)m->n + 1u) * sizeof *m->by_to);
	if (!m->by_to)
		return 0;
	for (i = 0; i < m->n; i++)
		if (m->v[i].to != KGENOME_BROKEN)
			m->by_to[m->n_to++] = i;
	cm_sort_to(m);
	return 1;
}

static int cm_cmp_at(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_codemap_ref *)a)->at, y = ((const struct kgenome_codemap_ref *)b)->at;

	return x < y ? -1 : x > y;
}

/* CONSOLIDATION DEC-2 (2026-10-30, M): KEEP (will be the single table of branches, calls, returns and syscalls with the ordered by_to index; 2 callers:
 * diag_lineage.c, codenotes.c). One read through kgenome_diag_code_run; the register model is asked only over each syscall's straight run. It takes
 * the scan's walk when it has one (the trace serves the read and the windows), else the read decodes the object once. Prove with: deccnt rows "codemap_build alone" and "P4". */
int kgenome_codemap_build(const struct kgenome_obj *obj, const uint8_t *base, uint64_t size,
			  const struct kgenome_elf_relocs *relocs, struct kgenome_diag_walk *wk, struct kgenome_codemap *out)
{
	struct cm_build b;
	struct cm_ext *ext;
	uint32_t n, i;
	int sel = cm_sel(obj), ok = 1;

	memset(out, 0, sizeof *out);
	if (!obj || !base || !size || sel < 0)
		return 0;
	memset(&b, 0, sizeof b);
	b.m = out;
	b.relocs = relocs;
	b.obj = obj;
	b.size = size;
	b.wk = wk;
	kgenome_cell_space_init(&b.sp, obj, base, size);
	(void)kgenome_diag_walk_hold(&b.sp, wk);   /* the model's windows read the trace too */
	n = cm_extents(obj, size, &ext);
	if (!n) {
		free(ext);
		out->status = KGENOME_NOMEM;
		return 0;
	}
	for (i = 0; ok && i < n; i++)
		ok = cm_read_extent(&b, &ext[i], size, base);
	/* The extents are read in the object's order, which is not the order of `at` (segments may come
	 * in descending file order, or overlap): order the refs and keep one per `at`, so that
	 * kgenome_codemap_at's binary search finds every ref there is. */
	if (ok && n > 1u && out->n > 1u) {
		uint32_t w = 1;

		qsort(out->v, out->n, sizeof *out->v, cm_cmp_at);
		for (i = 1; i < out->n; i++)
			if (out->v[i].at != out->v[w - 1u].at)
				out->v[w++] = out->v[i];
		out->n = w;
	}
	if (ok)
		ok = cm_index(out);
	for (i = 0; ok && i < b.n_sys; i++) {
		uint64_t nr;
		uint32_t at = kof_lower_bound_u64(out->v, out->n, sizeof *out->v, offsetof(struct kgenome_codemap_ref, at), b.sys[i].at);

		if (at < out->n && out->v[at].at == b.sys[i].at && cm_number_at(&b, &b.sys[i], sel, &nr)) {
			out->v[at].nr = (uint32_t)nr;
			out->v[at].flags |= KGENOME_CMF_NR;
		}
	}
	free(b.sys);
	free(ext);
	if (!ok) {
		kgenome_codemap_free(out);
		out->status = KGENOME_NOMEM;
		return 0;
	}
	return 1;
}

void kgenome_codemap_free(struct kgenome_codemap *m)
{
	if (!m)
		return;
	free(m->v);
	free(m->by_to);
	memset(m, 0, sizeof *m);
}

const struct kgenome_codemap_ref *kgenome_codemap_at(const struct kgenome_codemap *m, uint64_t at)
{
	const uint32_t lo = kof_lower_bound_u64(m->v, m->n, sizeof *m->v, offsetof(struct kgenome_codemap_ref, at), at);

	return lo < m->n && m->v[lo].at == at ? &m->v[lo] : NULL;
}

uint32_t kgenome_codemap_to(const struct kgenome_codemap *m, uint64_t to, uint32_t *first)
{
	uint32_t lo = 0, hi = m->n_to, n = 0;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (m->v[m->by_to[mid]].to < to)
			lo = mid + 1u;
		else
			hi = mid;
	}
	*first = lo;
	while (lo + n < m->n_to && m->v[m->by_to[lo + n]].to == to)
		n++;
	return n;
}
