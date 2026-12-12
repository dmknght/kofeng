/*
 * impsearch.c - the import set of an object and the two questions over two sets. See impsearch.h for what the set is, its states, and the rule a caller
 * that gates on it must keep (UNKNOWN is never NO).
 */
#include <stdlib.h>
#include <string.h>

#include "impsearch.h"
#include "pe_image.h"
#include "elf_image.h"
#include <celllysis/nucleo.h>
#include <kofdebug.h>

static int u64_cmp(const void *a, const void *b)
{
	const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

uint32_t kgenome_impsearch_name(const char *dll, const char *func, uint32_t ordinal, char *out, uint32_t cap)
{
	uint32_t n = 0, i, end;
	const char *nm = func;
	char num[16];

	if (!out || !cap)
		return 0;
	if (dll) {
		/* the library: lowercased, its extension (the part after the last '.') dropped */
		end = (uint32_t)strlen(dll);
		for (i = end; i > 0; i--)
			if (dll[i - 1u] == '.') {
				end = i - 1u;
				break;
			}
		for (i = 0; i < end && n + 1u < cap; i++)
			out[n++] = (char)(dll[i] >= 'A' && dll[i] <= 'Z' ? dll[i] - 'A' + 'a' : dll[i]);
		if (n + 1u < cap)
			out[n++] = '!';
		if (!nm || !*nm) {
			/* by ordinal: the name the engine's ordinal table gives it, else "#<n>" */
			nm = kgenome_nucleo_ordinal_name(dll, ordinal);
			if (!nm) {
				uint32_t k = sizeof num, v = ordinal;

				num[--k] = '\0';
				do {
					num[--k] = (char)('0' + v % 10u);
					v /= 10u;
				} while (v && k > 1u);
				num[--k] = '#';
				nm = num + k;
			}
		}
	}
	for (i = 0; nm && nm[i] && n + 1u < cap; i++) {
		if (!dll && nm[i] == '@')
			break;          /* an ELF symbol's version suffix ("@GLIBC_2.2.5", "@@...") is not part of the name */
		out[n++] = nm[i];
	}
	out[n] = '\0';
	return n;
}

/* The set under construction: the hashes as they come, sorted and made unique at the end. */
struct build {
	uint64_t *v;
	uint32_t n, cap;
	int cut, nomem;
	int capped;             /* a walk stopped at its cap (the .dynsym cap): the set is PARTIAL and the answer is KGENOME_TRUNCATED */
};

static void add(struct build *b, const char *name, uint32_t len)
{
	if (len + 1u >= KGENOME_IMPSEARCH_NAME_MAX)
		b->cut = 1;             /* a name cut is another name: the set is not whole */
	if (b->n == b->cap) {
		const uint32_t nc = kgenome_grow_cap(b->cap, 64u);
		uint64_t *t = nc ? realloc(b->v, (size_t)nc * sizeof *t) : NULL;

		if (!t) {
			b->nomem = 1;
			return;
		}
		b->v = t;
		b->cap = nc;
	}
	b->v[b->n++] = kof_hash64_str(name);
}

static void from_pe(const struct kgenome_impsearch_req *rq, struct build *b, enum kgenome_impsearch_state *st)
{
	const struct kgenome_pe_imptab *t = rq->imp;
	char fn[KGENOME_IMPSEARCH_NAME_MAX], nm[KGENOME_IMPSEARCH_NAME_MAX];
	uint32_t i;

	if (!t || !rq->pe->dir[KGENOME_PE_DIR_IMPORT].size) {
		*st = KGENOME_IMPSEARCH_NONE;   /* no import directory: the program gets its APIs some other way, unknown */
		return;
	}
	for (i = 0; i < t->n; i++) {
		const struct kgenome_pe_imp *e = &t->v[i];

		fn[0] = '\0';
		if (e->nameoff)
			(void)kgenome_pe_imp_name(t->from, e, fn, sizeof fn);
		add(b, nm, kgenome_impsearch_name(e->dll < t->n_dll ? t->dll[e->dll] : "", fn, e->ordinal, nm, sizeof nm));
	}
	if (t->status != KGENOME_OK)
		*st = KGENOME_IMPSEARCH_PARTIAL;        /* the thunk budget or memory cut the walk */
	/* TODO(owner): the delay-import directory is not walked by the one import walker (kgenome_pe_imports); until it is, a PE that declares one has
	 * a set that is not whole. Next: walk the delay descriptors in the same walker (one parse), not here. */
	if (rq->pe->dir[KGENOME_PE_DIR_DELAY_IMPORT].size)
		*st = KGENOME_IMPSEARCH_PARTIAL;
}

static void from_elf(const struct kgenome_impsearch_req *rq, struct build *b, enum kgenome_impsearch_state *st)
{
	const struct kgenome_elf_info *e = rq->elf;
	const struct kgenome_elf_symrecs *rs;
	char nm[KGENOME_IMPSEARCH_NAME_MAX], raw[KGENOME_IMPSEARCH_NAME_MAX];
	uint64_t i, nw;

	if (e->kind != KGENOME_ELF_K_EXEC_DYN && e->kind != KGENOME_ELF_K_PIE && e->kind != KGENOME_ELF_K_SHARED) {
		*st = KGENOME_IMPSEARCH_NONE;   /* static, static-pie, an object file, a module: nothing is imported through the loader, unknown */
		return;
	}
	/* the object's .dynsym records, parsed once (rq->tables, PIPE-5): read here, not parsed again */
	if (!(rs = kgenome_elf_tables_of(rq->tables, KGENOME_ELF_SYMTAB_DYN))) {
		*st = KGENOME_IMPSEARCH_PARTIAL;        /* dynamic, but no .dynsym section to read (a stripped section table): the set is not known whole */
		return;
	}
	nw = kgenome_elf_symrecs_decl(rs);
	if (rs->capped) {
		KOF_TRACE("[cap] %s:%d import search: the .dynsym cap was reached, the records after it are not read (partial)\n", __FILE__, __LINE__);
		b->capped = 1;          /* the .dynsym cap (elf_image.h, applied by the walker): the records after it are not read, PARTIAL and said (kgenome_impsearch_make answers TRUNCATED) */
		*st = KGENOME_IMPSEARCH_PARTIAL;
	}
	for (i = 1; i < nw; i++) {
		const struct kgenome_elf_symbol s = i < rs->nv ? rs->v[i] : (struct kgenome_elf_symbol){ 0 };
		uint64_t at, k;

		if (i >= rs->nv) {
			*st = KGENOME_IMPSEARCH_PARTIAL;        /* the file holds fewer than it declares, or the records were refused */
			break;
		}
		if (s.shndx != 0u || ((s.info & 0xfu) != 2u && (s.info & 0xfu) != 0u) || !s.nameoff)
			continue;       /* defined here, or not a function (or untyped) symbol */
		if ((s.info >> 4) != 1u && (s.info >> 4) != 2u)
			continue;       /* not GLOBAL or WEAK */
		at = rs->loc.str + s.nameoff;
		for (k = 0; k + 1u < sizeof raw && at + k < rq->file.n && at + k < rs->loc.str + rs->loc.strn && rq->file.p[at + k]; k++)
			raw[k] = (char)rq->file.p[at + k];
		raw[k] = '\0';
		if (k + 1u >= sizeof raw)
			b->cut = 1;
		if (!k)
			continue;
		add(b, nm, kgenome_impsearch_name(NULL, raw, 0, nm, sizeof nm));
	}
}

enum kgenome_status kgenome_impsearch_make(const struct kgenome_impsearch_req *rq, struct kgenome_impsearch *out)
{
	struct build b;
	enum kgenome_impsearch_state st = KGENOME_IMPSEARCH_COMPLETE;
	uint32_t i, n = 0;

	if (!out)
		return KGENOME_BAD_INPUT;
	memset(out, 0, sizeof *out);
	out->state = KGENOME_IMPSEARCH_NONE;
	if (!rq)
		return KGENOME_BAD_INPUT;
	memset(&b, 0, sizeof b);
	if (rq->pe) {
		from_pe(rq, &b, &st);
	} else if (rq->elf) {
		if (!rq->elf->valid || !rq->file.p)
			return KGENOME_OK;      /* no header to read: NONE */
		if (!rq->tables)
			return KGENOME_BAD_INPUT;       /* no product handed: NONE, said (the records are parsed once by their owner, never here) */
		from_elf(rq, &b, &st);
	} else {
		/* a rule's set: the names given (none is the empty set, complete) */
		for (i = 0; rq->names && i < rq->n_names; i++)
			if (rq->names[i])
				add(&b, rq->names[i], (uint32_t)strlen(rq->names[i]));
	}
	if (b.nomem) {
		free(b.v);
		return KGENOME_NOMEM;
	}
	if (b.cut && st == KGENOME_IMPSEARCH_COMPLETE)
		st = KGENOME_IMPSEARCH_PARTIAL;
	if (b.n)
		qsort(b.v, b.n, sizeof *b.v, u64_cmp);
	for (i = 0; i < b.n; i++)
		if (!n || b.v[n - 1u] != b.v[i])
			b.v[n++] = b.v[i];
	if (n && rq->lg && !kgenome_ledger_charge(rq->lg, (uint64_t)n * sizeof *b.v)) {
		free(b.v);
		KOF_TRACE("[cut] %s:%d import search: %u candidates refused by the ledger\n", __FILE__, __LINE__, (unsigned)n);
		out->state = KGENOME_IMPSEARCH_OVER_BUDGET;
		return KGENOME_OVER_BUDGET;
	}
	out->v = n ? b.v : NULL;
	if (!n)
		free(b.v);
	out->n = n;
	out->state = st;
	for (i = 0; i < n; i++) {
		const uint64_t h = out->v[i];
		unsigned k;

		for (k = 0; k < KGENOME_IMPSEARCH_NAME_BITS; k++) {
			const uint32_t bit = (uint32_t)(h >> (KGENOME_IMPSEARCH_MASK_LOG2 * k)) & (KGENOME_IMPSEARCH_MASK_BITS - 1u);

			out->mask[bit >> 6] |= 1ull << (bit & 63u);
		}
	}
	return b.capped ? KGENOME_TRUNCATED : KGENOME_OK;
}

void kgenome_impsearch_free(struct kgenome_impsearch *s, struct kgenome_ledger *lg)
{
	if (!s)
		return;
	if (lg && s->n)
		kgenome_ledger_release(lg, kgenome_impsearch_bytes(s));
	free(s->v);
	memset(s, 0, sizeof *s);
	s->state = KGENOME_IMPSEARCH_NONE;
}

/* Is the hash `h` in the sorted array of `s`? */
static int has(const struct kgenome_impsearch *s, uint64_t h)
{
	uint32_t lo = 0, hi = s->n;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (s->v[mid] < h)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < s->n && s->v[lo] == h;
}

enum kgenome_impsearch_answer kgenome_impsearch_in(const struct kgenome_impsearch *a, const struct kgenome_impsearch *b)
{
	uint32_t i;

	if (!a || !b || a->state != KGENOME_IMPSEARCH_COMPLETE || b->state != KGENOME_IMPSEARCH_COMPLETE)
		return KGENOME_IMPSEARCH_UNKNOWN;       /* an incomplete set never says "not contained": see the table in impsearch.h */
	for (i = 0; i < KGENOME_IMPSEARCH_MASK_BITS / 64u; i++)
		if (a->mask[i] & ~b->mask[i])
			return KGENOME_IMPSEARCH_NO;    /* the mask: a bit of a name of `a` that no name of `b` set (never a false NO) */
	if (a->n > b->n)
		return KGENOME_IMPSEARCH_NO;
	for (i = 0; i < a->n; i++)
		if (!has(b, a->v[i]))
			return KGENOME_IMPSEARCH_NO;
	return KGENOME_IMPSEARCH_YES;
}

enum kgenome_impsearch_answer kgenome_impsearch_equal(const struct kgenome_impsearch *a, const struct kgenome_impsearch *b)
{
	if (!a || !b || a->state != KGENOME_IMPSEARCH_COMPLETE || b->state != KGENOME_IMPSEARCH_COMPLETE)
		return KGENOME_IMPSEARCH_UNKNOWN;
	if (a->n != b->n || memcmp(a->mask, b->mask, sizeof a->mask))
		return KGENOME_IMPSEARCH_NO;
	return !a->n || !memcmp(a->v, b->v, (size_t)a->n * sizeof *a->v) ? KGENOME_IMPSEARCH_YES : KGENOME_IMPSEARCH_NO;
}
