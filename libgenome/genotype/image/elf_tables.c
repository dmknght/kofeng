/*
 * elf_tables.c - THE ONE WALKER OF AN ELF'S SYMBOL TABLES (fix_pipe package 8, PIPE-5): every record of .symtab and .dynsym parsed once,
 * into the product the engine keeps for the object (struct kgenome_elf_tables, elf_image.h). The readers read the records from it.
 *
 * A file of its own, apart from the record reader (kgenome_elf_symbol_at, elf_walk.c), so a test that counts the record parses by wrapping
 * that reader at link time sees these calls too (tests/unit/tables_once.c).
 */
#include "elf_image.h"
#include <kofdebug.h>
#include <kgenome_budget.h>
#include <stdlib.h>
#include <string.h>

/*
 * How many records of the table `t` the walk parses: all it holds, or KGENOME_ELF_DYNSYM_CAP of a .dynsym that DECLARES more (the
 * temporary cap, elf_image.h; the one site it is applied, traced "[cap]"). The cut is decided on the declared count, which is what the
 * readers that count declared records (the symbol block, the import set) always decided it on; a reader that counts held records sees
 * it as nv < loc.n.
 */
static uint64_t tables_walk_n(const struct kgenome_elf_symtab *t, uint8_t *capped)
{
	*capped = 0;
	if (t->origin != 2u /* .dynsym, kof_sym_origin's numbering (kgenome_elf_symtab_of) */ || t->n_decl <= KGENOME_ELF_DYNSYM_CAP)
		return t->n;
	KOF_TRACE("[cap] elf dynsym: %llu records declared, cut at %u\n", (unsigned long long)t->n_decl, KGENOME_ELF_DYNSYM_CAP);
	*capped = 1;
	return t->n < KGENOME_ELF_DYNSYM_CAP ? t->n : KGENOME_ELF_DYNSYM_CAP;
}

static enum kgenome_status tables_one(const struct kgenome_elf_tables_req *rq, enum kgenome_elf_symtab_want want, struct kgenome_elf_symrecs *r)
{
	uint64_t n, i;

	r->present = (uint8_t)kgenome_elf_symtab_of(rq->file, rq->elf, want, &r->loc);
	if (!r->present)
		return KGENOME_OK;
	n = tables_walk_n(&r->loc, &r->capped);
	if (!r->loc.off)
		n = 0;          /* a table at offset 0 has no record kgenome_elf_symbol_at reads */
	if (!n)
		return KGENOME_OK;
	if (n > SIZE_MAX / sizeof *r->v || (rq->lg && !kgenome_ledger_charge(rq->lg, n * sizeof *r->v))) {
		KOF_TRACE("[cut] %s:%d elf symbol records: %llu records are refused (size overflow or the ledger)\n", __FILE__, __LINE__, (unsigned long long)n);
		r->refused = 1;
		return KGENOME_OVER_BUDGET;
	}
	r->v = malloc((size_t)n * sizeof *r->v);
	if (!r->v) {
		if (rq->lg)
			kgenome_ledger_release(rq->lg, n * sizeof *r->v);
		r->refused = 1;
		return KGENOME_NOMEM;
	}
	/* every record below loc.n lies whole in the file (loc.n is clipped to it), so none is refused here */
	for (i = 0; i < n && kgenome_elf_symbol_at(rq->file, &r->loc, i, &r->v[i]); i++)
		;
	r->nv = i;
	return KGENOME_OK;
}

enum kgenome_status kgenome_elf_tables_make(const struct kgenome_elf_tables_req *rq, struct kgenome_elf_tables *out)
{
	struct kgenome_elf_symtab b;
	enum kgenome_status s1, s2;

	if (!out)
		return KGENOME_BAD_INPUT;
	memset(out, 0, sizeof *out);
	if (!rq)
		return out->status = KGENOME_BAD_INPUT;
	if (!rq->file.p || !rq->elf || !rq->elf->valid)
		return KGENOME_OK;      /* nothing to read: the empty product */
	s1 = tables_one(rq, KGENOME_ELF_SYMTAB_FULL, &out->full);
	s2 = tables_one(rq, KGENOME_ELF_SYMTAB_DYN, &out->dyn);
	/* the choice BEST makes (a .symtab with its strings, else .dynsym, else a nameless .symtab), asked of the one locator */
	if (kgenome_elf_symtab_of(rq->file, rq->elf, KGENOME_ELF_SYMTAB_BEST, &b))
		out->best = b.origin == 2u ? 2u : 1u;
	out->status = s1 != KGENOME_OK ? s1 : s2;
	return out->status;
}

void kgenome_elf_tables_free(struct kgenome_elf_tables *t, struct kgenome_ledger *lg)
{
	if (!t)
		return;
	if (lg)
		kgenome_ledger_release(lg, kgenome_elf_tables_bytes(t));
	free(t->full.v);
	free(t->dyn.v);
	memset(t, 0, sizeof *t);
}

const struct kgenome_elf_symrecs *kgenome_elf_tables_of(const struct kgenome_elf_tables *t, enum kgenome_elf_symtab_want want)
{
	if (!t)
		return NULL;
	switch (want) {
	case KGENOME_ELF_SYMTAB_FULL:
		return t->full.present ? &t->full : NULL;
	case KGENOME_ELF_SYMTAB_DYN:
		return t->dyn.present ? &t->dyn : NULL;
	case KGENOME_ELF_SYMTAB_BEST:
	default:
		return t->best == 1u ? &t->full : t->best == 2u ? &t->dyn : NULL;
	}
}
