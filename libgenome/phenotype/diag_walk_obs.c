/*
 * diag_walk_obs.c - WHAT THE WALK'S ONE DECODE REPORTS, and the tables kept from it (E2, 2026-12-07).
 *
 * Owner, verbatim: "tại sao lại có thể loại walk code đoc rồi code map đọc lần nữa rồi call name, xref feed dọc lần nữa?" / "thế mày làm gì với cơ chế
 * tạo API, báo với engine và dùng lại kết quả?" -> "làm ngay". Before this the codemap (codemap.c), the PE import route (diag_pe.c), the ELF import route
 * (diag_elfimp.c, twice) and the engine's data-address map (scan_routine_elf.c) each read every code extent again after the walk had decoded it, through
 * kgenome_diag_code_run (M, E1 on corp300 with the sigs database: 59.1 M instructions read again by the code_run readers for 31.8 M the walks decoded).
 *
 * THE MECHANISM is the one the walk's other products already use (the kernel-entry sites, the PE stubs): a reader is REGISTERED on the walk before it is
 * made (kgenome_diag_walk_want for the lib's tables, kgenome_diag_walk_observe for a caller's observer), the descent hands every instruction it decodes to
 * kgenome_diag_walk_report once, in the order read, and each reader writes its own table; the tables are put in address order when the descent is done and
 * read through their API (kgenome_diag_walk_cmrefs, kgenome_diag_walk_xfers). No instruction is kept for them. A table that was not registered is a
 * missing product, said (KGENOME_BAD_INPUT) - never a second read.
 *
 * WHAT THE TABLES HOLD is what the walk reached and nothing else (owner decision D3: unreached code is not decoded): the code_run readers met the same
 * instructions through the walk's `reach` (a byte no path reached was stepped over), so the tables are the instructions they saw; where they differ
 * (instructions that overlap, a run whose extent ended inside a record) the walk's is the one decode (tests/lib/genome/walk_observe.c, the differential).
 *
 * MEMORY: outside the descent's allowance while the walk is made, then charged to the ledger that holds the walk as a product of its own (a refusal gives
 * the tables back, status OVER_BUDGET; the walk is never cut for them). An entry is 24 bytes (a codemap reference) or 40 (a transfer); a call or a branch
 * is one instruction in four to six.
 */
#include <stdlib.h>
#include <string.h>

#include "diag_wrapper_private.h"
#include "codemap.h"
#include <genotype/image/image_addr.h>
#include <kofdebug.h>

int kgenome_diag_walk_want(struct kgenome_diag_walk *wk, unsigned tables)
{
	if (!wk)
		return 0;
	if (wk->built && (wk->want & tables) != tables)
		return 0;               /* made without them: they would be empty, said by their readers */
	wk->want |= tables;
	return 1;
}

unsigned kgenome_diag_walk_tables_for(unsigned run)
{
	return ((run & KGENOME_DIAG_RUN_SYMBOL) ? KGENOME_DIAG_WALK_T_XFER : 0u) | ((run & KGENOME_DIAG_RUN_LINEAGE) ? KGENOME_DIAG_WALK_T_CODEMAP : 0u) |
	       ((run & (KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL)) ? KGENOME_DIAG_WALK_T_CWR : 0u);
}

int kgenome_diag_walk_observe(struct kgenome_diag_walk *wk, const struct kgenome_diag_walk_obs *o)
{
	if (!wk || !o || !o->fn || wk->built || wk->n_obs == KGENOME_DIAG_WALK_OBS_MAX)
		return 0;
	wk->obs[wk->n_obs++] = *o;
	return 1;
}

/* THE TABLES ARE THEIR OWN PRODUCT, NOT THE WALK'S ALLOWANCE (coordinator 2026-12-07, rule 4: a table that took the descent's room cut one 22.4 MB walk from
 * 1.79 M to 1.45 M instructions). While the descent runs they grow outside the ledger, so the descent sees the ledger exactly as with no reader registered;
 * when it is done (kgenome_diag_walk_report_done) what they hold is charged to the ledger that holds the walk, and a refusal gives them back and says so
 * (OVER_BUDGET): the walk is never cut for them. */

/* One more entry of a table. 0 when refused: the table stops there and says so (t_status NOMEM). */
/* KNOWN DEFECT AUD-WALKOBS-COEXIST (2026-12-10, M) [sev M]: the codemap and transfer tables (cm, xf) are filled in path order from on_insn while the descent runs, so they are alive at its peak beside rec, page_of and the blocks, and grow by doubling.
 * Trigger: any walk with a table wanted. Effect: gdb (11.7 MB, 1.45 M insn): 12.0 MB in kgenome_diag_walk_report of a 124 MB heap peak (rec 33, page_of 20, grow_slow 12, the file 11), measured with mt.c.
 * Reproducer: engram2p + peak.sh on ramcp/gdb (scratchpad). Fix: fill the tables after the descent from what the walk holds (needs the instructions again), or grow by 1/8 as trace_store does.
 * Risk: a second read of the code (time unmeasured); order and dedup (t_dup) must be identical. See REV-WALKOBS-UNCHARGED in this function. */
static int t_grow(struct kgenome_diag_walk *wk, void **v, uint32_t *cap, uint32_t n, size_t each)
{
	uint32_t nc;
	void *nv;

	if (n < *cap)
		return 1;
	/* KNOWN DEFECT REV-WALKOBS-UNCHARGED (2026-12-08, R) [sev M]: the codemap and transfer tables grow by plain realloc while the walk is made and
	 * are charged to the ledger only at kgenome_diag_walk_report_done, after the bytes exist. Trigger: a large object whose walk reaches millions of
	 * calls and branches. Effect: the peak is outside the ceiling (rule: a builder asks first, kof_budget_ask); the refusal comes after the cost.
	 * Reproducer: memtrace of a 50 MB static binary with CODEMAP wanted. Fix: charge each doubling through the walk's ledger here (t_grow), refuse
	 * with OVER_BUDGET before realloc. */
	nc = *cap ? *cap * 2u : 256u;
	if (nc <= *cap || (nv = realloc(*v, (size_t)nc * each)) == NULL) {
		KOF_TRACE("[cut] %s:%d walk table (codemap/xfer) cannot grow from %u to %u entries of %zu bytes: no memory\n", __FILE__, __LINE__, *cap, nc, each);
		wk->t_status = KGENOME_NOMEM;
		return 0;
	}
	*v = nv;
	*cap = nc;
	return 1;
}

void kgenome_diag_walk_report(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj, const struct kgenome_cell_insn *in, int path_start)
{
	uint32_t i;

	if ((wk->want & KGENOME_DIAG_WALK_T_CODEMAP) && wk->t_status == KGENOME_OK) {
		struct kgenome_codemap_ref r;

		/* the walk reads in the object's addresses: a target is made a file offset by the image (identity 0) */
		if (kgenome_codemap_ref_of(obj, wk->size, 0, in, &r) &&
		    t_grow(wk, (void **)&wk->cm, &wk->cap_cm, wk->n_cm, sizeof *wk->cm))
			wk->cm[wk->n_cm++] = r;
	}
	if ((wk->want & KGENOME_DIAG_WALK_T_XFER) && wk->t_status == KGENOME_OK) {
		struct kgenome_cell_xfer x;

		if (kgenome_cell_xfer_of(in, &x) && t_grow(wk, (void **)&wk->xf, &wk->cap_xf, wk->n_xf, sizeof *wk->xf))
			wk->xf[wk->n_xf++] = x;
	}
	for (i = 0; i < wk->n_obs; i++)
		wk->obs[i].fn(wk->obs[i].user, in, path_start);
}

static int cm_cmp(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_codemap_ref *)a)->at, y = ((const struct kgenome_codemap_ref *)b)->at;

	return x < y ? -1 : x > y;
}

static int xf_cmp(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_cell_xfer *)a)->at, y = ((const struct kgenome_cell_xfer *)b)->at;

	return x < y ? -1 : x > y;
}

/* In address order, one entry per offset: the descent reads in path order, and an instruction is decoded once (`starts`), so a second entry at an offset is
 * counted (dup) and dropped rather than read twice by a table's reader. */
void kgenome_diag_walk_report_done(struct kgenome_diag_walk *wk)
{
	uint32_t i, w;
	uint64_t bytes;

	if (wk->n_cm > 1u) {
		qsort(wk->cm, wk->n_cm, sizeof *wk->cm, cm_cmp);
		for (i = w = 1; i < wk->n_cm; i++)
			if (wk->cm[i].at != wk->cm[w - 1u].at)
				wk->cm[w++] = wk->cm[i];
		wk->t_dup += wk->n_cm - w;
		wk->n_cm = w;
	}
	if (wk->n_xf > 1u) {
		qsort(wk->xf, wk->n_xf, sizeof *wk->xf, xf_cmp);
		for (i = w = 1; i < wk->n_xf; i++)
			if (wk->xf[i].at != wk->xf[w - 1u].at)
				wk->xf[w++] = wk->xf[i];
		wk->t_dup += wk->n_xf - w;
		wk->n_xf = w;
	}
	/* charged now, as the product they are; refused: given back, said */
	bytes = (uint64_t)wk->cap_cm * sizeof *wk->cm + (uint64_t)wk->cap_xf * sizeof *wk->xf;
	if (bytes && wk->lg && !kgenome_ledger_charge(wk->lg, bytes)) {
		free(wk->cm);
		free(wk->xf);
		wk->cm = NULL;
		wk->xf = NULL;
		KOF_TRACE("[cut] %s:%d walk tables (%u codemap, %u xfer entries, %llu bytes) refused by the walk's ledger: given back\n", __FILE__, __LINE__, wk->n_cm, wk->n_xf, (unsigned long long)bytes);
		wk->n_cm = wk->cap_cm = wk->n_xf = wk->cap_xf = 0;
		wk->t_status = KGENOME_OVER_BUDGET;
		return;
	}
	/* held as the walk's own bytes (g_bytes, g_charged): they move with the walk when a scan binds it (kgenome_diag_walk_bind) */
	if (wk->lg)
		wk->g_charged += bytes;
	wk->g_bytes += bytes;
	wk->t_charged = bytes;
}

void kgenome_diag_walk_report_free(struct kgenome_diag_walk *wk)
{
	const uint64_t back = wk->t_charged < wk->g_charged ? wk->t_charged : wk->g_charged;

	free(wk->cm);
	free(wk->xf);
	wk->g_bytes = wk->t_charged < wk->g_bytes ? wk->g_bytes - wk->t_charged : 0u;
	if (wk->lg && back) {
		kgenome_ledger_release(wk->lg, back);
		wk->g_charged -= back;
	}
	wk->t_charged = 0;
	wk->cm = NULL;
	wk->xf = NULL;
	wk->n_cm = wk->cap_cm = wk->n_xf = wk->cap_xf = 0;
	wk->t_status = KGENOME_OK;
	wk->t_dup = 0;
}

void kgenome_diag_walk_tables_free(struct kgenome_diag_walk *wk)
{
	if (!wk)
		return;
	kgenome_diag_walk_report_free(wk);
	/* a freed table says so: t_state answers BAD_INPUT ("not registered") for it, and kgenome_diag_walk_want refuses it on a walk already made */
	wk->want &= ~(KGENOME_DIAG_WALK_T_CODEMAP | KGENOME_DIAG_WALK_T_XFER);
}

/* What a table's reader is told: not registered (BAD_INPUT, NULL), refused room (NOMEM), the walk cut (OVER_BUDGET: what it read) or not made for the
 * architecture (UNSUPPORTED: nothing read), else OK. */
static enum kgenome_status t_state(const struct kgenome_diag_walk *wk, unsigned t)
{
	if (!wk || !wk->built || !(wk->want & t))
		return KGENOME_BAD_INPUT;
	if (wk->t_status != KGENOME_OK)
		return wk->t_status;
	if (!wk->g)
		return KGENOME_UNSUPPORTED;
	return wk->g->status == KGENOME_OK || wk->g->status == KGENOME_OVER_BUDGET || wk->g->status == KGENOME_UNSUPPORTED ? wk->g->status : KGENOME_OK;
}

const struct kgenome_codemap_ref *kgenome_diag_walk_cmrefs(const struct kgenome_diag_walk *wk, uint32_t *n, enum kgenome_status *st)
{
	*st = t_state(wk, KGENOME_DIAG_WALK_T_CODEMAP);
	*n = *st == KGENOME_BAD_INPUT ? 0u : wk->n_cm;
	return *st == KGENOME_BAD_INPUT ? NULL : wk->cm;
}

const struct kgenome_cell_xfer *kgenome_diag_walk_xfers(const struct kgenome_diag_walk *wk, uint32_t *n, enum kgenome_status *st)
{
	*st = t_state(wk, KGENOME_DIAG_WALK_T_XFER);
	*n = *st == KGENOME_BAD_INPUT ? 0u : wk->n_xf;
	return *st == KGENOME_BAD_INPUT ? NULL : wk->xf;
}
