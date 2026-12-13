/*
 * diag_scan_prod.c - THE ROUTES' PRODUCT (E22, S4; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng"). The static
 * syscall route and the symbol route read the walk's instructions while they are in hand, so they run inside kgenome_diag_walk_ensure, for the routes
 * registered with the walk before it is made (kgenome_diag_walk_routes), into a scan object kept on the walk; the diagnose scan adopts it
 * (kgenome_diag_scan_with_inputs) and does not run those routes.
 */
#include "diag_wrapper_private.h"
#include "diag_scan_private.h"     /* kgenome_diag_fixed_arch */

/* The routes the walk runs while it is made (S4), as a scan object runs them: x86 both, an architecture whose numbers are fixed the syscall route only. */
unsigned kgenome_diag_walk_route_mask(const struct kgenome_obj *obj, unsigned run)
{
	run &= KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL;
	if (kgenome_diag_pe_foreign(obj))      /* a PE of another machine is walked, its routes are x86's (kgenome_diag_pe_foreign) */
		return 0u;
	if (obj->arch != KGENOME_ARCH_X86 && obj->arch != KGENOME_ARCH_X86_64)
		run = kgenome_diag_fixed_arch(obj) ? run & KGENOME_DIAG_RUN_SYSCALL : 0u;
	return run;
}

int kgenome_diag_walk_routes(struct kgenome_diag_walk *wk, const struct kgenome_diag_walk_routes *r)
{
	if (!wk || !r || wk->built)
		return 0;
	free(wk->rt_keep);
	wk->rt_keep = NULL;
	wk->rt = *r;
	wk->rt.run &= KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL;
	if (r->n_keep_caps && r->keep_caps) {
		if (!(wk->rt_keep = malloc((size_t)r->n_keep_caps * sizeof *wk->rt_keep)))
			return 0;
		memcpy(wk->rt_keep, r->keep_caps, (size_t)r->n_keep_caps * sizeof *wk->rt_keep);
	}
	wk->rt.keep_caps = wk->rt_keep;
	wk->rt.n_keep_caps = wk->rt_keep ? r->n_keep_caps : 0u;
	return 1;
}

/*
 * THE ROUTES' PRODUCT, made while the walk is made (S4): a scan object over the walk, with the registered inputs and budget, that runs the static syscall
 * route and the symbol route once and is kept on the walk until a diagnose scan adopts it. Its ledger is the budget's: led_account is the walk's owner's.
 */
void kgenome_diag_walk_prod_make(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj, const uint8_t *base, uint64_t size)
{
	struct kgenome_diag_scan *s;
	struct kgenome_budget b = wk->rt.budget;
	const unsigned mask = kgenome_diag_walk_route_mask(obj, wk->rt.run);

	if (!mask || wk->prod || wk->prod_making)
		return;
	/* ONE ROOM (E26-LEDGER-OVER, fixed E28): the registered budget is the room the walk and the routes share, not one each. The walk is made first and its
	 * held ledger has seen the most it took (`peak`), so the routes get the rest; the routes' product cannot take what the walk took, and the two never pass
	 * the room between them. A charge that does not fit is refused by the product's ledger (OVER_BUDGET, said by the scan that adopts it). Measured: corp300
	 * 019 (sigs db) held 146.5 MB over a 134.2 MB ceiling when both were allowed the room (e27/acct019.log). */
	if (wk->lg && b.max_bytes)
		b.max_bytes = b.max_bytes > wk->lg->peak ? b.max_bytes - wk->lg->peak : 1u;
	s = wk->prod_into ? wk->prod_into : kgenome_diag_scan_new(base, size, kgenome_diag_code_bytes(obj, size), &b, NULL);
	if (!s) {
		if (wk->lg)
			kgenome_ledger_note(wk->lg, KGENOME_NOMEM);
		return;
	}
	wk->prod_making = 1;
	if (!s->walk)
		s->walk = wk;
	s->relocs = wk->rt.relocs;
	s->imports = wk->rt.imports;
	s->keep_caps = wk->rt.keep_caps;
	s->n_keep_caps = wk->rt.n_keep_caps;
	s->run = mask;
	kgenome_diag_scan_run_routes(s, obj, base, size, mask, 0);
	s->keep_caps = NULL;            /* (the walk's copy: the adopting scan names its own) */
	s->n_keep_caps = 0;
	wk->prod = s;
	wk->prod_making = 0;
}

void kgenome_diag_walk_prod_free(struct kgenome_diag_walk *wk)
{
	if (wk && wk->prod) {
		struct kgenome_diag_scan *s = wk->prod;

		wk->prod = NULL;
		s->walk = NULL;         /* (the walk is not the product's to free) */
		kgenome_diag_scan_free(s);
	}
}

/*
 * THE ADOPTION (S4): the walk's product becomes the diagnose scan - its nodes, links, notes and status as the routes left them - with the scan's own inputs
 * and budget put on it. Its ledger keeps what the routes hold, under the scan's allowance on top of that (the bytes were the walk owner's as they were
 * taken: the same led_account). NULL when the walk holds none for these bytes.
 */
struct kgenome_diag_scan *kgenome_diag_walk_prod_take(struct kgenome_diag_walk *wk, const uint8_t *base, uint64_t size, unsigned run, const struct kgenome_budget *b)
{
	struct kgenome_diag_scan *s;
	struct kgenome_budget dflt;

	if (!wk || !wk->prod || wk->prod->base != base || wk->prod->size != size)
		return NULL;
	if (!(wk->prod->ran & run))
		return NULL;            /* none of this scan's routes: not its product */
	s = wk->prod;
	wk->prod = NULL;
	kgenome_diag_budget_of(b, size, s->bud.code_bytes, &dflt);        /* the caller's budget, merged as kgenome_diag_scan_new merges it (one rule) */
	if (b) {
		s->led.account = b->led_account;
		s->led.account_user = b->led_account_user;
	}
	s->bud = dflt;
	/* What the routes hold plus the caller's allowance: the caller's room is what is LEFT after what the routes hold (their bytes were told to its account
	 * as they were taken), so this is not a second room (E28: the pass over the ceiling was the routes' budget taken whole beside the walk's, prod_make). */
	s->led.limit = dflt.max_bytes ? dflt.max_bytes + s->led.used : 0u;
	return s;
}

