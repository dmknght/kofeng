/* Known case g_charged (libgenome/phenotype/diag_wrapper_walk.c): what the descent holds charged mirrors g_bytes. */
#include <stdint.h>
#include <stdlib.h>

struct kgenome_ledger { uint64_t used; };
struct kgenome_diag_walk { struct kgenome_ledger *lg; uint64_t lg_charged, g_bytes, g_charged; uint32_t cap_tr; };
int kgenome_ledger_try(struct kgenome_ledger *l, uint64_t n);
void kgenome_ledger_release(struct kgenome_ledger *l, uint64_t n);

/* EXPECT MIRROR_SAME report struct kgenome_diag_walk.g_charged struct kgenome_diag_walk.g_bytes */
/* EXPECT MIRROR_SAME chain struct kgenome_diag_walk.lg_charged struct kgenome_diag_walk.g_charged */
void walk_bind(struct kgenome_diag_walk *wk, struct kgenome_ledger *lg)
{
	if (!wk || wk->lg == lg)
		return;
	if (wk->lg)
		kgenome_ledger_release(wk->lg, wk->lg_charged + wk->g_charged);
	wk->lg = lg;
	wk->lg_charged = wk->g_charged = 0;
	if (lg) {
		uint64_t have = (uint64_t)wk->cap_tr;

		if (have && kgenome_ledger_try(lg, have))
			wk->lg_charged = have;
		if (wk->g_bytes && kgenome_ledger_try(lg, wk->g_bytes))
			wk->g_charged = wk->g_bytes;
	}
}
