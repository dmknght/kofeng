/*
 * diag_wrapper_slots - SLOTS-1: a frame keeps every live stack slot it is given, its table growing with the frame (charged to the scan's
 * ledger), up to a cost bound; past the bound, or when the ledger refuses, the oldest goes and the scan says TRUNCATED.
 *
 * RED on base (measured): a frame of 1000 distinct slots answers UNK for the first 808 (a fixed table of 192 that overwrote its oldest), and a
 * copy of the state has only 192.
 * GREEN after: all 1000 read back, in the frame and in a copy, and the scan says nothing; with a ledger too small for the table the scan says
 * TRUNCATED and keeps what it could.
 *
 * WHY THE OLD TESTS MISSED IT: (b) no test gave a frame more than 192 live slots; the corpus did (corp300 017, a static libc function).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <phenotype/diag_wrapper_private.h>
#include <phenotype/diag_scan_state.h>

static int fails;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static unsigned readable(struct kgenome_diag_wrapper_frame *f, unsigned n)
{
	unsigned i, k = 0;

	for (i = 0; i < n; i++) {
		struct kgenome_diag_wrapper_val v = kgenome_diag_wrapper_slot_get(f, -(int32_t)(8u * (i + 1u)));

		k += v.t == KGENOME_DIAG_WRAPPER_V_CONST && v.v == (int64_t)i;
	}
	return k;
}

int main(void)
{
	struct kgenome_diag_scan *s = calloc(1, sizeof *s);
	struct kgenome_diag_wrapper_ctx c;
	struct kgenome_diag_wrapper_frame f, g;
	const unsigned N = 1000u;
	unsigned i, got;

	if (!s)
		return 1;
	memset(&c, 0, sizeof c);
	c.s = s;
	kgenome_ledger_init(&s->led, 64u << 20);
	memset(&f, 0, sizeof f);
	memset(&g, 0, sizeof g);
	for (i = 0; i < N; i++) {
		struct kgenome_diag_wrapper_val v = { KGENOME_DIAG_WRAPPER_V_CONST, 0, (int64_t)i };

		kgenome_diag_wrapper_slot_put(&c, &f, -(int32_t)(8u * (i + 1u)), v);
	}
	got = readable(&f, N);
	CK(got == N, "SLOTS-1: %u of %u live slots read back (the oldest were overwritten)", got, N);
	CK(kgenome_diag_scan_status(s) == KGENOME_OK, "a frame within its bound says nothing (status %d)", (int)kgenome_diag_scan_status(s));
	kgenome_diag_wrapper_frame_copy(&c, &g, &f);
	got = readable(&g, N);
	CK(got == N, "SLOTS-1: a copy of the state holds %u of %u slots", got, N);

	/* a ledger with no room for the table: the frame keeps nothing more, and it is said */
	{
		struct kgenome_diag_scan *t = calloc(1, sizeof *t);
		struct kgenome_diag_wrapper_ctx d;
		struct kgenome_diag_wrapper_frame h;
		struct kgenome_diag_wrapper_val v = { KGENOME_DIAG_WRAPPER_V_CONST, 0, 7 };

		memset(&d, 0, sizeof d);
		memset(&h, 0, sizeof h);
		if (t) {
			d.s = t;
			kgenome_ledger_init(&t->led, 16u);
			kgenome_diag_wrapper_slot_put(&d, &h, -8, v);
			CK(kgenome_diag_scan_status(t) == KGENOME_TRUNCATED || kgenome_diag_scan_status(t) == KGENOME_OVER_BUDGET,
			   "a slot the ledger would not hold is said (status %d)", (int)kgenome_diag_scan_status(t));
			free(h.slot);
			free(t);
		}
	}
	free(f.slot);
	free(g.slot);
	free(s);
	if (fails) {
		printf("diag wrapper slots: %d failure(s)\n", fails);
		return 1;
	}
	printf("diag wrapper slots: ok\n");
	return 0;
}
