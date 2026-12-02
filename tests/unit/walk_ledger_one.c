/*
 * walk_ledger_one - D1B-N2: what the walk holds has ONE carrier, the walk's ledger, and the scanner's ceiling follows it as it changes.
 *
 * The walk's bytes were charged to the scanner by oc_walk_sync, from a copy (walk_charged) of the walk ledger's `used` kept equal by hand at
 * each sync. A change of the walk's ledger between two syncs - the lib giving back the trace, a cache evicted - left the scanner charged a
 * stale amount until the next sync, whenever that came.
 *
 * The diagnose scan's bytes had the same shape (sc->obj.diag.charged, a copy of the graph ledger's `used` taken when the scan ended).
 *
 * RED on base (measured): bytes the walk's ledger takes between two syncs of the engine leave sc->ledger.resident where it was;
 * bytes the graph's ledger gives back after the scan leave it where it was too.
 * GREEN after: the scanner's resident moves by exactly what each ledger gave back, at once (kgenome_ledger.account, kgenome_budget.led_account).
 *
 * WHY THE OLD TESTS MISSED IT: (b) every ledger test read the scanner after a sync point (the end of a stage); none changed the walk between two.
 */
#define _GNU_SOURCE

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include <phenotype/diag_wrapper_private.h>
#include <phenotype/diag_scan_state.h>

#define CKM(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static kof_scanner *sc;
static uint8_t img[1u << 16];
static uint8_t code[1u << 12];

struct got {
	unsigned n;
	int walked;
	uint64_t res0, res1, used0, used1, grew;
	int graph;
	uint64_t gres0, gres1, gback;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct got *g = user;

	(void)name; (void)bytes; (void)len; (void)res;
	if (g->n++ || !sc->obj.diag.walk)
		return 0;
	g->walked = 1;
	g->res0 = sc->ledger.resident;
	g->used0 = sc->obj.diag.walk_led.used;
	/* the lib's ledger of the walk takes 4096 bytes and gives them back, between two syncs of the engine (a cache growing and evicted) */
	(void)kgenome_ledger_try(&sc->obj.diag.walk_led, 4096u);
	g->grew = sc->ledger.resident - g->res0;
	kgenome_ledger_release(&sc->obj.diag.walk_led, 4096u);
	g->res1 = sc->ledger.resident;
	g->used1 = sc->obj.diag.walk_led.used;
	if (sc->obj.diag.graph && sc->obj.diag.graph->led.used >= 64u) {
		g->graph = 1;
		g->gres0 = sc->ledger.resident;
		g->gback = 64u;
		kgenome_ledger_release(&sc->obj.diag.graph->led, g->gback);    /* the graph gives 64 bytes back after the scan */
		g->gres1 = sc->ledger.resident;
	}
	return 0;
}

int main(void)
{
	kof_engine *eng = keng_open("build/release/databases");
	struct kof_scan_option opt;
	struct got g;
	unsigned n = 0, k;
	uint64_t len;

	if (!eng) {
		printf("walk ledger one: no database - nothing tested\n");
		return 0;
	}
	sc = kscan_new(eng);
	CKM(sc != NULL, "no scanner");
	if (!sc)
		return 1;
	n = cf_stager64(code, 0);
	for (k = 0; k < 40; k++)
		n = cf_filler64(code, n, k);
	len = cf_elf64(img, sizeof img, code, n);
	memset(&opt, 0, sizeof opt);
	memset(&g, 0, sizeof g);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	(void)kof_scan_set_explain(sc, 1);              /* every diagnose asked: the analysis walks the object */
	kscan_bytes(sc, img, len, "walk.elf", &opt, on_object, &g);
	CKM(g.walked, "fixture: the object was not walked");
	CKM(g.grew == 4096u, "D1B-N2: the walk's ledger took 4096 bytes and the scanner's resident moved by %llu (it keeps a copy of what the walk held)",
	    (unsigned long long)g.grew);
	CKM(g.res1 == g.res0 && g.used1 == g.used0, "D1B-N2: given back, the scanner is where it was (%llu, was %llu)", (unsigned long long)g.res1,
	    (unsigned long long)g.res0);
	CKM(g.graph, "fixture: no diagnose graph holding bytes");
	CKM(g.gres0 - g.gres1 == g.gback, "diag.charged: the graph's ledger gave back %llu bytes and the scanner's resident moved by %lld",
	    (unsigned long long)g.gback, (long long)(g.gres0 - g.gres1));
	kscan_free(sc);
	keng_close(eng);
	if (fails) {
		printf("walk ledger one: %d failure(s)\n", fails);
		return 1;
	}
	printf("walk ledger one: ok\n");
	return 0;
}
