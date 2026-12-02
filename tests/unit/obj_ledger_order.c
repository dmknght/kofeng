/*
 * obj_ledger_order - what an object leaves held does not depend on what the scanner scanned before (PT-16), and a decode cache is given back
 * after its last reader.
 *
 * RP-L-ORDER (2026-12-01): the last object's matcher state and found-table were given back in st_facts, after FACTS had begun charging this
 * object (the import set): a new tree starts its ledger at zero (kof_scan_budget) and oc_scan_release saturates, so the release ate this
 * object's charge, and the first object of a scanner ended holding more than every later one.
 * RP-O1 / RP-O2: the walk's trace was trimmed in NORMZ, before the walk existed on an object whose first walk reader is the diagnose analysis
 * (ANALYSE, VERDICT, REPORT), so the trace stayed to the next object; and a reader after the trim re-walks the whole object.
 *
 * RED on base (measured): (A) the bytes held after the first scan of an object differ from those after the second; (B) after the object's
 * pipeline its walk still holds its trace.
 * GREEN after: (A) every scan of one object on one scanner ends holding the same; (B) the trace is given back when the pipeline ends, the walk
 * and its table kept.
 *
 * WHY THE OLD TESTS MISSED IT: (b) the ledger tests read one object on a fresh scanner, or the end of a tree; none compared the second object.
 */
#define _GNU_SOURCE

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include <phenotype/diag_wrapper_private.h>

#define CKM(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static kof_scanner *sc;
static uint8_t img[1u << 18];
static uint8_t code[1u << 17];

struct got {
	unsigned n;
	int walk, trace;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct got *g = user;

	(void)name; (void)bytes; (void)len; (void)res;
	if (g->n++)
		return 0;
	g->walk = sc->obj.diag.walk != NULL;
	g->trace = sc->obj.diag.walk && sc->obj.diag.walk->has_trace;
	return 0;
}

static uint64_t scan_once(const uint8_t *b, uint64_t len, struct got *g)
{
	struct kof_scan_option opt;

	memset(&opt, 0, sizeof opt);
	memset(g, 0, sizeof *g);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	kscan_bytes(sc, b, len, "order.elf", &opt, on_object, g);
	return sc->ledger.resident;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	kof_engine *eng = keng_open(db);
	struct got g;
	uint64_t len, held[3];
	unsigned n = 0, k;

	if (!eng) {
		printf("obj ledger order: no database at %s - nothing tested\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	CKM(sc != NULL, "no scanner");
	if (!sc)
		return 1;
	for (k = 0; k < 4000u && n + 64u < sizeof code; k++)
		n = cf_filler64(code, n, k);
	n = cf_stager64(code, n);
	len = cf_elf64(img, sizeof img, code, n);
	(void)kof_scan_set_explain(sc, 1);      /* the analysis is the walk's reader: after NORMZ */
	for (k = 0; k < 3u; k++)
		held[k] = scan_once(img, len, &g);
	CKM(held[0] == held[1] && held[1] == held[2], "RP-L-ORDER: held after each scan of one object %llu, %llu, %llu (depends on what was scanned before)",
	    (unsigned long long)held[0], (unsigned long long)held[1], (unsigned long long)held[2]);
	CKM(g.walk, "fixture: the analysis did not walk the object");
	CKM(!g.trace, "RP-O1: after the object's pipeline its walk still holds the decode trace (given back only when the next object begins)");
	kscan_free(sc);
	keng_close(eng);
	if (fails) {
		printf("obj ledger order: %d failure(s)\n", fails);
		return 1;
	}
	printf("obj ledger order: ok\n");
	return 0;
}
