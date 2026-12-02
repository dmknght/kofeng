/*
 * order_ledger - what a tree holds does not depend on what the scanner scanned before, and a scanner is charged what it holds (MEM-2, 2026-12-02).
 *
 * MEM-2: the scanner's kept buffers (the symbol block grows to the largest object met and stays) were charged again at the start of every tree
 * (RP-L1's oc_kept_bytes), so the same object was left less room after a large one than alone: mem_eval REPORT.md measured 14 KB alone and
 * 3.76 MB in a batch for one file. And kof_scan_fixed charged a round 12 MiB to the engine for each scanner while the scanner held 0.25 MB:
 * the decoders' states and the views it may grow were counted as if held.
 *
 * RED on base (measured): (A) the small object's tree holds more after the large one than alone; (B) a scanner is charged more than 2 MiB when
 * it is made. GREEN after: (A) the same; (B) its struct, the names quota and the database's per-thread tables.
 *
 * WHY THE OLD TESTS MISSED IT: (b) the ledger tests compared one object on a fresh scanner or a repeat of the same object (obj_ledger_order):
 * never a small object after a larger one; (c) no test compared a scanner's charge with what it holds.
 */
#define _GNU_SOURCE

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"

#define CKM(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static kof_scanner *sc;
static uint8_t small[1u << 16], large[1u << 20];

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	uint64_t *held = user;

	(void)name; (void)bytes; (void)len; (void)res;
	if (!*held)
		*held = sc->ledger.resident + 1u;       /* the root's: what its tree holds when it is reported (+1: 0 is "not seen") */
	return 0;
}

static uint64_t scan_one(const uint8_t *b, uint64_t n)
{
	struct kof_scan_option opt;
	uint64_t held = 0;

	memset(&opt, 0, sizeof opt);
	kscan_bytes(sc, b, n, "order.ko", &opt, on_object, &held);
	return held;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	kof_engine *eng = keng_open(db);
	uint64_t n_small, n_large, alone, after, fixed;

	if (!eng) {
		printf("order ledger: no database at %s - nothing tested\n", db);
		return 0;
	}
	n_small = cf_kmod(small, sizeof small, 0, 0);
	n_large = cf_kmod(large, sizeof large, 6000, 0);       /* 6000 symbols: a symbol block of the largest object the scanner meets */

	/* (A) the small object alone, then the same after the large one, each on a fresh scanner */
	sc = kscan_new(eng);
	alone = scan_one(small, n_small);
	kscan_free(sc);
	sc = kscan_new(eng);
	(void)scan_one(large, n_large);
	after = scan_one(small, n_small);
	CKM(alone && after, "fixture: the object was not reported");
	CKM(alone == after, "MEM-2: the small object's tree holds %llu after a large one and %llu alone (order-dependent room)",
	    (unsigned long long)(after - 1u), (unsigned long long)(alone - 1u));
	kscan_free(sc);

	/* (B) what a scanner is charged when it is made: the engine's count with it, less without it */
	{
		struct kof_budget *b;
		uint64_t with;

		sc = kscan_new(eng);
		b = sc->eng->budget;
		with = atomic_load(&b->used);
		kscan_free(sc);
		fixed = with - atomic_load(&b->used);
		CKM(fixed <= 2u << 20, "MEM-2: a scanner is charged %llu bytes when it is made (it holds its struct and the names quota)", (unsigned long long)fixed);
	}
	keng_close(eng);
	if (fails) {
		printf("order ledger: %d failure(s)\n", fails);
		return 1;
	}
	printf("order ledger: ok (tree holds %llu alone and after; a scanner is charged %llu)\n", (unsigned long long)(alone - 1u), (unsigned long long)fixed);
	return 0;
}
