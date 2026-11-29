/*
 * child_opened - "did this object open into something" is read off the levels its children carry (sx_opened):
 * a CONTAINER member or an UNPACK layer opens it; its own NORMALIZE view does not, and neither does an EMBEDDED
 * object it holds (a carve, an eval island).
 *
 * The defect recorded as CH-2 (2026-11-23), the RED this pins: the answer was "more children than views and
 * carves", two counters kept beside the children, and the views were counted by the PE/ELF view's producer alone - a script's form view and its islands counted as neither, so a
 * script with a view and an island read as OPENED: its cut analysis said analysis_moot instead of Limit
 * (sx_verdict_gap). Why the old tests missed it: (b) verdict_moot set the two counters by hand, and no test pushed
 * a script view or an island through the producer that should have counted it.
 *
 * Pushed through oc_kid_push, the one path every producer takes, with the level a host producer declares.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"

static int fails;

static void ok(int cond, const char *what)
{
	printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
	if (!cond)
		fails++;
}

static void push(kof_scanner *sc, uint32_t level)
{
	struct kof_objsrc *k = kof_src_heap(calloc(1, 16), 16);

	sc->pend.level = (uint8_t)level;
	(void)oc_kid_push(sc, k);
}

int main(int argc, char **argv)
{
	kof_engine *e = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");
	kof_scanner *sc;

	if (!e) {
		printf("child opened: cannot open the database\n");
		return 2;
	}
	sc = kscan_new(e);
	if (!sc)
		return 2;
	/* outside a scan the ledger has no ceiling and no quota: give it both, as a scan would */
	sc->ledger.resident_max = 64u << 20;
	sc->ledger.kids_left = 64;
	push(sc, KOF_LEVEL_NORMALIZE);
	ok(sc->child.n == 1u && !sx_opened(sc), "a script's form view: not opened");
	push(sc, KOF_LEVEL_EMBEDDED);
	ok(sc->child.n == 2u && !sx_opened(sc), "and an island beside it: not opened");
	push(sc, KOF_LEVEL_CONTAINER);
	ok(sc->child.n == 3u && sx_opened(sc), "a member: opened");
	kof_scan_kids_reset(sc);
	push(sc, KOF_LEVEL_UNPACK);
	ok(sc->child.n == 1u && sx_opened(sc), "an unpacked layer alone: opened");
	kof_scan_kids_reset(sc);
	kscan_free(sc);
	keng_close(e);
	printf("child opened: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
