/*
 * sink_charge - a child's buffer is charged by what it holds (its capacity), from the moment it is held (MEM-0, MEM-1; 2026-12-02).
 *
 * MEM-0: oc_sink_reserve took the whole size of the view (malloc) and charged nothing; the bytes copied into it were charged as they were
 * written, so up to the view's size was held unseen (64 MB on a 64 MB file, mem_eval REPORT.md).
 * MEM-1: oc_sink_adopt counted the caller's own charge for the buffer against the room it asked for, so a view over the room left was refused
 * and copied into a second buffer: the view twice, and the copy (owner: "copy còn tốn thêm thời gian xử lý").
 *
 * RED on base (measured, base variant without the `held` argument): (A) after a reservation of 4 MiB the ledger holds 0; (B) a 6 MiB view the
 * caller has charged, under a 10 MiB ceiling, is refused. GREEN after: (A) 4 MiB charged at the reservation, given back by the discard; (B) the
 * view is adopted, the ledger holds it once (6 MiB), and the discard gives it back.
 *
 * WHY THE OLD TESTS MISSED IT: (c) the sink tests checked what the child holds after its close, never what the ledger holds while the buffer
 * is being filled, and no test adopted a view larger than half the room.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_state.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkofeng/scanners/objsrc.h"

#ifndef SINK_ADOPT_HELD
#define SINK_ADOPT(sc, m, cap, n, held) oc_sink_adopt((sc), (m), (cap), (n), (held))
#endif

static int fails;
#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	kof_engine *eng = keng_open(db);
	struct kof_scanner *sc;
	uint8_t *in, *view;
	uint64_t r0;

	if (!eng) {
		printf("sink charge: no database at %s - nothing tested\n", db);
		return 0;
	}
	sc = kof_scan_new(eng);
	in = calloc(1, 4096);
	CK(sc && in, "fixture");
	if (!sc || !in)
		return 1;
	sc->cur.src = kof_src_heap(in, 4096);
	sc->ledger.resident_max = 10u << 20;
	sc->ledger.budget = 1ull << 40;
	sc->ledger.obj_cap = 1ull << 40;
	sc->spill.state = 2;            /* no spill file: the object stays in memory */
	sc->spill.probed_for = sc->scratch;
	r0 = sc->ledger.resident;

	/* (A) a reservation is charged when it is taken */
	oc_sink_reserve(sc, 4u << 20);
	CK(sc->sink.mem != NULL, "(A) fixture: the reservation was not taken");
	CK(sc->ledger.resident - r0 == 4u << 20, "MEM-0: a 4 MiB reservation is held and the ledger holds %llu",
	   (unsigned long long)(sc->ledger.resident - r0));
	kof_scan_sink_discard(sc);
	CK(sc->ledger.resident == r0, "(A) the discard gives back %llu, not all", (unsigned long long)(sc->ledger.resident - r0));

	/* (B) a view the caller has charged, over the room left beside its own charge */
	view = malloc(6u << 20);
	CK(view != NULL, "fixture");
	if (view) {
		scan_charge(sc, 6u << 20);
		if (SINK_ADOPT(sc, view, 6u << 20, 6u << 20, 6u << 20)) {
			CK(sc->ledger.resident - r0 == 6u << 20, "MEM-1: the adopted view is held once and the ledger holds %llu",
			   (unsigned long long)(sc->ledger.resident - r0));
			kof_scan_sink_discard(sc);
			CK(sc->ledger.resident == r0, "(B) the discard gives back %llu, not all", (unsigned long long)(sc->ledger.resident - r0));
		} else {
			CK(0, "MEM-1: a 6 MiB view under a 10 MiB ceiling, charged by its caller, was refused (it would be copied: twice its size held)");
			oc_scan_release(sc, 6u << 20);
			free(view);
		}
	}
	kof_src_unref(sc->cur.src);
	sc->cur.src = NULL;
	kof_scan_free(sc);
	keng_close(eng);
	if (fails) {
		printf("sink charge: %d failure(s)\n", fails);
		return 1;
	}
	printf("sink charge: ok\n");
	return 0;
}
