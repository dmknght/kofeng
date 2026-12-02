/* Known case D1B-N2 (oc_walk_sync, 2026-12-01): walk_charged holds walk_led.used as of the last sync. Shape copied from
 * libkofeng/scanners/objctx_diag.c, types reduced to what the statement needs. */
#include <stdint.h>

struct kgenome_ledger { uint64_t used, peak, limit; };
struct kof_scan_diag { struct kgenome_ledger walk_led; uint64_t walk_charged; uint64_t charged; };
struct kof_scan_obj { struct kof_scan_diag diag; };
struct kof_scanner { struct kof_scan_obj obj; };
void scan_charge(struct kof_scanner *sc, uint64_t n);
void oc_scan_release(struct kof_scanner *sc, uint64_t n);

/* EXPECT MIRROR_X report struct kof_scanner.obj.diag.walk_charged struct kgenome_ledger.used */
void oc_walk_sync(struct kof_scanner *sc)
{
	struct kgenome_ledger *l = &sc->obj.diag.walk_led;
	const uint64_t peak = l->peak > l->used ? l->peak : l->used;

	if (peak > sc->obj.diag.walk_charged)
		scan_charge(sc, peak - sc->obj.diag.walk_charged);
	else
		oc_scan_release(sc, sc->obj.diag.walk_charged - peak);
	oc_scan_release(sc, peak - l->used);
	sc->obj.diag.walk_charged = l->used;
	l->peak = l->used;
}
