/* Known case diag.charged (objctx_diag.c, kof_scan_diag... of the diagnose scan): sc->obj.diag.charged is the scan
 * ledger's `used`, read through the getter kgenome_diag_scan_bytes (libgenome/phenotype/diag_scan.c). */
#include <stdint.h>

struct kgenome_ledger { uint64_t used, peak; };
struct kgenome_diag_scan { struct kgenome_ledger led; int status; };
struct kof_scan_diag { uint64_t charged; int status; };
struct kof_scanner { struct kof_scan_diag diag; };
void scan_charge(struct kof_scanner *sc, uint64_t n);
void oc_scan_release(struct kof_scanner *sc, uint64_t n);

uint64_t kgenome_diag_scan_bytes(const struct kgenome_diag_scan *s, uint64_t *peak)
{
	if (peak)
		*peak = s ? s->led.peak : 0;
	return s ? s->led.used : 0;
}
/* EXPECT MIRROR_X report struct kof_scanner.diag.charged struct kgenome_diag_scan.led.used note~getter kgenome_diag_scan_bytes */
void finish(struct kof_scanner *sc, const struct kgenome_diag_scan *ds)
{
	uint64_t peak;

	sc->diag.charged = kgenome_diag_scan_bytes(ds, &peak);
	if (peak < sc->diag.charged)
		peak = sc->diag.charged;
	scan_charge(sc, peak);
	oc_scan_release(sc, peak - sc->diag.charged);
}
/* the trim follows `used` DOWN (a store under used < charged): a copy, not a high-water mark, so the row stays report */
/* EXPECT-NOT MIRROR_X hwm struct kof_scanner.diag.charged * */
void trim(struct kof_scanner *sc, const struct kgenome_diag_scan *ds)
{
	uint64_t peak, now = kgenome_diag_scan_bytes(ds, &peak);

	if (now < sc->diag.charged) {
		oc_scan_release(sc, sc->diag.charged - now);
		sc->diag.charged = now;
	}
}
