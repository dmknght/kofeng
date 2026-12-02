/*
 * diag_scan_own - DUP-3: "the scan built this product itself" has one carrier, the product it holds (own_* pointers and tables); the bits
 * kgenome_diag_scan_own publishes are read from them.
 *
 * The bits were set by hand BEFORE the build, next to the pointer the build filled: a build that answered nothing (an object that is not a PE
 * asked for what it resolves) left KGENOME_DIAG_OWN_APIHASH set with no product, and the engine counted a product made a second time
 * (objctx_diag.c, kof_prod_ran KOF_PROD_APIHASH) that nobody made.
 *
 * RED on base (measured): an ELF asked for its API-hash set answers NULL and the scan says it built one (OWN_APIHASH).
 * GREEN after: no bit without its product; a product it did build has its bit.
 *
 * WHY THE OLD TESTS MISSED IT: (c) the tests read kgenome_diag_scan_own only on objects whose build succeeded.
 */
#include <stdio.h>
#include <string.h>
#include <phenotype/diag_scan.h>

static int fails;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

int main(void)
{
	static uint8_t buf[4096];
	struct kgenome_obj obj;
	struct kgenome_diag_scan *s;

	memset(&obj, 0, sizeof obj);
	obj.format = KGENOME_FMT_ELF;
	obj.arch = KGENOME_ARCH_X86_64;
	obj.obj_size = sizeof buf;
	s = kgenome_diag_scan_with(&obj, buf, sizeof buf, 0);
	CK(s != NULL, "no scan");
	if (!s)
		return 1;
	CK(kgenome_diag_apihash(s, &obj) == NULL, "an ELF has no API-hash set");
	CK(!(kgenome_diag_scan_own(s) & KGENOME_DIAG_OWN_APIHASH),
	   "DUP-3: the scan says it built the API-hash set and holds none (own %#x)", kgenome_diag_scan_own(s));
	kgenome_diag_scan_free(s);
	if (fails) {
		printf("diag scan own: %d failure(s)\n", fails);
		return 1;
	}
	printf("diag scan own: ok\n");
	return 0;
}
