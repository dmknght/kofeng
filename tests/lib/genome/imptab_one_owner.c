/*
 * imptab_one_owner - a PE's import table is made ONCE, by the object's owner, and every reader in the lib reads the table it is
 * handed; no reader builds one of its own (PIPE-2, 2026-12-06, fixed in the same change).
 *
 * Before: the diagnose scan (kgenome_diag_imports), the API-hash run (run_resolver) and the emulated PE run (pe_build_guest)
 * each built a table from the same bytes when the caller handed none, or one of other bytes: the same builder run again for
 * one object. Why the old tests missed it: (c) every test that passed no table checked the result the run produced, never
 * whether the run had built a table of its own; a scan always handed its table over, so the corpus never showed the second build
 * (M: sigs db, pe 800 / corp300 120 builds, all by the engine's pe_import_table).
 *
 * What is held: with no table handed over, each reader builds none (kgenome_pe_imptab_build and _led are wrapped at link time,
 * UNIT_LIBS_imptab_one_owner in mk/tests.mk) and says the input is missing (the scan: BAD_INPUT; the emulated run: refused,
 * NULL; the API-hash run reads a table only when its gate opens, and then says BAD_INPUT: diag_pe_emu's row). With the table handed over, none builds either and the run reads it.
 */
#include <kgenome.h>
#include <phenotype/diag_private.h>
#include <phenotype/emu_unpack.h>

#include "hk.h"
#include "../../info_itab.h"

static unsigned n_build;

void __real_kgenome_pe_imptab_build(kof_buf f, const struct kgenome_pe_info *p, struct kgenome_pe_imptab *t);
void __wrap_kgenome_pe_imptab_build(kof_buf f, const struct kgenome_pe_info *p, struct kgenome_pe_imptab *t)
{
	n_build++;
	__real_kgenome_pe_imptab_build(f, p, t);
}

void __real_kgenome_pe_imptab_build_led(kof_buf f, const struct kgenome_pe_info *p, struct kgenome_pe_imptab *t,
					struct kgenome_ledger *led);
void __wrap_kgenome_pe_imptab_build_led(kof_buf f, const struct kgenome_pe_info *p, struct kgenome_pe_imptab *t,
					struct kgenome_ledger *led)
{
	n_build++;
	__real_kgenome_pe_imptab_build_led(f, p, t, led);
}

static struct hk_pe P;
static struct kgenome_pe_info pi;
static struct kgenome_obj o;
static struct kgenome_pe_imptab tab;

/* The diagnose scan: what any route that wants the slots asks. */
static enum kgenome_status scan(const struct kgenome_pe_imptab *t)
{
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	enum kgenome_status st;

	memset(&in, 0, sizeof in);
	in.imports = t;
	s = kgenome_diag_scan_with_inputs(&o, P.b, P.n, 0u, &in);
	CK(s != NULL);
	if (!s)
		return KGENOME_NOMEM;
	(void)kgenome_diag_imports(s, &o);
	st = kgenome_diag_scan_status(s);
	kgenome_diag_scan_free(s);
	return st;
}

/* The API-hash run: its status. */
static enum kgenome_status apihash(const struct kgenome_pe_imptab *t)
{
	struct kgenome_budget bud;
	struct kgenome_diag_apihash_set *a;
	enum kgenome_status st;

	kgenome_budget_default(&bud, P.n, kgenome_diag_code_bytes(&o, P.n));
	bud.max_insn = bud.max_insn_resolve = 1000;
	a = kgenome_diag_apihash_run(&o, P.b, P.n, t, &bud);
	if (!a)
		return KGENOME_NOMEM;
	st = a->status;
	kgenome_diag_apihash_free(a);
	return st;
}

/* The emulated run: 1 when it was started. */
static int emu(const struct kgenome_pe_imptab *t)
{
	struct kgenome_budget bud;
	struct kgenome_emu *e;

	kgenome_budget_default(&bud, P.n, P.n);
	bud.max_insn = 1000;
	bud.max_bytes = 16u << 20;
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){ .file = P.b, .n = P.n, .info = &pi, .imports = t,
									  .bud = &bud });
	if (!e)
		return 0;
	kgenome_emu_free(e);
	return 1;
}

int main(int argc, char **argv)
{
	unsigned before;

	hk_args(argc, argv);
	hk_pe(&P, 1);
	memset(&pi, 0, sizeof pi);
	CK(kgenome_pe_image_parse(kof_buf_make(P.b, P.n), itab_pe(&pi), &o));
	o.file_header = &pi;

	/* the owner's one table, made once */
	memset(&tab, 0, sizeof tab);
	kgenome_pe_imptab_build(kof_buf_make(P.b, P.n), &pi, &tab);
	CK(n_build == 1u);

	/* handed over: no reader builds, the runs read it */
	before = n_build;
	CK(scan(&tab) == KGENOME_OK);
	CK(apihash(&tab) != KGENOME_BAD_INPUT);
	CK(emu(&tab) == 1);
	CK(n_build == before);
	printf("  handed over: builds by readers = %u\n", n_build - before);

	/* none handed over: still no reader builds, and each says the input is missing */
	before = n_build;
	CK(scan(NULL) == KGENOME_BAD_INPUT);
	/* this fixture reads no loader data, so the resolver's gate (n_ldr) is closed and the table is not read: the answer is
	 * the same with and without one, and nothing is built. The refusal of a missing table where the resolver DOES run is
	 * diag_pe_emu's row ("no table handed"). */
	CK(apihash(NULL) == apihash(&tab));
	CK(emu(NULL) == 0);
	printf("  none handed over: builds by readers = %u\n", n_build - before);
	CK(n_build == before);

	kgenome_pe_imptab_free(&tab);
	printf("imptab_one_owner: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
