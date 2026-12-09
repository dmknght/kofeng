/*
 * reltab_one_owner - an ELF's CODE relocation table is made ONCE, by the object's owner, and the diagnose scan reads the table it
 * is handed; it builds none of its own (PIPE-6, 2026-12-06, fixed in the same change).
 *
 * Before: kgenome_diag_relocs built a CODE table of the scan's own bytes (own_relocs) whenever the caller handed none: the engine
 * always hands sc_relocs, so only a caller without the engine reached it, and there the same builder ran a second time for one
 * object whenever that caller also held a table. Why the old tests missed it: (c) every test that handed no table checked what the
 * routes produced from the table the scan made, never whether the scan had made one; the corpus never showed it (M: the marker
 * build of 2026-12-06 saw no own build in any corpus scan, only in tests).
 *
 * What is held: with the table handed over, the scan builds no CODE table and reads the one handed (same pointer, its records);
 * with none handed over, it builds none either and says the input is missing (BAD_INPUT) and answers an empty table, never NULL;
 * a PE has no ELF relocation table and is not told it misses one. The DATA table is another table (the emulate route's image
 * builder relocates the pointers the data holds) and is still the scan's own: one build, pinned here so a change to it is seen.
 * kgenome_elf_reloc_table and _led are wrapped at link time (UNIT_LIBS_reltab_one_owner, mk/tests.mk).
 */
#include <kgenome.h>
#include <phenotype/diag_private.h>

#include "hk.h"
#include "../../info_itab.h"
#include "../../imptab_hold.h"

static unsigned n_build;
static unsigned n_code;         /* builds asked for the CODE kind (the owner's table): the scan and the walk build none when one is handed over */

uint32_t __real_kgenome_elf_reloc_table(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out);
uint32_t __wrap_kgenome_elf_reloc_table(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out);
uint32_t __real_kgenome_elf_reloc_table_led(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out,
					    struct kgenome_ledger *led);
uint32_t __wrap_kgenome_elf_reloc_table_led(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out,
					    struct kgenome_ledger *led);

uint32_t __wrap_kgenome_elf_reloc_table(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out)
{
	n_build++;
	n_code += (want & KGENOME_ELF_RELOC_CODE) != 0u;
	return __real_kgenome_elf_reloc_table(f, p, want, out);
}

uint32_t __wrap_kgenome_elf_reloc_table_led(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out,
					    struct kgenome_ledger *led)
{
	n_build++;
	n_code += (want & KGENOME_ELF_RELOC_CODE) != 0u;
	return __real_kgenome_elf_reloc_table_led(f, p, want, out, led);
}

static struct hk_elf E;
static struct hk_pe P;
static struct kgenome_elf_info ei;
static struct kgenome_pe_info pi;
static struct kgenome_obj eo, po;

struct answer {
	const struct kgenome_elf_relocs *t;
	uint32_t n;
	enum kgenome_status st;
	unsigned builds;
	unsigned code;
};

/* One scan of the ELF with the symbol route (it reads the CODE table of a relocatable x86-64 object), `t` handed over or not. */
static struct answer scan_elf(const struct kgenome_elf_relocs *t)
{
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	struct answer a;
	unsigned before = n_build, before_code = n_code;

	memset(&a, 0, sizeof a);
	memset(&in, 0, sizeof in);
	in.relocs = t;
	s = kgenome_diag_scan_with_inputs(&eo, E.b, E.n, KGENOME_DIAG_RUN_SYMBOL, &in);
	CK(s != NULL);
	if (!s)
		return a;
	a.t = kgenome_diag_relocs(s, &eo, KGENOME_ELF_RELOC_CODE);
	CK(a.t != NULL);
	a.n = a.t ? a.t->n : 0u;
	a.st = kgenome_diag_scan_status(s);
	kgenome_diag_scan_free(s);
	a.builds = n_build - before;
	a.code = n_code - before_code;
	return a;
}

int main(int argc, char **argv)
{
	struct kgenome_elf_relocs own;
	struct answer a;

	hk_args(argc, argv);
	hk_elf(&E, 1, 0, 1);            /* relocatable x86-64: .rela.text holds two call relocations */
	memset(&ei, 0, sizeof ei);
	CK(kgenome_elf_image_parse(kof_buf_make(E.b, E.n), itab_elf(&ei), &eo));
	eo.file_header = &ei;

	/* the owner's one table, made once */
	memset(&own, 0, sizeof own);
	(void)kgenome_elf_reloc_table_led(kof_buf_make(E.b, E.n), &ei, KGENOME_ELF_RELOC_CODE, &own, NULL);
	CK(n_build == 1u && own.n == 2u);

	/* handed over: the scan builds none and reads it */
	a = scan_elf(&own);
	printf("  handed over: builds by the scan = %u (code %u), table %s, %u records, status %d\n", a.builds, a.code,
	       a.t == &own ? "the owner's" : "another", a.n, (int)a.st);
	/* FLIPPED E23 (builds 0 -> 1, code builds 0): since E18 the walk of a relocatable object is seeded from its relocations (diag_wrapper_seed.c
	 * sd_reloc_targets) and since E22 (S4) the symbol route makes the walk inside the scan; the walk reads the CODE records from the owner's table
	 * registered with it and builds only the DATA relocations of loaded sections (a kind nobody else builds for the walk). Before E23 it built CODE
	 * too, a second CODE table of the object (mutant: build CODE in the seed again -> code == 1, this row fails). */
	CK(a.code == 0u);
	CK(a.builds == 1u);
	CK(a.t == &own && a.n == 2u);
	CK(a.st == KGENOME_OK);

	/* none handed over: the scan builds none, says the input is missing, and answers an empty table */
	a = scan_elf(NULL);
	printf("  none handed over: builds by the scan = %u (code %u), %u records, status %d\n", a.builds, a.code, a.n, (int)a.st);
	/* FLIPPED E23 (builds 0 -> 1): with no owner's table the walk's seeds build the object's relocations once, both kinds, for the walk alone and
	 * given back when read; the SCAN still builds none and says its input is missing (below). */
	CK(a.builds == 1u && a.code == 1u);
	CK(a.n == 0u);
	CK(a.st == KGENOME_BAD_INPUT);

	/* a PE: no ELF relocation table to miss, so nothing is said and nothing is built */
	{
		struct kgenome_diag_inputs in;
		struct kgenome_diag_scan *s;
		const struct kgenome_elf_relocs *t;
		unsigned before;

		hk_pe(&P, 1);
		memset(&pi, 0, sizeof pi);
		CK(kgenome_pe_image_parse(kof_buf_make(P.b, P.n), itab_pe(&pi), &po));
		po.file_header = &pi;
		memset(&in, 0, sizeof in);
		in.imports = imptab_hold(&po, P.b, P.n);
		s = kgenome_diag_scan_with_inputs(&po, P.b, P.n, 0u, &in);
		CK(s != NULL);
		if (s) {
			before = n_build;
			t = kgenome_diag_relocs(s, &po, KGENOME_ELF_RELOC_CODE);
			CK(t != NULL && t->n == 0u);
			CK(n_build == before);
			CK(kgenome_diag_scan_status(s) != KGENOME_BAD_INPUT);
			kgenome_diag_scan_free(s);
		}
	}

	/* the DATA table is not this table: the image builder's own, built once by the scan that asks for it, and kept */
	{
		struct kgenome_diag_inputs in;
		struct kgenome_diag_scan *s;
		const struct kgenome_elf_relocs *d1, *d2;
		unsigned before;

		memset(&in, 0, sizeof in);
		in.relocs = &own;
		s = kgenome_diag_scan_with_inputs(&eo, E.b, E.n, 0u, &in);
		CK(s != NULL);
		if (s) {
			before = n_build;
			d1 = kgenome_diag_relocs(s, &eo, KGENOME_ELF_RELOC_DATA);
			d2 = kgenome_diag_relocs(s, &eo, KGENOME_ELF_RELOC_DATA);
			CK(d1 != NULL && d1 == d2 && d1 != &own);
			CK(n_build - before == 1u);
			kgenome_diag_scan_free(s);
		}
	}

	kgenome_elf_reloc_table_free(&own);
	printf("reltab_one_owner: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
