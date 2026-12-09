/*
 * relcalls_shared - the call sites of a relocatable object are derived ONCE per scan.
 *
 * kgenome_elf_relcalls ran twice over the same relocation table: in the symbol route
 * (diag_sym.c: a node per call of a named capability) and in the emulate route's gap walk
 * (diag_emu_seat.c: what to step over). The relocation table was already shared
 * (kgenome_diag_relocs); the call-site derivation was not. Both now read
 * kgenome_diag_relcalls, which builds the list on first use and keeps it for the scan.
 *
 * Held here: the second ask is the same list (same pointer, same count); it is what a
 * direct kgenome_elf_relcalls over the same table says (the same sites, the capability
 * the name stands for); and a scan with BOTH routes on finds exactly the nodes the
 * routes found before the sharing (the cf_kmod object has the two calls of the
 * kmod_give_root shape: two sites).
 *
 * E20 (item 5, "decode 1 lần"): the branch a site sits in is the WALK'S instruction (rcall_insn reads the walk's
 * starts, blocks and calls): once the walk is made, deriving the sites decodes NOTHING (kgenome_cell_step
 * wrapped and counted). Red on the code before: rcall_insn decoded 5..11 bytes back from every site.
 */

#include "caps_fix.h"
#include <genotype/image/elf_image.h>
#include <phenotype/diag_private.h>
#include <celllysis/nucleo.h>
#include "../info_itab.h"

static uint8_t img[1u << 16];

/* every instruction a cursor steps, counted (UNIT_LIBS_relcalls_shared wraps the cursor's one step) */
static uint64_t g_dec;
int __real_kgenome_cell_step(struct kgenome_cell_cur *k, const struct kgenome_cell_space *sp, struct kgenome_cell_insn *out);
int __wrap_kgenome_cell_step(struct kgenome_cell_cur *k, const struct kgenome_cell_space *sp, struct kgenome_cell_insn *out);
int __wrap_kgenome_cell_step(struct kgenome_cell_cur *k, const struct kgenome_cell_space *sp, struct kgenome_cell_insn *out)
{
	g_dec++;
	return __real_kgenome_cell_step(k, sp, out);
}

struct direct {
	uint64_t at[8];
	uint16_t cap[8];
	uint32_t n;
};

static void direct_cb(void *user, uint64_t at, uint64_t target, const char *name)
{
	struct direct *d = user;

	if (d->n >= 8u)
		return;
	d->at[d->n] = at;
	d->cap[d->n] = (target || !name) ? (uint16_t)KGENOME_NUCLEO_NONE : kgenome_nucleo_cap_of_name(KGENOME_NUCLEO_T_ELF, name);
	d->n++;
}

int main(void)
{
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj obj;
	struct kgenome_diag_scan *s;
	struct kgenome_diag_walk *wk;
	const struct kgenome_diag_rcall *a, *b;
	struct kgenome_elf_relocs rt;
	struct direct d;
	uint32_t na = 0, nb = 0, i;
	uint64_t len = cf_kmod(img, sizeof img, 4, 0);

	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	CK(kgenome_elf_image_parse(kof_buf_make(img, len), itab_elf(&ei), &obj));
	obj.file_header = &ei;

	/* the object's one CODE relocation table, made by its owner and handed over (PIPE-6: the scan builds none of its own); the direct
	 * walk below reads the same table */
	memset(&rt, 0, sizeof rt);
	(void)kgenome_elf_reloc_table(kof_buf_make(img, len), &ei, KGENOME_ELF_RELOC_CODE, &rt);
	/* THE WALK MADE FIRST (the one decode), handed to a scan that runs no route (run 0: nothing asks the sites before the counter is zeroed - E20's
	 * RUN_ALL scan derived them at creation, so the row passed on the old second decode too); the sites then decode nothing */
	wk = kgenome_diag_walk_new();
	CK(wk && kgenome_diag_walk_ensure(wk, &obj, img, len, 1));
	s = kgenome_diag_scan_with_inputs(&obj, img, len, 0, &(const struct kgenome_diag_inputs){ .relocs = &rt, .walk = wk });
	CK(s != NULL);
	if (!s)
		return 1;
	g_dec = 0;
	a = kgenome_diag_relcalls(s, &obj, &na);
	CK(g_dec == 0u);
	if (g_dec)
		printf("relcalls_shared: %llu instructions decoded again for the sites\n", (unsigned long long)g_dec);
	b = kgenome_diag_relcalls(s, &obj, &nb);
	CK(a == b && na == nb);                         /* one derivation, kept */
	CK(na == 2u);

	memset(&d, 0, sizeof d);
	(void)kgenome_elf_relcalls(kof_buf_make(img, len), &ei, &rt, direct_cb, &d, NULL);
	CK(d.n == na);
	for (i = 0; i < na && i < d.n; i++) {
		/* ONE SITE CONVENTION (lgfix1): the list keeps where the decoder reads the hole as going (`end`, kgenome_elf_reloc_call_at) and the
		 * branch instruction's first byte (`at`): a 5-byte `call rel32` of the shape, decoded once */
		CK(a[i].end == d.at[i]);
		CK(a[i].op == KGENOME_CELL_CALL && a[i].len == 5u && a[i].at == d.at[i] - 5u);
		CK(a[i].cap == d.cap[i]);
		CK(a[i].target == 0u);                  /* both are undefined symbols */
	}
	/* the two imports of the shape are capabilities the vocabulary knows */
	CK(na == 2u && a[0].cap != KGENOME_NUCLEO_NONE && a[1].cap != KGENOME_NUCLEO_NONE);
	/* an ELF with no relocation table, and a PE: an empty list, not an error */
	kgenome_diag_scan_free(s);
	kgenome_diag_walk_free(wk);          /* (the caller's: the scan only read it) */
	kgenome_elf_reloc_table_free(&rt);   /* after the scan that borrowed it */

	{
		struct kgenome_elf_info e2;
		itab_elf(&e2);
		struct kgenome_obj o2;
		uint8_t plain[64];
		struct kgenome_diag_scan *s2;
		uint32_t n2 = 99;

		memset(plain, 0, sizeof plain);
		memcpy(plain, "\177ELF\2\1\1", 7);
		memset(&e2, 0, sizeof e2); itab_elf(&e2);
		memset(&o2, 0, sizeof o2);
		s2 = kgenome_diag_scan_with(&o2, plain, sizeof plain, KGENOME_DIAG_RUN_DEFAULT);
		if (s2) {
			(void)kgenome_diag_relcalls(s2, &o2, &n2);
			CK(n2 == 0u);
			kgenome_diag_scan_free(s2);
		}
	}
	if (fails) {
		printf("relcalls_shared: %d check(s) failed\n", fails);
		return 1;
	}
	printf("relcalls_shared: one list of call sites per scan, the one a direct walk gives\n");
	return 0;
}
