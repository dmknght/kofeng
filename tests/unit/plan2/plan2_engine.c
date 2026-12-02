/*
 * plan2_engine.c - rows of the owner's second test plan (2026-12-01, /mnt/games/kofeng-test-plan-phan-con-thieu.txt) that need the engine (its public API
 * or a core header) and that no existing test asserts. The mapping of the other rows of PHAN 14-22 to existing tests is in the package's MAPPING list.
 *
 * ROWS
 *   PLAN2-17.8   kverdict_anomaly_name: for ELF and PE every bit 0..63 answers exactly what the format's parser names (kof_elf_anomaly_name /
 *                kof_pe_anomaly_name), a named bit is a non-empty text, no two bits of one format share a name; a bit past 63 and a format with no
 *                vocabulary answer NULL (kofeng.h promises NULL, not a text "unknown")
 *   PLAN2-18.3   kof_tab_grow / kof_tab_drop / kof_cap_double (tabgrow.h): a table grows to what is asked and no further than `limit`; past the limit or past
 *                the room it answers 0 and the table is exactly as it was; when the doubled size does not fit the room the exact size is tried; `held` is
 *                the bytes of the capacity; dropping gives the account back to 0; doubling past 2^31 answers 0, not a wrap
 * Why the old tests missed these: (a) kverdict_anomaly_name and kof_tab_grow are called by no test (elf_names.c asks the parsers' own functions).
 */
#include "../../../libkofeng/kofeng.h"
#include "../../../libkofeng/kofcore/tabgrow.h"
#include "../../../libkofeng/kofcore/kofmod/kofobjfmt.h"
#include "../../../libkofeng/analyzers/parsers/binaries/elf/elf_parse.h"
#include "../../../libkofeng/analyzers/parsers/binaries/pe/pe_parse.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../lib/plan_kit.h"

static void anomaly_names(void)
{
	static const uint8_t fmts[2] = { KOF_FMT_ELF, KOF_FMT_PE };
	unsigned f, b, c, named[2] = { 0, 0 };

	PK_ROW("PLAN2-17.8", "kverdict_anomaly_name = the parser's name for every ELF/PE bit; NULL past bit 63 and for a format with no vocabulary");
	for (f = 0; f < 2; f++) {
		for (b = 0; b < 64; b++) {
			const char *got = kverdict_anomaly_name(fmts[f], b);
			const char *want = f == 0 ? kof_elf_anomaly_name(b) : kof_pe_anomaly_name(b);

			PK((got == NULL && want == NULL) || (got && want && !strcmp(got, want)), "%s bit %u: kverdict_anomaly_name [%s], parser [%s]",
			   f ? "PE" : "ELF", b, got ? got : "(null)", want ? want : "(null)");
			if (got) {
				named[f]++;
				PK(got[0] != 0, "%s bit %u: an empty name", f ? "PE" : "ELF", b);
				for (c = 0; c < b; c++) {
					const char *o = kverdict_anomaly_name(fmts[f], c);

					PK(!o || strcmp(o, got), "%s bits %u and %u share the name [%s]", f ? "PE" : "ELF", c, b, got);
				}
			}
		}
		PK(kverdict_anomaly_name(fmts[f], 64) == NULL && kverdict_anomaly_name(fmts[f], 0xffffffffu) == NULL, "%s: a bit past 63 is not NULL",
		   f ? "PE" : "ELF");
	}
	printf("  note: named bits: ELF %u, PE %u (the plan quotes 24 and 28)\n", named[0], named[1]);
	PK(named[0] > 0 && named[1] > 0, "a format with no named bit: ELF %u, PE %u", named[0], named[1]);
	PK(kverdict_anomaly_name(KOF_FMT_UNKNOWN, 0) == NULL, "format UNKNOWN answers a name for bit 0");
	PK(kverdict_anomaly_name(255, 0) == NULL, "format 255 answers a name for bit 0");
	PK_END();
}

static void tab_grow(void)
{
	struct kof_view_mem m;
	uint32_t *tab = NULL, cap = 0, *keep;
	uint32_t old_cap;

	PK_ROW("PLAN2-18.3", "kof_tab_grow: grows to the ask, not past limit or room, unchanged on refusal, exact size tried; drop -> held 0");
	memset(&m, 0, sizeof m);
	m.room = 1000u * sizeof *tab;
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 1, 1000) == 1 && cap >= 1u && tab, "first row refused (cap %u)", cap);
	PK(m.held == (uint64_t)cap * sizeof *tab, "held %llu, capacity bytes %llu", (unsigned long long)m.held, (unsigned long long)cap * sizeof *tab);
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 600, 1000) == 1 && cap >= 600u && cap <= 1000u, "600 rows: cap %u", cap);
	/* 1001 is past the limit */
	old_cap = cap;
	keep = tab;
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 1001, 1000) == 0 && cap == old_cap && tab == keep, "past the limit: cap %u (was %u)", cap, old_cap);
	/* doubling from cap would pass the room of 1000 rows; the exact 1000 fits */
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 1000, 5000) == 1 && cap == 1000u, "the exact size when doubling does not fit: cap %u", cap);
	PK(m.held == 1000u * sizeof *tab, "held %llu after the exact grow", (unsigned long long)m.held);
	/* nothing left in the room */
	old_cap = cap;
	keep = tab;
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 1001, 5000) == 0 && cap == old_cap && tab == keep, "past the room: cap %u (was %u)", cap, old_cap);
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 0x100000000ull, UINT64_MAX) == 0 && cap == old_cap, "2^32 rows accepted");
	PK(kof_tab_grow(&m, (void **)&tab, &cap, sizeof *tab, 10, 5000) == 1 && cap == old_cap, "a smaller ask changed the table");
	kof_tab_drop(&m, (void **)&tab, &cap, sizeof *tab);
	PK(tab == NULL && cap == 0u && m.held == 0u, "after drop: tab %p cap %u held %llu", (void *)tab, cap, (unsigned long long)m.held);
	PK(kof_cap_double(0, 16) == 16u && kof_cap_double(16, 4) == 32u && kof_cap_double(0x7fffffffu, 1) == 0xfffffffeu && kof_cap_double(0x80000000u, 1) == 0u,
	   "kof_cap_double: 0->%u 16->%u 0x7fffffff->%u 0x80000000->%u", kof_cap_double(0, 16), kof_cap_double(16, 4), kof_cap_double(0x7fffffffu, 1),
	   kof_cap_double(0x80000000u, 1));
	PK_END();
}

int main(void)
{
	anomaly_names();
	tab_grow();
	return pk_summary("plan2_engine");
}
