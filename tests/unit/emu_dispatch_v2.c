/*
 * emu_dispatch_v2.c - routine v2's one decision (oc_emu_dispatch, objctx_emu_dispatch.c): every cell of its table,
 * the sequences that arrive in the wrong order, and a property over every sequence of four events.
 *
 * White-box: the function is the engine's own (objctx_int.h). Why the old tests missed it: (a) there was no decision
 * - a forced run applied one rule to every sample (emuuni3's in-place overwrite), so a packer was cut up as if it
 * decrypted in place (design_emu_routine_v2.md section 1).
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>

#include "../../libkofeng/scanners/objctx_int.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

enum { N = OC_EMU_CASE_NONE, U = OC_EMU_CASE_UNPACK, D = OC_EMU_CASE_DECRYPT };
enum { CONT = KGENOME_EMU_ACT_CONTINUE, CAP = KGENOME_EMU_ACT_CAPTURE, STOP = KGENOME_EMU_ACT_CAPTURE_STOP };
enum { HO = KGENOME_EMU_EV_HANDOFF, SAME = KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION, EXP = KGENOME_EMU_EV_EXPORT_CALL,
       END = KGENOME_EMU_EV_RUN_END };

static void cell(uint32_t ev, int wr, uint32_t cur, uint32_t want_act, uint32_t want_next)
{
	uint32_t next = 99, act = oc_emu_dispatch(ev, wr, cur, &next);

	if (act != want_act || next != want_next) {
		printf("  FAIL cell event=%u written=%d case=%u: got (%u,%u) want (%u,%u)\n", ev, wr, cur, act, next,
		       want_act, want_next);
		failures++;
	}
}

int main(void)
{
	static const uint32_t cases[3] = { N, D, U };
	uint32_t i, a, b, c, d;

	/* the table, cell by cell (objctx_emu_dispatch.c header) */
	cell(HO, 1, N, STOP, U);   cell(HO, 1, D, STOP, U);   cell(HO, 1, U, CONT, U);
	cell(SAME, 1, N, CONT, D); cell(SAME, 1, D, CONT, D); cell(SAME, 1, U, CONT, U);
	cell(EXP, 1, N, CAP, D);   cell(EXP, 1, D, CAP, D);   cell(EXP, 1, U, CONT, U);
	cell(EXP, 0, N, CONT, N);  cell(EXP, 0, D, CONT, D);  cell(EXP, 0, U, CONT, U);
	cell(END, 0, N, CONT, N);  cell(END, 0, D, CAP, D);   cell(END, 0, U, CONT, U);
	/* an unknown event changes nothing; an unknown case is NONE */
	cell(0, 0, D, CONT, D);    cell(99, 1, U, CONT, U);   cell(SAME, 1, 7, CONT, D);
	/* a NULL `next` is allowed */
	CK(oc_emu_dispatch(HO, 1, N, NULL) == STOP);

	/* wrong orders: a handover before any layer (NONE -> UNPACK), a layer after a handover (stays UNPACK), RUN_END
	 * with no event (no capture) */
	{
		uint32_t s = N;

		CK(oc_emu_dispatch(HO, 1, s, &s) == STOP && s == U);
		CK(oc_emu_dispatch(SAME, 1, s, &s) == CONT && s == U);
		CK(oc_emu_dispatch(END, 0, s, &s) == CONT && s == U);
		s = N;
		CK(oc_emu_dispatch(END, 0, s, &s) == CONT && s == N);
	}

	/* property: over every sequence of four events from every case, the case never moves from UNPACK back, never
	 * from DECRYPT to NONE; CAPTURE_STOP comes only with the move to UNPACK; CAPTURE only in DECRYPT */
	for (i = 0; i < 3; i++)
		for (a = 0; a < 5; a++) for (b = 0; b < 5; b++) for (c = 0; c < 5; c++) for (d = 0; d < 5; d++) {
			const uint32_t evs[4] = { a, b, c, d };
			uint32_t s = cases[i], k;

			for (k = 0; k < 4; k++) {
				uint32_t e2 = evs[k] == 0 ? HO : evs[k] == 1 ? SAME : evs[k] == 2 ? EXP : evs[k] == 3 ? END : EXP;
				int wr = evs[k] != 4;
				uint32_t n2, act = oc_emu_dispatch(e2, wr, s, &n2);

				CK(!(s == U && n2 != U));
				CK(!(s == D && n2 == N));
				CK(act != STOP || (n2 == U && s != U));
				CK(act != CAP || n2 == D);
				s = n2;
			}
		}
	printf(failures ? "emu_dispatch_v2: %d failure(s)\n" : "emu_dispatch_v2: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
