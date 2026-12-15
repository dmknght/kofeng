/*
 * objctx_emu_dispatch.c - routine v2 of "unpack with the emulator" (KOF_EMU_ONLY, the viewer's button): the ONE
 * decision of what a forced run is and when it is done (design_emu_routine_v2.md section 2 and 3b).
 *
 * The emulator reports events (enum kgenome_emu_event, emu.h) and does what the answer says; it decides nothing.
 * The answer is decided HERE, by a pure function of the event and the case so far, and the table below is all of
 * it. The case is decided by what the run DID, never guessed before it runs, and it moves one way only:
 *
 *     NONE ----EXEC_WRITTEN_SAME_REGION----> DECRYPT ----HANDOFF----> UNPACK
 *       \_____________________HANDOFF___________________________________/
 *
 *   event \ case               NONE                    DECRYPT                 UNPACK
 *   HANDOFF                    UNPACK, CAPTURE_STOP    UNPACK, CAPTURE_STOP    UNPACK, CONTINUE (1)
 *   EXEC_WRITTEN_SAME_REGION   DECRYPT, CONTINUE       DECRYPT, CONTINUE       UNPACK, CONTINUE (1)
 *   EXPORT_CALL, from written  DECRYPT, CAPTURE (2)    DECRYPT, CAPTURE (2)    UNPACK, CONTINUE (1)
 *   EXPORT_CALL, not written   NONE, CONTINUE          DECRYPT, CONTINUE       UNPACK, CONTINUE
 *   RUN_END, wrote an image    DECRYPT, CAPTURE (3)    DECRYPT, CAPTURE (4)    UNPACK, CONTINUE (5)
 *   RUN_END, wrote no image    NONE, CONTINUE (3)      DECRYPT, CAPTURE (4)    UNPACK, CONTINUE (5)
 *   anything else              (case), CONTINUE
 *
 *   (1) the unpacker was captured at its first handover and the run stopped there; an event after it can only be
 *       a caller that let the run go on, and it changes nothing (open question 1, default: the FIRST handover).
 *   (2) the buffer, once, at the call (it may be wiped after: design 3, R2); a call from written code means a layer
 *       has run, so the case is at least DECRYPT.
 *   (3) no layer, no handover: the run is a DECRYPT when it wrote an executable image into a program allocation (a dropper that decodes a payload into
 *       the heap and never runs it: the image is the artifact, decided 2026-12-14, rows EMU-J4, EMU-J5); else no child, and the
 *       stop reason is what is said. `from_written` of a RUN_END is that fact, computed by the host from the run's written ranges.
 *   (4) the end state of the written regions, captured by the engine after the run (oc_emu_rebuild).
 *   (5) captured at the handover already.
 */
#include "objctx_int.h"

uint32_t oc_emu_dispatch(uint32_t event, int from_written, uint32_t cur, uint32_t *next)
{
	uint32_t n = cur, act = KGENOME_EMU_ACT_CONTINUE;

	if (cur != OC_EMU_CASE_NONE && cur != OC_EMU_CASE_DECRYPT && cur != OC_EMU_CASE_UNPACK)
		cur = n = OC_EMU_CASE_NONE;     /* not a case: start from none (a caller's bug, not a state) */
	switch (event) {
	case KGENOME_EMU_EV_HANDOFF:
		/* The first handoff stops the run, and a call into a written helper that RETURNS is reported as one too, so the
		 * capture can come before the program exists: UNP-2 (its sink is kgenome_emu_lay_fetch; kx_unppin.c pins it). */
		if (cur != OC_EMU_CASE_UNPACK) {
			n = OC_EMU_CASE_UNPACK;
			act = KGENOME_EMU_ACT_CAPTURE_STOP;
		}
		break;
	case KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION:
		if (cur == OC_EMU_CASE_NONE)
			n = OC_EMU_CASE_DECRYPT;
		break;
	case KGENOME_EMU_EV_EXPORT_CALL:
		/* KNOWN DEFECT EMU-EXPORT-BUF (2026-12-15, R) [sev M]: from_written is whether the CALLER's code was written
		 * (kgenome_emu_lay_export), not whether the run wrote the buffer. Trigger: the file's own code decodes text into a
		 * buffer, passes it out (WriteFile, CreateProcess) and wipes it before the run ends. Effect: no capture at the call and
		 * no layer, so the decoded text is in no child. Reproducer: none yet (owner decides the capture policy first).
		 * Fix: the event carries whether the run wrote any byte of [buf, buf+len), and that written buffer is captured too. */
		if (from_written && cur != OC_EMU_CASE_UNPACK) {
			n = OC_EMU_CASE_DECRYPT;
			act = KGENOME_EMU_ACT_CAPTURE;
		}
		break;
	case KGENOME_EMU_EV_RUN_END:
		if (cur == OC_EMU_CASE_NONE && from_written)
			n = OC_EMU_CASE_DECRYPT;
		if (n == OC_EMU_CASE_DECRYPT)
			act = KGENOME_EMU_ACT_CAPTURE;
		break;
	default:
		break;
	}
	if (next)
		*next = n;
	return act;
}
