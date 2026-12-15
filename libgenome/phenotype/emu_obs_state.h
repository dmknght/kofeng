#ifndef KGENOME_EMU_OBS_STATE_H
#define KGENOME_EMU_OBS_STATE_H
/*
 * emu_obs_state.h - the observer's state inside the machine (`ob` in struct kgenome_emu, emu_private.h): what it
 * was given and what one run of it has counted so far. Private to the lib; emu_obs.c owns every member, and the
 * sources (emu_sys.c, emu_mem.c, emu_layer.c, the run gate) read `o.fn` to know whether to say anything.
 */
#include "emu_obs.h"
#include <genotype/x86/x86.h>

#define KGENOME_EMU_OBS_EXC_NEST 8u             /* open exceptions tracked by id; a deeper one shares the innermost's */

struct kgenome_emu_obs_run {
	struct kgenome_emu_observer o;          /* off when o.fn is NULL */
	uint64_t seq;
	uint64_t wr_va, wr_len, wr_pc, wr_src;
	uint32_t wr_prot, wr_flags;             /* snapshot at the store, before a later protect or unmap */
	uint32_t wr_left;                       /* optional store reports remaining, including the cut marker */
	uint32_t call;                          /* the last call_id given */
	const struct kgenome_emu_obs_ev *active; /* borrowed while the synchronous syscall model runs */
	uint64_t cw_lo, cw_hi;                  /* the bytes the active call's answer wrote, as one span (cw_lo >= cw_hi: none) */
	uint64_t cr_lo, cr_hi;                  /* and the bytes it read */
	uint32_t sys_used;                      /* 1 + the highest system call argument the answer read (kgenome_emu_sys_arg) */
	/* THE REGION THE LAST FETCH WAS IN, so the run gate asks again only when rip leaves [x_lo, x_hi) or a mapping
	 * changed (x_lo > x_hi: ask). */
	uint64_t x_lo, x_hi;
	uint32_t x_class, x_region;
	int      x_known;                       /* a fetch has been classified in this run */
	uint64_t seg_insn;                      /* insn + 1 of the last SEGMENT ACCESS said */
	uint32_t exc;                           /* the last exception id given */
	uint32_t exc_open[KGENOME_EMU_OBS_EXC_NEST], exc_depth;
	/* THE LAST TAKEN BRANCH as the run decoded it, copied when it ran (kgenome_emu_run_landed) and read by the EXEC
	 * record of the instruction after it (via_insn == insn): no second decode, no read of memory that may have moved. */
	struct kgenome_x86_insn via;
	uint64_t via_insn;
};

#endif /* KGENOME_EMU_OBS_STATE_H */
