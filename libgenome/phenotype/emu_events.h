#ifndef KGENOME_EMU_EVENTS_H
#define KGENOME_EMU_EVENTS_H
/*
 * emu_events.h - part of the emulator's public surface (emu.h includes it): what a FORCED run reports - the regions it
 * labels and the events it hands to the caller's callback (routine v2, design_emu_routine_v2.md). The definitions are
 * in emu_layer.c.
 */
#include <stdint.h>

struct kgenome_emu_observer;

/*
 * ---- A FORCED RUN: REGIONS AND EVENTS (routine v2, design_emu_routine_v2.md) -------------------------------------
 *
 * Off unless asked (kgenome_emu_set_events), and asked only by a run a person forced from the viewer (the engine's
 * KOF_EMU_ONLY): an ordinary run is what it always was.
 *
 * ON, every byte the guest writes is marked and every written page labelled with its REGION: a live program
 * allocation (n_layout + its index in kgenome_emu_next_vma's order + 1), else a range of the parent's layout the
 * caller named (index + 1), else 0 (stack, host pages - TEB, PEB, the API pages - and anything nobody mapped). The
 * machine reports EVENTS to the caller's callback and does what it answers (enum kgenome_emu_action); it copies
 * nothing. The caller reads what it captures, once, through kgenome_emu_read and kgenome_emu_next_wrange.
 *
 * Once a layer has run and KGENOME_EMU_LAYER_QUIET instructions pass with nothing new written or entered, the run
 * ends as KGENOME_EMU_STOP_QUIET.
 */
enum kgenome_emu_event {
	KGENOME_EMU_EV_HANDOFF = 1,             /* a written byte of region `to` runs, coming from region `from` */
	KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION,/* a new writer's bytes run in the region the code was in */
	KGENOME_EMU_EV_EXPORT_CALL,             /* write/pwrite64/writev to fd > 2, WriteFile: `buf`, `len` */
	KGENOME_EMU_EV_RUN_END                  /* the run stopped: `stop` */
};
enum kgenome_emu_action {
	KGENOME_EMU_ACT_CONTINUE = 0,
	KGENOME_EMU_ACT_CAPTURE,                /* the caller read what it needs: carry on */
	KGENOME_EMU_ACT_CAPTURE_STOP            /* end the run at this instruction (KGENOME_EMU_STOP_HANDOFF) */
};
struct kgenome_emu_event_info {
	uint32_t kind;                          /* enum kgenome_emu_event */
	uint32_t from_label, to_label;
	uint64_t at;                            /* the instruction about to run (HANDOFF, SAME_REGION) */
	uint64_t src;                           /* where control came from / the writer / the caller */
	uint64_t buf, len;                      /* EXPORT_CALL */
	int      from_written;                  /* the code that did it was written by the run */
	uint32_t stop;                          /* RUN_END: enum kgenome_emu_stop */
	uint64_t insn;
};
struct kgenome_emu;
/*
 * A DECOMPRESSION THE GUEST ASKED FOR (RtlDecompressBuffer): the caller decodes it with an algorithm it already has and
 * writes the result into the guest, so the run does not spend instructions on what a library call does. `format` is the
 * guest's own format word. The caller answers 1 (done: `produced` bytes written at `dst`), 0 (no algorithm for that
 * format) or -1 (the stream is corrupt or does not fit `dst_cap`). Without a callback the call is answered as before.
 */
struct kgenome_emu_decomp_req {
	uint32_t format;
	uint64_t src, src_n, dst, dst_cap;
	uint64_t produced;
};
typedef int (*kgenome_emu_decomp_fn)(void *user, struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq);
typedef uint32_t (*kgenome_emu_event_fn)(void *user, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev);
struct kgenome_emu_rng { uint64_t lo, hi; };
struct kgenome_emu_events {
	kgenome_emu_event_fn fn;
	kgenome_emu_decomp_fn decomp;           /* NULL: none */
	void *user;
	const struct kgenome_emu_rng *layout;   /* the parent's ranges, relative to `base` */
	uint32_t n_layout;
	uint64_t base;                          /* the run's load base (kgenome_emu_unp_report.base) */
	uint32_t track_stores;                 /* opt in to bounded write ranges with the observer below */
	const struct kgenome_emu_observer *obs; /* NULL: none; else installed with the events (kgenome_emu_set_observer, emu_obs.h) */
};
/* On (NULL: off). The layout is copied. */
void kgenome_emu_set_events(struct kgenome_emu *e, const struct kgenome_emu_events *ev);
/* Layers entered, and layer candidates let go as a decoder touching its own loop, so far. */
uint32_t kgenome_emu_layer_count(const struct kgenome_emu *e);
uint32_t kgenome_emu_layer_dropped(const struct kgenome_emu *e);
/* The exact ranges the run wrote, END state, by address, cut at page ends, with the region each lies in NOW (0: none,
 * or the region it was written in is gone). `it` = 0 to start. */
int kgenome_emu_next_wrange(struct kgenome_emu *e, uint64_t *it, uint64_t *va, const uint8_t **bytes, uint64_t *len,
			    uint32_t *label);
/* The program's own mappings in the order made (label n_layout + i + 1 is the i-th); `dead` when unmapped. */
int kgenome_emu_next_vma(const struct kgenome_emu *e, uint32_t *it, uint64_t *base, uint64_t *len);

#endif /* KGENOME_EMU_EVENTS_H */
