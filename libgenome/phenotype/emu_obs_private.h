#ifndef KGENOME_EMU_OBS_PRIVATE_H
#define KGENOME_EMU_OBS_PRIVATE_H
/*
 * emu_obs_private.h - what the observer (emu_obs.c) offers the parts of the emulator that are its sources, and the two
 * questions it asks them back. Private to the lib, like emu_win_private.h and emu_run_private.h.
 *
 *   the system call dispatch (emu_sys.c)               CALL, and SEGMENT BASE (arch_prctl)
 *   a Windows guest's direct syscall (emu_ops.c)       CALL
 *   the forced run's events (emu_layer.c)              EXEC HANDOFF / LAYER / REWRITTEN, IO EXPORT, RUN_END
 *   the run gate (emu_run_private.h)                   EXEC ENTER, EXCEPTION FAULT_END
 *   the mapping records (emu_mem.c)                    MEMORY
 *   the operands (emu_state.c)                         SEGMENT SELECTOR / ACCESS
 *   the exception dispatch (emu_win_exc.c, emu_sig.c)  EXCEPTION
 *   the Windows loader models (emu_winapi.c)           IMAGE
 * Every entry point below returns at once when the observer is off, except where the caller tests `ob.o.fn` itself on a
 * hot path (the gate, the operands, the system call).
 */
#include "emu_private.h"

/* The Windows trap id of the system call being made: 1 and *wid, or 0 when the number is not one. */
int  kgenome_emu_obs_win_id(const struct kgenome_emu *e, unsigned *wid);
/* The system call answered by `answer`, observed: ENTER before it, LEAVE after, with the model the dispatch found. */
uint64_t kgenome_emu_obs_syscall(struct kgenome_emu *e, int *stop_out, uint64_t (*answer)(struct kgenome_emu *, int *));
/* A Windows guest's own syscall instruction, refused with `ret`: one ENTER and its LEAVE. */
void kgenome_emu_obs_nt_direct(struct kgenome_emu *e, uint32_t nr, uint64_t ret);
/* A forced run's event, observed before its callback answers. */
void kgenome_emu_obs_event(struct kgenome_emu *e, const struct kgenome_emu_event_info *in);

/* The gate, when rip has left the page last classified: EXEC ENTER if the region changed. */
void kgenome_emu_obs_fetch(struct kgenome_emu *e);
/* The forced run's byte marks found a byte that ran, was written, and runs again with no event of its own: EXEC REWRITTEN. */
void kgenome_emu_obs_rewritten(struct kgenome_emu *e, uint64_t writer);
/* A mapping record was made, changed or let go: the region of the next fetch is asked again. */
static inline void kgenome_emu_obs_remap(struct kgenome_emu *e)
{
	e->ob.x_lo = 1;
	e->ob.x_hi = 0;
}
/* MEMORY: ALLOC of record `region` (1-based), PROTECT, FREE. */
void kgenome_emu_obs_mem(struct kgenome_emu *e, uint32_t sub, uint64_t va, uint64_t len, unsigned prot, uint32_t region,
			 uint32_t flags);
/* SEGMENT: `seg` 0..5 = ES..GS, `v` the base, the selector or the offset. */
void kgenome_emu_obs_seg(struct kgenome_emu *e, uint32_t sub, unsigned seg, uint64_t v);
/* EXCEPTION, by phase (see emu_obs.h). `kind` the fault's kind text or NULL. */
void kgenome_emu_obs_exc_raised(struct kgenome_emu *e, uint32_t code, uint64_t va, int raised_by_call);
void kgenome_emu_obs_exc_handler(struct kgenome_emu *e, uint32_t mech, uint64_t handler);
void kgenome_emu_obs_exc_close(struct kgenome_emu *e, uint32_t sub);     /* RESUMED or DECLINED */
void kgenome_emu_obs_fault_end(struct kgenome_emu *e);
/* IMAGE: the loader model's answer, traced as kgenome_emu_win_trace traces it (`arg` the trace's text) and observed with
 * `name` (NULL when the call named none). */
void kgenome_emu_win_said_img(struct kgenome_emu *e, uint32_t sub, const char *api, const char *arg, const char *name,
			      uint64_t ret);

/* va is in one of the environment's library images or a Linux run's loader code (emu_api.c). */
int  kgenome_emu_env_page(const struct kgenome_emu *e, uint64_t va);
/* Record [va, va+len) as the loader's own code of a Linux run (emu_api.c). */
void kgenome_emu_env_add(struct kgenome_emu *e, uint64_t va, uint64_t len);
/* Asked of the mapping records (emu_mem.c): the latest record that covers va, -1 when none. */
int  kgenome_emu_vma_at(const struct kgenome_emu *e, uint64_t va);
/* munmap / VirtualFree over [va, va+len): observed, and a forced run's labels let the allocation go. */
void kgenome_emu_mem_unmapped(struct kgenome_emu *e, uint64_t va, uint64_t len);
/* Asked of a forced run's layer state (emu_layer.c): the object's layout range holding va (index + 1, its bounds), and the
 * byte marks at va (*written, *smc). 0 and no marks when the run has none (*marks 0). */
uint32_t kgenome_emu_lay_obs_at(struct kgenome_emu *e, uint64_t va, uint64_t *lo, uint64_t *hi, int *marks, int *written,
				int *smc);

void kgenome_emu_obs_port(struct kgenome_emu *e, int out, uint16_t port, unsigned width);
void kgenome_emu_obs_store(struct kgenome_emu *e, uint64_t va, unsigned n);
/* What the answer of the call being observed (e->ob.active set) touched: every read widens (cr_lo, cr_hi), every write
 * (cw_lo, cw_hi), whatever the store reports have left. The call's arguments are told by them (obs_call_out): an argument
 * whose bytes the answer read is one of its arguments, and a string there that it did not write is its input. */
static inline void kgenome_emu_obs_span(uint64_t *lo, uint64_t *hi, uint64_t va, uint64_t n)
{
	const uint64_t end = va + n < va ? UINT64_MAX : va + n;

	if (*lo >= *hi) {
		*lo = va;
		*hi = end;
		return;
	}
	if (va < *lo)
		*lo = va;
	if (end > *hi)
		*hi = end;
}
static inline void kgenome_emu_obs_call_wrote(struct kgenome_emu *e, uint64_t va, uint64_t n)
{
	kgenome_emu_obs_span(&e->ob.cw_lo, &e->ob.cw_hi, va, n);
}
static inline void kgenome_emu_obs_call_read(struct kgenome_emu *e, uint64_t va, uint64_t n)
{
	kgenome_emu_obs_span(&e->ob.cr_lo, &e->ob.cr_hi, va, n);
}
void kgenome_emu_obs_copy(struct kgenome_emu *e, uint64_t src, uint64_t dst, uint64_t n);
void kgenome_emu_obs_decomp(struct kgenome_emu *e, const struct kgenome_emu_decomp_req *rq);

#endif /* KGENOME_EMU_OBS_PRIVATE_H */
