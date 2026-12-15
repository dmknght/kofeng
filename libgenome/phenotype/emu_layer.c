/*
 * emu_layer.c - what a FORCED run (the viewer's "unpack with the emulator", the engine's KOF_EMU_ONLY) knows about
 * the memory it writes, and the events it reports to the engine (routine v2, design_emu_routine_v2.md). Off unless
 * asked: kgenome_emu_set_events (emu.h). The emulator decides nothing about the product; it marks, labels, reports
 * an event through the engine's callback and does what the callback answers.
 *
 * MARKS. Each byte the guest writes is marked twice: EVER written (the exact ranges the product is made of:
 * kgenome_emu_next_wrange, end state, no page rounding) and written SINCE IT LAST RAN (a layer candidate). An OBSERVED
 * run (emu_obs.c) also marks each byte that RAN, on every page it runs (a row is made for a page at its first fetch), so
 * a byte that ran, was written and runs again is told apart from new code: self-modified code (design step 2).
 *
 * LABELS. Each written page carries the REGION it belongs to, decided when it is written: a program allocation
 * that is alive (the latest mmap / VirtualAlloc / heap that covers it: label n_layout + index + 1), else a range of
 * the parent's own layout (PT_LOAD or section at the run's base: index + 1), else 0 - the stack, the host's pages
 * (TEB, PEB, the API pages, the exception scratch), anything nobody mapped. A page that moves to another allocation
 * (unmapped and mapped again) forgets what was written under the old one; an allocation unmapped or freed is dead
 * and its pages are label 0 (design 4, R5).
 *
 * EVENTS (design 3b):
 *   HANDOFF                    control enters a written byte of region B coming from region A (A, B labels, A != B,
 *                              neither 0): the stub hands over to something it built.
 *   EXEC_WRITTEN_SAME_REGION   a written byte runs in the region the code was already in (a layer decoded in place);
 *                              reported when a new writer's bytes first run (the SETTLE rule below lets the
 *                              decoder's own loop tail go).
 *   EXPORT_CALL                write / pwrite64 / writev to a descriptor > 2, WriteFile: the buffer, and whether the
 *                              call came from written code.
 *   RUN_END                    the run stopped (its stop reason).
 * The callback answers CONTINUE, CAPTURE (the engine has read what it needs; carry on) or CAPTURE_STOP (end the run
 * here: KGENOME_EMU_STOP_HANDOFF). Nothing is copied here: the engine reads the bytes once, at the done point.
 *
 * WHY A WRITER, AND THE LIMIT. An encoder of the shikata kind decodes the tail of its own loop on the first pass, so
 * the first marked byte it runs is still its own loop: the loop then runs the instruction that wrote the byte again.
 * A candidate whose writer runs again within KGENOME_EMU_LAYER_SETTLE instructions is let go; a writer is per page
 * (two loops writing one page alternately read as one writer, then the other).
 */
#include "emu_private.h"
#include "emu_win_private.h"    /* kgenome_emu_lay_decomp's prototype */
#include "emu_obs_private.h"

#include <stdlib.h>
#include <string.h>

/*
 * SETTLE: how long a layer candidate waits before it is copied. A decoder that decodes the tail of its own loop
 * runs the decoded instruction and is back at the instruction that wrote it within a loop body; such a candidate
 * is let go, and one that lasts SETTLE instructions without that is a layer. Measured on the 34 ELF stubs of
 * samples/msfvenom-encr and the msf evasion set (2026-11-25): such a loop is back at its writer 1 to 10
 * instructions after the candidate (10: rc4_1), so 64 leaves six times that.
 *
 * QUIET: once a layer has been entered, this many instructions with no new layer and no newly written byte away
 * from the stack end the run (KGENOME_EMU_STOP_QUIET). A bound of COST: what was written is kept, and the engine
 * reports the stop as a cut. Measured on the same stubs: the longest stretch with no new layer and no newly written
 * byte while a layered stub was still decrypting is 1,973 instructions (rc4_1; the encoders of the shikata kind
 * 131 to 863); 2^20 is 530 times that, and a quarter of the stall ceiling an ordinary run stops at.
 */
#define KGENOME_EMU_LAYER_SETTLE 64u
#define KGENOME_EMU_LAYER_QUIET  (1ull << 20)

#define LAY_BITS (KGENOME_EMU_PAGE / 8u)

/*
 * A LAYERED RUN'S STATE: a mark per byte the guest wrote, one bitmap a written page in an open-addressed table,
 * each page with the address of the instruction that last wrote it; the candidate in hand; the clocks the quiet
 * stop reads. Allocated by kgenome_emu_set_events and charged to the run; e->lay is NULL on every other run.
 */
struct kgenome_emu_lay {
	struct kgenome_emu_lay_pg { uint64_t pg1; uint64_t writer; uint8_t *bits; uint32_t label, gen; } *tab;
	uint32_t mask, used;
	struct kgenome_emu_lay_pg **sorted;     /* the rows by address, for kgenome_emu_next_wrange; NULL when stale */
	uint64_t c_pg1;                         /* the page the last fetch looked up, and its row */
	struct kgenome_emu_lay_pg *c_row;
	int      pend, pend_taken;              /* a candidate in hand, and whether it was copied */
	uint64_t pend_at, pend_writer, pend_insn;
	uint32_t n_layer, n_drop;
	uint64_t last_event, last_progress;
	/* the regions and the events (kgenome_emu_set_events) */
	struct kgenome_emu_events ev;
	struct kgenome_emu_rng *layout;          /* absolute [lo, hi), a copy */
	uint32_t vgen;                           /* bumped when a mapping is made or dies: labels are decided again */
	uint64_t f_pg1;                          /* the page the last fetch's label is for, and the label */
	uint32_t f_lab, f_gen, last_lab;
	uint64_t last_lab_at;                    /* the instruction that ran last in last_lab */
	int      captured_stop;                  /* the callback ended the run (CAPTURE_STOP) */
	int      smc_now;                        /* the byte at smc_rip ran, was written since, and is running again (observed runs) */
	uint64_t smc_rip, ev_said;               /* ev_said: insn + 1 of the last fetch an event was reported at */
};

static struct kgenome_emu_lay_pg *lay_row(struct kgenome_emu *e, uint64_t pg1)
{
	struct kgenome_emu_lay *L = e->lay;
	uint32_t h;

	if (!L->tab)
		return NULL;
	h = (uint32_t)(pg1 * 0x9e3779b97f4a7c15ull >> 32) & L->mask;
	while (L->tab[h].pg1) {
		if (L->tab[h].pg1 == pg1)
			return &L->tab[h];
		h = (h + 1u) & L->mask;
	}
	return NULL;
}

/*
 * The table doubles at half full and is charged to the run's account like every other thing the machine takes;
 * a refusal turns the layers off for the rest of the run and says so (KGENOME_EMU_HIT_MEM is set by the account):
 * what was already copied stays.
 */
static int lay_grow(struct kgenome_emu *e)
{
	struct kgenome_emu_lay *L = e->lay;
	uint32_t cap = L->tab ? (L->mask + 1u) * 2u : 64u, i;
	struct kgenome_emu_lay_pg *t;

	if (!kgenome_emu_acct(e, (uint64_t)cap * sizeof *t))
		return 0;
	t = calloc(cap, sizeof *t);
	if (!t) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "layer table not grown");
		return 0;
	}
	for (i = 0; L->tab && i <= L->mask; i++) {
		uint32_t h;

		if (!L->tab[i].pg1)
			continue;
		h = (uint32_t)(L->tab[i].pg1 * 0x9e3779b97f4a7c15ull >> 32) & (cap - 1u);
		while (t[h].pg1)
			h = (h + 1u) & (cap - 1u);
		t[h] = L->tab[i];
	}
	free(L->tab);
	free(L->sorted);
	L->sorted = NULL;
	L->tab = t;
	L->mask = cap - 1u;
	L->c_pg1 = 0;
	L->c_row = NULL;
	return 1;
}

static struct kgenome_emu_lay_pg *lay_add(struct kgenome_emu *e, uint64_t pg1)
{
	struct kgenome_emu_lay *L = e->lay;
	struct kgenome_emu_lay_pg *r = lay_row(e, pg1);
	uint32_t h;

	if (r)
		return r;
	if ((!L->tab || (L->used + 1u) * 2u > L->mask + 1u) && !lay_grow(e))
		return NULL;
	/* three marks a byte: [0, LAY_BITS) the layer mark (cleared when run), [LAY_BITS, 2 LAY_BITS) EVER written,
	 * [2 LAY_BITS, 3 LAY_BITS) RAN (an observed run's only) */
	if (!kgenome_emu_acct(e, 3u * LAY_BITS))
		return NULL;
	h = (uint32_t)(pg1 * 0x9e3779b97f4a7c15ull >> 32) & L->mask;
	while (L->tab[h].pg1)
		h = (h + 1u) & L->mask;
	free(L->sorted);
	L->sorted = NULL;
	L->tab[h].bits = calloc(1, 3u * LAY_BITS);
	if (!L->tab[h].bits) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "layer marks not allocated");
		return NULL;
	}
	L->tab[h].pg1 = pg1;
	L->used++;
	if (L->c_pg1 == pg1)
		L->c_pg1 = 0;           /* the fetch's cached answer for this page was "no row" */
	return &L->tab[h];
}

/* The region of an address (see LABELS above). */
static uint32_t lay_label(struct kgenome_emu *e, uint64_t va)
{
	const struct kgenome_emu_lay *L = e->lay;
	uint64_t xl = 0, xb = kgenome_emu_exc_scratch(e, &xl);
	const int vi = kgenome_emu_vma_at(e, va);
	uint32_t i;

	if (vi >= 0) {
		if (e->vma[vi].dead || (xb && e->vma[vi].base == xb))
			return 0;               /* unmapped, or the host's exception scratch */
		return L->ev.n_layout + (uint32_t)vi + 1u;
	}
	for (i = 0; i < L->ev.n_layout; i++)
		if (va >= L->layout[i].lo && va < L->layout[i].hi)
			return i + 1u;
	return 0;
}

void kgenome_emu_lay_vma(struct kgenome_emu *e)
{
	e->lay->vgen++;
}

/* munmap / VirtualFree over [va, va+len): the allocations it covers die (their pages' labels go to 0). */
void kgenome_emu_lay_unmap(struct kgenome_emu *e, uint64_t va, uint64_t len)
{
	uint32_t i;

	if (!e->lay || !len)
		return;
	for (i = 0; i < e->n_vma; i++)
		if (e->vma[i].base < va + len && va < e->vma[i].base + e->vma[i].len)
			e->vma[i].dead = 1;
	e->lay->vgen++;
}

static int lay_ever(const struct kgenome_emu_lay_pg *r, uint64_t va);

uint32_t kgenome_emu_lay_obs_at(struct kgenome_emu *e, uint64_t va, uint64_t *lo, uint64_t *hi, int *marks, int *written,
				int *smc)
{
	const struct kgenome_emu_lay *L = e->lay;
	uint32_t i;

	*marks = *written = *smc = 0;
	if (!L)
		return 0;
	*marks = 1;
	*written = lay_ever(lay_row(e, (va >> 12) + 1u), va);
	*smc = L->smc_now && L->smc_rip == va;
	for (i = 0; i < L->ev.n_layout; i++)
		if (va >= L->layout[i].lo && va < L->layout[i].hi) {
			*lo = L->layout[i].lo;
			*hi = L->layout[i].hi;
			return i + 1u;
		}
	return 0;
}

static uint32_t lay_call(struct kgenome_emu *e, struct kgenome_emu_event_info *ev)
{
	ev->insn = e->insn;
	e->lay->ev_said = e->insn + 1u;
	if (e->ob.o.fn)
		kgenome_emu_obs_event(e, ev);   /* observed before the answer: an event the dispatch stops at is seen too */
	if (!e->lay->ev.fn)
		return KGENOME_EMU_ACT_CONTINUE;
	return e->lay->ev.fn(e->lay->ev.user, e, ev);
}

void kgenome_emu_set_events(struct kgenome_emu *e, const struct kgenome_emu_events *ev)
{
	if (!e)
		return;
	kgenome_emu_lay_free(e);
	if (!ev)
		return;
	if (ev->obs) {
		kgenome_emu_set_observer(e, ev->obs);
		if (e->ob.o.fn && ev->track_stores)
			e->ob.wr_left = 1025u;  /* 1024 written ranges and one explicit gap */
	}
	if (!kgenome_emu_acct(e, sizeof *e->lay + (uint64_t)ev->n_layout * sizeof *e->lay->layout))
		return;                 /* refused: the run is an ordinary one, and KGENOME_EMU_HIT_MEM says so */
	e->lay = calloc(1, sizeof *e->lay);
	if (!e->lay) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "layer state not allocated");
		return;
	}
	e->lay->ev = *ev;
	if (ev->n_layout) {
		uint32_t i;

		e->lay->layout = calloc(ev->n_layout, sizeof *e->lay->layout);
		if (!e->lay->layout) {
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "layout not allocated");
			kgenome_emu_lay_free(e);
			return;
		}
		for (i = 0; i < ev->n_layout; i++) {
			e->lay->layout[i].lo = ev->base + ev->layout[i].lo;
			e->lay->layout[i].hi = ev->base + ev->layout[i].hi;
		}
	}
	e->lay->ev.layout = e->lay->layout;
	e->lay->vgen = 1;
}

/* The marks go; the copies taken are snapshots and stay (emu_api.c frees them with the machine). The bytes were
 * charged to the run's account and come back with it at kgenome_emu_free, as every other allocation does. */
void kgenome_emu_lay_free(struct kgenome_emu *e)
{
	uint32_t i;

	if (!e->lay)
		return;
	for (i = 0; e->lay->tab && i <= e->lay->mask; i++)
		free(e->lay->tab[i].bits);
	free(e->lay->tab);
	free(e->lay->sorted);
	free(e->lay->layout);
	free(e->lay);
	e->lay = NULL;
}

/*
 * A guest store of one byte. Progress for the quiet stop is a byte marked for the first time since it last ran,
 * away from the stack: the same 64 KiB from rsp the idle credit of an ordinary run leaves out (emu_mem.c), so a
 * loop that pushes and pops or bumps one counter makes none.
 */
void kgenome_emu_lay_wr(struct kgenome_emu *e, uint64_t va)
{
	struct kgenome_emu_lay_pg *r = lay_add(e, (va >> 12) + 1u);
	uint32_t o = (uint32_t)(va & (KGENOME_EMU_PAGE - 1u));
	uint8_t m = (uint8_t)(1u << (o & 7u));

	if (!r) {
		kgenome_emu_lay_free(e);   /* refused and said (lay_grow, lay_add): the copies taken so far stay */
		return;
	}
	r->writer = e->rip;
	/*
	 * THE REGION THIS PAGE BELONGS TO (see LABELS above), decided again only when a mapping was made or died since; a
	 * page that moves to another region (unmapped and mapped again) forgets what was written under the old one.
	 */
	if (r->gen != e->lay->vgen) {
		const uint32_t lab = lay_label(e, va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u));

		if (r->gen && lab != r->label)
			memset(r->bits + LAY_BITS, 0, LAY_BITS);   /* another region now: what was written is not its */
		r->label = lab;
		r->gen = e->lay->vgen;
	}
	r->bits[LAY_BITS + (o >> 3)] |= m;      /* ever written: the exact ranges kgenome_emu_next_wrange answers */
	if (!(r->bits[o >> 3] & m)) {
		uint64_t sp = e->gpr[KGENOME_EMU_RSP];
		uint64_t d = va > sp ? va - sp : sp - va;

		r->bits[o >> 3] |= m;
		if (d > (64u << 10))
			e->lay->last_progress = e->insn;
	}
}

/* The candidate in hand outlived its loop: a layer (counted; nothing is copied). */
static void lay_take(struct kgenome_emu *e)
{
	e->lay->pend_taken = 1;
	e->lay->n_layer++;
	KOF_TRACE("[layer] take at=%#llx writer=%#llx insn=%llu\n", (unsigned long long)e->lay->pend_at,
		  (unsigned long long)e->lay->pend_writer, (unsigned long long)e->insn);
}

static int lay_ever(const struct kgenome_emu_lay_pg *r, uint64_t va)
{
	const uint32_t o = (uint32_t)(va & (KGENOME_EMU_PAGE - 1u));

	return r && (r->bits[LAY_BITS + (o >> 3)] >> (o & 7u)) & 1u;
}

/* The callback's answer, done: CAPTURE_STOP ends the run at this instruction. */
static int lay_act(struct kgenome_emu *e, uint32_t act, const char *what)
{
	if (act != KGENOME_EMU_ACT_CAPTURE_STOP)
		return 0;
	snprintf(e->detail, sizeof e->detail, "%s at %#llx: captured", what, (unsigned long long)e->rip);
	e->stop = KGENOME_EMU_STOP_HANDOFF;
	e->lay->captured_stop = 1;
	return 1;
}

int kgenome_emu_lay_captured(const struct kgenome_emu *e)
{
	return e && e->lay && e->lay->captured_stop;
}

int kgenome_emu_lay_fetch(struct kgenome_emu *e)
{
	struct kgenome_emu_lay *L = e->lay;
	const uint64_t rip = e->rip, pg1 = (rip >> 12) + 1u;
	struct kgenome_emu_lay_pg *r;
	uint32_t lab;

	/* A candidate: its writer back is a loop, SETTLE instructions without that is a layer. */
	if (L->pend && !L->pend_taken) {
		if (rip == L->pend_writer) {
			KOF_TRACE("[layer] drop at=%#llx after=%llu\n", (unsigned long long)L->pend_at,
				  (unsigned long long)(e->insn - L->pend_insn));
			L->pend = 0;
			L->n_drop++;
		} else if (e->insn - L->pend_insn >= KGENOME_EMU_LAYER_SETTLE) {
			lay_take(e);
		}
	}
	if (L->c_pg1 != pg1) {
		L->c_pg1 = pg1;
		L->c_row = lay_row(e, pg1);
		if (!L->c_row && e->ob.o.fn)
			L->c_row = lay_add(e, pg1);     /* an observed run marks what ran; refused: said by the account, no marks */
	}
	r = L->c_row;
	/* SELF-MODIFIED: this byte ran before and was written since (observed runs: the RAN marks above). */
	L->smc_now = 0;
	if (r && e->ob.o.fn) {
		const uint32_t o = (uint32_t)(rip & (KGENOME_EMU_PAGE - 1u));
		const uint8_t m = (uint8_t)(1u << (o & 7u));

		if ((r->bits[o >> 3] & m) && (r->bits[2u * LAY_BITS + (o >> 3)] & m)) {
			L->smc_now = 1;
			L->smc_rip = rip;
		}
		r->bits[2u * LAY_BITS + (o >> 3)] |= m;
	}
	if (L->f_pg1 != pg1 || L->f_gen != L->vgen) {
		L->f_pg1 = pg1;
		L->f_gen = L->vgen;
		L->f_lab = lay_label(e, rip);
	}
	lab = L->f_lab;
	/* HANDOFF: into a written byte of another region (the host's pages are no region: R1) */
	/* KNOWN DEFECT UNP-2 (2026-11-29, M) [sev H]: a call into a written stub that returns is reported as a HANDOFF.
	 * Trigger: UPX ELF (Mirai e61f27..., eb45cd...): 7 handoffs, 1-6 the stub calling its mmapped decompressor, 7 the program.
	 * Effect: the dispatch captures handoff 1: the packed file plus the stub, never the program. Reproducer: /mnt/games/normtest/fix_unpbug/w/hoprobe.c.
	 * Fix: a handoff is a transfer that does not return into its source region (call/return pairing), or stop at the region with the header. */
	if (lab && L->last_lab && lab != L->last_lab && lay_ever(r, rip)) {
		struct kgenome_emu_event_info ev;

		memset(&ev, 0, sizeof ev);
		ev.kind = KGENOME_EMU_EV_HANDOFF;
		ev.from_label = L->last_lab;
		ev.to_label = lab;
		ev.at = rip;
		ev.src = L->last_lab_at;
		ev.from_written = 1;
		KOF_TRACE("[event] handoff %u->%u at=%#llx from=%#llx insn=%llu\n", L->last_lab, lab,
			  (unsigned long long)rip, (unsigned long long)L->last_lab_at, (unsigned long long)e->insn);
		L->last_lab = lab;
		L->last_lab_at = rip;
		if (lay_act(e, lay_call(e, &ev), "handoff"))
			return 1;
	}
	if (r) {
		const uint32_t o = (uint32_t)(rip & (KGENOME_EMU_PAGE - 1u));
		const uint8_t m = (uint8_t)(1u << (o & 7u));

		if (r->bits[o >> 3] & m) {
			r->bits[o >> 3] &= (uint8_t)~m;
			if (!(L->pend && r->writer == L->pend_writer)) {
				if (L->pend && !L->pend_taken)
					lay_take(e);
				L->pend = 1;
				L->pend_taken = 0;
				L->pend_at = rip;
				L->pend_writer = r->writer;
				L->pend_insn = e->insn;
				L->last_event = e->insn;
				/* EXEC_WRITTEN_SAME_REGION: a new writer's bytes run where the code already was */
				if (lab && (!L->last_lab || lab == L->last_lab)) {
					struct kgenome_emu_event_info ev;

					memset(&ev, 0, sizeof ev);
					ev.kind = KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION;
					ev.from_label = ev.to_label = lab;
					ev.at = rip;
					ev.src = r->writer;
					ev.from_written = 1;
					KOF_TRACE("[event] same-region %u at=%#llx insn=%llu\n", lab, (unsigned long long)rip,
						  (unsigned long long)e->insn);
					if (lay_act(e, lay_call(e, &ev), "layer"))
						return 1;
				}
			}
		}
	}
	/* REWRITTEN: self-modified code that no event above said (the same writer's candidate, or a region with no label) */
	if (L->smc_now && L->ev_said != e->insn + 1u)
		kgenome_emu_obs_rewritten(e, r ? r->writer : 0);
	if (lab) {
		L->last_lab = lab;
		L->last_lab_at = rip;
	}
	/* DONE: a layer was entered and nothing new has been written or entered for QUIET instructions. */
	if (L->n_layer || L->pend) {
		const uint64_t since = L->last_event > L->last_progress ? L->last_event : L->last_progress;

		if (e->insn - since > KGENOME_EMU_LAYER_QUIET) {
			snprintf(e->detail, sizeof e->detail, "quiet %llu insns after layer %u",
				 (unsigned long long)(e->insn - since), L->n_layer + (L->pend && !L->pend_taken));
			e->stop = KGENOME_EMU_STOP_QUIET;
			return 1;
		}
	}
	return 0;
}

void kgenome_emu_lay_end(struct kgenome_emu *e)
{
	if (e->lay->pend && !e->lay->pend_taken)
		lay_take(e);
}

/* EXPORT_CALL: a buffer handed out (write(2) and kin to a descriptor > 2, WriteFile), and from where. */
uint32_t kgenome_emu_lay_export(struct kgenome_emu *e, uint64_t va, uint64_t len, uint64_t from)
{
	struct kgenome_emu_event_info ev;
	struct kgenome_emu_lay_pg *r;

	if (!e->lay || !len)
		return KGENOME_EMU_ACT_CONTINUE;
	r = lay_row(e, (from >> 12) + 1u);
	memset(&ev, 0, sizeof ev);
	ev.kind = KGENOME_EMU_EV_EXPORT_CALL;
	ev.from_label = lay_label(e, from);
	ev.src = from;
	ev.buf = va;
	ev.len = len;
	ev.from_written = lay_ever(r, from);
	KOF_TRACE("[event] export buf=%#llx len=%llu from=%#llx written=%d\n", (unsigned long long)va,
		  (unsigned long long)len, (unsigned long long)from, ev.from_written);
	return lay_call(e, &ev);
}

/* A decompression the guest asked for: the caller's algorithm, if it gave one (emu_events.h). */
int kgenome_emu_lay_decomp(struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq)
{
	if (!e->lay || !e->lay->ev.decomp)
		return 0;
	{
		const int ok = e->lay->ev.decomp(e->lay->ev.user, e, rq);

		if (ok > 0 && rq->produced && rq->produced <= rq->dst_cap && e->ob.o.fn)
			kgenome_emu_obs_decomp(e, rq);
		return ok;
	}
}

/* RUN_END: the run stopped for good. */
void kgenome_emu_lay_run_end(struct kgenome_emu *e, uint32_t stop)
{
	struct kgenome_emu_event_info ev;

	if (!e)
		return;
	if (!e->lay) {
		if (e->ob.o.fn) {                /* an observed run with no events: its end is still said */
			memset(&ev, 0, sizeof ev);
			ev.kind = KGENOME_EMU_EV_RUN_END;
			ev.stop = stop;
			ev.insn = e->insn;
			kgenome_emu_obs_event(e, &ev);
		}
		return;
	}
	/*
	 * A HANDOVER THE MACHINE'S OWN TEST STOPPED AT (a watched range, the balanced-stack tail: emu_run_private.h) is
	 * reported as the event it is, before the end: the run stopped before the next fetch would have seen it. Into
	 * another region it is HANDOFF; into a byte of the SAME region that was written and has not run yet it is the
	 * in-place layer the fetch would have reported (msf win_x86_jmp_call_additive: the stop is at the first decoded
	 * instruction, 457 insns, and the run had no event at all).
	 */
	if (stop == KGENOME_EMU_STOP_HANDOFF && !e->lay->captured_stop) {
		struct kgenome_emu_lay_pg *r = lay_row(e, (e->rip >> 12) + 1u);
		const uint32_t lab = lay_label(e, e->rip);
		const uint32_t o = (uint32_t)(e->rip & (KGENOME_EMU_PAGE - 1u));

		if (lab && (!e->lay->last_lab || lab == e->lay->last_lab) && r && (r->bits[o >> 3] >> (o & 7u)) & 1u) {
			memset(&ev, 0, sizeof ev);
			ev.kind = KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION;
			ev.from_label = ev.to_label = lab;
			ev.at = e->rip;
			ev.src = r->writer;
			ev.from_written = 1;
			KOF_TRACE("[event] same-region %u at=%#llx insn=%llu (stopped there)\n", lab,
				  (unsigned long long)e->rip, (unsigned long long)e->insn);
			(void)lay_call(e, &ev);
		} else if (lab && e->lay->last_lab && lab != e->lay->last_lab && lay_ever(r, e->rip)) {
			memset(&ev, 0, sizeof ev);
			ev.kind = KGENOME_EMU_EV_HANDOFF;
			ev.from_label = e->lay->last_lab;
			ev.to_label = lab;
			ev.at = e->rip;
			ev.src = e->lay->last_lab_at;
			ev.from_written = 1;
			(void)lay_call(e, &ev);
		}
	}
	memset(&ev, 0, sizeof ev);
	ev.kind = KGENOME_EMU_EV_RUN_END;
	ev.stop = stop;
	(void)lay_call(e, &ev);
}

static int lay_pg_cmp(const void *a, const void *b)
{
	const struct kgenome_emu_lay_pg *x = *(const struct kgenome_emu_lay_pg *const *)a;
	const struct kgenome_emu_lay_pg *y = *(const struct kgenome_emu_lay_pg *const *)b;

	return x->pg1 < y->pg1 ? -1 : x->pg1 > y->pg1;
}

/*
 * THE EXACT RANGES THE RUN WROTE (prototype of design 2.1/2.4): maximal runs of ever-written bytes, in address
 * order, cut at page ends (the bytes are borrowed from the page, contiguous only inside a page); `bytes` is the END
 * state. *it = 0 to start; the rows are sorted once per walk. Only a layered (forced) run marks bytes.
 */
int kgenome_emu_next_wrange(struct kgenome_emu *e, uint64_t *it, uint64_t *va, const uint8_t **bytes, uint64_t *len,
			    uint32_t *label)
{
	struct kgenome_emu_lay *L;
	uint64_t row, off;

	if (!e || !e->lay || !it || !va || !bytes || !len || !e->lay->tab)
		return 0;
	L = e->lay;
	if (!L->sorted) {
		uint32_t i, k = 0;

		if (!kgenome_emu_acct(e, (uint64_t)L->used * sizeof *L->sorted))
			return 0;
		L->sorted = malloc((size_t)(L->used ? L->used : 1u) * sizeof *L->sorted);
		if (!L->sorted) {
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "written ranges not sorted");
			return 0;
		}
		for (i = 0; i <= L->mask; i++)
			if (L->tab[i].pg1)
				L->sorted[k++] = &L->tab[i];
		qsort(L->sorted, k, sizeof *L->sorted, lay_pg_cmp);
	}
	row = *it >> 12;
	off = *it & (KGENOME_EMU_PAGE - 1u);
	for (; row < L->used; row++, off = 0) {
		const uint8_t *ev = L->sorted[row]->bits + LAY_BITS;
		const uint64_t pg = (L->sorted[row]->pg1 - 1u) << 12;
		struct kgenome_emu_page *p;
		uint64_t a;

		while (off < KGENOME_EMU_PAGE && !(ev[off >> 3] & (1u << (off & 7u))))
			off++;
		if (off >= KGENOME_EMU_PAGE)
			continue;
		a = off;
		while (off < KGENOME_EMU_PAGE && (ev[off >> 3] & (1u << (off & 7u))))
			off++;
		p = kgenome_emu_page_lookup(e, pg + a);
		if (!p)
			continue;
		*va = pg + a;
		*bytes = p->data + a;
		*len = off - a;
		if (label) {
			const uint32_t now = lay_label(e, pg);

			*label = L->sorted[row]->label == now ? now : 0u;   /* moved or died since: not this region's */
		}
		*it = off >= KGENOME_EMU_PAGE ? (row + 1u) << 12 : (row << 12) | off;
		return 1;
	}
	*it = (uint64_t)L->used << 12;
	return 0;
}


/* The program's own mappings (mmap, VirtualAlloc, the heap, the host's exception pages), in the order made. */
int kgenome_emu_next_vma(const struct kgenome_emu *e, uint32_t *it, uint64_t *base, uint64_t *len)
{
	if (!e || !it || !base || !len || *it >= e->n_vma)
		return 0;
	*base = e->vma[*it].base;
	*len = e->vma[*it].len;
	(*it)++;
	return 1;
}

uint32_t kgenome_emu_layer_count(const struct kgenome_emu *e)
{
	return e && e->lay ? e->lay->n_layer : 0u;
}

uint32_t kgenome_emu_layer_dropped(const struct kgenome_emu *e)
{
	return e && e->lay ? e->lay->n_drop : 0u;
}
