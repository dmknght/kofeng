/*
 * emu_obs.c - the read-only observer of a run (emu_obs.h): what a call was, what it was told, and the forced run's
 * events, handed to the caller's function as they happen.
 *
 * ONE CALL POINT PER SOURCE, so nothing is observed twice and nothing is missed by a second path: every Windows API stub
 * and every Linux system call is answered by kgenome_emu_do_syscall (emu_sys.c), which brackets the answer with ENTER and
 * LEAVE; a Windows guest's direct syscall is refused in emu_ops.c and observed there; the forced run's events are
 * observed in lay_call (emu_layer.c), which every one of them passes.
 *
 * WHAT IS READ: the call's id, the arguments where the interface puts them (the same reads the API log already makes,
 * kgenome_emu_win_event_note), the answer, and nucleo's word for the call. Nothing the arguments point at is read: a
 * path, a buffer, a string would be a guest read per call. The one text a record carries is what a model had ALREADY
 * read for its own answer (a library's name, an exported name) or the machine's own (a fault's kind).
 *
 * WHERE CODE RUNS (EXEC, design step 2) is decided from the machine's own records, in this order: the latest live mapping
 * record that covers the address (DYNAMIC: the run asked for it; a record unmapped and mapped again is another region, so
 * the facts of two generations never meet), the stack range the run was given (STACK), the object's layout or image
 * range (IMAGE), and else OTHER (the environment's pages, or memory nobody described). It is asked when rip leaves the
 * page last asked about or a record changed, so a run pays one compare an instruction while observed and nothing when not.
 * What was done to the byte at pc (written, self-modified) needs a mark per byte, which only a forced run keeps
 * (emu_layer.c); without them a record says so (no X_BYTES_KNOWN) and gives the page's mark.
 */
#include "emu_obs_private.h"
#include "emu_win_private.h"
#include "emu_lin_private.h"
#include <celllysis/nucleo.h>
#include <phenotype/diag_vocab.h>     /* KGENOME_DIAG_ROLE_BUFFER: the memory a call fills */

void kgenome_emu_set_observer(struct kgenome_emu *e, const struct kgenome_emu_observer *o)
{
	if (!e)
		return;
	kgenome_emu_obs_said_free(e);
	memset(&e->ob, 0, sizeof e->ob);
	kgenome_emu_obs_remap(e);
	if (o && o->size == sizeof *o && o->fn)
		e->ob.o = *o;
}

int kgenome_emu_obs_supported(uint32_t kind)
{
	return kind >= KGENOME_EMU_OBS_CALL && kind < KGENOME_EMU_OBS_KINDS;
}

/*
 * THE WORD OF AN EXECUTION (owner, 2026-12-16: a row's word is what happened, never the mechanism). Control entering memory the
 * run made - a mapping, the stack, or bytes of the image the run wrote - is exec-memory; the forced run's handoff, layer and
 * rewritten events are that by definition. Entering the image's own code, or a page nothing maps (the null-call gate answers it),
 * has no word: a fact of the trace, not a row.
 */
static uint16_t obs_exec_cap(const struct kgenome_emu_obs_ev *ev)
{
	if (ev->subkind != KGENOME_EMU_OBS_EXEC_ENTER)
		return KGENOME_NUCLEO_EXEC_REG;
	if (ev->flags & (KGENOME_EMU_OBS_X_DYNAMIC | KGENOME_EMU_OBS_X_STACK | KGENOME_EMU_OBS_X_WRITTEN | KGENOME_EMU_OBS_X_SELF_MODIFIED))
		return KGENOME_NUCLEO_EXEC_REG;
	return KGENOME_NUCLEO_NONE;
}

static void obs_send(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	ev->size = (uint32_t)sizeof *ev;
	if (ev->kind == KGENOME_EMU_OBS_EXEC)
		ev->cap = obs_exec_cap(ev);
	ev->seq = ++e->ob.seq;
	ev->insn = e->insn;
	if (ev->kind != KGENOME_EMU_OBS_CALL && e->ob.active) {
		const struct kgenome_emu_obs_ev *call = e->ob.active;

		ev->in_call = call->call_id;
		ev->abi = call->abi;
		ev->id = call->id;
		ev->name = call->name;
		ev->module = call->module;
	}
	e->ob.o.fn(e->ob.o.user, ev);
}

static uint64_t obs_pc(const struct kgenome_emu *e)
{
	return e->ob.active ? e->ob.active->pc : e->rip;
}

/* A record of `kind` at `pc`, the rest zero. */
static void obs_init(const struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, uint32_t kind, uint32_t sub, uint64_t pc)
{
	memset(ev, 0, sizeof *ev);
	ev->kind = kind;
	ev->subkind = sub;
	ev->bits = e->bits;
	ev->pc = pc;
}

static void obs_where(struct kgenome_emu *e, uint64_t va, struct kgenome_emu_obs_ev *ev);

static void obs_exec_via(const struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev);

/* WHAT A WRITE LANDED IN, by the one placement EXEC uses (obs_where): the start of the program mapping, the image or the
 * stack that holds `va` (0: none of them) and the flag that says which (KGENOME_EMU_OBS_M_IN_ALLOC, _IN_IMAGE, _STACK). */
static uint64_t obs_write_place(struct kgenome_emu *e, uint64_t va, uint32_t *flags)
{
	struct kgenome_emu_obs_ev w;

	memset(&w, 0, sizeof w);
	obs_where(e, va, &w);
	if (w.flags & KGENOME_EMU_OBS_X_DYNAMIC)
		*flags |= KGENOME_EMU_OBS_M_IN_ALLOC;
	else if (w.flags & KGENOME_EMU_OBS_X_IMAGE)
		*flags |= KGENOME_EMU_OBS_M_IN_IMAGE;
	else if (w.flags & KGENOME_EMU_OBS_X_STACK)
		*flags |= KGENOME_EMU_OBS_M_STACK;
	else
		return 0;
	return w.va;
}

/* Seal the preceding writes before any use or mapping change. Once full, report the first
 * missing range with zero span and stop generating store traffic for this run. */
static void store_flush(struct kgenome_emu *e)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.wr_len)
		return;
	obs_init(e, &ev, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_WRITE, e->ob.wr_pc);
	ev.va = e->ob.wr_va;
	ev.prot = e->ob.wr_prot;
	ev.flags = e->ob.wr_flags;
	ev.span = --e->ob.wr_left ? e->ob.wr_len : 0;
	ev.buf = obs_write_place(e, ev.va, &ev.flags);
	e->ob.wr_len = 0;
	obs_send(e, &ev);
}

/* KNOWN DEFECT EMU-OBS-STORE (2026-12-15, M) [sev M]: one open range per run.
 * Trigger: a loop with two stores per iteration (decoder output plus a stack spill) flushes every iteration, 1024 ranges in ~500.
 * Effect: the trace is cut ("Trace incomplete"), later uses (recv buffer, VirtualAlloc payload) have no source.
 * Reproducer: samples/msfvenom-encr/win_x64_xor_dynamic in kofviewer Analysis > Unpack: first_missing_seq 1028.
 * Fix: keep a few open ranges keyed by pc (or by page), flushed in seq order at the next use or mapping change. */
void kgenome_emu_obs_store(struct kgenome_emu *e, uint64_t va, unsigned n)
{
	const uint64_t pc = obs_pc(e);
	const uint32_t flags = 0;

	/* The write has already succeeded. Sample existing pages now, since a
	 * protection change can precede the flush. Merge only like permissions. */
	while (n && e->ob.wr_left) {
		const unsigned room = KGENOME_EMU_PAGE - (unsigned)(va & (KGENOME_EMU_PAGE - 1u));
		const unsigned part = n < room ? n : room;
		const struct kgenome_emu_page *page = kgenome_emu_page_lookup(e, va);
		const uint32_t prot = page ? page->prot : 0;

		if (e->ob.wr_len && pc == e->ob.wr_pc && prot == e->ob.wr_prot && flags == e->ob.wr_flags &&
		    va >= e->ob.wr_va && va - e->ob.wr_va == e->ob.wr_len && part <= UINT64_MAX - e->ob.wr_len) {
			e->ob.wr_len += part;
		} else {
			store_flush(e);
			if (!e->ob.wr_left)
				break;
			e->ob.wr_pc = pc;
			e->ob.wr_va = va;
			e->ob.wr_len = part;
			e->ob.wr_prot = prot;
			e->ob.wr_flags = flags;
		}
		va += part;
		n -= part;
	}
}

static void obs_emit(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	store_flush(e);
	obs_send(e, ev);
}

/* THE ONE RECORD OF A COPY (kgenome_emu_mem_copy: its writes are not in the store trace). One MEM_COPY per run of destination pages
 * that have one permission and one place (the image, a program mapping, the stack), each with its source, as the store trace split
 * a write: what a destination page allowed is not lost when a copy crosses pages. */
void kgenome_emu_obs_copy(struct kgenome_emu *e, uint64_t src, uint64_t dst, uint64_t n)
{
	uint64_t off = 0;

	while (off < n) {
		struct kgenome_emu_obs_ev ev;
		const struct kgenome_emu_page *pg = kgenome_emu_page_lookup(e, dst + off);
		const uint32_t prot = pg ? pg->prot : 0;
		uint32_t place = 0, next_place;
		uint64_t run = KGENOME_EMU_PAGE - ((dst + off) & (KGENOME_EMU_PAGE - 1u));

		(void)obs_write_place(e, dst + off, &place);
		while (off + run < n) {         /* the next page, while it is alike */
			const struct kgenome_emu_page *q = kgenome_emu_page_lookup(e, dst + off + run);

			next_place = 0;
			(void)obs_write_place(e, dst + off + run, &next_place);
			if ((q ? q->prot : 0u) != prot || next_place != place)
				break;
			run += KGENOME_EMU_PAGE;
		}
		if (run > n - off)
			run = n - off;
		obs_init(e, &ev, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY, obs_pc(e));
		ev.buf = src + off;
		ev.va = dst + off;
		ev.len = ev.span = run;
		ev.prot = prot;
		ev.flags = place;
		obs_emit(e, &ev);
		off += run;
	}
}

void kgenome_emu_obs_decomp(struct kgenome_emu *e, const struct kgenome_emu_decomp_req *rq)
{
	struct kgenome_emu_obs_ev ev;

	obs_init(e, &ev, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_DECOMP, obs_pc(e));
	ev.buf = rq->src;
	ev.len = rq->src_n;
	ev.va = rq->dst;
	ev.span = rq->produced;
	ev.code = rq->format;
	obs_emit(e, &ev);
}

void kgenome_emu_obs_port(struct kgenome_emu *e, int out, uint16_t port, unsigned width)
{
	struct kgenome_emu_obs_ev ev;

	obs_init(e, &ev, KGENOME_EMU_OBS_IO, out ? KGENOME_EMU_OBS_IO_PORT_OUT : KGENOME_EMU_OBS_IO_PORT_IN, e->rip);
	ev.code = port;
	ev.span = width;
	obs_emit(e, &ev);
}

/* WHERE va IS AND WHAT WAS DONE TO ITS BYTE (see the head of this file): flags, region, its bounds, the page's permission. */
/* Whether an allocation begins with an executable's header, read from its first page as it is now. A page not yet present
 * is "no": the question never makes one (it would cost the run's memory and is the zero fill anyway). */
static int obs_image_head(struct kgenome_emu *e, uint64_t base, uint64_t len)
{
	const struct kgenome_emu_page *p = kgenome_emu_page_lookup(e, base & ~(uint64_t)(KGENOME_EMU_PAGE - 1u));
	const uint64_t off = base & (KGENOME_EMU_PAGE - 1u);

	if (!p || !p->data || len < 4u || off > KGENOME_EMU_PAGE - 4u)
		return 0;
	return (p->data[off] == 'M' && p->data[off + 1u] == 'Z') || !memcmp(p->data + off, "\177ELF", 4);
}

/* Where the run of live program mappings that ends in record `vi` begins: a loader maps an image a segment at a time (UPX:
 * the header page, then the code, each its own mmap), so the header is at the start of the run, not of the record that runs.
 * Each step is the latest live record holding the byte before; OBS_RUN_STEPS bounds the cost (an ENTER is per region change). */
#define OBS_RUN_STEPS 16u
static uint64_t obs_run_start(const struct kgenome_emu *e, int vi, uint64_t scratch)
{
	uint64_t start = e->vma[vi].base;
	unsigned step;

	for (step = 0; step < OBS_RUN_STEPS && start; step++) {
		const int p = kgenome_emu_vma_at(e, start - 1u);

		if (p < 0 || e->vma[p].dead || (scratch && e->vma[p].base == scratch) || e->vma[p].base >= start)
			break;
		start = e->vma[p].base;
	}
	return start;
}

static void obs_where(struct kgenome_emu *e, uint64_t va, struct kgenome_emu_obs_ev *ev)
{
	uint64_t xl = 0, lo = 0, hi = 0;
	const uint64_t xb = kgenome_emu_exc_scratch(e, &xl);
	const int vi = kgenome_emu_vma_at(e, va);
	int marks = 0, written = 0, smc = 0;
	const uint32_t lab = kgenome_emu_lay_obs_at(e, va, &lo, &hi, &marks, &written, &smc);
	struct kgenome_emu_page *p = kgenome_emu_page_lookup(e, va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u));

	if (vi >= 0 && !e->vma[vi].dead && !(xb && e->vma[vi].base == xb)) {
		ev->flags = KGENOME_EMU_OBS_X_DYNAMIC;
		ev->region = e->vma[vi].alloc;      /* the allocation: a protect does not make another region */
		ev->va = e->vma[vi].base;
		ev->span = e->vma[vi].len;
		if (obs_image_head(e, obs_run_start(e, vi, xb), ev->span))
			ev->flags |= KGENOME_EMU_OBS_X_IMAGE_HEAD;
	} else if (vi < 0 && e->stack_hi > e->stack_lo && va >= e->stack_lo && va < e->stack_hi) {
		ev->flags = KGENOME_EMU_OBS_X_STACK;
		ev->va = e->stack_lo;
		ev->span = e->stack_hi - e->stack_lo;
	} else if (vi < 0 && lab) {
		ev->flags = KGENOME_EMU_OBS_X_IMAGE;
		ev->region = lab;
		ev->va = lo;
		ev->span = hi - lo;
	} else if (vi < 0 && e->img_hi > e->img_lo && va >= e->img_lo && va < e->img_hi) {
		ev->flags = KGENOME_EMU_OBS_X_IMAGE;
		ev->va = e->img_lo;
		ev->span = e->img_hi - e->img_lo;
	} else {
		ev->flags = KGENOME_EMU_OBS_X_OTHER;
	}
	if (p) {
		ev->prot = p->prot;
		if (p->gwritten)
			ev->flags |= KGENOME_EMU_OBS_X_WRITTEN_PAGE;
	}
	if (marks)
		ev->flags |= KGENOME_EMU_OBS_X_BYTES_KNOWN | (written ? KGENOME_EMU_OBS_X_WRITTEN : 0u) |
			     (smc ? KGENOME_EMU_OBS_X_SELF_MODIFIED : 0u);
}

/* The instruction that branched to this one, when the one before it did; 0 after a fall-through or at a run's start. */
static uint64_t obs_branch_src(const struct kgenome_emu *e)
{
	return e->insn && e->last_branch_insn == e->insn ? e->last_branch_at : 0;
}

void kgenome_emu_obs_fetch(struct kgenome_emu *e)
{
	struct kgenome_emu_obs_ev ev;
	const uint64_t pg = e->rip & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint32_t where;

	e->ob.x_lo = pg;
	e->ob.x_hi = pg + KGENOME_EMU_PAGE;
	if (kgenome_emu_env_page(e, e->rip))
		return;                         /* a library's stub: the CALL record says it, the region is the caller's still */
	obs_init(e, &ev, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_ENTER, e->rip);
	obs_where(e, e->rip, &ev);
	where = ev.flags & KGENOME_EMU_OBS_X_WHERE;
	if (e->ob.x_known && where == e->ob.x_class && ev.region == e->ob.x_region)
		return;
	ev.src = e->ob.x_known ? obs_branch_src(e) : 0;
	if (ev.src)
		obs_exec_via(e, &ev);
	e->ob.x_known = 1;
	e->ob.x_class = where;
	e->ob.x_region = ev.region;
	obs_emit(e, &ev);
}

void kgenome_emu_obs_rewritten(struct kgenome_emu *e, uint64_t writer)
{
	struct kgenome_emu_obs_ev ev;

	obs_init(e, &ev, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_REWRITTEN, e->rip);
	obs_where(e, e->rip, &ev);
	obs_exec_via(e, &ev);
	ev.src = writer;
	ev.from_written = 1;
	obs_emit(e, &ev);
}

void kgenome_emu_obs_mem(struct kgenome_emu *e, uint32_t sub, uint64_t va, uint64_t len, unsigned prot, uint32_t region,
			 uint32_t flags)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.o.fn)
		return;
	obs_init(e, &ev, KGENOME_EMU_OBS_MEMORY, sub, obs_pc(e));
	ev.va = va;
	ev.span = len;
	ev.prot = prot;
	ev.region = region;
	ev.flags = flags | (e->ob.active ? 0u : KGENOME_EMU_OBS_M_HOST);
	if (sub == KGENOME_EMU_OBS_MEM_PROTECT && (prot & KGENOME_EMU_X) && obs_image_head(e, va, len))
		ev.flags |= KGENOME_EMU_OBS_M_IMAGE_HEAD;
	obs_emit(e, &ev);
}

/* SEGMENT. An ACCESS is said once an instruction: a read-modify-write computes its address twice. */
void kgenome_emu_obs_seg(struct kgenome_emu *e, uint32_t sub, unsigned seg, uint64_t v)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.o.fn)
		return;
	if (sub == KGENOME_EMU_OBS_SEG_ACCESS) {
		if (e->ob.seg_insn == e->insn + 1u)
			return;
		e->ob.seg_insn = e->insn + 1u;
	}
	obs_init(e, &ev, KGENOME_EMU_OBS_SEGMENT, sub, obs_pc(e));
	ev.code = seg;
	ev.va = v;
	obs_emit(e, &ev);
}

/* EXCEPTION. The ids of the open ones are a stack: a handler's own fault nests. */
static uint32_t exc_top(const struct kgenome_emu *e)
{
	const uint32_t d = e->ob.exc_depth;

	if (!d)
		return 0;
	return e->ob.exc_open[(d < KGENOME_EMU_OBS_EXC_NEST ? d : KGENOME_EMU_OBS_EXC_NEST) - 1u];
}

static void exc_init(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, uint32_t sub)
{
	obs_init(e, ev, KGENOME_EMU_OBS_EXCEPTION, sub, e->rip);
	ev->va = e->fault_va;
	ev->text = e->fault_kind[0] ? e->fault_kind : NULL;
}

void kgenome_emu_obs_exc_raised(struct kgenome_emu *e, uint32_t code, uint64_t va, int raised_by_call)
{
	struct kgenome_emu_obs_ev ev;
	const uint32_t d = e->ob.exc_depth;

	if (!e->ob.o.fn)
		return;
	exc_init(e, &ev, KGENOME_EMU_OBS_EXC_RAISED);
	ev.code = code;
	ev.va = va;
	ev.flags = raised_by_call ? KGENOME_EMU_OBS_E_RAISE : 0u;
	ev.exc_id = ++e->ob.exc;
	if (d < KGENOME_EMU_OBS_EXC_NEST)
		e->ob.exc_open[d] = ev.exc_id;
	e->ob.exc_depth = d + 1u;
	obs_emit(e, &ev);
}

void kgenome_emu_obs_exc_handler(struct kgenome_emu *e, uint32_t mech, uint64_t handler)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.o.fn)
		return;
	exc_init(e, &ev, KGENOME_EMU_OBS_EXC_HANDLER);
	ev.mech = mech;
	ev.target = handler;
	ev.exc_id = exc_top(e);
	obs_emit(e, &ev);
}

void kgenome_emu_obs_exc_close(struct kgenome_emu *e, uint32_t sub)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.o.fn)
		return;
	exc_init(e, &ev, sub);
	ev.exc_id = exc_top(e);
	if (sub == KGENOME_EMU_OBS_EXC_RESUMED && e->ob.exc_depth)
		e->ob.exc_depth--;      /* a declined one stays open: the fault it was is what the run ends at, or a raise returns */
	obs_emit(e, &ev);
}

void kgenome_emu_obs_fault_end(struct kgenome_emu *e)
{
	struct kgenome_emu_obs_ev ev;

	if (!e->ob.o.fn)
		return;
	exc_init(e, &ev, KGENOME_EMU_OBS_EXC_FAULT_END);
	ev.flags = e->exc_loop ? KGENOME_EMU_OBS_E_LOOP : 0u;
	ev.exc_id = exc_top(e) ? exc_top(e) : ++e->ob.exc;     /* never offered: an id of its own */
	if (e->ob.exc_depth)
		e->ob.exc_depth--;
	obs_emit(e, &ev);
}

/* IMAGE: how the loader model answered, read off the answer itself. */
void kgenome_emu_win_said_img(struct kgenome_emu *e, uint32_t sub, const char *api, const char *arg, const char *name,
			      uint64_t ret)
{
	struct kgenome_emu_obs_ev ev;

	kgenome_emu_win_trace(e, api, arg, ret);
	if (!e->ob.o.fn)
		return;
	obs_init(e, &ev, KGENOME_EMU_OBS_IMAGE, sub, obs_pc(e));
	ev.text = name;
	ev.target = ret;
	if (!ret)
		ev.mech = KGENOME_EMU_OBS_I_ABSENT;
	else if (sub == KGENOME_EMU_OBS_IMG_RESOLVE)
		ev.mech = ret < 0x10u + 0x10u * 0xfeu ? KGENOME_EMU_OBS_I_MISS : KGENOME_EMU_OBS_I_RESIDENT;  /* kgenome_emu_win_miss_thunk's range */
	else if (ret == e->win_image_base)
		ev.mech = KGENOME_EMU_OBS_I_SELF;
	else
		ev.mech = kgenome_emu_win_is_fake(e, ret) ? KGENOME_EMU_OBS_I_NO_IMAGE : KGENOME_EMU_OBS_I_RESIDENT;
	obs_emit(e, &ev);
}

/* The Windows trap id of the system call being made, or 0 when it is not one (the range syscall_do answers from). */
int kgenome_emu_obs_win_id(const struct kgenome_emu *e, unsigned *wid)
{
	const uint32_t raw = (uint32_t)e->gpr[kgenome_emu_sysabi_of(e)->nr];

	if (raw < KGENOME_EMU_WIN_API_BASE ||
	    raw >= KGENOME_EMU_WIN_API_BASE + KGENOME_EMU_WIN_API_COUNT + kgenome_emu_win_export_total())
		return 0;
	*wid = raw - KGENOME_EMU_WIN_API_BASE;
	return 1;
}

/* A STRING AN ARGUMENT POINTS AT, read when the call is made: that is when a string the run built or decoded is whole (the
 * model may write over its input, the run may wipe it after). Pages already present only, like obs_image_head: the question
 * never makes one. At least OBS_TEXT_MIN characters - printable, tab, newline or carriage return (a format string ends in a
 * newline; it stopped the string there before 2026-12-16) - then a NUL, or cut at KGENOME_EMU_OBS_TEXT_MAX (C_CUT); UTF-16LE
 * when every high byte is zero. A pointer to anything else (a structure, a buffer still empty) reads as no string. */
#define OBS_TEXT_CAP (KGENOME_EMU_OBS_TEXT_MAX + 1u)
#define OBS_TEXT_MIN 4u
static int obs_byte(struct kgenome_emu *e, uint64_t va, const struct kgenome_emu_page **pg, uint64_t *base, int *written)
{
	const uint64_t b = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);

	if (!*pg || *base != b) {
		*pg = kgenome_emu_page_lookup(e, b);
		*base = b;
		if (!*pg || !(*pg)->data)
			return -1;
		if ((*pg)->gwritten)
			*written = 1;
	}
	return (*pg)->data ? (*pg)->data[va - b] : -1;
}

/*
 * THE INSTRUCTION THAT BROUGHT CONTROL HERE, for an EXEC record: the taken branch, call or return the instruction before
 * this one was, as the run decoded and executed it (copied at the branch, kgenome_emu_run_landed, only while an observer
 * is on). Not decoded again and not read back from memory, which may have changed since; handed over as data (the
 * instruction id, the mode, the bytes as they ran), so a rule reads the id and a viewer spells the bytes when it shows
 * them. Nothing when the instruction before fell through, or at a run's start.
 */
static void obs_exec_via(const struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	if (e->insn && e->ob.via_insn == e->insn && e->ob.via.len && e->ob.via.len <= sizeof e->ob.via.code) {
		ev->via_at = e->last_branch_at;
		ev->via_id = e->ob.via.id;
		ev->via_len = e->ob.via.len;
		ev->via_mode = e->ob.via.mode;
		ev->via_code = e->ob.via.code;
	}
}

static unsigned obs_text_at(struct kgenome_emu *e, uint64_t va, char out[OBS_TEXT_CAP], uint32_t *flags)
{
	unsigned wide, n;

	if (va < KGENOME_EMU_PAGE || va > UINT64_MAX - 2u * OBS_TEXT_CAP)
		return 0;
	for (wide = 0; wide < 2u; wide++) {
		const struct kgenome_emu_page *pg = NULL;
		uint64_t base = 0;
		int written = 0, end = 0;

		for (n = 0; n < OBS_TEXT_CAP - 1u; n++) {
			const uint64_t at = va + (uint64_t)n * (wide + 1u);
			const int c = obs_byte(e, at, &pg, &base, &written);
			const int hi = wide ? obs_byte(e, at + 1u, &pg, &base, &written) : 0;

			if (c < 0 || hi != 0)
				break;
			if (!c) {
				end = 1;
				break;
			}
			if ((c < 32 && c != '\t' && c != '\n' && c != '\r') || c > 126)
				break;
			out[n] = (char)c;
		}
		if (!end && n == OBS_TEXT_CAP - 1u) {   /* full: a string of exactly the bound ends right here (not cut) */
			const uint64_t at = va + (uint64_t)n * (wide + 1u);

			end = obs_byte(e, at, &pg, &base, &written) == 0 && (!wide || obs_byte(e, at + 1u, &pg, &base, &written) == 0);
		}
		if (n >= OBS_TEXT_MIN && (end || n == OBS_TEXT_CAP - 1u)) {
			out[n] = 0;
			*flags = (written ? KGENOME_EMU_OBS_C_WRITTEN : 0u) | (wide ? KGENOME_EMU_OBS_C_WIDE : 0u) |
				 (!end ? KGENOME_EMU_OBS_C_CUT : 0u);
			return n;
		}
	}
	return 0;
}

/*
 * WHICH ARGUMENTS ARE THE CALL'S (arg_known, emu_obs.h). A modelled import or API has its count: all of them. A Linux system
 * call's count is not known here (the syscall tables carry names only), and the registers past it hold whatever they held, so
 * only the positions nucleo's shape of the call gives a role are known (read: the descriptor 0 and the buffer 1); a report
 * writes the rest as "..." (owner, 2026-12-15: write what is known, in its place). Next: the arity per syscall in the
 * generated syscall table, which would make every position known.
 */
static uint8_t obs_arg_known(const struct kgenome_emu_obs_ev *ev)
{
	uint8_t m = 0;
	unsigned k, o;

	if (ev->arg_count_known)
		return (uint8_t)((1u << ev->n_arg) - 1u);
	for (k = 0; k < ev->n_arg && k < KGENOME_EMU_OBS_ARGS; k++)
		if (kgenome_nucleo_call_role(ev->cap, ev->row, k))
			m = (uint8_t)(m | 1u << k);
	if (ev->row) {
		for (k = 0; k < 2u; k++)
			if ((o = kgenome_nucleo_row_out(ev->row, k)) < ev->n_arg)
				m = (uint8_t)(m | 1u << o);
		if ((o = kgenome_nucleo_row_release(ev->row)) < ev->n_arg)
			m = (uint8_t)(m | 1u << o);
		if ((o = kgenome_nucleo_entry_arg(ev->row, NULL)) < ev->n_arg)
			m = (uint8_t)(m | 1u << o);
	}
	return m;
}

/* The first argument register that reads as a string, said with the call (KGENOME_EMU_OBS_C_*, emu_obs.h): ENTER's guess,
 * which LEAVE keeps only at a known argument whose bytes the call did not write (obs_call_out; before it, a stale register
 * gave fork, setsid and close a prctl's name on Mirai 7f06c47b). Never nucleo's BUFFER: that is the memory the call fills
 * (read, recv), and what it holds before the call is whatever was there. */
static void obs_call_text(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char txt[OBS_TEXT_CAP])
{
	unsigned k;

	for (k = 0; k < ev->n_arg && k < KGENOME_EMU_OBS_ARGS; k++)
		if (kgenome_nucleo_call_role(ev->cap, ev->row, k) != KGENOME_DIAG_ROLE_BUFFER &&
		    obs_text_at(e, ev->arg[k], txt, &ev->flags)) {
			ev->text = txt;
			ev->code = k;
			return;
		}
}

/* `n` bytes of guest memory at `va` as they are now, without a fault or an event; 0 when any of them is unmapped. */
static int obs_bytes(struct kgenome_emu *e, uint64_t va, uint8_t *out, unsigned n)
{
	const struct kgenome_emu_page *pg = NULL;
	uint64_t base = 0;
	int written = 0;
	unsigned i;

	if (va < KGENOME_EMU_PAGE || va > UINT64_MAX - n)
		return 0;
	for (i = 0; i < n; i++) {
		const int c = obs_byte(e, va + i, &pg, &base, &written);

		if (c < 0)
			return 0;
		out[i] = (uint8_t)c;
	}
	return 1;
}

/*
 * THE PEER A SOCKET CALL WAS GIVEN, as data on the record (net_*), so that "connect to 192.0.2.7:4444" is read off the
 * call and not left as a pointer. Which argument holds the address is the call's contract and the same in every ABI the
 * interpreter answers: connect and bind take it second, sendto fifth; i386's socketcall takes the same arguments in an
 * array its second argument points at. The family field is the first two bytes (little-endian on x86): AF_INET is 2
 * everywhere, AF_INET6 is 23 on Windows and 10 on Linux; the port is big-endian at +2; the address is at +4 (IPv4) or
 * +8 (IPv6). Limit: AF_UNIX (a path), a Windows sendto through WSASendTo, and a libc connect called through an import
 * of an ELF (the interpreter runs static ELF code; its connect is the system call, which is read here) are not read.
 */
/*
 * THE NAME A DNS QUERY ASKS FOR, from the packet a sendto carries to port 53 (RFC 1035: a 12-byte header with one question
 * or more, then the first question's name as length-prefixed labels ending in a zero). A static Linux program resolves
 * this way itself - its libc reads /etc/resolv.conf, finds no server and asks 127.0.0.1:53 (measured: msfvenom's
 * reverse_http on a static libcurl, musl) - so the name is in no argument and only here. The packet is read as it is at
 * the call; a label of 64 or more (a compression pointer, which a query does not use) or a character outside 0x21-0x7e
 * is no name. Limit: a query sent with send() after a connect() is not read (the destination is the connect's, which
 * this record does not carry), nor one sent by sendmsg or sendmmsg (glibc's resolver), nor a DNS-over-TCP length prefix.
 */
static void obs_dns_query(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, uint64_t buf, uint64_t len,
			  char txt[OBS_TEXT_CAP])
{
	uint8_t h[12], l = 0;
	unsigned n = 0, k;
	uint64_t at = buf + 12u;

	if (len < 17u || !obs_bytes(e, buf, h, sizeof h) || !(h[4] | h[5]) || (h[2] & 0x80u))
		return;                         /* shorter than a header and a one-byte name, no question, or a response */
	while (at < buf + len && obs_bytes(e, at, &l, 1) && l) {
		uint8_t c[63];

		if (l > 63u || at + 1u + l > buf + len || !obs_bytes(e, at + 1u, c, l))
			return;
		for (k = 0; k < l; k++) {
			if (c[k] < 0x21u || c[k] > 0x7eu)
				return;
			if (n + 1u < OBS_TEXT_CAP)
				txt[n++] = (char)c[k];
		}
		if (n + 1u < OBS_TEXT_CAP)
			txt[n++] = '.';
		at += 1u + l;
	}
	if (l || n < 2u)
		return;                         /* the name did not end inside the packet, or was the root */
	if (txt[n - 1u] == '.')
		n--;                            /* the last dot; a name longer than the buffer is kept to its start */
	txt[n] = '\0';
	ev->text = txt;
	ev->code = 1;
	ev->flags = KGENOME_EMU_OBS_C_DNS_QUERY;
}

static void obs_call_net(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char txt[OBS_TEXT_CAP])
{
	const int lin = ev->abi == KGENOME_EMU_OBS_ABI_LINUX;
	const int callee = (ev->flags & KGENOME_EMU_OBS_C_CALLEE) != 0;   /* `text` holds the import's name: nothing else goes there */
	const int sendto = !strcmp(ev->name ? ev->name : callee ? ev->text : "", "sendto");
	unsigned slot;
	uint64_t sa;
	uint8_t b[24];
	uint16_t fam;

	if (ev->cap == KGENOME_NUCLEO_NET_CONNECT || ev->cap == KGENOME_NUCLEO_NET_BIND)
		slot = 1;
	else if (ev->cap == KGENOME_NUCLEO_NET_WRITE && (sendto || (lin && ev->bits == 32 && ev->id == 102u && ev->arg[0] == 11u)))
		slot = 4;
	else
		return;
	if (lin && ev->bits == 32 && ev->id == 102u) {
		uint8_t w[4];

		if (!obs_bytes(e, ev->arg[1] + 4u * slot, w, 4))
			return;
		sa = (uint64_t)w[0] | (uint64_t)w[1] << 8 | (uint64_t)w[2] << 16 | (uint64_t)w[3] << 24;
	} else if (slot < ev->n_arg) {
		sa = ev->arg[slot];
	} else {
		return;
	}
	if (!obs_bytes(e, sa, b, 8))
		return;
	fam = (uint16_t)(b[0] | b[1] << 8);
	if (fam == 2u) {
		const char *nm = kgenome_emu_win_dns_name(e, b + 4);

		ev->net_family = KGENOME_EMU_OBS_NET_IPV4;
		memcpy(ev->net_addr, b + 4, 4);
		if (nm && !callee) {            /* the address is the resolver's answer: the name is what the program asked for */
			ev->text = nm;
			ev->code = slot;
			ev->flags = KGENOME_EMU_OBS_C_RESOLVED;
		}
	} else if (fam == (lin || ev->abi == KGENOME_EMU_OBS_ABI_LIBC ? 10u : 23u) && obs_bytes(e, sa, b, 24)) {
		ev->net_family = KGENOME_EMU_OBS_NET_IPV6;
		memcpy(ev->net_addr, b + 8, 16);
	} else {
		return;
	}
	ev->net_port = (uint16_t)(b[2] << 8 | b[3]);
	if (!(lin && ev->bits == 32 && ev->id == 102u)) {    /* the address is the argument itself: the peer is written in its place */
		ev->net_arg = (uint8_t)(slot + 1u);
		ev->arg_known = (uint8_t)(ev->arg_known | 1u << slot);
	}
	if (slot == 4u && ev->net_port == 53u && !callee) {
		uint64_t buf = ev->arg[1], len = ev->arg[2];

		if (lin && ev->bits == 32 && ev->id == 102u) {
			uint32_t w[3];

			if (!obs_bytes(e, ev->arg[1], (uint8_t *)w, sizeof w))
				return;
			buf = w[1];
			len = w[2];
		}
		obs_dns_query(e, ev, buf, len > 512u ? 512u : len, txt);
	}
}

/* ENTER of the system call about to be answered: what it is, its arguments, nucleo's word for it, a string it was given
 * (`txt`: the caller's, so the LEAVE that reuses the record still points at it). */
static void obs_call_enter(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char txt[OBS_TEXT_CAP])
{
	unsigned wid = 0, k, argc;

	memset(ev, 0, sizeof *ev);
	ev->kind = KGENOME_EMU_OBS_CALL;
	ev->phase = KGENOME_EMU_OBS_ENTER;
	ev->call_id = ++e->ob.call;
	ev->bits = e->bits;
	if (kgenome_emu_lin_id(e, &wid)) {
		/* a dynamic ELF's import (emu_lin_libc.c): System V arguments, the count a model knows */
		argc = kgenome_emu_lin_argc(e, wid);
		ev->abi = KGENOME_EMU_OBS_ABI_LIBC;
		ev->id = wid;
		ev->name = kgenome_emu_lin_name(e, wid);
		ev->model = kgenome_emu_lin_modelled(e, wid) ? KGENOME_EMU_OBS_MODELLED : KGENOME_EMU_OBS_UNMODELLED;
		ev->arg_count_known = argc != KGENOME_EMU_LIN_ARGC_UNKNOWN;
		ev->n_arg = (uint8_t)(argc == KGENOME_EMU_LIN_ARGC_UNKNOWN ? KGENOME_EMU_OBS_ARGS
				      : argc < KGENOME_EMU_OBS_ARGS ? argc : KGENOME_EMU_OBS_ARGS);
		for (k = 0; k < ev->n_arg; k++)
			ev->arg[k] = kgenome_emu_lin_arg(e, k);
		ev->pc = e->last_call_at;
		ev->target = e->rip;
		if (!ev->name) {        /* the import's spelling is this machine's: carried as text, which the record copies */
			snprintf(txt, OBS_TEXT_CAP, "%s", kgenome_emu_lin_import(e, wid) ? kgenome_emu_lin_import(e, wid) : "?");
			ev->text = txt;
			ev->flags |= KGENOME_EMU_OBS_C_CALLEE;
		}
		{
			const char *nm = ev->name ? ev->name : txt;

			ev->cap = kgenome_nucleo_cap_of_call(KGENOME_NUCLEO_T_ELF, nm, ev->arg, &ev->cap_flags);
			ev->row = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_ELF, nm);
		}
	} else if (kgenome_emu_obs_win_id(e, &wid)) {
		if (wid < KGENOME_EMU_WIN_API_COUNT) {
			ev->abi = KGENOME_EMU_OBS_ABI_WINAPI;
			ev->id = wid;
			ev->name = kgenome_emu_win_api_name(wid);
			ev->module = kgenome_emu_win_mod_name(kgenome_emu_win_api_mod(wid));
			argc = kgenome_emu_win_api_argc(wid);
			ev->model = KGENOME_EMU_OBS_MODELLED;
		} else {
			unsigned mod = 0;
			const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(wid - KGENOME_EMU_WIN_API_COUNT, &mod);

			ev->abi = KGENOME_EMU_OBS_ABI_WINEXPORT;
			ev->id = wid - KGENOME_EMU_WIN_API_COUNT;
			ev->name = w ? w->name : NULL;
			ev->module = w ? kgenome_emu_win_mod_name(mod) : NULL;
			argc = w ? w->argc : KGENOME_EMU_WIN_ARGC_UNKNOWN;
			ev->model = KGENOME_EMU_OBS_STUB;       /* until LEAVE says a fixed answer wrote its out-parameters */
		}
		ev->arg_count_known = argc != KGENOME_EMU_WIN_ARGC_UNKNOWN && argc <= KGENOME_EMU_OBS_ARGS;
		ev->n_arg = (uint8_t)(argc == KGENOME_EMU_WIN_ARGC_UNKNOWN ? 4u
				      : argc < KGENOME_EMU_OBS_ARGS ? argc : KGENOME_EMU_OBS_ARGS);
		for (k = 0; k < ev->n_arg; k++)
			ev->arg[k] = kgenome_emu_win_arg(e, k);
		ev->pc = e->last_call_at;
		ev->target = e->rip;
		if (ev->name) {
			ev->cap = kgenome_nucleo_cap_of_call(KGENOME_NUCLEO_T_PE, ev->name, ev->arg, &ev->cap_flags);
			ev->row = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_PE, ev->name);
		}
	} else {
		ev->abi = KGENOME_EMU_OBS_ABI_LINUX;
		ev->id = (uint32_t)e->gpr[kgenome_emu_sysabi_of(e)->nr];
		ev->name = kgenome_nucleo_sys_name_all(e->bits == 64 ? 64u : 32u, ev->id);
		ev->n_arg = KGENOME_EMU_OBS_ARGS;
		/* The six argument registers as they were: the syscall tables give a number its name, not its arity, so how many of
		 * them are arguments is not known here (open(2) takes 3; the rest are whatever the registers held). */
		ev->arg_count_known = 0;
		for (k = 0; k < KGENOME_EMU_OBS_ARGS; k++)
			ev->arg[k] = kgenome_emu_sys_reg(e, k);
		ev->pc = e->rip;
		ev->model = KGENOME_EMU_OBS_MODELLED;   /* until LEAVE says it was refused */
		ev->cap = kgenome_nucleo_cap_of_syscall(e->bits == 64 ? 64u : 32u, ev->id, ev->arg, &ev->cap_flags);
	}
	ev->arg_known = obs_arg_known(ev);
	if (!(ev->flags & KGENOME_EMU_OBS_C_CALLEE))
		obs_call_text(e, ev, txt);
	obs_call_net(e, ev, txt);
	ev->outcome = KGENOME_EMU_OBS_UNKNOWN;
	obs_emit(e, ev);
}

/* What the guest was told, by the call's contract. */
static uint32_t obs_outcome(const struct kgenome_emu_obs_ev *ev)
{
	const uint64_t r = ev->bits == 64 ? ev->ret : (uint64_t)(uint32_t)ev->ret;

	if (ev->stopped)
		return KGENOME_EMU_OBS_NO_RETURN;
	if (ev->model == KGENOME_EMU_OBS_STUB)
		return KGENOME_EMU_OBS_UNKNOWN;         /* a constant nobody computed confirms nothing */
	if (ev->abi == KGENOME_EMU_OBS_ABI_LINUX)
		return (ev->bits == 64 ? r >= (uint64_t)-4095 : r >= 0xfffff001u) ? KGENOME_EMU_OBS_FAILED
										   : KGENOME_EMU_OBS_SUCCESS;
	if (ev->abi == KGENOME_EMU_OBS_ABI_NT_DIRECT)
		return (uint32_t)r ? KGENOME_EMU_OBS_FAILED : KGENOME_EMU_OBS_SUCCESS;
	if (!ev->row)
		return KGENOME_EMU_OBS_UNKNOWN;
	switch (kgenome_nucleo_row_res(ev->row)) {
	case KGENOME_NUCLEO_RES_STATUS:
		return (uint32_t)r ? KGENOME_EMU_OBS_SUCCESS : KGENOME_EMU_OBS_FAILED;
	case KGENOME_NUCLEO_RES_STATUS0:
		return (uint32_t)r ? KGENOME_EMU_OBS_FAILED : KGENOME_EMU_OBS_SUCCESS;
	case KGENOME_NUCLEO_RES_HANDLE:
		return r && r != (ev->bits == 64 ? ~(uint64_t)0 : 0xffffffffu) ? KGENOME_EMU_OBS_SUCCESS
										 : KGENOME_EMU_OBS_FAILED;
	case KGENOME_NUCLEO_RES_POINTER:
	case KGENOME_NUCLEO_RES_CODEPTR:
		return r ? KGENOME_EMU_OBS_SUCCESS : KGENOME_EMU_OBS_FAILED;
	case KGENOME_NUCLEO_RES_NORET:
		return KGENOME_EMU_OBS_NO_RETURN;
	default:
		return KGENOME_EMU_OBS_UNKNOWN;
	}
}

/*
 * THE ARGUMENTS AFTER THE CALL, from what the call's answer TOUCHED (`a`: the span of every byte it read and of every byte it
 * wrote, kgenome_emu_obs_call_read/_wrote). A register whose value is an address the answer read or wrote is one of the call's
 * arguments: it joins arg_known (open's path: nucleo's shape of open names none). The string ENTER saw is kept only at such a
 * known position, and only as input when the answer did not write those bytes (owner, 2026-12-15: read(...) = 0x400
 * slot[1]="vertical-tab" was the old contents of the buffer the call was about to fill; a stale register that still points at
 * an earlier string is no argument either). Bytes the answer wrote at a known argument are said as what the call put there
 * (C_OUT: read's buffer, readlink's), or not at all when they are no string. Limit: each span is one range over all the
 * call's reads (or writes), so an untouched string between two touched ones is taken as touched.
 */
struct obs_after {
	char *txt;                              /* [OBS_TEXT_CAP], the ENTER's text buffer */
	uint64_t rlo, rhi, wlo, whi;            /* what the answer read and wrote; lo >= hi: nothing */
	uint32_t used;                          /* 1 + the highest argument the answer read (kgenome_emu_sys_arg), 0 none */
};

static int obs_in(uint64_t lo, uint64_t hi, uint64_t va, uint64_t n)
{
	return lo < hi && va < hi && (va + n < va || lo < va + n);
}

static void obs_call_out(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, const struct obs_after *a)
{
	const unsigned na = ev->n_arg < KGENOME_EMU_OBS_ARGS ? ev->n_arg : KGENOME_EMU_OBS_ARGS;
	char now[OBS_TEXT_CAP];
	uint32_t f = 0;
	unsigned n, k;

	if (!ev->arg_count_known) {
		for (k = 0; k < na; k++) {
			if (k < a->used)                /* the answer took argument used-1: it and every one before it are the call's */
				ev->arg_known = (uint8_t)(ev->arg_known | 1u << k);
			else if (ev->arg[k] >= KGENOME_EMU_PAGE &&
				 (obs_in(a->rlo, a->rhi, ev->arg[k], 1) || obs_in(a->wlo, a->whi, ev->arg[k], 1)))
				ev->arg_known = (uint8_t)(ev->arg_known | 1u << k);
		}
	}
	if (ev->text == a->txt && !(ev->flags & (KGENOME_EMU_OBS_C_RESOLVED | KGENOME_EMU_OBS_C_DNS_QUERY | KGENOME_EMU_OBS_C_CALLEE))) {
		const uint64_t len = ((uint64_t)strlen(a->txt) + 1u) << ((ev->flags & KGENOME_EMU_OBS_C_WIDE) ? 1 : 0);

		if (!(ev->arg_known >> ev->code & 1u)) {
			ev->text = NULL;                /* a register past the arguments, pointing at an earlier string */
			ev->code = 0;
			ev->flags &= ~(KGENOME_EMU_OBS_C_WRITTEN | KGENOME_EMU_OBS_C_WIDE | KGENOME_EMU_OBS_C_CUT);
		} else if (!obs_in(a->wlo, a->whi, ev->arg[ev->code], len)) {
			return;                         /* the call's input */
		} else {
			ev->text = NULL;                /* the call wrote it: said below as its output */
			ev->code = 0;
			ev->flags &= ~(KGENOME_EMU_OBS_C_WRITTEN | KGENOME_EMU_OBS_C_WIDE | KGENOME_EMU_OBS_C_CUT);
		}
	}
	if (ev->text)
		return;
	for (k = 0; k < na; k++)
		if ((ev->arg_known >> k & 1u) && obs_in(a->wlo, a->whi, ev->arg[k], 1) && (n = obs_text_at(e, ev->arg[k], now, &f))) {
			memcpy(a->txt, now, (size_t)n + 1u);
			ev->text = a->txt;
			ev->code = k;
			ev->flags |= (f & (KGENOME_EMU_OBS_C_WIDE | KGENOME_EMU_OBS_C_CUT)) | KGENOME_EMU_OBS_C_OUT;
			return;
		}
}

/*
 * WHAT A CALL PRINTED, BUILT OR WROTE (data_*, emu_obs.h; owner 2026-12-16: printf and puts said only a length). A libc model
 * hands its output over while it answers (kgenome_emu_obs_said: the printf family's expansion is made once, by the model, and
 * kept as it is made - not formatted a second time here); a write-type call's buffer is read here at LEAVE, its length
 * argument's bytes as they are after the call. The buffer grows on demand, charged to the machine (kgenome_emu_acct), up to
 * KGENOME_EMU_OBS_DATA_MAX; past that, or when a growth is refused, the bytes are counted (said_total) and not kept.
 */
void kgenome_emu_obs_said(struct kgenome_emu *e, uint32_t kind, const void *p, uint64_t n)
{
	struct kgenome_emu_obs_run *o = &e->ob;
	uint64_t keep;

	if (!o->o.fn || !o->active || !n)
		return;
	o->said_kind = kind;
	o->said_total += n;
	keep = o->said_n < KGENOME_EMU_OBS_DATA_MAX ? KGENOME_EMU_OBS_DATA_MAX - o->said_n : 0u;
	keep = n < keep ? n : keep;
	if (o->said_n + keep > o->said_cap) {
		uint64_t nc = o->said_cap ? o->said_cap : 256u;
		uint8_t *nb;

		while (nc < o->said_n + keep)
			nc *= 2u;
		if (nc > KGENOME_EMU_OBS_DATA_MAX)
			nc = KGENOME_EMU_OBS_DATA_MAX;
		if (!kgenome_emu_acct(e, nc - o->said_cap) || !(nb = realloc(o->said, (size_t)nc)))
			return;                 /* refused: counted in said_total, not kept */
		o->said = nb;
		o->said_cap = nc;
	}
	memcpy(o->said + o->said_n, p, (size_t)keep);
	o->said_n += keep;
}

void kgenome_emu_obs_said_free(struct kgenome_emu *e)
{
	free(e->ob.said);
	e->ob.said = NULL;
	e->ob.said_cap = e->ob.said_n = e->ob.said_total = 0;
}

/* A call that hands bytes on (by name: the record's own for a libc import or a system call), of the length argument 2, as they
 * are now: a write's buffer (argument 1); a copy's (memcpy, memmove and their _chk forms) DESTINATION (argument 0), which after
 * the call holds exactly what was copied, even where memmove's source overlapped it and was overwritten. A report shows both
 * in the source argument's place. i386's socketcall send is not read (its arguments are an array). */
static void obs_call_written(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	static const struct { const char *name; unsigned from; } wr[] = {
		{ "write", 1 }, { "pwrite64", 1 }, { "send", 1 }, { "sendto", 1 },
		{ "memcpy", 0 }, { "memmove", 0 }, { "__memcpy_chk", 0 }, { "__memmove_chk", 0 },
	};
	const char *nm = ev->name ? ev->name : (ev->flags & KGENOME_EMU_OBS_C_CALLEE) ? ev->text : NULL;
	uint8_t b[256];
	uint64_t at, len, from;
	unsigned k;

	if (!nm || ev->n_arg < 3u || (ev->abi != KGENOME_EMU_OBS_ABI_LINUX && ev->abi != KGENOME_EMU_OBS_ABI_LIBC))
		return;
	for (k = 0; k < sizeof wr / sizeof wr[0] && strcmp(nm, wr[k].name); k++)
		;
	if (k == sizeof wr / sizeof wr[0])
		return;
	from = ev->arg[wr[k].from];
	len = ev->bits == 32 ? (uint32_t)ev->arg[2] : ev->arg[2];
	for (at = 0; at < len; at += k) {
		k = len - at < sizeof b ? (unsigned)(len - at) : (unsigned)sizeof b;
		if (at >= KGENOME_EMU_OBS_DATA_MAX) {
			e->ob.said_total += len - at;       /* past the bound: counted, not read */
			break;
		}
		if (!obs_bytes(e, from + at, b, k))
			break;                      /* unmapped from here: what was read is what there is */
		kgenome_emu_obs_said(e, KGENOME_EMU_OBS_D_WRITTEN, b, k);
	}
}

/* LEAVE of the call ENTER opened: the answer, the stop it caused, and the model as the dispatch found it (`unmodelled`
 * moved: a listed name with no model; `refused` moved: a Linux number nothing answers). */
static void obs_call_leave(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, const struct obs_after *a, uint64_t ret, int stop,
			   int unmodelled, int refused)
{
	ev->phase = KGENOME_EMU_OBS_LEAVE;
	ev->ret = ret;
	ev->stopped = stop != 0;                        /* `stop` is the dispatch's stop + 1 */
	ev->stop = stop ? (uint32_t)(stop - 1) : 0u;
	if (ev->abi == KGENOME_EMU_OBS_ABI_WINEXPORT)
		ev->model = unmodelled ? KGENOME_EMU_OBS_STUB : KGENOME_EMU_OBS_PARTIAL;
	else if ((ev->abi == KGENOME_EMU_OBS_ABI_LINUX && refused) || (ev->abi == KGENOME_EMU_OBS_ABI_LIBC && unmodelled))
		ev->model = KGENOME_EMU_OBS_UNMODELLED;         /* a libc model whose system call has no answer here says so */
	ev->outcome = obs_outcome(ev);
	obs_call_out(e, ev, a);
	{
		const struct kgenome_emu_obs_ev *keep = e->ob.active;

		e->ob.active = ev;              /* the said buffer is this call's while its buffer is read */
		if (!e->ob.said_kind)
			obs_call_written(e, ev);
		e->ob.active = keep;
	}
	if (e->ob.said_kind) {
		ev->data_kind = e->ob.said_kind;
		ev->data = e->ob.said;
		ev->data_len = e->ob.said_n;
		ev->data_total = e->ob.said_total;
	}
	obs_emit(e, ev);
	e->ob.said_kind = 0;
	e->ob.said_n = e->ob.said_total = 0;
}

uint64_t kgenome_emu_obs_syscall(struct kgenome_emu *e, int *stop_out, uint64_t (*answer)(struct kgenome_emu *, int *))
{
	struct kgenome_emu_obs_ev ev;
	char txt[OBS_TEXT_CAP];
	const uint32_t um0 = e->unmodelled, rf0 = e->sys_refused;
	uint64_t ret;

	const struct kgenome_emu_obs_ev *outer = e->ob.active;
	/* an outer call's spans: what this one touches, the outer's answer touched too */
	const uint64_t r0 = e->ob.cr_lo, r1 = e->ob.cr_hi, w0 = e->ob.cw_lo, w1 = e->ob.cw_hi;
	const uint32_t u0 = e->ob.sys_used;
	struct obs_after a;

	obs_call_enter(e, &ev, txt);
	e->ob.said_kind = 0;                    /* the said buffer is this call's from here */
	e->ob.said_n = e->ob.said_total = 0;
	e->ob.active = &ev;
	e->ob.cr_lo = e->ob.cr_hi = e->ob.cw_lo = e->ob.cw_hi = 0;
	e->ob.sys_used = 0;
	ret = answer(e, stop_out);
	store_flush(e);  /* attribute pending writes to the call that produced them */
	e->ob.active = outer;
	a.txt = txt;
	a.rlo = e->ob.cr_lo;
	a.rhi = e->ob.cr_hi;
	a.wlo = e->ob.cw_lo;
	a.whi = e->ob.cw_hi;
	a.used = ev.abi == KGENOME_EMU_OBS_ABI_LINUX ? e->ob.sys_used : 0u;   /* a stub's own registers are not the import's arguments */
	e->ob.sys_used = u0;
	e->ob.cr_lo = r0;
	e->ob.cr_hi = r1;
	e->ob.cw_lo = w0;
	e->ob.cw_hi = w1;
	if (outer) {
		if (a.rlo < a.rhi)
			kgenome_emu_obs_call_read(e, a.rlo, a.rhi - a.rlo);
		if (a.wlo < a.whi)
			kgenome_emu_obs_call_wrote(e, a.wlo, a.whi - a.wlo);
	}
	obs_call_leave(e, &ev, &a, ret, *stop_out, e->unmodelled != um0, e->sys_refused != rf0);
	return ret;
}

/* A Windows guest's own syscall instruction, refused with `ret` (emu_ops.c): one ENTER and its LEAVE. */
void kgenome_emu_obs_nt_direct(struct kgenome_emu *e, uint32_t nr, uint64_t ret)
{
	struct kgenome_emu_obs_ev ev;

	memset(&ev, 0, sizeof ev);
	ev.kind = KGENOME_EMU_OBS_CALL;
	ev.phase = KGENOME_EMU_OBS_ENTER;
	ev.call_id = ++e->ob.call;
	ev.bits = e->bits;
	ev.abi = KGENOME_EMU_OBS_ABI_NT_DIRECT;
	ev.id = nr;
	ev.pc = e->rip;
	ev.model = KGENOME_EMU_OBS_UNMODELLED;
	ev.outcome = KGENOME_EMU_OBS_UNKNOWN;
	obs_emit(e, &ev);
	ev.phase = KGENOME_EMU_OBS_LEAVE;
	ev.ret = ret;
	ev.outcome = obs_outcome(&ev);
	obs_emit(e, &ev);
}

/* A forced run's event (emu_events.h), observed before its callback answers. */
void kgenome_emu_obs_event(struct kgenome_emu *e, const struct kgenome_emu_event_info *in)
{
	struct kgenome_emu_obs_ev ev;

	memset(&ev, 0, sizeof ev);
	switch (in->kind) {
	case KGENOME_EMU_EV_HANDOFF:
		ev.kind = KGENOME_EMU_OBS_EXEC;
		ev.subkind = KGENOME_EMU_OBS_EXEC_HANDOFF;
		break;
	case KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION:
		ev.kind = KGENOME_EMU_OBS_EXEC;
		ev.subkind = KGENOME_EMU_OBS_EXEC_LAYER;
		break;
	case KGENOME_EMU_EV_EXPORT_CALL:
		ev.kind = KGENOME_EMU_OBS_IO;
		ev.subkind = KGENOME_EMU_OBS_IO_EXPORT;
		break;
	case KGENOME_EMU_EV_RUN_END:
		ev.kind = KGENOME_EMU_OBS_RUN_END;
		break;
	default:
		return;
	}
	ev.bits = e->bits;
	ev.pc = in->at;
	if (ev.kind == KGENOME_EMU_OBS_EXEC) {
		obs_where(e, in->at, &ev);
		if (in->at == e->rip)
			obs_exec_via(e, &ev);
	}
	ev.src = in->src;
	ev.from_label = in->from_label;
	ev.to_label = in->to_label;
	ev.from_written = in->from_written;
	ev.buf = in->buf;
	ev.len = in->len;
	ev.stop = in->stop;
	ev.stopped = in->kind == KGENOME_EMU_EV_RUN_END;
	obs_emit(e, &ev);
}
