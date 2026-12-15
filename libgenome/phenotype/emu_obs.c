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
#include <celllysis/nucleo.h>
#include <genotype/x86/x86.h>

void kgenome_emu_set_observer(struct kgenome_emu *e, const struct kgenome_emu_observer *o)
{
	if (!e)
		return;
	memset(&e->ob, 0, sizeof e->ob);
	kgenome_emu_obs_remap(e);
	if (o && o->size == sizeof *o && o->fn)
		e->ob.o = *o;
}

int kgenome_emu_obs_supported(uint32_t kind)
{
	return kind >= KGENOME_EMU_OBS_CALL && kind < KGENOME_EMU_OBS_KINDS;
}

static void obs_send(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	ev->size = (uint32_t)sizeof *ev;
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

#define OBS_VIA_CAP 48u
static void obs_exec_via(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char via[OBS_VIA_CAP]);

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
	ev.src = e->ob.wr_src;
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
void kgenome_emu_obs_store(struct kgenome_emu *e, uint64_t va, unsigned n, const uint64_t *copy_src)
{
	const uint64_t pc = obs_pc(e);
	const uint32_t flags = copy_src ? KGENOME_EMU_OBS_M_COPY_SRC : 0u;
	uint64_t src = copy_src ? *copy_src : 0;

	/* The write has already succeeded. Sample existing pages now, since a
	 * protection change can precede the flush. Merge only like permissions
	 * and, for a copy, contiguous input as well as contiguous output. */
	while (n && e->ob.wr_left) {
		const unsigned room = KGENOME_EMU_PAGE - (unsigned)(va & (KGENOME_EMU_PAGE - 1u));
		const unsigned part = n < room ? n : room;
		const struct kgenome_emu_page *page = kgenome_emu_page_lookup(e, va);
		const uint32_t prot = page ? page->prot : 0;

		if (e->ob.wr_len && pc == e->ob.wr_pc && prot == e->ob.wr_prot && flags == e->ob.wr_flags &&
		    va >= e->ob.wr_va && va - e->ob.wr_va == e->ob.wr_len && part <= UINT64_MAX - e->ob.wr_len &&
		    (!copy_src || (src >= e->ob.wr_src && src - e->ob.wr_src == e->ob.wr_len))) {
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
			e->ob.wr_src = copy_src ? src : 0;
		}
		va += part;
		src += part;
		n -= part;
	}
}

static void obs_emit(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev)
{
	store_flush(e);
	obs_send(e, ev);
}

void kgenome_emu_obs_copy(struct kgenome_emu *e, uint64_t src, uint64_t dst, uint64_t n)
{
	struct kgenome_emu_obs_ev ev;

	obs_init(e, &ev, KGENOME_EMU_OBS_MEMORY, KGENOME_EMU_OBS_MEM_COPY, obs_pc(e));
	ev.buf = src;
	ev.va = dst;
	ev.len = ev.span = n;
	obs_emit(e, &ev);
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
	char via[OBS_VIA_CAP];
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
		obs_exec_via(e, &ev, via);
	e->ob.x_known = 1;
	e->ob.x_class = where;
	e->ob.x_region = ev.region;
	obs_emit(e, &ev);
}

void kgenome_emu_obs_rewritten(struct kgenome_emu *e, uint64_t writer)
{
	struct kgenome_emu_obs_ev ev;
	char via[OBS_VIA_CAP];

	obs_init(e, &ev, KGENOME_EMU_OBS_EXEC, KGENOME_EMU_OBS_EXEC_REWRITTEN, e->rip);
	obs_where(e, e->rip, &ev);
	obs_exec_via(e, &ev, via);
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
 * never makes one. At least OBS_TEXT_MIN printable characters, then a NUL, or cut at the buffer (all printable); UTF-16LE when
 * every high byte is zero. A pointer to anything else (a structure, a buffer still empty) reads as no string. */
#define OBS_TEXT_CAP 64u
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
 * this one was (obs_branch_src), decoded from guest memory as it is now and written as the disassembler spells it, runs
 * of blanks folded to one. Nothing when the instruction before fell through, or its bytes are not all mapped. Paid only
 * on an EXEC record (a region change, a handover), never per branch: the run records the branch's address and nothing more.
 */
static void obs_exec_via(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char via[OBS_VIA_CAP])
{
	const uint64_t at = obs_branch_src(e);
	const struct kgenome_emu_page *pg = NULL;
	struct kgenome_x86_insn in;
	char t[KGENOME_X86_TEXT];
	uint8_t b[15];
	uint64_t base = 0;
	unsigned n, i, k = 0;
	int written = 0;

	if (!at || (e->bits != 32 && e->bits != 64))
		return;
	for (n = 0; n < sizeof b && at + n >= at; n++) {
		const int c = obs_byte(e, at + n, &pg, &base, &written);

		if (c < 0)
			break;
		b[n] = (uint8_t)c;
	}
	if (!n || kgenome_x86_decode(&in, b, n, (int)e->bits) != KGENOME_OK || !kgenome_x86_format(&in, at, t, sizeof t))
		return;
	kgenome_x86_shorten(t);
	for (i = 0; t[i] && k + 1u < OBS_VIA_CAP; i++)
		if (t[i] != ' ' || (k && via[k - 1u] != ' '))
			via[k++] = t[i];
	while (k && via[k - 1u] == ' ')
		k--;
	via[k] = 0;
	if (k)
		ev->text = via;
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
			if (c < 32 || c > 126)
				break;
			out[n] = (char)c;
		}
		if (n >= OBS_TEXT_MIN && (end || n == OBS_TEXT_CAP - 1u)) {
			out[n] = 0;
			*flags = (written ? KGENOME_EMU_OBS_C_WRITTEN : 0u) | (wide ? KGENOME_EMU_OBS_C_WIDE : 0u);
			return n;
		}
	}
	return 0;
}

/* The first argument that reads as a string, said with the call (KGENOME_EMU_OBS_C_*, emu_obs.h). Limit: a Linux call's arity
 * is not known (the syscall tables carry names only, and nucleo's shapes name few PATH arguments: open has none), so a stale
 * register that still points at an earlier string is read too (measured: fork, setsid, close after a prctl on Mirai 7f06c47b).
 * Next: an arity, or the string role, per syscall name in nucleo's ELF table; then only those arguments are read. */
static void obs_call_text(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, char txt[OBS_TEXT_CAP])
{
	unsigned k;

	for (k = 0; k < ev->n_arg && k < KGENOME_EMU_OBS_ARGS; k++)
		if (obs_text_at(e, ev->arg[k], txt, &ev->flags)) {
			ev->text = txt;
			ev->code = k;
			return;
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
	if (kgenome_emu_obs_win_id(e, &wid)) {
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
			ev->arg[k] = kgenome_emu_sys_arg(e, k);
		ev->pc = e->rip;
		ev->model = KGENOME_EMU_OBS_MODELLED;   /* until LEAVE says it was refused */
		ev->cap = kgenome_nucleo_cap_of_syscall(e->bits == 64 ? 64u : 32u, ev->id, ev->arg, &ev->cap_flags);
	}
	obs_call_text(e, ev, txt);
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

/* LEAVE of the call ENTER opened: the answer, the stop it caused, and the model as the dispatch found it (`unmodelled`
 * moved: a listed name with no model; `refused` moved: a Linux number nothing answers). */
static void obs_call_leave(struct kgenome_emu *e, struct kgenome_emu_obs_ev *ev, uint64_t ret, int stop,
			   int unmodelled, int refused)
{
	ev->phase = KGENOME_EMU_OBS_LEAVE;
	ev->ret = ret;
	ev->stopped = stop != 0;                        /* `stop` is the dispatch's stop + 1 */
	ev->stop = stop ? (uint32_t)(stop - 1) : 0u;
	if (ev->abi == KGENOME_EMU_OBS_ABI_WINEXPORT)
		ev->model = unmodelled ? KGENOME_EMU_OBS_STUB : KGENOME_EMU_OBS_PARTIAL;
	else if (ev->abi == KGENOME_EMU_OBS_ABI_LINUX && refused)
		ev->model = KGENOME_EMU_OBS_UNMODELLED;
	ev->outcome = obs_outcome(ev);
	obs_emit(e, ev);
}

uint64_t kgenome_emu_obs_syscall(struct kgenome_emu *e, int *stop_out, uint64_t (*answer)(struct kgenome_emu *, int *))
{
	struct kgenome_emu_obs_ev ev;
	char txt[OBS_TEXT_CAP];
	const uint32_t um0 = e->unmodelled, rf0 = e->sys_refused;
	uint64_t ret;

	const struct kgenome_emu_obs_ev *outer = e->ob.active;

	obs_call_enter(e, &ev, txt);
	e->ob.active = &ev;
	ret = answer(e, stop_out);
	store_flush(e);  /* attribute pending writes to the call that produced them */
	e->ob.active = outer;
	obs_call_leave(e, &ev, ret, *stop_out, e->unmodelled != um0, e->sys_refused != rf0);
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
	char via[OBS_VIA_CAP];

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
			obs_exec_via(e, &ev, via);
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
