#define _GNU_SOURCE   /* kofplatform.h: the walk's large blocks are mappings (mremap, madvise) */
/*
 * diag_wrapper_walk.c - the object's walk (decoded once: call targets,
 * kernel entries), the write side of the decode trace, the walk's life, and the instructions of a run for an observer.
 * Part of the syscall-wrapper analysis; see diag_wrapper.c for what it is for and diag_wrapper_private.h for what the
 * files share.
 */
#include "diag_wrapper_private.h"
#include <kofdebug.h>
#include <kofplatform.h>        /* kof_map_anon_rw: the walk's large blocks */
#include <celllysis/cfg_private.h>      /* kgenome_cfg_isa_of: delay slots */
#include "fntab_build_private.h"        /* kgenome_fntab_blocks_own: the owner of every block */

/* ---- pass A: call targets and syscall sites -------------------------------- */

/* KNOWN DEFECT AUD-PUSH-UNCHARGED (2026-12-10, R) [sev M]: the walk's call-target and kernel-entry tables (`tgt`, `site`) grow through a plain realloc: not charged to the walk's ledger (kgenome_diag_wrapper_walk_alloc does that for its other tables) and a refusal is a 0 with no status.
 * Trigger: an object with very many direct-call targets. Effect: memory outside the ledger and the cap; a refused push makes the walk NOMEM through its callers without saying which table.
 * Reproducer: none. Fix: grow through kgenome_diag_wrapper_walk_alloc / _resize like the descent's tables, and say OVER_BUDGET or NOMEM. */
int kgenome_diag_wrapper_push_u64(uint64_t **v, uint32_t *n, uint32_t *cap, uint64_t x)
{
	if (*n == *cap) {
		uint32_t nc = kgenome_grow_cap(*cap, 256u);
		uint64_t *nv = nc ? realloc(*v, (size_t)nc * sizeof **v) : NULL;

		if (!nv)
			return 0;
		*v = nv;
		*cap = nc;
	}
	(*v)[(*n)++] = x;
	return 1;
}

/* The one kernel-entry test is kgenome_diag_kernel_entry (diag_sweep_cand.c); how an instruction is
 * put to it - `int 0x80` is the vector in the first operand - is kgenome_diag_wrapper_entry_test
 * (private header), for the walk's cell instruction and for a trace instruction alike. */
int kgenome_diag_wrapper_is_kernel_entry(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_insn *in)
{
	return kgenome_diag_wrapper_entry_test(c, in->op, in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM &&
					  in->o[0].v == 0x80, in->at);
}

/*
 * ---- THE DECODE, ONCE ------------------------------------------------------
 *
 * A decode is a pure function of the bytes at an offset: the same offset in the
 * same space gives the same instruction however it is reached. The walk decodes
 * every instruction its descent reaches (diag_wrapper_reach.c), kgenome_diag_wrapper_pass_b reads the same ones
 * again (twice, when a global is read before it is written) and `kgenome_diag_wrapper_summarise`
 * walks function bodies that the walk has already decoded - MEASURED on a 7.2 MB
 * static x86 ELF, 3.25 M + 0.39 M decodes of a ~1.6 M instruction image, and a
 * decode is ~800 Ir against ~100 for reading one back. So the first decode is
 * kept and every later read of an offset the trace holds is served from it.
 *
 * THE TRACE IS A CACHE, NOT A SECOND WALK. Nothing is read from it that decoding
 * would not have returned: a record is a struct kgenome_diag_wrapper_insn - what this file reads of
 * an instruction, and the only form of one it sees - packed, and unpacking gives
 * back that struct field for field. Checked end to end: the node dump of 1119
 * files is byte for byte the one decoding every time, and so it is with the
 * stream cut to 4 KiB, 150 KiB, 2 MiB and 8 MiB, which makes the prefix, the
 * seek-into-the-middle and the decode-after-the-end paths carry most of it. An
 * offset the trace does not hold is decoded exactly as before. The code below has
 * ONE decoder, kgenome_cell_step: the walk takes the instruction it returns and packs it
 * into the record as it stands (kgenome_diag_wrapper_trace_pack reads a struct kgenome_cell_insn;
 * nothing is converted to another form first).
 *
 * WHO READS IT. The walk itself once, as it places the records (the block records of the wrapper resolution, E12),
 * the xref sweep (kgenome_diag_code_run) and the syscall sweep (diag_sweep.c), which gets
 * it as the decode source of its own cursor (kgenome_diag_walk_hold). MEASURED over 254
 * static ELF before the sweep read it: 66.6 M decode calls, 59.9 M distinct offsets, and
 * 5.08 M of the repeats were the sweep decoding what this walk held.
 *
 * WHAT A winsn LEAVES OUT of struct kgenome_cell_insn: `target_va`, which nothing here
 * reads (it is the relative operand added to the end of the instruction, and is made
 * again where it is wanted), `wmask` above bit 15 (only the sixteen general registers
 * are tracked) and the displacement/immediate that the operand's kind makes
 * meaningless. Leaving them out is what lets it be packed; reading one would
 * not compile. `cond` is kept (it rides in the record's flags byte) because a record also
 * answers a cursor, which must get the instruction the decoder returns: an instruction
 * whose wmask has a bit above 15, or whose flags or cond do not fit a nibble, is not
 * recorded at all and the walk keeps no trace (diag_wrapper_reach.c on_insn) - none of the x86
 * decoder's outputs is such, and decode_held.c reads every offset of random code to say so.
 *
 * THE BOUND IS ON MEMORY, NOT ON WHAT IS FOUND. The record stream is limited to
 * W_TRACE_BYTES and its index (one entry per W_TRACE_EVERY records, 8 bytes, at
 * most 1/14 of the stream) comes on top. MEASURED on a 7.2 MB static ELF, 1,025,877
 * instructions pack to 22,795,487 bytes - 22.2 each against the 120 of a
 * kgenome_cell_insn - so the same 32 MiB that held 262144 instructions as cell_insns
 * holds about 1.5 M.
 * Past it the stream stops growing and the rest of the image is decoded again:
 * a trace is a prefix of its segment's walk, and the walk continues from where
 * the prefix ends, so nothing is dropped from the analysis, only from the cache.
 * Rule 4.
 */
#define W_TRACE_BYTES  (32u << 20)
#define W_TRACE_EVERY  KGENOME_DIAG_WRAPPER_TRACE_EVERY
#define W_REC_MAX      128u    /* 7 + at 4 + delta 8 + target 4 + two varints 10 + three operands of 7 + two varints 20 = 124 */

static uint8_t *put_vz(uint8_t *p, int64_t v)
{
	uint64_t z = ((uint64_t)v << 1) ^ (uint64_t)(v >> 63);

	while (z >= 0x80u) {
		*p++ = (uint8_t)(z | 0x80u);
		z >>= 7;
	}
	*p++ = (uint8_t)z;
	return p;
}

/* The `starts` bitmap given back: its pages (diag_wrapper_reach.c starts_set made them through this allocator) and its directory. */
void kgenome_diag_walk_starts_free(struct kgenome_diag_walk *wk)
{
	const struct kgenome_cfg_mem wm = { kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize };
	uint64_t p;

	if (!wk->starts.blk)
		return;
	for (p = kgenome_cfg_pdir_next(&wk->starts, 0); p < wk->starts.n_pages; p = kgenome_cfg_pdir_next(&wk->starts, p + 1u)) {
		const uint64_t left = wk->starts_n - p * KGENOME_DIAG_STARTS_PAGE;

		kgenome_diag_wrapper_walk_release(wk, kgenome_cfg_pdir_get(&wk->starts, p), (size_t)(left < KGENOME_DIAG_STARTS_PAGE ? left : KGENOME_DIAG_STARTS_PAGE));
	}
	kgenome_cfg_pdir_free(&wk->starts, &wm);
	wk->starts_ok = 0;
}

/* Charge the trace's growth to the scan's ledger when a scan holds the walk -
 * SOFT (kgenome_ledger_try): the trace is a cache, and a refusal only means the
 * code is decoded again, the answer unchanged. 0 = do not grow it. */
static int wtrace_charge(struct kgenome_diag_walk *wk, uint64_t n)
{
	if (!wk->lg)
		return 1;
	if (!kgenome_ledger_try(wk->lg, n))
		return 0;
	wk->lg_charged += n;
	return 1;
}

/* A BLOCK OF THE WALK'S AT LEAST WALK_MAP_MIN BYTES IS ITS OWN MAPPING, not malloc's: glibc raises its mmap threshold to 32 MiB after the first large free, so the
 * walk's tables (records, edge list, worklist, blocks) were then cut from the brk heap and, freed, stayed resident for the life of the process (gdb aarch64, retained
 * after the scan: 51.2 MB, 30.6 MB after malloc_trim; with a fixed 128 KiB threshold 45.2 MB: the large blocks are 6 of the 20.6; the rest is the map's pages, cut from
 * slabs in cfg_obj.c page_of, which reach this threshold). The size a caller releases is the
 * size it asked for, so the same test decides how a block is given back. A threshold and not every block: a mapping is a system call and a page, and a small table
 * is cheaper from the heap. */
#define WALK_MAP_MIN ((size_t)32768u)

void *kgenome_diag_wrapper_walk_alloc(void *user, size_t n)
{
	struct kgenome_diag_walk *wk = user;
	void *p;

	if (wk->lg && kgenome_ledger_room(wk->lg) < n && wk->yield)
		wk->yield(wk->yield_user);      /* the trace's records give their room back to the descent before it is refused */
	if (wk->lg && !kgenome_ledger_charge(wk->lg, n))
		return NULL;
	p = n >= WALK_MAP_MIN ? kof_map_anon_rw(n) : malloc(n ? n : 1u);
	if (!p) {
		if (wk->lg)
			kgenome_ledger_release(wk->lg, n);
		return NULL;
	}
	if (wk->lg)
		*(wk->ep_mem ? &wk->ep.g_charged : &wk->g_charged) += n;
	*(wk->ep_mem ? &wk->ep.g_bytes : &wk->g_bytes) += n;
	return p;
}

/* A block of the walk's grown in place (kgenome_cfg_mem.resize, MEM-1): the growth charged first, as an allocation is; NULL when refused (the block
 * is unchanged). */
void *kgenome_diag_wrapper_walk_resize(void *user, void *p, size_t old, size_t n)
{
	struct kgenome_diag_walk *wk = user;
	const size_t more = n > old ? n - old : 0u;
	void *q;

	if (wk->lg && more && kgenome_ledger_room(wk->lg) < more && wk->yield)
		wk->yield(wk->yield_user);
	if (wk->lg && more && !kgenome_ledger_charge(wk->lg, more))
		return NULL;
	if (p && old >= WALK_MAP_MIN && n >= WALK_MAP_MIN) {
		q = kof_map_anon_grow(p, old, n);               /* remapped: nothing copied, the old size not held beside the new */
	} else if (n >= WALK_MAP_MIN) {
		q = kof_map_anon_rw(n);
		if (q && p) {
			memcpy(q, p, old < n ? old : n);
			free(p);
		}
	} else if (p && old >= WALK_MAP_MIN) {
		q = malloc(n ? n : 1u);
		if (q) {
			memcpy(q, p, n);
			kof_unmap_anon(p, old);
		}
	} else {
		q = realloc(p, n ? n : 1u);
	}
	if (!q) {
		if (wk->lg && more)
			kgenome_ledger_release(wk->lg, more);
		return NULL;
	}
	if (wk->lg)
		*(wk->ep_mem ? &wk->ep.g_charged : &wk->g_charged) += more;
	*(wk->ep_mem ? &wk->ep.g_bytes : &wk->g_bytes) += more;
	return q;
}

void kgenome_diag_wrapper_walk_release(void *user, void *p, size_t n)
{
	struct kgenome_diag_walk *wk = user;
	uint64_t *const gb = wk->ep_mem ? &wk->ep.g_bytes : &wk->g_bytes, *const gc = wk->ep_mem ? &wk->ep.g_charged : &wk->g_charged;
	const uint64_t back = n < *gc ? n : *gc;

	if (!p)
		return;
	if (n >= WALK_MAP_MIN)
		kof_unmap_anon(p, n);
	else
		free(p);
	*gb = n < *gb ? *gb - n : 0u;
	if (wk->lg && back) {
		kgenome_ledger_release(wk->lg, back);
		*gc -= back;
	}
}

static void trace_give_up(struct kgenome_diag_wrapper_seg *g)
{
	g->complete = 0;
	g->given_up = 1;
}

/* One record of `w` into rec[] (W_REC_MAX bytes): the offset and the address delta are written when `first` or when they differ from where the record
 * before ended (`pk_end`, `pk_delta`). 0 when the record could not say what was decoded (a wider instruction than the record holds, an offset or a target
 * past 32 bits): it is not made. The walk (diag_wrapper_reach.c) packs every record standalone. */
unsigned kgenome_diag_wrapper_trace_pack(uint8_t *rec, const struct kgenome_cell_insn *w, int first, uint64_t pk_end, uint64_t pk_delta)
{
	uint8_t *p = rec + 7;
	uint64_t delta = w->at_va - w->at;
	unsigned ctl = 0, i;

	/* (A wider mask, a target_va and the second field of an operand have a place in it: the record is the whole instruction of any architecture,
	 * kgenome_diag_wrapper_trace_get_cell.) */
	if (w->n_op > 3u || w->cond > 15u || w->flags > 15u)
		return 0;
	if (w->at > 0xffffffffu || (w->target != KGENOME_BROKEN && w->target > 0xffffffffu))
		return 0;
	if (first || w->at != pk_end) {
		ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_AT;
		memcpy(p, &(uint32_t){ (uint32_t)w->at }, 4);
		p += 4;
	}
	if (first || delta != pk_delta) {
		ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA;
		memcpy(p, &delta, 8);
		p += 8;
	}
	if (w->target != KGENOME_BROKEN) {
		ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_TGT;
		memcpy(p, &(uint32_t){ (uint32_t)w->target }, 4);
		p += 4;
	}
	if (w->wmask >> 16) {
		ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_WHI;
		p = put_vz(p, (int64_t)(w->wmask >> 16));
	}
	if (w->target_va != KGENOME_BROKEN) {           /* relative to the instruction: the bytes decode the same under any load address */
		ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_TVA;
		p = put_vz(p, (int64_t)(w->target_va - w->at_va));
	}
	ctl |= (unsigned)w->n_op << KGENOME_DIAG_WRAPPER_TRACE_NOP_SHIFT;
	for (i = 0; i < w->n_op; i++) {
		const struct kgenome_cell_operand *o = &w->o[i];
		const int64_t canon_d = o->kind == KGENOME_CELL_O_MEM ? o->disp : 0;
		const uint64_t canon_i = o->kind == KGENOME_CELL_O_IMM || o->kind == KGENOME_CELL_O_REL ? o->imm : 0;
		const int both = o->disp != canon_d || o->imm != canon_i;       /* a field the kind does not name is not zero: both are written */

		p[0] = (uint8_t)(o->kind | (both ? KGENOME_DIAG_WRAPPER_TRACE_OP_BOTH : 0u));
		p[1] = o->reg; p[2] = o->index; p[3] = o->scale;
		p[4] = o->size; p[5] = o->flags; p[6] = o->seg;
		p += 7;
		if (both) {
			p = put_vz(p, o->disp);
			p = put_vz(p, (int64_t)o->imm);
		} else {
			p = put_vz(p, o->kind == KGENOME_CELL_O_MEM ? o->disp : (int64_t)canon_i);
		}
	}
	rec[0] = (uint8_t)(p - rec);
	rec[1] = (uint8_t)ctl;
	rec[2] = w->op;
	rec[3] = w->len;
	rec[4] = (uint8_t)(w->flags | (w->cond << 4));
	rec[5] = (uint8_t)w->wmask;
	rec[6] = (uint8_t)(w->wmask >> 8);
	return rec[0];
}

/* Store one packed record (its offset `at`, length `len` and address delta, which the record carries when it is the first of an index stride or out of
 * step with the one before) at the end of segment `seg`'s records, in address order. A record packed standalone (every field written) may be stored anywhere. */
/* KNOWN DEFECT AUD-TRACE-STRIDE (2026-12-10, R) [sev L]: the first record of every index stride says its offset (4 bytes) and its delta (8) though the index entry holds the same offset and `ds` (reach.c) the same delta: a value carried twice, 12 bytes of every 16 records, and the delta again wherever it changes.
 * Trigger: any trace. Effect: size and a second source for a fact (CLAUDE.md 3). Reproducer: trace_lower reads HAS_AT / HAS_DELTA at the stride start. Fix: the index entry gives the offset, a span table in the walk the delta, readers seek with both; HAS_AT stays for gaps. */
void kgenome_diag_wrapper_trace_store(struct kgenome_diag_wrapper_ctx *c, unsigned seg, const uint8_t *rec, uint64_t at, unsigned len, uint64_t delta)
{
	struct kgenome_diag_wrapper_seg *g = &c->wk->tseg[seg];
	const int first = !(g->n % W_TRACE_EVERY);
	uint8_t cut[W_REC_MAX];

	if (c->cw.on)           /* what each block writes (E15): each instruction once, as it is placed */
		kgenome_diag_walk_bw_insn(c, rec, at, delta);
	if (g->given_up)
		return;
	/* THE STORED RECORD SAYS ITS OFFSET AND ITS ADDRESS DELTA WHEN THE READER CANNOT CARRY THEM (2026-11-30): at the first record of an index stride, and where
	 * the offset is not where the record before ended or the delta not the one before's - as kgenome_diag_wrapper_trace_pack does for a record packed in order.
	 * The record handed in may hold either field or neither (the walk keeps its records packed in the order read, which drops them where that order carries
	 * them: diag_wrapper_reach.c on_insn); `at` and `delta` are its own, so both are written or dropped here by the address order's rule alone. The reader
	 * (kgenome_diag_wrapper_trace_get_cell, kgenome_diag_wrapper_trace_lower) reads both forms. */
	{
		const int w_at = first || at != c->wk->pk_end, w_delta = first || delta != c->wk->pk_delta;
		const int h_at = (rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT) != 0, h_delta = (rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA) != 0;
		const uint8_t *q = rec + 7 + (h_at ? 4u : 0u) + (h_delta ? 8u : 0u);
		uint8_t *d = cut + 7;
		unsigned ctl = rec[1] & ~(KGENOME_DIAG_WRAPPER_TRACE_HAS_AT | KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA);

		if (w_at == h_at && w_delta == h_delta && (!h_at || !memcmp(rec + 7, &(uint32_t){ (uint32_t)at }, 4)) &&
		    (!h_delta || !memcmp(rec + 7 + (h_at ? 4u : 0u), &delta, 8)))
			goto as_is;     /* the record already says what the address order needs: stored as it is (the common case) */
		memcpy(cut, rec, 7);
		if (w_at) {
			memcpy(d, &(uint32_t){ (uint32_t)at }, 4);
			d += 4;
			ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_AT;
		}
		if (w_delta) {
			memcpy(d, &delta, 8);
			d += 8;
			ctl |= KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA;
		}
		memcpy(d, q, (size_t)(rec[0] - (q - rec)));
		d += rec[0] - (q - rec);
		cut[0] = (uint8_t)(d - cut);
		cut[1] = (uint8_t)ctl;
		rec = cut;
	}
as_is:
	if (c->wk->n_tr + rec[0] > c->wk->cap_tr) {
		/* an eighth more each time (a doubling held up to twice what it kept, and was shrunk after: the peak was the doubled size) */
		size_t nc = c->wk->cap_tr ? (size_t)c->wk->cap_tr + (c->wk->cap_tr >> 3) + (1u << 12) : 1u << 16;
		uint8_t *nt;

		/* the caller's cap bounds the trace it KEEPS; while routes registered with the walk read it in the making (S4) only the walk's own bound and the
		 * ledger do (E23: a trace refused by the cap made the routes' groups miss every block, decode_held:621, diag_properties:583) */
		const size_t lim = c->wk->cap_bytes && !c->wk->rt.run && c->wk->cap_bytes < W_TRACE_BYTES
				 ? (size_t)c->wk->cap_bytes : (size_t)W_TRACE_BYTES;

		if (nc > lim)
			nc = lim;
		/* KNOWN DEFECT REV-D3 (2026-10-25, Inference) [sev L]: the wrapper walk trace (diag_wrapper_walk.c) stops growing
		 * at W_TRACE_BYTES (32 MiB) and the rest of the image is decoded again; a performance defect, not lost evidence
		 * (`capped` is set). Trigger: a large dynamic ELF whose walk records more than 32 MiB. Effect: up to 33% of the
		 * reads decoded twice (agent-reported, STATUS D12, not re-measured here). Reproducer: none committed (the large
		 * dynamic file runs of fix_gbin). Fix: trace by function so a hot segment fits, pack the record tighter, or size
		 * the cap from the ledger. */
		if (c->wk->n_tr + rec[0] > nc ||
		    !wtrace_charge(c->wk, nc - c->wk->cap_tr) ||
		    !(nt = realloc(c->wk->tr, nc))) {
			KOF_TRACE("[cap] %s:%d trace of %llu bytes cannot grow to %llu (record %u, ledger or memory refused): no trace, the readers decode\n", __FILE__, __LINE__, (unsigned long long)c->wk->n_tr, (unsigned long long)nc, (unsigned)rec[0]);
			c->wk->capped = 1;
			trace_give_up(g);
			return;
		}
		c->wk->tr = nt;
		c->wk->cap_tr = (uint32_t)nc;
	}
	if (first) {
		if (c->wk->n_ix == c->wk->cap_ix) {
			uint32_t nc = kgenome_grow_cap(c->wk->cap_ix, 1024u);
			struct kgenome_diag_wrapper_index *nx;

			if (!nc || !wtrace_charge(c->wk, (uint64_t)(nc - c->wk->cap_ix) * sizeof *nx)) {
				trace_give_up(g);
				return;
			}
			nx = realloc(c->wk->ix, (size_t)nc * sizeof *nx);
			if (!nx) {
				trace_give_up(g);
				return;
			}
			c->wk->ix = nx;
			c->wk->cap_ix = nc;
		}
		c->wk->ix[c->wk->n_ix].at = (uint32_t)at;
		c->wk->ix[c->wk->n_ix].pos = c->wk->n_tr;
		c->wk->n_ix++;
		g->n_ix++;
	}
	memcpy(c->wk->tr + c->wk->n_tr, rec, rec[0]);
	c->wk->n_tr += rec[0];
	g->end = c->wk->n_tr;
	g->n++;
	c->wk->pk_end = at + len;
	c->wk->pk_delta = delta;
}

/*
 * ---- THE INSTRUCTIONS OF ONE RUN, FOR AN OBSERVER ----------------------------
 *
 * The xref sweep (libgenome/celllysis/xref.c) asks for the instructions of a
 * range of the file, cut the way ITS answers need (a section: where its register
 * map starts empty), and it used to decode them itself - a second decode of code
 * this walk decodes and keeps. This is the one reader of an object's
 * instructions that hands them over: from the trace where the trace holds the
 * very instruction the sweep would have decoded, from kgenome_cell_decode (the one
 * decoder) otherwise. The observer cannot tell which, and does not need to.
 *
 * WHAT "THE VERY INSTRUCTION" MEANS, because the answer must be identical to
 * decoding the run on its own and a linear sweep is alignment-sensitive. A run
 * starts at `off`, reads on a window that ends at `off + n`, and an instruction
 * that does not fit the window does not decode - so a trace record is taken
 * only when it starts exactly at the position the run has reached, ends inside
 * the window, and was decoded for the same address (at_va, which differs only
 * when a section header claims an address its segment does not give it). Any
 * other position is decoded afresh, one byte on after a failure, exactly as the
 * run alone would, and the next position that coincides with a record goes back
 * to the trace. A run that begins before the walk did (the headers; the bytes
 * before an entry the walk started at) is decoded up to the walk's first
 * record. The trace is a prefix when it was cut at W_TRACE_BYTES: past it every
 * position is decoded afresh. Rule 4: a bound on memory, never on what the
 * sweep sees.
 *
 * WHAT A TRACE RECORD HOLDS: the whole instruction of ANY architecture (kgenome_diag_wrapper_trace_get_cell; the record's layout is in the private header), so
 * this reader hands over what kgenome_cell_decode writes, field for field, `target` aside: a branch's address is `target_va` (a file offset is the cursor's). The
 * sweep's cursor is answered by the same function (diag_wrapper_trace.c).
 */
/* CONSOLIDATION DEC-1 (2026-10-30, M): KEEP (will be the single reader of instructions in address order, serving the trace where held; 5 callers:
 * codemap, diag_elfimp, objctx xref feed, lineage, callnames, the PE route, the signing of a function). The trace holds every architecture (tests/lib/genome/trace_arch.c).
 * Better logic here than the others: one bounded run with stats (from_trace/decoded/skipped). Prove with: trace_arch.c (trace vs decoder, field for field). */
static void code_run(const struct kgenome_diag_code_req *rq);

/* The trace is read here record by record through pointers into it, and the observer may charge the ledger the walk is on (a lineage, a sweep): the
 * ledger's eviction (walk_evict) must not free the trace under the reader. `busy` holds it while a run reads (T1-D1B, 2026-12-01: an eviction in the
 * middle of a run left the reader on freed records - lineage_frame looped in kgenome_diag_code_run). */
void kgenome_diag_code_run(const struct kgenome_diag_code_req *rq)
{
	if (rq && rq->wk)
		rq->wk->busy++;
	code_run(rq);
	if (rq && rq->wk)
		rq->wk->busy--;
}

static void code_run(const struct kgenome_diag_code_req *rq)
{
	struct kgenome_diag_walk *wk = rq->wk;
	const struct kgenome_obj *obj = rq->obj;
	const uint8_t *base = rq->base;
	const uint64_t size = rq->size, off = rq->off, n = rq->n, va = rq->va;
	const kgenome_cell_insn_fn fn = rq->fn;
	void *user = rq->user;
	struct kgenome_diag_code_run_stats *st = rq->st;
	struct kgenome_cell_insn ci;
	struct kgenome_cell_insn pk;                        /* the next record the trace holds */
	struct kgenome_diag_wrapper_reader nx;
	const uint8_t *rend = NULL;
	uint64_t at = off, end;
	unsigned i;
	int pk_ok = 0, reach_only, have_tr;
	int be;
	int64_t delta;

	if (!obj || !base || !fn || off >= size)
		return;
	end = n > size - off ? size : off + n;
	/* The byte order of the words, as the cursor reads them (cursor.c: sp->be && !sp->code_le). This loop decoded every object little-endian: a MIPS-BE
	 * `sw` (0xafc2000c) was read as a `jal` (CN-1, fixed). */
	be = kgenome_obj_big_endian(obj) && !kgenome_obj_code_little_endian(obj);
	delta = (int64_t)(va - off);
	reach_only = wk && wk->built && wk->reach && wk->base == base && wk->size == size;
	have_tr = wk && wk->built && wk->has_trace && wk->tr && wk->base == base && wk->size == size;
	/* A run that begins before the walk did (the headers, the bytes before an entry) is decoded up to the first record and read from the trace from there; a run
	 * that crosses several of the walk's segments (an ELF's walk keeps one per run of executable sections) goes on in the next one when a segment's records end. */
	for (i = 0; have_tr && i < wk->n_tseg; i++) {
		const struct kgenome_diag_wrapper_seg *g = &wk->tseg[i];

		if (g->end > g->pos && off < g->hi && end > g->lo && kgenome_diag_wrapper_trace_lower(wk, g, off, &nx)) {
			rend = wk->tr + g->end;
			kgenome_diag_wrapper_trace_get_cell(&nx, &pk);
			pk_ok = 1;
			break;
		}
	}
	/* KNOWN DEFECT CN-6 (2026-11-03, M) [sev M]: a reader that holds no trace still decodes the bytes again. Codemap is ONE read now (2.05 -> 1.01 per offset on Mirai.b, 2.00 -> 1.01 on ARM) and reads the walk's trace when it is given the walk (engine-like run on Mirai.b: 2.01 -> 1.01); what is left is below.
	 * Trigger: (1) a scan with no trace: the syscall sweep runs before the walk exists and a lib-level RUN_ALL decodes 3.19 per offset; (2) kof_codenotes_build builds a codemap of its own (D18b).
	 * Effect: work done twice or more (CLAUDE.md work-once), no wrong result.
	 * Reproducer: tests/unit/codemap_decode_once.c (codemap), /mnt/games/normtest/fix_decode1/h/deccnt2.c rows P3 and P4 (the rest).
	 * Fix: build the walk's trace before the syscall sweep; codenotes adopts the engine's codemap. */
	while (at < end) {
		/* `nx` reads on from the record `pk` was taken from. */
		while (pk_ok && pk.at < at) {           /* catch up with the run */
			if (nx.p < rend) {
				kgenome_diag_wrapper_trace_get_cell(&nx, &pk);
				continue;
			}
			pk_ok = 0;
			while (++i < wk->n_tseg) {
				const struct kgenome_diag_wrapper_seg *g = &wk->tseg[i];

				if (g->end > g->pos && at < g->hi && end > g->lo && kgenome_diag_wrapper_trace_lower(wk, g, at, &nx)) {
					rend = wk->tr + g->end;
					kgenome_diag_wrapper_trace_get_cell(&nx, &pk);
					pk_ok = 1;
					break;
				}
			}
		}
		if (pk_ok && pk.at == at && at + pk.len <= end &&
		    pk.at_va == at + (uint64_t)delta) {
			pk.target = KGENOME_BROKEN;     /* the one contract of this reader, as on the decode path below: a branch's address is `target_va` (its file offset is the cursor's) */
			fn(user, &pk);
			at += pk.len;
			if (st)
				st->from_trace++;
			continue;
		}
		if (reach_only && kgenome_diag_walk_not_code(wk, at)) {
			/* the tier-1 walk knows every instruction that was reached (D3): a byte no path reached is not code, and is not decoded */
			fn(user, NULL);
			at++;
			if (st)
				st->skipped++;
			continue;
		}
		/*
		 * THE ONE DECODER, directly: kgenome_cell_decode is what every cursor wraps,
		 * and this run is one segment of one address mapping, so what the
		 * cursor adds (the segment lookup, the target's file offset) is work
		 * the observer would throw away - MEASURED, through kgenome_cell_step it
		 * cost 17% more than the sweep it replaced, which read this window
		 * with kgenome_cell_decode itself. The window is what is left of the run.
		 */
		{
			uint64_t left = end - at;
			uint32_t len = kgenome_cell_decode(obj->arch, be, base + at,
						   left > UINT32_MAX ? UINT32_MAX
								     : (uint32_t)left,
						   at + (uint64_t)delta, &ci);

			if (len) {
				ci.at = at;
				ci.target = KGENOME_BROKEN;
				fn(user, &ci);
				at += len;
				if (st)
					st->decoded++;
			} else {
				fn(user, NULL); /* data in the code: one byte on */
				at++;
				if (st)
					st->skipped++;
			}
		}
	}
}

/*
 * WHY THE WHOLE IMAGE IS DECODED HERE, and not only the windows around syscall
 * sites and around the callers of a wrapper found by searching the bytes for
 * `e8 rel32` that lands on it. Tried, and measured against this pass:
 *
 *   - THE CALL TARGETS a byte search names are not the ones decoding finds. Over
 *     255 ELF files: 299,857 decoded, 304,425 by bytes, 20,166 of the decoded ones
 *     missing (the `jmp` thunks a function starts with, which need to know the
 *     instruction before them is a ret/jmp/nop, and calls behind a prefix) and
 *     24,734 invented (an `e8` inside an immediate or a displacement whose bytes
 *     happen to land in the image). Putting the byte-found set in place of this
 *     pass's changes the node dump of 79 of 1119 files (one lost 218 of 394
 *     nodes) with `e8` alone, and 248 with a heuristic for the `e9` thunks.
 *   - THE SYSCALL SITES a byte search names are a superset (18,915 decoded,
 *     20,649 by bytes, none missing) and the extra ones are harmless: a site only
 *     selects an entry, and kgenome_diag_wrapper_summarise decodes forward from that entry, so a site
 *     in the middle of an instruction is never reached. Replacing this pass's
 *     sites with the byte-found ones changes no file of the 1119.
 *
 * So the sites could come from bytes; the call targets cannot - an entry is a
 * fact about alignment and alignment is a decode. Hence one decode of the image,
 * kept (see THE DECODE, ONCE) and read from there.
 */
/*
 * THE WALK'S LIFE. One walk per object, made on the first ask and read by every
 * later one - the functions (the entries) and the wrapper resolution (the
 * entries, the kernel-entry sites and, in the same decode, the trace).
 *
 * `want_trace` is the caller saying it will read the code again after this. A
 * walk made without one that is later asked for one is made again (what two
 * walks cost before this existed); one made with it serves both. The trace is
 * bounded by W_TRACE_BYTES exactly as it was. It lives as long as the walk does
 * - to the end of the object - because two readers use it, the wrapper
 * resolution and the xref sweep (kgenome_diag_code_run), and which asks first is
 * the rules' business. It is freed with the walk, or when a walk made without
 * one is made again.
 */
uint32_t kgenome_diag_wrapper_blk_start(const struct kgenome_diag_wrapper_ctx *c, uint64_t off)
{
	const struct kgenome_cfg_obj *g = c->wk ? c->wk->g : NULL;
	uint32_t b;

	if (!g || !g->n_b)
		return KGENOME_CFG_NONE;
	b = kgenome_cfg_obj_block_at(g, off);
	return b != KGENOME_CFG_NONE && g->b[b].off == off ? b : KGENOME_CFG_NONE;
}

/* The blocks entry block `fn` owns, in address order (*n of them; NULL when the index could not be held, said NOMEM to the walk's ledger): one counting sort
 * of the walk's blocks by owner, made ONCE on the first ask through the walk's allocator and given back with the walk only (F13: it was freed at the end
 * of the diagnose scan and made again by the next asker); read by every question about a function: the sweep's (diag_sweep.c), ONE JOB's, the
 * summaries', the groups' (diag_wrapper_unit.c), the signatures' (diag_walk_sig.c). */
const uint32_t *kgenome_diag_walk_fn_blocks(struct kgenome_diag_walk *wk, uint32_t fn, uint32_t *n)
{
	const struct kgenome_cfg_obj *g = wk ? wk->g : NULL;
	uint32_t i;

	*n = 0;
	if (!g || fn >= g->n_b)
		return NULL;
	if (!wk->fnb) {
		uint32_t *b0 = kgenome_diag_wrapper_walk_alloc(wk, ((size_t)g->n_b + 2u) * sizeof *b0);
		uint32_t *b = b0 ? kgenome_diag_wrapper_walk_alloc(wk, ((size_t)g->n_b + 1u) * sizeof *b) : NULL;

		if (!b) {
			if (b0)
				kgenome_diag_wrapper_walk_release(wk, b0, ((size_t)g->n_b + 2u) * sizeof *b0);
			if (wk->lg)
				kgenome_ledger_note(wk->lg, KGENOME_NOMEM);
			return NULL;
		}
		memset(b0, 0, ((size_t)g->n_b + 2u) * sizeof *b0);
		for (i = 0; i < g->n_b; i++)
			if (g->b[i].fn < g->n_b)
				b0[g->b[i].fn + 2u]++;
		for (i = 2; i < g->n_b + 2u; i++)
			b0[i] += b0[i - 1u];
		for (i = 0; i < g->n_b; i++)
			if (g->b[i].fn < g->n_b)
				b[b0[g->b[i].fn + 1u]++] = i;
		wk->fnb0 = b0;
		wk->fnb = b;
	}
	*n = wk->fnb0[fn + 1u] - wk->fnb0[fn];
	return wk->fnb + wk->fnb0[fn];
}

struct kgenome_diag_walk *kgenome_diag_walk_new(void)
{
	return calloc(1, sizeof(struct kgenome_diag_walk));
}

void kgenome_diag_wrapper_walk_drop_trace(struct kgenome_diag_walk *wk)
{
	if (!wk)
		return;
	if (wk->lg)
		kgenome_ledger_release(wk->lg, wk->lg_charged);
	wk->lg_charged = 0;
	free(wk->tr);
	free(wk->ix);
	wk->tr = NULL;
	wk->ix = NULL;
	wk->n_tr = wk->cap_tr = wk->n_ix = wk->cap_ix = 0;
	wk->has_trace = 0;
	wk->h_p = wk->h_end = NULL;     /* the cursor's place in a stream that is gone */
	memset(wk->tseg, 0, sizeof wk->tseg);
	wk->n_tseg = 0;
}

static void walk_reset(struct kgenome_diag_walk *wk)
{
	struct kgenome_ledger *lg = wk->lg;
	uint32_t runs = wk->runs;
	const uint64_t cap_bytes = wk->cap_bytes;
	const uint32_t capped = wk->capped;
	const int held = wk->held;
	struct kgenome_regions *const regions = wk->regions;
	const unsigned want = wk->want;
	const uint32_t n_obs = wk->n_obs;
	struct kgenome_diag_walk_obs obs[KGENOME_DIAG_WALK_OBS_MAX];
	struct kgenome_diag_walk_routes rt;
	uint16_t *rt_keep;
	struct kgenome_diag_scan *const into = wk->prod_into;
	const struct kgenome_diag_walk_epc ep = wk->ep;

	kgenome_diag_walk_prod_free(wk);        /* (first: the product's scan reads the walk) */
	kgenome_diag_wrapper_walk_drop_trace(wk);
	kgenome_diag_walk_report_free(wk);      /* (first: its bytes are in g_charged, which the release below gives back whole) */
	if (wk->g && wk->fnb) {                 /* (and the index of each function's blocks, through the same allocator) */
		kgenome_diag_wrapper_walk_release(wk, wk->fnb0, ((size_t)wk->g->n_b + 2u) * sizeof *wk->fnb0);
		kgenome_diag_wrapper_walk_release(wk, wk->fnb, ((size_t)wk->g->n_b + 1u) * sizeof *wk->fnb);
	}
	wk->fnb = wk->fnb0 = NULL;
	kgenome_diag_walk_bw_free(wk);         /* (and what each called function writes) */
	kgenome_diag_walk_fsig_free(wk);        /* (and the functions' signatures) */
	if (wk->g) {
		kgenome_cfg_obj_free(wk->g, &(const struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize });
		free(wk->g);
	}
	if (lg && wk->g_charged)
		kgenome_ledger_release(lg, wk->g_charged);      /* (what the release above did not give back: nothing, when every byte went through it) */
	kgenome_diag_walk_starts_free(wk);
	free(wk->tgt);
	free(wk->site);
	free(wk->thk);
	memcpy(obs, wk->obs, sizeof obs);
	rt = wk->rt;
	rt_keep = wk->rt_keep;
	memset(wk, 0, sizeof *wk);
	wk->rt = rt;                    /* nor which routes run while it is made (kgenome_diag_walk_routes) */
	wk->rt_keep = rt_keep;
	/* nor the scan the routes' product is made in (E28: the reset at the making cleared it, so the product was always made in a scan of its own beside the
	 * scan that asked, each on its own ledger with the whole allowance - one carrier of the allowance in two; tests/lib/genome/diag_graph_bin.c
	 * t_small_allowance: the trace could no longer be evicted for the product's room and the link was lost under the one-room rule) */
	wk->prod_into = into;
	wk->lg = lg;                    /* who holds the walk is not part of what it holds */
	wk->runs = runs;                /* nor how many times it has been made */
	wk->cap_bytes = cap_bytes;      /* nor what its caller allows it */
	wk->capped = capped;
	wk->regions = regions;          /* nor the map of decided bytes its caller handed it (kgenome_diag_walk_set_regions) */
	wk->held = held;
	wk->want = want;                /* nor who reads its decode (kgenome_diag_walk_want, kgenome_diag_walk_observe) */
	wk->n_obs = n_obs;
	memcpy(wk->obs, obs, sizeof obs);
	wk->ep = ep;                    /* nor what the entry phase decoded before the making: the making reads it (diag_walk_ep.c) */
}

/*
 * A SCAN TAKES THE WALK, or lets it go. While bound, the walk's trace is
 * charged to the scan's ledger (what it already holds, now; what it grows by,
 * as it grows); unbound - the scan is freed, and the walk goes on to the next
 * reader in the object's life - nothing refers to a ledger that is gone.
 */
/* The ledger's eviction: the trace is a cache, given back (with its charge) when an answer charged to the same ledger needs the room. */
static void walk_evict(void *user)
{
	struct kgenome_diag_walk *wk = user;

	if (!wk->busy && (wk->tr || wk->ix)) {
		kgenome_diag_wrapper_walk_drop_trace(wk);
		KOF_TRACE("[cap] %s:%d the walk's ledger evicted the trace (a cache): the readers decode again\n", __FILE__, __LINE__);
		wk->capped = 1;         /* said: the readers decode again */
	}
}

static void walk_bind(struct kgenome_diag_walk *wk, struct kgenome_ledger *lg)
{
	if (!wk || wk->lg == lg)
		return;
	if (wk->lg && wk->lg->evict_user == wk) {
		wk->lg->evict = NULL;
		wk->lg->evict_user = NULL;
	}
	if (lg && !lg->evict) {
		lg->evict = walk_evict;
		lg->evict_user = wk;
	}
	if (wk->lg)
		kgenome_ledger_release(wk->lg, wk->lg_charged + wk->g_charged);
	kgenome_diag_walk_ep_rebind(wk, wk->lg, lg);
	wk->lg = lg;
	wk->lg_charged = wk->g_charged = 0;
	if (lg) {
		uint64_t have = (uint64_t)wk->cap_tr + (uint64_t)wk->cap_ix * sizeof *wk->ix;

		if (have && kgenome_ledger_try(lg, have))
			wk->lg_charged = have;
		/* the descent's blocks, as the trace: what the walk already holds is charged when the ledger has room for it (a walk a scan cannot hold is not
		 * dropped: it is the object's, and the scan reads it) */
		if (wk->g_bytes && kgenome_ledger_try(lg, wk->g_bytes))
			wk->g_charged = wk->g_bytes;
	}
}

/* A scan's bind: a walk its holder keeps on a ledger of its own is not moved to the scan's (it is charged once, to the holder). */
void kgenome_diag_walk_bind(struct kgenome_diag_walk *wk, struct kgenome_ledger *lg)
{
	if (wk && !wk->held)
		walk_bind(wk, lg);
}

void kgenome_diag_walk_hold_ledger(struct kgenome_diag_walk *wk, struct kgenome_ledger *lg)
{
	if (!wk)
		return;
	walk_bind(wk, lg);
	wk->held = lg != NULL;
}

void kgenome_diag_walk_free(struct kgenome_diag_walk *wk)
{
	if (!wk)
		return;
	wk->n_obs = 0;                  /* (freed, not made again: an observer is not told to start over) */
	kgenome_diag_walk_ep_drop(wk);
	walk_reset(wk);
	free(wk->rt_keep);
	if (wk->lg && wk->lg->evict_user == wk) {      /* the ledger outlives the walk: it must not ask a freed walk to evict */
		wk->lg->evict = NULL;
		wk->lg->evict_user = NULL;
	}
	free(wk);
}

void kgenome_diag_walk_trim(struct kgenome_diag_walk *wk)
{
	kgenome_diag_wrapper_walk_drop_trace(wk);
}

void kgenome_diag_walk_set_cap(struct kgenome_diag_walk *wk, uint64_t trace_bytes)
{
	if (wk)
		wk->cap_bytes = trace_bytes;
}

void kgenome_diag_walk_set_regions(struct kgenome_diag_walk *wk, struct kgenome_regions *r)
{
	if (wk)
		wk->regions = r;
}

uint32_t kgenome_diag_walk_capped(const struct kgenome_diag_walk *wk)
{
	return wk ? wk->capped : 0;
}

uint32_t kgenome_diag_walk_runs(const struct kgenome_diag_walk *wk)
{
	return wk ? wk->runs : 0;
}

/* THE WALK OF AN OBJECT: the descent from what runs (diag_wrapper_reach.c, tier 1) for an ELF and a PE, each from its own tables (owner 2026-11-30: "đáng lẽ
 * giờ này là PE cũng phải dùng thuật toán mới luôn rồi"), and of a payload with no format, whichever architecture celllysis has control-flow rules for.
 * The kernel entries are recorded for every one (the sweep's candidates).
 * 1 when it holds the answer. */
int kgenome_diag_walkable(const struct kgenome_obj *obj)
{
	if (!obj)
		return 0;
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *e = kgenome_obj_elf(obj);

		return e && e->valid;
	}
	/* THE (format, arch) ROW: ELF valid; PE valid and a machine kgenome_pe_walk_machine names (x86, x64, ARM64: the same answer the function-table selector reads, so the
	 * table and the walk cannot disagree); a payload of any architecture celllysis has rules for. A PE of another machine (Thumb-2) is not walked: the function units
	 * make a payload walk of their own, said at cfgsign.c (AUD-SIGN-OWNWALK). The PE routes that read the trace with x86 rules gate themselves by arch (diag_pe.c). */
	if (obj->format == KGENOME_FMT_PE) {
		const struct kgenome_pe_info *p = kgenome_obj_pe(obj);

		return p && p->valid && kgenome_pe_walk_machine(p->machine);
	}
	/* a payload with no format: whichever architecture it was given (the descent says UNSUPPORTED where celllysis has no control-flow rules) */
	return obj->format == KGENOME_FMT_NONE && obj->arch != KGENOME_ARCH_ANY && obj->arch != KGENOME_ARCH_OTHER;
}

int kgenome_diag_walk_ensure(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj,
			 const uint8_t *base, uint64_t size, int want_trace)
{
	struct kgenome_diag_wrapper_ctx c;
	uint32_t i;
	int keep;

	if (!wk || !kgenome_diag_walkable(obj))
		return 0;
	/* A MADE WALK IS NEVER MADE AGAIN FOR ITS TRACE (E25, REV-WALK-RETRACE fixed: a built walk whose trace was dropped was made a second time when a later
	 * caller asked for it, a second decode of the object). A tool that reads instructions after the making asks `want_trace` at the call that makes the
	 * walk (on request: the viewer's display); one that asks later reads the code through
	 * a cursor of its own (the walk's `reach` still says what is not code), and the ask is counted (late_trace) and said in a DEBUG build. Only other bytes
	 * (another buffer or size: a view) make a walk again (tests/lib/genome/walk_observe.c "asked after", runs 1). */
	if (wk->built && wk->base == base && wk->size == size) {
		if (want_trace && !wk->has_trace) {
			wk->late_trace++;
			KOF_TRACE("[walk] trace asked after the making: not made again (late %u)\n", wk->late_trace);
		}
		return 1;
	}
	for (i = 0; wk->runs && i < wk->n_obs; i++)    /* made again: what an observer kept is of the walk that goes */
		if (wk->obs[i].reset)
			wk->obs[i].reset(wk->obs[i].user);
	/* one line a making: `make 1` is the object's walk, a higher number is a second decode of it (E24: the 5 corpora count them, owner "decode 1 lần") */
	KOF_TRACE("[walk] make %u size %llu why %s\n", wk->runs + 1u, (unsigned long long)size,
		  !wk->runs ? "first" : !wk->built ? "unbuilt" : "bytes");
	walk_reset(wk);
	wk->runs++;
	memset(&c, 0, sizeof c);
	c.obj = obj;
	c.base = base;
	kgenome_cell_space_init(&c.sp, obj, base, size);
	c.sp.raw = 1;                   /* the trace holds what the decoder writes */
	c.size = size;
	/* KNOWN DEFECT PTRW-ARCH-1B (2026-12-07, R) [sev M]: kgenome_diag_walk_ensure sets the wrapper context's width from the arch NAME (x86-64 only): an ARM64,
	 * PPC64 or MIPS64 walk gets c.w = 4, unlike kgenome_cfg_wide and kgenome_obj_ptr_size (obj.h). Trigger: a 64-bit RISC ELF walk. Effect not measured
	 * (Inference: values the wrapper state loads through c.w truncated). Reproducer: none (read). Fix: c.w = kgenome_obj_ptr_size(obj), c.wide = c.w == 8. */
	c.wide = obj->arch == KGENOME_ARCH_X86_64;
	c.w = c.wide ? 8 : 4;
	c.wk = wk;
	wk->base = base;
	wk->size = size;
	wk->arch = obj->arch;
	wk->sites = 1;          /* the kernel entries of every architecture and format: the sweep's candidates (E14) */
	c.cw.on = (wk->want & KGENOME_DIAG_WALK_T_CWR) ? 2u : 0u;       /* what each called function writes: its blocks' builders begun at the first record placed (diag_origin.c) */
	/* THE TRACE IS MADE ONLY ON REQUEST (E39; owner: "giờ có cfg thì giữ cái decode làm cái lồn gì? tao đã bảo lineage kệ mẹ nó không đụng vào rồi"):
	 * the walk builds it only for a caller that makes the walk asking `want_trace` (a tool on request: the viewer's CFG dialog, the code notes), and keeps it
	 * within the caller's cap. The routes and the codemap's numbers run without it, on the path each already has when the walk holds no trace. */
	keep = want_trace;
	wk->has_trace = keep;
	wk->tr_on = wk->has_trace && size <= 0xffffffffu;
	if (!kgenome_diag_wrapper_reach(&c)) {
		kgenome_diag_walk_ep_drop(wk);
		walk_reset(wk);
		return 0;
	}
	kgenome_diag_walk_ep_drop(wk);  /* the entry phase's instructions were read by the descent (or are of other bytes): given back */
	kgenome_diag_wrapper_tgt_unique(&c);
	kgenome_diag_walk_fnw_make(wk);         /* what each called function writes, from the blocks' builders, which go now (diag_origin.c) */
	kgenome_diag_walk_report_done(wk);      /* the tables the decode reported, in address order (diag_walk_obs.c) */
	/* THE FUNCTION OF EVERY BLOCK (BLOCK step 1, owner: "function chính là object block rồi"): the walk's entries and the blocks each owns, written on the blocks
	 * once, after the descent's scratch and the read-order records are given back (the working arrays do not add to the descent's peak); every reader of the
	 * walk has it, whether or not a function table is asked. Charged to the walk's ledger while it runs; a refusal is the blocks' fn_status, said by the table. */
	if (wk->g && (wk->g->status == KGENOME_OK || wk->g->status == KGENOME_OVER_BUDGET))
		kgenome_fntab_blocks_own(wk->g, wk->lg);
	wk->built = 1;
	/* THE CODEMAP'S SYSCALL NUMBERS ARE MADE NOW, while the trace is in hand: each window read once (codemap.c; E25) */
	if (wk->want & KGENOME_DIAG_WALK_T_CODEMAP)
		kgenome_codemap_walk_numbers(wk, obj);
	/* THE ROUTES REGISTERED WITH THE WALK RUN NOW, while its instructions are in hand (S4, diag_scan.c): what they make is kept on the walk for the
	 * diagnose scan to adopt */
	if (wk->rt.run)
		kgenome_diag_walk_prod_make(wk, obj, base, size);
	/* what each called function writes is read by the routes above (the sweep's and the symbol route's callees, in the groups): given back once they ran, not
	 * kept with the walk (E23, REV-FNW-STORE fixed: it was 4 bytes a called function for the walk's life; tests/lib/genome/frame.c "fnw after the making").
	 * A walk made with no route registered keeps it for the caller that asked for it (KGENOME_DIAG_WALK_T_CWR: a test of the callee rule, diag_graph_bin). */
	if (wk->rt.run)
		kgenome_diag_walk_bw_free(wk);
	if ((wk->tr || wk->ix || wk->n_tseg) && (!keep || (wk->cap_bytes && (uint64_t)wk->cap_tr + (uint64_t)wk->cap_ix * sizeof *wk->ix > wk->cap_bytes))) {
		kgenome_diag_wrapper_walk_drop_trace(wk);
		if (keep)
			wk->capped = 1;         /* said: past the caller's cap, the trace is not kept */
	}
	wk->has_trace = keep;
	KOF_MEM_TRACE("walk made: size %llu insn %llu trace %llu bytes, ledger used %llu peak %llu", (unsigned long long)size,
		      (unsigned long long)(wk->g ? wk->g->n_insn : 0u), (unsigned long long)wk->n_tr, (unsigned long long)(wk->lg ? wk->lg->used : 0u),
		      (unsigned long long)(wk->lg ? wk->lg->peak : 0u));
	return 1;
}

const uint64_t *kgenome_diag_walk_entries(const struct kgenome_diag_walk *wk, uint32_t *n)
{
	*n = wk->n_tgt;
	return wk->tgt;
}

/* The import stubs the one decode met (PE): `*n` stubs, sorted by offset (the extents of a PE need not be in the order of the file). */
const struct kgenome_diag_stub *kgenome_diag_walk_thunks(const struct kgenome_diag_walk *wk, uint32_t *n)
{
	*n = wk->n_thk;
	return wk->thk;
}

uint64_t kgenome_diag_walk_thunk_slot(const struct kgenome_diag_walk *wk, uint64_t at)
{
	uint32_t lo = 0, hi = wk ? wk->n_thk : 0;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (wk->thk[mid].at < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return wk && lo < wk->n_thk && wk->thk[lo].at == at ? wk->thk[lo].slot : KGENOME_BROKEN;
}

/* The scan's walk: the one it was given, else one of its own. */
struct kgenome_diag_walk *kgenome_diag_scan_walk(struct kgenome_diag_scan *s)
{
	if (!s->walk) {
		s->own_walk = kgenome_diag_walk_new();
		s->walk = s->own_walk;
		/* the routes and the codemap read the tables of the walk's decode, not the code again (E2): registered for what this scan runs (a table no
		 * route of the scan reads is memory the scan's allowance does not owe) */
		(void)kgenome_diag_walk_want(s->walk, kgenome_diag_walk_tables_for(s->run));
		kgenome_diag_walk_bind(s->walk, &s->led);
	}
	return s->walk;
}

const struct kgenome_cfg_obj *kgenome_diag_walk_blocks(const struct kgenome_diag_walk *wk)
{
	return wk && wk->built && wk->g ? wk->g : NULL;
}

int kgenome_diag_walk_is_of(const struct kgenome_diag_walk *wk, const uint8_t *base, uint64_t size)
{
	return wk && wk->built && base && wk->base == base && wk->size == size;
}
