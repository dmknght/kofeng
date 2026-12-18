/*
 * objctx_emu_rebuild.c - routine v2 of "unpack with the emulator" (KOF_EMU_ONLY, the viewer's button;
 * design_emu_routine_v2.md on design_emu_products.md): the run's events go to ONE dispatch (oc_emu_dispatch), and what
 * the case decided is captured ONCE, at its done point, from the emulator's memory into the child.
 *
 *   UNPACK   captured at the handover (the run stopped there): the parent's layout with every written byte in place,
 *            entry = the handover target - or, when the target is an allocation holding a header the loader reads
 *            (kgenome_elf_rebuild / a PE header), that image alone, as the host's EMBEDDED child. A PE target in the
 *            parent's layout is the image main's dump assembles (memory layout, the handover's entry:
 *            objctx_emu_gather.c) with what the run wrote outside the layout appended (oc_emu_image_extras).
 *   DECRYPT  captured at the run's end: the parent with the end state of its written regions overwritten in place
 *            (an ELF segment that ends the file grows by its bss; a PE section written past its raw bytes grows, the
 *            file after it moves: rb_build_pe), each program allocation's written run one section of its exact length,
 *            each buffer an EXPORT_CALL captured one section.
 *   NONE     no child; the stop reason says why.
 *
 * During the run nothing is copied but an EXPORT_CALL's buffer (once, exact, before the guest may reuse it) and, when the
 * host asked for them (kof_scan_option.emu_dumps), a snapshot of the written memory where each layer begins (emu_dump_take):
 * one RAW child each, with that layer's start as its entry, scanned apart from the reconstructed child. The regions are
 * labelled by the emulator (kgenome_emu_set_events). Every byte of a child is written once, from its source (the parent's
 * buffer, the emulator's page, an export copy): kof_stats.emu_rebuild_copied against emu_rebuild_bytes. The tables grow
 * with use and are charged to the ledger; there is no fixed count on this path.
 */
#define _GNU_SOURCE

#include "../kofcore/kofdebug.h"
#include "objctx_emu_rebuild.h"
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <genotype/image/elf_rebuild.h>
#include <decompressors/ovba.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int oc_emu_decomp(void *user, struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq);

static int rb_grow(void **p, uint32_t *cap, uint32_t n, size_t esz)
{
	void *t;
	uint32_t m;

	if (n < *cap)
		return 1;
	m = *cap ? *cap * 2u : 16u;
	t = realloc(*p, (size_t)m * esz);
	if (!t)
		return 0;
	*p = t;
	*cap = m;
	return 1;
}

static int rb_piece_add(struct oc_rb_piece **pc, uint32_t *n, uint32_t *cap, uint64_t dst, const uint8_t *src, uint64_t len)
{
	if (!rb_grow((void **)pc, cap, *n, sizeof **pc))
		return 0;
	(*pc)[*n].dst = dst;
	(*pc)[*n].src = src;
	(*pc)[*n].n = len;
	(*n)++;
	return 1;
}

int oc_rb_cmp(const void *a, const void *b)
{
	const struct oc_rb_piece *x = a, *y = b;

	return x->dst < y->dst ? -1 : x->dst > y->dst;
}

/* The extra section of mapping v (made on first use). */
/* The section a written run of region `v` goes into: the one it continues, else a new one (sparse writes stay
 * apart: design 4, R6). */
static struct oc_rb_extra *rb_extra_of(struct oc_rb *r, uint32_t v, uint64_t va, uint64_t end)
{
	uint32_t i;

	for (i = r->n_x; i--; )
		if (r->x[i].vma == v && r->x[i].hi == va)
			break;
	if (i == (uint32_t)-1) {
		if (!rb_grow((void **)&r->x, &r->cap_x, r->n_x, sizeof *r->x))
			return NULL;
		i = r->n_x++;
		memset(&r->x[i], 0, sizeof r->x[i]);
		r->x[i].vma = v;
		r->x[i].lo = va;
		r->x[i].hi = end;
		return &r->x[i];
	}
	r->x[i].hi = end;
	return &r->x[i];
}

/* Fill dst[0..n) from the sorted, disjoint pieces and, in the gaps, from base (or leave zero). Each byte once. */
uint64_t oc_rb_fill(uint8_t *dst, uint64_t n, const struct oc_rb_piece *pc, uint32_t np, uint64_t shift,
			const uint8_t *base, uint64_t base_n)
{
	uint64_t at = 0, copied = 0;
	uint32_t i;

	for (i = 0; i <= np; i++) {
		uint64_t to = i < np ? pc[i].dst - shift : n;

		if (to > n)
			to = n;
		if (base && at < to && at < base_n) {
			uint64_t k = (to < base_n ? to : base_n) - at;

			memcpy(dst + at, base + at, (size_t)k);
			copied += k;
		}
		if (i == np)
			break;
		if (pc[i].dst - shift + pc[i].n > n || pc[i].dst < shift)
			continue;
		if (pc[i].dst - shift < at)
			continue;               /* overlapping: the earlier keeps it (DATA ranges are disjoint) */
		memcpy(dst + (pc[i].dst - shift), pc[i].src, (size_t)pc[i].n);
		copied += pc[i].n;
		at = pc[i].dst - shift + pc[i].n;
	}
	return copied;
}

/*
 * Place one written range [va, va+n) of src (end state) by its REGION LABEL (the emulator's, emu_layer.c): a program
 * allocation (label > n_layout) is a section of its own run; a range of the parent's layout (1..n_layout) is written
 * over the parent at its file offset (PE: past the raw bytes, inside the section's memory, a tail piece of that
 * section, rb_build_pe); past
 * an ELF segment's file bytes inside its memory is that segment's bss: the file grows when the segment ends it, else
 * the bytes are counted and dropped (finding E-ELF-BSS); label 0 (stack, host pages, unmapped) is no region.
 */
static int rb_place(struct oc_rb *r, const struct oc_rb_lay *L, uint32_t nl, uint64_t file_n, uint64_t va, const uint8_t *src,
		    uint64_t n, uint32_t label)
{
	if (!label) {
		r->dropped += n;
		return 1;
	}
	if (label > nl) {
		struct oc_rb_extra *x = rb_extra_of(r, label, va, va + n);

		return x && rb_piece_add(&r->xp, &r->n_xp, &r->cap_xp, va, src, n);
	}
	{
		const struct oc_rb_lay *l = &L[label - 1u];
		uint64_t in = va - l->lo, k = n;
		uint32_t j;

		if (va < l->lo || va >= l->hi)
			return 1;
		/* A RANGE THAT CROSSES THE END of its layout range goes on into the range that holds the next byte: two sections
		 * or segments on one page carry the page's one label, and the bytes past the first were counted bss_out and lost
		 * (EMU-RB-STRADDLE, tests/unit/emu_routine_v2.c CST). With no range there, the rules below apply as before. */
		if (n > l->hi - va)
			for (j = 0; j < nl; j++)
				if (j != label - 1u && L[j].lo <= l->hi && l->hi < L[j].hi)
					return rb_place(r, L, nl, file_n, va, src, l->hi - va, label) &&
					       rb_place(r, L, nl, file_n, l->hi, src + (l->hi - va), n - (l->hi - va), j + 1u);
		if (in < l->fsz) {
			if (in + k > l->fsz)
				k = l->fsz - in;
			if (!rb_piece_add(&r->pc, &r->n_pc, &r->cap_pc, l->off + in, src, k))
				return 0;
			in += k;
			src += k;
			k = n - k;
		}
		if (!k)
			return 1;
		if (r->is_pe && r->tail) {
			const uint64_t tva = va + (n - k);

			/* PE: past the raw bytes inside the section's memory - the section's own (rb_build_pe) */
			if (in + k > l->hi - l->lo) {
				r->bss_out += in + k - (l->hi - l->lo);
				k = l->hi - l->lo - in;
			}
			if (!rb_piece_add(&r->tp, &r->n_tp, &r->cap_tp, tva, src, k))
				return 0;
			if (in + k > r->tail[label - 1u])
				r->tail[label - 1u] = in + k;
			return 1;
		}
		if (!r->is_pe && l->off + l->fsz == file_n) {
			if (!rb_piece_add(&r->pc, &r->n_pc, &r->cap_pc, l->off + in, src, k))
				return 0;
			if (l->off + in + k > r->grow_end) {
				r->grow_end = l->off + in + k;
				r->grow_ph = l->ph;
			}
			return 1;
		}
		r->bss_out += k;
		return 1;
	}
}

static void rb_free(struct oc_rb *r)
{
	free(r->pc);
	free(r->xp);
	free(r->x);
	free(r->tp);
	free(r->sk);
	free(r->tail);
}

/* The bytes of extra section x, made once: the pieces at their place, zero between. */
uint8_t *oc_rb_extra_bytes(struct oc_rb *r, const struct oc_rb_extra *x, uint64_t *copied)
{
	uint8_t *b = calloc(1, (size_t)(x->hi - x->lo ? x->hi - x->lo : 1u));
	uint32_t i;

	if (!b)
		return NULL;
	for (i = 0; i < r->n_xp; i++)
		if (r->xp[i].dst >= x->lo && r->xp[i].dst + r->xp[i].n <= x->hi) {
			memcpy(b + (r->xp[i].dst - x->lo), r->xp[i].src, (size_t)r->xp[i].n);
			*copied += r->xp[i].n;
		}
	return b;
}

/* ---- the run: the layout the regions are labelled against, the events, the export buffers ---- */

/*
 * Before a forced run: the parent's layout (ELF PT_LOAD, PE sections, relative to the run's base, which the emulator
 * adds) and the callback. Answers 0 when the table could not be had (refused, said): the run is then ordinary.
 */
int oc_emu_v2_begin(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu_events *ev)
{
	uint32_t i, n = 0, cap;

	oc_emu_v2_end(sc);
	cap = !oc_emu_is_image(ctx) ? (ctx->vseg ? ctx->n_vseg : 1u)
	      : ctx->format == KOF_FMT_PE ? kof_pe(ctx)->sec_count : kof_elf(ctx)->seg_count;
	sc->emu.v2.layout = calloc((size_t)cap + 1u, sizeof *sc->emu.v2.layout);
	if (!sc->emu.v2.layout) {
		oc_scan_limit(sc);
		return 0;
	}
	if (!oc_emu_is_image(ctx)) {
		n = oc_emu_raw_layout(ctx, kof_src_buf(sc->cur.src), sc->emu.v2.layout, cap);
	} else if (ctx->format == KOF_FMT_PE) {
		const struct kgenome_pe_info *pi = kof_pe(ctx);

		for (i = 0; i < pi->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const uint64_t sz = pi->sec[i].mem_size > pi->sec[i].file_size ? pi->sec[i].mem_size : pi->sec[i].file_size;

			sc->emu.v2.layout[n].lo = pi->sec[i].mem_rva;
			sc->emu.v2.layout[n].hi = pi->sec[i].mem_rva + sz;
			n++;
		}
	} else {
		const struct kgenome_elf_info *ei = kof_elf(ctx);

		for (i = 0; i < ei->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
			if (ei->seg[i].type != 1u)
				continue;
			sc->emu.v2.layout[n].lo = ei->seg[i].mem_addr;
			sc->emu.v2.layout[n].hi = ei->seg[i].mem_addr + ei->seg[i].mem_size;
			n++;
		}
		if (!n) {                       /* flat: the whole file at the base */
			sc->emu.v2.layout[0].lo = 0;
			sc->emu.v2.layout[0].hi = kof_src_buf(sc->cur.src).n;
			n = 1;
		}
	}
	sc->emu.v2.n_layout = n;
	sc->emu.v2.state = OC_EMU_CASE_NONE;
	ev->fn = oc_emu_event;
	ev->decomp = oc_emu_decomp;
	ev->user = sc;
	ev->layout = sc->emu.v2.layout;
	ev->n_layout = n;
	ev->base = 0;
	(void)oc_emu_obs_begin(sc, ev);         /* refused: the run goes on unobserved, and the object says it was cut */
	return 1;
}

/* A decompression the guest asked for (RtlDecompressBuffer): decoded here, by the algorithm kuncoat has for the format. */
struct oc_decomp_out { struct kgenome_emu *e; uint64_t dst, cap, n; };

static int oc_decomp_sink(void *user, const uint8_t *p, uint32_t n)
{
	struct oc_decomp_out *o = user;

	if (n > o->cap - o->n || !kgenome_emu_write(o->e, o->dst + o->n, p, n))
		return 0;                       /* the guest's buffer is the bound: stop, the stream does not fit */
	o->n += n;
	return 1;
}

static int oc_emu_decomp(void *user, struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq)
{
	struct kof_scanner *sc = user;
	struct oc_decomp_out o = { e, rq->dst, rq->dst_cap, 0 };
	uint64_t done = 0, k;
	uint8_t *in;
	int r;

	KOF_TRACE("[decomp] format=%u in=%llu cap=%llu\n", rq->format, (unsigned long long)rq->src_n, (unsigned long long)rq->dst_cap);
	/* The output goes to guest memory only: a PE in it comes back as a child (EMU-J7), plain text is read as bytes of whatever
	 * capture holds it later, never as a string value of its own (EMU-STRING-BUILD, objctx_emu_gather.c). */
	if ((rq->format & 0xffu) != 2u)         /* COMPRESSION_FORMAT_LZNT1: the one coding kuncoat has for this call */
		return 0;
	if (rq->src_n > sc->ledger.obj_cap) {   /* a size the guest chose: the object's bound, and said */
		oc_scan_limit(sc);
		return -1;
	}
	in = malloc(rq->src_n ? (size_t)rq->src_n : 1u);
	if (!in)
		return -1;
	for (k = 0; k < rq->src_n; ) {
		const uint32_t c = rq->src_n - k > 0x10000u ? 0x10000u : (uint32_t)(rq->src_n - k);

		if (!kgenome_emu_read(e, rq->src + k, in + k, c)) {
			free(in);
			return -1;
		}
		k += c;
	}
	scan_charge(sc, rq->src_n);
	r = kuncoat_lznt1_decode(in, rq->src_n, oc_decomp_sink, &o, &done) == KUNCOAT_OK ? 1 : -1;
	oc_scan_release(sc, rq->src_n);
	free(in);
	rq->produced = o.n;
	KOF_TRACE("[decomp] answer=%d produced=%llu\n", r, (unsigned long long)o.n);
	return r;
}

void oc_emu_v2_end(struct kof_scanner *sc)
{
	uint32_t i;

	oc_emu_obs_end(sc);                     /* before the case below is wiped: the profile reads it */
	for (i = 0; i < sc->emu.v2.n_exp; i++)
		free(sc->emu.v2.exp[i].p);
	free(sc->emu.v2.exp);
	for (i = 0; i < sc->emu.v2.n_dump; i++) {
		free(sc->emu.v2.dump[i].p);
		free(sc->emu.v2.dump[i].rg);
	}
	free(sc->emu.v2.dump);
	free(sc->emu.v2.layout);
	oc_scan_release(sc, sc->emu.v2.v2_held);
	memset(&sc->emu.v2, 0, sizeof sc->emu.v2);
}

/* An EXPORT_CALL's buffer, once, exact, now - it may be wiped before the run ends (design 3, R2). */
static int oc_emu_export_take(struct kof_scanner *sc, struct kgenome_emu *e, uint64_t va, uint64_t n)
{
	uint8_t *p;
	uint64_t o;

	if (!n || n > sc->ledger.obj_cap)
		return 0;
	if (!rb_grow((void **)&sc->emu.v2.exp, &sc->emu.v2.cap_exp, sc->emu.v2.n_exp, sizeof *sc->emu.v2.exp))
		return 0;
	p = malloc((size_t)n);
	if (!p)
		return 0;
	for (o = 0; o < n; ) {
		const uint32_t k = n - o > 0x10000u ? 0x10000u : (uint32_t)(n - o);

		if (!kgenome_emu_read(e, va + o, p + o, k))
			memset(p + o, 0, k);    /* an unmapped part reads as zero, as the call would have failed there */
		o += k;
	}
	scan_charge(sc, n);
	sc->emu.v2.v2_held += n;
	sc->emu.v2.exp[sc->emu.v2.n_exp].va = va;
	sc->emu.v2.exp[sc->emu.v2.n_exp].n = n;
	sc->emu.v2.exp[sc->emu.v2.n_exp].p = p;
	sc->emu.v2.n_exp++;
	return 1;
}

/*
 * A DUMP AT A LAYER (kof_scan_option.emu_dumps): everything the run has written so far, exactly, each range at its guest address. The ranges are
 * the run's END state as of NOW (kgenome_emu_next_wrange), which is the point: the next layer may wipe or overwrite what this one decoded.
 * KOF_EMU_DUMP_MAX is a DoS bound on the number of snapshots (a guest chooses how many layers it has); the bytes of each are bounded by the
 * object cap and charged to the ledger; one equal to the one before is not kept twice. A refusal is said (oc_scan_limit), never silent.
 */
#define KOF_EMU_DUMP_MAX 32u

/* The range tables of two snapshots of one count are the same, field by field (a struct compare would read its padding). */
static int emu_dump_same_ranges(const struct oc_emu_dump *a, const struct oc_emu_dump *b)
{
	uint32_t k;

	for (k = 0; k < a->nrg; k++)
		if (a->rg[k].off != b->rg[k].off || a->rg[k].len != b->rg[k].len || a->rg[k].va != b->rg[k].va ||
		    a->rg[k].code != b->rg[k].code)
			return 0;
	return 1;
}

static void emu_dump_take(struct kof_scanner *sc, struct kgenome_emu *e, uint64_t at, uint64_t insn)
{
	struct oc_emu_dump d;
	uint64_t it = 0, va, len, o = 0, total = 0;
	const uint8_t *bytes;
	uint32_t label, nrg = 0, k = 0;

	while (kgenome_emu_next_wrange(e, &it, &va, &bytes, &len, &label)) {
		total += len;
		nrg++;
	}
	if (!total)
		return;
	if (total > sc->ledger.obj_cap || sc->emu.v2.n_dump >= KOF_EMU_DUMP_MAX ||
	    !rb_grow((void **)&sc->emu.v2.dump, &sc->emu.v2.cap_dump, sc->emu.v2.n_dump, sizeof *sc->emu.v2.dump)) {
		oc_scan_limit(sc);
		return;
	}
	memset(&d, 0, sizeof d);
	d.p = malloc((size_t)total);
	d.rg = calloc(nrg, sizeof *d.rg);
	if (!d.p || !d.rg) {
		free(d.p);
		free(d.rg);
		oc_scan_limit(sc);
		return;
	}
	for (it = 0; k < nrg && kgenome_emu_next_wrange(e, &it, &va, &bytes, &len, &label); k++) {
		memcpy(d.p + o, bytes, (size_t)len);
		d.rg[k] = (struct oc_emu_dump_rng){ o, len, va, at >= va && at - va < len };
		o += len;
	}
	d.nrg = k;
	d.n = o;
	d.insn = insn;
	d.at = at;              /* this layer's own start: the child's entry (kof_scan_emu_files_out), EMU-DUMP-ENTRY */
	if (sc->emu.v2.n_dump) {
		const struct oc_emu_dump *q = &sc->emu.v2.dump[sc->emu.v2.n_dump - 1u];

		/* the same snapshot is the same bytes over the same ranges at the same addresses AND the same start: a layer that begins
		 * elsewhere over unchanged memory is a layer of its own (EMU-DUMP-IDENTITY, tests/unit/emu_routine_v2.c CI) */
		if (q->n == d.n && q->nrg == d.nrg && q->at == d.at && !memcmp(q->p, d.p, (size_t)d.n) && emu_dump_same_ranges(q, &d)) {
			free(d.p);
			free(d.rg);
			return;
		}
	}
	scan_charge(sc, d.n);
	sc->emu.v2.v2_held += d.n;
	sc->emu.v2.dump[sc->emu.v2.n_dump++] = d;
}

/* The callback the emulator calls with each event: the dispatch's answer, and what CAPTURE needs now. */
/* The run wrote an executable image into a program allocation (a region label past the parent's layout, the range
 * starting MZ or \177ELF): what a RUN_END is told (oc_emu_dispatch, note 3). Any other write there (a memset, a buffer)
 * is not a product: tests/unit/emu_routine_v2.c C3, C3e. */
static int emu_wrote_allocation(const struct kof_scanner *sc, struct kgenome_emu *e)
{
	uint64_t it = 0, va, len;
	const uint8_t *bytes;
	uint32_t label;

	while (kgenome_emu_next_wrange(e, &it, &va, &bytes, &len, &label))
		if (label > sc->emu.v2.n_layout && len >= 4u && ((bytes[0] == 'M' && bytes[1] == 'Z') || !memcmp(bytes, "\177ELF", 4)))
			return 1;
	return 0;
}

uint32_t oc_emu_event(void *user, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev)
{
	struct kof_scanner *sc = user;
	const int flag = ev->kind == KGENOME_EMU_EV_RUN_END ? emu_wrote_allocation(sc, e) : ev->from_written;
	uint32_t next, act = oc_emu_dispatch(ev->kind, flag, sc->emu.v2.state, &next);

	if (next != sc->emu.v2.state) {
		sc->emu.v2.decided_by = ev->kind;
		sc->emu.v2.decided_insn = ev->insn;
	}
	if (ev->kind == KGENOME_EMU_EV_HANDOFF && act == KGENOME_EMU_ACT_CAPTURE_STOP) {
		sc->emu.v2.handoff_at = ev->at;
		sc->emu.v2.handoff_from = ev->from_label;
		sc->emu.v2.handoff_to = ev->to_label;
	}
	/* where the last layer began to run: the entry of a decrypt-in-place product (a decrypt case ends with no handover; PE:
	 * rb_build_pe, ELF: oc_emu_rebuild). It is not a fact that the program patched its EP or ran back to it: those need
	 * carriers of their own (emu_adv_tree.c EMU-J2, EMU-J3, not buildable yet). */
	if (ev->kind == KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION && next != OC_EMU_CASE_UNPACK)
		sc->emu.v2.exec_at = ev->at;
	/* KNOWN DEFECT EMU-SNAP-CAND (2026-12-15, M) [sev M]: a snapshot is taken at every LAYER event, and the event fires at a CANDIDATE, before the
	 * SETTLE rule (kgenome_emu_lay_fetch) knows whether it is a layer or its decoder's own loop tail. Trigger: msfvenom shikata_ga_nai / x86_poly ELF.
	 * Effect: 14 / 13 snapshots, 7 of them loop tails, 1 holding the decoded payload (the others 1.7-72.7 % of the end state); a scan per snapshot is
	 * 13 scans for one answer. Reproducer: /mnt/games/normtest/msfenc/msfsnap s/shikata_ga_nai (snap.txt). Fix: report the layer when it is TAKEN
	 * (lay_take), take the snapshot there, and scan only the last layer of a nest (or its end state) plus a header-bearing image. */
	if (sc->obj.emu.dumps && (ev->kind == KGENOME_EMU_EV_HANDOFF || ev->kind == KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION))
		emu_dump_take(sc, e, ev->at, ev->insn);
	if (ev->kind == KGENOME_EMU_EV_EXPORT_CALL && act == KGENOME_EMU_ACT_CAPTURE &&
	    !oc_emu_export_take(sc, e, ev->buf, ev->len))
		oc_scan_limit(sc);              /* the buffer could not be kept: said */
	KOF_TRACE("[dispatch] event=%u written=%d case %u -> %u action=%u insn=%llu\n", ev->kind, ev->from_written,
		  sc->emu.v2.state, next, act, (unsigned long long)ev->insn);
	sc->emu.v2.state = next;
	return act;
}

/* ---- the capture ---- */

static int emu_rd_v2(void *user, uint64_t va, void *dst, uint32_t n)
{
	return kgenome_emu_read(user, va, dst, n);
}

/*
 * The in-memory image at the handover target: the nearest page at or below the target (the target is in a program
 * allocation) that starts with a header the loader reads and whose image covers the target (ELF: kgenome_elf_rebuild; PE: its
 * SizeOfImage). Built once and pushed by the host as an EMBEDDED child after the module's turn
 * (kof_scan_emu_files_out). 1 when there was one.
 *
 * The header need not open the target's own allocation: an ELF loader maps each segment on its own, so the header is
 * in the first segment's mapping and the entry in the text segment's (measured: 46 of 50 UPX ELF samples of the packed
 * corpus have a header within 64 pages below the handover target). The walk is bounded to RB_HDR_PAGES pages: a cost
 * bound, and a target with no header inside it is an allocation without an image (the parent's layout is captured).
 */
#define RB_HDR_PAGES 256u

static int rb_handoff_image(struct kof_scanner *sc, struct kgenome_emu *e, uint32_t n_layout, uint64_t at,
			    uint64_t *copied, uint64_t *bytes)
{
	uint64_t pg = at & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint32_t k;

	for (k = 0; k < RB_HDR_PAGES; k++, pg -= KGENOME_EMU_PAGE) {
		uint8_t hdr[0x400];
		uint8_t *file = NULL;
		uint64_t flen = 0, lo = 0, hi = 0;

		if (pg < KGENOME_EMU_PAGE || !kgenome_emu_read(e, pg, hdr, 0x40))
			break;
		if (!memcmp(hdr, "\177ELF", 4)) {
			if (!kgenome_elf_rebuild(pg, emu_rd_v2, e, sc->ledger.obj_cap, &file, &flen, &lo, &hi))
				continue;
			if (at < lo || at >= hi) {
				free(file);
				continue;
			}
		} else if (hdr[0] == 'M' && hdr[1] == 'Z') {
			uint32_t lf = kof_ld_le32(hdr + 0x3c), soi;

			if (lf > sizeof hdr - 0x60 || !kgenome_emu_read(e, pg, hdr, sizeof hdr) || memcmp(hdr + lf, "PE\0\0", 4))
				continue;
			soi = kof_ld_le32(hdr + lf + 24 + 56);
			if (!soi || soi > sc->ledger.obj_cap || at - pg >= soi)
				continue;
			file = malloc(soi);
			if (!file)
				continue;
			if (!kgenome_emu_read(e, pg, file, soi)) {
				free(file);
				continue;
			}
			flen = soi;
		} else {
			continue;
		}
		(void)n_layout;
		if (sc->emu.n_rgn >= KOF_EMU_RGN_MAX) {
			free(file);
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);
			return 0;
		}
		sc->emu.rgn[sc->emu.n_rgn].p = file;
		sc->emu.rgn[sc->emu.n_rgn].own = file;
		sc->emu.rgn[sc->emu.n_rgn].va = pg;
		sc->emu.rgn[sc->emu.n_rgn].n = flen;
		sc->emu.rgn[sc->emu.n_rgn].kind = KOF_EMU_RGN_HOSTFILE;
		sc->emu.n_rgn++;
		*copied += flen;
		*bytes += flen;
		return 1;
	}
	return 0;
}

/*
 * PE IN FILE LAYOUT (design 4: every written byte at its place, once). `b` is the file the child starts from (the
 * parent, or the image a dump assembled), `pi` its parse. Written over it: the raw overlays (r->pc, file offsets);
 * a section's TAIL, bytes written past its raw bytes inside its memory (r->tp, r->tail): the section's raw data grows
 * to the end of the tail, in place, and every later byte of the file moves by that growth rounded to FileAlignment
 * (a section with no raw bytes, or whose growth would run into another section's raw bytes, gets its raw data at the
 * end of the file instead); each extra (an allocation's written run, an export buffer) one section of its EXACT
 * length at the end of the file, VirtualAddress = its address less the base when that is above everything else, else
 * the next free one (counted: moved). The header grows by whole FileAlignment units when the new rows need it.
 * Answers the bytes (malloc'd) and *out_n, or NULL.
 */
struct rb_pe_sec { uint64_t off, fsz, nsz, noff; int grow, app; };
struct rb_bp { uint64_t at, d; };

static int rb_bp_cmp(const void *a, const void *b)
{
	const struct rb_bp *x = a, *y = b;

	return x->at < y->at ? -1 : x->at > y->at;
}

static int rb_x_cmp(const void *a, const void *b)
{
	const struct oc_rb_extra *x = a, *y = b;

	return x->lo < y->lo ? -1 : x->lo > y->lo;
}

/* where old file offset o lands: o plus every move at or before it */
static uint64_t rb_newoff(const struct rb_bp *bp, uint32_t nb, uint64_t o)
{
	uint64_t d = 0;
	uint32_t i;

	for (i = 0; i < nb && bp[i].at <= o; i++)
		d += bp[i].d;
	return o + d;
}


static uint8_t *rb_build_pe(struct oc_rb *r, const struct kgenome_pe_info *pi, const struct oc_rb_lay *L, kof_buf b,
			    uint64_t base, uint64_t *out_n, uint64_t *copied)
{
	const uint32_t nsec = pi->sec_count;   /* what the table holds: nsec is the header's count after clamping, and sec[] is filled only up to sec_count (a smaller caller cap, a table cut by the file end) */
	const uint64_t fa = pi->file_align >= 16u && !(pi->file_align & (pi->file_align - 1u)) && pi->file_align <= 0x10000u
			    ? pi->file_align : 0x200u;
	const uint64_t sa = pi->section_align >= 16u && !(pi->section_align & (pi->section_align - 1u)) ? pi->section_align
			    : 0x1000u;
	const uint64_t opt = pi->lfanew + 24u, tab = opt + pi->opt_size;
	struct rb_pe_sec *S = calloc((size_t)nsec + 1u, sizeof *S);
	struct rb_bp *bp = calloc((size_t)nsec + 2u, sizeof *bp);
	uint64_t first = b.n, need, n1, at, vend = 0, nx = r->n_x;
	uint32_t i, j, nb = 0, n_app = 0, pi_ = 0;
	uint8_t *o = NULL;

	if (!S || !bp || tab > b.n)
		goto out;
	if (nx > 0xffffu - nsec) {
		for (i = (uint32_t)(0xffffu - nsec); i < r->n_x; i++)
			r->unknown += r->x[i].hi - r->x[i].lo;
		nx = 0xffffu - nsec;
	}
	if (r->n_x > 1u)   /* r->x is NULL with no extra range (FM-A1) */
		qsort(r->x, r->n_x, sizeof *r->x, rb_x_cmp);
	for (i = 0; i < nsec; i++) {
		const struct kgenome_pe_sec *ps = &pi->sec[i];

		S[i].off = ps->file_off < b.n ? ps->file_off : b.n;
		S[i].fsz = ps->file_size < b.n - S[i].off ? ps->file_size : b.n - S[i].off;
		S[i].nsz = S[i].fsz;
		if (S[i].fsz && S[i].off < first)
			first = S[i].off;
		if (oc_rb_up(ps->mem_rva + (ps->mem_size > ps->file_size ? ps->mem_size : ps->file_size), sa) > vend)
			vend = oc_rb_up(ps->mem_rva + (ps->mem_size > ps->file_size ? ps->mem_size : ps->file_size), sa);
	}
	if (pi->size_of_image > vend)
		vend = oc_rb_up(pi->size_of_image, sa);
	/* 1. the tails: grow in place, or raw data of their own at the end */
	for (i = 0; r->tail && i < nsec; i++) {
		if (r->tail[i] <= S[i].fsz)
			continue;
		S[i].nsz = r->tail[i];
		S[i].grow = S[i].fsz && S[i].off >= first;
		for (j = 0; S[i].grow && j < nsec; j++)
			if (j != i && S[j].fsz && S[j].off > S[i].off && S[j].off < S[i].off + S[i].fsz)
				S[i].grow = 0;  /* hostile overlap: a growth here would split another section */
		if (S[i].grow) {
			bp[nb].at = S[i].off + S[i].fsz;
			bp[nb++].d = oc_rb_up(S[i].nsz - S[i].fsz, fa);
		} else {
			S[i].app = 1;
			n_app++;
		}
	}
	/* 2. the header's room for the new rows */
	need = tab + 40u * ((uint64_t)nsec + nx);
	if (need > first) {
		bp[nb].at = first;
		bp[nb++].d = oc_rb_up(need - first, fa);
	}
	qsort(bp, nb, sizeof *bp, rb_bp_cmp);
	n1 = rb_newoff(bp, nb, b.n);
	/* 3. the end of the file: the appended raw data, aligned, each exact */
	at = n1;
	for (i = 0; i < nsec; i++)
		if (S[i].app) {
			S[i].noff = at = oc_rb_up(at, fa);
			at += S[i].nsz;
		}
	for (i = 0; i < nx; i++) {
		r->x[i].va = at = oc_rb_up(at, fa);   /* va holds the raw offset on this path */
		at += r->x[i].hi - r->x[i].lo;
	}
	o = calloc(1, (size_t)(at ? at : 1u));
	if (!o)
		goto out;
	/* 4. the old file, segment by segment, the overlays in it; each byte once */
	if (r->n_pc > 1u)   /* r->pc is NULL with no patch: qsort's argument is nonnull (FM-A1) */
		qsort(r->pc, r->n_pc, sizeof *r->pc, oc_rb_cmp);
	{
		uint64_t a = 0;

		for (i = 0; i <= nb; i++) {
			const uint64_t c = i < nb ? (bp[i].at < b.n ? bp[i].at : b.n) : b.n;
			uint32_t q0 = pi_;

			if (c < a)
				continue;
			while (pi_ < r->n_pc && r->pc[pi_].dst < c)
				pi_++;
			*copied += oc_rb_fill(o + rb_newoff(bp, nb, a), c - a, r->pc + q0,
					   pi_ - q0, a, b.p + a, c - a);
			a = c;
		}
	}
	/* 5. the tails at their place in their section's raw data */
	for (i = 0; i < r->n_tp; i++) {
		const struct oc_rb_piece *t = &r->tp[i];

		for (j = 0; j < nsec && j < r->n_lay; j++)
			if (t->dst >= L[j].lo && t->dst < L[j].hi)
				break;
		if (j == nsec || j == r->n_lay || (!S[j].grow && !S[j].app)) {
			r->bss_out += t->n;
			continue;
		}
		memcpy(o + (S[j].grow ? rb_newoff(bp, nb, S[j].off) : S[j].noff) + (t->dst - L[j].lo), t->src, (size_t)t->n);
		*copied += t->n;
	}
	/* 6. the extras, each its pieces at their place */
	for (i = 0; i < r->n_xp; i++) {
		for (j = 0; j < nx; j++)
			if (r->xp[i].dst >= r->x[j].lo && r->xp[i].dst + r->xp[i].n <= r->x[j].hi)
				break;
		if (j == nx)
			continue;
		memcpy(o + r->x[j].va + (r->xp[i].dst - r->x[j].lo), r->xp[i].src, (size_t)r->xp[i].n);
		*copied += r->xp[i].n;
	}
	/* 7. the header */
	for (i = 0; i < nsec; i++) {
		uint8_t *row = o + tab + 40u * i;

		if (S[i].app) {
			oc_rb_put32(row + 20, (uint32_t)S[i].noff);
			oc_rb_put32(row + 16, (uint32_t)S[i].nsz);
		} else if (S[i].fsz) {
			oc_rb_put32(row + 20, (uint32_t)rb_newoff(bp, nb, S[i].off));
			if (S[i].grow)
				oc_rb_put32(row + 16, (uint32_t)S[i].nsz);
		}
	}
	for (i = 0; i < nx; i++) {
		uint8_t *row = o + tab + 40u * ((uint64_t)nsec + i);
		const uint64_t len = r->x[i].hi - r->x[i].lo;
		uint64_t rva = r->x[i].lo >= base ? r->x[i].lo - base : 0u;

		if (r->x[i].lo < base || rva < vend || rva + len > 0xffffffffu) {
			rva = vend;
			r->moved++;
		}
		if (r->entry_va >= r->x[i].lo && r->entry_va < r->x[i].hi)
			r->entry_rva = rva + (r->entry_va - r->x[i].lo);
		memcpy(row, r->x[i].vma == ~0u ? ".kofexp" : ".kofmap", 7);
		oc_rb_put32(row + 8, (uint32_t)len);
		oc_rb_put32(row + 12, (uint32_t)rva);
		oc_rb_put32(row + 16, (uint32_t)len);
		oc_rb_put32(row + 20, (uint32_t)r->x[i].va);
		oc_rb_put32(row + 36, r->x[i].vma == ~0u ? 0xc0000040u : 0xe0000060u);
		vend = oc_rb_up(rva + len, sa);
	}
	/* An observed start inside one of the parent's own sections (a layer decoded in place, EMU-PE-INPLACE) is the child's entry as
	 * well: its RVA is its address less the base, as for the ELF child (oc_emu_rebuild). tests/unit/emu_routine_v2.c C2h. */
	for (j = 0; !r->entry_rva && r->entry_va && r->entry_va >= base && j < nsec && j < r->n_lay; j++)
		if (r->entry_va >= L[j].lo && r->entry_va < L[j].hi && r->entry_va - base <= 0xffffffffu)
			r->entry_rva = r->entry_va - base;
	if (r->entry_rva)
		oc_rb_put32(o + opt + 16, (uint32_t)r->entry_rva);
	oc_rb_put16(o + pi->lfanew + 6, (uint16_t)(nsec + nx));
	oc_rb_put32(o + opt + 56, (uint32_t)vend);
	if (need > first)
		oc_rb_put32(o + opt + 60, (uint32_t)rb_newoff(bp, nb, first));
	if (pi->cert_off && pi->cert_off < b.n && pi->n_dirs > 4u)
		oc_rb_put32(o + opt + (pi->pe32_plus ? 112u : 96u) + 32u, (uint32_t)rb_newoff(bp, nb, pi->cert_off));
	*out_n = at;
out:
	free(S);
	free(bp);
	return o;
}

/* The buffers EXPORT_CALL captured, each an extra section of its own. 0 on an allocation failure. */
static int rb_exports(struct kof_scanner *sc, struct oc_rb *r)
{
	uint32_t i;

	for (i = 0; i < sc->emu.v2.n_exp; i++) {
		struct oc_rb_extra *x = rb_extra_of(r, ~0u, sc->emu.v2.exp[i].va, sc->emu.v2.exp[i].va + sc->emu.v2.exp[i].n);

		if (!x || !rb_piece_add(&r->xp, &r->n_xp, &r->cap_xp, sc->emu.v2.exp[i].va, sc->emu.v2.exp[i].p,
					sc->emu.v2.exp[i].n))
			return 0;
		if (x->lo != sc->emu.v2.exp[i].va)
			x->lo = sc->emu.v2.exp[i].va;
	}
	return 1;
}

/* A written range inside one an image child holds already (rb_alloc_images). */
static int rb_skipped(const struct oc_rb *r, uint64_t va, uint64_t len)
{
	uint32_t i;

	for (i = 0; i < r->n_sk; i++)
		if (va >= r->sk[i].dst && va + len <= r->sk[i].dst + r->sk[i].n)
			return 1;
	return 0;
}

/* One run of an allocation the run wrote (contiguous written ranges of one label) that starts with a PE or ELF header, made a child of its own.
 * As the image a loader would have mapped when rb_handoff_image finds one at its start; else the run's bytes exactly as they are, a file the
 * run dropped (KOF_EMU_RGN_FILE: the module hands it over as an UNPACK child, emu_harvest.h). The same bytes twice are one child. */
/* A PE the run holds at `va` for `n` written bytes: is it laid out in MEMORY (a loader's image: every section at its VirtualAddress, so the run reaches
 * the end of the last one) or a FILE (the run stops where the file does, before the sections' virtual ends)? A header with no section table, or a table
 * past the first 0x400 bytes, reads as an image (what rb_handoff_image has always taken it for). */
static int rb_pe_in_memory(struct kgenome_emu *e, uint64_t va, uint64_t n)
{
	uint8_t h[0x400];
	const uint32_t got = (uint32_t)(n < sizeof h ? n : sizeof h);  /* every test below reads only these bytes (EMU-PE-HEADER, H5) */
	uint64_t need = 0;
	uint32_t lf, tab, i, ns;

	if (n < 0x40u || !kgenome_emu_read(e, va, h, got))
		return 1;
	lf = kof_ld_le32(h + 0x3c);
	if (lf > got - 0x18u || memcmp(h + lf, "PE\0\0", 4))
		return 1;
	ns = kof_ld_le16(h + lf + 6);
	tab = lf + 24u + kof_ld_le16(h + lf + 20);
	/* a table the run does not hold whole is no evidence of a layout: read as an image, the default above */
	if ((uint64_t)tab + 40u * (uint64_t)ns > n)
		return 1;
	for (i = 0; i < ns && tab + 40u * (i + 1u) <= got; i++) {
		const uint64_t end = (uint64_t)kof_ld_le32(h + tab + 40u * i + 12) + kof_ld_le32(h + tab + 40u * i + 16);

		if (end > need)
			need = end;
	}
	return n >= need;
}

static void rb_run_child(struct kof_scanner *sc, struct kgenome_emu *e, struct oc_rb *r, uint64_t va, uint64_t end, uint64_t *copied, uint64_t *bytes)
{
	const uint32_t n0 = sc->emu.n_rgn;
	uint64_t cp = 0, by = 0, n = end - va;
	struct kof_emu_rgn *g;
	uint8_t *buf;
	uint32_t q;

	uint8_t magic[2] = { 0, 0 };

	(void)kgenome_emu_read(e, va, magic, 2u);
	/* KNOWN DEFECT EMU-EXPORT-CHILD-ALTERED (2026-12-16, R) [sev M]: (symptom M) a PE is tested for file vs memory layout (rb_pe_in_memory), an ELF is not:
	 * a file-layout ELF the run wrote is always rebuilt (kgenome_elf_rebuild copies PT_LOAD ranges only), so .symtab/.strtab/.shstrtab come out zero and a
	 * static ET_EXEC loses its section table (bias + shoff misread) - evidence deleted (rule 4). Trigger: memfd loader (varlab K8). Effect: dyn child zero from
	 * 55296 (5119 B); static child 1784 B short. Reproducer: /mnt/games/normtest/varlab/tools/vkid /mnt/games/normtest/varlab/eng/databases /mnt/games/normtest/varlab/corpus/eragon.dyn.plain.K8 3. Fix: an ELF file-layout
	 * test (the run holds e_shoff + e_shnum*e_shentsize, every p_offset inside it) takes the run's bytes as they are. */
	if ((magic[0] != 'M' || rb_pe_in_memory(e, va, n)) && rb_handoff_image(sc, e, 0, va, &cp, &by) && sc->emu.n_rgn > n0) {
		g = &sc->emu.rgn[n0];
	} else {
		if (n > sc->ledger.obj_cap || n > 0xffffffffu || sc->emu.n_rgn >= KOF_EMU_RGN_MAX) {
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);
			return;
		}
		buf = malloc((size_t)n);
		if (!buf || !kgenome_emu_read(e, va, buf, (unsigned)n)) {
			free(buf);
			return;
		}
		g = &sc->emu.rgn[n0];
		g->p = g->own = buf;
		g->va = va;
		g->n = n;
		/* The first file is the object's UNPACK child; the module folds same-level children into one (oc_kid_key:
		 * one child a parent), so every further one goes out as the host's own EMBEDDED child, one each. */
		g->kind = KOF_EMU_RGN_FILE;
		for (q = 0; q < n0; q++)
			if (sc->emu.rgn[q].kind == KOF_EMU_RGN_FILE)
				g->kind = KOF_EMU_RGN_HOSTFILE;
		sc->emu.n_rgn++;
		cp = by = n;
	}
	(void)rb_piece_add(&r->sk, &r->n_sk, &r->cap_sk, va, NULL, n);
	for (q = 0; q < n0 && !(sc->emu.rgn[q].n == g->n && !memcmp(sc->emu.rgn[q].p, g->p, (size_t)g->n)); q++)
		;
	if (q < n0) {
		free(g->own);
		sc->emu.n_rgn = n0;                             /* the same bytes again */
		return;
	}
	*copied += cp;
	*bytes += by;
}

/* Each run of program-allocation memory the run wrote (contiguous written ranges of one label) that begins with an executable
 * header, not inside an image child already made: `fn` on [va, end). The one test of "an image the run left in an allocation",
 * for the capture (rb_alloc_images) and for the scan point (rb_scan_images). */
typedef void (*rb_image_fn)(struct kof_scanner *sc, struct kgenome_emu *e, void *u, uint64_t va, uint64_t end);
static void rb_alloc_image_runs(struct kof_scanner *sc, struct kgenome_emu *e, const struct oc_rb *r, rb_image_fn fn, void *u)
{
	uint64_t it = 0, va, len, run = 0, end = 0;
	uint32_t label, run_label = 0;
	const uint8_t *p;

	while (kgenome_emu_next_wrange(e, &it, &va, &p, &len, &label)) {
		if (run && va == end && label == run_label) {
			end = va + len;                         /* the run goes on */
			continue;
		}
		if (run)
			fn(sc, e, u, run, end);
		run = 0;
		if (label > sc->emu.v2.n_layout && !rb_skipped(r, va, len) && len >= 4u &&
		    ((p[0] == 'M' && p[1] == 'Z') || !memcmp(p, "\177ELF", 4))) {
			run = va;
			run_label = label;
			end = va + len;
		}
	}
	if (run)
		fn(sc, e, u, run, end);
}

struct rb_alloc_acc { struct oc_rb *r; uint64_t *copied, *bytes; };
static void rb_alloc_child(struct kof_scanner *sc, struct kgenome_emu *e, void *u, uint64_t va, uint64_t end)
{
	struct rb_alloc_acc *a = u;

	rb_run_child(sc, e, a->r, va, end, a->copied, a->bytes);
}

/* Each such run a child of its own (rb_run_child), and kept out of the parent's capture. */
static void rb_alloc_images(struct kof_scanner *sc, struct kgenome_emu *e, struct oc_rb *r, uint64_t *copied, uint64_t *bytes)
{
	struct rb_alloc_acc a = { r, copied, bytes };

	rb_alloc_image_runs(sc, e, r, rb_alloc_child, &a);
}

/* Each such run told to the scan point, whatever the case decided (the point is a dummy today: objctx_emu_obs.c). */
static void rb_scan_image(struct kof_scanner *sc, struct kgenome_emu *e, void *u, uint64_t va, uint64_t end)
{
	struct oc_emu_scan_point pt;

	(void)e;
	(void)u;
	memset(&pt, 0, sizeof pt);
	pt.va = va;
	pt.span = end - va;
	pt.at_release = 1;
	oc_emu_scan_image(sc, &pt);
}

/*
 * Steps 1 and 2 of a capture: the parent's layout at the run's base (*L, *nl: memory range and file place of each
 * region) and every written range of the run placed by its label into r. The tables are charged (*table_bytes) and
 * given back by the caller. 0 on an allocation failure.
 */
static int rb_collect(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu *e, uint64_t base,
		      struct oc_rb *r, struct oc_rb_lay **Lp, uint32_t *nlp, uint64_t *table_bytes)
{
	struct oc_rb_lay *L = NULL;
	uint32_t nl = 0, i, label;
	uint64_t it = 0, va, len;
	const uint8_t *bytes;
	kof_buf b = kof_src_buf(sc->cur.src);

	r->is_pe = ctx->format == KOF_FMT_PE;
	if (r->is_pe) {
		const struct kgenome_pe_info *pi = kof_pe(ctx);

		nl = sc->emu.v2.n_layout;
		L = calloc((size_t)nl + 1u, sizeof *L);
		r->tail = calloc((size_t)nl + 1u, sizeof *r->tail);
		r->n_lay = nl;
		for (i = 0; L && i < nl; i++) {
			L[i].lo = base + sc->emu.v2.layout[i].lo;
			L[i].hi = base + sc->emu.v2.layout[i].hi;
			L[i].off = pi->sec[i].file_off;
			L[i].fsz = pi->sec[i].file_size;
		}
	} else {
		const struct kgenome_elf_info *ei = kof_elf(ctx);

		L = calloc((size_t)ei->seg_count + 2u, sizeof *L);
		for (i = 0; L && i < ei->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
			if (ei->seg[i].type != 1u)
				continue;
			L[nl].lo = base + ei->seg[i].mem_addr;
			L[nl].hi = L[nl].lo + ei->seg[i].mem_size;
			L[nl].off = ei->seg[i].file_off;
			L[nl].fsz = ei->seg[i].file_size;
			L[nl].ph = i;
			nl++;
		}
		if (!nl && L) {
			L[0].lo = base;
			L[0].hi = base + b.n;
			L[0].fsz = b.n;
			nl = 1;
		}
	}
	*Lp = L;
	*nlp = nl;
	if (!L || (r->is_pe && !r->tail))
		return 0;
	/* each written range to its region (labels are the emulator's) */
	while (kgenome_emu_next_wrange(e, &it, &va, &bytes, &len, &label))
		if (!rb_skipped(r, va, len) && !rb_place(r, L, nl, b.n, va, bytes, len, label))
			return 0;
	*table_bytes += ((uint64_t)nl + 1u) * sizeof *L + ((uint64_t)nl + 1u) * sizeof(uint64_t) +
			(uint64_t)r->cap_pc * sizeof *r->pc + (uint64_t)r->cap_xp * sizeof *r->xp +
			(uint64_t)r->cap_x * sizeof *r->x + (uint64_t)r->cap_tp * sizeof *r->tp;
	scan_charge(sc, *table_bytes);          /* the tables, for as long as the capture holds them */
	return 1;
}

/*
 * The capture at the done point of the case the dispatch decided (sc->emu.v2.state). Appends to sc->emu.rgn: the
 * child (KOF_EMU_RGN_FILE: a complete file, emu_harvest.h hands it over as it is) and/or the in-memory image
 * (KOF_EMU_RGN_HOSTFILE). A PE handover into the parent's layout is not built here (objctx_emu_gather.c).
 */
uint32_t oc_emu_rebuild(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu *e,
			const struct kgenome_emu_unp_report *rep)
{
	struct oc_rb r;
	struct oc_rb_lay *L = NULL;
	uint32_t nl = 0, n0 = sc->emu.n_rgn;
	uint64_t base = rep->base, child_n = 0, copied = 0, table_bytes = 0;
	kof_buf b = kof_src_buf(sc->cur.src);
	const int is_pe = ctx->format == KOF_FMT_PE;
	const uint32_t cas = sc->emu.v2.state;
	uint8_t *child = NULL;
	int charged = 0;

	if (cas == OC_EMU_CASE_NONE)
		return 0;
	/* KNOWN DEFECT EMU-RAW-CAPTURE (2026-12-15, R) [sev M]: a forced run of a raw object (no PE or ELF header) captures nothing at its done point.
	 * Trigger: KOF_EMU_ONLY on shellcode or on a decoder's raw child. Effect: the decoded state is no child unless emu_dumps is on (the layer
	 * snapshots are); the activities are kept. Reproducer: tests/unit/emu_routine_v2.c CR (kids=0 without dumps). Fix: build the raw parent's
	 * capture from the raw layout (rb_collect with sc->emu.v2.layout and file offsets from ctx->vseg) as a DECLARED_RAW child at its guest addresses. */
	if (!oc_emu_is_image(ctx))
		return 0;
	memset(&r, 0, sizeof r);
	rb_alloc_image_runs(sc, e, &r, rb_scan_image, NULL);   /* the scan point, before any child is made from them */
	/* DECRYPT: each allocation run that begins MZ or ELF is a child of its own (rb_alloc_images, the run RUN_END nominated);
	 * UNPACK reads the image at the handover target below. Every other allocation run stays a section of the parent's capture. */
	if (cas == OC_EMU_CASE_DECRYPT)
		rb_alloc_images(sc, e, &r, &copied, &child_n);
	/* 1. the parent's layout at the run's base; 2. each written range to its region */
	if (!rb_collect(ctx, sc, e, base, &r, &L, &nl, &table_bytes))
		goto fail;
	charged = 1;
	/* 3. the case */
	if (cas == OC_EMU_CASE_UNPACK) {
		const uint32_t to = sc->emu.v2.handoff_to;

		if (to > nl && rb_handoff_image(sc, e, nl, sc->emu.v2.handoff_at, &copied, &child_n))
			goto done;              /* the image at the handover, the host's EMBEDDED child, and only it */
		/* a PE handover into an allocation with no image there: the parent in FILE layout with that allocation's
		 * written run one section, entry = the target (as an ELF's, C1a) */
		r.entry_va = sc->emu.v2.handoff_at;
	} else if (cas == OC_EMU_CASE_DECRYPT) {
		r.entry_va = sc->emu.v2.exec_at;
	}
	/* the buffers EXPORT_CALL captured, each a section of its own (the case moved on after them: still evidence) */
	if (!rb_exports(sc, &r))
		goto fail;
	if (is_pe) {
		/* PE: the parent in FILE layout, every written byte at its place (rb_build_pe) */
		if (!r.n_pc && !r.n_x && !r.n_tp)
			goto done;
		child = rb_build_pe(&r, kof_pe(ctx), L, b, base, &child_n, &copied);
	} else {
		if (!r.n_pc && !r.n_x && r.grow_end <= b.n)
			goto done;
		/* an allocation run is a PT_LOAD of the child as well as a section (UNP-4): the entry resolves into it and its bytes are a
		 * segment's, which region-scoped search reads. tests/unit/emu_routine_v2.c C1a, CD. */
		child = oc_rb_build_elf(&r, ctx, L, nl, b, base, &child_n, &copied);   /* its entry too (rb_elf_entry) */
	}
	if (!child)
		goto fail;
	if (sc->emu.n_rgn >= KOF_EMU_RGN_MAX) {
		free(child);
		oc_scan_capped(sc, KOF_BROKEN_LIMIT);
		goto done;
	}
	free(sc->emu.own);
	sc->emu.own = child;
	sc->emu.rgn[sc->emu.n_rgn].p = child;
	sc->emu.rgn[sc->emu.n_rgn].own = NULL;
	sc->emu.rgn[sc->emu.n_rgn].va = base;
	sc->emu.rgn[sc->emu.n_rgn].n = child_n;
	sc->emu.rgn[sc->emu.n_rgn].kind = KOF_EMU_RGN_FILE;
	sc->emu.n_rgn++;
done:
	sc->st.emu_rebuild_bytes += child_n;
	sc->st.emu_rebuild_copied += copied;
	sc->st.emu_decl_dropped += r.dropped;
	sc->st.emu_rebuild_unknown += r.unknown + r.bss_out + r.export_dropped;
	if (r.unmapped)
		oc_scan_limit(sc);              /* allocation runs past the parser's segment rows: in the child as sections, said */
	KOF_TRACE("[rebuild] case=%u by=%u at=%#llx to=%u regions+%u child=%llu copied=%llu overlays=%u extras=%u "
		  "dropped=%llu unplaced=%llu bss_out=%llu grow=%llu exports=%u/%llu moved=%llu entry_lost=%d\n", cas, sc->emu.v2.decided_by,
		  (unsigned long long)sc->emu.v2.handoff_at, sc->emu.v2.handoff_to, sc->emu.n_rgn - n0,
		  (unsigned long long)child_n, (unsigned long long)copied, r.n_pc, r.n_x, (unsigned long long)r.dropped,
		  (unsigned long long)r.unknown, (unsigned long long)r.bss_out,
		  (unsigned long long)(r.grow_end > b.n ? r.grow_end - b.n : 0u), sc->emu.v2.n_exp,
		  (unsigned long long)r.export_dropped, (unsigned long long)r.moved, r.entry_lost);
	oc_scan_release(sc, table_bytes);
	free(L);
	rb_free(&r);
	return sc->emu.n_rgn - n0;
fail:
	if (charged)
		oc_scan_release(sc, table_bytes);
	free(L);
	rb_free(&r);
	oc_scan_capped(sc, KOF_BROKEN_LIMIT);
	return 0;
}

/*
 * A PE UNPACK INTO ITS OWN LAYOUT is the image the dump assembled (objctx_emu_gather.c, memory layout). What the run
 * wrote outside that layout - an allocation's written run (label > n_layout), an EXPORT_CALL buffer - is not in it (the
 * dump took allocations from layer snapshots, which this routine does not take). Each is appended here as a section
 * of its exact length (rb_build_pe over the image). Answers the new image (malloc'd, *out_n) when there was something
 * to add, else NULL (*failed set when that is an allocation failure, reported as a limit).
 */
uint8_t *oc_emu_image_extras(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu *e, uint64_t base,
			     kof_buf img, uint64_t *out_n)
{
	struct oc_rb r;
	struct oc_rb_lay *L = NULL;
	struct kgenome_pe_info *pinfo = NULL;
	struct kgenome_obj *obj = NULL;
	void *tab = NULL;       /* the section table the parse of the image fills: the caller's, sized to what the image holds */
	uint32_t nl = 0, nsec = 0;
	uint64_t table_bytes = 0, copied = 0;
	uint8_t *o = NULL;
	int ok;

	memset(&r, 0, sizeof r);
	ok = rb_collect(ctx, sc, e, base, &r, &L, &nl, &table_bytes) && rb_exports(sc, &r);
	if (ok && r.n_x) {
		/* the image holds the layout's bytes already: only the extras are added */
		r.n_pc = r.n_tp = 0;
		free(r.tail);
		r.tail = NULL;
		pinfo = calloc(1, sizeof *pinfo);
		obj = calloc(1, sizeof *obj);
		kgenome_pe_tabs_need(img, &nsec);
		tab = malloc((size_t)kgenome_pe_tabs_bytes(nsec) + 1u);
		if (pinfo && tab)
			kgenome_pe_info_bind(pinfo, tab, nsec);
		ok = pinfo && tab && obj && kgenome_pe_image_parse(img, pinfo, obj) && pinfo->valid &&
		     (o = rb_build_pe(&r, pinfo, L, img, base, out_n, &copied)) != NULL;
	}
	if (!ok)
		OC_LIMIT(sc, "v2 image extras not made");
	else if (o) {
		sc->st.emu_rebuild_bytes += *out_n;
		sc->st.emu_rebuild_copied += copied;
	}
	KOF_TRACE("[rebuild] image extras=%u n=%llu copied=%llu moved=%llu dropped=%llu\n", r.n_x,
		  (unsigned long long)(o ? *out_n : 0u), (unsigned long long)copied, (unsigned long long)r.moved,
		  (unsigned long long)r.dropped);
	sc->st.emu_decl_dropped += r.dropped;
	if (table_bytes)
		oc_scan_release(sc, table_bytes);
	free(tab);
	free(pinfo);
	free(obj);
	free(L);
	rb_free(&r);
	return o;
}

/*
 * The complete executables a forced run built in memory, out as children of their own at level EMBEDDED, by the host
 * (an EMBEDDED child is the host's to make), after the module that asked for the run has returned
 * (scan_unpack.c). The module never saw them (emu_harvest.h skips KOF_EMU_RGN_HOSTFILE).
 */
void kof_scan_emu_files_out(const struct kof_obj_ctx *ctx, struct kof_scanner *sc)
{
	uint32_t i;

	for (i = 0; i < sc->emu.n_rgn; i++) {
		struct kof_rebuild_id_req id = { sizeof id, KOF_ENT_EMBEDDED, 0, 0, 0, { 0, 0 }, 0, 0, NULL };
		const struct oc_rebuild_req h = { &id, KOF_LEVEL_EMBEDDED, KOF_XF_EMULATED, 0, NULL };

		if (sc->emu.rgn[i].kind != KOF_EMU_RGN_HOSTFILE || !sc->emu.rgn[i].p)
			continue;
		(void)oc_rebuild_host(ctx, &h);
		/* KNOWN DEFECT EMUV2-D1 (2026-11-25, M) [sev L]: an EMBEDDED image is copied twice.
		 * Trigger: a forced run that hands over into an in-memory ELF/PE image (UPX ELF: 48/50 rows). Effect: the
		 * capture copies it out of the emulator (rb_handoff_image) and the host's producer copies it again into the
		 * child: kof_stats.emu_rebuild_copied counts both (2.0 a byte). Reproducer: emu_routine_v2 C1b.
		 * Fix: let the host producer adopt the buffer as oc_rebuild_take does (emu_adopt). */
		sc->st.emu_rebuild_copied += sc->emu.rgn[i].n;
		if (oc_rebuild_write_exact(ctx, sc->emu.rgn[i].p, sc->emu.rgn[i].n) && oc_rebuild_done(ctx))
			sc->st.emu_rebuild_files++;
		else
			oc_scan_limit(sc);
	}
	/* The dumps of the layers (emu_dumps): one raw child each, EMBEDDED, every range at its guest address (kof_src_region.va). */
	for (i = 0; i < sc->emu.v2.n_dump; i++) {
		const struct oc_emu_dump *d = &sc->emu.v2.dump[i];
		char lab[8] = { 'd', 'u', 'm', 'p', (char)('0' + (i / 10u) % 10u), (char)('0' + i % 10u), 0, 0 };
		struct kof_rebuild_id_req id = { sizeof id, KOF_ENT_EMBEDDED, 0, 0, 0, { 0, 0 }, 0, 0, lab };
		const struct oc_rebuild_req h = { &id, KOF_LEVEL_EMBEDDED, KOF_XF_EMULATED, 0, NULL };
		uint32_t k;

		if (!oc_rebuild_host(ctx, &h))
			continue;
		/* KNOWN DEFECT EMU-DUMP-IMAGE (2026-12-15, R) [sev L]: a snapshot is declared RAW whatever it holds. Trigger: a layer
		 * builds a PE or ELF in an allocation and a later layer wipes it before the run ends. Effect: the image exists only in
		 * this snapshot and is scanned as raw bytes, never parsed (no sections, entry or image-scoped rules); the end-state paths
		 * (rb_alloc_images, rb_handoff_image) no longer see it. Reproducer: none yet. Fix: run rb_alloc_images' test over the
		 * snapshot's ranges and push an image found there as an EMBEDDED child of its own, as at the end of the run. */
		oc_rebuild_as(ctx, KOF_FMT_DECLARED_RAW, ctx->arch, 0);
		if (!oc_pend_regions(sc, d->nrg)) {
			oc_scan_limit(sc);
			continue;
		}
		/* byte ranges only: a string the guest built is found by a RAW rule here, not by a STRING rule (agent-reported on
		 * emu_routine_v2.c CD; EMU-STRING-BUILD) */
		for (k = 0; k < d->nrg; k++)
			sc->pend.rgn[k] = (struct kof_src_region){ d->rg[k].code ? KOF_SCAN_CODE : KOF_SCAN_DATA, d->rg[k].off, d->rg[k].len,
								   d->rg[k].va };
		sc->pend.n_rgn = d->nrg;
		sc->pend.rgn_fmt = KOF_FMT_UNKNOWN;
		sc->pend.raw_entry_va = d->at;  /* this snapshot's start, not the run's last (EMU-DUMP-ENTRY) */
		sc->st.emu_rebuild_copied += d->n;
		if (oc_rebuild_write_exact(ctx, d->p, d->n) && oc_rebuild_done(ctx))
			sc->st.emu_rebuild_files++;
		else
			oc_scan_limit(sc);
	}
}
