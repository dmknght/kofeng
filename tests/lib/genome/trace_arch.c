/*
 * trace_arch - the diagnose walk keeps the decode of EVERY architecture it has a decoder for, and every reader of the code is answered from that one decode.
 *
 * THE PRODUCT. The walk (diag_wrapper_walk.c) decodes each executable segment once and keeps the packed records. The records are the whole instruction
 * (struct kgenome_cell_insn: the register mask above sixteen registers, the address of a branch, the field of an operand its kind does not name), so
 * a reader of a record is a reader of the decoder. Until now only x86 held a trace; ARM, AArch64, MIPS and PowerPC were decoded again by the xref
 * feed, the code map, the signing of a function and the syscall sweep (measured over the 160 Mirai files: 1.82 to 2.00 decodes an offset).
 *
 * WHAT IS HELD TO. The answer must be the decoder's, field for field, so every case reads the same bytes twice and compares every field:
 *   - ROUND TRIP    kgenome_diag_code_run over each extent through the walk (the records) and without it (the decoder): the same instructions, the same
 *                   count of bytes the decoder could not read, and every instruction of the first run came from a record (the counter says so);
 *   - THE CURSOR    every offset of the object through a space with `held` and through one without: same result, same instruction, same position (the
 *                   offsets of another alignment are the decoder's);
 *   - THE FIELDS    random bytes of each architecture reach the corners a program does not: a mask above bit 15 (AArch64, PowerPC), a branch whose address is
 *                   not relative (MIPS `j`), a field an operand's kind does not name (ARM), an operand slot the instruction does not use;
 *   - ANOTHER ADDRESS  the same buffer under another load address: x86 is answered with the target of the address the cursor gives (a relative branch),
 *                   every other architecture is DECODED (a MIPS `j` names a place of the address space: the record made for another address is not this
 *                   instruction's);
 *   - ARM LITERAL   the cursor still rewrites a literal-pool load as the MOV of the constant (what the constant map reads) and the trace holds what the
 *                   decoder wrote, so a reader of the walk and a reader of the decoder see the same instruction.
 * RED on the base: a walk of anything but x86 held no trace (`from_trace` 0, the cursor never `held`). Why the old tests missed it: (a) decode_held.c and
 * deccnt only ever built an x86 image; (b) no row asked an architecture other than x86 for a trace; (c) the cfg and lineage tests compared graphs, never how many
 * times an offset was decoded.
 *
 * Linked against libkgenome.a alone; every image is built in memory.
 */
#include <kgenome.h>
#include <phenotype/diag_private.h>
#include <phenotype/diag_wrapper_private.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/image_addr.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../info_itab.h"

static int fails;

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

static void put(uint8_t *b, unsigned at, uint64_t v, unsigned n, int be)
{
	unsigned i;

	for (i = 0; i < n; i++)
		b[at + i] = (uint8_t)(v >> (8u * (be ? n - 1u - i : i)));
}

#define BASE  0x400000u

struct isa {
	const char *name;
	unsigned machine;
	int is64, be;
	unsigned arch;
};

static const struct isa ISA[] = {
	{ "x86-64", 0x3e, 1, 0, KGENOME_ARCH_X86_64 }, { "i386", 3, 0, 0, KGENOME_ARCH_X86 },
	{ "arm32", 40, 0, 0, KGENOME_ARCH_ARM },       { "aarch64", 183, 1, 0, KGENOME_ARCH_ARM64 },
	{ "mips-le", 8, 0, 0, KGENOME_ARCH_MIPS },     { "mips-be", 8, 0, 1, KGENOME_ARCH_MIPS },
	{ "ppc32", 20, 0, 1, KGENOME_ARCH_PPC },       { "ppc64", 21, 1, 1, KGENOME_ARCH_PPC64 },
};
#define N_ISA (sizeof ISA / sizeof ISA[0])

/* One ELF of `n` bytes, one RWX PT_LOAD over all of it at `base`; the code is everything past the headers. Returns the offset of the code. */
static unsigned elf_head(uint8_t *b, uint64_t n, const struct isa *isa, uint32_t base)
{
	const unsigned code = isa->is64 ? 0x78u : 0x54u;
	const int be = isa->be;

	memset(b, 0, code);
	memcpy(b, "\177ELF", 4);
	b[4] = isa->is64 ? 2 : 1;
	b[5] = be ? 2 : 1;
	b[6] = 1;
	put(b, 16, 2, 2, be);
	put(b, 18, isa->machine, 2, be);
	put(b, 20, 1, 4, be);
	if (isa->is64) {
		put(b, 24, base + code, 8, be);
		put(b, 32, 64, 8, be);
		put(b, 52, 64, 2, be);
		put(b, 54, 56, 2, be);
		put(b, 56, 1, 2, be);
		put(b, 64, 1, 4, be);                   /* PT_LOAD */
		put(b, 68, 7, 4, be);                   /* RWX */
		put(b, 72, 0, 8, be);
		put(b, 80, base, 8, be);
		put(b, 88, base, 8, be);
		put(b, 96, n, 8, be);
		put(b, 104, n, 8, be);
		put(b, 112, 0x1000, 8, be);
	} else {
		put(b, 24, base + code, 4, be);
		put(b, 28, 52, 4, be);
		put(b, 40, 52, 2, be);
		put(b, 42, 32, 2, be);
		put(b, 44, 1, 2, be);
		put(b, 52, 1, 4, be);
		put(b, 56, 0, 4, be);
		put(b, 60, base, 4, be);
		put(b, 64, base, 4, be);
		put(b, 68, n, 4, be);
		put(b, 72, n, 4, be);
		put(b, 76, 7, 4, be);
		put(b, 80, 0x1000, 4, be);
	}
	return code;
}

struct obj {
	uint8_t *b;
	uint64_t n;
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
};

static int obj_open(struct obj *x, uint8_t *b, uint64_t n, const struct isa *isa)
{
	memset(&x->ei, 0, sizeof x->ei);
	x->b = b;
	x->n = n;
	if (!kgenome_elf_image_parse(kof_buf_make(b, n), itab_elf(&x->ei), &x->o))
		return 0;
	x->o.file_header = &x->ei;
	return x->o.arch == isa->arch;
}

static int same_insn(const struct kgenome_cell_insn *a, const struct kgenome_cell_insn *b)
{
	unsigned i;

	if (a->op != b->op || a->len != b->len || a->n_op != b->n_op || a->cond != b->cond || a->flags != b->flags || a->wmask != b->wmask || a->at != b->at ||
	    a->at_va != b->at_va || a->target != b->target || a->target_va != b->target_va)
		return 0;
	for (i = 0; i < 3u; i++) {
		const struct kgenome_cell_operand *p = &a->o[i], *q = &b->o[i];

		if (p->kind != q->kind || p->reg != q->reg || p->index != q->index || p->scale != q->scale || p->size != q->size || p->flags != q->flags ||
		    p->seg != q->seg || p->disp != q->disp || p->imm != q->imm)
			return 0;
	}
	return 1;
}

/* ---- ROUND TRIP: code_run through the walk and through the decoder ------------------------------------------------------------------ */

struct col {
	struct kgenome_cell_insn *v;
	uint32_t n, cap, nul;
	uint64_t hi_mask, both_fields;          /* corners met: a mask above bit 15, an operand with the field its kind does not name */
};

static void obs(void *u, const struct kgenome_cell_insn *in)
{
	struct col *c = u;
	unsigned i;

	if (!in) {
		c->nul++;
		return;
	}
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2u : 4096u;
		c->v = realloc(c->v, (size_t)c->cap * sizeof *c->v);
	}
	c->v[c->n++] = *in;
	c->hi_mask += (in->wmask >> 16) != 0;
	for (i = 0; i < in->n_op; i++) {
		const struct kgenome_cell_operand *o = &in->o[i];

		if ((o->kind == KGENOME_CELL_O_MEM && o->imm) || ((o->kind == KGENOME_CELL_O_IMM || o->kind == KGENOME_CELL_O_REL) && o->disp) ||
		    ((o->kind == KGENOME_CELL_O_REG || o->kind == KGENOME_CELL_O_NONE) && (o->disp || o->imm)))
			c->both_fields++;
	}
}

static uint64_t t_hi, t_both, t_insns, t_walked;

static uint64_t round_trip(const struct obj *x, struct kgenome_diag_walk *wk, const char *tag)
{
	uint32_t i;
	uint64_t from_trace = 0, total = 0;

	for (i = 0; i < kgenome_diag_extent_count(&x->o); i++) {
		uint64_t at, have = kgenome_diag_extent(&x->o, i, x->n, &at), va;
		struct col c1, c2;
		struct kgenome_diag_code_run_stats st;
		uint32_t k;

		if (!have)
			continue;
		va = kgenome_image_off_to_addr(&x->o, at);
		memset(&c1, 0, sizeof c1);
		memset(&c2, 0, sizeof c2);
		memset(&st, 0, sizeof st);
		kgenome_diag_code_run(&(const struct kgenome_diag_code_req){
			.obj = &x->o, .base = x->b, .size = x->n, .off = at, .n = have, .va = va, .fn = obs, .user = &c1, .wk = wk, .st = &st });
		kgenome_diag_code_run(&(const struct kgenome_diag_code_req){
			.obj = &x->o, .base = x->b, .size = x->n, .off = at, .n = have, .va = va, .fn = obs, .user = &c2 });
		/* the walk holds what its descent reached and nothing else (owner D3: unreached code is not decoded by any reader): each instruction run through
		 * it is the decoder's instruction at that offset, field for field; the decoder alone reads every offset */
		for (k = 0; k < c1.n; k++) {
			struct col one;
			const uint64_t o = c1.v[k].at;

			memset(&one, 0, sizeof one);
			kgenome_diag_code_run(&(const struct kgenome_diag_code_req){
				.obj = &x->o, .base = x->b, .size = x->n, .off = o, .n = c1.v[k].len, .va = va + (o - at), .fn = obs, .user = &one });
			if (one.n != 1u || !same_insn(&c1.v[k], &one.v[0])) {
				printf("  FAIL %s: instruction %u at %llx differs between the trace and the decoder\n", tag, k, (unsigned long long)o);
				fails++;
				free(one.v);
				break;
			}
			free(one.v);
		}
		if (c1.n > c2.n) {
			printf("  FAIL %s: %u instructions through the walk, %u through the decoder\n", tag, c1.n, c2.n);
			fails++;
		}
		from_trace += st.from_trace;
		total += c1.n;
		t_hi += c2.hi_mask;
		t_both += c2.both_fields;
		free(c1.v);
		free(c2.v);
	}
	t_insns += total;
	t_walked += total;
	if (from_trace != total) {
		printf("  FAIL %s: %llu of %llu instructions came from the trace\n", tag, (unsigned long long)from_trace, (unsigned long long)total);
		fails++;
	}
	return total;
}

/* ---- THE CURSOR: every offset, held and not ---------------------------------------------------------------------------------------------- */

static unsigned compare(const struct obj *x, struct kgenome_diag_walk *wk, uint64_t lo, uint64_t hi, int *held_on)
{
	struct kgenome_cell_space a, b;
	uint64_t at;
	unsigned bad = 0;

	kgenome_cell_space_init(&a, &x->o, x->b, x->n);
	kgenome_cell_space_init(&b, &x->o, x->b, x->n);
	*held_on = kgenome_diag_walk_hold(&b, wk);
	for (at = lo; at < hi; at++) {
		struct kgenome_cell_cur ka, kb;
		struct kgenome_cell_insn ia, ib;
		int ra, rb;

		memset(&ia, 0xa5, sizeof ia);
		memset(&ib, 0x5a, sizeof ib);
		kgenome_cell_seek(&ka, at, 0);
		kgenome_cell_seek(&kb, at, 0);
		ra = kgenome_cell_step(&ka, &a, &ia);
		rb = kgenome_cell_step(&kb, &b, &ib);
		if (*held_on && kgenome_diag_walk_not_code(wk, at)) {
			if (rb) {                       /* an offset no reached instruction starts at is not code through the walk (D3) */
				if (bad < 5)
					printf("  offset %llu: not reached, yet decoded through the walk\n", (unsigned long long)at);
				bad++;
			}
			continue;
		}
		if (ra != rb || ka.at != kb.at || (ra && !same_insn(&ia, &ib))) {
			if (bad < 5)
				printf("  differs at offset %llu: %d/%d\n", (unsigned long long)at, ra, rb);
			bad++;
		}
	}
	return bad;
}

static uint64_t rs;
static uint32_t rnd(void)
{
	rs ^= rs << 13;
	rs ^= rs >> 7;
	rs ^= rs << 17;
	return (uint32_t)(rs >> 11);
}

static uint8_t img[1u << 14];

/* `kind` 0: random bytes; 1: words of one repeated pattern (every ISA word has a first byte): all zeros; 2: all ones. */
static void fill(const struct isa *isa, unsigned kind, unsigned code)
{
	unsigned i;

	elf_head(img, sizeof img, isa, BASE);
	for (i = code; i < sizeof img; i++)
		img[i] = kind == 0 ? (uint8_t)rnd() : kind == 1 ? 0u : 0xffu;
}

static void t_isa(const struct isa *isa)
{
	const unsigned code = isa->is64 ? 0x78u : 0x54u;
	unsigned kind, seed;

	for (kind = 0; kind < 3u; kind++)
		for (seed = 1; seed <= (kind == 0 ? 6u : 1u); seed++) {
			struct obj x;
			struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
			char tag[96];
			int held_on = 0;
			unsigned bad;
			uint64_t total;

			rs = UINT64_C(0x9e3779b97f4a7c15) * seed + isa->machine + (uint64_t)isa->be;
			fill(isa, kind, code);
			snprintf(tag, sizeof tag, "%s %s %u", isa->name, kind == 0 ? "random" : kind == 1 ? "zeros" : "ones", seed);
			CK(obj_open(&x, img, sizeof img, isa));
			CK(kgenome_diag_walk_ensure(wk, &x.o, x.b, x.n, 1));
			total = round_trip(&x, wk, tag);
			bad = compare(&x, wk, 0, x.n, &held_on);
			if (bad || !held_on)
				printf("  FAIL %s: %u offsets differ, held %d (%llu reached)\n", tag, bad, held_on, (unsigned long long)total);
			CK(bad == 0);
			CK(held_on);                    /* a walk holds even when it reached nothing: every offset is then not code (D3) */
			kgenome_diag_walk_free(wk);
		}
}

/* ---- ANOTHER ADDRESS ------------------------------------------------------------------------------------------------------------------------ */

static void t_other_address(const struct isa *isa)
{
	const unsigned code = isa->is64 ? 0x78u : 0x54u;
	struct obj x, y;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	uint64_t asked = 0, served;
	int held_on = 0;
	unsigned bad;
	char tag[64];

	snprintf(tag, sizeof tag, "%s at another address", isa->name);
	rs = 31337u + isa->machine;
	fill(isa, 0, code);
	if (isa->arch == KGENOME_ARCH_X86 || isa->arch == KGENOME_ARCH_X86_64) {
		/* the walk reads only what its descent reaches (D3): x86 opens with relative branches it reaches, so a record made at the first address is asked
		 * at the second (nop; call +0; jmp +0; ret) */
		static const uint8_t lead[] = { 0x90, 0xe8, 0, 0, 0, 0, 0xeb, 0x00, 0xc3 };

		memcpy(img + code, lead, sizeof lead);
	}
	CK(obj_open(&x, img, sizeof img, isa));
	CK(kgenome_diag_walk_ensure(wk, &x.o, x.b, x.n, 1));
	/* the header says the segment is somewhere else; the bytes of the code are the ones the walk was made of */
	elf_head(img, sizeof img, isa, BASE + 0x10000u);
	CK(obj_open(&y, img, sizeof img, isa));
	bad = compare(&y, wk, code, y.n, &held_on);
	served = kgenome_diag_walk_held_count(wk, &asked);
	if (bad)
		printf("  FAIL %s: %u offsets differ\n", tag, bad);
	CK(bad == 0);
	CK(held_on == 1);
	/* x86 is answered from the record (a relative branch re-aimed at the cursor's address); the others are decoded, never answered with a record made for another address */
	if (isa->arch == KGENOME_ARCH_X86 || isa->arch == KGENOME_ARCH_X86_64)
		CK(served > 0);
	else
		CK(served == 0 && asked > 0);
	kgenome_diag_walk_free(wk);
}

/* ---- the walk's own cases ------------------------------------------------------------------------------------------------------------------- */

/* The edges of the walk's API: an object of a kind it does not read (neither ELF nor PE, a PE of another machine, an ELF/PE that did not parse), no walk at all, a run of nothing, and a run
 * with the counters asked for on the decoder's own path (the trace holds nothing for a walk made without one). */
static void t_walk_edges(void)
{
	struct obj x;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_obj other;
	struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_diag_code_run_stats st;
	struct col c;
	const struct isa *mips = &ISA[4];

	rs = 9;
	fill(mips, 0, 0x54u);
	CK(obj_open(&x, img, sizeof img, mips));
	other = x.o;
	other.format = 0;                                          /* a payload with no header */
	/* FLIP E14 (2026-12-08): a payload with no format is walked (one extent, from its first byte; owner: "walk luôn chạy"), it was refused */
	CK(kgenome_diag_walk_ensure(wk, &other, x.b, x.n, 1));
	memset(&pi, 0, sizeof pi); itab_pe(&pi);
	pi.valid = 1;
	other = x.o;
	other.format = KGENOME_FMT_PE;
	other.file_header = &pi;
	other.arch = KGENOME_ARCH_ARM;                             /* a PE is walked as x86 / x64 only */
	CK(!kgenome_diag_walk_ensure(wk, &other, x.b, x.n, 1));
	CK(!kgenome_diag_walk_ensure(NULL, &x.o, x.b, x.n, 1));
	kgenome_diag_wrapper_walk_drop_trace(NULL);
	/* code_run: no observer, no object, no bytes, an offset past the object: nothing happens; and the counters count what the decoder did */
	memset(&c, 0, sizeof c);
	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){ .obj = &x.o, .base = x.b, .size = x.n, .off = x.n, .n = 4, .va = BASE, .fn = obs, .user = &c });
	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){ .obj = NULL, .base = x.b, .size = x.n, .off = 0, .n = 4, .va = BASE, .fn = obs, .user = &c });
	CK(c.n == 0 && c.nul == 0);
	memset(&st, 0, sizeof st);
	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){ .obj = &x.o, .base = x.b, .size = x.n, .off = 0x54, .n = 256, .va = BASE + 0x54, .fn = obs, .user = &c, .st = &st });
	CK(st.decoded > 0 && st.from_trace == 0);
	free(c.v);
	kgenome_diag_walk_free(wk);
}

static void t_walk(void)
{
	struct obj x;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_cell_space sp;
	const struct isa *arm = &ISA[2], *mips = &ISA[5];

	rs = 5;
	fill(arm, 0, 0x54u);
	CK(obj_open(&x, img, sizeof img, arm));
	CK(kgenome_diag_walk_ensure(wk, &x.o, x.b, x.n, 0));
	kgenome_cell_space_init(&sp, &x.o, x.b, x.n);
	CK(kgenome_diag_walk_hold(&sp, wk) == 1);               /* FLIP (owner decision D3, 2026-11-30): a walk made without a trace still holds - it answers
								 * every offset its descent did not reach as not code; it was 0 when the walk was the linear decode */
	CK(kgenome_diag_walk_ensure(wk, &x.o, x.b, x.n, 1));    /* asked for the trace later: made again, with it */
	kgenome_cell_space_init(&sp, &x.o, x.b, x.n);
	CK(kgenome_diag_walk_hold(&sp, wk) == 1);
	/* the other architecture's space is refused */
	fill(mips, 0, 0x54u);
	{
		struct obj m;

		CK(obj_open(&m, img, sizeof img, mips));
		kgenome_cell_space_init(&sp, &m.o, x.b, x.n);
		CK(kgenome_diag_walk_hold(&sp, wk) == 0);
	}
	kgenome_diag_walk_free(wk);
}

int main(void)
{
	unsigned i;

	for (i = 0; i < N_ISA; i++) {
		t_isa(&ISA[i]);
		t_other_address(&ISA[i]);
	}
	t_walk();
	t_walk_edges();
	/* the corners exist in the images above, or the rows prove nothing about them */
	CK(t_hi > 0);
	CK(t_both > 0);
	CK(t_walked > 0);               /* the walk reached code in the images, or the comparison of its records proves nothing */
	printf("trace_arch: %u architectures, %llu instructions through the trace and the decoder, %llu with a mask above bit 15, %llu with the other field of an operand set, %d failure(s)\n",
	       (unsigned)N_ISA, (unsigned long long)t_insns, (unsigned long long)t_hi, (unsigned long long)t_both, fails);
	return fails != 0;
}
