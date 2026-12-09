/*
 * cfg_obj_align.c - F3 ADV-ALIGN (2026-12-07): the block layer enters no place off the instruction alignment of a fixed-width ISA (A32, AArch64, MIPS32/64,
 * PPC32/64: 4; x86: any byte), and an odd ARM place is the other instruction set (Thumb, the interworking bit), whether a seed or a code pointer names it.
 * The rule is the ISA row's (cfg_isa.c `align` / `interwork`, kgenome_cfg_isa_place), asked by push() in cfg_obj.c for every place it enters.
 *
 * WHAT IT PINS, on bytes built here per ISA (no malware: the bytes reproduce the shape measured on 200 MIPS ELF, where a data word naming text+1 was
 * read first and its instructions claimed the bytes of the real path, which then stopped on the overlap):
 *   seed      a seed at +2 of a word next to the real entry, in both orders (read first or second): no block starts off the alignment, the real path is
 *             whole (its call is read, the callee is a CALLED block ending in its return, the caller reaches its own return), the misaligned seed keeps
 *             its entry with no block and why W_ALIGN, n_misaligned counts it
 *   thumb     ARM: a seed at an odd place is the other instruction set (W_ISA), not a misaligned A32 place (n_misaligned 0)
 *   pointer   AArch64 `adr x1, callee+2` (a code pointer, want Q_CODEPTR): not entered, a loose row W_ALIGN from the adr, n_pointed 0, the callee whole
 *   control   x86-64: a seed at +2 is entered (no alignment), n_misaligned 0
 * Why the old tests missed it: (b) the walk's tests generate honest code with aligned seeds only; adv_decode.c ADV-A6 pinned the walk-level effect as a
 * KNOWN-FAIL and nothing asked the block layer itself, or the claim of bytes before the real path.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <celllysis/cfg.h>
#include <genotype/image/fntab.h>

#define VA 0x400000u
#define CALLEE 0x40u
#define N 0x80u

static int fails;
static unsigned long checks;

#define CK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int seg_at(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	(void)priv; (void)off;
	out->lo = 0;
	out->hi = 0x10000u;
	out->delta = (int64_t)VA;
	return 1;
}

static uint64_t off_of_va(void *priv, uint64_t va)
{
	(void)priv;
	return va >= VA && va < VA + N ? va - VA : KGENOME_BROKEN;
}

/* One fixed-width ISA: its body word, return, call and code-pointer encodings. */
struct isa {
	const char *name;
	unsigned arch;
	int be;
	uint32_t body, ret;
	unsigned delay;                 /* MIPS: a nop after the call and the return */
	int call_kind;                  /* 0 PPC bl (byte offset), 1 MIPS jal (absolute), 2 ARM bl (pc+8), 3 AArch64 bl (word offset) */
};

static void put(uint8_t *b, uint32_t at, uint32_t v, int be)
{
	unsigned i;

	for (i = 0; i < 4u; i++)
		b[at + i] = (uint8_t)(be ? v >> (8u * (3u - i)) : v >> (8u * i));
}

static uint32_t call_word(const struct isa *w, uint32_t at, uint32_t tgt)
{
	switch (w->call_kind) {
	case 0:
		return 0x48000001u | ((tgt - at) & 0x3fffffcu);
	case 1:
		return 0x0c000000u | (((VA + tgt) >> 2) & 0x3ffffffu);
	case 2:
		return 0xeb000000u | (((tgt - (at + 8u)) >> 2) & 0xffffffu);
	default:
		return 0x94000000u | (((tgt - at) >> 2) & 0x3ffffffu);
	}
}

/* 0: [adr x1, callee+2 when ptr] body body call(callee) [nop] body body ret [nop] ... body ... CALLEE: body body ret [nop], body to the end.
 * Answers the offset of the caller's return. */
static uint32_t build(uint8_t *b, const struct isa *w, int ptr)
{
	uint32_t at = 0, r;

	for (r = 0; r < N; r += 4u)
		put(b, r, w->body, w->be);      /* body everywhere: a misaligned start decodes as something */
	if (ptr) {
		const uint32_t imm = CALLEE + 2u;       /* adr x1, #imm: immlo bits 30:29, immhi 23:5 */

		put(b, at, 0x10000001u | (imm & 3u) << 29 | (imm >> 2) << 5, w->be);
		at += 4u;
	}
	at += 8u;
	put(b, at, call_word(w, at, CALLEE), w->be);
	at += 4u;
	if (w->delay)
		put(b, at, 0, w->be), at += 4u;
	at += 8u;
	r = at;
	put(b, at, w->ret, w->be);
	at += 4u;
	if (w->delay)
		put(b, at, 0, w->be);
	put(b, CALLEE + 8u, w->ret, w->be);
	if (w->delay)
		put(b, CALLEE + 12u, 0, w->be);
	return r;
}

static void run(const uint8_t *b, unsigned arch, int be, const uint64_t *seeds, uint32_t ns, uint32_t want, struct kgenome_cfg_obj *g)
{
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed sd[4];
	struct kgenome_cfg_obj_req rq;
	uint32_t i;

	memset(&sp, 0, sizeof sp);
	sp.base = b;
	sp.size = N;
	sp.arch = arch;
	sp.be = be;
	sp.seg_at = seg_at;
	sp.off_of_va = off_of_va;
	sp.raw = 1;
	ext.off = 0;
	ext.len = N;
	for (i = 0; i < ns; i++) {
		sd[i].off = seeds[i];
		sd[i].src = KGENOME_FN_S_ENTRY;
	}
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = &ext;
	rq.n_ext = 1;
	rq.seed = sd;
	rq.n_seed = ns;
	rq.want = want;
	(void)kgenome_cfg_obj_build(&rq, g);
}

static const struct kgenome_cfg_obj_block *blk(const struct kgenome_cfg_obj *g, uint64_t off)
{
	const uint32_t i = kgenome_cfg_obj_block_at(g, off);

	return i != KGENOME_CFG_NONE && g->b[i].off == off ? &g->b[i] : NULL;
}

static const struct kgenome_cfg_obj_entry *entry(const struct kgenome_cfg_obj *g, uint64_t off)
{
	uint32_t i;

	for (i = 0; i < g->n_e; i++)
		if (g->e[i].off == off)
			return &g->e[i];
	return NULL;
}

/* The real path is whole: the callee is a CALLED block ending in its return, the caller's return is read, no block starts off the alignment. */
static void whole(const struct kgenome_cfg_obj *g, const struct isa *w, uint32_t ret_at, const char *what)
{
	const struct kgenome_cfg_obj_block *c = blk(g, CALLEE);
	const uint32_t r = kgenome_cfg_obj_block_at(g, ret_at);
	uint32_t i;

	CK(g->status == KGENOME_OK, "%s %s: status %d", w->name, what, (int)g->status);
	CK(c && (c->flags & KGENOME_CFG_OBJ_B_CALLED) && c->term == KGENOME_CFG_OBJ_T_RET, "%s %s: the callee is no whole CALLED block (flags %#x term %u)",
	   w->name, what, c ? c->flags : 0u, c ? c->term : 99u);
	CK(r != KGENOME_CFG_NONE && g->b[r].term == KGENOME_CFG_OBJ_T_RET && g->b[r].off + g->b[r].len >= ret_at + 4u,
	   "%s %s: the caller's return at %#x is not read", w->name, what, ret_at);
	for (i = 0; i < g->n_b; i++)
		CK(g->b[i].off % 4u == 0u, "%s %s: a block starts unaligned at %#llx", w->name, what, (unsigned long long)g->b[i].off);
}

static void t_seed(const struct isa *w)
{
	static uint8_t b[N];
	const uint32_t ret_at = build(b, w, 0);
	unsigned order;

	for (order = 0; order < 2u; order++) {
		const uint64_t s[2] = { order ? 2u : 0u, order ? 0u : 2u };
		const struct kgenome_cfg_obj_entry *e;
		const struct kgenome_cfg_obj_block *x;
		struct kgenome_cfg_obj g;

		run(b, w->arch, w->be, s, 2, 0, &g);
		whole(&g, w, ret_at, order ? "seed +2 first in the list" : "seed +2 last in the list");
		x = blk(&g, 0);
		CK(x && (x->flags & KGENOME_CFG_OBJ_B_SEED), "%s: the aligned seed is no block", w->name);
		e = entry(&g, 2);
		CK(e && e->blk == KGENOME_CFG_NONE && e->why == KGENOME_CFG_OBJ_W_ALIGN, "%s: seed +2 entry blk %u why %u (want none, W_ALIGN %u)", w->name,
		   e ? e->blk : 0u, e ? e->why : 99u, (unsigned)KGENOME_CFG_OBJ_W_ALIGN);
		CK(g.n_misaligned == 1u, "%s: n_misaligned %u (want 1)", w->name, g.n_misaligned);
		kgenome_cfg_obj_free(&g, NULL);
	}
}

static void t_thumb(void)
{
	static const struct isa a32 = { "ARM A32", KGENOME_ARCH_ARM, 0, 0xe3a00001u, 0xe12fff1eu, 0, 2 };
	static uint8_t b[N];
	const uint32_t ret_at = build(b, &a32, 0);
	const uint64_t s[2] = { 0, 1 };
	const struct kgenome_cfg_obj_entry *e;
	struct kgenome_cfg_obj g;

	run(b, a32.arch, a32.be, s, 2, 0, &g);
	whole(&g, &a32, ret_at, "Thumb seed");
	e = entry(&g, 1);
	CK(e && e->blk == KGENOME_CFG_NONE && e->why == KGENOME_CFG_OBJ_W_ISA, "ARM: odd seed entry blk %u why %u (want none, W_ISA)", e ? e->blk : 0u,
	   e ? e->why : 99u);
	CK(g.n_misaligned == 0u, "ARM: an odd place is the other ISA, not misaligned (n_misaligned %u)", g.n_misaligned);
	kgenome_cfg_obj_free(&g, NULL);
}

static void t_pointer(void)
{
	static const struct isa a64 = { "AArch64", KGENOME_ARCH_ARM64, 0, 0x52800020u, 0xd65f03c0u, 0, 3 };
	static uint8_t b[N];
	const uint32_t ret_at = build(b, &a64, 1);
	const uint64_t s[1] = { 0 };
	struct kgenome_cfg_obj g;
	uint32_t i, said = 0;

	run(b, a64.arch, a64.be, s, 1, KGENOME_CFG_OBJ_Q_CODEPTR, &g);
	whole(&g, &a64, ret_at, "adr callee+2");
	CK(!blk(&g, CALLEE + 2u), "AArch64: the misaligned code pointer is a block");
	for (i = 0; i < g.n_loose; i++)
		said += g.loose[i].target == CALLEE + 2u && g.loose[i].from == 0 && g.loose[i].why == KGENOME_CFG_OBJ_W_ALIGN;
	CK(said == 1u, "AArch64: the misaligned pointer is not said once as a loose W_ALIGN row (%u)", said);
	CK(g.n_misaligned == 1u && g.n_pointed == 0u, "AArch64: n_misaligned %u (want 1), n_pointed %u (want 0)", g.n_misaligned, g.n_pointed);
	kgenome_cfg_obj_free(&g, NULL);
}

static void t_x86(void)
{
	static uint8_t b[N];
	const uint64_t s[2] = { 0, 2 };
	struct kgenome_cfg_obj g;

	memset(b, 0x90, sizeof b);      /* nop ... ret */
	b[0x10] = 0xc3;
	run(b, KGENOME_ARCH_X86_64, 0, s, 2, 0, &g);
	CK(blk(&g, 0) && blk(&g, 2) && g.n_misaligned == 0u, "x86-64: a seed at +2 is entered (blocks %d %d, n_misaligned %u)", blk(&g, 0) != NULL,
	   blk(&g, 2) != NULL, g.n_misaligned);
	kgenome_cfg_obj_free(&g, NULL);
}

int main(void)
{
	static const struct isa ws[] = {
		{ "MIPS BE", KGENOME_ARCH_MIPS, 1, 0x24020001u, 0x03e00008u, 1, 1 },
		{ "MIPS LE", KGENOME_ARCH_MIPS, 0, 0x24020001u, 0x03e00008u, 1, 1 },
		{ "MIPS64 BE", KGENOME_ARCH_MIPS64, 1, 0x24020001u, 0x03e00008u, 1, 1 },
		{ "MIPS64 LE", KGENOME_ARCH_MIPS64, 0, 0x24020001u, 0x03e00008u, 1, 1 },
		{ "PPC BE", KGENOME_ARCH_PPC, 1, 0x38600001u, 0x4e800020u, 0, 0 },
		{ "PPC64 BE", KGENOME_ARCH_PPC64, 1, 0x38600001u, 0x4e800020u, 0, 0 },
		{ "PPC64 LE", KGENOME_ARCH_PPC64, 0, 0x38600001u, 0x4e800020u, 0, 0 },
		{ "ARM A32", KGENOME_ARCH_ARM, 0, 0xe3a00001u, 0xe12fff1eu, 0, 2 },
		{ "AArch64", KGENOME_ARCH_ARM64, 0, 0x52800020u, 0xd65f03c0u, 0, 3 },
	};
	unsigned k;

	for (k = 0; k < sizeof ws / sizeof *ws; k++)
		t_seed(&ws[k]);
	t_thumb();
	t_pointer();
	t_x86();
	printf("cfg_obj_align: %d failure(s) of %lu checks\n", fails, checks);
	return fails != 0;
}
