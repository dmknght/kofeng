/*
 * cfg_obj.c - THE BLOCK LAYER (celllysis/cfg.h, kgenome_cfg_obj_build; phenotype/fntab_blocks.c): the blocks of a whole object by recursive descent,
 * on bytes built here for each shape (no malware: the bytes reproduce the shape).
 *
 * WHAT IT PINS
 *   descent    a call's target and a branch's target are read, the data behind a jump is not (a linear sweep would read its bytes as a call)
 *   blocks     leaders (seed, target, after a block end, a join), terms, successors as indices, the calls of a block, the facts of a block
 *   said       an indirect jump ends its block INDIRECT and is counted; an indirect call is counted; a target outside the code, inside another
 *              instruction (overlap) or at bytes that decode as nothing is a LOOSE row with its reason; a seed that is not code keeps its entry
 *              with no block and the reason
 *   budget     the work bound stops the descent with OVER_BUDGET, what was read kept, the path's block STOP/BUDGET; a byte allowance too small for
 *              the map is OVER_BUDGET with nothing held
 *   isa        a MIPS delay slot belongs to its branch's block; ARM `mov lr, pc; mov pc, rN` is a call (FU-ARM-PAIR), the code after it is read
 *   one decode on a PE built here: every instruction the walk decoded at the same alignment is read back from its trace (n_fresh 0); a function
 *              that only the descent reads at its true alignment (behind a byte that made the linear walk desynchronise) is decoded fresh and said
 *   D1         a chained .pdata part far from its function is a block (seeded and reached by the function's jump), not a mask
 *   noret      (2026-11-16) a call's continuation waits for its callee: garbage after a call to a function that cannot return is not read (x86-64 ud2, i386
 *              endless loop, a layer of such calls, a tail jump to one, ARM, MIPS with its delay slots); what may return lets it be read (an indirect
 *              jump, an unreadable callee, a callee outside, a join on release); a recursion cycle is resolved as returning and said; the work bound
 *              with a call waiting; ARM `blx label` is the other instruction set
 * Why the old tests missed what this covers: (a) the layer is new; the linear walk it replaces had no test that a data run behind a jmp makes no start.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <celllysis/cfg.h>
#include <celllysis/cfg_private.h>
#include <genotype/image/fntab.h>
#include <genotype/image/pe_image.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_private.h>

#include "fntab_pe_kit.h"

#define VA 0x400000u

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
	return va >= VA && va < VA + 0x10000u ? va - VA : KGENOME_BROKEN;
}

struct one {
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed seed[8];
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cfg_obj g;
};

static struct kgenome_regions *g_regions;       /* set by a test that hands the walk the object's map; NULL for the others */

static void one(struct one *o, unsigned arch, int be, const uint8_t *b, uint32_t n, const uint64_t *seeds, uint32_t ns, uint64_t max_insn)
{
	uint32_t i;

	memset(o, 0, sizeof *o);
	o->sp.base = b;
	o->sp.size = n;
	o->sp.arch = arch;
	o->sp.be = be;
	o->sp.seg_at = seg_at;
	o->sp.off_of_va = off_of_va;
	o->sp.raw = 1;
	o->ext.off = 0;
	o->ext.len = n;
	for (i = 0; i < ns; i++) {
		o->seed[i].off = seeds[i];
		o->seed[i].src = KGENOME_FN_S_ENTRY;
	}
	o->rq.sp = &o->sp;
	o->rq.ext = &o->ext;
	o->rq.n_ext = 1;
	o->rq.seed = o->seed;
	o->rq.n_seed = ns;
	o->rq.max_insn = max_insn;
	o->rq.regions = g_regions;
	o->rq.entry = KGENOME_BROKEN;
	(void)kgenome_cfg_obj_build(&o->rq, &o->g);
}

static const struct kgenome_cfg_obj_block *blk(const struct kgenome_cfg_obj *g, uint64_t off)
{
	const uint32_t i = kgenome_cfg_obj_block_at(g, off);

	return i != KGENOME_CFG_NONE && g->b[i].off == off ? &g->b[i] : NULL;
}

static uint32_t idx(const struct kgenome_cfg_obj *g, uint64_t off)
{
	const uint32_t i = kgenome_cfg_obj_block_at(g, off);

	return i != KGENOME_CFG_NONE && g->b[i].off == off ? i : 0xfffffff0u;
}

static int has_loose(const struct kgenome_cfg_obj *g, uint64_t target, uint8_t why)
{
	uint32_t i;

	for (i = 0; i < g->n_loose; i++)
		if (g->loose[i].target == target && g->loose[i].why == why)
			return 1;
	return 0;
}

/* call f; jmp g; <data that decodes as a call>; f: xor eax,eax; ret; <data>; g: je h; nop; nop; h: ret */
static void t_descent(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	const struct kgenome_cfg_obj_block *x;

	memset(b, 0xff, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xeb\x19", 7);                  /* 0: call 0x10; 5: jmp 0x20 */
	memcpy(b + 7, "\xe8\x10\x00\x00\x00hi\0\0", 9);                  /* 7: a linear sweep reads `call 0x1c` */
	memcpy(b + 0x10, "\x31\xc0\xc3", 3);
	memcpy(b + 0x20, "\x74\x02\x90\x90\xc3", 5);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK);
	CK(o.g.n_b == 5 && o.g.n_insn == 8 && o.g.n_fresh == 8);       /* no `held`: every instruction is decoded here */
	x = blk(&o.g, 0);
	CK(x && x->len == 7 && x->n_insn == 2 && x->term == KGENOME_CFG_OBJ_T_JUMP && x->succ[0] == idx(&o.g, 0x20) && x->succ[1] == KGENOME_CFG_NONE);
	CK(x && (x->flags & KGENOME_CFG_OBJ_B_SEED) && x->n_call == 1 && x->call_first == 0);
	CK(o.g.n_call == 1 && o.g.call[0].at == 0 && o.g.call[0].target == 0x10 && o.g.call[0].tgt_blk == idx(&o.g, 0x10) && o.g.call[0].flags == 0);
	x = blk(&o.g, 0x10);
	CK(x && x->len == 3 && x->term == KGENOME_CFG_OBJ_T_RET && (x->flags & KGENOME_CFG_OBJ_B_CALLED));
	x = blk(&o.g, 0x20);
	CK(x && x->term == KGENOME_CFG_OBJ_T_COND && x->succ[0] == idx(&o.g, 0x24) && x->succ[1] == idx(&o.g, 0x22) && (x->flags & KGENOME_CFG_OBJ_B_BRANCHED));
	x = blk(&o.g, 0x22);
	CK(x && x->term == KGENOME_CFG_OBJ_T_FALL && x->len == 2 && x->succ[1] == idx(&o.g, 0x24));
	x = blk(&o.g, 0x24);
	CK(x && x->term == KGENOME_CFG_OBJ_T_RET && (x->flags & KGENOME_CFG_OBJ_B_BRANCHED));
	CK(kgenome_cfg_obj_block_at(&o.g, 7) == KGENOME_CFG_NONE && kgenome_cfg_obj_block_at(&o.g, 0x1c) == KGENOME_CFG_NONE);
	CK(o.g.n_loose == 0 && o.g.n_e == 1 && o.g.e[0].blk == idx(&o.g, 0) && o.g.e[0].src == KGENOME_FN_S_ENTRY);
	CK(kgenome_cfg_obj_block_at(&o.g, 0x23) == idx(&o.g, 0x22));
	kgenome_cfg_obj_free(&o.g, NULL);
}


/* THE WALK AND THE OBJECT'S MAP (regions.h): the bytes the walk decoded are declared DECODED, a place the map holds as STATICLIB is not entered, and nothing else
 * about the walk changes with the map. Same bytes as t_descent. */
static void t_regions(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct kgenome_regions_cfg cfg = { sizeof b, 4, NULL, NULL };
	struct kgenome_regions m;
	struct one plain, o;
	uint64_t run = 0;

	memset(b, 0xff, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xeb\x19", 7);
	memcpy(b + 7, "\xe8\x10\x00\x00\x00hi\0\0", 9);
	memcpy(b + 0x10, "\x31\xc0\xc3", 3);
	memcpy(b + 0x20, "\x74\x02\x90\x90\xc3", 5);
	one(&plain, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);

	/* no library: the same blocks as without a map, and the decoded bytes are declared */
	CK(kgenome_regions_init(&m, &cfg) == KGENOME_OK);
	g_regions = &m;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	g_regions = NULL;
	CK(o.g.status == plain.g.status && o.g.n_b == plain.g.n_b && o.g.n_insn == plain.g.n_insn && o.g.n_call == plain.g.n_call && o.g.n_staticlib == 0);
	CK(kgenome_regions_state(&m, 0, &run) == KGENOME_REG_DECODED && run == 7);
	CK(kgenome_regions_state(&m, 7, &run) == KGENOME_REG_UNDECODED && run == 9);
	CK(kgenome_regions_state(&m, 0x10, &run) == KGENOME_REG_DECODED && run == 3);
	CK(kgenome_regions_state(&m, 0x20, &run) == KGENOME_REG_DECODED && run == 5);
	CK(kgenome_regions_state(&m, 0x25, &run) == KGENOME_REG_UNDECODED && run == 0x30 - 0x25);
	CK(kgenome_regions_check(&m));
	kgenome_regions_free(&m);
	kgenome_cfg_obj_free(&o.g, NULL);

	/* the function at 0x10 is declared a library's: it is not decoded, not a block, and the map still says STATICLIB there afterwards (never lowered) */
	CK(kgenome_regions_init(&m, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&m, 0x10, 3, KGENOME_REG_STATICLIB, NULL) == KGENOME_OK);
	g_regions = &m;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	g_regions = NULL;
	CK(o.g.n_staticlib == 1);                       /* the call to 0x10 is refused, not entered */
	CK(blk(&o.g, 0x10) == NULL && blk(&o.g, 0x20) != NULL && blk(&o.g, 0) != NULL);
	CK(o.g.n_insn == plain.g.n_insn - 2u);          /* `xor eax,eax; ret` were not read */
	CK(kgenome_regions_state(&m, 0x10, &run) == KGENOME_REG_STATICLIB && run == 3);
	CK(kgenome_regions_state(&m, 0, &run) == KGENOME_REG_DECODED && run == 7);
	CK(kgenome_regions_state(&m, 0x20, &run) == KGENOME_REG_DECODED && run == 5);
	CK(kgenome_regions_check(&m));
	kgenome_regions_free(&m);
	kgenome_cfg_obj_free(&o.g, NULL);
	kgenome_cfg_obj_free(&plain.g, NULL);
}

/* THE LIBRARY GATE AND THE ENTRY PROBE (cfg.h, `regions`). The image: 0 `lea rdi,[rip+0x19]` (main, 0x20), 7 `call 0x40`, 0xc `hlt` - the entry routine, a library run [0, 0x10);
 * 0x20 main: `call 0x50; ret`; 0x40 `ret`, a library function (run [0x40, 0x44)); 0x50 the author's helper `xor eax,eax; ret`. The entry is the anchor's floor. */
static void lib_image(uint8_t *b, uint32_t n)
{
	memset(b, 0xcc, n);
	memcpy(b, "\x48\x8d\x3d\x19\x00\x00\x00\xe8\x34\x00\x00\x00\xf4", 13);
	memcpy(b + 0x20, "\xe8\x2b\x00\x00\x00\xc3", 6);
	b[0x40] = 0xc3;
	memcpy(b + 0x50, "\x31\xc0\xc3", 3);
}

static void t_lib_probe(void)
{
	static uint8_t b[0x60];
	static const uint64_t s0[1] = { 0 };
	struct kgenome_regions_cfg cfg = { sizeof b, 4, NULL, NULL };
	struct kgenome_regions m;
	struct one o;

	lib_image(b, sizeof b);
	/* the library is not entered but its entry routine is read: `main` (a pointer it passes) and the helper `main` calls are blocks, the library function is not */
	CK(kgenome_regions_init(&m, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&m, 0, 0x10, KGENOME_REG_STATICLIB, NULL) == KGENOME_OK);
	CK(kgenome_regions_declare(&m, 0x40, 4, KGENOME_REG_STATICLIB, NULL) == KGENOME_OK);
	g_regions = &m;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	g_regions = NULL;
	o.rq.regions = &m;
	o.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	o.rq.anchor.root = 0x40;
	o.rq.anchor.floor = 0;
	o.rq.entry = 0;
	kgenome_cfg_obj_free(&o.g, NULL);
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && blk(&o.g, 0) && blk(&o.g, 0x20) && blk(&o.g, 0x50) && !blk(&o.g, 0x40));
	CK(o.g.lib_probe_insn == 3 && o.g.lib_probe_cut == 0 && o.g.n_staticlib >= 1 && o.g.anchor == KGENOME_BROKEN && o.g.anchor_invalid == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* the same object with the map not handed: the anchor heuristic, and the library function is read */
	o.rq.regions = NULL;
	o.seed[0].off = 0;
	o.rq.n_seed = 1;                                   /* (the heuristic reads the root, not the entry: the entry is a seed) */
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(blk(&o.g, 0x20) && blk(&o.g, 0x40) && o.g.n_staticlib == 0 && o.g.lib_probe_insn == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* the entry not given: the gate still keeps the library out, nothing is probed (and `main`, named only by the library, is not found: said by no probe) */
	o.rq.regions = &m;
	o.rq.entry = KGENOME_BROKEN;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(!blk(&o.g, 0x40) && o.g.lib_probe_insn == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	kgenome_regions_free(&m);
}

/* A jump from the author's code into a library run is refused like a call, and nothing there is read (0x50: jmp 0x40). */
static void t_lib_tailjmp(void)
{
	static uint8_t b[0x60];
	static const uint64_t s0[1] = { 0x50 };
	struct kgenome_regions_cfg cfg = { sizeof b, 4, NULL, NULL };
	struct kgenome_regions m;
	struct one o;

	lib_image(b, sizeof b);
	memcpy(b + 0x50, "\xe9\xeb\xff\xff\xff", 5);
	CK(kgenome_regions_init(&m, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&m, 0x40, 4, KGENOME_REG_STATICLIB, NULL) == KGENOME_OK);
	g_regions = &m;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	g_regions = NULL;
	CK(o.g.status == KGENOME_OK && blk(&o.g, 0x50) && !blk(&o.g, 0x40) && o.g.n_staticlib == 1);
	kgenome_regions_free(&m);
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* The probe is bounded (KGENOME_CFG_OBJ_PROBE_INSN): an entry routine that never ends is read to the bound, said, and the descent goes on. */
static void t_lib_probe_cut(void)
{
	enum { N = 9000 };
	static uint8_t b[N];
	static const uint64_t s0[1] = { 0 };
	struct kgenome_regions_cfg cfg = { N, 4, NULL, NULL };
	struct kgenome_regions m;
	struct one o;

	memset(b, 0x90, sizeof b);
	b[N - 1] = 0xc3;
	CK(kgenome_regions_init(&m, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&m, 0, N, KGENOME_REG_STATICLIB, NULL) == KGENOME_OK);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.rq.regions = &m;
	o.rq.entry = 0;
	kgenome_cfg_obj_free(&o.g, NULL);
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.lib_probe_cut == 1 && o.g.lib_probe_insn >= KGENOME_CFG_OBJ_PROBE_INSN && o.g.lib_probe_insn < KGENOME_CFG_OBJ_PROBE_INSN + 64u);
	CK(o.g.status == KGENOME_OK);
	kgenome_regions_free(&m);
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* a join: a second seed inside a run read before splits that run's block, and a path that runs into a read instruction falls into it */
static void t_join(void)
{
	static const uint8_t b[] = { 0x90, 0x90, 0x90, 0xc3 };
	static const uint64_t s[2] = { 0, 2 };
	struct one o;

	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s, 2, 0);
	/* the worklist reads the last seed first (2: nop; ret), then 0 runs into 2 */
	CK(o.g.status == KGENOME_OK && o.g.n_b == 2 && o.g.n_insn == 4);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_FALL && blk(&o.g, 0)->succ[1] == idx(&o.g, 2) && blk(&o.g, 0)->len == 2);
	CK(blk(&o.g, 2) && blk(&o.g, 2)->term == KGENOME_CFG_OBJ_T_RET && (blk(&o.g, 2)->flags & KGENOME_CFG_OBJ_B_SEED));
	CK(o.g.n_e == 2);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* a loop: a branch back into the run that read it makes its target a leader (nop; nop; jne 1; ret) */
	{
		static const uint8_t l[] = { 0x90, 0x90, 0x75, 0xfd, 0xc3 };
		static const uint64_t z[1] = { 0 };

		one(&o, KGENOME_ARCH_X86_64, 0, l, sizeof l, z, 1, 0);
		CK(o.g.n_b == 3 && blk(&o.g, 1) && (blk(&o.g, 1)->flags & KGENOME_CFG_OBJ_B_BRANCHED) && blk(&o.g, 1)->term == KGENOME_CFG_OBJ_T_COND &&
		   blk(&o.g, 1)->succ[0] == idx(&o.g, 1) && blk(&o.g, 1)->succ[1] == idx(&o.g, 4) && blk(&o.g, 0)->succ[1] == idx(&o.g, 1));
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* the other order: 0 is read first, the seed 2 lands on a read instruction and still starts a block */
	{
		static const uint64_t r[2] = { 2, 0 };

		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, r, 2, 0);
		CK(o.g.n_b == 2 && blk(&o.g, 2) && blk(&o.g, 0) && blk(&o.g, 0)->succ[1] == idx(&o.g, 2));
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* what is not known is said: an indirect jump, an indirect call, a call out of the code, a jump into an instruction, bytes that decode as nothing, a seed out of the code */
static void t_said(void)
{
	static uint8_t b[0x20];
	static const uint64_t s[5] = { 0, 2, 0x10, 0x18, 0x40 };
	struct one o;
	uint32_t i;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xff\xe0", 2);                                       /* 0: jmp rax */
	memcpy(b + 2, "\xff\xd0\xe8\x00\x10\x00\x00\xc3", 8);           /* 2: call rax; 4: call 0x1009 (outside); 9: ret */
	memcpy(b + 0x10, "\xb8\xeb\x01\x00\x00\xeb\xfa", 7);            /* 0x10: mov eax,0x1eb; 0x15: jmp 0x11 (inside the mov) */
	b[0x18] = 0x06;                                                 /* 0x18: push es is no x86-64 instruction */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s, 5, 0);
	CK(o.g.status == KGENOME_OK);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_INDIRECT && o.g.n_indirect_jmp == 1);
	CK(o.g.n_indirect_call == 1 && o.g.n_call == 2 && (o.g.call[0].flags & KGENOME_CFG_OBJ_C_INDIRECT) && o.g.call[0].tgt_blk == KGENOME_CFG_NONE);
	CK(o.g.call[1].at == 4 && o.g.call[1].tgt_blk == KGENOME_CFG_NONE && has_loose(&o.g, o.g.call[1].target, KGENOME_CFG_OBJ_W_OUTSIDE));
	CK(has_loose(&o.g, 0x11, KGENOME_CFG_OBJ_W_OVERLAP) && blk(&o.g, 0x10) && blk(&o.g, 0x10)->term == KGENOME_CFG_OBJ_T_JUMP &&
	   blk(&o.g, 0x10)->succ[0] == KGENOME_CFG_NONE);
	for (i = 0; i < o.g.n_e; i++) {
		if (o.g.e[i].off == 0x18)
			CK(o.g.e[i].blk == KGENOME_CFG_NONE && o.g.e[i].why == KGENOME_CFG_OBJ_W_UNDECODABLE);
		if (o.g.e[i].off == 0x40)
			CK(o.g.e[i].blk == KGENOME_CFG_NONE && o.g.e[i].why == KGENOME_CFG_OBJ_W_OUTSIDE);
	}
	CK(o.g.n_e == 5);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* ANTI-DISASSEMBLY: a branch into the middle of the instruction behind it (`je +1; mov eax, imm32` with a ret inside the imm): the target is pushed
	 * unread, then the path's own next instruction covers it; when it is popped it is inside an instruction: LOOSE/OVERLAP, said, not read */
	{
		static const uint8_t c[] = { 0x74, 0x01, 0xb8, 0xc3, 0x90, 0x90, 0x90, 0x0f, 0x0b };
		static const uint64_t z[1] = { 0 };

		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, z, 1, 0);
		CK(o.g.n_loose == 1 && o.g.loose[0].from == 0 && o.g.loose[0].target == 3 && o.g.loose[0].why == KGENOME_CFG_OBJ_W_OVERLAP);
		CK(blk(&o.g, 0) && blk(&o.g, 0)->succ[0] == KGENOME_CFG_NONE && blk(&o.g, 2) && blk(&o.g, 2)->term == KGENOME_CFG_OBJ_T_EXIT);   /* ud2 ends the path */
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* a path that runs into bytes that decode as nothing ends STOP/UNDECODABLE; one that runs off its extent ends STOP/OUTSIDE */
	{
		static const uint8_t c[] = { 0x90, 0x06, 0x90 };
		static const uint64_t z[2] = { 0, 2 };

		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, z, 2, 0);
		CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_STOP && blk(&o.g, 0)->stop == KGENOME_CFG_OBJ_W_UNDECODABLE);
		CK(blk(&o.g, 2) && blk(&o.g, 2)->term == KGENOME_CFG_OBJ_T_STOP && blk(&o.g, 2)->stop == KGENOME_CFG_OBJ_W_OUTSIDE);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* a two-byte instruction whose second byte is the first of an instruction another path read: OVERLAP, not read */
	{
		static const uint8_t c[] = { 0x90, 0x74, 0x90, 0xc3 };          /* seed 2: nop; ret.  seed 0: nop; je (over 2) */
		static const uint64_t z[2] = { 0, 2 };

		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, z, 2, 0);
		CK(blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 1 && blk(&o.g, 0)->stop == KGENOME_CFG_OBJ_W_OVERLAP && o.g.n_insn == 3);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* two extents that overlap: the bytes they share are one place, read once */
	{
		static uint8_t c[0x18];
		static const uint64_t z[2] = { 0, 0x10 };

		memset(c, 0x90, sizeof c);
		c[0x10] = 0xc3;
		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, z, 2, 0);
		kgenome_cfg_obj_free(&o.g, NULL);
		{
			struct kgenome_cfg_obj_ext two[2] = { { 0, 0x14 }, { 0x08, 0x10 } };

			o.rq.ext = two;
			o.rq.n_ext = 2;
			(void)kgenome_cfg_obj_build(&o.rq, &o.g);
			CK(o.g.status == KGENOME_OK && o.g.n_insn == 17 && o.g.n_b == 2 && blk(&o.g, 0x10) && blk(&o.g, 0)->len == 0x10);
			kgenome_cfg_obj_free(&o.g, NULL);
		}
	}
	/* an instruction that would run into one another path read: the path stops before it (OVERLAP), nothing is read twice */
	{
		static const uint8_t c[] = { 0x90, 0xb8, 0x90, 0x90, 0x90, 0x90, 0xc3 };      /* seed 2: nop x4; ret.  seed 0: nop; mov eax,imm32 over them */
		static const uint64_t z[2] = { 0, 2 };

		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, z, 2, 0);
		CK(blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 1 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_STOP && blk(&o.g, 0)->stop == KGENOME_CFG_OBJ_W_OVERLAP);
		CK(blk(&o.g, 2) && blk(&o.g, 2)->n_insn == 5);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* the caller's allocator: refuses after `left` allocations */
static int g_left = -1;
static void *cnt_alloc(void *u, size_t n) { (void)u; if (g_left == 0) return NULL; if (g_left > 0) g_left--; return malloc(n); }
static void cnt_release(void *u, void *p, size_t n) { (void)u; (void)n; free(p); }

/* more instructions, calls, entries and loose targets than the first allocation holds (64): the tables grow and keep what they held; a refused allocation at
 * each place is NOMEM with nothing held */
static void t_grow(void)
{
	static uint8_t b[0x400];
	static uint64_t s[100];
	struct one o;
	uint32_t i, k;
	int ok_all = 1;

	memset(b, 0x90, sizeof b);
	for (i = 0; i < 100; i++) {                                     /* 100 calls out of the code: 100 loose rows, 100 calls */
		b[i * 5u] = 0xe8;
		memset(b + i * 5u + 1u, 0x7f, 4);
		s[i] = i * 5u;
	}
	b[0x3ff] = 0xc3;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s, 8, 0);
	o.rq.seed = NULL;
	o.rq.n_seed = 0;
	kgenome_cfg_obj_free(&o.g, NULL);
	{
		struct kgenome_cfg_obj_seed sd[100];

		for (i = 0; i < 100; i++) {
			sd[i].off = s[i];
			sd[i].src = 1;
		}
		o.rq.seed = sd;
		o.rq.n_seed = 100;
		(void)kgenome_cfg_obj_build(&o.rq, &o.g);
		CK(o.g.status == KGENOME_OK && o.g.n_call == 100 && o.g.n_loose == 100 && o.g.n_e == 100 && o.g.n_b == 100 && o.g.n_insn == 100u + (0x400u - 500u));
		kgenome_cfg_obj_free(&o.g, NULL);
		o.rq.mem.alloc = cnt_alloc;
		o.rq.mem.release = cnt_release;
		for (k = 0; k < 40; k++) {
			g_left = (int)k;
			(void)kgenome_cfg_obj_build(&o.rq, &o.g);
			if (o.g.status == KGENOME_OK)
				break;
			ok_all &= o.g.status == KGENOME_NOMEM && o.g.b == NULL && o.g.n_b == 0;
			kgenome_cfg_obj_free(&o.g, &o.rq.mem);
		}
		CK(ok_all && k > 3 && k < 40);
		kgenome_cfg_obj_free(&o.g, &o.rq.mem);
		g_left = -1;
	}
}

static uint64_t g_cur, g_peak;
static void *peak_alloc(void *u, size_t n)
{
	size_t *p = malloc(n + sizeof(size_t) * 2u);

	(void)u;
	if (!p)
		return NULL;
	p[0] = n;
	g_cur += n;
	if (g_cur > g_peak)
		g_peak = g_cur;
	return p + 2;
}
static void peak_release(void *u, void *q, size_t n)
{
	size_t *p = (size_t *)q - 2;

	(void)u;
	g_cur -= p[0];
	(void)n;
	free(p);
}

static void t_budget(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	struct kgenome_budget bud;
	uint32_t i, stops = 0;

	memset(b, 0xff, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xeb\x19", 7);
	memcpy(b + 0x10, "\x31\xc0\xc3", 3);
	memcpy(b + 0x20, "\x74\x02\x90\x90\xc3", 5);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 3);
	CK(o.g.status == KGENOME_OVER_BUDGET && o.g.n_insn == 3);
	/* FLIP 2026-11-30 (T1T-4): the path stops after the `je` at 0x20 (the work bound); its block keeps COND and its taken edge, `stop` says BUDGET (it was T_STOP) */
	for (i = 0; i < o.g.n_b; i++)
		if (o.g.b[i].stop == KGENOME_CFG_OBJ_W_BUDGET)
			stops++;
	CK(stops == 1);
	CK(idx(&o.g, 0x20) != KGENOME_CFG_NONE && o.g.b[idx(&o.g, 0x20)].term == KGENOME_CFG_OBJ_T_COND && o.g.b[idx(&o.g, 0x20)].stop == KGENOME_CFG_OBJ_W_BUDGET &&
	   o.g.b[idx(&o.g, 0x20)].succ[1] == KGENOME_CFG_NONE);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* a seed the work bound never reached says so */
	{
		static const uint64_t two[2] = { 0, 0x10 };

		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, two, 2, 1);
		CK(o.g.status == KGENOME_OVER_BUDGET && o.g.n_e == 2 &&
		   ((o.g.e[0].why == KGENOME_CFG_OBJ_W_BUDGET) + (o.g.e[1].why == KGENOME_CFG_OBJ_W_BUDGET)) == 1);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* THE BYTE ALLOWANCE, swept: no build ever holds more than it allows (the caller's allocator counts), what is kept grows with it, a partial answer is
	 * OVER_BUDGET, and the first allowance that answers OK answers what no allowance does */
	{
		uint32_t full_insn, full_b, mb, saw_partial = 0, saw_none = 0, bad = 0;

		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
		full_insn = (uint32_t)o.g.n_insn;
		full_b = o.g.n_b;
		kgenome_cfg_obj_free(&o.g, NULL);
		for (mb = 8; mb < 32768u; mb += 8u) {
			memset(&bud, 0, sizeof bud);
			bud.max_bytes = mb;
			one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
			o.rq.n_seed = 1;
			o.rq.budget = &bud;
			o.rq.mem.alloc = peak_alloc;
			o.rq.mem.release = peak_release;
			g_cur = g_peak = 0;
			(void)kgenome_cfg_obj_build(&o.rq, &o.g);
			bad += g_peak > mb;
			if (o.g.status == KGENOME_OVER_BUDGET && !o.g.n_b)
				saw_none++;
			else if (o.g.status == KGENOME_OVER_BUDGET)
				saw_partial++;          /* blocks kept, a later table refused: true and partial */
			else if (o.g.status == KGENOME_OK)
				bad += o.g.n_insn != full_insn || o.g.n_b != full_b;
			else
				bad++;
			{
				const enum kgenome_status st = o.g.status;

				kgenome_cfg_obj_free(&o.g, &o.rq.mem);
				bad += g_cur != 0;      /* everything given back */
				if (st == KGENOME_OK)
					break;
			}
		}
		if (bad || !saw_none || !saw_partial || mb >= 32768u) printf("  sweep: bad %u none %u partial %u mb %u full %u\n", bad, saw_none, saw_partial, mb, full_insn);
		CK(!bad && saw_none && saw_partial && mb < 32768u);
	}
	/* the byte allowance: too small for the map, nothing is held */
	memset(&bud, 0, sizeof bud);
	bud.max_bytes = 16;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.rq.n_seed = 1;
	o.rq.budget = &bud;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OVER_BUDGET && o.g.n_b == 0 && o.g.b == NULL);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* no ISA row: said */
	one(&o, KGENOME_ARCH_RISCV64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_UNSUPPORTED && o.g.n_b == 0);
	/* hostile requests */
	CK(kgenome_cfg_obj_build(NULL, &o.g) == KGENOME_BAD_INPUT && kgenome_cfg_obj_build(&o.rq, NULL) == KGENOME_BAD_INPUT);
	CK(kgenome_cfg_obj_block_at(NULL, 0) == KGENOME_CFG_NONE);
}

/* MIPS32 BE: `b +8` with its delay slot, data, `jr $ra` with its delay slot: two blocks of two instructions; the data is not read */
static void t_mips_delay(void)
{
	static const uint8_t b[] = {
		0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,         /* 0: b 0x0c; nop */
		0xff, 0xff, 0xff, 0xff,                                 /* 8: data */
		0x03, 0xe0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00          /* 0x0c: jr $ra; nop */
	};
	static const uint64_t s0[1] = { 0 };
	struct one o;

	one(&o, KGENOME_ARCH_MIPS, 1, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_b == 2 && o.g.n_insn == 4);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 2 && blk(&o.g, 0)->len == 8 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_JUMP &&
	   blk(&o.g, 0)->succ[0] == idx(&o.g, 0x0c));
	CK(blk(&o.g, 0x0c) && blk(&o.g, 0x0c)->n_insn == 2 && blk(&o.g, 0x0c)->term == KGENOME_CFG_OBJ_T_RET);
	CK(kgenome_cfg_obj_block_at(&o.g, 8) == KGENOME_CFG_NONE);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* `jr $t9` is a jump through a register (a PIC tail call), not a return */
	{
		static const uint8_t t9[] = { 0x03, 0x20, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00 };

		one(&o, KGENOME_ARCH_MIPS, 1, t9, sizeof t9, s0, 1, 0);
		CK(o.g.n_b == 1 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_INDIRECT && o.g.n_indirect_jmp == 1);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* ARM (ARMv4 call through a register): `mov lr, pc; mov pc, r3; bx lr` is one block with a call; without the `mov lr, pc` the jump ends the block */
static void t_arm_pair(void)
{
	static const uint8_t b[] = { 0x0f, 0xe0, 0xa0, 0xe1, 0x03, 0xf0, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };
	static const uint8_t c[] = { 0x00, 0x00, 0xa0, 0xe1, 0x03, 0xf0, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };     /* mov r0, r0 instead */
	static const uint64_t s0[1] = { 0 };
	struct one o;

	one(&o, KGENOME_ARCH_ARM, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_b == 1 && o.g.n_insn == 3 && blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET);
	CK(o.g.n_call == 1 && o.g.call[0].at == 4 && o.g.call[0].flags == (KGENOME_CFG_OBJ_C_INDIRECT | KGENOME_CFG_OBJ_C_LINKED) && o.g.n_indirect_call == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
	one(&o, KGENOME_ARCH_ARM, 0, c, sizeof c, s0, 1, 0);
	CK(o.g.n_b == 1 && o.g.n_insn == 2 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_INDIRECT && o.g.n_call == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* `bxeq lr` leaves only when the condition holds: the path goes on (COND_EXIT, fall-through), `bx lr` returns */
	{
		static const uint8_t d[] = { 0x1e, 0xff, 0x2f, 0x01, 0x1e, 0xff, 0x2f, 0xe1 };

		one(&o, KGENOME_ARCH_ARM, 0, d, sizeof d, s0, 1, 0);
		CK(o.g.n_b == 2 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_COND_EXIT && blk(&o.g, 0)->succ[1] == idx(&o.g, 4) && blk(&o.g, 4)->term == KGENOME_CFG_OBJ_T_RET);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* the pair is two ADJACENT instructions: a `mov lr, pc` that is not right before the jump makes no call */
	{
		const struct kgenome_cfg_isa *isa = kgenome_cfg_isa_of(KGENOME_ARCH_ARM);
		struct kgenome_cell_insn p0, j0;

		CK(kgenome_cell_decode(KGENOME_ARCH_ARM, 0, b, 4, 0x1000, &p0) == 4 && kgenome_cell_decode(KGENOME_ARCH_ARM, 0, b + 4, 4, 0x1004, &j0) == 4);
		p0.at = 0; j0.at = 4;
		CK(isa && kgenome_cfg_isa_linked(isa, &p0, &j0) && !kgenome_cfg_isa_linked(isa, NULL, &j0));
		j0.at = 8;
		CK(!kgenome_cfg_isa_linked(isa, &p0, &j0));
	}
}

/* ---- WHETHER A CALL RETURNS IS A LABEL (2026-11-30, owner Q1; it was "the fall-through waits for its callee", 2026-11-16) ---------------------------------
 * Each object below puts bytes right after a call to a function that cannot return: read as code they are a call to another function. The descent reads them
 * in the same path (a function is decoded whole: owner 2026-11-30), labels the call NORET (term T_NORET, C_NORET, B_NORET) and starts a block of their own
 * that nothing flows into. The rows of 2026-11-16 pinned the opposite (the bytes were not read); they are flipped here with the owner's decision. */

/* x86-64: entry `call f; call g; <garbage: call 0x2c>`; f: `xor eax,eax; ret`; g: `mov eax,60; syscall; ud2` (cfg_isa: ud2 is an EXIT, not a return) */
static void t_noret_x64(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	const struct kgenome_cfg_obj_block *x;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00", 10);       /* 0: call 0x10; 5: call 0x20 */
	memcpy(b + 0x0a, "\xe8\x1d\x00\x00\x00", 5);                       /* 0x0a: garbage, read as code it is `call 0x2c` */
	memcpy(b + 0x10, "\x31\xc0\xc3", 3);
	memcpy(b + 0x20, "\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b", 9);
	b[0x2c] = 0xc3;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == 10 && o.g.n_b == 5);
	CK(blk(&o.g, 0x0a) && blk(&o.g, 0x0a)->n_insn == 2 && blk(&o.g, 0x0a)->term == KGENOME_CFG_OBJ_T_EXIT && blk(&o.g, 0x2c) &&
	   (blk(&o.g, 0x2c)->flags & KGENOME_CFG_OBJ_B_CALLED));
	x = blk(&o.g, 0);
	CK(x && x->len == 10 && x->n_insn == 2 && x->n_call == 2 && x->succ[0] == KGENOME_CFG_NONE && x->succ[1] == KGENOME_CFG_NONE);
	CK(x && x->term == KGENOME_CFG_OBJ_T_NORET && (x->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(blk(&o.g, 0x10) && blk(&o.g, 0x10)->term == KGENOME_CFG_OBJ_T_RET && !(blk(&o.g, 0x10)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(blk(&o.g, 0x20) && blk(&o.g, 0x20)->term == KGENOME_CFG_OBJ_T_EXIT && (blk(&o.g, 0x20)->flags & (KGENOME_CFG_OBJ_B_CALLED | KGENOME_CFG_OBJ_B_NORET)) ==
	   (KGENOME_CFG_OBJ_B_CALLED | KGENOME_CFG_OBJ_B_NORET));
	CK(o.g.n_call == 3 && o.g.call[0].flags == 0 && o.g.call[1].at == 5 && o.g.call[1].flags == KGENOME_CFG_OBJ_C_NORET && o.g.call[2].flags == 0);
	CK(o.g.n_noret_call == 1 && o.g.n_assumed == 0 && o.g.n_round == 1 && o.g.n_loose == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* i386: the same with g an endless loop `jmp $` (no return on any path: it is not an exit of the table, it is a loop with no way out) */
static void t_noret_i386(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00\xe8\x1d\x00\x00\x00", 15);
	memcpy(b + 0x10, "\x31\xc0\xc3", 3);
	memcpy(b + 0x20, "\xeb\xfe", 2);
	b[0x2c] = 0xc3;
	one(&o, KGENOME_ARCH_X86, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == 8 && o.g.n_b == 5);
	CK(blk(&o.g, 0x0a) && !(blk(&o.g, 0x0a)->flags & KGENOME_CFG_OBJ_B_CALLED) && blk(&o.g, 0x2c) && blk(&o.g, 0)->succ[1] == KGENOME_CFG_NONE);
	CK(blk(&o.g, 0x20) && blk(&o.g, 0x20)->term == KGENOME_CFG_OBJ_T_JUMP && blk(&o.g, 0x20)->succ[0] == idx(&o.g, 0x20));
	CK(blk(&o.g, 0x20) && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && o.g.n_noret_call == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* a fixed point over layers: entry `call g2; <garbage>`; g2 `call h; <garbage>`; h `ud2`. g2 does not return because h does not; both calls are NORET and
 * each garbage run is read as a block of its own. And a tail jump: f `jmp g` where g is `ud2`: f does not return either. */
static void t_noret_layers(void)
{
	static uint8_t b[0x40];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x1b\x00\x00\x00\xe8\x2b\x00\x00\x00", 10);       /* 0: call 0x20; 5: garbage `call 0x35` */
	memcpy(b + 0x20, "\xe8\x0b\x00\x00\x00\xe8\x0b\x00\x00\x00", 10); /* 0x20: call 0x30; 0x25: garbage `call 0x35` */
	memcpy(b + 0x30, "\x0f\x0b", 2);
	b[0x35] = 0xc3;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && blk(&o.g, 5) && blk(&o.g, 0x25) && blk(&o.g, 0x35) && blk(&o.g, 0)->succ[1] == KGENOME_CFG_NONE);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->len == 5 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET);
	CK(blk(&o.g, 0x20) && blk(&o.g, 0x20)->term == KGENOME_CFG_OBJ_T_NORET && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(o.g.n_noret_call == 2 && o.g.n_assumed == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xe8\x1d\x00\x00\x00", 10);       /* 0: call 0x10; 5: garbage `call 0x27` */
	memcpy(b + 0x10, "\xe9\x0b\x00\x00\x00", 5);                       /* 0x10: jmp 0x20 */
	memcpy(b + 0x20, "\x0f\x0b", 2);
	b[0x27] = 0xc3;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && blk(&o.g, 5) && blk(&o.g, 0x27) && blk(&o.g, 0)->len == 5);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && o.g.n_noret_call == 1);
	CK(blk(&o.g, 0x20) && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_BRANCHED) && !(blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_CALLED));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* What may return lets the continuation be read: a callee that ends in an indirect jump (a switch), a callee whose bytes do not decode (said LOOSE, assumed to
 * return), a callee outside the extent, and a continuation another path read first (a join on release). */
static void t_returns(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\x90\xc3", 7);                      /* 0: call 0x10; nop; ret */
	memcpy(b + 0x10, "\xff\x24\xc5\x00\x10\x00\x00", 7);              /* 0x10: jmp [rax*8+0x1000] */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.n_insn == 4 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 3 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET);
	CK(blk(&o.g, 0x10) && blk(&o.g, 0x10)->term == KGENOME_CFG_OBJ_T_INDIRECT && !(blk(&o.g, 0x10)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(o.g.n_noret_call == 0 && o.g.n_assumed == 0 && o.g.n_round == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	b[0x10] = 0x06;                                                     /* not an x86-64 instruction */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.n_insn == 3 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 3 && has_loose(&o.g, 0x10, KGENOME_CFG_OBJ_W_UNDECODABLE));
	CK(o.g.n_round == 0);           /* released when its callee's place was found unreadable, not by a proof round */
	kgenome_cfg_obj_free(&o.g, NULL);
	memcpy(b, "\xe8\x00\x10\x00\x00", 5);                              /* 0: call 0x1005 (outside) */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.n_insn == 3 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 3 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* a callee whose one way out is a jump out of the extent (a tail call outside) may return: the continuation is read */
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\x90\xc3", 7);
	memcpy(b + 0x10, "\xe9\xeb\x0f\x00\x00", 5);                 /* 0x10: jmp 0x1000 (outside) */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.n_insn == 4 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 3 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET && o.g.n_noret_call == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* a WAITING call does not run into its continuation: entry `call g; L: ret` with g `ud2`, and another seed `jmp L` that reads L (which returns) while the
	 * call waits: the entry still cannot return (its call is NORET; L's return is not the entry's) */
	{
		static const uint64_t s3[2] = { 0x20, 0 };

		memset(b, 0xcc, sizeof b);
		memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);              /* 0: call 0x10; 5: ret */
		memcpy(b + 0x10, "\x0f\x0b", 2);
		memcpy(b + 0x20, "\xe9\xe0\xff\xff\xff", 5);           /* 0x20: jmp 5 */
		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s3, 2, 0);
		CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && (blk(&o.g, 0)->flags & KGENOME_CFG_OBJ_B_NORET));
		CK(blk(&o.g, 5) && !(blk(&o.g, 5)->flags & KGENOME_CFG_OBJ_B_NORET) && o.g.n_noret_call == 1);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* the join: seed 0x20 `jmp 5` is read first (the worklist's last seed), so 5 is read and a leader when f returns and the call is released */
	{
		static const uint64_t s2[2] = { 0, 0x20 };

		memset(b, 0xcc, sizeof b);
		memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);                  /* 0: call 0x10; 5: ret */
		b[0x10] = 0xc3;
		memcpy(b + 0x20, "\xe9\xe0\xff\xff\xff", 5);               /* 0x20: jmp 5 */
		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s2, 2, 0);
		CK(o.g.status == KGENOME_OK && o.g.n_insn == 4 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 1 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_FALL &&
		   blk(&o.g, 0)->succ[1] == idx(&o.g, 5) && !(blk(&o.g, 0)->flags & KGENOME_CFG_OBJ_B_NORET));
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* Recursion. f `call g; ret`, g `call f; ret`: neither can be proven to return or not (each waits on the other): both are RESOLVED AS RETURNING, said
 * (B_ASSUMED, n_assumed 2), and every continuation is read. A recursion with a base case is no cycle of waiting: h `test edi,edi; je L; call h; L: ret`
 * returns through L, nothing is assumed and no proof round is made. */
static void t_recursion(void)
{
	static uint8_t b[0x30];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);                          /* 0: call f; ret */
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);                   /* f 0x10: call g; ret */
	memcpy(b + 0x20, "\xe8\xeb\xff\xff\xff\xc3", 6);                   /* g 0x20: call f; ret */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == 6 && o.g.n_b == 3);
	CK(blk(&o.g, 0x10) && (blk(&o.g, 0x10)->flags & KGENOME_CFG_OBJ_B_ASSUMED) && !(blk(&o.g, 0x10)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(blk(&o.g, 0x20) && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_ASSUMED));
	CK(blk(&o.g, 0) && !(blk(&o.g, 0)->flags & (KGENOME_CFG_OBJ_B_ASSUMED | KGENOME_CFG_OBJ_B_NORET)) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET);
	CK(o.g.n_assumed == 2 && o.g.n_noret_call == 0 && o.g.n_round == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);                          /* 0: call h; ret */
	memcpy(b + 0x10, "\x85\xff\x74\x05\xe8\xf7\xff\xff\xff\xc3", 10);  /* h 0x10: test edi,edi; je 0x19; call h; 0x19: ret */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == 6 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 2);
	CK(o.g.n_assumed == 0 && o.g.n_round == 0 && !(blk(&o.g, 0x10)->flags & (KGENOME_CFG_OBJ_B_ASSUMED | KGENOME_CFG_OBJ_B_NORET)));
	kgenome_cfg_obj_free(&o.g, NULL);
	/* a function that only reaches a recursion cycle waits one round, then is answered by the assumption: entry `call k; ret`, k `call f; ud2`, f/g as above.
	 * k does not return (its call to f is released, and then ud2), so its caller's ret is not read */
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x2b\x00\x00\x00\xc3", 6);                          /* 0: call 0x30 (k); 5: ret */
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);
	memcpy(b + 0x20, "\xe8\xeb\xff\xff\xff\xc3", 6);
	{
		static uint8_t c[0x38];
		static const uint64_t s1[1] = { 0 };

		memcpy(c, b, 0x30);
		memcpy(c + 0x30, "\xe8\xdb\xff\xff\xff\x0f\x0b", 7);       /* k 0x30: call 0x10; ud2 */
		one(&o, KGENOME_ARCH_X86_64, 0, c, 0x37, s1, 1, 0);
		CK(o.g.status == KGENOME_OK && blk(&o.g, 5) && blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && blk(&o.g, 0)->succ[1] == KGENOME_CFG_NONE);
		CK(o.g.n_assumed == 2 && o.g.n_noret_call == 1 && o.g.n_round == 2 && blk(&o.g, 0x30) && (blk(&o.g, 0x30)->flags & KGENOME_CFG_OBJ_B_NORET));
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* What a round proves is kept: a call met AFTER its callee was proven not to return (in a continuation an assumption released) is NORET at once, with no further
 * round. entry `call f; call h; ret`, f/g a recursion pair, a second seed `call h; ud2`, h `ud2`: round 1 proves h and assumes f and g; the entry's continuation
 * then meets `call h`. And a cycle of three (f -> g -> k -> f) is one component: all three are assumed. And a released continuation past the extent's end
 * stops there (STOP/OUTSIDE on the call). */
static void t_proof_kept(void)
{
	static uint8_t b[0x48];
	static const uint64_t s2[2] = { 0x40, 0 };
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xe8\x26\x00\x00\x00\xc3", 11);      /* 0: call 0x10; 5: call 0x30; 0xa: ret */
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);                       /* f: call g; ret */
	memcpy(b + 0x20, "\xe8\xeb\xff\xff\xff\xc3", 6);                       /* g: call f; ret */
	memcpy(b + 0x30, "\x0f\x0b", 2);                                           /* h: ud2 */
	memcpy(b + 0x40, "\xe8\xeb\xff\xff\xff\x0f\x0b", 7);                  /* 0x40: call h; ud2 */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s2, 2, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_round == 1 && o.g.n_assumed == 2 && o.g.n_noret_call == 2);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && blk(&o.g, 0)->n_insn == 2 && blk(&o.g, 0xa) && blk(&o.g, 0xa)->term == KGENOME_CFG_OBJ_T_RET);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);                              /* 0: call f; ret */
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);                       /* f: call g; ret */
	memcpy(b + 0x20, "\xe8\x0b\x00\x00\x00\xc3", 6);                       /* g: call k; ret */
	memcpy(b + 0x30, "\xe8\xdb\xff\xff\xff\xc3", 6);                       /* k: call f; ret */
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == 8 && o.g.n_assumed == 3 && o.g.n_round == 1);
	CK(blk(&o.g, 0x30) && (blk(&o.g, 0x30)->flags & KGENOME_CFG_OBJ_B_ASSUMED) && blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET);
	kgenome_cfg_obj_free(&o.g, NULL);
	{
		static uint8_t c[0x15];
		static const uint64_t s1[1] = { 0x10 };

		memset(c, 0xcc, sizeof c);
		c[0] = 0xc3;                                                            /* f 0: ret */
		memcpy(c + 0x10, "\xe8\xeb\xff\xff\xff", 5);                       /* 0x10: call 0, the extent's last bytes */
		one(&o, KGENOME_ARCH_X86_64, 0, c, sizeof c, s1, 1, 0);
		CK(blk(&o.g, 0x10) && blk(&o.g, 0x10)->term == KGENOME_CFG_OBJ_T_STOP && blk(&o.g, 0x10)->stop == KGENOME_CFG_OBJ_W_OUTSIDE);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
}

/* A CHAIN OF 70 RECURSION CYCLES, each reached only from the continuation of the one before it (f_i `call g_i; call f_i+1; ret`, g_i `call f_i; ret`). It cost a
 * proof round per cycle while a continuation waited (2026-11-16: the bound KGENOME_CFG_OBJ_PROOF_ROUNDS fired). Since a call no longer stops a path (2026-11-30)
 * every continuation is read before the proof, so ONE round finds every cycle and assumes all 140 callees; the bound stays as a guard of work. */
static void t_round_bound(void)
{
	enum { NCYC = 70 };
	static uint8_t b[NCYC * 0x20 + 0x10];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	uint32_t i, assumed = 0;
	int32_t d;

	memset(b, 0xcc, sizeof b);
	for (i = 0; i < NCYC; i++) {
		uint8_t *f = b + 0x20u * i, *g = f + 0x10;

		f[0] = 0xe8; d = 0x10 - 5; memcpy(f + 1, &d, 4);                        /* call g_i */
		f[5] = 0xe8; d = 0x20 - 10; memcpy(f + 6, &d, 4);                       /* call f_i+1 (the last one: the trailing ret) */
		f[10] = 0xc3;
		g[0] = 0xe8; d = -0x10 - 5; memcpy(g + 1, &d, 4);                       /* call f_i */
		g[5] = 0xc3;
	}
	b[NCYC * 0x20] = 0xc3;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0x10;                                                           /* the chain starts at g_0 (whose caller f_0 is not read first) */
	o.rq.n_seed = 1;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && o.g.n_insn == NCYC * 5u + 1u);
	CK(o.g.n_round == 1u);
	for (i = 0; i < o.g.n_b; i++)
		assumed += (o.g.b[i].flags & KGENOME_CFG_OBJ_B_ASSUMED) != 0;
	CK(assumed == o.g.n_assumed && o.g.n_assumed == 2u * NCYC);    /* f_i and g_i of every cycle */
	kgenome_cfg_obj_free(&o.g, NULL);
	(void)s0;
}

/* the work bound: the path says STOP/BUDGET where it fired (a call no longer stops a path: the bound falls on the instruction after it) */
static void t_wait_budget(void)
{
	static uint8_t b[0x20];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xc3", 6);
	memcpy(b + 0x10, "\x90\xc3", 2);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 1);
	CK(o.g.status == KGENOME_OVER_BUDGET && o.g.n_insn == 1 && blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_STOP &&
	   blk(&o.g, 0)->stop == KGENOME_CFG_OBJ_W_BUDGET);
	kgenome_cfg_obj_free(&o.g, NULL);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 2);
	CK(o.g.status == KGENOME_OVER_BUDGET && o.g.n_insn == 2 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 2 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_RET &&
	   !blk(&o.g, 0x10));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* ARM (A32, LE): entry `bl f; bl g; <garbage: bl 0x20>`; f `bx lr`; g `b g`. And `blx label` goes to Thumb code: not read (LOOSE/ISA), assumed to return. */
static void t_noret_arm(void)
{
	static uint8_t b[0x28];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0, sizeof b);
	memcpy(b, "\x02\x00\x00\xeb\x02\x00\x00\xeb\x04\x00\x00\xeb", 12); /* 0: bl 0x10; 4: bl 0x14; 8: garbage `bl 0x20` */
	memcpy(b + 0x10, "\x1e\xff\x2f\xe1\xfe\xff\xff\xea", 8);           /* 0x10: bx lr; 0x14: b 0x14 */
	memcpy(b + 0x20, "\x1e\xff\x2f\xe1", 4);
	one(&o, KGENOME_ARCH_ARM, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && blk(&o.g, 8) && blk(&o.g, 0x20) && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_CALLED));
	CK(blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 2 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET && o.g.n_noret_call == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(b, 0, sizeof b);
	memcpy(b, "\x02\x00\x00\xfa\x1e\xff\x2f\xe1", 8);                   /* 0: blx 0x10 (Thumb); 4: bx lr */
	memcpy(b + 0x10, "\x70\x47", 2);                                    /* 0x10: Thumb `bx lr` */
	one(&o, KGENOME_ARCH_ARM, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.n_insn == 2 && blk(&o.g, 0) && blk(&o.g, 0)->n_insn == 2 && kgenome_cfg_obj_block_at(&o.g, 0x10) == KGENOME_CFG_NONE);
	CK(has_loose(&o.g, 0x10, KGENOME_CFG_OBJ_W_ISA));
	kgenome_cfg_obj_free(&o.g, NULL);
	/* the same word as a `bl` (cond 0b1110) IS read: the instruction set test is the condition field and nothing else */
	b[3] = 0xeb;
	one(&o, KGENOME_ARCH_ARM, 0, b, sizeof b, s0, 1, 0);
	CK(blk(&o.g, 0x10) != NULL && !has_loose(&o.g, 0x10, KGENOME_CFG_OBJ_W_ISA));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* MIPS32 BE, delay slots: entry `jal f; nop; jal g; nop; <garbage: jal 0x40; nop>`; f `jr ra; nop`; g `b g; nop`. The slot of a call is read with the call and
 * belongs to its block; f's continuation goes on in the same block; g's is read and starts a block of its own after the slot. */
static void t_noret_mips(void)
{
	static uint8_t b[0x48];
	static const uint64_t s0[1] = { 0 };
	static const uint32_t w[][2] = { { 0x00, 0x0c10000c }, { 0x08, 0x0c100008 }, { 0x10, 0x0c100010 }, { 0x20, 0x1000ffff }, { 0x30, 0x03e00008 },
					 { 0x40, 0x03e00008 } };
	struct one o;
	uint32_t i;

	memset(b, 0, sizeof b);                                             /* 0 is `nop` */
	for (i = 0; i < sizeof w / sizeof *w; i++) {
		b[w[i][0]] = (uint8_t)(w[i][1] >> 24);
		b[w[i][0] + 1u] = (uint8_t)(w[i][1] >> 16);
		b[w[i][0] + 2u] = (uint8_t)(w[i][1] >> 8);
		b[w[i][0] + 3u] = (uint8_t)w[i][1];
	}
	one(&o, KGENOME_ARCH_MIPS, 1, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->len == 0x10 && blk(&o.g, 0)->n_insn == 4 && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_NORET);
	CK(blk(&o.g, 0x10) && blk(&o.g, 0x40) && (blk(&o.g, 0x40)->flags & KGENOME_CFG_OBJ_B_CALLED));
	CK(blk(&o.g, 0x20) && blk(&o.g, 0x20)->n_insn == 2 && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_NORET));
	CK(blk(&o.g, 0x30) && blk(&o.g, 0x30)->term == KGENOME_CFG_OBJ_T_RET && o.g.n_noret_call == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
}


/* PM5-D2 (2026-11-17): the ONE trap instruction behind a call that does not return goes in the call's block, which still ends T_NORET; a trap a seed names
 * (a leader) is not taken; what is not a trap is not read. 0: call 0x10; 5: hlt; 6: ud2 (not read: one trap only); 0x10: jmp $. RED before traps(): the
 * block was 5 bytes. Then with a seed at 5 the hlt is that seed's block, not the call's. */
static void t_trap(void)
{
	static uint8_t b[0x20];
	static const uint64_t s0[1] = { 0 }, s1[2] = { 0, 5 };
	struct one o;
	const struct kgenome_cfg_obj_block *x;

	memset(b, 0x00, sizeof b);
	memcpy(b, "\xe8\x0b\x00\x00\x00\xf4\x0f\x0b", 8);
	memcpy(b + 0x10, "\xeb\xfe", 2);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	x = blk(&o.g, 0);
	CK(o.g.status == KGENOME_OK && x && x->len == 6 && x->n_insn == 2 && x->term == KGENOME_CFG_OBJ_T_NORET && o.g.n_noret_call == 1);
	CK(kgenome_cfg_obj_block_at(&o.g, 6) == KGENOME_CFG_NONE && o.g.n_insn == 3);
	kgenome_cfg_obj_free(&o.g, NULL);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s1, 2, 0);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->len == 5 && blk(&o.g, 5) && (blk(&o.g, 5)->flags & KGENOME_CFG_OBJ_B_SEED));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* ---- TIER 1 (2026-11-30): what the descent reads beyond the direct flow, the anchor, and every decoded instruction handed out once ----
 * RED on the base: the wants, the anchor and on_insn did not exist (the request had no fields for them), a pointer and a jump table's cases were never read. */

/* A code pointer (Q_CODEPTR): 0: lea rdi,[rip+0x19] -> 0x20; 7: mov esi,0x400030 (an immediate address) -> 0x30; 0xc: mov edx,0x10 (below 0x1000: a count,
 * not an address); 0x11: mov rax,[rip+0x29] (a memory operand: a data address, not a pointer) -> 0x40 not entered; 0x18: ret. 0x20, 0x30, 0x40: ret.
 * Without the want, nothing but the entry is read. And a pointer into another instruction's middle is not code: not entered, not LOOSE. */
static void t_codeptr(void)
{
	static uint8_t b[0x48];
	static const uint64_t s0[1] = { 0 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\x48\x8d\x3d\x19\x00\x00\x00\xbe\x30\x00\x40\x00\xba\x10\x00\x00\x00\x48\x8b\x05\x29\x00\x00\x00\xc3", 25);
	b[0x20] = b[0x30] = b[0x40] = 0xc3;
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	CK(o.g.status == KGENOME_OK && o.g.n_b == 1 && o.g.n_pointed == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.rq.n_seed = 1;
	o.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && o.g.n_pointed == 2 && blk(&o.g, 0x20) && blk(&o.g, 0x30) && !blk(&o.g, 0x40));
	CK(blk(&o.g, 0x20) && (blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_POINTED) && !(blk(&o.g, 0x20)->flags & KGENOME_CFG_OBJ_B_CALLED));
	kgenome_cfg_obj_free(&o.g, NULL);
	b[7 + 1] = 0x22;                                                    /* mov esi,0x400022 */
	b[0x20] = 0xb8;                                                     /* 0x20: mov eax,imm32 (5 bytes): 0x22 is inside it, read first (the second seed) */
	memset(b + 0x21, 0, 4);
	b[0x25] = 0xc3;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.seed[1].off = 0x20;
	o.rq.n_seed = 2;
	o.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && blk(&o.g, 0x20) && !blk(&o.g, 0x22) && !has_loose(&o.g, 0x22, KGENOME_CFG_OBJ_W_OVERLAP));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* A jump table (Q_SWITCH), the PIC shape, bounded: 0: cmp edi,2; 3: ja 0x30; 5: lea rax,[rip+0x34] (= 0x40, the table); 0xc: movsxd rdx,[rax+rdi*4];
 * 0x10: add rdx,rax; 0x13: jmp rdx. Table at 0x40: deltas to 0x20, 0x28, 0x30 (int32). Cases 0x20, 0x28: ret; 0x30: ret. The jump is T_SWITCH with three
 * targets (SWITCHED blocks), the bound read from `cmp`, nothing capped. Without the want it is T_INDIRECT and the cases are not read. And an import slot
 * jump `jmp [rip+X]` is never read as a table. */
static void t_switch(void)
{
	static uint8_t b[0x50];
	static const uint64_t s0[1] = { 0 };
	static const int32_t tab[4] = { 0x20 - 0x40, 0x28 - 0x40, 0x30 - 0x40, 0x38 - 0x40 };
	struct one o;
	const struct kgenome_cfg_obj_block *j;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\x83\xff\x02\x77\x2b\x48\x8d\x05\x34\x00\x00\x00\x48\x63\x14\xb8\x48\x01\xc2\xff\xe2", 21);
	b[0x20] = b[0x28] = b[0x30] = b[0x38] = 0xc3;
	memcpy(b + 0x40, tab, sizeof tab);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	j = blk(&o.g, 5);
	CK(o.g.status == KGENOME_OK && j && j->term == KGENOME_CFG_OBJ_T_INDIRECT && !blk(&o.g, 0x20) && o.g.n_switch == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.rq.n_seed = 1;
	o.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	j = blk(&o.g, 5);
	CK(o.g.status == KGENOME_OK && j && j->term == KGENOME_CFG_OBJ_T_SWITCH && j->n_sw == 3 && o.g.n_switch == 1 && o.g.n_sw_nobound == 0 && o.g.n_sw_capped == 0);
	CK(j && j->n_sw == 3 && o.g.b[o.g.sw[j->sw_first]].off == 0x20 && o.g.b[o.g.sw[j->sw_first + 1u]].off == 0x28 && o.g.b[o.g.sw[j->sw_first + 2u]].off == 0x30);
	CK(blk(&o.g, 0x28) && (blk(&o.g, 0x28)->flags & KGENOME_CFG_OBJ_B_SWITCHED) && o.g.n_indirect_jmp == 0);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* the bound one higher (cmp edi,3) reads the fourth entry (0x38) too: the count follows the bound the code states, so a reader that ignores it (or reads one
	 * short) fails one of the two rows */
	b[2] = 3;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.rq.n_seed = 1;
	o.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	j = blk(&o.g, 5);
	CK(j && j->term == KGENOME_CFG_OBJ_T_SWITCH && j->n_sw == 4);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* an import slot is no table */
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xff\x25\x3a\x00\x00\x00", 6);                          /* jmp [rip+0x3a] */
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.rq.n_seed = 1;
	o.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(blk(&o.g, 0) && blk(&o.g, 0)->term == KGENOME_CFG_OBJ_T_INDIRECT && o.g.n_switch == 0 && o.g.n_indirect_jmp == 1);
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* THE ANCHOR: entry 0 `call 0x40` (the start routine), main at 0x10 (`call 0x20; ret`), 0x20 `ret` (program), the "library" from 0x40: 0x40 `call 0x50;
 * call 0x60; ret`, 0x50 `nop; nop; ret` (three instructions: the anchor), 0x60 `call 0x70; ret`, 0x70 `ret`. With main at 0x10 the anchor 0x40 is valid (the
 * root's own lower than 0x50) and a call from main to 0x48 (beyond) is not entered. With main above it the anchor is invalid and nothing is skipped. */
static void t_anchor(void)
{
	static uint8_t b[0x80];
	static const uint64_t s2[2] = { 0, 0x10 };
	struct one o;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x3b\x00\x00\x00", 5);                              /* 0: call 0x40 */
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xe8\x9e\x00\x00\x00\xc3", 11); /* 0x10: call 0x20; call 0xb3 (outside: no); ret */
	memcpy(b + 0x15, "\xe8\x2e\x00\x00\x00", 5);                       /* 0x15: call 0x48 (in the library: beyond a valid anchor) */
	b[0x20] = 0xc3;
	memcpy(b + 0x40, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00\xc3", 11); /* 0x40: call 0x50; 0x45: call 0x60; 0x4a: ret */
	memcpy(b + 0x50, "\x90\x90\xc3", 3);
	memcpy(b + 0x60, "\xe8\x0b\x00\x00\x00\xc3", 6);                   /* 0x60: call 0x70; ret */
	b[0x70] = 0xc3;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s2, 0, 0);
	o.rq.n_seed = 2;
	o.seed[0].off = 0;
	o.seed[1].off = 0x10;
	o.rq.anchor.root = 0x40;
	o.rq.anchor.floor = 0;
	o.rq.anchor.main = 0x10;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && o.g.anchor == 0x40 && !o.g.anchor_invalid && o.g.n_beyond >= 1u);
	CK(blk(&o.g, 0x10) && blk(&o.g, 0x20) && blk(&o.g, 0x40) && blk(&o.g, 0x50) && blk(&o.g, 0x60) && blk(&o.g, 0x70));
	kgenome_cfg_obj_free(&o.g, NULL);
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s2, 0, 0);
	o.rq.n_seed = 2;
	o.seed[0].off = 0;
	o.seed[1].off = 0x10;
	o.rq.anchor.root = 0x40;
	o.rq.anchor.floor = 0;
	o.rq.anchor.main = 0x60;                                            /* main above every candidate: invalid */
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && o.g.anchor == KGENOME_BROKEN && o.g.anchor_invalid == 1u && o.g.n_beyond == 0u);
	kgenome_cfg_obj_free(&o.g, NULL);
	/* E25-CALL-MIDBLOCK (E26, RED before the fix in push): a call from main to 0x45, the second instruction of the library block 0x40 the anchor search read.
	 * 0x45 is beyond the valid anchor, so it is not entered; it is still a direct call's target, so it is a leader: the block 0x40 is cut there ONCE, at cut
	 * time, and 0x45 starts a block that says it is called. Before: 0x45 lay inside [0x40, 0x4b) and no block started there (the walk's reader then read the
	 * callee again at every call: corp300 095 malloc_printerr, 98 reads). Old tests missed it: (b) no call target lay at an instruction start inside a block
	 * the walk read by another path and beyond the anchor. */
	memcpy(b + 0x15, "\xe8\x2b\x00\x00\x00", 5);                       /* 0x15: call 0x45 */
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s2, 0, 0);
	o.rq.n_seed = 2;
	o.seed[0].off = 0;
	o.seed[1].off = 0x10;
	o.rq.anchor.root = 0x40;
	o.rq.anchor.floor = 0;
	o.rq.anchor.main = 0x10;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	CK(o.g.status == KGENOME_OK && o.g.anchor == 0x40 && !o.g.anchor_invalid && o.g.n_beyond >= 1u);
	CK(blk(&o.g, 0x45) && (blk(&o.g, 0x45)->flags & KGENOME_CFG_OBJ_B_CALLED) && blk(&o.g, 0x40) && blk(&o.g, 0x40)->len == 5u);   /* E25-CALL-MIDBLOCK */
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* T1-D7 (2026-11-30, M; red before the fix in call_to): the anchor search reads the start routine's closure depth by depth, and a call read there did not
 * wait for its callee, so a recursion f<->g came out returning with nothing assumed and a call to a function that never returns was no T_NORET. The same
 * bytes with and without the search: every block's term, NORET and ASSUMED, and the counts, are the same. Bytes: entry 0 `call k; ret`, f 0x10 `call g;
 * ret`, g 0x20 `call f; ret`, k 0x30 `call f; call 0x40; ret`, 0x40 `ud2`; k is the search's root. */
static void t_anchor_proof(void)
{
	static uint8_t b[0x48];
	static const uint64_t s0[1] = { 0 };
	struct one a, o;
	uint32_t i, diff = 0;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xe8\x2b\x00\x00\x00\xc3", 6);
	memcpy(b + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);
	memcpy(b + 0x20, "\xe8\xeb\xff\xff\xff\xc3", 6);
	memcpy(b + 0x30, "\xe8\xdb\xff\xff\xff\xe8\x06\x00\x00\x00\xc3", 11);
	memcpy(b + 0x40, "\x0f\x0b", 2);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
	memset(&a, 0, sizeof a);
	one(&a, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	a.seed[0].off = 0;
	a.seed[0].src = KGENOME_FN_S_ENTRY;
	a.rq.n_seed = 1;
	a.rq.anchor.root = 0x30;                                            /* (0 is "no anchor search"; k is read in the search, f and g at its depths) */
	a.rq.anchor.floor = 0;
	a.rq.anchor.main = KGENOME_BROKEN;
	(void)kgenome_cfg_obj_build(&a.rq, &a.g);
	CK(o.g.status == KGENOME_OK && a.g.status == KGENOME_OK && a.g.anchor_invalid == 1u);
	CK(o.g.n_b == a.g.n_b && o.g.n_insn == a.g.n_insn);
	for (i = 0; i < o.g.n_b && i < a.g.n_b; i++)
		diff += o.g.b[i].off != a.g.b[i].off || o.g.b[i].term != a.g.b[i].term ||
			(o.g.b[i].flags & (KGENOME_CFG_OBJ_B_ASSUMED | KGENOME_CFG_OBJ_B_NORET)) != (a.g.b[i].flags & (KGENOME_CFG_OBJ_B_ASSUMED | KGENOME_CFG_OBJ_B_NORET));
	CK(diff == 0);
	printf("  (anchor proof: assumed %u/%u noret %u/%u rounds %u/%u)\n", a.g.n_assumed, o.g.n_assumed, a.g.n_noret_call, o.g.n_noret_call, a.g.n_round, o.g.n_round);
	CK(a.g.n_assumed == 2 && o.g.n_assumed == 2 && a.g.n_noret_call == o.g.n_noret_call && o.g.n_noret_call == 2);   /* 0x35 (ud2) and 0 (k reaches no return) */
	CK(blk(&a.g, 0x10) && (blk(&a.g, 0x10)->flags & KGENOME_CFG_OBJ_B_ASSUMED) && blk(&a.g, 0x40) && (blk(&a.g, 0x40)->flags & KGENOME_CFG_OBJ_B_NORET));
	kgenome_cfg_obj_free(&o.g, NULL);
	kgenome_cfg_obj_free(&a.g, NULL);
}

/* on_insn: every instruction the descent decodes, once, in the order read; `path_start` on each path's first; a call target it answers is entered (CALLED). */
static uint32_t g_seen[0x40], g_starts;
static uint64_t insn_cb(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	(void)user;
	if (in->at < 0x40)
		g_seen[in->at]++;
	g_starts += path_start ? 1u : 0u;
	return in->at == 0 ? 0x30u : KGENOME_BROKEN;                     /* the caller resolved a call target at 0x30 */
}

static void t_on_insn(void)
{
	static uint8_t b[0x40];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	uint32_t i, twice = 0, n = 0;

	memset(b, 0xcc, sizeof b);
	memcpy(b, "\x74\x02\x90\x90\xc3", 5);                              /* 0: je 4; 2: nop; 3: nop; 4: ret */
	b[0x30] = 0xc3;
	memset(g_seen, 0, sizeof g_seen);
	g_starts = 0;
	memset(&o, 0, sizeof o);
	one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
	o.seed[0].off = 0;
	o.rq.n_seed = 1;
	o.rq.on_insn = insn_cb;
	(void)kgenome_cfg_obj_build(&o.rq, &o.g);
	for (i = 0; i < 0x40; i++) {
		n += g_seen[i];
		twice += g_seen[i] > 1u;
	}
	CK(o.g.status == KGENOME_OK && twice == 0 && n == o.g.n_insn && n == 5 && g_starts == 2u);
	CK(blk(&o.g, 0x30) && (blk(&o.g, 0x30)->flags & KGENOME_CFG_OBJ_B_CALLED));
	kgenome_cfg_obj_free(&o.g, NULL);
}

/* ---- the record table (2026-11-30, perf port M: records kept in chunks of 4096 that never move) ------------------------------------------------------- */

/* The smallest byte allowance under which `n` MIPS32 BE instructions (n - 2 nops, `jr $ra`, its delay slot) in a 0x9000-byte extent answer OK. MIPS has delay slots,
 * so its walk keeps ONE RECORD PER INSTRUCTION; on the other ISAs a run of plain instructions is one record (2026-12-11, `struct rec`: x86-64 nops cost the map and
 * nothing else), so the table is measured here. The map is the same for every `n`, so two answers differ by what the records cost. */
static uint64_t min_allowance(uint32_t n)
{
	static uint8_t b[0x9000];
	static const uint64_t s0[1] = { 0 };
	struct one o;
	struct kgenome_budget bud;
	uint64_t lo = 1, hi = 8u << 20;

	memset(b, 0, sizeof b);
	memcpy(b + (n - 2u) * 4u, "\x03\xe0\x00\x08", 4);
	while (lo < hi) {
		const uint64_t mid = lo + (hi - lo) / 2u;

		memset(&bud, 0, sizeof bud);
		bud.max_bytes = mid;
		one(&o, KGENOME_ARCH_MIPS, 1, b, sizeof b, s0, 0, 0);
		o.rq.n_seed = 1;
		o.rq.budget = &bud;
		(void)kgenome_cfg_obj_build(&o.rq, &o.g);
		if (o.g.status == KGENOME_OK && o.g.n_insn == n)
			hi = mid;
		else
			lo = mid + 1u;
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	return lo;
}

/* Across the chunk boundaries the records read back as they were put (a straight run, a MIPS delay slot whose branch is the last record of the first chunk), and the
 * table grows a chunk at a time with nothing copied: past two full chunks one more instruction costs exactly one chunk of 32-byte records (4096 x 32; 24 until 2026-12-11, when a run became one record and the record gained its terminal's place). RED on the
 * table it replaced (32-byte records in one array that doubled, the old and the new held at once, then a second array in address order): there the record
 * after 8192 cost 16384 x 32 bytes more. Why the old tests missed it: (c) the budget sweep checks the answer under an allowance, not what one record costs. */
static void t_rec_chunks(void)
{
	static uint8_t b[0x3000];
	static const uint64_t s0[1] = { 0 };
	static const uint32_t ns[] = { 1, 64, 65, 4095, 4096, 4097, 8192, 8193, 12288 };
	struct one o;
	uint32_t i;

	for (i = 0; i < sizeof ns / sizeof ns[0]; i++) {
		memset(b, 0xcc, sizeof b);
		memset(b, 0x90, ns[i] - 1u);
		b[ns[i] - 1u] = 0xc3;
		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 1, 0);
		if (o.g.status != KGENOME_OK || o.g.n_insn != ns[i] || o.g.n_b != 1)
			printf("  %u instructions: status %d, %llu read, %u blocks\n", ns[i], (int)o.g.status, (unsigned long long)o.g.n_insn, o.g.n_b);
		CK(o.g.status == KGENOME_OK && o.g.n_insn == ns[i] && o.g.n_b == 1 && o.g.b[0].n_insn == ns[i] && o.g.b[0].len == ns[i] &&
		   o.g.b[0].term == KGENOME_CFG_OBJ_T_RET);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	/* MIPS32 BE: 4095 nops, `jr $ra` (record 4095, the last of the first chunk), its delay slot (record 4096, the first of the second): one block of 4097 */
	{
		static uint8_t m[4097u * 4u];

		memset(m, 0, sizeof m);
		memcpy(m + 4095u * 4u, "\x03\xe0\x00\x08", 4);
		one(&o, KGENOME_ARCH_MIPS, 1, m, sizeof m, s0, 1, 0);
		CK(o.g.status == KGENOME_OK && o.g.n_insn == 4097u && o.g.n_b == 1 && o.g.b[0].n_insn == 4097u && o.g.b[0].term == KGENOME_CFG_OBJ_T_RET);
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	{
		const uint64_t a = min_allowance(8192), c = min_allowance(8193), d = min_allowance(8194);

		/* the 8193rd record opens a chunk of 4096 records, and its place the map's ninth page. Pages are cut from slabs (2026-12-13, page_of: one page, then
		 * double, to 64 KiB), so what the ninth page adds is a slab or nothing, not a page: the chunk is exact and the rest is bounded by one slab and its
		 * header, plus the directory's pointer (measured here: 8192 -> 335072, 8193 -> 523544) */
		const uint64_t rest = c - a - 4096u * 32u;

		if (c - a < 4096u * 32u || rest > 65536u + 16u + sizeof(void *) || d != c)
			printf("  allowance: 8192 -> %llu, 8193 -> %llu, 8194 -> %llu\n", (unsigned long long)a, (unsigned long long)c, (unsigned long long)d);
		CK(c - a >= 4096u * 32u && rest <= 65536u + 16u + sizeof(void *));
		CK(d == c);
	}
	/* (a small object does not pay for a whole chunk: the first chunk grows as a table does; t_budget's sweep answers OK under 32 KiB for a 0x30-byte object) */
	/* a chunk refused by the caller's allocator: NOMEM, nothing held */
	{
		uint32_t k;
		int seen_nomem = 0, ok_after = 0;

		memset(b, 0x90, sizeof b);
		b[sizeof b - 1u] = 0xc3;
		for (k = 0; k < 24u; k++) {
			one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, s0, 0, 0);
			o.rq.n_seed = 1;
			o.rq.mem.alloc = cnt_alloc;
			o.rq.mem.release = cnt_release;
			g_left = (int)k;
			(void)kgenome_cfg_obj_build(&o.rq, &o.g);
			if (o.g.status == KGENOME_NOMEM) {
				seen_nomem++;
				CK(o.g.b == NULL && o.g.n_b == 0);
			} else if (o.g.status == KGENOME_OK && o.g.n_insn == sizeof b) {
				ok_after = 1;
			}
			kgenome_cfg_obj_free(&o.g, &o.rq.mem);
			if (ok_after)
				break;
		}
		g_left = -1;
		CK(seen_nomem > 3 && ok_after);
	}
}

/* THE 24-BYTE RECORD'S BOUNDS: a record keeps its place in the map in 32 bits and its extent in 16. A request whose map would pass 4 GiB, or that names more than
 * 65535 extents, is refused before anything is read, OVER_BUDGET; one byte or one extent less goes on (and then meets the caller's allocator, which refuses a
 * 4 GiB map: NOMEM). */
static void *small_alloc(void *u, size_t n) { (void)u; return n > (1u << 24) ? NULL : malloc(n); }
static void t_rec_bounds(void)
{
	static uint8_t b[2u * 65536u];
	static const struct kgenome_cfg_obj_seed s0 = { 0, KGENOME_FN_S_ENTRY };
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cfg_obj g;
	struct kgenome_cfg_obj_ext big, *ex = calloc(65536u, sizeof *ex);
	uint32_t i;

	CK(ex != NULL);
	if (!ex)
		return;
	memset(b, 0xc3, sizeof b);
	memset(&sp, 0, sizeof sp);
	sp.base = b;
	sp.arch = KGENOME_ARCH_X86_64;
	sp.seg_at = seg_at;
	sp.off_of_va = off_of_va;
	sp.raw = 1;
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.mem.alloc = small_alloc;
	rq.mem.release = cnt_release;
	/* the map: 2^32 - 1 places pass the bound, and only a page the descent reaches is made (ADV-F3, 2026-12-01: the whole map was asked of the allocator
	 * and refused, NOMEM); with no seed nothing is reached and the answer is a whole empty one; 2^32 is refused by the bound; the bytes are never read */
	sp.size = (1ull << 32) + 16u;
	big.off = 0;
	big.len = (1ull << 32) - 1u;
	rq.ext = &big;
	rq.n_ext = 1;
	(void)kgenome_cfg_obj_build(&rq, &g);
	CK(g.status == KGENOME_OK && g.n_insn == 0u && g.n_b == 0);
	kgenome_cfg_obj_free(&g, &rq.mem);
	/* ADV-F3 (2026-12-01): a descent of one instruction (the `ret` at 0) at the head of those 2^32 - 1 places holds what one instruction costs and a fixed
	 * part, not the extent: the table of directory blocks (256 pointers), one block of page pointers (4096 x 8), one page (4096 places x 5 bytes + its
	 * header), the first records and worklists: measured 65304 bytes. Bound 80 KiB. Base (M): the directory was a pointer pair for every page, 16 MiB, before
	 * the first instruction */
	{
		const struct kgenome_cfg_mem keep = rq.mem;

		rq.seed = &s0;
		rq.n_seed = 1;
		rq.mem.alloc = peak_alloc;
		rq.mem.release = peak_release;
		g_cur = g_peak = 0;
		(void)kgenome_cfg_obj_build(&rq, &g);
		printf("  4 GiB extent, one instruction: status %d, %llu read, peak %llu bytes\n", (int)g.status, (unsigned long long)g.n_insn, (unsigned long long)g_peak);
		CK(g.status == KGENOME_OK && g.n_insn == 1u && g.n_b == 1);
		CK(g_peak <= 80u << 10);
		kgenome_cfg_obj_free(&g, &rq.mem);
		CK(g_cur == 0);
		rq.seed = NULL;
		rq.n_seed = 0;
		rq.mem = keep;
	}
	big.len = 1ull << 32;
	(void)kgenome_cfg_obj_build(&rq, &g);
	CK(g.status == KGENOME_OVER_BUDGET && g.n_b == 0 && g.n_insn == 0);
	kgenome_cfg_obj_free(&g, &rq.mem);
	/* the extents: 65535 one-byte extents apart (each a ret) are read, 65536 are refused */
	sp.size = sizeof b;
	for (i = 0; i < 65536u; i++) {
		ex[i].off = 2u * i;
		ex[i].len = 1;
	}
	rq.ext = ex;
	rq.seed = &s0;
	rq.n_seed = 1;
	rq.n_ext = 65535u;
	(void)kgenome_cfg_obj_build(&rq, &g);
	CK(g.status == KGENOME_OK && g.n_insn == 1 && g.n_b == 1 && g.b[0].term == KGENOME_CFG_OBJ_T_RET);
	kgenome_cfg_obj_free(&g, &rq.mem);
	rq.n_ext = 65536u;
	(void)kgenome_cfg_obj_build(&rq, &g);
	CK(g.status == KGENOME_OVER_BUDGET && g.n_b == 0 && g.n_insn == 0);
	kgenome_cfg_obj_free(&g, &rq.mem);
	free(ex);
}

/* THE ENTRIES BY OFFSET (perf port 4: a radix sort from 256 seeds on, a comparison sort below): seeds in any order, with repeats of one offset under other
 * evidence bits and offsets far apart (every pass of the radix sort), come out once each, ascending, their bits ORed; the same seeds below 256 answer the same.
 * Why the old tests missed a fault here: (b) no test gave more than 100 seeds, so the radix path never ran. */
static void t_seed_order(void)
{
	static uint8_t b[0x40];
	static struct kgenome_cfg_obj_seed sd[600];
	struct one o;
	uint32_t i, n = 0, k, bad = 0;
	uint64_t x = 0x9e3779b97f4a7c15ull;

	memset(b, 0xc3, sizeof b);
	for (i = 0; i < 300u; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		sd[n].off = i < 0x40u ? i : (x & ((1ull << (i % 60u + 4u)) - 1u)) | 0x40u;
		sd[n++].src = 1u << (i % 5u);
		if (i % 3u == 0) {
			sd[n].off = sd[n - 1u].off;     /* the same place, other evidence */
			sd[n++].src = 0x100u;
		}
	}
	for (k = 0; k < 2; k++) {
		const uint32_t m = k ? 200u : n;        /* 200: below the radix sort's floor */

		one(&o, KGENOME_ARCH_X86_64, 0, b, sizeof b, NULL, 0, 0);
		o.rq.seed = sd;
		o.rq.n_seed = m;
		(void)kgenome_cfg_obj_build(&o.rq, &o.g);
		CK(o.g.status == KGENOME_OK);
		for (i = 0; i < o.g.n_e; i++) {
			uint32_t j, src = 0, seen = 0;

			bad += i && o.g.e[i].off <= o.g.e[i - 1u].off;
			for (j = 0; j < m; j++)
				if (sd[j].off == o.g.e[i].off) {
					src |= sd[j].src;
					seen = 1;
				}
			bad += !seen || src != o.g.e[i].src;
			bad += o.g.e[i].off < 0x40u ? o.g.e[i].blk == KGENOME_CFG_NONE : o.g.e[i].why != KGENOME_CFG_OBJ_W_OUTSIDE;
		}
		{
			uint32_t distinct = 0, j;

			for (i = 0; i < m; i++) {
				for (j = 0; j < i && sd[j].off != sd[i].off; j++)
					;
				distinct += j == i;
			}
			CK(o.g.n_e == distinct);
		}
		kgenome_cfg_obj_free(&o.g, NULL);
	}
	CK(bad == 0);
}

int main(void)
{
	t_rec_chunks();
	t_rec_bounds();
	t_seed_order();
	t_descent();
	t_regions();
	t_lib_probe();
	t_lib_tailjmp();
	t_lib_probe_cut();
	t_trap();
	t_codeptr();
	t_switch();
	t_anchor();
	t_anchor_proof();
	t_on_insn();
	t_join();
	t_said();
	t_budget();
	t_grow();
	t_mips_delay();
	t_arm_pair();
	t_noret_x64();
	t_noret_i386();
	t_noret_layers();
	t_returns();
	t_recursion();
	t_wait_budget();
	t_round_bound();
	t_proof_kept();
	t_noret_arm();
	t_noret_mips();
	printf("cfg_obj: %d failure(s)\n", fails);
	return fails != 0;
}
