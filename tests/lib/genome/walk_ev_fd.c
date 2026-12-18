/*
 * walk_ev_fd.c - THE FD LINK OF THE WALK'S ENTRY PHASE (E5/E6, diag_walk_pack.c) AND THE CONSTANT MAP'S OPT-IN LOADS IT READS (kgenome_cell_state.mem,
 * cell_state.c), attacked (2026-12-17, step 2a of the EP-walk gate; owner: "the destination written: its fd must be the fd of what was taken, leading to
 * the destination written").
 *
 *   map        the opt-in: a load gives the file's word and its provenance (mov, movzx, movsx, add); unreadable is unknown with provenance; lea computed;
 *              the provenance follows mov/add/xchg/widen/mul-by-zero, is dropped by xor-self, a push (the stack keeps none), a pop, a call's clobber;
 *              a state with no `mem` reads nothing (the plain map, bit for bit)
 *   addr       kgenome_cell_state_addr: constants 1, a loaded base or index 2 (and its read address), unknown 0, fs:/gs: 0, rip with no address 0, the
 *              32-bit wrap
 *   oracle     DIFFERENTIAL, random x86 and x86-64 instructions: the opt-in state's registers that carry no provenance are exactly the plain map's (value
 *              and known bit), and so is the stack - against the step-1 reader's own `lea` emulation written out here as the independent oracle
 *   e5 e6      a positive and a negative per class over ELF objects: a pointer read from .data stored through (E5, in place), the same into .text (E6),
 *              the value read stored (E3+E5; into X: E4+E5+E6), an unknown base, the provenance dropped by push/pop and by a call (kept in a
 *              callee-saved register), an unreadable pointer (.bss), a loaded syscall number (no E8: the decisive classes read constants only)
 *   bss        (EPWALK-ELF-BSS of the step-1 review, measured not a defect) a store into .bss and a value read from .bss: the NOBITS section is a region
 *   unknown    E5/E6 leave `unknown` only when the closure was read: a descent cut by the bound or stopped on decisive evidence keeps them
 *   hostile    regions overlapping (the first holds), of size zero (none), wrapping the address space (none past the top); a word straddling the end of
 *              the file's bytes is not read
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/diag_scan.h>
#include <celllysis/cell_state.h>
#include <genotype/image/pe_image.h>
#include "../../info_itab.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void w16(uint8_t *p, uint64_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint64_t v) { w16(p, v); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, v); w32(p + 4, v >> 32); }

#define E3 KGENOME_DIAG_EV_E3
#define E4 KGENOME_DIAG_EV_E4
#define E5 KGENOME_DIAG_EV_E5
#define E6 KGENOME_DIAG_EV_E6
#define E8 KGENOME_DIAG_EV_E8

/* ============================================================== the map, one instruction at a time */

#define TVA 0x401000ull

/* the word at an address: a fixed pattern over [0x600000, 0x700000), nothing elsewhere */
static int t_read(void *user, uint64_t va, unsigned size, uint64_t *out)
{
	uint64_t v = 0;
	unsigned i;

	(void)user;
	if (va < 0x600000u || va + size > 0x700000u)
		return 0;
	for (i = 0; i < size; i++)
		v |= (uint64_t)(uint8_t)((va + i) * 7u + 3u) << (8u * i);
	*out = v;
	return 1;
}

/* a zero word everywhere */
static int t_read_zero(void *user, uint64_t va, unsigned size, uint64_t *out)
{
	(void)user;
	(void)va;
	(void)size;
	*out = 0;
	return 1;
}

static uint64_t t_word(uint64_t va, unsigned size)
{
	uint64_t v = 0;

	CK(t_read(NULL, va, size, &v));
	return v;
}

/* decode `b` at TVA and apply it */
static void step(struct kgenome_cell_state *k, unsigned arch, const char *b, unsigned n)
{
	struct kgenome_cell_insn in;

	memset(&in, 0, sizeof in);
	CK(kgenome_cell_decode(arch, 0, (const uint8_t *)b, n, TVA, &in) == n);
	in.at_va = TVA;
	kgenome_cell_state_track(k, &in);
}

#define X64 KGENOME_ARCH_X86_64
#define RAX 0u
#define RCX 1u
#define RDX 2u
#define RBX 3u
#define RSI 6u
#define RDI 7u

static void t_map(void)
{
	static const struct kgenome_cell_mem mem = { t_read, NULL, 1 };
	struct kgenome_cell_state k, plain;
	uint64_t v = 0, s = 0;
	/* mov rsi, [rip+0x1ff0ff9]: the address TVA + 7 + disp = 0x2400000 + ... computed below */
	char ld_rsi[7] = { 0x48, (char)0x8b, 0x35, 0, 0, 0, 0 };
	const uint64_t at = 0x600100u;

	w32((uint8_t *)ld_rsi + 3, at - (TVA + 7u));

	/* plain: a load is unknown and carries nothing, `lea` is not computed */
	kgenome_cell_state_reset(&plain);
	step(&plain, X64, ld_rsi, 7);
	CK(!kgenome_cell_state_reg(&plain, RSI, &v) && !kgenome_cell_state_loaded(&plain, RSI, &s) && plain.ld == 0u);
	step(&plain, X64, "\x48\x8d\x35\0\0\0\0", 7);                     /* lea rsi, [rip] */
	CK(!kgenome_cell_state_reg(&plain, RSI, &v));

	/* opt-in: the word and where it was read */
	kgenome_cell_state_reset(&k);
	k.mem = &mem;
	step(&k, X64, ld_rsi, 7);
	CK(kgenome_cell_state_reg(&k, RSI, &v) && v == t_word(at, 8) && kgenome_cell_state_loaded(&k, RSI, &s) && s == at);
	/* add rsi, 8 keeps it; mov rax, rsi copies it; xchg rax, rbx moves it */
	step(&k, X64, "\x48\x83\xc6\x08", 4);
	CK(kgenome_cell_state_reg(&k, RSI, &v) && v == t_word(at, 8) + 8u && kgenome_cell_state_loaded(&k, RSI, &s) && s == at);
	step(&k, X64, "\x48\x89\xf0", 3);                                 /* mov rax, rsi */
	CK(kgenome_cell_state_loaded(&k, RAX, &s) && s == at);
	step(&k, X64, "\x48\x93", 2);                                     /* xchg rax, rbx */
	CK(!kgenome_cell_state_loaded(&k, RAX, &s) && kgenome_cell_state_loaded(&k, RBX, &s) && s == at);
	/* xor esi, esi drops it (zero whatever was read) */
	step(&k, X64, "\x31\xf6", 2);
	CK(kgenome_cell_state_reg(&k, RSI, &v) && v == 0u && !kgenome_cell_state_loaded(&k, RSI, &s));
	/* push rbx; pop rcx: the stack keeps no provenance, the value is pushed unknown */
	step(&k, X64, "\x53", 1);
	step(&k, X64, "\x59", 1);
	CK(!kgenome_cell_state_reg(&k, RCX, &v) && !kgenome_cell_state_loaded(&k, RCX, &s));
	/* a constant pushed and popped is still the plain map's */
	step(&k, X64, "\x6a\x05", 2);
	step(&k, X64, "\x59", 1);
	CK(kgenome_cell_state_reg(&k, RCX, &v) && v == 5u && !kgenome_cell_state_loaded(&k, RCX, &s));
	/* a call: rbx is the callee's to keep (x86-64), rax not */
	step(&k, X64, ld_rsi, 7);
	step(&k, X64, "\x48\x89\xf0", 3);                                 /* mov rax, rsi */
	step(&k, X64, "\x48\x89\xf3", 3);                                 /* mov rbx, rsi */
	k.call_keeps = kgenome_cell_call_keeps(X64);
	step(&k, X64, "\xe8\x10\0\0\0", 5);
	CK(!kgenome_cell_state_loaded(&k, RAX, &s) && kgenome_cell_state_loaded(&k, RBX, &s) && s == at);
	/* unreadable (no byte of the file there): unknown, with its provenance */
	step(&k, X64, "\x48\x8b\x04\x25\0\0\x80\0", 8);                   /* mov rax, [0x800000] */
	CK(!kgenome_cell_state_reg(&k, RAX, &v) && kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x800000u);
	/* ... and an unknown value computed with it keeps the provenance; mov eax, 1 drops it */
	step(&k, X64, "\x48\x01\xd8", 3);                                 /* add rax, rbx */
	CK(kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x800000u);
	step(&k, X64, "\xb8\x01\0\0\0", 5);
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 1u && !kgenome_cell_state_loaded(&k, RAX, &s));
	/* add eax, [abs]: the word added, the provenance taken */
	step(&k, X64, "\x03\x04\x25\0\x02\x60\0", 7);                     /* add eax, [0x600200] */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == ((1u + t_word(0x600200u, 4)) & 0xffffffffu) && kgenome_cell_state_loaded(&k, RAX, &s) &&
	   s == 0x600200u);
	/* movzx / movsx from memory: the byte at 0x600005 is 0x26 (5*7+3), at 0x600012 0x81 (18*7+3 = 129) */
	step(&k, X64, "\x0f\xb6\x04\x25\x12\0\x60\0", 8);                 /* movzx eax, byte [0x600012] */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0x81u && kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x600012u);
	step(&k, X64, "\x0f\xbe\x04\x25\x12\0\x60\0", 8);                 /* movsx eax, byte [0x600012] */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0xffffff81u);
	step(&k, X64, "\x48\x0f\xbe\x04\x25\x12\0\x60\0", 9);             /* movsx rax, byte [0x600012] */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0xffffffffffffff81ull);
	step(&k, X64, "\x0f\xbf\x04\x25\x12\0\x60\0", 8);                 /* movsx eax, word [0x600012]: 0x8881 */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0xffff8881u);
	step(&k, X64, "\x48\x63\x04\x25\x10\0\x60\0", 8);                 /* movsxd rax, dword [0x600010]: 0x88817a73 (16..19 *7+3) */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == (uint64_t)(int64_t)(int32_t)t_word(0x600010u, 4));
	step(&k, X64, "\x66\x0f\xb6\x04\x25\x12\0\x60\0", 9);             /* movzx ax, byte: a part of rax, not followed */
	CK(!kgenome_cell_state_reg(&k, RAX, &v) && kgenome_cell_state_loaded(&k, RAX, &s));
	step(&k, X64, "\x0f\xb6\x04\x25\0\0\x80\0", 8);                   /* movzx eax, byte [0x800000]: unreadable */
	CK(!kgenome_cell_state_reg(&k, RAX, &v) && kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x800000u);
	/* mov al, [abs]: a part replaced, the rest known: known, and carries the read */
	step(&k, X64, "\xb8\0\x01\0\0", 5);                               /* mov eax, 0x100 */
	step(&k, X64, "\x8a\x04\x25\x05\0\x60\0", 7);                     /* mov al, [0x600005] */
	CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0x126u && kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x600005u);
	/* lea: computed, with its base's provenance */
	step(&k, X64, ld_rsi, 7);
	step(&k, X64, "\x48\x8d\x7e\x10", 4);                             /* lea rdi, [rsi+0x10] */
	CK(kgenome_cell_state_reg(&k, RDI, &v) && v == t_word(at, 8) + 0x10u && kgenome_cell_state_loaded(&k, RDI, &s) && s == at);
	step(&k, X64, "\x48\x8d\x3d\0\x01\0\0", 7);                       /* lea rdi, [rip+0x100]: a constant */
	CK(kgenome_cell_state_reg(&k, RDI, &v) && v == TVA + 7u + 0x100u && !kgenome_cell_state_loaded(&k, RDI, &s));
	step(&k, X64, "\x48\x8d\x3c\x0a", 4);                             /* lea rdi, [rdx+rcx]: rdx unknown */
	CK(!kgenome_cell_state_reg(&k, RDI, &v) && !kgenome_cell_state_loaded(&k, RDI, &s));
	/* cdq: edx from a loaded eax carries it; mul by a loaded zero: eax, edx carry it */
	step(&k, X64, "\x0f\xb6\x04\x25\x12\0\x60\0", 8);                 /* movzx eax, byte [0x600012] (0x81, positive) */
	step(&k, X64, "\x99", 1);
	CK(kgenome_cell_state_reg(&k, RDX, &v) && v == 0u && kgenome_cell_state_loaded(&k, RDX, &s) && s == 0x600012u);
	{
		/* the word read at 0x6000f0.. is not zero; make one: a reader with a zero word everywhere */
		struct kgenome_cell_state z;

		kgenome_cell_state_reset(&z);
		z.mem = &mem;
		step(&z, X64, "\x31\xdb", 2);                                 /* xor ebx, ebx */
		step(&z, X64, "\xf7\xe3", 2);                                 /* mul ebx: plain zero */
		CK(kgenome_cell_state_reg(&z, RAX, &v) && v == 0u && !kgenome_cell_state_loaded(&z, RAX, &s));
	}
	/* x86 32-bit: a load wraps nothing, an address wraps at 32 bits */
	{
		static const struct kgenome_cell_mem m32 = { t_read, NULL, 0 };

		kgenome_cell_state_reset(&k);
		k.mem = &m32;
		step(&k, KGENOME_ARCH_X86, "\xbe\0\x01\x60\0", 5);            /* mov esi, 0x600100 */
		step(&k, KGENOME_ARCH_X86, "\x8b\x3e", 2);                    /* mov edi, [esi] */
		CK(kgenome_cell_state_reg(&k, RDI, &v) && v == t_word(0x600100u, 4) && kgenome_cell_state_loaded(&k, RDI, &s) && s == 0x600100u);
	}
	/* a state with `mem` but no read function: every load is unknown with its provenance */
	{
		static const struct kgenome_cell_mem none = { NULL, NULL, 1 };

		kgenome_cell_state_reset(&k);
		k.mem = &none;
		step(&k, X64, ld_rsi, 7);
		CK(!kgenome_cell_state_reg(&k, RSI, &v) && kgenome_cell_state_loaded(&k, RSI, &s) && s == at);
	}
	/* a write the map does not compute drops the provenance: mov rax, [abs]; rdtsc (writes rax, edx: wmask) - and shl rax, 1 (a computation not followed) */
	step(&k, X64, "\x48\x8b\x04\x25\x08\0\x60\0", 8);
	CK(kgenome_cell_state_loaded(&k, RAX, &s));
	step(&k, X64, "\x0f\x31", 2);
	CK(!kgenome_cell_state_reg(&k, RAX, &v) && !kgenome_cell_state_loaded(&k, RAX, &s));
	step(&k, X64, "\x48\x8b\x04\x25\x08\0\x60\0", 8);
	step(&k, X64, "\x48\xd1\xe0", 3);
	CK(!kgenome_cell_state_reg(&k, RAX, &v) && !kgenome_cell_state_loaded(&k, RAX, &s));
	/* mul by a loaded zero: eax and edx are zero, and carry the read */
	{
		static const struct kgenome_cell_mem zero = { t_read_zero, NULL, 1 };

		kgenome_cell_state_reset(&k);
		k.mem = &zero;
		step(&k, X64, "\x8b\x1c\x25\0\0\x60\0", 7);                 /* mov ebx, [0x600000]: 0 */
		step(&k, X64, "\xf7\xe3", 2);                                     /* mul ebx */
		CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0u && kgenome_cell_state_loaded(&k, RAX, &s) && s == 0x600000u);
		CK(kgenome_cell_state_reg(&k, RDX, &v) && v == 0u && kgenome_cell_state_loaded(&k, RDX, &s) && s == 0x600000u);
	}
	/* hostile arguments */
	CK(!kgenome_cell_state_loaded(NULL, 0, &s) && !kgenome_cell_state_loaded(&k, 16, &s) && kgenome_cell_state_loaded(&k, RAX, NULL));
}

static void t_addr(void)
{
	struct kgenome_cell_state k;
	struct kgenome_cell_insn in;
	static const struct kgenome_cell_mem mem = { t_read, NULL, 1 };
	uint64_t a, s;

	kgenome_cell_state_reset(&k);
	k.mem = &mem;
	memset(&in, 0, sizeof in);
	CK(kgenome_cell_decode(X64, 0, (const uint8_t *)"\x88\x44\x8e\x10", 4, TVA, &in) == 4u);     /* mov [rsi+rcx*4+0x10], al */
	in.at_va = TVA;
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 0);                              /* nothing known */
	step(&k, X64, "\xbe\0\x01\x60\0", 5);                                                         /* mov esi, 0x600100 */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 0);                              /* the index still unknown */
	step(&k, X64, "\xb9\x02\0\0\0", 5);                                                           /* mov ecx, 2 */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 1 && a == 0x600100u + 8u + 0x10u && s == 0u);
	step(&k, X64, "\x8b\x0c\x25\0\0\x60\0", 7);                                                   /* mov ecx, [0x600000]: the index loaded */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 2 && s == 0x600000u);
	step(&k, X64, "\x48\x8b\x34\x25\x08\0\x60\0", 8);                                             /* mov rsi, [0x600008]: the base loaded too */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 2 && s == 0x600008u);             /* the base's read first */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 0, &a, &s) == 2 && a <= 0xffffffffu);           /* wraps at 32 bits */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, NULL) == 2);
	/* fs: names no address of the image */
	in.o[0].seg = KGENOME_CELL_SEG_FS;
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 0);
	in.o[0].seg = KGENOME_CELL_SEG_GS;
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 0);
	/* rip-relative with no address of its own */
	CK(kgenome_cell_decode(X64, 0, (const uint8_t *)"\x88\x05\x10\0\0\0", 6, TVA, &in) == 6u);
	in.at_va = TVA;
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 1 && a == TVA + 6u + 0x10u);
	in.at_va = KGENOME_BROKEN;
	CK(kgenome_cell_state_addr(&k, &in, &in.o[0], 1, &a, &s) == 0);
	/* not memory; hostile arguments */
	CK(kgenome_cell_state_addr(&k, &in, &in.o[1], 1, &a, &s) == 0);
	CK(kgenome_cell_state_addr(NULL, &in, &in.o[0], 1, &a, &s) == 0 && kgenome_cell_state_addr(&k, NULL, &in.o[0], 1, &a, &s) == 0 &&
	   kgenome_cell_state_addr(&k, &in, NULL, 1, &a, &s) == 0 && kgenome_cell_state_addr(&k, &in, &in.o[0], 1, NULL, &s) == 0);
}

/* ============================================================== the oracle: what the opt-in adds is only what carries a provenance */

/* the step-1 reader's address of a memory operand (diag_walk_pack.c mem_addr before 2026-12-17), written out as the independent oracle */
static int old_addr(const struct kgenome_cell_state *k, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *o, int wide, uint64_t *out)
{
	uint64_t a = 0, v;

	if (o->kind != KGENOME_CELL_O_MEM || o->seg == KGENOME_CELL_SEG_FS || o->seg == KGENOME_CELL_SEG_GS)
		return 0;
	if (o->flags & KGENOME_CELL_OF_RIPREL) {
		if (in->at_va == KGENOME_BROKEN)
			return 0;
		a = in->at_va + in->len + (uint64_t)o->disp;
	} else {
		if (o->reg != KGENOME_CELL_REG_NONE) {
			if (!kgenome_cell_state_reg(k, o->reg, &v))
				return 0;
			a = v;
		}
		if (o->index != KGENOME_CELL_REG_NONE) {
			if (!kgenome_cell_state_reg(k, o->index, &v))
				return 0;
			a += v * (o->scale ? o->scale : 1u);
		}
		a += (uint64_t)o->disp;
	}
	*out = wide ? a : a & 0xffffffffu;
	return 1;
}

/* ... and its `lea`: the MOV of the address handed to the plain map */
static void old_track(struct kgenome_cell_state *k, const struct kgenome_cell_insn *in, int wide)
{
	struct kgenome_cell_insn lea;
	uint64_t a;

	if (in->op == KGENOME_CELL_LEA && in->n_op >= 2u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg < 16u && old_addr(k, in, &in->o[1], wide, &a)) {
		lea = *in;
		lea.op = KGENOME_CELL_MOV;
		lea.o[1].kind = KGENOME_CELL_O_IMM;
		lea.o[1].imm = in->o[0].size == 4u ? a & 0xffffffffu : a;
		lea.o[1].reg = lea.o[1].index = KGENOME_CELL_REG_NONE;
		lea.o[1].flags = KGENOME_CELL_OF_READ;
		kgenome_cell_state_track(k, &lea);
		return;
	}
	kgenome_cell_state_track(k, in);
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;

static uint64_t rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static int same_plain(const struct kgenome_cell_state *p, const struct kgenome_cell_state *o)
{
	unsigned r;

	for (r = 0; r < 16u; r++) {
		const int pk = (p->known >> r) & 1u, ok = ((o->known >> r) & 1u) && !((o->ld >> r) & 1u);

		if (pk != ok || (pk && p->reg[r] != o->reg[r]))
			return 0;
	}
	if (p->stk_n != o->stk_n || p->stk_known != o->stk_known)
		return 0;
	for (r = 0; r < p->stk_n && r < KGENOME_CELL_STACK; r++)
		if (((p->stk_known >> r) & 1u) && p->stk[r] != o->stk[r])
			return 0;
	return p->ld == 0u;
}

/* random instructions, biased to the forms that read memory and move registers, over a memory with a word nearly everywhere */
static void t_oracle(void)
{
	static const struct kgenome_cell_mem m64 = { t_read, NULL, 1 }, m32 = { t_read, NULL, 0 };
	static const uint8_t lead[] = { 0x8b, 0x89, 0x8d, 0x03, 0x2b, 0x33, 0x23, 0x0b, 0x01, 0x31, 0x87, 0x50, 0x58, 0x99, 0xf7, 0x0f, 0xb8, 0xbe, 0xe8, 0xc3 };
	unsigned arch_i, mism = 0, carried = 0;
	uint64_t steps = 0;

	for (arch_i = 0; arch_i < 2u; arch_i++) {
		const unsigned arch = arch_i ? KGENOME_ARCH_X86 : X64;
		const int wide = !arch_i;
		struct kgenome_cell_state p, o;
		unsigned i;

		kgenome_cell_state_reset(&p);
		kgenome_cell_state_reset(&o);
		o.mem = wide ? &m64 : &m32;
		for (i = 0; i < 400000u; i++) {
			struct kgenome_cell_insn in;
			uint8_t b[16];
			unsigned j, n;

			for (j = 0; j < sizeof b; j++)
				b[j] = (uint8_t)rnd();
			if (wide && (rnd() & 1u))
				b[0] = (uint8_t)(0x48u | (rnd() & 7u));        /* a REX prefix */
			if (rnd() % 3u)
				b[wide && (b[0] & 0xf0u) == 0x40u] = lead[rnd() % sizeof lead];
			if ((rnd() & 3u) == 0u) {                               /* an absolute address in the readable window: [disp32] */
				const unsigned at = wide && (b[0] & 0xf0u) == 0x40u ? 1u : 0u;

				b[at + 1] = (uint8_t)((b[at + 1] & 0x38u) | 0x04u);
				b[at + 2] = 0x25u;
				w32(b + at + 3, 0x600000u + (rnd() & 0xffffu));
			}
			memset(&in, 0, sizeof in);
			if (!(n = kgenome_cell_decode(arch, 0, b, sizeof b, TVA, &in)))
				continue;
			in.at_va = TVA + (rnd() & 0xfffu);
			if ((rnd() & 63u) == 0u) {
				kgenome_cell_state_reset(&p);
				kgenome_cell_state_reset(&o);
				o.mem = wide ? &m64 : &m32;
			}
			p.call_keeps = o.call_keeps = kgenome_cell_call_keeps(arch);
			p.call_plain = o.call_plain = (uint8_t)(rnd() & 1u);
			old_track(&p, &in, wide);
			kgenome_cell_state_track(&o, &in);
			steps++;
			carried += o.ld != 0u;
			if (!same_plain(&p, &o)) {
				if (mism++ < 5u)
					printf("  oracle: arch %u op %u n_op %u bytes %02x %02x %02x %02x\n", arch, in.op, in.n_op, b[0], b[1], b[2], b[3]);
				kgenome_cell_state_reset(&p);
				kgenome_cell_state_reset(&o);
				o.mem = wide ? &m64 : &m32;
			}
		}
	}
	printf("  oracle: %llu instructions, %u states carrying a read, %u mismatches\n", (unsigned long long)steps, carried, mism);
	CK(mism == 0u && carried > 10000u);
}

/* ============================================================== the reader: ELF objects */

/* code R+X at VA+0x1000 (file 0x1000), data R+W at VA+0x2000 (file 0x2000, 0x1000 bytes) with 0x1000 more in memory (.bss at VA+0x3000) */
#define ESZ  0x3000u
#define SHT  0x200u
#define VA   0x400000ull
#define CODE 0x1000u
#define DATA 0x2000u
#define BSS  0x3000u

static int g_stack_ph;

struct esec {
	const char *name;
	uint32_t type;
	uint64_t flags, addr, off, size;
};

/* `ns` sections (and a .shstrtab after them) when ns > 0 */
static uint32_t build_elf(uint8_t *f, const uint8_t *code, uint32_t n, const struct esec *sec, unsigned ns)
{
	uint8_t *ph = f + 64, *sh, *str;
	uint32_t so = 1, i;

	memset(f, 0, ESZ + SHT * 4u);
	memcpy(f, "\177ELF\2\1\1", 7);
	w16(f + 0x10, 2);
	w16(f + 0x12, 0x3e);
	w32(f + 0x14, 1);
	w64(f + 0x18, VA + CODE);
	w64(f + 0x20, 64);
	w16(f + 0x34, 64);
	w16(f + 0x36, 56);
	w16(f + 0x38, 2);
	w16(f + 0x3a, 64);
	w32(ph, 1); w32(ph + 4, 4 | 1); w64(ph + 8, CODE); w64(ph + 16, VA + CODE); w64(ph + 24, VA + CODE);
	w64(ph + 32, 0x1000); w64(ph + 40, 0x1000); w64(ph + 48, 0x1000);
	ph += 56;
	w32(ph, 1); w32(ph + 4, 4 | 2); w64(ph + 8, DATA); w64(ph + 16, VA + DATA); w64(ph + 24, VA + DATA);
	w64(ph + 32, 0x1000); w64(ph + 40, 0x2000); w64(ph + 48, 0x1000);
	if (g_stack_ph) {                       /* a PT_GNU_STACK after the loads: not a region */
		ph += 56;
		w32(ph, 0x6474e551u); w32(ph + 4, 4 | 2);
		w16(f + 0x38, 3);
	}
	memcpy(f + CODE, code, n);
	if (!ns)
		return ESZ;
	sh = f + ESZ + 64;
	str = f + ESZ + SHT * 3u;
	for (i = 0; i <= ns; i++, sh += 64) {
		const char *nm = i < ns ? sec[i].name : ".shstrtab";
		const size_t l = strlen(nm) + 1u;

		memcpy(str + so, nm, l);
		w32(sh, so);
		so += (uint32_t)l;
		if (i < ns) {
			w32(sh + 4, sec[i].type); w64(sh + 8, sec[i].flags); w64(sh + 16, sec[i].addr); w64(sh + 24, sec[i].off); w64(sh + 32, sec[i].size);
		} else {
			w32(sh + 4, 3); w64(sh + 24, ESZ + SHT * 3u); w64(sh + 32, so);
		}
	}
	w64(f + 0x28, ESZ);
	w16(f + 0x3c, (uint16_t)(ns + 2u));
	w16(f + 0x3e, (uint16_t)(ns + 1u));
	return ESZ + SHT * 4u;
}

/* .text (AX), .data (WA), .bss (WA, NOBITS) */
static const struct esec SEC3[] = {
	{ ".text", 1, 2 | 4, VA + CODE, CODE, 0x100 },
	{ ".data", 1, 2 | 1, VA + DATA, DATA, 0x100 },
	{ ".bss", 8, 2 | 1, VA + BSS, BSS, 0x100 },
};

static uint32_t rel(uint32_t off, uint32_t len, uint64_t to)
{
	return (uint32_t)(to - (VA + CODE + off + len));
}

/* the phase over an ELF of `code`, its data words `dw` (pairs: data offset, 64-bit word), sections `sec` */
static int run(const uint8_t *code, uint32_t n, const uint64_t *dw, unsigned ndw, const struct esec *sec, unsigned ns, uint64_t max_insn,
	       struct kgenome_diag_walk_ep_res *res)
{
	static uint8_t f[ESZ + SHT * 4u];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	uint32_t sz;
	unsigned i;
	int r;

	sz = build_elf(f, code, n, sec, ns);
	for (i = 0; i < ndw; i++)
		w64(f + DATA + dw[2u * i], dw[2u * i + 1u]);
	memset(&e, 0, sizeof e);
	memset(&ob, 0, sizeof ob);
	if (!kgenome_elf_image_parse(kof_buf_make(f, sz), itab_elf(&e), &ob))
		return -1;
	wk = kgenome_diag_walk_new();
	r = kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = sz, .max_insn = max_insn }, res);
	kgenome_diag_walk_free(wk);
	return r;
}

/* the gate's answer over the same ELF (kgenome_emu_unp_gate): E5 alone is recorded and does not open the run; E6 does */
static int gate_of(const uint8_t *code, uint32_t n, const uint64_t *dw, unsigned ndw)
{
	static uint8_t f[ESZ + SHT * 4u];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	uint32_t sz;
	unsigned i;
	int r;

	sz = build_elf(f, code, n, SEC3, 3u);
	for (i = 0; i < ndw; i++)
		w64(f + DATA + dw[2u * i], dw[2u * i + 1u]);
	memset(&e, 0, sizeof e);
	memset(&ob, 0, sizeof ob);
	if (!kgenome_elf_image_parse(kof_buf_make(f, sz), itab_elf(&e), &ob))
		return -1;
	wk = kgenome_diag_walk_new();
	r = (int)kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = sz, .wk = wk }, NULL);
	kgenome_diag_walk_free(wk);
	return r;
}

static void t_fd(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[64];
	unsigned pass;

	for (pass = 0; pass < 2u; pass++) {                              /* the sections, then the segments only (the twin path) */
		const struct esec *sec = pass ? NULL : SEC3;
		const unsigned ns = pass ? 0u : 3u;

		/* E5 in place: mov rsi, [rip+P] (P in .data holds a pointer into .data); mov byte [rsi], 1; ret */
		{
			const uint64_t dw[] = { 0x10, VA + DATA + 0x40 };

			memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
			w32(c + 3, rel(0, 7, VA + DATA + 0x10));
			CK(run(c, 11, dw, 1, sec, ns, 0, &r) == 1);
			CK(r.status == KGENOME_OK && r.ev.fired == E5 && r.ev.at[5] == CODE + 7u && r.ev.n[5] == 1u && !r.stopped && r.ev.unknown == 0u);
			if (!pass)
				CK(gate_of(c, 11, dw, 1) == KGENOME_EMU_UNP_NO);       /* E5 alone: recorded, the run is not opened */
			/* the same pointer into .text: E5 and E6 (decisive), not E4 (the address is the file's word, not a constant) */
			{
				const uint64_t dx[] = { 0x10, VA + CODE + 0x80 };

				CK(run(c, 11, dx, 1, sec, ns, 0, &r) == 1);
				CK(r.ev.fired == (E5 | E6) && r.ev.at[6] == CODE + 7u && r.stopped && r.ev.unknown == 0u);
				if (!pass)
					CK(gate_of(c, 11, dx, 1) == KGENOME_EMU_UNP_WHY_WALK);  /* E6 opens it */
			}
			/* a pointer that names no region: no link */
			{
				const uint64_t dn[] = { 0x10, 0x10 };

				CK(run(c, 11, dn, 1, sec, ns, 0, &r) == 1);
				CK(r.ev.fired == 0u && r.ev.unknown == 0u);
			}
		}
		/* E5 by value: mov eax, [rip+D1]; mov [rip+D2], eax; ret - E3 too (a constant address in another region) */
		memcpy(c, "\x8b\x05\0\0\0\0\x89\x05\0\0\0\0\xc3", 13);
		w32(c + 2, rel(0, 6, VA + DATA + 0x10));
		w32(c + 8, rel(6, 6, VA + DATA + 0x20));
		CK(run(c, 13, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == (E3 | E5) && r.ev.at[5] == CODE + 6u && r.stopped);
		/* ... into .text: E4, E5, E6 */
		w32(c + 8, rel(6, 6, VA + CODE + 0x80));
		CK(run(c, 13, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == (E4 | E5 | E6));
		/* ... with the register zeroed between: no link (E3 only) */
		memcpy(c, "\x8b\x05\0\0\0\0\x31\xc0\x89\x05\0\0\0\0\xc3", 15);
		w32(c + 2, rel(0, 6, VA + DATA + 0x10));
		w32(c + 10, rel(8, 6, VA + DATA + 0x20));
		CK(run(c, 15, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == E3);
		/* a store of an immediate at a constant address in the code's own region: E4, no link */
		memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
		w32(c + 2, rel(0, 7, VA + CODE + 0x80));
		CK(run(c, 8, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == E4);
		/* the base unknown: mov rsi, [rdi]; mov [rsi], al; ret - nothing */
		CK(run((const uint8_t *)"\x48\x8b\x37\x88\x06\xc3", 6, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == 0u && r.ev.unknown == 0u);
		/* push / pop drops the provenance: mov rax, [rip+P]; push rax; pop rsi; mov [rsi], al; ret */
		{
			const uint64_t dw[] = { 0x10, VA + CODE + 0x80 };

			memcpy(c, "\x48\x8b\x05\0\0\0\0\x50\x5e\x88\x06\xc3", 12);
			w32(c + 3, rel(0, 7, VA + DATA + 0x10));
			CK(run(c, 12, dw, 1, sec, ns, 0, &r) == 1);
			CK(r.ev.fired == 0u && r.ev.unknown == 0u);
			/* a call clobbers rsi: mov rsi, [rip+P]; call f; mov [rsi], al; ret; f: ret */
			memcpy(c, "\x48\x8b\x35\0\0\0\0\xe8\x03\0\0\0\x88\x06\xc3\xc3", 16);
			w32(c + 3, rel(0, 7, VA + DATA + 0x10));
			CK(run(c, 16, dw, 1, sec, ns, 0, &r) == 1);
			CK(!(r.ev.fired & (E5 | E6)));
			/* ... and keeps rbx: mov rbx, [rip+P]; call f; mov [rbx], al; ret; f: ret - E5 + E6 */
			memcpy(c, "\x48\x8b\x1d\0\0\0\0\xe8\x03\0\0\0\x88\x03\xc3\xc3", 16);
			w32(c + 3, rel(0, 7, VA + DATA + 0x10));
			CK(run(c, 16, dw, 1, sec, ns, 0, &r) == 1);
			CK(r.ev.fired == (E5 | E6) && r.ev.at[6] == CODE + 12u);
		}
		/* a pointer read from .bss (no byte of the file there): its value is unknown, no address, no link */
		memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
		w32(c + 3, rel(0, 7, VA + BSS + 0x10));
		CK(run(c, 11, NULL, 0, sec, ns, 0, &r) == 1);
		CK(r.ev.fired == 0u && r.ev.unknown == 0u);
		/* a loaded syscall number is not E8 (the decisive classes read constants only): mov eax, [rip+D] (10, mprotect); syscall; ret */
		{
			const uint64_t dw[] = { 0x30, 10 };

			memcpy(c, "\x8b\x05\0\0\0\0\x0f\x05\xc3", 9);
			w32(c + 2, rel(0, 6, VA + DATA + 0x30));
			CK(run(c, 9, dw, 1, sec, ns, 0, &r) == 1);
			CK(r.ev.fired == 0u);
			/* the constant is: mov eax, 10; syscall; ret */
			CK(run((const uint8_t *)"\xb8\x0a\0\0\0\x0f\x05\xc3", 8, NULL, 0, sec, ns, 0, &r) == 1);
			CK(r.ev.fired == E8);
		}
	}
}

/* THE RED TEST ATTEMPTED FOR EPWALK-ELF-BSS (step 1 review, R): "an ELF section's region is its file_size, so .bss is no region". Measured 2026-12-17:
 * NOT REPRODUCED - the ELF parser keeps sh_size in kgenome_elf_sec.file_size for every section type, NOBITS included (elf_image.c), so .bss has its
 * region and these rows passed on the code the comment sat on. They stay as the rows that pin it. */
static void t_bss(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[32];

	/* mov byte [rip+.bss+8], 1; ret: a store into .bss, another region: E3 */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + BSS + 8));
	CK(run(c, 8, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.ev.fired == E3 && r.ev.at[3] == CODE);
	/* a value read from .bss stored into .text: the link names .bss as its source (E4 + E5 + E6) */
	memcpy(c, "\x8b\x05\0\0\0\0\x89\x05\0\0\0\0\xc3", 13);
	w32(c + 2, rel(0, 6, VA + BSS + 0x10));
	w32(c + 8, rel(6, 6, VA + CODE + 0x80));
	CK(run(c, 13, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.ev.fired == (E4 | E5 | E6));
	/* the segment twin: the data segment's memory size holds .bss (no section table) */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + BSS + 8));
	CK(run(c, 8, NULL, 0, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == E3);
	/* past .bss (VA+0x3100) the sections say nothing is there; the segment twin holds it to VA+0x4000 */
	w32(c + 2, rel(0, 7, VA + BSS + 0x200));
	CK(run(c, 8, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.ev.fired == 0u);
	CK(run(c, 8, NULL, 0, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == E3);
}

/* E5/E6 stay `unknown` where the descent did not read its closure */
static void t_unknown(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[0x40];

	/* cut by the bound: 0x3f nops and a ret under 4 instructions */
	memset(c, 0x90, sizeof c);
	c[sizeof c - 1u] = 0xc3;
	CK(run(c, sizeof c, NULL, 0, SEC3, 3, 4, &r) == 1);
	CK(r.status == KGENOME_OVER_BUDGET && (r.ev.unknown & (E5 | E6)) == (E5 | E6));
	CK(run(c, sizeof c, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.unknown == 0u);
	/* stopped on a decisive class before a link further on: mov byte [rip+.data], 1; then the in-place link - E3 stops, E5/E6 unknown */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 18);
	w32(c + 2, rel(0, 7, VA + DATA + 0x80));
	w32(c + 10, rel(7, 7, VA + DATA + 0x10));
	{
		const uint64_t dw[] = { 0x10, VA + DATA + 0x40 };

		CK(run(c, 18, dw, 1, SEC3, 3, 0, &r) == 1);
		CK(r.ev.fired == E3 && r.stopped && (r.ev.unknown & (E5 | E6)) == (E5 | E6));
	}
}

/* hostile regions: overlapping sections (the first holds the address), a section of size zero (no region), one wrapping the top of the address space,
 * a word straddling the end of the file's bytes */
static void t_hostile(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[32];
	const uint64_t dw[] = { 0x10, VA + DATA + 0x40 };
	/* .text, then a writable .data2 covering .text's second half (overlap), then .data */
	static const struct esec over[] = {
		{ ".text", 1, 2 | 4, VA + CODE, CODE, 0x100 },
		{ ".ovl", 1, 2 | 1, VA + CODE + 0x80, CODE + 0x80, 0x100 },
		{ ".data", 1, 2 | 1, VA + DATA, DATA, 0x100 },
	};
	static const struct esec zero[] = {
		{ ".text", 1, 2 | 4, VA + CODE, CODE, 0x100 },
		{ ".data", 1, 2 | 1, VA + DATA, DATA, 0 },
		{ ".wrap", 1, 2 | 1, 0xffffffffffffff00ull, DATA, 0x200 },
	};

	/* mov byte [rip+.text+0x90], 1: .text holds it first (E4, same region), not the overlapping .ovl */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + CODE + 0x90));
	CK(run(c, 8, NULL, 0, over, 3, 0, &r) == 1);
	CK(r.ev.fired == E4);
	/* .data of size zero is no region: a store there is nothing; the wrapping section does not hold a low address */
	w32(c + 2, rel(0, 7, VA + DATA + 0x10));
	CK(run(c, 8, NULL, 0, zero, 3, 0, &r) == 1);
	CK(r.ev.fired == 0u);
	w32(c + 2, rel(0, 7, 0x10));
	CK(run(c, 8, NULL, 0, zero, 3, 0, &r) == 1);
	CK(r.ev.fired == 0u);
	/* a pointer word whose last bytes are past the data segment's file bytes (offset 0xffc of 0x1000): not read, no link */
	memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
	w32(c + 3, rel(0, 7, VA + DATA + 0xffc));
	CK(run(c, 11, dw, 1, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == 0u && r.ev.unknown == 0u);
	/* with the section table after the data segment the word's last bytes ARE in the file, but not of the run its first byte is in: not read */
	{
		const uint64_t d3[] = { 0xff8, (VA + DATA + 0x40) << 32 };     /* bytes 0xffc..0xfff hold the low half of a pointer into .data */

		static const struct esec big[] = {
			{ ".text", 1, 2 | 4, VA + CODE, CODE, 0x100 },
			{ ".data", 1, 2 | 1, VA + DATA, DATA, 0x1000 },
		};

		w32(c + 3, rel(0, 7, VA + DATA + 0xffc));
		CK(run(c, 11, d3, 1, big, 2, 0, &r) == 1);
		CK(r.ev.fired == 0u && r.ev.unknown == 0u);
	}
	/* the same word whole inside: read (pointer at data 0xff8 into .data -> E5) */
	{
		const uint64_t d2[] = { 0xff8, VA + DATA + 0x40 };

		w32(c + 3, rel(0, 7, VA + DATA + 0xff8));
		CK(run(c, 11, d2, 1, NULL, 0, 0, &r) == 1);
		CK(r.ev.fired == E5);
	}
}

/* a byte op between the low and the high byte of one register is not "itself" */
static void t_self_high8(void)
{
	struct kgenome_cell_state k;
	uint64_t v = 0;

	kgenome_cell_state_reset(&k);
	step(&k, KGENOME_ARCH_X86, "\xba\x34\x12\0\0", 5);                   /* mov edx, 0x1234 */
	step(&k, KGENOME_ARCH_X86, "\x28\xf2", 2);                             /* sub dl, dh */
	/* KNOWN DEFECT CELL-SELF-HIGH8 (2026-12-17, M): this row pins it (fixed: 0x1222) */
	CK(kgenome_cell_state_reg(&k, RDX, &v) && v == 0x1200u);
	/* xor al, al zeroes the low byte and keeps the rest, and what the rest carried (opt-in) */
	{
		static const struct kgenome_cell_mem mem = { t_read, NULL, 1 };
		uint64_t s = 0;

		kgenome_cell_state_reset(&k);
		k.mem = &mem;
		step(&k, X64, "\x8b\x04\x25\x10\0\x60\0", 7);                 /* mov eax, [0x600010] */
		step(&k, X64, "\x30\xc0", 2);                                     /* xor al, al */
		CK(kgenome_cell_state_reg(&k, RAX, &v) && v == (t_word(0x600010u, 4) & ~0xffull) && kgenome_cell_state_loaded(&k, RAX, &s));
		step(&k, X64, "\x31\xc0", 2);                                     /* xor eax, eax: all of it */
		CK(kgenome_cell_state_reg(&k, RAX, &v) && v == 0u && !kgenome_cell_state_loaded(&k, RAX, &s));
	}
}


/* E7 over the transforms the probe names, and the register form; a loop that transforms nothing; the string store (pinned) */
static void t_e7(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[32];
	static const struct { const char *op; unsigned n; int fires; } row[] = {
		{ "\xd0\x07", 2, 1 },                   /* rol byte [rdi], 1 */
		{ "\xd0\x0f", 2, 1 },                   /* ror byte [rdi], 1 */
		{ "\xf6\x17", 2, 1 },                   /* not byte [rdi] */
		{ "\xf6\x1f", 2, 1 },                   /* neg byte [rdi] */
		{ "\x28\x07", 2, 1 },                   /* sub [rdi], al */
		{ "\x00\x07", 2, 1 },                   /* add [rdi], al */
		{ "\x30\x07", 2, 1 },                   /* xor [rdi], al */
		{ "\x34\x55\x88\x07", 4, 1 },           /* xor al, 0x55; mov [rdi], al: the register form */
		{ "\xd0\xc0\x88\x07", 4, 1 },           /* rol al, 1; mov [rdi], al */
		{ "\xd0\xc8\x88\x07", 4, 1 },           /* ror al, 1; mov [rdi], al */
		{ "\x34\x55\x90", 3, 0 },               /* xor al, 0x55 and no store */
		{ "\x88\x07\x90", 3, 0 },               /* a store and no transform */
		{ "\x80\x3f\x01", 3, 0 },               /* cmp byte [rdi], 1: read, not written */
		/* D-W1: the zeroing idiom transforms nothing (it fired: 63 of 64 first E7 fires on wine) */
		{ "\x31\xc0\x88\x07", 4, 0 },           /* xor eax, eax; mov [rdi], al */
		{ "\x48\x31\xc9\x88\x07", 5, 0 },       /* xor rcx, rcx; mov [rdi], al */
		{ "\x30\xc0\x88\x07", 4, 0 },           /* xor al, al; mov [rdi], al */
		{ "\x31\xd8\x88\x07", 4, 1 },           /* xor eax, ebx; mov [rdi], al: two registers, the form */
		/* KNOWN DEFECT EPWALK-E7-STOS (2026-12-17, M): this row pins it (fixed: fires) */
		{ "\x34\x55\xaa", 3, 0 },               /* xor al, 0x55; stosb */
	};
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		/* L: <op>; inc rdi; dec ecx; jnz L; ret */
		const unsigned body = row[i].n + 3u + 2u + 2u;

		memcpy(c, row[i].op, row[i].n);
		memcpy(c + row[i].n, "\x48\xff\xc7\xff\xc9\x75", 6);
		c[row[i].n + 6u] = (uint8_t)(0x100u - body);
		c[row[i].n + 7u] = 0xc3;
		CK(run(c, row[i].n + 8u, NULL, 0, SEC3, 3, 0, &r) == 1);
		CK(r.status == KGENOME_OK && (r.ev.fired == (row[i].fires ? KGENOME_DIAG_EV_E7 : 0u)) && r.ev.unknown == 0u);
		if (row[i].fires)
			CK(r.ev.at[7] == CODE);
	}
}

/* D-W3: a call the path goes past returned, so a `pop` after it reads what was pushed before it, not the return address (it read the return address: a
 * store through it was E4, a "known" address in CODE - Delphi `push eax; call; pop eax; lock dec [eax-8]`, bz AsyncRat.abb 0x9b19); `call next; pop` is
 * the get-pc idiom and its pop is the address (E4 on a store through it, as before) */
static void t_call_pop(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[0x28];

	memset(c, 0xcc, sizeof c);
	memcpy(c, "\x50\xe8\x1a\0\0\0\x58\xc6\x00\x01\xc3", 11);  /* push rax; call +0x20; pop rax; mov byte [rax], 1; ret */
	c[0x20] = 0xc3;
	CK(run(c, sizeof c, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.status == KGENOME_OK && !(r.ev.fired & (KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4)));
	memcpy(c, "\xe8\0\0\0\0\x58\xc6\x00\x01\xc3", 10);         /* call next; pop rax; mov byte [rax], 1; ret */
	CK(run(c, sizeof c, NULL, 0, SEC3, 3, 0, &r) == 1);
	CK(r.status == KGENOME_OK && (r.ev.fired & KGENOME_DIAG_EV_E4) && r.ev.at[4] == CODE + 6u);
}

/* ============================================================== i386: ELF32, the mprotect/mmap numbers of int 0x80 */
static int run32(const uint8_t *code, uint32_t n, struct kgenome_diag_walk_ep_res *res)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	uint8_t *ph = f + 52;
	int r;

	memset(f, 0, sizeof f);
	memcpy(f, "\177ELF\1\1\1", 7);
	w16(f + 0x10, 2);
	w16(f + 0x12, 3);
	w32(f + 0x14, 1);
	w32(f + 0x18, VA + CODE);
	w32(f + 0x1c, 52);
	w16(f + 0x28, 52);
	w16(f + 0x2a, 32);
	w16(f + 0x2c, 2);
	w16(f + 0x2e, 40);
	w32(ph, 1); w32(ph + 4, CODE); w32(ph + 8, VA + CODE); w32(ph + 12, VA + CODE); w32(ph + 16, 0x1000); w32(ph + 20, 0x1000); w32(ph + 24, 4 | 1);
	w32(ph + 28, 0x1000);
	ph += 32;
	w32(ph, 1); w32(ph + 4, DATA); w32(ph + 8, VA + DATA); w32(ph + 12, VA + DATA); w32(ph + 16, 0x1000); w32(ph + 20, 0x1000); w32(ph + 24, 4 | 2);
	w32(ph + 28, 0x1000);
	memcpy(f + CODE, code, n);
	memset(&e, 0, sizeof e);
	memset(&ob, 0, sizeof ob);
	if (!kgenome_elf_image_parse(kof_buf_make(f, sizeof f), itab_elf(&e), &ob))
		return -1;
	wk = kgenome_diag_walk_new();
	r = kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = sizeof f }, res);
	kgenome_diag_walk_free(wk);
	return r;
}

static void t_i386(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[16];
	static const struct { uint32_t nr; int fires; } row[] = { { 125, 1 }, { 90, 1 }, { 192, 1 }, { 4, 0 }, { 10, 0 } };
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		/* mov eax, nr; int 0x80; ret */
		memcpy(c, "\xb8\0\0\0\0\xcd\x80\xc3", 8);
		w32(c + 1, row[i].nr);
		CK(run32(c, 8, &r) == 1);
		CK(r.status == KGENOME_OK && r.ev.fired == (row[i].fires ? E8 : 0u));
	}
	/* int 0x81 is no system call; a pointer read on i386 stored through: E5 in place (the 32-bit word) */
	CK(run32((const uint8_t *)"\xb8\x7d\0\0\0\xcd\x81\xc3", 8, &r) == 1);
	CK(r.ev.fired == 0u);
	memcpy(c, "\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 10);     /* mov esi, [abs]; mov byte [esi], 1; ret */
	w32(c + 2, VA + DATA + 0x10);
	{
		/* the word at .data+0x10 is zero in run32's file: a pointer to 0, no region, nothing */
		CK(run32(c, 10, &r) == 1);
		CK(r.ev.fired == 0u && r.ev.unknown == 0u);
	}
}

/* ============================================================== PE: .text RVA 0x1000 (raw 0x400), .data RVA 0x2000 (raw 0x1400), one import */
#define PSZ   0x2400u
#define PBASE 0x140000000ull

static void build_pe(uint8_t *f, const uint8_t *code, uint32_t n, uint32_t text_chr)
{
	const uint32_t opt = 0x80u + 24u, sec = opt + 240u;
	uint8_t *s, *d = f + 0x1400;

	memset(f, 0, PSZ);
	f[0] = 'M'; f[1] = 'Z';
	w32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	w16(f + 0x84, 0x8664);
	w16(f + 0x86, 2);
	w16(f + 0x94, 240);
	w16(f + 0x96, 0x0022);
	w16(f + opt, 0x20b);
	w32(f + opt + 16, 0x1000);
	w64(f + opt + 24, PBASE);
	w32(f + opt + 32, 0x1000);
	w32(f + opt + 36, 0x200);
	w32(f + opt + 56, 0x3000);
	w32(f + opt + 60, 0x400);
	w16(f + opt + 68, 2);
	w32(f + opt + 108, 16);
	w32(f + opt + 112 + 1 * 8, 0x2000);
	w32(f + opt + 112 + 1 * 8 + 4, 40);
	s = f + sec;
	memcpy(s, ".text", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x1000); w32(s + 16, 0x1000); w32(s + 20, 0x400); w32(s + 36, text_chr);
	s += 40;
	memcpy(s, ".data", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x2000); w32(s + 16, 0x1000); w32(s + 20, 0x1400); w32(s + 36, 0xc0000040u);
	w32(d + 0, 0x2100); w32(d + 12, 0x2200); w32(d + 16, 0x2180);
	w64(d + 0x100, 0x2300);
	w64(d + 0x180, 0x2300);
	memcpy(d + 0x200, "KERNEL32.dll", 13);
	memcpy(d + 0x302, "VirtualProtect", 15);
	memcpy(f + 0x400, code, n);
}

static int run_pe(const uint8_t *code, uint32_t n, uint32_t text_chr, const uint64_t *dw, unsigned ndw, struct kgenome_diag_walk_ep_res *res)
{
	static uint8_t f[PSZ];
	static struct kgenome_pe_info p;
	struct kgenome_obj ob;
	struct kgenome_pe_imptab imp;
	struct kgenome_diag_walk *wk;
	unsigned i;
	int r;

	build_pe(f, code, n, text_chr);
	for (i = 0; i < ndw; i++)
		w64(f + 0x1400 + dw[2u * i], dw[2u * i + 1u]);
	memset(&p, 0, sizeof p);
	memset(&ob, 0, sizeof ob);
	if (!kgenome_pe_image_parse(kof_buf_make(f, PSZ), itab_pe(&p), &ob))
		return -1;
	memset(&imp, 0, sizeof imp);
	kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
	wk = kgenome_diag_walk_new();
	r = kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp }, res);
	kgenome_diag_walk_free(wk);
	kgenome_pe_imptab_free(&imp);
	return r;
}

/* PE rel32 of an instruction at .text offset `off`, `len` bytes, naming RVA `to` */
static uint32_t prel(uint32_t off, uint32_t len, uint32_t to)
{
	return to - (0x1000u + off + len);
}

static void t_pe(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[32];
	const uint64_t into_text[] = { 0x500, PBASE + 0x1080 }, into_data[] = { 0x500, PBASE + 0x2600 };

	/* mov rsi, [rip+.data+0x500]; mov byte [rsi], 1; ret - the pointer names .text: E5 + E6; .data: E5 */
	memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
	w32(c + 3, prel(0, 7, 0x2500));
	CK(run_pe(c, 11, 0x60000020u, into_text, 1, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.fired == (E5 | E6) && r.ev.at[6] == 0x407u);
	CK(run_pe(c, 11, 0x60000020u, into_data, 1, &r) == 1);
	CK(r.ev.fired == E5 && r.ev.unknown == 0u);
	/* an indirect call through a register names no import slot: no E8 (the slot is not fixed) */
	CK(run_pe((const uint8_t *)"\xff\xd0\xc3", 3, 0x60000020u, NULL, 0, &r) == 1);
	CK(r.ev.fired == 0u);
	/* .text declared code, read, write and not executable: still read as code, and the store through the read pointer into it is E5 + E6 */
	CK(run_pe(c, 11, 0xa0000020u, into_text, 1, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.fired == (E5 | E6));
}

/* the rest of the reader's branches: a class fired twice (the first offset kept), a pointer or a value read where no region is, an indirect call in an
 * ELF, a segment that is not a load, the names of a class set */
static void t_misc(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[48];
	char nm[32];

	/* two in-place links: mov rsi, [rip+P]; mov byte [rsi], 1; mov byte [rsi+1], 2; ret */
	{
		const uint64_t dw[] = { 0x10, VA + DATA + 0x40 };

		memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc6\x46\x01\x02\xc3", 15);
		w32(c + 3, rel(0, 7, VA + DATA + 0x10));
		CK(run(c, 15, dw, 1, SEC3, 3, 0, &r) == 1);
		CK(r.ev.fired == E5 && r.ev.n[5] == 2u && r.ev.at[5] == CODE + 7u);
	}
	/* a pointer read from the data segment past every section (bytes there, no region): its store into .data is no link */
	{
		const uint64_t dw[] = { 0x800, VA + DATA + 0x40 };

		memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
		w32(c + 3, rel(0, 7, VA + DATA + 0x800));
		CK(run(c, 11, dw, 1, SEC3, 3, 0, &r) == 1);
		CK(r.ev.fired == 0u && r.ev.unknown == 0u);
		/* ... and a value read there stored at a constant address in .data: E3, no link */
		memcpy(c, "\x8b\x05\0\0\0\0\x89\x05\0\0\0\0\xc3", 13);
		w32(c + 2, rel(0, 6, VA + DATA + 0x800));
		w32(c + 8, rel(6, 6, VA + DATA + 0x20));
		CK(run(c, 13, dw, 1, SEC3, 3, 0, &r) == 1);
		CK(r.ev.fired == E3);
	}
	/* an indirect call in an ELF (no import table): nothing; a PT_GNU_STACK is no region */
	CK(run((const uint8_t *)"\xff\xd0\xc3", 3, NULL, 0, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == 0u && !(r.ev.unknown & E8));
	g_stack_ph = 1;
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + DATA + 0x10));
	CK(run(c, 8, NULL, 0, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == E3);
	g_stack_ph = 0;
	/* .text declared writable and not executable inside an executable segment: the walk reads the segment's code, the region is the section's: a store
	 * through the read pointer into the code's own region is E6 by `w == h` (not by X) */
	{
		static const struct esec wtext[] = {
			{ ".text", 1, 2 | 1, VA + CODE, CODE, 0x100 },
			{ ".data", 1, 2 | 1, VA + DATA, DATA, 0x100 },
		};
		const uint64_t dw[] = { 0x10, VA + CODE + 0x80 };

		memcpy(c, "\x48\x8b\x35\0\0\0\0\xc6\x06\x01\xc3", 11);
		w32(c + 3, rel(0, 7, VA + DATA + 0x10));
		CK(run(c, 11, dw, 1, wtext, 2, 0, &r) == 1);
		CK(r.status == KGENOME_OK && r.ev.fired == (E5 | E6));
	}
	/* int3 and an int with no immediate 0x80: no system call */
	CK(run((const uint8_t *)"\xb8\x0a\0\0\0\xcc\xc3", 7, NULL, 0, NULL, 0, 0, &r) == 1);
	CK(r.ev.fired == 0u);
	/* the names */
	CK(!strcmp(kgenome_diag_ev_names(E3 | E5 | E6, nm, sizeof nm), "E3,E5,E6"));
	CK(!strcmp(kgenome_diag_ev_names(0, nm, sizeof nm), "-"));
	CK(!strcmp(kgenome_diag_ev_names(E3 | E5, nm, 6), "E3"));              /* cut where the next one does not fit */
	CK(!strcmp(kgenome_diag_ev_names(0, NULL, 4), "") && !strcmp(kgenome_diag_ev_names(0, nm, 0), ""));
	nm[0] = 'x';
	CK(kgenome_diag_ev_names(0, nm, 1)[0] == 0);                         /* no room for "-" */
}

int main(void)
{
	t_map();
	t_self_high8();
	t_addr();
	t_oracle();
	t_fd();
	t_bss();
	t_unknown();
	t_hostile();
	t_e7();
	t_call_pop();
	t_i386();
	t_pe();
	t_misc();
	printf("walk fd link: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
