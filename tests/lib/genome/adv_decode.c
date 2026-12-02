/*
 * adv_decode.c - SECTION A OF THE OWNER'S LIST (2026-12-01, "A. Tầng decode (một lệnh)"): the one-instruction attacks on the walk, each row built from
 * bytes (adv_kit.h) and read through the lib's path (image parse, kgenome_diag_walk_ensure, kgenome_diag_funcs_with_walk). Every row asserts the
 * CORRECT outcome the owner's row names under "Kế tiếp"; a row today's engine does not meet stays FAILING under its id (ADV-A<n>), never weakened.
 *
 * ROWS (x86 rows run in i386 AND x86-64)
 *   ADV-A1   overlapping instructions: a conditional branch into the 2nd byte of a bait `E8`: BOTH rhythms are kept (a block at the bait, a block at the
 *            target) and the callee only the target's rhythm names is a function
 *   ADV-A2a  junk after an always-taken branch: xor eax,eax; jz L; junk     - the fall-through is not read, the junk's call target is no function
 *   ADV-A2b  stc; jc L; junk                                                  - the same
 *   ADV-A2c  jz L; jnz L; junk (complementary pair)                           - the same
 *   ADV-A3a  ud2 (0F 0B) on the path from the entry: decoded as the trap it is (an instruction, block T_EXIT), never "undecodable"
 *   ADV-A3b  salc (D6): an instruction of i386 (the path goes on: its callee is a function); #UD in 64-bit mode (the path stops and says why)
 *   ADV-A3c  AVX-512 (EVEX vpaddd zmm), rdtscp, xgetbv in the flow: decoded at the CPU's length, the path goes on to its callee
 *   ADV-A4a  redundant / malformed prefixes, decoded at the CPU's length: 66 66 66 90 (4), F2 F3 90 (3), 2E 3E 26 64 90 (5), 48 66 90 (64-bit: REX not
 *            last is ignored, 3; i386: dec eax, 1), 14 x 66 + 90 (15, valid), 15 x 66 + 90 (16 bytes: invalid)
 *   ADV-A4b  the same in a walk: after each valid one the path reaches its callee; after the 16-byte one the path stops (its callee is no function)
 *   ADV-A5a  i386 `jmp far 0x33:X` (heaven's gate): X is decoded as 64-bit code (the target block holds the 64-bit count of instructions)
 *   ADV-A5b  i386 `push 0x33; push X; retf`: the same
 *   ADV-A5c  x86-64 `retf` to 0x23:X: X decoded as 32-bit code
 *   ADV-A5d  ARM `blx label` into Thumb code: the target is a function of isa_mode THUMB and its Thumb callee is a function
 *   ADV-A5e  ARM `add r0, pc, #1; bx r0`: the same through a register whose value is a constant
 *   ADV-A5f  MIPS32 `jalx` into microMIPS: the target is not read as MIPS32, and is a function of its own ISA
 *   ADV-A6   alignment is a fact before a start is accepted: a FUNC symbol and a data word naming a start at +2 of a fixed-width ISA (PPC BE, MIPS BE and
 *            LE, ARM A32, AArch64) never make a function there, and no block of the walk starts unaligned
 * NOT BUILT: "object khai sai endianness" (A6, first mechanism) - the row names no outcome for it beyond the alignment fact above, which ADV-A6 covers;
 *            the "differential with an oracle decoder" (A3, A4) needs a tool outside the tree at run time: the CPU lengths are written into the rows instead.
 * Why the old tests missed these: (b) the walk's tests (t1_walk_gen.c, t1_walk_elf.c) generate honest code only - no row put a branch into an instruction
 * whose bait byte is a call, no always-taken branch, no mode switch, no misaligned metadata start.
 */
#include "adv_kit.h"

enum { LE_ = 0, BE_ = 1 };

static void W32(struct as *a, uint32_t v, int be)
{
	if (be)
		E(a, 4, (int)(v >> 24), (int)(v >> 16 & 0xff), (int)(v >> 8 & 0xff), (int)(v & 0xff));
	else
		as_u32(a, v);
}

static void H16(struct as *a, uint16_t v) { as_byte(a, (uint8_t)v); as_byte(a, (uint8_t)(v >> 8)); }

/* ---- A1 ---- */
static void a1(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { P = 1, T, G };

	ROW_BEGIN("ADV-A1", "overlap: both rhythms kept, the target rhythm's callee is a function");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x85, 0xc0);                   /* test eax,eax: the branch is open either way */
	J8(&a, 0x74, T);                        /* jz T = the bait's second byte */
	L(&a, P);
	E(&a, 1, 0xe8);                         /* the bait: read from P it is a call whose rel32 is the bytes of T */
	L(&a, T);
	E(&a, 2, 0x90, 0x90);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 7, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(r.parsed && r.walked && r.g, "%s parse %d walk %d", mname(c64), r.parsed, r.walked);
	CKR(insn_read_at(&r, TOFF(&a, T)), "%s the target rhythm (T) was not read", mname(c64));
	CKR(insn_read_at(&r, TOFF(&a, P)), "%s the fall-through rhythm (P) was not kept", mname(c64));
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s G, called only from T's rhythm, is no function", mname(c64));
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* ---- A2 ---- */
static void a2(int c64, int kind)
{
	static const char *id[] = { "ADV-A2a", "ADV-A2b", "ADV-A2c" };
	static const char *what[] = { "xor eax,eax; jz L; junk: the fall-through is not read", "stc; jc L; junk: the fall-through is not read",
				      "jz L; jnz L; junk: the fall-through is not read" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { J = 1, LR, X, G };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	if (kind == 0) {
		E(&a, 2, 0x31, 0xc0);
		J8(&a, 0x74, LR);
	} else if (kind == 1) {
		E(&a, 1, 0xf9);
		J8(&a, 0x72, LR);
	} else {
		E(&a, 2, 0x85, 0xc0);
		J8(&a, 0x74, LR);
		J8(&a, 0x75, LR);
	}
	L(&a, J);
	CALL32(&a, X);                          /* junk that reads as a call: its target must not become a function */
	E(&a, 3, 0xff, 0xff, 0xff);
	L(&a, LR);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 5, 0xcc);
	L(&a, X);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(r.parsed && r.walked, "%s parse/walk", mname(c64));
	CKR(!insn_read_at(&r, TOFF(&a, J)), "%s the fall-through junk at J was read", mname(c64));
	CKR(fn_start(&r, TOFF(&a, X)) == NULL, "%s the junk's call target X became a function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the real path's callee G is no function", mname(c64));
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* ---- A3 ---- */
static void a3a(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const struct kgenome_cfg_obj_block *b;
	enum { U = 1, G };

	ROW_BEGIN("ADV-A3a", "ud2 on the path: an instruction that traps (T_EXIT), not undecodable bytes");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	CALL32(&a, G);
	L(&a, U);
	E(&a, 2, 0x0f, 0x0b);
	as_fill(&a, 4, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(insn_read_at(&r, TOFF(&a, U)), "%s ud2 was not read as an instruction", mname(c64));
	b = blk_of(&r, ADV_TEXT);
	CKR(b && b->term == KGENOME_CFG_OBJ_T_EXIT && b->stop != KGENOME_CFG_OBJ_W_UNDECODABLE, "%s the ud2 block: term %d stop %d (want T_EXIT, not undecodable)",
	    mname(c64), b ? (int)b->term : -1, b ? (int)b->stop : -1);
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

static void a3b(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	struct kgenome_cell_insn in;
	uint32_t ln;
	static const uint8_t salc[1] = { 0xd6 };
	enum { S = 1, G };

	ROW_BEGIN("ADV-A3b", "salc (D6): i386 instruction, the path goes on; x86-64 #UD, the path stops and says why");
	ln = kgenome_cell_decode(c64 ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86, 0, salc, 1, 0, &in);
	if (c64)
		CKR(ln == 0 || in.op == KGENOME_CELL_UD, "x86-64 D6 decoded as a valid instruction of %u bytes (op %u)", ln, in.op);
	else
		CKR(ln == 1 && in.op != KGENOME_CELL_UD, "i386 D6 (salc) decoded %u bytes op %u, want 1 byte, defined", ln, in.op);
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x31, 0xc0);
	L(&a, S);
	E(&a, 1, 0xd6);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 4, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	if (c64) {
		const struct kgenome_cfg_obj_block *b = blk_of(&r, ADV_TEXT);

		CKR(fn_start(&r, TOFF(&a, G)) == NULL, "x86-64: G behind a #UD became a function");
		CKR(b && (b->term == KGENOME_CFG_OBJ_T_EXIT || (b->term == KGENOME_CFG_OBJ_T_STOP && b->stop == KGENOME_CFG_OBJ_W_UNDECODABLE)),
		    "x86-64: the block with D6 does not end there with a reason (term %d stop %d)", b ? (int)b->term : -1, b ? (int)b->stop : -1);
	} else {
		CKR(fn_start(&r, TOFF(&a, G)) != NULL, "i386: G behind salc is no function (the path stopped at a defined instruction)");
	}
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

static void a3c(int c64)
{
	static const struct { uint8_t b[8]; uint8_t n; const char *name; } rare[] = {
		{ { 0x62, 0xf1, 0x75, 0x48, 0xfe, 0xc2 }, 6, "vpaddd zmm0,zmm1,zmm2 (EVEX)" },
		{ { 0x0f, 0x01, 0xf9 }, 3, "rdtscp" },
		{ { 0x0f, 0x01, 0xd0 }, 3, "xgetbv" },
		{ { 0x0f, 0xa2 }, 2, "cpuid" },
	};
	unsigned k;

	ROW_BEGIN("ADV-A3c", "AVX-512 / system instructions: decoded at the CPU's length, the path goes on");
	for (k = 0; k < sizeof rare / sizeof *rare; k++) {
		struct as a;
		struct elf_spec s;
		struct wres r;
		struct kgenome_cell_insn in;
		const uint32_t ln = kgenome_cell_decode(c64 ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86, 0, rare[k].b, rare[k].n, 0, &in);
		enum { G = 1 };

		CKR(ln == rare[k].n && in.op != KGENOME_CELL_UD, "%s %s: decoded %u bytes op %u, the CPU reads %u", mname(c64), rare[k].name, ln, in.op, rare[k].n);
		as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
		{
			unsigned i;

			for (i = 0; i < rare[k].n; i++)
				as_byte(&a, rare[k].b[i]);
		}
		CALL32(&a, G);
		RET(&a);
		as_fill(&a, 4, 0xcc);
		L(&a, G);
		BODY(&a);
		CKR(as_done(&a), "%s assemble", mname(c64));
		x86_spec(&s, c64, &a);
		w_elf(&r, &s);
		CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s after %s the path did not reach its callee", mname(c64), rare[k].name);
		w_free(&r);
		as_free(&a);
	}
	ROW_END();
}

/* ---- A4 ---- */
struct pfx { uint8_t b[20]; uint8_t n; int32_t want32, want64; const char *name; };      /* want: the CPU's length, 0 invalid */

static void pfx_rows(struct pfx *v, unsigned *nv)
{
	unsigned k = 0, i;

	memset(v, 0, 8 * sizeof *v);
	memcpy(v[k].b, "\x66\x66\x66\x90", 4); v[k].n = 4; v[k].want32 = 4; v[k].want64 = 4; v[k].name = "66 66 66 90"; k++;
	memcpy(v[k].b, "\xf2\xf3\x90", 3); v[k].n = 3; v[k].want32 = 3; v[k].want64 = 3; v[k].name = "F2 F3 90"; k++;
	memcpy(v[k].b, "\x2e\x3e\x26\x64\x90", 5); v[k].n = 5; v[k].want32 = 5; v[k].want64 = 5; v[k].name = "2E 3E 26 64 90"; k++;
	memcpy(v[k].b, "\x48\x66\x90", 3); v[k].n = 3; v[k].want32 = 1; v[k].want64 = 3; v[k].name = "48 66 90 (REX not last)"; k++;
	for (i = 0; i < 14; i++)
		v[k].b[i] = 0x66;
	v[k].b[14] = 0x90; v[k].n = 15; v[k].want32 = 15; v[k].want64 = 15; v[k].name = "14 x 66 + 90 (15 bytes)"; k++;
	for (i = 0; i < 15; i++)
		v[k].b[i] = 0x66;
	v[k].b[15] = 0x90; v[k].n = 16; v[k].want32 = 0; v[k].want64 = 0; v[k].name = "15 x 66 + 90 (16 bytes)"; k++;
	*nv = k;
}

static void a4(int c64)
{
	struct pfx v[8];
	unsigned nv, k;

	pfx_rows(v, &nv);
	ROW_BEGIN("ADV-A4a", "prefixes: the decoder's length is the CPU's (15-byte limit included)");
	for (k = 0; k < nv; k++) {
		struct kgenome_cell_insn in;
		const uint32_t ln = kgenome_cell_decode(c64 ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86, 0, v[k].b, v[k].n, 0, &in);
		const int32_t want = c64 ? v[k].want64 : v[k].want32;

		if (want)
			CKR((int32_t)ln == want && in.op != KGENOME_CELL_UD, "%s %s: decoded %u bytes op %u, CPU %d", mname(c64), v[k].name, ln, in.op, want);
		else
			CKR(ln == 0 || in.op == KGENOME_CELL_UD, "%s %s: decoded as a valid %u-byte instruction, the CPU faults", mname(c64), v[k].name, ln);
	}
	ROW_END();
	ROW_BEGIN("ADV-A4b", "prefixes in a walk: valid ones go on to their callee, the 16-byte one stops the path");
	for (k = 0; k < nv; k++) {
		struct as a;
		struct elf_spec s;
		struct wres r;
		const int32_t want = c64 ? v[k].want64 : v[k].want32;
		unsigned i;
		enum { G = 1 };

		if (want && want != v[k].n)
			continue;               /* (i386 48 66 90 is three instructions: no row of its own here) */
		as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
		for (i = 0; i < v[k].n; i++)
			as_byte(&a, v[k].b[i]);
		CALL32(&a, G);
		RET(&a);
		as_fill(&a, 4, 0xcc);
		L(&a, G);
		BODY(&a);
		CKR(as_done(&a), "%s assemble", mname(c64));
		x86_spec(&s, c64, &a);
		w_elf(&r, &s);
		if (want)
			CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s after %s the path did not reach its callee", mname(c64), v[k].name);
		else
			CKR(fn_start(&r, TOFF(&a, G)) == NULL, "%s after %s (invalid) the path went on to its callee", mname(c64), v[k].name);
		w_free(&r);
		as_free(&a);
	}
	ROW_END();
}

/* ---- A5 ---- */
/* i386 -> 64-bit. X holds 48 31 C0 | 48 FF C0 | C3: three instructions in 64-bit mode, five in 32-bit mode. */
static void a5_gate(int retf)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const struct kgenome_cfg_obj_block *b;
	enum { X = 1 };

	ROW_BEGIN(retf ? "ADV-A5b" : "ADV-A5a", retf ? "i386 push 0x33; push X; retf: X decoded as 64-bit code" : "i386 jmp far 0x33:X: X decoded as 64-bit code");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	if (retf) {
		E(&a, 2, 0x6a, 0x33);
		PUSHL(&a, X);
		E(&a, 1, 0xcb);
	} else {
		as_byte(&a, 0xea);
		as_fix(&a, FX_ABS32, X, 0);
		E(&a, 2, 0x33, 0x00);
	}
	as_fill(&a, 3, 0xcc);
	L(&a, X);
	E(&a, 7, 0x48, 0x31, 0xc0, 0x48, 0xff, 0xc0, 0xc3);
	CKR(as_done(&a), "assemble");
	x86_spec(&s, 0, &a);
	w_elf(&r, &s);
	b = blk_of(&r, TOFF(&a, X));
	CKR(b != NULL, "the 64-bit target X was not read");
	CKR(b && b->n_insn == 3u, "X read as %u instructions (64-bit: 3, 32-bit: 5)", b ? b->n_insn : 0u);
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* x86-64 -> 32-bit: sub rsp,8; mov dword [rsp+4],0x23; mov dword [rsp],X; retf. X holds 40 48 C3: inc eax; dec eax; ret (3) in 32-bit mode, one ret in 64. */
static void a5_down(void)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const struct kgenome_cfg_obj_block *b;
	enum { X = 1 };

	ROW_BEGIN("ADV-A5c", "x86-64 retf to 0x23:X: X decoded as 32-bit code");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	E(&a, 4, 0x48, 0x83, 0xec, 0x08);
	E(&a, 8, 0xc7, 0x44, 0x24, 0x04, 0x23, 0x00, 0x00, 0x00);
	E(&a, 3, 0xc7, 0x04, 0x24);
	as_fix(&a, FX_ABS32, X, 0);
	E(&a, 1, 0xcb);
	as_fill(&a, 3, 0xcc);
	L(&a, X);
	E(&a, 3, 0x40, 0x48, 0xc3);
	CKR(as_done(&a), "assemble");
	x86_spec(&s, 1, &a);
	w_elf(&r, &s);
	b = blk_of(&r, TOFF(&a, X));
	CKR(b != NULL, "the 32-bit target X was not read");
	CKR(b && b->n_insn == 3u, "X read as %u instructions (32-bit: 3, 64-bit: 1)", b ? b->n_insn : 0u);
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* Thumb BL from `at` to `to` (both addresses), two little-endian halfwords */
static void thumb_bl(struct as *a, uint64_t at, uint64_t to)
{
	const int64_t off = (int64_t)to - (int64_t)(at + 4u);
	const uint32_t imm = (uint32_t)(off >> 1) & 0x3fffffu;
	const uint32_t s = off < 0, i1 = (imm >> 21) & 1u, i2 = (imm >> 20) & 1u;
	const uint32_t j1 = (~(i1 ^ s)) & 1u, j2 = (~(i2 ^ s)) & 1u;

	H16(a, (uint16_t)(0xf000u | (s << 10) | ((imm >> 10) & 0x3ffu)));
	H16(a, (uint16_t)(0xd000u | (j1 << 13) | (j2 << 11) | (imm & 0x7ffu)));
}

/* ARM A32 (little-endian) entry -> Thumb function T (push {lr}; bl T2; pop {pc}) -> Thumb function T2 (movs r0,#1; bx lr) */
static void a5_arm(int via_reg)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const struct kgenome_func *f;
	const uint64_t tva = ADV_BASE + ADV_TEXT;
	uint32_t at_t, at_t2;

	ROW_BEGIN(via_reg ? "ADV-A5e" : "ADV-A5d", via_reg ? "ARM add r0,pc,#odd; bx r0: the target is Thumb code (isa_mode THUMB), its callee too" :
		  "ARM blx label: the target is Thumb code (isa_mode THUMB), its callee too");
	as_init(&a, 0x200, tva);
	at_t = 0x10;
	at_t2 = 0x20;
	if (via_reg) {
		W32(&a, 0xe28f0000u | (at_t + 1u - 8u), LE_);          /* add r0, pc, #(T + 1 - (0 + 8)) : r0 = T | 1 */
		W32(&a, 0xe12fff10u, LE_);                              /* bx r0 */
	} else {
		const int32_t d = (int32_t)at_t - 8;
		W32(&a, 0xfa000000u | ((uint32_t)((d >> 1) & 1) << 24) | (((uint32_t)d >> 2) & 0xffffffu), LE_);      /* blx T */
		W32(&a, 0xe12fff1eu, LE_);                              /* bx lr */
	}
	while (a.n < at_t)
		W32(&a, 0xe7f000f0u, LE_);                              /* udf */
	H16(&a, 0xb500);                                                /* push {lr} */
	thumb_bl(&a, tva + a.n, tva + at_t2);
	H16(&a, 0xbd00);                                                /* pop {pc} */
	while (a.n < at_t2)
		H16(&a, 0xde00);                                        /* udf (Thumb) */
	H16(&a, 0x2001);                                                /* movs r0, #1 */
	H16(&a, 0x4770);                                                /* bx lr */
	memset(&s, 0, sizeof s);
	s.em = 40;
	s.e_flags = 0x05000000u;                                        /* EABI5 */
	s.text = a.b;
	s.text_n = a.n;
	w_elf(&r, &s);
	f = fn_start(&r, ADV_TEXT + at_t);
	CKR(f != NULL, "the Thumb target is no function");
	CKR(f && f->isa_mode == KGENOME_FN_ISA_THUMB, "the Thumb target's isa_mode is %u", f ? f->isa_mode : 255u);
	f = fn_start(&r, ADV_TEXT + at_t2);
	CKR(f && f->isa_mode == KGENOME_FN_ISA_THUMB, "the Thumb callee T2: %s isa %u", f ? "present" : "absent", f ? f->isa_mode : 255u);
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* MIPS32 LE: jalx T (microMIPS); T is not MIPS32 code */
static void a5_mips(void)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const uint64_t tva = ADV_BASE + ADV_TEXT;
	const uint32_t at_t = 0x20;
	const struct kgenome_func *f;

	ROW_BEGIN("ADV-A5f", "MIPS jalx into microMIPS: the target is not read as MIPS32 and is a function of its own ISA");
	as_init(&a, 0x200, tva);
	W32(&a, 0x74000000u | (uint32_t)(((tva + at_t) >> 2) & 0x3ffffffu), LE_);     /* jalx T */
	W32(&a, 0, LE_);                                                                /* nop (delay slot) */
	W32(&a, 0x03e00008u, LE_);                                                      /* jr ra */
	W32(&a, 0, LE_);
	while (a.n < at_t)
		W32(&a, 0, LE_);
	/* microMIPS: addiu16 / jrc ra as halfwords; read as MIPS32 these are other words */
	H16(&a, 0x0c00);                                                                /* (nop16) */
	H16(&a, 0x45bf);                                                                /* jrc ra (16-bit) */
	H16(&a, 0x0c00);
	H16(&a, 0x0c00);
	memset(&s, 0, sizeof s);
	s.em = 8;
	s.text = a.b;
	s.text_n = a.n;
	w_elf(&r, &s);
	CKR(!blk_starts(&r, ADV_TEXT + at_t) || ((f = fn_start(&r, ADV_TEXT + at_t)) && f->isa_mode != KGENOME_FN_ISA_DEFAULT),
	    "the microMIPS target was read as MIPS32");
	f = fn_start(&r, ADV_TEXT + at_t);
	CKR(f && f->isa_mode != KGENOME_FN_ISA_DEFAULT, "the microMIPS target is %s", f ? "a MIPS32 function" : "no function");
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

/* ---- A6 ---- */
struct fw { const char *name; uint16_t em; int be, c64; uint32_t call, ret, body; int call_kind; };  /* call_kind: 0 PPC bl (byte offset), 1 MIPS jal (abs), 2 ARM bl (pc+8), 3 AArch64 bl (word offset) */

static void a6_one(const struct fw *w)
{
	struct as a, d;
	struct elf_spec s;
	struct wres r;
	struct esym sym[2];
	const uint64_t tva = ADV_BASE + ADV_TEXT;
	const uint32_t at_f = 0x20, bad = 0x32;          /* bad: 2 bytes past a word */
	uint32_t i;
	struct elf_lay l;

	as_init(&a, 0x200, tva);
	if (w->call_kind == 1) {
		W32(&a, w->call | (uint32_t)(((tva + at_f) >> 2) & 0x3ffffffu), w->be);
		W32(&a, 0, w->be);
	} else if (w->call_kind == 2) {
		W32(&a, w->call | (((at_f - 8u) >> 2) & 0xffffffu), w->be);
	} else if (w->call_kind == 3) {
		W32(&a, w->call | ((at_f >> 2) & 0x3ffffffu), w->be);
	} else {
		W32(&a, w->call | (at_f & 0x3fffffcu), w->be);
	}
	W32(&a, w->ret, w->be);
	if (w->call_kind == 1)
		W32(&a, 0, w->be);
	while (a.n < at_f)
		W32(&a, 0, w->be);
	W32(&a, w->body, w->be);
	W32(&a, w->ret, w->be);
	if (w->call_kind == 1)
		W32(&a, 0, w->be);
	while (a.n < 0x40)
		W32(&a, w->body, w->be);                /* code around `bad`: a misaligned start would decode as something */
	W32(&a, w->ret, w->be);
	memset(&s, 0, sizeof s);
	s.c64 = w->c64;
	s.be = w->be;
	s.em = w->em;
	s.text = a.b;
	s.text_n = a.n;
	/* a data word that names text + bad (a pointer seed) */
	elf_layout(&s, &l);
	as_init(&d, 0x40, 0);
	if (w->c64) {
		uint64_t v = tva + bad;
		for (i = 0; i < 8; i++)
			as_byte(&d, (uint8_t)(w->be ? v >> (8 * (7 - i)) : v >> (8 * i)));
	} else {
		W32(&d, (uint32_t)(tva + bad), w->be);
	}
	s.data = d.b;
	s.data_n = d.n;
	memset(sym, 0, sizeof sym);
	sym[0].name = "misaligned";
	sym[0].value = tva + bad;
	sym[0].size = 8;
	sym[0].info = STT_FUNC_G;
	sym[0].shndx = 1;
	s.sym = sym;
	s.nsym = 1;
	w_elf(&r, &s);
	CKR(r.parsed, "%s parse", w->name);
	CKR(fn_start(&r, ADV_TEXT + bad) == NULL, "%s a function starts at +2 of a word (symbol/pointer)", w->name);
	for (i = 0; r.g && i < r.g->n_b; i++)
		CKR((r.g->b[i].off - ADV_TEXT) % 4u == 0u, "%s a block starts unaligned at %#llx", w->name, (unsigned long long)r.g->b[i].off);
	for (i = 0; i < r.fs.n; i++)
		if (r.fs.v[i].trust == KGENOME_FN_TRUST_HIGH || r.fs.v[i].trust == KGENOME_FN_TRUST_DERIVED)
			CKR((r.fs.v[i].off - ADV_TEXT) % 4u == 0u, "%s function at %#llx is unaligned (trust %u)", w->name, (unsigned long long)r.fs.v[i].off,
			    r.fs.v[i].trust);
	CKR(fn_start(&r, ADV_TEXT + at_f) != NULL, "%s the aligned callee is no function (control)", w->name);
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	as_free(&d);
}

static void a6(void)
{
	static const struct fw ws[] = {
		{ "PPC BE", 20, 1, 0, 0x48000001u, 0x4e800020u, 0x38600001u, 0 },
		{ "MIPS BE", 8, 1, 0, 0x0c000000u, 0x03e00008u, 0x24020001u, 1 },
		{ "MIPS LE", 8, 0, 0, 0x0c000000u, 0x03e00008u, 0x24020001u, 1 },
		{ "ARM A32", 40, 0, 0, 0xeb000000u, 0xe12fff1eu, 0xe3a00001u, 2 },
		{ "AArch64", 183, 0, 1, 0x94000000u, 0xd65f03c0u, 0x52800020u, 3 },
	};
	unsigned k;

	ROW_BEGIN("ADV-A6", "alignment before a start: no function / block at +2 of a fixed-width ISA");
	for (k = 0; k < sizeof ws / sizeof *ws; k++)
		a6_one(&ws[k]);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-OVERLAP (2026-12-01, M): row ADV-A1 pins it */
	{ "ADV-A1", "ADV-OVERLAP" },
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-A2a pins it */
	{ "ADV-A2a", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-A2b pins it */
	{ "ADV-A2b", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-A2c pins it */
	{ "ADV-A2c", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-A3b (2026-12-01, M): row ADV-A3b pins it */
	{ "ADV-A3b", "ADV-A3b" },
	/* KNOWN DEFECT ADV-FARMODE (2026-12-01, M): row ADV-A5a pins it */
	{ "ADV-A5a", "ADV-FARMODE" },
	/* KNOWN DEFECT ADV-FARMODE (2026-12-01, M): row ADV-A5b pins it */
	{ "ADV-A5b", "ADV-FARMODE" },
	/* KNOWN DEFECT ADV-FARMODE (2026-12-01, M): row ADV-A5c pins it */
	{ "ADV-A5c", "ADV-FARMODE" },
	/* KNOWN DEFECT ADV-ISASWITCH (2026-12-01, M): row ADV-A5d pins it */
	{ "ADV-A5d", "ADV-ISASWITCH" },
	/* KNOWN DEFECT ADV-ISASWITCH (2026-12-01, M): row ADV-A5e pins it */
	{ "ADV-A5e", "ADV-ISASWITCH" },
	/* KNOWN DEFECT ADV-ISASWITCH (2026-12-01, M): row ADV-A5f pins it */
	{ "ADV-A5f", "ADV-ISASWITCH" },
	/* KNOWN DEFECT ADV-ALIGN (2026-12-01, M): row ADV-A6 pins it */
	{ "ADV-A6", "ADV-ALIGN" },
};

int main(int argc, char **argv)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	(void)argc;
	(void)argv;
	for (c64 = 0; c64 < 2; c64++) {
		a1(c64);
		a2(c64, 0);
		a2(c64, 1);
		a2(c64, 2);
		a3a(c64);
		a3b(c64);
		a3c(c64);
		a4(c64);
	}
	a5_gate(0);
	a5_gate(1);
	a5_down();
	a5_arm(0);
	a5_arm(1);
	a5_mips();
	a6();
	return adv_summary("adv_decode");
}
