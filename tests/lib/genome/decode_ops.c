/*
 * decode_ops - the operands the walk and its observers read off a load, a store and an instruction that forms an address, per architecture
 * (fix_pipe FIXP1 F2, 2026-12-07; owner: "Ưu tiên fix memory trong diag_cell_xref cũng như thiếu operation của arch nhé").
 *
 * One row per instruction, its word written from the architecture's manual, and the shape every reader expects: a load is (REG rt WRITE, MEM
 * [base + disp] READ of its width), a store is (MEM [base + disp] WRITE of its width, REG READ), a constant-forming instruction names its
 * destination, its source and its immediate, and `wmask` holds every register written. The rows of x86, A32, Thumb, AArch64 and PowerPC pin
 * the shape those decoders already give (the inventory: one/fixp/inv/inv_base.txt); the MIPS rows are the ones that were missing (MIPS-LS-
 * OPERANDS: stores had no operand, loads had no MEM operand and no width, MIPS64 ld/sd/lwu/lld/scd/ldl/ldr/sdl/sdr, lwl/lwr/swl/swr/ll/sc and
 * daddi/daddiu had no row and wrote no register, the immediate shifts named rs, which their encoding does not use, instead of `sa`).
 * Each MIPS row runs for MIPS and MIPS64 in both byte orders: the shape does not depend on either.
 */
#include <stdio.h>
#include <string.h>

#include <celllysis/cell.h>
#include <celllysis/decode.h>
#include <celllysis/arch.h>

static int fails;

#define N_ KGENOME_CELL_O_NONE
#define R_ KGENOME_CELL_O_REG
#define M_ KGENOME_CELL_O_MEM
#define I_ KGENOME_CELL_O_IMM
#define W_ KGENOME_CELL_OF_WRITE
#define RD KGENOME_CELL_OF_READ
#define NR 0xffu

struct opx { unsigned kind, reg, fl; long long disp; unsigned size; unsigned long long imm; };
struct row {
	const char *name;
	unsigned arch; int be;                  /* the row's own arch; MIPS rows are repeated for MIPS/MIPS64 and both orders */
	unsigned char b[8]; unsigned n;          /* bytes (x86, Thumb) or 0 with `w` */
	unsigned w;                              /* an instruction word (fixed-width sets) */
	unsigned op, n_op;
	unsigned long long wmask;
	struct opx o[3];
};

static void w32(unsigned char *b, unsigned x, int be)
{
	b[0] = (unsigned char)(be ? x >> 24 : x); b[1] = (unsigned char)(be ? x >> 16 : x >> 8);
	b[2] = (unsigned char)(be ? x >> 8 : x >> 16); b[3] = (unsigned char)(be ? x : x >> 24);
}

static void check(const struct row *r, unsigned arch, int be, const char *tag)
{
	struct kgenome_cell_insn in;
	unsigned char b[16];
	unsigned len, i;
	int bad = 0;

	memset(b, 0, sizeof b);
	memset(&in, 0, sizeof in);
	if (r->n)
		memcpy(b, r->b, r->n);
	else
		w32(b, r->w, arch == KGENOME_ARCH_ARM64 ? 0 : be);
	len = arch == 0xfeu ? kgenome_cell_decode_thumb(b, 16, 0x400000, 0, &in) : kgenome_cell_decode(arch, be, b, 16, 0x400000, &in);
	if (!len || in.op != r->op || in.n_op != r->n_op || in.wmask != r->wmask)
		bad = 1;
	for (i = 0; !bad && i < r->n_op; i++) {
		const struct kgenome_cell_operand *o = &in.o[i];
		const struct opx *x = &r->o[i];

		if (o->kind != x->kind || (x->kind != I_ && (o->flags & (W_ | RD)) != x->fl))   /* an immediate's READ bit is the decoder's habit */
			bad = 1;
		else if (x->kind == R_ && o->reg != x->reg)
			bad = 1;
		else if (x->kind == M_ && (o->reg != x->reg || o->index != NR || o->disp != x->disp || o->size != x->size))
			bad = 1;
		else if (x->kind == I_ && o->imm != x->imm)
			bad = 1;
	}
	if (bad) {
		fails++;
		printf("  FAIL %-8s %-28s got op %u n_op %u wmask %llx", tag, r->name, in.op, in.n_op, (unsigned long long)in.wmask);
		for (i = 0; i < in.n_op && i < 3u; i++)
			printf(" | k%u r%u f%u d%lld s%u i%llx", in.o[i].kind, in.o[i].reg, in.o[i].flags & 3u, (long long)in.o[i].disp, in.o[i].size,
			       (unsigned long long)in.o[i].imm);
		printf("\n");
	}
}

#define LD(nm, w_, cls, rt, base, d, sz) { nm, 0, 0, {0}, 0, w_, cls, 2, (rt) ? 1ull << (rt) : 0, { { R_, rt, W_, 0, 0, 0 }, { M_, base, RD, d, sz, 0 } } }
#define LDP(nm, w_, rt, base, d, sz) { nm, 0, 0, {0}, 0, w_, KGENOME_CELL_OTHER, 2, (rt) ? 1ull << (rt) : 0, { { R_, rt, W_ | RD, 0, 0, 0 }, { M_, base, RD, d, sz, 0 } } }
#define ST(nm, w_, cls, rt, base, d, sz, wm) { nm, 0, 0, {0}, 0, w_, cls, 2, wm, { { M_, base, W_, d, sz, 0 }, { R_, rt, RD, 0, 0, 0 } } }
#define RRI(nm, w_, cls, rd, rs, im) { nm, 0, 0, {0}, 0, w_, cls, 3, (rd) ? 1ull << (rd) : 0, { { R_, rd, W_, 0, 0, 0 }, { R_, rs, RD, 0, 0, 0 }, { I_, 0, 0, 0, 0, im } } }
#define RRR(nm, w_, cls, rd, rs, rt) { nm, 0, 0, {0}, 0, w_, cls, 3, (rd) ? 1ull << (rd) : 0, { { R_, rd, W_, 0, 0, 0 }, { R_, rs, RD, 0, 0, 0 }, { R_, rt, RD, 0, 0, 0 } } }

static const struct row MIPS[] = {
	LD("lw t9,0x10(gp)",     0x8F990010u, KGENOME_CELL_MOV,   25, 28, 16, 4),
	LD("lw a0,4(zero)",      0x8C040004u, KGENOME_CELL_MOV,   4, 0, 4, 4),     /* not `lui`: a load from address 4 */
	LD("lb a0,-1(sp)",       0x83A4FFFFu, KGENOME_CELL_MOV,   4, 29, -1, 1),
	LD("lh a0,2(sp)",        0x87A40002u, KGENOME_CELL_MOV,   4, 29, 2, 2),
	LD("lbu a0,1(sp)",       0x93A40001u, KGENOME_CELL_MOVZX, 4, 29, 1, 1),
	LD("lhu a0,2(sp)",       0x97A40002u, KGENOME_CELL_MOVZX, 4, 29, 2, 2),
	LD("lwu a0,8(sp)",       0x9FA40008u, KGENOME_CELL_MOVZX, 4, 29, 8, 4),
	LD("ld a0,8(sp)",        0xDFA40008u, KGENOME_CELL_MOV,   4, 29, 8, 8),
	LD("ld t9,-0x7ff0(gp)",  0xDF998010u, KGENOME_CELL_MOV,   25, 28, -0x7ff0, 8),
	LD("ll a0,8(sp)",        0xC3A40008u, KGENOME_CELL_MOV,   4, 29, 8, 4),
	LD("lld a0,8(sp)",       0xD3A40008u, KGENOME_CELL_MOV,   4, 29, 8, 8),
	LD("lw zero,8(sp)",      0x8FA00008u, KGENOME_CELL_MOV,   0, 29, 8, 4),    /* writes no register */
	LDP("lwl a0,1(sp)",      0x8BA40001u, 4, 29, 1, 4),
	LDP("lwr a0,1(sp)",      0x9BA40001u, 4, 29, 1, 4),
	LDP("ldl a0,1(sp)",      0x6BA40001u, 4, 29, 1, 8),
	LDP("ldr a0,1(sp)",      0x6FA40001u, 4, 29, 1, 8),
	ST("sb a0,8(sp)",        0xA3A40008u, KGENOME_CELL_MOV,   4, 29, 8, 1, 0),
	ST("sh a0,8(sp)",        0xA7A40008u, KGENOME_CELL_MOV,   4, 29, 8, 2, 0),
	ST("sw a0,8(sp)",        0xAFA40008u, KGENOME_CELL_MOV,   4, 29, 8, 4, 0),
	ST("sw zero,-4(fp)",     0xAFC0FFFCu, KGENOME_CELL_MOV,   0, 30, -4, 4, 0),
	ST("sd a0,8(sp)",        0xFFA40008u, KGENOME_CELL_MOV,   4, 29, 8, 8, 0),
	ST("sc a0,8(sp)",        0xE3A40008u, KGENOME_CELL_MOV,   4, 29, 8, 4, 1ull << 4),     /* sc writes its success into rt */
	ST("scd a0,8(sp)",       0xF3A40008u, KGENOME_CELL_MOV,   4, 29, 8, 8, 1ull << 4),
	ST("swl a0,8(sp)",       0xABA40008u, KGENOME_CELL_OTHER, 4, 29, 8, 4, 0),
	ST("swr a0,8(sp)",       0xBBA40008u, KGENOME_CELL_OTHER, 4, 29, 8, 4, 0),
	ST("sdl a0,8(sp)",       0xB3A40008u, KGENOME_CELL_OTHER, 4, 29, 8, 8, 0),
	ST("sdr a0,8(sp)",       0xB7A40008u, KGENOME_CELL_OTHER, 4, 29, 8, 8, 0),
	RRI("lui a0,0x1234",     0x3C041234u, KGENOME_CELL_MOV,   4, 0, 0x12340000ull),     /* unchanged: rt, $zero, the shifted half */
	RRI("addiu a0,a0,0x5678",0x24845678u, KGENOME_CELL_ADD,   4, 4, 0x5678ull),
	RRI("daddiu a0,a0,-8",   0x6484FFF8u, KGENOME_CELL_ADD,   4, 4, (unsigned long long)-8ll),
	RRI("daddi a0,a0,8",     0x60840008u, KGENOME_CELL_ADD,   4, 4, 8ull),
	RRR("daddu a0,a0,t9",    0x0099202Du, KGENOME_CELL_ADD,   4, 4, 25),
	RRR("dsubu a0,a0,t9",    0x0099202Fu, KGENOME_CELL_SUB,   4, 4, 25),
	RRI("sll a0,a1,3",       0x000520C0u, KGENOME_CELL_SHL,   4, 5, 3ull),
	RRI("srl a0,a1,3",       0x000520C2u, KGENOME_CELL_SHR,   4, 5, 3ull),
	RRI("sra a0,a1,3",       0x000520C3u, KGENOME_CELL_SAR,   4, 5, 3ull),
	RRI("dsll a0,a0,16",     0x00042438u, KGENOME_CELL_SHL,   4, 4, 16ull),
	RRI("dsrl a0,a0,16",     0x0004243Au, KGENOME_CELL_SHR,   4, 4, 16ull),
	RRI("dsra a0,a0,16",     0x0004243Bu, KGENOME_CELL_SAR,   4, 4, 16ull),
	RRI("dsll32 a0,a0,0",    0x0004203Cu, KGENOME_CELL_SHL,   4, 4, 32ull),
	RRI("dsrl32 a0,a0,1",    0x0004207Eu, KGENOME_CELL_SHR,   4, 4, 33ull),
	RRI("dsra32 a0,a0,1",    0x0004207Fu, KGENOME_CELL_SAR,   4, 4, 33ull),
	RRI("nop (sll 0,0,0)",   0x00000000u, KGENOME_CELL_SHL,   0, 0, 0ull),
};

/* The other architectures: pins of the shape the inventory found complete. */
static const struct row OTHER_ROWS[] = {
	{ "ppc lwz r4,8(r1)",  KGENOME_ARCH_PPC, 1, {0}, 0, 0x80810008u, KGENOME_CELL_MOV, 2, 1ull << 4, { { R_, 4, W_, 0, 0, 0 }, { M_, 1, RD, 8, 4, 0 } } },
	{ "ppc stw r4,8(r1)",  KGENOME_ARCH_PPC, 1, {0}, 0, 0x90810008u, KGENOME_CELL_MOV, 2, 0, { { M_, 1, W_, 8, 4, 0 }, { R_, 4, RD, 0, 0, 0 } } },
	{ "ppc lis r3,0x1234", KGENOME_ARCH_PPC, 1, {0}, 0, 0x3C601234u, KGENOME_CELL_MOV, 2, 1ull << 3, { { R_, 3, W_, 0, 0, 0 }, { I_, 0, 0, 0, 0, 0x12340000ull } } },
	{ "ppc64 ld r3,16(r2)",KGENOME_ARCH_PPC64, 1, {0}, 0, 0xE8620010u, KGENOME_CELL_MOV, 2, 1ull << 3, { { R_, 3, W_, 0, 0, 0 }, { M_, 2, RD, 16, 8, 0 } } },
	{ "ppc64le std r4,8(r1)",KGENOME_ARCH_PPC64, 0, {0}, 0, 0xF8810008u, KGENOME_CELL_MOV, 2, 0, { { M_, 1, W_, 8, 8, 0 }, { R_, 4, RD, 0, 0, 0 } } },
	{ "a32 str r0,[sp,#4]",KGENOME_ARCH_ARM, 0, {0}, 0, 0xE58D0004u, KGENOME_CELL_MOV, 2, 0, { { M_, 13, W_, 4, 4, 0 }, { R_, 0, RD, 0, 0, 0 } } },
	{ "a32be strb r0,[sp,#4]",KGENOME_ARCH_ARM, 1, {0}, 0, 0xE5CD0004u, KGENOME_CELL_MOV, 2, 0, { { M_, 13, W_, 4, 1, 0 }, { R_, 0, RD, 0, 0, 0 } } },
	{ "a32 ldr r0,[r1,#4]",KGENOME_ARCH_ARM, 0, {0}, 0, 0xE5910004u, KGENOME_CELL_MOV, 2, 1, { { R_, 0, W_, 0, 0, 0 }, { M_, 1, RD, 4, 4, 0 } } },
	{ "a64 str w0,[sp,#4]",KGENOME_ARCH_ARM64, 0, {0}, 0, 0xB90007E0u, KGENOME_CELL_MOV, 2, 0, { { M_, 31, W_, 4, 4, 0 }, { R_, 0, RD, 0, 0, 0 } } },
	{ "a64 ldr x0,[x1,#8]",KGENOME_ARCH_ARM64, 0, {0}, 0, 0xF9400420u, KGENOME_CELL_MOV, 2, 1, { { R_, 0, W_, 0, 0, 0 }, { M_, 1, RD, 8, 8, 0 } } },
	{ "a64 movz x0,#0x1234",KGENOME_ARCH_ARM64, 0, {0}, 0, 0xD2824680u, KGENOME_CELL_MOV, 2, 1, { { R_, 0, W_, 0, 0, 0 }, { I_, 0, 0, 0, 0, 0x1234ull } } },
	{ "x86 mov [esp+4],imm",KGENOME_ARCH_X86, 0, {0xC7,0x44,0x24,0x04,0x61,0x62,0x63,0x64}, 8, 0, KGENOME_CELL_MOV, 2, 0,
	  { { M_, 4, W_, 4, 4, 0 }, { I_, 0, 0, 0, 0, 0x64636261ull } } },
	{ "x64 mov [rsp+8],rax",KGENOME_ARCH_X86_64, 0, {0x48,0x89,0x44,0x24,0x08}, 5, 0, KGENOME_CELL_MOV, 2, 0,
	  { { M_, 4, W_, 8, 8, 0 }, { R_, 0, RD, 0, 0, 0 } } },
	{ "thumb str r0,[sp,#4]",0xfeu, 0, {0x01,0x90}, 2, 0, KGENOME_CELL_MOV, 2, 0, { { M_, 13, W_, 4, 4, 0 }, { R_, 0, RD, 0, 0, 0 } } },
};

int main(void)
{
	static const unsigned arches[2] = { KGENOME_ARCH_MIPS, KGENOME_ARCH_MIPS64 };
	size_t i;
	unsigned a;
	int be;

	for (a = 0; a < 2u; a++)
		for (be = 0; be < 2; be++)
			for (i = 0; i < sizeof MIPS / sizeof MIPS[0]; i++)
				check(&MIPS[i], arches[a], be, a ? (be ? "mips64be" : "mips64le") : (be ? "mipsbe" : "mipsle"));
	for (i = 0; i < sizeof OTHER_ROWS / sizeof OTHER_ROWS[0]; i++)
		check(&OTHER_ROWS[i], OTHER_ROWS[i].arch, OTHER_ROWS[i].be, "other");
	printf("decode_ops: %d failure(s)\n", fails);
	return fails != 0;
}
