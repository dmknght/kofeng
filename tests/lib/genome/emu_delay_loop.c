/*
 * emu_delay_loop - a counted delay loop is skipped, and what is left is exactly
 * what running every lap would have left.
 *
 * WHY THIS NEEDS A TEST. The skip (libgenome/phenotype/emu_loop.c) sets a
 * counter to the value it has one lap before the exit and lets the loop finish
 * itself. That is only sound if the shape it recognised is a shape with no other
 * effect, and the counter, the flags and the stop address come out the same. The
 * way to say so is to run the same loop twice: once as it is, once with an
 * instruction in the body that the recogniser does not know and that changes
 * nothing (`lea edx,[rdx]`), so the second is run lap by lap - and compare. A
 * loop is run for several counts, the small ones (inside the probe count, never
 * skipped) and the large (skipped), because the arithmetic is the part that can
 * be off by one at either end.
 *
 * AND WHAT THE SKIP COSTS THE RUN, which is the point of it: the skipped laps are
 * not in `insn` (the instruction budget and the stall test read that) and ARE in
 * the guest's clock, so a program timing its own wait sees the time the laps would
 * have taken. A body that is not register-only is not skipped at all.
 *
 * AND THAT THE SKIP IS SAID (F3, 2026-12-17). The skipped laps are charged to no
 * bound (every bound counts work done), so a run passes a delay longer than its
 * instruction bound; what it did not run is reported, kgenome_emu_skipped_insn.
 * Oracle: the run lap by lap executes the same laps plus one `lea` per lap, so
 * insn + skipped + laps == the lap-by-lap insn, exactly, for every shape and count.
 * RED on base (the report did not exist: the skip was invisible to a caller).
 * Missed because (c): the rows checked that `insn` was small and that the clock
 * moved, never that the caller is told how much was not run.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <phenotype/emu.h>

static int failures;

#define CODE_VA  0x400000ull
#define STACK_VA 0x7ff00000ull

/* The status flags a loop's last compare leaves: CF PF AF ZF SF OF. */
#define FLAGS_MASK 0x8d5ull

enum shape {
	DEC_JNZ, SUB_JNZ, DEC64_JNZ, INC_CMP_JNE, INC_CMP_JB, INC_CMP_JL,
	NOP_LOOP, DEC_CMP_JNE, DEC_JNZ_32
};

static const char *const shape_name[] = {
	"dec ecx; jnz", "sub ecx,1; jnz", "dec rcx; jnz", "inc; cmp; jne",
	"inc; cmp; jb", "inc; cmp; jl", "nop; loop", "dec; cmp 3; jne",
	"dec ecx; jnz (32-bit)"
};

struct out {
	uint64_t rcx, flags, insn, tsc, skipped;
	uint32_t loops;
	int ok;
};

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

/*
 * The program: rdtsc ; set up the counter ; the loop (with `extra` bytes in its
 * body when asked) ; rdtsc ; pushf ; pop rbx ; hlt. rdtsc is read into rsi (the
 * low half) before and rdi after, so the clock the loop cost is rdi - rsi.
 */
static unsigned build(uint8_t *c, enum shape sh, uint32_t n, int extra)
{
	uint8_t body[16];
	unsigned b = 0, k = 0, at = 0;
	int8_t rel;

	c[at++] = 0x0f; c[at++] = 0x31;                         /* rdtsc        */
	c[at++] = 0x89; c[at++] = 0xc6;                         /* mov esi,eax  */
	switch (sh) {
	case DEC_JNZ: case DEC_JNZ_32: case SUB_JNZ: case NOP_LOOP: case DEC_CMP_JNE:
		c[at++] = 0xb9; put32(c + at, n); at += 4;      /* mov ecx,n    */
		break;
	case DEC64_JNZ:
		c[at++] = 0x48; c[at++] = 0xb9;                 /* mov rcx,n    */
		put32(c + at, n); at += 4; put32(c + at, 0); at += 4;
		break;
	default:
		c[at++] = 0x31; c[at++] = 0xc9;                 /* xor ecx,ecx  */
		break;
	}
	switch (sh) {
	case DEC_JNZ: case DEC_CMP_JNE:
		body[b++] = 0xff; body[b++] = 0xc9;             /* dec ecx      */
		break;
	case DEC_JNZ_32:
		body[b++] = 0x49;                               /* dec ecx (i386) */
		break;
	case SUB_JNZ:
		body[b++] = 0x83; body[b++] = 0xe9; body[b++] = 0x01; /* sub ecx,1 */
		break;
	case DEC64_JNZ:
		body[b++] = 0x48; body[b++] = 0xff; body[b++] = 0xc9; /* dec rcx   */
		break;
	case NOP_LOOP:
		body[b++] = 0x90;                               /* nop          */
		break;
	default:
		body[b++] = 0xff; body[b++] = 0xc1;             /* inc ecx      */
		break;
	}
	switch (sh) {
	case INC_CMP_JNE: case INC_CMP_JB: case INC_CMP_JL:
		body[b++] = 0x81; body[b++] = 0xf9; put32(body + b, n); b += 4; /* cmp ecx,n */
		break;
	case DEC_CMP_JNE:
		body[b++] = 0x83; body[b++] = 0xf9; body[b++] = 0x03;   /* cmp ecx,3 */
		break;
	default:
		break;
	}
	if (extra) {
		body[b++] = 0x8d; body[b++] = 0x12;             /* lea edx,[rdx] - nothing */
	}
	if (sh == NOP_LOOP) {
		rel = (int8_t)-(int)(b + 2u);
		body[b++] = 0xe2; body[b++] = (uint8_t)rel;     /* loop         */
	} else {
		uint8_t jcc = sh == INC_CMP_JB ? 0x72 : sh == INC_CMP_JL ? 0x7c : 0x75;

		rel = (int8_t)-(int)(b + 2u);
		body[b++] = jcc; body[b++] = (uint8_t)rel;
	}
	for (k = 0; k < b; k++)
		c[at++] = body[k];
	c[at++] = 0x0f; c[at++] = 0x31;                         /* rdtsc        */
	c[at++] = 0x89; c[at++] = 0xc7;                         /* mov edi,eax  */
	c[at++] = 0x9c;                                         /* pushf        */
	c[at++] = 0x5b;                                         /* pop rbx      */
	c[at++] = 0xf4;                                         /* hlt          */
	return at;
}

static struct out run(enum shape sh, uint32_t n, int extra)
{
	uint8_t code[64];
	struct kgenome_emu_cfg cfg = { 0 };
	struct kgenome_emu *e;
	struct out o;
	unsigned len = build(code, sh, n, extra);

	memset(&o, 0, sizeof o);
	cfg.bits = sh == DEC_JNZ_32 ? 32u : 64u;
	cfg.max_insn = 8u << 20;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return o;
	kgenome_emu_map(e, CODE_VA, code, len, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
	kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_rip(e, CODE_VA);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
	kgenome_emu_set_reg(e, KGENOME_EMU_RDX, 0);
	(void)kgenome_emu_run(e);
	o.rcx = kgenome_emu_get_reg(e, KGENOME_EMU_RCX);
	o.flags = kgenome_emu_get_reg(e, KGENOME_EMU_RBX) & FLAGS_MASK;
	o.insn = kgenome_emu_insn_count(e);
	o.tsc = (uint32_t)(kgenome_emu_get_reg(e, 7) - kgenome_emu_get_reg(e, 6));
	o.skipped = kgenome_emu_skipped_insn(e, &o.loops);
	o.ok = 1;
	kgenome_emu_free(e);
	return o;
}

int main(void)
{
	static const uint32_t counts[] = { 3, 17, 40, 1000, 200000 };
	unsigned s, i;

	for (s = 0; s <= DEC_JNZ_32; s++) {
		for (i = 0; i < sizeof counts / sizeof *counts; i++) {
			uint32_t n = counts[i];
			struct out fast, slow;

			/* The loop that counts DOWN TO 3 needs a count above it. */
			if (s == DEC_CMP_JNE && n <= 3u)
				continue;
			fast = run((enum shape)s, n, 0);
			slow = run((enum shape)s, n, 1);
			{
				/* what was not run is said, to the instruction (header: the oracle) */
				uint64_t laps = s == DEC_CMP_JNE ? n - 3u : n;

				if (!fast.ok || !slow.ok || slow.skipped || slow.loops ||
				    fast.insn + fast.skipped + laps != slow.insn ||
				    fast.loops != (fast.skipped ? 1u : 0u) || (n >= 40u) != (fast.loops == 1u)) {
					printf("  FAIL %s, %u laps: run %llu + skipped %llu in %u loop(s) + %llu laps, lap by lap %llu (skipped %llu)\n",
					       shape_name[s], (unsigned)n, (unsigned long long)fast.insn,
					       (unsigned long long)fast.skipped, fast.loops, (unsigned long long)laps,
					       (unsigned long long)slow.insn, (unsigned long long)slow.skipped);
					failures++;
				}
			}
			if (!fast.ok || !slow.ok ||
			    fast.rcx != slow.rcx || fast.flags != slow.flags) {
				printf("  FAIL %s, %u laps: counter %#llx flags %#llx, run lap by lap %#llx %#llx\n",
				       shape_name[s], (unsigned)n,
				       (unsigned long long)fast.rcx, (unsigned long long)fast.flags,
				       (unsigned long long)slow.rcx, (unsigned long long)slow.flags);
				failures++;
			}
			if (n >= 1000u) {
				/* skipped: a few dozen instructions, not hundreds of thousands */
				if (fast.insn > 200u) {
					printf("  FAIL %s, %u laps: %llu instructions run\n",
					       shape_name[s], (unsigned)n,
					       (unsigned long long)fast.insn);
					failures++;
				}
				/* and the clock saw the laps it did not run */
				if (fast.tsc + 8u < slow.tsc / 2u) {
					printf("  FAIL %s, %u laps: the guest's clock moved %llu, lap by lap %llu\n",
					       shape_name[s], (unsigned)n,
					       (unsigned long long)fast.tsc,
					       (unsigned long long)slow.tsc);
					failures++;
				}
			}
		}
	}

	/* A BOUND SMALLER THAN THE WAIT: the run passes it (the bound counts work, and the skip did none), stops on its own
	 * hlt with the counter at 0, and says the laps it did not run - (200000 - 17) laps of 2 instructions. */
	{
		uint8_t code[64];
		struct kgenome_emu_cfg cfg = { 0 };
		struct kgenome_emu *e;
		unsigned len = build(code, DEC_JNZ, 200000u, 0);
		enum kgenome_emu_stop st;
		uint32_t loops = 0;
		uint64_t sk;

		cfg.bits = 64;
		cfg.max_insn = 100;
		e = kgenome_emu_new(&cfg);
		kgenome_emu_map(e, CODE_VA, code, len, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
		kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
		kgenome_emu_set_rip(e, CODE_VA);
		kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
		st = kgenome_emu_run(e);
		sk = kgenome_emu_skipped_insn(e, &loops);
		if (st == KGENOME_EMU_STOP_BUDGET || kgenome_emu_get_reg(e, KGENOME_EMU_RCX) != 0 ||
		    kgenome_emu_insn_count(e) > 100u || sk != (200000u - 17u) * 2u || loops != 1u ||
		    kgenome_emu_skipped_insn(NULL, &loops) != 0 || loops != 0) {
			printf("  FAIL bound 100 over a 200000-lap wait: stop %s rcx %#llx insn %llu skipped %llu in %u loop(s)\n",
			       kgenome_emu_stop_name(st), (unsigned long long)kgenome_emu_get_reg(e, KGENOME_EMU_RCX),
			       (unsigned long long)kgenome_emu_insn_count(e), (unsigned long long)sk, loops);
			failures++;
		}
		kgenome_emu_free(e);
	}

	/* A body that touches memory is not a delay: every lap is run. */
	{
		static const uint8_t mem[] = {
			0xb9, 0xe8, 0x03, 0x00, 0x00,           /* mov ecx,1000        */
			0x89, 0x4c, 0x24, 0xf0,                 /* mov [rsp-16],ecx    */
			0xff, 0xc9,                             /* dec ecx             */
			0x75, 0xf9,                             /* jnz -7              */
			0xf4
		};
		struct kgenome_emu_cfg cfg = { 0 };
		struct kgenome_emu *e;
		uint64_t insn;

		cfg.bits = 64;
		cfg.max_insn = 1u << 20;
		e = kgenome_emu_new(&cfg);
		kgenome_emu_map(e, CODE_VA, mem, sizeof mem, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
		kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
		kgenome_emu_set_rip(e, CODE_VA);
		kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
		(void)kgenome_emu_run(e);
		insn = kgenome_emu_insn_count(e);
		if (insn < 3000u || kgenome_emu_skipped_insn(e, NULL) != 0) {
			printf("  FAIL a loop that stores was skipped: %llu instructions, %llu said skipped\n",
			       (unsigned long long)insn, (unsigned long long)kgenome_emu_skipped_insn(e, NULL));
			failures++;
		}
		kgenome_emu_free(e);
	}

	printf("emu delay loop: counted shapes skipped, state equal to the run lap by lap - %s\n",
	       failures ? "FAILED" : "ok");
	return failures != 0;
}
