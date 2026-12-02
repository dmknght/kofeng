/*
 * emu_adv_insn.c - SECTION A OF THE OWNER'S EMULATOR LIST (2026-12-01, "A. Ngữ nghĩa lệnh (đúng từng lệnh)"). Each row builds its bytes here and runs
 * them in the interpreter (kgenome_emu_*); A1 and A2 also run them on the host CPU and compare.
 *
 * ROWS
 *   EMU-A1   differential with the real CPU, one instruction at a time, random registers and flags: every case of the table (ALU, shifts, rotates,
 *            mul/div, bit ops, cmov/setcc, string, conversions, SSE) leaves registers, the defined flags and memory equal, bit for bit. x86-64 host ONLY
 *            (a case is SKIPPED on another host). The native side runs in a FORKED CHILD (a sandbox: a crash or a hang of the native frame is a
 *            result, never the end of the test) on an RWX page of that child (tests/lib/genome/cov_native.h's frame, reused, not copied).
 *   EMU-A2   shift and rotate boundaries: shl/shr/sar/rol/ror/rcl/rcr, count 0 1 31 32 63 64 255, 8/16/32/64 bits: equal to the CPU (OF compared only at
 *            a masked count of 1), and count 0 changes neither the operand nor any flag (checked on the interpreter alone)
 *   EMU-A3   div/idiv by 0, idiv INT_MIN / -1, a quotient that overflows: a #DE (FAULT, detail "div"), registers untouched, the host survives; with a
 *            SIGFPE handler installed (rt_sigaction) the handler runs (section F)
 *   EMU-A4   rep movsb/stosd/cmpsb/scasb: ECX=0 does nothing; DF=1 walks down; a fault in the middle (the source runs into an unmapped page) leaves
 *            ECX/ESI/EDI at the fault point
 *   EMU-A5   mov ah,0x12 without REX is AH; with REX (40 B4) it is SPL; i386 the same encoding is AH
 *   EMU-A6   x86-64: a 32-bit write clears the upper half (mov eax,1 with rax=-1 -> 1); a 16-bit and an 8-bit write keep it
 *   EMU-A7   address-size prefix 67 with a segment override: i386 fs:[0x30] through disp16 (moffs16 and modrm), x86-64 gs:[0x60] with 67: the fake PEB
 *   EMU-A8   pxor, pshufb equal to the CPU; aesenc equal to the CPU or an UNSUPPORTED stop naming it (never skipped silently); fnstenv writes FIP = the
 *            address of the last x87 instruction (the GetPC trick); cpuid and rdtsc run
 *   EMU-A9   ARM / MIPS / PPC delay slot, IT block, bx to an odd address: NOT BUILDABLE - the interpreter runs x86 only (kgenome_emu_cfg.bits is 32 or 64)
 * Why the old tests missed these: diff_int.c / cov_emu_int.c compare fixed families on fixed inputs; no row took the count grid of A2 to its edges with
 * the count-0 rule checked on the interpreter alone, no row faulted a rep in the middle, and no row checked fnstenv's FIP or addr16 with a segment.
 */
#include "emu_adv_kit.h"
#include "../cov_native.h"
#include <sys/wait.h>
#include <unistd.h>

/* ---- A1 / A2: the native side in a forked child ---- */
struct dres {
	unsigned cases, diffs, unsup, skipped, crashed;
	char note[8][300];
	unsigned nnote;
};

struct dcase { const char *name; uint8_t b[16]; uint8_t n; uint64_t fl; uint8_t kind; };       /* kind: 0 plain, 1 string (rsi/rdi into the buffer, rcx small), 2 xmm */

#define K_PLAIN 0
#define K_STR   1
#define K_XMM   2

#define LOGIC (FL_ARITH & ~FL_AF)
#define SHIFTF (FL_CF | FL_ZF | FL_SF | FL_PF)
static const struct dcase A1T[] = {
	{ "add eax,ecx", { 0x01, 0xc8 }, 2, FL_ARITH, 0 }, { "add rax,rcx", { 0x48, 0x01, 0xc8 }, 3, FL_ARITH, 0 },
	{ "add al,cl", { 0x00, 0xc8 }, 2, FL_ARITH, 0 }, { "add ax,cx", { 0x66, 0x01, 0xc8 }, 3, FL_ARITH, 0 },
	{ "adc eax,ecx", { 0x11, 0xc8 }, 2, FL_ARITH, 0 }, { "sbb eax,ecx", { 0x19, 0xc8 }, 2, FL_ARITH, 0 },
	{ "sub rax,rcx", { 0x48, 0x29, 0xc8 }, 3, FL_ARITH, 0 }, { "cmp al,cl", { 0x38, 0xc8 }, 2, FL_ARITH, 0 },
	{ "add eax,imm8", { 0x83, 0xc0, 0x7f }, 3, FL_ARITH, 0 }, { "sub eax,imm32", { 0x2d, 0x00, 0x00, 0x00, 0x80 }, 5, FL_ARITH, 0 },
	{ "and eax,ecx", { 0x21, 0xc8 }, 2, LOGIC, 0 }, { "or rax,rcx", { 0x48, 0x09, 0xc8 }, 3, LOGIC, 0 },
	{ "xor al,cl", { 0x30, 0xc8 }, 2, LOGIC, 0 }, { "test eax,ecx", { 0x85, 0xc8 }, 2, LOGIC, 0 },
	{ "neg eax", { 0xf7, 0xd8 }, 2, FL_ARITH, 0 }, { "not rax", { 0x48, 0xf7, 0xd0 }, 3, FL_ARITH, 0 },
	{ "inc eax", { 0xff, 0xc0 }, 2, FL_ARITH, 0 }, { "dec cx", { 0x66, 0xff, 0xc9 }, 3, FL_ARITH, 0 },
	{ "shl eax,cl", { 0xd3, 0xe0 }, 2, 0, 0 }, { "shr rax,cl", { 0x48, 0xd3, 0xe8 }, 3, 0, 0 },
	{ "sar al,cl", { 0xd2, 0xf8 }, 2, 0, 0 }, { "rol eax,cl", { 0xd3, 0xc0 }, 2, 0, 0 },
	{ "ror ax,cl", { 0x66, 0xd3, 0xc8 }, 3, 0, 0 }, { "rcl eax,1", { 0xd1, 0xd0 }, 2, FL_CF | FL_OF, 0 },
	{ "rcr al,1", { 0xd0, 0xd8 }, 2, FL_CF | FL_OF, 0 }, { "shl eax,1", { 0xd1, 0xe0 }, 2, SHIFTF | FL_OF, 0 },
	{ "shr eax,5", { 0xc1, 0xe8, 0x05 }, 3, SHIFTF, 0 }, { "sar rax,63", { 0x48, 0xc1, 0xf8, 0x3f }, 4, SHIFTF, 0 },
	{ "shld eax,edx,cl", { 0x0f, 0xa5, 0xd0 }, 3, 0, 0 }, { "shrd eax,edx,4", { 0x0f, 0xac, 0xd0, 0x04 }, 4, SHIFTF, 0 },
	{ "mul ecx", { 0xf7, 0xe1 }, 2, FL_CF | FL_OF, 0 }, { "imul rcx", { 0x48, 0xf7, 0xe9 }, 3, FL_CF | FL_OF, 0 },
	{ "imul eax,ecx", { 0x0f, 0xaf, 0xc1 }, 3, FL_CF | FL_OF, 0 }, { "imul eax,ecx,-3", { 0x6b, 0xc1, 0xfd }, 3, FL_CF | FL_OF, 0 },
	{ "div ecx", { 0xf7, 0xf1 }, 2, 0, 0 }, { "idiv cl", { 0xf6, 0xf9 }, 2, 0, 0 },
	{ "bt eax,ecx", { 0x0f, 0xa3, 0xc8 }, 3, FL_CF, 0 }, { "bts rax,rcx", { 0x48, 0x0f, 0xab, 0xc8 }, 4, FL_CF, 0 },
	{ "btr eax,7", { 0x0f, 0xba, 0xf0, 0x07 }, 4, FL_CF, 0 }, { "btc eax,ecx", { 0x0f, 0xbb, 0xc8 }, 3, FL_CF, 0 },
	{ "bsf eax,ecx", { 0x0f, 0xbc, 0xc1 }, 3, FL_ZF, 0 }, { "bsr rax,rcx", { 0x48, 0x0f, 0xbd, 0xc1 }, 4, FL_ZF, 0 },
	{ "popcnt eax,ecx", { 0xf3, 0x0f, 0xb8, 0xc1 }, 4, FL_ARITH, 0 }, { "bswap eax", { 0x0f, 0xc8 }, 2, FL_ARITH, 0 },
	{ "bswap rax", { 0x48, 0x0f, 0xc8 }, 3, FL_ARITH, 0 }, { "xchg eax,ecx", { 0x91 }, 1, FL_ARITH, 0 },
	{ "xadd eax,ecx", { 0x0f, 0xc1, 0xc8 }, 3, FL_ARITH, 0 }, { "cmpxchg ecx,edx", { 0x0f, 0xb1, 0xd1 }, 3, FL_ARITH, 0 },
	{ "movzx eax,cl", { 0x0f, 0xb6, 0xc1 }, 3, FL_ARITH, 0 }, { "movsx rax,cx", { 0x48, 0x0f, 0xbf, 0xc1 }, 4, FL_ARITH, 0 },
	{ "movsxd rax,ecx", { 0x48, 0x63, 0xc1 }, 3, FL_ARITH, 0 }, { "lea eax,[rcx+rdx*4+8]", { 0x8d, 0x44, 0x91, 0x08 }, 4, FL_ARITH, 0 },
	{ "cmovz eax,ecx", { 0x0f, 0x44, 0xc1 }, 3, FL_ARITH, 0 }, { "cmovl rax,rcx", { 0x48, 0x0f, 0x4c, 0xc1 }, 4, FL_ARITH, 0 },
	{ "setb al", { 0x0f, 0x92, 0xc0 }, 3, FL_ARITH, 0 }, { "setg cl", { 0x0f, 0x9f, 0xc1 }, 3, FL_ARITH, 0 },
	{ "cdq", { 0x99 }, 1, FL_ARITH, 0 }, { "cqo", { 0x48, 0x99 }, 2, FL_ARITH, 0 }, { "cwde", { 0x98 }, 1, FL_ARITH, 0 },
	{ "lahf", { 0x9f }, 1, FL_ARITH, 0 }, { "sahf", { 0x9e }, 1, FL_ARITH, 0 },
	{ "stc", { 0xf9 }, 1, FL_ARITH, 0 }, { "cmc", { 0xf5 }, 1, FL_ARITH, 0 },
	{ "rep movsb", { 0xf3, 0xa4 }, 2, FL_ARITH, K_STR }, { "rep stosd", { 0xf3, 0xab }, 2, FL_ARITH, K_STR },
	{ "repe cmpsb", { 0xf3, 0xa6 }, 2, FL_ARITH, K_STR }, { "repne scasb", { 0xf2, 0xae }, 2, FL_ARITH, K_STR },
	{ "lodsd", { 0xad }, 1, FL_ARITH, K_STR }, { "movsq", { 0x48, 0xa5 }, 2, FL_ARITH, K_STR },
	{ "pxor xmm0,xmm1", { 0x66, 0x0f, 0xef, 0xc1 }, 4, FL_ARITH, K_XMM }, { "pshufb xmm0,xmm1", { 0x66, 0x0f, 0x38, 0x00, 0xc1 }, 5, FL_ARITH, K_XMM },
	{ "paddd xmm0,xmm1", { 0x66, 0x0f, 0xfe, 0xc1 }, 4, FL_ARITH, K_XMM }, { "pcmpeqb xmm0,xmm1", { 0x66, 0x0f, 0x74, 0xc1 }, 4, FL_ARITH, K_XMM },
	{ "movd eax,xmm0", { 0x66, 0x0f, 0x7e, 0xc0 }, 4, FL_ARITH, K_XMM }, { "pmovmskb eax,xmm0", { 0x66, 0x0f, 0xd7, 0xc0 }, 4, FL_ARITH, K_XMM },
};

/* input for a case: random registers and flags, and for a string case a small count and pointers into the buffer */
static void d_input(struct cn_io *x, const struct dcase *c)
{
	cn_input(x, c->kind == K_STR ? (int)(cn_rng() & 1u) : 0);
	cn_fill_buf(x, c->kind == K_STR ? 4u : 0u);
	if (c->kind == K_STR) {
		cn_put(x, CN_O_RCX, cn_rng() % 64u);
		cn_put(x, CN_O_RSI, CN_O_BUF + 512u + cn_rng() % 256u);
		cn_put(x, CN_O_RDI, CN_O_BUF + 1536u + cn_rng() % 256u);
	}
	if (c->kind == K_XMM) {
		unsigned i;

		for (i = 0; i < 32; i++)
			x->raw[CN_O_XMM + i] = (uint8_t)cn_rng();
	}
}

/* run fn(res) in a child with a time bound; the result comes back through a pipe */
static int sandboxed(void (*fn)(struct dres *), struct dres *out, unsigned secs)
{
	int pfd[2], st = 0;
	pid_t pid;
	ssize_t got = 0;

	memset(out, 0, sizeof *out);
	if (pipe(pfd))
		return 0;
	pid = fork();
	if (pid < 0)
		return 0;
	if (!pid) {
		struct dres r;
		const uint8_t *p = (const uint8_t *)&r;
		size_t left = sizeof r;

		close(pfd[0]);
		alarm(secs);
		memset(&r, 0, sizeof r);
		fn(&r);
		while (left) {
			const ssize_t w = write(pfd[1], p, left);

			if (w <= 0)
				_exit(3);
			p += w;
			left -= (size_t)w;
		}
		_exit(0);
	}
	close(pfd[1]);
	{
		uint8_t *p = (uint8_t *)out;

		while ((size_t)got < sizeof *out) {
			const ssize_t r = read(pfd[0], p + got, sizeof *out - (size_t)got);

			if (r <= 0)
				break;
			got += r;
		}
	}
	close(pfd[0]);
	waitpid(pid, &st, 0);
	if ((size_t)got != sizeof *out || !WIFEXITED(st) || WEXITSTATUS(st)) {
		out->crashed = 1;
		return 0;
	}
	return 1;
}

static void dnote(struct dres *r, const struct cn_stat *s)
{
	unsigned i;

	for (i = 0; i < s->nfirst && r->nnote < 8; i++)
		snprintf(r->note[r->nnote++], sizeof r->note[0], "%s", s->first[i]);
}

#define A1_ROUNDS 200u
static void a1_child(struct dres *r)
{
	unsigned k, i;
	struct cn_stat s;

	memset(&s, 0, sizeof s);
	cn_rng_state = 0xa1a1a1a1u;
	for (k = 0; k < sizeof A1T / sizeof *A1T; k++)
		for (i = 0; i < A1_ROUNDS; i++) {
			struct cn_io in;
			uint64_t fl = A1T[k].fl;
			int rc;

			d_input(&in, &A1T[k]);
			/* a shift or rotate by cl: what is defined depends on the masked count (A2 takes the grid; here: SZPC of a shift for a count
			 * above 1 and inside the width, CF of a rotate, nothing at 0, OF too at 1) */
			if (!fl && A1T[k].b[A1T[k].n - 1u] >= 0xc0 && (A1T[k].b[0] == 0xd3 || A1T[k].b[0] == 0xd2 || A1T[k].b[A1T[k].n - 2u] == 0xd3 ||
									 A1T[k].b[1] == 0xa5)) {
				const unsigned c = (unsigned)(cn_get(&in, CN_O_RCX) & 0x3fu), w = A1T[k].b[0] == 0x48 ? 64u : 32u;
				const unsigned cm = w == 64u ? c : (c & 0x1fu);
				const unsigned op = (A1T[k].b[A1T[k].n - 1u] >> 3) & 7u;

				if (!cm)
					fl = FL_ARITH;
				else if (op <= 3u)
					fl = cm == 1u ? FL_CF | FL_OF : FL_CF;
				else
					fl = cm == 1u ? SHIFTF | FL_OF : SHIFTF;
				if (A1T[k].b[0] == 0xd2 || A1T[k].b[0] == 0x66)
					fl = cm ? 0u : FL_ARITH;        /* 8/16-bit: a count past the width leaves CF undefined: results only */
			}
			rc = cn_case(&s, A1T[k].name, A1T[k].b, A1T[k].n, &in, fl, 64, A1T[k].kind == K_XMM ? 0xffffffffu : 0u, A1T[k].kind == K_STR);
			if (rc == -2) {
				r->skipped++;
				return;
			}
		}
	r->cases = s.cases;
	r->diffs = s.diffs;
	r->unsup = s.unsupported;
	dnote(r, &s);
}

static void a1(void)
{
	struct dres r;
	unsigned i;

	ROW_BEGIN("EMU-A1", "differential with the host CPU: every case equal bit for bit (x86-64 host only, native side in a forked child)");
	if (!CN_HOST) {
		printf("  (EMU-A1 skipped: the host is not x86-64 Linux)\n");
		ROW_END();
		return;
	}
	CKR(sandboxed(a1_child, &r, 300), "the sandboxed differential child crashed or hung (crashed %u)", r.crashed);
	printf("  info EMU-A1: %u cases over %u encodings, %u differ, %u unsupported\n", r.cases, (unsigned)(sizeof A1T / sizeof *A1T), r.diffs, r.unsup);
	CKR(r.cases > 0 && !r.skipped, "no case ran (skipped %u)", r.skipped);
	CKR(r.diffs == 0u, "%u cases differ from the CPU", r.diffs);
	CKR(r.unsup == 0u, "%u cases stopped before the end (unsupported / fault)", r.unsup);
	for (i = 0; i < r.nnote; i++)
		printf("    %s\n", r.note[i]);
	ROW_END();
}

/* ---- A2 ---- */
static const unsigned A2_COUNT[] = { 0, 1, 31, 32, 63, 64, 255 };
static unsigned g_a2_zero_bad;
static char g_a2_zero_note[200];

static void a2_child(struct dres *r)
{
	static const unsigned width[] = { 8, 16, 32, 64 };
	unsigned op, wi, ci, k;
	struct cn_stat s;

	memset(&s, 0, sizeof s);
	cn_rng_state = 0xa2a2a2a2u;
	for (op = 0; op < 8; op++) {
		if (op == 6)
			continue;               /* /6 is no shift */
		for (wi = 0; wi < 4; wi++)
			for (ci = 0; ci < sizeof A2_COUNT / sizeof *A2_COUNT; ci++)
				for (k = 0; k < 8; k++) {
					uint8_t b[4];
					unsigned n = 0, cm;
					const unsigned w = width[wi], c = A2_COUNT[ci];
					uint64_t fl;
					struct cn_io in;
					char name[48];
					int rc;

					if (w == 16)
						b[n++] = 0x66;
					if (w == 64)
						b[n++] = 0x48;
					b[n++] = w == 8 ? 0xd2 : 0xd3;
					b[n++] = (uint8_t)(0xc0 | (op << 3));
					cm = (w == 64 ? c & 63u : c & 31u);
					if (!cm)
						fl = FL_ARITH;
					else if (op <= 3u)
						fl = (cm == 1u ? FL_OF : 0u) | ((op >= 2u && w < 32u) || cm < w ? FL_CF : 0u);
					else
						fl = (cm == 1u ? FL_OF : 0u) | (cm < w ? SHIFTF : (FL_ZF | FL_SF | FL_PF));
					if (op >= 4u && cm >= w)
						fl &= ~(uint64_t)FL_CF;
					cn_input(&in, 0);
					cn_put(&in, CN_O_RCX, (cn_rng() & ~0xffull) | c);
					snprintf(name, sizeof name, "%s%u by %u", (const char *[]){ "rol", "ror", "rcl", "rcr", "shl", "shr", "?", "sar" }[op], w, c);
					rc = cn_case(&s, name, b, n, &in, fl, 64, 0u, 0);
					if (rc == -2) {
						r->skipped++;
						return;
					}
					/* count 0: the interpreter changes neither the operand nor a flag (its own output, no host needed) */
					if (!cm && rc != -1) {
						const uint64_t m = w == 64 ? ~0ull : ((1ull << w) - 1ull);

						if (((cn_get(&cn_lb, 48) ^ cn_get(&in, 0)) & m) || ((cn_get(&cn_lb, 88) ^ cn_get(&in, CN_O_FL)) & FL_ARITH)) {
							g_a2_zero_bad++;
							snprintf(g_a2_zero_note, sizeof g_a2_zero_note, "%s: rax %#llx -> %#llx flags %#llx -> %#llx", name,
								 (unsigned long long)cn_get(&in, 0), (unsigned long long)cn_get(&cn_lb, 48),
								 (unsigned long long)cn_get(&in, CN_O_FL), (unsigned long long)cn_get(&cn_lb, 88));
						}
					}
				}
	}
	r->cases = s.cases;
	r->diffs = s.diffs + g_a2_zero_bad;
	r->unsup = s.unsupported;
	dnote(r, &s);
	if (g_a2_zero_bad && r->nnote < 8)
		snprintf(r->note[r->nnote++], sizeof r->note[0], "count 0 changed state (%u cases), first: %s", g_a2_zero_bad, g_a2_zero_note);
}

static void a2(void)
{
	struct dres r;
	unsigned i;

	ROW_BEGIN("EMU-A2", "shift/rotate count grid: equal to the CPU, count 0 changes nothing, the count masked per width");
	if (!CN_HOST) {
		printf("  (EMU-A2 skipped: the host is not x86-64 Linux)\n");
		ROW_END();
		return;
	}
	CKR(sandboxed(a2_child, &r, 300), "the sandboxed child crashed or hung");
	printf("  info EMU-A2: %u cases, %u differ, %u unsupported\n", r.cases, r.diffs, r.unsup);
	CKR(r.cases > 0 && !r.skipped && r.diffs == 0u && r.unsup == 0u, "%u differ, %u unsupported", r.diffs, r.unsup);
	for (i = 0; i < r.nnote; i++)
		printf("    %s\n", r.note[i]);
	ROW_END();
}

/* ---- A3 ---- */
static void a3(int c64)
{
	static const struct { const char *name; uint32_t eax, edx, ecx; } dv[] = {
		{ "div ecx by 0", 5, 0, 0 }, { "idiv INT_MIN / -1", 0x80000000u, 0xffffffffu, 0xffffffffu }, { "div quotient overflow", 0, 1, 1 },
	};
	unsigned k;

	ROW_BEGIN("EMU-A3", "#DE: div by 0, INT_MIN/-1, quotient overflow: FAULT 'div', registers untouched; a SIGFPE handler runs");
	for (k = 0; k < 3; k++) {
		int h;

		for (h = 0; h < 2; h++) {
			struct as a;
			struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
			enum kgenome_emu_stop st;
			enum { H = 1, RESTORER };

			as_init(&a, 0x400, R_CODE);
			if (h) {
				/* rt_sigaction(SIGFPE, {H, SA_SIGINFO|SA_RESTORER, restorer}, 0, 8) */
				const uint32_t sa = (uint32_t)R_DATA + 0x100u;

				E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa); as_fix(&a, FX_ABS32, H, 0);
				E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa + (c64 ? 8u : 4u)); as_u32(&a, 0x04000004u);
				E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa + (c64 ? 16u : 8u)); as_fix(&a, FX_ABS32, RESTORER, 0);
				if (c64) {
					MOV_R32(&a, 0, 13); MOV_R32(&a, 7, 8); MOV_R32(&a, 6, sa); E(&a, 2, 0x31, 0xd2); E(&a, 6, 0x41, 0xba, 8, 0, 0, 0);
				} else {
					MOV_R32(&a, 0, 174); MOV_R32(&a, 3, 8); MOV_R32(&a, 1, sa); E(&a, 2, 0x31, 0xd2); MOV_R32(&a, 6, 8);
				}
				SYSCALL(&a, c64);
			}
			MOV_R32(&a, 0, dv[k].eax);
			MOV_R32(&a, 2, dv[k].edx);
			MOV_R32(&a, 1, dv[k].ecx);
			E(&a, 2, 0xf7, k == 1 ? 0xf9 : 0xf1);             /* div ecx / idiv ecx */
			MOV_R32(&a, 3, 0x0bad);
			ST_REG(&a, 0, 3, (uint32_t)R_DATA);
			EXIT(&a, c64);
			L(&a, H);                                       /* the handler: a marker, then exit */
			MOV_R32(&a, 3, 0x600d);
			ST_REG(&a, 0, 3, (uint32_t)R_DATA + 8u);
			EXIT(&a, c64);
			L(&a, RESTORER);
			if (c64)
				E(&a, 7, 0xb8, 15, 0, 0, 0, 0x0f, 0x05);
			else
				E(&a, 7, 0xb8, 173, 0, 0, 0, 0xcd, 0x80);
			CKR(as_done(&a), "assemble");
			st = raw_go(e, &a);
			if (!h) {
				const char *d = kgenome_emu_stop_detail(e);

				CKR(st == KGENOME_EMU_STOP_FAULT && d && !strncmp(d, "div", 3), "%s %s: stop %s detail '%s' (want FAULT 'div')", mname(c64), dv[k].name,
				    kgenome_emu_stop_name(st), d ? d : "");
				CKR((uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RAX) == dv[k].eax && (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RDX) == dv[k].edx,
				    "%s %s: eax %#x edx %#x after the fault (want %#x %#x)", mname(c64), dv[k].name,
				    (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RAX), (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RDX), dv[k].eax, dv[k].edx);
				CKR(rd32(e, R_DATA) != 0x0bad, "%s %s: the instruction after the faulting divide ran", mname(c64), dv[k].name);
			} else {
				CKR(rd32(e, R_DATA + 8u) == 0x600d, "%s %s: the SIGFPE handler did not run (stop %s '%s', marker %#x)", mname(c64), dv[k].name,
				    kgenome_emu_stop_name(st), kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "", rd32(e, R_DATA + 8u));
			}
			kgenome_emu_free(e);
			as_free(&a);
		}
	}
	ROW_END();
}

/* ---- A4 ---- */
static void a4(int c64)
{
	const uint32_t src = (uint32_t)R_DATA + 0x100u, dst = (uint32_t)R_DATA + 0x200u;
	struct as a;
	struct kgenome_emu *e;
	uint8_t buf[8];
	enum kgenome_emu_stop st;

	ROW_BEGIN("EMU-A4", "rep strings: ECX=0 does nothing, DF=1 walks down, a fault keeps ECX/ESI/EDI at the fault point");
	/* (1) ECX = 0 */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_write(e, src, "AAAA", 4);
	kgenome_emu_write(e, dst, "BBBB", 4);
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 6, src); MOV_R32(&a, 7, dst); E(&a, 2, 0x31, 0xc9);
	E(&a, 2, 0xf3, 0xa4);                                   /* rep movsb */
	ST_REG(&a, c64, 6, (uint32_t)R_DATA); ST_REG(&a, c64, 7, (uint32_t)R_DATA + 8u);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	kgenome_emu_read(e, dst, buf, 4);
	CKR(st == KGENOME_EMU_STOP_EXIT && !memcmp(buf, "BBBB", 4) && rd32(e, R_DATA) == src && rd32(e, R_DATA + 8u) == dst,
	    "%s ECX=0: stop %s dst '%.4s' esi %#x edi %#x", mname(c64), kgenome_emu_stop_name(st), buf, rd32(e, R_DATA), rd32(e, R_DATA + 8u));
	kgenome_emu_free(e);
	as_free(&a);
	/* (2) DF = 1: std; rep movsb 4 from src+3 to dst+3; std; rep stosd 2 at dst+0x40 */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_write(e, src, "1234", 4);
	as_init(&a, 0x200, R_CODE);
	E(&a, 1, 0xfd);
	MOV_R32(&a, 6, src + 3u); MOV_R32(&a, 7, dst + 3u); MOV_R32(&a, 1, 4);
	E(&a, 2, 0xf3, 0xa4);
	ST_REG(&a, c64, 6, (uint32_t)R_DATA); ST_REG(&a, c64, 7, (uint32_t)R_DATA + 8u);
	MOV_R32(&a, 7, dst + 0x44u); MOV_R32(&a, 1, 2); MOV_R32(&a, 0, 0x11223344u);
	E(&a, 2, 0xf3, 0xab);                                   /* rep stosd */
	ST_REG(&a, c64, 7, (uint32_t)R_DATA + 16u);
	E(&a, 1, 0xfc);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	kgenome_emu_read(e, dst, buf, 4);
	CKR(!memcmp(buf, "1234", 4) && rd32(e, R_DATA) == src - 1u && rd32(e, R_DATA + 8u) == dst - 1u, "%s DF=1 movsb: dst '%.4s' esi %#x edi %#x", mname(c64),
	    buf, rd32(e, R_DATA), rd32(e, R_DATA + 8u));
	CKR(rd32(e, dst + 0x44u) == 0x11223344u && rd32(e, dst + 0x40u) == 0x11223344u && rd32(e, R_DATA + 16u) == dst + 0x3cu,
	    "%s DF=1 stosd: [+44] %#x [+40] %#x edi %#x", mname(c64), rd32(e, dst + 0x44u), rd32(e, dst + 0x40u), rd32(e, R_DATA + 16u));
	kgenome_emu_free(e);
	as_free(&a);
	/* (3) repe cmpsb / repne scasb, DF = 0 */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_write(e, src, "abcXef", 6);
	kgenome_emu_write(e, dst, "abcYef", 6);
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 6, src); MOV_R32(&a, 7, dst); MOV_R32(&a, 1, 6);
	E(&a, 2, 0xf3, 0xa6);                                   /* repe cmpsb: stops after the 4th */
	ST_REG(&a, c64, 1, (uint32_t)R_DATA);
	MOV_R32(&a, 7, src); MOV_R32(&a, 1, 6); MOV_R32(&a, 0, 'e');
	E(&a, 2, 0xf2, 0xae);                                   /* repne scasb: finds 'e' at 4 */
	ST_REG(&a, c64, 1, (uint32_t)R_DATA + 8u);
	ST_REG(&a, c64, 7, (uint32_t)R_DATA + 16u);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(rd32(e, R_DATA) == 2u && rd32(e, R_DATA + 8u) == 1u && rd32(e, R_DATA + 16u) == src + 5u, "%s cmpsb ecx %u (want 2), scasb ecx %u (want 1) edi %#x",
	    mname(c64), rd32(e, R_DATA), rd32(e, R_DATA + 8u), rd32(e, R_DATA + 16u));
	kgenome_emu_free(e);
	as_free(&a);
	/* (4) a fault in the middle: the source runs into the unmapped page after R_DATA + 0x10000 */
	e = raw_new(c64 ? 64u : 32u, 100000);
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 6, (uint32_t)R_DATA + 0xfff0u); MOV_R32(&a, 7, dst); MOV_R32(&a, 1, 0x40);
	E(&a, 2, 0xf3, 0xa4);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(st == KGENOME_EMU_STOP_FAULT && (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RCX) == 0x30u &&
	    (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RSI) == (uint32_t)R_DATA + 0x10000u && (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RDI) == dst + 0x10u,
	    "%s fault mid-rep: stop %s ecx %#x esi %#x edi %#x (want FAULT 0x30 %#x %#x)", mname(c64), kgenome_emu_stop_name(st),
	    (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RCX), (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RSI),
	    (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RDI), (uint32_t)R_DATA + 0x10000u, dst + 0x10u);
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- A5 / A6 ---- */
static void a5a6(void)
{
	struct as a;
	struct kgenome_emu *e;
	enum kgenome_emu_stop st;

	ROW_BEGIN("EMU-A5", "mov ah without REX is AH, with REX it is SPL; i386 AH");
	e = raw_new(64, 100000);
	as_init(&a, 0x200, R_CODE);
	E(&a, 3, 0x48, 0x89, 0xe3);                             /* mov rbx, rsp */
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0xb4, 0x12);                                   /* mov ah, 0x12 */
	ST_EAX(&a, 1, (uint32_t)R_DATA);
	E(&a, 3, 0x40, 0xb4, 0x34);                             /* mov spl, 0x34 */
	ST_REG(&a, 1, 4, (uint32_t)R_DATA + 8u);
	E(&a, 3, 0x48, 0x89, 0xdc);                             /* mov rsp, rbx */
	EXIT(&a, 1);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(rd64(e, R_DATA) == 0x1200u, "x86-64 mov ah: rax %#llx (want 0x1200)", (unsigned long long)rd64(e, R_DATA));
	CKR((rd64(e, R_DATA + 8u) & 0xffu) == 0x34u && (rd64(e, R_DATA + 8u) & ~0xffull) == (R_TOP & ~0xffull), "x86-64 REX mov spl: rsp %#llx (want low byte 0x34)",
	    (unsigned long long)rd64(e, R_DATA + 8u));
	(void)st;
	kgenome_emu_free(e);
	as_free(&a);
	e = raw_new(32, 100000);
	as_init(&a, 0x200, R_CODE);
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0xb4, 0x12);
	ST_EAX(&a, 0, (uint32_t)R_DATA);
	EXIT(&a, 0);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	CKR(rd32(e, R_DATA) == 0x1200u, "i386 mov ah: eax %#x (want 0x1200)", rd32(e, R_DATA));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();

	ROW_BEGIN("EMU-A6", "x86-64: a 32-bit write clears the upper half, 16- and 8-bit writes keep it");
	e = raw_new(64, 100000);
	as_init(&a, 0x200, R_CODE);
	E(&a, 7, 0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff);     /* mov rax, -1 */
	MOV_R32(&a, 0, 1);                                      /* mov eax, 1 */
	ST_REG(&a, 1, 0, (uint32_t)R_DATA);
	E(&a, 7, 0x48, 0xc7, 0xc3, 0xff, 0xff, 0xff, 0xff);     /* mov rbx, -1 */
	E(&a, 4, 0x66, 0xbb, 0x01, 0x00);                       /* mov bx, 1 */
	ST_REG(&a, 1, 3, (uint32_t)R_DATA + 8u);
	E(&a, 7, 0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff);     /* mov rcx, -1 */
	E(&a, 2, 0xb1, 0x01);                                   /* mov cl, 1 */
	ST_REG(&a, 1, 1, (uint32_t)R_DATA + 16u);
	E(&a, 7, 0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff);     /* mov rdx, -1 */
	E(&a, 2, 0x01, 0xc2);                                   /* add edx, eax: a 32-bit ALU write */
	ST_REG(&a, 1, 2, (uint32_t)R_DATA + 24u);
	EXIT(&a, 1);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	CKR(rd64(e, R_DATA) == 1u, "mov eax,1: rax %#llx", (unsigned long long)rd64(e, R_DATA));
	CKR(rd64(e, R_DATA + 8u) == 0xffffffffffff0001ull, "mov bx,1: rbx %#llx", (unsigned long long)rd64(e, R_DATA + 8u));
	CKR(rd64(e, R_DATA + 16u) == 0xffffffffffffff01ull, "mov cl,1: rcx %#llx", (unsigned long long)rd64(e, R_DATA + 16u));
	CKR(rd64(e, R_DATA + 24u) == 0u, "add edx,eax (-1 + 1, 32-bit): rdx %#llx (want 0)", (unsigned long long)rd64(e, R_DATA + 24u));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- A7 ---- */
static void a7(void)
{
	const uint64_t teb = R_DATA + 0x1000u, peb = 0x7ffd1000u;
	struct as a;
	struct kgenome_emu *e;
	enum kgenome_emu_stop st;

	ROW_BEGIN("EMU-A7", "67 + fs:[0x30] (i386 disp16) and gs:[0x60] (x86-64): the address is right, the fake PEB is read");
	e = raw_new(32, 100000);
	kgenome_emu_set_seg_base(e, 4, teb);
	kgenome_emu_write(e, teb + 0x30u, &peb, 4);
	as_init(&a, 0x200, R_CODE);
	E(&a, 5, 0x64, 0x67, 0xa1, 0x30, 0x00);                 /* mov eax, fs:[0x0030] (moffs16) */
	ST_EAX(&a, 0, (uint32_t)R_DATA);
	E(&a, 5, 0x64, 0x67, 0x8b, 0x1e, 0x30);                 /* mov ebx, fs:[disp16 0x0030] */
	E(&a, 1, 0x00);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA + 8u);
	EXIT(&a, 0);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(rd32(e, R_DATA) == (uint32_t)peb, "i386 67 A1 fs:[0x30]: eax %#x (want %#x), stop %s", rd32(e, R_DATA), (uint32_t)peb, kgenome_emu_stop_name(st));
	CKR(rd32(e, R_DATA + 8u) == (uint32_t)peb, "i386 67 8B 1E fs:[disp16]: ebx %#x (want %#x)", rd32(e, R_DATA + 8u), (uint32_t)peb);
	kgenome_emu_free(e);
	as_free(&a);
	e = raw_new(64, 100000);
	kgenome_emu_set_seg_base(e, 5, teb);
	kgenome_emu_write(e, teb + 0x60u, &peb, 8);
	as_init(&a, 0x200, R_CODE);
	E(&a, 10, 0x65, 0x67, 0x48, 0x8b, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00);      /* mov rax, gs:[0x60] (addr32) */
	ST_REG(&a, 1, 0, (uint32_t)R_DATA);
	EXIT(&a, 1);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(rd64(e, R_DATA) == peb, "x86-64 67 gs:[0x60]: rax %#llx (want %#llx), stop %s", (unsigned long long)rd64(e, R_DATA), (unsigned long long)peb,
	    kgenome_emu_stop_name(st));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- A8 ---- */
static int host_aes(void)
{
#if defined(__x86_64__)
	__builtin_cpu_init();
	return __builtin_cpu_supports("aes");
#else
	return 0;
#endif
}

static void a8_child(struct dres *r)
{
	static const struct dcase t[] = {
		{ "pxor", { 0x66, 0x0f, 0xef, 0xc1 }, 4, FL_ARITH, K_XMM },
		{ "pshufb", { 0x66, 0x0f, 0x38, 0x00, 0xc1 }, 5, FL_ARITH, K_XMM },
		{ "aesenc", { 0x66, 0x0f, 0x38, 0xdc, 0xc1 }, 5, FL_ARITH, K_XMM },
	};
	unsigned k, i;
	struct cn_stat s;

	memset(&s, 0, sizeof s);
	cn_rng_state = 0xa8a8u;
	for (k = 0; k < 3; k++) {
		if (k == 2 && !host_aes())
			continue;
		for (i = 0; i < 50; i++) {
			struct cn_io in;
			int rc;

			d_input(&in, &t[k]);
			rc = cn_case(&s, t[k].name, t[k].b, t[k].n, &in, FL_ARITH, 64, 0xffffffffu, 0);
			if (rc == -1 && k == 2 && cn_machine[0] && kgenome_emu_last_stop(cn_machine[0]) == KGENOME_EMU_STOP_UNSUPPORTED &&
			    kgenome_emu_stop_detail(cn_machine[0]) && strstr(kgenome_emu_stop_detail(cn_machine[0]), "aes"))
				s.unsupported--;        /* an UNSUPPORTED stop naming aesenc is the allowed answer (the owner's row) */
		}
	}
	r->cases = s.cases;
	r->diffs = s.diffs;
	r->unsup = s.unsupported;
	dnote(r, &s);
}

static void a8(void)
{
	struct as a;
	struct kgenome_emu *e;
	enum kgenome_emu_stop st;
	int c64;

	ROW_BEGIN("EMU-A8", "pxor/pshufb equal to the CPU; aesenc equal or UNSUPPORTED; fnstenv FIP = the last x87 instruction; cpuid, rdtsc run");
	if (CN_HOST) {
		struct dres r;
		unsigned i;

		CKR(sandboxed(a8_child, &r, 120), "the sandboxed child crashed or hung");
		CKR(r.diffs == 0u && r.unsup == 0u, "SSE: %u differ, %u stopped other than an UNSUPPORTED aesenc", r.diffs, r.unsup);
		for (i = 0; i < r.nnote; i++)
			printf("    %s\n", r.note[i]);
	}
	for (c64 = 0; c64 < 2; c64++) {
		enum { FPU = 1 };

		e = raw_new(c64 ? 64u : 32u, 100000);
		as_init(&a, 0x200, R_CODE);
		E(&a, 2, 0x90, 0x90);
		L(&a, FPU);
		E(&a, 2, 0xd9, 0xee);                           /* fldz */
		MOV_R32(&a, 1, (uint32_t)R_DATA + 0x100u);
		E(&a, 2, 0xd9, 0x31);                           /* fnstenv [ecx] */
		E(&a, 2, 0x0f, 0xa2);                           /* cpuid */
		E(&a, 2, 0x0f, 0x31);                           /* rdtsc */
		EXIT(&a, c64);
		(void)as_done(&a);
		st = raw_go(e, &a);
		CKR(st == KGENOME_EMU_STOP_EXIT, "%s fldz/fnstenv/cpuid/rdtsc: stop %s '%s'", mname(c64), kgenome_emu_stop_name(st),
		    kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
		CKR(rd32(e, R_DATA + 0x100u + 12u) == (uint32_t)(R_CODE + LOFF(&a, FPU)), "%s fnstenv FIP %#x (want %#x, the fldz)", mname(c64),
		    rd32(e, R_DATA + 0x10cu), (uint32_t)(R_CODE + LOFF(&a, FPU)));
		kgenome_emu_free(e);
		as_free(&a);
	}
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-SIGNAL (2026-12-01, M): row EMU-A3 pins it */
	{ "EMU-A3", "EMU-SIGNAL" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	(void)cn_print;                 /* (cov_native.h's report: the sandboxed children here send their own) */
	a1();
	a2();
	for (c64 = 0; c64 < 2; c64++) {
		a3(c64);
		a4(c64);
	}
	a5a6();
	a7();
	a8();
	SKIP("EMU-A9", "ARM/MIPS/PPC delay slot, IT block, bx to an odd address", "NOT BUILDABLE: the interpreter runs x86 only (kgenome_emu_cfg.bits 32/64); "
	     "an ARM/MIPS mode is a decision about the emulator's scope");
	return adv_summary("emu_adv_insn");
}
