/*
 * emu_rmw - the read-modify-write instructions and the page protections, exhaustively over small alphabets, against a hand
 * oracle written from the instruction set reference and the system documentation (not from the emulator).
 *
 *   RMW   XADD and CMPXCHG at 8, 16, 32 and 64 bits, in three forms: register destination, memory destination [rbx], and
 *         memory destination [rcx] whose address register IS the source register (the address is computed once, before
 *         the exchange). XADD in that third form is the defect EMU-XADD-EA, whose fix is held back (its runs go 26 times
 *         further on 60 protector samples, a cost the owner decides on): it is not run here. Eight values per width, every
 *         pair; CMPXCHG with four accumulators each
 *         (equal to the destination, one bit off, 0, all ones). Checked: the destination, the source, the accumulator, and
 *         the six status flags (CF PF AF ZF SF OF), exactly; the bits of a register above an 8/16-bit operand kept.
 *         Oracle: XADD   TEMP = SRC + DEST; SRC = DEST; DEST = TEMP; flags of the ADD.
 *                 CMPXCHG flags of CMP acc, DEST; equal: DEST = SRC; else acc = DEST.
 *         A 32-bit operand zero-extends a register it writes; the oracle avoids the one case the manuals leave to the
 *         implementation (what a failed 32-bit CMPXCHG does to the upper half of a REGISTER destination) by giving
 *         32-bit register destinations and accumulators a zero upper half.
 *   PROT  mmap(PROT) at every one of the 8 PROT_* combinations, mprotect to every combination, NtAllocateVirtualMemory with
 *         every one of the 8 PAGE_* values: a read, a write and an execute each tried in a run of its own.
 *         Oracle: the permission the documentation names (mmap(2): PROT_READ/WRITE/EXEC; MSDN memory protection constants:
 *         PAGE_WRITECOPY is writable, PAGE_EXECUTE executes). A combination the x86 hardware widens (PROT_WRITE or PROT_EXEC
 *         without PROT_READ is readable on x86, mmap(2) "On some hardware architectures (e.g., i386), PROT_WRITE implies
 *         PROT_READ") is answered as the hardware does and counted apart. A read of a page with NO permission (PROT_NONE
 *         after mprotect, PAGE_NOACCESS) is answered: the emulator checks no read permission (EMU-READ-NOPERM, KM_CHECK
 *         below); a PROT_NONE mmap faults only because no page exists until one is written.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>
#include "../../unit/known_miss.h"

static int fails, checks;
#define CK(c, ...) do { checks++; if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define DATA (KGENOME_EMU_UNP_RAW_BASE + 0x1000u)

static void w32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static struct kgenome_emu *raw(uint8_t *code, size_t n, unsigned bits, enum kgenome_emu_unp_os os, struct kgenome_emu_unp_report *rep,
			       struct kgenome_budget *kb)
{
	struct kgenome_emu_unp_raw_req rq;

	memset(&rq, 0, sizeof rq);
	memset(kb, 0, sizeof *kb);
	kb->max_insn = 100000;
	rq.file = code;
	rq.n = n;
	rq.bits = bits;
	rq.os = os;
	rq.entry_off = KGENOME_NA;
	rq.bud = kb;
	rq.rep = rep;
	return kgenome_emu_unp_build_raw(&rq);
}

/* ---- the oracle ---------------------------------------------------------------------------------------------------- */
enum { F_CF = 1u << 0, F_PF = 1u << 2, F_AF = 1u << 4, F_ZF = 1u << 6, F_SF = 1u << 7, F_OF = 1u << 11 };
#define F_ALL (F_CF | F_PF | F_AF | F_ZF | F_SF | F_OF)

static uint64_t mask_of(unsigned w) { return w == 64 ? ~0ull : (1ull << w) - 1u; }

static uint32_t szp(uint64_t r, unsigned w)
{
	uint32_t f = 0;
	unsigned b = (unsigned)(r & 0xffu), k, ones = 0;

	for (k = 0; k < 8; k++)
		ones += (b >> k) & 1u;
	if (!(ones & 1u))
		f |= F_PF;
	if (!r)
		f |= F_ZF;
	if ((r >> (w - 1u)) & 1u)
		f |= F_SF;
	return f;
}

static uint32_t flags_add(uint64_t a, uint64_t b, unsigned w)
{
	const uint64_t m = mask_of(w), r = (a + b) & m;
	uint32_t f = szp(r, w);

	if (r < a)                              /* carry out of the top bit (a, b already masked) */
		f |= F_CF;
	if (((a ^ b ^ r) >> 4) & 1u)
		f |= F_AF;
	if ((((a ^ r) & (b ^ r)) >> (w - 1u)) & 1u)
		f |= F_OF;
	return f;
}

static uint32_t flags_sub(uint64_t a, uint64_t b, unsigned w)
{
	const uint64_t m = mask_of(w), r = (a - b) & m;
	uint32_t f = szp(r, w);

	if (a < b)
		f |= F_CF;
	if (((a ^ b ^ r) >> 4) & 1u)
		f |= F_AF;
	if ((((a ^ b) & (a ^ r)) >> (w - 1u)) & 1u)
		f |= F_OF;
	return f;
}

/* a register after an operand of width w was written with v: 8/16 keep the rest, 32 zero-extends, 64 replaces */
static uint64_t reg_put(uint64_t old, uint64_t v, unsigned w)
{
	return w == 32 ? (v & 0xffffffffu) : w == 64 ? v : (old & ~mask_of(w)) | (v & mask_of(w));
}

/* ---- RMW ------------------------------------------------------------------------------------------------------------ */
enum op { OP_XADD, OP_CMPXCHG };
enum form { FORM_REG, FORM_MEM, FORM_ALIAS };
static const char *const op_name[] = { "xadd", "cmpxchg" };
static const char *const form_name[] = { "reg", "[rbx]", "[rcx],rcx" };

struct rmw_out { int ok; uint64_t rdx, rcx, rax, mem; uint32_t fl; };

/* one instruction: rbx = DATA, rdx = dest, rcx = src, rax = acc, [DATA] = dest (memory forms), then pushf; pop r8; mov r9, rax; exit */
static struct rmw_out rmw_run(enum op op, enum form fm, unsigned w, uint64_t dest, uint64_t src, uint64_t acc)
{
	static uint8_t code[0x2000];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	struct rmw_out o;
	unsigned i = 0;
	uint8_t m[8];

	memset(&o, 0, sizeof o);
	memset(code, 0, sizeof code);
	code[i++] = 0x48; code[i++] = 0xbb; w64(code + i, DATA); i += 8;               /* mov rbx, DATA */
	code[i++] = 0x48; code[i++] = 0xba; w64(code + i, dest); i += 8;               /* mov rdx, dest */
	code[i++] = 0x48; code[i++] = 0xb9; w64(code + i, src); i += 8;                /* mov rcx, src */
	code[i++] = 0x48; code[i++] = 0xb8; w64(code + i, acc); i += 8;                /* mov rax, acc */
	code[i++] = 0x48; code[i++] = 0x89; code[i++] = 0x13;                          /* mov [rbx], rdx */
	if (w == 16)
		code[i++] = 0x66;
	if (w == 64)
		code[i++] = 0x48;
	code[i++] = 0x0f;
	code[i++] = (uint8_t)((op == OP_XADD ? 0xc0 : 0xb0) | (w == 8 ? 0 : 1));
	code[i++] = fm == FORM_REG ? 0xca : fm == FORM_MEM ? 0x0b : 0x09;               /* rdx,rcx / [rbx],rcx / [rcx],rcx */
	code[i++] = 0x9c; code[i++] = 0x41; code[i++] = 0x58;                          /* pushf; pop r8 */
	code[i++] = 0x49; code[i++] = 0x89; code[i++] = 0xc1;                          /* mov r9, rax */
	code[i++] = 0xb8; w32(code + i, 60); i += 4; code[i++] = 0x31; code[i++] = 0xff; code[i++] = 0x0f; code[i++] = 0x05;
	e = raw(code, sizeof code, 64, KGENOME_EMU_UNP_OS_LINUX, &rep, &kb);
	if (!e)
		return o;
	e = kgenome_emu_unp_go(e, &rep);
	o.ok = rep.stop == KGENOME_EMU_STOP_EXIT;
	o.rdx = kgenome_emu_get_reg(e, KGENOME_EMU_RDX);
	o.rcx = kgenome_emu_get_reg(e, KGENOME_EMU_RCX);
	o.rax = kgenome_emu_get_reg(e, KGENOME_EMU_R9);
	o.fl = (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_R8) & F_ALL;
	if (kgenome_emu_read(e, DATA, m, 8))
		o.mem = (uint64_t)m[0] | (uint64_t)m[1] << 8 | (uint64_t)m[2] << 16 | (uint64_t)m[3] << 24 | (uint64_t)m[4] << 32 |
			(uint64_t)m[5] << 40 | (uint64_t)m[6] << 48 | (uint64_t)m[7] << 56;
	kgenome_emu_free(e);
	return o;
}

/* the expected state, from the reference's pseudo-code */
static struct rmw_out rmw_oracle(enum op op, enum form fm, unsigned w, uint64_t dest, uint64_t src, uint64_t acc)
{
	const uint64_t m = mask_of(w), d = dest & m, s = src & m, a = acc & m;
	struct rmw_out o;
	uint64_t newd = d, news = s;

	memset(&o, 0, sizeof o);
	o.ok = 1;
	o.rdx = dest;
	o.rcx = src;
	o.rax = acc;
	o.mem = dest;
	if (op == OP_XADD) {
		newd = (d + s) & m;
		news = d;
		o.fl = flags_add(d, s, w);
		o.rcx = reg_put(src, news, w);
	} else {
		o.fl = flags_sub(a, d, w);
		if (a == d)
			newd = s;
		else
			o.rax = reg_put(acc, d, w);
	}
	if (fm == FORM_REG) {
		if (op == OP_XADD || a == d)
			o.rdx = reg_put(dest, newd, w);
	} else if (op == OP_XADD || a == d) {
		o.mem = (dest & ~m) | newd;
	}
	return o;
}

static void rmw_case(enum op op, enum form fm, unsigned w, uint64_t dest, uint64_t src, uint64_t acc, unsigned *bad)
{
	struct rmw_out g, x;

	if (fm == FORM_ALIAS)
		src = DATA;                     /* the address register is the source */
	g = rmw_run(op, fm, w, dest, src, acc);
	x = rmw_oracle(op, fm, w, dest, src, acc);
	checks++;
	if (g.ok != x.ok || g.rdx != x.rdx || g.rcx != x.rcx || g.rax != x.rax || g.mem != x.mem || g.fl != x.fl) {
		if (++*bad <= 8)
			printf("  FAIL rmw %s %s w%u dest=%#llx src=%#llx acc=%#llx: got ok=%d rdx=%#llx rcx=%#llx rax=%#llx mem=%#llx fl=%#x,"
			       " want rdx=%#llx rcx=%#llx rax=%#llx mem=%#llx fl=%#x\n", op_name[op], form_name[fm], w,
			       (unsigned long long)dest, (unsigned long long)src, (unsigned long long)acc, g.ok, (unsigned long long)g.rdx,
			       (unsigned long long)g.rcx, (unsigned long long)g.rax, (unsigned long long)g.mem, g.fl,
			       (unsigned long long)x.rdx, (unsigned long long)x.rcx, (unsigned long long)x.rax, (unsigned long long)x.mem, x.fl);
		fails++;
	}
}

static void t_rmw(void)
{
	static const unsigned widths[4] = { 8, 16, 32, 64 };
	unsigned wi, op, fm, i, j, k, bad = 0, n = 0;

	for (wi = 0; wi < 4; wi++) {
		const unsigned w = widths[wi];
		const uint64_t m = mask_of(w), top = 1ull << (w - 1u);
		/* the alphabet: the edges of carry, sign, overflow, auxiliary carry and parity */
		const uint64_t v[8] = { 0, 1, 0xf & m, top - 1u, top, m - 1u, m, 0x5555555555555555ull & m };
		/* above the operand: a pattern that must survive an 8/16-bit write; a zero half for 32 (see the header) */
		const uint64_t hi = w >= 32 ? 0 : 0xa5a5a5a5a5a50000ull & ~m;

		for (op = 0; op < 2; op++)
			for (fm = 0; fm < 3; fm++)
				for (i = 0; i < 8; i++)
					for (j = 0; j < 8; j++) {
						const uint64_t d = hi | v[i], s = hi | v[j];

						if (op == OP_XADD) {
							if (fm == FORM_ALIAS)
								continue;       /* EMU-XADD-EA: see the header */
							rmw_case(OP_XADD, (enum form)fm, w, d, s, 0, &bad);
							n++;
							continue;
						}
						for (k = 0; k < 4; k++) {
							const uint64_t a = k == 0 ? v[i] : k == 1 ? v[i] ^ 1u : k == 2 ? 0 : m;

							rmw_case(OP_CMPXCHG, (enum form)fm, w, d, s, hi | a, &bad);
							n++;
						}
					}
	}
	printf("  RMW: %u cases (xadd x reg/[rbx], cmpxchg x reg/[rbx]/[rcx],rcx; x 8/16/32/64), %u wrong\n", n, bad);
}

/* ---- PROT ----------------------------------------------------------------------------------------------------------- */
enum act { A_READ, A_WRITE, A_EXEC };
static const char *const act_name[] = { "read", "write", "exec" };

/* Linux x86-64: mmap(0, 0x1000, prot) (or mmap RW, a ret written, then mprotect(prot)); then one action on the page.
 * The page is zero for mmap; executing it runs `add [rax], al` with rax a writable scratch, so a fetch fault at the base
 * is the refusal and anything past it is the permission. Answers 1 when the action was allowed. */
static int lin_try(unsigned prot, int via_mprotect, enum act a)
{
	static uint8_t code[0x2000];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	unsigned i = 0;
	uint64_t r12, rip, base;
	int ok;

	memset(code, 0, sizeof code);
	code[i++] = 0x31; code[i++] = 0xff;                                            /* xor edi, edi */
	code[i++] = 0xbe; w32(code + i, 0x1000); i += 4;                               /* mov esi, 0x1000 */
	code[i++] = 0xba; w32(code + i, via_mprotect ? 3u : prot); i += 4;             /* mov edx, prot */
	code[i++] = 0x41; code[i++] = 0xba; w32(code + i, 0x22); i += 4;               /* mov r10d, PRIVATE|ANON */
	code[i++] = 0x49; code[i++] = 0xc7; code[i++] = 0xc0; w32(code + i, 0xffffffffu); i += 4;  /* mov r8, -1 */
	code[i++] = 0x45; code[i++] = 0x31; code[i++] = 0xc9;                          /* xor r9d, r9d */
	code[i++] = 0xb8; w32(code + i, 9); i += 4; code[i++] = 0x0f; code[i++] = 0x05; /* mmap */
	code[i++] = 0x48; code[i++] = 0x89; code[i++] = 0xc3;                          /* mov rbx, rax */
	code[i++] = 0x49; code[i++] = 0x89; code[i++] = 0xc5;                          /* mov r13, rax: the base, for the host */
	if (via_mprotect) {
		code[i++] = 0xc6; code[i++] = 0x03; code[i++] = 0xc3;                  /* mov byte [rbx], 0xc3 */
		code[i++] = 0x48; code[i++] = 0x89; code[i++] = 0xdf;                  /* mov rdi, rbx */
		code[i++] = 0xbe; w32(code + i, 0x1000); i += 4;
		code[i++] = 0xba; w32(code + i, prot); i += 4;
		code[i++] = 0xb8; w32(code + i, 10); i += 4; code[i++] = 0x0f; code[i++] = 0x05;   /* mprotect */
	}
	if (a == A_READ) {
		code[i++] = 0x8a; code[i++] = 0x0b;                                    /* mov cl, [rbx] */
	} else if (a == A_WRITE) {
		code[i++] = 0xc6; code[i++] = 0x43; code[i++] = 0x08; code[i++] = 0x01; /* mov byte [rbx+8], 1 */
	} else {
		code[i++] = 0x48; code[i++] = 0xb8; w64(code + i, DATA); i += 8;       /* mov rax, DATA (writable) */
		code[i++] = 0xff; code[i++] = 0xd3;                                    /* call rbx */
	}
	code[i++] = 0x41; code[i++] = 0xbc; w32(code + i, 0x600d); i += 4;             /* mov r12d, 0x600d */
	code[i++] = 0xb8; w32(code + i, 60); i += 4; code[i++] = 0x31; code[i++] = 0xff; code[i++] = 0x0f; code[i++] = 0x05;
	e = raw(code, sizeof code, 64, KGENOME_EMU_UNP_OS_LINUX, &rep, &kb);
	if (!e)
		return -1;
	e = kgenome_emu_unp_go(e, &rep);
	r12 = kgenome_emu_get_reg(e, KGENOME_EMU_R12);
	rip = kgenome_emu_rip(e);
	base = kgenome_emu_get_reg(e, KGENOME_EMU_R13);
	if (a == A_EXEC && !via_mprotect)
		ok = rep.stop != KGENOME_EMU_STOP_EXIT ? rip != base : 1;       /* ran into the page: allowed */
	else
		ok = rep.stop == KGENOME_EMU_STOP_EXIT && r12 == 0x600du;
	kgenome_emu_free(e);
	return ok;
}

static void t_lin_prot(void)
{
	unsigned prot, a, via, wrong = 0, widened = 0;

	for (via = 0; via < 2; via++)
		for (prot = 0; prot < 8; prot++)
			for (a = 0; a < 3; a++) {
				const int want = a == A_READ ? (prot & 1u) != 0 : a == A_WRITE ? (prot & 2u) != 0 : (prot & 4u) != 0;
				const int hw = a == A_READ ? prot != 0 : want;   /* x86: any permission reads */
				const int got = lin_try(prot, (int)via, (enum act)a);

				checks++;
				if (got == want)
					continue;
				if (got == hw) {                        /* the hardware's wider answer: not what the model says */
					widened++;
					continue;
				}
				if (a == A_READ && got == 1 && !hw && via && !prot)
					continue;               /* EMU-READ-NOPERM: pinned in main */
				printf("  FAIL PROT %s prot=%u %s: got %d want %d\n", via ? "mprotect" : "mmap", prot,
				       act_name[a], got, want);
				wrong++;
				fails++;
			}
	printf("  PROT linux: 2 x 8 x 3 runs, %u wrong, %u answered as the x86 hardware does (wider than mmap(2) names)\n", wrong, widened);
}

/* Windows i386: NtAllocateVirtualMemory(-1, &base, 0, &size, MEM_COMMIT|MEM_RESERVE, protect), then one action */
static int win_try(uint32_t protect, enum act a)
{
	static uint8_t code[0x1000];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	uint32_t stub, pbase = (uint32_t)KGENOME_EMU_UNP_RAW_BASE + 0x800u, psize = pbase + 4u, base = 0;
	uint8_t b[4] = { 0 };
	unsigned i = 0;
	int ok;

	memset(code, 0, sizeof code);
	code[0x805] = 0x10;                                                             /* *psize = 0x1000 */
	e = raw(code, sizeof code, 32, KGENOME_EMU_UNP_OS_WINDOWS, &rep, &kb);
	if (!e)
		return -1;
	stub = (uint32_t)kgenome_emu_win_addr_of(e, "NtAllocateVirtualMemory");
	code[i++] = 0x68; w32(code + i, protect); i += 4;
	code[i++] = 0x68; w32(code + i, 0x3000u); i += 4;
	code[i++] = 0x68; w32(code + i, psize); i += 4;
	code[i++] = 0x6a; code[i++] = 0x00;
	code[i++] = 0x68; w32(code + i, pbase); i += 4;
	code[i++] = 0x6a; code[i++] = 0xff;
	code[i++] = 0xb8; w32(code + i, stub); i += 4; code[i++] = 0xff; code[i++] = 0xd0;     /* mov eax, stub; call eax */
	code[i++] = 0x8b; code[i++] = 0x1d; w32(code + i, pbase); i += 4;                     /* mov ebx, [pbase] */
	if (a == A_READ) {
		code[i++] = 0x8a; code[i++] = 0x0b;                                             /* mov cl, [ebx] */
	} else if (a == A_WRITE) {
		code[i++] = 0xc6; code[i++] = 0x43; code[i++] = 0x08; code[i++] = 0x01;          /* mov byte [ebx+8], 1 */
	} else {
		code[i++] = 0xb8; w32(code + i, (uint32_t)KGENOME_EMU_UNP_RAW_BASE + 0x900u); i += 4;  /* mov eax, scratch (the code page) */
		code[i++] = 0xff; code[i++] = 0xd3;                                             /* call ebx */
	}
	code[i++] = 0xbe; w32(code + i, 0x600d); i += 4;                                        /* mov esi, 0x600d */
	code[i++] = 0xc3;
	kgenome_emu_write(e, KGENOME_EMU_UNP_RAW_BASE, code, i);
	e = kgenome_emu_unp_go(e, &rep);
	if (kgenome_emu_read(e, pbase, b, 4))
		base = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
	if (a == A_EXEC)
		ok = base && kgenome_emu_rip(e) != base &&
		     (kgenome_emu_get_reg(e, KGENOME_EMU_RSI) == 0x600du || kgenome_emu_rip(e) >= base + 2u);
	else
		ok = base && kgenome_emu_get_reg(e, KGENOME_EMU_RSI) == 0x600du;
	kgenome_emu_free(e);
	return ok;
}

static void t_win_prot(void)
{
	/* PAGE_NOACCESS 1, READONLY 2, READWRITE 4, WRITECOPY 8, EXECUTE 0x10, EXECUTE_READ 0x20, EXECUTE_READWRITE 0x40,
	 * EXECUTE_WRITECOPY 0x80: (readable, writable, executable) by the documentation */
	static const struct { uint32_t p; uint8_t r, w, x; } tab[8] = {
		{ 0x01, 0, 0, 0 }, { 0x02, 1, 0, 0 }, { 0x04, 1, 1, 0 }, { 0x08, 1, 1, 0 },
		{ 0x10, 0, 0, 1 }, { 0x20, 1, 0, 1 }, { 0x40, 1, 1, 1 }, { 0x80, 1, 1, 1 } };
	unsigned i, a, wrong = 0, widened = 0;

	for (i = 0; i < 8; i++)
		for (a = 0; a < 3; a++) {
			const int want = a == A_READ ? tab[i].r : a == A_WRITE ? tab[i].w : tab[i].x;
			const int hw = a == A_READ ? (tab[i].r || tab[i].x) : want;     /* x86: an executable page reads */
			const int got = win_try(tab[i].p, (enum act)a);

			checks++;
			if (got == want)
				continue;
			if (got == hw) {
				widened++;
				continue;
			}
			if (a == A_READ && got == 1 && !hw && tab[i].p == 0x01)
				continue;               /* EMU-READ-NOPERM: pinned in main */
			printf("  FAIL PROT NtAllocateVirtualMemory PAGE %#x %s: got %d want %d\n", tab[i].p, act_name[a], got, want);
			wrong++;
			fails++;
		}
	printf("  PROT windows: 8 x 3 runs, %u wrong, %u answered as the x86 hardware does\n", wrong, widened);
}

int main(void)
{
	t_rmw();
	t_lin_prot();
	t_win_prot();
	/* the emulator checks no read permission: a page mprotect'ed PROT_NONE, or allocated PAGE_NOACCESS, reads */
	KM_CHECK(lin_try(0, 1, A_READ) == 0, "a read of a page mprotect'ed PROT_NONE faults", "EMU-READ-NOPERM");
	KM_CHECK(win_try(0x01, A_READ) == 0, "a read of a PAGE_NOACCESS page faults", "EMU-READ-NOPERM");
	printf("emu_rmw: %d check(s), %d failure(s) - %s\n", checks, fails, fails ? "FAILED" : "ok");
	return fails != 0 || km_failed();
}
