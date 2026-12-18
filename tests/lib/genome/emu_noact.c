/*
 * emu_noact - emulated runs that ended early and so produced NO behaviour (owner, 2026-12-18: "có mấy file sample đang chạy rồi crash mà
 * không ra hành vi"). Each row is the minimal input of one root-cause bucket found by running the x86 / x86-64 samples of the corpora
 * through the forced emulator run (audit_emucrash: REPORT.md, runs.tsv; fixed in REPORT_fix.md): the guest is a few instructions or a
 * hand-built PE, nothing is loaded from a file. Every row was red on the code before its fix.
 *
 *   RDSSP    RDSSPD/RDSSPQ (F3 0F 1E /1) is a NOP that leaves its register, as on a CPU with CET off. Was: `unsupported`.
 *   NTALLOC  NtAllocateVirtualMemory honours Protect: code in a PAGE_EXECUTE_READWRITE block runs. Was: every block read+write.
 *   WSPRINTF wsprintfA formats into the buffer; WSPRINTF-W/-A/-V/-CAP: the UTF-16 form, %hs %S %c, the va_list form (stdcall) and the
 *            1023-character limit. Was: stubs that wrote nothing.
 *   ENVSTR   GetEnvironmentStringsA/W answer a block (the empty environment). Was: NULL, the CRT's R6009.
 *
 * Why the old tests missed them: (a) RDSSP - no instruction row executes it; (c) NTALLOC - cov_emu_winapi checks the address written back, not the protection of the
 * pages; (a) ENVSTR, WSPRINTF - no call test asks an export-only name for a result (only that the call returns).
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>
#include "../../info_itab.h"

static int fails;
#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }

/* raw bytes as a process of `os`, stopped at the entry (the caller patches the code, then runs) */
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

/* ---- RDSSP ------------------------------------------------------------------------------------------------------------ */
static void row_rdssp(unsigned bits)
{
	/* 64: mov ebx,0x1234; rdsspq rbx; mov eax,60; xor edi,edi; syscall
	 * 32: mov ebx,0x1234; rdsspd ebx; mov esi,ebx; mov eax,1; xor ebx,ebx; int 0x80 */
	static const uint8_t c64[] = { 0xbb, 0x34, 0x12, 0, 0, 0xf3, 0x48, 0x0f, 0x1e, 0xcb, 0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05 };
	static const uint8_t c32[] = { 0xbb, 0x34, 0x12, 0, 0, 0xf3, 0x0f, 0x1e, 0xcb, 0x89, 0xde, 0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80 };
	uint8_t code[32];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	size_t n = bits == 64 ? sizeof c64 : sizeof c32;
	uint64_t v;

	memcpy(code, bits == 64 ? c64 : c32, n);
	e = raw(code, n, bits, KGENOME_EMU_UNP_OS_LINUX, &rep, &kb);
	CK(e != NULL, "RDSSP%u: no machine", bits);
	if (!e)
		return;
	e = kgenome_emu_unp_go(e, &rep);
	v = kgenome_emu_get_reg(e, bits == 64 ? KGENOME_EMU_RBX : KGENOME_EMU_RSI);
	printf("  RDSSP%u: stop=%s (%s) insn=%llu reg=%#llx\n", bits, kgenome_emu_stop_name(rep.stop), kgenome_emu_stop_detail(e),
	       (unsigned long long)rep.insn, (unsigned long long)v);
	/* with no shadow stack RDSSP is a NOP; the run goes on to exit with the register as it was. */
	CK(rep.stop == KGENOME_EMU_STOP_EXIT && v == 0x1234u, "%s", bits == 64 ? "RDSSP64 rdsspq is a NOP without a shadow stack"
										 : "RDSSP32 rdsspd is a NOP without a shadow stack");
	kgenome_emu_free(e);
}

/* ---- Windows calls on a raw i386 thread ---------------------------------------------------------------------------------- */
#define RAWBUF 0x1000u
/* The thread's code ends in `ret` to the sentinel the raw loader pushed: a fetch at it is the thread RETURNING (its normal end,
 * the PE run's KGENOME_EMU_UNP_PE_RET_MAGIC), any other stop is the run ending early. */
#define SENTINEL 0xdeadf00dull
static int returned(struct kgenome_emu *e, const struct kgenome_emu_unp_report *rep)
{
	return rep->stop == KGENOME_EMU_STOP_FAULT && kgenome_emu_rip(e) == SENTINEL;
}
static int last_returned;       /* call32's run returned (above) */

static unsigned put_call(uint8_t *c, uint32_t stub)
{
	c[0] = 0xb8; w32(c + 1, stub);          /* mov eax, stub */
	c[5] = 0xff; c[6] = 0xd0;               /* call eax */
	return 7;
}

static void row_ntalloc(void)
{
	static uint8_t code[RAWBUF];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	uint32_t stub, pbase = (uint32_t)KGENOME_EMU_UNP_RAW_BASE + 0x800u, psize = pbase + 4u;
	uint8_t b[4] = { 0 };
	uint32_t got;
	unsigned i = 0;

	memset(code, 0, sizeof code);
	code[0x804] = 0x00; code[0x805] = 0x10;              /* *psize = 0x1000; *pbase = 0 */
	e = raw(code, sizeof code, 32, KGENOME_EMU_UNP_OS_WINDOWS, &rep, &kb);
	CK(e != NULL, "NTALLOC: no machine");
	if (!e)
		return;
	stub = (uint32_t)kgenome_emu_win_addr_of(e, "NtAllocateVirtualMemory");
	CK(stub != 0, "NTALLOC: no stub");
	/* NtAllocateVirtualMemory(-1, &base, 0, &size, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE); then *(u8*)base = 0xc3; call base; ret */
	code[i++] = 0x6a; code[i++] = 0x40;                                  /* push 0x40 */
	code[i++] = 0x68; w32(code + i, 0x3000u); i += 4;                    /* push 0x3000 */
	code[i++] = 0x68; w32(code + i, psize); i += 4;                      /* push psize */
	code[i++] = 0x6a; code[i++] = 0x00;                                  /* push 0 */
	code[i++] = 0x68; w32(code + i, pbase); i += 4;                      /* push pbase */
	code[i++] = 0x6a; code[i++] = 0xff;                                  /* push -1 */
	i += put_call(code + i, stub);
	code[i++] = 0xa1; w32(code + i, pbase); i += 4;                      /* mov eax, [pbase] */
	code[i++] = 0xc6; code[i++] = 0x00; code[i++] = 0xc3;                /* mov byte [eax], 0xc3 */
	code[i++] = 0xff; code[i++] = 0xd0;                                  /* call eax */
	code[i++] = 0xbb; w32(code + i, 0x600du); i += 4;                    /* mov ebx, 0x600d: the call came back */
	code[i++] = 0xc3;
	kgenome_emu_write(e, KGENOME_EMU_UNP_RAW_BASE, code, i);
	e = kgenome_emu_unp_go(e, &rep);
	kgenome_emu_read(e, pbase, b, 4);
	got = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
	printf("  NTALLOC: stop=%s (%s) base=%#x ebx=%#llx\n", kgenome_emu_stop_name(rep.stop), kgenome_emu_stop_detail(e), got,
	       (unsigned long long)kgenome_emu_get_reg(e, KGENOME_EMU_RBX));
	CK(got != 0 && (got & 0xfffu) == 0, "NTALLOC: no page-aligned base written back (%#x)", got);
	CK(returned(e, &rep), "NTALLOC: the thread did not return (stop %s)", kgenome_emu_stop_name(rep.stop));
	/* a PAGE_EXECUTE_READWRITE block executes. */
	CK(kgenome_emu_get_reg(e, KGENOME_EMU_RBX) == 0x600du, "%s", "NTALLOC code in a PAGE_EXECUTE_READWRITE block from NtAllocateVirtualMemory runs");
	kgenome_emu_free(e);
}

/* one stdcall/cdecl call on a raw i386 Windows thread; `args` pushed right to left by the caller's order (args[0] first argument) */
static uint64_t call32(const char *api, const uint32_t *args, unsigned n, const uint8_t *data, size_t dlen, uint8_t *out, size_t olen)
{
	static uint8_t code[RAWBUF];
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	uint32_t stub;
	uint64_t r = ~0ull;
	unsigned i = 0, k;

	memset(code, 0, sizeof code);
	memcpy(code + 0x800, data, dlen);
	e = raw(code, sizeof code, 32, KGENOME_EMU_UNP_OS_WINDOWS, &rep, &kb);
	if (!e)
		return r;
	stub = (uint32_t)kgenome_emu_win_addr_of(e, api);
	if (!stub) {
		kgenome_emu_free(e);
		return r;
	}
	code[i++] = 0x89; code[i++] = 0xe6;                       /* mov esi, esp */
	for (k = n; k-- > 0;) {
		code[i++] = 0x68; w32(code + i, args[k]); i += 4;  /* push args[k] */
	}
	i += put_call(code + i, stub);
	code[i++] = 0x89; code[i++] = 0xf4;                       /* mov esp, esi: whatever the callee popped */
	code[i++] = 0xc3;
	kgenome_emu_write(e, KGENOME_EMU_UNP_RAW_BASE, code, i);
	e = kgenome_emu_unp_go(e, &rep);
	last_returned = returned(e, &rep);
	r = kgenome_emu_get_reg(e, KGENOME_EMU_RAX) & 0xffffffffu;
	if (out)
		kgenome_emu_read(e, KGENOME_EMU_UNP_RAW_BASE + 0x800u, out, (unsigned)olen);
	kgenome_emu_free(e);
	return r;
}

static void row_envstr(void)
{
	uint8_t d[4] = { 0 };
	uint64_t a = call32("GetEnvironmentStringsA", NULL, 0, d, sizeof d, NULL, 0);
	uint64_t w = call32("GetEnvironmentStringsW", NULL, 0, d, sizeof d, NULL, 0);

	printf("  ENVSTR: GetEnvironmentStringsA=%#llx GetEnvironmentStringsW=%#llx\n", (unsigned long long)a, (unsigned long long)w);
	CK(a != ~0ull && w != ~0ull, "ENVSTR: no stub");
	/* a process always has an environment block (at least the empty one). */
	CK(a != 0, "%s", "ENVSTR GetEnvironmentStringsA answers a block, not NULL");
	CK(last_returned, "ENVSTR: the thread returned from GetEnvironmentStringsW");
	CK(w != 0, "%s", "ENVSTR GetEnvironmentStringsW answers a block, not NULL");
}

static void row_wsprintf(void)
{
	/* data at +0x800: the output buffer (64 bytes), "%s" at +0x40, "ab" at +0x48 */
	uint8_t d[0x60], out[8];
	const uint32_t b = (uint32_t)KGENOME_EMU_UNP_RAW_BASE + 0x800u;
	const uint32_t a[3] = { b, b + 0x40u, b + 0x48u };
	uint64_t r;

	memset(d, 0x55, sizeof d);
	memcpy(d + 0x40, "%s", 3);
	memcpy(d + 0x48, "ab", 3);
	memset(out, 0, sizeof out);
	r = call32("wsprintfA", a, 3, d, sizeof d, out, sizeof out);
	printf("  WSPRINTF: wsprintfA(buf, \"%%s\", \"ab\") = %llu, buf starts %02x %02x %02x\n", (unsigned long long)r, out[0], out[1], out[2]);
	CK(r != ~0ull, "WSPRINTF: no stub");
	/* wsprintfA formats into the buffer and answers the length. */
	CK(r == 2 && !memcmp(out, "ab", 3), "%s", "WSPRINTF wsprintfA formats %s into the buffer");
	CK(last_returned, "WSPRINTF: the thread returned from wsprintfA (cdecl: the caller's esp kept)");
}

/* the wide and va_list forms, the Windows spellings of the width (%hs %S), and the 1024-unit limit (i386) */
static void row_wsprintf_more(void)
{
	static uint8_t d[0x420];
	uint8_t out[0x40];
	const uint32_t b = (uint32_t)KGENOME_EMU_UNP_RAW_BASE + 0x800u;
	static const uint8_t wfmt[] = { '%', 0, 's', 0, '-', 0, '%', 0, 'd', 0, '%', 0, '%', 0, 0, 0 };
	static const uint8_t wab[] = { 'a', 0, 'b', 0, 0, 0 };
	static const uint8_t want_w[] = { 'a', 0, 'b', 0, '-', 0, '7', 0, '%', 0, 0, 0 };
	uint64_t r;

	/* wsprintfW(buf, L"%s-%d%%", L"ab", 7) = 5, L"ab-7%" */
	memset(d, 0x55, 0x100);
	memcpy(d + 0x40, wfmt, sizeof wfmt);
	memcpy(d + 0x60, wab, sizeof wab);
	{
		const uint32_t a[4] = { b, b + 0x40u, b + 0x60u, 7u };

		r = call32("wsprintfW", a, 4, d, 0x100, out, sizeof out);
	}
	CK(r == 5u && !memcmp(out, want_w, sizeof want_w), "WSPRINTF-W wsprintfW(L\"%%s-%%d%%%%\", L\"ab\", 7) = 5, L\"ab-7%%\" (got %llu)",
	   (unsigned long long)r);
	/* wsprintfA(buf, "%hs|%S|%c", "x", L"yz", 'q') = 6, "x|yz|q" */
	memset(d, 0x55, 0x100);
	memcpy(d + 0x40, "%hs|%S|%c", 10);
	memcpy(d + 0x60, "x", 2);
	memcpy(d + 0x68, wab, sizeof wab);
	d[0x68] = 'y'; d[0x6a] = 'z';
	{
		const uint32_t a[5] = { b, b + 0x40u, b + 0x60u, b + 0x68u, 'q' };

		r = call32("wsprintfA", a, 5, d, 0x100, out, sizeof out);
	}
	CK(r == 6u && !memcmp(out, "x|yz|q", 7), "WSPRINTF-A %%hs %%S %%c: \"x|yz|q\" (got %llu \"%.8s\")", (unsigned long long)r, (const char *)out);
	/* wvsprintfA(buf, "%d,%u", va) with va -> { -4, 3 } = 4, "-4,3" (stdcall, three arguments) */
	memset(d, 0x55, 0x100);
	memcpy(d + 0x40, "%d,%u", 6);
	w32(d + 0x60, 0xfffffffcu);
	w32(d + 0x64, 3u);
	{
		const uint32_t a[3] = { b, b + 0x40u, b + 0x60u };

		r = call32("wvsprintfA", a, 3, d, 0x100, out, sizeof out);
	}
	CK(r == 4u && !memcmp(out, "-4,3", 5), "WSPRINTF-V wvsprintfA reads a va_list: \"-4,3\" (got %llu)", (unsigned long long)r);
	/* the limit: "%1100d" stores 1023 characters and the NUL, writes nothing past them, and answers 1023 */
	memset(d, 0x55, 0x420);
	memcpy(d, "%1100d", 7);
	{
		static uint8_t big[0x420];
		const uint32_t a[3] = { b + 0x10u, b, 5u };

		r = call32("wsprintfA", a, 3, d, 0x420, big, sizeof big);
		CK(r == 1023u && big[0x10] == ' ' && big[0x10 + 1022] == ' ' && big[0x10 + 1023] == 0 && big[0x10 + 1024] == 0x55,
		   "WSPRINTF-CAP wsprintfA stops at 1023 characters and the NUL (got %llu)", (unsigned long long)r);
	}
}

int main(void)
{
	row_rdssp(64);
	row_rdssp(32);
	row_ntalloc();
	row_wsprintf();
	row_wsprintf_more();
	row_envstr();
	printf("emu_noact: %d failure(s)\n", fails);
	return fails ? 1 : 0;
}
