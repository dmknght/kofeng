/*
 * emu_win_crt.c - the C runtime names of the modelled libraries (msvcrt, ntdll's CRT exports) that a program calls
 * for work and not for an answer: strlen, wcslen, memset, memcpy, memmove, malloc, calloc, free.
 *
 * WHY. Each was a listed export with no model, answered 0 and did nothing (EMU-CRT-STUB, fixed 2026-12-15). Measured
 * on the msfvenom evasion template (GXcFWlT.exe, pyYTGr.exe): the RC4 key length is strlen(key), the zero went into
 * the KSA's `idiv` and the run stopped on a divide error at 2710 instructions, before VirtualAlloc and the call into
 * the decrypted payload; a memset that wrote nothing left the state table as it was.
 *
 * HOW. The same work the kernel32 models already do, behind the CRT's names and its cdecl convention (the stub does
 * not pop; the arguments are read where kgenome_emu_win_arg reads them): strlen is lstrlenA's walk, malloc and calloc
 * are HeapAlloc's block (kgenome_emu_win_heap_alloc), memcpy and memmove the guest-to-guest copy
 * (kgenome_emu_mem_copy). A length is bounded as lstrlenA bounds it (64 KiB), a fill or a copy by what the guest has
 * mapped: the first byte that cannot be written ends it.
 */
#include "emu_win_private.h"
#include <string.h>

#define CRT_STR_MAX 0x10000u            /* lstrlenA's bound, the same walk */

static uint64_t crt_len(struct kgenome_emu *e, uint64_t p, unsigned unit)
{
	uint64_t i = 0, c = 0;

	while (i < CRT_STR_MAX && kgenome_emu_mem_rd(e, p + i * unit, &c, unit) && c)
		i++;
	return i;
}

static uint64_t crt_fill(struct kgenome_emu *e, uint64_t dst, unsigned c, uint64_t n)
{
	uint8_t b[256];
	uint64_t done = 0;

	memset(b, (int)(c & 0xffu), sizeof b);
	while (done < n) {
		const unsigned k = n - done < sizeof b ? (unsigned)(n - done) : (unsigned)sizeof b;

		if (!kgenome_emu_mem_wr(e, dst + done, b, k))
			break;
		done += k;
	}
	return dst;
}

uint64_t kgenome_emu_win_crt_do(struct kgenome_emu *e, const char *name, int *mine)
{
	*mine = 1;
	if (!strcmp(name, "strlen"))
		return crt_len(e, kgenome_emu_win_arg(e, 0), 1u);
	if (!strcmp(name, "wcslen"))
		return crt_len(e, kgenome_emu_win_arg(e, 0), 2u);
	if (!strcmp(name, "memset"))
		return crt_fill(e, kgenome_emu_win_arg(e, 0), (unsigned)kgenome_emu_win_arg(e, 1), kgenome_emu_win_arg(e, 2));
	if (!strcmp(name, "memcpy") || !strcmp(name, "memmove")) {
		const uint64_t dst = kgenome_emu_win_arg(e, 0);

		(void)kgenome_emu_mem_copy(e, dst, kgenome_emu_win_arg(e, 1), kgenome_emu_win_arg(e, 2));
		return dst;
	}
	if (!strcmp(name, "malloc"))
		return kgenome_emu_win_heap_alloc(e, kgenome_emu_win_arg(e, 0));
	if (!strcmp(name, "calloc")) {
		const uint64_t n = kgenome_emu_win_arg(e, 0), sz = kgenome_emu_win_arg(e, 1);

		if (sz && n > UINT64_MAX / sz)
			return 0;               /* the product overflows: NULL, as the CRT answers */
		return kgenome_emu_win_heap_alloc(e, n * sz);   /* every block is fresh, so already zero */
	}
	if (!strcmp(name, "free"))
		return 0;                       /* no block is reused (HeapFree's model) */
	*mine = 0;
	return 0;
}
