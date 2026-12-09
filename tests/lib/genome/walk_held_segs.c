/*
 * walk_held_segs - an ask of the walk's trace looks only at the segments the trace keeps (WH-1, 2026-12-07).
 *
 * THE DEFECT (M, callgrind of pwalk, sigs database, 43 corp300 files): walk_held (a cursor's `held`) and
 * kgenome_diag_wrapper_isrc_seek looked for the record at an offset in every one of the KGENOME_DIAG_WALK_SEGS
 * (256) segment slots of the walk, whether the trace kept one segment, two, or none at all. An ask the trace
 * does not answer - an offset no reached instruction starts at, a walk made without a trace, a trace given back
 * - paid all 256: about 2,100 Ir an ask. On corp300 (sigs database) 268,076 asks of walk_held and 128,328 of
 * isrc_seek were such misses; with no trace at all (the step-3 probe) 20.3 M asks cost 43.1 G Ir.
 *
 * WHAT IS HELD TO. The number of segments looked at (calls of trace_find, counted by -finstrument-functions,
 * which instruments the static helper even where it is inlined) is at most the number of segments the trace
 * keeps, and is 0 when it keeps none; and the answers are the ones they were: an ask the trace holds is served,
 * an ask it does not is "not code" exactly where the walk says so.
 *
 * WHY THE OLD TESTS MISSED IT: (c) decode_held checks every answer and the served count, never the work an ask
 * costs; a miss over 256 empty slots gives the right answer slowly.
 *
 * Linked against libkgenome.a; the trace reader's source is included so that its static helper can be counted
 * (its extern symbols are then this file's, and the archive's copy is not linked).
 */

#include <kgenome.h>
#include <phenotype/diag_private.h>
#include <phenotype/diag_wrapper_private.h>

#include "../../../libgenome/phenotype/diag_wrapper_trace.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../info_itab.h"

static int fails;
static unsigned long long n_find;       /* calls of trace_find since the last reset */

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

void __cyg_profile_func_enter(void *fn, void *site) __attribute__((no_instrument_function));
void __cyg_profile_func_exit(void *fn, void *site) __attribute__((no_instrument_function));

void __cyg_profile_func_enter(void *fn, void *site)
{
	(void)site;
	if (fn == (void *)trace_find)
		n_find++;
}

void __cyg_profile_func_exit(void *fn, void *site)
{
	(void)fn;
	(void)site;
}

static void w16(uint8_t *b, unsigned at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *b, unsigned at, uint32_t v) { w16(b, at, (uint16_t)v); w16(b, at + 2, (uint16_t)(v >> 16)); }
static void w64(uint8_t *b, unsigned at, uint64_t v) { w32(b, at, (uint32_t)v); w32(b, at + 4, (uint32_t)(v >> 32)); }

#define BASE  0x400000u
#define CODE  0x78u
#define SIZE  0x200u

/* An x86-64 ELF, one RWX PT_LOAD over the file: a call, a syscall, two returns, data between and after. */
static void image(uint8_t *b)
{
	static const uint8_t code[] = {
		0xe8, 0x0a, 0x00, 0x00, 0x00,   /* 0x78 call 0x87 */
		0x31, 0xc0,                     /* 0x7d xor eax, eax */
		0x0f, 0x05,                     /* 0x7f syscall */
		0xc3,                           /* 0x81 ret */
		0xff, 0xff, 0xff, 0xff, 0xff,   /* 0x82 data no path reaches */
		0x48, 0x89, 0xc7,               /* 0x87 mov rdi, rax */
		0xc3,                           /* 0x8a ret */
	};
	unsigned i;

	memset(b, 0, SIZE);
	memcpy(b, "\177ELF", 4);
	b[4] = 2;
	b[5] = 1;
	b[6] = 1;
	w16(b, 16, 2);
	w16(b, 18, 0x3e);
	w32(b, 20, 1);
	w64(b, 24, BASE + CODE);
	w64(b, 32, 64);
	w16(b, 52, 64);
	w16(b, 54, 56);
	w16(b, 56, 1);
	w32(b, 64, 1);                  /* PT_LOAD */
	w32(b, 68, 7);                  /* RWX */
	w64(b, 72, 0);
	w64(b, 80, BASE);
	w64(b, 88, BASE);
	w64(b, 96, SIZE);
	w64(b, 104, SIZE);
	w64(b, 112, 0x1000);
	memcpy(b + CODE, code, sizeof code);
	for (i = CODE + (unsigned)sizeof code; i < SIZE; i++)
		b[i] = (uint8_t)(i * 37u + 11u);
}

/* The segments the trace keeps: the slots a record can be in (counted from the slots themselves, so the old code is measured by the same rule). */
static unsigned segs_kept(const struct kgenome_diag_walk *wk)
{
	unsigned i, n = 0;

	for (i = 0; wk->tr && i < KGENOME_DIAG_WALK_SEGS; i++)
		n += wk->tseg[i].hi > wk->tseg[i].lo;
	return n;
}

/*
 * Every offset of the object asked of walk_held (the wrapper reader isrc_seek, asked here too, is gone: E12), out of order (backwards, so that no ask is the
 * one after the last answer and the index path is taken every time). `kept` is the bound on trace_find calls an
 * ask may make; `traced` says whether the trace exists, and then the reached starts must be served.
 */
static void ask_all(struct kgenome_diag_walk *wk, const char *tag, int traced)
{
	const unsigned kept = segs_kept(wk);
	unsigned long long finds_held, asks = 0, notc = 0, served0, served1;
	uint64_t off;

	served0 = kgenome_diag_walk_held_count(wk, NULL);
	n_find = 0;
	for (off = SIZE; off-- > 0;) {
		struct kgenome_cell_insn ins;
		const uint32_t r = walk_held(wk, off, BASE + off, (uint32_t)(SIZE - off), &ins);
		const int nc = kgenome_diag_walk_not_code(wk, off);

		wk->h_p = NULL;         /* the next ask is not the record after this one */
		asks++;
		notc += nc != 0;
		if (nc)
			CK(r == KGENOME_CELL_HELD_NOT_CODE);
		else if (!traced)
			CK(r == 0);     /* nothing held: the cursor decodes */
	}
	finds_held = n_find;
	served1 = kgenome_diag_walk_held_count(wk, NULL);

	printf("  %s: %llu asks, %llu not code, served %llu, segments kept %u, trace_find %llu (held)\n", tag, asks, notc,
	       served1 - served0, kept, finds_held);
	/* THE WORK: an ask looks at no segment the trace does not keep */
	CK(finds_held <= asks * kept);
	if (!traced) {
		CK(finds_held == 0);
		CK(served1 == served0);
	} else {
		/* THE ANSWERS: every offset a reached instruction starts at is served, from the record at it, and found by the seek */
		CK(kept >= 1);
		CK(served1 - served0 == asks - notc);
		CK(asks - notc == 6u);          /* call, xor, syscall, ret; mov, ret: and nothing else */
	}
}

int main(void)
{
	static uint8_t b[SIZE];
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;

	image(b);
	memset(&ei, 0, sizeof ei);
	if (!kgenome_elf_image_parse(kof_buf_make(b, SIZE), itab_elf(&ei), &o) || o.arch != KGENOME_ARCH_X86_64) {
		printf("FAIL: the image does not parse\n");
		return 1;
	}
	o.file_header = &ei;

	/* a walk with its trace: one segment kept, a miss looks at it alone */
	wk = kgenome_diag_walk_new();
	CK(wk != NULL);
	CK(kgenome_diag_walk_ensure(wk, &o, b, SIZE, 1));
	CK(wk->tr != NULL);
	ask_all(wk, "trace", 1);
	/* the same walk with its trace given back (an eviction): no segment is kept, no ask looks at one */
	kgenome_diag_walk_trim(wk);
	CK(wk->tr == NULL);
	ask_all(wk, "trace given back", 0);
	kgenome_diag_walk_free(wk);

	/* a walk made without a trace (refused or not asked for) */
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ensure(wk, &o, b, SIZE, 0));
	CK(wk->tr == NULL);
	ask_all(wk, "no trace", 0);
	kgenome_diag_walk_free(wk);

	if (fails) {
		printf("walk_held_segs: %d FAIL\n", fails);
		return 1;
	}
	printf("walk_held_segs: ok\n");
	return 0;
}
