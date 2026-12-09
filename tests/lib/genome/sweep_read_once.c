/*
 * sweep_read_once - the sweep reads each instruction of the walk's trace ONCE (E25, step 5a; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần").
 *
 * THE DEFECT (M, histogram e25/cntout_pre, sigs database: walk_held max 232): two readers of the sweep asked the trace for an instruction they had
 * already read. (1) A loop: a round after the first sweeps again from a loop head, and every block from there was fetched again (`L` below: the head
 * block's five instructions read twice). (2) A call: the cursor reads the callee's first instruction at every call (is it a pop: a getpc callee keeps
 * every register), so a callee called from n places was read n times besides its own sweep (`G` below: 0x87 read at each of the two calls).
 *
 * WHAT IS HELD TO. The trace's served count after the scan (the sweep runs while the walk is made, S4) is the number of distinct instructions the
 * sweep reads, and the answer is the one it was: the nodes (count, places, numbers) equal those of the same scan with the trace not kept, where the
 * cursor decodes and nothing is counted.
 *
 * WHY THE OLD TESTS MISSED IT: (c) the sweep's tests check the nodes and links it makes, never how often an instruction was read for them; a second
 * read gives the same answer.
 */

#include <kgenome.h>
#include <phenotype/diag_private.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../info_itab.h"

static int fails;

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

static void w16(uint8_t *b, unsigned at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *b, unsigned at, uint32_t v) { w16(b, at, (uint16_t)v); w16(b, at + 2, (uint16_t)(v >> 16)); }
static void w64(uint8_t *b, unsigned at, uint64_t v) { w32(b, at, (uint32_t)v); w32(b, at + 4, (uint32_t)(v >> 32)); }

#define BASE  0x400000u
#define CODE  0x78u
#define SIZE  0x200u

/* An x86-64 ELF, one RWX PT_LOAD over the file, `code` at the entry, filler after it. */
static void image(uint8_t *b, const uint8_t *code, unsigned n)
{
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
	memcpy(b + CODE, code, n);
	for (i = CODE + n; i < SIZE; i++)
		b[i] = 0xcc;
}

/* The scan of the syscall route over `code`, on a walk of its own: the served count of that walk's trace, the scan's node count and a digest of its
 * nodes (place, capability, number). `trace` 0: the walk keeps no trace (its cap is one byte), the cursor decodes. */
static unsigned scan_of_b(const uint8_t *code, unsigned n, int trace, uint64_t max_bytes, unsigned long long *served, unsigned long long *digest,
			  enum kgenome_status *st);

static unsigned scan_of(const uint8_t *code, unsigned n, int trace, unsigned long long *served, unsigned long long *digest)
{
	return scan_of_b(code, n, trace, 0, served, digest, NULL);
}

static unsigned scan_of_b(const uint8_t *code, unsigned n, int trace, uint64_t max_bytes, unsigned long long *served, unsigned long long *digest,
			  enum kgenome_status *st)
{
	static uint8_t b[SIZE];
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	struct kgenome_budget bud;
	unsigned cnt = 0, i;

	image(b, code, n);
	memset(&ei, 0, sizeof ei);
	*served = 0;
	*digest = 0;
	if (!kgenome_elf_image_parse(kof_buf_make(b, SIZE), itab_elf(&ei), &o) || o.arch != KGENOME_ARCH_X86_64) {
		printf("  FAIL: the image does not parse\n");
		fails++;
		return 0;
	}
	o.file_header = &ei;
	wk = kgenome_diag_walk_new();
	CK(wk != NULL);
	if (!trace)
		kgenome_diag_walk_set_cap(wk, 1u);
	memset(&in, 0, sizeof in);
	in.walk = wk;
	if (max_bytes) {
		kgenome_budget_default(&bud, SIZE, kgenome_diag_code_bytes(&o, SIZE));
		bud.max_bytes = max_bytes;
		in.budget = &bud;
	}
	s = kgenome_diag_scan_with_inputs(&o, b, SIZE, KGENOME_DIAG_RUN_SYSCALL, &in);
	if (!max_bytes) {
		CK(s != NULL);
		CK(kgenome_diag_walk_runs(wk) == 1u);
	}
	if (st)
		*st = s ? kgenome_diag_scan_status(s) : KGENOME_NOMEM;
	*served = kgenome_diag_walk_held_count(wk, NULL);
	if (s) {
		cnt = kgenome_diag_scan_count(s);
		for (i = 0; i < cnt; i++) {
			const struct kgenome_diag_hit *h = kgenome_diag_scan_at(s, i);

			if (h)
				*digest = *digest * 1000003ull + h->at * 31ull + h->cap * 7ull + h->attr;
		}
		kgenome_diag_scan_free(s);
	}
	kgenome_diag_walk_free(wk);
	return cnt;
}

static void t_case(const char *tag, const uint8_t *code, unsigned n, unsigned long long distinct)
{
	unsigned long long served, served_dec, dg, dg_dec;
	const unsigned cnt = scan_of(code, n, 1, &served, &dg);
	const unsigned cnt_dec = scan_of(code, n, 0, &served_dec, &dg_dec);

	printf("  %s: served %llu (distinct %llu), nodes %u (decoded %u)\n", tag, served, distinct, cnt, cnt_dec);
	CK(cnt > 0);
	CK(served == distinct);         /* THE ROW: once per instruction */
	CK(cnt == cnt_dec);             /* and the same answer as the decoding cursor's */
	CK(dg == dg_dec);
}

/*
 * E26-LEDGER-OVER (E27, RED on the E26 tree): THE WALK AND THE ROUTES MADE WITH IT SHARE ONE ALLOWANCE. The engine registers the routes' budget (its room)
 * before the walk exists and holds the walk on a ledger of the same room; the routes' scan ran on the whole room although the walk had taken part of it,
 * so the two together passed it (corp300 019: ledger_peak 146.5 MB over ledger_max 134.2 MB). Held to: at every allowance M of a sweep, what the walk's
 * ledger and the routes' product held at their peaks together is at most M, and a product cut by it is said (the adopting scan is not OK). Old tests
 * missed it: (b) the routes' budget and the walk's ledger were never given one allowance smaller than both needs. GREEN since E28 (kgenome_diag_walk_prod_make:
 * the routes get the registered room less the walk's peak).
 */
static enum kgenome_status shared_st;    /* the adopting scan's status of the last shared_once */

static uint64_t shared_once(const uint8_t *code, unsigned n, uint64_t m, uint64_t *walk_peak, uint64_t *prod_peak)
{
	static uint8_t b[SIZE];
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_routes r;
	struct kgenome_diag_inputs in;
	struct kgenome_budget bud;
	struct kgenome_ledger lg;
	struct kgenome_diag_scan *s;

	image(b, code, n);
	memset(&ei, 0, sizeof ei);
	*walk_peak = *prod_peak = 0;
	if (!kgenome_elf_image_parse(kof_buf_make(b, SIZE), itab_elf(&ei), &o))
		return 0;
	o.file_header = &ei;
	wk = kgenome_diag_walk_new();
	kgenome_ledger_init(&lg, m);
	kgenome_diag_walk_hold_ledger(wk, &lg);
	memset(&r, 0, sizeof r);
	r.run = KGENOME_DIAG_RUN_SYSCALL | KGENOME_DIAG_RUN_SYMBOL;
	kgenome_budget_default(&r.budget, SIZE, kgenome_diag_code_bytes(&o, SIZE));
	r.budget.max_bytes = m;
	(void)kgenome_diag_walk_routes(wk, &r);
	(void)kgenome_diag_walk_ensure(wk, &o, b, SIZE, 0);
	*walk_peak = lg.peak;
	memset(&in, 0, sizeof in);
	in.walk = wk;
	bud = r.budget;
	bud.max_bytes = m > lg.used + 1u ? m - lg.used : 1u;      /* (the engine's ask after the walk: its room, kb.max_bytes) */
	in.budget = &bud;
	s = kgenome_diag_scan_with_inputs(&o, b, SIZE, KGENOME_DIAG_RUN_SYSCALL, &in);
	shared_st = KGENOME_NOMEM;
	if (s) {
		(void)kgenome_diag_scan_bytes(s, prod_peak);
		shared_st = kgenome_diag_scan_status(s);
		kgenome_diag_scan_free(s);
	}
	kgenome_diag_walk_free(wk);
	return *walk_peak + *prod_peak;
}

static void t_shared_allowance(const uint8_t *code, unsigned n)
{
	uint64_t w, p, sum, m, top, p0;
	unsigned over = 0, silent = 0;

	sum = shared_once(code, n, 64u << 20, &w, &p);
	p0 = p;
	printf("  shared allowance: walk %llu + routes %llu = %llu bytes unbounded\n", (unsigned long long)w, (unsigned long long)p, (unsigned long long)sum);
	CK(w > 0 && p > 0);
	top = sum + sum / 4u;
	for (m = sum / 4u; m <= top; m += sum / 64u + 1u) {
		if (shared_once(code, n, m, &w, &p) > m && !over++)
			printf("  E26-LEDGER-OVER: allowance %llu, walk %llu + routes %llu\n", (unsigned long long)m, (unsigned long long)w, (unsigned long long)p);
		if (p < p0 && shared_st == KGENOME_OK && !silent++)    /* the routes were refused room: the scan must say so (rule 4) */
			printf("  routes cut silently: allowance %llu, routes %llu of %llu\n", (unsigned long long)m, (unsigned long long)p, (unsigned long long)p0);
	}
	CK(over == 0);
	CK(silent == 0);
}

int main(void)
{
	/* L: a loop whose back edge changes what a register holds at its head (edi: nothing on the way in, the socket's descriptor around the loop), so the
	 * sweep goes round twice from the head */
	static const uint8_t loop[] = {
		0x31, 0xff,                     /* 0x78 xor edi, edi */
		0xb8, 0x29, 0x00, 0x00, 0x00,   /* 0x7a mov eax, 41 (socket) <- head */
		0x0f, 0x05,                     /* 0x7f syscall */
		0x89, 0xc7,                     /* 0x81 mov edi, eax */
		0x85, 0xc0,                     /* 0x83 test eax, eax */
		0x75, 0xf3,                     /* 0x85 jnz 0x7a */
		0xc3,                           /* 0x87 ret */
	};
	/* G: a getpc callee called twice before the syscall */
	static const uint8_t getpc[] = {
		0xe8, 0x0a, 0x00, 0x00, 0x00,   /* 0x78 call 0x87 */
		0xe8, 0x05, 0x00, 0x00, 0x00,   /* 0x7d call 0x87 */
		0x31, 0xc0,                     /* 0x82 xor eax, eax */
		0x0f, 0x05,                     /* 0x84 syscall */
		0xc3,                           /* 0x86 ret */
		0x5f,                           /* 0x87 pop rdi */
		0x57,                           /* 0x88 push rdi */
		0xc3,                           /* 0x89 ret */
	};

	t_case("loop", loop, sizeof loop, 7u);
	/* REV-SWEEP-REREAD (E26, RED before the fix): under a ceiling that refuses the room to keep the loop's instructions, a later round read the head block
	 * again from the trace (a fallback re-read). Now a refused keep ends that function's rounds after the first, said TRUNCATED: every instruction is
	 * read at most once at EVERY ceiling, and a scan whose answer is not the unbounded one says it is not complete. Old tests missed it: (b) no test swept
	 * the ceiling across the sweep's keep. */
	{
		unsigned long long served, dg, served0, dg0;
		const unsigned cnt0 = scan_of(loop, sizeof loop, 1, &served0, &dg0);
		uint64_t mb;
		unsigned over = 0, cut = 0;

		for (mb = 256; mb <= 256u * 1024u; mb += mb < 16384u ? 64u : 1024u) {
			enum kgenome_status st = KGENOME_OK;
			const unsigned cnt = scan_of_b(loop, sizeof loop, 1, mb, &served, &dg, &st);

			if (served > 7u) {
				if (!over++)
					printf("  REV-SWEEP-REREAD: at %llu bytes the trace served %llu of 7 instructions\n", (unsigned long long)mb, served);
			}
			if ((cnt != cnt0 || dg != dg0) && st == KGENOME_OK)
				cut++;
		}
		CK(over == 0);          /* THE ROW: never a second read */
		CK(cut == 0);           /* a different answer is said (not OK) */
	}
	t_case("getpc callee", getpc, sizeof getpc, 5u);
	t_shared_allowance(loop, sizeof loop);       /* the caller's five (the callee is not part of its sweep unit: it is outside its span) */
	if (fails) {
		printf("sweep_read_once: %d FAIL\n", fails);
		return 1;
	}
	printf("sweep_read_once: ok\n");
	return 0;
}
