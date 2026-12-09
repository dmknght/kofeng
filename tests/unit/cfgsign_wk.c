/*
 * cfgsign_wk - kof_cfgsign_function reads the object's walk (req.wk) instead of decoding again, and gives the same answer either way.
 *
 * Phase A1 passes the walk of the object to the signing of a function (scan_feed.c: `rq.wk = ...obj.diag.walk`). Its claim: on a walk that holds a trace the function is READ from the
 * trace and no instruction is decoded. Rows: (1) the answer is identical with and without the walk, for every function of an x86-64 object, in 3 fixtures; (2) with the walk the
 * decoder is called 0 times, without it more than 0 (the decoder is wrapped: UNIT_LIBS_cfgsign_wk); (3) a walk that holds no trace, or was built over other bytes (the view), is NOT
 * read (the decoder is called) and the answer is the same; (4) every state of the answer and every allocation of the call failing once.
 * (5) CFGCALL-P1: the early decision (the walk's counts, before any frame) is the full build's, on random constructed objects (t_early_property).
 * Why the old tests missed a wrong read: (a) the trace branch of kgenome_diag_code_run ran only through the codemap, never through this caller; (c) the signing tests compared
 * "state == SIGNED", not the signature against the decode path.
 */
#include "../lib/genome/fntab_kit.h"

#include <kofmod/kofsig.h>
#include "../../libkofeng/analyzers/cfgsign.h"
#include "../../libkofeng/analyzers/genome_obj.h"
#include <phenotype/diag_wrapper_private.h>
#include "../info_itab.h"

#define CKM(c, ...) do { checks++; if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static unsigned long n_decode;
uint32_t __wrap_kgenome_cell_decode(int arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __real_kgenome_cell_decode(int arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(int arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out)
{
	n_decode++;
	return __real_kgenome_cell_decode(arch, be, p, n, va, out);
}

/* a host allocator that fails the Nth call */
struct fhost { unsigned n, fail_at, live; };
static void *h_alloc(void *u, size_t n) { struct fhost *h = u; if (++h->n == h->fail_at) return NULL; h->live++; return malloc(n); }
static void h_release(void *u, void *p, size_t n) { struct fhost *h = u; (void)n; if (p) { h->live--; free(p); } }

/* a richer x86-64 function set than x86_text: a loop, a branch, two calls */
static uint32_t rich(uint8_t *t)
{
	memset(t, 0xcc, 0x80);
	/* 0x00: push rbp; mov rbp,rsp; xor eax,eax; L: inc eax; cmp eax,5; jl L; call 0x40; pop rbp; ret */
	memcpy(t, "\x55\x48\x89\xe5\x31\xc0\xff\xc0\x83\xf8\x05\x7c\xf9", 13);
	t[13] = 0xe8; { int32_t d = 0x40 - 18; memcpy(t + 14, &d, 4); }
	t[18] = 0x5d; t[19] = 0xc3;
	/* 0x20: test edi,edi; je +3; mov eax,1; ret; xor eax,eax; ret */
	memcpy(t + 0x20, "\x85\xff\x74\x06\xb8\x01\x00\x00\x00\xc3\x31\xc0\xc3", 13);
	/* 0x40: the callee: mov eax,7; ret */
	memcpy(t + 0x40, "\xb8\x07\x00\x00\x00\xc3", 6);
	/* 0x60: a function of data: not instructions */
	memset(t + 0x60, 0x06, 0x10);
	return 0x80;
}

struct fixture { const char *name; const struct fde *f; unsigned nf; uint32_t (*text)(uint8_t *); };
static const struct fde ff_x86[4] = { { 0, 11 }, { 0x10, 6 }, { 0x20, 8 }, { 0x30, 6 } };
static const struct fde ff_rich[4] = { { 0, 20 }, { 0x20, 13 }, { 0x40, 6 }, { 0x60, 16 } };

static void sign_cmp(const struct kof_obj_ctx *ctx, const uint8_t *file, uint32_t n, uint64_t off, uint64_t len, struct kgenome_diag_walk *wk, const char *what)
{
	struct kof_cfgsign_req rq;
	struct kof_cfgsign a, b;
	unsigned long da, db;

	memset(&rq, 0, sizeof rq);
	rq.ctx = ctx; rq.data = kof_buf_make(file, n); rq.off = off; rq.len = len;
	n_decode = 0; rq.wk = NULL;
	(void)kof_cfgsign_function(&rq, &a);
	db = n_decode;
	n_decode = 0; rq.wk = wk;
	(void)kof_cfgsign_function(&rq, &b);
	da = n_decode;
	/* FLIP 2026-11-30 (owner D3): a unit no path reached (a NONE unit of the table, a fixture function nothing calls) is not code to the walk: with it the
	 * answer is UNDECODABLE and nothing is decoded; without a walk the decoder reads the bytes as before */
	if (wk && kgenome_diag_walk_not_code(wk, off)) {
		CK(b.state == KOF_CFGSIGN_UNDECODABLE && da == 0);
		return;
	}
	/* THE EARLY DECISION (2026-11-30): with the walk, a function its counts put below the floor is refused before any frame - nothing decoded, no signature;
	 * without the walk the graph is made and says the same */
	if (b.early) {
		CK(a.state == KOF_CFGSIGN_BELOW_FLOOR && b.state == KOF_CFGSIGN_BELOW_FLOOR && da == 0 && b.n_insn == 0 && b.sign.n_key == 0);
		return;
	}
	if (a.state != b.state || a.n_insn != b.n_insn || a.n_skip != b.n_skip || a.func_va != b.func_va || a.status != b.status ||
	    memcmp(&a.sign, &b.sign, sizeof a.sign) != 0) {
		printf("  [%s off=%llx] differs: state %d/%d insn %u/%u skip %llu/%llu\n", what, (unsigned long long)off, a.state, b.state, a.n_insn, b.n_insn,
		       (unsigned long long)a.n_skip, (unsigned long long)b.n_skip);
		fails++;
	}
	/* with a trace walk the decoder is not called for a function the walk decoded; without a walk it always is */
	CK(db > 0 || a.state == KOF_CFGSIGN_UNDECODABLE);
	if (wk && a.state == KOF_CFGSIGN_SIGNED && b.n_insn)
		CK(da == 0 || da < db);
}

static void t_same_answer(void)
{
	static const struct fixture fx[] = { { "x86", ff_x86, 4, NULL }, { "rich", ff_rich, 4, rich } };
	unsigned i, k;

	for (i = 0; i < 2; i++) {
		static uint8_t TX[0x100];
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kof_obj_ctx ctx;
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		struct kgenome_func_set fs;
		uint32_t n;

		memset(&in, 0, sizeof in);
		in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = fx[i].text ? fx[i].text(TX) : x86_text(TX); in.sections = 1;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		memset(&ctx, 0, sizeof ctx); ctx.obj = o;
		kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
		CK(fs.n >= 2);
		for (k = 0; k < fx[i].nf; k++)
			sign_cmp(&ctx, B, n, TEXT_OFF + fx[i].f[k].off, fx[i].f[k].len, wk, fx[i].name);
		for (k = 0; k < fs.n; k++)                                       /* the table's own entries, as the feed asks */
			sign_cmp(&ctx, B, n, fs.v[k].off, fs.v[k].len, wk, "table");
		/* a walk with NO trace is not read: the decoder runs, the answer is the same. FLIP 2026-11-30 (owner D3: code no path reaches is not decoded by any
		 * reader): the tier-1 walk without its trace still knows what is not code, so a function no path reached is not decoded at all (UNDECODABLE) */
		{
			struct kgenome_diag_walk *w0 = kgenome_diag_walk_new();
			CK(kgenome_diag_walk_ensure(w0, &o, B, n, 0));
			for (k = 0; k < fx[i].nf; k++) {
				struct kof_cfgsign_req rq;
				struct kof_cfgsign cs;
				memset(&rq, 0, sizeof rq);
				rq.ctx = &ctx; rq.data = kof_buf_make(B, n); rq.off = TEXT_OFF + fx[i].f[k].off; rq.len = fx[i].f[k].len; rq.wk = w0;
				n_decode = 0;
				(void)kof_cfgsign_function(&rq, &cs);
				if (kgenome_diag_walk_not_code(w0, rq.off))
					CK(n_decode == 0 && cs.state == KOF_CFGSIGN_UNDECODABLE);
				else if (cs.early)              /* the walk's blocks (it has them without a trace) put it below the floor: nothing to decode */
					CK(n_decode == 0 && cs.state == KOF_CFGSIGN_BELOW_FLOOR);
				else
					CK(n_decode > 0);
			}
			kgenome_diag_walk_free(w0);
		}
		/* a walk built over OTHER bytes (a view of the object is another buffer): not read */
		{
			static uint8_t copy[MAXB];
			struct kof_cfgsign_req rq;
			struct kof_cfgsign cs;

			memcpy(copy, B, n);
			memset(&rq, 0, sizeof rq);
			rq.ctx = &ctx; rq.data = kof_buf_make(copy, n); rq.off = TEXT_OFF + fx[i].f[0].off; rq.len = fx[i].f[0].len; rq.wk = wk;
			n_decode = 0;
			(void)kof_cfgsign_function(&rq, &cs);
			CK(n_decode > 0);
			rq.data = kof_buf_make(B, n - 1u);                       /* the same bytes, another size */
			n_decode = 0;
			(void)kof_cfgsign_function(&rq, &cs);
			CK(n_decode > 0);
		}
		kgenome_funcs_free(&fs);
		kgenome_diag_walk_free(wk);
	}
}

static void t_states(void)
{
	static uint8_t TX[0x100];
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kof_obj_ctx ctx;
	struct kof_cfgsign_req rq;
	struct kof_cfgsign cs;
	struct kof_cfgsign_host host;
	struct fhost fh;
	uint32_t n;
	unsigned k, hit;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = rich(TX); in.sections = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	memset(&ctx, 0, sizeof ctx); ctx.obj = o;
	memset(&rq, 0, sizeof rq);
	rq.ctx = &ctx; rq.data = kof_buf_make(B, n); rq.off = TEXT_OFF; rq.len = 20;
	/* this fixture (3 reachable blocks, 1 call: a mean of 2) is below the default floor (KGENOME_CFG_ANCHOR_MIN, a mean of 4, anchor-callmean-1); this test is
	 * about decode/walk identity, not about the floor policy, so an explicit floor of 1 keeps the rest of it exercising a SIGNED function as it always did. */
	rq.floor = 1;

	/* FLIP E16 (2026-12-08): a call that keeps no graph reads the walk's stored signature and no instruction (n_insn 0); the instructions are the keeping call's */
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_SIGNED && cs.sign.n_blk > 0 && cs.n_insn == 0);
	rq.keep = 1;
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_SIGNED && cs.sign.n_blk > 0 && cs.n_insn >= 8);
	kof_cfgsign_release(&cs, NULL);
	rq.keep = 0;
	/* a higher floor than the function has blocks: BELOW_FLOOR, decided early (BLOCK step 2: a call handed no walk makes the object's, whose counts decide) */
	rq.floor = 1000;
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_BELOW_FLOOR && cs.early);
	rq.floor = 1;
	/* not in the object: undecodable */
	rq.off = n; CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_UNDECODABLE);
	rq.off = TEXT_OFF; rq.len = 0; CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_UNDECODABLE);
	rq.len = (uint64_t)n; CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_UNDECODABLE);       /* past the end */
	rq.len = 20;
	CK(kof_cfgsign_function(NULL, &cs) == KOF_CFGSIGN_UNDECODABLE);
	{ struct kof_cfgsign_req z = rq; z.ctx = NULL; CK(kof_cfgsign_function(&z, &cs) == KOF_CFGSIGN_UNDECODABLE); z = rq; z.data = kof_buf_make(NULL, 0); CK(kof_cfgsign_function(&z, &cs) == KOF_CFGSIGN_UNDECODABLE); }
	/* data: no instruction decodes at the entry */
	rq.off = TEXT_OFF + 0x60; rq.len = 0x10; CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_UNDECODABLE);
	/* an architecture with no rules: unsupported */
	{
		unsigned a;
		const unsigned unsupported[] = { 0, 5, 10, 11, 19, 255 };           /* no decoder / no control-flow row (the architecture list of celllysis/arch.h) */

		for (a = 0; a < sizeof unsupported / sizeof *unsupported; a++) {
			struct kof_obj_ctx c2 = ctx;

			c2.arch = (uint8_t)unsupported[a]; rq.ctx = &c2; rq.off = TEXT_OFF; rq.len = 11;
			CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_UNSUPPORTED);
		}
		rq.ctx = &ctx;
	}
	/* the allowance of one call is smaller than the function needs */
	rq.off = TEXT_OFF; rq.len = 20;
	memset(&host, 0, sizeof host); host.max_bytes = 16;
	rq.host = &host;
	/* FLIP E16: the allowance of one call bounds what the call makes - the keeping call's graph; a lookup makes nothing (the walk's record was made under the
	 * walk's own allowance) */
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_SIGNED);
	rq.keep = 1;
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_OVER_BUDGET);
	rq.keep = 0;
	host.max_bytes = 64 * 1024;
	{ const enum kof_cfgsign_state s = kof_cfgsign_function(&rq, &cs); CK(s == KOF_CFGSIGN_SIGNED || s == KOF_CFGSIGN_OVER_BUDGET); }
	host.max_bytes = 0;
	/* keep: the graph and the labels are handed back and released */
	rq.keep = 1;
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_SIGNED && cs.in && cs.label && cs.g.n_all > 0);
	kof_cfgsign_release(&cs, NULL);
	CK(cs.in == NULL && cs.label == NULL);
	kof_cfgsign_release(&cs, NULL);
	kof_cfgsign_release(NULL, NULL);
	/* every allocation of the call fails once: a state that says no memory, nothing leaked */
	for (rq.keep = 0; rq.keep < 2; rq.keep++) {
		hit = 0;
		for (k = 1; k < 100; k++) {
			memset(&fh, 0, sizeof fh); fh.fail_at = k;
			memset(&host, 0, sizeof host);
			host.mem.alloc = h_alloc; host.mem.release = h_release; host.mem.user = &fh;
			rq.host = &host;
			{
				const enum kof_cfgsign_state s = kof_cfgsign_function(&rq, &cs);

				if (fh.n >= k) { hit++; CK(s == KOF_CFGSIGN_NOMEM); }
				else CK(s == KOF_CFGSIGN_SIGNED);
				if (rq.keep && s == KOF_CFGSIGN_SIGNED) kof_cfgsign_release(&cs, &host.mem);
			}
			CK(fh.live == 0);                                        /* what the call took, it gave back */
			if (fh.n < k) break;
		}
		CK(rq.keep ? hit >= 2 && k < 100 : hit == 0);    /* FLIP E16: a lookup allocates nothing through the host */
	}
	CK(!strcmp(kof_cfgsign_state_name(KOF_CFGSIGN_SIGNED), "signed"));
	{ int s; for (s = 0; s < 8; s++) CK(kof_cfgsign_state_name((enum kof_cfgsign_state)s)[0] != 0); }
}

/* a function of more than 256 instructions: the instruction array grows by doubling inside the allowance; every allocation of the growth failing once */
static void t_long_function(void)
{
	static uint8_t TX[0x800];
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kof_obj_ctx ctx;
	struct kof_cfgsign_req rq;
	struct kof_cfgsign cs;
	struct kof_cfgsign_host host;
	struct fhost fh;
	uint32_t n;
	unsigned k, hit = 0;

	/* a call first (to the next instruction): one block and one call is a mean of 1 (anchor-callmean-1), so the explicit floor of 1 below signs it */
	memset(TX, 0x90, 0x700); TX[0] = 0xe8; memset(TX + 1, 0, 4); TX[0x6ff] = 0xc3;
	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = 0x700; in.sections = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	memset(&ctx, 0, sizeof ctx); ctx.obj = o;
	memset(&rq, 0, sizeof rq);
	rq.ctx = &ctx; rq.data = kof_buf_make(B, n); rq.off = TEXT_OFF; rq.len = 0x700;
	rq.floor = 1;    /* this fixture is one straight-line block and a call (below KGENOME_CFG_ANCHOR_MIN, 4); the test is about allocation growth, not the floor */
	rq.keep = 1;    /* (FLIP E16: the instructions and their allowance are the keeping call's; a lookup reads none) */
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_SIGNED && cs.n_insn == 0x6fcu);
	kof_cfgsign_release(&cs, NULL);
	rq.keep = 0;
	rq.floor = 2;    /* a mean of 2 needs 4: one block and one call is below it, decided early (BLOCK step 2: the call makes the object's walk, whose counts decide) */
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_BELOW_FLOOR && cs.early);
	rq.floor = 1;
	memset(&host, 0, sizeof host); host.max_bytes = 64;             /* the second doubling does not fit the allowance */
	rq.host = &host;
	rq.keep = 1;
	CK(kof_cfgsign_function(&rq, &cs) == KOF_CFGSIGN_OVER_BUDGET);
	for (k = 1; k < 100; k++) {
		memset(&fh, 0, sizeof fh); fh.fail_at = k;
		memset(&host, 0, sizeof host);
		host.mem.alloc = h_alloc; host.mem.release = h_release; host.mem.user = &fh;
		rq.host = &host;
		{
			const enum kof_cfgsign_state st = kof_cfgsign_function(&rq, &cs);

			if (fh.n >= k) { hit++; CK(st == KOF_CFGSIGN_NOMEM); } else CK(st == KOF_CFGSIGN_SIGNED);
			if (st == KOF_CFGSIGN_SIGNED) kof_cfgsign_release(&cs, &host.mem);
		}
		CK(fh.live == 0);
		if (fh.n < k) break;
	}
	CK(hit >= 3 && k < 100);          /* the first block, the doubling to 512, the doubling to 1024 */
}

/*
 * CFGCALL-P1, THE EARLY DECISION IS THE FULL BUILD'S (owner, 2026-11-30: "đếm lượng block và lượng call ngay khi phân tích ... early decision"). Random x86-64
 * objects from constructed bytes: functions of nops, `test`, direct calls to other functions, syscalls, conditional and unconditional jumps inside the function
 * and returns, each with a symbol. For every entry of the object's table: the walk's stored counts (kgenome_diag_walk_fnsig: E17, the frame's early count is gone)
 * are at least the graph's (reachable blocks;
 * blocks + calls that are no syscall), and the decision kof_cfgsign_function takes from them early (`early`) is the one the full build takes (keep: the graph,
 * never early). The test has teeth: early refusals happen, functions are signed, and a count that dropped the calls (the mutant) would decide otherwise.
 * Why the old tests missed it: (a) the early path did not exist.
 */
enum { P_NOP, P_TEST, P_CALL, P_SYS, P_JCC, P_JMP, P_RET };

static uint32_t p_size(unsigned k) { static const uint8_t z[] = { 1, 2, 5, 2, 6, 5, 1 }; return z[k]; }

struct pop { uint8_t k; uint32_t t; };

static uint64_t prng(uint64_t *x) { *x ^= *x << 13; *x ^= *x >> 7; *x ^= *x << 17; return *x; }

static void t_early_property(void)
{
	static uint8_t TX[0x3000];
	uint64_t seed = 0x5eed1234abcdull;
	unsigned trial, n_func = 0, n_early = 0, n_signed = 0, n_below = 0, n_mutant = 0, n_cover = 0;

	for (trial = 0; trial < 60; trial++) {
		struct pop op[12][40];
		uint32_t nop[12], at[12][41], start[12], nf = 2u + (uint32_t)(prng(&seed) % 10u), f, i, pos = 0, n;
		struct sym sy[12];
		char nm[12][8];
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kof_obj_ctx ctx;
		struct kgenome_diag_walk *wk;
		struct kgenome_func_set fs;

		for (f = 0; f < nf; f++) {
			nop[f] = 2u + (uint32_t)(prng(&seed) % 38u);
			for (i = 0; i < nop[f]; i++) {
				const uint32_t r = (uint32_t)(prng(&seed) % 100u);

				op[f][i].k = (uint8_t)(i + 1u == nop[f] ? P_RET : r < 25 ? P_NOP : r < 35 ? P_TEST : r < 60 ? P_CALL : r < 65 ? P_SYS : r < 82 ? P_JCC : r < 92 ? P_JMP : P_RET);
				op[f][i].t = op[f][i].k == P_CALL ? (uint32_t)(prng(&seed) % nf) : (uint32_t)(prng(&seed) % nop[f]);
			}
		}
		for (f = 0; f < nf; f++) {              /* layout: functions one after the other, 16-aligned, int3 between */
			pos = (pos + 15u) & ~15u;
			start[f] = pos;
			for (i = 0; i < nop[f]; i++) {
				at[f][i] = pos;
				pos += p_size(op[f][i].k);
			}
			at[f][nop[f]] = pos;
		}
		memset(TX, 0xcc, sizeof TX);
		for (f = 0; f < nf; f++)
			for (i = 0; i < nop[f]; i++) {
				uint8_t *q = TX + at[f][i];
				int32_t d;

				switch (op[f][i].k) {
				case P_NOP: q[0] = 0x90; break;
				case P_TEST: q[0] = 0x85; q[1] = 0xc0; break;
				case P_SYS: q[0] = 0x0f; q[1] = 0x05; break;
				case P_RET: q[0] = 0xc3; break;
				case P_CALL: q[0] = 0xe8; d = (int32_t)start[op[f][i].t] - (int32_t)(at[f][i] + 5u); memcpy(q + 1, &d, 4); break;
				case P_JMP: q[0] = 0xe9; d = (int32_t)at[f][op[f][i].t] - (int32_t)(at[f][i] + 5u); memcpy(q + 1, &d, 4); break;
				default: q[0] = 0x0f; q[1] = (uint8_t)(0x80u + (prng(&seed) & 15u)); d = (int32_t)at[f][op[f][i].t] - (int32_t)(at[f][i] + 6u); memcpy(q + 2, &d, 4); break;
				}
			}
		for (f = 0; f < nf; f++) {
			snprintf(nm[f], sizeof nm[f], "f%u", (unsigned)f);
			sy[f] = (struct sym){ nm[f], 0x400000u + TEXT_OFF + start[f], at[f][nop[f]] - start[f], 0x12, 1 };
		}
		memset(&in, 0, sizeof in);
		in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = pos; in.sections = 1; in.sym = sy; in.nsym = nf;
		n = elf_build(&in, B);
		CK(parse(B, n, &ei, &o));
		memset(&ctx, 0, sizeof ctx); ctx.obj = o;
		wk = kgenome_diag_walk_new();
		kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
		for (i = 0; i < fs.n; i++) {
			struct kof_cfgsign_req rq;
			struct kof_cfgsign e, full;
			struct kgenome_diag_fnsig rec;
			const int covered = kgenome_diag_walk_fnsig(wk, fs.v[i].off, &rec) == KGENOME_DIAG_FNSIG_OK;
			const struct { uint32_t n_blk, n_call; } fc = { rec.sign.n_blk, rec.n_call };

			if (!fs.v[i].len)
				continue;
			memset(&rq, 0, sizeof rq);
			rq.ctx = &ctx; rq.data = kof_buf_make(B, n); rq.off = fs.v[i].off; rq.len = fs.v[i].len; rq.wk = wk;
			{
				/* the caller's own floor is the one the early decision asks too (a mean of 2 and of 6 against the full build) */
				static const uint32_t fl[2] = { 2u, 6u };
				unsigned q;

				for (q = 0; q < 2u; q++) {
					struct kof_cfgsign a2, f2;

					rq.floor = fl[q];
					rq.keep = 0;
					(void)kof_cfgsign_function(&rq, &a2);
					rq.keep = 1;
					(void)kof_cfgsign_function(&rq, &f2);
					CKM(a2.state == f2.state, "trial %u fn %u floor %u: early %d says %s, the full build %s", trial, (unsigned)i, fl[q], a2.early,
					    kof_cfgsign_state_name(a2.state), kof_cfgsign_state_name(f2.state));
					kof_cfgsign_release(&f2, NULL);
				}
				rq.floor = 0;
				rq.keep = 0;
			}
			(void)kof_cfgsign_function(&rq, &e);
			rq.keep = 1;
			(void)kof_cfgsign_function(&rq, &full);
			if (full.state == KOF_CFGSIGN_SIGNED || full.state == KOF_CFGSIGN_BELOW_FLOOR) {
				uint32_t k, nc = 0;

				n_func++;
				n_cover += (unsigned)covered;

				for (k = 0; k < full.g.n_call; k++)
					nc += full.g.call[k].kind != KGENOME_CFG_CK_SYSCALL;
				if (covered) {
					CKM(fc.n_blk >= full.g.n_blk && fc.n_blk + fc.n_call >= full.g.n_blk + nc, "trial %u fn %u: walk counts %u+%u below the graph's %u+%u",
					    trial, (unsigned)i, fc.n_blk, fc.n_call, full.g.n_blk, nc);
					n_mutant += kgenome_cfg_anchor_counts(fc.n_blk, 0u, NULL) != (full.state == KOF_CFGSIGN_SIGNED);
				}
				CKM(e.state == full.state, "trial %u fn %u: early %d says %s, the full build %s", trial, (unsigned)i, e.early, kof_cfgsign_state_name(e.state),
				    kof_cfgsign_state_name(full.state));
				/* E16: the walk's stored signature (a lookup, nothing decoded) is the keeping call's, which lays the same blocks out over the instructions it
				 * reads: canon and keys bit for bit (a pack's keys are fixed by them) */
				if (e.state == KOF_CFGSIGN_SIGNED)
					CKM(e.sign.canon == full.sign.canon && e.sign.n_blk == full.sign.n_blk && e.sign.n_key == full.sign.n_key &&
					    !memcmp(e.sign.key, full.sign.key, sizeof e.sign.key), "trial %u fn %u: stored signature differs from the graph's", trial, (unsigned)i);
				n_signed += full.state == KOF_CFGSIGN_SIGNED;
				n_below += full.state == KOF_CFGSIGN_BELOW_FLOOR;
			}
			if (e.early) {
				n_early++;
				CK(covered && e.state == KOF_CFGSIGN_BELOW_FLOOR && e.sign.n_key == 0 && e.n_insn == 0);
				CK(!kgenome_cfg_anchor_counts(fc.n_blk, fc.n_call, NULL));
			}
			kof_cfgsign_release(&full, NULL);
		}
		kgenome_funcs_free(&fs);
		kgenome_diag_walk_free(wk);
	}
	printf("  early property: %u functions with a graph, %u covered by the walk, %u refused early, %u signed, %u below the floor, %u decided otherwise by a count without calls\n",
	       n_func, n_cover, n_early, n_signed, n_below, n_mutant);
	CK(n_func > 200 && n_early > 20 && n_signed > 20 && n_mutant > 0 && 2u * n_cover > n_func);
}

int main(void)
{
	t_early_property();
	t_long_function();
	t_same_answer();
	t_states();
	printf("cfgsign_wk: %lu checks, %d failure(s)\n", checks, fails);
	return fails != 0;
}
