/*
 * wrapper_read_once - the syscall-wrapper analysis reads a function's instructions again only when what it read them for has changed (E3,
 * 2026-12-07; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng" / "kể cả wrapper cũng đọc 1 lần là biết").
 *
 * THE DEFECT (M, one/e2/s2_hist_e2final.txt, corp300 with the sigs database): after the walk, the wrapper analysis read 16.2 M instructions to
 * summarise functions (3.00 reads an offset, one offset 1,764 times) and 24.1 M in pass B (1.76 an offset: the second round read almost every
 * offset again).
 *
 * WHAT IS HELD TO (E22: the wrapper analysis reads the instructions of ONE group in hand and keeps nothing of them after the group; the
 * per-block record layer of E11-E21 is deleted; E28: the group holds no copy of them, they are read from the walk's trace where a path reaches them):
 * the records read are counted per offset (kgenome_diag_wrapper_trace_get wrapped: R_REC), the decodes per offset (kgenome_cell_decode wrapped: R_DEC,
 * the walk's one), and the blocks pass B enters per block offset while kgenome_diag_wrapper_pass_b / _pass_b_again run (kgenome_diag_wrapper_unit_at wrapped:
 * R_PASSB; UNIT_LIBS_wrapper_read_once).
 *   MORE   a static x86-64 ELF: a syscall wrapper, a chain of D functions that each call the one before (one new wrapper a level), and a function
 *          Q that calls seven functions that only return - more targets than the fixpoint's record of a function holds in place
 *          (KGENOME_DIAG_WRAPPER_SEEN). None of what Q met ever becomes a wrapper, so no attempt at Q can come out differently: HELD TO one read
 *          of each of Q's offsets. Old: Q was asked again at every level after an addition and read again each time (D + 1 reads).
 *   ROUND  a static x86-64 ELF with symbols, pieces in this order: main (writes what B hands back), A (writes what it reads from G, then
 *          makes a socket and stores it in H and J), B (makes a socket, stores it in G and H, hands back a second one), C (64 instructions
 *          that touch nothing shared), D (writes H), E (writes J). A read G before B wrote it, so the second round of pass B runs. HELD TO:
 *          A's and main's write nodes take a socket as their input (the second round's reason); main and A, whose inputs changed, are read
 *          twice by pass B (the fact named in kgenome_diag_wrapper_ctx.pb), B, C, D and E once - D because B's writes are put back after
 *          A's, E because A's second-round socket is the same node as its first. Old: every piece twice.
 *
 *   SHARED a shared block (E11, 2026-12-08; owner: "function chính là object block rồi ... block chỉ cắt 1 lần qua walk"): F branches
 *          (`test esi,esi; je J; nop`) and both arms run into the block J (eight nops, `call W`, ret), W the syscall wrapper. HELD TO: J is read
 *          once by the summaries (its record is applied to both paths); the node at main's call of F is made. Old: J read once per path (2).
 *   MIDDLE a branch into the middle of another function: G is `jmp J`, J the shared block in the middle of F, and main calls both. HELD TO:
 *          G is a wrapper as F is (two alloc nodes at main's calls) and J is read once in all (G's path applies J's record). Old: 3.
 *   NORET  a never-returning call followed by the next function (E11; the base artefact at corp300 046 0x4a0b04, coordinator-accepted): A is
 *          `cmp esi,edx; jae X; ret; X: call P; nop`, P a syscall wrapper that ends in ud2 (never returns), B the next function right after
 *          (`test esi,esi; jne Bfar; ret`, Bfar 300 bytes on: `call W; ret`). HELD TO: main's call of A makes no node - after P nothing of A
 *          runs, and running on into B is a tail into B, which is not quiet. Old: the ONE JOB read went on into B's first bytes inside the
 *          256-byte span, found `ret` there and made A a wrapper of P.
 *   RECORD the block record's own rules (E11 mutants): a function F `<body>; syscall; ret` called by main with rdi = 9. `push rdi; pop rax`
 *          gives F the number (a store and a load of one word inside a segment: a node at main's call); `mov rax,rdi; add rax,1` and `mov
 *          rax,rdi; jmp +0; neg rax` leave it unknown (a constant added to what is no stack address, an instruction the step does not follow: no
 *          node at main's call). UNCALLED: U (`mov edi,9; mov ecx,7; jmp W`, a symbol, no caller) is a wrapper of W whose tail jump keeps its
 *          node - nobody in the object calls U to make it.
 *   SUFFIX a rest that runs into another function's middle (E12): G `call W; test esi,esi; jne K; ret` and F `call W` falling into K (`nop; ret`),
 *          a block G owns.
 *          HELD TO: main's call of F makes a node - F's rest reads on through K's records to the return. Old: 0 (a middle block was "not quiet").
 * WHY THE OLD TESTS MISSED IT: (c) diag_graph_bin counts the fixpoint's questions (tseen_retry calls) and the nodes, never the instructions
 * a question reads; walk_observe counts kgenome_diag_code_run, which the wrapper analysis does not use.
 *
 * Fixtures are bytes built here (no sample).
 */
#include <kgenome.h>

#include "hk.h"
#include <phenotype/diag_private.h>
#include <phenotype/diag_wrapper_private.h>
#include "../../info_itab.h"
#include "../../reltab_hold.h"

/* ---- the count ---- */

enum { R_NONE, R_PASSB, R_REC, R_DEC };
#define IMG_MAX (1u << 15)

static int reader;
static uint16_t n_read[4][IMG_MAX];
static const uint8_t *g_base;
/* past this many instructions handed to one scan's readers the reader is stopped (a scan of these images reads a few hundred): the old code's
 * reader looped without end once the ledger freed the trace under it (E3B-D1) */
#define READ_STOP 200000u
static unsigned n_calls, n_stopped, n_held;
/* set by t_budget: the ledger's allowance is cut to what the scan holds when a reader opens (the boundary: every later charge meets a full ledger) */
static int g_tighten;

static void tighten(struct kgenome_diag_wrapper_ctx *c)
{
	if (g_tighten && c->s->led.limit)
		c->s->led.limit = c->s->led.used + 1u;
}

/* THE GROUP IN HAND ASKED (E22: the wrapper analysis reads the instructions of the group in hand, diag_wrapper_unit.c): per block offset, the first
 * instruction of a block asked while pass B runs (one ask a piece a pass); past READ_STOP asks in one scan the ask is refused (an endless walk would show
 * as stopped asks) */
const struct kgenome_diag_wrapper_insn *__real_kgenome_diag_wrapper_unit_at(struct kgenome_diag_wrapper_ctx *c, uint32_t blk, uint32_t i,
		struct kgenome_diag_wrapper_insn *buf);
const struct kgenome_diag_wrapper_insn *__wrap_kgenome_diag_wrapper_unit_at(struct kgenome_diag_wrapper_ctx *c, uint32_t blk, uint32_t i,
		struct kgenome_diag_wrapper_insn *buf);
const struct kgenome_diag_wrapper_insn *__wrap_kgenome_diag_wrapper_unit_at(struct kgenome_diag_wrapper_ctx *c, uint32_t blk, uint32_t i,
		struct kgenome_diag_wrapper_insn *buf)
{
	if (++n_calls > READ_STOP) {
		n_stopped++;
		return NULL;
	}
	if (reader == R_PASSB && !i && c->wk && c->wk->g && blk < c->wk->g->n_b && c->wk->g->b[blk].off < IMG_MAX &&
	    n_read[R_PASSB][c->wk->g->b[blk].off] < 0xffffu)
		n_read[R_PASSB][c->wk->g->b[blk].off]++;
	return __real_kgenome_diag_wrapper_unit_at(c, blk, i, buf);
}

/* the records unpacked into a group in hand (E22): every instruction once, per offset */
static unsigned n_brec_calls;
void __real_kgenome_diag_wrapper_trace_get(struct kgenome_diag_wrapper_reader *r, struct kgenome_diag_wrapper_insn *w);
void __wrap_kgenome_diag_wrapper_trace_get(struct kgenome_diag_wrapper_reader *r, struct kgenome_diag_wrapper_insn *w);
void __wrap_kgenome_diag_wrapper_trace_get(struct kgenome_diag_wrapper_reader *r, struct kgenome_diag_wrapper_insn *w)
{
	__real_kgenome_diag_wrapper_trace_get(r, w);
	n_brec_calls++;
	if (w->at < IMG_MAX && n_read[R_REC][w->at] < 0xffffu)
		n_read[R_REC][w->at]++;
}

/* every decode of an offset of the image (E28: the walk's one decode; nothing of the wrapper analysis decodes) */
uint32_t __real_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out)
{
	if (g_base && p >= g_base && p < g_base + IMG_MAX && n_read[R_DEC][p - g_base] < 0xffffu)
		n_read[R_DEC][p - g_base]++;
	return __real_kgenome_cell_decode(arch, be, p, n, va, out);
}

unsigned __real_kgenome_diag_wrapper_summarise(struct kgenome_diag_wrapper_ctx *c, uint64_t entry, struct kgenome_diag_wrapper_tseen *seen,
					       int holds_site);
unsigned __wrap_kgenome_diag_wrapper_summarise(struct kgenome_diag_wrapper_ctx *c, uint64_t entry, struct kgenome_diag_wrapper_tseen *seen,
					       int holds_site);
unsigned __wrap_kgenome_diag_wrapper_summarise(struct kgenome_diag_wrapper_ctx *c, uint64_t entry, struct kgenome_diag_wrapper_tseen *seen,
					       int holds_site)
{
	const int was = reader;
	unsigned r;

	reader = R_NONE;
	r = __real_kgenome_diag_wrapper_summarise(c, entry, seen, holds_site);
	if (c->wk && c->wk->busy > (c->ugrp ? 1u : 0u))       /* (E28: a group in hand holds the walk once: its instructions are the trace) */
		n_held++;
	reader = was;
	return r;
}

void __real_kgenome_diag_wrapper_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n);
void __wrap_kgenome_diag_wrapper_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n);
void __wrap_kgenome_diag_wrapper_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n)
{
	const int was = reader;

	reader = R_PASSB;
	tighten(c);
	__real_kgenome_diag_wrapper_pass_b(c, keys, n);
	if (c->wk && c->wk->busy > (c->ugrp ? 1u : 0u))       /* (E28: a group in hand holds the walk once: its instructions are the trace) */
		n_held++;               /* a reader left the walk held: no eviction could give its room back for the rest of the scan */
	reader = was;
}

/* the wrapper table's last reader of the walk (its kernel-entry check of a wrapper whose number its callers give) */
void __real_kgenome_diag_wrapper_supersede(struct kgenome_diag_wrapper_ctx *c);
void __wrap_kgenome_diag_wrapper_supersede(struct kgenome_diag_wrapper_ctx *c);
void __wrap_kgenome_diag_wrapper_supersede(struct kgenome_diag_wrapper_ctx *c)
{
	__real_kgenome_diag_wrapper_supersede(c);
	if (c->wk && c->wk->busy > (c->ugrp ? 1u : 0u))       /* (E28: a group in hand holds the walk once: its instructions are the trace) */
		n_held++;
}

/* (the second round from the record: absent before E3, so weak) */
void __real_kgenome_diag_wrapper_pass_b_again(struct kgenome_diag_wrapper_ctx *c) __attribute__((weak));
void __wrap_kgenome_diag_wrapper_pass_b_again(struct kgenome_diag_wrapper_ctx *c);
void __wrap_kgenome_diag_wrapper_pass_b_again(struct kgenome_diag_wrapper_ctx *c)
{
	const int was = reader;

	reader = R_PASSB;
	if (__real_kgenome_diag_wrapper_pass_b_again)
		__real_kgenome_diag_wrapper_pass_b_again(c);
	reader = was;
}

/* the most reads of one offset in [lo, hi) (code offsets), by reader `r` */
static unsigned most(int r, unsigned lo, unsigned hi)
{
	unsigned m = 0, i;

	for (i = 0x78u + lo; i < 0x78u + hi && i < IMG_MAX; i++)
		if (n_read[r][i] > m)
			m = n_read[r][i];
	return m;
}

/* ---- the code ---- */

struct cb {
	uint8_t  b[IMG_MAX];
	unsigned n;
};

static void emit(struct cb *c, const uint8_t *p, unsigned n)
{
	if (c->n + n <= sizeof c->b - 0x400u) {
		memcpy(c->b + c->n, p, n);
		c->n += n;
	}
}
#define E(c, ...) do { static const uint8_t b_[] = { __VA_ARGS__ }; emit((c), b_, (unsigned)sizeof b_); } while (0)

static void p32(uint8_t *b, unsigned at, uint32_t v)
{
	unsigned i;

	for (i = 0; i < 4u; i++)
		b[at + i] = (uint8_t)(v >> (8u * i));
}
static void p64(uint8_t *b, unsigned at, uint64_t v)
{
	p32(b, at, (uint32_t)v);
	p32(b, at + 4u, (uint32_t)(v >> 32));
}
static void call_to(struct cb *c, unsigned target)
{
	c->b[c->n] = 0xe8;
	p32(c->b, c->n + 1u, (uint32_t)(target - (c->n + 5u)));
	c->n += 5u;
}
static void ret(struct cb *c) { E(c, 0xc3); }

/* a syscall wrapper whose number is its first parameter: rax = rdi, the arguments moved down one */
static const uint8_t sys_wrapper[] = {
	0x48, 0x89, 0xf8, 0x48, 0x89, 0xf7, 0x48, 0x89, 0xd6, 0x48, 0x89, 0xca,
	0x4d, 0x89, 0xc2, 0x4d, 0x89, 0xc8, 0x0f, 0x05, 0xc3
};
/* mmap(9) with a PROT that has write and execute, as diag_graph_bin's chain passes it */
static const uint8_t margs[] = {
	0xbf, 9, 0, 0, 0, 0xbe, 0, 0, 0, 0, 0xba, 0, 0x10, 0, 0, 0xb9, 7, 0, 0, 0,
	0x41, 0xb8, 0x22, 0, 0, 0, 0x45, 0x31, 0xc9
};

static uint8_t img[IMG_MAX + 0x800];
static struct kgenome_elf_info ei;

/* An ELF64 with one RWX PT_LOAD from offset zero; the code at +0x78, the entry too. With `at`, a section table and a .symtab FUNC per start. */
static uint64_t elf64(const struct cb *c, const uint32_t *at, unsigned n_at)
{
	static const char shs[] = "\0.text\0.symtab\0.strtab\0.shstrtab";
	uint64_t n = 0x78u + c->n, sym, str, shstr, sh;
	unsigned k;

	memset(img, 0, sizeof img);
	memcpy(img, "\177ELF\2\1\1", 7);
	img[16] = 2; img[18] = 0x3e; img[20] = 1;
	p64(img, 24, 0x400078u);
	p64(img, 32, 64);
	img[52] = 64; img[54] = 56; img[56] = 1;
	p32(img, 64, 1);
	p32(img, 68, 7);
	p64(img, 80, 0x400000u);
	memcpy(img + 0x78, c->b, c->n);
	n += 0x100u;                    /* zeros past the code: the data the globals live in */
	if (!n_at) {
		p64(img, 96, n);
		p64(img, 104, n);
		return n;
	}
	sym = (n + 7u) & ~7ull;
	for (k = 0; k < n_at; k++) {
		const uint32_t o = (uint32_t)sym + 24u * (k + 1u), end = k + 1u < n_at ? at[k + 1u] : (uint32_t)c->n;

		p32(img, o, 1); img[o + 4] = 0x12; img[o + 6] = 1; p64(img, o + 8, 0x400078u + at[k]); p64(img, o + 16, end - at[k]);
	}
	str = sym + 24u * (n_at + 1u);
	img[str + 1] = 'f';
	shstr = str + 4u;
	memcpy(img + shstr, shs, sizeof shs);
	sh = (shstr + sizeof shs + 7u) & ~7ull;
	p32(img, (uint32_t)sh + 64u, 1); p32(img, (uint32_t)sh + 68u, 1); p64(img, (uint32_t)sh + 72u, 6); p64(img, (uint32_t)sh + 80u, 0x400078u);
	p64(img, (uint32_t)sh + 88u, 0x78u); p64(img, (uint32_t)sh + 96u, c->n);
	p32(img, (uint32_t)sh + 128u, 7); p32(img, (uint32_t)sh + 132u, 2); p64(img, (uint32_t)sh + 152u, sym); p64(img, (uint32_t)sh + 160u, 24u * (n_at + 1u));
	p32(img, (uint32_t)sh + 168u, 3); p64(img, (uint32_t)sh + 184u, 24);
	p32(img, (uint32_t)sh + 192u, 15); p32(img, (uint32_t)sh + 196u, 3); p64(img, (uint32_t)sh + 216u, str); p64(img, (uint32_t)sh + 224u, 4);
	p32(img, (uint32_t)sh + 256u, 23); p32(img, (uint32_t)sh + 260u, 3); p64(img, (uint32_t)sh + 280u, shstr); p64(img, (uint32_t)sh + 288u, sizeof shs);
	p64(img, 40, sh);
	img[58] = 64; img[60] = 5; img[62] = 4;
	n = sh + 5u * 64u;
	p64(img, 96, n);
	p64(img, 104, n);
	return n;
}


static struct kgenome_diag_scan *scan_b(uint64_t n, struct kgenome_obj *o, struct kgenome_budget *b)
{
	struct kgenome_diag_inputs in;

	memset(n_read, 0, sizeof n_read);
	g_base = img;
	memset(&ei, 0, sizeof ei);
	memset(o, 0, sizeof *o);
	if (!kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&ei), o)) {
		printf("  FAIL %s:%d  the image did not parse\n", __FILE__, __LINE__);
		hk_fails++;
		return NULL;
	}
	o->file_header = &ei;
	memset(&in, 0, sizeof in);
	in.relocs = reltab_hold(o, img, n);
	in.budget = b;
	n_calls = 0;
	return kgenome_diag_scan_with_inputs(o, img, n, KGENOME_DIAG_RUN_SYSCALL | (b ? KGENOME_DIAG_RUN_LINEAGE : 0u), &in);
}

static struct kgenome_diag_scan *scan(uint64_t n, struct kgenome_obj *o)
{
	return scan_b(n, o, NULL);
}

/* ---- MORE ---- */

#define CHAIN_D 6u

static void t_more(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned k, q, r0, w, g[CHAIN_D], main_end, q_end;
	uint32_t i, allocs = 0;

	/* main: the mmap arguments, call the last of the chain; call Q; ret */
	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	main_end = c.n + 11u;
	/* the layout: main | Q | the seven stubs | the chain, last first | the wrapper */
	q = main_end;
	q_end = q + 7u * 5u + 1u;
	r0 = q_end;
	g[CHAIN_D - 1u] = r0 + 7u;
	for (k = CHAIN_D - 1u; k > 0; k--)
		g[k - 1u] = g[k] + 6u;
	w = g[0] + 6u;
	call_to(&c, g[CHAIN_D - 1u]);
	call_to(&c, q);
	ret(&c);
	for (k = 0; k < 7u; k++)
		call_to(&c, r0 + k);
	ret(&c);
	for (k = 0; k < 7u; k++)
		ret(&c);
	for (k = CHAIN_D; k > 0; k--) {
		call_to(&c, k == 1u ? w : g[k - 2u]);
		ret(&c);
	}
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	s = scan(elf64(&c, NULL, 0), &o);
	CK(s != NULL);
	if (!s)
		return;
	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->cap == KGENOME_NUCLEO_ALLOC_EXEC)
			allocs++;
	printf("  more  : alloc nodes %u; records read of Q's offsets at most %u, decodes at most %u\n", allocs, most(R_REC, q, q_end), most(R_DEC, q, q_end));
	CK(allocs == 1u);                       /* the chain is a wrapper of the wrapper: the node is main's call */
	CK(most(R_DEC, q, q_end) == 1u);        /* the walk's one decode */
	CK(most(R_REC, q, q_end) == 2u);        /* E28: read from the walk's trace where the analysis reaches them (no copy of the group): Q's summary and pass B,
						 * once each - never again at a level (E3: CHAIN_D + 1). E12-E27: 1, the unpack into the group's copy */
	kgenome_diag_scan_free(s);
}

/* ---- ROUND ---- */

/* a RIP-relative 64-bit move between a register and the global at code offset `g`: `op` is 48 8b 3d (mov rdi,[g]) or 48 89 05 (mov [g],rax) */
static void rip(struct cb *c, uint8_t o0, uint8_t o1, uint8_t o2, unsigned g)
{
	const uint8_t op[3] = { o0, o1, o2 };

	emit(c, op, 3u);
	p32(c->b, c->n, (uint32_t)(g - (c->n + 4u)));
	c->n += 4u;
}

/* the node at code offset `site` takes a NET_OPEN node as an input */
static unsigned linked(const struct kgenome_diag_scan *s, unsigned site)
{
	uint32_t i, k, cnt = kgenome_diag_scan_count(s);
	unsigned n = 0;

	for (i = 0; i < cnt; i++) {
		if (kgenome_diag_scan_at(s, i)->at != 0x78u + site)
			continue;
		for (k = 0; k < kgenome_diag_in_count(s, i); k++) {
			const struct kgenome_diag_in *in = kgenome_diag_in_at(s, i, k);

			if (in && in->from < cnt && kgenome_diag_scan_at(s, in->from)->cap == KGENOME_NUCLEO_NET_OPEN)
				n++;
		}
	}
	return n;
}

/* the round image (built below); its piece offsets are written out in t_round */
static uint64_t round_image(struct cb *pc)
{
	/* main | A | B | C | D | E | SOCK | WRITE, the globals G, H, J past the code (sizes in bytes, written out above each piece below) */
	const unsigned a = 43u, b = a + 41u, cc = b + 37u, d = cc + 65u, e = d + 22u, sk = e + 22u, wr = sk + 8u, end = wr + 8u;
	const unsigned g = end + 0x40u, h = g + 8u, j = g + 16u;
	unsigned k;
	uint32_t at[8];

	pc->n = 0;
	/* main (43): call A; call B; mov rdi,rax; xor esi,esi; xor edx,edx; call WRITE; call WRITE; call C; call D; call E; ret */
	call_to(pc, a);
	call_to(pc, b);
	E(pc, 0x48, 0x89, 0xc7, 0x31, 0xf6, 0x31, 0xd2);
	call_to(pc, wr);
	call_to(pc, wr);
	call_to(pc, cc);
	call_to(pc, d);
	call_to(pc, e);
	ret(pc);
	/* A (41): mov rdi,[G]; xor esi,esi; xor edx,edx; call WRITE; call WRITE; call SOCK; mov [H],rax; mov [J],rax; ret */
	rip(pc, 0x48, 0x8b, 0x3d, g);
	E(pc, 0x31, 0xf6, 0x31, 0xd2);
	call_to(pc, wr);
	call_to(pc, wr);
	call_to(pc, sk);
	rip(pc, 0x48, 0x89, 0x05, h);
	rip(pc, 0x48, 0x89, 0x05, j);
	ret(pc);
	/* B (37): mov edi,2; mov esi,1; xor edx,edx; call SOCK; mov [G],rax; mov [H],rax; call SOCK; ret */
	E(pc, 0xbf, 2, 0, 0, 0, 0xbe, 1, 0, 0, 0, 0x31, 0xd2);
	call_to(pc, sk);
	rip(pc, 0x48, 0x89, 0x05, g);
	rip(pc, 0x48, 0x89, 0x05, h);
	call_to(pc, sk);
	ret(pc);
	/* C (65): 64 nops; ret */
	for (k = 0; k < 64u; k++)
		E(pc, 0x90);
	ret(pc);
	/* D (22), E (22): mov rdi,[H] (D) or [J] (E); xor esi,esi; xor edx,edx; call WRITE; call WRITE; ret */
	for (k = 0; k < 2u; k++) {
		rip(pc, 0x48, 0x8b, 0x3d, k ? j : h);
		E(pc, 0x31, 0xf6, 0x31, 0xd2);
		call_to(pc, wr);
		call_to(pc, wr);
		ret(pc);
	}
	/* SOCK, WRITE */
	E(pc, 0xb8, 41, 0, 0, 0, 0x0f, 0x05, 0xc3);
	E(pc, 0xb8, 1, 0, 0, 0, 0x0f, 0x05, 0xc3);
	CK(pc->n == end);
	at[0] = 0; at[1] = a; at[2] = b; at[3] = cc; at[4] = d; at[5] = e; at[6] = sk; at[7] = wr;
	return elf64(pc, at, 8u);
}

static void t_round(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	const unsigned a = 43u, b = a + 41u, cc = b + 37u, d = cc + 65u, e = d + 22u, sk = e + 22u;
	const unsigned main_wr = 17u, a_wr = a + 11u;

	s = scan(round_image(&c), &o);
	CK(s != NULL);
	if (!s)
		return;
	printf("  round : links to a socket: A's write %u, main's write %u; pass B reads at most: main %u, A %u, B %u, C %u, D %u, E %u\n",
	       linked(s, a_wr), linked(s, main_wr), most(R_PASSB, 0, a), most(R_PASSB, a, b), most(R_PASSB, b, cc), most(R_PASSB, cc, d),
	       most(R_PASSB, d, e), most(R_PASSB, e, sk));
	/* A and B are two groups, A analysed first (address order among groups no call orders); A read G before B wrote it, and A's instructions are gone
	 * when B writes it: the second round is not made (S3). FLIPPED E24 (was == 0u, E22-ROUND2-XGROUP): A's load of G is the global's placeholder, the
	 * write call takes it and waits, and B's store of its socket in G links it - no instruction read again. The count of a round not made still says
	 * TRUNCATED (it cannot tell a use the placeholder reaches from one it does not: a value handed back, or stored in another global). */
	CK(linked(s, a_wr) >= 1u);              /* old (E22..E23): 0 */
	CK(kgenome_diag_scan_status(s) != KGENOME_OK);    /* said */
	CK(linked(s, main_wr) >= 1u);           /* main's takes what B hands back: B is main's callee, analysed before it (callee first) */
	CK(most(R_PASSB, 0, a) == 1u);          /* old: 2 - main's helper B was done before main: nothing to read again */
	CK(most(R_PASSB, a, b) == 1u);          /* old: 2 - E22-ROUND2-XGROUP: A's group is gone when G changes */
	CK(most(R_PASSB, b, cc) == 1u);         /* old: 2 - B took nothing that changed */
	CK(most(R_PASSB, cc, d) == 1u);         /* old: 2 - C touches nothing shared */
	CK(most(R_PASSB, d, e) == 1u);          /* old: 2 - H is B's socket in both rounds (B's writes are put back after A's) */
	CK(most(R_PASSB, e, sk) == 1u);         /* old: 2 - J is A's socket in both rounds: the second round's node at the same site is the same node */
	kgenome_diag_scan_free(s);
}

/*
 * GLOBALS ACROSS GROUPS (E24; corp300 101/019/292 lost 3 links each, so libc.so.6 1, M). The groups run callee first, not in address order, so two
 * functions no call orders meet the shared global in either order:
 *   form 0 (syslog: openlog / syslog / closelog): H stores its socket in G; U calls H, writes on G, then calls K, which stores -1 in G. K's group ran
 *          before U's (callee first) and its -1 unsaid H's socket: U's write had no input. RED on the E23 lib (M).
 *   form 1 (mq_notify: the helper thread reads the netlink socket another function stores later): R writes on G, W stores its socket in G; R's group runs
 *          first. RED on the E23 lib (M: the round of R's group is gone when W stores).
 *   form 2 (the helper hands its socket back, E23's suspect): C = call H2; mov rdi,rax; call WRITE, H2 = call SOCK; ret. Not a cause (green on the E23 lib
 *          too, M): pinned so it stays.
 * Why the old tests missed it: (b) every global test had its writer before its reader in the analysis order, and no non-node store by a third function.
 */
static void t_globals(int form)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned wr_site = 0, end, g, k, sk, wr, x[4];
	uint32_t at[8];
	unsigned n_at = 0;

	c.n = 0;
	/* main (16): call x0; call x1; call x2; ret - the callees' places are written below once known (fixed sizes) */
	for (k = 0; k < 3u; k++)
		call_to(&c, 0);
	ret(&c);
	at[n_at++] = 0;
	if (form == 0) {
		/* H (25): xor edx,edx; mov esi,1; mov edi,2; call SOCK; mov [G],rax; ret | U (27): call H; mov rdi,[G]; xor esi,esi; xor edx,edx; call WRITE;
		 * call K; ret | K (12): mov qword [G],-1; ret. K is U's callee, so its group runs before U's: in address order (pre-E22) it came after. */
		x[0] = c.n;
		x[1] = x[0] + 25u;                               /* U */
		x[2] = x[1] + 27u;                               /* K */
		sk = x[2] + 12u;
		wr = sk + 8u;
		end = wr + 8u;
		g = end + 0x40u;
		E(&c, 0x31, 0xd2, 0xbe, 1, 0, 0, 0, 0xbf, 2, 0, 0, 0);
		call_to(&c, sk);
		rip(&c, 0x48, 0x89, 0x05, g);
		ret(&c);
		CK(c.n == x[1]);
		call_to(&c, x[0]);
		rip(&c, 0x48, 0x8b, 0x3d, g);
		E(&c, 0x31, 0xf6, 0x31, 0xd2);
		wr_site = c.n;
		call_to(&c, wr);
		call_to(&c, x[2]);
		ret(&c);
		CK(c.n == x[2]);
		E(&c, 0x48, 0xc7, 0x05);
		p32(c.b, c.n, (uint32_t)(g - (c.n + 8u)));
		c.n += 4u;
		E(&c, 0xff, 0xff, 0xff, 0xff);
		ret(&c);
		at[n_at++] = x[0]; at[n_at++] = x[1]; at[n_at++] = x[2];
		x[0] = x[2] = x[1];                              /* main calls U */
	} else if (form == 1) {
		/* R (17): mov rdi,[G]; xor esi,esi; xor edx,edx; call WRITE; ret | W (25): xor edx,edx; mov esi,1; mov edi,2; call SOCK; mov [G],rax; ret */
		x[0] = c.n;
		x[1] = x[0] + 17u;
		sk = x[1] + 25u;
		wr = sk + 8u;
		end = wr + 8u;
		g = end + 0x40u;
		rip(&c, 0x48, 0x8b, 0x3d, g);
		E(&c, 0x31, 0xf6, 0x31, 0xd2);
		wr_site = c.n;
		call_to(&c, wr);
		ret(&c);
		CK(c.n == x[1]);
		E(&c, 0x31, 0xd2, 0xbe, 1, 0, 0, 0, 0xbf, 2, 0, 0, 0);
		call_to(&c, sk);
		rip(&c, 0x48, 0x89, 0x05, g);
		ret(&c);
		at[n_at++] = x[0]; at[n_at++] = x[1];
		x[2] = x[1];
	} else {
		/* C (18): call H2; mov rdi,rax; xor esi,esi; xor edx,edx; call WRITE; ret | H2 (18): xor edx,edx; mov esi,1; mov edi,2; call SOCK; ret */
		x[0] = c.n;
		x[1] = x[0] + 18u;
		sk = x[1] + 18u;
		wr = sk + 8u;
		end = wr + 8u;
		call_to(&c, x[1]);
		E(&c, 0x48, 0x89, 0xc7, 0x31, 0xf6, 0x31, 0xd2);
		wr_site = c.n;
		call_to(&c, wr);
		ret(&c);
		CK(c.n == x[1]);
		E(&c, 0x31, 0xd2, 0xbe, 1, 0, 0, 0, 0xbf, 2, 0, 0, 0);
		call_to(&c, sk);
		ret(&c);
		at[n_at++] = x[0]; at[n_at++] = x[1];
		x[1] = x[0];
		x[2] = x[0];
	}
	/* SOCK, WRITE */
	CK(c.n == sk);
	E(&c, 0xb8, 41, 0, 0, 0, 0x0f, 0x05, 0xc3);
	E(&c, 0xb8, 1, 0, 0, 0, 0x0f, 0x05, 0xc3);
	CK(c.n == end);
	at[n_at++] = sk; at[n_at++] = wr;
	for (k = 0; k < 3u; k++)
		p32(c.b, 5u * k + 1u, (uint32_t)(x[k] - (5u * k + 5u)));
	s = scan(elf64(&c, at, n_at), &o);
	CK(s != NULL);
	if (!s)
		return;
	printf("  globals form %d: links to a socket at the write %u\n", form, linked(s, wr_site));
	CK(linked(s, wr_site) >= 1u);           /* old (E22..E23): 0 for forms 0 and 1 */
	kgenome_diag_scan_free(s);
}

/*
 * BUDGET (E3B-D1, M: ASAN heap-use-after-free in kgenome_diag_wrapper_trace_get_cell, an endless loop without ASAN): under a tight allowance pass B's
 * record (pb_grow) charges the ledger while a reader of the walk is open, and the charge evicted the walk's trace under that reader. HELD TO, at every
 * allowance from one that refuses the walk to one that refuses nothing: no reader is stopped by the bound (no endless read), and the scan says the
 * refusal (its status is not OK at some allowance), no read is made from a trace the walk no longer holds, and no reader leaves the walk held.
 * The boundary is forced: at pass B's start the allowance is cut to what the scan holds (tighten), so the record's first charge meets a full ledger
 * while pass B's reader is open. Old: 32352 reads from a freed trace (M). Run under ASAN by `make unit-asan` (the freed read is the defect itself).
 */
static void t_budget(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	uint64_t n = round_image(&c);
	unsigned kb, refused = 0, worst = 0;

	n_stopped = 0;
	g_tighten = 1;
	for (kb = 32; kb <= 400u; kb++) {
		struct kgenome_budget b;
		struct kgenome_diag_scan *s;

		memset(&b, 0, sizeof b);
		b.max_bytes = (uint64_t)kb << 10;
		s = scan_b(n, &o, &b);
		if (n_calls > worst)
			worst = n_calls;
		if (!s)
			continue;
		refused += kgenome_diag_scan_status(s) != KGENOME_OK;
		kgenome_diag_scan_free(s);
	}
	g_tighten = 0;
	printf("  budget: allowances that refused something %u; most records asked by one scan %u; asks stopped by the bound %u; walk left held %u\n",
	       refused, worst, n_stopped, n_held);
	CK(refused > 0u);                       /* the sweep reaches the allowances that refuse */
	CK(n_stopped == 0u);                    /* no endless read (E3B-D1: the ledger's eviction freed the trace under an open reader; E12: no reader of the trace) */
}

/*
 * FRAME (E4, 2026-12-07) went with the frame (E17: phenotype/frame.c deleted). The four stages that asked a function's frame - the wrapper's quiet check, the lineage's
 * no-return check, its solve, the settling's dominators - read the walk's blocks and the facts the walk made as it placed them (no instruction read), the solve aside:
 * it reads its function's instructions itself (the known defect E17-LIN-DECODE at kgenome_lineage_decode; out of scope, owner 2026-12-08). Held now: lineage_frame's
 * decode count (every offset decoded at most once in a scan) and t_round's links.
 */

/*
 * QUIET (E4: the quiet check reads the callees the frame stored, call_to, and no instruction): F = `call W; call Q; ret`, W the wrapper whose number is its first
 * parameter, main = the mmap arguments, `call F; ret`. F is a wrapper of W - and main's call the one alloc node - exactly when what follows F's call of W is quiet:
 * Q comes back and nothing it calls enters a kernel. One image per form of Q. Before E4 no test reached this check (a: never executed).
 */
enum { Q_RET, Q_GETPC, Q_SELF, Q_INDIRECT, Q_SYSCALL, Q_TAIL, Q_N };

static unsigned quiet_allocs(int form)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned f, q, w, r = 0, allocs = 0;
	uint32_t i;

	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	f = c.n + 6u;                           /* main: call F; ret */
	q = f + 11u;                            /* F: call W; call Q; ret */
	call_to(&c, f);
	ret(&c);
	w = q + (form == Q_INDIRECT ? 7u : form == Q_GETPC ? 7u : form == Q_TAIL ? 5u : 6u) + (form == Q_SYSCALL ? 8u : 0u);
	call_to(&c, w);
	call_to(&c, q);
	ret(&c);
	switch (form) {
	case Q_RET:      E(&c, 0x31, 0xc0, 0x31, 0xd2, 0x90); ret(&c); break;                     /* xor eax,eax; xor edx,edx; nop; ret */
	case Q_GETPC:    call_to(&c, c.n + 5u); E(&c, 0x58); ret(&c); break;                      /* call $+5; pop rax; ret */
	case Q_SELF:     call_to(&c, q); ret(&c); break;                                          /* call Q; ret */
	case Q_INDIRECT: E(&c, 0xff, 0x15, 0, 0, 0, 0); ret(&c); break;                         /* call [rip+0]; ret */
	case Q_SYSCALL:  r = q + 6u; call_to(&c, r); ret(&c);                                    /* call R; ret; R: mov eax,39; syscall; ret */
			 E(&c, 0xb8, 39, 0, 0, 0, 0x0f, 0x05); ret(&c); break;
	case Q_TAIL:     c.b[c.n] = 0xe9; p32(c.b, c.n + 1u, (uint32_t)(w - (c.n + 5u))); c.n += 5u; break;     /* jmp W: Q leaves for the wrapper (E12) */
	default: break;
	}
	(void)r;
	CK(c.n == w);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	s = scan(elf64(&c, NULL, 0), &o);
	if (!s)
		return 99u;
	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->cap == KGENOME_NUCLEO_ALLOC_EXEC)
			allocs++;
	kgenome_diag_scan_free(s);
	return allocs;
}

static void t_quiet(void)
{
	static const char *const name[Q_N] = { "ret", "get-pc", "itself", "indirect", "syscall", "tail" };
	static const unsigned want[Q_N] = { 1u, 1u, 1u, 0u, 0u, 0u };
	unsigned k;

	for (k = 0; k < Q_N; k++) {
		const unsigned got = quiet_allocs((int)k);

		printf("  quiet : Q %-8s alloc nodes %u (want %u)\n", name[k], got, want[k]);
		CK(got == want[k]);
	}
}

/* ---- SHARED, MIDDLE (E11) ---- */

static void t_blocks(int middle)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned g = 0, f, j, w, j_end;
	uint32_t i, allocs = 0;

	/* main: margs; call F; [margs; call G;] ret | [G: jmp J] | F | W */
	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	f = (unsigned)sizeof margs + 5u + (middle ? (unsigned)sizeof margs + 5u : 0u) + 1u + (middle ? 5u : 0u);
	if (middle)
		g = f - 5u;
	j = f + 5u;
	j_end = j + 8u + 5u + 1u;
	w = j_end;
	call_to(&c, f);
	if (middle) {
		emit(&c, margs, (unsigned)sizeof margs);
		call_to(&c, g);
	}
	ret(&c);
	if (middle) {                           /* G: jmp J */
		c.b[c.n] = 0xe9;
		p32(c.b, c.n + 1u, (uint32_t)(j - (c.n + 5u)));
		c.n += 5u;
	}
	E(&c, 0x85, 0xf6, 0x74, 0x01, 0x90);    /* F: test esi,esi; je J; nop */
	E(&c, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90);
	call_to(&c, w);
	ret(&c);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	s = scan(elf64(&c, NULL, 0), &o);
	CK(s != NULL);
	if (!s)
		return;
	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->cap == KGENOME_NUCLEO_ALLOC_EXEC)
			allocs++;
	printf("  %s: alloc nodes %u; records read of J's offsets at most %u, decodes at most %u\n", middle ? "middle" : "shared", allocs,
	       most(R_REC, j, j_end), most(R_DEC, j, j_end));
	CK(allocs == (middle ? 2u : 1u));
	CK(most(R_DEC, j, j_end) == 1u);        /* the walk's one decode */
	/* E28: J's records are read from the walk's trace by each path that reaches it (no copy of the group): SHARED 3 (the summary's two paths, pass B),
	 * MIDDLE 5 (and G's path, and the ONE JOB rest). E12-E27: 1, the unpack into the group's copy, which every path then read; E10: 2 / 3 by the summaries. */
	CK(most(R_REC, j, j_end) == (middle ? 5u : 3u));
	kgenome_diag_scan_free(s);
}

/* ---- NORET (E11) ---- */

static void t_noret(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned a, b, bfar, w, p, call_a;
	uint32_t i, at_a = 0;

	/* main: margs; call A; call B; ret | A | B | int3 x 300 | Bfar | W | P */
	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	call_a = c.n;
	a = c.n + 11u;
	b = a + 5u + 5u + 1u;                   /* cmp; jae; ret | call P; nop */
	bfar = b + 2u + 6u + 1u + 300u;
	w = bfar + 6u;
	p = w + (unsigned)sizeof sys_wrapper;
	call_to(&c, a);
	call_to(&c, b);
	ret(&c);
	E(&c, 0x39, 0xd6, 0x73, 0x01, 0xc3);    /* A: cmp esi,edx; jae X; ret */
	call_to(&c, p);                         /* X: call P */
	E(&c, 0x90);                            /* nop */
	E(&c, 0x85, 0xf6, 0x0f, 0x85);          /* B: test esi,esi; jne Bfar */
	p32(c.b, c.n, (uint32_t)(bfar - (c.n + 4u)));
	c.n += 4u;
	ret(&c);
	while (c.n < bfar)
		E(&c, 0xcc);
	call_to(&c, w);                         /* Bfar: call W; ret */
	ret(&c);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper - 1u);      /* P: the wrapper without its ret ... */
	E(&c, 0x0f, 0x0b);                      /* ... ud2: it never returns */
	s = scan(elf64(&c, NULL, 0), &o);
	CK(s != NULL);
	if (!s)
		return;
	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->at == 0x78u + call_a && kgenome_diag_scan_at(s, i)->cap == KGENOME_NUCLEO_ALLOC_EXEC)
			at_a++;
	printf("  noret : alloc nodes at main's call of A %u (want 0)\n", at_a);
	CK(at_a == 0u);
	kgenome_diag_scan_free(s);
}

/* ---- RECORD (E11) ---- */

static unsigned node_at(const struct kgenome_diag_scan *s, unsigned off)
{
	uint32_t i, n = 0;

	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->at == 0x78u + off && kgenome_diag_scan_at(s, i)->cap != KGENOME_NUCLEO_NONE)
			n++;
	return n;
}

static void t_record(int kind)
{
	static const char *const nm[] = { "push/pop", "add", "neg" };
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned call_f, n;

	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	call_f = c.n;
	call_to(&c, c.n + 6u);
	ret(&c);
	if (kind == 0)
		E(&c, 0x57, 0x58);                              /* push rdi; pop rax */
	else if (kind == 1)
		E(&c, 0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 0x01);  /* mov rax,rdi; add rax,1 */
	else
		E(&c, 0x48, 0x89, 0xf8, 0xeb, 0x00, 0x48, 0xf7, 0xd8);  /* mov rax,rdi; jmp +0; neg rax (a segment of its own: rax is its input) */
	E(&c, 0x0f, 0x05, 0xc3);                                /* syscall; ret */
	s = scan(elf64(&c, NULL, 0), &o);
	CK(s != NULL);
	if (!s)
		return;
	n = node_at(s, call_f);
	printf("  record: %-8s nodes at main's call %u (want %u)\n", nm[kind], n, kind == 0 ? 1u : 0u);
	CK(kind == 0 ? n >= 1u : n == 0u);
	kgenome_diag_scan_free(s);
}

static void t_uncalled(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	uint32_t at[3];
	unsigned jmp_u, n;

	c.n = 0;
	at[0] = 0;                                      /* main: ret */
	ret(&c);
	at[1] = c.n;                                    /* U: mov edi,9; mov ecx,7; jmp W */
	E(&c, 0xbf, 9, 0, 0, 0, 0xb9, 7, 0, 0, 0);
	jmp_u = c.n;
	c.b[c.n] = 0xe9;
	p32(c.b, c.n + 1u, 0u);
	c.n += 5u;
	at[2] = c.n;                                    /* W */
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	s = scan(elf64(&c, at, 3), &o);
	CK(s != NULL);
	if (!s)
		return;
	n = node_at(s, jmp_u);
	printf("  record: uncalled wrapper's tail jump nodes %u (want >= 1)\n", n);
	CK(n >= 1u);
	kgenome_diag_scan_free(s);
}

/* ---- SUFFIX (E12) ---- */

static void t_suffix(void)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned g, f, k, w, call_g, call_f, n_g, n_f;

	/* main: margs; call G; margs; call F; ret | G: call W; test esi,esi; jne K; ret | F: call W | K: nop; ret | W */
	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	call_g = c.n;
	g = call_g + 5u + (unsigned)sizeof margs + 5u + 1u;
	f = g + 5u + 2u + 2u + 1u;
	k = f + 5u;
	w = k + 2u;
	call_to(&c, g);
	emit(&c, margs, (unsigned)sizeof margs);
	call_f = c.n;
	call_to(&c, f);
	ret(&c);
	call_to(&c, w);                         /* G: call W; test esi,esi; jne K; ret (K is G's body: the lower entry reaches it first, by a branch) */
	E(&c, 0x85, 0xf6);
	c.b[c.n] = 0x75;
	c.b[c.n + 1u] = (uint8_t)(k - (c.n + 2u));
	c.n += 2u;
	ret(&c);
	call_to(&c, w);                         /* F: call W, and on into K, a block of G */
	E(&c, 0x90);                            /* K: nop; ret */
	ret(&c);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	s = scan(elf64(&c, NULL, 0), &o);
	CK(s != NULL);
	if (!s)
		return;
	n_g = node_at(s, call_g);
	n_f = node_at(s, call_f);
	printf("  suffix: nodes at main's call of G %u, of F %u (want >= 1 each)\n", n_g, n_f);
	CK(n_g >= 1u);
	CK(n_f >= 1u);                          /* old: 0 - F's rest ran into G's middle (K) and was "not quiet"; read on through K's records it returns */
	kgenome_diag_scan_free(s);
}

/* ---- PASS B ON THE RECORDS (E13: the mutants E12 left alive) ---- */

static unsigned caps_at(const struct kgenome_diag_scan *s, unsigned off, unsigned cap)
{
	uint32_t i, n = 0;

	for (i = 0; i < kgenome_diag_scan_count(s); i++)
		if (kgenome_diag_scan_at(s, i)->at == 0x78u + off && kgenome_diag_scan_at(s, i)->cap == cap)
			n++;
	return n;
}

/* kind 0 RET: main `test esi,esi; jne Y; margs; ret; Y: call W; ret` - Y is reached by the branch, where none of margs was set: pass B's frame starts
 * again after the ret (no ALLOC_EXEC at Y). kind 1 KILL: `margs; loop +0; call W` - the loop writes rcx (W's prot): no ALLOC_EXEC. kind 2 GLOBAL:
 * `socket; mov [G],rax; mov rsi,[G]; connect; mov [G],0` - store and load in one segment - the load reads what the store left (the connect links the socket). kind 3 SLOT: the
 * same with `mov rsi,[rsp+VA(G)]` - a stack word whose key equals the global's address is not the global (no link). */
static void t_passb(int kind)
{
	static const char *const nm[] = { "ret", "kill", "global", "slot" };
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned site, w, g, n, want;

	c.n = 0;
	if (kind <= 1) {
		if (kind == 0)
			E(&c, 0x85, 0xf6, 0x75, (uint8_t)(sizeof margs + 1u));
		emit(&c, margs, (unsigned)sizeof margs);
		if (kind == 0)
			ret(&c);
		else
			E(&c, 0xe2, 0x00);
		site = c.n;
		w = site + 6u;
		call_to(&c, w);
		ret(&c);
		emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
		s = scan(elf64(&c, NULL, 0), &o);
		CK(s != NULL);
		if (!s)
			return;
		n = caps_at(s, site, KGENOME_NUCLEO_ALLOC_EXEC);
		want = 0;
	} else {
		/* main (61 or 62 bytes) | W | 8 | G */
		const unsigned main_n = kind == 2 ? 61u : 62u;

		w = main_n;
		g = w + (unsigned)sizeof sys_wrapper + 8u;
		E(&c, 0xbf, 41, 0, 0, 0, 0xbe, 2, 0, 0, 0, 0xba, 1, 0, 0, 0);   /* socket(2, 1) */
		call_to(&c, w);
		rip(&c, 0x48, 0x89, 0x05, g);                                   /* mov [G], rax */
		if (kind == 2) {
			rip(&c, 0x48, 0x8b, 0x35, g);                           /* mov rsi, [G] */
		} else {
			E(&c, 0x48, 0x8b, 0xb4, 0x24);                          /* mov rsi, [rsp + VA(G)] */
			p32(c.b, c.n, 0x400078u + g);
			c.n += 4u;
		}
		E(&c, 0xbf, 42, 0, 0, 0, 0x31, 0xd2, 0x31, 0xc9, 0x90);        /* connect(fd, 0, 0) */
		site = c.n;
		call_to(&c, w);
		E(&c, 0x48, 0xc7, 0x05);                                       /* mov qword [G], 0: a later round finds no node in G (E13: the */
		p32(c.b, c.n, (uint32_t)(g - (c.n + 8u)));                      /* global table carries G across pass B's rounds, which hid the */
		p32(c.b, c.n + 4u, 0u);                                         /* split mutant) */
		c.n += 8u;
		ret(&c);
		CK(c.n == main_n);
		emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
		s = scan(elf64(&c, NULL, 0), &o);
		CK(s != NULL);
		if (!s)
			return;
		n = linked(s, site);
		want = kind == 2 ? 1u : 0u;
	}
	printf("  passb : %-6s %u (want %u)\n", nm[kind], n, want);
	CK(n == want);
	kgenome_diag_scan_free(s);
}

/* ---- NOT WANTED (E13): a walk nobody asked block records of places its records without calling the builder (the call alone was +0.78 % Ir on the
 * release corpora, where no route reads them: callgrind e13/cg r1). kind 0: the walk made with its trace and no table asked; kind 1: the syscall route (built). */
static void t_unwanted(int kind)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_scan *s;
	uint64_t n;

	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);	/* (t_record's image) */
	call_to(&c, c.n + 6u);
	ret(&c);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	n = elf64(&c, NULL, 0);
	memset(&ei, 0, sizeof ei);
	memset(&o, 0, sizeof o);
	CK(kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&ei), &o));
	o.file_header = &ei;
	memset(&in, 0, sizeof in);
	in.relocs = reltab_hold(&o, img, n);
	n_brec_calls = 0;
	if (kind) {
		s = kgenome_diag_scan_with_inputs(&o, img, n, KGENOME_DIAG_RUN_SYSCALL, &in);
		CK(s != NULL);
		if (s)
			kgenome_diag_scan_free(s);
	} else {                /* the engine's walk of an object no route reads records of: made with its trace, no table asked (objctx_diag.c) */
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();

		CK(wk && kgenome_diag_walk_ensure(wk, &o, img, n, 1));
		kgenome_diag_walk_free(wk);
	}
	printf("  unwanted: %s, record builder called %u times (want %s)\n", kind ? "syscall route" : "walk with trace", n_brec_calls, kind ? "> 0" : "0");
	CK(kind ? n_brec_calls > 0u : n_brec_calls == 0u);
}

/* ---- GROUP MEMORY (E28) ----
 *
 * THE GROUP IN HAND HOLDS NO COPY OF ITS INSTRUCTIONS (E28; owner: "lệnh không lưu lâu"): they are read from the walk's trace, which already holds
 * them. E22-E27 unpacked every instruction of the group into an array of 80 B records (doubled as it grew) beside the trace's ~15 B: corp300 019 (sigs
 * db) held one group of 526,919 instructions in 83.9 MB of it. HELD TO: the scan's ledger peak grows by less than 40 B an instruction between a function
 * of K and of 4K instructions in one block (the blocks, the nodes and the groups do not change; the trace is the only thing that follows the
 * instructions). RED on the E27 tree: the copy's 80 B an instruction. Old tests missed it: (c) the rows count reads and nodes, never the bytes the
 * group holds.
 */
static uint64_t group_peak(unsigned k)
{
	static struct cb c;
	static struct kgenome_obj o;
	struct kgenome_diag_scan *s;
	unsigned i, f, w;
	uint64_t peak = 0;

	c.n = 0;
	emit(&c, margs, (unsigned)sizeof margs);
	f = c.n + 6u;
	w = f + 2u * k + 6u;
	call_to(&c, f);
	ret(&c);
	for (i = 0; i < k; i++)
		E(&c, 0x89, 0xc0);              /* mov eax, eax */
	call_to(&c, w);
	ret(&c);
	emit(&c, sys_wrapper, (unsigned)sizeof sys_wrapper);
	{
		/* the walk held on a ledger of its own, as the engine holds it (objctx_diag.c oc_walk): the scan's ledger is then what the routes and the
		 * wrapper analysis hold */
		const uint64_t n = elf64(&c, NULL, 0);
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		struct kgenome_ledger lg;
		struct kgenome_diag_inputs in;

		memset(&ei, 0, sizeof ei);
		memset(&o, 0, sizeof o);
		CK(wk != NULL && kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&ei), &o));
		if (!wk)
			return 0;
		o.file_header = &ei;
		kgenome_ledger_init(&lg, 0);
		kgenome_diag_walk_hold_ledger(wk, &lg);
		memset(&in, 0, sizeof in);
		in.walk = wk;
		in.relocs = reltab_hold(&o, img, n);
		s = kgenome_diag_scan_with_inputs(&o, img, n, KGENOME_DIAG_RUN_SYSCALL, &in);
		CK(s != NULL);
		if (s) {
			(void)kgenome_diag_scan_bytes(s, &peak);
			kgenome_diag_scan_free(s);
		}
		kgenome_diag_walk_free(wk);
	}
	return peak;
}

static void t_group_mem(void)
{
	const uint64_t a = group_peak(1000u), b = group_peak(4000u);

	printf("  group : scan ledger peak %llu (1000 instructions), %llu (4000): %.1f B an instruction\n", (unsigned long long)a,
	       (unsigned long long)b, b > a ? (double)(b - a) / 3000.0 : 0.0);
	CK(a > 0u && b >= a);
	CK(b - a < 3000u * 40u);
}

int main(void)
{
	printf("wrapper_read_once\n");
	t_more();
	t_round();
	t_globals(0);
	t_globals(1);
	t_globals(2);
	t_budget();
	t_quiet();
	t_blocks(0);
	t_blocks(1);
	t_noret();
	t_record(0);
	t_record(1);
	t_record(2);
	t_uncalled();
	t_suffix();
	t_passb(0);
	t_passb(1);
	t_passb(2);
	t_passb(3);
	t_unwanted(0);
	t_unwanted(1);
	t_group_mem();
	printf("  every test: scans whose readers left the walk held %u\n", n_held);
	CK(n_held == 0u);                       /* every reader opened lets the walk go (E3B-D1) */
	printf("%s\n", hk_fails ? "FAIL" : "PASS");
	return hk_fails ? 1 : 0;
}
