/*
 * t1_walk_elf.c - ATTACKING TESTS OF THE TIER-1 WALK OF AN ELF (phenotype/diag_wrapper_reach.c, diag_wrapper_walk.c's trace, fntab_build_walk.c,
 * fntab_derive.c, frame.c's early count): random objects of x86-64, i386 and AArch64 code assembled here, written into an ELF by the function-table kit
 * (fntab_kit.h), and every product of the walk held to an oracle that knows each instruction the generator wrote.
 *
 * ROWS
 *   REACH      the walk reads exactly the instructions a descent from the entry reaches (the oracle, on the generator's own instruction list), each once: the
 *              trace served back through kgenome_diag_code_run holds that set and nothing else, decodes nothing (stats), and every record equals what the
 *              decoder writes at its offset, field for field (ROUND TRIP of the packed trace)
 *   TABLE      the function table of the walk (kgenome_diag_funcs_with_walk): the entry and every direct call target that was read is a function start of trust
 *              DERIVED; entries sorted and disjoint; no byte the walk did not reach is inside a function's first range
 *   (EARLY     went with the frame, E17: the early count was the frame's; since E16 the stored record of the walk is the decision, and
 *              tests/unit/cfgsign_wk.c holds that its keys are the keeping call's)
 *   IDEM       a second ensure makes no second walk (kgenome_diag_walk_runs); a second table equals the first; a walk without a trace has the same blocks
 *   CAPPED     a trace cut at every size (kgenome_diag_walk_set_cap) serves the same instructions (decoded again past the cut, said by `capped`)
 *   HOSTILE    an entry outside the code, an entry inside an instruction, code that is junk, a call into the ELF header, a text of one byte
 *   OWNER      (BLOCK step 1, 2026-12-07) every block of the walk says it is decoded (K_DECODED) and names the function it is part of (`fn`, the entry block):
 *              an entry names itself, an owner is an entry, and the blocks naming a derived function's entry are exactly the walk blocks inside its ranges
 *              (the table and the blocks are one fact); hand-made blocks: a jump-table case is its dispatcher's, a tail-jumped block its own
 * Seeds are fixed and printed with every failure (SEED=). No malware: the bytes are assembled here.
 * Why the old tests missed OWNER: (a) the block had no owner and no decoded state to check; the derivation's owners lived in a local array.
 * Why the old tests missed what this covers: (b) the walk's tests are single shapes (cfg_obj_elf.c is disabled, decode_held.c holds one object): no row
 * compared a random object's walk, trace and table to an independent reach, nor cut the trace at every size.
 */
#include "fntab_kit.h"

#include <celllysis/cfg.h>
#include <celllysis/cfg_private.h>
#include <genotype/image/obj.h>
#include <phenotype/fntab_build_private.h>
#include <phenotype/diag_wrapper_private.h>
#include <genotype/image/pe_image.h>
#include "../../info_itab.h"
#include "cut_kit.h"

static unsigned long g_ck;
static int g_verbose;            /* argv[1]: print the walk's entries of an object that fails */
#define CKS(c, ...) do { g_ck++; if (!(c)) { printf("  FAIL %s:%d  %s  ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

struct rng { uint64_t s; };
static uint64_t rnext(struct rng *r) { uint64_t x = r->s; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; r->s = x; return x * 0x2545f4914f6cdd1dull; }
static uint32_t rbelow(struct rng *r, uint32_t n) { return n ? (uint32_t)(rnext(r) >> 33) % n : 0u; }

/* ---- the generator: functions of known instructions ---- */
enum { K_NOP, K_ALU, K_PUSH, K_POP, K_JCC, K_JMP, K_CALL, K_RET, K_UD, K_TAIL };
#define MAXI 4096u
#define MAXF 24u

struct insn { uint32_t off, len; uint8_t kind; uint32_t tgt; };      /* tgt: an instruction index (JCC/JMP), a function index (CALL/TAIL) */
struct gen {
	unsigned arch;                  /* KGENOME_ARCH_* */
	int c64;
	uint16_t em;
	struct insn in[MAXI];
	uint32_t n;
	uint32_t fstart[MAXF], fend[MAXF], nf;       /* instruction index ranges of the functions */
	uint8_t text[0x3000];
	uint32_t text_n;
};

static int fixed(const struct gen *g) { return g->arch == KGENOME_ARCH_ARM64; }

static uint32_t len_of(const struct gen *g, uint8_t k)
{
	if (fixed(g))
		return 4;
	switch (k) {
	case K_ALU: return 2;
	case K_JCC: return 6;
	case K_JMP: case K_CALL: case K_TAIL: return 5;
	case K_UD: return 2;
	default: return 1;
	}
}

static void put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* Functions laid out one after another, int3 (x86) or udf #0 (AArch64) between them; f0 is the entry. */
static void gen_make(struct gen *g, struct rng *r)
{
	uint32_t f, i, at = 0;

	g->n = 0;
	g->nf = 2u + rbelow(r, MAXF - 2u);
	for (f = 0; f < g->nf; f++) {
		const uint32_t m = 2u + rbelow(r, 30);

		g->fstart[f] = g->n;
		for (i = 0; i < m && g->n < MAXI - 2u; i++) {
			const uint32_t roll = rbelow(r, 100);
			uint8_t k = roll < 30 ? K_NOP : roll < 45 ? K_ALU : roll < 50 ? K_PUSH : roll < 55 ? K_POP : roll < 72 ? K_JCC : roll < 78 ? K_JMP :
				    roll < 92 ? K_CALL : roll < 96 ? K_RET : roll < 98 ? K_TAIL : K_UD;

			if (fixed(g) && (k == K_PUSH || k == K_POP))
				k = K_NOP;
			if (k == K_UD && fixed(g))
				k = K_RET;
			g->in[g->n].kind = k;
			g->in[g->n].tgt = (k == K_CALL || k == K_TAIL) ? rbelow(r, g->nf) : g->fstart[f] + rbelow(r, m);    /* a branch stays in its function */
			g->n++;
		}
		g->in[g->n].kind = K_RET;
		g->in[g->n].tgt = 0;
		g->n++;
		g->fend[f] = g->n;
		/* the entry is a start routine: straight to its first call (an entry that begins with a jump: T1T-7's own row) */
		if (!f && g->fend[0] - g->fstart[0] >= 3u) {
			g->in[0].kind = K_NOP;
			g->in[1].kind = K_CALL;
			g->in[1].tgt = 1u + rbelow(r, g->nf - 1u);
		}
		/* a branch target past the function's last instruction is pulled in */
		for (i = g->fstart[f]; i < g->fend[f]; i++)
			if ((g->in[i].kind == K_JCC || g->in[i].kind == K_JMP) && g->in[i].tgt >= g->fend[f])
				g->in[i].tgt = g->fend[f] - 1u;
	}
	/* layout */
	for (f = 0; f < g->nf; f++) {
		for (i = g->fstart[f]; i < g->fend[f]; i++) {
			g->in[i].off = at;
			g->in[i].len = len_of(g, g->in[i].kind);
			at += g->in[i].len;
		}
		at += fixed(g) ? 4u * rbelow(r, 3) : rbelow(r, 7);      /* filler between functions */
	}
	g->text_n = at;
	memset(g->text, fixed(g) ? 0x00 : 0xcc, sizeof g->text);
	for (i = 0; i < g->n; i++) {
		uint8_t *w = g->text + g->in[i].off;
		const struct insn *q = &g->in[i];
		const uint32_t tof = (q->kind == K_CALL || q->kind == K_TAIL) ? g->in[g->fstart[q->tgt]].off : g->in[q->tgt].off;
		const int32_t rel = (int32_t)tof - (int32_t)q->off;

		if (fixed(g)) {
			switch (q->kind) {
			case K_JCC: put_le32(w, 0x54000001u | (((uint32_t)(rel >> 2) & 0x7ffffu) << 5)); break;
			case K_JMP: case K_TAIL: put_le32(w, 0x14000000u | ((uint32_t)(rel >> 2) & 0x3ffffffu)); break;
			case K_CALL: put_le32(w, 0x94000000u | ((uint32_t)(rel >> 2) & 0x3ffffffu)); break;
			case K_RET: put_le32(w, 0xd65f03c0u); break;
			case K_ALU: put_le32(w, 0x8b020020u); break;            /* add x0, x1, x2 */
			default: put_le32(w, 0xd503201fu); break;
			}
			continue;
		}
		switch (q->kind) {
		case K_NOP: w[0] = 0x90; break;
		case K_ALU: w[0] = 0x31; w[1] = 0xc0; break;
		case K_PUSH: w[0] = 0x55; break;
		case K_POP: w[0] = 0x5d; break;
		case K_RET: w[0] = 0xc3; break;
		case K_UD: w[0] = 0x0f; w[1] = 0x0b; break;
		case K_JCC: w[0] = 0x0f; w[1] = 0x85; put_le32(w + 2, (uint32_t)(rel - 6)); break;
		case K_JMP: case K_TAIL: w[0] = 0xe9; put_le32(w + 1, (uint32_t)(rel - 5)); break;
		case K_CALL: w[0] = 0xe8; put_le32(w + 1, (uint32_t)(rel - 5)); break;
		}
	}
}

/* The oracle: the instructions a descent from the entry (f0's first) reads. A call goes on after itself; ret, ud2, jmp end a path. */
static void gen_reach(const struct gen *g, uint8_t *rd)
{
	uint32_t *wl = malloc((size_t)(g->n + 1u) * 2u * sizeof *wl), nw = 0;

	memset(rd, 0, g->n);
	wl[nw++] = 0;
	while (nw) {
		uint32_t i = wl[--nw];

		while (i < g->n && !rd[i]) {
			const struct insn *q = &g->in[i];

			rd[i] = 1;
			if (q->kind == K_JCC || q->kind == K_JMP)
				wl[nw++] = q->tgt;
			if (q->kind == K_CALL || q->kind == K_TAIL)
				wl[nw++] = g->fstart[q->tgt];
			if (q->kind == K_JMP || q->kind == K_TAIL || q->kind == K_RET || q->kind == K_UD)
				break;
			i++;
		}
	}
	free(wl);
}

static int32_t insn_at(const struct gen *g, uint32_t off)
{
	uint32_t lo = 0, hi = g->n;

	while (lo < hi) {
		const uint32_t mid = (lo + hi) / 2u;

		if (g->in[mid].off < off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < g->n && g->in[lo].off == off ? (int32_t)lo : -1;
}

/* ---- the ELF ---- */
struct obj1 {
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	uint32_t n;
};

static int elf_of(const struct gen *g, struct obj1 *x)
{
	struct elf_in in;

	memset(&in, 0, sizeof in);
	in.c64 = g->c64;
	in.em = g->em;
	in.base = 0x400000u;
	in.text = g->text;
	in.text_n = g->text_n;
	in.sections = 1;
	x->n = elf_build(&in, B);
	return parse(B, x->n, &x->ei, &x->o);
}

/* ---- the run's observer ---- */
struct col {
	struct kgenome_cell_insn *v;
	uint32_t n, cap, nulls;
};

static void col_fn(void *u, const struct kgenome_cell_insn *in)
{
	struct col *c = u;

	if (!in) {
		c->nulls++;
		return;
	}
	if (c->n == c->cap) {
		c->cap = c->cap ? c->cap * 2u : 256u;
		c->v = realloc(c->v, (size_t)c->cap * sizeof *c->v);
	}
	c->v[c->n++] = *in;
}

static void run_text(const struct obj1 *x, struct kgenome_diag_walk *wk, uint64_t off, uint64_t n, struct col *c, struct kgenome_diag_code_run_stats *st)
{
	struct kgenome_diag_code_req q;

	memset(&q, 0, sizeof q);
	q.obj = &x->o;
	q.base = B;
	q.size = x->n;
	q.off = off;
	q.n = n;
	q.va = 0x400000u + off;
	q.fn = col_fn;
	q.user = c;
	q.wk = wk;
	q.st = st;
	kgenome_diag_code_run(&q);
}

static int same_insn(const struct kgenome_cell_insn *a, const struct kgenome_cell_insn *b)
{
	unsigned k;

	if (a->at != b->at || a->at_va != b->at_va || a->len != b->len || a->op != b->op || a->flags != b->flags || a->cond != b->cond || a->wmask != b->wmask ||
	    a->target_va != b->target_va || a->n_op != b->n_op)
		return 0;
	for (k = 0; k < a->n_op; k++)
		if (a->o[k].kind != b->o[k].kind || a->o[k].reg != b->o[k].reg || a->o[k].index != b->o[k].index || a->o[k].scale != b->o[k].scale ||
		    a->o[k].size != b->o[k].size || a->o[k].flags != b->o[k].flags || a->o[k].disp != b->o[k].disp || a->o[k].imm != b->o[k].imm)
			return 0;
	return 1;
}

/* ---- the rows over one generated object ---- */
/* OWNER: the blocks' owners against the table of the same walk (see ROWS). Answers the number of disagreements. */
static uint32_t owner_check(const struct kgenome_cfg_obj *gb, const struct kgenome_func_set *fs)
{
	uint32_t i, bad = 0;

	if (!gb)
		return 1;
	if (!gb->fn_made || gb->fn_status != KGENOME_OK)
		return 1;
	for (i = 0; i < gb->n_b; i++) {
		const uint32_t f = gb->b[i].fn;

		if (!(gb->b[i].bits & KGENOME_CFG_OBJ_K_DECODED))
			bad++;
		if (f != KGENOME_CFG_NONE && (f >= gb->n_b || gb->b[f].fn != f))
			bad++;
	}
	for (i = 0; i < fs->n; i++) {
		const struct kgenome_func *fn = &fs->v[i];
		const uint32_t eb = kgenome_cfg_obj_block_at(gb, fn->off);
		uint32_t nr = kgenome_funcs_n_ranges(fs, i), r, in_rng = 0, named = 0, b;

		if (fn->end_source != KGENOME_FN_E_REACH)
			continue;
		if (eb == KGENOME_CFG_NONE || gb->b[eb].off != fn->off || gb->b[eb].fn != eb) {
			bad++;
			continue;
		}
		if (!nr)
			nr = 1;
		for (r = 0; r < nr; r++) {
			struct kgenome_func_range rg = kgenome_funcs_range(fs, i, r);

			if (!rg.len) {
				rg.off = fn->off;
				rg.len = fn->len;
			}
			for (b = 0; b < gb->n_b; b++)
				if (gb->b[b].off >= rg.off && gb->b[b].off < rg.off + rg.len) {
					in_rng++;
					bad += gb->b[b].fn != eb;
				}
		}
		for (b = 0; b < gb->n_b; b++)
			named += gb->b[b].fn == eb;
		bad += named != in_rng;
	}
	return bad;
}

static void one_object(struct gen *g, uint64_t seed, const char *name)
{
	struct obj1 x;
	struct kgenome_diag_walk *wk;
	uint8_t *rd = malloc(g->n + 1u);
	struct col c;
	struct kgenome_diag_code_run_stats st;
	uint32_t i, n_reach = 0, miss = 0, extra = 0, bad = 0;

	gen_reach(g, rd);
	for (i = 0; i < g->n; i++)
		n_reach += rd[i];
	if (!elf_of(g, &x)) {
		CKS(0, "SEED=%llu %s: the kit's ELF does not parse", (unsigned long long)seed, name);
		free(rd);
		return;
	}
	wk = kgenome_diag_walk_new();
	CKS(kgenome_diag_walk_ensure(wk, &x.o, B, x.n, 1), "SEED=%llu %s ensure", (unsigned long long)seed, name);
	/* REACH: the walk's blocks */
	{
		const struct kgenome_cfg_obj *gb = kgenome_diag_walk_blocks(wk);
		uint64_t sum = 0;

		CKS(gb && gb->status == KGENOME_OK, "SEED=%llu %s blocks status %d", (unsigned long long)seed, name, gb ? (int)gb->status : -1);
		for (i = 0; gb && i < gb->n_b; i++)
			sum += gb->b[i].n_insn;
		CKS(gb && gb->n_insn == n_reach && sum == n_reach, "SEED=%llu %s walk read %llu oracle %u", (unsigned long long)seed, name,
		    gb ? (unsigned long long)gb->n_insn : 0ull, n_reach);
		if (g_verbose && gb && gb->n_insn != n_reach)
			for (i = 0; i < gb->n_e; i++)
				printf("    entry %llu src %x blk %u why %u\n", (unsigned long long)gb->e[i].off, gb->e[i].src, gb->e[i].blk, gb->e[i].why);
	}
	/* REACH and ROUND TRIP: the text served back through the trace */
	memset(&c, 0, sizeof c);
	memset(&st, 0, sizeof st);
	run_text(&x, wk, TEXT_OFF, g->text_n, &c, &st);
	for (i = 0; i < c.n; i++) {
		const int32_t k = insn_at(g, (uint32_t)(c.v[i].at - TEXT_OFF));
		struct kgenome_cell_insn d;
		const uint32_t l = kgenome_cell_decode(x.o.arch, 0, B + c.v[i].at, (uint32_t)(TEXT_OFF + g->text_n - c.v[i].at), 0x400000u + c.v[i].at, &d);

		if (k < 0 || !rd[k])
			extra++;
		d.at = c.v[i].at;
		d.target = KGENOME_BROKEN;
		if (!l || !same_insn(&d, &c.v[i]))
			bad++;
	}
	for (i = 0; i < g->n; i++)
		if (rd[i]) {
			uint32_t j;

			for (j = 0; j < c.n && c.v[j].at != TEXT_OFF + g->in[i].off; j++)
				;
			if (j == c.n)
				miss++;
		}
	CKS(!extra && !miss && !bad && c.n == n_reach, "SEED=%llu %s trace: %u served, oracle %u, extra %u miss %u differ %u", (unsigned long long)seed, name, c.n,
	    n_reach, extra, miss, bad);
	CKS(st.decoded == 0 && st.from_trace == n_reach, "SEED=%llu %s served %llu from the trace, decoded %llu again", (unsigned long long)seed, name,
	    (unsigned long long)st.from_trace, (unsigned long long)st.decoded);
	free(c.v);
	/* TABLE */
	{
		struct kgenome_func_set fs, fs2;
		uint32_t f;

		memset(&fs, 0, sizeof fs);
		memset(&fs2, 0, sizeof fs2);
		kgenome_diag_funcs_with_walk(&x.o, B, x.n, wk, &fs);
		CKS(kgenome_diag_walk_runs(wk) == 1, "SEED=%llu %s the table made a second walk (%u)", (unsigned long long)seed, name, kgenome_diag_walk_runs(wk));
		for (f = 0; f < g->nf; f++) {
			const uint64_t at = TEXT_OFF + g->in[g->fstart[f]].off;
			int called = f == 0;

			for (i = 0; i < g->n && !called; i++)
				called = rd[i] && g->in[i].kind == K_CALL && g->in[i].tgt == f;
			if (called) {
				const struct kgenome_func *fn = fn_at(&fs, at);

				CKS(fn && fn->trust == KGENOME_FN_TRUST_DERIVED, "SEED=%llu %s function %u at %llu is no derived start", (unsigned long long)seed, name, f,
				    (unsigned long long)at);
			}
		}
		for (i = 0; i < fs.n; i++) {
			const struct kgenome_func *fn = &fs.v[i];

			if (i)
				CKS(fs.v[i - 1u].off + fs.v[i - 1u].len <= fn->off, "SEED=%llu %s table entries overlap at %llu", (unsigned long long)seed, name,
				    (unsigned long long)fn->off);
			if (fn->trust == KGENOME_FN_TRUST_DERIVED) {
				/* a derived first range is made of reached instructions only, back to back */
				uint64_t p = fn->off;

				while (p < fn->off + fn->len) {
					const int32_t k = insn_at(g, (uint32_t)(p - TEXT_OFF));

					if (k < 0 || !rd[k]) {
						CKS(0, "SEED=%llu %s function at %llu holds unreached byte %llu", (unsigned long long)seed, name, (unsigned long long)fn->off,
						    (unsigned long long)p);
						break;
					}
					p += g->in[k].len;
				}
			}
		}
		/* OWNER: the blocks and the table are one fact */
		{
			const uint32_t ob = owner_check(kgenome_diag_walk_blocks(wk), &fs);

			CKS(ob == 0, "SEED=%llu %s owners: %u disagreements with the table", (unsigned long long)seed, name, ob);
		}
		/* IDEM: the same table again */
		kgenome_diag_funcs_with_walk(&x.o, B, x.n, wk, &fs2);
		CKS(fs.n == fs2.n && (!fs.n || !memcmp(fs.v, fs2.v, (size_t)fs.n * sizeof *fs.v)) && fs.state == fs2.state && fs.partial == fs2.partial,
		    "SEED=%llu %s a second table differs", (unsigned long long)seed, name);
		kgenome_funcs_free(&fs);
		kgenome_funcs_free(&fs2);
	}
	/* IDEM: a second ensure is not a second walk; a walk with no trace reads the same blocks */
	CKS(kgenome_diag_walk_ensure(wk, &x.o, B, x.n, 1) && kgenome_diag_walk_runs(wk) == 1, "SEED=%llu %s a second ensure walked again", (unsigned long long)seed, name);
	{
		struct kgenome_diag_walk *nt = kgenome_diag_walk_new();
		const struct kgenome_cfg_obj *a = kgenome_diag_walk_blocks(wk), *b2;

		CKS(kgenome_diag_walk_ensure(nt, &x.o, B, x.n, 0), "SEED=%llu %s ensure without trace", (unsigned long long)seed, name);
		b2 = kgenome_diag_walk_blocks(nt);
		CKS(a && b2 && a->n_b == b2->n_b && a->n_insn == b2->n_insn && (!a->n_b || !memcmp(a->b, b2->b, (size_t)a->n_b * sizeof *a->b)),
		    "SEED=%llu %s a walk without a trace has other blocks", (unsigned long long)seed, name);
		kgenome_diag_walk_free(nt);
	}
	/* CAPPED: a trace cut at a size serves the same instructions, decoding past the cut */
	{
		static const uint64_t caps[] = { 1, 64, 300, 1000, 4096 };
		unsigned ci;
		struct col full;

		memset(&full, 0, sizeof full);
		run_text(&x, wk, TEXT_OFF, g->text_n, &full, NULL);
		for (ci = 0; ci < sizeof caps / sizeof *caps; ci++) {
			struct kgenome_diag_walk *cw = kgenome_diag_walk_new();
			struct col cc;
			struct kgenome_diag_code_run_stats cs;
			uint32_t j, diff = 0;

			kgenome_diag_walk_set_cap(cw, caps[ci]);
			CKS(kgenome_diag_walk_ensure(cw, &x.o, B, x.n, 1), "SEED=%llu %s capped ensure", (unsigned long long)seed, name);
			memset(&cc, 0, sizeof cc);
			memset(&cs, 0, sizeof cs);
			run_text(&x, cw, TEXT_OFF, g->text_n, &cc, &cs);
			for (j = 0; j < cc.n && j < full.n; j++)
				diff += !same_insn(&cc.v[j], &full.v[j]);
			CKS(cc.n == full.n && !diff, "SEED=%llu %s cap %llu: %u instructions, full %u, %u differ", (unsigned long long)seed, name,
			    (unsigned long long)caps[ci], cc.n, full.n, diff);
			if (cs.decoded)
				CKS(kgenome_diag_walk_capped(cw), "SEED=%llu %s cap %llu decoded %llu again and did not say capped", (unsigned long long)seed, name,
				    (unsigned long long)caps[ci], (unsigned long long)cs.decoded);
			free(cc.v);
			kgenome_diag_walk_free(cw);
		}
		/* THE WALK'S MEMORY IS THE LEDGER'S (T1-D1 / T1P-1, fixed 2026-11-30: the descent and the trace's working arrays were plain malloc, charged to nothing, and
		 * this row's 3000-byte ledger saw only the trace). Missed before: (c) the row checked the trace's refusal and that `used` stayed under the limit, never what
		 * the walk held. Three ledgers: (1) room for the descent and nothing more - the descent is whole, the trace refused (a cache: the same instructions are
		 * served, `capped` says it); (2) 3000 bytes - the descent is cut OVER_BUDGET, said on the ledger and in the blocks' status, nothing past the limit; (3) the
		 * descent's need, measured with no trace asked: lg.peak of that run. */
		{
			struct kgenome_ledger lg;
			struct kgenome_diag_walk *lw = kgenome_diag_walk_new();
			struct col cc;
			uint32_t j, diff = 0;
			uint64_t need;

			kgenome_ledger_init(&lg, 1ull << 30);
			kgenome_diag_walk_bind(lw, &lg);
			CKS(kgenome_diag_walk_ensure(lw, &x.o, B, x.n, 0) && lg.peak > 0 && kgenome_diag_walk_blocks(lw) &&
			    kgenome_diag_walk_blocks(lw)->status == KGENOME_OK, "SEED=%llu %s the descent alone: peak %llu", (unsigned long long)seed, name,
			    (unsigned long long)lg.peak);
			need = lg.peak;
			kgenome_diag_walk_free(lw);
			CKS(lg.used == 0, "SEED=%llu %s the descent gives its charge back (%llu)", (unsigned long long)seed, name, (unsigned long long)lg.used);
			kgenome_ledger_init(&lg, need);
			lw = kgenome_diag_walk_new();
			kgenome_diag_walk_bind(lw, &lg);
			CKS(kgenome_diag_walk_ensure(lw, &x.o, B, x.n, 1), "SEED=%llu %s ledger ensure", (unsigned long long)seed, name);
			memset(&cc, 0, sizeof cc);
			run_text(&x, lw, TEXT_OFF, g->text_n, &cc, NULL);
			for (j = 0; j < cc.n && j < full.n; j++)
				diff += !same_insn(&cc.v[j], &full.v[j]);
			CKS(cc.n == full.n && !diff && lg.peak <= need && kgenome_diag_walk_blocks(lw) && kgenome_diag_walk_blocks(lw)->status == KGENOME_OK &&
			    lg.status == KGENOME_OK && kgenome_diag_walk_capped(lw), "SEED=%llu %s ledger of the descent's need: %u instructions, full %u, peak %llu of %llu", (unsigned long long)seed, name,
			    cc.n, full.n, (unsigned long long)lg.peak, (unsigned long long)need);
			free(cc.v);
			kgenome_diag_walk_free(lw);
			kgenome_ledger_init(&lg, 3000);
			lw = kgenome_diag_walk_new();
			kgenome_diag_walk_bind(lw, &lg);
			(void)kgenome_diag_walk_ensure(lw, &x.o, B, x.n, 1);
			CKS(lg.peak <= 3000u && (need <= 3000u || (kgenome_diag_walk_blocks(lw) && kgenome_diag_walk_blocks(lw)->status == KGENOME_OVER_BUDGET &&
							      lg.status == KGENOME_OVER_BUDGET)), "SEED=%llu %s 3000-byte ledger: peak %llu, need %llu, status %d",
			    (unsigned long long)seed, name, (unsigned long long)lg.peak, (unsigned long long)need, (int)lg.status);
			kgenome_diag_walk_free(lw);
			CKS(lg.used == 0, "SEED=%llu %s a cut walk gives its charge back (%llu)", (unsigned long long)seed, name, (unsigned long long)lg.used);
			/* a roomy ledger: charged, nothing refused; a ledger of one byte: the descent is cut and the trace refused, said by `capped` */
			kgenome_ledger_init(&lg, 1ull << 30);
			lw = kgenome_diag_walk_new();
			kgenome_diag_walk_bind(lw, &lg);
			CKS(kgenome_diag_walk_ensure(lw, &x.o, B, x.n, 1) && lg.peak > 0 && !kgenome_diag_walk_capped(lw), "SEED=%llu %s roomy ledger: peak %llu capped %u",
			    (unsigned long long)seed, name, (unsigned long long)lg.peak, kgenome_diag_walk_capped(lw));
			kgenome_diag_walk_free(lw);
			CKS(lg.used == 0, "SEED=%llu %s the walk gives its charge back (%llu)", (unsigned long long)seed, name, (unsigned long long)lg.used);
			kgenome_ledger_init(&lg, 1);
			lw = kgenome_diag_walk_new();
			kgenome_diag_walk_bind(lw, &lg);
			CKS(kgenome_diag_walk_ensure(lw, &x.o, B, x.n, 1) && kgenome_diag_walk_capped(lw), "SEED=%llu %s a one-byte ledger caps the trace", (unsigned long long)seed,
			    name);
			kgenome_diag_walk_free(lw);
		}
		free(full.v);
	}
	kgenome_diag_walk_free(wk);
	free(rd);
}

static void t_random(void)
{
	static const struct { unsigned arch; int c64; uint16_t em; const char *name; } rows[] = {
		{ KGENOME_ARCH_X86_64, 1, 62, "x86-64" }, { KGENOME_ARCH_X86, 0, 3, "i386" }, { KGENOME_ARCH_ARM64, 1, 183, "aarch64" },
	};
	static struct gen g;
	unsigned r;
	uint64_t seed;

	for (r = 0; r < sizeof rows / sizeof *rows; r++)
		for (seed = 1; seed <= 120; seed++) {
			struct rng rg;

			rg.s = seed * 0x9e3779b97f4a7c15ull + r + 1u;
			memset(&g, 0, sizeof g);
			g.arch = rows[r].arch;
			g.c64 = rows[r].c64;
			g.em = rows[r].em;
			gen_make(&g, &rg);
			one_object(&g, seed, rows[r].name);
		}
}

/* ---- HOSTILE objects ---- */
static void walk_of(const uint8_t *text, uint32_t n, uint64_t entry_off, struct obj1 *x, struct kgenome_diag_walk **wk)
{
	struct elf_in in;

	memset(&in, 0, sizeof in);
	in.c64 = 1;
	in.em = 62;
	in.base = 0x400000u;
	in.text = text;
	in.text_n = n;
	in.sections = 1;
	x->n = elf_build(&in, B);
	CKS(parse(B, x->n, &x->ei, &x->o), "hostile parse");
	if (entry_off != KGENOME_BROKEN) {
		/* the entry point rewritten: e_entry (offset 24) and the parsed object's own */
		uint64_t va = 0x400000u + entry_off;

		memcpy(B + 24, &va, 8);
		CKS(parse(B, x->n, &x->ei, &x->o), "hostile parse 2");
	}
	*wk = kgenome_diag_walk_new();
	CKS(kgenome_diag_walk_ensure(*wk, &x->o, B, x->n, 1), "hostile ensure");
}

static void t_hostile(void)
{
	static uint8_t t[64];
	struct obj1 x;
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	struct kgenome_func_set fs;

	/* the entry inside an instruction: `mov eax, imm32` at 0, the entry at 1 (bytes 90 90 90 c3: three nops and a ret) */
	memcpy(t, "\xb8\x90\x90\x90\xc3\xc3", 6);
	walk_of(t, 6, TEXT_OFF + 1u, &x, &wk);
	g = kgenome_diag_walk_blocks(wk);
	CKS(g && g->n_insn == 4 && g->n_b == 1 && g->b[0].off == TEXT_OFF + 1u, "entry inside an instruction: read from the entry (%llu insns)",
	    g ? (unsigned long long)g->n_insn : 0ull);
	kgenome_diag_walk_free(wk);
	/* the entry outside the code: the ELF header */
	memcpy(t, "\x90\xc3", 2);
	walk_of(t, 2, 0, &x, &wk);
	g = kgenome_diag_walk_blocks(wk);
	CKS(g && g->n_insn == 0 && g->n_e >= 1, "entry in the header: nothing read (%llu)", g ? (unsigned long long)g->n_insn : 0ull);
	memset(&fs, 0, sizeof fs);
	kgenome_diag_funcs_with_walk(&x.o, B, x.n, wk, &fs);
	CKS(fs.n_undeclared >= 1 && (fs.partial & KGENOME_FNTAB_P_UNDECLARED), "entry in the header: the code is one undeclared unit");
	kgenome_funcs_free(&fs);
	kgenome_diag_walk_free(wk);
	/* junk: every byte 0xff (no instruction ends inside the extent) */
	memset(t, 0xff, sizeof t);
	walk_of(t, sizeof t, KGENOME_BROKEN, &x, &wk);
	g = kgenome_diag_walk_blocks(wk);
	CKS(g && g->n_b == 0, "junk text: no block (%u)", g ? g->n_b : 99u);
	kgenome_diag_walk_free(wk);
	/* a call into the ELF header, a jmp into the middle of the call, a one-byte text */
	{
		int32_t d = (int32_t)(0 - (TEXT_OFF + 5));

		t[0] = 0xe8;
		memcpy(t + 1, &d, 4);
		t[5] = 0xeb;
		t[6] = (uint8_t)(int8_t)(2 - 7);       /* jmp 2: inside the call */
		walk_of(t, 7, KGENOME_BROKEN, &x, &wk);
		g = kgenome_diag_walk_blocks(wk);
		CKS(g && g->n_insn == 2 && g->n_loose >= 2, "call into the header, jmp into the call: two reads, two loose (%u)", g ? g->n_loose : 0u);
		kgenome_diag_walk_free(wk);
	}
	t[0] = 0xc3;
	walk_of(t, 1, KGENOME_BROKEN, &x, &wk);
	g = kgenome_diag_walk_blocks(wk);
	CKS(g && g->n_insn == 1 && g->n_b == 1 && g->b[0].term == KGENOME_CFG_OBJ_T_RET, "one-byte text");
	kgenome_diag_walk_free(wk);
	/* T1T-7 (fixed 2026-11-30): main's finder reads the entry to its first call (first_call_arg) and FOLLOWS a direct jmp that is the entry's first instruction;
	 * it stepped over it (`i > 0`), and the call it found behind the jmp named the anchor's root, entered (CALLED) though no path from the entry reaches it.
	 * Missed before: (b) every generated entry began with a nop and a call (the generator's start routine), never with a jump.
	 * A ret stops the finder (the cursor ends there): the first row is the guard of that, the second the defect, the third the start routine behind the jump. */
	{
		int32_t d = 6 - 6;

		t[0] = 0xc3;
		t[1] = 0xe8;
		memcpy(t + 2, &d, 4);
		memcpy(t + 6, "\x90\x90\xc3", 3);
		walk_of(t, 9, KGENOME_BROKEN, &x, &wk);
		g = kgenome_diag_walk_blocks(wk);
		CKS(g && g->n_insn == 1, "ret at the entry: one instruction read (%llu)", g ? (unsigned long long)g->n_insn : 0ull);
		kgenome_diag_walk_free(wk);
		/* `jmp +5` at the entry: 0: jmp 7; 2: call 9 (no path runs it); 7: ret; 8: int3; 9: g: nop; ret. Right: 0 and 7 read, g not. */
		t[0] = 0xeb;
		t[1] = 0x05;            /* jmp 7 */
		t[2] = 0xe8;
		d = 9 - 7;
		memcpy(t + 3, &d, 4);
		memcpy(t + 7, "\xc3\xcc\x90\xc3", 4);
		walk_of(t, 11, KGENOME_BROKEN, &x, &wk);
		g = kgenome_diag_walk_blocks(wk);
		CKS(g && kgenome_cfg_obj_block_at(g, TEXT_OFF + 9u) == KGENOME_CFG_NONE && g->n_insn == 2 && wk->start_off == KGENOME_BROKEN,
		    "T1T-7 (jmp at the entry): the call behind the jmp names nothing, 2 read (%llu)", g ? (unsigned long long)g->n_insn : 0ull);
		kgenome_diag_walk_free(wk);
		/* the jump leads to the start routine: 0: jmp 7; 2: call 15 (no path runs it); 7: call 13; 12: ret; 13: s: nop; ret; 15: nop; ret. The routine at 7 is read
		 * and its call names the start routine 13 (the anchor's root); 15 is not read */
		t[0] = 0xeb;
		t[1] = 0x05;
		t[2] = 0xe8;
		d = 15 - 7;
		memcpy(t + 3, &d, 4);
		t[7] = 0xe8;
		d = 13 - 12;
		memcpy(t + 8, &d, 4);
		memcpy(t + 12, "\xc3\x90\xc3\x90\xc3", 5);
		walk_of(t, 17, KGENOME_BROKEN, &x, &wk);
		g = kgenome_diag_walk_blocks(wk);
		CKS(g && wk->start_off == TEXT_OFF + 13u && kgenome_cfg_obj_block_at(g, TEXT_OFF + 13u) != KGENOME_CFG_NONE &&
		    kgenome_cfg_obj_block_at(g, TEXT_OFF + 15u) == KGENOME_CFG_NONE, "T1T-7: the start routine behind the entry's jump (start %llx)",
		    (unsigned long long)wk->start_off);
		kgenome_diag_walk_free(wk);
	}
	/* API edges */
	CKS(kgenome_diag_walk_blocks(NULL) == NULL && kgenome_diag_walk_runs(NULL) == 0 && kgenome_diag_walk_capped(NULL) == 0, "walk API on NULL");
	kgenome_diag_walk_free(NULL);
}

/* fntab_derive.c promote_jumps (the survivor of the decision-site mutation `own[case] == own[b]`): a block that a jump of the body AND a case of the body's own
 * jump table reach is a case, not a tail call: one function. Blocks made by hand: 0: the entry (seed), a read jump table naming 0x20 and 0x40; 0x20: jmp
 * 0x40; 0x40: ret. Each a run of its own. */
static void t_derive_switch_case(void)
{
	struct kgenome_cfg_obj g;
	struct kgenome_cfg_obj_block b[3];
	struct kgenome_cfg_obj_entry e;
	uint32_t sw[2] = { 1, 2 };
	struct kgenome_fntab_parts pt;
	struct kgenome_fntab_derived d;

	memset(&g, 0, sizeof g);
	memset(b, 0, sizeof b);
	b[0].off = 0; b[0].len = 8; b[0].n_insn = 1; b[0].term = KGENOME_CFG_OBJ_T_SWITCH; b[0].flags = KGENOME_CFG_OBJ_B_SEED; b[0].sw_first = 0; b[0].n_sw = 2;
	b[0].succ[0] = b[0].succ[1] = KGENOME_CFG_NONE;
	b[1].off = 0x20; b[1].len = 5; b[1].n_insn = 1; b[1].term = KGENOME_CFG_OBJ_T_JUMP; b[1].flags = KGENOME_CFG_OBJ_B_SWITCHED; b[1].succ[0] = 2;
	b[1].succ[1] = KGENOME_CFG_NONE;
	b[2].off = 0x40; b[2].len = 1; b[2].n_insn = 1; b[2].term = KGENOME_CFG_OBJ_T_RET; b[2].flags = KGENOME_CFG_OBJ_B_SWITCHED | KGENOME_CFG_OBJ_B_BRANCHED;
	b[2].succ[0] = b[2].succ[1] = KGENOME_CFG_NONE;
	memset(&e, 0, sizeof e);
	e.off = 0;
	e.src = KGENOME_FN_S_ENTRY;
	e.blk = 0;
	g.b = b;
	g.n_b = 3;
	g.sw = sw;
	g.n_sw = 2;
	g.e = &e;
	g.n_e = 1;
	memset(&pt, 0, sizeof pt);
	memset(&d, 0, sizeof d);
	d.parts = &pt;
	/* blocks the walk did not make have no owners: the table says so and lists nothing */
	kgenome_fntab_blocks_derive(&g, &d);
	CKS(d.fn.n == 0 && d.over && pt.n == 0, "derive before the ownership: %u functions, over %d", d.fn.n, d.over);
	kgenome_fntab_list_free(&d.fn);
	memset(&d, 0, sizeof d);
	d.parts = &pt;
	kgenome_fntab_blocks_own(&g, NULL);
	CKS(g.fn_made && g.fn_status == KGENOME_OK && b[0].fn == 0 && b[1].fn == 0 && b[2].fn == 0, "OWNER: a case is its dispatcher's (%u %u %u)", b[0].fn, b[1].fn,
	    b[2].fn);
	kgenome_fntab_blocks_derive(&g, &d);
	CKS(d.status == KGENOME_OK && d.fn.n == 1 && d.fn.v[0].off == 0 && pt.n == 2, "a case reached by a jump too: one function of three runs (%u functions, %u parts)",
	    d.fn.n, pt.n);
	/* without the table the same jump is a tail call across code: the block becomes a function (DERIVED_JUMP) */
	b[0].n_sw = 0;
	b[0].term = KGENOME_CFG_OBJ_T_JUMP;
	b[0].succ[0] = 1;
	kgenome_fntab_list_free(&d.fn);
	memset(&d, 0, sizeof d);
	pt.n = 0;
	d.parts = &pt;
	kgenome_fntab_blocks_own(&g, NULL);
	CKS(b[0].fn == 0 && b[1].fn == 1 && b[2].fn == 2, "OWNER: a tail-jumped block owns itself (%u %u %u)", b[0].fn, b[1].fn, b[2].fn);
	kgenome_fntab_blocks_derive(&g, &d);
	CKS(d.fn.n == 3 && (d.fn.v[2].source & KGENOME_FN_S_DERIVED_JUMP), "jumps only: every far block a tail-called function (%u)", d.fn.n);
	/* the ownership's own working arrays on a ledger with no room: refused and said, every block without an owner, the table empty and cut */
	{
		struct kgenome_ledger lg0;

		kgenome_ledger_init(&lg0, 1u);
		kgenome_fntab_blocks_own(&g, &lg0);
		CKS(g.fn_status == KGENOME_OVER_BUDGET && b[0].fn == KGENOME_CFG_NONE && b[1].fn == KGENOME_CFG_NONE && lg0.used == 0, "OWNER refused: status %d used %llu",
		    (int)g.fn_status, (unsigned long long)lg0.used);
		kgenome_fntab_list_free(&d.fn);
		memset(&d, 0, sizeof d);
		pt.n = 0;
		d.parts = &pt;
		kgenome_fntab_blocks_derive(&g, &d);
		CKS(d.fn.n == 0 && d.over && d.status == KGENOME_OVER_BUDGET, "derive after a refused ownership: %u functions status %d", d.fn.n, (int)d.status);
		kgenome_fntab_blocks_own(&g, NULL);     /* the rows below read the owners again */
		/* the ownership's bound of promotion passes fired (fn_over): the table keeps what it has and says the cut */
		kgenome_fntab_list_free(&d.fn);
		memset(&d, 0, sizeof d);
		pt.n = 0;
		d.parts = &pt;
		g.fn_over = 1;
		kgenome_fntab_blocks_derive(&g, &d);
		CKS(d.fn.n == 3 && d.over && d.status == KGENOME_OK, "derive after a cut ownership: %u functions over %d status %d", d.fn.n, d.over, (int)d.status);
		g.fn_over = 0;
	}
	kgenome_fntab_list_free(&d.fn);
	/* the derivation's working arrays are charged to the walk's ledger while they live (T1-D1's arrays, fixed 2026-11-30: plain malloc, charged to nothing):
	 * a roomy ledger sees them and gets them back, the answer unchanged; a ledger with no room refuses them, said (over, OVER_BUDGET on both), nothing kept */
	{
		struct kgenome_ledger lg;
		uint32_t n_room;

		kgenome_ledger_init(&lg, 1u << 20);
		memset(&d, 0, sizeof d);
		pt.n = 0;
		d.parts = &pt;
		d.lg = &lg;
		kgenome_fntab_blocks_derive(&g, &d);
		n_room = d.fn.n;
		CKS(d.status == KGENOME_OK && n_room == 3 && lg.peak > 0 && lg.used == 0, "derive on a roomy ledger: %u functions, peak %llu, used %llu", n_room,
		    (unsigned long long)lg.peak, (unsigned long long)lg.used);
		kgenome_fntab_list_free(&d.fn);
		kgenome_ledger_init(&lg, lg.peak - 1u);
		memset(&d, 0, sizeof d);
		pt.n = 0;
		d.parts = &pt;
		d.lg = &lg;
		kgenome_fntab_blocks_derive(&g, &d);
		CKS(d.status == KGENOME_OVER_BUDGET && d.over && d.fn.n == 0 && pt.n == 0 && lg.used == 0 && lg.status == KGENOME_OVER_BUDGET,
		    "derive one byte short: status %d over %d functions %u used %llu", d.status, d.over, d.fn.n, (unsigned long long)lg.used);
		kgenome_fntab_list_free(&d.fn);
	}
	free(pt.at);
	free(pt.root);
}

/* THE FACTS OF A WALK FUNCTION'S EXITS (E17: the frame over a function of several ranges went with the frame; a function is the walk's blocks its entry owns, so a
 * table's further ranges are not read and what was asserted of them is asserted of the walk's function). `jmp 0x20` at 0 into code nothing else names: the walk
 * derives a function of its own at 0x20 (a tail jump), so function 0 is one block that leaves: it comes back (kgenome_diag_walk_fn_returns 1). `call 0x10; int3;
 * nop; ret`: the int3 behind the call ends the flow (a trap), the nop and ret are no block of the function, which is one block; 0x10 is `ret`. */
/* (E17) does the walk function at entry block `e` come back: the walk's facts over its blocks (kgenome_diag_walk_fn_graph's list) */
static int ret_of(struct kgenome_diag_walk *wk, uint32_t e)
{
	uint32_t n = 0;
	const uint32_t *fb = wk && e != KGENOME_CFG_NONE ? kgenome_diag_walk_fn_graph(wk, e, &n) : NULL;

	return kgenome_diag_walk_fn_returns(wk, fb, n);
}

static struct kgenome_diag_walk *fact_walk(struct kgenome_obj *o, const uint8_t *code, uint64_t n)
{
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();

	memset(o, 0, sizeof *o);
	o->format = KGENOME_FMT_NONE;   /* a payload: the walk reads it from its first byte (E14/E15) */
	o->arch = KGENOME_ARCH_X86_64;
	o->obj_size = n;
	o->entry_off = 0;
	CKS(wk && kgenome_diag_walk_ensure(wk, o, code, n, 1), "a payload walk with facts");
	return wk;
}

static void t_frame_ranges(void)
{
	static uint8_t t[0x40];
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	uint32_t n = 0;

	memset(t, 0xcc, sizeof t);
	memcpy(t, "\xe9\x1b\x00\x00\x00", 5);
	memcpy(t + 0x20, "\x75\xf6\xe9\xd9\xff\xff\xff\xc3", 8);
	wk = fact_walk(&o, t, sizeof t);
	CKS(kgenome_diag_walk_fn_of(wk, 0) == 0 && kgenome_diag_walk_fn_graph(wk, 0, &n) && n == 1u, "the tail jump: function 0 is one block (%u)", n);
	CKS(ret_of(wk, 0) == 1, "the tail jump leaves: the function comes back");
	kgenome_diag_walk_free(wk);
	memset(t, 0xcc, sizeof t);
	memcpy(t, "\xe8\x0b\x00\x00\x00\xcc\x90\xc3", 8);
	t[0x10] = 0xc3;
	wk = fact_walk(&o, t, sizeof t);
	n = 0;
	CKS(kgenome_diag_walk_fn_graph(wk, 0, &n) && n == 1u, "call; int3: the trap ends the flow, one block (%u)", n);
	CKS(ret_of(wk, 0) == 0, "call; int3: no ret, no exit, the last instruction is not a call: it does not come back");
	kgenome_diag_walk_free(wk);
}

/* THE WALK'S RECORDS PAST ONE CHUNK (M1 + M6, 2026-12-01): the records are kept in read order packed against the record before (offset and delta dropped
 * where that order carries them) in chunks that never move; the trace is rebuilt from them in address order with each offset and delta written where the
 * address order needs it. 250000 `mov eax, imm32` and a ret (1.25 MB of code, a few MB of records: chunk 0 grown in place, then chunks of 1 MiB): the
 * trace holds every instruction and serves the same cells as a decode, and its size is exact (one allocation, nothing given back). Missed before: (a) every
 * walk of the tests fitted the first growth of the one array. */
static void t_big_walk(void)
{
	const uint32_t N = 250000u;
	static uint8_t t[250000u * 5u + 1u];
	struct obj1 x;
	struct kgenome_diag_walk *wk, *plain;
	struct col cc, cd;
	uint32_t i, diff = 0;

	for (i = 0; i < N; i++) {
		t[5u * i] = 0xb8;
		memcpy(t + 5u * i + 1u, &i, 4);
	}
	t[5u * N] = 0xc3;
	walk_of(t, sizeof t, KGENOME_BROKEN, &x, &wk);
	CKS(wk->built && wk->reach && wk->n_tr > 0 && !kgenome_diag_walk_capped(wk) && wk->tseg[0].n == N + 1u && wk->tseg[0].complete,
	    "big walk: trace of %u records, capped %u", wk->tseg[0].n, kgenome_diag_walk_capped(wk));
	CKS(wk->n_tr == wk->cap_tr, "big walk: the trace is allocated at its size (%u of %u)", wk->n_tr, wk->cap_tr);
	plain = kgenome_diag_walk_new();
	CKS(kgenome_diag_walk_ensure(plain, &x.o, B, x.n, 0), "big walk: the walk with no trace");
	memset(&cc, 0, sizeof cc);
	memset(&cd, 0, sizeof cd);
	run_text(&x, wk, TEXT_OFF, sizeof t, &cc, NULL);
	run_text(&x, plain, TEXT_OFF, sizeof t, &cd, NULL);
	for (i = 0; i < cc.n && i < cd.n; i++)
		diff += !same_insn(&cc.v[i], &cd.v[i]);
	CKS(cc.n == N + 1u && cc.n == cd.n && !diff, "big walk: %u cells from the trace, %u decoded, %u differ", cc.n, cd.n, diff);
	free(cc.v);
	free(cd.v);
	kgenome_diag_walk_free(plain);
	kgenome_diag_walk_free(wk);
}

int main(int argc, char **argv)
{
	(void)argv;
	g_verbose = argc > 1;
	(void)x86_text;
	(void)checks;
	t_random();
	t_hostile();
	t_derive_switch_case();
	t_frame_ranges();
	t_big_walk();
	printf("t1_walk_elf: %d failure(s) of %lu checks\n", fails, g_ck);
	return fails != 0;
}
