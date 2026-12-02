/*
 * adv_dos.c - SECTION F OF THE OWNER'S LIST (2026-12-01, "F. Tấn công vào chi phí của walk (DoS)"): objects built to make the walk pay, each from bytes
 * (adv_kit.h), read through the lib's walk under a ledger (kgenome_diag_walk_bind) and through the descent itself (kgenome_cfg_obj_build, with an
 * on_insn counter per offset). Every row asserts the CORRECT outcome - "chặn chi phí theo ledger, báo LIMIT, không xoá kết quả đã có" (rule 4 of
 * kofeng/CLAUDE.md), "mỗi (offset, mode) chỉ decode một lần" - and a row today's engine does not meet stays FAILING under its id (ADV-F<n>).
 * x86 rows run in i386 AND x86-64.
 *
 * ROWS
 *   ADV-F1a  100000 calls to 100000 distinct targets: whole under a roomy ledger; under a quarter of its need the walk is cut OVER_BUDGET, said on the
 *            ledger, in the blocks' status and in the function table (P_DERIVE_CAP / not COMPLETE), the ledger never passes its limit, what was read is
 *            kept (blocks, functions), and every byte is given back
 *   ADV-F1b  a jump table of 100000 entries with no bound in the code: the cases up to the cost bound are read and the cut is said (n_sw_capped)
 *   ADV-F2a  every byte of a 4096-byte region is a branch target (05 05 05 ...: every offset decodes): each offset is decoded at most once, the work is
 *            linear (instructions read <= offsets of the code)
 *   ADV-F2b  the same: every target is accounted for - a block starts there or it is listed as a loose target with its reason (no silent drop)
 *   ADV-F3   3 instructions of real code at the head of 64 KiB, 32 MiB and 256 MiB of zeros: the walk reads 3 instructions (the decode follows the flow,
 *            not the extent) and its ledger peak follows what it read: at most 256 KiB, and the larger extents at most 64 KiB + 1/1 MiB over the smallest
 * NOT ASSERTABLE: F2 "quá ngưỡng thì báo" - no field carries a count of contested rhythms or a threshold; ADV-F2b asserts the part that is said.
 * Why the old tests missed these: (b) t1_walk_elf.c cuts the ledger at fixed small sizes on small generated objects; no row had a fan-out of 10^5
 * targets, an unbounded table, a dense overlap region, or an extent 10^7 times the code.
 */
#include "adv_kit.h"
#include "../../info_itab.h"

#define RO_VA   (ADV_BASE + 0x2000u)

struct lw {
	struct kgenome_ledger lg;
	struct kgenome_diag_walk *wk;
	struct kgenome_func_set fs;
	const struct kgenome_cfg_obj *g;
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	int ok;
};

static void lw_run(struct lw *w, const uint8_t *img, uint32_t n, uint64_t limit)
{
	memset(w, 0, sizeof *w);
	kgenome_ledger_init(&w->lg, limit);
	if (!kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&w->ei), &w->o))
		return;
	w->o.file_header = &w->ei;
	w->o.obj_size = n;
	w->wk = kgenome_diag_walk_new();
	kgenome_diag_walk_bind(w->wk, &w->lg);
	w->ok = kgenome_diag_walk_ensure(w->wk, &w->o, img, n, 1);
	w->g = kgenome_diag_walk_blocks(w->wk);
	kgenome_diag_funcs_with_walk(&w->o, img, n, w->wk, &w->fs);
}

static void lw_free(struct lw *w)
{
	kgenome_funcs_free(&w->fs);
	if (w->wk)
		kgenome_diag_walk_free(w->wk);
	w->wk = NULL;
}

static uint32_t n_fns(const struct kgenome_func_set *fs)
{
	uint32_t i, k = 0;

	for (i = 0; i < fs->n; i++)
		k += fs->v[i].trust == KGENOME_FN_TRUST_DERIVED || fs->v[i].trust == KGENOME_FN_TRUST_HIGH;
	return k;
}

/* ---- F1a ---- */
static void f1a(int c64)
{
	const uint32_t N = 100000u;
	uint8_t *t, *img;
	uint32_t i, n, tn = N * 5u + 1u + N;
	struct elf_spec s;
	struct lw full, cut;
	uint64_t need;

	ROW_BEGIN("ADV-F1a", "10^5 distinct call targets: a ledger cut is said everywhere, nothing read is lost, everything given back");
	t = malloc(tn);
	for (i = 0; i < N; i++) {
		const int32_t rel = (int32_t)((N * 5u + 1u + i) - (i * 5u + 5u));

		t[i * 5u] = 0xe8;
		memcpy(t + i * 5u + 1u, &rel, 4);
	}
	t[N * 5u] = 0xc3;
	memset(t + N * 5u + 1u, 0xc3, N);
	memset(&s, 0, sizeof s);
	s.c64 = c64;
	s.em = c64 ? 62u : 3u;
	s.text = t;
	s.text_n = tn;
	img = elf_write(&s, &n);
	lw_run(&full, img, n, 1ull << 31);
	CKR(full.ok && full.g && full.g->status == KGENOME_OK && full.g->n_insn == 2ull * N + 1u, "%s roomy: ok %d status %d insn %llu (want %u)", mname(c64),
	    full.ok, full.g ? (int)full.g->status : -1, full.g ? (unsigned long long)full.g->n_insn : 0ull, 2u * N + 1u);
	need = full.lg.peak;
	printf("  info %s F1a: roomy walk peak %llu bytes, %u functions\n", mname(c64), (unsigned long long)need, n_fns(&full.fs));
	lw_free(&full);
	CKR(full.lg.used == 0, "%s roomy walk keeps %llu bytes charged after free", mname(c64), (unsigned long long)full.lg.used);
	lw_run(&cut, img, n, need / 4u);
	CKR(cut.lg.peak <= need / 4u, "%s the ledger passed its limit: peak %llu limit %llu", mname(c64), (unsigned long long)cut.lg.peak,
	    (unsigned long long)(need / 4u));
	CKR(cut.lg.status == KGENOME_OVER_BUDGET, "%s the ledger does not say the cut (status %d)", mname(c64), (int)cut.lg.status);
	CKR(cut.g && cut.g->status == KGENOME_OVER_BUDGET, "%s the blocks do not say the cut (status %d)", mname(c64), cut.g ? (int)cut.g->status : -1);
	CKR(cut.fs.state != KGENOME_FNTAB_COMPLETE && (cut.fs.partial & KGENOME_FNTAB_P_DERIVE_CAP), "%s the table does not say the cut (state %u partial %#x)",
	    mname(c64), cut.fs.state, cut.fs.partial);
	CKR(cut.g && cut.g->n_b > 0u && cut.g->n_insn > 0u && n_fns(&cut.fs) > 0u, "%s what was read before the cut is gone: %u blocks %llu insn %u functions",
	    mname(c64), cut.g ? cut.g->n_b : 0u, cut.g ? (unsigned long long)cut.g->n_insn : 0ull, n_fns(&cut.fs));
	lw_free(&cut);
	CKR(cut.lg.used == 0, "%s the cut walk keeps %llu bytes charged after free", mname(c64), (unsigned long long)cut.lg.used);
	free(img);
	free(t);
	ROW_END();
}

/* ---- F1b ---- */
static void f1b(int c64)
{
	const uint32_t N = 100000u, ps = c64 ? 8u : 4u;
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t *ro;
	uint32_t i, read = 0, tgt0;

	ROW_BEGIN("ADV-F1b", "an unbounded jump table of 10^5 entries: cases up to the cost bound read, the cut said");
	as_init(&a, 0x40 + N, ADV_BASE + ADV_TEXT);
	E(&a, 3, 0xff, 0x24, c64 ? 0xc5 : 0x85);                /* jmp [TAB + eax*ps], no bound in the code */
	as_u32(&a, 0);                                          /* TAB: patched below (its address follows the text's size) */
	as_fill(&a, 3, 0xcc);
	tgt0 = a.n;
	as_fill(&a, N, 0xc3);                                   /* N targets: one ret each */
	CKR(as_done(&a), "%s assemble", mname(c64));
	ro = calloc(N, ps);
	x86_spec(&s, c64, &a);
	{
		struct elf_lay l;
		uint32_t tab;

		s.ro = ro;
		s.ro_n = N * ps;
		elf_layout(&s, &l);
		tab = (uint32_t)l.ro_va;
		memcpy(a.b + 3, &tab, 4);
		for (i = 0; i < N; i++) {
			const uint64_t v = ADV_BASE + ADV_TEXT + tgt0 + i;

			memcpy(ro + (size_t)i * ps, &v, ps);
		}
	}
	w_elf(&r, &s);
	for (i = 0; r.g && i < N; i++) {
		const uint32_t b = kgenome_cfg_obj_block_at(r.g, ADV_TEXT + tgt0 + i);

		read += b != KGENOME_CFG_NONE && r.g->b[b].off == ADV_TEXT + tgt0 + i;
	}
	CKR(r.g && (r.g->n_sw_capped >= 1u || r.g->n_sw_nobound >= 1u), "%s the table's cut is not said (capped %u nobound %u)", mname(c64),
	    r.g ? r.g->n_sw_capped : 0u, r.g ? r.g->n_sw_nobound : 0u);
	CKR(read >= (N < KGENOME_CFG_SWITCH_MAX_CASES ? N : KGENOME_CFG_SWITCH_MAX_CASES), "%s %u cases read (the bound is %u)", mname(c64), read,
	    KGENOME_CFG_SWITCH_MAX_CASES);
	CKR(r.fs.state != KGENOME_FNTAB_COMPLETE, "%s the function table says COMPLETE over a table it read %u of %u entries of", mname(c64), read, N);
	w_free(&r);
	free(ro);
	as_free(&a);
	ROW_END();
}

/* ---- F2 ---- */
struct blobsp { const uint8_t *b; uint32_t n; };

static int seg_at(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	const struct blobsp *x = priv;

	if (off >= x->n)
		return 0;
	out->lo = 0;
	out->hi = x->n;
	out->delta = (int64_t)(ADV_BASE + ADV_TEXT);
	return 1;
}

static uint64_t off_of_va(void *priv, uint64_t va)
{
	const struct blobsp *x = priv;

	return va >= ADV_BASE + ADV_TEXT && va < ADV_BASE + ADV_TEXT + x->n ? va - (ADV_BASE + ADV_TEXT) : KGENOME_BROKEN;
}

struct cnt { uint8_t *c; uint32_t n; uint64_t total; };

static uint64_t on_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct cnt *k = user;

	(void)path_start;
	k->total++;
	if (in->at < k->n && k->c[in->at] < 255u)
		k->c[in->at]++;
	return KGENOME_BROKEN;
}

static void f2(int c64)
{
	const uint32_t M = 4096u;
	struct as a;
	struct blobsp bx;
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed seed;
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cfg_obj g;
	struct cnt k;
	uint32_t i, twice = 0, unread = 0, silent = 0, r0;

	as_init(&a, 16u + 6u * M + M + 16u, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x85, 0xc0);
	r0 = 2u + 6u * M + 1u;
	for (i = 0; i < M; i++) {
		const int32_t rel = (int32_t)(r0 + i) - (int32_t)(a.n + 6u);

		E(&a, 2, 0x0f, 0x84);
		as_u32(&a, (uint32_t)rel);
	}
	RET(&a);
	as_fill(&a, M, 0x05);                                   /* add eax, 0x05050505 from every offset */
	as_fill(&a, 8, 0xc3);
	memset(&sp, 0, sizeof sp);
	bx.b = a.b;
	bx.n = a.n;
	sp.base = a.b;
	sp.size = a.n;
	sp.arch = c64 ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86;
	sp.priv = &bx;
	sp.seg_at = seg_at;
	sp.off_of_va = off_of_va;
	sp.raw = 1;
	ext.off = 0;
	ext.len = a.n;
	seed.off = 0;
	seed.src = KGENOME_FN_S_ENTRY;
	memset(&rq, 0, sizeof rq);
	memset(&g, 0, sizeof g);
	k.n = a.n;
	k.c = calloc(a.n, 1);
	k.total = 0;
	rq.sp = &sp;
	rq.ext = &ext;
	rq.n_ext = 1;
	rq.seed = &seed;
	rq.n_seed = 1;
	rq.on_insn = on_insn;
	rq.on_insn_user = &k;
	(void)kgenome_cfg_obj_build(&rq, &g);
	for (i = 0; i < a.n; i++)
		twice += k.c[i] > 1u;
	for (i = 0; i < M; i++) {
		uint32_t j, listed = 0;

		if (!k.c[r0 + i])
			unread++;
		if (kgenome_cfg_obj_block_at(&g, r0 + i) != KGENOME_CFG_NONE && g.b[kgenome_cfg_obj_block_at(&g, r0 + i)].off == r0 + i)
			continue;
		for (j = 0; j < g.n_loose && !listed; j++)
			listed = g.loose[j].target == r0 + i;
		silent += !listed;
	}
	ROW_BEGIN("ADV-F2a", "every byte a branch target: each offset decoded once, linear work");
	CKR(g.status == KGENOME_OK, "%s descent status %d", mname(c64), (int)g.status);
	CKR(twice == 0u, "%s %u offsets decoded more than once", mname(c64), twice);
	CKR(k.total <= a.n, "%s %llu instructions decoded for %u bytes of code", mname(c64), (unsigned long long)k.total, a.n);
	CKR(unread == 0u, "%s %u of %u target offsets never decoded (a rhythm dropped)", mname(c64), unread, M);
	ROW_END();
	ROW_BEGIN("ADV-F2b", "every byte a branch target: every target a block or a loose target with a reason");
	CKR(silent == 0u, "%s %u of %u targets are neither a block start nor listed loose", mname(c64), silent, M);
	ROW_END();
	kgenome_cfg_obj_free(&g, &rq.mem);
	free(k.c);
	as_free(&a);
}

/* ---- F3 ---- */
/* One walk of `big` bytes of zeros whose first 7 bytes are `call f; ret; f: ret`: the instructions read and the walk ledger's peak. */
static uint64_t f3_walk(int c64, uint32_t big, uint64_t *insn)
{
	uint8_t *t = calloc(big, 1), *img;
	uint32_t n;
	struct elf_spec s;
	struct lw w;
	uint64_t peak;

	*insn = 0;
	if (!t)
		return UINT64_MAX;
	t[0] = 0xe8;                                            /* call f */
	t[1] = 1;
	t[5] = 0xc3;                                            /* ret */
	t[6] = 0xc3;                                            /* f: ret */
	memset(&s, 0, sizeof s);
	s.c64 = c64;
	s.em = c64 ? 62u : 3u;
	s.text = t;
	s.text_n = big;
	img = elf_write(&s, &n);
	lw_run(&w, img, n, 1ull << 31);
	CKR(w.ok && w.g && w.g->status == KGENOME_OK, "%s %u bytes: walk %d status %d", mname(c64), big, w.ok, w.g ? (int)w.g->status : -1);
	*insn = w.g ? w.g->n_insn : 0u;
	peak = w.lg.peak;
	printf("  info %s F3: walk ledger peak %llu bytes for %u bytes of extent and 7 bytes of code\n", mname(c64), (unsigned long long)peak, big);
	lw_free(&w);
	free(img);
	free(t);
	return peak;
}

/*
 * ADV-F3: WHAT A WALK HOLDS FOLLOWS WHAT IT READS, NOT THE EXTENT. The same 7 bytes of code at the head of 64 KiB, 32 MiB and 256 MiB of zeros: 3 instructions
 * read each time, and the walk's peak may grow with the extent only by the two blocks of page pointers a descent makes (the byte map's and the bitmap of starts:
 * at most 4096 pointers each, 32 KiB) and the tables of blocks (8 bytes for every 16 Mi places of the map, 1 for every 128 Mi of the bitmap: 1/1 MiB of the
 * extent at most). Whatever the extent, 256 KiB: the fixed part measured at 64 KiB of extent is 127 KiB (the trace's read chunk 64 KiB, the descent's first
 * tables, the entry finder's decode). Base (2026-12-01, M): 6383116 bytes at 32 MiB (a bitmap of every offset 4 MiB, a rank word for every 64 offsets 2 MiB).
 * The 4 GiB case is the descent's own: tests/lib/genome/cfg_obj.c t_rec_bounds (a walk needs the object's bytes, a descent only its places).
 */
static void f3(int c64)
{
	const uint32_t sz[3] = { 64u << 10, 32u << 20, 256u << 20 };
	uint64_t peak[3], insn;
	unsigned i;

	ROW_BEGIN("ADV-F3", "3 instructions at the head of 64 KiB, 32 MiB, 256 MiB of zeros: 3 read, the peak follows the reading (<= 256 KiB, + 64 KiB + 1/1 MiB)");
	for (i = 0; i < 3u; i++) {
		peak[i] = f3_walk(c64, sz[i], &insn);
		CKR(insn == 3u, "%s %u bytes: %llu instructions read (want 3)", mname(c64), sz[i], (unsigned long long)insn);
		CKR(peak[i] <= 256u << 10, "%s %u bytes: walk peak %llu bytes, over 256 KiB", mname(c64), sz[i], (unsigned long long)peak[i]);
		CKR(peak[i] <= peak[0] + (64u << 10) + sz[i] / (1u << 20), "%s %u bytes: peak %llu grew past the directory's blocks (%llu at 64 KiB)", mname(c64), sz[i],
		    (unsigned long long)peak[i], (unsigned long long)peak[0]);
	}
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-OVERLAP (2026-12-01, M): row ADV-F2a pins it */
	{ "ADV-F2a", "ADV-OVERLAP" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		f1a(c64);
		f1b(c64);
		f2(c64);
		f3(c64);
	}
	return adv_summary("adv_dos");
}
