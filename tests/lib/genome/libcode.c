/*
 * genome / libcode - kgenome_libcode_select and kgenome_libcode_declare (celllysis/libcode.h) on a block table and a code image built by hand.
 *
 * The table is the walk's product with the ownership made (kgenome_cfg_obj: blocks with `fn`, calls with the callee's block, successors) and the image holds the entry routine's real
 * bytes (x86-64 and AArch64 encodings), so the whole rule is tested without a walk. The ENTRY STEP: a callee of the entry routine is a start function only when the routine hands it,
 * in the first argument register at the call, an address that is the start of a block the walk made (x86-64 `mov edi, imm`; AArch64 `adrp x0 / add x0`, and the BTI landing pad
 * `bti c; b main` followed once); a routine with no such call (nolibc), a pointer into the middle of a block, an unreadable architecture or no cell space declares NOTHING. The CLOSURE:
 * what a library function calls, jumps to or falls into. The LAYOUT: from the start function walk down over declared blocks while the hole is no wider than `gap`; the functions at or
 * above that edge are library unless `main` or the entry routine lies at or above it, or `gap` is not a power of two within a page. Then the edges of the contract (an entry in no block,
 * no ownership, a cut walk, NULL inputs, a refusing ledger, a hostile table) and the decision table of the selector row by row. No string and no function shape is an input of any of it.
 *
 * usage: libcode
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <kgenome.h>

static int fails;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define NB 12u
#define IMG 0x1000u

struct tab {
	struct kgenome_cfg_obj g;
	struct kgenome_cfg_obj_block b[NB];
	struct kgenome_cfg_obj_call call[NB];
};

/* block i is [i * 0x40, i * 0x40 + 0x30) and owns itself; the caller moves and wires what it wants */
static void tab_init(struct tab *t, uint32_t n)
{
	uint32_t i;

	memset(t, 0, sizeof *t);
	for (i = 0; i < n; i++) {
		t->b[i].off = (uint64_t)i * 0x40u;
		t->b[i].len = 0x30u;
		t->b[i].succ[0] = t->b[i].succ[1] = KGENOME_CFG_NONE;
		t->b[i].fn = i;
	}
	t->g.b = t->b;
	t->g.n_b = n;
	t->g.call = t->call;
	t->g.fn_made = 1;
	t->g.fn_status = KGENOME_OK;
	t->g.status = KGENOME_OK;
}

/* block `from` calls block `to`, the call instruction at file offset `at` */
static void tab_call_at(struct tab *t, uint32_t from, uint32_t to, uint64_t at)
{
	struct kgenome_cfg_obj_call *c = &t->call[t->g.n_call];

	c->at = at;
	c->target = to == KGENOME_CFG_NONE ? KGENOME_BROKEN : t->b[to].off;
	c->blk = from;
	c->tgt_blk = to;
	if (!t->b[from].n_call)
		t->b[from].call_first = t->g.n_call;
	t->b[from].n_call++;
	t->g.n_call++;
}

static void tab_call(struct tab *t, uint32_t from, uint32_t to)
{
	tab_call_at(t, from, to, t->b[from].off + 4u);
}

static struct kgenome_regions *map_new(struct kgenome_regions *m, struct kgenome_ledger *led)
{
	struct kgenome_regions_cfg cfg;

	memset(&cfg, 0, sizeof cfg);
	cfg.size = IMG;
	cfg.led = led;
	CK(kgenome_regions_init(m, &cfg) == KGENOME_OK);
	return m;
}

static int state_at(const struct kgenome_regions *m, uint64_t off)
{
	return (int)kgenome_regions_state(m, off, NULL);
}

/* ---- the code image: the address of an offset is the offset ---- */

static int id_seg(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	(void)priv;
	if (off >= IMG)
		return 0;
	out->lo = 0;
	out->hi = IMG;
	out->delta = 0;
	return 1;
}

static uint64_t id_off(void *priv, uint64_t va)
{
	(void)priv;
	return va < IMG ? va : KGENOME_BROKEN;
}

static void space_init(struct kgenome_cell_space *sp, const uint8_t *img, unsigned arch)
{
	memset(sp, 0, sizeof *sp);
	sp->base = img;
	sp->size = IMG;
	sp->arch = arch;
	sp->seg_at = id_seg;
	sp->off_of_va = id_off;
}

static void put32(uint8_t *img, uint64_t at, uint32_t v)
{
	img[at] = (uint8_t)v;
	img[at + 1] = (uint8_t)(v >> 8);
	img[at + 2] = (uint8_t)(v >> 16);
	img[at + 3] = (uint8_t)(v >> 24);
}

/* x86-64 at `at`: mov edi, <ptr> ; call <callee> ; ret   (11 bytes, the call instruction at at + 5) */
static void x64_entry(uint8_t *img, uint64_t at, uint32_t ptr, uint64_t callee)
{
	img[at] = 0xbf;
	put32(img, at + 1, ptr);
	img[at + 5] = 0xe8;
	put32(img, at + 6, (uint32_t)(callee - (at + 10)));
	img[at + 10] = 0xc3;
}

/*
 * THE FIXTURE (x86-64, address = offset). Eight blocks, each its own function, 0x30 bytes unless noted:
 *   0 the entry routine at 0x100 (11 bytes): mov edi, 0x200 ; call 0x300 ; ret
 *   1 `main` at 0x200: calls 2
 *   2 the program's helper at 0x240 (only main calls it)
 *   3 a library function at 0x2c0 (the start function calls it); the hole between 2 and 3 is 0x50
 *   4 the start function at 0x300: calls 3 and 5
 *   5 a library function at 0x340 (the start function calls it)
 *   6, 7 library functions at 0x380 and 0x3c0 that nothing calls: only the layout finds them
 * With gap 64 the chain from 4 stops at 3 (0x2c0 - 0x270 = 0x50 > 64), so L0 is 0x2c0.
 */
struct fix {
	struct tab t;
	uint8_t img[IMG];
	struct kgenome_cell_space sp;
};

static void fix_init(struct fix *f)
{
	static const uint64_t off[8] = { 0x100, 0x200, 0x240, 0x2c0, 0x300, 0x340, 0x380, 0x3c0 };
	uint32_t i;

	memset(f, 0, sizeof *f);
	tab_init(&f->t, 8);
	for (i = 0; i < 8; i++)
		f->t.b[i].off = off[i];
	f->t.b[0].len = 11;
	tab_call_at(&f->t, 0, 4, 0x105);
	tab_call(&f->t, 1, 2);
	tab_call(&f->t, 4, 3);
	tab_call(&f->t, 4, 5);
	x64_entry(f->img, 0x100, 0x200, 0x300);
	space_init(&f->sp, f->img, KGENOME_ARCH_X86_64);
}

static void req_init(struct kgenome_libcode_req *rq, const struct tab *t, const struct kgenome_cell_space *sp, struct kgenome_regions *m)
{
	memset(rq, 0, sizeof *rq);
	rq->g = &t->g;
	rq->entry = t->b[0].off;
	rq->map = m;
	rq->sp = sp;
	rq->gap = 64;
}

static int is_lib(const struct kgenome_regions *m, const struct tab *t, uint32_t b)
{
	return state_at(m, t->b[b].off) == KGENOME_REG_LIBGUESS;
}

static void t_rule(void)
{
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;
	uint32_t i;

	fix_init(&f);
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.entry_owned == 1u && res.c_runtime == 1u);
	CK(res.n_seed == 1u);
	CK(res.main_off == 0x200u);
	CK(res.layout == 1u && res.l0 == 0x2c0u);
	CK(res.n_layout == 2u);                                 /* 6 and 7 */
	CK(res.n_fn == 5u);                                     /* 3, 4, 5 by the closure; 6, 7 by the layout */
	CK(res.bytes == 5u * 0x30u);
	for (i = 3; i <= 7; i++)
		CK(is_lib(&m, &f.t, i));
	for (i = 0; i <= 2; i++)
		CK(!is_lib(&m, &f.t, i));                       /* the entry routine, main and the program's helper are the program's */
	CK(state_at(&m, f.t.b[4].off + 0x2fu) == KGENOME_REG_LIBGUESS);
	CK(state_at(&m, f.t.b[4].off + 0x30u) != KGENOME_REG_LIBGUESS);     /* the gap between blocks is not claimed */
	CK(kgenome_regions_check(&m));
	memset(&res, 0, sizeof res);                            /* declared again: the same facts, nothing raised */
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.analysed == 0u);
	kgenome_regions_free(&m);
}

static void t_gap(void)
{
	/* the layout is taken only on a gap the file can mean: a power of two within a page. Anything else leaves the closure (3, 4, 5) alone. */
	static const uint64_t bad[] = { 0, 3, 48, 6000, 8192, 1u << 20, UINT64_MAX };
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;
	uint32_t i;

	for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		fix_init(&f);
		map_new(&m, NULL);
		req_init(&rq, &f.t, &f.sp, &m);
		rq.gap = bad[i];
		CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
		CK(res.c_runtime == 1u && res.layout == 0u && res.n_fn == 3u && res.n_layout == 0u);
		CK(is_lib(&m, &f.t, 4) && !is_lib(&m, &f.t, 6));
		kgenome_regions_free(&m);
	}
}

static void t_not_a_c_runtime(void)
{
	/* none of these is a start routine shown to be a C runtime's: nothing is declared, and it is said (`c_runtime` 0) */
	static const uint32_t ptr[] = { 7, 0x205, 0x2c8, 0x80000000u, 0x100, 0x102, 0x300 };
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;
	uint32_t i;

	/* nolibc (`mov edi, 7`), a pointer into the middle of a block, past the image, to the entry routine's own body, to the callee itself */
	for (i = 0; i < sizeof ptr / sizeof ptr[0]; i++) {
		fix_init(&f);
		x64_entry(f.img, 0x100, ptr[i], 0x300);
		map_new(&m, NULL);
		req_init(&rq, &f.t, &f.sp, &m);
		CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
		CK(res.entry_owned == 1u && res.c_runtime == 0u && res.n_seed == 0u && res.n_fn == 0u && res.bytes == 0u);
		CK(!is_lib(&m, &f.t, 4) && !is_lib(&m, &f.t, 5));
		kgenome_regions_free(&m);
	}
	/* no cell space, an architecture whose argument register is not read, a space with no address map */
	fix_init(&f);
	map_new(&m, NULL);
	req_init(&rq, &f.t, NULL, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.c_runtime == 0u && res.n_fn == 0u);
	f.sp.arch = KGENOME_ARCH_ARM;
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.c_runtime == 0u && res.n_fn == 0u);
	f.sp.arch = KGENOME_ARCH_X86_64;
	f.sp.off_of_va = NULL;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.c_runtime == 0u && res.n_fn == 0u);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_UNDECODED);
	kgenome_regions_free(&m);
}

static void t_main_above(void)
{
	/* `main` at or above L0 (the program lies above the start function: a link order this rule does not describe) refuses the layout step; the closure alone is declared */
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	x64_entry(f.img, 0x100, 0x380, 0x300);                  /* main is block 6, above L0 = 0x2c0 */
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.c_runtime == 1u && res.main_off == 0x380u);
	CK(res.layout == 0u && res.n_layout == 0u && res.n_fn == 3u);
	CK(!is_lib(&m, &f.t, 6) && !is_lib(&m, &f.t, 7) && is_lib(&m, &f.t, 4));
	kgenome_regions_free(&m);
}

static void t_thunk(void)
{
	/* a BTI landing pad: the pointer names `bti c; b main`, a block of no call that jumps once, owned by nobody, and main is owned by nobody either (nothing calls it directly).
	 * Blocks: 0 entry 0x100 · 1 thunk 0x180 -> 2 · 2 main 0x200 · 3 library 0x2c0 · 4 start 0x300 calls 3 and 5 · 5 library 0x340 */
	static const uint64_t off[6] = { 0x100, 0x180, 0x200, 0x2c0, 0x300, 0x340 };
	struct tab t;
	uint8_t img[IMG];
	struct kgenome_cell_space sp;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;
	uint32_t i;

	memset(img, 0, sizeof img);
	tab_init(&t, 6);
	for (i = 0; i < 6; i++)
		t.b[i].off = off[i];
	t.b[0].len = 11;
	t.b[1].len = 8;
	t.b[1].fn = KGENOME_CFG_NONE;
	t.b[1].term = KGENOME_CFG_OBJ_T_JUMP;
	t.b[1].succ[0] = 2;
	t.b[2].fn = KGENOME_CFG_NONE;
	tab_call_at(&t, 0, 4, 0x105);
	tab_call(&t, 4, 3);
	tab_call(&t, 4, 5);
	x64_entry(img, 0x100, 0x180, 0x300);
	space_init(&sp, img, KGENOME_ARCH_X86_64);
	map_new(&m, NULL);
	req_init(&rq, &t, &sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.c_runtime == 1u && res.main_off == 0x200u && res.n_seed == 1u);
	CK(is_lib(&m, &t, 3) && is_lib(&m, &t, 4) && is_lib(&m, &t, 5));
	CK(!is_lib(&m, &t, 1) && !is_lib(&m, &t, 2) && !is_lib(&m, &t, 0));
	kgenome_regions_free(&m);
}

static void t_aarch64(void)
{
	/* adrp x0, 0 ; add x0, x0, #0x200 ; bl 0x300 ; ret: the first argument is made in two instructions, which only the lib's own small tracker follows */
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	memset(f.img, 0, sizeof f.img);
	put32(f.img, 0x100, 0x90000000u);                       /* adrp x0, #0 */
	put32(f.img, 0x104, 0x91000000u | (0x200u << 10));      /* add x0, x0, #0x200 */
	put32(f.img, 0x108, 0x94000000u | ((0x300u - 0x108u) >> 2));   /* bl 0x300 */
	put32(f.img, 0x10c, 0xd65f03c0u);                       /* ret */
	f.t.b[0].len = 16;
	f.t.call[0].at = 0x108;
	space_init(&f.sp, f.img, KGENOME_ARCH_ARM64);
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.c_runtime == 1u && res.main_off == 0x200u && res.n_seed == 1u);
	CK(res.layout == 1u && res.n_fn == 5u);
	CK(is_lib(&m, &f.t, 4) && is_lib(&m, &f.t, 7) && !is_lib(&m, &f.t, 1));
	kgenome_regions_free(&m);

	/* the argument register overwritten between the add and the call (mov x0, x1): nothing shown */
	fix_init(&f);
	memset(f.img, 0, sizeof f.img);
	put32(f.img, 0x100, 0x90000000u);
	put32(f.img, 0x104, 0x91000000u | (0x200u << 10));
	put32(f.img, 0x108, 0xaa0103e0u);                       /* mov x0, x1 */
	put32(f.img, 0x10c, 0x94000000u | ((0x300u - 0x10cu) >> 2));
	f.t.b[0].len = 20;
	f.t.call[0].at = 0x10c;
	space_init(&f.sp, f.img, KGENOME_ARCH_ARM64);
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.c_runtime == 0u && res.n_fn == 0u);
	kgenome_regions_free(&m);
}

static void t_decoded_before(void)
{
	/* bytes the walk read before the library was known are said (`analysed`), and stay a library: the join raises */
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	map_new(&m, NULL);
	CK(kgenome_regions_declare(&m, f.t.b[4].off, 0x30u, KGENOME_REG_DECODED, NULL) == KGENOME_OK);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.analysed == 0x30u);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_LIBGUESS);
	kgenome_regions_free(&m);
}

static void t_edges(void)
{
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);

	/* an entry in no block (the gap, past the table, the maximum): no root, nothing declared, said OK and `entry_owned` 0 */
	rq.entry = 0x30u;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.entry_owned == 0u && res.n_fn == 0u && res.bytes == 0u);
	rq.entry = 0x100000u;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.entry_owned == 0u);
	rq.entry = UINT64_MAX;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.entry_owned == 0u);
	rq.entry = KGENOME_BROKEN;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.entry_owned == 0u);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_UNDECODED);
	req_init(&rq, &f.t, &f.sp, &m);

	/* no ownership: UNSUPPORTED, nothing declared (the function table has not made it) */
	f.t.g.fn_made = 0;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_UNSUPPORTED);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_UNDECODED);
	f.t.g.fn_made = 1;
	f.t.g.fn_status = KGENOME_OVER_BUDGET;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OVER_BUDGET);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_UNDECODED);
	f.t.g.fn_status = KGENOME_OK;

	/* a cut walk: what it read is declared and the answer says it is partial */
	f.t.g.status = KGENOME_OVER_BUDGET;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_TRUNCATED);
	CK(res.n_fn == 5u);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_LIBGUESS);
	f.t.g.status = KGENOME_OK;
	kgenome_regions_free(&m);

	/* no map, no walk */
	CK(kgenome_libcode_declare(NULL, &res) == KGENOME_BAD_INPUT);
	rq.map = NULL;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_BAD_INPUT);
	rq.map = &m;
	rq.g = NULL;
	CK(kgenome_libcode_declare(&rq, NULL) == KGENOME_BAD_INPUT);
}

static void t_hostile(void)
{
	/* an owner past the table, a callee past it, a successor past it, a call count past the call table, a call before the entry, garbage bytes: no read past a table, no function made of them */
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	f.t.b[0].fn = 0x7fffffffu;                              /* the entry owned by nothing the table holds: no root */
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.entry_owned == 0u && res.n_fn == 0u);
	f.t.b[0].fn = 0;
	f.t.b[4].succ[0] = 0xfffffff0u;
	f.t.b[4].call_first = 3;
	f.t.b[4].n_call = 0xffffffffu;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.entry_owned == 1u && res.c_runtime == 1u);
	kgenome_regions_free(&m);

	fix_init(&f);                                           /* the callee past the table: no seed */
	f.t.call[0].tgt_blk = 0x40000000u;
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(res.n_seed == 0u && res.n_fn == 0u && res.c_runtime == 0u);
	kgenome_regions_free(&m);

	fix_init(&f);                                           /* a call count past the call table in the entry block */
	f.t.b[0].n_call = 0xffffffffu;
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	kgenome_regions_free(&m);

	fix_init(&f);                                           /* a call placed before its block */
	f.t.call[0].at = 0x50;
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.c_runtime == 0u);
	kgenome_regions_free(&m);

	fix_init(&f);                                           /* bytes that decode as nothing before the call */
	memset(f.img + 0x100, 0xff, 11);
	map_new(&m, NULL);
	req_init(&rq, &f.t, &f.sp, &m);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK && res.c_runtime == 0u && res.n_fn == 0u);
	kgenome_regions_free(&m);
}

static void t_ledger(void)
{
	/* a ledger that cannot hold the working arrays: refused, said, the map as it was */
	struct fix f;
	struct kgenome_regions m;
	struct kgenome_ledger led;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;

	fix_init(&f);
	map_new(&m, NULL);
	kgenome_ledger_init(&led, 8u);
	req_init(&rq, &f.t, &f.sp, &m);
	rq.led = &led;
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OVER_BUDGET);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_UNDECODED);
	CK(led.used == 0u);
	/* room enough: charged for the call and given back */
	kgenome_ledger_init(&led, 1u << 20);
	CK(kgenome_libcode_declare(&rq, &res) == KGENOME_OK);
	CK(led.used == 0u && led.peak > 0u);
	CK(state_at(&m, f.t.b[4].off) == KGENOME_REG_LIBGUESS);
	kgenome_regions_free(&m);
}

static void t_select(void)
{
	struct kgenome_libcode_probe p;
	uint8_t reg = 99;

	memset(&p, 0, sizeof p);
	CK(kgenome_libcode_select(NULL) == KGENOME_LIBCODE_NONE_FORMAT);
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_NONE_FORMAT);
	p.has_finder = 1;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_NONE_DYNAMIC);
	p.is_static = 1;
	p.symbols_named = 1;
	p.entry_known = 1;
	p.arch_known = 1;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_SYMBOLS);          /* exact evidence wins over every row below it */
	p.symbols_named = 0;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_CODE);
	p.entry_known = 0;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_NONE_NOENTRY);
	p.entry_known = 1;
	p.arch_known = 0;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_NONE_ARCH);
	p.arch_known = 1;
	p.is_static = 0;
	CK(kgenome_libcode_select(&p) == KGENOME_LIBCODE_NONE_DYNAMIC);
	CK(strcmp(kgenome_libcode_case_name(KGENOME_LIBCODE_CODE), "code") == 0);
	CK(strcmp(kgenome_libcode_case_name(KGENOME_LIBCODE_SYMBOLS), "symbols") == 0);
	CK(strcmp(kgenome_libcode_case_name(KGENOME_LIBCODE_NONE_NOENTRY), "none-noentry") == 0);
	CK(strcmp(kgenome_libcode_case_name((enum kgenome_libcode_case)99), "?") == 0);
	/* the argument register: x86-64 rdi (7), AArch64 x0 (0); nothing else is read */
	CK(kgenome_libcode_arg0(KGENOME_ARCH_X86_64, &reg) == 1 && reg == 7u);
	CK(kgenome_libcode_arg0(KGENOME_ARCH_ARM64, &reg) == 1 && reg == 0u);
	reg = 99;
	CK(kgenome_libcode_arg0(KGENOME_ARCH_ARM, &reg) == 0 && reg == 99u);
	CK(kgenome_libcode_arg0(KGENOME_ARCH_X86, &reg) == 0);
	CK(kgenome_libcode_arg0(KGENOME_ARCH_MIPS, &reg) == 0);
	CK(kgenome_libcode_arg0(255u, &reg) == 0);
}

int main(void)
{
	t_rule();
	t_gap();
	t_not_a_c_runtime();
	t_main_above();
	t_thunk();
	t_aarch64();
	t_decoded_before();
	t_edges();
	t_hostile();
	t_ledger();
	t_select();
	printf("libcode: %s\n", fails ? "FAIL" : "ok");
	return fails ? 1 : 0;
}
