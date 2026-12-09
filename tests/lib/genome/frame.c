/*
 * frame - WHAT THE FRAME HELD IS THE WALK'S (E17, 2026-12-08; owner: "function chính là object block rồi", "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào
 * engine rồi tái sử dụng"). The frame of a function (libgenome/phenotype/frame.h) is deleted: its graph was the walk's blocks the function owns laid out again, and
 * its facts a second read of the function's instructions. The facts of each block are made by the walk as it places each instruction (kgenome_diag_walk.bfact,
 * kgenome_diag_walk_fact_insn), put together per function by kgenome_diag_walk_fn_bits (the frame pointer applied) and kgenome_diag_walk_fn_returns (does it
 * come back). This file keeps the frame's rows that are facts of the code, on a walk of the same bytes (an x86-64 payload, read from its first byte):
 *   HAND_X86     a function with a frame pointer, a store through a pointer and a call: its three blocks, the facts of each, `[rbp-8]` a slot of the frame; the same
 *                code with no frame pointer, with a second writer of rbp after the prologue, and with a writer of rbp in another block: `[rbp+x]` is a place
 *   NORET        `call [rip+0]; ud2` and data behind it: one block, a call through a slot (a memory operand), no way back; `push rax; jmp rax`: a push, a jump, a way out
 *   HOSTILE      every architecture with garbage bytes: facts only where the lineage reads them (x86), no fault; a walk that wanted no facts has none, and the readers say so
 * Rows of the frame that went with it, and why: BE (the frame's graph took the object's byte order: the walk's descent reads with it, and the signature's rows hold
 * it, tests/unit/cfgsign_wk.c); RANDOM (a frame's blocks were the cut's: now the function's blocks ARE the cut's, there is nothing to compare; the facts against an
 * oracle decode are the fuzz adapter kgenome/diag_walk_sig, FACTS); ALLOC (the frame's allocations: the facts are one array through the walk's allocator, a
 * refusal is a NULL the readers answer - fn_bits 0, the lineage's TRUNCATED - held by lineage_frame's allowance sweep); the frame's TRUNCATED (bytes that decode
 * as nothing inside a function: the walk does not read them as the function's).
 *   SPENT        (E18) the facts and the function index are given back when the diagnose scan that reads them is done; a block's word is 16 bits and only a prologue's block keeps a
 *                frame-pointer word (E17 kept 32 bits a block for the walk's life)
 * RED: on the base the facts were the frame's (phenotype/frame.c): kgenome_diag_walk_fn_bits and _fn_returns did not exist. The row "a writer of rbp in another
 * block" kills the mutant that reads the frame pointer off the entry block alone.
 * Why the old tests missed the second read: (c) they checked the frame's facts, never how many times the function's instructions were read to make them.
 */
#include "cfg_kit.h"

#include <phenotype/diag_scan.h>
#include <phenotype/diag_wrapper_private.h>
#include <genotype/image/obj.h>

/* (E17) does the walk function at entry block `e` come back: the walk's facts over its blocks (kgenome_diag_walk_fn_graph's list) */
static int ret_of(struct kgenome_diag_walk *wk, uint32_t e)
{
	uint32_t n = 0;
	const uint32_t *fb = wk && e != KGENOME_CFG_NONE ? kgenome_diag_walk_fn_graph(wk, e, &n) : NULL;

	return kgenome_diag_walk_fn_returns(wk, fb, n);
}

/* the object and code of the last walk_of (fn0 decodes them) */
static const struct kgenome_obj *g_obj;
static const uint8_t *g_code;
static uint64_t g_n;

/* A walk of `code` as a payload of `arch` from offset 0. */
static struct kgenome_diag_walk *walk_of(struct kgenome_obj *o, unsigned arch, const uint8_t *code, uint64_t n, int facts)
{
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();

	memset(o, 0, sizeof *o);
	o->format = KGENOME_FMT_NONE;
	o->arch = (uint8_t)arch;
	o->obj_size = n;
	o->entry_off = 0;
	g_obj = o;
	g_code = code;
	g_n = n;
	CK(wk != NULL);
	(void)facts;            /* (E22: no facts are wanted of the walk; they are made for the function in hand) */
	if (wk)
		(void)kgenome_diag_walk_ensure(wk, o, code, n, 1);
	return wk;
}

/* the instructions of the code in hand, decoded by the test (a reader of the function decodes it: the lineage's own read, E17-LIN-DECODE) */
struct icol {
	struct kgenome_cell_insn v[64];
	uint32_t n;
};

static void icol_put(void *user, const struct kgenome_cell_insn *in)
{
	struct icol *c = user;

	if (c->n < 64u)
		c->v[c->n++] = *in;
}

/* The function at 0: its blocks and their lineage facts (*n blocks, at most 8), from its instructions in hand (E22: kgenome_diag_fn_bits). 0 when there is no
 * function. */
static int fn0(struct kgenome_diag_walk *wk, uint32_t *n, uint16_t *bits)
{
	static struct icol ic;
	const uint32_t *fb;
	const struct kgenome_obj *o = g_obj;

	*n = 0;
	if (!wk || kgenome_diag_walk_fn_of(wk, 0) != 0u || !(fb = kgenome_diag_walk_fn_graph(wk, 0, n)) || *n > 8u || !o)
		return 0;
	ic.n = 0;
	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){ .obj = o, .base = g_code, .size = g_n, .off = 0, .n = g_n, .va = 0, .fn = icol_put, .user = &ic });
	return kgenome_diag_fn_bits(&(const struct kgenome_diag_fn_bits_req){ .g = kgenome_diag_walk_blocks(wk), .fb = fb, .n = *n, .in = ic.v, .n_in = ic.n }, bits);
}

static void hand_x86(void)
{
	/* 0 push rbp; 1 mov rbp,rsp; 4 mov [rbp-8],edi; 7 test edi,edi; 9 jz +7 (to 18); 11 mov [rax],edi; 13 call rax; 15 nop x3; 18 pop rbp; 19 ret */
	static const uint8_t framed[] = { 0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xf8, 0x85, 0xff, 0x74, 0x07, 0x89, 0x38, 0xff, 0xd0, 0x90, 0x90, 0x90, 0x5d, 0xc3 };
	uint8_t plain[sizeof framed];
	struct kgenome_obj obj;
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	uint16_t bits[8];
	uint32_t n;

	wk = walk_of(&obj, KGENOME_ARCH_X86_64, framed, sizeof framed, 1);
	g = kgenome_diag_walk_blocks(wk);
	CK(fn0(wk, &n, bits) && n == 3u && g && g->n_b == 3u);
	CK(g && g->b[0].off == 0u && g->b[1].off == 11u && g->b[2].off == 18u);        /* the walk's blocks: the function's */
	/* [rbp-8] is a slot of the frame, not a place: block 0 holds no memory bit, only the push; block 1 stores through rax and calls; block 2 holds nothing */
	CK(bits[0] == KGENOME_DIAG_BF_PUSH);
	CK(bits[1] == (KGENOME_DIAG_BF_MEMCELL | KGENOME_DIAG_BF_MEMSTORE | KGENOME_DIAG_BF_CALL));
	CK(bits[2] == 0u);
	CK(ret_of(wk, 0) == 1);
	kgenome_diag_walk_free(wk);
	/* no frame pointer (nop x4 in place of push/mov): every [rbp+x] is a place */
	memcpy(plain, framed, sizeof framed);
	memset(plain, 0x90, 4);
	wk = walk_of(&obj, KGENOME_ARCH_X86_64, plain, sizeof plain, 1);
	CK(fn0(wk, &n, bits) && (bits[0] & (KGENOME_DIAG_BF_MEMCELL | KGENOME_DIAG_BF_MEMSTORE)) == (KGENOME_DIAG_BF_MEMCELL | KGENOME_DIAG_BF_MEMSTORE));
	kgenome_diag_walk_free(wk);
	/* a frame pointer that something else writes is not one either: push rbp; mov rbp,rsp; mov rbp,rax; mov [rbp-8],edi; ret */
	{
		static const uint8_t d2[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xc5, 0x89, 0x7d, 0xf8, 0xc3 };

		wk = walk_of(&obj, KGENOME_ARCH_X86_64, d2, sizeof d2, 1);
		CK(fn0(wk, &n, bits) && n == 1u && (bits[0] & KGENOME_DIAG_BF_MEMSTORE));
		kgenome_diag_walk_free(wk);
	}
	/* a writer of rbp in another block (jz into `mov rbp, rax; ret`): the function has no frame pointer, the entry's [rbp-8] is a place */
	{
		/* 0 push rbp; 1 mov rbp,rsp; 4 mov [rbp-8],edi; 7 test edi,edi; 9 jz +1 (to 12); 11 ret; 12 mov rbp,rax; 15 ret */
		static const uint8_t d6[] = { 0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xf8, 0x85, 0xff, 0x74, 0x01, 0xc3, 0x48, 0x89, 0xc5, 0xc3 };

		wk = walk_of(&obj, KGENOME_ARCH_X86_64, d6, sizeof d6, 1);
		CK(fn0(wk, &n, bits) && n == 3u && (bits[0] & KGENOME_DIAG_BF_MEMSTORE));
		kgenome_diag_walk_free(wk);
	}
	/* A SHRINK-WRAPPED PROLOGUE (the frame's rule reads the function's first four instructions, across blocks; libgcc/libGLdispatch 0x42280): test rdi,rdi; je out;
	 * push rbp; mov rbp,rsp; mov rbx,[rbp-8]; leave; ret; out: ret - framed, so [rbp-8] is a slot (the mutant that reads the entry block alone makes it a place) */
	{
		static const uint8_t d7[] = { 0x48, 0x85, 0xff, 0x74, 0x0a, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x5d, 0xf8, 0xc9, 0xc3, 0xc3 };

		wk = walk_of(&obj, KGENOME_ARCH_X86_64, d7, sizeof d7, 1);
		CK(fn0(wk, &n, bits) && n == 3u && !(bits[1] & KGENOME_DIAG_BF_MEMCELL) && (bits[1] & KGENOME_DIAG_BF_PUSH));
		kgenome_diag_walk_free(wk);
	}
}

static void noret_rows(void)
{
	/* call [rip+0]; ud2; | jz +0x7f; ret (data): one block that calls through a slot and traps; the bytes behind are no block of the function */
	static const uint8_t d5[] = { 0xff, 0x15, 0, 0, 0, 0, 0x0f, 0x0b, 0x74, 0x7f, 0xc3 };
	static const uint8_t d3[] = { 0x50, 0xff, 0xe0 };      /* push rax; jmp rax */
	struct kgenome_obj obj;
	struct kgenome_diag_walk *wk;
	uint16_t bits[8];
	uint32_t n;

	wk = walk_of(&obj, KGENOME_ARCH_X86_64, d5, sizeof d5, 1);
	CK(fn0(wk, &n, bits) && n == 1u && bits[0] == (KGENOME_DIAG_BF_CALL | KGENOME_DIAG_BF_MEMCELL));    /* (a call through a slot names a memory operand) */
	CK(ret_of(wk, 0) == 0);
	CK(ret_of(wk, 0) == 0);                                                       /* asked again: the same, nothing read */
	kgenome_diag_walk_free(wk);
	wk = walk_of(&obj, KGENOME_ARCH_X86_64, d3, sizeof d3, 1);
	CK(fn0(wk, &n, bits) && n == 1u && bits[0] == (KGENOME_DIAG_BF_PUSH | KGENOME_DIAG_BF_JMP));
	CK(ret_of(wk, 0) == 1);          /* a jump through a register: a way out (a thunk) */
	kgenome_diag_walk_free(wk);
}

static void hostile_rows(void)
{
	static const unsigned arch[] = { KGENOME_ARCH_X86_64, KGENOME_ARCH_X86, KGENOME_ARCH_ARM, KGENOME_ARCH_ARM64, KGENOME_ARCH_MIPS, KGENOME_ARCH_PPC };
	static const uint8_t ret[] = { 0xc3 };
	uint8_t junk[512];
	struct kgenome_obj obj;
	struct kgenome_diag_walk *wk;
	uint64_t seed = 0x9e3779b97f4a7c15ull;
	uint16_t bits[8];
	uint32_t n, a, i, k;

	for (a = 0; a < sizeof arch / sizeof arch[0]; a++)
		for (k = 0; k < 20u; k++) {
			const int x86 = arch[a] == KGENOME_ARCH_X86_64 || arch[a] == KGENOME_ARCH_X86;
			const struct kgenome_cfg_obj *g;

			for (i = 0; i < sizeof junk; i++) {
				seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
				junk[i] = (uint8_t)seed;
			}
			wk = walk_of(&obj, arch[a], junk, sizeof junk, 1);
			g = kgenome_diag_walk_blocks(wk);
			for (i = 0; g && i < g->n_b; i++)
				if (g->b[i].fn == i) {
					uint32_t m = 0;
					const uint32_t *fb = kgenome_diag_walk_fn_graph(wk, i, &m);
					const int r = ret_of(wk, i);

					CK(fb && m && fb[0] == i);
					CK(x86 ? r >= 0 : r == -1);     /* (E22: from the walk's blocks; x86, where its kernel entries are recorded) */
				}
			kgenome_diag_walk_free(wk);
		}
	/* (E22) no facts are wanted of a walk: the function's are made from its instructions, its return from the blocks */
	wk = walk_of(&obj, KGENOME_ARCH_X86_64, ret, sizeof ret, 0);
	CK(fn0(wk, &n, bits) && ret_of(wk, 0) == 1);
	kgenome_diag_walk_free(wk);
	CK(kgenome_diag_walk_fn_returns(NULL, NULL, 0) == -1 && kgenome_diag_walk_fn_of(NULL, 0) == KGENOME_CFG_NONE && !kgenome_diag_fn_bits(NULL, bits));
}

/* THE FACTS GO WITH THEIR ONE READER (E18, RED on E17: the walk kept them for the object's life, +2.1 MB at corp300's peak with the sigs database): a diagnose
 * scan over a walk that made them gives them back when its routes are done; the walk itself stays. */
static void spent_rows(void)
{
	/* push rbp; mov rbp,rsp; mov [rbp-8],edi; pop rbp; ret */
	static const uint8_t code[] = { 0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xf8, 0x5d, 0xc3 };
	struct kgenome_obj obj;
	struct kgenome_diag_inputs in;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_diag_scan *s;

	memset(&obj, 0, sizeof obj);
	obj.format = KGENOME_FMT_NONE;
	obj.arch = KGENOME_ARCH_X86_64;
	obj.obj_size = sizeof code;
	CK(wk && kgenome_diag_walk_want(wk, KGENOME_DIAG_WALK_T_CWR));
	/* (E23) the routes are registered before the walk is made, as the engine does (oc_walk_routes): they run in the making and the scan adopts them */
	CK(wk && kgenome_diag_walk_routes(wk, &(const struct kgenome_diag_walk_routes){ .run = KGENOME_DIAG_RUN_SYMBOL }));
	CK(wk && kgenome_diag_walk_ensure(wk, &obj, code, sizeof code, 1));
	CK(kgenome_diag_walk_runs(wk) == 1u);
	/* fnw after the making. FLIPPED E23 (REV-FNW-STORE fixed; old: wk->fnw kept, n_fnw == n_tgt): what each called function writes is read only by the
	 * routes that run while the walk is made, so it is given back with the blocks' builders when the making ends (mutant: keep it -> this row fails) */
	CK(wk && !wk->bw && !wk->fnw && wk->n_fnw == 0u);
	{       /* the index of each function's blocks, asked as a route asks it */
		uint32_t m = 0;

		CK(wk && kgenome_diag_walk_fn_blocks(wk, 0, &m) && m == 1u && wk->fnb);
	}
	memset(&in, 0, sizeof in);
	in.walk = wk;
	s = kgenome_diag_scan_with_inputs(&obj, code, sizeof code, KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_LINEAGE, &in);      /* (no syscall route: its sweep gives the index back with the records) */
	CK(s != NULL);
	CK(wk && wk->fnb && wk->fnb0);                                    /* the function index stays with the walk (F13, E22: made once; E18 gave it back here and the next asker made it again) */
	CK(wk && !wk->bw && !wk->fnw);                                    /* FLIPPED E23 (old: wk->fnw kept) */
	CK(kgenome_diag_walk_runs(wk) == 1u);                             /* the scan adopted the walk's product: the walk was not made again */
	{
		uint32_t m = 0;

		const uint32_t *was = wk ? wk->fnb : NULL;

		CK(wk && kgenome_diag_walk_fn_blocks(wk, 0, &m) && m == 1u && wk->fnb == was);  /* asked again: the same index, not made again */
	}
	CK(kgenome_diag_walk_blocks(wk) != NULL);                         /* the walk is not */
	kgenome_diag_scan_free(s);
	kgenome_diag_walk_free(wk);
}

int main(void)
{
	spent_rows();
	hand_x86();
	noret_rows();
	hostile_rows();
	printf("frame: %d failure(s)\n", fails);
	return fails ? 1 : 0;
}
