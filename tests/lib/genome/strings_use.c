/*
 * strings_use - HOW A PLACE IS USED, read from the decode (celllysis/strings.c, kgenome_strings_cb.use), against built x86 and x86-64 code.
 *
 * Owner 2026-12-09: "từ disasm kể cả file thường và file stripped static vẫn detect được đúng dạng data được sử dụng". A place is where a datum is; the
 * instructions that reach it say what it is, with no symbol, no size and no terminator (a variable may be binary). Each row is bytes worked out from the
 * encoding (the engine's decoder, kgenome_cell_decode_x86, reads them) fed to the observer as the walk would, and the expected answer is the exact set of
 * `use` records and the kind kgenome_use_kind_of makes of their sum:
 *   byte index           lea rax,[rip+P]; movzx edx, byte [rax+rcx]              LOAD w1 scale 1            BYTES
 *   qword table          lea rax,[rip+P]; mov rdx,[rax+rcx*8]                    LOAD w8 scale 8            PTRS
 *   rows (imul)          cmp rcx,8; imul rcx,rcx,0x40; add rax,rcx; movzx [rax]  LOAD w1 stride 64 bound 8  ROWS
 *   rows (shl)           shl rcx,4; add rax,rcx; movzx [rax]                     LOAD w1 stride 16          ROWS
 *   passed to a call     lea rdi,[rip+P]; call                                   ARG                        ARG
 *   scalar / store       mov rax,[rip+P]; mov [rip+P],eax                        LOAD w8 / STORE w4         SCALAR
 *   a field              lea rax,[rip+P]; mov edx,[rax+0x10]                     LOAD w4 disp 16            STRUCT
 *   x86-32 absolute      mov eax,[P+ecx*4]                                       LOAD w4 scale 4 (ptr 4)    PTRS
 *   a call forgets       lea rax,[rip+P]; call; movzx edx,[rax]                  no LOAD                    ADDR
 *   a new path forgets   the register is not read across a path start            no LOAD
 * and the hostile rows: a callback that refuses (OVER_BUDGET, said once), no `use` callback (the places are still said), an architecture with no use rows
 * (nothing said, status OK), NULL and empty sums.
 *
 * With a file argument it reads the ELF's own code through the walk and prints, per kind, how many places the code uses that way and how the bytes at
 * them agree (the measurement the rows cannot give; nothing is asserted there).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <celllysis/celllysis.h>
#include <genotype/image/obj.h>

static int failures;

static void ok(const char *what, int cond)
{
	if (!cond) {
		printf("  FAIL %s\n", what);
		failures++;
	}
}

#define VA0 0x10000ull
#define IMG 4096u
#define P0  0x800u              /* the place every row uses */

static uint8_t img[IMG];

static uint64_t map(void *priv, uint64_t va)
{
	(void)priv;
	return va >= VA0 && va < VA0 + IMG ? va - VA0 : KGENOME_BROKEN;
}

struct got {
	struct kgenome_strings_use u[16];
	unsigned n;
	unsigned n_place;
	int refuse;
};

static int on_place(void *user, uint64_t off)
{
	struct got *g = user;

	(void)off;
	g->n_place++;
	return 1;
}

static int on_built(void *user, const struct kgenome_strings_built *b)
{
	(void)user;
	(void)b;
	return 1;
}

static int on_use(void *user, const struct kgenome_strings_use *u)
{
	struct got *g = user;

	if (g->refuse)
		return 0;
	if (g->n < 16u)
		g->u[g->n++] = *u;
	return 1;
}

/* rip-relative displacement of the datum at offset P0 for an instruction that ends at image offset `end` */
static void rel32(uint8_t *at, unsigned end)
{
	const int32_t r = (int32_t)((int64_t)P0 - (int64_t)end);

	at[0] = (uint8_t)r;
	at[1] = (uint8_t)(r >> 8);
	at[2] = (uint8_t)(r >> 16);
	at[3] = (uint8_t)(r >> 24);
}

/* Feed `n` bytes of x86 code placed at image offset `at` (bits 64 or 32); a new path starts at the instruction that begins at byte `brk` (0: only the first). */
static enum kgenome_status run(unsigned bits, const uint8_t *code, unsigned n, unsigned at, unsigned brk, struct got *g, int with_use)
{
	const unsigned arch = bits == 64u ? KGENOME_ARCH_X86_64 : KGENOME_ARCH_X86;
	const struct kgenome_strings_cb cb = { on_place, on_built, g, with_use ? on_use : NULL };
	struct kgenome_strings s;
	struct kgenome_strings_req rq;
	unsigned pos = 0;

	memcpy(img + at, code, n);
	memset(&rq, 0, sizeof rq);
	rq.arch = arch;
	rq.ptr = bits == 64u ? 8u : 4u;
	rq.base = img;
	rq.size = IMG;
	rq.off_of_va = map;
	rq.cb = &cb;
	if (kgenome_strings_begin(&s, &rq) != KGENOME_OK)
		return KGENOME_BAD_INPUT;
	while (pos < n) {
		struct kgenome_cell_insn in;
		const uint32_t len = kgenome_cell_decode_x86(img + at + pos, n - pos, VA0 + at + pos, bits, &in);

		if (!len) {
			printf("  (undecodable at +%u)\n", pos);
			break;
		}
		in.at = at + pos;
		in.at_va = VA0 + at + pos;
		if ((in.op == KGENOME_CELL_JMP || in.op == KGENOME_CELL_JCC) && in.target_va != KGENOME_BROKEN)
			in.target = in.target_va - VA0;       /* the walk's records carry the target as a file offset */
		kgenome_strings_feed(&s, &in, pos == 0 || pos == brk);
		pos += len;
	}
	return kgenome_strings_end(&s);
}

static unsigned count(const struct got *g, unsigned how)
{
	unsigned i, n = 0;

	for (i = 0; i < g->n; i++)
		n += g->u[i].how == how;
	return n;
}

static const struct kgenome_strings_use *first(const struct got *g, unsigned how)
{
	unsigned i;

	for (i = 0; i < g->n; i++)
		if (g->u[i].how == how)
			return &g->u[i];
	return NULL;
}

static enum kgenome_use_kind kind_of(const struct got *g, unsigned ptr)
{
	struct kgenome_use_sum sum;
	unsigned i;

	memset(&sum, 0, sizeof sum);
	for (i = 0; i < g->n; i++)
		kgenome_use_merge(&sum, &g->u[i]);
	return kgenome_use_kind_of(&sum, ptr);
}

/* A row: the code is `code` with a rel32 at each listed position (relative to the end of the instruction that holds it). */
struct row {
	const char *name;
	const uint8_t *code;
	unsigned n;
	unsigned fix[3];                /* byte positions of rel32 fields, 0: none */
	unsigned fix_end[3];            /* the byte position at which the instruction holding each one ends */
};

static void build(uint8_t *out, const struct row *r, unsigned at)
{
	unsigned i;

	memcpy(out, r->code, r->n);
	for (i = 0; i < 3u; i++)
		if (r->fix[i])
			rel32(out + r->fix[i], at + r->fix_end[i]);
}

#define AT 0x100u

static void rows64(void)
{
	struct got g;
	uint8_t c[64];
	const struct kgenome_strings_use *u;

	/* byte index: lea rax,[rip+P]; movzx edx, byte [rax+rcx] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x0f, 0xb6, 0x14, 0x08 };
		const struct row r = { "byte", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		ok("byte: status", run(64, c, sizeof k, AT, 0, &g, 1) == KGENOME_OK);
		u = first(&g, KGENOME_USE_LOAD);
		{
			const struct kgenome_strings_use *a = first(&g, KGENOME_USE_ADDR);

			ok("byte: one ADDR at P0", count(&g, KGENOME_USE_ADDR) == 1u && a && a->off == P0);
		}
		ok("byte: LOAD width 1 scale 1 at P0", u && u->off == P0 && u->width == 1u && u->scale == 1u && u->stride == 0 && u->disp == 0);
		ok("byte: BYTES", kind_of(&g, 8) == KGENOME_UK_BYTES);
		ok("byte: the place is still said once", g.n_place == 1u);
	}
	/* qword table: lea rax,[rip+P]; mov rdx,[rax+rcx*8] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x8b, 0x14, 0xc8 };
		const struct row r = { "qword", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("qword: LOAD width 8 scale 8", u && u->width == 8u && u->scale == 8u);
		ok("qword: PTRS (ptr 8)", kind_of(&g, 8) == KGENOME_UK_PTRS);
		ok("qword: WORDS when the pointers are 4 wide", kind_of(&g, 4) == KGENOME_UK_WORDS);
	}
	/* rows by imul: lea rax,[rip+P]; cmp rcx,8; imul rcx,rcx,0x40; add rax,rcx; movzx edx, byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x83, 0xf9, 0x08, 0x48, 0x6b, 0xc9, 0x40, 0x48, 0x01, 0xc8, 0x0f, 0xb6, 0x10 };
		const struct row r = { "rows", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("rows: LOAD width 1 with stride 64 and bound 8", u && u->width == 1u && u->stride == 0x40u && u->bound == 8u && u->off == P0);
		ok("rows: ROWS", kind_of(&g, 8) == KGENOME_UK_ROWS);
	}
	/* rows by shl: lea rax,[rip+P]; shl rcx,4; add rax,rcx; movzx edx, byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0xc1, 0xe1, 0x04, 0x48, 0x01, 0xc8, 0x0f, 0xb6, 0x10 };
		const struct row r = { "rows shl", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("rows shl: stride 16", u && u->stride == 16u && u->width == 1u);
		ok("rows shl: ROWS", kind_of(&g, 8) == KGENOME_UK_ROWS);
	}
	/* an address passed to a call: lea rdi,[rip+P]; call */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0 };
		const struct row r = { "arg", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_ARG);
		ok("arg: ADDR and ARG at P0", count(&g, KGENOME_USE_ADDR) == 1u && count(&g, KGENOME_USE_ARG) == 1u && u && u->off == P0);
		ok("arg: ARG", kind_of(&g, 8) == KGENOME_UK_ARG);
	}
	/* scalar load and a store: mov rax,[rip+P]; mov [rip+P],eax */
	{
		const uint8_t k[] = { 0x48, 0x8b, 0x05, 0, 0, 0, 0, 0x89, 0x05, 0, 0, 0, 0 };
		const struct row r = { "scalar", k, sizeof k, { 3, 9 }, { 7, 13 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("scalar: LOAD width 8 not indexed", u && u->width == 8u && u->scale == 0 && u->off == P0);
		u = first(&g, KGENOME_USE_STORE);
		ok("scalar: STORE width 4", u && u->width == 4u && u->off == P0);
		ok("scalar: STRUCT (two widths at one place)", kind_of(&g, 8) == KGENOME_UK_STRUCT);
	}
	/* a field: lea rax,[rip+P]; mov edx,[rax+0x10] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x8b, 0x50, 0x10 };
		const struct row r = { "field", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("field: LOAD width 4 disp 16", u && u->width == 4u && u->disp == 16 && u->off == P0);
		ok("field: STRUCT", kind_of(&g, 8) == KGENOME_UK_STRUCT);
	}
	/* a derived pointer: lea rbx,[rip+P]; lea rax,[rbx+rcx*4]; mov edx,[rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x1d, 0, 0, 0, 0, 0x48, 0x8d, 0x04, 0x8b, 0x8b, 0x10 };
		const struct row r = { "derived", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("derived: LOAD width 4 scale 4 at P0", u && u->width == 4u && u->scale == 4u && u->off == P0);
	}
	/* a call forgets the registers it may write: lea rax,[rip+P]; call; movzx edx, byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x0f, 0xb6, 0x10 };
		const struct row r = { "call", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		ok("call: no LOAD after a call", count(&g, KGENOME_USE_LOAD) == 0 && count(&g, KGENOME_USE_ADDR) == 1u);
		ok("call: ADDR", kind_of(&g, 8) == KGENOME_UK_ADDR);
	}
	/* a new path forgets: lea rax,[rip+P] | (path start) movzx edx, byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x0f, 0xb6, 0x10 };
		const struct row r = { "path", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 7, &g, 1);
		ok("path: no LOAD across a path start", count(&g, KGENOME_USE_LOAD) == 0);
	}
	/* a pointer walked along an array: lea rbx,[rip+P]; mov rdi,[rbx]; add rbx,8; call (the loaded pointer is followed by the call) */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x1d, 0, 0, 0, 0, 0x48, 0x8b, 0x3b, 0x48, 0x83, 0xc3, 0x08, 0xe8, 0, 0, 0, 0 };
		const struct row r = { "step", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_STEP);
		ok("step: STEP width 8 at P0", u && u->width == 8u && u->off == P0);
		{
			const struct kgenome_strings_use *dr = first(&g, KGENOME_USE_DEREF);

			ok("step: the loaded pointer was followed (DEREF at P0)", count(&g, KGENOME_USE_DEREF) == 1u && dr && dr->off == P0);
		}
		ok("step: PTRS", kind_of(&g, 8) == KGENOME_UK_PTRS);
	}
	/* a stride built by copies, adds of itself and a shift (what -O0 emits): mov rax,rcx; add rax,rax; add rax,rcx; shl rax,3; lea rdx,[rip+P]; add rax,rdx; movzx edx,[rax]  = rcx * 24 */
	{
		const uint8_t k[] = { 0x48, 0x89, 0xc8, 0x48, 0x01, 0xc0, 0x48, 0x01, 0xc8, 0x48, 0xc1, 0xe0, 0x03, 0x48, 0x8d, 0x15, 0, 0, 0, 0, 0x48, 0x01, 0xd0, 0x0f, 0xb6, 0x10 };
		const struct row r = { "multiple", k, sizeof k, { 16 }, { 20 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("multiple: LOAD width 1 with stride 24", u && u->width == 1u && u->stride == 24u && u->off == P0);
		ok("multiple: ROWS", kind_of(&g, 8) == KGENOME_UK_ROWS);
	}
	/* a value that is not a multiple: a remainder (x - 10 * q of two different values) has no stride: mov rax,rcx; mov rdx,rcx; add rdx,rdx; sub rax,rdx; lea rsi,[rip+P]; movzx edx,[rsi+rax] */
	{
		const uint8_t k[] = { 0x48, 0x89, 0xc8, 0x48, 0x89, 0xca, 0x48, 0x89, 0xd3, 0x48, 0xc1, 0xe3, 0x02, 0x48, 0x29, 0xd8, 0x48, 0x8d, 0x35, 0, 0, 0, 0, 0x0f, 0xb6, 0x14, 0x06 };
		const struct row r = { "remainder", k, sizeof k, { 19 }, { 23 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("remainder: LOAD width 1 and no stride", u && u->width == 1u && u->stride == 0);
	}
	/* a place kept in a slot of the frame (what -O0 emits): lea rax,[rip+P]; mov [rbp-0x68],rax; mov rax,[rbp-0x68]; movzx edx,byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x89, 0x45, 0x98, 0x48, 0x8b, 0x45, 0x98, 0x0f, 0xb6, 0x10 };
		const struct row r = { "slot", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("slot: LOAD width 1 at P0 through the frame slot", u && u->width == 1u && u->off == P0);
	}
	/* the slot forgotten: lea rax,[rip+P]; mov [rbp-0x68],rax; mov [rbp-0x68],rcx; mov rax,[rbp-0x68]; movzx edx,byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x48, 0x89, 0x45, 0x98, 0x48, 0x89, 0x4d, 0x98, 0x48, 0x8b, 0x45, 0x98, 0x0f, 0xb6, 0x10 };
		const struct row r = { "slot2", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 0, &g, 1);
		ok("slot overwritten: no LOAD at P0", count(&g, KGENOME_USE_LOAD) == 0);
	}
	/* a jump hands its state to the target, which the walk reaches as a new path: lea rax,[rip+P]; jmp +2; nop; nop; (path starts) movzx edx,byte [rax] */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xeb, 0x02, 0x90, 0x90, 0x0f, 0xb6, 0x10 };
		const struct row r = { "jump", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 11, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("jump: the target's path sees the place", u && u->width == 1u && u->off == P0);
	}
	/* a path no branch named knows nothing: the same bytes with the path starting at the nop */
	{
		const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xeb, 0x02, 0x90, 0x90, 0x0f, 0xb6, 0x10 };
		const struct row r = { "jump2", k, sizeof k, { 3 }, { 7 } };

		memset(&g, 0, sizeof g);
		build(c, &r, AT);
		run(64, c, sizeof k, AT, 9, &g, 1);
		ok("jump2: a path started elsewhere knows nothing", count(&g, KGENOME_USE_LOAD) == 0);
	}
	/* a store by index into a place named directly in a register: mov eax, imm is not an address below 0x1000; a stack slot is no place */
	{
		const uint8_t k[] = { 0x89, 0x45, 0xfc, 0x8b, 0x45, 0xfc };       /* mov [rbp-4],eax ; mov eax,[rbp-4] */
		memset(&g, 0, sizeof g);
		run(64, k, sizeof k, AT, 0, &g, 1);
		ok("stack: a frame slot is no place", g.n == 0);
	}
}

static void rows32(void)
{
	struct got g;
	const struct kgenome_strings_use *u;

	/* x86-32 absolute with an index: mov eax,[VA0+P0+ecx*4] */
	{
		const uint32_t va = (uint32_t)(VA0 + P0);
		const uint8_t k[] = { 0x8b, 0x04, 0x8d, (uint8_t)va, (uint8_t)(va >> 8), (uint8_t)(va >> 16), (uint8_t)(va >> 24) };

		memset(&g, 0, sizeof g);
		run(32, k, sizeof k, AT, 0, &g, 1);
		u = first(&g, KGENOME_USE_LOAD);
		ok("abs: LOAD width 4 scale 4 at P0", u && u->width == 4u && u->scale == 4u && u->off == P0);
		ok("abs: PTRS (ptr 4)", kind_of(&g, 4) == KGENOME_UK_PTRS);
	}
	/* an address by immediate and by push: mov edi, imm ; push imm */
	{
		const uint32_t va = (uint32_t)(VA0 + P0);
		const uint8_t k[] = { 0xbf, (uint8_t)va, (uint8_t)(va >> 8), (uint8_t)(va >> 16), (uint8_t)(va >> 24),
				      0x68, (uint8_t)va, (uint8_t)(va >> 8), (uint8_t)(va >> 16), (uint8_t)(va >> 24) };

		memset(&g, 0, sizeof g);
		run(32, k, sizeof k, AT, 0, &g, 1);
		ok("imm: two ADDR records at P0", count(&g, KGENOME_USE_ADDR) == 2u && g.u[0].off == P0 && g.u[1].off == P0);
	}
	/* pushing a register that holds a place is an argument: lea eax,[abs] is not x86-32 encodable without mod; use mov eax,imm ; push eax */
	{
		const uint32_t va = (uint32_t)(VA0 + P0);
		const uint8_t k[] = { 0xb8, (uint8_t)va, (uint8_t)(va >> 8), (uint8_t)(va >> 16), (uint8_t)(va >> 24), 0x50 };

		memset(&g, 0, sizeof g);
		run(32, k, sizeof k, AT, 0, &g, 1);
		ok("push eax: ADDR then ARG", count(&g, KGENOME_USE_ADDR) == 1u && count(&g, KGENOME_USE_ARG) == 1u);
	}
}

static void hostile(void)
{
	struct got g;
	struct kgenome_use_sum sum;
	const uint8_t k[] = { 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x0f, 0xb6, 0x14, 0x08 };
	const struct row r = { "h", k, sizeof k, { 3 }, { 7 } };
	uint8_t c[16];

	build(c, &r, AT);
	/* a callback that refuses: said once, nothing past it */
	memset(&g, 0, sizeof g);
	g.refuse = 1;
	ok("refuse: OVER_BUDGET", run(64, c, sizeof k, AT, 0, &g, 1) == KGENOME_OVER_BUDGET && g.n == 0);
	/* no `use` callback: the places are still said and nothing is read for use */
	memset(&g, 0, sizeof g);
	ok("no use callback: OK and the place said", run(64, c, sizeof k, AT, 0, &g, 0) == KGENOME_OK && g.n == 0 && g.n_place == 1u);
	/* sums */
	memset(&sum, 0, sizeof sum);
	ok("empty sum", kgenome_use_kind_of(&sum, 8) == KGENOME_UK_NONE && kgenome_use_kind_of(NULL, 8) == KGENOME_UK_NONE);
	kgenome_use_merge(NULL, NULL);
	kgenome_use_merge(&sum, NULL);
	ok("merge of NULL changes nothing", sum.n == 0);
	ok("use rows: x86 and x86-64 only", kgenome_strings_use_supported(KGENOME_ARCH_X86) && kgenome_strings_use_supported(KGENOME_ARCH_X86_64) &&
	   !kgenome_strings_use_supported(KGENOME_ARCH_ARM64) && !kgenome_strings_use_supported(KGENOME_ARCH_PPC));
	/* an architecture with no use rows: the observer runs, no record is said, the answer is not "none" but "not asked" (supported() says so) */
	{
		struct kgenome_strings s;
		struct kgenome_strings_req rq;
		const struct kgenome_strings_cb cb = { on_place, on_built, &g, on_use };
		const uint8_t a64[] = { 0x00, 0x00, 0x80, 0xd2 };      /* mov x0, #0 */
		struct kgenome_cell_insn in;

		memset(&g, 0, sizeof g);
		memset(&rq, 0, sizeof rq);
		rq.arch = KGENOME_ARCH_ARM64;
		rq.ptr = 8;
		rq.base = img;
		rq.size = IMG;
		rq.off_of_va = map;
		rq.cb = &cb;
		ok("arm64: observer begins", kgenome_strings_begin(&s, &rq) == KGENOME_OK);
		if (kgenome_cell_decode(KGENOME_ARCH_ARM64, 0, a64, 4, VA0, &in) == 4u) {
			in.at = 0;
			in.at_va = VA0;
			kgenome_strings_feed(&s, &in, 1);
		}
		ok("arm64: no use record", kgenome_strings_end(&s) == KGENOME_OK && g.n == 0);
	}
	/* a huge displacement does not wrap into a place: lea rax,[rip+0x7fffffff]; movzx edx, byte [rax+0x7fffffff] is outside the image */
	{
		const uint8_t big[] = { 0x48, 0x8d, 0x05, 0xff, 0xff, 0xff, 0x7f, 0x0f, 0xb6, 0x90, 0xff, 0xff, 0xff, 0x7f };

		memset(&g, 0, sizeof g);
		run(64, big, sizeof big, AT, 0, &g, 1);
		ok("a displacement outside the image names no place", g.n == 0);
	}
}

/* ---- the measurement on a real object (no assertion): strings_use <file> --------------------------------------------------------------------- */

#include <stdlib.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_private.h>
#include "../../info_itab.h"

struct pl {
	uint64_t off;
	struct kgenome_use_sum sum;
	uint8_t used;
};

struct probe {
	struct pl *t;
	uint64_t cap, n, uses;
	struct kgenome_strings s;
};

static struct pl *pl_at(struct probe *p, uint64_t off)
{
	uint64_t h = (off * 0x9e3779b97f4a7c15ull) >> 20;

	for (;; h++) {
		struct pl *e = &p->t[h & (p->cap - 1u)];

		if (!e->used) {
			if (p->n * 2u >= p->cap)
				return NULL;
			e->used = 1;
			e->off = off;
			p->n++;
			return e;
		}
		if (e->off == off)
			return e;
	}
}

static uint64_t pr_map(void *priv, uint64_t va)
{
	return kgenome_image_addr_to_off(priv, va);
}

static int pr_place(void *user, uint64_t off)
{
	(void)user;
	(void)off;
	return 1;
}

static int pr_built(void *user, const struct kgenome_strings_built *b)
{
	(void)user;
	(void)b;
	return 1;
}

static int pr_use(void *user, const struct kgenome_strings_use *u)
{
	struct probe *p = user;
	struct pl *e = pl_at(p, u->off);

	if (!e)
		return 0;
	kgenome_use_merge(&e->sum, u);
	p->uses++;
	return 1;
}

static void pr_obs(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct probe *p = user;

	kgenome_strings_feed(&p->s, in, path_start);
}

/* The bytes at a place, judged on their own (no NUL, no size): the share of the first 64 that are printable, whether the first words are addresses of the image. */
struct seen {
	unsigned n, text_pct, ptr_words;
};

static struct seen look(const struct kgenome_obj *o, const uint8_t *b, uint64_t n, uint64_t off, unsigned ptr, int be)
{
	struct seen r = { 0, 0, 0 };
	uint64_t i, k = n - off < 64u ? n - off : 64u, text = 0;

	for (i = 0; i < k; i++)
		text += (b[off + i] >= 0x20u && b[off + i] < 0x7fu) || b[off + i] == 9u || b[off + i] == 10u;
	r.n = (unsigned)k;
	r.text_pct = k ? (unsigned)(text * 100u / k) : 0;
	for (i = 0; i + ptr <= k && i < 4u * ptr; i += ptr) {
		uint64_t v = 0;
		unsigned q;

		for (q = 0; q < ptr; q++)
			v |= (uint64_t)b[off + i + q] << (8u * (be ? ptr - 1u - q : q));
		if (v >= 0x1000u && kgenome_image_addr_to_off(o, v) != KGENOME_BROKEN)
			r.ptr_words++;
	}
	return r;
}

static int probe_file(const char *path, int nva, char **va)
{
	static const char *const KN[] = { "NONE", "ADDR", "ARG", "SCALAR", "STRUCT", "BYTES", "WORDS", "PTRS", "ROWS", "PTRVAR" };
	struct kgenome_elf_info ei;
	struct kgenome_pe_info pi;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	struct probe p;
	struct kgenome_strings_req rq;
	struct kgenome_strings_cb cb = { pr_place, pr_built, &p, pr_use };
	struct { uint64_t n, text, ptrs, sized; } tot[9];
	FILE *f = fopen(path, "rb");
	uint8_t *b;
	long sz;
	uint64_t i;
	unsigned ptr;
	int be;

	if (!f)
		return printf("cannot read %s\n", path), 1;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	fseek(f, 0, SEEK_SET);
	b = malloc((size_t)sz + 1u);
	if (!b || fread(b, 1, (size_t)sz, f) != (size_t)sz)
		return printf("cannot read %s\n", path), 1;
	fclose(f);
	memset(&ei, 0, sizeof ei);
	memset(&pi, 0, sizeof pi);
	if (kgenome_elf_image_parse(kof_buf_make(b, (uint64_t)sz), itab_elf(&ei), &o)) {
		o.file_header = &ei;
	} else if (kgenome_pe_image_parse(kof_buf_make(b, (uint64_t)sz), itab_pe(&pi), &o)) {
		o.file_header = &pi;
	} else {
		return printf("%s: not an ELF or a PE this lib parses\n", path), 1;
	}
	ptr = kgenome_obj_ptr_size(&o);
	be = kgenome_obj_big_endian(&o);
	memset(&p, 0, sizeof p);
	p.cap = 1u << 21;
	p.t = calloc((size_t)p.cap, sizeof *p.t);
	memset(&rq, 0, sizeof rq);
	rq.arch = o.arch;
	rq.ptr = ptr ? ptr : 4u;
	rq.be = be;
	rq.base = b;
	rq.size = (uint64_t)sz;
	rq.off_of_va = pr_map;
	rq.priv = &o;
	rq.cb = &cb;
	if (kgenome_strings_begin(&p.s, &rq) != KGENOME_OK || !kgenome_strings_use_supported(o.arch))
		return printf("%s: arch %u: no use rows\n", path, o.arch), 1;
	wk = kgenome_diag_walk_new();
	kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ pr_obs, NULL, &p });
	if (!kgenome_diag_walk_ensure(wk, &o, b, (uint64_t)sz, 0))
		return printf("%s: the walk could not be made\n", path), 1;
	kgenome_strings_end(&p.s);
	memset(tot, 0, sizeof tot);
	for (i = 0; i < p.cap; i++) {
		const struct pl *e = &p.t[i];
		enum kgenome_use_kind k;
		struct seen v;

		if (!e->used)
			continue;
		k = kgenome_use_kind_of(&e->sum, ptr);
		v = look(&o, b, (uint64_t)sz, e->off, ptr, be);
		tot[k].n++;
		tot[k].text += v.text_pct >= 90u;
		tot[k].ptrs += v.ptr_words >= 2u;
		tot[k].sized += e->sum.stride || e->sum.bound;
	}
	printf("%s: arch %u, ptr %u, %llu places used, %llu use records\n", path, o.arch, ptr, (unsigned long long)p.n, (unsigned long long)p.uses);
	printf("  %-7s %8s %12s %12s %12s\n", "kind", "places", "text>=90%", "2+ptr words", "stride/bound");
	for (i = 0; i < 9u; i++)
		printf("  %-7s %8llu %12llu %12llu %12llu\n", KN[i], (unsigned long long)tot[i].n, (unsigned long long)tot[i].text, (unsigned long long)tot[i].ptrs,
		       (unsigned long long)tot[i].sized);
	for (i = 0; (int)i < nva; i++) {
		const uint64_t off = kgenome_image_addr_to_off(&o, strtoull(va[i], NULL, 16));
		const struct pl *e = NULL;
		uint64_t h;

		for (h = off * 0x9e3779b97f4a7c15ull >> 20; off != KGENOME_BROKEN && p.t[h & (p.cap - 1u)].used; h++)
			if (p.t[h & (p.cap - 1u)].off == off) {
				e = &p.t[h & (p.cap - 1u)];
				break;
			}
		if (!e) {
			printf("  %s: offset %llx: no use seen\n", va[i], (unsigned long long)off);
			continue;
		}
		printf("  %s: offset %llx: %-6s loads %x stores %x scales %x stride %u bound %u addr %u arg %u idx %u disp %u\n", va[i], (unsigned long long)off,
		       KN[kgenome_use_kind_of(&e->sum, ptr)], e->sum.load_w, e->sum.store_w, e->sum.scale_mask, e->sum.stride, e->sum.bound, e->sum.n_addr, e->sum.n_arg,
		       e->sum.n_indexed, e->sum.n_disp);
	}
	kgenome_diag_walk_free(wk);
	free(p.t);
	free(b);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1)
		return probe_file(argv[1], argc - 2, argv + 2);
	printf("strings_use: how a place is used, from the decode\n");
	rows64();
	rows32();
	hostile();
	printf("strings_use: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
