/*
 * emu_libcmp.c - THE LOADER'S LIBRARY-BASE COMPARE, answered so that it does not wrap the imports (THM5 item 1).
 *
 * WHAT IS BEING ANSWERED. A protector of the i386 v1/v2 generation binds the program's imports itself, and for
 * three libraries - kernel32, user32, advapi32 - it does not put the library's address in the IAT slot but the
 * address of a wrapper of its own, which calls on into the library. The decision is one compare against the
 * library's base: in v1 a `cmp ecx, [ebp+x] ; je` (the je is the wrapping path), in v2 a VM handler that
 * compares, pushes the flags (`cmp r/m32, r32 ; pushfd`) and lets the VM branch on them. A dumper answers the
 * compare from outside: it finds those sites in the protector's section by their bytes and either removes the
 * je (v1, and the four "magic jumps" of v2) or overwrites the pushed flags while a register holds one of the
 * three bases (v2: the EFL patch, 0x246 - ZF set - on the newer build, 0x287 on the older one).
 *
 * THE DESIGN (decided here, 2026-11-24): THE RUN TAKES THE SAME BRANCH, by the same evidence and at the same
 * moment, without a debugger. The dumper's breakpoints become the interpreter's own checks:
 *   - its hardware breakpoint on an address is ONE address the run loop compares rip with before the fetch
 *     (`lc.bp`, kgenome_emu_run_gate), so a byte it patches at that address is what the fetch decodes;
 *   - its breakpoints on ZwAllocateVirtualMemory and CloseHandle are the environment's own API dispatch
 *     (kgenome_emu_libcmp_api, from kgenome_emu_winapi_do);
 *   - its software breakpoints three bytes after each `cmp ; pushfd` site are the pushf handler
 *     (kgenome_emu_libcmp_pushf): the instruction after the pushfd is the breakpoint address, and the flags
 *     are on the stack exactly as the dumper reads them there;
 *   - its code patches (nop over a je, `90 E9` over a jcc) are writes into the guest's memory, which the
 *     image rebuild then carries as the dumper's dump carries them; its EFL hook is not written into the
 *     code (the dumper takes it out again before the dump), the flags are forced in place.
 * REJECTED: a pause (KGENOME_EMU_STOP_INSN) handed back to a module - the Themida module does not drive the
 * child's run (it asks for it with kof_rebuild_want) and a pause per pushf of a VM would cost a round trip per
 * handler; a second instruction pattern table - the sites are tested only where a pushf runs.
 *
 * WHERE IT IS ARMED: an i386 PE run whose module declared the program's ranges (the program and the protector
 * are told apart only then). Whatever the arming, nothing is forced unless the dumper's own byte patterns are
 * found in the protector's section: a v3 build (`.themida` + `.boot`, every sample this engine holds) has none
 * of them and this does nothing past one scan, said in the trace.
 *
 * THE COMPRESSED VARIANT (THM6; section 0 VirtualSize != SizeOfRawData): the dumper does not count allocations
 * from the CloseHandle but puts a data breakpoint on the text base (image base + 0x1000, one byte) - any access
 * first, then writes only - and counts from the write its TMFinderCheck accepts: the writing instruction is
 * `rep movsb`, or a register holds the end of section 0 less 4 (the copy loop's bound). At the third access with
 * neither it takes the protector for v3 (unless the last two sections are the v2 layout, 0x1000/0x1000 and
 * 0x1000) and selects the writer's section. The breakpoint is the memory path's own check
 * (kgenome_emu_libcmp_mem, from kgenome_emu_mem_rd/_wr while `tb` is set): a hardware data breakpoint traps
 * after the access, with the registers of that moment and, inside a `rep movsb`, the rep still current - the
 * check is made at the access, with the registers as they are then and the instruction being run (only the
 * register the instruction itself is about to change can differ, and the copy loop's bound is not one). The
 * count is then four, not five; on v3 the dumper's next step is its guard over the code section, which is the
 * run's exec watch here, so nothing more is done. The section the patterns are searched in is named "Themida "
 * on the late-2000s builds (the dumper's AncientVer): said, and asked by the entry repair
 * (kgenome_emu_libcmp_ancient), which then does not look for a start the VM stole.
 * ON A REAL FILE (THM7): the run executes the module's //0 child, whose rebuilt header says SizeOfRawData =
 * VirtualSize; the protected file's section facts come with the declared ranges (kgenome_emu_unp_pe_req.oep_file),
 * so the two i386 samples held arm the compressed variant (measured: telvm section 0 0x2aef/0x1e00, update_v101
 * 0x1a000/0x9400). Neither reaches the text-base access: update_v101's section 0 is at 0x2000, so image base +
 * 0x1000 is the header gap (the dumper's own breakpoint would not fire either); telvm makes no CloseHandle from the
 * image in its first 2 G instructions. No sample of v1/v2 is held: the rules are checked on constructed bytes only
 * (tests/lib/genome/emu_thm5.c, emu_thm6.c, emu_thm7.c, tests/unit/thm7_oep_file.c).
 */
#include "emu_win_private.h"
#include <genotype/x86/x86.h>   /* the site's instruction length, as the dumper checks it */

/* the dumper's count of allocations made from the image before its sites are ready: 5, or 4 when compressed */
#define LC_ALLOC_AT      5u
#define LC_ALLOC_AT_COMP 4u
/* the text base the dumper's data breakpoint is on (image base + 0x1000), and the access that makes it assume v3 */
#define LC_TEXT_BASE     0x1000u
#define LC_V3_ACCESS     3u
/* EFL patches the dumper keeps (its EFLs[0..2]) */
#define LC_EFL_MAX  3u
/* the forced flags: the newer build (ZF PF IF, bit 1) and the older one (CF PF SF IF, bit 1) */
#define LC_FL_NEW   0x246u
#define LC_FL_OLD   0x287u

enum { LC_OFF = 0, LC_WAIT_CLOSE, LC_COUNT, LC_CMPIMG, LC_MAGIC, LC_MAGIC_V1, LC_SITES, LC_TB_ACCESS, LC_TB_WRITE,
       LC_DONE };

/* a pattern: bytes, and which of them are wildcards */
struct lc_pat {
	uint8_t b[32];
	uint8_t any[32];
	unsigned n;
};

/* "74??8B8D" -> bytes and wildcards; the hex is the dumper's spelling, kept so the two can be compared */
static void lc_pat(struct lc_pat *p, const char *hex)
{
	unsigned i;

	memset(p, 0, sizeof *p);
	for (i = 0; hex[2u * i] && hex[2u * i + 1u] && i < sizeof p->b; i++) {
		char h[3] = { hex[2u * i], hex[2u * i + 1u], 0 };

		if (h[0] == '?')
			p->any[i] = 1;
		else
			p->b[i] = (uint8_t)strtoul(h, NULL, 16);
	}
	p->n = i;
}

/*
 * The first `p` at or after `from` that ends inside [from, hi), read out of the guest a page and a pattern at a
 * time (no copy of the section: it is up to megabytes and is read once per question). 0 when none.
 */
static uint64_t lc_find(struct kgenome_emu *e, const char *hex, uint64_t from, uint64_t hi)
{
	struct lc_pat p;
	uint8_t buf[KGENOME_EMU_PAGE + 32u];
	uint64_t at;

	lc_pat(&p, hex);
	if (!p.n)
		return 0;
	for (at = from; at + p.n <= hi; ) {
		uint64_t n = hi - at, k;

		if (n > sizeof buf)
			n = sizeof buf;
		if (!kgenome_emu_read(e, at, buf, (unsigned)n)) {
			at += KGENOME_EMU_PAGE - (at & (KGENOME_EMU_PAGE - 1u));   /* a hole: the next page */
			continue;
		}
		for (k = 0; k + p.n <= n; k++) {
			unsigned j;

			for (j = 0; j < p.n && (p.any[j] || buf[k + j] == p.b[j]); j++)
				;
			if (j == p.n)
				return at + k;
		}
		if (n < p.n)
			break;
		at += n - p.n + 1u;
	}
	return 0;
}

static uint32_t lc_u32(struct kgenome_emu *e, uint64_t va)
{
	uint32_t v = 0;

	(void)kgenome_emu_read(e, va, &v, 4u);
	return kof_ld_le32((const uint8_t *)&v);
}

static uint8_t lc_u8(struct kgenome_emu *e, uint64_t va)
{
	uint8_t v = 0;

	(void)kgenome_emu_read(e, va, &v, 1u);
	return v;
}

/* one of the three bases, or 0 */
static int lc_is_base(uint64_t v)
{
	static const unsigned m[3] = { KGENOME_EMU_WIN_MOD_K32, KGENOME_EMU_WIN_MOD_USER32, KGENOME_EMU_WIN_MOD_ADVAPI32 };
	unsigned i;

	v &= 0xffffffffu;
	for (i = 0; i < 3u; i++)
		if (v && v == kgenome_emu_win_mod_base(m[i], 32u))
			return 1;
	return 0;
}

/* the protector's section: the one the address is in (the dumper's SelectThemidaSection) */
static int lc_select(struct kgenome_emu *e, uint64_t va)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	unsigned i;

	for (i = 0; i < lc->n_sec; i++)
		if (va >= lc->sec[i][0] && va < lc->sec[i][1]) {
			lc->lo = lc->sec[i][0];
			lc->hi = lc->sec[i][1];
			lc->ancient = (uint8_t)((lc->anc >> i) & 1u);
			if (lc->ancient)
				KOF_TRACE("[libcmp] the protector's section %#llx is named \"Themida \": an ancient build\n",
					  (unsigned long long)lc->lo);
			return 1;
		}
	return 0;
}

static void lc_done(struct kgenome_emu *e, const char *why)
{
	e->lc.phase = LC_DONE;
	e->lc.bp = 0;
	e->lc.tb = 0;
	KOF_TRACE("[libcmp] off: %s\n", why);
}

static void lc_nop6(struct kgenome_emu *e, uint64_t va)
{
	static const uint8_t n6[6] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };

	if (kgenome_emu_write(e, va, n6, 6u))
		e->lc.patched++;
}

static void lc_jmp(struct kgenome_emu *e, uint64_t va)
{
	static const uint8_t j[2] = { 0x90, 0xE9 };    /* `0F 8x rel32` -> `nop ; jmp rel32`, the same target */

	if (kgenome_emu_write(e, va, j, 2u))
		e->lc.patched++;
}

/* The target of the `0F 84 rel32` at `va`. */
static uint64_t lc_jcc(struct kgenome_emu *e, uint64_t va)
{
	return (va + 6u + (uint64_t)(int64_t)(int32_t)lc_u32(e, va + 2u)) & 0xffffffffu;
}

/* `2BD90F84` or, failing it, `29CB0F84` from `from` (the dumper's two spellings of one sub ; je). */
static uint64_t lc_sub_je(struct kgenome_emu *e, uint64_t from)
{
	uint64_t r = lc_find(e, "2BD90F84", from, e->lc.hi);

	return r ? r : lc_find(e, "29CB0F84", from, e->lc.hi);
}

/*
 * THE IMAGE-BASE COMPARE IS FOUND (the dumper's TMIATFix2), at the allocation that says the section is in place:
 * the newer compare-jump block, or the v1 `cmp eax, 0x10000` and the first base compare after it.
 */
static void lc_fix2(struct kgenome_emu *e)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint64_t r = lc_find(e, "74??8B8D????????8B093B8D????????7410", lc->lo, lc->hi), c;

	if (r) {
		KOF_TRACE("[libcmp] image base compare jumps at %#llx\n", (unsigned long long)r);
		lc->bp = r;
		lc->phase = LC_CMPIMG;
		return;
	}
	c = lc_find(e, "3D000001000F83", lc->lo, lc->hi);
	if (!c) {
		lc_done(e, "no image base compare in the protector's section (not the v1/v2 layout)");
		return;
	}
	r = lc_find(e, "3B8D????????0F84????0000", c, lc->hi);
	if (!r) {
		lc_done(e, "v1: no base compare after cmp eax, 0x10000");
		return;
	}
	lc->bp = r;
	lc->phase = LC_MAGIC_V1;
}

/* v1 (the dumper's TMIATFixThemidaV1): the three base compares' je removed, the IAT jumper made unconditional. */
static void lc_fix_v1(struct kgenome_emu *e, uint64_t bc1)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint64_t bc2 = lc_find(e, "3B8D????????0F84????0000", bc1 + 12u, lc->hi);
	uint64_t bc3 = bc2 ? lc_find(e, "3B8D????????0F84????0000", bc2 + 12u, lc->hi) : 0;
	uint64_t ij = lc_find(e, "3985????????0F84", lc->lo, lc->hi);

	if (!bc2 || !bc3 || !ij) {
		lc_done(e, "v1: a base compare or the IAT jumper is missing");
		return;
	}
	lc_jmp(e, ij + 6u);
	lc_nop6(e, bc1 + 6u);
	lc_nop6(e, bc2 + 6u);
	lc_nop6(e, bc3 + 6u);
	KOF_TRACE("[libcmp] v1: base compares %#llx %#llx %#llx, IAT jumper %#llx\n", (unsigned long long)bc1,
		  (unsigned long long)bc2, (unsigned long long)bc3, (unsigned long long)ij);
	lc->phase = LC_DONE;
	lc->bp = 0;
}

/*
 * THE MAGIC JUMPS AND WHICH BUILD (the dumper's TMIATFix4), when the magic jump first runs: `cmp eax, 0x50`
 * must be there, then the IAT jumper, three `sub ; je` that agree on one target, and the je before them that
 * jumps there too (MJ_1, found backward). The build is the newer one when MJ_1 follows a `dec ebx` and the
 * three subs are `2B` (or the first is `29`), and the push/jmp thunk shapes override that. The sites are armed
 * from here; the jumps are patched when MJ_1 runs (TMIATFix5).
 */
static void lc_fix4(struct kgenome_emu *e)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint64_t r, jumper, off;
	uint8_t b1, b2, b3, b4;

	if (!lc_find(e, "83F8500F82", lc->lo, lc->hi)) {
		lc_done(e, "no cmp eax, 0x50");
		return;
	}
	r = lc_find(e, "3985????????0F84", lc->lo, lc->hi);
	if (!r) {
		lc_done(e, "no IAT jumper");
		return;
	}
	lc->ij = r + 6u;
	lc->mj[1] = lc_sub_je(e, r);
	if (!lc->mj[1]) {
		lc_done(e, "no sub ; je (1)");
		return;
	}
	jumper = lc_jcc(e, lc->mj[1] + 2u);
	lc->mj[2] = lc_sub_je(e, lc->mj[1] + 1u);
	if (!lc->mj[2] || lc_jcc(e, lc->mj[2] + 2u) != jumper) {
		lc_done(e, "no sub ; je (2), or an old magic jump");
		return;
	}
	lc->mj[3] = lc_sub_je(e, lc->mj[2] + 1u);
	if (!lc->mj[3]) {
		lc_done(e, "no sub ; je (3)");
		return;
	}
	/* MJ_1: back from MJ_2 to the je whose target is the jumper (unbounded in the dumper; here the section) */
	for (off = lc->mj[1];; off--) {
		if (off < lc->lo || off + 6u > lc->hi) {
			lc_done(e, "no je to the magic target before the first sub");
			return;
		}
		if (lc_u8(e, off) == 0x0Fu && lc_u8(e, off + 1u) == 0x84u && lc_jcc(e, off) == jumper)
			break;
	}
	lc->mj[0] = off;
	b1 = lc_u8(e, lc->mj[0] - 1u);
	b2 = lc_u8(e, lc->mj[1]);
	b3 = lc_u8(e, lc->mj[2]);
	b4 = lc_u8(e, lc->mj[3]);
	lc->newver = !(((b1 != 0x4Bu) || (b2 != 0x2Bu) || (b3 != 0x2Bu) || (b4 != 0x2Bu)) && (b2 != 0x29u));
	if (lc_find(e, "68????????E9??????FF68????????E9??????FF68????????E9??????FF", lc->lo, lc->hi))
		lc->newver = 0;
	if (lc_find(e, "68????????68????????E9??????FF68????????68????????E9??????FF", lc->lo, lc->hi))
		lc->newver = 1;
	/* which sites: `cmp ecx, eax ; pushfd ; jmp` when the section has one, else `cmp r/m32, r32 ; pushfd` */
	lc->oldsite = lc_find(e, "3BC89CE9", lc->lo, lc->hi) != 0;
	KOF_TRACE("[libcmp] magic jumps %#llx %#llx %#llx %#llx, IAT jumper %#llx, %s build, %s sites\n",
		  (unsigned long long)lc->mj[0], (unsigned long long)lc->mj[1], (unsigned long long)lc->mj[2],
		  (unsigned long long)lc->mj[3], (unsigned long long)lc->ij, lc->newver ? "newer" : "older",
		  lc->oldsite ? "cmp ecx, eax" : "cmp r/m32, r32");
	lc->phase = LC_SITES;
	lc->bp = lc->mj[0];
}

/* MJ_1 runs (the dumper's TMIATFix5): the jumper unconditional, the four magic jumps removed. */
static void lc_fix5(struct kgenome_emu *e)
{
	struct kgenome_emu_libcmp *lc = &e->lc;

	lc_jmp(e, lc->ij);
	lc_nop6(e, lc->mj[0]);
	lc_nop6(e, lc->mj[1] + 2u);
	lc_nop6(e, lc->mj[2] + 2u);
	lc_nop6(e, lc->mj[3] + 2u);
	lc->bp = 0;
	KOF_TRACE("[libcmp] IAT jumper and magic jumps patched (eax %#llx)\n", (unsigned long long)e->gpr[KGENOME_EMU_RAX]);
}

void kgenome_emu_libcmp_bp(struct kgenome_emu *e)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint64_t r;

	if (!lc->bp || e->rip != lc->bp)
		return;
	switch (lc->phase) {
	case LC_CMPIMG:
		/* the magic jump after the compare (the dumper's TMIATFix3) */
		r = lc_find(e, "4B0F84????0000", e->rip, lc->hi);
		if (!r) {
			lc_done(e, "no magic jump after the image base compare");
			return;
		}
		lc->bp = r;
		lc->phase = LC_MAGIC;
		return;
	case LC_MAGIC:
		lc_fix4(e);
		return;
	case LC_MAGIC_V1:
		lc_fix_v1(e, e->rip);
		return;
	case LC_SITES:
		lc_fix5(e);
		return;
	default:
		lc->bp = 0;
		return;
	}
}

void kgenome_emu_libcmp_api(struct kgenome_emu *e, unsigned id)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint32_t ra = 0;

	if (lc->phase != LC_WAIT_CLOSE && lc->phase != LC_COUNT && lc->phase != LC_SITES)
		return;
	if (!kgenome_emu_read(e, e->gpr[KGENOME_EMU_RSP], &ra, 4u))
		return;
	ra = kof_ld_le32((const uint8_t *)&ra);
	switch (id) {
	case KGENOME_EMU_WIN_CloseHandle:
		/* the dumper's CloseHandle breakpoint: called from below the image's end, the counting starts */
		if (lc->phase == LC_WAIT_CLOSE && ra < lc->img_hi) {
			if (lc->compressed) {
				/* the text base watched: any access first (kgenome_emu_libcmp_mem) */
				lc->tb = lc->img_lo + LC_TEXT_BASE;
				lc->phase = LC_TB_ACCESS;
				KOF_TRACE("[libcmp] compressed image: the text base %#llx is watched\n",
					  (unsigned long long)lc->tb);
				return;
			}
			lc->phase = LC_COUNT;
		}
		return;
	case KGENOME_EMU_WIN_VirtualAlloc:
	case KGENOME_EMU_WIN_NtAllocateVirtualMemory:
		if (lc->phase == LC_COUNT && ra > lc->img_lo && ra < lc->img_hi &&
		    ++lc->allocs == (lc->compressed ? LC_ALLOC_AT_COMP : LC_ALLOC_AT)) {
			if (lc->v3) {
				/* the dumper's v3 step here is its guard over the code section: the run's exec watch */
				lc_done(e, "v3: the guard over the code section is the run's exec watch");
				return;
			}
			if (!lc_select(e, ra)) {
				lc_done(e, "the allocation's caller is in no protector section");
				return;
			}
			lc_fix2(e);
		}
		return;
	case KGENOME_EMU_WIN_RtlAllocateHeap:
	case KGENOME_EMU_WIN_HeapAlloc:
		/* the older build's site missed (no base in eax) and the heap is asked: "perhaps not needed" */
		if (lc->phase == LC_SITES && lc->miss && !lc->n_efl && !lc->newver && !lc->cleared) {
			lc->cleared = 1;
			KOF_TRACE("[libcmp] the site saw no library base before the heap was asked: sites cleared\n");
		}
		return;
	default:
		return;
	}
}

/* Is the instruction after a pushfd at `va` one of the dumper's sites. */
static int lc_site(struct kgenome_emu *e, uint64_t va)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	uint8_t c[4];
	struct kgenome_x86_insn in;

	if (va < lc->lo + 4u || va >= lc->hi || !kgenome_emu_read(e, va - 4u, c, 4u) || c[3] != 0x9Cu)
		return 0;
	if (lc->oldsite)
		return c[1] == 0x3Bu && c[2] == 0xC8u && lc_u8(e, va) == 0xE9u;
	/* GetIATBPAddressNew: `39 ?? 9C`, no 66 before it, a two-byte compare, not past MJ_1 */
	if (c[1] != 0x39u || c[0] == 0x66u || va - 3u > lc->mj[0])
		return 0;
	{
		uint8_t b[16];

		if (!kgenome_emu_read(e, va - 3u, b, 3u))
			return 0;
		memset(b + 3, 0, sizeof b - 3u);
		return kgenome_x86_decode(&in, b, 3u, 32) == KGENOME_OK && in.len == 2u;
	}
}

/* the pushed flags replaced */
static void lc_force(struct kgenome_emu *e, uint32_t fl)
{
	uint8_t w[4];

	kof_st_le32(w, fl);
	if (kgenome_emu_write(e, e->gpr[KGENOME_EMU_RSP], w, 4u))
		e->lc.forced++;
}

/* a register (not esp) holding one of the three bases, as InstallEFLPatch looks */
static int lc_any_base(const struct kgenome_emu *e)
{
	static const unsigned r[7] = { KGENOME_EMU_RAX, KGENOME_EMU_RCX, KGENOME_EMU_RDX, KGENOME_EMU_RBX,
				       KGENOME_EMU_RBP, KGENOME_EMU_RSI, KGENOME_EMU_RDI };
	unsigned i;

	for (i = 0; i < 7u; i++)
		if (lc_is_base(e->gpr[r[i]]))
			return 1;
	return 0;
}

void kgenome_emu_libcmp_pushf(struct kgenome_emu *e, uint64_t next)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	unsigned i;

	if (lc->phase != LC_SITES)
		return;
	/* a site patched before: its hook tests the registers every time it runs */
	for (i = 0; i < lc->n_efl; i++)
		if (lc->efl[i] == next) {
			if (lc->newver ? lc_any_base(e) : lc_is_base(e->gpr[KGENOME_EMU_RAX]))
				lc_force(e, lc->newver ? LC_FL_NEW : LC_FL_OLD);
			return;
		}
	if (lc->cleared || !lc_site(e, next))
		return;
	if (!lc->newver) {
		/* the older build: eax is the base, or the breakpoint stays and waits */
		if (!lc_is_base(e->gpr[KGENOME_EMU_RAX])) {
			lc->miss = 1;
			return;
		}
		lc->efl[0] = next;
		lc->n_efl = 1;
		lc->cleared = 1;
		lc_force(e, LC_FL_OLD);
		KOF_TRACE("[libcmp] older special IAT patch at %#llx\n", (unsigned long long)next);
		return;
	}
	/* the newer build (InstallEFLPatch): a base in a register patches the site; none clears every site */
	if (lc->n_efl >= LC_EFL_MAX || lc_u8(e, next) == 0xE9u || !lc_any_base(e)) {
		lc->cleared = 1;
		KOF_TRACE("[libcmp] site %#llx: no library base in a register, sites cleared after %u patch(es)\n",
			  (unsigned long long)next, (unsigned)lc->n_efl);
		return;
	}
	lc->efl[lc->n_efl++] = next;
	lc_force(e, LC_FL_NEW);
	KOF_TRACE("[libcmp] EFL patch at %#llx\n", (unsigned long long)next);
}

/*
 * THE TEXT BASE ACCESSED (the compressed variant, see the head of this file): `va`/`n` is an access the guest's
 * instruction at rip is making, `wr` whether it writes. Called by the memory path only while `tb` is set.
 */
void kgenome_emu_libcmp_mem(struct kgenome_emu *e, uint64_t va, unsigned n, int wr)
{
	struct kgenome_emu_libcmp *lc = &e->lc;
	const uint64_t tb = lc->tb;
	uint8_t op[2] = { 0, 0 };
	int finder;

	if (!e->running || tb < va || tb - va >= n || (lc->phase == LC_TB_WRITE && !wr))
		return;
	lc->tb_n++;
	if (lc->phase == LC_TB_ACCESS) {
		lc->phase = LC_TB_WRITE;        /* BaseAccessed: writes only from now on */
		KOF_TRACE("[libcmp] text base accessed from %#llx; writes are watched\n", (unsigned long long)e->rip);
		return;
	}
	/* TMFinderCheck: the writer is `rep movsb`, or a register holds the end of section 0 less 4. The opcode is read
	 * with the watch off: the read is this check's, not the guest's. */
	lc->tb = 0;
	(void)kgenome_emu_read(e, e->rip, op, 2u);
	lc->tb = tb;
	finder = op[0] == 0xF3u && op[1] == 0xA4u;
	{
		static const unsigned r[6] = { KGENOME_EMU_RAX, KGENOME_EMU_RBX, KGENOME_EMU_RCX, KGENOME_EMU_RDX,
					       KGENOME_EMU_RSI, KGENOME_EMU_RDI };
		unsigned i;

		for (i = 0; i < 6u && !finder; i++)
			finder = (e->gpr[r[i]] & 0xffffffffu) == lc->tb_end;
	}
	if (finder) {
		lc->tb = 0;
		lc->tb_ip = e->rip;
		lc->phase = LC_COUNT;
		KOF_TRACE("[libcmp] text base written by the copy at %#llx (access %u): the allocations are counted\n",
			  (unsigned long long)e->rip, (unsigned)lc->tb_n);
		return;
	}
	if (lc->tb_n == LC_V3_ACCESS && !lc->v2sec) {
		lc->tb = 0;
		lc->v3 = 1;
		(void)lc_select(e, e->rip);
		lc->phase = LC_COUNT;
		KOF_TRACE("[libcmp] text base written from %#llx at access %u and not by the copy: taken for v3\n",
			  (unsigned long long)e->rip, (unsigned)lc->tb_n);
	}
}

int kgenome_emu_libcmp_ancient(const struct kgenome_emu *e)
{
	return e && e->lc.ancient;
}

int kgenome_emu_libcmp_arm(struct kgenome_emu *e, const struct kgenome_emu_libcmp_req *rq)
{
	struct kgenome_emu_libcmp *lc;
	unsigned i;

	if (!e || !rq || e->bits != 32u)
		return 0;
	lc = &e->lc;
	memset(lc, 0, sizeof *lc);
	lc->img_lo = rq->img_lo;
	lc->img_hi = rq->img_hi;
	lc->compressed = rq->compressed ? 1u : 0u;
	for (i = 0; i < rq->n_sec; i++) {
		if (lc->n_sec == KGENOME_EMU_LIBCMP_SECS) {
			/* a section past the table is one the trigger cannot select: said, the rest kept */
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_DECL, "library-base compare: a protector section past the table");
			break;
		}
		lc->sec[lc->n_sec][0] = rq->sec[i][0];
		lc->sec[lc->n_sec][1] = rq->sec[i][1];
		if (rq->name && !memcmp(rq->name[i], "Themida ", 8u))
			lc->anc |= 1u << lc->n_sec;
		lc->n_sec++;
	}
	lc->v2sec = rq->v2_by_sections ? 1u : 0u;
	lc->tb_end = (rq->img_lo + LC_TEXT_BASE + rq->base1 - 4u) & 0xffffffffu;
	lc->phase = lc->n_sec ? LC_WAIT_CLOSE : LC_OFF;
	return lc->phase != LC_OFF;
}

/* 1 when the run found the v1/v2 layout (the magic jumps, or v1's base compares, were found): the dumper's
 * "not Themida v3", which the image rebuild asks before it repairs a virtualised entry the v3 way. */
/* InstallCodeSectionGuard: the i386 dumper guards the code once the compare is answered (its sites armed, or
 * patched, or the stage given up, v3 included) - the moment its FGuardAddrs start (struct kgenome_emu_guard) */
int kgenome_emu_libcmp_guarded(const struct kgenome_emu *e)
{
	return e->lc.phase == LC_SITES || e->lc.phase == LC_DONE;
}

int kgenome_emu_libcmp_found(const struct kgenome_emu *e)
{
	return e && (e->lc.phase == LC_SITES || e->lc.patched);
}
