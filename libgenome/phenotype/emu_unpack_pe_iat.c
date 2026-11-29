#define _GNU_SOURCE   /* kof_memmem's POSIX branch calls the real memmem */
/*
 * emu_unpack_pe_iat.c - the import table of the rebuilt image: where the IAT is, what each slot holds, and the call
 * sites a protector rewrote (split out of emu_unpack_pe_dump.c by purpose, THM7: the dumper's DetermineIATAddress,
 * DetermineIATSize, TraceImports and FixupAPICallSites). Part of the emulated unpack; see emu_unpack.h for what it is
 * for and emu_unpack_private.h for what the files share (struct kgenome_emu_unp_iat).
 */
#include "emu_unpack_private.h"
#include "emu_private.h"                 /* KGENOME_EMU_REFUSED, the guard's call sites */
#include <genotype/image/pe_rebuild.h>   /* struct kgenome_imp_decl */
#include <genotype/x86/x86.h>             /* kgenome_x86_decode: the walk from the entry */

/*
 * ---- THE IMPORTS OF THE REBUILT IMAGE (THM imports) -----------------------
 *
 * WHAT WAS MISSING. The image was written with the directories its own header has in memory when the
 * run ends (pe_dirs_from_memory), and a protector's loader clears its import directory and binds the
 * program's slots itself: the rebuilt file had no import table, so nothing downstream could name a call
 * (THM-4, "imports not rebuilt: no IAT location"). A dumper rebuilds the table from the slots the loader
 * filled: it finds the IAT, says which function each slot holds, and writes a directory over it.
 *
 * WITH THE ENGINE'S OWN MEANS, step by step as a dumper does it:
 *
 *   WHERE THE IAT IS - from the code first. A Go program (its code starts with the build id) is read straight
 *   through for the slot its call path loads (iat_go_seed, THM6). Otherwise the program's first instructions
 *   (from the entry, following direct calls into the program, at most PE_SEED_INSN of them) are decoded for an
 *   indirect call or jump through memory (`call [slot]`, `jmp [slot]`) whose slot holds an import (below): the
 *   IAT is the run of slots around it (iat_seed). Only when the code names none - a protector rewrote every such call into
 *   a direct call to a wrapper (fis: Go code, 0 of them) - are the program's sections scanned for runs of
 *   such slots, the dumper's own fall-back of searching the data for an API address.
 *   WHAT A SLOT HOLDS. Every library the guest can call is one this environment built, so a slot the loader
 *   bound to a library holds one of ITS stubs, and the address names the function (kgenome_emu_win_name_at).
 *   A slot the protector REDIRECTED holds an address in its own sections or in memory it allocated: the
 *   wrapper is RUN from the end of the run's machine until it enters a library (iat_trace), under
 *   PE_TRACE_SLOT instructions a slot and inside the allowance the host set on the machine
 *   (kgenome_emu_limit_insn; the engine charges it to the tree, rule 4). A call the wrapper makes on its
 *   way (a library entered with the stack below where the trace began - the fake Sleep and lstrlen calls)
 *   is answered 0 and stepped over; the library the wrapper JUMPS to is the import.
 *   WHICH NAME. A slot bound in kernelbase is spelled kernel32 (the dumper's forward preferences): the
 *   environment's kernelbase exports kernel32's list.
 *   AND THE CALLS. A direct call or jump to a wrapper - six bytes the protector wrote over `call [slot]`,
 *   the rel32 with a nop beside it - is written back as `call [slot]` / `jmp [slot]` (kgenome_emu_unp_iat_fix_sites).
 *
 * A RUN of slots: pointer sized, pointer aligned, consecutive, a single zero between two libraries' blocks;
 * two zeros or any other value end it; fewer than PE_IAT_MIN named slots is a pointer that happens to be
 * there. THE RUN THE CODE NAMES (a seed) is the dumper's DetermineIATAddress / DetermineIATSize instead: back
 * from the seed through up to PE_IAT_BACK_ZEROS consecutive zero slots to the first library slot, and forward
 * while a library slot is within PE_IAT_FWD_GAP bytes of the last one (whatever lies between) - legit
 * executables have almost 0x100 bytes between their thunks, which two zeros cut into tables of their own; while
 * the run's first slot is its only library slot no distance ends it (the dumper's offset 0). ONLY IN THE PROGRAM'S
 * SECTIONS: the ranges a module declared the program to be (the ranges the run watched for the hand-over), or
 * every section but the one the run started in when it declared none. The i386 guard's first call site seeds the
 * run when the code names no slot (iat_seed_guard, ScanData), and its call sites are written back
 * (kgenome_emu_unp_iat_fix_guard_sites, FixupAPICallSites).
 *
 * TODO(owner): which slots are read. Built (default): the IAT from the code at the entry, else by scanning
 * the program's sections; library slots named by address; redirected slots traced to their library under
 * PE_TRACE_SLOT a slot and the tree's allowance; kernelbase spelled kernel32; the six-byte call sites to a
 * traced wrapper restored. NOT done: a slot bound to a miss thunk (a name the environment does not list,
 * kgenome_emu_win_miss_thunk) carries no name and is counted, not declared; a wrapper that runs into the
 * protector's VM is not resolved (the dumper's "the one VM slot is ExitProcess" guess is not made). FORWARDS (the
 * dumper's export snapshot, its user32 special forwards, its api-set and original-import preferences) map an
 * address Windows resolved through a forwarder - an ntdll address in a user32 slot - back to the name the program
 * imported; this environment gives every (library, name) a stub of its own and has no forwarder and no api-set
 * module, so a slot's address IS the imported name (user32!DefWindowProcA is user32's stub: emu_thm7.c user32);
 * only kernelbase, which exports kernel32's list, needs the preference, and has it. Measured on the five Themida
 * samples: fis 39 kernel32 slots in one block, no redirected slot and no rewritten call site (its call sites are its
 * own); vdr
 * and kiskis (.NET) none - a managed image imports through its CLR header; update_v101 and telvm do not
 * reach the program.
 */
#define PE_IAT_MIN     2u
#define PE_IAT_BACK_ZEROS 64u    /* the dumper's DetermineIATAddress: consecutive zero slots crossed backward */
#define PE_IAT_FWD_GAP    0x100u  /* the dumper's DetermineIATSize: bytes past the last library slot read forward */
#define PE_TRACE_SLOT  500000u   /* the dumper's bound on one slot's trace ("a couple hundred suffice") */
#define PE_TRACE_FAKES 16u       /* calls a wrapper may make on its way before it is given up */
#define PE_SEED_INSN   200u      /* the dumper's bound on the walk from the entry */


/* `s` into the pool; its offset, or ~0u when the pool could not grow. */
static uint32_t iat_str(struct kgenome_emu_unp_iat *t, const char *s)
{
	uint64_t n = strlen(s) + 1u, at = t->pool_n;

	if (t->pool_n + n > t->pool_cap) {
		uint64_t m = t->pool_cap ? t->pool_cap * 2u : 1024u;
		char *g;

		while (m < t->pool_n + n)
			m *= 2u;
		g = realloc(t->pool, (size_t)m);
		if (!g)
			return ~0u;
		t->pool = g;
		t->pool_cap = m;
	}
	memcpy(t->pool + at, s, (size_t)n);
	t->pool_n += n;
	return (uint32_t)at;
}

static int iat_add(struct kgenome_emu_unp_iat *t, uint64_t slot, unsigned mod, const char *fn)
{
	uint32_t d, f;

	/* kernelbase exports kernel32's names, and a dumper prefers kernel32 over it (forward preferences) */
	if (mod == KGENOME_EMU_WIN_MOD_KBASE)
		mod = KGENOME_EMU_WIN_MOD_K32;
	if (t->n == t->cap) {
		uint32_t m = t->cap ? t->cap * 2u : 64u;
		struct kgenome_imp_decl *g = realloc(t->imp, (size_t)m * sizeof *g);

		if (!g)
			return 0;
		t->imp = g;
		t->cap = m;
	}
	if (!t->dll_set[mod]) {
		const char *mn = kgenome_emu_win_mod_name(mod);

		d = iat_str(t, mn ? mn : "?");
		if (d == ~0u)
			return 0;
		t->dll_off[mod] = d;
		t->dll_set[mod] = 1;
	}
	f = iat_str(t, fn);
	if (f == ~0u)
		return 0;
	memset(&t->imp[t->n], 0, sizeof t->imp[t->n]);
	t->imp[t->n].iat_rva = slot;
	t->imp[t->n].dll_off = t->dll_off[mod];
	t->imp[t->n].fn_off = f;
	t->n++;
	if (!t->lo || slot < t->lo)
		t->lo = slot;
	if (slot > t->hi)
		t->hi = slot;
	return 1;
}

/* Is section `i` the program's - see the note above. Asked once, before the trace adds watches of its own. */
static int iat_program_sec(const struct kgenome_emu *e, const struct kgenome_pe_info *info, uint32_t i,
			   uint64_t base)
{
	const struct kgenome_pe_sec *s = &info->sec[i];
	uint64_t lo, hi;
	uint32_t k;
	int any = 0;

	for (k = 0; kgenome_emu_watch_exec_at(e, k, &lo, &hi); k++) {
		any = 1;
		if (lo < base + s->mem_rva + s->mem_size && hi > base + s->mem_rva)
			return 1;
	}
	return !any && i != info->entry_sec;
}

/* The section an RVA is in, or -1. */
int kgenome_emu_unp_iat_sec_of(const struct kgenome_emu_unp_iat *t, uint64_t rva)
{
	uint32_t i;

	for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
		if (rva >= t->info->sec[i].mem_rva && rva - t->info->sec[i].mem_rva < t->info->sec[i].mem_size)
			return (int)i;
	return -1;
}

/* A value a protector puts in a redirected slot: inside the image but not in the program's sections, or in
 * memory outside the image and outside every library that the run mapped. */
static int iat_wrapper_va(struct kgenome_emu_unp_iat *t, uint64_t v)
{
	uint8_t c;
	unsigned m;

	if (v < KGENOME_EMU_PAGE)
		return 0;
	if (v >= t->base && v - t->base < t->total) {
		int s = kgenome_emu_unp_iat_sec_of(t, v - t->base);

		return s >= 0 && !t->prog[s];
	}
	for (m = 0; m < kgenome_emu_win_mod_count(); m++) {
		uint64_t mb = kgenome_emu_win_mod_base(m, t->w == 8u ? 64u : 32u);

		if (mb && v >= mb && v - mb < KGENOME_EMU_WIN_MOD_SPAN)
			return 0;
	}
	return kgenome_emu_read(t->e, v, &c, 1u);
}

/*
 * RUN ONE WRAPPER TO ITS LIBRARY - the dumper's trace, on the run's own machine. The registers are put back
 * after it; the stack it uses is below the one the run left. 1 with the library and the name.
 */
/*
 * A LIBRARY FUNCTION THAT DOES NOT RETURN ends the wrapper that calls it, so it is what the wrapper stands
 * for even when it is CALLED and not jumped to. Measured on fis_0D43BB34: the slot between the two kernel32
 * runs (0x49a410, alphabetically where ExitProcess belongs in a list that lacks it) held 0x9f7ac8, a routine in
 * .themida that does the protector's teardown - GetCurrentThreadId, VirtualFree, GetProcessHeap eleven times
 * - and then CALLS ExitProcess. Stepped over as a fake call, the trace ran on into bytes after it and spent
 * its slot. The list is the functions that end the process or the thread.
 */
static int iat_noreturn(const char *fn)
{
	static const char *const nr[] = {
		"ExitProcess", "ExitThread", "FatalExit", "RtlExitUserProcess", "RtlExitUserThread", "FreeLibraryAndExitThread"
	};
	unsigned i;

	for (i = 0; i < sizeof nr / sizeof nr[0]; i++)
		if (!strcmp(fn, nr[i]))
			return 1;
	return 0;
}

static int iat_trace(struct kgenome_emu_unp_iat *t, uint64_t v, unsigned *mod, const char **fn)
{
	struct kgenome_emu *e = t->e;
	uint64_t r[16], rip = kgenome_emu_rip(e), sp, start, now;
	unsigned k, fakes = 0;
	int ok = 0;

	now = kgenome_emu_insn_count(e);
	if (now >= t->limit) {
		/* the allowance is spent: the slot stays unnamed, and the machine says a bound cut its answer */
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_INSN, "import trace: the instruction allowance is spent");
		return 0;
	}
	if (!t->watched) {
		/* stop on entering any library: the edge into its stubs is the moment the wrapper has answered */
		for (k = 0; k < kgenome_emu_win_mod_count(); k++) {
			uint64_t mb = kgenome_emu_win_mod_base(k, t->w == 8u ? 64u : 32u);

			if (mb)
				(void)kgenome_emu_watch_exec(e, mb, mb + KGENOME_EMU_WIN_MOD_SPAN);
		}
		t->watched = 1;
	}
	for (k = 0; k < 16u; k++)
		r[k] = kgenome_emu_get_reg(e, k);
	sp = ((r[KGENOME_EMU_RSP] - 0x2000u) & ~(uint64_t)15u) - t->w;
	start = sp;
	{
		uint64_t magic = KGENOME_EMU_UNP_PE_RET_MAGIC;

		if (!kgenome_emu_write(e, sp, &magic, t->w)) {
			KOF_TRACE("[iat] trace of %#llx: no stack at %#llx\n", (unsigned long long)v, (unsigned long long)sp);
			return 0;
		}
	}
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, sp);
	kgenome_emu_set_rip(e, v);
	for (;;) {
		uint64_t cap = now + PE_TRACE_SLOT < t->limit ? now + PE_TRACE_SLOT : t->limit, at;
		unsigned m = 0;
		const char *f = NULL;

		kgenome_emu_limit_insn(e, cap);
		if (kgenome_emu_run(e) != KGENOME_EMU_STOP_HANDOFF) {
			if (kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_BUDGET)
				KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_INSN, "import trace: a slot's bound or the allowance ended it");
			break;
		}
		at = kgenome_emu_rip(e) & ~(uint64_t)(KGENOME_EMU_WIN_STUB - 1u);
		if (!kgenome_emu_win_name_at(e, at, &m, &f))
			break;
		sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
		if (sp >= start || iat_noreturn(f)) {
			*mod = m;
			*fn = f;
			ok = 1;
			break;
		}
		/* a call on the wrapper's way: answered 0 and stepped over, its i386 arguments popped */
		{
			uint64_t ret = 0;
			unsigned argc = t->w == 4u ? kgenome_emu_win_argc_of_name(f) : 0u;

			if (++fakes > PE_TRACE_FAKES || !kgenome_emu_read(e, sp, &ret, t->w))
				break;
			if (argc == KGENOME_EMU_WIN_ARGC_UNKNOWN)
				argc = 0;
			kgenome_emu_set_reg(e, KGENOME_EMU_RSP, sp + t->w + (uint64_t)t->w * argc);
			kgenome_emu_set_reg(e, KGENOME_EMU_RAX, 0);
			kgenome_emu_set_rip(e, ret);
		}
	}
	KOF_TRACE("[iat] trace of %#llx: %s after %llu instruction(s), stop %d at %#llx\n", (unsigned long long)v,
		  ok ? *fn : "no library", (unsigned long long)(kgenome_emu_insn_count(e) - now),
		  (int)kgenome_emu_last_stop(e), (unsigned long long)kgenome_emu_rip(e));
	for (k = 0; k < 16u; k++)
		kgenome_emu_set_reg(e, k, r[k]);
	kgenome_emu_set_rip(e, rip);
	kgenome_emu_limit_insn(e, t->limit);
	return ok;
}

static int iat_wrap_note(struct kgenome_emu_unp_iat *t, uint64_t va, uint64_t slot)
{
	if (t->n_wrap == t->cap_wrap) {
		uint32_t m = t->cap_wrap ? t->cap_wrap * 2u : 16u;
		void *g = realloc(t->wrap, (size_t)m * sizeof *t->wrap);

		if (!g)
			return 0;
		t->wrap = g;
		t->cap_wrap = m;
	}
	t->wrap[t->n_wrap].va = va;
	t->wrap[t->n_wrap].slot = slot;
	t->n_wrap++;
	return 1;
}

/*
 * One stretch's runs. A run is held as `first` .. t->n (its entries are added as they are read) and dropped
 * again when it ends with fewer than PE_IAT_MIN named slots. With `seed` set the stretch is the one run that
 * holds that slot: read backward to its start, then forward from there.
 */
static int iat_pend_add(struct kgenome_emu_unp_iat *t, uint64_t slot, uint64_t v)
{
	if (t->n_pend == t->cap_pend) {
		uint32_t m = t->cap_pend ? t->cap_pend * 2u : 16u;
		void *g = realloc(t->pend, (size_t)m * sizeof *t->pend);

		if (!g)
			return 0;
		t->pend = g;
		t->cap_pend = m;
	}
	t->pend[t->n_pend].slot = slot;
	t->pend[t->n_pend].va = v;
	t->n_pend++;
	return 1;
}

/*
 * One stretch's runs. A run is held as `first` .. t->n (its library slots are added as they are read) and
 * dropped again when it ends with fewer than PE_IAT_MIN of them. A slot that holds a protector address is a
 * MEMBER of the run without being traced (t->pend): only a run that stands on its library slots is a table,
 * and only its redirected slots are run to their library, when it ends. Traced as they were met, every
 * pointer into the loader's sections the scan crossed was run (measured on fis: 150 traces of data, and
 * each one left the machine's memory as its code wrote it). With `one` set, the first table found ends it.
 */
static void iat_scan_range(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t lo, uint64_t hi, int one)
{
	const unsigned w = t->w;
	uint64_t a = (lo + w - 1u) & ~(uint64_t)(w - 1u);
	uint32_t first = t->n, named = 0, unnamed = 0, zeros = 0;
	uint64_t keep_lo = t->lo, keep_hi = t->hi, last = a, start = a;

	if (hi > t->total)
		hi = t->total;
	t->n_pend = 0;
	for (;; a += w) {
		/* the seed's run (DetermineIATSize): no slot is read PE_IAT_FWD_GAP bytes or more past the last library
		 * slot - except while that is still the run's first slot, which the dumper's offset 0 never bounds */
		const int end = a + w > hi, cut = !end && one && named && last != start && a >= last + PE_IAT_FWD_GAP;
		uint64_t v = 0;
		unsigned mod = 0;
		const char *fn = NULL;

		if (!end && !cut) {
			v = w == 8u ? kof_ld_le64(b + a) : kof_ld_le32(b + a);
			if (v && kgenome_emu_win_name_at(t->e, v, &mod, &fn)) {
				if (!iat_add(t, a, mod, fn)) {
					t->failed = 1;
					return;
				}
				named++;
				zeros = 0;
				last = a;
				continue;
			}
			if (v && v < KGENOME_EMU_PAGE && !(v & 0xfu) && named) {
				unnamed++;      /* a miss thunk: a slot whose name the environment does not have */
				zeros = 0;
				last = a;
				continue;
			}
			if (v && iat_wrapper_va(t, v) && (named || t->n_pend < PE_IAT_MIN)) {
				if (!iat_pend_add(t, a, v)) {
					t->failed = 1;
					return;
				}
				zeros = 0;
				last = a;
				continue;
			}
			/* the seed's run: any other value while within PE_IAT_FWD_GAP of the last slot (above) */
			if (one ? named != 0 : !v && ++zeros < 2u && named)
				continue;
		}
		/* the run ends here */
		if (named < PE_IAT_MIN) {
			t->n = first;
			t->lo = keep_lo;
			t->hi = keep_hi;
		} else {
			uint32_t k;

			for (k = 0; k < t->n_pend; k++) {
				if (iat_trace(t, t->pend[k].va, &mod, &fn)) {
					t->traced++;
					if (!iat_wrap_note(t, t->pend[k].va, t->pend[k].slot) ||
					    !iat_add(t, t->pend[k].slot, mod, fn)) {
						t->failed = 1;
						return;
					}
				} else {
					t->untraced++;  /* a redirected slot the trace could not take to a library */
				}
			}
			t->unnamed += unnamed;
			keep_lo = t->lo;
			keep_hi = t->hi;
			if (one) {
				t->n_pend = 0;
				return;         /* the seed's run, and nothing past it */
			}
		}
		t->n_pend = 0;
		first = t->n;
		named = unnamed = zeros = 0;
		if (end)
			return;
		if (cut)
			a -= w;         /* the slot past the window was not read: it starts the next run */
		last = start = a + w;
	}
}

/* The slot an instruction at `rva` reads through, when it is `call [m]` / `jmp [m]` (FF /2, FF /4). */
static int iat_mem_slot(const struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t rva, uint64_t *slot)
{
	const uint8_t *p = b + rva;

	if (rva + 6u > t->total || p[0] != 0xFFu || (p[1] != 0x15u && p[1] != 0x25u))
		return 0;
	if (t->w == 8u)
		*slot = rva + 6u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(p + 2);
	else {
		uint64_t va = kof_ld_le32(p + 2);

		if (va < t->base)
			return 0;
		*slot = va - t->base;
	}
	return *slot + t->w <= t->total;
}

/*
 * WHERE THE IAT IS, FROM THE CODE (the dumper's reference search): decode from the entry, follow a direct
 * call into the program's code, at most PE_SEED_INSN instructions; the first `call [slot]` / `jmp [slot]`
 * whose slot holds a library address or a wrapper is the seed. 0 when the code names none.
 */
static int iat_seed(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t entry_rva, uint64_t *seed)
{
	uint64_t at = entry_rva, stack[8];
	unsigned n = 0, depth = 0;
	struct kgenome_x86_insn in;

	while (n++ < PE_SEED_INSN && at < t->total) {
		int s = kgenome_emu_unp_iat_sec_of(t, at);
		uint64_t slot, v;
		unsigned len;

		if (s < 0 || !t->prog[s])
			return 0;
		if (iat_mem_slot(t, b, at, &slot)) {
			v = t->w == 8u ? kof_ld_le64(b + slot) : kof_ld_le32(b + slot);
			if (v && (kgenome_emu_win_name_at(t->e, v, NULL, NULL) || iat_wrapper_va(t, v))) {
				*seed = slot;
				return 1;
			}
		}
		if (kgenome_x86_decode(&in, b + at, (size_t)(t->total - at), t->w == 8u ? 64 : 32) != KGENOME_OK ||
		    !in.len)
			return 0;
		len = in.len;
		if (b[at] == 0xE8u && len == 5u && depth < 8u) {
			uint64_t tgt = at + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + at + 1u);
			int ts = kgenome_emu_unp_iat_sec_of(t, tgt);

			if (ts >= 0 && t->prog[ts]) {
				stack[depth++] = at + 5u;
				at = tgt;
				continue;
			}
		}
		if (b[at] == 0xC3u || b[at] == 0xC2u) {
			if (!depth)
				return 0;
			at = stack[--depth];
			continue;
		}
		at += len;
	}
	return 0;
}

/*
 * WHERE THE IAT IS WHEN THE ENTRY IS VIRTUALISED (the dumper's DetermineIATAddress with FIsVMOEP): the entry is a
 * `jmp` into the protector and leads to no code of the program's, so the code section is read straight through
 * from `from`, calls and returns not followed (IgnoreMethodBoundary), and the first `call [slot]` / `jmp [slot]`
 * whose slot holds a library address or a wrapper is the seed. A byte that does not decode is stepped over.
 * Bounded by the section: each byte is decoded at most once.
 */
static int iat_seed_linear(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t from, uint64_t to, uint64_t *seed)
{
	struct kgenome_x86_insn in;
	uint64_t at = from;

	if (to > t->total)
		to = t->total;
	while (at < to) {
		uint64_t slot, v;

		if (iat_mem_slot(t, b, at, &slot)) {
			v = t->w == 8u ? kof_ld_le64(b + slot) : kof_ld_le32(b + slot);
			if (v && (kgenome_emu_win_name_at(t->e, v, NULL, NULL) || iat_wrapper_va(t, v))) {
				*seed = slot;
				return 1;
			}
		}
		if (kgenome_x86_decode(&in, b + at, (size_t)(to - at), t->w == 8u ? 64 : 32) != KGENOME_OK || !in.len)
			at++;
		else
			at += in.len;
	}
	return 0;
}

/*
 * WHERE THE IAT IS IN A GO PROGRAM (THM6, the dumper's FindGoBuildIdEnd and FindGoAPICall). A Go program's code
 * section starts with its build id (`FF 20 47 6F`, "\xff Go build ID: ...", ended by `20 FF`), and Go calls the
 * system through a slot it loads and stores for its own call path - `mov rax, [rip+slot] ; mov [rsp], rax` on
 * amd64, `mov eax, [slot] ; mov [esp], eax` on i386 - never by `call [slot]`, so the reference search from the
 * entry finds nothing. The code is read straight through from the end of the build id (each byte decoded at most
 * once; a byte that does not decode is stepped over), and the first such load whose slot holds a library address
 * is the seed. Asked before the entry is looked at, as the dumper asks it. 0 when the code is not Go's or names
 * no slot.
 */
static int iat_go_seed(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t *seed)
{
	const struct kgenome_pe_sec *c = &t->info->sec[0];
	uint64_t lo = c->mem_rva, hi, at;
	struct kgenome_x86_insn in;

	hi = lo + (t->info->size_of_code ? t->info->size_of_code : c->mem_size);
	if (hi > t->total)
		hi = t->total;
	if (lo + 4u > hi || kof_ld_le32(b + lo) != 0x6F4720FFu)
		return 0;
	for (at = lo; at + 2u <= hi && !(b[at] == 0x20u && b[at + 1u] == 0xFFu); at++)
		;
	at = at + 2u <= hi ? at + 2u : lo;      /* no end mark: from the start, as the dumper's 0 */
	KOF_TRACE("[iat] a Go program: its code is read from %#llx, after the build id\n",
		  (unsigned long long)(t->base + at));
	while (at < hi) {
		unsigned len;

		if (kgenome_x86_decode(&in, b + at, (size_t)(hi - at), t->w == 8u ? 64 : 32) != KGENOME_OK || !in.len) {
			at++;
			continue;
		}
		len = in.len;
		if (t->w == 8u && len == 7u && at + 11u <= hi && (b[at] & 0xF0u) == 0x40u && b[at + 1u] == 0x8Bu &&
		    (b[at + 2u] & 0xC7u) == 0x05u && kof_ld_le32(b + at + 7u) == 0x24048948u) {
			const uint64_t slot = at + 7u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + at + 3u);

			if (slot + 8u <= t->total && kgenome_emu_win_name_at(t->e, kof_ld_le64(b + slot), NULL, NULL)) {
				*seed = slot;
				return 1;
			}
		} else if (t->w == 4u && len == 6u && at + 9u <= hi && b[at] == 0x8Bu && (b[at + 1u] & 0xC7u) == 0x05u &&
			   b[at + 6u] == 0x89u && b[at + 7u] == 0x04u && b[at + 8u] == 0x24u) {
			const uint64_t va = kof_ld_le32(b + at + 2u);

			if (va >= t->base && va - t->base + 4u <= t->total &&
			    kgenome_emu_win_name_at(t->e, kof_ld_le32(b + (va - t->base)), NULL, NULL)) {
				*seed = va - t->base;
				return 1;
			}
		}
		at += len;
	}
	return 0;
}

/*
 * Where the linear read starts: the code section's start, or for a Delphi program (its type metadata sits at the
 * start of the code: "Bool" or "Byte" at +6, +10 on amd64) the third `jmp [m]` (FF 25) - the dumper's
 * FindDelphiCall, which skips the first two "for good measure".
 */
static uint64_t iat_vm_from(const struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t lo, uint64_t hi)
{
	const uint64_t name_at = lo + (t->w == 8u ? 10u : 6u);
	uint64_t k;
	unsigned n = 0;

	if (hi > t->total)
		hi = t->total;
	if (!(lo + 16u <= hi && (kof_ld_le32(b + name_at) == 0x6C6F6F42u || kof_ld_le32(b + lo + 6u) == 0x65747942u)))
		return lo;
	for (k = lo; k + 6u < hi; k++)
		if (b[k] == 0xFFu && b[k + 1u] == 0x25u && ++n == 3u)
			return k;
	return lo;
}

/*
 * AND THE CALL SITES BACK (the dumper's call-site fix-up): a direct call or jump to a traced wrapper, as the
 * six bytes a protector writes over `call [slot]` - the rel32 with a nop before or after it - becomes
 * `call [slot]` / `jmp [slot]` again. Only in the program's executable sections, only to a wrapper a slot
 * was traced from: a rel32 that merely lands in the protector's section by chance is left alone.
 */
void kgenome_emu_unp_iat_fix_sites(struct kgenome_emu_unp_iat *t, uint8_t *b)
{
	uint32_t i, k;

	if (!t->n_wrap)
		return;
	for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &t->info->sec[i];
		uint64_t a, hi = s->mem_rva + s->mem_size;

		if (!t->prog[i] || !kgenome_pe_sec_is_code(t->info, s))
			continue;
		if (hi > t->total)
			hi = t->total;
		for (a = s->mem_rva + 1u; a + 6u <= hi; a++) {
			uint64_t tgt, site, slot = 0;
			int jmp;

			if (b[a] != 0xE8u && b[a] != 0xE9u)
				continue;
			tgt = t->base + a + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + a + 1u);
			for (k = 0; k < t->n_wrap && t->wrap[k].va != tgt; k++)
				;
			if (k == t->n_wrap)
				continue;
			if (b[a - 1u] == 0x90u)
				site = a - 1u;
			else if (b[a + 5u] == 0x90u)
				site = a;
			else
				continue;
			jmp = b[a] == 0xE9u;
			slot = t->wrap[k].slot;
			b[site] = 0xFFu;
			b[site + 1u] = jmp ? 0x25u : 0x15u;
			kof_st_le32(b + site + 2u, t->w == 8u ? (uint32_t)(slot - (site + 6u))
							  : (uint32_t)(t->base + slot));
			t->fixed++;
			a = site + 5u;
		}
	}
}

/*
 * THE CALL SITES THE GUARD SAW (i386, the dumper's FixupAPICallSites): every place the protector wrote into the
 * program's code once its guard was installed (struct kgenome_emu_guard `site`), sorted and taken one per six
 * bytes, that holds `call rel32` / `jmp rel32` - at the site or one byte into it - to an address one of the IAT's
 * slots holds, is written back as `call [slot]` / `jmp [slot]`. A site that is already `call [m]` / `jmp [m]` is
 * left; any other bytes are not a call site and are left (the dumper logs them).
 */
static int u64_cmp(const void *x, const void *y)
{
	const uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y;

	return (a > b) - (a < b);
}

void kgenome_emu_unp_iat_fix_guard_sites(struct kgenome_emu_unp_iat *t, uint8_t *b)
{
	const struct kgenome_emu_guard *g = &t->e->gd;
	uint64_t *v, keep = 0;
	uint32_t i, k, n = 0;

	if (t->w != 4u || !g->n_site || !t->n)
		return;
	v = malloc((size_t)g->n_site * sizeof *v);
	if (!v)
		return;
	memcpy(v, g->site, (size_t)g->n_site * sizeof *v);
	qsort(v, g->n_site, sizeof *v, u64_cmp);
	for (i = 0; i < g->n_site; i++) {
		const uint64_t va = v[i];
		uint64_t rva, tgt, slot = 0;
		int jmp, at;

		if (n && va < keep + 6u)
			continue;
		keep = va;
		n++;
		if (va < t->base || va - t->base + 6u > t->total)
			continue;
		rva = va - t->base;
		if (b[rva] == 0xE8u || b[rva] == 0xE9u)
			at = 0;
		else if (b[rva + 1u] == 0xE8u || b[rva + 1u] == 0xE9u)
			at = 1;
		else
			continue;
		jmp = b[rva + (unsigned)at] == 0xE9u;
		tgt = (va + (unsigned)at + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + rva + (unsigned)at + 1u)) &
		      0xffffffffull;
		for (k = 0; k < t->n && !slot; k++) {
			const uint64_t s = t->imp[k].iat_rva;

			if (s + 4u <= t->total && kof_ld_le32(b + s) == tgt)
				slot = s;
		}
		for (k = 0; k < t->n_wrap && !slot; k++)
			if (t->wrap[k].va == tgt)
				slot = t->wrap[k].slot;
		if (!slot)
			continue;       /* the dumper's "Not in IAT" */
		b[rva] = 0xFFu;
		b[rva + 1u] = jmp ? 0x25u : 0x15u;
		kof_st_le32(b + rva + 2u, (uint32_t)(t->base + slot));
		t->fixed++;
	}
	KOF_TRACE("[iat] %u call site(s) deduced from %u guarded access(es)\n", (unsigned)n, (unsigned)g->n_site);
	free(v);
}

/*
 * THE FIRST GUARDED ACCESS, when the code names no slot (DetermineIATAddress's ScanData): the call it wrote there
 * (`call rel32` / `jmp rel32`, at the site or one byte into it) names a library address, and the first slot that
 * holds it - in the data after the code (BaseOfData to its section's end), else in the code - is the seed.
 */
static int iat_seed_guard(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t *seed)
{
	const struct kgenome_emu_guard *g = &t->e->gd;
	uint64_t va, rva, tgt, lo[2], hi[2], a;
	unsigned at, r;
	int s;

	if (t->w != 4u || !g->n_site)
		return 0;
	va = g->site[0];
	if (va < t->base || va - t->base + 6u > t->total)
		return 0;
	rva = va - t->base;
	if (b[rva] == 0xE8u || b[rva] == 0xE9u)
		at = 0;
	else if (b[rva + 1u] == 0xE8u || b[rva + 1u] == 0xE9u)
		at = 1;
	else
		return 0;       /* the dumper's "First guard addr is not call/jmp" */
	tgt = (va + at + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + rva + at + 1u)) & 0xffffffffull;
	lo[0] = g->hi - t->base;
	s = kgenome_emu_unp_iat_sec_of(t, lo[0]);
	hi[0] = s >= 0 ? t->info->sec[s].mem_rva + t->info->sec[s].mem_size : lo[0];
	lo[1] = g->lo - t->base;
	hi[1] = g->hi - t->base;
	for (r = 0; r < 2u; r++)
		for (a = (lo[r] + 3u) & ~(uint64_t)3u; a + 4u <= hi[r] && a + 4u <= t->total; a += 4u)
			if (kof_ld_le32(b + a) == tgt) {
				KOF_TRACE("[iat] the first guarded access %#llx calls %#llx, held at %#llx\n",
					  (unsigned long long)va, (unsigned long long)tgt, (unsigned long long)(t->base + a));
				*seed = a;
				return 1;
			}
	return 0;
}

static int iat_cmp_slot(const void *x, const void *y)
{
	const uint64_t a = ((const struct kgenome_imp_decl *)x)->iat_rva, b = ((const struct kgenome_imp_decl *)y)->iat_rva;

	return (a > b) - (a < b);
}

void kgenome_emu_unp_iat_find(struct kgenome_emu_unp_iat *t, const uint8_t *b, uint64_t entry_rva)
{
	uint64_t seed = 0;
	uint32_t i;

	for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
		t->prog[i] = (uint8_t)iat_program_sec(t->e, t->info, i, t->base);
	/* CheckVirtualizedOEP: the entry is `jmp` into a section that is not the program's */
	if (entry_rva && entry_rva + 5u <= t->total && b[entry_rva] == 0xE9u) {
		uint64_t tgt = (entry_rva + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + entry_rva + 1u)) &
			       (t->w == 8u ? ~0ull : 0xffffffffull);
		int s = kgenome_emu_unp_iat_sec_of(t, tgt);

		if (s >= 0 && !t->prog[s]) {
			t->vmoep = 1;
			t->vm_tgt = tgt;
			KOF_TRACE("[oep] virtualised: the entry jumps into the protector at %#llx\n",
				  (unsigned long long)(t->base + tgt));
		}
	}
	if (t->info->sec_count && iat_go_seed(t, b, &seed)) {
		KOF_TRACE("[iat] Go: the slot %#llx is loaded for a call\n", (unsigned long long)seed);
	} else if (t->vmoep && t->info->sec_count) {
		const struct kgenome_pe_sec *c = &t->info->sec[0];
		const uint64_t from = iat_vm_from(t, b, c->mem_rva, c->mem_rva + c->mem_size);

		if (!iat_seed_linear(t, b, from, c->mem_rva + c->mem_size, &seed))
			seed = 0;
		KOF_TRACE("[iat] virtualised entry: the code read straight through from %#llx, seed %#llx\n",
			  (unsigned long long)(t->base + from), (unsigned long long)seed);
	}
	if (!seed && !(entry_rva && !t->vmoep && iat_seed(t, b, entry_rva, &seed)) && !iat_seed_guard(t, b, &seed))
		seed = 0;
	if (seed) {
		/* the run that holds the seed: back to where it starts (DetermineIATAddress: the first library slot
		 * before up to PE_IAT_BACK_ZEROS consecutive zeros), then read forward */
		uint64_t lo = seed, at = seed, v;
		int s = kgenome_emu_unp_iat_sec_of(t, seed);
		unsigned zeros = 0;

		while (s >= 0 && at >= t->info->sec[s].mem_rva + t->w) {
			v = t->w == 8u ? kof_ld_le64(b + at - t->w) : kof_ld_le32(b + at - t->w);
			if (!v) {
				if (++zeros > PE_IAT_BACK_ZEROS)
					break;
			} else if (kgenome_emu_win_name_at(t->e, v, NULL, NULL) || iat_wrapper_va(t, v) ||
				   (v < KGENOME_EMU_PAGE && !(v & 0xfu))) {
				zeros = 0;
				lo = at - t->w;
			} else {
				break;
			}
			at -= t->w;
		}
		KOF_TRACE("[iat] from the code: slot %#llx, the run from %#llx\n", (unsigned long long)seed,
			  (unsigned long long)lo);
		if (s >= 0)
			iat_scan_range(t, b, lo, t->info->sec[s].mem_rva + t->info->sec[s].mem_size, 1);
	}
	if (!t->n && !t->failed) {
		KOF_TRACE("[iat] the code names no slot: the program's sections are scanned\n");
		for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS && !t->failed; i++) {
			const struct kgenome_pe_sec *s = &t->info->sec[i];

			if (!s->mem_size || s->mem_rva >= t->total || !t->prog[i])
				continue;
			iat_scan_range(t, b, s->mem_rva, s->mem_rva + s->mem_size, 0);
		}
	}
	if (t->failed) {
		t->n = 0;
		KOF_TRACE("[iat] refused: the import table could not grow (memory)\n");
	}
	/* in slot order: a run's traced slots were added after its library slots, and a descriptor is consecutive slots */
	if (t->n > 1u)
		qsort(t->imp, t->n, sizeof *t->imp, iat_cmp_slot);
	KOF_TRACE("[iat] %u slot(s) named (%u traced through a wrapper, %u redirected and not traced), %u bound to a "
		  "name this environment lacks\n", (unsigned)t->n, (unsigned)t->traced, (unsigned)t->untraced,
		  (unsigned)t->unnamed);
}
