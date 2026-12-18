#define _GNU_SOURCE   /* kof_memmem's POSIX branch calls the real memmem */
/*
 * emu_unpack_pe_dump.c - a PE image out of what a run wrote: the run in slices while it produces, and the rebuilt file.
 * Part of the emulated unpack; see emu_unpack.h for what it is for and emu_unpack_private.h for what the
 * files share.
 */
#include "emu_unpack_private.h"
#include "emu_private.h"                 /* KGENOME_EMU_REFUSED */
#include <genotype/image/pe_rebuild.h>   /* kgenome_pe_write_imports */

/*
 * ---- RUNNING ON WHILE THE RUN IS STILL PRODUCING --------------------------
 *
 * The budget is a guess and it is wrong in both directions - see
 * kgenome_emu_set_max_insn for the measurement that prompted this: a PECompact2
 * sample reached the ceiling having decompressed 6.5 of the 8.6 megabytes its
 * own header declares, stopped two thirds of the way through something that
 * was working.
 *
 * THREE BOUNDS, AND THE FIRST ONE ALONE MAKES A LOOP IMPOSSIBLE.
 *
 *   1. AT MOST `extensions` EXTENSIONS (KGENOME_EMU_EXTEND_MAX for a run somebody asked for). A count, not a condition. Whatever
 *      the guest does, this returns after at most that many more slices - so
 *      no behaviour, crafted or otherwise, can keep it here.
 *   2. PROGRESS MUST HAVE ADVANCED. Not "recently" but STRICTLY since the last
 *      grant: kgenome_emu_last_write is the instruction at which a page was first
 *      written, and a slice that did not raise it wrote nothing new. A guest
 *      writing one fresh page per slice still only gets EMU_EXTEND_MAX of them.
 *   3. A TOTAL CEILING, so the sum is bounded in absolute terms and not only
 *      as a multiple of an object's size.
 *
 * MEMORY IS NOT EXTENDED. max_pages and the snapshot budget are set once, so a
 * long run holds no more than a short one; what grows is time, and time is
 * what bounds 1 and 3 are for.
 */
#define EMU_EXTEND_TOTAL (2048ull << 20)   /* the sum of every slice */

enum kgenome_emu_stop kgenome_emu_unp_emu_run_while_producing(struct kgenome_emu *e,
						 uint64_t slice, int hand_back,
						 unsigned extensions)
{
	enum kgenome_emu_stop st;
	unsigned k = 0;

	for (;;) {
		/*
		 * READ BEFORE THE SLICE, NOT AFTER. The first version of this
		 * took the mark after the run and compared it with itself, so
		 * the test was always "unchanged" and no extension was ever
		 * granted - the code was there and did nothing. What the test
		 * has to ask is whether THIS slice wrote a page it had never
		 * written before.
		 */
		uint64_t before = kgenome_emu_last_write(e);
		uint64_t next;

		st = kgenome_emu_run(e);
		if (st != KGENOME_EMU_STOP_BUDGET || !slice)
			break;
		/* A module asked to be shown each slice - see `hand_back`. */
		if (hand_back)
			break;
		{
			if (k >= extensions)
				break;          /* the count, which bounds this */
			if (kgenome_emu_last_write(e) <= before)
				break;          /* the slice produced nothing */
		}
		next = kgenome_emu_insn_count(e) + slice;
		if (next > EMU_EXTEND_TOTAL)
			break;                  /* the absolute ceiling */
		/* Keep what this slice earned before risking the next one -
		 * see kgenome_emu_snap_written. */
		kgenome_emu_snap_written(e);
		kgenome_emu_set_max_insn(e, next);
		k++;
	}
	return st;
}

/* ---- putting a run's sections back into a file ---------------------------
 * See kgenome_emu_unp_pe_image in the header for what this selects and why.
 */
/*
 * THE DIRECTORIES THE PROGRAM'S OWN HEADER HAS WHEN THE RUN ENDS, carried into the rebuilt one.
 *
 * A loader rewrites the header in memory as it hands over: measured on a Themida .NET sample (vdr),
 * the CLR directory the file hides (14: 0x2000/0x48) is back and the loader's import directory is
 * cleared. A header written with sixteen empty directories threw that away, and the decrypted
 * assembly came out as a PE nothing reads as .NET; a dumper keeps the header the process has.
 * Taken only from a header that is still this image's (MZ, PE, the same machine and optional-header
 * magic), and only a directory that lies inside the rebuilt image: the security directory is a file
 * offset and is left out. Nothing here is trusted further than any parsed header is.
 */
static void pe_dirs_from_memory(struct kgenome_emu *e, const struct kgenome_pe_info *info,
				uint64_t base, uint64_t total, uint8_t *dirs)
{
	uint8_t h[0x400];
	uint32_t lf, nd, d, at;
	unsigned opt_magic = info->pe32_plus ? 0x020bu : 0x010bu;

	if (!kgenome_emu_read(e, base, h, (unsigned)sizeof h) || h[0] != 'M' || h[1] != 'Z')
		return;
	lf = kof_ld_le32(h + 0x3c);
	at = info->pe32_plus ? 112u : 96u;
	if (lf > sizeof h - 24u - at - 16u * 8u || h[lf] != 'P' || h[lf + 1u] != 'E' || h[lf + 2u] || h[lf + 3u] ||
	    kof_ld_le16(h + lf + 4u) != info->machine || kof_ld_le16(h + lf + 24u) != opt_magic)
		return;
	nd = kof_ld_le32(h + lf + 24u + at - 4u);
	if (nd > 16u)
		nd = 16u;
	for (d = 0; d < nd; d++) {
		uint32_t rva = kof_ld_le32(h + lf + 24u + at + 8u * d);
		uint32_t sz = kof_ld_le32(h + lf + 24u + at + 8u * d + 4u);

		if (d == 4u || !rva || !sz || rva >= total || sz > total - rva)
			continue;
		kof_st_le32(dirs + 8u * d, rva);
		kof_st_le32(dirs + 8u * d + 4u, sz);
	}
}


/*
 * ---- THE ENTRY POINT OF THE REBUILT IMAGE (THM OEP) ------------------------
 *
 * WHERE THE PROGRAM BEGINS, in the order the run can know it:
 *
 *   1. THE HAND-OVER ITSELF. A run a module ended at the program's ranges (kgenome_emu_watch_exec: the
 *      first fetch inside them after being outside) stops ON the program's first instruction, and rip is
 *      the original entry point - the same moment a dumper takes it, when a guard over the code section
 *      first faults on an execute. It was read off the last section the run entered for the first time
 *      instead (the hop), which is the same address only when the program's section had not been entered
 *      before: measured, fis 0x466560 both ways; vdr and kiskis took 0x600e04 / 0x925721, an address in
 *      the loader (.themida) - the last section first entered - for programs that never run natively.
 *   2. THE RUNTIME TAKING OVER (a managed program: the run stopped at a library export, _CorExeMain). The
 *      program has no native entry the run reached. Its loader restores the header, and the entry the
 *      header holds in memory is the program's when it lies outside the section the run started in; else
 *      0, "not known" (a .NET PE32+ image has no native entry at all: its CLR header names the method).
 *   3. Otherwise, the last section the run entered for the first time, as before.
 */
static uint64_t pe_oep(struct kgenome_emu *e, const struct kgenome_pe_info *info, uint64_t base, uint64_t total)
{
	const uint64_t rip = kgenome_emu_rip(e);
	uint64_t oep = 0, last = 0;
	uint32_t hops = 0;

	if (kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF) {
		uint8_t h[0x200];
		uint32_t lf;

		/* the run's last instruction was at rip: still the hand-over target when the stop was the fetch */
		if (rip >= base && rip - base < total) {
			KOF_TRACE("[oep] the hand-over: %#llx\n", (unsigned long long)rip);
			return rip;
		}
		/* stopped inside a library's stub (the trap is part way into its 16 bytes): the runtime has it */
		if (kgenome_emu_win_name_at(e, rip & ~(uint64_t)(KGENOME_EMU_WIN_STUB - 1u), NULL, NULL)) {
			uint32_t ep = 0;

			if (kgenome_emu_read(e, base, h, (unsigned)sizeof h) && h[0] == 'M' && h[1] == 'Z' &&
			    (lf = kof_ld_le32(h + 0x3c)) <= sizeof h - 24u - 20u && h[lf] == 'P' && h[lf + 1u] == 'E' &&
			    kof_ld_le16(h + lf + 24u) == (info->pe32_plus ? 0x020bu : 0x010bu) &&
			    info->entry_sec < info->sec_count) {
				const struct kgenome_pe_sec *es = &info->sec[info->entry_sec];

				ep = kof_ld_le32(h + lf + 24u + 16u);
				if (ep >= total || (ep >= es->mem_rva && ep - es->mem_rva < es->mem_size))
					ep = 0;         /* the loader's own entry, or nothing: not the program's */
			}
			KOF_TRACE("[oep] the runtime took over at %#llx; the header in memory gives %#x\n",
				  (unsigned long long)rip, (unsigned)ep);
			return ep ? base + ep : 0;
		}
	}
	kgenome_emu_first_hop(e, NULL, &oep);
	kgenome_emu_last_hop(e, &last, &hops);
	if (last >= base && last - base < total)
		oep = last;
	KOF_TRACE("[oep] hops=%u first=%#llx last=%#llx\n",
			hops, (unsigned long long)oep,
			(unsigned long long)last);
	return oep;
}

/*
 * ---- AN ENTRY THE PROTECTOR VIRTUALISED OR STOLE (THM OEP, after the IAT) ----------
 *
 * The hand-over is where the program's code was first fetched, and a protector can make that not the start:
 *
 *   VIRTUALISED, REACHED FROM THE PROTECTOR. The fetch is a function the protector's VM CALLED - the return
 *   address on top of the stack is in the protector's sections - while the start itself runs in the VM. For
 *   an MSVC program the first call of the start is __security_init_cookie, followed by `jmp
 *   __scrt_common_main_seh`: the start is the `call <hit> ; jmp` in the program's code (the dumper's
 *   TryFindCorrectOEP). Found: that site is the entry. Not found: the hit stays, said.
 *   VIRTUALISED BY A JUMP. The entry is `jmp` into the protector's sections (CheckVirtualizedOEP): said in
 *   the trace; nothing restores what the VM runs.
 *   STOLEN, MSVC 9+ DLL (i386). The protector moved `mov edi,edi; push ebp; mov ebp,esp; cmp [ebp+0xc],1;
 *   jne` into its VM and left a jump to it eleven bytes before the hand-over, which is the `call` that
 *   follows: the eleven bytes are written back and the entry is moved to them (RestoreStolenOEPForMSVC9DLL).
 *   STOLEN, MSVC 6 (i386). The hand-over is `mov dl, ah` - the middle of the CRT start - with the 46 bytes of
 *   the prologue gone: they are written back from what the run left (the SEH frame's two pointers on the
 *   stack, esp = ebp - 0x74, the GetVersion slot of the IAT) and the entry is moved to them
 *   (RestoreStolenOEPForMSVC6). Any check that fails leaves the entry as it was, said.
 */
/* The program's sections read again out of the machine, after it ran on (pe_oep_msvc64). */
static void pe_reread(struct kgenome_emu_unp_iat *t, uint8_t *b)
{
	uint32_t i;
	uint64_t at;

	for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *c = &t->info->sec[i];
		uint64_t n = c->mem_size;

		if (!t->prog[i] || !n || c->mem_rva >= t->total)
			continue;
		if (n > t->total - c->mem_rva)
			n = t->total - c->mem_rva;
		for (at = 0; at < n; at += KGENOME_EMU_PAGE) {
			uint64_t k = n - at < KGENOME_EMU_PAGE ? n - at : KGENOME_EMU_PAGE;

			(void)kgenome_emu_read(t->e, t->base + c->mem_rva + at, b + c->mem_rva + at, (unsigned)k);
		}
	}
}

/*
 * VIRTUALISED AND STOLEN, amd64 (the dumper's TryFindCorrectOEP fallback and WriteMSVCOEP). The protector's VM
 * CALLED the hit (an MSVC program's __security_init_cookie) and no `call <hit> ; jmp` is left in the code: the
 * start itself was taken into the VM. When the last two data accesses the protector made into the code were two
 * adjacent bytes (the VM reading the `jmp` it replaced), the first of them is where the start was. The run is
 * carried on from the return address, the hit stepped over, to the program's next first instruction - the
 * CRT's main - and the start is written back there as `sub rsp, 0x28 ; call <hit> ; add rsp, 0x28 ; jmp <main>`.
 * The run on is bounded by what is left of the allowance (the import trace's): cut, it is said
 * (KGENOME_EMU_HIT_INSN) and the hit stays. The program's sections are read again after it.
 */
static uint64_t pe_oep_msvc64(struct kgenome_emu_unp_iat *t, uint8_t *b, uint64_t oep)
{
	struct kgenome_emu *e = t->e;
	const uint64_t at = e->gd.prev, now = kgenome_emu_insn_count(e);
	uint64_t crt, sp;
	uint8_t st[18];
	int s;

	if (e->gd.n < 2u || e->gd.last != at + 1u || at < t->base || at - t->base + sizeof st > t->total ||
	    (s = kgenome_emu_unp_iat_sec_of(t, at - t->base)) < 0 || !t->prog[s]) {
		KOF_TRACE("[oep] reached from the protector at %#llx; no `call ; jmp` and no read of the replaced jump: "
			  "kept\n", (unsigned long long)oep);
		return oep;
	}
	if (now >= t->limit) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_INSN, "virtualised start: the instruction allowance is spent");
		return oep;
	}
	sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, sp + 8u);
	kgenome_emu_set_rip(e, t->ret0);
	kgenome_emu_limit_insn(e, t->limit);
	/* the import trace watches the libraries too: a stop on entering one is a call on the VM's way, run on */
	for (;;) {
		if (kgenome_emu_run(e) != KGENOME_EMU_STOP_HANDOFF) {
			if (kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_BUDGET)
				KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_INSN,
						    "virtualised start: the run to the CRT's main was cut");
			KOF_TRACE("[oep] virtualised start at %#llx: the run did not reach the program again (stop %d): "
				  "kept\n", (unsigned long long)at, (int)kgenome_emu_last_stop(e));
			return oep;
		}
		crt = kgenome_emu_rip(e);
		if (!kgenome_emu_win_name_at(e, crt & ~(uint64_t)(KGENOME_EMU_WIN_STUB - 1u), NULL, NULL))
			break;
	}
	if (crt < t->base || crt - t->base >= t->total) {
		KOF_TRACE("[oep] virtualised start: the run came back outside the image: kept\n");
		return oep;
	}
	pe_reread(t, b);
	st[0] = 0x48; st[1] = 0x83; st[2] = 0xEC; st[3] = 0x28;
	st[4] = 0xE8; kof_st_le32(st + 5, (uint32_t)(oep - (at + 4u) - 5u));
	st[9] = 0x48; st[10] = 0x83; st[11] = 0xC4; st[12] = 0x28;
	st[13] = 0xE9; kof_st_le32(st + 14, (uint32_t)(crt - (at + 13u) - 5u));
	memcpy(b + (at - t->base), st, sizeof st);
	KOF_TRACE("[oep] virtualised MSVC start written back at %#llx (cookie %#llx, main %#llx, %llu instruction(s))\n",
		  (unsigned long long)at, (unsigned long long)oep, (unsigned long long)crt,
		  (unsigned long long)(kgenome_emu_insn_count(e) - now));
	return at;
}

static uint64_t pe_oep_repair(struct kgenome_emu_unp_iat *t, uint8_t *b, uint64_t oep)
{
	uint64_t rva, k;
	int s;

	if (!oep || oep < t->base || oep - t->base >= t->total || t->stop != KGENOME_EMU_STOP_HANDOFF)
		return oep;
	rva = oep - t->base;
	/* i386 (THM6): not on an ancient build (the dumper's AncientVer skips the check), and not when the return
	 * address is the protector's exception handler rather than its VM (IsTMExceptionHandler). The amd64 dumper
	 * asks neither (its handler test is commented out). */
	if (t->ret0 >= t->base && t->ret0 - t->base < t->total &&
	    (s = kgenome_emu_unp_iat_sec_of(t, t->ret0 - t->base)) >= 0 && !t->prog[s] &&
	    (t->w == 8u || !(kgenome_emu_libcmp_ancient(t->e) || kgenome_emu_unp_pe_tm_handler(t->e, t->ret0)))) {
		uint32_t i;
		const unsigned lk = t->info->linker_major;

		/* the dumper's precondition: an MSVC start is assumed only for the linkers it knows (9-12, 14) */
		if (!((lk >= 9u && lk <= 12u) || lk == 14u)) {
			KOF_TRACE("[oep] reached from the protector at %#llx; linker %u is not one the MSVC start is known "
				  "for: kept\n", (unsigned long long)oep, lk);
			return oep;
		}
		for (i = 0; i < t->info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *c = &t->info->sec[i];
			uint64_t hi = c->mem_rva + c->mem_size;

			if (!t->prog[i] || !kgenome_pe_sec_is_code(t->info, c))
				continue;
			if (hi > t->total)
				hi = t->total;
			for (k = c->mem_rva; k + 10u <= hi; k++)
				if (b[k] == 0xE8u && b[k + 5u] == 0xE9u &&
				    k + 5u + (uint64_t)(int64_t)(int32_t)kof_ld_le32(b + k + 1u) == rva) {
					KOF_TRACE("[oep] reached from the protector: the start is the call at %#llx\n",
						  (unsigned long long)(t->base + k));
					return t->base + k;
				}
		}
		if (t->w == 8u)
			return pe_oep_msvc64(t, b, oep);
		KOF_TRACE("[oep] reached from the protector at %#llx and no `call ; jmp` names it: kept\n",
			  (unsigned long long)oep);
		return oep;
	}
	if (t->w == 4u && (t->info->characteristics & 0x2000u) && b[rva] == 0xE8u && rva >= 11u &&
	    b[rva - 11u] == 0xE9u) {
		static const uint8_t r9[11] = { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0x7D, 0x0C, 0x01, 0x75, 0x05 };

		memcpy(b + rva - 11u, r9, sizeof r9);
		KOF_TRACE("[oep] stolen MSVC 9 DLL start written back at %#llx\n", (unsigned long long)(oep - 11u));
		return oep - 11u;
	}
	if (t->w == 4u && rva + 2u <= t->total && b[rva] == 0x8Au && b[rva + 1u] == 0xD4u && rva >= 49u) {
		static const uint8_t r6[46] = {
			0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0, 0, 0, 0, 0x68, 0, 0, 0, 0,
			0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x50, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
			0x83, 0xEC, 0x58, 0x53, 0x56, 0x57, 0x89, 0x65, 0xE8, 0xFF, 0x15, 0, 0, 0, 0, 0x33, 0xD2
		};
		uint8_t r[46];
		uint32_t i, gv = 0, sd[2];
		const uint64_t at = rva - sizeof r6;

		if (b[at - 3u] != 0xC2u && b[at - 1u] != 0xC3u) {
			KOF_TRACE("[oep] stolen MSVC 6 start: the gap before it does not match, kept\n");
			return oep;
		}
		for (i = 0; i < t->n; i++)
			if (!strcmp(t->pool + t->imp[i].fn_off, "GetVersion"))
				gv = (uint32_t)(t->base + t->imp[i].iat_rva);
		if (!gv || t->sp != t->bp - 0x74u || !kgenome_emu_read(t->e, t->bp - 12u, sd, sizeof sd)) {
			KOF_TRACE("[oep] stolen MSVC 6 start: no GetVersion slot or not its stack frame, kept\n");
			return oep;
		}
		memcpy(r, r6, sizeof r);
		kof_st_le32(r + 6u, sd[1]);
		kof_st_le32(r + 11u, sd[0]);
		kof_st_le32(r + sizeof r - 6u, gv);
		memcpy(b + at, r, sizeof r);
		KOF_TRACE("[oep] stolen MSVC 6 start written back at %#llx\n", (unsigned long long)(t->base + at));
		return t->base + at;
	}
	return oep;
}

/*
 * ---- A VIRTUALISED i386 START, MADE TO RUN AGAIN (the dumper's AntiDumpFix RedirectOEP) ----------------------
 *
 * The VM the entry jumps into checks the image's own header: it reads AddressOfEntryPoint and expects the
 * protector's entry there (measured on update_v101: the loader reads 0x4000a8, base + 0x80 + 0x28, at 223 M
 * instructions). A dump's header holds the program's entry instead, and the VM fails. The dumper writes a stub
 * that puts the protector's entry back into the header - VirtualProtect(base, 0x400, RW), the store,
 * VirtualProtect back - and then jumps into the VM. Only for i386, only for an entry that is `jmp` into the
 * protector, only when the run did not find the v1/v2 layout (the dumper does this for v3 alone), and only when
 * VirtualProtect is one of the named slots.
 *
 * WHERE THE STUB GOES IS THIS FILE'S DECISION: the dumper writes it OVER the entry (58 bytes from the `jmp`,
 * "we assume there is enough space at the entrypoint"), which is the only room a running process has. The
 * rebuilt file has a section of its own (.kofimp), so the stub goes there, after the import tables, the entry
 * names it, and no byte of the program is overwritten - the `jmp` at the old entry stays as the evidence of the
 * virtualisation (rule: a repair does not delete evidence). The header address it stores to is the rebuilt
 * header's (e_lfanew 0x80), the value the protector's entry as the run's own header holds it.
 */
#define PE_REDIRECT_LEN 58u

static int pe_oep_redirect_want(const struct kgenome_emu_unp_iat *t, uint64_t oep, uint64_t *vp, uint32_t *tep)
{
	uint32_t i, lf = 0, ep = 0;

	if (t->w != 4u || !t->vmoep || !oep || kgenome_emu_libcmp_found(t->e))
		return 0;
	for (i = 0; i < t->n && !*vp; i++)
		if (!strcmp(t->pool + t->imp[i].fn_off, "VirtualProtect"))
			*vp = t->base + t->imp[i].iat_rva;
	if (!*vp) {
		KOF_TRACE("[oep] virtualised i386 start: VirtualProtect is not in the IAT, not redirected\n");
		return 0;
	}
	if (!kgenome_emu_read(t->e, t->base + 0x3cu, &lf, 4u) || (lf = kof_ld_le32((const uint8_t *)&lf)) > 0x1000u ||
	    !kgenome_emu_read(t->e, t->base + lf + 0x28u, &ep, 4u)) {
		KOF_TRACE("[oep] virtualised i386 start: the run's header is not readable, not redirected\n");
		return 0;
	}
	*tep = kof_ld_le32((const uint8_t *)&ep);
	return 1;
}

static void pe_oep_redirect(uint8_t *o, uint64_t base, uint64_t at, uint64_t vm, uint64_t vp, uint32_t tep)
{
	static const uint8_t rw[11] = { 0x6A, 0x00, 0x54, 0x6A, 0x04, 0x68, 0x00, 0x04, 0x00, 0x00, 0x68 };
	static const uint8_t old[11] = { 0x54, 0xFF, 0x74, 0x24, 0x04, 0x68, 0x00, 0x04, 0x00, 0x00, 0x68 };
	unsigned k = 0;

	memcpy(o + k, rw, sizeof rw); k += (unsigned)sizeof rw;            /* push 0 ; push esp ; push 4 ; push 0x400 ; push */
	kof_st_le32(o + k, (uint32_t)base); k += 4u;                       /*   base */
	o[k++] = 0xFF; o[k++] = 0x15; kof_st_le32(o + k, (uint32_t)vp); k += 4u;    /* call [VirtualProtect] */
	o[k++] = 0xC7; o[k++] = 0x05;                                      /* mov dword [base + 0xa8], tep */
	kof_st_le32(o + k, (uint32_t)(base + 0x80u + 0x28u)); k += 4u;
	kof_st_le32(o + k, tep); k += 4u;
	memcpy(o + k, old, sizeof old); k += (unsigned)sizeof old;         /* push esp ; push [esp+4] ; push 0x400 ; push */
	kof_st_le32(o + k, (uint32_t)base); k += 4u;
	o[k++] = 0xFF; o[k++] = 0x15; kof_st_le32(o + k, (uint32_t)vp); k += 4u;
	o[k++] = 0x58;                                                     /* pop eax */
	o[k++] = 0xE9; kof_st_le32(o + k, (uint32_t)(vm - (at + k + 4u))); k += 4u;    /* jmp vm */
	KOF_TRACE("[oep] virtualised i386 start redirected through %#llx: header entry %#x, then the VM at %#llx (%u bytes)\n",
		  (unsigned long long)at, (unsigned)tep, (unsigned long long)vm, k);
}

int kgenome_emu_unp_pe_image(struct kgenome_emu *e, const struct kgenome_pe_info *info,
			  uint64_t base, uint64_t cap,
			  uint8_t **out, uint64_t *out_len)
{
	uint64_t hdr = 0, total = 0, va, len;
	const uint8_t *bytes;
	uint8_t *b, *o, *sec;
	uint32_t i, it, placed = 0;
	unsigned pe_off = 0x80u, opt, nrva, sec_at;
	uint64_t oep = 0, oep_rva = 0;
	struct { uint64_t rva, len; } ach[KGENOME_EMU_UNP_PE_RUN_CHUNKS];
	unsigned n_ach = 0;
	uint64_t imp_rva = 0, imp_len = 0, iat_lo = 0, iat_hi = 0, vp = 0, stub_at = 0;
	uint32_t tep = 0;
	int redir = 0, imp_code = 0;

	if (!e || !info || !info->valid || !info->sec_count || !out || !out_len)
		return 0;

	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &info->sec[i];
		uint64_t end = (s->mem_rva + s->mem_size + KGENOME_EMU_PAGE - 1u) &
			       ~(uint64_t)(KGENOME_EMU_PAGE - 1u);

		if (!hdr || s->mem_rva < hdr)
			hdr = s->mem_rva;
		if (end > total)
			total = end;
	}
	if (hdr < KGENOME_EMU_PAGE)
		hdr = KGENOME_EMU_PAGE;
	hdr &= ~(uint64_t)(KGENOME_EMU_PAGE - 1u);

	/*
	 * MEMORY THE RUN ALLOCATED IS PART OF THE IMAGE, as a section of its
	 * own. Unipacker's imagedump.py does exactly this - chunk_to_image_
	 * section_hdr names them .ach0, .ach1 ... and gives each the chunk's
	 * address as both VirtualAddress and PointerToRawData - and its
	 * dump_image takes SizeOfImage from the highest chunk rather than from
	 * the section table. See THIRD-PARTY.md.
	 *
	 * BOUNDED BY cap, WHICH UNIPACKER DOES NOT DO. A stub that allocates at
	 * 0x20000000 from a base of 0x400000 describes an image half a gigabyte
	 * long, nearly all of it a hole - measured, that is what a PECompact2
	 * sample does. Such a chunk is left out here and still comes back on
	 * its own, as one of the regions the snapshot loop hands over: the
	 * bytes are never lost, they just do not get a section header.
	 */
	for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &bytes, &len); ) {
		uint64_t rva, end;
		int is_sec = 0;

		if (va < base || !len)
			continue;
		rva = va - base;
		for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
			if (rva == info->sec[i].mem_rva) {
				is_sec = 1;
				break;
			}
		if (is_sec || rva < total)
			continue;
		end = (rva + len + KGENOME_EMU_PAGE - 1u) &
		      ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
		if (end > cap)
			continue;
		if (n_ach >= KGENOME_EMU_UNP_PE_RUN_CHUNKS)
			break;
		ach[n_ach].rva = rva;
		ach[n_ach].len = len;
		n_ach++;
		if (end > total)
			total = end;
	}

	opt = info->pe32_plus ? 0xf0u : 0xe0u;
	nrva = info->pe32_plus ? 108u : 92u;
	sec_at = pe_off + 24u + opt;
	if (!total || total > cap ||
	    sec_at + 40u * (info->sec_count + n_ach) > hdr)
		return 0;

	/* KNOWN DEFECT EMUUNI-D5 (2026-11-25, R) [sev M]: one byte of a dump is copied two or three times.
	 * Trigger: any emulated dump. Effect: the image is allocated whole and filled here, then copied again when the
	 * engine takes it into the child; a written region is copied by the gather and again at the take, so memory peaks
	 * at several times the child. Reproducer: any PE stub run (R). Fix: size the child once from one region table and
	 * copy each byte once, from emulator memory or borrowed from the parent's buffer. */
	b = calloc(1, (size_t)total);
	if (!b)
		return 0;

	/*
	 * THE SECTIONS, READ STRAIGHT OUT OF GUEST MEMORY.
	 *
	 * Not from the snapshot set, which is memory the run made executable.
	 * A stub that decrypts INTO pages that were already executable - which
	 * is what a packed image's own sections are - never calls mprotect and
	 * so takes no snapshot, and measured on an MPRESS sample the whole
	 * snapshot set was twelve kilobytes of scratch while the decrypted
	 * program sat in the image where it had always been.
	 *
	 * Unipacker's imagedump.py does exactly this: `pe_write(uc, base_addr,
	 * total_size, path)` reads the image range out of the emulator. See
	 * THIRD-PARTY.md. The snapshot pass below still runs, for a section the
	 * guest relocated somewhere else.
	 */
	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *sc = &info->sec[i];
		uint64_t n = sc->mem_size, at;

		if (!n || sc->mem_rva >= total)
			continue;
		if (n > total - sc->mem_rva)
			n = total - sc->mem_rva;
		for (at = 0; at < n; at += KGENOME_EMU_PAGE) {
			uint64_t k = n - at < KGENOME_EMU_PAGE ? n - at : KGENOME_EMU_PAGE;

			/* A page at a time, because an image may be mapped
			 * with holes and one unreadable page must not lose
			 * the rest of the section. */
			if (kgenome_emu_read(e, base + sc->mem_rva + at,
					 b + sc->mem_rva + at, (unsigned)k))
				placed++;
		}
	}

	/* The regions that ARE sections, each at its own address. */
	/* KNOWN DEFECT EMU-PESNAP-OLD (2026-12-18, M) [sev M]: a snapshot is copied over the live section bytes read above, whatever its age.
	 * Trigger: a section written, snapshotted (mprotect X, an extension), then written again. Effect: the image holds the older bytes and
	 * the later ones are in no product (the gather skips memory inside the image). Reproducer: tests/lib/genome/api_unpack.c (KM_CHECK
	 * EMU-PESNAP-OLD). Fix: (owner decides which copy is the image) the live bytes, and a differing snapshot kept as an extra region. */
	for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &bytes, &len); ) {
		if (va < base)
			continue;
		for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			const struct kgenome_pe_sec *s = &info->sec[i];
			uint64_t rva = va - base, n = len;

			if (rva != s->mem_rva)
				continue;
			if (rva >= total)
				break;
			if (n > total - rva)
				n = total - rva;
			memcpy(b + rva, bytes, (size_t)n);
			placed++;
			break;
		}
	}
	for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &bytes, &len); ) {
		for (i = 0; i < n_ach; i++) {
			uint64_t n = len;

			if (va < base || va - base != ach[i].rva)
				continue;
			if (n > total - ach[i].rva)
				n = total - ach[i].rva;
			memcpy(b + ach[i].rva, bytes, (size_t)n);
			placed++;
			break;
		}
	}
	if (!placed) {
		free(b);
		return 0;
	}

	/* THE IMPORTS, written into a section of their own after the image - see pe_iat above. */
	{
		struct kgenome_emu_unp_iat t;
		uint64_t need, span;

		/* the entry first: the trace below runs the machine, and the hand-over is read off it */
		oep = pe_oep(e, info, base, total);
		memset(&t, 0, sizeof t);
		t.e = e;
		t.info = info;
		t.base = base;
		t.total = total;
		t.limit = kgenome_emu_max_insn(e);
		t.w = info->pe32_plus ? 8u : 4u;
		t.stop = kgenome_emu_last_stop(e);
		t.sp = kgenome_emu_get_reg(e, KGENOME_EMU_RSP);
		t.bp = kgenome_emu_get_reg(e, KGENOME_EMU_RBP);
		if (!kgenome_emu_read(e, t.sp, &t.ret0, t.w))
			t.ret0 = 0;
		kgenome_emu_unp_iat_find(&t, b, oep >= base && oep - base < total ? oep - base : 0u);
		kgenome_emu_unp_iat_fix_sites(&t, b);
		kgenome_emu_unp_iat_fix_guard_sites(&t, b);
		oep = pe_oep_repair(&t, b, oep);
		KOF_TRACE("[iat] %u call site(s) to a wrapper written back as calls through their slot\n", (unsigned)t.fixed);
		need = t.n ? kgenome_pe_imports_size(t.imp, t.n, t.pool, t.pool_n, info->pe32_plus) : 0u;
		redir = pe_oep_redirect_want(&t, oep, &vp, &tep);
		stub_at = (need + 15u) & ~(uint64_t)15u;
		span = (stub_at + (redir ? PE_REDIRECT_LEN : 0u) + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
		if (need && total + span <= cap && sec_at + 40u * (info->sec_count + n_ach + 1u) <= hdr) {
			uint8_t *g = realloc(b, (size_t)(total + span));

			if (g) {
				b = g;
				memset(b + total, 0, (size_t)span);
				if (kgenome_pe_write_imports(b, total + span, total, t.imp, t.n, t.pool, t.pool_n,
							 info->pe32_plus) == need) {
					imp_rva = total;
					imp_len = need;
					iat_lo = t.lo;
					iat_hi = t.hi + (info->pe32_plus ? 8u : 4u);
					if (redir) {
						pe_oep_redirect(b + total + stub_at, base, base + total + stub_at,
								base + t.vm_tgt, vp, tep);
						oep = base + total + stub_at;
						imp_len = stub_at + PE_REDIRECT_LEN;
						imp_code = 1;
					}
					total += span;
				}
			}
		} else if (need) {
			KOF_TRACE("[iat] refused: %llu byte(s) of import table past the cap or the header's room\n",
				  (unsigned long long)need);
		}
		free(t.imp);
		free(t.pool);
		free(t.wrap);
		free(t.pend);
	}

	b[0] = 'M'; b[1] = 'Z';
	kof_st_le32(b + 0x3c, pe_off);
	b[pe_off] = 'P'; b[pe_off + 1] = 'E';
	kof_st_le16(b + pe_off + 4u, info->machine);
	kof_st_le16(b + pe_off + 6u, (uint16_t)((unsigned)info->sec_count + n_ach + (imp_len ? 1u : 0u)));
	kof_st_le16(b + pe_off + 20u, (uint16_t)opt);
	kof_st_le16(b + pe_off + 22u, info->pe32_plus ? 0x0022u : 0x0102u);

	o = b + pe_off + 24u;
	kof_st_le16(o, info->pe32_plus ? 0x020bu : 0x010bu);
	/*
	 * THE ENTRY POINT IS WHERE THE RUN FIRST LEFT THE STUB, not the entry
	 * point in the file - that one is the stub's. Both Unipacker
	 * (imagedump.py: AddressOfEntryPoint = EIP at dump time) and Unlicense
	 * (dump_pe's oep argument) write the dumped address, and section
	 * hopping is where Unipacker takes it. See THIRD-PARTY.md.
	 *
	 * If the run never hopped, nothing here knows the original entry, and 0
	 * says exactly that rather than pointing at the stub.
	 */
	if (oep >= base && oep - base < total)
		oep_rva = oep - base;
	kof_st_le32(o + 16u, (uint32_t)oep_rva);
	kof_st_le32(o + 20u, (uint32_t)hdr);
	if (info->pe32_plus) {
		kof_st_le32(o + 24u, (uint32_t)info->image_base);
		kof_st_le32(o + 28u, (uint32_t)(info->image_base >> 32));
	} else {
		kof_st_le32(o + 28u, (uint32_t)info->image_base);
	}
	kof_st_le32(o + 32u, KGENOME_EMU_PAGE);
	kof_st_le32(o + 36u, KGENOME_EMU_PAGE);
	kof_st_le16(o + 40u, 6u);
	kof_st_le16(o + 48u, 6u);
	kof_st_le32(o + 56u, (uint32_t)total);
	kof_st_le32(o + 60u, (uint32_t)hdr);
	kof_st_le16(o + 68u, info->subsystem);
	kof_st_le32(o + nrva, 16u);
	pe_dirs_from_memory(e, info, base, total, o + nrva + 4u);
	if (imp_len) {
		kof_st_le32(o + nrva + 4u + 8u * 1u, (uint32_t)imp_rva);
		kof_st_le32(o + nrva + 4u + 8u * 1u + 4u, (uint32_t)imp_len);
		kof_st_le32(o + nrva + 4u + 8u * 12u, (uint32_t)iat_lo);
		kof_st_le32(o + nrva + 4u + 8u * 12u + 4u, (uint32_t)(iat_hi - iat_lo));
	}

	sec = b + sec_at;
	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &info->sec[i];
		uint64_t span = (s->mem_size + KGENOME_EMU_PAGE - 1u) &
				~(uint64_t)(KGENOME_EMU_PAGE - 1u);
		uint8_t *d = sec + 40u * i;
		unsigned k;

		for (k = 0; k < 8u; k++)
			d[k] = (uint8_t)s->name[k];
		kof_st_le32(d + 8u,  (uint32_t)s->mem_size);
		kof_st_le32(d + 12u, (uint32_t)s->mem_rva);
		kof_st_le32(d + 16u, (uint32_t)span);
		kof_st_le32(d + 20u, (uint32_t)s->mem_rva);
		kof_st_le32(d + 36u, s->characteristics | 0x40000000u);
	}
	for (i = 0; i < n_ach; i++) {
		uint64_t span = (ach[i].len + KGENOME_EMU_PAGE - 1u) &
				~(uint64_t)(KGENOME_EMU_PAGE - 1u);
		uint8_t *d = sec + 40u * (info->sec_count + i);

		memcpy(d, ".ach", 4);
		d[4] = (uint8_t)('0' + (i % 10u));
		kof_st_le32(d + 8u,  (uint32_t)ach[i].len);
		kof_st_le32(d + 12u, (uint32_t)ach[i].rva);
		kof_st_le32(d + 16u, (uint32_t)span);
		kof_st_le32(d + 20u, (uint32_t)ach[i].rva);
		kof_st_le32(d + 36u, 0xe0000020u);
	}
	if (imp_len) {
		uint8_t *d = sec + 40u * (info->sec_count + n_ach);
		uint64_t span = (imp_len + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);

		memcpy(d, ".kofimp", 7);
		kof_st_le32(d + 8u,  (uint32_t)imp_len);
		kof_st_le32(d + 12u, (uint32_t)imp_rva);
		kof_st_le32(d + 16u, (uint32_t)span);
		kof_st_le32(d + 20u, (uint32_t)imp_rva);
		/* code too when it holds the redirected start (pe_oep_redirect) */
		kof_st_le32(d + 36u, imp_code ? 0x60000060u : 0x40000040u);
	}

	*out = b;
	*out_len = total;
	return 1;
}
