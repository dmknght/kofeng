#define _GNU_SOURCE   /* kofplatform_os.h, as emu_unpack_elf.c */
/*
 * emu_unpack_raw.c - a process for bytes that are not a PE or an ELF: shellcode, a decoded payload, a dump.
 * Part of the emulated unpack; see emu_unpack.h for what it is for and emu_unpack_private.h for what the files share.
 *
 * WHY IT EXISTS (owner, 2026-12-15): the emulator ran only an object with a PE or ELF header, so a payload an encoder
 * module decoded (a raw child) and shellcode a host declared were never run, and what they DO - the activities - was
 * never had. The bytes are laid at their guest addresses in executable, writable memory (as a loader that allocated
 * them would), with a stack and a process around them, and started at their entry.
 *
 * THE SYSTEM IS THE CALLER'S, the producer's (rq->os), and ONE: the interpreter tells a Windows process by its modules
 * (with kernel32 mapped a `syscall` is an NT service, kgenome_emu_win_direct_syscall), so a process that had both
 * refused a Linux payload's write and exit as NT services (measured: tests/unit/emu_routine_v2.c CR, the first build).
 * Both get a stack whose return address is the sentinel (a payload started as a thread routine and returning stops
 * there). WINDOWS adds the thread block, the PEB, its loader list and the resident modules (a payload's first step is
 * to find kernel32 through them); the PEB's image is a one-page header of a host program with no export table, so a
 * resolver that walks every module finds nothing to take in it, as in the real process a payload is injected into.
 * LINUX and UNKNOWN add nothing: the system calls are answered as an ELF's are, and nothing invents a Windows process
 * for bytes nothing placed in one.
 */

#include "emu_unpack_private.h"
#include "emu_private.h"      /* kgenome_emu_arch_seed */

/* The host program's header: what a walker of the loader list reads of the first entry (e_lfanew, the export directory). */
static int raw_host_image(struct kgenome_emu *e, uint64_t at, unsigned bits)
{
	uint8_t h[0x200];
	const unsigned opt = 0x58u, dirs = bits == 64 ? opt + 108u : opt + 92u;

	memset(h, 0, sizeof h);
	h[0] = 'M'; h[1] = 'Z';
	kgenome_emu_unp_thunk_put(h, 0x3cu, 0x40u, 4);
	memcpy(h + 0x40u, "PE\0\0", 4);
	kgenome_emu_unp_thunk_put(h, 0x44u, bits == 64 ? 0x8664u : 0x14cu, 2);       /* Machine */
	kgenome_emu_unp_thunk_put(h, 0x54u, bits == 64 ? 0xf0u : 0xe0u, 2);          /* SizeOfOptionalHeader */
	kgenome_emu_unp_thunk_put(h, 0x56u, 0x22u, 2);                               /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */
	kgenome_emu_unp_thunk_put(h, opt, bits == 64 ? 0x20bu : 0x10bu, 2);
	kgenome_emu_unp_thunk_put(h, opt + 56u, KGENOME_EMU_PAGE, 4);                /* SizeOfImage */
	kgenome_emu_unp_thunk_put(h, opt + 60u, sizeof h, 4);                       /* SizeOfHeaders */
	kgenome_emu_unp_thunk_put(h, dirs, 16u, 4);                                  /* NumberOfRvaAndSizes; every directory 0 */
	return kgenome_emu_map(e, at, h, sizeof h, KGENOME_EMU_PAGE, KGENOME_EMU_R);
}

/* The bytes at their guest addresses: each run of the object's table, or the whole object at `base`. 0: nothing mapped. */
static int raw_map(struct kgenome_emu *e, const struct kgenome_emu_unp_raw_req *rq, uint64_t base)
{
	const unsigned rwx = KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X;
	uint32_t i, mapped = 0;

	if (!rq->n_seg)
		return kgenome_emu_map(e, base, rq->file, rq->n, rq->n, rwx);
	for (i = 0; i < rq->n_seg; i++) {
		const struct kgenome_vseg *s = &rq->seg[i];

		if (!s->len || s->off >= rq->n || s->len > rq->n - s->off)
			continue;       /* a run outside the bytes is the producer's error: not mapped, the rest still is */
		mapped += kgenome_emu_map(e, s->va, rq->file + s->off, s->len, s->len, rwx) != 0;
	}
	return mapped != 0;
}

/* The guest address of file offset `off`: through the table, or from `base`. 0 when no run holds it. */
static uint64_t raw_va(const struct kgenome_emu_unp_raw_req *rq, uint64_t base, uint64_t off)
{
	uint32_t i;

	if (!rq->n_seg)
		return off < rq->n ? base + off : 0;
	for (i = 0; i < rq->n_seg; i++)
		if (off >= rq->seg[i].off && off - rq->seg[i].off < rq->seg[i].len)
			return rq->seg[i].va + (off - rq->seg[i].off);
	return 0;
}

uint64_t kgenome_emu_unp_raw_base(const struct kgenome_emu_unp_raw_req *rq)
{
	uint64_t lo = ~0ull;
	uint32_t i;

	for (i = 0; rq && i < rq->n_seg; i++)
		if (rq->seg[i].va < lo)
			lo = rq->seg[i].va;
	return lo != ~0ull ? lo : KGENOME_EMU_UNP_RAW_BASE;
}

struct kgenome_emu *kgenome_emu_unp_build_raw(const struct kgenome_emu_unp_raw_req *rq)
{
	struct kgenome_emu_unp_report *rep = rq ? rq->rep : NULL;
	const struct kgenome_budget *bud = rq ? rq->bud : NULL;
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;
	uint64_t base, entry, top, lo;
	unsigned mi;

	if (rep)
		memset(rep, 0, sizeof *rep);
	if (!rq || !rq->file || !rq->n || (rq->bits != 32u && rq->bits != 64u))
		return NULL;
	memset(&cfg, 0, sizeof cfg);
	cfg.max_insn = bud ? bud->max_insn : 0;
	cfg.max_pages = bud ? (bud->max_bytes + KGENOME_EMU_PAGE - 1u) / KGENOME_EMU_PAGE : 0;
	cfg.account = bud ? bud->account : NULL;
	cfg.account_user = bud ? bud->account_user : NULL;
	cfg.insn_spent = bud ? bud->insn_spent : NULL;
	cfg.bits = rq->bits;
	cfg.null_read_zero = 1;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return NULL;
	base = kgenome_emu_unp_raw_base(rq);
	entry = raw_va(rq, base, rq->entry_off == KGENOME_NA ? 0u : rq->entry_off);
	if (!entry) {
		if (rep)
			rep->refused = KGENOME_EMU_UNP_REFUSED_PAST_BYTES;
		kgenome_emu_free(e);
		return NULL;
	}
	if (!raw_map(e, rq, base)) {
		kgenome_emu_free(e);
		return NULL;
	}
	/* the thread's stack (with the sentinel return address); on Windows the thread block over the host program and the modules */
	top = rq->bits == 32u ? KGENOME_EMU_UNP_STACK_TOP_32 : KGENOME_EMU_UNP_STACK_TOP;
	lo = top - (uint64_t)KGENOME_EMU_UNP_STACK_PAGES * KGENOME_EMU_PAGE;
	if (!kgenome_emu_unp_build_stack_pe(e, rq->bits)) {
		kgenome_emu_free(e);
		return NULL;
	}
	if (rq->os == KGENOME_EMU_UNP_OS_WINDOWS) {
		const uint64_t host = rq->bits == 64u ? KGENOME_EMU_UNP_PE_BASE_64 : KGENOME_EMU_UNP_PE_BASE_32;

		if (!raw_host_image(e, host, rq->bits) || !kgenome_emu_unp_build_teb_pe(e, rq->bits, host, lo, top)) {
			kgenome_emu_free(e);
			return NULL;
		}
		kgenome_emu_win_setup(e, host);
		for (mi = 0; mi < kgenome_emu_win_mod_count(); mi++)
			if (!kgenome_emu_unp_build_module_pe(e, rq->bits, mi) && mi == KGENOME_EMU_WIN_MOD_K32) {
				kgenome_emu_free(e);
				return NULL;
			}
	}
	kgenome_emu_set_stack_range(e, lo, top);
	kgenome_emu_set_rip(e, entry);
	kgenome_emu_arch_seed(e, entry);        /* a buffer register at the code, as an exploit leaves one (emu_unpack_elf.c) */
	if (rep) {
		rep->entry = entry;
		rep->base = base;
		rep->stack_lo = lo;
		rep->stack_hi = top;
	}
	return e;
}
