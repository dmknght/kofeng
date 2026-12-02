#define _GNU_SOURCE   /* kof_memmem's POSIX branch calls the real memmem */
/*
 * emu_unpack_gate.c - the gate: whether an object hides its code (entropy, loader blobs), for an ELF and for a PE.
 * Part of the emulated unpack; see emu_unpack.h for what it is for and emu_unpack_private.h for what the
 * files share.
 */
/*
 * IMPROVE emu-detect-1 (owner, 2026-11-05; NOTE ONLY, nothing built): experiment with detection running
 * WHILE the emulator executes (behavioral/dynamic signal during this run), not only static re-scan of
 * the unpacked result afterward as the engine does today. Needs deep research into how commercial AV
 * engines actually do this (API-call sequence monitoring, behavioral matching on the emulated
 * syscall/API trace, sandboxed-execution heuristics) before any design. Existing surface to read first:
 * diag_emu* (the emulate-route diagnose evidence already produced during a run) and kof_emu_decl
 * (value/API shims declared before a run) - the closest existing precedent, not yet used this way.
 */
#include "emu_unpack_private.h"

/*
 * The threshold, in eighths of a bit, over PT_LOAD|PF_X.
 *
 * Eighths rather than a float: this runs inside the engine, and an integer
 * comparison cannot round differently on a different build.
 *
 * LIMIT: A SMALL ENCODED STAGER IS NEVER RUN (owner question 2026-11-15, measured). samples/msfvenom-encr/
 * shikata_ga_nai (ELF x64, 439 bytes, one RWX PT_LOAD) has 319 code bytes at 7.31 bits/byte: under DENSE_MIN
 * and under DENSE_EIGHTHS, and no loader blob, so the gate refuses, the generic module (bases/unp/emu_generic_00.c)
 * runs 0 instructions, and no static unpacker knows the encoder: the examiner says "unpacked nothing". The
 * density test cannot see it - the decoder stub is ordinary code and the payload is short. The evidence that IS
 * there is the stub's shape: an x87 GetPC (`fnstenv [rsp-0xc]` / `fstenv`, then `pop reg`), a counter load, and a
 * `xor [reg+imm], key` loop that walks the same region it executes from (self-modifying). Next: a gate reason
 * of its own for "a GetPC whose register is the base of a store into the executing region" (read once from the
 * walk's trace, no second decode), or a family module that recognises the stub and asks for a vouched run;
 * the same shape covers the other msfvenom XOR/ADD encoders. Not built.
 */
#define DENSE_EIGHTHS  60u            /* 7.5 bits per byte */
#define DENSE_MIN      512u            /* below this the estimate is noise */

/*
 * The loader test: a ciphertext block in a non-code segment, and an import
 * that can make memory executable. See KGENOME_EMU_UNP_WHY_LOADER.
 *
 * The window is 512 bytes because entropy measured over fewer is not stable:
 * 256 uniformly random bytes score only ~7.1 bits, below the threshold, purely
 * from the finite sample. At 512 the estimate settles - random and ciphertext
 * read ~7.5, ordinary code reads ~4.9 - so the two separate cleanly. The size
 * threshold is what earns the near-zero false positives: measured over 846
 * clean binaries, 16 KB of contiguous high-entropy in a non-code segment beside
 * the import fires on one - git-lfs, whose embedded assets are genuinely that
 * big - where 8 KB fires on three. The cost of the threshold is reach: an
 * encrypted payload smaller than 16 KB, a short stager most of all, slips under
 * it. That is the deliberate trade - a block this size is what a stray
 * high-entropy field cannot reach and a real staged payload clears easily - and
 * it means the signal is for the LARGE encrypted payload, not the small stager.
 */
#define LOADER_EIGHTHS 57u             /* 7.125 bits per byte, over a window */
#define LOADER_WINDOW  512u            /* the entropy is measured this wide */
#define LOADER_BLOB    16384u          /* and this many high bytes in a row */

/* ---- the gate ------------------------------------------------------------ */

/*
 * The longest run of high-entropy windows anywhere in a non-executable
 * PT_LOAD, in bytes. Windows are stepped by their own width, so the answer is
 * a multiple of LOADER_WINDOW; that is deliberate, because a payload straddling
 * a window boundary still fills whole windows on either side of it.
 */
static uint64_t loader_blob(const struct kgenome_elf_info *info,
			    const uint8_t *file, uint64_t n)
{
	uint64_t best = 0, i;

	for (i = 0; i < info->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *s = &info->seg[i];
		uint64_t off = s->file_off, len = s->file_size, at, run = 0;

		if (s->type != KGENOME_EMU_UNP_PT_LOAD_TYPE || kgenome_elf_seg_is_code(s) || !len)
			continue;
		if (off >= n)
			continue;
		if (len > n - off)
			len = n - off;
		for (at = 0; at + LOADER_WINDOW <= len; at += LOADER_WINDOW) {
			uint32_t hist[256];

			memset(hist, 0, sizeof hist);
			kentropy_count(hist, file + off + at, LOADER_WINDOW);
			if (kentropy_hist(hist, LOADER_WINDOW) >= LOADER_EIGHTHS) {
				run += LOADER_WINDOW;
				if (run > best)
					best = run;
			} else {
				run = 0;
			}
		}
	}
	return best;
}

/*
 * Does the file import a way to make memory executable? The name lives in the
 * dynamic string table, which is loaded and so is somewhere in the file's
 * bytes; a substring search finds it without a second parse and without
 * depending on section headers a hostile object may have stripped. A benign
 * mention in .rodata would match too, but only in concert with an 8 KB
 * ciphertext block, and that pair is what the measurement cleared.
 *
 * A NAME DECIDES HERE, AND IS LEFT: the two spellings are libc's own import names (fixed by
 * the loader for a dynamic file), so renaming a symbol of the program does not hide them -
 * but a static build carries neither string, and the same fact is in its code as a syscall
 * number (10 and 319 on x86-64). The structural form is the syscall-number sweep the diagnose
 * already runs; moving the gate onto it changes which objects reach the emulator, so it needs
 * its own measurement (docs/silent_loss_audit.txt, SECTION 5, "names").
 */
static int loader_imports_exec(const uint8_t *file, uint64_t n)
{
	static const char *const want[] = { "mprotect", "memfd_create" };
	unsigned w;

	for (w = 0; w < sizeof want / sizeof want[0]; w++) {
		uint64_t m = strlen(want[w]) + 1;   /* include the NUL: a symbol
						     * name, not a random hit */

		if (m > n)
			continue;
		/*
		 * kof_memmem AND NOT A COMPARE PER POSITION.
		 *
		 * This walked every offset of the object and ran a memcmp at
		 * each - a naive O(n*m) substring search over a whole file,
		 * twice. The host already has the right tool: memmem, which is
		 * Two-Way inside glibc and vectorised, and on Windows the KMP
		 * fallback in kofplatform.h. Same answer, same bound, one call.
		 */
		if (kof_memmem(file, (size_t)n, want[w], (size_t)m))
			return 1;
	}
	return 0;
}

/*
 * THE SHAPE SAYS WHETHER A RUN IS WORTH A BUDGET; THE START POINTS SAY WHETHER ONE CAN START (both gates). An object whose
 * shape fired and that has nothing a loader would start (kgenome_elf_info.starts / kgenome_pe_info.starts empty: a resource
 * DLL, an IL-only image, a library with no constructor and no entry) is "the route does not apply": NO, and *refused says
 * KGENOME_EMU_UNP_REFUSED_NO_ENTRY so the caller reports it (rule 4: a status, not a silent no). This replaced the
 * `e_entry == 0` / `entry_rva == 0` proxy (DMG-1), which took every library for one with nothing to run.
 */
static enum kgenome_emu_unp_why startable(enum kgenome_emu_unp_why why, const struct kgenome_starts *st, unsigned *refused)
{
	/*
	 * TODO(owner): a shared object (and a kernel module) is run from the first start of its list - DT_INIT, then the
	 * init array, then a declared entry (elf_kind.c) - when its shape fires. Default applied 2026-11-23: yes, from the
	 * constructors; the alternative is to refuse every kind that is not a program here.
	 */
	if (why != KGENOME_EMU_UNP_NO && !st->n) {
		if (refused)
			*refused = KGENOME_EMU_UNP_REFUSED_NO_ENTRY;
		return KGENOME_EMU_UNP_NO;
	}
	return why;
}

/* KNOWN DEFECT ADV-EMUGATE (2026-12-01, M) [sev M]: kgenome_emu_unp_gate() starts a run only for dense (high entropy) code or a loader blob; an in-place XOR crypter, self-modifying code and an mmap(RWX) loader are never run.
 * Trigger: a small ELF whose stub XORs its body in an RWX segment, patches its own jmp, or copies code into mmap(RWX). Effect: no child: the real code is never decoded.
 * Reproducer: tests/unit/adv_runtime.c rows ADV-D1..3. Fix: add the gate signals of the row: a store into the code extent, an RWX segment, an alloc with execute then a call into it. */
enum kgenome_emu_unp_why kgenome_emu_unp_gate(const struct kgenome_obj *obj,
				      const struct kgenome_elf_info *info,
				      const uint8_t *file, uint64_t n, unsigned *refused)
{
	static const uint64_t unloadable =
		KGENOME_ELF_ANOM_NO_LOAD_SEGMENT | KGENOME_ELF_ANOM_PHOFF_PAST_EOF |
		KGENOME_ELF_ANOM_PHENTSIZE_ODD   | KGENOME_ELF_ANOM_TRUNCATED_HEADER |
		KGENOME_ELF_ANOM_ENTRY_UNMAPPED  | KGENOME_ELF_ANOM_ENTRY_ZEROFILL |
		KGENOME_ELF_ANOM_ENTRY_NOT_EXEC;
	uint32_t hist[256];
	uint64_t total = 0;
	uint32_t i;

	if (refused)
		*refused = KGENOME_EMU_UNP_RAN;
	if (!obj || !info || !info->valid || !file)
		return KGENOME_EMU_UNP_NO;
	/*
	 * x86 AND x86-64, since the emulator learned a 32-bit mode - see
	 * kgenome_emu_cfg.bits. It was amd64 only because the interpreter was, and
	 * the note that used to stand here said the measurement supported that:
	 * every one of the 294 dense objects in the clean-corpus run was amd64.
	 * That is still true of the DENSE gate and says nothing about the
	 * others - the shape rule in bases/heur/shellcode_00.c fires on 32-bit
	 * payloads and asks for the emulator on them, and until now the ask
	 * arrived here and was refused.
	 *
	 * Everything else is still refused: the decoder decodes these two and an
	 * ARM object would be started and stopped on its first instruction,
	 * which costs a page table and teaches nothing.
	 */
	if (obj->arch != KGENOME_ARCH_X86_64 && obj->arch != KGENOME_ARCH_X86)
		return KGENOME_EMU_UNP_NO;

	/*
	 * Broken first, because it is the stronger statement. A file whose
	 * header cannot be loaded has already defeated every module that needs
	 * structure, and the density test would not even find its code.
	 */
	if (info->anomalies & unloadable)
		return KGENOME_EMU_UNP_WHY_BROKEN;
	memset(hist, 0, sizeof hist);
	for (i = 0; i < info->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *s = &info->seg[i];
		uint64_t off, len;

		if (!kgenome_elf_seg_is_code(s))
			continue;
		len = kgenome_elf_seg_extent(s, n, &off);
		if (!len)
			continue;
		kentropy_count(hist, file + off, len);
		total += len;
	}
	if (total >= DENSE_MIN &&
	    kentropy_hist(hist, total) >= DENSE_EIGHTHS)
		return startable(KGENOME_EMU_UNP_WHY_DENSE, &info->starts, refused);

	/*
	 * The code is ordinary, so nothing above fired - but a ciphertext block
	 * in a non-code segment beside an import that can execute memory is the
	 * C-loader carrying an encrypted payload. Last because it is the
	 * narrowest statement and the most work: two passes over the file that
	 * the two cheaper tests above did not need. Measured (DMG-1, 2026-11-23):
	 * libcrypto.so.3 has this shape (148 KiB of constant tables, an mprotect
	 * import) and its run starts at its DT_INIT now (the starts), not at an
	 * e_entry of 0.
	 */
	if (loader_blob(info, file, n) >= LOADER_BLOB &&
	    loader_imports_exec(file, n))
		return startable(KGENOME_EMU_UNP_WHY_LOADER, &info->starts, refused);

	return KGENOME_EMU_UNP_NO;
}

/* ---- building a process image -------------------------------------------- */

/*
 * The longest run of high-entropy windows ANYWHERE in the file - not per
 * section, which is the point of it.
 *
 * loader_blob asks the same question of one segment at a time because on ELF
 * the interesting statement is WHICH segment holds the ciphertext. Here the
 * statement has already been made by the entry point sitting in an appended
 * section, and where the packer then parked its compressed original - a
 * section, the overlay, past the last section header - is its own business.
 * Asking per section would have missed exactly the case this exists for.
 */
static uint64_t blob_anywhere(const uint8_t *file, uint64_t n)
{
	uint64_t best = 0, run = 0, at;

	for (at = 0; at + LOADER_WINDOW <= n; at += LOADER_WINDOW) {
		uint32_t hist[256];

		memset(hist, 0, sizeof hist);
		kentropy_count(hist, file + at, LOADER_WINDOW);
		if (kentropy_hist(hist, LOADER_WINDOW) >= LOADER_EIGHTHS) {
			run += LOADER_WINDOW;
			if (run > best)
				best = run;
		} else {
			run = 0;
		}
	}
	return best;
}

enum kgenome_emu_unp_why kgenome_emu_unp_gate_pe(const struct kgenome_obj *obj,
					 const struct kgenome_pe_info *info,
					 const uint8_t *file, uint64_t n, unsigned *refused)
{
	/*
	 * THE ANOMALIES THAT MEAN "THIS CANNOT BE LOADED AS WRITTEN" - the PE
	 * half of `unloadable`, and deliberately not the whole anomaly list.
	 * Most of the twenty-seven are notes about a file that loads perfectly
	 * well. These are the ones where the header has stopped describing the
	 * image, which is when an interpreter - needing only somewhere to
	 * start - is the only reader left.
	 */
	static const uint64_t unloadable =
		KGENOME_PE_ANOM_SECTAB_PAST_EOF | KGENOME_PE_ANOM_SEC_PAST_EOF |
		KGENOME_PE_ANOM_ENTRY_UNMAPPED  | KGENOME_PE_ANOM_ENTRY_ZEROFILL |
		KGENOME_PE_ANOM_ENTRY_NOT_EXEC  | KGENOME_PE_ANOM_NSEC_ZERO;
	uint32_t hist[256];
	uint64_t total = 0;
	uint32_t i;

	if (refused)
		*refused = KGENOME_EMU_UNP_RAN;
	if (!obj || !info || !info->valid || !file)
		return KGENOME_EMU_UNP_NO;
	/*
	 * the decoder decodes x86 and x86-64 and nothing else, so an ARM64 PE is
	 * refused HERE rather than started and left to fault on its first
	 * instruction - which would spend a budget to learn something the
	 * machine field said for free.
	 */
	if (obj->arch != KGENOME_ARCH_X86_64 && obj->arch != KGENOME_ARCH_X86)
		return KGENOME_EMU_UNP_NO;

	if (info->anomalies & unloadable)
		return KGENOME_EMU_UNP_WHY_BROKEN;

	/*
	 * ONE MERGED HISTOGRAM OVER THE CODE SECTIONS' DECLARED BYTES - and not
	 * the scanner's memoised obj->content->region_entropy(KGENOME_SCAN_PE_CODE),
	 * although both answer "how dense is the code". They are the same number
	 * only for an image whose sections do not overlap and which is not .NET:
	 * the region is the CLAIMED partition (an overlapped byte counts once, in
	 * the earlier section) with the CLR heaps cut out, where this counts every
	 * declared byte of every code section, heaps included. A managed
	 * assembly carrying an encrypted resource inside .text is dense here and
	 * not there, and which of the two the emulator should be asked about is a
	 * behaviour question this change was not asked to move. Said at the
	 * definition so the next reader does not "unify" it unmeasured.
	 *
	 * It also runs only when a rule or a vouch has asked for the emulator, so
	 * the pass it costs is not on the path of an ordinary scan - none of the
	 * 100 PEs of the 300-file subset reach it.
	 */
	memset(hist, 0, sizeof hist);
	for (i = 0; i < info->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
		const struct kgenome_pe_sec *s = &info->sec[i];
		uint64_t off, len;

		if (!kgenome_pe_sec_is_code(info, s))
			continue;
		len = kgenome_pe_sec_extent(s, n, &off);
		if (!len)
			continue;
		kentropy_count(hist, file + off, len);
		total += len;
	}
	/*
	 * THE SAME 7.5 BITS PER BYTE AS THE ELF SIDE, and measured to be in
	 * the same place. Over those 2678 clean PEs the executable sections
	 * fall almost entirely between 6.0 and 7.0 bits - 1669 of them - and
	 * only 4 files reach 7.0 at all. One clears 7.5. Compiled code simply
	 * is not this dense, and something that is has written its own code
	 * before running it.
	 */
	if (total >= DENSE_MIN &&
	    kentropy_hist(hist, total) >= DENSE_EIGHTHS)
		return startable(KGENOME_EMU_UNP_WHY_DENSE, &info->starts, refused);

	/*
	 * AND THE PACKER THAT LEFT ITS COMPRESSED DATA SOMEWHERE DENSE CANNOT
	 * LOOK - see KGENOME_EMU_UNP_WHY_APPENDED for the measurement.
	 *
	 * Two sections at least, so "the LAST section" is a statement about an
	 * arrangement rather than a tautology about a file that has only one.
	 * Where the DECLARED entry sits is a fact of the shape (entry_sec is
	 * sec_count when the header declares none, so no extra test is needed);
	 * whether anything starts is the start points' (startable).
	 */
	if (info->sec_count >= 2u &&
	    info->entry_sec == info->sec_count - 1u &&
	    blob_anywhere(file, n) >= LOADER_BLOB)
		return startable(KGENOME_EMU_UNP_WHY_APPENDED, &info->starts, refused);

	return KGENOME_EMU_UNP_NO;
}
