#define _GNU_SOURCE   /* emu_unpack_private.h includes kofplatform.h, whose kof_memmem's POSIX branch calls the real memmem (this file calls it no more) */
/*
 * emu_unpack_gate.c - the gate: whether an object hides its code, for an ELF and for a PE - dense code (the metadata), else the evidence of the code its
 * entry reaches (the walk's entry phase, diag_walk_ep.c). ONE decision, kgenome_emu_unp_gate (2026-12-17).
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
 * and under DENSE_EIGHTHS, so the metadata does not open it; since 2026-12-17 the code its entry reaches decides,
 * and it still answers NO (measured: 12 instructions read, no class fired - the GetPC store is not seen, see the
 * owner's TODO at kgenome_emu_unp_gate; 32 of 52 msfvenom encoder outputs open, 20 do not). Before, the gate refused, the generic module
 * (bases/unp/emu_generic_00.c) ran 0 instructions, and the examiner said "unpacked nothing". The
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

/* ---- the gate ------------------------------------------------------------ */

/*
 * (a) THE METADATA: the code is too dense to be code. ONE MERGED HISTOGRAM over the executable segments (ELF) or the code sections' declared bytes (PE).
 *
 * THE PE HALF IS NOT THE SCANNER'S MEMOISED obj->content->region_entropy(KGENOME_SCAN_PE_CODE), although both answer "how dense is the code". They are the
 * same number only for an image whose sections do not overlap and which is not .NET: the region is the CLAIMED partition (an overlapped byte counts once,
 * in the earlier section) with the CLR heaps cut out, where this counts every declared byte of every code section, heaps included. Which of the two the
 * emulator should be asked about is a behaviour question this change was not asked to move. Said at the definition so the next reader does not "unify" it
 * unmeasured.
 *
 * THE SAME 7.5 BITS PER BYTE ON BOTH, measured in the same place: over 2 252 clean ELF files the threshold selected none; over 2678 clean PEs the
 * executable sections fall almost entirely between 6.0 and 7.0 bits - 1669 of them - only 4 files reach 7.0 and one clears 7.5.
 */
static int code_dense(const struct kgenome_obj *obj, const uint8_t *file, uint64_t n)
{
	uint32_t hist[256];
	uint64_t total = 0;
	uint32_t i;

	memset(hist, 0, sizeof hist);
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *info = kgenome_obj_elf(obj);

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
	} else {
		const struct kgenome_pe_info *info = kgenome_obj_pe(obj);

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
	}
	return total >= DENSE_MIN && kentropy_hist(hist, total) >= DENSE_EIGHTHS;
}

/* The object's start points, for either format (startable). */
static const struct kgenome_starts *starts_of(const struct kgenome_obj *obj)
{
	return obj->format == KGENOME_FMT_ELF ? &kgenome_obj_elf(obj)->starts : &kgenome_obj_pe(obj)->starts;
}

/* KNOWN DEFECT ADV-EMUGATE (2026-12-17, M) [sev M]: PARTIAL - the gate now opens the three shapes (all six images of rows ADV-D1..3: E4, E4, E8; base: NO), the rows still fail after it.
 * Trigger: tests/unit/adv_runtime.c against build/test/databases-sigs, which holds no interpreter module, so no run is asked; against build/release/databases D1's child walk
 * misses the body's callee and D2/D3 run and leave no child. Effect: no child holds the real code. Reproducer: unit_adv_runtime [build/release/databases].
 * Fix: a run asked by the test database (or the rows on the shipping one), then the harvest of a patched or mapped region (sink not yet located: Inference, emu gather) */
enum kgenome_emu_unp_why kgenome_emu_unp_gate(const struct kgenome_emu_unp_gate_req *rq, struct kgenome_emu_unp_gate_res *res)
{
	struct kgenome_emu_unp_gate_res own;
	const struct kgenome_obj *obj;
	unsigned k;

	if (!res)
		res = &own;
	memset(res, 0, sizeof *res);
	res->refused = KGENOME_EMU_UNP_RAN;
	res->ep.status = KGENOME_BAD_INPUT;
	res->ep.ev.unknown = KGENOME_DIAG_EV_ALL;
	for (k = 0; k < KGENOME_DIAG_EV_N; k++)
		res->ep.ev.at[k] = KGENOME_BROKEN;
	if (!rq || !(obj = rq->obj) || !rq->file || !rq->n || !obj->file_header ||
	    (obj->format != KGENOME_FMT_ELF && obj->format != KGENOME_FMT_PE))
		return res->why = KGENOME_EMU_UNP_NO;
	if (obj->format == KGENOME_FMT_ELF ? !kgenome_obj_elf(obj)->valid : !kgenome_obj_pe(obj)->valid)
		return res->why = KGENOME_EMU_UNP_NO;
	/*
	 * x86 AND x86-64, the interpreter's. Everything else is refused: an ARM object would be started and stopped on its first instruction, which costs a
	 * page table and teaches nothing - and the entry phase's evidence reader is x86 only too.
	 */
	if (obj->arch != KGENOME_ARCH_X86_64 && obj->arch != KGENOME_ARCH_X86)
		return res->why = KGENOME_EMU_UNP_NO;

	/* (a) the metadata, supplementary: dense code is packed, and opened without reading it */
	if (code_dense(obj, rq->file, rq->n)) {
		res->dense = 1;
		return res->why = startable(KGENOME_EMU_UNP_WHY_DENSE, starts_of(obj), &res->refused);
	}

	/* (b) the code the entry reaches */
	/*
	 * TODO(owner): THE MSFVENOM / METASPLOIT CRYPTER CASE needs further research - a small encoded stager (shikata_ga_nai and the other XOR/ADD encoders)
	 * whose GetPC register (`fnstenv [rsp-0xc]; pop reg`, `call $+5; pop reg`) is the base of a store into the region it executes from. The constant map
	 * does not model fnstenv, so E3/E4 do not see that store; E7 (the loop that transforms memory) is what fires today, when the loop is reached
	 * (measured 2026-12-17 on /mnt/games/kofscratch/msfenc: 32 of 52 encoder outputs open, shikata_ga_nai does not).
	 * TODO(owner): THE MISSES AND THE FALSE POSITIVES OF THIS DECISION are to be studied to tune it (which classes, which regions, the bound): measured
	 * 2026-12-17 in /mnt/games/normtest/fix_epwalk/REPORT_step1.md (Bazaar 190 PE, 763 clean ELF, varlab, and a clean-PE baseline it did not have).
	 * TODO(owner): PE dispatch: PE evidence rows to be designed per case; measured FP wine 265/632 (classes E8 107, E3 94, E7+E8 41, E3+E7 21, E7 2).
	 */
	if (rq->wk) {
		(void)kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){
				.wk = rq->wk, .obj = obj, .base = rq->file, .size = rq->n, .imports = rq->imports, .max_insn = rq->max_insn,
				.hybrid = rq->hybrid,
			}, &res->ep);
		/* E5 (a link into a region that is neither executable nor the code's own) is recorded, never decisive: it does not open the run alone */
		if (res->ep.ev.fired & KGENOME_DIAG_EV_ALL & ~KGENOME_DIAG_EV_E5) {
			res->why = startable(KGENOME_EMU_UNP_WHY_WALK, starts_of(obj), &res->refused);
			/* A PACKER: the walk of the packed object is not made (the unpack run's child is what is read), so the phase's open descent is given back now; its
			 * instructions stay on the holder (owner 2026-12-18: "nếu là packer thì không free disasm"). A walk asked for later builds its graph once then. */
			if (res->why == KGENOME_EMU_UNP_WHY_WALK)
				kgenome_diag_walk_ep_drop_graph(rq->wk);
			return res->why;
		}
	}
	return res->why = KGENOME_EMU_UNP_NO;
}
