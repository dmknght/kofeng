/*
 * fntab_build.c - THE FUNCTION TABLE OF AN OBJECT, built once: the probe, the selector's answer (the case), and the table of that case; what every case ends
 * with (the code extents, the code no function holds as NONE units, the parts as ranges, the state).
 *
 * THE CASES (fntab_select.c, fntab_pe_select.c). Every ELF and every x86 / x64 PE is the WALK case: the table is the tier-1 walk's blocks (fntab_build_walk.c;
 * owner 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán cũ", "bỏ luôn cái hàm có metadata chính xác", "đáng lẽ giờ này là PE cũng phải dùng thuật
 * toán mới luôn rồi"). A managed PE and a PE with no code in the file have an empty table that says why (P_MANAGED, P_NO_CODE); a PE of another machine is one
 * NONE unit per code extent (P_NO_TABLE: no walk decodes it).
 *
 * WHAT WENT WITH THE METADATA PARTITION (2026-11-30), so that it is not tried again without a reason: the strategies that took functions from the image's
 * tables (.symtab/.dynsym, .eh_frame FDEs, .gopclntab, .ARM.exidx, init arrays for an ELF; .pdata, ARM .pdata, COFF symbols, exports, TLS, CF guard / SafeSEH
 * and the entry point for a PE), the merge of them, the ends step, the FDE check and the derivation of the undeclared code from declared starts. The tables a
 * walk can start from are its seeds now (diag_wrapper_reach.c); their functions are what the walk reaches.
 */
#include "fntab_build_private.h"

	/* IMPROVE func-size-1 (owner, 2026-11-03 "phân tách function phải chính xác, không thừa không thiếu size"; reason: a reverse engineer picks THE focus function to sign it, so a wrong unit is a wrong signature).
	 * STATUS AFTER THE FUNCTION TABLE (phase A1): the table is one product (struct kgenome_func_set), built once, case by case (genotype/image/fntab.h): the symbol table (exact), the unwind table (FDE: start and length),
	 * and the entry walk with the padding trim, merged in one place. Measured on the 711-file oracle corpus (exp_fnsize/work; the report of the change has the numbers). OPEN, with the named limit and the next
	 * algorithm: (1) an object with no symbol table and no unwind data (MIPS, ARM EHABI, packed children): starts are call targets only, so a function nothing calls directly is inside the body before it
	 * (partial, P_STARTS); next: .ARM.exidx starts, init/fini arrays and pointer tables into code (image_embed.c), a prologue FACT; (2) the END of such an entry is the next start less the padding (END_OPEN, P_ENDS):
	 * the reachable-blocks rule (R1, cfg_isa.c driven) is not built; its measured tail is a tail call into an unknown entry giving a giant extent, so start recall comes first; (3) PE (phase A2, below).
	 * The measurements before the change: symtab path exact (339429 of 339496 x86-64, the misses were IFUNC: fixed); stripped, start exact 55%, end exact 18% (x86-64 52% / 7%, MIPS < 8%: the walk found no
	 * entries); 39% of the functions were inside the body before them; 70% of the excess was alignment of 15 bytes or less (agent-reported, exp_fnsize/work/res.tables.md). */
	/* STATE OF THE PE CASES (phase A2, 2026-11-03; measured on the PE oracle of exp: .pdata hidden in memory, 20% held out by sha1; the report of the change has the numbers). The PE rows of the selector: managed (empty, P_MANAGED), x64 with an exception table
	 * (exact for non-leaf functions; the exports, the TLS callbacks, the COFF symbols, the walk, the import stubs and the GAPS step name the rest), a COFF symbol table, and x86 / x64 with neither (the walk). OPEN, each with its limit and the next
	 * algorithm: (1) starts of the walk-only cases are call targets, exports and callbacks: a function reached only through a pointer (a vtable, a callback table) is inside the body before it; measured 73% of the .pdata starts are found with
	 * .pdata hidden; the base-relocation table names 8% more at 43% precision, and a RIP-relative `lea` of a code address is also a jump-table base (data in .text), so neither was added: next, a prologue fact checked by the decode; (2) a `jmp X`
	 * after a ret or a jmp is not taken as a thunk in a PE (it is a basic block as often as a function: 9000 splits of 180000 functions against 0.9 point of starts): next, take X only when the jmp is itself a call target (incremental-link thunks);
	 * (3) a function that ends in its own jump table keeps it only when a start follows (the table is data the decode reads as code); (4) the PE route (diag_pe.c) reads the walk's trace: one decode, as the ELF routes. */
	/* IMPROVE func-part-1 (owner, 2026-11-01; measured on ONE file, do not generalise): HEUR-Backdoor.Linux.Mirai.b-036f5b0c (ELF x86-64 static, stripped, 77992 bytes, /mnt/games/virus_share/Bazaar.2026.08/).
	 * rizin (flatpak-spawn --host rizin -q -c 'aaa; afl') finds 228 functions, kofexaminer --blocks lists 132 units; VA = file offset + 0x400000 on both sides (no shift). 114 rizin starts coincide with a unit start; 114 do not:
	 * 107 inside another unit, 7 in no unit; their rizin sizes: <16 bytes 9, 16-63 bytes 56, >=64 bytes 49. The 65 under 64 bytes: units are made only from FN_MIN = 64 bytes and runs within FN_GAP = 32 bytes are one unit (CS2-1, mutation_units.c);
	 * the 49 of 64 bytes or more are entries the walk did not find (CN-4, since fixed by the unwind strategy where the object has unwind data); how rizin finds them was not checked. 18 unit starts have no rizin function (not examined).
	 * Case 0x4004b0: `jmp 0x408fc0` + 11 nops (5 bytes of code, called from 6 places). rizin follows the jmp: one 8-block function spanning 0x4004b0..0x40910f (35935 bytes); the engine does not follow jumps: unit off=0x4b0 len=224 holds the
	 * trampoline and the function at 0x4c0, and the jump target is its own unit (off=0x8fc0 len=336). Not measured: whether that unit's CFG is the 0x4c0 function's. */
	/* IMPROVE func-norm-1 (owner, 2026-11-01): when a function is NORMALISED into the representation that is hashed/compared, the NOPs must be dropped too (padding between functions and alignment fill: e.g. the 11 nops after the
	 * 5-byte `jmp 0x408fc0` at 0x4004b0 in the file above), so that a function's representation does not depend on how much padding follows it or on whether a run of padding makes a function look bigger or a unit swallow its neighbour.
	 * Not done: the CFG builder and the extent code take the bytes/instructions as they come (NOP is the opcode class KGENOME_CELL_NOP, celllysis/cell.h: the place to drop it once, where the instructions are decoded). */
	/* IMPROVE func-data-1 (owner, 2026-11-01; ONE file, measured): HEUR-Backdoor.Linux.Mirai.mr-2c1f3e99 (/mnt/games/virus_share/Bazaar.2026.08/; ELF ARM 32-bit static, no section headers, packed: object //0 390484 bytes, its normalised view //0//0:norm 373064 bytes,
	 * one R-X PT_LOAD of 371740 bytes, so with no sections the whole segment is region CODE). `kofexaminer --db D --blocks` lists a unit off=0x57e04 len=292 cfg_blocks=2 block_id=27bd1ce8 (the viewer row `block_00057e04`): it is NOT a function.
	 * Bytes there (words): 0x75f9 0x8c3e 0x6ef0 0x2000 0x1856 0xff28 0x8ef4d7a3 0x65733a33 (ASCII `3:se` inside): a table/text mixed with constants; rizin decodes it as nonsense (andeq/invalid/.dword) and reports DATA XREFs to it from fcn.000233f8
	 * (0x23404..0x23420): code reads it as data. rizin also makes a 40-byte fcn.0005fe04 there (it lists a CALL XREF from fcn.000340cc +0x140): the same wrong function in both tools. Not determined: which branch/entry makes the engine's walk start a function at 0x57e04.
	 * Rule to find: a unit/function whose bytes do not decode as a plausible instruction run (invalid opcodes, conditional-execute junk) and that is referenced as DATA is data in an executable segment: a start found by a call target must be checked against that before it becomes a function. */
	/* IMPROVE func-part-2 (owner order 2026-11-01 "kiểm tra lại logic chia hàm với các sample đã đưa ra"; measured, ONE run each, rizin = `aaa; afl` on the host; engine = CODE units of
	 * `kofexaminer --blocks`; VA from the PT_LOAD map; script /mnt/games/normtest/inv_cmp/cmp.py; the unpacked packed samples are the dumped //0 objects). rizin counts stubs and thunks too.
	 *   Mirai.b   x86-64 static stripped : rizin 228, engine 128, starts in common 114 (the case of func-part-1).
	 *   run1      x86-64 dynamic, symbols : rizin 119, engine 34, common 34 (every engine unit is a rizin start; of the 85 others 59 are under 16 bytes).
	 *   Ark       i386 dynamic stripped   : rizin 21, engine 7, common 4.
	 *   Mirai.mr  ARM 32 (UPX, //0)       : rizin 3097, engine 841, common 789, engine-only 52, 44 rizin starts in no unit.
	 *   Mirai.gen ARM 32 LE (UPX, //0)    : rizin 1287, engine 72, common 62, 977 rizin starts in no unit. CORRECTION (measured 2026-11-01): this object is NOT stripped (it keeps .symtab, 555 FUNC with a size), its
	 *             function set comes from the symtab, not from the walk; NOLOAD (63970 bytes) is the tail past every PT_LOAD (.comment, .debug_*, .symtab, .strtab) and holds NO start; of the 347 symtab starts 75 become units (156 under FN_MIN; 323 of 64 bytes or more are libc functions, probably excluded as library spans: not confirmed).
	 *   Mirai.r   PowerPC 32 BE (UPX, //0): rizin 936, engine 22, common 0: the 22 unit offsets are NOT 4-aligned (0x3e3 0x7f5 0x19e2 0x2912 ...) for 4-byte-aligned code: those units are not functions (measured 2026-11-01, when
	 *             celllysis had no PowerPC decoder; it has one now, with a cfg_isa row, and the walk decodes PowerPC: the row is stale, re-measured by the function table's PPC rows).
	 * Not measured: which of the engine-only starts are real; the effect of FN_MIN/FN_GAP per sample; why Mirai.gen leaves 977 starts in no unit. */
	/* IMPROVE func-part-3 (owner order 2026-11-01 items 1-3; MEASURED by the exp_funcdet harness /mnt/games/normtest/exp_funcdet/, 96 symtab ELF as ground truth (x86-64 19 files 21363 functions, i386 17, ARM 40, MIPS 19, AArch64 1),
	 * the symtab ignored by the detectors; one run each; the two independent harnesses agree on the old numbers: E 64.3%, FDE 88.7%, E+FDE 97.4% on x86-64):
	 *  1. The walk already decodes every code byte (decoded bytes = code bytes, within 4): every rule that runs on its trace costs 0 extra decode.
	 *  2. The biggest loss today is the FN_MIN/FN_GAP grouping, not the walk: on Mirai.b the walk finds 228 of 228 rizin starts and only 114 stay units. Start recall without the grouping (E) versus with it (U):
	 *     x86-64 64% vs 38%, ARM 77% vs 42%, i386 80% vs 38%, Mirai.mr 86% vs 26%, Mirai.gen 73% vs 18%, Mirai.b 100% vs 50%.
	 *  3. Adding FDE (when the object has .eh_frame): x86-64 97.4% (precision 96.2%), AArch64 100%; 13 of 19 x86-64 files have it, 3 of 17 i386, 5 of 19 MIPS; of the six samples only run1 (59 FDE) and Mirai.gen (36 exidx entries) have unwind data.
	 *     Adding a prologue FACT after a terminator (D; endbr64, push of a callee-saved register, sub rsp for x86; stmdb sp!, sub sp for ARM; addiu sp,sp,-N for MIPS; manual-defined, not in cfg_isa.c): x86-64 80%, i386 90%, ARM 84%, AArch64 84%, MIPS 45%,
	 *     precision 81-96%. Tail-call targets (C) add ~0.1%: not worth it; gap fill (F) helps x86/MIPS (+13 points recall, -8 precision) and hurts ARM (precision 24%).
	 *  4. Not found by any rule: ARM Thumb functions (1078; only .ARM.exidx gets 20.6%), MIPS PIC functions that begin `lui gp` (the walk finds almost no entry: indirect jalr, CS-4), PowerPC (no decoder: it needs an arch row, 4-byte big-endian
	 *     classes b/bl/bc/blr/sc, a cfg_isa row, prologue mflr r0 / stwu r1).
	 *  5. Hash side: with the floor gone, 1-block functions (22-31% of all) share ONE canonical hash (89.8% of them on x86-64) and 3-block functions are near-identical: their hash has no separating power; from 8 blocks up nearly every hash is its own.
	 *  6. Is a function worth hashing: no single predicate (size, entropy, printable fraction, instruction count, blocks, reachable fraction, invalid/data-like fraction) separates real functions from non-functions without overlap on the symtab corpus; the
	 *     distributions are in /mnt/games/normtest/exp_funcdet/results/pred_sym.md. Two counted cases lose no real function: ARM printable fraction above 500 per mille (94 non-functions, 0 functions); the table at Mirai.mr 0x57e04 (292 bytes, 73 insns, no terminator, 705 per mille printable).
	 *  7. Decode count (wrap on kgenome_cell_decode, Mirai.b 23780 offsets): walk 1.00, codemap alone 2.05, RUN_ALL 4.22; the readers: walk 23780, codemap/code_run 23780, codemap second pass (syscall numbers) 23780, sweep_region 13392, lineage 12997, call_facts 1835, callee_getpc 620.
	 *     The walk's trace records carry the whole decoded instruction (immediates, targets, rip-relative slots): no value was found that needs a re-decode (not every reader tried). The trace holds every architecture (trace_arch.c) and is read through the one reader kgenome_diag_code_run. */


int kgenome_fntab_parts_add(struct kgenome_fntab_parts *p, uint64_t at, uint64_t len, uint64_t root)
{
	if (p->n == p->cap) {
		const uint32_t nc = p->cap ? p->cap * 2u : 256u;
		struct kgenome_fntab_extent *t = nc > p->cap ? realloc(p->at, (size_t)nc * sizeof *p->at) : NULL;
		uint64_t *u;

		if (!t)
			return 0;
		p->at = t;
		if (!(u = realloc(p->root, (size_t)nc * sizeof *p->root)))
			return 0;
		p->root = u;
		p->cap = nc;
	}
	p->at[p->n].at = at;
	p->at[p->n].len = len;
	p->root[p->n++] = root;
	return 1;
}

/* The parts of a function (a chained .pdata entry that does not continue its root's body, a derived function's block run apart from its entry's): a range of the
 * root. A fragment wholly inside its root's first range was joined by kgenome_fntab_pdata already. A part whose root is no function of the table is counted
 * (n_rng_orphan). */
void kgenome_fntab_parts_attach(struct kgenome_func_set *out, const struct kgenome_fntab_parts *pt)
{
	struct kgenome_func_range *pv;
	uint32_t i, n = 0;

	if (!pt->n || !out->n)
		return;
	pv = malloc((size_t)pt->n * sizeof *pv);
	if (!pv) {
		out->status = KGENOME_NOMEM;
		return;
	}
	for (i = 0; i < pt->n; i++) {
		const uint32_t fn = kgenome_funcs_start(out, pt->root[i]);
		const struct kgenome_func *f;

		if (fn == KGENOME_FUNCS_NONE) {
			out->n_rng_orphan++;
			continue;
		}
		f = &out->v[fn];
		if (pt->at[i].at >= f->off && pt->at[i].at - f->off < f->len)
			continue;               /* the body already holds it (contiguous, joined) */
		pv[n].off = pt->at[i].at;
		pv[n].len = pt->at[i].len;
		pv[n++].fn = fn;
	}
	(void)kgenome_funcs_set_ranges(out, pv, n);
	free(pv);
}

/*
 * THE UNDECLARED CODE (coordinator round 2, 2026-11-16): after the ends, every byte of every code extent belongs to exactly one entry. A run of the extent that
 * no declared function holds (no first range, no chained part whose root is in the table) is ONE entry of trust NONE, source UNDECLARED, end_source
 * NEXT_START: "not declared by metadata". It is not a guessed function: it is not split by the entry point or by anything else, and its padding is not
 * trimmed (no decode). An object with no metadata at all is the special case of one gap equal to each whole extent: this is the ONE function for both.
 * Measured cause (coordinator, readelf): static musl and hand-written asm carry no CFI (057_1794: 312 FDEs, the old walk 714 functions), and the syscall
 * wrappers sit in exactly these gaps. Overlapping extents (two sections over the same bytes) are taken as their union. Returns the gaps made.
 */
struct cov_iv { uint64_t at, end; };

static int iv_cmp(const void *a, const void *b)
{
	const struct cov_iv *x = a, *y = b;

	return x->at < y->at ? -1 : x->at > y->at;
}

static int fn_cmp_off(const void *a, const void *b)
{
	const struct kgenome_func *x = a, *y = b;

	return x->off < y->off ? -1 : x->off > y->off;
}

uint32_t kgenome_fntab_undeclared_fill(struct kgenome_func_set *out, const struct kgenome_fntab_extent *ext, uint32_t n_ext,
				       const struct kgenome_fntab_parts *pt)
{
	struct cov_iv *cov, *ex;
	struct kgenome_func *nv;
	uint32_t n_cov = 0, n_ex = 0, i, k, n_gap = 0, cap_gap = 0;
	struct cov_iv *gap = NULL;

	if (!n_ext)
		return 0;
	cov = malloc(((size_t)out->n + pt->n + 1u) * sizeof *cov);
	ex = malloc((size_t)n_ext * sizeof *ex);
	if (!cov || !ex) {
		free(cov);
		free(ex);
		out->status = KGENOME_NOMEM;
		return 0;
	}
	for (i = 0; i < out->n; i++)
		if (out->v[i].len) {
			cov[n_cov].at = out->v[i].off;
			cov[n_cov++].end = out->v[i].off + out->v[i].len;
		}
	for (i = 0; i < pt->n; i++)                     /* a part is code of its root (declared: a chained part; derived), when the root is in the table */
		if (pt->at[i].len && kgenome_funcs_start(out, pt->root[i]) != KGENOME_FUNCS_NONE) {
			cov[n_cov].at = pt->at[i].at;
			cov[n_cov++].end = pt->at[i].at + pt->at[i].len;
		}
	for (i = 0; i < n_ext; i++)
		if (ext[i].len) {
			ex[n_ex].at = ext[i].at;
			ex[n_ex++].end = ext[i].at + ext[i].len;
		}
	qsort(cov, n_cov, sizeof *cov, iv_cmp);
	qsort(ex, n_ex, sizeof *ex, iv_cmp);
	/* the union of the extents */
	for (i = 0, k = 0; i < n_ex; i++) {
		if (k && ex[i].at <= ex[k - 1u].end) {
			if (ex[i].end > ex[k - 1u].end)
				ex[k - 1u].end = ex[i].end;
			continue;
		}
		ex[k++] = ex[i];
	}
	n_ex = k;
	/* the gaps: each extent swept against the covered intervals (sorted by start; `reach` is the furthest covered byte so far) */
	for (i = 0, k = 0; i < n_ex; i++) {
		uint64_t pos = ex[i].at;

		while (k < n_cov && cov[k].end <= pos)
			k++;
		for (uint32_t j = k; pos < ex[i].end; j++) {
			const uint64_t nxt = j < n_cov && cov[j].at < ex[i].end ? cov[j].at : ex[i].end;

			if (nxt > pos) {
				if (n_gap == cap_gap) {
					const uint32_t nc = cap_gap ? cap_gap * 2u : 16u;
					struct cov_iv *t = realloc(gap, (size_t)nc * sizeof *gap);

					if (!t) {
						out->status = KGENOME_NOMEM;
						goto done;
					}
					gap = t;
					cap_gap = nc;
				}
				gap[n_gap].at = pos;
				gap[n_gap++].end = nxt;
			}
			if (j >= n_cov || cov[j].at >= ex[i].end)
				break;
			if (cov[j].end > pos)
				pos = cov[j].end;
		}
	}
	if (n_gap) {
		nv = realloc(out->v, ((size_t)out->n + n_gap) * sizeof *nv);
		if (!nv) {
			out->status = KGENOME_NOMEM;
			n_gap = 0;
			goto done;
		}
		out->v = nv;
		for (i = 0; i < n_gap; i++) {
			struct kgenome_func *f = &out->v[out->n + i];

			memset(f, 0, sizeof *f);
			f->off = gap[i].at;
			f->len = gap[i].end - gap[i].at;
			f->source = KGENOME_FN_S_UNDECLARED;
			f->end_source = KGENOME_FN_E_NEXT_START;
			f->trust = KGENOME_FN_TRUST_NONE;
		}
		out->n += n_gap;
		qsort(out->v, out->n, sizeof *out->v, fn_cmp_off);    /* starts are unique: a gap begins where no entry does */
	}
done:
	free(gap);
	free(cov);
	free(ex);
	return n_gap;
}

/*
 * THE CODE EXTENTS OF THE FUNCTION TABLE (round 3, audit PMA-1 / PMA-2 / PMA-4): the bytes the object DECLARES executable, every one of which ends in exactly
 * one entry of the table. Metadata only, no decode:
 *   ELF with executable sections (SHF_EXECINSTR, file bytes): every such section - .init, .plt, .plt.got, .fini, a custom section, not only the one holding
 *       the entry. A linked object's section counts when an executable file-backed PT_LOAD holds its first byte (the loader's claim checks the linker's);
 *       an ET_REL object (.o, .ko) has no segments, so its sections are taken as they are.
 *   ELF with none of those (no section table, or one that names no executable section): every executable PT_LOAD's file bytes, less the ELF header and the
 *       program header table when they lie inside it. The entry point splits and cuts nothing.
 *       TODO(owner): default applied 2026-11-16 for a lying section table (no executable section the loader maps, e.g. set356 107_6ad596...): trust the
 *       executable PT_LOAD, as the loader does (one NONE unit of 350500 bytes there); the alternative is declaring no code.
 *   PE: the executable sections as kgenome_diag_extent reads them (raw bytes, cut at VirtualSize).
 * WHY NOT kgenome_diag_extent FOR AN ELF: that is where a DECODE starts (the first executable section or the entry, the segment cut at the last executable
 * section), the walk's question; this is which bytes are declared code, the table's. Measured (audit, set356): 51 ELF files without a section table lost
 * the code below the entry (6.1 MB); every gcc/ld executable lost the PLT's FDEs. Overlapping extents are merged by the caller's gap step.
 */

uint32_t kgenome_fntab_code_extents(const struct kgenome_obj *obj, uint64_t size, struct kgenome_fntab_extent *ext, uint32_t cap)
{
	uint32_t i, n = 0;

	if (obj->format == KGENOME_FMT_PE) {
		for (i = 0; i < kgenome_diag_extent_count(obj) && n < cap; i++) {
			uint64_t at, have = kgenome_diag_extent(obj, i, size, &at);

			if (have) {
				ext[n].at = at;
				ext[n++].len = have;
			}
		}
		return n;
	}
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *e = kgenome_obj_elf(obj);
		const int rel = kgenome_elf_kind_relocatable(e->kind);
		uint64_t hdr;

		for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS && n < cap; i++) {
			const struct kgenome_elf_sec *s = &e->sec[i];
			const struct kgenome_elf_seg *g = NULL;

			if (!(s->flags & KGENOME_ELF_SHF_EXEC) || s->type == KGENOME_ELF_SHT_NOBITS || !s->file_size || s->file_off >= size)
				continue;
			if (!rel && (!(g = kgenome_elf_load_at_off(e, s->file_off)) || !kgenome_elf_seg_is_code(g)))
				continue;
			ext[n].at = s->file_off;
			ext[n].len = s->file_size < size - s->file_off ? s->file_size : size - s->file_off;
			/* a linked object's section never runs past the executable segment that holds it (a lying section table claims what the loader does not map) */
			if (!rel && ext[n].len > g->file_off + g->file_size - s->file_off)
				ext[n].len = g->file_off + g->file_size - s->file_off;
			n++;
		}
		if (n || rel)
			return n;
		hdr = e->elf_class == KGENOME_ELFCLASS_64 ? 64u : 52u;
		if (e->phnum && e->phoff + (uint64_t)e->phnum * e->phentsize > hdr)
			hdr = e->phoff + (uint64_t)e->phnum * e->phentsize;
		for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS && n < cap; i++) {
			const struct kgenome_elf_seg *g = &e->seg[i];
			uint64_t at = g->file_off, end;

			if (!kgenome_elf_seg_is_code(g) || at >= size)
				continue;
			end = g->file_size < size - at ? at + g->file_size : size;
			if (at < hdr)
				at = hdr < end ? hdr : end;
			if (end > at) {
				ext[n].at = at;
				ext[n++].len = end - at;
			}
		}
	}
	return n;
}

void kgenome_diag_funcs_with_walk(const struct kgenome_obj *obj, const uint8_t *data,
			      uint64_t data_n, struct kgenome_diag_walk *walk,
			      struct kgenome_func_set *out)
{
	struct kgenome_fntab_run r;
	struct kgenome_fntab_plan plan;

	if (!out)
		return;
	memset(out, 0, sizeof *out);
	if (!obj) {
		out->status = KGENOME_BAD_INPUT;
		return;
	}
	/* nothing parsed, or a format with no table of functions: an empty table, case NONE, state COMPLETE (there is nothing to be missing) */
	if (!obj->file_header)
		return;
	if (obj->format == KGENOME_FMT_ELF ? !((const struct kgenome_elf_info *)obj->file_header)->valid :
	    obj->format == KGENOME_FMT_PE ? !((const struct kgenome_pe_info *)obj->file_header)->valid : 1)
		return;
	memset(&r, 0, sizeof r);
	r.obj = obj;
	r.data = data;
	r.data_n = data_n;
	r.file = kof_buf_make(data, data_n);
	r.walk = walk;          /* the table is its walk's blocks: the one decode every later reader shares */
	kgenome_fntab_probe(obj->format, r.file, obj->file_header, &r.meta);
	plan = kgenome_fntab_select(&r.meta);
	out->ccase = plan.ccase;
	if (plan.run & KGENOME_FNTAB_X_WALK) {
		kgenome_fntab_build_walk(&r, out);
		kgenome_diag_walk_free(r.own);
		return;
	}
	/* no walk: a managed image and an image with no code in the file keep their empty answer (their own P_ bit says why); a machine the walk does not
	 * decode is one NONE unit per code extent */
	if (plan.ccase == KGENOME_FNTAB_C_PE_CLR)
		out->partial = KGENOME_FNTAB_P_MANAGED;
	else if (plan.ccase == KGENOME_FNTAB_C_PE_NOCODE)
		out->partial = KGENOME_FNTAB_P_NO_CODE;
	else if (plan.ccase == KGENOME_FNTAB_C_PE_NONE) {
		struct kgenome_fntab_extent ext[KGENOME_FNTAB_EXT_MAX];
		struct kgenome_fntab_parts pt;
		const uint32_t n_ext = kgenome_fntab_code_extents(obj, data_n, ext, KGENOME_FNTAB_EXT_MAX);

		memset(&pt, 0, sizeof pt);
		out->n_undeclared = kgenome_fntab_undeclared_fill(out, ext, n_ext, &pt);
		out->partial = KGENOME_FNTAB_P_NO_TABLE | (out->n_undeclared ? KGENOME_FNTAB_P_UNDECLARED : 0u);
	}
	out->state = out->partial ? KGENOME_FNTAB_PARTIAL : KGENOME_FNTAB_COMPLETE;
}
