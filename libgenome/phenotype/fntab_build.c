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

/*
 * THE FUNCTIONS TODAY (rewritten 2026-12-01: the IMPROVE func-size-1, func-part-1..3 and A2 notes that stood here described the
 * metadata partition removed 2026-11-30 - FN_MIN / FN_GAP grouping, the symtab / FDE / .pdata strategies - which the code no longer does; rule 7).
 * A function is an ENTRY of the tier-1 walk (a seed, a direct call's target, a code pointer; fntab_build_walk.c) and the blocks it reaches without entering
 * another entry (fntab_derive.c). The seeds are the loader's tables (diag_wrapper_reach.c: the entry, main, data words and relocations that name code, .dynsym
 * FUNC; for a PE its declared tables). Named limits, each with the next algorithm:
 *   - a function nothing calls and no table names is not separated: it is code no path reaches (not decoded, owner D3) or a block of the function before it
 *     (next: .symtab FUNC as seeds, D12 / D3-081, owner decision);
 *   - a target reached only by a tail jump is a block of its caller unless it frees a frame it did not build (fntab_derive.c promote_jumps);
 *   - .symtab is not a seed (D12); MIPS PIC `jalr $t9` is resolved through the GOT in the straight line only (CN-5); Thumb inside ARM is not read;
 *   - padding is claimed by no function: it is part of the NONE unit of its gap; a NOP inside a function is an instruction like any other.
 * History, one sentence each (before 2026-11-30): with the metadata partition a stripped object's start recall was 55% and end 18% (exp_fnsize); FN_MIN /
 * FN_GAP grouping kept 114 of the walk's 228 starts on Mirai.b (exp_funcdet); the symtab path was exact on 339429 of 339496 x86-64 functions; FDE starts
 * reached 97.4% on x86-64; 1-block functions (22-31%) share one canonical CFG hash, which is why a function unit has a floor (cfg_anchor.c); the walk's
 * trace carries every decoded field, so no reader needs a second decode (decode count 1.00 on Mirai.b).
 */
	/* IMPROVE func-norm-1 (owner, 2026-11-01): when a function is NORMALISED into the representation that is hashed/compared, the NOPs must be dropped too (padding between functions and alignment fill: e.g. the 11 nops after the
	 * 5-byte `jmp 0x408fc0` at 0x4004b0 in the file above), so that a function's representation does not depend on how much padding follows it or on whether a run of padding makes a function look bigger or a unit swallow its neighbour.
	 * Not done: the CFG builder and the extent code take the bytes/instructions as they come (NOP is the opcode class KGENOME_CELL_NOP, celllysis/cell.h: the place to drop it once, where the instructions are decoded). */
	/* IMPROVE func-data-1 (owner, 2026-11-01; ONE file, measured): HEUR-Backdoor.Linux.Mirai.mr-2c1f3e99 (/mnt/games/virus_share/Bazaar.2026.08/; ELF ARM 32-bit static, no section headers, packed: object //0 390484 bytes, its normalised view //0//0:norm 373064 bytes,
	 * one R-X PT_LOAD of 371740 bytes, so with no sections the whole segment is region CODE). `kofexaminer --db D --blocks` lists a unit off=0x57e04 len=292 cfg_blocks=2 block_id=27bd1ce8 (the viewer row `block_00057e04`): it is NOT a function.
	 * Bytes there (words): 0x75f9 0x8c3e 0x6ef0 0x2000 0x1856 0xff28 0x8ef4d7a3 0x65733a33 (ASCII `3:se` inside): a table/text mixed with constants; rizin decodes it as nonsense (andeq/invalid/.dword) and reports DATA XREFs to it from fcn.000233f8
	 * (0x23404..0x23420): code reads it as data. rizin also makes a 40-byte fcn.0005fe04 there (it lists a CALL XREF from fcn.000340cc +0x140): the same wrong function in both tools. Not determined: which branch/entry makes the engine's walk start a function at 0x57e04.
	 * Rule to find: a unit/function whose bytes do not decode as a plausible instruction run (invalid opcodes, conditional-execute junk) and that is referenced as DATA is data in an executable segment: a start found by a call target must be checked against that before it becomes a function. */


/* KNOWN DEFECT AUD-PARTS-PARALLEL (2026-12-10, R) [sev L]: one list kept as two parallel arrays (`at` extents and `root`), grown by two reallocs: a failure of the second leaves `at` reallocated to a size `cap` does not say; plain realloc, outside the ledger, no status to the caller beyond 0.
 * Trigger: no memory while parts are added (fntab_derive.c). Effect: a part is dropped and the function's ranges are short, unsaid. Reproducer: none.
 * Fix: one array of {at, len, root} grown in one allocation, charged to the ledger the derive step already holds (kgenome_ledger_charge there). */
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

/* KNOWN DEFECT ADV-EXTENT (2026-12-01, M) [sev M]: kgenome_fntab_code_extents() cuts the executable segment to the sections when a section table exists, so code of the R-X segment outside them is no extent.
 * Trigger: e_entry in the ELF header or in the segment outside every section; .text declared shorter than its code. Effect: the entry is not read, its callees are no functions.
 * Reproducer: tests/lib/genome/adv_format.c rows ADV-E1a, ADV-E1b, ADV-E2c. Fix: the segment is the truth for execution: keep the segment as the extent and use sections only to name parts of it. */
uint32_t kgenome_fntab_code_extents(const struct kgenome_obj *obj, uint64_t size, struct kgenome_fntab_extent *ext, uint32_t cap)
{
	uint32_t i, n = 0;

	/* The formatless walk treats the buffer as one possible code extent.
	 * Its default seed is offset zero when no entry is supplied. Neither
	 * assumption follows from a memory dump. A slice may begin with data,
	 * and the next slice in the buffer may come from a distant guest VA.
	 * Compare the blocks reached from observed execution addresses with
	 * those reached from zero before using this path for a mixed dump. */
	if (obj->format == KGENOME_FMT_NONE) {
		if (!size || !cap)
			return 0;
		ext[0].at = 0;
		ext[0].len = size;
		return 1;
	}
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
	/* This table builder accepts parsed PE and ELF images only.
	 * kgenome_diag_walkable also accepts a formatless buffer with a
	 * known architecture. Here such a buffer returns an empty table
	 * before the walk is requested, even if a caller supplied a walk.
	 * Record this case separately from a completed walk with no entries. */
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
