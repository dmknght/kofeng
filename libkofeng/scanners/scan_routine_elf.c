/*
 * scan_routine_elf.c - THE ELF SCAN ROUTINE (scan_routine.h): every part of the scan that is an ELF's, one slot each.
 *
 * Each body below is the code that stood in a `format == KOF_FMT_ELF` branch of a generic row, moved (fix_pipe P2); the row keeps the
 * latch, the allocation and the charge. Slots this format does not fill are NULL: no work.
 */
#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "scan_norm_endian.h"
#include "../analyzers/parsers/binaries/elf/elf_parse.h"
#include "../analyzers/parsers/binaries/sym_pool.h"
#include "../analyzers/genome_obj.h"
#include "../kofcore/kofmod/elf.h"
#include "../kofcore/kofmod/kofsym.h"
#include "../kofcore/kofdebug.h"
#include <celllysis/nucleo.h>
#include <phenotype/diag_scan.h>      /* kgenome_diag_code_range, kgenome_diag_walk_observe */
#include <genotype/image/elf_image.h>
#include <genotype/image/offmap.h>
#include <stdlib.h>
#include <string.h>

/* ---- the header ---- */

static int elf_inherit(void *view, const void *info, uint32_t len)
{
	return kgenome_elf_info_unpack(&((struct kof_elf_view *)view)->info, info, len);
}

static int elf_fact_view(const struct kof_obj_ctx *ctx)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	return ei && ei->valid;
}

static int elf_valid(const struct kof_obj_ctx *ctx)
{
	return kof_elf(ctx)->valid != 0;
}

static int elf_map_perm(const struct kof_obj_ctx *ctx, uint64_t want)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);
	uint32_t i;

	if (ei) {
		for (i = 0; i < ei->seg_count &&
			    i < KGENOME_ELF_MAX_SEGMENTS; i++)
			if (ei->seg[i].type == 1u &&      /* PT_LOAD */
			    ((uint64_t)ei->seg[i].perm & want) == want)
				return 1;
		return 0;
	}
	return 0;
}

static uint64_t elf_obj_kind(const struct kof_obj_ctx *ctx)
{
	return (uint64_t)kof_elf(ctx)->e_type;
}

/* ---- step 2: the contents ---- */

/*
 * An ELF's tables: its .symtab and .dynsym records, parsed once (kgenome_elf_tables_make) into the scanner (sc->obj.tables; oc_tables keeps the
 * latch and puts them on the descriptor). Charged to the scanner's ceiling; a refusal is a limit and the readers answer nothing for that table
 * (no reader parses the file on its own: rule 10).
 */
static void elf_tables(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	kof_buf b = oc_mc(ctx)->data;
	struct kgenome_elf_tables_req rq;
	struct kgenome_ledger lg;
	struct kgenome_elf_tables *t;

	if (!ctx->file_header || !b.p)
		return;
	if (!(t = calloc(1, sizeof *t))) {
		OC_LIMIT(sc, "symbol tables: no memory");
		return;
	}
	memset(&rq, 0, sizeof rq);
	rq.file = b;
	rq.elf = kof_elf(ctx);
	kgenome_ledger_init(&lg, oc_scan_room(sc) ? oc_scan_room(sc) : 1u);
	rq.lg = &lg;
	if (kgenome_elf_tables_make(&rq, t) != KGENOME_OK)
		OC_LIMIT(sc, "symbol tables: refused by the ceiling or memory");
	scan_charge(sc, kgenome_elf_tables_bytes(t));
	sc->obj.tables = t;
}

static void elf_lib_facts(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf buf)
{
	/* Which tier the object needs is the object's question, answered in one
	 * place - see kgenome_true_find_object. */
	kgenome_true_find_object(buf, kof_elf(ctx), ctx->obj.tables, &sc->cur.lib);   /* the object's symbol records (oc_tables) */
	sc->cur.lib_ok = 1;
	/* A span list that filled, or gaps left open because the author extents were not whole (PIPE-37/38): the cut is short, said. */
	if (sc->cur.lib.truncated) {
		KOF_TRACE("[cap] elf library spans: %u kept, the cut is not whole\n", sc->cur.lib.n);
		OC_LIMIT(sc, "library spans not whole (trueline list bound)");
	}
}

static void elf_impsearch_req(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, struct kgenome_impsearch_req *rq)
{
	(void)sc;
	rq->elf = kof_elf(ctx);
	rq->tables = ctx->obj.tables;   /* the object's symbol records (oc_tables) */
}

/* ---- step 3: the walk and what reads it ---- */

static void elf_relocs(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	if (ei && ei->valid && b.p) {
		kof_prod_ran(sc, KOF_PROD_RELOCS);
		sc->obj.diag.relocs = &sc->obj.diag.relocs_tab;         /* the object's own header: nothing allocated for it */
		(void)kgenome_elf_reloc_table_led(b, ei, KGENOME_ELF_RELOC_CODE, sc->obj.diag.relocs, oc_obj_led(sc));   /* charged (RP-L1) */
		KOF_TRACE("[routine] elf relocs: %u records, status %d\n", sc->obj.diag.relocs->n, (int)sc->obj.diag.relocs->status);
		if (sc->obj.diag.relocs->status != KGENOME_OK)
			OC_LIMIT(sc, "relocation table not allocated or refused by the ceiling");
	}
}

static unsigned elf_servable(const struct kof_obj_ctx *ctx)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	if (!ei || !ei->valid)
		return 0;
	/* By the object's kind (elf_kind.c): an object file or a module, or one that asks for an interpreter, has
	 * its calls named by symbols; a static program is served by the syscall route too. */
	if (kgenome_elf_kind_relocatable(ei->kind) || kgenome_elf_kind_interp(ei->kind))
		return KGENOME_DIAG_RUN_SYMBOL;
	return KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_SYSCALL;
}

/*
 * ONE RUN OF CODE FOR THE XREF SWEEP: where its bytes are in the file, how many
 * of them there are, and the address the first one is mapped at.
 */
struct xref_run {
	uint64_t at, have, va;
};

/* The data-address map of an x86 ELF (c_data_xref keeps the latch and answers from it): 0 when the object cannot be swept. */
/* ELF use map, step 2b: one .fini_array, each entry a startup address. */
	/* KNOWN DEFECT KIND-D4 (2026-11-23, R) [sev M]: use_map_fini's (c_data_xref's map) raw .fini_array read takes the word width from the architecture
	 * (4 only for x86) and little-endian always, so a 32-bit ARM/MIPS or a big-endian ELF hands the map wrong addresses.
	 * Trigger: an ELF32 ARM or a big-endian MIPS object with a .fini_array. Effect: destructors are not named startup, junk is.
	 * Reproducer: none built (the map is internal). Fix: read the array through the lib's one reader of the loader tables
	 * (kgenome_elf_loader_arrays, mask FINI), shared with range_facts.c's startup_elf, which reads class and byte order right. */
static void use_map_fini(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b, const struct kgenome_elf_sec *sec)
{
	uint32_t w = ctx->arch == KGENOME_ARCH_X86 ? 4u : 8u;
	uint64_t k, have;

	/*
	 * THE LOOP'S LENGTH IS THE OBJECT'S, NOT THE
	 * SECTION HEADER'S.
	 *
	 * sh_size is a 64-bit field the file chooses,
	 * and running to it turned one forged section
	 * header into a scan that never returns: a
	 * .init_array declaring 0x7000000000000000
	 * asks for 2^60 turns, each reading bytes the
	 * object does not hold and recording a zero
	 * that the map discards. Nothing faults, so
	 * nothing reports - the scan simply stops
	 * coming back, on a file that is otherwise an
	 * ordinary binary.
	 *
	 * Clipped rather than refused, the way every
	 * other length out of a header is handled
	 * here: a truncated .init_array still names
	 * the constructors it does hold.
	 */
	have = kof_clip_len(b.n, sec->file_off, sec->file_size);
	/*
	 * AND THE READS ARE THE BUFFER'S. Eight c_rd8
	 * calls and eight shifts per entry, each one
	 * re-deriving the match context and re-doing
	 * the bounds arithmetic, where kof_rd_u64 is
	 * the same check once - the accessor every
	 * other reader in this engine uses.
	 */
	for (k = 0; k + w <= have; k += w) {
		uint64_t v = 0;
		uint32_t v32 = 0;

		if (w == 8u && !kof_rd_u64(b, sec->file_off + k, 0, &v))
			return;
		if (w != 8u && !kof_rd_u32(b, sec->file_off + k, 0, &v32))
			return;
		if (w != 8u)
			v = v32;
		/*
		 * The table is 64 entries and an
		 * .init_array can declare more than
		 * the object has room for; past full,
		 * every further turn records nothing.
		 */
		if (!kgenome_xref_startup(sc->obj.diag.use, v))
			return;
	}
}

/* ELF use map, step 2a: the start points and every stub section, then the destructors of each .fini_array (step 2b). */
	/*
	 * WHAT THE COMPILER PUT THERE, from the ELF's own
	 * structure and not from symbols - the files this has
	 * to work on are stripped.
	 *
	 *   the start points              _start, DT_INIT,
	 *   (kgenome_elf_info.starts)     the preinit and init
	 *                                 arrays (frame_dummy)
	 *   .fini_array                   __do_global_dtors_aux
	 *   every executable section the
	 *   entry is not in (flags, no name) .init .fini .plt
	 *
	 * What those regions call is startup as well, resolved
	 * inside the map - which is the only way the tm_clones
	 * pair is ever found, since nothing names them.
	 */
static void use_map_startup(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b)
{
	const struct kgenome_elf_info *e = ctx->file_header;
	uint32_t i;

	/* the declared bit 0 of an ARM Thumb pointer put back: the map was always handed the pointer as written */
	for (i = 0; sc->obj.diag.use && i < e->starts.n && i < KGENOME_STARTS_MAX; i++)
		kgenome_xref_startup(sc->obj.diag.use, e->starts.v[i].at | e->starts.v[i].thumb);
	for (i = 0; sc->obj.diag.use && i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const struct kgenome_elf_sec *sec = &e->sec[i];

		if (kgenome_elf_sec_is_stub(e, i))
			kgenome_xref_startup(sc->obj.diag.use, sec->mem_addr);
		if (sec->type != 15u)
			continue;   /* FINI_ARRAY: the init arrays are start points, above */
		use_map_fini(sc, ctx, b, sec);
	}
}

/*
 * THE DATA-ADDRESS MAP IS AN OBSERVER OF THE WALK (E2, 2026-12-07; owner: "tại sao lại có thể loại walk code đoc rồi ... xref feed dọc lần nữa?").
 * Registered when a module asks for it before the walk is made (elf_use_map; oc_walk -> elf_walk_observe when it makes the walk), fed by the walk's one
 * decode, kept in sc->obj.diag.use and read by c_data_xref. Asked after the walk was made, it is not there: PARTIAL, said (rule 10: no second read; made for
 * every walk it cost +4..10% on the release corpora, M, for a map no module asks).
 * It swept every executable section again through kgenome_diag_code_run (the biggest first, under the 8 KiB KGENOME_XREF_MAX). WHAT CHANGED WITH IT,
 * by construction (no corpus measures it: no module asks kof_data_xref: the defect PIPE-17 at c_data_xref): the map sees every instruction the walk reached - no
 * byte budget, the walk's decode is paid once - in the order the walk reads them, a path at a time: the registers are forgotten at the start of each
 * path (kgenome_xref_feed with NULL, as at a byte that is no code) and a RET ends a region as before; the start points are the ELF's own (step 2a).
 * PARTIAL when the walk was cut or not made (use_cut) or the map's table was full.
 */
static void use_observe(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct kof_scanner *sc = user;

	if (!sc->obj.diag.use)
		return;
	if (path_start)
		kgenome_xref_feed(sc->obj.diag.use, NULL);
	kgenome_xref_feed(sc->obj.diag.use, in);
}

/* The walk is made again: the map is of the walk that went, begun again. */
static void use_reset(void *user)
{
	struct kof_scanner *sc = user;

	kgenome_xref_free(sc->obj.diag.use);
	sc->obj.diag.use = kgenome_xref_new();
	kgenome_xref_begin(sc->obj.diag.use, sc->obj.diag.use_arch);
}

static void elf_walk_observe(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.diag.use_ask || sc->obj.diag.use || (ctx->arch != KGENOME_ARCH_X86 && ctx->arch != KGENOME_ARCH_X86_64))
		return;                 /* not asked, registered already, or not x86 (the map reads x86 registers): c_data_xref answers PARTIAL */
	kgenome_xref_free(sc->obj.diag.use);
	sc->obj.diag.use = kgenome_xref_new();
	sc->obj.diag.use_arch = (uint8_t)ctx->arch;
	kgenome_xref_begin(sc->obj.diag.use, ctx->arch);
	if (sc->obj.diag.use && !kgenome_diag_walk_observe(sc->obj.diag.walk, &(const struct kgenome_diag_walk_obs){ use_observe, use_reset, sc })) {
		kgenome_xref_free(sc->obj.diag.use);
		sc->obj.diag.use = NULL;
	}
}

/* ELF use map: the walk made (its first reader, the function table, makes it, and the observer is fed as it is made), then the start points; 0 when
 * the object has no map (not x86, or no walk could be registered on). */
static int elf_use_map(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kgenome_func_set *fs;

	if (ctx->arch != KGENOME_ARCH_X86 && ctx->arch != KGENOME_ARCH_X86_64)
		return 0;
	if (!sc->obj.diag.walk || !kgenome_diag_walk_is_of(sc->obj.diag.walk, sc->match.m.data.p, sc->match.m.data.n)) {
		sc->obj.diag.use_ask = 1;       /* the walk is not made: the map is registered before it is (here, or by oc_walk when it makes it) */
		if (sc->obj.diag.walk)
			elf_walk_observe(sc, ctx);
	}
	fs = oc_funcs(ctx);
	if (!sc->obj.diag.use)
		return 0;
	use_map_startup(sc, ctx, kof_src_buf(sc->cur.src));
	if (!fs || fs->status == KGENOME_NOMEM || (fs->partial & KGENOME_FNTAB_P_DERIVE_CAP) ||
	    !kgenome_diag_walk_is_of(sc->obj.diag.walk, sc->match.m.data.p, sc->match.m.data.n))
		sc->obj.diag.use_cut = 1;       /* the walk did not read all the code it reaches, or was not made over these bytes */
	return 1;
}

/* ---- the normaliser ---- */

static void elf_keep_exec(uint8_t *keep, uint64_t n, const struct kof_obj_ctx *ctx, const struct kof_src_region *r, uint32_t nr)
{
	sx_norm_keep_exec(keep, n, kof_elf(ctx), r, nr);
}

static void elf_offsets(const struct kof_obj_ctx *ctx, kgenome_off_fn fn, void *user)
{
	kgenome_elf_info_offsets((struct kgenome_elf_info *)(void *)(uintptr_t)ctx->file_header, fn, user);
}

/* The view's description (see pe_norm_img's note in scan_routine_pe.c): the parent's tables copied, remapped, told the byte order, packed. */
static void *elf_norm_img(const struct kof_obj_ctx *ctx, const struct sx_endian *en, const struct kgenome_offmap *m, uint32_t *len)
{
	const struct kgenome_elf_info *src = ctx->file_header;
	struct kgenome_elf_info t;
	/* the copy's tables: a block at the bound, on the stack (as image_embed.c), so a view costs no allocation of its own scratch
	 * (fix_pipe P5, the owner's alloc/free rule: it was a malloc and a free per view) */
	/* KNOWN DEFECT REV-NORMIMG-STACK (2026-12-08, Inference) [sev L]: the copy's tables live on the stack at the bound, about 32 KiB
	 * (KGENOME_ELF_TABS_MAX_BYTES: 256 segments + 256 sections). Trigger: a host scanning on a thread with a small stack (musl's default is 128 KiB).
	 * Effect: stack overflow in deep call chains. Reproducer: not measured. Fix: size the block to src->seg_count/sec_count from the scanner's
	 * reusable scratch (charged once per scanner), not the bound on the stack. */
	uint64_t tab[KGENOME_ELF_TABS_MAX_BYTES / sizeof(uint64_t) + 1u];
	void *out = NULL;
	uint64_t n;

	*len = 0;
	memset(&t, 0, sizeof t);
	kgenome_elf_info_bind(&t, tab, src->seg_count, src->sec_count);
	kgenome_elf_info_copy(&t, src);
	kgenome_elf_info_remap(&t, m);
	sx_endian_describe(en, &t);
	n = kgenome_elf_info_packed(&t);
	out = malloc((size_t)n);
	if (out)
		*len = (uint32_t)kgenome_elf_info_pack(&t, out, n);
	KOF_TRACE("[routine] elf norm_img: %u segments, %u sections, packed %llu bytes%s\n", src->seg_count, src->sec_count,
		  (unsigned long long)n, out ? "" : " (not allocated)");
	return out;
}

/* The view's symbols without the toolchain's: see sx_norm_syms (scan_norm_syms.c) for why. */
/* TODO(owner-decided, 2026-12-06, fix_pipe P4-SYMBOL C2): this writes a second block for the view (SYMS-COPIES), and the KSYM layout
 * REQUIRES it: the view's block is different content (fewer records, `_start` re-indexed, the pool re-packed) and the module ABI
 * (kof_syms), the matcher (kof_sym_extents) and kof_result.syms read one contiguous block. Measured (work/psym run_cnt): s164 91 views
 * 34.8 MB (largest 3.1 MB), so 433 views 12.2 MB (12,218,041 of 12,218,261 bytes kept: a full copy in practice), corp300 77 views
 * 4.3 MB. Ways out, to the owner: (B) filter IN PLACE in sc->syms.buf at the parent's end (kof_prod_publish; an overlap-safe writer)
 * and move the buffer to the view's source; or a layout/reader change (records into the parent's pool, a keep-mask), owner territory. */
static uint32_t elf_norm_syms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint8_t *out, uint32_t cap)
{
	const struct kgenome_elf_info *e;
	const uint8_t *in;
	uint32_t n_in = 0, total, i, kept = 0, nb;
	struct kof_symw w;
	uint32_t start_at, start_new = KOF_SYM_NO_START;

	if (!sc->cur.lib_ok)
		return 0;
	e = kof_elf(ctx);
	in = ctx->content->syms(ctx, &n_in);
	total = kof_sym_count(in, n_in);
	if (!total || cap < KOF_SYM_HDRLEN)
		return 0;

	/* Where the parent said `_start` was, so the copy can say where it
	 * ended up - see the note below on why it is not simply cleared. */
	start_at = (uint32_t)in[KOF_SYM_H_START] |
		   ((uint32_t)in[KOF_SYM_H_START + 1] << 8);
	/* The pool is carried whole, so the room for it is the parent's: the block
	 * is rebuilt in order and a record the cut drops takes its name with it. */
	kof_symw_begin(&w, out, cap, total, n_in - (uint32_t)kof_sym_pool_at(in, n_in));
	for (i = 0; i < total; i++) {
		const uint8_t *r = kof_sym_rec(in, n_in, i);
		uint64_t va, sz;

		if (!r)
			continue;
		va = kof_sym_u64(r, KOF_SYM_R_VALUE);
		sz = kof_sym_u64(r, KOF_SYM_R_SIZE);
		if (kgenome_true_has_addr(e, &sc->cur.lib, va, sz))
			continue;
		/*
		 * AND NOTHING ELSE DECIDES THIS.
		 *
		 * A name test was here, dropping every `__CTOR_LIST__` and
		 * `__EH_FRAME_BEGIN__` the toolchain plants, because a symbol
		 * with no size covers no bytes and no span can reach it. It
		 * was wrong for a reason worth writing down: the block
		 * describes THE VIEW, and the view still contains those bytes.
		 * A record dropped here that the cut did not drop says the
		 * library was taken out where it was not - the symbol half and
		 * the byte half would be describing two different files.
		 *
		 * So the only question asked of a record is the one the bytes
		 * were asked: is what it covers inside what was cut. A symbol
		 * covering nothing was cut from nothing, and stays.
		 */
		/* After the room test, not before it: a record the cap stopped
		 * short of is not at an index, so the header must not name one
		 * for it. */
		if (!kof_symw_put_from(&w, in, n_in, r)) {
			KOF_TRACE("[norm] syms: cut short, the output cap holds %u of %u record(s)\n", w.n, total);
			break;
		}
		if (i == start_at)
			start_new = w.n - 1u;
	}
	kept = w.n;
	if (!kept) {
		KOF_TRACE("[norm] syms: no records survived the library cut, out of %u\n", total);
		return 0;
	}
	nb = kof_symw_end(&w);
	KOF_TRACE("[norm] syms: ELF view kept %u of %u record(s), %u dropped as the toolchain's\n",
		  kept, total, total - kept);
	/* The origin is the parent's, and so is a cut: the copy holds what the
	 * parent held, less what the library cut dropped. */
	out[KOF_SYM_H_ORIGIN] = in[KOF_SYM_H_ORIGIN];
	out[KOF_SYM_H_TRUNC] |= in[KOF_SYM_H_TRUNC];
	/*
	 * AND WHERE `_start` ENDED UP, WHICH IS ALSO NOT A NEW FACT.
	 *
	 * The header carries the index of the `_start` record so a reader can
	 * begin there. Filtering moves every index after the first drop, so
	 * copying the parent's number would point at whichever record now sits
	 * at it - a false statement rather than a missing one. This writes the
	 * index the SAME record landed at, or NO_START when the cut took it;
	 * both come out of what the loop above did, and nothing here decides
	 * which records those are.
	 */
	out[KOF_SYM_H_START + 0] = (uint8_t)(start_new & 0xffu);
	out[KOF_SYM_H_START + 1] = (uint8_t)((start_new >> 8) & 0xffu);
	return nb;
}

const struct kof_scan_routine sx_routine_elf = {
	.format = KOF_FMT_ELF,
	.nucleo_table = KGENOME_NUCLEO_T_ELF,
	.completes_syms = 0,
	.byte_order_twin = 1,
	.inherit = elf_inherit,
	.fact_view = elf_fact_view,
	.valid = elf_valid,
	.map_perm = elf_map_perm,
	.obj_kind = elf_obj_kind,
	.tables = elf_tables,
	.lib_facts = elf_lib_facts,
	.import_table = NULL,
	.impsearch_req = elf_impsearch_req,
	.relocs = elf_relocs,
	.apihash = NULL,
	.servable = elf_servable,
	.walk_observe = elf_walk_observe,
	.use_map = elf_use_map,
	.keep_exec = elf_keep_exec,
	.offsets = elf_offsets,
	.norm_img = elf_norm_img,
	.norm_syms = elf_norm_syms,
	.open_end = NULL,
};
