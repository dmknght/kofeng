#define _GNU_SOURCE

/*
 * kofexaminer_blocks.c - the similarity units (--blocks, --hashes) and the
 * shellcode-loader finder (--scfind) as the examiner prints them. Split from
 * kofexaminer.c by option, no logic changed.
 */

#include "kofexaminer_private.h"
#include "../libkofeng/analyzers/cfgsign.h"
#include "../libkofeng/analyzers/parsers/scripts/script_route.h"
#include <kofmod/script.h>

/*
 * Everything this tool does to one object's bytes.
 *
 * Split out from examine() so the same work can be done on bytes that never were a
 * file: with --db the engine hands back what an unpacker produced, and the whole
 * point of looking at those is that they get the identical treatment - identified,
 * described, and dumped region by region. A second copy of this for children would
 * be a second thing to keep in step.
 *
 * `dir` is where a dump goes, or NULL for no dump. The caller decides it, because
 * where a child's dump belongs is a question about the tree and not about the bytes.
 */

/*
 * THE BLOCKS - what the engine cuts an object into, with every hash of each.
 *
 * `--blocks` lists the UNITS the similarity matcher reads and a block is made
 * from: the same cut the scanner makes (kof_scan_mutation_units), so what is
 * printed is what would be matched. Per unit: its region, offset, length, side
 * (the author's or the static library's), the function it is when it is one, how
 * many distinct windows it holds, and the block - the K smallest of those
 * windows, which is what a rule carries. `--hashes` adds the POOL, every distinct
 * window hash of the unit, ascending: the full set the block is a sample of, for
 * anyone comparing units of two samples to find what they share.
 *
 * Nothing here decides anything. The cut, the functions, the library and the
 * hash are the engine's; this prints them.
 *
 * A NORMALISED VIEW has no headers of its own, so its functions are its
 * parent's found again in its bytes - kgenome_funcs_remap, the same call the
 * scanner and the viewer make - and its library is already moved out.
 */
int kex_g_blocks, kex_g_hashes, kex_g_scfind;
struct kofscfind_xmap *kex_g_xmap;
int kex_g_decl_level;          /* the object on hand's level (kof_result.level): KOF_LEVEL_NORMALIZE is a normalised view */
const char *kex_g_root_path;   /* the file a recovered object came from */

struct blk_ctx {
	const struct kof_obj_ctx *ctx;
	kof_buf buf;
	const struct kof_parser *fp;
	const uint8_t *syms;
	uint32_t syms_n;
	uint32_t units;
	const struct kgenome_func_set *fs;      /* the table the units were cut from: a function unit's further ranges are read from it */
	const struct kgenome_diag_walk *wk;     /* the walk the table was made with: the holder of a piece (kof_unit_name) */
};

/*
 * DISABLED by the owner 2026-11-15: CFG and its hash are not used by the scan or the viewer; kept for re-enable.
 * To re-enable: take this #if 0 out and the call in blk_unit (in #if 0), with kof_cfgsign_function (analyzers/cfgsign.c) and kgenome_mutation_signature answering KGENOME_MUTATION_SIG_CFG; a function row then prints cfg_blocks and its block_id again.
 * The code below is inside #if 0 (it holds comments, and C block comments do not nest).
 */
#if 0 /* DISABLED by the owner 2026-11-15 (CFG) */
/* A function unit, printed from its CFG signature (kof_cfgsign_function, the engine's one signing function): the block count, the id as the table
 * and a diagnose carry it, and the keys. An unsigned one says why. */
static void blk_func(struct blk_ctx *c, const struct kgenome_func *first)
{
	struct kof_cfgsign cs;
	struct kof_cfgsign_req rq;
	uint32_t k;

	memset(&rq, 0, sizeof rq);
	rq.ctx = c->ctx;
	rq.data = c->buf;
	rq.off = first->off;
	rq.len = first->len;
	/* KNOWN DEFECT VIEWER-CFGSIGN-BLOCKS (2026-12-10, R) [sev L]: --blocks signs a function itself (kof_cfgsign_function) with a request the tool fills: the signature is the engine's product.
	 * Trigger: kofexaminer --blocks, one call per function. Effect: each call may make its own walk (AUD-SIGN-OWNWALK) when the tool passes none.
	 * Reproducer: none (read). Fix: the engine hands the object's function signatures out with the scan's walk; the tool reads them. */
	(void)kof_cfgsign_function(&rq, &cs);
	if (cs.state != KOF_CFGSIGN_SIGNED) {
		printf("  windows=-  block_id=-  (function unit: not signed: %s", kof_cfgsign_state_name(cs.state));
		if (cs.state == KOF_CFGSIGN_BELOW_FLOOR)
			printf(", %u reachable blocks, the floor is %u", cs.sign.n_blk, KGENOME_CFG_ANCHOR_MIN);
		printf(")\n");
		return;
	}
	printf("  windows=-  cfg_blocks=%u  block_id=%08x\n      block", cs.sign.n_blk, kof_mutation_fold(cs.sign.key, cs.sign.n_key));
	for (k = 0; k < cs.sign.n_key; k++)
		printf(" %08x", cs.sign.key[k]);
	printf("\n");
}
#endif /* DISABLED by the owner 2026-11-15 (CFG) */

static int blk_unit(void *user, uint32_t region, uint64_t off, uint64_t len,
		    uint32_t side, const struct kgenome_func *first)
{
	struct blk_ctx *c = user;
	uint32_t np = 0, k, nb, block[KGENOME_MUTATION_MINHASH_K];
	/* A function unit has no signature (kgenome_mutation_signature: KGENOME_MUTATION_SIG_NONE, CFG signing disabled by the owner 2026-11-15): no windows, no block_id. */
	int nosig = kgenome_mutation_signature(first) != KGENOME_MUTATION_SIG_WINDOWS;
	uint32_t *pool = nosig ? NULL : kgenome_mutation_pool(c->buf.p + off, len, &np);
	const char *rn = (c->fp && c->fp->region_name && region != KOF_SCAN_ALL)
		       ? kof_region_label(c->fp->region_name(region)) : "ALL";
	char sym[64];

	sym[0] = 0;
	/* The row's name is the engine's one decision (kof_unit_name, funcs.h): a function's name, a script piece's block_<line>,
	 * or the function that holds a piece of code - the hashed piece, which had none (MTN-NAME-1). It does not make the row a
	 * function row: `first` is passed on as it came. */
	{
		const struct kof_unit_name_req nq = { c->fs, first, off, len, c->ctx->format, c->syms, c->syms_n, c->buf.p, c->buf.n, c->wk };

		(void)kof_unit_name(&nq, sym, sizeof sym);
	}
	nb = kgenome_mutation_unit_minhash(first, c->buf.p + off, len, block);
	c->units++;
	printf("    unit  region=%s  off=0x%llx  len=%llu  side=%s", rn,
	       (unsigned long long)off, (unsigned long long)len,
	       side == KGENOME_MUTATION_SIDE_LIB ? "LIB" : "USER");
	if (first || sym[0])
		printf("  func=%s", sym);
	/* What the table says of the function (the engine's: funcs.h): its trust, and every range when it has more than one (a chained .pdata part far from its body).
	 * A unit of trust none is one unpartitioned code extent of an object that declares no function, not a function. */
	if (first && first->kind != KGENOME_FN_SCRIPT && c->fs && first >= c->fs->v && first < c->fs->v + c->fs->n) {
		const uint32_t fi = (uint32_t)(first - c->fs->v), nr = kgenome_funcs_n_ranges(c->fs, fi);

		printf("  trust=%s", kgenome_fn_trust_name(first->trust));
		/* a NONE unit (undeclared code) carries the starts the start-only tables declare in it (round 4): it is not cut at them */
		if (first->trust == KGENOME_FN_TRUST_NONE)
			printf("  starts=%u", kgenome_funcs_starts_in(c->fs, fi, NULL));
		/* a DERIVED function (phase 2): what the descent could not establish about it (funcs.h KGENOME_FN_F_*), the engine's flags as they are */
		if (first->trust == KGENOME_FN_TRUST_DERIVED) {
			static const struct { uint16_t bit; const char *word; } dfl[] = { { KGENOME_FN_F_INCOMPLETE, "incomplete" }, { KGENOME_FN_F_BROKEN, "broken" },
											  { KGENOME_FN_F_ASSUMED_RET, "assumed_ret" }, { KGENOME_FN_F_SHARED, "shared" } };
			const char *sep = "  derived=";

			for (k = 0; k < sizeof dfl / sizeof *dfl; k++)
				if (first->flags & dfl[k].bit) {
					printf("%s%s", sep, dfl[k].word);
					sep = "|";
				}
		}
		if (nr > 1u) {
			printf("  ranges=");
			for (k = 0; k < nr; k++) {
				const struct kgenome_func_range r = kgenome_funcs_range(c->fs, fi, k);

				printf("%s0x%llx+%llu", k ? "," : "", (unsigned long long)r.off, (unsigned long long)r.len);
			}
		}
	}
	if (nosig) {
		/* DISABLED by the owner 2026-11-15: a CFG-signed function row (cfg_blocks, block_id, keys). To re-enable: take this #if 0 out with blk_func's. */
#if 0 /* DISABLED by the owner 2026-11-15 (CFG) */
		if (first && kgenome_mutation_signature(first) == KGENOME_MUTATION_SIG_CFG)
			blk_func(c, first);
		else
#endif /* DISABLED by the owner 2026-11-15 (CFG) */
		if (first)
			printf("  windows=-  block_id=-  (function unit: not signed: %s)\n", KGENOME_MUTATION_SIG_NONE_WHY);
		else
			printf("  windows=-  block_id=-  (no signature)\n");
		return 0;
	}
	printf("  windows=%u", np);
	if (nb >= kgenome_mutation_block_min(region)) {
		char ht[16];

		/* the block's hash with its kind, the viewer's one spelling (kgenome_mutation_sig_text; the engine's kind of this unit) */
		(void)kgenome_mutation_sig_text(kgenome_mutation_signature(first), kof_mutation_fold(block, nb), ht, sizeof ht);
		printf("  block_id=%s\n      block", ht);
	} else
		printf("  block_id=-  (under %u windows: no block)\n      block",
		       kgenome_mutation_block_min(region));
	for (k = 0; k < nb; k++)
		printf(" %08x", block[k]);
	printf("\n");
	if (kex_g_hashes) {
		printf("      pool ");
		for (k = 0; k < np; k++)
			printf(" %08x", pool[k]);
		printf("\n");
	}
	free(pool);
	return 0;
}

void kex_print_blocks(kof_buf buf, const struct kof_obj_ctx *ctx)
{
	/* KOF_SCAN_MAX_EXTENTS, as kofviewer's mtn_* pass (SP-15, 2026-11-14): a region COUNT (KOF_SRC_MAX_REGIONS, 16) held a page's code
	 * extents, one per island, and a page with more than 16 lost every function after the 16th from this table with nothing said - 50
	 * of 161 functions of a 19-island webshell; the scan's own feed grows its buffer and cut them all. */
	static struct kof_range ext[KOF_SCAN_MAX_EXTENTS];
	static uint8_t blk[KOF_SYM_MAX_BYTES];
	struct kgenome_func_set fs, parent;
	struct kgenome_regions lib;     /* the object's library, declared (regions.h): the scan's own carrier */
	struct blk_ctx c;
	struct kgenome_diag_walk *wk = NULL;
	int have_lib = 0;

	memset(&fs, 0, sizeof fs);
	memset(&parent, 0, sizeof parent);
	memset(&lib, 0, sizeof lib);
	memset(&c, 0, sizeof c);
	c.ctx = ctx;
	c.buf = buf;
	c.fp = kof_parser_of(ctx->format);
	if (ctx->format == KOF_FMT_SCRIPT) {
		/*
		 * A script has no image header kgenome_diag_funcs_of can read (kgenome_obj.file_header
		 * is the engine's opaque struct kof_script_info there, a type the lib does not define):
		 * its table comes from kof_script_funcs_build instead, exactly as objctx_diag.c's
		 * funcs_of asks for the scanner's own feed - one adapter, not a second one for this
		 * tool. AN ISLAND (2026-11-10: a real child object now, objctx_script.c's
		 * script_island_declare, superseding the scanner-free display row this function used to
		 * print on its own) has format SCRIPT and the declared subtype like any other script
		 * child, but its own bytes never carry an opening tag - the adapter reads that from the
		 * object's entry (kof_script_from_code; this tool's context says it when the engine's
		 * result did, kof_script_mark_code), so this tool asks the one call the scan feed asks.
		 *
		 * CHECKED BEFORE the view's level (KXA-17, 2026-11-10 - the branch below is the
		 * image-only remap and never finds a script's functions: a script's normalised view is
		 * not padding-collapsed like a binary's, it is reformatted - the form pass rewrites
		 * comments, spacing and decoded literals inside a function's own body, so the view's
		 * bytes are almost never byte-identical to the parent's there, and kgenome_funcs_remap's
		 * exact-byte search (measured: 0 of 3 real functions on a 142-byte JS sample whose
		 * normalised form is confirmed to have found all 3 on the parent) finds nothing - not
		 * "wrong names", NO view at all, one opaque block. A script's own bytes, raw or
		 * normalised, are STILL THE LANGUAGE (an island's too): this same call already finds
		 * them correctly on the raw object by reading the text in hand, not a parent's, and reads
		 * them exactly as correctly on the view's, which is reformatted but still syntactically
		 * the same functions under the same names. A real per-function byte-for-byte remap
		 * (what the parent's EXTENT became in the view, past this) is the next algorithm, open.
		 */
		kof_script_funcs_build(ctx, buf.p, buf.n, &fs);
	} else if (kex_g_decl_level == KOF_LEVEL_NORMALIZE && kex_g_root_path) {
		/* The parent's functions, found again in this object's bytes. */
		/* KNOWN DEFECT KXA-16 (2026-10-28, R) [sev M]: kex_print_blocks reads the whole root file a second time with fseek/ftell (long) and malloc(n), no cap, though the caller holds
		 * the bytes in buf (two paths for one job). Trigger: a root file of several GB, or one that changed after the scan. Effect: a huge
		 * allocation, or a silent skip when it fails; a short read gives a different object than the one listed. Reproducer: none.
		 * Fix: use kex_g_root_path's bytes already mapped by the examiner (pass the root kof_buf in) and delete this read. */
		FILE *f = fopen(kex_g_root_path, "rb");

		if (f) {
			long n;
			uint8_t *rb = NULL;
			struct kof_obj_ctx rctx;
			void *rview = NULL;
			const struct kof_parser *rf = NULL;

			if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) > 0 &&
			    fseek(f, 0, SEEK_SET) == 0 && (rb = malloc((size_t)n)) &&
			    fread(rb, 1, (size_t)n, f) == (size_t)n) {
				rf = kof_inspect_identify(kof_buf_make(rb, (uint64_t)n),
							  &rctx, &rview);
				if (rf && rctx.file_header) {
					const struct kgenome_obj *robj;

					robj = &(&rctx)->obj;
					kgenome_diag_funcs_of_view(robj,
							       kof_buf_make(rb, (uint64_t)n),
							       NULL, buf, &fs);
				}
			}
			kof_inspect_free(rf, rview, &rctx);
			free(rb);
			fclose(f);
		}
	} else if (ctx->file_header) {
		const struct kgenome_obj *gobj;

		gobj = &(ctx)->obj;
		wk = kgenome_diag_walk_new();   /* kept to the end: the holder of a piece is the walk's function (kof_unit_name, E29) */
		kgenome_diag_funcs_with_walk(gobj, buf.p, buf.n, wk, &fs);
	}
	if (kex_g_decl_level != KOF_LEVEL_NORMALIZE && ctx->format == KOF_FMT_ELF && ctx->file_header) {
		struct kgenome_true_all spans;
		struct kgenome_regions_cfg rc;

		memset(&rc, 0, sizeof rc);
		rc.size = buf.n;
		kgenome_true_find_object(buf, ctx->file_header, ctx->obj.tables, &spans);
		have_lib = kgenome_regions_init(&lib, &rc) == KGENOME_OK && kgenome_true_declare(&spans, &lib, NULL) != KGENOME_BAD_INPUT;
	}
	/* The names are the symbol table's, or what the engine said they are. */
	if (kex_g_decl_syms && kex_g_decl_syms_n) {
		c.syms = kex_g_decl_syms;
		c.syms_n = kex_g_decl_syms_n;
	} else {
		c.syms_n = kof_syms_build(&(const struct kof_syms_req){ .format = ctx->format, .subtype = ctx->subtype, .data = buf.p,
							      .data_n = buf.n, .info = ctx->file_header, .elf_tables = ctx->obj.tables },
					  blk, sizeof blk);
		c.syms = c.syms_n ? blk : NULL;
	}
	printf("  blocks    %s%s%s  (unit = what the matcher reads; block = its %u "
	       "smallest window hashes%s)\n", kex_C_NOTE,
	       kex_g_decl_level == KOF_LEVEL_NORMALIZE ? "of a normalised view" : "of the object", kex_C_OFF,
	       KGENOME_MUTATION_MINHASH_K, kex_g_hashes ? "; pool = all of them" : "");
	{
		/* The size of THIS array, not the engine's usual one: the resolve is told how
		 * many ranges the buffer holds and cuts there (it used to be told 4096). */
		struct kof_ext_buf eb = kof_ext_fixed(ext, (uint32_t)(sizeof ext / sizeof ext[0]));

		const struct kof_scan_cut basis = { .funcs = &fs, .lib = have_lib ? &lib : NULL,
						    .fixed = kex_g_decl_fixed, .n_fixed = kex_g_decl_fixed_n };

		c.fs = &fs;
		c.wk = wk;
		/* KNOWN DEFECT VIEWER-UNITS-BLOCKS (2026-12-10, R) [sev L]: --blocks walks the object's similarity units itself (kof_scan_mutation_units): the viewer builds its own kof_obj_ctx (kofinspect.c identify) and calls an engine unit on it, so the object is analysed a second time outside the scan.
		 * Trigger: kofexaminer --blocks. Effect: the units are computed twice, once by the scan and once here, and may drift.
		 * Reproducer: none (read). Fix: the engine returns the object's unit hashes and, for a matching rule, the percent; the tool prints them. the viewer takes the engine's values (a hash, and for a match the percent), it does not run the analysis (CLAUDE.md 11). */
		kof_scan_mutation_units(ctx, buf, ~0u, &basis, &eb, blk_unit, &c);
	}
	/*
	 * ISLANDS NO LONGER PRINTED HERE (2026-11-10): an island is a real child of the raw script
	 * object now (objctx_script.c's script_island_declare), so it reaches this same function on
	 * its OWN recursive call - via on_unpacked/kex_examine_bytes, kofexaminer_unpack.c - exactly
	 * the way the normalised view already does. Nothing in this tool names an island specially
	 * any more: it is a listed, dumped child like any other, with its own "blocks of the object"
	 * header line above, printed by this same function called again on its own bytes.
	 */
	printf("  units     %u\n", c.units);
	kgenome_funcs_free(&fs);
	kgenome_funcs_free(&parent);
	kgenome_diag_walk_free(wk);
	kgenome_regions_free(&lib);
}

/*
 * --scfind: where a shellcode loader keeps its payload. An analysis the examiner
 * offers on an ELF object and nothing the engine decides with - see kofscfind.h.
 * The answer is a place and the way it was found, never a verdict.
 */
void kex_print_scfind(kof_buf buf, const struct kof_obj_ctx *ctx)
{
	static struct kofscfind f;
	const struct kgenome_obj *gobj;
	enum kgenome_status st;

	if (ctx->format != KOF_FMT_ELF || !ctx->file_header) {
		printf("  scfind    %snot an ELF object%s\n", kex_C_NOTE, kex_C_OFF);
		return;
	}
	gobj = &(ctx)->obj;
	st = kofscfind_find(gobj, buf.p, buf.n, kex_g_xmap, &f);
	if (st != KGENOME_OK || !f.found) {
		printf("  scfind    %snone%s\n", kex_C_NOTE, kex_C_OFF);
		return;
	}
	printf("  scfind    payload at va %s0x%llx%s, offset 0x%llx, %s%llu%s bytes",
	       kex_C_SIZE, (unsigned long long)f.va, kex_C_OFF, (unsigned long long)f.at,
	       kex_C_SIZE, (unsigned long long)f.len, kex_C_OFF);
	if (f.bits)
		printf(", %u-bit syscall", f.bits);
	if (f.dec_n)
		printf(", base64 (%u bytes decoded)", f.dec_n);
	printf("\n");
}

