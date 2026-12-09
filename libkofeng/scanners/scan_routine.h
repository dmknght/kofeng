/*
 * scan_routine.h - THE SCAN ROUTINE OF A FORMAT: what the scan does that depends on whether the object is a PE or an ELF,
 * chosen ONCE by the object's format (sx_routine_of) and called through a slot.
 *
 * Owner (2026-12-05): "pipeline đi theo routine scan mới của PE, ELF". The pipeline's rows stay generic: they keep the latch, the
 * allocation, the ledger and the charge, and ask the routine for the part that is the format's. A slot that is NULL is "no work for
 * this format" - never an error. sx_routine_of answers NULL for every format that has no routine (everything but PE and ELF), which
 * is the one test "is this a described binary image" and replaces the `format == PE || format == ELF` that 30 sites wrote.
 *
 * Every slot body is the code that stood in the branch it replaces, moved and not rewritten (fix_pipe P2: corpus output identical,
 * work/run_p0 vs run_p2). The bodies live in scan_routine_pe.c and scan_routine_elf.c, or - where the format's code was already a
 * function of its own - stay where they were and the slot names them.
 *
 * NOT IN THE ROUTINE YET (fix_pipe P2 report, each listed): the emulator's format branches (objctx_emu*.c: emulator work is outside
 * this plan, coordinator 2026-12-06) and the declared-child path (objctx_child.c child_close, objctx_child_sink.c
 * decl_sec_to_regions and oc_child_is64), which branch on the format a MODULE declared for its child (kof_rebuild_as), not on
 * the object's.
 */
#ifndef KOF_SCAN_ROUTINE_H
#define KOF_SCAN_ROUTINE_H

#include <stdint.h>
#include "../kofcore/kofcore.h"
#include <genotype/image/offmap.h>

struct kof_scanner;
struct kof_obj_ctx;
struct kof_src_region;
struct sx_endian;
struct kgenome_pe_imptab;
struct kgenome_impsearch_req;
struct kgenome_diag_apihash_set;

struct kof_scan_routine {
	uint8_t format;                 /* KOF_FMT_PE or KOF_FMT_ELF */
	uint16_t nucleo_table;          /* the table of names an import of the object is read by (oc_name_cap) */
	uint8_t completes_syms;         /* a module may report an import into the symbol block (oc_sym_import), and the completed
					 * block is the result's (kof_scan_served_syms) */
	uint8_t byte_order_twin;        /* the object can be big-endian, so the normaliser may make its little-endian twin
					 * (sx_endian_begin) */

	/*
	 * THE STEPS OF A DESCRIBED BINARY (owner 2026-12-06, decided: "1. các info parse từ header -> ... đây là metadata chung. Đây là bước 1
	 * 2. content lấy được từ section, segment nếu có. Ví dụ như bảng symbol và các cái liên quan 3. routine walk nếu bước 1 đủ căn cứ để
	 * unpack thì đặt nó rồi gọi module unpack"). The slots are grouped by the step they serve; the rows that call them are in
	 * scan_pipeline.c pipeline[] (FACTS = step 1; DETECT, EXAMINE; UNWRAP..CARVE = the unpack call, its modules given step 1's view;
	 * CONTENTS = step 2; EMBED.. = step 3 and what reads it), mapped one by one in fix_pipe/one/DESIGN_3STEP.md.
	 */
	/* ---- step 1: the header (FACTS) ---- */
	/* a child's inherited description (a pack, kgenome_*_info_pack) read into the scanner's view; 0 when it is not one */
	int (*inherit)(void *view, const void *info, uint32_t len);
	/* the view the diagnose facts are read from is there (oc_diag_fact_holds) */
	int (*fact_view)(const struct kof_obj_ctx *ctx);
	/* the parse agreed (the view's `valid`) */
	int (*valid)(const struct kof_obj_ctx *ctx);
	/* a mapping of the object carries every permission bit in `want` (KOF_FACT_MAP_PERM) */
	int (*map_perm)(const struct kof_obj_ctx *ctx, uint64_t want);
	/* the object's kind for KOF_FACT_OBJ_KIND */
	uint64_t (*obj_kind)(const struct kof_obj_ctx *ctx);

	/* ---- step 2: the contents (CONTENTS, oc_contents: after the unpack call, before anything walks) ---- */
	/* gather the object's tables once (oc_tables keeps the latch): an ELF's symbol records, a PE's import table */
	void (*tables)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
	/* the static library's spans of the object (sx_lib_facts keeps the latch) */
	void (*lib_facts)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf buf);
	/* build the object's import table into the scanner (oc_pe_imports keeps the latch) */
	void (*import_table)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
	/* the format's part of the import set's request (oc_impsearch) */
	void (*impsearch_req)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, struct kgenome_impsearch_req *rq);

	/* ---- step 3: the walk and what reads it (built on the first ask, after step 2: oc_walk asks oc_contents first) ---- */
	/* build the relocation table into the scanner (sc_relocs keeps the latch) */
	void (*relocs)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b);
	/* build what the object resolves for itself into the scanner (sc_apihash keeps the latch) */
	void (*apihash)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b);
	/* the diagnose routes the format can serve (oc_diag_servable) */
	unsigned (*servable)(const struct kof_obj_ctx *ctx);
	/* register the format's readers of the walk's one decode, when the walk is made (oc_walk; E2: kgenome_diag_walk_observe) */
	void (*walk_observe)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
	/* the map of what the code does with data addresses, read from the walk's observer (c_data_xref keeps the latch); 0 when the object has none */
	int (*use_map)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);

	/* ---- the normaliser (NORMZ, a reader of step 2 and step 3) ---- */
	/* narrow the kept CODE to what the format says may not be rewritten */
	void (*keep_exec)(uint8_t *keep, uint64_t n, const struct kof_obj_ctx *ctx, const struct kof_src_region *r, uint32_t nr);
	/* every file offset of the object's description (the collapse is asked about each) */
	void (*offsets)(const struct kof_obj_ctx *ctx, kgenome_off_fn fn, void *user);
	/* the description of the view, remapped and packed: a malloc'd block the child takes, NULL when memory was refused */
	void *(*norm_img)(const struct kof_obj_ctx *ctx, const struct sx_endian *en, const struct kgenome_offmap *m, uint32_t *len);
	/* the view's symbol block */
	uint32_t (*norm_syms)(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint8_t *out, uint32_t cap);

	/* ---- the end of the unpack call (the OPEN stage) ---- */
	/* asked when nothing opened the object */
	void (*open_end)(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
};

/* The routine of a format, or NULL: a format with no routine has no PE/ELF work. */
const struct kof_scan_routine *sx_routine_of(uint8_t format);

/* The two tables, each defined in its format's file; sx_routine_of (scan_routine.c) is the one place a format picks one. */
extern const struct kof_scan_routine sx_routine_pe;
extern const struct kof_scan_routine sx_routine_elf;

#endif
