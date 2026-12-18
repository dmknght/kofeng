/*
 * objctx_int.h - what the units of the module-facing context share with each
 * other, and with nothing else.
 *
 * objctx.c used to be one file of eight thousand lines, and "nothing here decides
 * anything" had stopped being checkable: reading, child production, decompression,
 * the interpreter and the diagnose glue sat in one translation unit, every one of
 * them with a `static` helper the others reached for. The units are split by
 * WHAT THEY SERVE, and each says in its first lines what that is:
 *
 *   objctx.c         the vtable, the boundary: readers, matching, reports
 *   objctx_child.c   declaring and producing a child object
 *   objctx_decomp.c  the decoders a module asks the engine to run: the sinks and
 *                    the streaming dispatch; the rest of the family is in
 *                    objctx_decomp_{buf,text,folder,entry}.c and objctx_decrypt.c,
 *                    which share objctx_decomp.h
 *   objctx_emu.c     the interpreter a module asks the engine to drive
 *   objctx_diag.c    the diagnose analysis and the symbol block
 *   objctx_script.c  the two forms of a script
 *
 * A helper two units need is declared HERE, with the `oc_` prefix that marks it
 * as internal to this family. Nothing outside scanners/ includes this header.
 */

#ifndef KOF_OBJCTX_INT_H
#define KOF_OBJCTX_INT_H

#include "scan.h"
#include "scan_routine.h"
#include "../kofcore/kofdebug.h"

/* ---- the boundary (objctx.c) -------------------------------------------- */

/* May this scanner still put a child into the world: it has a source to
 * attach it to and no limit has stopped the object. */
int oc_can_produce(const struct kof_scanner *sc);

/* ---- declaring and producing a child (objctx_child.c, for now objctx.c) ---- */

/* Close what has been emitted as one child. 1 on success. */
int oc_rebuild_done(const struct kof_obj_ctx *ctx);
/* What the next child IS - name, kind, format, entry - and whether it is whole: the bodies of the
 * module's kof_rebuild_id and kof_rebuild_state slots, which the host's producers reach through
 * oc_rebuild_host (one path, objctx_child.c). */
int oc_rebuild_id(const struct kof_obj_ctx *ctx, const struct kof_rebuild_id_req *rq);
int oc_rebuild_state(const struct kof_obj_ctx *ctx, const struct kof_rebuild_state_req *rq);
/*
 * A child of the HOST's own making: its identity (the same request a module gives) and what only
 * the host may say - its level (enum kof_child_level; a module's is its step),
 * standing for this object, its place in this object when it is text, and KOF_XF_* bits no
 * primitive records (KOF_XF_EVALUATED). Said before the bytes; see oc_rebuild_host.
 */
struct oc_rebuild_req {
	const struct kof_rebuild_id_req *id;    /* NULL: nothing said about name, kind, format, entry */
	uint32_t level;                         /* enum kof_child_level, never KOF_LEVEL_NONE */
	uint32_t xf;                            /* KOF_XF_* the host did itself */
	uint8_t  stands_for_parent;
	const struct kof_src_place *place;      /* NULL: none */
};
int oc_rebuild_host(const struct kof_obj_ctx *ctx, const struct oc_rebuild_req *rq);
/* What a primitive did to the bytes of the child being built (KOF_XF_*, the decoder's method or 0)
 * and, when it read the parent, from where (`from` NULL: it did not): objctx_child_sink.c. */
void oc_rebuild_mark(struct kof_scanner *sc, uint32_t xf, uint32_t method, const uint64_t *from);
/* Keep or replace, when two productions of one member, place or layer meet: the table is at its head
 * (objctx_child_sink.c). 1: the new content replaces the old. */
int oc_kid_replaces(int old_partial, int new_partial);
/* A later production of a layer that has its child: put into it (OC_MERGE_INTO) or standing in its place
 * (OC_MERGE_REPLACE: the earlier was partial, the later whole) - objctx_child_same.c, the table at its head. */
#define OC_MERGE_INTO    1
#define OC_MERGE_REPLACE 2
int oc_kid_merge(struct kof_scanner *sc, uint32_t at, struct kof_objsrc *kid, uint32_t level, uint32_t xf);
/* WHICH CHILD A PUSH IS (objctx_child_same.c): its level (a module's step, a host producer's declaration;
 * KOF_LEVEL_NONE when nothing declared one), its key among this object's children (0: always new), the child
 * of the same key and level it replaces (sc->child.n: none), and the index those are found by. */
uint32_t oc_kid_level(const struct kof_scanner *sc);
uint64_t oc_kid_key(const struct kof_scanner *sc, uint32_t level);
uint32_t oc_kid_same(const struct kof_scanner *sc, uint32_t level, uint64_t key);
void oc_kid_index_put(struct kof_scanner *sc, uint32_t i);
int  oc_kid_index_grow(struct kof_scanner *sc, uint32_t nc);
/* Empty the index before the children are let go. */
void oc_kid_index_clear(struct kof_scanner *sc);
/* The emit slot: bytes the producer wrote itself (KOF_XF_WRITTEN), then oc_rebuild_write. */
int oc_rebuild_write_slot(const struct kof_obj_ctx *ctx, const void *bytes, uint32_t n);
/* Emit all of `n` bytes; 1 when every byte was taken, 0 when a limit refused. */
int oc_rebuild_write_exact(const struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n);

/* ---- the interpreter (objctx_emu.c) ---- */
uint32_t oc_emu_run(const struct kof_obj_ctx *ctx, uint32_t vouch);
/* The TREE's interpreter allowance, in instructions, from the ROOT's size and the host's
 * option (kof_scan_budget calls it); what a run may take of it and what it gives back. */
uint64_t oc_emu_tree_insn(uint64_t root_size, uint64_t host_max);
uint64_t oc_emu_afford(struct kof_scanner *sc, uint64_t own);
void oc_emu_charge(struct kof_scanner *sc, uint64_t insn);
/* The tree's interpreter allowance refused a run: counted (emu_budget_denied) and said on the object (Limit). */
void oc_emu_denied(struct kof_scanner *sc);
/* The diagnose scan's emulating routes against the tree's allowance: begin trims the
 * budget and the routes to what is left (or drops them, said), end charges what ran and
 * marks a scan that lost a route incomplete. The PE API-resolution product likewise. */
struct oc_emu_diag { uint64_t spent; int skipped; };
void oc_emu_diag_begin(struct kof_scanner *sc, struct oc_emu_diag *acct,
		       struct kgenome_budget *kb, unsigned *run);
void oc_emu_diag_end(struct kof_scanner *sc, const struct oc_emu_diag *acct,
		     struct kgenome_diag_scan *ds);
struct kgenome_diag_apihash_set *oc_emu_apihash(struct kof_scanner *sc,
		const struct kgenome_obj *gobj, kof_buf b, const struct kgenome_pe_imptab *imports);
/* The PE machine kept between the API-resolution run and the unpack run (sc->obj.emu.kept), let go. */
void oc_emu_kept_drop(struct kof_scanner *sc);
/* Takes ownership of the finished run, gathers what it produced (objctx_emu_gather.c). */
/* Routine v2 of a forced run (objctx_emu_dispatch.c, objctx_emu_rebuild.c): the case, its one dispatch, the
 * callback the emulator reports to, and the capture. */
enum oc_emu_case { OC_EMU_CASE_NONE = 0, OC_EMU_CASE_UNPACK = 1, OC_EMU_CASE_DECRYPT = 2 };
uint32_t oc_emu_dispatch(uint32_t event, int from_written, uint32_t cur, uint32_t *next);
uint32_t oc_emu_event(void *user, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev);
int      oc_emu_v2_begin(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu_events *ev);
/* An object that is not a PE or an ELF image (a raw run, objctx_emu.c): the layout its forced run's events are placed in. */
int      oc_emu_is_image(const struct kof_obj_ctx *ctx);
/* The system an object's bytes belong to (enum kgenome_emu_unp_os): a PE's Windows, an ELF's Linux, a raw object's what its producer said. */
unsigned oc_emu_os_of(const struct kof_obj_ctx *ctx);
uint32_t oc_emu_raw_layout(const struct kof_obj_ctx *ctx, kof_buf b, struct kgenome_emu_rng *out, uint32_t cap);
void     oc_emu_v2_end(struct kof_scanner *sc);
/* The behaviour profile of a forced run (objctx_emu_obs.c): made with the run's events, closed when it is released,
 * the object's profiles let go with the object. */
int      oc_emu_obs_begin(struct kof_scanner *sc, struct kgenome_emu_events *ev);
void     oc_emu_obs_end(struct kof_scanner *sc);
void     oc_emu_obs_drop(struct kof_scanner *sc);
/* The scan points of a forced run (objctx_emu_obs.c): an image, code run outside the object's image. Dummies today. */
struct oc_emu_scan_point {
	uint64_t seq, insn;
	uint64_t pc, src;               /* the first instruction run there and where control came from (0: not a branch, or at release) */
	uint64_t va, span;              /* the region (allocation, stack; 0 when nobody described it), or at release the image run */
	uint32_t subkind, flags, region;
	uint32_t at_release;            /* 1: found in the released run's written memory (oc_emu_rebuild), not told during the run */
};
void oc_emu_scan_image(struct kof_scanner *sc, const struct oc_emu_scan_point *pt);
void oc_emu_scan_code(struct kof_scanner *sc, const struct oc_emu_scan_point *pt);
uint32_t oc_emu_rebuild(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu *e,
			const struct kgenome_emu_unp_report *rep);
uint8_t *oc_emu_image_extras(const struct kof_obj_ctx *ctx, struct kof_scanner *sc, struct kgenome_emu *e, uint64_t base,
			     kof_buf img, uint64_t *out_n);
uint32_t oc_emu_gather(const struct kof_obj_ctx *ctx, struct kof_scanner *sc,
		       struct kgenome_emu *e, struct kgenome_emu_unp_report rep);
int oc_emu_region(const struct kof_obj_ctx *ctx, uint32_t i,
			uint64_t *va, uint64_t *len, uint32_t *kind);
uint32_t oc_emu_region_read(const struct kof_obj_ctx *ctx, uint32_t i,
				  uint64_t off, uint8_t *out, uint32_t n);
void oc_emu_set_reg(const struct kof_obj_ctx *ctx, uint32_t gpr,
			  uint64_t value);
void oc_emu_set_ip(const struct kof_obj_ctx *ctx, uint64_t va);
uint32_t oc_emu_api_returns(const struct kof_obj_ctx *ctx, const char *name,
			    uint64_t ret);
uint32_t oc_emu_patch(const struct kof_obj_ctx *ctx, const uint8_t *find,
		      const uint8_t *rep, uint32_t n);
uint32_t oc_emu_write(const struct kof_obj_ctx *ctx, uint64_t va,
			    const uint8_t *bytes, uint32_t n);
int oc_rebuild_take(const struct kof_obj_ctx *ctx, uint32_t i);
int oc_rebuild_opened(const struct kof_obj_ctx *ctx);
uint32_t oc_api_resolved(const struct kof_obj_ctx *ctx, uint32_t i,
			 char *dll, uint32_t dll_cap, char *fn,
			 uint32_t fn_cap);
uint32_t oc_sym_import(const struct kof_obj_ctx *ctx, const char *dll,
		       const char *fn);

/* ---- shared helpers (objctx.c) ---- */
uint64_t oc_scan_room(const struct kof_scanner *sc);
uint64_t oc_rebuild_write_all(const struct kof_obj_ctx *ctx, const uint8_t *p,
			 uint64_t n);
/*
 * THE THREE WAYS AN OBJECT IS SAID TO BE CUT, each with the place that said it. The macros
 * pass __FILE__ and __LINE__ so a `make DEBUG=1` run prints one "[cut] file:line ..." line
 * for every report - the list of what a bound took from this object, without a debugger -
 * and a release build carries no string (KOF_TRACE compiles to nothing; the two arguments
 * are the only cost, and only at a place that is already the slow path of a refusal).
 * OC_LIMIT adds the reason in words, for a report that has no other name.
 */
void oc_scan_capped_at(struct kof_scanner *sc, uint32_t reason, const char *file, int line);
void oc_scan_limit_at(struct kof_scanner *sc, const char *file, int line);
void oc_scan_broken_at(struct kof_scanner *sc, uint32_t reason, const char *file, int line);
void oc_scan_damaged(struct kof_scanner *sc);
#define oc_scan_capped(sc, reason) oc_scan_capped_at((sc), (reason), __FILE__, __LINE__)
#define oc_scan_limit(sc)          oc_scan_limit_at((sc), __FILE__, __LINE__)
#define oc_scan_broken(sc, reason) oc_scan_broken_at((sc), (reason), __FILE__, __LINE__)
/*
 * AN ENTRY'S OWN BOUND IS NOT THE TREE'S. A child that exceeds its own object cap or
 * its declared-ratio clamp is CUT: the bytes decoded so far are its content and it
 * carries LIMIT itself (kof_src_cut), the entry is counted in limit_hits, and the
 * parent's loop goes on to the next entry. Only a bound of the whole tree - the
 * produced-bytes budget, the resident ceiling, the child quota, the window allowance,
 * an allocation - is sticky (oc_scan_broken: `stop`) and ends the walk, and says so.
 * When nothing of the entry was kept there is no child to carry it, and the PARENT
 * reports it (oc_scan_limit: a report, no control flow).
 */
enum { OC_REFUSE_CUT = 1, OC_REFUSE_CUT_OPENED = 2 };
void oc_entry_cut(struct kof_scanner *sc);
void oc_entry_cut_close(const struct kof_obj_ctx *ctx);
void oc_entry_begin(struct kof_scanner *sc);
/*
 * A LIB STATUS, SAID ON THE OBJECT: a bound cut what the lib answered (kgenome_status_is_cut:
 * truncated, over budget, no memory), so the object reads as limited, once. For a product the
 * engine itself reads (the function set, the PE imports, the view's remapped functions). A
 * product only a diagnose reads is said by kof_scan_incomplete, and only when one asked (BE-5).
 */
#define oc_status_said(sc, st) do { if (kgenome_status_is_cut(st)) oc_scan_limit(sc); } while (0)
#define OC_LIMIT(sc, why) do { KOF_TRACE("[cut] %s:%d %s\n", __FILE__, __LINE__, (why)); oc_scan_limit(sc); } while (0)
/* A [mem] line of the scanner (kofdebug.h KOF_MEM_TRACE, DEBUG builds only): the step, then the tree's ledger: what it holds, its peak, its ceiling. */
#define OC_MEM(sc, fmt, ...) KOF_MEM_TRACE(fmt " | ledger=%llu ledger_peak=%llu ledger_max=%llu", __VA_ARGS__, (unsigned long long)(sc)->ledger.resident, \
					   (unsigned long long)(sc)->st.peak_resident, (unsigned long long)(sc)->ledger.resident_max)

/* ---- the diagnose analysis and symbols (objctx_diag.c) ---- */
const uint8_t *oc_graph(const struct kof_obj_ctx *ctx, uint32_t *nbytes);
/* The capabilities the loaded diagnoses name (their nodes' and their sequences'), for the node table's keep rule; NULL / 0 when none or refused (objctx_diag_query.c). */
uint16_t *oc_diag_keep_caps(struct kof_scanner *sc, uint32_t *n);
/* The object's walk holder, empty until a reader fills it (objctx_diag.c): the gate keeps the walk's entry phase on it (objctx_emu.c). */
struct kgenome_diag_walk *oc_walk_holder(struct kof_scanner *sc);
/* The routes the object's walk runs while it is made (E22, S4: objctx_diag_route.c), registered by oc_walk before the walk is made. */
void oc_walk_routes(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kgenome_elf_relocs *relocs);
/* Registers the host's collector of the walk's decode (kof_scan_option.on_insn) on the walk being made; nothing when the host gave none. */
void oc_walk_host(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
/* Tells the host (kof_scan_option.on_insn_done) whether what it was given is the whole decode of this object; nothing when it gave no callback. */
void oc_walk_host_done(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
const uint8_t *oc_syms(const struct kof_obj_ctx *ctx, uint32_t *nbytes);
/* The functions of the object, built once - see funcs.h. Never NULL. */
const struct kgenome_func_set *oc_funcs(const struct kof_obj_ctx *ctx);
/* The strings observer of the walk (objctx_strings.c): registered by oc_walk before the walk is made; at the walk's end it says the run it still holds. */
void oc_strings_register(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_strings_end(struct kof_scanner *sc);
/* The strings the instructions of one function named first are read and declared (owner 2026-12-10): called by the similarity feed after it has signed that function, with the end of its extent. */
void oc_strings_function(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint64_t end);
/* The table of places the observer recorded, given back (the end of the walk gives it back too; this is for an object that ends without one). */
void oc_strings_drop(struct kof_scanner *sc);
/* THE STATIC LIBRARY'S CODE (objctx_libcode.c, celllysis/libcode.h): the object's case chosen when its walk is made, and the declaration once the function table has made the ownership of the blocks (funcs_of). */
void oc_libcode_choose(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_libcode_declare(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
/* The ranges a module declared as decrypted, read as strings and declared (once per object, the EMBED stage). */
void oc_strings_patches(struct kof_scanner *sc, struct kof_obj_ctx *ctx);
/* A script's islands (celllysis/script_islands.h), made with its function table on the first ask (objctx_diag.c); NULL for any other
 * object, or one whose islands the ledger could not hold. oc_script_islands_drop gives them back at the end of the object. */
struct kgenome_script_islands;
const struct kgenome_script_islands *oc_script_islands(const struct kof_obj_ctx *ctx);
/* Make a script's function table (into sc->obj.sym.funcs) and its islands (sc->obj.sym.isl) from one lex: objctx_script_parts.c. */
void oc_script_parts(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_script_islands_drop(struct kof_scanner *sc);
/* The metadata entropy cache of the object (objctx_diag_form.c): given back to the ledger and freed at the end of the object. */
void oc_meta_drop(struct kof_scanner *sc);
/* The allocator of what a stage charges to the scanner's ledger for the object (the signing's graph): refused when the object's share has no room. */
void *oc_cfg_alloc(void *user, size_t n);
void oc_cfg_release(void *user, void *p, size_t n);
int oc_diag(const struct kof_obj_ctx *ctx, uint16_t id);
int oc_diag_share(const struct kof_obj_ctx *ctx, uint16_t cap,
			uint16_t a, uint16_t b);
int oc_diag_str(const struct kof_obj_ctx *ctx, uint16_t id,
			   const char *name);
/* The same three questions with the diagnose named by its full 32-bit id - see
 * diag32 in struct kof_content. */
int oc_diag32(const struct kof_obj_ctx *ctx, uint32_t id);
int oc_diag_share32(const struct kof_obj_ctx *ctx, uint16_t cap,
		    uint32_t a, uint32_t b);
int oc_diag_str32(const struct kof_obj_ctx *ctx, uint32_t id, const char *name);

/* ---- the boundary (objctx.c) ---- */
static inline struct kof_match_ctx *oc_mc(const struct kof_obj_ctx *ctx)
{
	return &kof_scan_of(ctx)->match.m;
}

/* The PE's import directory, walked once for the object and kept by the scanner
 * (objctx_diag.c). Every reader of it - the symbol block, the PE diagnose, the
 * API-hash run and the emulator's IAT - takes this one table. */
struct kgenome_pe_imptab;
/* The object's import set, made once at step 2 (oc_contents, objctx_diag.c); oc_impsearch_drop gives it back with the object (not a view's: borrowed). */
const struct kgenome_impsearch *oc_impsearch(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_impsearch_drop(struct kof_scanner *sc);
/* The object's tables, gathered once (objctx_tables.c: an ELF's symbol records, a PE's import table), put on ctx->obj.tables and returned (NULL:
 * none, or a PE, whose table is oc_pe_imports'); asked at step 2 (oc_contents). oc_tables_drop gives them back with the object. */
const struct kgenome_elf_tables *oc_tables(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
/* STEP 2, THE CONTENTS, one entry (objctx_tables.c): the tables, the import set, the library spans, each latched; the CONTENTS row runs it, and the
 * walk asks it first when it is built before that row. */
void oc_contents(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_tables_drop(struct kof_scanner *sc);
const struct kgenome_pe_imptab *oc_pe_imports(struct kof_scanner *sc,
					  const struct kof_obj_ctx *ctx);

/* ---- decoders (objctx_decomp*.c, objctx_decrypt.c) ---- */
uint64_t oc_unpack(const struct kof_obj_ctx *ctx, uint32_t method,
			 uint64_t off, uint64_t len, uint64_t out_hint);
/* A range of the object, decrypted with a cipher a module named - see
 * kofmod/kofdecode.h. The first produces; the second fills the caller's buffer. */
uint64_t oc_decrypt(const struct kof_obj_ctx *ctx, const struct kof_capsid *c,
		    uint64_t off, uint64_t len);
uint32_t oc_decrypt_peek(const struct kof_obj_ctx *ctx, const struct kof_capsid *c,
			 uint64_t off, uint64_t len, void *out, uint32_t cap);
uint32_t oc_capsid_apply(const struct kof_capsid *c, const void *in, uint32_t n,
			 void *out, uint32_t cap);
uint32_t oc_unpack_peek(const struct kof_obj_ctx *ctx, uint32_t method,
			      uint64_t off, uint64_t len, void *out,
			      uint32_t cap);
uint64_t oc_unpack_entry(const struct kof_obj_ctx *ctx, uint32_t method,
			       uint32_t index, uint64_t out_hint);
uint64_t oc_unpack_chain(const struct kof_obj_ctx *ctx, uint32_t index);
/* The walk behind kof_zip_next / kof_pdf_next (scan_facts.c). */
const void *oc_view_next(const struct kof_obj_ctx *ctx, uint32_t *cursor);
/* What a range of the object holds once decrypted, for its view (scan_norm_patch.c) - see norm_patch in kofcontent.h. */
int oc_norm_patch(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, const void *bytes, uint32_t n);

/*
 * THE OBJECT'S STORE (objctx_store.c, sc->store): ONE request a submission, checked, copied once and charged. 1 kept (or, for a
 * kind kept once, already held), 0 refused - a refusal the ceiling made is said (OC_LIMIT), one the record's own shape made is traced.
 */
struct kof_store_rec {
	uint8_t kind;                   /* enum kof_store_kind */
	uint64_t off, len;              /* the object's range; 0, 0 for a kind with no place */
	const void *value;              /* copied once into the pool; NULL when n is 0 */
	uint64_t n;
	const void *tail;               /* optional second part, copied right after `value` in the same row: a value made of two
					 * strings (IMPORT "dll\0fn\0") is stored without the caller first copying them together */
	uint64_t n_tail;
};
int oc_store_submit(const struct kof_obj_ctx *ctx, const struct kof_store_rec *r);
void oc_store_reset(struct kof_scanner *sc);
void oc_store_free(struct kof_scanner *sc);
/* Reading: the rows of one kind in the order they were kept, and a row's value (valid until the next oc_store_submit, oc_store_reset or
 * oc_store_free: a submission may move either buffer; see LIFETIME at struct kof_scan_store). */
static inline uint32_t oc_store_n(const struct kof_scanner *sc, enum kof_store_kind k)
{
	return sc->store.tab[k].n;
}
static inline const struct kof_store_row *oc_store_row(const struct kof_scanner *sc, enum kof_store_kind k, uint32_t i)
{
	return &sc->store.tab[k].r[i];
}
static inline const uint8_t *oc_store_value(const struct kof_scanner *sc, const struct kof_store_row *r)
{
	return sc->store.pool + r->at;
}

/* ---- shared helpers (objctx.c) ---- */
void oc_scan_release(struct kof_scanner *sc, uint64_t produced);
uint32_t oc_broken_of_status(enum kuncoat_status st);
void oc_rebuild_broken(const struct kof_obj_ctx *ctx, uint32_t reason);
int oc_rebuild_write(const struct kof_obj_ctx *ctx, const void *bytes, uint32_t n);

/* ---- memory ceiling (objctx.c) ---- */
void oc_scan_charge_(struct kof_scanner *sc, uint64_t n);

/* The names quota (KOF_SCAN_NAMES): take `n` bytes of it, 0 when they do not fit; give
 * them back (saturating). The _cb spelling is the one a source holds for its label
 * (kof_src_label_account), for the reason oc_scan_release_cb exists. */
int  oc_names_take(struct kof_scanner *sc, uint64_t n);
void oc_names_give(struct kof_scanner *sc, uint64_t n);
void oc_names_give_cb(void *sc, uint64_t n);

/* Charge the memory ceiling (the scanner's resident total and its peak). */
#define scan_charge(sc, n) oc_scan_charge_((sc), (n))

/* ---- what a script puts its own literals through (objctx_script_dec.c) ---- */
struct oc_script_dec;           /* the decode state of one script object: opaque */
struct oc_script_form_req {
	uint32_t       lang;    /* enum kgenome_textual_lang_id */
	const uint8_t *in;
	uint32_t       n;
	uint8_t       *out;     /* `cap` bytes, at least KGENOME_TEXTUAL_FORM_CAP(n) */
	uint64_t       cap;
	uint8_t        fragment;        /* code with no opening tag */
	struct oc_script_dec *dec;      /* NULL: no literal is decoded */
};
uint64_t oc_script_dec_room(const struct kof_scanner *sc, uint64_t n);
/*
 * What a script computes, written where it was computed (objctx_script_consts.c): the number of right sides replaced, with the text in
 * `*text` (malloc'ed, `*text_n` bytes, `*charged` to give back with oc_scan_release) - or 0 and nothing allocated.
 */
/* Does the engine write what a script of this language computes where it was computed: the lib's evaluator reads the language and its row has a `quote`. */
int oc_script_consts_serves(uint32_t lang);
uint32_t oc_script_consts(struct kof_scanner *sc, uint32_t lang, kof_buf b, uint8_t **text, uint32_t *text_n, uint64_t *charged);
/*
 * THE SCAN OF A SCRIPT'S TEXT, ONE FOR THE NAMES, THE CONSTANTS AND THE GRAPH (objctx_textscan.c).
 *
 * oc_syms_build builds the symbol block of an object (a script's from from the names the one scan told (making the scan when no stage has); oc_text_consts hands the constants stage
 * what the same scan collected, and oc_text_take gives the diagnose stage its graph - NULL unless it is for this very text (the buffer, its length and its language), when
 * that stage scans for itself. kof_scan_text_drop frees what is held.
 */
struct oc_consts;
uint32_t oc_syms_build(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kgenome_pe_imptab *imp, uint32_t *passes);
struct oc_consts *oc_text_consts(struct kof_scanner *sc, uint32_t lang, kof_buf b);
int oc_text_eval_cut(const struct kof_scanner *sc);
struct kgenome_diag_scan *oc_text_take(struct kof_scanner *sc, uint32_t lang, kof_buf b);
/*
 * EVERY ISLAND THE SAME SCAN RESOLVED (phenotype/diag_scan.h's kgenome_diag_text_island_set: a call's
 * argument the evaluator followed through a variable, a wrapper or a join to a constant an eval()/
 * create_function() RUNS - diag_text_walk.c's layer_of_call), when the constants were asked for
 * (deep): the SAME walk oc_text_consts already made, asked for what it also kept - no second walk.
 * NULL when nothing was asked, nothing was found, or the scan could not be made at all.
 */
const struct kgenome_diag_text_island_set *oc_text_islands(struct kof_scanner *sc, uint32_t lang, kof_buf b);
/* the constants collector (objctx_script_consts.c): the callbacks of the scan's on_const and on_head, the collector they fill and its release */
struct oc_consts *oc_consts_new(struct kof_scanner *sc, uint32_t lang, uint64_t n);
void oc_consts_free(struct oc_consts *c);
void oc_consts_on_const(void *u, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n);
void oc_consts_on_head(void *u, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n);
struct oc_script_dec *oc_script_dec_new(struct kof_scanner *sc, uint32_t lang, uint64_t room);
void oc_script_dec_end(struct oc_script_dec *d);
uint32_t oc_script_form(const struct oc_script_form_req *rq, uint32_t *n_dec);

/* ---- the interpreter, vtable entries (objctx_emu.c) ---- */
void oc_rebuild_oep_range(const struct kof_obj_ctx *ctx, uint64_t rva,
			uint64_t len);
uint64_t oc_emu_reg(const struct kof_obj_ctx *ctx, uint32_t gpr);
uint32_t oc_emu_read(const struct kof_obj_ctx *ctx, uint64_t va,
			   uint8_t *out, uint32_t n);
void oc_emu_watch_insn(const struct kof_obj_ctx *ctx,
			     const uint8_t *bytes, uint32_t n, uint32_t len);
void oc_emu_slice(const struct kof_obj_ctx *ctx, uint64_t insn);
uint32_t oc_emu_stop(const struct kof_obj_ctx *ctx);
uint32_t oc_emu_resume(const struct kof_obj_ctx *ctx);

/* ---- child production, vtable entries (objctx_child.c) ---- */
int oc_rebuild_window(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len);
void oc_rebuild_supersedes(const struct kof_obj_ctx *ctx);
int oc_rebuild_section(const struct kof_obj_ctx *ctx, const char *name,
		     uint64_t rva, uint64_t vsize, uint32_t perm,
		     uint32_t flags);
int oc_rebuild_reset(const struct kof_obj_ctx *ctx);
uint32_t oc_rebuild_read(const struct kof_obj_ctx *ctx, uint64_t off,
				void *out, uint32_t cap);
int oc_rebuild_poke(const struct kof_obj_ctx *ctx, uint64_t off,
			   const void *bytes, uint32_t n);
void oc_rebuild_build(const struct kof_obj_ctx *ctx, const char *build);
uint64_t oc_rebuild_layout_of_image(const struct kof_obj_ctx *ctx);
int oc_rebuild_import(const struct kof_obj_ctx *ctx, const char *dll,
		    const char *fn, uint32_t ordinal, uint64_t iat_rva);
uint64_t oc_rebuild_import_bytes(const struct kof_obj_ctx *ctx);
int oc_rebuild_import_at(const struct kof_obj_ctx *ctx, uint64_t rva);
uint64_t oc_sec_span(const struct kof_scanner *sc);
int oc_rebuild_image(const struct kof_obj_ctx *ctx);
uint64_t oc_rebuild_gather(const struct kof_obj_ctx *ctx, uint32_t mask, uint64_t cap);
int oc_rebuild_derive(const struct kof_obj_ctx *ctx);
void oc_rebuild_want(const struct kof_obj_ctx *ctx, uint32_t want,
			 uint32_t level);
/* The next child's own image description (format, arch, subtype, entry, its header as a malloc'd block the child TAKES (`*img` is NULL after) - see
 * kof_src_declare_desc, sx_inherit_image. */
void oc_rebuild_desc(const struct kof_obj_ctx *ctx, uint8_t fmt, uint8_t arch, uint8_t subtype,
		   uint64_t entry_off, void **img, uint32_t img_len);
int oc_rebuild_entry_point(const struct kof_obj_ctx *ctx, uint64_t rva);
int oc_rebuild_dir(const struct kof_obj_ctx *ctx, uint32_t idx,
		       uint64_t rva, uint64_t size);
int oc_rebuild_at(const struct kof_obj_ctx *ctx, uint64_t off);
void oc_rebuild_as(const struct kof_obj_ctx *ctx, uint8_t fmt,
			uint8_t arch, uint64_t base);

/* ---- child production (objctx_child.c) ---- */
void oc_pend_clear(struct kof_scanner *sc);
void oc_pend_crc(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, int coded);
int oc_pend_regions(struct kof_scanner *sc, uint32_t need);

/* ---- what the units of the child family share (objctx_child*.c) ---- */
/*
 * The largest single emit accepted.
 *
 * A decompressor works from lengths written in the file it is decompressing, and a
 * wrong one is the normal hostile case rather than a bug: an entry that declares a
 * gigabyte and holds a kilobyte. The host cannot see how big the module's own
 * buffer is, so it cannot check that the pointer is good for the length - but it
 * can refuse a length no honest caller has, which turns "read a gigabyte from a
 * kilobyte buffer" into a refusal at the first call.
 *
 * A module with more than this to hand over calls again. That is not a burden: a
 * decompressor already works a window at a time.
 */
#define EMIT_MAX (1u << 20)

int oc_child_is64(const struct kof_obj_ctx *ctx);
int oc_kid_push(struct kof_scanner *sc, struct kof_objsrc *kid);
void oc_scan_release_cb(void *sc, uint64_t produced);
/* What one collected child costs besides its bytes (its record and its row in sc->child), charged to the
 * resident ceiling when it is pushed - see kid_charge, objctx_child_sink.c. */
uint64_t oc_kid_cost(void);
void oc_diag_trim(struct kof_scanner *sc);
/* The codemap's and transfers' tables of the walk, given back at the end of the object's pipeline (objctx_diag.c). */
void oc_diag_tables_drop(struct kof_scanner *sc);
/* THE ACCOUNT A LEDGER OF THE LIB TELLS (kgenome_ledger.account, kgenome_budget.led_account): `user` is the scanner, a charge or a release of
 * its ceiling as the lib's ledger takes or gives back (the walk, the diagnose scan, the text scan: one carrier each, their own ledger). */
void oc_ledger_account(void *user, uint64_t n, int give);
/* The object's ledger for the lib's tables (objctx_diag.c, RP-L1). */
struct kgenome_ledger *oc_obj_led(struct kof_scanner *sc);
int oc_sink_spill(struct kof_scanner *sc);
/* objctx_spill.c: where a big object goes, and what happens when that place is not there. */
int oc_spill_usable(struct kof_scanner *sc);
int oc_spill_peek(struct kof_scanner *sc);
void oc_sink_reserve(struct kof_scanner *sc, uint64_t n);
int oc_sink_adopt(struct kof_scanner *sc, uint8_t *mem, size_t cap, size_t n, uint64_t held);
int oc_spill_open(struct kof_scanner *sc);
int oc_spill_write(struct kof_scanner *sc, const void *p, uint64_t n);
int oc_spill_file_open(void *scanner);
int oc_spill_file_write(void *scanner, int fd, const void *p, uint64_t n);
void kof_scan_spill_hook(struct kof_scanner *sc, const struct kof_spill_io *io);
/* The account of what is in a spill file: the host provider's disk account when one is set
 * (kscan_set_spill), else the memory ledger (objctx_spill.c). */
void oc_spill_charge(struct kof_scanner *sc, uint64_t n);
void oc_spill_release(struct kof_scanner *sc, uint64_t n);
void oc_spill_release_cb(void *sc, uint64_t n);
uint64_t oc_spill_room(const struct kof_scanner *sc);

/* ---- what the emulator units share (objctx_emu*.c) ---- */
/*
 * Hand one recovered image to the sink. Emitted in pieces because oc_rebuild_write takes
 * a uint32 length and refuses anything over EMIT_MAX - a decompressor already
 * works a window at a time and so does this.
 */
/*
 * ---- ONE OBJECT OUT OF A RUN, NOT A HANDFUL --------------------------------
 *
 * A run leaves two kinds of thing behind: the IMAGE a stub assembled, and
 * SURPLUS - pages it decompressed into the heap, made executable, or simply
 * wrote. Handing each one over separately is what produced the rows of
 * anonymous blobs beside the file: `emu:image@0x400000`, `emu:exec@0x20002000`,
 * `emu:written@...`, each re-parsed from nothing by whoever looked at it.
 *
 * They are one program. So the image is reconstructed and the surplus is folded
 * into it as EXTRA SECTIONS past its end - each keeping the guest address it
 * was lifted from, in its name, because that is the only thing tying it back to
 * where the run put it. One child, one section table, one thing to look at.
 *
 * AND WHEN THERE IS NO IMAGE, THE SURPLUS IS STILL WORTH HAVING. A stub that
 * never assembles a PE - a shellcode decoder, a packer that runs its payload
 * from the heap - leaves only surplus, and that is then the result rather than
 * a leftover. It goes out raw, one child per region, which is what this did for
 * everything before the reconstruction existed.
 */
/* KNOWN DEFECT EMUUNI-D4 (2026-11-25, R) [sev M]: the tables of one run's output are fixed counts, not the input's.
 * EMU_EXTRA_MAX 32 here, KOF_EMU_RGN_MAX 64 (scan_types.h), EH_MAX 64 (kofmod/emu_harvest.h). Trigger: a run that
 * leaves more regions than the count. Effect: the rest is cut (said as KOF_BROKEN_LIMIT) by a number that follows
 * no input or ledger (rule 4). Reproducer: none on the corpora (R). Fix: grow the tables with kof_tab_grow, charged
 * to the scanner's ledger, so the ledger is the only bound. */
#define EMU_EXTRA_MAX 32u

struct emu_extra {
	const uint8_t *p;       /* the emulator's bytes (a snapshot or a run buffer): borrowed, valid until it is freed */
	uint64_t       n, va;
	int            code;
};

/* ---- what the diagnose units share (objctx_diag*.c) ---- */
void oc_diag_ready(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
/* The routines of the diagnose scan diagnose `d` may run on this object (objctx_diag_route.c); zero: the object has nothing for it. */
unsigned oc_diag_routes(const struct kof_diag *d, const struct kof_obj_ctx *ctx);
/* The routines this object's FORMAT can serve, no diagnose asked (objctx_diag_route.c): the other half of oc_diag_routes. */
unsigned oc_diag_servable(const struct kof_obj_ctx *ctx);
/* The routines an author's list is made by: oc_diag_servable and EMULATE for a binary (objctx_diag_route.c). */
unsigned oc_diag_author_routes(const struct kof_obj_ctx *ctx);
/* Does diagnose `i` pass this object's gate (objctx_diag.c, diag_gates: the signs it needs are present, its routes are served). */
int oc_diag_gate_open(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t i);
/* The routes of a diagnose scan of this object: the union over the open gates, all the format serves with `author`, the lineage with the routes that
 * make nodes (oc_diag_ready runs it); and its bound before the walk is made, `author` being "a form could defer" (objctx_diag_route.c). */
unsigned oc_diag_run_of(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, int author);
unsigned oc_diag_run_bound(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);

/*
 * THE GATE OF A SIGNATURE (objctx_diag_gate.c): KOF_FACT_ANOMALY and KOF_FACT_NUCLEO, each YES, NO or UNKNOWN
 * (enum kof_gate_state). oc_diag_gate_shape answers an anomaly condition (asked with the object's shape, by
 * oc_diag_when_met); oc_diag_gate_defer says form diagnose `i`, whose expression answered yes, states a nucleo condition and
 * so waits for the analysis (and asks for it); oc_diag_gate_settle, at the ANALYSE stage, answers every form that waits;
 * oc_diag_gate_report fills a report's per-condition states.
 */
uint64_t oc_obj_anomalies(const struct kof_obj_ctx *ctx, uint8_t *fmt);
uint8_t oc_diag_gate_shape(const struct kof_obj_ctx *ctx, uint16_t fact, uint64_t val);
int oc_diag_gate_pass(uint8_t state);
/* ONE CONDITION ON A FACT the engine publishes (KOF_DIAG_HAS_ATTRB, and a form's fact leaf: pack/diagform.h): 1 when the object
 * holds it, 0 when it does not or has no answer (objctx_diag_gate.c). The gate and the fact leaf read this one function. */
int oc_diag_fact_holds(const struct kof_obj_ctx *ctx, uint16_t fact, uint64_t want);
/* THE SYMBOL BLOCK A FACT READS (a count of imports or exports): the scanner's (oc_syms, built once per object) for an ELF or a PE in a
 * scan, NULL otherwise. The one rule of the gate's fact and a metadata block's count (objctx_diag_gate.c). */
const uint8_t *oc_fact_syms(const struct kof_obj_ctx *ctx, uint32_t *n);
/* A module's kof_meta(): the words read by the leaf's one reader (kof_dsrc_query_of) and answered by the engine's one query
 * (kof_meta_query), as a diagnose's KOF_META leaf is (objctx_diag_form.c). */
int oc_meta_query(const struct kof_obj_ctx *ctx, const char *const *words, uint32_t n);
int oc_diag_gate_defer(struct kof_scanner *sc, uint32_t i);
/* Does form diagnose `d` state a nucleo condition, so its gate waits for the analysis (objctx_diag_gate.c). */
int oc_diag_gate_waits(const struct kof_diag *d);
/* Could a form diagnose ask for the analysis of this object with the author's routes (objctx_diag_form.c): read before the walk is made. */
int oc_diag_form_may_defer(const struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_diag_gate_settle(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
void oc_diag_gate_report(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t i, struct kof_diag_report *out);

/*
 * THE TEXT ROUTE (objctx_diag_text.c). A script is read by its lexer and not as an object model, so it has its own pieces of the
 * diagnose stage: whether the route can read this object, which capability a name of its symbols is, and the scan.
 */
int oc_text_served(const struct kof_obj_ctx *ctx);
uint16_t oc_name_cap(const struct kof_obj_ctx *ctx, const char *name);
struct kgenome_diag_scan *oc_diag_scan_text(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b,
					    struct kgenome_budget *kb, enum kgenome_status *refused);
void oc_diag_demand(struct kof_scanner *sc);
/* THE DETECTION FORMS (objctx_diag_form.c): a diagnose whose record carries KDIG_SEC_FORM is answered here and nowhere in the
 * analysis of the code. oc_diag_forms asks every form diagnose of one stage (sim 0: the string matchers, at DETECT; 1: the
 * similarity matchers, at SIMILAR) that is read and whose shape this object has; oc_diag_form_hit reads an answer;
 * oc_diag_used and oc_diag_when_met are the two questions the graph's gate asks too (objctx_diag.c, objctx_diag_gate.c), one definition. */
void oc_diag_forms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, int sim, struct kof_result *out);
int oc_diag_form_hit(const struct kof_scanner *sc, uint32_t i);
/* The markers and blocks of a MATCHED form, where they are (scan_explain.c): the report's third level, filled only for a report. */
void oc_explain_parts(const struct kof_obj_ctx *ctx, uint32_t i, struct kof_diag_report *out);
int oc_diag_form_ask(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t i);
int oc_diag_used(const struct kof_scanner *sc, const struct kof_diag *d);
int oc_diag_when_met(const struct kof_obj_ctx *ctx, const struct kof_diag *d);
/* 1: this object can never ask diagnose `d` (nothing reads it, or its format or architecture condition fails); 0: it may. */
int oc_diag_ruled_out(const struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kof_diag *d);
/* One marker in one mask, for a caller that is not a module (objctx.c; the module's kof_find_str is the same search). */
int oc_find_str_mask(const struct kof_obj_ctx *ctx, uint32_t mask, const struct kof_str_ent *e, const uint8_t *bytes);
/* Which diagnose was called, in one greppable line (objctx_diag_trace.c). */
void oc_diag_trace_scan(struct kof_scanner *sc);
void oc_diag_trace_ask(struct kof_scanner *sc, uint32_t i);

/* An allowance for a lib's ledger or budget from the room left: a lib reads 0 as NO LIMIT (kgenome_ledger, kgenome_budget.max_bytes), so an empty room is
 * one byte, which refuses everything (ROOM0, 2026-12-01: a scan given 0 bytes ran unbounded and found a verdict under a 1 KiB ceiling). */
static inline uint64_t oc_lib_allow(uint64_t room)
{
	return room ? room : 1u;
}

/* What the scanner keeps across objects, charged to the engine's budget once (objctx_child.c, MEM-2): a buffer taken and given, a kept buffer's
 * growth, and its charge given back. */
void *oc_keep_take(struct kof_scanner *sc, size_t n, int zero);
void oc_keep_give(struct kof_scanner *sc, void *p, size_t n);
void oc_kept_grew(struct kof_scanner *sc, uint64_t was, uint64_t now);
void oc_kept_give(struct kof_scanner *sc, uint64_t n);

#endif /* KOF_OBJCTX_INT_H */
