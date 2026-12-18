/*
 * objctx_diag_form.c - the detection forms of the diagnoses (KDIG_SEC_FORM, pack/diagform.h): what a signature's kof_scan
 * used to compute, answered for a diagnose.
 *
 * A FORM IS ANSWERED BY THE FUNCTIONS THE ENGINE ALWAYS ASKED, not by a second matcher. A marker is searched in its
 * region mask by the same extents and the same pattern matcher a module's kof_find_str uses (oc_find_str_mask, objctx.c),
 * a marker at an offset by kof_match_at, a block by the similarity set's kof_mutation_pct - the very set the packs'
 * blocks are in (a form's blocks are numbered after theirs: kof_form.blk_base). What is written here is the expression
 * over the answers and WHEN each is asked.
 *
 * WHEN. A STRING overlay needs all the values of this object, including
 * those produced by SCRIPT. That stage settles its form. For physical
 * regions, a form of string matchers is asked at the DETECT stage, after the modules (the object in hand, the modules' own
 * searches already made); a form with a similarity matcher at the SIMILAR stage, which is the object the chain scores (a
 * block is cut from the normalised view, so a parent that has a view is not scored - scan_pipeline.c, st_similar), its
 * string matchers searched there too: a form of strings and blocks is asked of the object its blocks are scored in, and
 * not of a parent the chain does not score (the scope of mixing them, owner 2026-11-26). A fact or anomaly leaf, and a metadata
 * query (kof_meta_query: fx_leaf), is asked with the rest of its form. A diagnose is
 * asked at most once per object: `fdone` says it was, `fhit` what it came to, both wiped with the object. A matcher is
 * answered once per object however many leaves of the expression name it, and the expression short circuits like the
 * C operators it spells, so a marker no leaf needs is not searched.
 *
 * WHAT IS NOT ASKED. A diagnose no verdict and no rule reads (oc_diag_used) and one whose shape (the target format and
 * subtype, the conditions it declared: oc_diag_when_met) this object does not have. A module that asks for a form
 * diagnose through kof_diag reads the answer of the stage that has run (strings are asked on demand; a similarity form
 * is read once the SIMILAR stage has scored the object - before it, it reads "no", it is not scored yet).
 */

/*
 * DESIGN UNDER DISCUSSION (owner 2026-11-27), nothing below is built. Every factor is written here as the basis for the
 * next decision; the owner's words are quoted, the rest is the coordinator's reading.
 *
 * 1. CONDITIONS READ LIKE C AT THE LEVEL OF LOGIC. Owner: "condition blocks sẽ giống C code ở level biểu thị logic ...
 *    if ( section_count == N) { <logic X> } hoặc là if (section_count == N) and (something == M) ... phải biểu thị được
 *    logic flexible. mà flexible == tương đối phức tạp."
 *    - The panel shows a TREE drawn as C: if (...) { ... } else if (...) { ... } else { ... }, && || !, groups; every
 *      token is pressed to edit (no free text, so no syntax error). Leaves are M (strings), H (mutation blocks),
 *      F (file metadata), A (anomaly), L (lineage, waits for the lineage audit).
 *    - Semantics, two-valued only: `if (G) { X }` = G && X (G false: the block is false, as a gate);
 *      `if (G) { X } else { Y }` = (G && X) || (!G && Y). The tree lowers to the existing KOF_DIAG_EXPR (&& || ! ( ),
 *      plus ?: for if/else), so the record kind does not change; the reader raises ?: back to if/else.
 *    - Cost: the engine asks a guard first (F/A are cheap, answered from the parse) and skips the block when it is
 *      false, lineage included. Today an F leaf is asked with its form, i.e. after the string sweep (Inference): it
 *      saves nothing a gate saves.
 *    - OPEN: may each branch give its own result (`if (...) return variant Mirai.A; else if (...) return Mirai.B`), or
 *      does the whole tree give one result (the Result row)? Default proposed: one result.
 *    - In the GUI an F/A leaf must sit INSIDE the and/or chain like M/H (owner: "add vào logical condition như and or
 *      chứ không phải là add vào kiểu gate của condition"); the Gate section above stays the one place for what is
 *      always ANDed first. Docs must later say how the two differ (owner: "nói sau").
 *
 * 2. FILE METADATA AS RICH AS YARA's elf / pe MODULES. Owner: "phải có cơ chế add thêm nhiều hơn là chỉ mỗi section
 *    count. Ví dụ pt_load cũng là một thứ. Hoặc như cái module elf/pe của yara sẽ có một số cái nữa. Check import/export
 *    name thì thực ra là có ở region rồi nên không cần thiết."
 *    - Fields (from the coordinator's knowledge of those modules, not checked against their docs): ELF header (type,
 *      machine, entry, counts), sections[i] (name, type, flags, size, offset, entropy), segments[i] (type e.g. PT_LOAD,
 *      flags RWX, filesz, memsz, align), dynamic[i] (tag, value), interpreter, notes; PE header (machine, subsystem,
 *      timestamp, characteristics, dll_characteristics, image_base, entry, is_dll), sections[i] (name, characteristics,
 *      vsize, rawsize, entropy), resources[i], data directories, overlay, rich header, version info, pdb path, signatures.
 *      Imports/exports: not here, the SYM_IMP / SYM_EXP regions already carry them.
 *    - Shape: a quantifier over an array with a predicate on one record: "any segment where type is PT_LOAD and flags
 *      has W+X", "count of sections where entropy > 7.2 >= 2", "entry segment has W". Quantifiers proposed: none (a
 *      field of the file), any, all, none, entry; OPEN: counting ("at least N").
 *    - One SCHEMA TABLE in the engine (object, field, type, legal operators, the function that reads it from the parse)
 *      and one evaluator for quantifier x array x record predicate; KOF_FACT_MAP_PERM / ENTRY_PERM / SECTIONS become
 *      rows of it; the viewer builds its menus from the table and composes nothing (rule 11).
 *
 * 3. THE "METADATA REGION" ALTERNATIVE. Owner: "có một hướng approach hơi dirty là tạo 1 region metadata để represent và
 *    sử dụng nó để match nhưng mà có thể là không thực sự hiệu quả", then: "khi dựng được ở dạng bảng thì chỉ cần set
 *    byte sequ đúng là được nhưng mà condition vậy không tường minh."
 *    - For: a region laid out as a FIXED TABLE (one record per section/segment, fields at fixed offsets) is matched by
 *      the existing string/hex matcher with the right byte sequence; no new evaluator.
 *    - Against: the condition is not explicit (a hex pattern does not read as "PT_LOAD has W+X"); <, > and ranges are
 *      awkward; "one record satisfies A and B" needs the pattern to stay inside one record; a signature is bound to the
 *      table's byte layout (a layout change breaks every signature); the region is built for every object.
 *    - Textual metadata (version info, pdb path, resource / section names, interpreter) is naturally a region, as
 *      SYM_IMP / SYM_EXP are; numeric / structured metadata is the schema of point 2. Not decided.
 *
 * 4. PT_LOAD: "PT_LOAD nằm trong segment nên là sử dụng nó trong segment" (owner, 2026-11-26) -> a segment filter by
 *    type (point 2), not a fact of its own; kgenome_elf_info.load_count exists (traps: clamp / past-EOF undercount, PE
 *    has none, ET_REL has 0).
 *
 * 5. OVERHAUL OF SIGNATURE GENERATION: A "File metadata" TAB (owner 2026-11-27; GUI ONLY, the backend and every record
 *    layout stay as they are). Owner: "làm thêm 1 bảng là File metadata tương đương 1 bảng pattern hay block. Các condition
 *    phức tạp về metadata có thể sử dụng trong này (ví dụ so sánh toán học) và condition kế thừa lại y hệt lựa chọn block
 *    hay matcher"; "metadata sẽ có khai báo là sử dụng như gate (declare) nữa. Nó tăng độ phức tạp khi khai báo nhưng nó
 *    lại chặt chẽ hơn nhưng flexible hơn"; "layout không đổi. Chỉ không represent nó trên kofviewer ... chỉ thay đổi gui
 *    nhưng không thay đổi backend ... Đây là một overhaul lớn về sinh signature".
 *    - A third table beside Patterns and Blocks. Each metadata entry is declared there once (the schema of point 2,
 *      arithmetic comparisons included) and becomes an F leaf a condition picks exactly as it picks an M or an H.
 *    - Each entry carries a flag "use as gate (declare)": set, it is written as a gate condition (KOF_DIAG_HAS_*, ANDed
 *      before everything); clear, it is an F leaf inside the and/or chain. One declaration, the flag says where it stands.
 *    - SYMBOL SEARCH, same tab. Owner: "sym_imp và sym_exp cũng không được represent cũng như không thể sử dụng để tạo
 *      pattern. Tuy nhiên, nó vẫn được sử dụng backend ... bản chất nó vẫn là signature hex pattern, nhưng mà visualize
 *      lại ... global any any <name> thì global sẽ là value hex của nó (global là decode, represent lại y hệt cách
 *      represent thành bảng trong cái dashboard). any thì convert thành ??".
 *      * What is generated is an ordinary HEX PATTERN over the SYM_IMP / SYM_EXP region (the existing marker and matcher,
 *        the existing KSYM record layout; nothing in the engine changes).
 *      * What is SHOWN is the record decoded into columns (bind, type, version/library, ..., name), with exactly the
 *        words of the dashboard's Imports / Exports table; a column set to "any" is ?? in the pattern; the name is
 *        editable, also as hex with wildcards. A hex pattern read back from a source is decoded into the same columns.
 *      * ONE codec for the record (kof_sym_rec, KOF_SYM_R_*, the dashboard's spelling): the viewer does not read the
 *        layout a second way.
 *      * Note (coordinator): a pattern whose header columns are all ?? and whose name is short could match across two
 *        records; ending the name with its terminator byte (00) keeps it inside one record.
 *    - Order: after the condui package (conditions panel rework). Not built.
 *    - BUILT since (metatab, metafix 2026-11-29; owner: "Metadata là query ... phải dùng macro để gọi kết quả"): the Metadata tab (kofexamine)
 *      and its backend - a leaf is ONE comparison, a query (KOF_FORM_M_QUERY, pack/diagform.h; KOF_META in a source, diagsrc_form_meta.c;
 *      kof_meta() in a module) answered by one function (kof_meta_query, detectors/linkage/kofmeta.h). The declared block of metaeng
 *      (selector, clauses, chain) is gone. The "use as gate" flag is not built: a gate is a declaration, metadata a query (owner).
 */
#include "../kofcore/kofdebug.h"
#include "objctx_int.h"
#include "scan_int.h"
#include "../kofcore/tabgrow.h"
#include "../detectors/pattern/kofmultimatch.h"
#include "../detectors/linkage/kofdiag.h"
#include "../detectors/linkage/kofmeta.h"
#include "../databases/diagsrc.h"
#include "../detectors/mutations/kofmutation.h"
#include "../detectors/pattern/kofmatch.h"
#include "../databases/pack/diagform.h"
#include "../databases/pack/dbtables.h"

#include <stdlib.h>
#include <string.h>

/*
 * AN OBJECT ID (kofmeta.h, OBJECT IDS): one (group, ID) of the form. Leaves naming it are one object; `n` is how many objects its group has
 * in this file (kof_meta_count, the query's own walk), `at` the object it holds in the assignment being tried.
 */
struct fx_var {
	uint8_t  group, id;
	uint16_t attr;               /* an attribute of one of its leaves: what kof_meta_count is asked with */
	uint32_t n;
	uint32_t at;
};

/*
 * ONE EVALUATION OF A FORM. The expression's value is a VECTOR of `w` 64-bit words over the objects of ONE ID's group (`vb`): word bit j
 * is the expression with that ID given object j. With no ID it is one word and bit 0 is the answer, so a form without IDs is evaluated as
 * it always was (the same short circuit, the same memo). A leaf that is no ID's is the same at every bit (all ones or zero); a leaf of the
 * vector's ID is its answer object by object (kof_meta_query with bits); a leaf of another ID is that object's bit, the object the
 * assignment gives it.
 */
struct fx {
	struct kof_scanner        *sc;
	const struct kof_obj_ctx  *ctx;
	const struct kof_form     *f;
	int8_t                     memo[KOF_FORM_MAX_MATCH];   /* -1 not asked, else the answer */
	struct kof_diag_match     *rec;    /* the report's record of this diagnose's matchers (sc->diag.xm[i]), NULL when not asked for */
	/* object IDs */
	uint32_t       nvar, vb;
	struct fx_var  var[KOF_FORM_MAX_MATCH];
	uint8_t        mvar[KOF_FORM_MAX_MATCH];   /* matcher -> its var + 1; 0: no ID */
	uint32_t       w;                          /* words a value is */
	uint64_t       last;                       /* the bits of the last word that are objects */
	uint64_t      *bits[KOF_FORM_MAX_MATCH];   /* an ID leaf's answer object by object, NULL until asked */
	uint64_t      *arena;                      /* where those are (charged to the scanner's ledger) */
	size_t         arena_used;
	uint64_t      *val;                        /* the nodes' values by depth: (n_node + 1) * w words */
	uint64_t       one[KOF_FORM_MAX_NODE + 1u];  /* `val` when there is no ID */
};

/* The record of matcher k, or NULL: past what a report holds, or no report. */
static struct kof_diag_match *fx_rec(const struct fx *x, uint8_t k)
{
	return x->rec && k < KOF_DIAG_REPORT_MATCH ? &x->rec[k] : NULL;
}

/* One marker of the form as the matcher takes it: the descriptor and the bytes. */
static void fx_ent(const struct fx *x, uint8_t idx, struct kof_str_ent *e, const uint8_t **bytes)
{
	const struct kof_form_str *s = &x->f->str[idx];

	memset(e, 0, sizeof *e);
	e->len = s->len;
	e->kind = s->kind;
	e->flags = s->flags;
	*bytes = x->f->pool + s->off;
}

/* The offset an AT matcher compares at, or 0 with *off unset when it lies outside the object (no entry point, a step
 * before the start or past the end): the host's own bound, as for kof_find_str_at. */
static int fx_at(const struct fx *x, const struct kof_form_match *m, uint64_t *off)
{
	int64_t base;
	int64_t v;

	/* No entry point (KOF_NA) or an unresolved one (KOF_BROKEN) are the top two values of the word: as a signed number they
	 * are negative, and a base below zero answers no (below). One test for the three (the ENTRY case). Stated here, not under
	 * the case label: a declaration right after a label is a C23 extension. */
	_Static_assert(KOF_NA > (uint64_t)INT64_MAX && KOF_BROKEN > (uint64_t)INT64_MAX, "NA and BROKEN read as negative");
	switch (m->anchor) {
	case KOF_FORM_ANCHOR_BOF:
		base = 0;
		break;
	case KOF_FORM_ANCHOR_ENTRY:
		base = (int64_t)x->ctx->entry_off;
		break;
	default:
		base = (int64_t)x->ctx->obj_size;
		break;
	}
	if (base < 0)
		return 0;
	if ((m->at > 0 && base > INT64_MAX - m->at) || (m->at < 0 && base < INT64_MIN - m->at))
		return 0;
	v = base + m->at;
	if (v < 0)
		return 0;
	*off = (uint64_t)v;
	return 1;
}

/* The range a RANGE_* matcher looks in, [*start, *end], or 0 when no byte of it lies at or after the object's start (no
 * entry point, the whole range before the start): a range that begins before the start is cut there, as kof_match_in
 * cuts one that runs past the end. */
static int fx_range(const struct fx *x, const struct kof_form_match *m, uint64_t *start, uint64_t *end)
{
	struct kof_form_match last = *m;

	if (fx_at(x, m, start)) {
		*end = *start + m->span;
		return 1;
	}
	if (m->at > INT64_MAX - (int64_t)m->span)
		return 0;
	last.at = m->at + (int64_t)m->span;
	if (!fx_at(x, &last, end))
		return 0;
	*start = 0;
	return 1;
}

static int fx_find(struct fx *x, const struct kof_form_match *m, struct kof_diag_match *rec)
{
	struct kof_str_ent e;
	const uint8_t *bytes;
	uint8_t k, found = 0;

	if (m->rule == KOF_FORM_R_AT) {
		uint64_t off;

		fx_ent(x, m->arg[0], &e, &bytes);
		return fx_at(x, m, &off) &&
		       kof_match_at(&x->sc->match.m, off, bytes, e.len, e.kind, e.flags);
	}
	/* FIND IN RANGE (pack/diagform.h, RANGE_*): the range is [anchor + at, anchor + at + span]; a range that starts outside
	 * the object is "no" for every marker, as an AT past the end is. */
	if (kof_form_rule_is_range(m->rule)) {
		uint64_t start = 0, end = 0;
		int in = fx_range(x, m, &start, &end);
		unsigned mode = kof_form_rule_mode(m->rule);

		for (k = 0; k < m->n; k++) {
			int hit;

			fx_ent(x, m->arg[k], &e, &bytes);
			/* The owner's lookup rule (2026-11-25: "look up luôn và kiểu tìm 1 thì return sớm"): each marker is looked
			 * up in the range, the hits are counted, and the answer returns as soon as the mode is decided. */
			hit = in && kof_match_starts(&x->sc->match.m, start, end, bytes, e.len, e.kind, e.flags);
			if (rec)
				rec->found = (uint8_t)(rec->found + (hit != 0));
			KOF_TRACE("[form] find string %u (len %u) starting in [%#llx, %#llx]: %s\n", (unsigned)m->arg[k],
				  (unsigned)e.len, (unsigned long long)start, (unsigned long long)end, hit ? "found" : "not found");
			if (mode == KOF_FORM_R_ALL && !hit)
				return 0;
			if (mode == KOF_FORM_R_ANY && hit)
				return 1;
			found = (uint8_t)(found + (hit != 0));
			if (mode == KOF_FORM_R_MULTI && found >= m->thresh)
				return 1;
		}
		return mode == KOF_FORM_R_ALL;
	}
	for (k = 0; k < m->n; k++) {
		int hit;

		fx_ent(x, m->arg[k], &e, &bytes);
		hit = (m->mask & KOF_SCAN_STRING) && sx_value_hit(x->sc, x->f, m->arg[k]);
		if (!hit && (m->mask & ~KOF_SCAN_STRING))
			hit = oc_find_str_mask(x->ctx, m->mask & ~KOF_SCAN_STRING, &e, bytes);
		if (rec)
			rec->found = (uint8_t)(rec->found + (hit != 0));
		KOF_TRACE("[form] find string %u (len %u) in regions %x: %s\n", (unsigned)m->arg[k], (unsigned)e.len, (unsigned)m->mask,
			  hit ? "found" : "not found");
		if (m->rule == KOF_FORM_R_ALL && !hit)
			return 0;               /* stops at the first miss, like kof_find_str_all */
		if (m->rule == KOF_FORM_R_ANY && hit)
			return 1;               /* and at the first hit, like kof_find_str_any */
		found = (uint8_t)(found + (hit != 0));
		if (m->rule == KOF_FORM_R_MULTI && found >= m->thresh)
			return 1;
	}
	return m->rule == KOF_FORM_R_ALL;
}

/* Every block of the matcher reaches its percentage (the editor's rule: a matcher holds what all of its blocks demand). */
static int fx_sim(struct fx *x, const struct kof_form_match *m, struct kof_diag_match *rec)
{
	uint8_t k;

	/* A set refused at load (reported there) scores nothing: kof_mutation_pct answers 0 for it. */
	for (k = 0; k < m->n; k++) {
		uint32_t pct = kof_mutation_pct(&x->sc->mutation, x->f->blk_base + m->arg[k]);

		KOF_TRACE("[form] sim block %u (set number %u) pct=%u need=%u\n", (unsigned)m->arg[k],
			  (unsigned)(x->f->blk_base + m->arg[k]), (unsigned)pct, (unsigned)m->thresh);
		if (rec && (k == 0 || pct < rec->pct))
			rec->pct = (uint16_t)(pct > 65535u ? 65535u : pct);
		if (pct < m->thresh)
			return 0;
	}
	return 1;
}

/*
 * A LEAF THAT IS NOT A SEARCH (pack/diagform.h): a fact is answered by the function the gate's KOF_DIAG_HAS_ATTRB is
 * (oc_diag_fact_holds), an anomaly by the one KOF_DIAG_HAS_ANOMALY is (oc_diag_gate_shape) - one carrier each, so the gate
 * and the condition cannot read one fact two ways. TRUE OR FALSE ONLY (owner): what the engine has no answer for - a fact
 * this object does not have, an anomaly of a format whose parse did not run on it (UNKNOWN to the gate, where it does not
 * block) - is false here.
 */
/* The object's one import table, the scanner's (walked once for the object: oc_pe_imports). */
static const struct kgenome_pe_imptab *fx_imports(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	const struct kof_scan_routine *r = sx_routine_of(ctx->format);

	return sc && r && r->import_table ? oc_pe_imports(sc, ctx) : NULL;
}

/* ONE QUERY OF FILE METADATA FOR THE OBJECT IN HAND: the engine's query (kof_meta_query) over the bytes the matchers read, the scanner's
 * symbol block and its import table. A diagnose's KOF_META leaf (fx_leaf) and a module's kof_meta() (oc_meta_query) both ask this. */
static int meta_ask(const struct kof_obj_ctx *ctx, const struct kof_form_query *q, struct kof_meta_query_res *res, uint64_t *bits,
		    uint32_t bits_n)
{
	struct kof_meta_query_req rq;
	struct kof_scanner *sc = kof_scan_of(ctx);

	memset(&rq, 0, sizeof rq);
	rq.desc.ctx = ctx;
	rq.desc.bytes = oc_mc(ctx)->data;
	rq.q = q;
	rq.syms = oc_fact_syms;
	rq.imports = fx_imports;
	if (sc) {
		struct kof_meta_cache *c = &sc->obj.diag.meta;
		const uint32_t n = kof_meta_slots(&rq.desc);

		/* THE ENTROPY CACHE IS AS BIG AS THE OBJECT'S TABLES, made on the first ask, charged to the tree and given back with the object
		 * (oc_meta_drop); refused, the query computes for the call and the object says so. */
		if (!c->n && n) {
			const uint64_t bytes = kof_meta_cache_bytes(n);

			if (bytes > oc_scan_room(sc) || !kof_meta_cache_make(c, n))
				OC_LIMIT(sc, "the metadata entropy cache not made, entropies are computed for the call");
			else
				scan_charge(sc, bytes);
		}
		c->work = &sc->ledger.entropy_left;
		rq.cache = c;
	}
	rq.bits = bits;
	rq.bits_n = bits_n;
	{
		const int hit = kof_meta_query(&rq, res);

		if (sc && sc->obj.diag.meta.cut && !sc->obj.diag.meta.said) {
			sc->obj.diag.meta.said = 1;
			OC_LIMIT(sc, "metadata entropy: the tree's allowance of histogram bytes is spent, the value is absent");
		}
		return hit;
	}
}

/* The object is done: the cache goes back to the ledger it was charged to. */
void oc_meta_drop(struct kof_scanner *sc)
{
	oc_scan_release(sc, kof_meta_cache_bytes(sc->obj.diag.meta.n));
	kof_meta_cache_free(&sc->obj.diag.meta);
}

int oc_meta_query(const struct kof_obj_ctx *ctx, const char *const *words, uint32_t n)
{
	const char *p[260];
	size_t len[260];
	struct kof_meta_query_res res;
	struct kof_form_query *q;
	const char *why = NULL;
	uint32_t k;
	int hit;

	if (!ctx || !kof_scan_of(ctx) || !words || n > 260u)
		return 0;
	for (k = 0; k < n; k++) {
		if (!words[k])
			return 0;
		p[k] = words[k];
		len[k] = strlen(words[k]);
	}
	/* DECIDED, NOT A DEFECT (2026-12-02, measured on aarch64, release build): a kof_meta() parses its words into a heap query and frees it on every call,
	 * 264 ns a call against 62 ns for the query itself (cache warm), so 0.26 s per million calls. A cache of parsed queries would need state kept by the
	 * scanner and a key by the words' text; not worth it. Measure again before adding one (a module that calls it hundreds of times an object would change this). */
	if (!(q = kof_dsrc_query_of(p, len, (int)n, 0, &why))) {
		KOF_TRACE("[meta] a module's kof_meta() is no query: %s\n", why ? why : "?");
		return 0;
	}
	hit = meta_ask(ctx, q, &res, NULL, 0);
	kof_form_query_free(q);
	return hit;
}

static int fx_leaf(const struct fx *x, const struct kof_form_match *m, struct kof_diag_match *rec)
{
	/* A METADATA QUERY (pack/diagform.h, KOF_FORM_M_QUERY): the engine's one query of file metadata (kof_meta_query), over the bytes the
	 * matchers read, the scanner's symbol block and its import table. Reported as a fact is (KDET_M_FACT): `n` the objects asked, `found`
	 * 1 when the answer is yes. */
	if (m->kind == KOF_FORM_M_QUERY) {
		struct kof_meta_query_res res;

		(void)meta_ask(x->ctx, m->query, &res, NULL, 0);
		if (rec) {
			rec->n = (uint8_t)(res.objects > 255u ? 255u : res.objects);
			rec->found = res.hit;
		}
		KOF_TRACE("[form] metadata query (group %u, attribute %#x): %s after %u object(s), miss %u\n", (unsigned)m->query->group,
			  (unsigned)m->query->attr, res.hit ? "true" : "false", (unsigned)res.objects, (unsigned)res.miss);
		return res.hit;
	}
	if (m->kind == KOF_FORM_M_FACT)
		return oc_diag_fact_holds(x->ctx, m->fact, m->val);
	return oc_diag_gate_shape(x->ctx, (uint16_t)KOF_FACT_ANOMALY, m->val) == KOF_GATE_YES;
}

static int fx_match(struct fx *x, uint8_t k)
{
	if (x->memo[k] < 0) {
		const struct kof_form_match *m = &x->f->match[k];

		struct kof_diag_match *rec = fx_rec(x, k);

		x->sc->st.work_form_matchers++;
		if (rec) {
			rec->kind = m->kind == KOF_FORM_M_FIND ? KDET_M_FIND : m->kind == KOF_FORM_M_SIM ? KDET_M_SIMILAR
				  : m->kind == KOF_FORM_M_ANOMALY ? KDET_M_ANOMALY : KDET_M_FACT;
			rec->n = m->n;
			rec->mask = m->mask;
			rec->need = m->kind == KOF_FORM_M_SIM ? m->thresh : 0;
		}
		if (m->kind == KOF_FORM_M_FACT || m->kind == KOF_FORM_M_ANOMALY || m->kind == KOF_FORM_M_QUERY)
			x->memo[k] = (int8_t)fx_leaf(x, m, rec);
		else
			x->memo[k] = (int8_t)(m->kind == KOF_FORM_M_FIND ? fx_find(x, m, rec) : fx_sim(x, m, rec));
		if (rec)
			rec->result = x->memo[k] ? KDET_M_YES : KDET_M_NO;
		KOF_TRACE("[form] matcher %u (%s) = %d\n", (unsigned)k, m->kind == KOF_FORM_M_FIND ? "find" : m->kind == KOF_FORM_M_SIM
			  ? "similarity" : m->kind == KOF_FORM_M_FACT ? "fact" : m->kind == KOF_FORM_M_QUERY ? "metadata" : "anomaly", x->memo[k]);
	}
	return x->memo[k];
}

/* An ID leaf's answer object by object (memoised for the ask, as a matcher's answer is): the engine's one query with `bits`, into the
 * arena fx_eval sized for it (zeroed first: a query the engine refuses leaves it untouched, and then no object answers). Reported as a
 * query is (KDET_M_FACT): `n` the objects asked, `found` 1 when one answered yes. */
static const uint64_t *fx_bits(struct fx *x, uint8_t k)
{
	const struct kof_form_match *m = &x->f->match[k];
	const struct fx_var *v = &x->var[x->mvar[k] - 1u];
	struct kof_diag_match *rec = fx_rec(x, k);
	struct kof_meta_query_res res;
	size_t nw = ((size_t)v->n + 63u) / 64u;

	if (x->bits[k])
		return x->bits[k];
	x->bits[k] = x->arena + x->arena_used;
	x->arena_used += nw;
	memset(x->bits[k], 0, nw * sizeof *x->bits[k]);
	x->sc->st.work_form_matchers++;
	(void)meta_ask(x->ctx, m->query, &res, x->bits[k], v->n);
	if (rec) {
		rec->kind = KDET_M_FACT;
		rec->n = (uint8_t)(res.objects > 255u ? 255u : res.objects);
		rec->found = res.hit;
		rec->result = res.hit ? KDET_M_YES : KDET_M_NO;
	}
	KOF_TRACE("[form] metadata query %u (group %u, id %u): yes=%u over %u object(s), miss %u\n", (unsigned)k,
		  (unsigned)m->query->group, (unsigned)m->query->id, (unsigned)res.hit, (unsigned)res.objects, (unsigned)res.miss);
	return x->bits[k];
}

/* `out` all ones (the objects') or all zero. */
static void fx_fill(const struct fx *x, uint64_t *out, int yes)
{
	uint32_t j;

	for (j = 0; j < x->w; j++)
		out[j] = yes ? ~0ull : 0u;
	out[x->w - 1u] &= x->last;
}

static int fx_none(const struct fx *x, const uint64_t *v)
{
	uint32_t j;

	for (j = 0; j < x->w; j++)
		if (v[j])
			return 0;
	return 1;
}

static int fx_all(const struct fx *x, const uint64_t *v)
{
	uint32_t j;

	for (j = 0; j + 1u < x->w; j++)
		if (~v[j])
			return 0;
	return v[x->w - 1u] == x->last;
}

static void fx_leaf_vec(struct fx *x, uint8_t k, uint64_t *out)
{
	const uint64_t *b;
	uint32_t vi, j, at;

	if (!x->mvar[k]) {
		fx_fill(x, out, fx_match(x, k));
		return;
	}
	vi = x->mvar[k] - 1u;
	b = fx_bits(x, k);
	if (vi == x->vb) {
		for (j = 0; j < x->w; j++)
			out[j] = b[j];
		return;
	}
	at = x->var[vi].at;
	fx_fill(x, out, (int)((b[at >> 6] >> (at & 63u)) & 1u));
}

/*
 * THE EXPRESSION, into `out` (w words; the subtrees use the words after it): the C operators' short circuit on the whole vector - an
 * and whose left side is zero at every object, an or whose left side is all ones, does not ask its right side. With no ID this is the
 * boolean evaluation it was.
 */
static void fx_node(struct fx *x, uint32_t i, uint64_t *out)
{
	const struct kof_form_node *n = &x->f->node[i];
	uint64_t *t = out + x->w;
	uint32_t j;

	switch (n->op) {
	case KOF_FORM_OP_LEAF:
		fx_leaf_vec(x, n->a, out);
		return;
	case KOF_FORM_OP_NOT:
		/* The expression has one bit per result. If a STRING producer
		 * emitted nothing, a missing marker and a searched value with
		 * no hit both yield zero. A CFG score below threshold can also
		 * mean no function qualified for signing. Negation flips either
		 * zero. Track coverage separately when evaluating these rules
		 * on fragments, or a lack of evidence can look like a match. */
		fx_node(x, n->a, out);
		for (j = 0; j < x->w; j++)
			out[j] = ~out[j];
		out[x->w - 1u] &= x->last;
		return;
	case KOF_FORM_OP_AND:
		fx_node(x, n->a, out);
		if (fx_none(x, out))
			return;
		fx_node(x, n->b, t);
		for (j = 0; j < x->w; j++)
			out[j] &= t[j];
		return;
	default:
		fx_node(x, n->a, out);
		if (fx_all(x, out))
			return;
		fx_node(x, n->b, t);
		for (j = 0; j < x->w; j++)
			out[j] |= t[j];
		return;
	}
}

/* The ID (group, id) of the form, made when it is new: its index. */
static uint32_t fx_var_of(struct fx *x, const struct kof_form_query *q)
{
	uint32_t v;

	for (v = 0; v < x->nvar; v++)
		if (x->var[v].group == q->group && x->var[v].id == q->id)
			return v;
	x->var[v].group = q->group;
	x->var[v].id = q->id;
	x->var[v].attr = q->attr;
	x->var[v].n = 0;
	x->var[v].at = 0;
	x->nvar++;
	return v;
}

/* Is the assignment one of DIFFERENT objects for different IDs of one group (the vector's ID is checked object by object, at the root). */
static int fx_distinct(const struct fx *x)
{
	uint32_t a, b;

	for (a = 0; a < x->nvar; a++)
		for (b = a + 1u; b < x->nvar; b++)
			if (a != x->vb && b != x->vb && x->var[a].group == x->var[b].group && x->var[a].at == x->var[b].at)
				return 0;
	return 1;
}

/* Take `cost` steps from the tree's allowance (KOF_SCAN_META_WORK): 0, said on the object, when it does not hold them. */
static int fx_charge(struct fx *x, uint64_t cost)
{
	if (x->sc->ledger.meta_work_left < cost) {
		x->sc->ledger.meta_work_left = 0;
		oc_scan_limit(x->sc);
		KOF_TRACE("[form] metadata object IDs: the tree's allowance of %llu steps is spent, the form answers no\n",
			  (unsigned long long)KOF_SCAN_META_WORK);
		return 0;
	}
	x->sc->ledger.meta_work_left -= cost;
	return 1;
}

/* The objects each ID of the form was given, into the report's records of its leaves (1-based; `low` the vector's ID's). */
static void fx_bound(struct fx *x, uint32_t low)
{
	uint32_t k;

	for (k = 0; k < x->f->n_match; k++) {
		struct kof_diag_match *rec = fx_rec(x, (uint8_t)k);
		uint32_t vi;

		if (!x->mvar[k] || !rec)
			continue;
		vi = x->mvar[k] - 1u;
		rec->obj = (vi == x->vb ? low : x->var[vi].at) + 1u;
	}
}

/*
 * THE FORM WITH OBJECT IDS: is there an assignment of objects to its IDs (different objects for different IDs of one group) that makes
 * the expression true. One ID's objects are the vector (the one with the most objects: the fewest assignments to try), every other ID is
 * walked over its group's objects; each assignment costs the expression's nodes times its words (KOF_SCAN_META_WORK). An ID whose group
 * has no object, or a group with more IDs than objects, has no assignment: no.
 */
static int fx_assign(struct fx *x, const struct fx_var *vb)
{
	uint32_t it[KOF_FORM_MAX_MATCH], m = 0, v, j;
	uint64_t cost = (uint64_t)x->f->n_node * x->w;

	for (v = 0; v < x->nvar; v++) {
		x->var[v].at = 0;
		if (v != x->vb)
			it[m++] = v;
	}
	for (;;) {
		if (!fx_charge(x, fx_distinct(x) ? cost : 1u))
			return 0;
		if (fx_distinct(x)) {
			uint64_t *r = x->val;

			fx_node(x, (uint32_t)x->f->n_node - 1u, r);
			for (j = 0; j < m; j++)
				if (x->var[it[j]].group == vb->group)
					r[x->var[it[j]].at >> 6] &= ~(1ull << (x->var[it[j]].at & 63u));
			for (j = 0; j < x->w; j++)
				if (r[j]) {
					fx_bound(x, j * 64u + (uint32_t)__builtin_ctzll(r[j]));
					return 1;
				}
		}
		for (j = 0; j < m; j++) {
			if (++x->var[it[j]].at < x->var[it[j]].n)
				break;
			x->var[it[j]].at = 0;
		}
		if (j == m)
			return 0;
	}
}

/* The form's answer: the expression, with its object IDs when it has any. */
static int fx_eval(struct fx *x)
{
	struct kof_meta_desc d;
	size_t arena = 0, val, bytes;
	uint32_t k, v, per[KOF_MG_COUNT];
	int hit, crowded = 0;

	x->nvar = 0;
	x->w = 1;
	x->last = 1;
	memset(x->mvar, 0, sizeof x->mvar);
	memset(x->bits, 0, sizeof x->bits);
	for (k = 0; k < x->f->n_match; k++)
		if (x->f->match[k].kind == KOF_FORM_M_QUERY && x->f->match[k].query->id)
			x->mvar[k] = (uint8_t)(fx_var_of(x, x->f->match[k].query) + 1u);
	if (!x->nvar) {
		fx_node(x, (uint32_t)x->f->n_node - 1u, x->one);
		return (int)(x->one[0] & 1u);
	}
	memset(&d, 0, sizeof d);
	d.ctx = x->ctx;
	d.bytes = oc_mc(x->ctx)->data;
	memset(per, 0, sizeof per);
	x->vb = 0;
	for (v = 0; v < x->nvar; v++) {
		/* a group's count is the object's, made once (sc->obj.diag.meta.count), not walked again for every ID of every form */
		x->var[v].n = kof_meta_count(&d, x->var[v].attr, fx_imports, x->sc ? &x->sc->obj.diag.meta : NULL);
		if (x->var[v].n > x->var[x->vb].n)
			x->vb = v;
		/* more IDs of a group than it has objects (a group with none included): no assignment of different objects */
		if (x->var[v].group < KOF_MG_COUNT && ++per[x->var[v].group] > x->var[v].n)
			crowded = 1;
	}
	if (crowded) {
		KOF_TRACE("[form] metadata object IDs: no assignment (a group without objects, or more IDs than objects)\n");
		return 0;
	}
	for (k = 0; k < x->f->n_match; k++)
		if (x->mvar[k])
			arena += (x->var[x->mvar[k] - 1u].n + 63u) / 64u;
	x->w = (x->var[x->vb].n + 63u) / 64u;
	x->last = x->var[x->vb].n % 64u ? (1ull << (x->var[x->vb].n % 64u)) - 1u : ~0ull;
	val = ((size_t)x->f->n_node + 1u) * x->w;
	bytes = (arena + val) * sizeof(uint64_t);
	/* the vectors are the scanner's memory, charged while the ask holds them; no room is said, not a silent no */
	if (bytes > oc_scan_room(x->sc) || !(x->arena = malloc(bytes))) {
		oc_scan_limit(x->sc);
		KOF_TRACE("[form] metadata object IDs: %llu bytes of vectors refused by the ledger\n", (unsigned long long)bytes);
		return 0;
	}
	scan_charge(x->sc, bytes);
	x->arena_used = 0;
	x->val = x->arena + arena;
	hit = fx_assign(x, &x->var[x->vb]);
	free(x->arena);
	oc_scan_release(x->sc, bytes);
	x->arena = NULL;
	x->val = NULL;
	return hit;
}

/* Is this form asked of this object at all: something reads it (oc_diag_used) and the object has the shape it declared. */
static int form_applies(const struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kof_diag *d)
{
	return oc_diag_used(sc, d) && oc_diag_when_met(ctx, d);
}

/* A value belongs to its producer only during the callback. Keep one
 * answer per active marker, so ALL/MULTI can span several declarations
 * but a single pattern can never straddle them. */
struct sx_value_marker {
	const void *owner;
	const uint8_t *bytes;
	uint32_t id;
	uint16_t len;
	uint8_t kind, flags, hit;
};

static int form_values(const struct kof_form *f)
{
	uint32_t k;

	for (k = 0; f && k < f->n_match; k++)
		if (f->match[k].mask & KOF_SCAN_STRING)
			return 1;
	for (k = 0; f && k < f->n_block; k++)
		if (f->block[k].mask & KOF_SCAN_STRING)
			return 1;
	return 0;
}

static int value_order(const void *left, const void *right)
{
	const struct sx_value_marker *a = left, *b = right;

	if (a->owner != b->owner)
		return (uintptr_t)a->owner < (uintptr_t)b->owner ? -1 : 1;
	return (a->id > b->id) - (a->id < b->id);
}

static void value_add(struct kof_scanner *sc, const void *owner, uint32_t id,
		      const uint8_t *bytes, uint16_t len, uint8_t kind, uint8_t flags)
{
	if (sc->obj.values.failed)
		return;
	if (sc->obj.values.n == sc->obj.values.cap) {
		uint32_t nc = kof_cap_double(sc->obj.values.cap, 8u);
		uint64_t more = (uint64_t)(nc - sc->obj.values.cap) * sizeof(struct sx_value_marker);
		struct sx_value_marker *v = nc && more <= oc_scan_room(sc) && (uint64_t)nc * sizeof *v <= SIZE_MAX ?
			realloc(sc->obj.values.v, (size_t)nc * sizeof *v) : NULL;

		if (!v) {
			sc->obj.values.failed = 1;
			OC_LIMIT(sc, "declared string markers exceed the object budget");
			return;
		}
		scan_charge(sc, more);
		sc->obj.values.v = v;
		sc->obj.values.cap = nc;
	}
	sc->obj.values.v[sc->obj.values.n++] = (struct sx_value_marker){ owner, bytes, id, len, kind, flags, 0 };
}

void sx_values_begin(struct kof_scanner *sc, struct kof_obj_ctx *ctx)
{
	const struct kof_engine *e = sc->eng;
	struct kof_mod_walk walk;
	uint32_t i, j, k;

	sc->obj.values.ctx = ctx;
	if (!(e->scan_mask & KOF_SCAN_STRING))
		return;
	for (i = 0; i < e->n_diag && i < sc->diag.cap; i++) {
		const struct kof_diag *d = &e->diag[i];
		const struct kof_form *f = d->form;
		uint8_t seen[KOF_FORM_MAX_STR] = { 0 };

		if (!form_values(f) || !form_applies(sc, ctx, d))
			continue;
		for (j = 0; j < f->n_match; j++) {
			const struct kof_form_match *m = &f->match[j];

			if (!(m->mask & KOF_SCAN_STRING))
				continue;
			for (k = 0; k < m->n; k++) {
				uint8_t id = m->arg[k];
				const struct kof_form_str *s = &f->str[id];

				if (!seen[id])
					value_add(sc, f, id, f->pool + s->off, s->len, s->kind, s->flags);
				seen[id] = 1;
			}
		}
	}
	kof_mod_walk_begin(&walk, e, ctx->format);
	while (kof_mod_walk_next(&walk, &i)) {
		const struct kof_module *m = &e->mods[i];

		if (!(m->scan_mask & KOF_SCAN_STRING) || kof_module_precond(m, ctx, ctx->obj_size) != KOF_PRECOND_OK)
			continue;
		for (j = 0; j < m->n_str; j++) {
			const uint8_t *bytes;
			const struct kof_str_ent *s = kof_db_str(e, m, j, &bytes);

			if (!s)
				continue;
			if ((e->pix_regions & KOF_SCAN_STRING) && sc->match.live && sc->match.pix_ready &&
			    e->packs[m->pack_id].pix && kof_multimatch_keyable(s->kind, s->len, bytes)) {
				sc->obj.values.pix = 1;
				continue;
			}
			value_add(sc, m, j, bytes, s->len, s->kind, s->flags);
		}
	}
	if (sc->obj.values.n > 1u)
		qsort(sc->obj.values.v, sc->obj.values.n, sizeof *sc->obj.values.v, value_order);
}

void sx_values_drop(struct kof_scanner *sc)
{
	if (sc->obj.values.v) {
		oc_scan_release(sc, (uint64_t)sc->obj.values.cap * sizeof(struct sx_value_marker));
		free(sc->obj.values.v);
	}
	memset(&sc->obj.values, 0, sizeof sc->obj.values);
}

void sx_values_match(struct kof_scanner *sc, struct kof_match_ctx *ms)
{
	uint32_t i;

	for (i = 0; i < sc->obj.values.n; i++) {
		struct sx_value_marker *v = &sc->obj.values.v[i];

		if (!v->hit) {
			const struct kof_range extent = { 0, ms->data.n };
			const struct kof_match_req req = { .slot = KOF_MEMO_NONE, .ext = &extent, .next = 1,
				.pat = { v->bytes, v->len, v->kind, v->flags }, .answered = &sc->st.gram_answers };

			v->hit = (uint8_t)kof_match_lookup(ms, &req);
		}
	}
	if (ms->n_hex_cut) {
		sc->obj.values.failed = 1;
		oc_scan_limit(sc);
	}
}

int sx_value_hit(const struct kof_scanner *sc, const void *owner, uint32_t id)
{
	const struct sx_value_marker key = { .owner = owner, .id = id };
	const struct sx_value_marker *v;

	if (!sc->obj.values.n)
		return 0;
	v = bsearch(&key, sc->obj.values.v, sc->obj.values.n, sizeof *v, value_order);
	return v && v->hit;
}

/* COULD A FORM ASK FOR THE ANALYSIS OF THIS OBJECT (oc_diag_gate_defer, with the author's routes): one that is asked of it (form_applies) and whose gate
 * waits for the analysis. Whether its expression answers yes is not known before the stages that search; this is what the walk's readers are decided
 * from before the walk is made (oc_diag_run_bound, E2b). */
int oc_diag_form_may_defer(const struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	uint32_t i;

	for (i = 0; sc && sc->eng && i < sc->eng->n_diag && i < sc->diag.cap; i++) {
		const struct kof_diag *d = &sc->eng->diag[i];

		if (d->form && oc_diag_gate_waits(d) && form_applies(sc, ctx, d))
			return 1;
	}
	return 0;
}

int oc_diag_form_hit(const struct kof_scanner *sc, uint32_t i)
{
	return sc && i < sc->diag.cap && ((unsigned)(sc->diag.fdone[i >> 3] >> (i & 7u)) & 1u) &&
	       ((unsigned)(sc->diag.fhit[i >> 3] >> (i & 7u)) & 1u);
}

/*
 * ASK ONE FORM DIAGNOSE: its answer for this object, computed the first time and read after. A SIMILARITY form is asked
 * only by oc_diag_forms, after the set has counted the object's windows (sx_need_mutation); a caller that is not the stage
 * must not ask one - kof_diag reads its answer with oc_diag_form_hit.
 */
int oc_diag_form_ask(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t i)
{
	const struct kof_diag *d;
	struct fx x;
	int hit;

	if (!sc || !sc->eng || i >= sc->eng->n_diag || i >= sc->diag.cap)
		return 0;
	d = &sc->eng->diag[i];
	if (!d->form || ((sc->eng->scan_mask & KOF_SCAN_STRING) && form_values(d->form) && (!sc->obj.values.ready || sc->obj.values.failed)))
		return 0;
	if ((unsigned)(sc->diag.fdone[i >> 3] >> (i & 7u)) & 1u)
		return oc_diag_form_hit(sc, i);
	KOF_TRACE("[form] asking %u %s (%s): %u matcher(s), %u block(s), blk_base %u\n", (unsigned)i, d->name,
		  d->form->n_sim ? "similarity" : "strings", (unsigned)d->form->n_match, (unsigned)d->form->n_block,
		  (unsigned)d->form->blk_base);
	if (!form_applies(sc, ctx, d)) {
		KOF_TRACE("[form] %u not asked: used=%d shape=%d\n", (unsigned)i, oc_diag_used(sc, d), oc_diag_when_met(ctx, d));
		return 0;
	}
	sc->st.work_form_asks++;
	x.sc = sc;
	x.ctx = ctx;
	x.f = d->form;
	memset(x.memo, -1, sizeof x.memo);
	x.rec = NULL;
	if (sc->diag.xm) {
		uint32_t k;

		x.rec = sc->diag.xm[i];
		memset(x.rec, 0, KOF_DIAG_REPORT_MATCH * sizeof *x.rec);
		for (k = 0; k < KOF_DIAG_REPORT_MATCH; k++)
			x.rec[k].result = KDET_M_NOT_ASKED;
	}
	hit = fx_eval(&x);
	/* THE GATE'S NUCLEO CONDITIONS, only once the expression said yes: they ask for the analysis, which a sample the markers
	 * rule out does not pay for, and are SETTLED at the ANALYSE stage when it is made (objctx_diag_gate.c) - until then the
	 * answer reads no, as a similarity form's does before SIMILAR. The anomaly ones were asked with the shape (form_applies). */
	if (hit) {
		sc->diag.fexpr[i >> 3] |= (uint8_t)(1u << (i & 7u));
		if (oc_diag_gate_defer(sc, i))
			hit = 0;
	}
	sc->diag.fdone[i >> 3] |= (uint8_t)(1u << (i & 7u));
	KOF_TRACE("[form] %u %s answered %d\n", (unsigned)i, d->name, hit);
	if (hit)
		sc->diag.fhit[i >> 3] |= (uint8_t)(1u << (i & 7u));
	return hit;
}

void oc_diag_forms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, int sim, struct kof_result *out)
{
	uint32_t i, n;

	if (!sc || !sc->eng || !sc->eng->n_form)
		return;                 /* a database with no form: nothing to walk, per object and per stage */
	n = sc->eng->n_diag < sc->diag.cap ? sc->eng->n_diag : sc->diag.cap;
	KOF_TRACE("[form] stage %s: %u form diagnose(s) in the database, %u diagnose(s) walked (cap %u)\n", sim == SX_MATCH_VALUES ? "values" : sim ? "similar" : "detect",
		  (unsigned)sc->eng->n_form, (unsigned)n, (unsigned)sc->diag.cap);
	for (i = 0; i < n; i++) {
		const struct kof_diag *d = &sc->eng->diag[i];

		if (!d->form || !sx_match_phase(sc, sim, (sc->eng->scan_mask & KOF_SCAN_STRING) && form_values(d->form),
					       d->form->n_sim != 0))
			continue;
		if ((unsigned)(sc->diag.fdone[i >> 3] >> (i & 7u)) & 1u)
			continue;
		/*
		 * KNOWN DEFECT SCAN-DB-RECHECK (2026-12-17, M) [sev M]
		 * diag_gates already called oc_diag_when_met. form_applies repeats
		 * the test here and again inside oc_diag_form_ask for each survivor.
		 * Traced on /usr/bin/ls with 4096 renamed ELF DATA forms, 12288
		 * checks per scan. Even 4096 rejected PHP forms cost 8192 checks.
		 * Reuse immutable target results within the object. Keep the direct
		 * ask path safe and re-evaluate predicates if their inputs change.
		 * The full gate also checks other requirements and cannot stand in
		 * for the target predicate alone.
		 */
		if (!form_applies(sc, ctx, d)) {
			KOF_TRACE("[form] %u skipped at %s: used=%d shape=%d\n", (unsigned)i, sim == SX_MATCH_VALUES ? "values" : sim ? "similar" : "detect",
				  oc_diag_used(sc, d), oc_diag_when_met(ctx, d));
			continue;
		}
		/* The feed is the first ask's cost, and only for an object that has a form to score. It is also what makes asking a
		 * similarity form safe: this is the only caller that asks one (a module's kof_diag reads what this stage found). */
		if (d->form->n_sim)
			sx_need_mutation(sc, ctx);
		(void)oc_diag_form_ask(sc, ctx, i);
		/* Asked, so the object was EXAMINED: a clean answer from a form is a clean object, not one nothing looked at
		 * (the scanner's "no module targets this format"). */
		/* A form that ran was considered (S5-1, fixed 2026-12-01: it counted in `ran` only, and ran + skipped == considered,
		 * the identity kofscanner --stats checks, broke on every object a form was asked about). */
		if (out && ((unsigned)(sc->diag.fdone[i >> 3] >> (i & 7u)) & 1u)) {
			out->examined++;
			sc->st.ran++;           /* (considered is derived from ran and the refusals: kof_scan_stats) */
		}
	}
}
