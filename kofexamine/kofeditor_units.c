#define _GNU_SOURCE

/*
 * kofeditor_units.c - the units a draft stands for (one per condition and one per block matcher): their count, order, names and file names.
 *
 * A part of the diagnose panel's draft model (see kofeditor.h for why it is apart from
 * the viewer); the types and what the parts share are in kofeditor_private.h.
 * Moved verbatim from kofeditor.c.
 */

#include "kofeditor_private.h"
#include "../libkofeng/detectors/linkage/kofdiag.h"   /* kof_diag_fact_canon, KOF_FACT_OP_WORD */
#include "../libkofeng/verdictor/famcat.h"            /* kof_famcat_variant_index, kof_famcat_variant_type */



/* One word of a file name: lower case, [a-z0-9_-] kept and the rest dropped. */
static size_t name_word(char *out, size_t cap, size_t n, const char *w)
{
	for (; *w && n + 1u < cap; w++) {
		unsigned char ch = (unsigned char)*w;

		if (isalnum(ch) || ch == '_' || ch == '-')
			out[n++] = (char)tolower(ch);
	}
	return n;
}

/* `<type>_<family>_<tag>` of one diagnose unit: what a running id is counted
 * within, and the one place the output's name is composed. The type is the
 * unit's (its variant's, draft_units), the family and the tag the unit's own. A
 * type or tag not chosen yet is written `<type>` / `<tag>` so the gap shows; no
 * family is left out (a generic diagnose), so no underscore is doubled. */
void kofeditor_tag_prefix(uint8_t utype, const char *family, const char *tag, char *out, size_t cap)
{
	size_t n = 0;

	if (utype)
		n = name_word(out, cap, n, kof_maltype_name((uint32_t)utype - 1u));
	else
		n = (size_t)snprintf(out, cap, "<type>");
	if (family[0]) {
		if (n && n + 1u < cap)
			out[n++] = '_';
		n = name_word(out, cap, n, family);
	}
	if (n && n + 1u < cap)
		out[n++] = '_';
	if (tag[0])
		n = name_word(out, cap, n, tag);
	else
		n += (size_t)snprintf(out + n, n < cap ? cap - n : 0u, "<tag>");
	out[n < cap ? n : cap - 1u] = 0;
}

/* THE TYPE A UNIT OF `variant` IS WRITTEN WITH, kof_maltype plus one, 0 when there is none: the catalog's answer
 * (kof_famcat_variant_type), asked here for every unit and nowhere else. */
static uint8_t unit_type(const struct kof_editor *e, const char *variant)
{
	int32_t i = variant[0] ? kof_famcat_variant_index(e->cat, variant) : -1;
	uint32_t t;

	return i >= 0 && kof_famcat_variant_type(e->cat, (uint32_t)i, &t) && t < 255u ? (uint8_t)(t + 1u) : 0u;
}

/*
 * THE DIAGNOSE UNITS, the one list, and the rule is two lines: a CONDITION is a unit, and a BLOCKS MATCHER
 * that no condition names is a unit; nothing else is (a string matcher, a fact and an anomaly are leaves of
 * the conditions that name them, the Graphs tab writes nothing). The draw, the hit zones of the Type and Tag cells,
 * the file names, the preview and the writer all ask this list, so they cannot disagree about which
 * units exist. Order = the output's: the conditions first, then the block matchers.
 */
_Static_assert(DRAFT_UNIT_MAX == 2u * MAX_GROUP, "a draft holds MAX_GROUP conditions and MAX_GROUP matchers");

uint32_t draft_units(const struct kof_editor *e, struct draft_unit *out, uint32_t cap)
{
	uint32_t i, n = 0;

	for (i = 0; i < e->dr.n_cnd && n < cap; i++) {
		const struct cond *c = &e->dr.cnd[i];

		/* A sub condition is part of its top-level condition's unit (one file): TODO(owner) at cnd_add_sub. */
		if (c->parent)
			continue;
		out[n].is_grp = 0;
		out[n].idx = i;
		out[n].utype = unit_type(e, c->variant);
		out[n].family = c->family;
		out[n].variant = c->variant;
		out[n].tag = c->tag;
		n++;
	}
	for (i = 0; i < e->dr.n_grp && n < cap; i++) {
		const struct group *q = &e->dr.grp[i];
		uint32_t c;

		if (q->kind != GRP_KIND_SIM)
			continue;
		/*
		 * TODO(owner): a block matcher a condition names (H1, owner 2026-11-26: one condition over every leaf kind). Default
		 * implemented: it is a leaf of that condition and NOT also a unit of its own - two units would be two diagnoses saying
		 * the block matched, one with the condition around it and one without. A block matcher no condition names stays the
		 * unit it was (its tick writes it). Alternative: every ticked block is a unit and a condition only adds to it.
		 */
		for (c = 0; c < e->dr.n_cnd && !cnd_uses(e, &e->dr.cnd[c], i); c++)
			;
		if (c < e->dr.n_cnd)
			continue;
		out[n].is_grp = 1;
		out[n].idx = i;
		out[n].utype = unit_type(e, q->variant);
		out[n].family = q->family;
		out[n].variant = q->variant;
		out[n].tag = q->tag;
		n++;
	}
	return n;
}

/* How many units the draft has: what Generate has to write. */
uint32_t draft_unit_count(const struct kof_editor *e)
{
	struct draft_unit u[DRAFT_UNIT_MAX];

	return draft_units(e, u, DRAFT_UNIT_MAX);
}

/* The units the open tab lists: Patterns its conditions, Blocks its matchers, Graphs none. */
uint32_t draft_units_on_tab(const struct kof_editor *e, uint8_t tab, struct draft_unit *out, uint32_t cap)
{
	struct draft_unit all[DRAFT_UNIT_MAX];
	uint32_t i, n = 0, m = draft_units(e, all, DRAFT_UNIT_MAX);

	if (tab != DT_PATTERNS && tab != DT_BLOCKS)
		return 0;
	for (i = 0; i < m && n < cap; i++)
		if (all[i].is_grp == (tab == DT_BLOCKS))
			out[n++] = all[i];
	return n;
}

/* Where unit (is_grp, idx) is in the output order, or -1 when it is no unit: its cells are not drawn and its name is empty. */
int draft_unit_find(const struct kof_editor *e, int is_grp, uint32_t idx)
{
	struct draft_unit u[DRAFT_UNIT_MAX];
	uint32_t i, n = draft_units(e, u, DRAFT_UNIT_MAX);

	for (i = 0; i < n; i++)
		if (!u[i].is_grp == !is_grp && u[i].idx == idx)
			return (int)i;
	return -1;
}

/* The first `<prefix>_NN.c` (NN 01 to 99) that is not a file of `dir` and not the name of a unit before `k` in `u`; 0 when none is free.
 * THE ONE PLACE A NEW NAME IS NUMBERED: the panel shows it and Save writes it, so they cannot differ. */
uint32_t kofeditor_unit_free_number(const char *dir, const char *prefix, const struct kofeditor_unit_out *u, uint32_t k)
{
	uint32_t nn, j;

	for (nn = 1; nn <= 99u; nn++) {
		char fn[200], path[4400];
		int taken = 0;

		snprintf(fn, sizeof fn, "%s_%02u.c", prefix, nn);
		snprintf(path, sizeof path, "%s/%s", dir, fn);
		for (j = 0; j < k; j++)
			taken |= !strcmp(u[j].fn, fn);
		if (!taken && access(path, F_OK) != 0)
			return nn;
	}
	return 0;
}

/* The name of unit k: the file of the diagnose it carries the id of, else the first free number (see kofeditor_unit_free_number). `u[0..k)` hold the
 * names of the units before it. A number is never derived from where the unit sits in the draft. */
void kofeditor_unit_name_in(const struct kof_editor *e, const char *dir, const struct draft_unit *ul, uint32_t k, struct kofeditor_unit_out *u)
{
	uint32_t lid = ul[k].is_grp ? e->dr.grp[ul[k].idx].link : e->dr.cnd[ul[k].idx].link;
	int li = kofeditor_loaded_find(e, lid);
	char prefix[160];
	uint32_t nn;

	if (li >= 0) {
		snprintf(u[k].fn, sizeof u[k].fn, "%.*s.c", (int)DRAFT_LINK_MAX - 1, e->dr.loaded[li].name);
		return;
	}
	kofeditor_tag_prefix(ul[k].utype, ul[k].family, ul[k].tag, prefix, sizeof prefix);
	nn = kofeditor_unit_free_number(dir, prefix, u, k);
	if (nn)
		snprintf(u[k].fn, sizeof u[k].fn, "%s_%02u.c", prefix, nn);
	else
		snprintf(u[k].fn, sizeof u[k].fn, "%s_--.c", prefix);
}

/* The file name of unit `k` of the list, as Save will write it into the tree's diagnoses directory (kof_draft.tree_dir). */
static void unit_name(const struct kof_editor *e, const struct draft_unit *u, uint32_t k, char *out, size_t cap)
{
	struct kofeditor_unit_out tmp[DRAFT_UNIT_MAX];
	uint32_t j;

	memset(tmp, 0, sizeof tmp);
	for (j = 0; j <= k && j < DRAFT_UNIT_MAX; j++)
		kofeditor_unit_name_in(e, e->dr.tree_dir, u, j, tmp);
	snprintf(out, cap, "%s", tmp[k].fn);
}

void draft_set_tree_dir(struct kof_editor *e, const char *dir)
{
	snprintf(e->dr.tree_dir, sizeof e->dr.tree_dir, "%s", dir ? dir : "");
}

void draft_unit_name(const struct kof_editor *e, int is_grp, uint32_t idx, char *out, size_t cap)
{
	struct draft_unit u[DRAFT_UNIT_MAX];
	int k;

	if (!out || !cap)
		return;
	out[0] = 0;
	draft_units(e, u, DRAFT_UNIT_MAX);
	k = draft_unit_find(e, is_grp, idx);
	if (k >= 0)
		unit_name(e, u, (uint32_t)k, out, cap);
}

void cnd_file_name(const struct kof_editor *e, uint32_t ci, char *out, size_t cap)
{
	draft_unit_name(e, 0, ci, out, cap);
}

void grp_file_name(const struct kof_editor *e, uint32_t g, char *out, size_t cap)
{
	draft_unit_name(e, 1, g, out, cap);
}

/* ---- THE GENERATOR'S OUTPUT: one diagnose source per unit ---------------------- */

/* The variant's LETTERS out of the unit's catalog name "<family>_<letters>" ("Mirai_A" -> "A"), or NULL
 * when the name does not start with the family: the source names the family once, so only letters follow. */
static const char *variant_letters(const struct draft_unit *u)
{
	size_t n = strlen(u->family);

	if (!n || strncmp(u->variant, u->family, n) || u->variant[n] != '_')
		return NULL;
	return u->variant + n + 1u;
}

/*
 * THE DECLARATIONS OF ONE UNIT, as diagsrc items: its name (the file's stem), the header's format
 * and subtype options (the declarations the panel has always had that a diagnose source can say),
 * and the four catalog lines, the unit's: its family, variant and tag, and the type its variant gives (draft_units).
 * ONE function builds the list, for the file that is written and for the preview that lists it, and
 * the text of every line is the shared printer's (kof_dsrc_print): this file has no string code of
 * its own for a declaration.
 *
 * A gap (no family, no variant, no type, no tag) is simply not in the list; the caller that writes
 * refuses before it gets here (kofeditor_draft_unit_gap), the preview shows what is missing.
 *
 * DESIGN (owner 2026-11-25), not built yet: the draft generates signatures as flexibly as possible (YARA-like / engine query):
 * (1) the GLOBAL DECLARE (the panel's top rows, renamed from File metadata/Anomalies), written as before; (2) a CONDITION,
 * if/else and AND/OR, that can itself add file metadata, attributes and anomalies as well as pattern, CFG and lineage, read
 * through the module ABI's query macros. The generation of hash-type signatures is redesigned with it. True or false only.
 * The result is a variant (plain logic) or a tag (the tag verdict). See the DESIGN note above kof_verdict_make_cat (verdict.c).
 * The C-like condition tree, the metadata schema and the metadata-region alternative: the DESIGN note at the head of
 * libkofeng/scanners/objctx_diag_form.c (2026-11-27).
 * BUILT 2026-11-26 for (2) as the form's expression, not as query macros (design_sig_generate.md section 2): a condition's leaves are
 * string matchers M, block matchers H, file metadata and the file format F, anomalies A (kofeditor_leaf.c; KOF_DIAG_FACT,
 * KOF_DIAG_ANOMALY), written by draft_unit_form; the lineage leaf L, if/else and the Result row are open.
 */
void draft_unit_items(const struct kof_editor *e, const char *stem, const struct draft_unit *u, struct kof_dsrc *d)
{
	struct kof_dsrc_item *it;
	uint32_t f;

	memset(d, 0, sizeof *d);
	it = &d->item[d->n++];
	it->kind = KDS_NAME;
	snprintf(it->s1, sizeof it->s1, "%s", stem);
	if (e->dr.fmt_mask) {
		char words[KOF_DSRC_WORDS_LEN] = "";
		size_t at = 0;
		uint64_t val = 0;

		for (f = 0; f < KOF_FMT_COUNT; f++) {
			const char *id = kof_format_ident((uint8_t)f);

			if (!(e->dr.fmt_mask & (1u << f)) || !id)
				continue;
			if (at + strlen(id) + 4u >= sizeof words)
				break;
			at += (size_t)snprintf(words + at, sizeof words - at, "%s%s", at ? " | " : "", id);
			val |= (uint64_t)f;
		}
		it = &d->item[d->n++];
		it->kind = KDS_FORMAT;
		it->v = val;
		snprintf(it->s1, sizeof it->s1, "%s", words);
	}
	if (e->dr.opt_on[OPT_SUBTYPE]) {
		uint32_t sf;

		it = &d->item[d->n++];
		it->kind = KDS_SUBTYPE;
		it->v = e->dr.opt_val[OPT_SUBTYPE];
		/*
		 * WHICH FORMAT THIS SUBTYPE BELONGS TO (kof_dsrc_print's own fmt_hint,
		 * diagsrc.c): ELF, PE and Script all number their subtypes from zero,
		 * so the bare value alone cannot say which word to print it as - this
		 * is the one place that still has the draft's own declared format to
		 * answer it (the printer, downstream, does not). Same source
		 * kv_decl_opts.c's draft_sub_fmt reads for the panel's own display of
		 * this value, minus that function's event-record fallback: a unit
		 * reaching Save with OPT_SUBTYPE on has already had its format
		 * declared, by the panel's own rule that a subtype needs one.
		 */
		for (sf = 0; sf < (uint32_t)KOF_FMT_COUNT; sf++)
			if (e->dr.fmt_mask & (1u << sf)) {
				it->b = (uint16_t)sf;
				break;
			}
	}
	/* The architecture a signature declared as a target (KOF_TARGET_ARCH) is a condition of the diagnose: the engine's fact
	 * for it (KOF_FACT_ARCH_SET), written as a KOF_DIAG_HAS_ATTRB line. The size is one of the options below. */
	if (e->dr.opt_on[OPT_ARCH] && e->dr.opt_val[OPT_ARCH] < 64u) {
		it = &d->item[d->n++];
		it->kind = KDS_ATTRB;
		it->a = (uint16_t)KOF_FACT_ARCH_SET;
		it->v = (uint64_t)1 << e->dr.opt_val[OPT_ARCH];
	}
	/* The size and the file's metadata the header states (OPT_SIZE, OPT_SECTIONS..OPT_ENTRY_PERM), each the engine's fact of
	 * the same name (draft_opt_fact) with the row's comparison (kof_draft.opt_op, in the engine's one form: kof_diag_fact_canon)
	 * and the value the row holds, a KOF_DIAG_HAS_ATTRB line each, in the order of the options. */
	for (f = 0; f < (uint32_t)OPT_COUNT; f++) {
		uint16_t fact = draft_opt_fact((int)f);

		if (!fact || !e->dr.opt_on[f])
			continue;
		it = &d->item[d->n++];
		it->kind = KDS_ATTRB;
		it->a = kof_diag_fact_canon((uint16_t)(fact | KOF_FACT_OP_WORD(e->dr.opt_op[f])));
		it->v = e->dr.opt_val[f];
	}
	/* The gate of the signature (kof_draft.gate), a line a condition, in the order they were added: KOF_DIAG_HAS_ANOMALY carries
	 * the format and the bit, KOF_DIAG_HAS_NUCLEO the capability (the shared printer spells both by the engine's names). */
	for (f = 0; f < e->dr.n_gate && f < KOF_DIAG_MAX_WHEN; f++) {
		const struct kof_diag_when *w = &e->dr.gate[f];

		it = &d->item[d->n++];
		if (w->fact == KOF_FACT_ANOMALY) {
			it->kind = KDS_ANOMALY;
			it->a = (uint16_t)(w->val >> 32);
			it->b = (uint16_t)(w->val & 63u);
		} else {
			it->kind = KDS_NUCLEO;
			it->a = (uint16_t)w->val;
		}
	}
	if (u->family[0]) {
		it = &d->item[d->n++];
		it->kind = KDS_FAMILY;
		snprintf(it->s1, sizeof it->s1, "%s", u->family);
	}
	if (u->variant[0]) {
		it = &d->item[d->n++];
		it->kind = KDS_VARIANT;
		snprintf(it->s1, sizeof it->s1, "%s", variant_letters(u) ? variant_letters(u) : u->variant);
	}
	if (u->utype) {
		it = &d->item[d->n++];
		it->kind = KDS_TYPE;
		it->a = (uint16_t)(u->utype - 1u);
	}
	if (u->tag[0]) {
		it = &d->item[d->n++];
		it->kind = KDS_TAG;
		snprintf(it->s1, sizeof it->s1, "%s", u->tag);
	}
}

/* Why a unit cannot be written, or NULL: the header and the unit must both say what the file is about. */
const char *kofeditor_draft_unit_gap(const struct kof_editor *e, const struct draft_unit *u)
{
	/* What a diagnose has no condition for is refused, not dropped: the file would say less than the panel does. */
	if (e->dr.opt_on[OPT_ARCH] && e->dr.opt_val[OPT_ARCH] >= 64u)
		return "the header names an architecture past the 64 a set of them holds";
	if (!u->family[0])
		return "it has no family";
	if (!u->variant[0])
		return "it has no variant";
	/* No type: the variant is not in the catalog any more, or declares no type (kof_famcat_variant_type). */
	if (!u->utype)
		return "its variant gives no type (the Pathogens catalog has no type for it)";
	if (!u->tag[0])
		return "it has no tag";
	if (!variant_letters(u) || !kof_dsrc_variant_word_ok(variant_letters(u)))
		return "the variant's name is not \"<family>_<letters>\"";
	if (!kof_dsrc_catalog_word_ok(u->family) || !kof_dsrc_catalog_word_ok(u->tag))
		return "a name has a character a diagnose source cannot hold";
	return NULL;
}
