/*
 * kx_cadd - a condition's [+ Add] and its leaf menu at the API level (owner, 2026-11-27: "Test trên output TUI quá lâu. Chỉ test API
 * thôi"): the chooser's open and take functions (kv_chooser.c and its .inc parts, #included for their statics) run on a view whose draft
 * is built in memory, and the draft is checked afterwards. Nothing is drawn: a list's rows are read off the chooser.
 *
 * Pinned: the menu's rows and their order (Pattern matchers, Mutation blocks, File metadata, Anomalies, Sub group, Close group only inside
 * a group, Sub condition; no Lineage); each list holds the leaves of its kind the condition does not name and then the new candidates
 * (one display: leaf_text / marker_row), and a take puts the leaf in at the insertion point; Sub group / Close group / Sub condition; the
 * one leaf menu says "Not" and toggles; the unit's family / variant / tag lists set the unit's fields, the variant list is the family's.
 * RED on addmenu2's viewer: there was no CH_CADD, no group or sub condition verb, and the leaf menu said "Invert M1 to !M1".
 */
#define _GNU_SOURCE
#include "../../kofexamine/kv_chooser.c"
#include "../../kofexamine/kv_chooser_items.c"
#include "../../kofexamine/kv_decl_conds.c"
#include "../../kofexamine/kv_decl_head.c"
#include "../../kofexamine/kv_decl_meta.c"
#include "../info_itab.h"

/* What the rest of the viewer answers, for the object these cases build (an ELF with a block table). The popup layout and the drawing
 * are the viewer's own (kofview.c is linked); what is not reached is left to the unresolved symbols the link ignores. */
static struct object the_obj;
struct object *cur_obj(struct view *v) { (void)v; return &the_obj; }
int blk_section_shown(struct view *v) { (void)v; return 1; }
const struct kdet_object *view_explain(struct view *v, const struct object *ob) { (void)v; (void)ob; return NULL; }
int cmatch_ok(struct view *v, uint32_t c, uint32_t m)
{
	uint8_t k;
	uint32_t n;

	return kofeditor_leaf_of(&v->ed, m, &k, &n) && !cnd_uses(&v->ed, &v->ed.dr.cnd[c], m);
}
static int fails, checks;
static struct view V;

#define CK(cond, what) do { checks++; if (!(cond)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, what); fails++; } } while (0)

/* The rows of the chooser as text, joined by '|'. */
static const char *rows(void)
{
	static char out[4096];
	size_t at = 0;
	int i;

	out[0] = 0;
	for (i = 0; i < V.ch.n && at + CH_W + 2u < sizeof out; i++)
		at += (size_t)snprintf(out + at, sizeof out - at, "%s%s", i ? "|" : "", V.ch.item[i]);
	return out;
}

/* Open `what` with `arg` and take the row whose text starts with `label` (the sub list a row opens replaces the chooser in hand). */
static int pick(int what, uint32_t arg, const char *label)
{
	int i;

	ch_open(&V, what, arg, 1, 1);
	for (i = 0; i < V.ch.n; i++)
		if (!strncmp(V.ch.item[i], label, strlen(label))) {
			V.ch.sel = i;
			ch_take(&V);
			return 1;
		}
	return 0;
}

/* [+ Add] of condition ci > `item` > the row starting with `sub` (none for the verbs that take no list). */
static int add(uint32_t ci, const char *item, const char *sub)
{
	int i;

	if (!pick(CH_CADD, ci, item))
		return 0;
	if (!sub)
		return 1;
	if (!V.ch.open || V.ch.what != CH_CADD_LEAF)
		return 0;
	for (i = 0; i < V.ch.n; i++)
		if (!strncmp(V.ch.item[i], sub, strlen(sub))) {
			V.ch.sel = i;
			ch_take(&V);
			return 1;
		}
	return 0;
}

static void str_decl(const char *s)
{
	struct decl *d = decl_push(&V.ed);

	memset(d, 0, sizeof *d);
	d->bytes = malloc(strlen(s));
	memcpy(d->bytes, s, strlen(s));
	d->nbytes = d->len = (uint32_t)strlen(s);
	snprintf(d->rgn, sizeof d->rgn, "%s", "-");
}

static void fresh(void)
{
	uint32_t i;

	for (i = 0; i < V.ed.dr.n_decl; i++)
		free(V.ed.dr.decl[i].bytes);
	free(V.ed.dr.decl);
	memset(&V.ed.dr, 0, sizeof V.ed.dr);
	the_obj.ctx.format = KOF_FMT_ELF;
}

static void menu(void)
{
	fresh();
	str_decl("GCC");
	cnd_add(&V.ed);
	ch_open(&V, CH_CADD, 0, 1, 1);
	/* (2026-11-29: no "File metadata" row: a metadata block is made in the Metadata table, and "Metadata" lists the blocks when there are) */
	CK(V.ch.open && !strcmp(rows(), "Pattern matchers|Mutation blocks|Sub group|Sub condition"), rows());
	ch_open(&V, CH_CADD, 5, 1, 1);
	CK(!V.ch.open || V.ch.n == 0, "no menu for a condition that is not there");
	/* Mutation blocks with nothing ticked: no list, the status line says why */
	ch_open(&V, CH_CADD_LEAF, CH_PAIR(0, CADD_H), 1, 1);
	CK(V.ch.n == 0 && strstr(V.ed.dr.warn, "no block is ticked"), V.ed.dr.warn);
}

static void leaves_and_groups(void)
{
	fresh();
	str_decl("GCC");
	str_decl("GNU");
	str_decl("Linux");
	cnd_add(&V.ed);
	CK(add(0, "Pattern matchers", "1  str"), "string 1 offered");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "M1") && V.ed.dr.n_grp == 1u, V.ed.dr.cnd[0].expr);
	/* the list of a second condition holds the leaf M1 and the new strings, in that order */
	cnd_add(&V.ed);
	ch_open(&V, CH_CADD_LEAF, CH_PAIR(1, CADD_M), 1, 1);
	CK(V.ch.n == 3 && !strncmp(V.ch.item[0], "M1", 2) && strstr(V.ch.item[1], "2  str") && strstr(V.ch.item[2], "3  str"), rows());
	cnd_remove(&V.ed, 1);
	/* the owner's example */
	CK(add(0, "Sub group", NULL) && add(0, "Sub group", NULL), "two groups");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "M1&(())"), V.ed.dr.cnd[0].expr);
	ch_open(&V, CH_CADD, 0, 1, 1);
	CK(strstr(rows(), "Sub group|Close group|Sub condition") != NULL, rows());
	CK(add(0, "Pattern matchers", "2  str"), "string 2");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "M1&((M2))"), V.ed.dr.cnd[0].expr);
	CK(add(0, "Close group", NULL) && add(0, "Pattern matchers", "3  str"), "close, string 3");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "M1&((M2)&M3)"), V.ed.dr.cnd[0].expr);
	CK(add(0, "Close group", NULL), "the last close");
	ch_open(&V, CH_CADD, 0, 1, 1);
	CK(!strstr(rows(), "Close group") && !strstr(rows(), "Pattern matchers"), rows());   /* nothing left to add: no row */
	/* the leaf menu: Not, Switch only with somewhere to go, Remove */
	ch_open(&V, CH_CMATCH2, CH_PAIR(0, 0), 1, 1);
	CK(V.ch.n == 2 && !strcmp(V.ch.item[0], "Not") && !strcmp(V.ch.item[1], "Remove matcher M1"), rows());
	CK(pick(CH_CMATCH2, CH_PAIR(0, 0), "Not"), "Not taken");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "!M1&((M2)&M3)"), V.ed.dr.cnd[0].expr);
	CK(pick(CH_CMATCH2, CH_PAIR(0, 1), "Not") && !strcmp(V.ed.dr.cnd[0].expr, "!M1&((!M2)&M3)"), V.ed.dr.cnd[0].expr);
	CK(pick(CH_CMATCH2, CH_PAIR(0, 0), "Not") && !strcmp(V.ed.dr.cnd[0].expr, "M1&((!M2)&M3)"), V.ed.dr.cnd[0].expr);
	CK(pick(CH_CMATCH2, CH_PAIR(0, 2), "Remove") && !strcmp(V.ed.dr.cnd[0].expr, "M1&((!M2))"), V.ed.dr.cnd[0].expr);
	/* a leaf the condition names already is not offered again */
	ch_open(&V, CH_CADD_LEAF, CH_PAIR(0, CADD_M), 1, 1);
	CK(V.ch.n == 1 && !strncmp(V.ch.item[0], "M3", 2), rows());
}

/* How many rows of the open chooser are exactly `text`. */
static int count_rows(const char *text)
{
	int i, n = 0;

	for (i = 0; i < V.ch.n; i++)
		n += !strcmp(V.ch.item[i], text);
	return n;
}

static void subs_and_facts(void)
{
	char lab[16];

	fresh();
	str_decl("GCC");
	cnd_add(&V.ed);
	CK(add(0, "Pattern matchers", "1  str"), "string 1");
	CK(add(0, "Sub condition", NULL) && V.ed.dr.n_cnd == 2u && V.ed.dr.cnd[1].parent == 1u, "1.1");
	CK(add(1, "Sub condition", NULL) && V.ed.dr.cnd[2].parent == 2u, "1.1.1 from 1.1");
	cnd_label(&V.ed, 2, lab, sizeof lab);
	CK(!strcmp(lab, "1.1.1"), lab);
	/* Metadata: the Metadata table's blocks, by their sentence (2026-11-29: the File metadata list of the condition is the table now) */
	ch_open(&V, CH_CADD, 1, 1, 1);
	CK(!strstr(rows(), "Metadata"), rows());                  /* no block yet: no row */
	CK(draft_fleaf_add(&V.ed, KOF_FACT_FORMAT, KOF_FMT_ELF) == 0, "a block of the table");
	CK(add(1, "Metadata", "F1  file.format is ELF") && !strcmp(V.ed.dr.cnd[1].expr, "F1"), V.ed.dr.cnd[1].expr);
	/* listed once for another condition (the parent of 1.1), never for the condition that holds it */
	ch_open(&V, CH_CADD_LEAF, CH_PAIR(0, CADD_F), 1, 1);
	CK(V.ch.n == 1 && count_rows("F1  file.format is ELF") == 1, rows());
	CK(add(0, "Metadata", "F1") && V.ed.dr.n_mb == 1u && strstr(V.ed.dr.cnd[0].expr, "F1"), V.ed.dr.cnd[0].expr);
	ch_open(&V, CH_CADD_LEAF, CH_PAIR(0, CADD_F), 1, 1);
	CK(V.ch.n == 0, rows());
	/* a full condition text: the leaf is made and the refusal said */
	memset(V.ed.dr.cnd[0].expr, 0, sizeof V.ed.dr.cnd[0].expr);
	memset(V.ed.dr.cnd[0].expr, '(', 31);
	memset(V.ed.dr.cnd[0].expr + 31, ')', 31);
	V.ed.dr.cnd[0].depth = 31;
	CK(add(0, "Sub group", NULL) && strstr(V.ed.dr.warn, "no room for another group"), V.ed.dr.warn);
	while (V.ed.dr.n_cnd < MAX_GROUP)
		cnd_add(&V.ed);
	ch_open(&V, CH_CADD, 0, 1, 1);
	CK(!strstr(rows(), "Sub condition"), rows());
}

static void verdict(void)
{
	int created;
	struct kv_fam_ui *u;
	uint32_t f = 0, w = 0;

	fresh();
	/* The catalog as fam_ensure keeps it, made here (its dialog's fields are the drawing's): what it lends the editor is checked below. */
	u = calloc(1, sizeof *u);
	CK(u != NULL, "the catalog is made");
	if (!u)
		return;
	kof_famcat_init(&u->cat, u->fam, KV_FAM_MAX_FAMILY, u->var, KV_FAM_MAX_VARIANT);
	V.fam = u;
	V.ed.cat = &u->cat;
	CK(fam_ensure(&V, &created) == u && !created, "an existing catalog is the one asked");
	(void)kof_famcat_add_family(&u->cat, "Mirai", NULL, 1u << KOF_MALTYPE_BOTNET, &f);
	(void)kof_famcat_add_variant(&u->cat, f, NULL, (1u << KOF_MALTYPE_ROOTKIT) | (1u << KOF_MALTYPE_TROJAN), 0, &w);
	(void)kof_famcat_add_family(&u->cat, "Zeus", NULL, 1u << KOF_MALTYPE_TROJAN, &f);
	cnd_add(&V.ed);
	CK(pick(CH_UFAM, 0, "Mirai") && !strcmp(V.ed.dr.cnd[0].family, "Mirai") && !V.ed.dr.cnd[0].variant[0], "Mirai, no variant yet");
	ch_open(&V, CH_UVAR, 0, 1, 1);
	CK(V.ch.n == 2 && strstr(rows(), "Mirai_A") && strstr(rows(), "Mirai_B") && !strstr(rows(), "Zeus"), rows());
	CK(pick(CH_UVAR, 0, "Mirai_B") || (V.ch.n && (V.ch.sel = 1, ch_take(&V), 1)), "variant B");
	CK(!strcmp(V.ed.dr.cnd[0].variant, "Mirai_B"), V.ed.dr.cnd[0].variant);
	{
		struct draft_unit du[DRAFT_UNIT_MAX];
		uint32_t lo = (uint32_t)KOF_MALTYPE_ROOTKIT < (uint32_t)KOF_MALTYPE_TROJAN ? KOF_MALTYPE_ROOTKIT : KOF_MALTYPE_TROJAN;

		CK(V.ed.cat == &u->cat, "the editor reads the viewer's catalog");
		CK(draft_units(&V.ed, du, DRAFT_UNIT_MAX) == 1u && du[0].utype == (uint8_t)(lo + 1u), "the type is the variant's lowest");
	}
	CK(pick(CH_UFAM, 0, "Zeus") && !strcmp(V.ed.dr.cnd[0].family, "Zeus") && !strcmp(V.ed.dr.cnd[0].variant, "Zeus_A"),
	   "another family: its one variant is taken");
	fam_free(&V);
	CK(V.ed.cat == NULL, "a freed catalog is no longer lent");
}

/*
 * THE TOP MENU IS FIXED (owner, 2026-11-27: "tại sao khi tao add metadata vào condition xong cái menu + Add lại có thêm 1 cái menu F1
 * metadata?"): after a leaf of each kind - M, H, F, A - is put into a condition, and in a sub condition, the condition's [+ Add] menu holds
 * only its fixed rows (Pattern matchers, Mutation blocks, File metadata, Anomalies, Sub group, Close group inside a group, Sub
 * condition), never a row per leaf; and no list offers a leaf the condition already names.
 */
static int menu_is_fixed(uint32_t ci)
{
	static const char *const fixed[] = { "Pattern matchers", "Mutation blocks", "Metadata", "Anomalies", "Sub group",
					     "Close group", "Sub condition" };
	int i;
	size_t k;

	ch_open(&V, CH_CADD, ci, 1, 1);
	for (i = 0; i < V.ch.n; i++) {
		for (k = 0; k < sizeof fixed / sizeof fixed[0] && strcmp(V.ch.item[i], fixed[k]); k++)
			;
		if (k == sizeof fixed / sizeof fixed[0])
			return 0;
	}
	return V.ch.n > 0;
}

/* No row of any kind's list of condition `ci` names a leaf the condition already holds. */
static int lists_skip_held(uint32_t ci)
{
	uint32_t kind;
	int i;

	for (kind = 0; kind <= CADD_A; kind++) {
		if (kind == CADD_L)
			continue;
		ch_open(&V, CH_CADD_LEAF, CH_PAIR(ci, kind), 1, 1);
		for (i = 0; i < V.ch.n; i++) {
			uint8_t k;
			uint32_t n;
			const char *end;

			if (kofeditor_leaf_parse(V.ch.item[i], &k, &n, &end) &&
			    cnd_has_id(&V.ed.dr.cnd[ci], k, n))
				return 0;
		}
	}
	return 1;
}

static void fixed_menu(void)
{
	static struct mtn_block blk[2];
	int a;

	fresh();
	str_decl("GCC");
	str_decl("GNU");
	memset(blk, 0, sizeof blk);
	blk[0].n_hash = 20;
	blk[0].sig = KGENOME_MUTATION_SIG_WINDOWS;
	blk[0].id = 0x1234u;
	V.ed.dr.blk = blk;
	V.ed.dr.n_blk = 1;
	V.ed.dr.cap_blk = 2;
	blk_set_picked(&V.ed, 0, 1);                       /* the Blocks tab's tick: H1 */
	a = draft_aleaf_add(&V.ed, ((uint64_t)KOF_FMT_ELF << 32) | 0u);
	cnd_add(&V.ed);
	CK(menu_is_fixed(0), rows());
	CK(add(0, "Pattern matchers", "1  str"), "M1 added");
	CK(menu_is_fixed(0) && lists_skip_held(0), rows());
	CK(add(0, "Mutation blocks", "H1"), "H1 added");
	CK(menu_is_fixed(0) && lists_skip_held(0), rows());
	CK(draft_fleaf_add(&V.ed, KOF_FACT_FORMAT, KOF_FMT_ELF) == 0 && add(0, "Metadata", "F1"), "F1 added");
	CK(!strcmp(V.ed.dr.cnd[0].expr, "M1&H1&F1"), V.ed.dr.cnd[0].expr);
	CK(menu_is_fixed(0) && lists_skip_held(0), rows());
	if (a >= 0) {
		char an[CH_W];

		CK(draft_gate_text(&V.ed.dr.aleaf[0], an, sizeof an) > 0, "the anomaly has a name");
		CK(add(0, "Anomalies", an), "A1 added, listed by its name");
		CK(!strcmp(V.ed.dr.cnd[0].expr, "M1&H1&F1&A1") && menu_is_fixed(0) && lists_skip_held(0), V.ed.dr.cnd[0].expr);
	}
	/* and in a sub condition */
	CK(add(0, "Sub condition", NULL), "1.1");
	CK(add(1, "Metadata", "F1") && strstr(V.ed.dr.cnd[1].expr, "F1") && V.ed.dr.n_mb == 1u, "F1 in 1.1, the same block");
	CK(menu_is_fixed(1) && lists_skip_held(1), rows());
	CK(add(1, "Pattern matchers", "M1"), "M1 in 1.1");
	CK(menu_is_fixed(1) && lists_skip_held(1), rows());
	V.ed.dr.blk = NULL;
	V.ed.dr.n_blk = 0;
}

/*
 * A METADATA BLOCK IN A CONDITION IS ITS TOKEN (owner, 2026-11-27) AND IS EDITED IN THE TABLE (owner, 2026-11-29): its leaf menu is Not and
 * Remove, and Remove from the last condition naming it keeps the block (the table shows it). CHANGED: the menu had Comparison and Value
 * (condui2), which are the block's clause's now.
 */
static void fact_menu(void)
{
	uint32_t s;

	fresh();
	cnd_add(&V.ed);
	CK(draft_fleaf_add(&V.ed, KOF_FACT_SEGMENTS, 2) == 0, "F1 made");
	s = LEAF_SLOT_F(0);
	CK(cnd_append_leaf(&V.ed, 0, s), "F1 in the condition");
	ch_open(&V, CH_CMATCH2, CH_PAIR(0, s), 1, 1);
	CK(!strcmp(rows(), "Not|Remove matcher F1"), rows());
	CK(pick(CH_CMATCH2, CH_PAIR(0, s), "Remove") && !V.ed.dr.cnd[0].expr[0] && V.ed.dr.n_mb == 1u, "the block stays in the table");
}

/*
 * KV-MENU-1 (2026-11-29): an empty child list leaves no parent menu open. RED on the base: [+ Add] > Mutation blocks with nothing ticked
 * opened nothing and the parent stayed drawn (v->ch_up open, v->ch closed: drawn and dead). Two empty children: that one, and the
 * Metadata table's Sections when the file had none (that list is gone: metamenu).
 */
static void empty_child(void)
{
	fresh();
	cnd_add(&V.ed);
	V.ch_up.open = 0;
	CK(pick(CH_CADD, 0, "Mutation blocks"), "Mutation blocks taken");
	CK(!V.ch.open && !V.ch_up.open, "a parent menu is left open over an empty child");
	/* (the Metadata table's Sections opened an object list that could be empty; since metamenu it opens the attributes, never empty) */
	the_obj.ctx.file_header = NULL;
	V.mpend_group = 0;
	/* a child that opens keeps its parent drawn */
	CK(pick(CH_MGROUP, 0, "File"), "File taken");
	CK(V.ch.open && V.ch.what == CH_MATTR && V.ch_up.open && V.ch_up.what == CH_MGROUP, rows());
}

/* Open `what` with `arg` and take the row equal to `label`. */
static int pick_eq(int what, uint32_t arg, const char *label)
{
	int i;

	ch_open(&V, what, arg, 1, 1);
	for (i = 0; i < V.ch.n; i++)
		if (!strcmp(V.ch.item[i], label)) {
			V.ch.sel = i;
			ch_take(&V);
			return 1;
		}
	return 0;
}

/* Take the row equal to `label` of the chooser in hand. */
static int take_eq(const char *label)
{
	int i;

	for (i = 0; V.ch.open && i < V.ch.n; i++)
		if (!strcmp(V.ch.item[i], label)) {
			V.ch.sel = i;
			ch_take(&V);
			return 1;
		}
	return 0;
}

/* The text of row k of leaf bi as the table draws it: its sentence (draft_mblock_text). */
static const char *mleaf_text(uint32_t bi)
{
	static char t[400];

	draft_mblock_text(&V.ed, bi, t, sizeof t);
	return t;
}

/*
 * THE METADATA TABLE, ONE LEAF A ROW (owner, 2026-11-29: "metadata chỉ nên là leaf condition"; "bỏ menu header"; "cái hold entry cũng bỏ
 * luôn"; "Thêm vấn đề linking ... vào trong menu file"; "entropy là entropy"; "cần cơ chế thêm và bỏ enum vào trong"; "cái menu khi click lên
 * number trong metadata loại bỏ hoàn toàn"; "dùng chung API tạo toán tử"): the add menu is the group, then the attributes the file's format
 * has; an attribute's pick makes ONE leaf with its type's operator and this file's first value; the operator is the one operator list (the
 * Gate's option rows open the same); a list's value cell ticks values in and out and stays up; a number goes to the number editor with no
 * menu. RED on metamenu's viewer: an ELF listed a Header group, segments listed "holds entry", entropy read "entropy (x100)", a block had
 * [+] / clauses (CH_MBLOCK, CH_MCLAUSE), a number's value opened "this file / Other... / Field...", the operators of a leaf and of a Gate
 * option were two lists (CH_MOP, CH_OPT_OP), and a name took contains / startswith.
 */
static void meta_menus(void)
{
	static struct kgenome_elf_info ei;
	itab_elf(&ei);
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	static uint8_t bytes[0x400];
	const struct mclause *c;

	fresh();
	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	ei.valid = 1;
	ei.e_type = 2;
	ei.e_machine = 62;
	ei.elf_class = 2;
	ei.sec_count = 2;
	snprintf(ei.sec[0].name, sizeof ei.sec[0].name, "%s", ".text");
	ei.sec[0].type = 1;
	ei.sec[0].flags = 0x6;
	ei.sec[0].file_off = 0x40;
	ei.sec[0].file_size = 100;
	snprintf(ei.sec[1].name, sizeof ei.sec[1].name, "%s", ".data");
	ei.sec[1].type = 1;
	ei.sec[1].flags = 0x3;
	ei.seg_count = 1;
	ei.seg[0].type = 1;
	ei.seg[0].perm = 5;
	the_obj.ctx.file_header = &ei;
	the_obj.buf.p = bytes;
	the_obj.buf.n = sizeof bytes;
	/* level 1, an ELF: no Header */
	ch_open(&V, CH_MGROUP, 0, 1, 1);
	CK(!strcmp(rows(), "File|Entry point|Sections|Segments"), rows());
	/* level 2: File has the ELF's type, machine, class and linking; Sections their count; Segments no "holds entry" */
	CK(pick(CH_MGROUP, 0, "File") && V.ch.what == CH_MATTR && !strcmp(rows(), "filesize|format|type|machine|class|linking"), rows());
	CK(pick(CH_MGROUP, 0, "Sections") && !strcmp(rows(), "number_of_sections|name|type|flags|size|offset|address|entropy"), rows());
	CK(pick(CH_MGROUP, 0, "Segments") && !strcmp(rows(), "number_of_segments|type|flags|file_size|memory_size|offset|virtual_address|entropy"), rows());
	CK(V.ch_up.open && V.ch_up.what == CH_MGROUP, "the groups stay drawn beside the attributes");
	CK(V.ed.dr.n_mb == 0u, "nothing in the table before an attribute is picked");
	/* a name: "is", this file's first name; its value cell is the names ticked in and out, the list staying up */
	CK(pick(CH_MGROUP, 0, "Sections") && take_eq("name") && V.ed.dr.n_mb == 1u && !V.ch.open, "an attribute's pick makes the leaf");
	c = &V.ed.dr.mb[0].cl;
	CK(c->op == KOF_MO_IS && c->n_val == 1u && c->val[0].tag == KOF_MV_TEXT && !strcmp(c->val[0].text, ".text"), mleaf_text(0));
	CK(!strcmp(mleaf_text(0), "section.name is \".text\""), mleaf_text(0));
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_LEAF, 0), 1, 1);
	CK(!V.ch.open || !V.ch.n, "is opens no operator list");  /* no contains, no startswith: nothing to switch to */
	V.ch.open = 0;
	ch_open(&V, CH_MVAL, 0, 1, 1);
	CK(!strcmp(rows(), "[x] .text|[ ] .data"), rows());
	CK(take_eq("[ ] .data") && V.ch.open && V.ch.what == CH_MVAL && !strcmp(rows(), "[x] .text|[x] .data"), rows());
	CK(!strcmp(mleaf_text(0), "section.name any of [\".text\", \".data\"]"), mleaf_text(0));
	CK(take_eq("[x] .text") && !strcmp(rows(), "[ ] .text|[x] .data") && !strcmp(mleaf_text(0), "section.name is \".data\""), rows());
	V.ch.open = 0;
	/* flags: "has", the first flag this file's value holds; ticked in and out */
	CK(pick(CH_MGROUP, 0, "Sections") && take_eq("flags") && V.ed.dr.n_mb == 2u, "a flags leaf");
	CK(!strcmp(mleaf_text(1), "section.flags has SHF_ALLOC"), mleaf_text(1));
	/* "has" of ONE flag and "is" of an enum or a name: an operator with no other to switch to opens nothing, by the menu or by a press on
	 * the row (owner 2026-11-29: "Loại bỏ cái clickable với menu của toán tử is ... tương tự với has"; "flag chỉ 1 cờ thì has cũng được").
	 * RED on metafix: a one-row list "has" opened */
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_LEAF, 1), 1, 1);
	CK(!V.ch.open || !V.ch.n, "has opens no operator list");
	V.ch.open = 0;
	V.mb_op[1][0] = 10;
	V.mb_op[1][1] = 12;
	V.mb_val[1][0] = V.mb_val[1][1] = -1;
	g_cols = 80;
	g_mx = 11;
	hit_row_meta(&V, 1);
	CK(!V.ch.open, "a press on has opens nothing");
	/* two values or more stand in [ ] (owner: "có 2 element trở lên thì để trong ngoặc vuông"); one stands alone. RED on metafix */
	CK(pick_eq(CH_MVAL, 1, "[ ] SHF_EXECINSTR") && !strcmp(mleaf_text(1), "section.flags all of [SHF_ALLOC, SHF_EXECINSTR]"), mleaf_text(1));
	/* two flags or more: all of / any of, pressable (owner: "flag (như permission) thì click được và đổi thành all of"). RED on metaid: has
	 * was the one operator of flags */
	V.ch.open = 0;
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_LEAF, 1), 1, 1);
	CK(!strcmp(rows(), "all of|any of"), rows());
	CK(take_eq("any of") && V.ed.dr.mb[1].cl.op == KOF_MO_HAS_ANY && !strcmp(mleaf_text(1), "section.flags any of [SHF_ALLOC, SHF_EXECINSTR]"),
	   mleaf_text(1));
	CK(pick_eq(CH_MVAL, 1, "[x] SHF_ALLOC") && !strcmp(mleaf_text(1), "section.flags has SHF_EXECINSTR"), mleaf_text(1));
	V.ch.open = 0;
	/* an enum: "is" this file's value; any / none / invalid only where they can happen - static or dynamic is derived and never absent,
	 * so neither is offered (owner 2026-11-29: "có một số vị trí hơi thừa giữa invalid và none. VÍ dụ linking"). RED on metaid */
	CK(pick(CH_MGROUP, 0, "File") && take_eq("linking") && !strcmp(mleaf_text(2), "file.linking is static"), mleaf_text(2));
	ch_open(&V, CH_MVAL, 2, 1, 1);
	CK(!strcmp(rows(), "[x] static|[ ] dynamic"), rows());
	CK(take_eq("[ ] dynamic") && !strcmp(mleaf_text(2), "file.linking any of [static, dynamic]"), mleaf_text(2));
	V.ch.open = 0;
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_LEAF, 2), 1, 1);
	CK(!V.ch.open || !V.ch.n, "is opens no operator list");
	V.ch.open = 0;
	CK(pick(CH_MGROUP, 0, "File") && take_eq("type") && !strcmp(mleaf_text(3), "file.type is ET_EXEC"), mleaf_text(3));
	/* a number: ==, this file's value; the operator list is the engine's five; the value cell opens NO menu, the number editor seeded
	 * with the value; an entropy is its real value, a '.' typed only where it has decimals */
	CK(pick(CH_MGROUP, 0, "Sections") && take_eq("size") && V.ed.dr.n_mb == 5u, "a number leaf");
	c = &V.ed.dr.mb[4].cl;
	CK(c->op == KOF_MO_EQ && c->num == 100u && !strcmp(mleaf_text(4), "section.size == 100"), mleaf_text(4));
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_LEAF, 4), 1, 1);
	CK(!strcmp(rows(), "==|<|<=|>|>="), rows());
	CK(take_eq(">") && V.ed.dr.mb[4].cl.op == KOF_MO_GT, ">");
	ch_open(&V, CH_MVAL, 4, 1, 1);
	CK(!V.ch.open || !V.ch.n, "a number's value opens no list");
	CK(pick(CH_MGROUP, 0, "Sections") && take_eq("entropy") && !strcmp(mleaf_text(5), "section.entropy == 0.00"), mleaf_text(5));
	/* the Gate's option rows open the SAME operator list */
	V.ed.dr.opt_on[OPT_SIZE] = 1;
	V.ed.dr.opt_op[OPT_SIZE] = KOF_FACT_OP_GE;
	ch_open(&V, CH_OP, CH_PAIR(CH_OP_OPTION, OPT_SIZE), 1, 1);
	CK(!strcmp(rows(), "==|<|<=|>|>="), rows());
	CK(take_eq("<") && V.ed.dr.opt_op[OPT_SIZE] == KOF_FACT_OP_LT, "the option's comparison is the fact's word for <");
	/* a PE keeps its Header group */
	memset(&pi, 0, sizeof pi); itab_pe(&pi);
	pi.valid = 1;
	pi.n_dirs = 16;
	pi.dir[1].size = 0x28;
	the_obj.ctx.format = KOF_FMT_PE;
	the_obj.ctx.file_header = &pi;
	ch_open(&V, CH_MGROUP, 0, 1, 1);
	CK(!strcmp(rows(), "File|Entry point|Header|Sections|Data directories|Imports|Exports|Resources|Signature"), rows());
	CK(pick(CH_MGROUP, 0, "File") && !strcmp(rows(), "filesize|format"), rows());
	CK(pick(CH_MGROUP, 0, "Header") &&
	   !strcmp(rows(), "machine|characteristics|subsystem|dll_characteristics|timestamp|number_of_sections|size_of_image|linker_version.major"),
	   rows());
	CK(pick(CH_MGROUP, 0, "Data directories") && take_eq("name") && !strcmp(mleaf_text(6), "directory.name is IMAGE_DIRECTORY_ENTRY_IMPORT"), mleaf_text(6));
	/* another object kind has the File group only */
	the_obj.ctx.format = KOF_FMT_SCRIPT;
	ch_open(&V, CH_MGROUP, 0, 1, 1);
	CK(!strcmp(rows(), "File"), rows());
	the_obj.ctx.format = KOF_FMT_ELF;
	the_obj.ctx.file_header = NULL;
	the_obj.buf.p = NULL;
	the_obj.buf.n = 0;
	/* the condition's leaf menu says "Switch matcher" (owner: "ghi gọn là Switch matcher là được") */
	fresh();
	str_decl("AAA");
	str_decl("BBB");
	cnd_add(&V.ed);
	cnd_add(&V.ed);
	CK(add(0, "Pattern matchers", "1  str") && add(1, "Pattern matchers", "2  str"), "two matchers in two conditions");
	ch_open(&V, CH_CMATCH2, CH_PAIR(0, 0), 1, 1);
	CK(strstr(rows(), "Switch matcher") && !strstr(rows(), "Switch to another"), rows());
}

/*
 * A LEAF'S OBJECT ID MENU (metaid, owner 2026-11-29: "segment hay section là clickable. Xong menu phải có các chức năng 1. chọn id ví dụ id
 * number, any 2. create new id (và cả xóa id đã có)"; "số lượng id phải limit theo tiêu chuẩn"): any, the group's IDs (the leaf's own
 * ticked), New ID only while the group has fewer IDs than the open file has objects of it, Delete ID n; the cell is pressed to open it;
 * an attribute of the whole group has no cell and no menu. RED on metaid: no ID existed.
 */
static void meta_id_menu(void)
{
	static struct kgenome_elf_info ei;
	itab_elf(&ei);
	static uint8_t bytes[0x400];
	char t[32];

	fresh();
	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	ei.valid = 1;
	ei.e_type = 2;
	ei.sec_count = 2;
	snprintf(ei.sec[0].name, sizeof ei.sec[0].name, "%s", ".text");
	ei.sec[0].type = 1;
	snprintf(ei.sec[1].name, sizeof ei.sec[1].name, "%s", ".data");
	ei.sec[1].type = 1;
	ei.seg_count = 1;
	ei.seg[0].type = 1;
	the_obj.ctx.format = KOF_FMT_ELF;
	the_obj.ctx.file_header = &ei;
	the_obj.buf.p = bytes;
	the_obj.buf.n = sizeof bytes;
	CK(pick(CH_MGROUP, 0, "Sections") && take_eq("name") && pick(CH_MGROUP, 0, "Sections") && take_eq("type") &&
	   pick(CH_MGROUP, 0, "Sections") && take_eq("flags") && pick(CH_MGROUP, 0, "Sections") && take_eq("number_of_sections") &&
	   pick(CH_MGROUP, 0, "Segments") && take_eq("type") && V.ed.dr.n_mb == 5u, "five leaves");
	draft_mblock_id_text(&V.ed, 0, t, sizeof t);
	CK(!strcmp(t, "ID: any"), t);
	draft_mblock_id_text(&V.ed, 3, t, sizeof t);
	CK(!t[0], "number_of_sections has no ID cell");
	ch_open(&V, CH_MID, 3, 1, 1);
	CK(!V.ch.open || !V.ch.n, "and no ID menu");
	V.ch.open = 0;
	/* the cell is a press */
	V.mb_id[0][0] = 5;
	V.mb_id[0][1] = 11;
	g_cols = 120;
	g_mx = 6;
	hit_row_meta(&V, 0);
	CK(V.ch.open && V.ch.what == CH_MID && !strcmp(rows(), "[x] any|New ID"), rows());
	CK(take_eq("New ID") && draft_mblock_id_num(&V.ed, 0) == 1u && !strcmp(mleaf_text(0), "ID: 1 section.name is \".text\""), mleaf_text(0));
	ch_open(&V, CH_MID, 1, 1, 1);
	CK(!strcmp(rows(), "[x] any|[ ] ID 1|New ID|Delete ID 1"), rows());
	CK(take_eq("New ID") && draft_mblock_id_num(&V.ed, 1) == 2u, "a second ID");
	/* two sections in the file, two IDs: no third */
	ch_open(&V, CH_MID, 2, 1, 1);
	CK(!strcmp(rows(), "[x] any|[ ] ID 1|[ ] ID 2|Delete ID 1|Delete ID 2"), rows());
	CK(take_eq("[ ] ID 2") && draft_mblock_id_num(&V.ed, 2) == 2u, "an existing ID");
	ch_open(&V, CH_MID, 2, 1, 1);
	CK(!strcmp(rows(), "[ ] any|[ ] ID 1|[x] ID 2|Delete ID 1|Delete ID 2"), rows());
	/* Delete ID 1: its leaf is any, ID 2 is now ID 1 and is still the same object for both its leaves (never merged) */
	CK(take_eq("Delete ID 1") && draft_mblock_id_num(&V.ed, 0) == 0u && draft_mblock_id_num(&V.ed, 1) == 1u &&
	   draft_mblock_id_num(&V.ed, 2) == 1u && V.ed.dr.mb[1].idt == V.ed.dr.mb[2].idt, "deleted, renumbered");
	CK(strstr(V.ed.dr.warn, "1 leaf") != NULL, V.ed.dr.warn);
	/* the segments are another group: their own IDs, one segment in the file, one ID */
	ch_open(&V, CH_MID, 4, 1, 1);
	CK(!strcmp(rows(), "[x] any|New ID"), rows());
	CK(take_eq("New ID") && draft_mblock_id_num(&V.ed, 4) == 1u, "a segment's ID 1");
	ch_open(&V, CH_MID, 4, 1, 1);
	CK(!strcmp(rows(), "[ ] any|[x] ID 1|Delete ID 1"), rows());
	V.ch.open = 0;
	the_obj.ctx.file_header = NULL;
	the_obj.buf.p = NULL;
	the_obj.buf.n = 0;
}

int main(void)
{
	menu();
	leaves_and_groups();
	subs_and_facts();
	verdict();
	fixed_menu();
	fact_menu();
	empty_child();
	meta_menus();
	meta_id_menu();
	fresh();
	printf("kx_cadd: %d check(s), %d failure(s)%s\n", checks, fails, fails ? "" : " - ok");
	return fails != 0;
}
