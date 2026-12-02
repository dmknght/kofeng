/*
 * kv_chooser_meta.inc - THE METADATA TABLE'S MENUS. A fragment of kv_chooser.c (its statics), like the open and take parts.
 *
 * THE ADD MENU IS TWO LEVELS (owner, 2026-11-29: "submenu là các attribute của từng loại"): the GROUPS the object's format has (CH_MGROUP:
 * File, Entry point, and the ELF's or the PE's own; no Header group for an ELF), then the group's ATTRIBUTES for that format (CH_MATTR,
 * kof_meta_attrs_of). Picking an attribute makes the leaf at once with the first operator of its type and the first value this file has.
 * A leaf is ONE comparison (owner: "metadata chỉ nên là leaf condition"): no [+], no clauses, no groups; its operator is the one operator
 * list (CH_OP, kv_chooser_open.inc) and its value is, for a list, the values the engine sees in this file ticked in and out (CH_MVAL:
 * owner, "flag has [alloc,<something>] -> cần cơ chế thêm và bỏ enum vào trong"), and for a number the number editor the option rows use
 * (no menu: "cái menu khi click lên number trong metadata loại bỏ hoàn toàn"). Every list is the engine's (kof_meta_*).
 */

/* The object in hand as the engine described it. 0 when there is none. */
static int meta_desc(struct view *v, struct kof_meta_desc *d)
{
	const struct object *ob = cur_obj(v);

	if (!ob)
		return 0;
	d->ctx = &ob->ctx;
	d->bytes = ob->buf;
	return 1;
}

/* Level 1: the groups. */
static int ch_open_mgroup(struct view *v, struct chooser *c, uint32_t arg)
{
	struct kof_meta_desc d;
	uint8_t g[KOF_MG_COUNT];
	unsigned n, i;

	(void)arg;
	if (!meta_desc(v, &d) || v->ed.dr.n_mb >= MAX_GROUP)
		return 0;
	n = kof_meta_groups(d.ctx->format, g, KOF_MG_COUNT);
	for (i = 0; i < n; i++)
		ch_add_verb_sub(c, kof_meta_group_name(g[i]), g[i]);
	return c->n > 0;
}

static void ch_take_mgroup(struct view *v)
{
	struct chooser *c = &v->ch;
	struct chooser up = *c;

	if (c->sel < 0 || c->sel >= c->n)
		return;
	v->mpend_group = c->verb[c->sel];
	ch_open_beside(v, CH_MATTR, 0, &up);
}

/* Level 2: the attributes of the group a file of this format has; row k is attribute ids[k]. */
static unsigned meta_attr_ids(struct view *v, uint16_t *ids, unsigned cap)
{
	struct kof_meta_desc d;

	return meta_desc(v, &d) ? kof_meta_attrs_of(d.ctx->format, v->mpend_group, ids, cap) : 0u;
}

static int ch_open_mattr(struct view *v, struct chooser *c, uint32_t arg)
{
	uint16_t ids[64];
	unsigned n = meta_attr_ids(v, ids, 64), i;

	(void)arg;
	for (i = 0; i < n; i++)
		ch_add_verb(c, kof_meta_attr(ids[i])->name, i);
	return c->n > 0;
}

/*
 * THE VALUES OF A LIST, as the value cell offers them (one walk for the rows and the take, so row N is what was printed on row N): a name's
 * names in this file, an enum's or a flag's words, and for an enum any / none / invalid. `this_file` is set to what the file's first object
 * of the group has, when the engine has a value (what a new leaf starts with).
 */
struct mval_row {
	uint8_t  tag;
	uint64_t num;
	char     text[64];
};

static unsigned mval_rows(struct view *v, uint8_t group, uint16_t attr, struct mval_row *rows, unsigned cap)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	struct kof_meta_desc d;
	unsigned n = 0, k;
	const char *w;
	uint64_t val;

	(void)group;
	if (!a || !meta_desc(v, &d))
		return 0;
	if (a->type == KOF_MT_NAME) {
		char names[64][64];
		unsigned m = kof_meta_names(&d, a->id, names, 64);

		for (k = 0; k < m && k < 64u && n < cap; k++, n++) {
			rows[n].tag = KOF_MV_TEXT;
			rows[n].num = 0;
			snprintf(rows[n].text, sizeof rows[n].text, "%.63s", names[k]);
		}
		return n;
	}
	for (k = 0; kof_meta_word(a->id, k, &w, &val) && n < cap; k++, n++) {
		rows[n].tag = KOF_MV_NUM;
		rows[n].num = val;
		snprintf(rows[n].text, sizeof rows[n].text, "%s", w);
	}
	for (k = KOF_MV_ANY; a->type == KOF_MT_ENUM && k < KOF_MV_COUNT && n < cap; k++) {
		if (!kof_meta_vtag_allowed(a, k))
			continue;               /* what cannot happen on a file is not offered (kof_meta_vtag_allowed) */
		rows[n].tag = (uint8_t)k;
		rows[n].num = 0;
		snprintf(rows[n].text, sizeof rows[n].text, "%s", kof_meta_vtag_word(k));
		n++;
	}
	return n;
}

/*
 * A NEW LEAF OF `attr` AS THE PICK MAKES IT: the first operator of its type (==, is, has) and the first value this file has - the number of
 * the group's first object (kof_meta_value), its name, the word that is its value for an enum, the first flag word its value holds - or,
 * when the file has none, 0 or an empty list (the value cell fills it). TODO(owner): "this file" is the group's FIRST object (the first
 * section, segment, directory); the default implemented.
 */
static void meta_default(struct view *v, uint8_t group, const struct kof_meta_attr *a, struct mclause *cl)
{
	struct mval_row rows[CH_ITEMS];
	unsigned n = mval_rows(v, group, a->id, rows, CH_ITEMS), i;
	struct kof_meta_desc d;
	uint8_t ops[KOF_MO_COUNT];
	uint64_t num = 0;
	char text[64];
	int has = meta_desc(v, &d) && kof_meta_value(&d, group, NULL, a->id, &num, text, sizeof text);

	memset(cl, 0, sizeof *cl);
	cl->attr = a->id;
	if (kof_meta_ops(a->type, ops, KOF_MO_COUNT))
		cl->op = ops[0];
	if (a->type == KOF_MT_NUM) {
		cl->num = has ? num : 0u;
		return;
	}
	for (i = 0; i < n; i++) {
		int take = a->type == KOF_MT_NAME ? has && !strcmp(rows[i].text, text)
			 : a->type == KOF_MT_FLAGS ? has && rows[i].num && (num & rows[i].num) == rows[i].num
			 : rows[i].tag == KOF_MV_NUM && has && num == rows[i].num;

		if (take) {
			cl->val[0].tag = rows[i].tag;
			cl->val[0].num = rows[i].num;
			snprintf(cl->val[0].text, sizeof cl->val[0].text, "%s", a->type == KOF_MT_NAME ? rows[i].text : "");
			cl->n_val = 1;
			return;
		}
	}
}

/* The attribute's pick: the leaf is made and the menu is done. */
static void ch_take_mattr(struct view *v)
{
	struct chooser *c = &v->ch;
	uint16_t ids[64];
	unsigned n = meta_attr_ids(v, ids, 64);
	const struct kof_meta_attr *a;
	struct mclause cl;

	if (c->sel < 0 || c->sel >= c->n || (unsigned)c->verb[c->sel] >= n || !(a = kof_meta_attr(ids[c->verb[c->sel]])))
		return;
	meta_default(v, v->mpend_group, a, &cl);
	if (draft_mblock_add(&v->ed, v->mpend_group, &cl) < 0)
		say_err(&v->ed, "%s", "the metadata table has no room for it");
}

/* THE VALUE CELL OF A LIST (arg: the leaf): every value with its tick, "[x] .text"; a press ticks one in or out and the list stays up. */
static int ch_open_mval(struct view *v, struct chooser *c, uint32_t arg)
{
	struct mval_row rows[CH_ITEMS];
	unsigned n, i;
	char t[CH_W];

	if (arg >= v->ed.dr.n_mb)
		return 0;
	n = mval_rows(v, v->ed.dr.mb[arg].group, v->ed.dr.mb[arg].cl.attr, rows, CH_ITEMS);
	for (i = 0; i < n; i++) {
		snprintf(t, sizeof t, "[%c] %s",
			 draft_mblock_has_val(&v->ed.dr.mb[arg], rows[i].tag, rows[i].num, rows[i].text) ? 'x' : ' ', rows[i].text);
		ch_add_verb(c, t, i);
	}
	if (!c->n)
		say_note(&v->ed, "%s", "this file has no value of it to pick");
	return c->n > 0;
}

static void ch_take_mval(struct view *v)
{
	struct chooser *c = &v->ch;
	struct mval_row rows[CH_ITEMS];
	uint32_t bi = c->arg;
	unsigned n;
	int sel = c->sel, row = c->box.y, col = c->box.x;

	if (bi >= v->ed.dr.n_mb || sel < 0)
		return;
	n = mval_rows(v, v->ed.dr.mb[bi].group, v->ed.dr.mb[bi].cl.attr, rows, CH_ITEMS);
	if ((unsigned)sel >= n)
		return;
	if (draft_mblock_val_toggle(&v->ed, bi, rows[sel].tag, rows[sel].num, rows[sel].text) < 0)
		say_err(&v->ed, "%s", "the list holds no more values");
	/* the list stays up, its ticks redrawn, the cursor where it was */
	ch_open(v, CH_MVAL, bi, row, col);
	v->ch.sel = sel;
}

/*
 * THE OBJECT ID MENU OF A LEAF (owner 2026-11-29: "menu phải có các chức năng 1. chọn id ví dụ id number, any 2. create new id (và cả xóa
 * id đã có)"; "số lượng id phải limit theo tiêu chuẩn. Ví dụ như file elf cho 10 section thì không thể cho create max 20"): one walk for the
 * rows and the take, so row N is what was printed on row N. `num` is the ID a row gives (0 any) or, for a delete row, the ID it deletes.
 */
enum { MID_SET = 0, MID_NEW, MID_DEL };
struct mid_row {
	uint8_t  kind;
	uint32_t num;
	char     text[24];
};

static unsigned mid_rows(struct view *v, uint32_t bi, struct mid_row *rows, unsigned cap)
{
	const struct mblock *b = bi < v->ed.dr.n_mb ? &v->ed.dr.mb[bi] : NULL;
	struct kof_meta_desc d;
	uint32_t have, objects, k, cur = draft_mblock_id_num(&v->ed, bi);
	unsigned n = 0;

	if (!b || !kof_meta_attr_takes_id(b->cl.attr) || cap < 2u)
		return 0;
	have = draft_mblock_id_count(&v->ed, b->group);
	objects = meta_desc(v, &d) ? kof_meta_count(&d, b->cl.attr, NULL, NULL) : 0u;
	/* the leaf's own ID is ticked, as a list value is (CH_MVAL) */
	rows[n].kind = MID_SET;
	rows[n].num = 0;
	snprintf(rows[n++].text, sizeof rows[0].text, "[%c] any", cur ? ' ' : 'x');
	for (k = 1; k <= have && n < cap; k++, n++) {
		rows[n].kind = MID_SET;
		rows[n].num = k;
		snprintf(rows[n].text, sizeof rows[n].text, "[%c] ID %u", cur == k ? 'x' : ' ', (unsigned)k);
	}
	if (have < objects && have < 255u && n < cap) {
		rows[n].kind = MID_NEW;
		rows[n].num = have + 1u;
		snprintf(rows[n++].text, sizeof rows[0].text, "New ID");
	}
	for (k = 1; k <= have && n < cap; k++, n++) {
		rows[n].kind = MID_DEL;
		rows[n].num = k;
		snprintf(rows[n].text, sizeof rows[n].text, "Delete ID %u", (unsigned)k);
	}
	return n;
}

static int ch_open_mid(struct view *v, struct chooser *c, uint32_t arg)
{
	struct mid_row rows[2u * MAX_GROUP + 2u];
	unsigned n = mid_rows(v, arg, rows, sizeof rows / sizeof rows[0]), i;

	for (i = 0; i < n; i++)
		ch_add(c, rows[i].text);
	return n > 0;
}

static void ch_take_mid(struct view *v)
{
	struct chooser *c = &v->ch;
	struct mid_row rows[2u * MAX_GROUP + 2u];
	uint32_t bi = c->arg, gone;
	unsigned n = mid_rows(v, bi, rows, sizeof rows / sizeof rows[0]);
	struct kof_meta_desc d;

	if (c->sel < 0 || (unsigned)c->sel >= n)
		return;
	if (rows[c->sel].kind == MID_DEL) {
		/* every leaf of the ID becomes "any", and the row says how many (owner: "xóa id đã có"); the IDs after it are renumbered, never
		 * merged into another: their tokens do not change */
		gone = draft_mblock_id_delete(&v->ed, v->ed.dr.mb[bi].group, rows[c->sel].num);
		say_note(&v->ed, "ID %u deleted: %u leaf(s) are any object now", (unsigned)rows[c->sel].num, (unsigned)gone);
		return;
	}
	if (draft_mblock_id_set(&v->ed, bi, rows[c->sel].num,
				meta_desc(v, &d) ? kof_meta_count(&d, v->ed.dr.mb[bi].cl.attr, NULL, NULL) : 0u) < 0)
		say_err(&v->ed, "%s", "the group has no object left for another ID");
}
