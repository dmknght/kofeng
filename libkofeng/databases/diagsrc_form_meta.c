/*
 * diagsrc_form_meta.c - KOF_META, A METADATA LEAF of a diagnose source (and the same words a module hands kof_meta()): read into the
 * query's bytes and printed back from them. Split from diagsrc_form.c, which reads the other declarations of a form and calls these.
 *
 *     KOF_META(F1, elf_section, name, is, ".text", ".data");          a section named .text or .data
 *     KOF_META(F2, elf_section, entropy, >, 7.25);                     a section of entropy above 7.25 (its real value, 0.00 to 8.00)
 *     KOF_META(F3, elf_section, flags, has, SHF_ALLOC, SHF_EXECINSTR); a section that has both flags (has_any: one of them)
 *     KOF_META(F4, file, type, is, ET_EXEC, ET_DYN);                   an ELF of type EXEC or DYN
 *     KOF_META(F5, elf_segment, type, is, any);                        any value (the group has an object that has one); none, invalid
 *     KOF_META(F6, elf_section, size, >=, field(offset * 2));          another number of the same object, through + - * /
 *     KOF_META(F7, elf_segment, id 1, type, is, PT_LOAD);              object ID 1 of the segments: every leaf of the condition with
 *                                                                      "elf_segment, id 1" is the SAME segment (kofmeta.h, OBJECT IDS)
 *
 * THE OBJECT ID (metaid 2026-11-29): "id N" right after the group, N a decimal 1 to 255 (one byte of the query), only on an attribute that
 * takes one (kof_meta_attr_takes_id). Written back as it was read: the numbers are the author's, so a source with ids 2, 5 and 9 reads
 * back to the same three objects. No "id": the leaf is any object, as before.
 * THE WORDS ARE YARA'S (metaid, owner: "thằng yara dùng tên thế nào mình dùng như thế"): an attribute word this replaced (count, raw_size,
 * rva, permissions...) is refused naming the new one (retired below); an enum's or a flag's word without its YARA prefix (WRITE for
 * SHF_WRITE, LOAD...) is refused saying so.
 *
 * ONE COMPARISON A LEAF (owner, 2026-11-29: "metadata chỉ nên là leaf condition"; "Metadata là phải dùng macro để gọi kết quả"): the leaf's
 * name, the group's word, the attribute's word, the operator (== < <= > >= for a number, is for a name or an enum, has for flags), then
 * the value: one number or field(...) for a number, a list otherwise - names in quotes with a literal's escapes, an enum's or a flag's
 * words (or a number), and any / none / invalid for an enum. Every word is the engine's (kof_meta_group_word, kof_meta_attr_word,
 * kof_meta_op_name, kof_meta_word, kof_meta_vtag_word, kof_meta_num_text): nothing is spelled here.
 * TODO(owner): the spelling (owner: "TÊN ĐỔI SAU"). Default implemented: the macro above, its group words those of the engine's table
 * (elf_section, pe_section: a source has no file on screen to say whose section).
 *
 * THE FORMS BEFORE IT ARE REFUSED WITH WHAT THEY WERE: KOF_DIAG_META (a block of clauses, a selector, a chain: metaeng / metamenu) is
 * read by diagsrc_form.c and refused there; holds_entry (removed: "cái hold entry cũng bỏ luôn"), entropy_x100 (now entropy, its real
 * value) and every attribute word YARA's names replaced (`retired` below) are refused here with the word that replaced them.
 */

#include "diagsrc_int.h"
#include "pack/diagform.h"
#include "../detectors/linkage/kofmeta.h"

static size_t meta_ident(const char *p, size_t n)
{
	size_t i = 0;

	while (i < n && ((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9') || p[i] == '_'))
		i++;
	return i;
}

static void meta_trim(const char **p, size_t *n)
{
	while (*n && (**p == ' ' || **p == '\t')) {
		(*p)++;
		(*n)--;
	}
	while (*n && ((*p)[*n - 1u] == ' ' || (*p)[*n - 1u] == '\t'))
		(*n)--;
}

/* A name: quoted with a literal's escapes (a source), or the bytes as they are (a module's words). 1 with the name in out[0..*on). */
static int meta_name(const char *p, size_t n, int quoted, char *out, uint8_t *on, const char **why)
{
	uint8_t b[KOF_FORM_QTEXT_MAX + 1u];
	long k;

	if (!quoted) {
		if (n > KOF_FORM_QTEXT_MAX || memchr(p, 0, n)) {
			*why = "a name is at most 255 bytes and holds no NUL";
			return 0;
		}
		memcpy(out, p, n);
		out[n] = 0;
		*on = (uint8_t)n;
		return 1;
	}
	if (n < 2u || p[0] != '"' || p[n - 1u] != '"') {
		*why = "a name is written in quotes";
		return 0;
	}
	k = kof_dsrc_lit_unescape(p + 1, n - 2u, b, KOF_FORM_QTEXT_MAX, why);
	if (k < 0)
		return 0;
	if (memchr(b, 0, (size_t)k)) {
		*why = "a name holds no NUL";
		return 0;
	}
	memcpy(out, b, (size_t)k);
	out[k] = 0;
	*on = (uint8_t)k;
	return 1;
}

/* A number's value: a number of the attribute, or field(<attribute>) / field(<attribute> + - * / <number>). */
static const char *meta_number_value(uint8_t group, const struct kof_meta_attr *a, const char *p, size_t n, struct kof_form_query *q)
{
	static const char arith[] = "+-*/";
	const struct kof_meta_attr *f;
	const char *at;
	size_t k;

	if (n > 7u && !memcmp(p, "field(", 6u) && p[n - 1u] == ')') {
		p += 6;
		n -= 7u;
		meta_trim(&p, &n);
		k = meta_ident(p, n);
		if (!k || !(f = kof_meta_attr_of_word(group, p, k)))
			return "field() names a number of the same group";
		q->field_on = 1;
		q->field = f->id;
		p += k;
		n -= k;
		meta_trim(&p, &n);
		if (!n)
			return NULL;
		if (!(at = memchr(arith, p[0], 4u)))
			return "field() is an attribute, or an attribute + - * / a number";
		q->arith = (uint8_t)(KOF_MA_ADD + (unsigned)(at - arith));
		p++;
		n--;
		meta_trim(&p, &n);
		return kof_meta_num_read(f->id, p, n, &q->num) ? NULL : "field()'s operand is a number";
	}
	return kof_meta_num_read(a->id, p, n, &q->num) ? NULL : "the value is a number of the attribute (an entropy: a real number, 0 to 8, digits [. digits])";
}

/*
 * THE ATTRIBUTE WORDS A SOURCE USED BEFORE, refused with the word that replaced them (each sentence names a word of the engine's table;
 * tests/unit/diag_metablock.c checks that it still is one). holds_entry has no successor and is refused in every group (KOF_MG_COUNT).
 */
static const struct { uint8_t group; const char *old; const char *why; } retired[] = {
	{ KOF_MG_COUNT, "holds_entry", "holds_entry was removed (owner 2026-11-29: \"cái hold entry cũng bỏ luôn\")" },
	{ KOF_MG_ELF_SECTION, "entropy_x100", "entropy_x100 is now entropy, its real value (0.00 to 8.00)" },
	{ KOF_MG_ELF_SEGMENT, "entropy_x100", "entropy_x100 is now entropy, its real value (0.00 to 8.00)" },
	{ KOF_MG_PE_SECTION, "entropy_x100", "entropy_x100 is now entropy, its real value (0.00 to 8.00)" },
	{ KOF_MG_FILE, "size", "size is now filesize (YARA's name)" },
	{ KOF_MG_ELF_SECTION, "count", "count is now number_of_sections (YARA's name)" },
	{ KOF_MG_ELF_SECTION, "virtual_address", "a section's virtual_address is now address (YARA's elf.sections[i].address)" },
	{ KOF_MG_ELF_SEGMENT, "count", "count is now number_of_segments (YARA's name)" },
	{ KOF_MG_ELF_SEGMENT, "address", "a segment's address is now virtual_address (YARA's name)" },
	{ KOF_MG_ELF_SEGMENT, "permissions", "a segment's permissions are now flags (YARA's name: PF_R, PF_W, PF_X)" },
	{ KOF_MG_PE_HEADER, "section_count", "section_count is now number_of_sections (YARA's name)" },
	{ KOF_MG_PE_HEADER, "image_size", "image_size is now size_of_image (YARA's name)" },
	{ KOF_MG_PE_HEADER, "linker_major_version", "linker_major_version is now linker_version_major (YARA's linker_version.major)" },
	{ KOF_MG_PE_SECTION, "raw_size", "raw_size is now raw_data_size (YARA's name)" },
	{ KOF_MG_PE_SECTION, "offset", "a PE section's offset is now raw_data_offset (YARA's name)" },
	{ KOF_MG_PE_SECTION, "rva", "rva is now virtual_address (YARA's name)" },
	{ KOF_MG_PE_DIR, "rva", "rva is now virtual_address (YARA's name)" },
	{ KOF_MG_PE_IMPORT, "count", "count is now number_of_imports (YARA's name)" },
	{ KOF_MG_PE_EXPORT, "count", "count is now number_of_exports (YARA's name)" },
	{ KOF_MG_PE_RESOURCE, "size", "size is now length (YARA's resources[i].length)" },
};

/* One value of a list: a name, a word of the attribute (or a number), or for an enum any / none / invalid. */
static const char *meta_list_value(const struct kof_meta_attr *a, const char *p, size_t n, int quoted, struct kof_form_qval *v)
{
	const char *wd, *why = NULL;
	uint64_t val;
	unsigned j;

	if (a->type == KOF_MT_NAME) {
		v->tag = KOF_MV_TEXT;
		return meta_name(p, n, quoted, v->text, &v->text_n, &why) ? NULL : why;
	}
	v->tag = KOF_MV_NUM;
	if (a->type == KOF_MT_ENUM && kof_meta_vtag_of_word(p, n, &v->tag))
		return NULL;
	for (j = 0; kof_meta_word(a->id, j, &wd, &val); j++)
		if (strlen(wd) == n && !memcmp(wd, p, n)) {
			v->num = val;
			return NULL;
		}
	if (kof_meta_num_read(a->id, p, n, &v->num))
		return NULL;
	/* a word of before metaid: the YARA word is it with a prefix (WRITE is SHF_WRITE, LOAD is PT_LOAD, I386 is MACHINE_I386) */
	for (j = 0; kof_meta_word(a->id, j, &wd, &val); j++) {
		size_t wl = strlen(wd);

		if (wl > n + 1u && wd[wl - n - 1u] == '_' && !memcmp(wd + wl - n, p, n))
			return "a word is the YARA constant's whole name (SHF_WRITE, PF_R, PT_LOAD, SHT_PROGBITS, ET_EXEC, MACHINE_I386, "
			       "SECTION_MEM_EXECUTE, IMAGE_DIRECTORY_ENTRY_IMPORT...), not its last part";
	}
	return "a value is a word of the attribute, a number, or for an enum any / none / invalid";
}

/* "id N", N a decimal 1..255: 1 with *id set; 0 when the argument is no "id" (the attribute follows); -1 with *why when it is a bad one. */
static int meta_id_arg(const char *p, size_t n, uint8_t *id, const char **why)
{
	unsigned v = 0;
	size_t i;

	if (n < 2u || p[0] != 'i' || p[1] != 'd' || (n > 2u && p[2] != ' ' && p[2] != '\t'))
		return 0;
	p += 2;
	n -= 2u;
	meta_trim(&p, &n);
	for (i = 0; i < n && i < 4u && p[i] >= '0' && p[i] <= '9'; i++)
		v = v * 10u + (unsigned)(p[i] - '0');
	if (!n || i != n || !v || v > 255u || p[0] == '0') {
		*why = "an object ID is \"id N\", N a number from 1 to 255";
		return -1;
	}
	*id = (uint8_t)v;
	return 1;
}

struct kof_form_query *kof_dsrc_query_of(const char *const *p, const size_t *n, int na, int quoted, const char **why)
{
	struct kof_form_query *q = NULL;
	const struct kof_meta_attr *a;
	const char *w = NULL;
	uint8_t group = 0, id = 0, ops[KOF_MO_COUNT];
	unsigned no, i, r;
	int k, list, at;

	/* the object ID, when one follows the group: `at` is where the attribute is */
	at = na > 1 ? meta_id_arg(p[1], n[1], &id, why) : 0;
	if (at < 0)
		return NULL;
	at++;
	list = na - at - 2;
	if (list < 1) {
		*why = "a metadata leaf is a group, an attribute, an operator and a value";
		return NULL;
	}
	if (list > 255) {
		*why = "a metadata leaf lists at most 255 values (its count is one byte)";
		return NULL;
	}
	if (!kof_meta_group_of_word(p[0], n[0], &group)) {
		*why = "the group is a word of the engine's (kof_meta_group_word: file, entry, elf_section, elf_segment, pe_header...)";
		return NULL;
	}
	if (!(a = kof_meta_attr_of_word(group, p[at], n[at]))) {
		*why = "the attribute is one of its group's (kof_meta_attr_word)";
		for (r = 0; r < sizeof retired / sizeof retired[0]; r++)
			if ((retired[r].group == group || retired[r].group == KOF_MG_COUNT) && strlen(retired[r].old) == n[at] &&
			    !memcmp(retired[r].old, p[at], n[at]))
				*why = retired[r].why;
		return NULL;
	}
	if (!(q = kof_form_query_new(a->type == KOF_MT_NUM ? 0u : (uint32_t)list))) {
		*why = "out of memory";
		return NULL;
	}
	q->group = group;
	q->attr = a->id;
	q->id = id;
	no = kof_meta_ops(a->type, ops, KOF_MO_COUNT);
	for (i = 0; i < no; i++)
		if (strlen(kof_meta_op_name(ops[i])) == n[at + 1] && !memcmp(kof_meta_op_name(ops[i]), p[at + 1], n[at + 1]))
			break;
	if (i == no) {
		w = "the operator is one the attribute's type takes (== < <= > >= a number, is a name or an enum, has / has_any flags)";
		goto bad;
	}
	q->op = ops[i];
	if (a->type == KOF_MT_NUM) {
		if (list != 1)
			w = "a number is compared with one value";
		else
			w = meta_number_value(group, a, p[at + 2], n[at + 2], q);
	}
	for (k = 0; !w && a->type != KOF_MT_NUM && k < list; k++)
		w = meta_list_value(a, p[at + 2 + k], n[at + 2 + k], quoted, &q->val[k]);
	if (w || (w = kof_meta_query_why(q)) != NULL)
		goto bad;
	return q;
bad:
	*why = w;
	kof_form_query_free(q);
	return NULL;
}

const char *kof_dsrc_meta_read(const char *const *p, const size_t *n, int na, uint8_t **bytes, size_t *bn)
{
	struct kof_form_query *q;
	const char *why = NULL;

	*bytes = NULL;
	*bn = 0;
	if (!(q = kof_dsrc_query_of(p, n, na, 1, &why)))
		return why;
	*bn = kof_form_query_size(q);
	if (!*bn || !(*bytes = malloc(*bn)) || kof_form_query_write(q, *bytes) != *bn) {
		why = *bn ? "out of memory" : "the metadata leaf is over the length of one item";
		free(*bytes);
		*bytes = NULL;
		*bn = 0;
	}
	kof_form_query_free(q);
	return why;
}

/* The value part of a printed leaf: a number or field(...), or the list. 0 when it does not fit or a name has no spelling. */
static int meta_print_value(const struct kof_form_query *q, const struct kof_meta_attr *a, char *out, size_t cap, size_t *o)
{
	char fw[64], num[32], esc[2u * KOF_FORM_QTEXT_MAX + 8u];
	uint32_t k;
	int ok = 1;

	if (a->type == KOF_MT_NUM) {
		if (!q->field_on) {
			(void)kof_meta_num_text(q->attr, q->num, num, sizeof num);
			return kof_dsrc_put(out, cap, o, ", %s", num);
		}
		if (!kof_meta_attr_word(q->field, fw, sizeof fw))
			return 0;
		if (!q->arith)
			return kof_dsrc_put(out, cap, o, ", field(%s)", fw);
		(void)kof_meta_num_text(q->field, q->num, num, sizeof num);
		return kof_dsrc_put(out, cap, o, ", field(%s %s %s)", fw, kof_meta_arith_name(q->arith), num);
	}
	for (k = 0; ok && k < q->n_val; k++) {
		const struct kof_form_qval *v = &q->val[k];
		const char *w;

		if (v->tag == KOF_MV_TEXT) {
			ok = (!v->text_n || kof_dsrc_lit_escape((const uint8_t *)v->text, v->text_n, esc, sizeof esc)) &&
			     kof_dsrc_put(out, cap, o, ", \"%s\"", v->text_n ? esc : "");
		} else if ((w = kof_meta_vtag_word(v->tag)) != NULL || (w = kof_meta_word_of(q->attr, v->num)) != NULL) {
			ok = kof_dsrc_put(out, cap, o, ", %s", w);
		} else {
			(void)kof_meta_num_text(q->attr, v->num, num, sizeof num);
			ok = kof_dsrc_put(out, cap, o, ", %s", num);
		}
	}
	return ok;
}

size_t kof_dsrc_meta_print(const char *name, const uint8_t *bytes, size_t bn, char *out, size_t cap)
{
	struct kof_form_query *q = bytes ? kof_form_query_read(bytes, bn, NULL) : NULL;
	const struct kof_meta_attr *a = q ? kof_meta_attr(q->attr) : NULL;
	const char *gw = q ? kof_meta_group_word(q->group) : NULL;
	char aw[64];
	size_t o = 0;
	int ok = a && gw && kof_meta_attr_word(q->attr, aw, sizeof aw) &&
		 kof_dsrc_put(out, cap, &o, "KOF_META(%s, %s", name, gw) &&
		 (!q->id || kof_dsrc_put(out, cap, &o, ", id %u", (unsigned)q->id)) &&
		 kof_dsrc_put(out, cap, &o, ", %s, %s", aw, kof_meta_op_name(q->op)) &&
		 meta_print_value(q, a, out, cap, &o) && kof_dsrc_put(out, cap, &o, ");");

	kof_form_query_free(q);
	return ok ? o : 0;
}
