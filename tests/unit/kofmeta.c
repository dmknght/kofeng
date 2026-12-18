/*
 * kofmeta - the file metadata vocabulary and its read-only accessors (detectors/linkage/kofmeta.h): the groups per format, the attributes
 * with their data types, the operators per type, the words of flags and enums, the objects a group looks up in one file, an attribute's
 * value there (a fact's from the engine's one carrier, kof_diag_fact_value), the names a name attribute takes, and the fact a clause is
 * (both ways). Built over a description made in memory, as the parse would have filled it. RED on condui2: none of this existed.
 */
#include <stdio.h>
#include <string.h>

#include <kofmod/kofsig.h>
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include "../../libkofeng/detectors/linkage/kofmeta.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include "../../libkofeng/databases/pack/diagform.h"
#include "../info_itab.h"

static int fails;

/* A real attribute's 64 bits: the double's (struct kof_meta_attr.real). */
static uint64_t dbits(double d)
{
	uint64_t b;

	memcpy(&b, &d, sizeof b);
	return b;
}

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint16_t attr(unsigned group, const char *name)
{
	unsigned n = 0, i;
	const struct kof_meta_attr *a = kof_meta_attrs(group, &n);

	for (i = 0; a && i < n; i++)
		if (!strcmp(a[i].name, name))
			return a[i].id;
	return 0;
}

static void vocabulary(void)
{
	uint8_t g[KOF_MG_COUNT], ops[KOF_MO_COUNT];
	const char *w;
	uint64_t val;
	unsigned n, i;

	/* the groups: File for everything, Entry point and the format's own for an ELF or a PE; never dynamic, interpreter or notes; no
	 * Header for an ELF (metafix: its rows are File's and the counts Sections' / Segments') */
	CK(kof_meta_groups(KOF_FMT_ELF, g, KOF_MG_COUNT) == 4u && g[0] == KOF_MG_FILE && g[1] == KOF_MG_ENTRY && g[2] == KOF_MG_ELF_SECTION &&
	   g[3] == KOF_MG_ELF_SEGMENT);
	CK(kof_meta_groups(KOF_FMT_PE, g, KOF_MG_COUNT) == 9u && g[8] == KOF_MG_PE_SIGNATURE);
	CK(kof_meta_groups(KOF_FMT_PDF, g, KOF_MG_COUNT) == 1u && g[0] == KOF_MG_FILE);
	CK(kof_meta_groups(KOF_FMT_ELF, g, 2) == 2u);                       /* the caller's room */
	{
		uint16_t ids[16];
		unsigned m = kof_meta_attrs_of(KOF_FMT_ELF, KOF_MG_FILE, ids, 16), k;
		char names[200];
		size_t at = 0;

		for (k = 0; k < m; k++)
			at += (size_t)snprintf(names + at, sizeof names - at, "%s%s", k ? "|" : "", kof_meta_attr(ids[k])->name);
		CK(!strcmp(names, "filesize|format|type|machine|class|linking"));
		CK(kof_meta_attrs_of(KOF_FMT_PE, KOF_MG_FILE, ids, 16) == 2u);   /* type, machine, class, linking are an ELF's */
		CK(kof_meta_attrs_of(KOF_FMT_ELF, KOF_MG_ELF_SEGMENT, ids, 16) == 8u && !strcmp(kof_meta_attr(ids[0])->name, "number_of_segments"));
		CK(kof_meta_attrs_of(KOF_FMT_ELF, KOF_MG_FILE, ids, 2) == 2u);
	}
	for (i = 0; i < KOF_MG_COUNT; i++)
		CK(strcmp(kof_meta_group_name(i), "?") && !strstr(kof_meta_group_name(i), "ynamic") && !strstr(kof_meta_group_name(i), "nterp"));
	CK(!strcmp(kof_meta_group_name(KOF_MG_COUNT), "?"));
	CK(kof_meta_group_sel(KOF_MG_ELF_SECTION) == KOF_MS_NAME && kof_meta_group_sel(KOF_MG_ELF_SEGMENT) == KOF_MS_TYPE &&
	   kof_meta_group_sel(KOF_MG_PE_DIR) == KOF_MS_DIR && kof_meta_group_sel(KOF_MG_FILE) == KOF_MS_NONE &&
	   kof_meta_group_sel(KOF_MG_COUNT) == KOF_MS_NONE);
	/* every group a menu offers has attributes, every attribute is found by its id (ids stay where they were made: a row that moved to
	 * another group keeps its id), and nothing is "x100" any more */
	for (i = 0; i < KOF_MG_COUNT; i++) {
		const struct kof_meta_attr *a = kof_meta_attrs(i, &n);
		unsigned k;

		CK(i == KOF_MG_ELF_HEADER ? !a && !n : a && n > 0u);
		for (k = 0; a && k < n; k++)
			CK(kof_meta_attr(a[k].id) == &a[k] && a[k].group == i && !strstr(a[k].name, "x100") && !strstr(a[k].name, "holds"));
	}
	CK(kof_meta_attrs(KOF_MG_COUNT, &n) == NULL && n == 0u && kof_meta_attr(0xffffu) == NULL);
	/* the operators by data type */
	/* the operators by data type: no negated one (negation is the condition's Not) */
	CK(kof_meta_ops(KOF_MT_NUM, ops, KOF_MO_COUNT) == 5u && ops[0] == KOF_MO_EQ && ops[4] == KOF_MO_GE);
	CK(kof_meta_ops(KOF_MT_NAME, ops, KOF_MO_COUNT) == 1u && ops[0] == KOF_MO_IS);
	/* flags: all of (has) and any of (has_any: metaid, owner "flag ... đổi thành all of") */
	CK(kof_meta_ops(KOF_MT_FLAGS, ops, KOF_MO_COUNT) == 2u && ops[0] == KOF_MO_HAS && ops[1] == KOF_MO_HAS_ANY);
	CK(!strcmp(kof_meta_op_name(KOF_MO_HAS_ANY), "has_any"));
	CK(kof_meta_ops(KOF_MT_ENUM, ops, KOF_MO_COUNT) == 1u && ops[0] == KOF_MO_IS);
	CK(kof_meta_ops(9, ops, KOF_MO_COUNT) == 0u && kof_meta_ops(KOF_MT_NUM, ops, 2) == 2u);
	CK(!strcmp(kof_meta_op_name(KOF_MO_LE), "<=") && !strcmp(kof_meta_op_name(KOF_MO_HAS), "has") && !strcmp(kof_meta_op_name(KOF_MO_COUNT), "?"));
	/* the one table of a number's operator and the fact's comparison word, both ways */
	CK(kof_meta_fact_op(KOF_MO_GT) == KOF_FACT_OP_GT && kof_meta_op_of_fact(KOF_FACT_OP_LE) == KOF_MO_LE && kof_meta_fact_op(KOF_MO_IS) == 0u &&
	   kof_meta_op_of_fact(99) == KOF_MO_COUNT);
	/* the words of a list that are not an enum's */
	{
		uint8_t tg = 0;

		CK(!strcmp(kof_meta_vtag_word(KOF_MV_INVALID), "invalid") && !kof_meta_vtag_word(KOF_MV_TEXT) && !kof_meta_vtag_word(99));
		CK(kof_meta_vtag_of_word("none", 4, &tg) && tg == KOF_MV_NONE && !kof_meta_vtag_of_word("nonE", 4, &tg));
	}
	/* a number as a person reads it: an entropy is its real value */
	{
		char t[32];
		uint64_t v = 0;
		uint16_t en = attr(KOF_MG_ELF_SECTION, "entropy"), sz = attr(KOF_MG_ELF_SECTION, "size");

		/* a real attribute's value is the double's bits (metafloat 2026-11-29, owner: "cái dấu . thì convert sang float"): any number of
		 * decimals, printed with two or as many more as it takes */
		CK(kof_meta_num_text(en, dbits(7.25), t, sizeof t) == 4u && !strcmp(t, "7.25"));
		CK(kof_meta_num_text(en, dbits(8.0), t, sizeof t) && !strcmp(t, "8.00") && kof_meta_num_text(sz, 4096, t, sizeof t) && !strcmp(t, "4096"));
		CK(kof_meta_num_text(en, dbits(7.255), t, sizeof t) == 5u && !strcmp(t, "7.255"));
		CK(kof_meta_num_read(en, "7.25", 4, &v) && v == dbits(7.25) && kof_meta_num_read(en, "7", 1, &v) && v == dbits(7.0) &&
		   kof_meta_num_read(en, "7.5", 3, &v) && v == dbits(7.5) && kof_meta_num_read(en, "7.255", 5, &v) && v == dbits(7.255));
		CK(!kof_meta_num_read(en, "7.", 2, &v) && !kof_meta_num_read(en, ".5", 2, &v) &&
		   !kof_meta_num_read(en, "0x10", 4, &v) && !kof_meta_num_read(en, "7.2.5", 5, &v));
		CK(kof_meta_num_read(sz, "0x10", 4, &v) && v == 16u && !kof_meta_num_read(sz, "1.5", 3, &v) && !kof_meta_num_read(sz, "", 0, &v) &&
		   !kof_meta_num_read(sz, "18446744073709551616", 20, &v) && kof_meta_num_read(sz, "18446744073709551615", 20, &v));
		CK(!kof_meta_num_read(en, "184467440737095516.16", 21, &v) && kof_meta_num_read(en, "184467440737095516.15", 21, &v));
	}
	CK(!strcmp(kof_meta_arith_name(KOF_MA_DIV), "/") && !strcmp(kof_meta_arith_name(KOF_MA_COUNT), "?"));
	/* the words of a flag and an enum, both ways */
	CK(kof_meta_word(attr(KOF_MG_ELF_SECTION, "flags"), 2, &w, &val) && !strcmp(w, "SHF_EXECINSTR") && val == 0x4);
	CK(!kof_meta_word(attr(KOF_MG_ELF_SECTION, "flags"), 99, &w, &val));
	CK(!strcmp(kof_meta_word_of(attr(KOF_MG_ELF_SEGMENT, "type"), 1), "PT_LOAD") && !kof_meta_word_of(attr(KOF_MG_FILE, "filesize"), 1));
	CK(!strcmp(kof_meta_word_of(attr(KOF_MG_PE_SECTION, "characteristics"), 0x20000000u), "SECTION_MEM_EXECUTE"));
}

static void facts(void)
{
	uint16_t f, a;
	uint8_t op;

	/* a clause is a fact only 1:1: a numeric fact with ==, <, <=, >, >= (no !=), a native one with its own meaning */
	CK(kof_meta_fact(attr(KOF_MG_ELF_SECTION, "number_of_sections"), KOF_MO_GT, &f) &&
	   f == (uint16_t)(KOF_FACT_SECTIONS | KOF_FACT_OP_WORD(KOF_FACT_OP_GT)));
	CK(!kof_meta_fact(attr(KOF_MG_ELF_SECTION, "number_of_sections"), KOF_MO_IS, &f));
	CK(kof_meta_fact(attr(KOF_MG_FILE, "format"), KOF_MO_IS, &f) && f == KOF_FACT_FORMAT);
	CK(!kof_meta_fact(attr(KOF_MG_FILE, "format"), KOF_MO_EQ, &f));
	CK(kof_meta_fact(attr(KOF_MG_ENTRY, "permissions"), KOF_MO_HAS, &f) && f == KOF_FACT_ENTRY_PERM);
	CK(!kof_meta_fact(attr(KOF_MG_ENTRY, "permissions"), KOF_MO_IS, &f));
	CK(kof_meta_fact(attr(KOF_MG_FILE, "type"), KOF_MO_IS, &f) && f == KOF_FACT_OBJ_KIND);
	CK(!kof_meta_fact(attr(KOF_MG_ELF_SECTION, "size"), KOF_MO_GT, &f));     /* a section's size is no fact */
	CK(!kof_meta_fact(0xffffu, KOF_MO_EQ, &f) && !kof_meta_fact(attr(KOF_MG_FILE, "filesize"), KOF_MO_COUNT, &f));
	/* and back */
	CK(kof_meta_of_fact(KOF_FACT_SIZE_MIN, &a, &op) && a == attr(KOF_MG_FILE, "filesize") && op == KOF_MO_GE);
	CK(kof_meta_of_fact((uint16_t)(KOF_FACT_SEGMENTS | KOF_FACT_OP_WORD(KOF_FACT_OP_LT)), &a, &op) &&
	   a == attr(KOF_MG_ELF_SEGMENT, "number_of_segments") && op == KOF_MO_LT);
	CK(kof_meta_of_fact(KOF_FACT_IMPORTS, &a, &op) && a == attr(KOF_MG_PE_IMPORT, "number_of_imports") && op == KOF_MO_EQ);
	CK(kof_meta_of_fact(KOF_FACT_ENTRY_POINT, &a, &op) && op == KOF_MO_EQ);
	CK(!kof_meta_of_fact((uint16_t)(KOF_FACT_ENTRY_POINT | KOF_FACT_OP_WORD(KOF_FACT_OP_GT)), &a, &op));
	CK(!kof_meta_of_fact(KOF_FACT_ANOMALY, &a, &op) && !kof_meta_of_fact(0, &a, &op));
}

static void elf_file(void)
{
	static struct kgenome_elf_info ei;
	itab_elf(&ei);
	static uint8_t bytes[0x200];
	struct kof_obj_ctx ctx;
	struct kof_meta_desc d;
	char w[8][64], text[64];
	uint64_t num;
	unsigned i;

	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	memset(&ctx, 0, sizeof ctx);
	for (i = 0; i < 0x100; i++)
		bytes[0x100 + i] = (uint8_t)i;           /* 256 distinct bytes: 8 bits a byte */
	ei.valid = 1;
	ei.e_machine = 62;
	ei.sec_count = 3;
	snprintf(ei.sec[0].name, sizeof ei.sec[0].name, ".text");
	ei.sec[0].flags = 0x6;
	ei.sec[0].file_off = 0x100;
	ei.sec[0].file_size = 0x100;
	snprintf(ei.sec[1].name, sizeof ei.sec[1].name, ".bss");
	ei.sec[1].type = 8;
	ei.sec[1].file_size = 0x80;
	snprintf(ei.sec[2].name, sizeof ei.sec[2].name, ".text");      /* a second section of one name: listed once, the first answers */
	ei.sec[2].file_size = 7;
	ei.seg_count = 2;
	ei.seg[0].type = 6;
	ei.seg[1].type = 1;
	ei.seg[1].perm = 5;
	ei.seg[1].mem_addr = 0x400000;
	ei.seg[1].mem_size = 0x1000;
	ei.seg[1].file_size = 0x200;
	ei.entry_addr = 0x400010;
	ctx.format = KOF_FMT_ELF;
	ctx.file_header = &ei;
	ctx.obj_size = sizeof bytes;
	d.ctx = &ctx;
	d.bytes.p = bytes;
	d.bytes.n = sizeof bytes;
	CK(kof_meta_objects(&d, KOF_MG_ELF_SECTION, w, 8) == 2u && !strcmp(w[0], ".text") && !strcmp(w[1], ".bss"));
	CK(kof_meta_objects(&d, KOF_MG_ELF_SEGMENT, w, 8) == 2u && !strcmp(w[0], "PT_PHDR") && !strcmp(w[1], "PT_LOAD"));   /* no "of entry" */
	CK(kof_meta_objects(&d, KOF_MG_ELF_SECTION, w, 1) == 1u);
	CK(kof_meta_objects(&d, KOF_MG_PE_SECTION, w, 8) == 0u && kof_meta_objects(&d, KOF_MG_FILE, w, 8) == 0u);
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, ".text", attr(KOF_MG_ELF_SECTION, "size"), &num, text, sizeof text) && num == 0x100);
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, ".text", attr(KOF_MG_ELF_SECTION, "flags"), &num, NULL, 0) && num == 0x6);
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, ".text", attr(KOF_MG_ELF_SECTION, "entropy"), &num, NULL, 0) && num == dbits(8.0));
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, ".bss", attr(KOF_MG_ELF_SECTION, "entropy"), &num, NULL, 0) && num == dbits(0.0));
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, ".text", attr(KOF_MG_ELF_SECTION, "name"), &num, text, sizeof text) && !strcmp(text, ".text"));
	CK(!kof_meta_value(&d, KOF_MG_ELF_SECTION, ".nope", attr(KOF_MG_ELF_SECTION, "size"), &num, NULL, 0));
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, NULL, attr(KOF_MG_ELF_SECTION, "size"), &num, NULL, 0) && num == 0x100);   /* the first */
	CK(kof_meta_value(&d, KOF_MG_ELF_SECTION, NULL, attr(KOF_MG_ELF_SECTION, "number_of_sections"), &num, NULL, 0));             /* the group's own */
	CK(kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "linking"), &num, NULL, 0) && num == 1u);         /* no PT_INTERP: static */
	CK(!kof_meta_value(&d, KOF_MG_ELF_SEGMENT, ".text", attr(KOF_MG_ELF_SECTION, "size"), &num, NULL, 0));   /* another group's attribute */
	CK(kof_meta_value(&d, KOF_MG_ELF_SEGMENT, "PT_LOAD", attr(KOF_MG_ELF_SEGMENT, "file_size"), &num, NULL, 0) && num == 0x200);
	CK(kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "machine"), &num, NULL, 0) && num == 62u);
	CK(kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "filesize"), &num, NULL, 0) && num == sizeof bytes);   /* the fact's carrier */
	CK(kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "format"), &num, NULL, 0) && num == KOF_FMT_ELF);
	CK(kof_meta_names(&d, attr(KOF_MG_ELF_SECTION, "name"), w, 8) == 2u);
	CK(kof_meta_names(&d, attr(KOF_MG_ELF_SECTION, "size"), w, 8) == 0u);
	/* an invalid parse answers nothing */
	ei.valid = 0;
	CK(kof_meta_objects(&d, KOF_MG_ELF_SECTION, w, 8) == 0u);
	CK(!kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "machine"), &num, NULL, 0));
	CK(!kof_meta_value(&d, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "linking"), &num, NULL, 0));
	CK(!kof_meta_value(NULL, KOF_MG_FILE, NULL, attr(KOF_MG_FILE, "filesize"), &num, NULL, 0));
}

static void pe_file(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kof_obj_ctx ctx;
	struct kof_meta_desc d;
	char w[8][64];
	uint64_t num;

	memset(&pi, 0, sizeof pi); itab_pe(&pi);
	memset(&ctx, 0, sizeof ctx);
	pi.valid = 1;
	pi.machine = 0x8664;
	pi.characteristics = 0x2022;
	pi.sec_count = 1;
	snprintf(pi.sec[0].name, sizeof pi.sec[0].name, ".text");
	pi.sec[0].characteristics = 0x60000020u;
	pi.sec[0].file_size = 0x400;
	pi.n_dirs = 16;
	pi.dir[1].rva = 0x2000;
	pi.dir[1].size = 0x50;
	pi.dir[9].size = 0x18;
	pi.cert_off = 0x800;
	pi.cert_len = 0x100;
	ctx.format = KOF_FMT_PE;
	ctx.file_header = &pi;
	d.ctx = &ctx;
	d.bytes.p = NULL;
	d.bytes.n = 0;
	CK(kof_meta_objects(&d, KOF_MG_PE_SECTION, w, 8) == 1u && !strcmp(w[0], ".text"));
	CK(kof_meta_objects(&d, KOF_MG_PE_DIR, w, 8) == 2u && !strcmp(w[0], "IMAGE_DIRECTORY_ENTRY_IMPORT") && !strcmp(w[1], "IMAGE_DIRECTORY_ENTRY_TLS"));
	CK(kof_meta_value(&d, KOF_MG_PE_DIR, "IMAGE_DIRECTORY_ENTRY_IMPORT", attr(KOF_MG_PE_DIR, "virtual_address"), &num, NULL, 0) && num == 0x2000);
	CK(kof_meta_value(&d, KOF_MG_PE_SECTION, ".text", attr(KOF_MG_PE_SECTION, "characteristics"), &num, NULL, 0) && num == 0x60000020u);
	CK(kof_meta_value(&d, KOF_MG_PE_SECTION, ".text", attr(KOF_MG_PE_SECTION, "entropy"), &num, NULL, 0) && num == 0u);  /* no bytes */
	CK(kof_meta_value(&d, KOF_MG_PE_HEADER, NULL, attr(KOF_MG_PE_HEADER, "characteristics"), &num, NULL, 0) && num == 0x2022);
	CK(kof_meta_value(&d, KOF_MG_PE_SIGNATURE, NULL, attr(KOF_MG_PE_SIGNATURE, "size"), &num, NULL, 0) && num == 0x100);
	CK(!kof_meta_value(&d, KOF_MG_PE_RESOURCE, NULL, attr(KOF_MG_PE_RESOURCE, "length"), &num, NULL, 0));       /* none in this file */
	CK(kof_meta_names(&d, attr(KOF_MG_PE_IMPORT, "function"), w, 8) == 0u);                                     /* no bytes, no walk */
	CK(kof_meta_names(&d, attr(KOF_MG_PE_SECTION, "name"), w, 8) == 1u);
}

/* A query must survive a round trip independently of its source storage.
 * Structural validation is separate from checking what the attribute means. */
static void query_list(void)
{
	struct kof_form_query *q, *copy;
	uint8_t wire[128];
	size_t n;
	const char *why = NULL;

	CK(kof_form_query_check(NULL) && !kof_form_query_size(NULL));
	CK(!kof_form_query_new(256));
	q = kof_form_query_new(2);
	CK(q && q->val && q->n_val == 2);
	if (!q)
		return;
	q->group = KOF_MG_ELF_SECTION;
	q->attr = attr(q->group, "name");
	q->op = KOF_MO_IS;
	q->id = 7;
	q->val[0].tag = q->val[1].tag = KOF_MV_TEXT;
	q->val[0].text_n = 5;
	q->val[1].text_n = 4;
	memcpy(q->val[0].text, ".text", 6);
	memcpy(q->val[1].text, ".bss", 5);
	CK(!kof_form_query_check(q) && !kof_meta_query_why(q));
	n = kof_form_query_size(q);
	if (!n || n >= sizeof wire) {
		CK(0 && "query size outside fixture");
		kof_form_query_free(q);
		return;
	}
	memset(wire, 0xa5, sizeof wire);
	CK(kof_form_query_write(q, wire) == n && wire[n] == 0xa5);
	for (size_t len = 0; len <= n + 1; len++) {
		if (len == n)
			continue;
		copy = kof_form_query_read(wire, len, &why);
		CK(!copy && why);
		kof_form_query_free(copy);
	}
	copy = kof_form_query_read(wire, n, &why);
	memset(wire, 0, sizeof wire);
	CK(copy && !why);
	if (copy) {
		CK(copy->attr == q->attr && copy->group == q->group && copy->op == q->op && copy->id == 7);
		CK(copy->n_val == 2 && !strcmp(copy->val[0].text, ".text") && !strcmp(copy->val[1].text, ".bss"));
		kof_form_query_free(copy);
	}
	q->op = KOF_MO_GE;
	CK(!kof_form_query_check(q) && kof_meta_query_why(q));
	q->op = KOF_MO_IS;
	q->field_on = 1;
	CK(kof_form_query_check(q));
	q->field_on = 0;
	q->val[0].text[2] = 0;
	CK(kof_form_query_check(q) && !kof_form_query_write(q, wire));
	kof_form_query_free(q);

	/* The list count fits one byte, yet the full item may exceed 16 bits. */
	q = kof_form_query_new(255);
	CK(q && q->n_val == 255);
	if (!q)
		return;
	for (unsigned i = 0; i < q->n_val; i++) {
		q->val[i].tag = KOF_MV_TEXT;
		q->val[i].text_n = 255;
		memset(q->val[i].text, 'x', 255);
	}
	CK(kof_form_query_check(q) && !kof_form_query_size(q));
	q->val[0].text_n = 1;
	q->val[0].text[1] = 0;
	CK(!kof_form_query_check(q) && kof_form_query_size(q) > 65000);
	kof_form_query_free(q);
}

static void query_objects(void)
{
	static struct kgenome_elf_info elf;
	struct kof_obj_ctx ctx = {0};
	struct kof_form_query q = {0};
	struct kof_meta_query_req rq = {0};
	struct kof_meta_query_res res;
	uint64_t bits[3] = {UINT64_MAX, UINT64_MAX, UINT64_MAX};

	itab_elf(&elf);
	elf.valid = 1;
	elf.sec_count = 66;
	elf.sec[1].file_size = elf.sec[63].file_size = elf.sec[64].file_size = 32;
	ctx.format = KOF_FMT_ELF;
	ctx.file_header = &elf;
	rq.desc.ctx = &ctx;
	rq.q = &q;
	q.group = KOF_MG_ELF_SECTION;
	q.attr = attr(q.group, "size");
	q.op = KOF_MO_EQ;
	q.num = 32;
	CK(!kof_meta_query_why(&q));
	CK(kof_meta_query(&rq, &res) && res.hit && res.objects == 2 && res.miss == KOF_MM_NONE);
	/* A bound query must visit every row. IDs across a word boundary
	 * must land in separate words and unused output bits must be cleared. */
	q.id = 1;
	rq.bits = bits;
	rq.bits_n = 66;
	CK(kof_meta_query(&rq, &res) && res.objects == 66);
	CK(bits[0] == ((UINT64_C(1) << 63) | 2u) && bits[1] == 1 && bits[2] == UINT64_MAX);
	q.num = 33;
	CK(!kof_meta_query(&rq, &res) && !res.hit && res.objects == 66 && res.miss == KOF_MM_NONE);
	CK(!bits[0] && !bits[1] && bits[2] == UINT64_MAX);
	rq.bits = NULL;
	rq.bits_n = 0;
	q.id = 0;
	elf.sec_count = 1;
	elf.sec[0].file_off = 16;
	elf.sec[0].file_size = 32;
	q.field_on = 1;
	q.field = attr(q.group, "offset");
	q.arith = KOF_MA_MUL;
	q.num = 2;
	CK(kof_meta_query(&rq, &res) && res.objects == 1);
	q.arith = KOF_MA_DIV;
	q.num = 0;
	CK(!kof_meta_query(&rq, &res) && res.miss == KOF_MM_DIV_ZERO);
	q.arith = KOF_MA_SUB;
	q.num = 17;
	CK(!kof_meta_query(&rq, &res) && res.miss == KOF_MM_OVERFLOW);
	q.arith = KOF_MA_ADD;
	q.num = UINT64_MAX;
	CK(!kof_meta_query(&rq, &res) && res.miss == KOF_MM_OVERFLOW);
	q.arith = KOF_MA_MUL;
	CK(!kof_meta_query(&rq, &res) && res.miss == KOF_MM_OVERFLOW);
	q.field = attr(KOF_MG_ENTRY, "offset");
	CK(kof_meta_query_why(&q));
	q.field = attr(q.group, "offset");
	elf.sec_count = 0;
	CK(!kof_meta_query(&rq, &res) && !res.objects && res.miss == KOF_MM_NO_OBJECT);
}

int main(void)
{
	vocabulary();
	facts();
	elf_file();
	pe_file();
	query_list();
	query_objects();
	itab_release();
	printf("kofmeta: %d failure(s)\n", fails);
	return fails != 0;
}
