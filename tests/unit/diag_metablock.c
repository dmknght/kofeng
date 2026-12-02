/*
 * diag_metablock - A METADATA LEAF (the Metadata table's row F<n>, owner 2026-11-29: "Metadata là query trong quá trình xử lý conditional
 * chứ không phải là declare ... phải dùng macro để gọi kết quả"; "metadata chỉ nên là leaf condition") from its source line to the engine's
 * answer, and a module's kof_meta() to the same answer.
 *
 *   the reader     KOF_META(name, group, attribute, operator, values...) read into the query's bytes, the printer writing the line back;
 *                  KOF_DIAG_META, holds_entry, entropy_x100 and the removed operators refused with what they were
 *   the codec      the query's bytes (kof_form_query_write / _read) and the form's wire (a FIND item of rule 11; rules 9 and 10 refused)
 *   the checks     kof_form_query_check (whole), kof_meta_query_why (what it names), kof_diag_form_leaves_valid (the loader's)
 *   the query      kof_meta_query over the engine's own parse of CONSTRUCTED ELF and PE bytes: every type x operator, any / none / invalid
 *                  present and absent, name lists, flag lists, numbers, entropy as its real value, ANY object of a group, the cut
 *   the engine     ksigbuilder builds the leaves, the loader takes them, a scan answers them; a module built with kof_meta() asks the
 *                  same query through the meta_query slot
 *
 * RED on the tree before metafix: KOF_META is an unknown declaration (the reader warns, the expression naming F1 is refused), the query
 * API (kof_meta_query, kof_form_query_*, kof_meta() and its slot) does not exist (this file does not compile there), the ELF's linking,
 * an enum's any / none / invalid and an entropy's real value did not exist. Why the old tests could not catch it: (a) it did not exist.
 * The GUI half (the editor's leaf written through Save) is tests/unit/diag_form_generate.c (metadata_blocks), which links the editor.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/stat.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include "../../libkofeng/detectors/linkage/kofmeta.h"
#include "../../libkofeng/databases/pack/diagform.h"
#include "../../libkofeng/databases/diagsrc.h"
#include "../../libkofeng/analyzers/parsers/kofformat.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/kofsig.h>
#include <kofmod/elf.h>
#include <kofmod/pe.h>

static int failures;
static char root[300];
static const char *dbdir = "build/test/databases-sigs";
static const char *builder = "build/release/bin/ksigbuilder";

#define OKF(cond, ...) do { if (!(cond)) { printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

static void put16(uint8_t *b, unsigned at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1u] = (uint8_t)(v >> 8); }
static void put32(uint8_t *b, unsigned at, uint32_t v) { put16(b, at, (uint16_t)v); put16(b, at + 2u, (uint16_t)(v >> 16)); }
static void put64(uint8_t *b, unsigned at, uint64_t v) { put32(b, at, (uint32_t)v); put32(b, at + 4u, (uint32_t)(v >> 32)); }

/* ---- the constructed files -------------------------------------------------------------------------------------------- */

#define LONGNAME ".this_section_name_is_longer_than_31"     /* 36 bytes: past what kgenome keeps (KGENOME_ELF_SECNAME_MAX - 1) */
#define ELF_N 0x5c0u
static uint8_t elf[ELF_N];

/* An x86-64 ET_EXEC: PT_LOAD R+X [0, 0x300) at 0x400000, PT_LOAD R+W [0x300, 0x360) at 0x600300 (memsz 0x1060), PT_GNU_STACK, a segment of type 0x70000001 (no word names it); entry
 * 0x400200. Sections: .text (AX, 0x100 bytes 0..255: entropy 800), .data (WA, 0x40 zero bytes), a SECOND .text (A only, 0x10 bytes),
 * LONGNAME (8 bytes), .bss (NOBITS), .shstrtab. */
static void make_elf(void)
{
	static const char strtab[] = "\0.text\0.data\0" LONGNAME "\0.bss\0.shstrtab";
	const unsigned st = 0x370, sh = 0x400;
	struct { uint32_t name, type; uint64_t flags, addr, off, size; } s[7] = {
		{ 0, 0, 0, 0, 0, 0 },
		{ 1, 1, 6, 0x400200, 0x200, 0x100 },
		{ 7, 1, 3, 0x600300, 0x300, 0x40 },
		{ 1, 1, 2, 0x600340, 0x340, 0x10 },
		{ 13, 1, 2, 0x600350, 0x350, 8 },
		{ 13 + sizeof LONGNAME, 8, 3, 0x600360, 0x360, 0x1000 },
		{ 13 + sizeof LONGNAME + 5, 3, 0, 0, st, sizeof strtab },
	};
	unsigned i;

	memset(elf, 0, sizeof elf);
	memcpy(elf, "\177ELF\2\1\1", 7);
	put16(elf, 16, 2);
	put16(elf, 18, 62);
	put32(elf, 20, 1);
	put64(elf, 24, 0x400200u);
	put64(elf, 32, 64);
	put64(elf, 40, sh);
	put16(elf, 52, 64);
	put16(elf, 54, 56);
	put16(elf, 56, 4);
	put16(elf, 58, 64);
	put16(elf, 60, 7);
	put16(elf, 62, 6);
	/* program headers */
	put32(elf, 64, 1); put32(elf, 68, 5); put64(elf, 72, 0); put64(elf, 80, 0x400000u); put64(elf, 88, 0x400000u);
	put64(elf, 96, 0x300); put64(elf, 104, 0x300); put64(elf, 112, 0x1000);
	put32(elf, 120, 1); put32(elf, 124, 6); put64(elf, 128, 0x300); put64(elf, 136, 0x600300u); put64(elf, 144, 0x600300u);
	put64(elf, 152, 0x60); put64(elf, 160, 0x1060); put64(elf, 168, 0x1000);
	put32(elf, 176, 0x6474e551u); put32(elf, 180, 6);
	put32(elf, 232, 0x70000001u); put32(elf, 236, 4);      /* a segment type no word of the engine names: "invalid" */
	for (i = 0; i < 0x100u; i++)
		elf[0x200 + i] = (uint8_t)i;
	memset(elf + 0x340, 0xcc, 0x10);
	memcpy(elf + st, strtab, sizeof strtab);
	for (i = 0; i < 7u; i++) {
		unsigned at = sh + 64u * i;

		put32(elf, at, s[i].name);
		put32(elf, at + 4u, s[i].type);
		put64(elf, at + 8u, s[i].flags);
		put64(elf, at + 16u, s[i].addr);
		put64(elf, at + 24u, s[i].off);
		put64(elf, at + 32u, s[i].size);
		put64(elf, at + 48u, 1);
	}
}

#define PE_N 0xc10u
static uint8_t pe[PE_N];

/* A PE32+ console executable: .text (code, 0x200 bytes each byte value twice: entropy 800), .rdata (imports of KERNEL32.dll -
 * VirtualAlloc, GetProcAddress - and USER32.dll - MessageBoxA; exports alpha_export and beta), a SECOND .text (data, 0x41 bytes);
 * a certificate of 0x10 bytes at the end; no resources. */
static void make_pe(void)
{
	const unsigned o = 0x98, sec = o + 0xf0, rd = 0x600;
	unsigned i;

	memset(pe, 0, sizeof pe);
	pe[0] = 'M';
	pe[1] = 'Z';
	put32(pe, 0x3c, 0x80);
	memcpy(pe + 0x80, "PE\0\0", 4);
	put16(pe, 0x84, 0x8664);
	put16(pe, 0x86, 3);
	put32(pe, 0x88, 0x5f5e1000u);
	put16(pe, 0x94, 0xf0);
	put16(pe, 0x96, 0x22);
	put16(pe, o, 0x20b);
	pe[o + 2] = 14;
	put32(pe, o + 4, 0x200);
	put32(pe, o + 16, 0x1000);
	put32(pe, o + 20, 0x1000);
	put64(pe, o + 24, 0x140000000ull);
	put32(pe, o + 32, 0x1000);
	put32(pe, o + 36, 0x200);
	put16(pe, o + 40, 6);
	put16(pe, o + 48, 6);
	put32(pe, o + 56, 0x4000);
	put32(pe, o + 60, 0x400);
	put16(pe, o + 68, 3);
	put16(pe, o + 70, 0x160);
	put32(pe, o + 108, 16);
	put32(pe, o + 112 + 0, 0x2200);             /* EXPORT */
	put32(pe, o + 112 + 4, 0xb0);
	put32(pe, o + 112 + 8, 0x2000);             /* IMPORT */
	put32(pe, o + 112 + 12, 60);
	put32(pe, o + 112 + 32, 0xc00);             /* SECURITY: a file offset */
	put32(pe, o + 112 + 36, 0x10);
	memcpy(pe + sec, ".text\0\0\0", 8);
	put32(pe, sec + 8, 0x1000); put32(pe, sec + 12, 0x1000); put32(pe, sec + 16, 0x200); put32(pe, sec + 20, 0x400);
	put32(pe, sec + 36, 0x60000020u);
	memcpy(pe + sec + 40, ".rdata\0\0", 8);
	put32(pe, sec + 48, 0x1000); put32(pe, sec + 52, 0x2000); put32(pe, sec + 56, 0x400); put32(pe, sec + 60, 0x600);
	put32(pe, sec + 76, 0x40000040u);
	memcpy(pe + sec + 80, ".text\0\0\0", 8);
	put32(pe, sec + 88, 0x1000); put32(pe, sec + 92, 0x3000); put32(pe, sec + 96, 0x200); put32(pe, sec + 100, 0xa00);
	put32(pe, sec + 116, 0x40000040u);
	for (i = 0; i < 0x200u; i++)
		pe[0x400 + i] = (uint8_t)i;
	/* imports: two descriptors and the terminator at rva 0x2000 (file rd + rva - 0x2000) */
	put32(pe, rd + 0x00, 0x2100); put32(pe, rd + 0x0c, 0x2180); put32(pe, rd + 0x10, 0x2140);
	put32(pe, rd + 0x14, 0x2120); put32(pe, rd + 0x20, 0x2190); put32(pe, rd + 0x24, 0x2160);
	put64(pe, rd + 0x100, 0x21a0); put64(pe, rd + 0x108, 0x21b0);
	put64(pe, rd + 0x120, 0x21d0);
	put64(pe, rd + 0x140, 0x21a0); put64(pe, rd + 0x148, 0x21b0);
	put64(pe, rd + 0x160, 0x21d0);
	memcpy(pe + rd + 0x180, "KERNEL32.dll", 13);
	memcpy(pe + rd + 0x190, "USER32.dll", 11);
	memcpy(pe + rd + 0x1a2, "VirtualAlloc", 13);
	memcpy(pe + rd + 0x1b2, "GetProcAddress", 15);
	memcpy(pe + rd + 0x1d2, "MessageBoxA", 12);
	/* exports at rva 0x2200 */
	put32(pe, rd + 0x20c, 0x2280);
	put32(pe, rd + 0x210, 1);
	put32(pe, rd + 0x214, 2);
	put32(pe, rd + 0x218, 2);
	put32(pe, rd + 0x21c, 0x2240);
	put32(pe, rd + 0x220, 0x2250);
	put32(pe, rd + 0x224, 0x2260);
	put32(pe, rd + 0x240, 0x1000); put32(pe, rd + 0x244, 0x1010);
	put32(pe, rd + 0x250, 0x2290); put32(pe, rd + 0x254, 0x22a0);
	put16(pe, rd + 0x260, 0); put16(pe, rd + 0x262, 1);
	memcpy(pe + rd + 0x280, "meta.dll", 9);
	memcpy(pe + rd + 0x290, "alpha_export", 13);
	memcpy(pe + rd + 0x2a0, "beta", 5);
	memset(pe + 0xa00, 0x41, 0x200);
	put32(pe, 0xc00, 0x10);
	put16(pe, 0xc04, 0x200);
	put16(pe, 0xc06, 2);
}

/* ---- the object the evaluator is asked about: the engine's own parse of the bytes --------------------------------------- */

struct obj {
	struct kof_obj_ctx ctx;
	void *view;
};

/* the engine's view of an ELF or a PE owns its section table (kof_view_ops): given back with the view */
static void view_drop(const struct kof_obj_ctx *c, void *v)
{
	const struct kof_view_ops *o = c ? kof_view_ops_of(c->format) : NULL;

	if (o && v)
		o->release(v);
	free(v);
}

static int parse(struct obj *o, uint8_t fmt, const uint8_t *b, size_t n)
{
	const struct kof_parser *p = kof_parser_of(fmt);

	memset(o, 0, sizeof *o);
	if (!p || !(o->view = calloc(1, p->view_size)))
		return 0;
	if (!p->parse(kof_buf_make(b, n), o->view, &o->ctx))
		return 0;
	o->ctx.format = fmt;
	o->ctx.file_header = o->view;
	o->ctx.obj_size = n;
	return 1;
}

static struct obj E, P;

/* The query a KOF_META line spells after its name ("elf_section, name, is, \".text\""), by the source reader; NULL when it does not read. */
static struct kof_form_query *query_of(const char *args, const char **why)
{
	static struct kof_dsrc d;
	char text[4096];
	struct kof_dsrc_report rep = { NULL, NULL, NULL };
	uint32_t i;

	*why = "does not read";
	snprintf(text, sizeof text, "KOF_DIAG_NAME(t);\nKOF_META(F1, %s);\n", args);
	memset(&d, 0, sizeof d);
	if (kof_dsrc_parse(text, strlen(text), &d, &rep))
		return NULL;
	for (i = 0; i < d.n; i++)
		if (d.item[i].kind == KDS_META_LEAF)
			return kof_form_query_read((const uint8_t *)d.item[i].t2, d.item[i].n2, why);
	return NULL;
}

/* The answer of the query `args` on object `o`, with its reason. -1 when it does not read. */
static int ask(const struct obj *o, const uint8_t *b, size_t n, const char *args, struct kof_meta_query_res *res)
{
	struct kof_meta_query_req rq;
	struct kof_meta_query_res r;
	const char *why;
	struct kof_form_query *q = query_of(args, &why);
	int h;

	if (!res)
		res = &r;
	if (!q)
		return -1;
	memset(&rq, 0, sizeof rq);
	rq.desc.ctx = &o->ctx;
	rq.desc.bytes = kof_buf_make(b, n);
	rq.q = q;
	h = kof_meta_query(&rq, res);
	kof_form_query_free(q);
	return h;
}

static int on_elf(const char *args, struct kof_meta_query_res *r) { return ask(&E, elf, sizeof elf, args, r); }
static int on_pe(const char *args, struct kof_meta_query_res *r) { return ask(&P, pe, sizeof pe, args, r); }

#define EXPECT(got, want, args) OKF((got) == (want), "%s answered %d, wanted %d", (args), (got), (want))

/* ---- the oracle: what the constructed files ARE, written from the construction above and not read from the engine ---------------- */

/* An attribute of one value in its file (a group of one object, or a count). */
struct truth {
	uint8_t     fmt;
	const char *group, *attr;
	uint64_t    num;
};

static const struct truth truths[] = {
	{ KOF_FMT_ELF, "file", "filesize", ELF_N },
	{ KOF_FMT_ELF, "file", "format", KOF_FMT_ELF },
	{ KOF_FMT_ELF, "file", "type", 2 },
	{ KOF_FMT_ELF, "file", "machine", 62 },
	{ KOF_FMT_ELF, "file", "class", 2 },
	{ KOF_FMT_ELF, "file", "linking", 1 },                 /* no PT_INTERP: static */
	{ KOF_FMT_ELF, "entry", "offset", 0x400200u },
	{ KOF_FMT_ELF, "entry", "permissions", 5 },
	{ KOF_FMT_ELF, "elf_section", "number_of_sections", 7 },
	{ KOF_FMT_ELF, "elf_segment", "number_of_segments", 4 },
	{ KOF_FMT_PE, "file", "filesize", PE_N },
	{ KOF_FMT_PE, "file", "format", KOF_FMT_PE },
	{ KOF_FMT_PE, "entry", "offset", 0x1000 },
	{ KOF_FMT_PE, "pe_header", "machine", 0x8664 },
	{ KOF_FMT_PE, "pe_header", "characteristics", 0x22 },
	{ KOF_FMT_PE, "pe_header", "subsystem", 3 },
	{ KOF_FMT_PE, "pe_header", "dll_characteristics", 0x160 },
	{ KOF_FMT_PE, "pe_header", "timestamp", 0x5f5e1000u },
	{ KOF_FMT_PE, "pe_header", "number_of_sections", 3 },
	{ KOF_FMT_PE, "pe_header", "size_of_image", 0x4000 },
	{ KOF_FMT_PE, "pe_header", "linker_version_major", 14 },
	{ KOF_FMT_PE, "pe_signature", "size", 0x10 },
	{ KOF_FMT_PE, "pe_signature", "offset", 0xc00 },
};

static int num_oracle(uint64_t v, unsigned op, uint64_t r)
{
	switch (op) {
	case KOF_MO_EQ: return v == r;
	case KOF_MO_LT: return v < r;
	case KOF_MO_LE: return v <= r;
	case KOF_MO_GT: return v > r;
	default:        return v >= r;
	}
}

/*
 * EVERY TYPE x OPERATOR ON AN ATTRIBUTE OF ONE VALUE, present and absent. A number: every operator against v-1, v, v+1. An enum: "is" each
 * word (one), two words (one true one false), any (true), none (false: it is present), invalid (false: a word names it). Flags: "has"
 * each word, and pairs. On the other format the attribute is absent (an ELF's type on a PE): every query false, but "is none" true.
 */
/*
 * WHICH ENUM MAY SAY any / none / invalid (owner 2026-11-29: "có một số vị trí hơi thừa giữa invalid và none. VÍ dụ linking"): an
 * oracle written from what can happen on a file, not read from the engine. any/none: the value can be absent (a group that may have no
 * object); invalid: the value is read raw from the file. RED on metaid: every enum took all three.
 */
static const char *first_error(const char *line);

static void vtags(void)
{
	static const struct { const char *group, *attr; int any, none, invalid; } want[] = {
		{ "file", "format", 0, 0, 0 },          /* the engine's own enum */
		{ "file", "linking", 0, 0, 0 },         /* derived: PT_INTERP or not */
		{ "file", "type", 0, 0, 1 },            /* e_type, raw */
		{ "file", "machine", 0, 0, 1 },
		{ "file", "class", 0, 0, 1 },
		{ "elf_section", "type", 1, 1, 1 },     /* no section at all (sstrip); sh_type raw */
		{ "elf_segment", "type", 1, 1, 1 },     /* no segment (ET_REL); p_type raw */
		{ "pe_header", "machine", 0, 0, 1 },
		{ "pe_header", "subsystem", 0, 0, 1 },
		{ "pe_dir", "name", 1, 1, 0 },
	};
	size_t i;

	for (i = 0; i < sizeof want / sizeof want[0]; i++) {
		uint8_t g = 0;
		const struct kof_meta_attr *a = kof_meta_group_of_word(want[i].group, strlen(want[i].group), &g) ?
						kof_meta_attr_of_word(g, want[i].attr, strlen(want[i].attr)) : NULL;

		OKF(a && kof_meta_vtag_allowed(a, KOF_MV_ANY) == want[i].any && kof_meta_vtag_allowed(a, KOF_MV_NONE) == want[i].none &&
		    kof_meta_vtag_allowed(a, KOF_MV_INVALID) == want[i].invalid, "%s.%s: any/none/invalid as the file allows", want[i].group,
		    want[i].attr);
	}
	OKF(strstr(first_error("KOF_META(F1, file, linking, is, none);"), "cannot happen") != NULL, "linking is none is refused, saying why");
	OKF(strstr(first_error("KOF_META(F1, file, format, is, invalid);"), "cannot happen") != NULL, "format is invalid is refused");
	OKF(!*first_error("KOF_META(F1, elf_section, type, is, none, invalid);"), "a section type takes none and invalid");
}

static void every_operator(void)
{
	unsigned asked = 0;
	size_t i;

	for (i = 0; i < sizeof truths / sizeof truths[0]; i++) {
		const struct truth *t = &truths[i];
		uint8_t g = 0;
		const struct kof_meta_attr *a = kof_meta_group_of_word(t->group, strlen(t->group), &g) ?
						kof_meta_attr_of_word(g, t->attr, strlen(t->attr)) : NULL;
		int (*on)(const char *, struct kof_meta_query_res *) = t->fmt == KOF_FMT_ELF ? on_elf : on_pe;
		int (*other)(const char *, struct kof_meta_query_res *) = t->fmt == KOF_FMT_ELF ? on_pe : on_elf;
		int cross = strcmp(t->group, "file") && strcmp(t->group, "entry");
		uint8_t ops[KOF_MO_COUNT];
		unsigned n, k, j;
		char args[600];
		const char *w, *w2;
		uint64_t v, v2;

		OKF(a != NULL, "%s.%s names an attribute", t->group, t->attr);
		if (!a)
			continue;
		n = kof_meta_ops(a->type, ops, KOF_MO_COUNT);
		if (a->type == KOF_MT_NUM) {
			for (k = 0; k < n; k++)
				for (j = 0; j < 3u; j++) {
					uint64_t r = t->num + j - 1u;

					snprintf(args, sizeof args, "%s, %s, %s, %llu", t->group, t->attr, kof_meta_op_name(ops[k]),
						 (unsigned long long)r);
					EXPECT(on(args, NULL), num_oracle(t->num, ops[k], r), args);
					if (cross)
						EXPECT(other(args, NULL), 0, args);
					asked += 2u;
				}
			continue;
		}
		for (j = 0; kof_meta_word(a->id, j, &w, &v); j++) {
			int want = a->type == KOF_MT_FLAGS ? (t->num & v) == v : t->num == v;

			snprintf(args, sizeof args, "%s, %s, %s, %s", t->group, t->attr, kof_meta_op_name(ops[0]), w);
			EXPECT(on(args, NULL), want, args);
			if (cross)
				EXPECT(other(args, NULL), 0, args);
			asked += 2u;
			if (kof_meta_word(a->id, j + 1u, &w2, &v2)) {
				int want2 = a->type == KOF_MT_FLAGS ? (t->num & (v | v2)) == (v | v2) : t->num == v || t->num == v2;

				snprintf(args, sizeof args, "%s, %s, %s, %s, %s", t->group, t->attr, kof_meta_op_name(ops[0]), w, w2);
				EXPECT(on(args, NULL), want2, args);
				asked++;
				/* flags' second operator, has_any (metaid): one of the two set is enough */
				if (a->type == KOF_MT_FLAGS && n > 1u) {
					snprintf(args, sizeof args, "%s, %s, %s, %s, %s", t->group, t->attr, kof_meta_op_name(ops[1]), w, w2);
					EXPECT(on(args, NULL), (t->num & (v | v2)) != 0, args);
					if (cross)
						EXPECT(other(args, NULL), 0, args);
					asked++;
				}
			}
		}
		/* any / none / invalid only where they can happen (kof_meta_vtag_allowed); elsewhere the query is refused (-1) */
		if (a->type == KOF_MT_ENUM) {
			unsigned tg;

			for (tg = KOF_MV_ANY; tg < KOF_MV_COUNT; tg++) {
				int want = tg == KOF_MV_ANY ? 1 : tg == KOF_MV_NONE ? 0 : kof_meta_word_of(a->id, t->num) == NULL;

				snprintf(args, sizeof args, "%s, %s, is, %s", t->group, t->attr, kof_meta_vtag_word(tg));
				EXPECT(on(args, NULL), kof_meta_vtag_allowed(a, tg) ? want : -1, args);
				if (tg == KOF_MV_NONE && a->fmt && kof_meta_vtag_allowed(a, tg))
					EXPECT(other(args, NULL), 1, args);      /* an ELF's attribute is absent on a PE: none */
				asked++;
			}
		}
	}
	OKF(asked > 250u, "%u comparisons asked", asked);
}

/* THE GROUPS OF SEVERAL OBJECTS: ANY object answers; names are a list; an enum's any / none / invalid over the group; the cut. */
static void groups(void)
{
	struct kof_meta_query_res r;

	/* names: is [list], exact (no pattern, no case folding) */
	EXPECT(on_elf("elf_section, name, is, \".text\"", &r), 1, ".text");
	EXPECT(on_elf("elf_section, name, is, \".nope\", \".data\"", &r), 1, "one of the list");
	EXPECT(on_elf("elf_section, name, is, \".TEXT\"", &r), 0, "no case folding");
	EXPECT(on_elf("elf_section, name, is, \".tex\"", &r), 0, "no prefix");
	OKF(r.objects == 7u && r.miss == KOF_MM_NONE, "every section asked (%u, %u)", r.objects, r.miss);
	EXPECT(on_elf("elf_section, name, is, \"" LONGNAME "\"", &r), 1, "a long name, by the hash of its whole name");
	EXPECT(on_elf("elf_section, name, is, \".this_section_name_is_longer_th\"", &r), 0, "its kept part is not its name");
	EXPECT(on_pe("pe_section, name, is, \".rdata\"", &r), 1, "a PE section");
	EXPECT(on_pe("pe_imports, function, is, \"MessageBoxA\"", &r), 1, "an import");
	EXPECT(on_pe("pe_imports, library, is, \"KERNEL32.dll\"", &r), 1, "a library, as the file spells it");
	EXPECT(on_pe("pe_imports, library, is, \"kernel32.dll\"", &r), 0, "no case folding");
	EXPECT(on_pe("pe_exports, name, is, \"beta\", \"gamma\"", &r), 1, "an export");
	EXPECT(on_pe("pe_exports, name, is, \"gamma\"", &r), 0, "an export the file does not have");
	/* numbers: any object */
	EXPECT(on_elf("elf_section, size, ==, 16", &r), 1, "the second .text is 16 bytes");
	EXPECT(on_elf("elf_section, size, >, 4096", &r), 0, ".bss is 4096, not more");
	EXPECT(on_elf("elf_section, size, >=, 4096", &r), 1, ".bss");
	EXPECT(on_elf("elf_segment, memory_size, >, field(file_size * 16)", &r), 1, "Field...: 0x1060 > 16 x 0x60");
	EXPECT(on_elf("elf_section, size, ==, field(offset / 0)", &r), 0, "/ 0");
	OKF(r.miss == KOF_MM_DIV_ZERO, "said: / 0 (%u)", r.miss);
	EXPECT(on_elf("elf_section, size, <, field(address * 0x1000000000000)", &r), 0, "past 64 bits");
	OKF(r.miss == KOF_MM_OVERFLOW || r.miss == KOF_MM_NO_FIELD, "said: overflow (%u)", r.miss);
	/* entropy: its real value */
	EXPECT(on_elf("elf_section, entropy, ==, 8.00", &r), 1, "the first .text holds every byte value once: 8.00");
	EXPECT(on_elf("elf_section, entropy, >, 7.99", &r), 1, "above 7.99");
	EXPECT(on_elf("elf_section, entropy, >, 8", &r), 0, "nothing above 8");
	EXPECT(on_pe("pe_section, entropy, >=, 8", &r), 1, "the PE's first .text");
	/* a '.' is a real number, any number of decimals (owner 2026-11-29: "cái dấu . thì convert sang float"). RED on metafix: a third
	 * decimal was refused (a fixed point of hundredths), so 7.9999 was no value at all */
	EXPECT(on_elf("elf_section, entropy, >, 7.9999", &r), 1, "8.0 above 7.9999");
	EXPECT(on_elf("elf_section, entropy, >, 8.0001", &r), 0, "nothing above 8.0001");
	EXPECT(on_elf("elf_section, entropy, <, 0.0001", &r), 1, ".data is 64 zero bytes: 0");
	EXPECT(on_elf("elf_section, entropy, ==, 8.000000", &r), 1, "8 written with six decimals");
	/* YARA's words (metaid): a section's sh_addr is address (elf.sections[i].address), a segment's p_vaddr virtual_address */
	EXPECT(on_elf("elf_section, address, ==, 0x400200", &r), 1, ".text's sh_addr");
	EXPECT(on_elf("elf_segment, virtual_address, ==, 0x600300", &r), 1, "the R+W PT_LOAD's p_vaddr");
	/* flags: has every flag of the list, on ONE section */
	EXPECT(on_elf("elf_section, flags, has, SHF_ALLOC, SHF_EXECINSTR", &r), 1, ".text is AX");
	EXPECT(on_elf("elf_section, flags, has, SHF_WRITE, SHF_EXECINSTR", &r), 0, "no section is WX");
	EXPECT(on_pe("pe_section, characteristics, has, SECTION_MEM_READ, SECTION_MEM_EXECUTE", &r), 1, "the PE's code");
	EXPECT(on_elf("elf_segment, flags, has, PF_W, PF_X", &r), 0, "no segment is W+X");
	/* has_any (metaid, the panel's "any of"): one flag of the list is enough, on one object */
	EXPECT(on_elf("elf_segment, flags, has_any, PF_W, PF_X", &r), 1, "a segment is W or X");
	EXPECT(on_elf("elf_section, flags, has_any, SHF_TLS, SHF_MERGE", &r), 0, "no section is TLS or MERGE");
	EXPECT(on_elf("elf_section, flags, has_any, SHF_WRITE", &r), 1, "has_any of one flag is has");
	/* enums over a group: any value present, none, invalid */
	EXPECT(on_elf("elf_segment, type, is, PT_LOAD", &r), 1, "PT_LOAD");
	EXPECT(on_elf("elf_segment, type, is, PT_INTERP", &r), 0, "no PT_INTERP");
	EXPECT(on_elf("elf_segment, type, is, any", &r), 1, "a segment has a type");
	EXPECT(on_elf("elf_segment, type, is, none", &r), 0, "segments exist: not none");
	EXPECT(on_elf("elf_segment, type, is, invalid", &r), 1, "the segment of type 0x70000001 no word names");
	EXPECT(on_elf("elf_section, type, is, invalid", &r), 0, "every section's type has a word");
	EXPECT(on_pe("elf_segment, type, is, none", &r), 1, "a PE has no ELF segment: none");
	EXPECT(on_pe("elf_segment, type, is, any", &r), 0, "and not any");
	EXPECT(on_pe("elf_segment, type, is, PT_LOAD, none", &r), 1, "a list ORs its values");
	EXPECT(on_pe("pe_dir, name, is, IMAGE_DIRECTORY_ENTRY_IMPORT", &r), 1, "a directory by its name");
	EXPECT(on_elf("file, linking, is, dynamic", &r), 0, "static");
	EXPECT(on_pe("file, linking, is, static, dynamic", &r), 0, "a PE has no ELF linking");
	EXPECT(on_pe("pe_resources, length, >, 0", &r), 0, "no resources");
	OKF(r.miss == KOF_MM_NO_FIELD, "said: no field (%u)", r.miss);
}

/* WHAT THE DESCRIPTION CUT is said, and a request it cannot take is no. The section table is the caller's and sized to the file, up to
 * KGENOME_ELF_MAX_SECTIONS (256, a denial-of-service bound; it was 128 and METAENG-D2): an ELF of 200 section headers is whole, and one of more than 256
 * keeps 256 and says so (KOF_MM_CUT). */
#define TAB_N_MAX (KGENOME_ELF_MAX_SECTIONS + 44u)
static void sections_elf(uint8_t *big, size_t cap, unsigned n, unsigned late)
{
	memset(big, 0, cap);
	memcpy(big, "\177ELF\2\1\1", 7);
	put16(big, 16, 2);
	put16(big, 18, 62);
	put32(big, 20, 1);
	put64(big, 40, 0x200);
	put16(big, 52, 64);
	put16(big, 58, 64);
	put16(big, 60, (uint16_t)n);
	put16(big, 62, (uint16_t)(n - 1u));
	memcpy(big + 0x200 + (size_t)n * 64u, "\0.late\0.shstrtab", 17);
	put32(big, 0x200 + (size_t)late * 64u, 1);
	put32(big, 0x200 + (size_t)late * 64u + 4u, 1);
	put32(big, 0x200 + (size_t)(n - 1u) * 64u, 7);
	put32(big, 0x200 + (size_t)(n - 1u) * 64u + 4u, 3);
	put64(big, 0x200 + (size_t)(n - 1u) * 64u + 24u, 0x200 + (uint64_t)n * 64u);
	put64(big, 0x200 + (size_t)(n - 1u) * 64u + 32u, 17);
}

static void tables(void)
{
	static uint8_t big[0x200 + TAB_N_MAX * 64u + 0x100];
	struct obj o;
	struct kof_meta_query_res r;
	int h;

	/* 200 headers, the late section at 150: all of it is in the table */
	sections_elf(big, sizeof big, 200u, 150u);
	OKF(parse(&o, KOF_FMT_ELF, big, sizeof big), "an ELF of 200 section headers parses");
	h = ask(&o, big, sizeof big, "elf_section, name, is, \".late\"", &r);
	OKF(h == 1 && r.miss == KOF_MM_NONE, "a section at 150 of 200: found, nothing cut (%d, %u)", h, r.miss);
	view_drop(&o.ctx, o.view);
	/* 300 headers, the late section at 280 (past the bound): false and CUT, and none is not answered over a cut table */
	sections_elf(big, sizeof big, TAB_N_MAX, 280u);
	OKF(parse(&o, KOF_FMT_ELF, big, sizeof big), "an ELF of 300 section headers parses");
	h = ask(&o, big, sizeof big, "elf_section, name, is, \".late\"", &r);
	OKF(h == 0 && r.miss == KOF_MM_CUT, "a section past the table's bound: false and CUT (%d, %u)", h, r.miss);
	h = ask(&o, big, sizeof big, "elf_section, type, is, none", &r);
	OKF(h == 0, "none is not answered over a cut table (%d)", h);
	view_drop(&o.ctx, o.view);
	OKF(kof_meta_query(NULL, &r) == 0 && r.miss == KOF_MM_NO_OBJECT && kof_meta_query(NULL, NULL) == 0, "no request");
}

/* ---- the codec, the wire, the checks ---------------------------------------------------------------------------------------- */

static void wire(void)
{
	const char *why;
	struct kof_form_query *q = query_of("elf_section, name, is, \".text\", \".data\"", &why), *x;
	struct kof_form *f, *g;
	uint8_t w[2048], w2[2048];
	size_t n, k, bad = 0, same = 0;

	OKF(q != NULL, "the query reads (%s)", q ? "" : why);
	if (!q)
		return;
	f = kof_form_new();
	OKF(f && kof_form_add_query(f, q) && kof_form_add_node(f, KOF_FORM_OP_LEAF, 0, 0) == 0 && !kof_form_check(f) &&
	    kof_diag_form_leaves_valid(f), "a form of one query checks");
	n = kof_form_wire_size(f);
	OKF(n && n <= sizeof w && kof_form_wire_write(f, w) == n, "it has a wire (%zu)", n);
	/* THE PROPERTY AN OLDER DECODER REFUSES: a FIND item, rule 11 past RANGE_MULTI and past rule 10 (the query before its ID byte), a
	 * length that is not 16 + byte 3 */
	OKF(w[0] == KOF_FORM_I_FIND && w[3] == KOF_FORM_R_QUERY && w[3] == 11u && w[3] > KOF_FORM_R_RANGE_MULTI &&
	    (size_t)(w[1] | (w[2] << 8)) != 16u + w[6] && (size_t)(w[1] | (w[2] << 8)) > 16u, "a query: FIND, rule 11");
	g = kof_form_decode(w, n, &why);
	OKF(g && g->match[0].kind == KOF_FORM_M_QUERY && kof_form_wire_write(g, w2) == n && !memcmp(w, w2, n), "it decodes to its bytes");
	kof_form_free(g);
	for (k = 0; k + 1u < n; k++) {
		g = kof_form_decode(w, k, &why);
		bad += g != NULL;
		kof_form_free(g);
	}
	OKF(!bad, "%zu truncations decode", bad);
	bad = 0;
	for (k = 0; k < n; k++) {
		unsigned b;

		for (b = 0; b < 8u; b++) {
			memcpy(w2, w, n);
			w2[k] ^= (uint8_t)(1u << b);
			g = kof_form_decode(w2, n, &why);
			if (g) {
				uint8_t w3[2048];

				same++;
				bad += kof_form_wire_write(g, w3) != n || memcmp(w3, w2, n);
			}
			kof_form_free(g);
		}
	}
	OKF(!bad, "%zu mutants decode to a form that is not their bytes (%zu decoded)", bad, same);
	/* RULE 9, the retired declared block, is refused with what it was */
	memcpy(w2, w, n);
	w2[3] = KOF_FORM_R_BLOCK_RETIRED;
	g = kof_form_decode(w2, n, &why);
	OKF(!g && why && strstr(why, "KOF_DIAG_META"), "rule 9 refused: %s", why ? why : "-");
	kof_form_free(g);
	/* the query's own bytes: exactly its length */
	{
		size_t bn = kof_form_query_size(f->match[0].query);
		uint8_t bb[1024];

		OKF(bn && bn < sizeof bb && kof_form_query_write(f->match[0].query, bb) == bn, "the query's bytes");
		bb[bn] = 0;
		x = kof_form_query_read(bb, bn + 1u, &why);
		OKF(!x, "a byte past the query is refused");
		kof_form_query_free(x);
	}
	/* a query matcher is its query and nothing a search or a fact has */
	{
		struct kof_form_match keep = f->match[0];
		unsigned s;

		for (s = 0; s < 9u; s++) {
			switch (s) {
			case 0: f->match[0].n = 1; break;
			case 1: f->match[0].rule = 1; break;
			case 2: f->match[0].thresh = 1; break;
			case 3: f->match[0].anchor = 1; break;
			case 4: f->match[0].mask = 1; break;
			case 5: f->match[0].at = 1; break;
			case 6: f->match[0].span = 1; break;
			case 7: f->match[0].fact = 1; break;
			default: f->match[0].val = 1; break;
			}
			OKF(kof_form_check(f) != NULL, "a query matcher with field %u set is refused", s);
			f->match[0] = keep;
		}
		f->match[0].kind = KOF_FORM_M_FACT;
		OKF(kof_form_check(f) != NULL, "a query on a matcher that is not one");
		f->match[0].kind = KOF_FORM_M_QUERY;
	}
	kof_form_free(f);
	/* THE CHECKS: each malformed query refused with a reason (kof_form_query_check: whole; kof_meta_query_why: what it names) */
	{
		static const char *const base[] = { "elf_section, name, is, \".a\"", "elf_section, size, >, 1", "elf_section, flags, has, SHF_ALLOC",
						     "elf_segment, type, is, PT_LOAD" };
		unsigned m;

		for (m = 0; m < 16u; m++) {
			struct kof_form_query *y = query_of(base[m % 4u], &why);

			if (!y) {
				OKF(0, "base query %u reads", m);
				continue;
			}
			switch (m) {
			case 0: y->val[0].tag = 9; break;                               /* a tag this build does not know */
			case 1: y->field_on = 0; y->arith = 1; break;                   /* an arithmetic with no field */
			case 2: y->val[0].num = 0; break;                               /* a flag of no bit */
			case 3: y->val[0].tag = KOF_MV_TEXT; break;                     /* a name for an enum */
			case 4: y->val[0].text[0] = 0; break;                           /* a NUL inside a name */
			case 5: y->op = KOF_MO_HAS; break;                              /* an operator of another type */
			case 6: y->attr = 0; break;                                     /* another group's attribute */
			case 7: y->group = KOF_MG_COUNT; break;                         /* no such group */
			case 8: y->n_val = 0; break;                                    /* a list with nothing in it */
			case 9: y->op = KOF_MO_IS; break;                               /* "is" on a number */
			case 10: y->val[0].tag = KOF_MV_ANY; break;                     /* any for flags */
			case 11: y->val[0].num = 3; y->val[0].tag = KOF_MV_ANY; break;  /* a word's number on a special value */
			case 12: y->field_on = 1; y->field = 0; break;                  /* a field of another group, on a name */
			case 13: y->field_on = 1; y->field = (uint16_t)((KOF_MG_ELF_SECTION << 8) | 0); break;   /* a name as the field */
			case 14: y->val[0].text_n = 1; y->val[0].num = 1; break;        /* a number in a name's place */
			default: y->op = KOF_MO_EQ; break;                              /* == on an enum */
			}
			OKF(kof_meta_query_why(y) != NULL, "malformed query %u is refused", m);
			kof_form_query_free(y);
		}
	}
}

/* ---- the source: the reader and the printer --------------------------------------------------------------------------------- */

static int reprint(const char *line, char *out, size_t cap, char *err, size_t ecap)
{
	static struct kof_dsrc d;
	char text[40000];
	struct kof_dsrc_report rep = { NULL, NULL, NULL };
	uint32_t i;

	(void)err;
	(void)ecap;
	snprintf(text, sizeof text, "KOF_DIAG_NAME(t);\n%s\n", line);
	memset(&d, 0, sizeof d);
	if (kof_dsrc_parse(text, strlen(text), &d, &rep))
		return 0;
	for (i = 0; i < d.n; i++)
		if (d.item[i].kind == KDS_META_LEAF)
			return kof_dsrc_print(&d.item[i], out, cap) > 0;
	return 0;
}

struct said_err {
	char first[300];
	int  n;
};

static void on_err(void *ud, int line, const char *m)
{
	struct said_err *s = ud;

	(void)line;
	if (!s->n++)
		snprintf(s->first, sizeof s->first, "%s", m);
}

/* The first error the reader says about `line`. */
static const char *first_error(const char *line)
{
	static struct kof_dsrc d;
	static struct said_err s;
	char text[4096];
	struct kof_dsrc_report rep = { on_err, NULL, &s };

	memset(&s, 0, sizeof s);
	snprintf(text, sizeof text, "KOF_DIAG_NAME(t);\n%s\n", line);
	memset(&d, 0, sizeof d);
	(void)kof_dsrc_parse(text, strlen(text), &d, &rep);
	return s.n ? s.first : "";
}

/* A real number round-trips: the text of what was read reads back to the same value, and a value written with at most two decimals is
 * printed with two (7.25, 7.00), more only when it has more. Exhaustive over k / 100000 for k in [0, 800000], and 13 decimals strided. */
static void real_round_trip(void)
{
	const struct kof_meta_attr *a = NULL;
	const struct kof_meta_attr *t;
	unsigned g, n, i;
	uint64_t v, w;
	char in[64], out[64];
	size_t len;
	unsigned long k, bad = 0, badfmt = 0;

	for (g = 0; g < KOF_MG_COUNT && !a; g++)
		for (t = kof_meta_attrs(g, &n), i = 0; t && i < n; i++)
			if (t[i].group == KOF_MG_ELF_SECTION && !strcmp(t[i].name, "entropy"))
				a = &t[i];
	OKF(a != NULL && a->real, "the section's entropy is a real attribute");
	if (!a)
		return;
	for (k = 0; k <= 800000ul; k++) {
		snprintf(in, sizeof in, "%lu.%05lu", k / 100000ul, k % 100000ul);
		if (!kof_meta_num_read(a->id, in, strlen(in), &v)) {
			bad++;
			continue;
		}
		len = kof_meta_num_text(a->id, v, out, sizeof out);
		if (!kof_meta_num_read(a->id, out, len, &w) || w != v)
			bad++;
		/* the printed text is the input less its trailing zeros past the second decimal */
		for (len = strlen(in); len > (size_t)(strchr(in, '.') - in) + 3u && in[len - 1u] == '0'; len--)
			in[len - 1u] = 0;
		if (strcmp(in, out))
			badfmt++;
	}
	OKF(bad == 0 && badfmt == 0, "k/100000 read, printed, read back: %lu values lost, %lu printed otherwise", bad, badfmt);
	for (bad = 0, k = 0; k < 200000ul; k++) {
		unsigned long long fr = (k * 2654435761ull) % 10000000000000ull;

		snprintf(in, sizeof in, "%lu.%013llu", k % 8ul, fr);
		if (!kof_meta_num_read(a->id, in, strlen(in), &v) ||
		    !kof_meta_num_read(a->id, out, kof_meta_num_text(a->id, v, out, sizeof out), &w) || w != v)
			bad++;
	}
	OKF(bad == 0, "13 decimals read, printed, read back: %lu lost", bad);
	/* a whole attribute keeps its own: no '.', 0x read */
	for (t = kof_meta_attrs(KOF_MG_FILE, &n), i = 0; t && i < n && strcmp(t[i].name, "filesize"); i++)
		;
	OKF(t && i < n && !t[i].real && !kof_meta_num_read(t[i].id, "1.5", 3, &v) && kof_meta_num_read(t[i].id, "0x10", 4, &v) && v == 16u,
	    "a whole number takes no '.'");
}

static void source(void)
{
	static const char *const canon[] = {
		"KOF_META(F1, elf_section, name, is, \".text\", \".data\");",
		"KOF_META(F2, elf_section, entropy, >, 7.25);",
		"KOF_META(F3, elf_section, flags, has, SHF_ALLOC, SHF_EXECINSTR);",
		"KOF_META(F4, file, type, is, ET_EXEC, ET_DYN);",
		"KOF_META(F5, elf_segment, type, is, PT_LOAD, any, none, invalid);",
		"KOF_META(F6, elf_section, size, >=, field(offset * 2));",
		"KOF_META(F7, elf_section, size, <, field(offset));",
		"KOF_META(F8, file, linking, is, static);",
		"KOF_META(F9, pe_imports, function, is, \"Get\\\"Proc\\\\\");",
		"KOF_META(F10, pe_header, characteristics, has, 3);",
		"KOF_META(F11, elf_segment, number_of_segments, <=, 18446744073709551615);",
		"KOF_META(F12, pe_section, entropy, ==, 0.05);",
		"KOF_META(F13, file, machine, is, 4660);",
		"KOF_META(F14, elf_section, entropy, >, 7.255);",
		"KOF_META(F15, elf_section, entropy, <, 0.000123);",
		"KOF_META(F16, elf_segment, virtual_address, ==, 4194304);",
		/* an object ID (metaid): "id N" after the group, written back as the number read */
		"KOF_META(F17, elf_segment, id 1, flags, has, PF_X);",
		"KOF_META(F18, elf_section, id 255, name, is, \".text\");",
		"KOF_META(F19, pe_imports, id 9, function, is, \"VirtualAlloc\");",
		"KOF_META(F20, pe_dir, id 2, size, >, 0);",
		"KOF_META(F21, elf_segment, flags, has_any, PF_W, PF_X);",
	};
	static const struct { const char *in, *out; } norm[] = {
		{ "KOF_META(F1, file, filesize, ==, 0x10);", "KOF_META(F1, file, filesize, ==, 16);" },
		{ "KOF_META(F1,  file ,  filesize ,  == ,  1 );", "KOF_META(F1, file, filesize, ==, 1);" },
		{ "KOF_META(F1, pe_header, machine, is, 34404);", "KOF_META(F1, pe_header, machine, is, MACHINE_AMD64);" },
		{ "KOF_META(F1, elf_section, entropy, >, 7);", "KOF_META(F1, elf_section, entropy, >, 7.00);" },
		{ "KOF_META(F1, elf_section, entropy, >, 7.250);", "KOF_META(F1, elf_section, entropy, >, 7.25);" },
		{ "KOF_META(F1, elf_section, entropy, >, 007.5);", "KOF_META(F1, elf_section, entropy, >, 7.50);" },
		{ "KOF_META(F1, elf_section, size, ==, field( offset  +  0x2 ));", "KOF_META(F1, elf_section, size, ==, field(offset + 2));" },
		{ "KOF_META(F1, elf_segment,  id   3 , type, is, PT_LOAD);", "KOF_META(F1, elf_segment, id 3, type, is, PT_LOAD);" },
	};
	static const struct { const char *line, *says; } refused[] = {
		{ "KOF_DIAG_META(F1, elf_section(\".text\"), c1, flags has EXECINSTR);", "replaced by KOF_META" },
		{ "KOF_META(F1, elf_segment, holds_entry, is, yes);", "holds_entry was removed" },
		{ "KOF_META(F1, elf_section, entropy_x100, >, 700);", "entropy_x100 is now entropy" },
		{ "KOF_META(F1, elf_section, name, contains, \"tex\");", "operator" },
		{ "KOF_META(F1, elf_section, flags, has not, SHF_ALLOC);", "operator" },
		{ "KOF_META(F1, elf_section, size, !=, 1);", "operator" },
		{ "KOF_META(F1, file, format, is not, ELF);", "operator" },
		{ "KOF_META(F1, elf_header, flags, ==, 0);", "group" },
		{ "KOF_META(F1, elf_header, type, is, ET_EXEC);", "group" },
		{ "KOF_META(F1, nofile, filesize, ==, 1);", "group" },
		{ "KOF_META(F1, file, flags, ==, 1);", "attribute" },
		{ "KOF_META(F1, file, filesize, ==, 1, 2);", "one value" },
		{ "KOF_META(F1, file, filesize, ==, 1x);", "number" },
		{ "KOF_META(F1, file, filesize, ==, 1.5);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, 7.);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, .5);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, 7.2.5);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, 1e3);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, 0x7);", "number" },
		{ "KOF_META(F1, elf_section, entropy, >, -1);", "number" },
		{ "KOF_META(F1, elf_section, virtual_address, ==, 1);", "virtual_address is now address" },
		{ "KOF_META(F1, elf_segment, address, ==, 1);", "address is now virtual_address" },
		{ "KOF_META(F1, file, filesize, ==, 18446744073709551616);", "number" },
		{ "KOF_META(F1, elf_section, name, is, .text);", "quotes" },
		{ "KOF_META(F1, elf_section, name, is, any);", "quotes" },
		{ "KOF_META(F1, elf_section, flags, has, any);", "word" },
		{ "KOF_META(F1, elf_section, flags, has, NOPE);", "word" },
		{ "KOF_META(F1, file, filesize, ==, field(name));", "number of the same group" },
		{ "KOF_META(F1, elf_section, size, ==, field(offset % 2));", "field()" },
		{ "KOF_META(F1, elf_section, name, is);", "one comparison" },
		/* an object ID: a number 1 to 255, only where the attribute takes one (metaid) */
		{ "KOF_META(F1, elf_segment, id 0, type, is, PT_LOAD);", "id N" },
		{ "KOF_META(F1, elf_segment, id 256, type, is, PT_LOAD);", "id N" },
		{ "KOF_META(F1, elf_segment, id x, type, is, PT_LOAD);", "id N" },
		{ "KOF_META(F1, elf_segment, id 01, type, is, PT_LOAD);", "id N" },
		{ "KOF_META(F1, elf_segment, id, type, is, PT_LOAD);", "id N" },
		{ "KOF_META(F1, elf_segment, id 1);", "one comparison" },
		{ "KOF_META(F1, elf_segment, id 1, number_of_segments, ==, 1);", "object ID" },
		{ "KOF_META(F1, file, id 1, filesize, ==, 1);", "object ID" },
		{ "KOF_META(F1, entry, id 1, permissions, has, X);", "object ID" },
		{ "KOF_META(F1, pe_header, id 1, timestamp, ==, 1);", "object ID" },
		{ "KOF_META(F1, pe_resources, id 1, length, ==, 1);", "object ID" },
		{ "KOF_META(F1, pe_imports, id 1, number_of_imports, ==, 1);", "object ID" },
		/* a word of before the YARA names, and an attribute word of before */
		{ "KOF_META(F1, elf_section, flags, has, WRITE);", "YARA constant" },
		{ "KOF_META(F1, elf_segment, type, is, LOAD);", "YARA constant" },
		{ "KOF_META(F1, pe_header, machine, is, I386);", "YARA constant" },
		{ "KOF_META(F1, pe_section, rva, ==, 1);", "rva is now virtual_address" },
		{ "KOF_META(F1, elf_segment, permissions, has, PF_R);", "now flags" },
		{ "KOF_META(F1, pe_resources, size, ==, 1);", "now length" },
	};
	char out[40000], line[600];
	size_t i;

	for (i = 0; i < sizeof canon / sizeof canon[0]; i++)
		OKF(reprint(canon[i], out, sizeof out, NULL, 0) && !strcmp(out, canon[i]), "round trip: %s -> %s", canon[i], out);
	for (i = 0; i < sizeof norm / sizeof norm[0]; i++)
		OKF(reprint(norm[i].in, out, sizeof out, NULL, 0) && !strcmp(out, norm[i].out), "canonical: %s -> %s", norm[i].in, out);
	for (i = 0; i < sizeof refused / sizeof refused[0]; i++) {
		const char *e = first_error(refused[i].line);

		OKF(!reprint(refused[i].line, out, sizeof out, NULL, 0) && strstr(e, refused[i].says), "refused: %s (%s)", refused[i].line, e);
	}
	/* 255 values read; 256 are refused (the count is one byte) */
	{
		static char big[40000];
		unsigned nn;

		for (nn = 255; nn <= 256u; nn++) {
			size_t o = (size_t)snprintf(big, sizeof big, "KOF_META(F1, elf_section, name, is");
			unsigned k;

			for (k = 0; k < nn; k++)
				o += (size_t)snprintf(big + o, sizeof big - o, ", \"n%u\"", k);
			snprintf(big + o, sizeof big - o, ");");
			OKF(reprint(big, out, sizeof out, NULL, 0) == (nn == 255u) && (nn != 255u || !strcmp(out, big)), "%u values", nn);
		}
	}
	/* every word of the engine's, both ways */
	{
		unsigned g, n, k;
		uint8_t back;
		char w[64];

		for (g = 0; g < KOF_MG_COUNT; g++) {
			const struct kof_meta_attr *a = kof_meta_attrs(g, &n);

			OKF(kof_meta_group_word(g) && kof_meta_group_of_word(kof_meta_group_word(g), strlen(kof_meta_group_word(g)), &back) &&
			    back == g, "group %u's word", g);
			for (k = 0; a && k < n; k++)
				OKF(kof_meta_attr_word(a[k].id, w, sizeof w) && kof_meta_attr_of_word(g, w, strlen(w)) == &a[k], "word %s", w);
		}
	}
	(void)line;
}

static int write_file(const char *path, const void *p, size_t n)
{
	FILE *f = fopen(path, "wb");
	int ok;

	if (!f)
		return 0;
	ok = fwrite(p, 1, n, f) == n;
	return fclose(f) == 0 && ok;
}

static int copy_pack(const char *from_dir, const char *leaf, const char *to_dir)
{
	char a[700], b[700];
	FILE *f;
	static uint8_t buf[1u << 22];
	size_t n;

	snprintf(a, sizeof a, "%s/%s", from_dir, leaf);
	snprintf(b, sizeof b, "%s/%s", to_dir, leaf);
	if (!(f = fopen(a, "rb")))
		return 0;
	n = fread(buf, 1, sizeof buf, f);
	fclose(f);
	return n && write_file(b, buf, n);
}

struct seen {
	char     matched[128][64];
	unsigned n;
	uint8_t  kind0, result0, n0, found0;
	const char *want;
	int      want_seen;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;
	uint32_t i;

	(void)name; (void)bytes; (void)len;
	for (i = 0; res && i < res->n_diag; i++) {
		if (res->diag[i].state == KOF_DIAG_ST_MATCH && s->n < 128u)
			snprintf(s->matched[s->n++], sizeof s->matched[0], "%s", res->diag[i].name);
		if (s->want && !strcmp(res->diag[i].name, s->want) && res->diag[i].form && !s->want_seen) {
			s->want_seen = 1;
			s->kind0 = res->diag[i].match[0].kind;
			s->result0 = res->diag[i].match[0].result;
			s->n0 = res->diag[i].match[0].n;
			s->found0 = res->diag[i].match[0].found;
		}
	}
	return 0;
}

static int has(const struct seen *s, const char *name)
{
	unsigned i;

	for (i = 0; i < s->n; i++)
		if (!strcmp(s->matched[i], name))
			return 1;
	return 0;
}

static void scan(kof_scanner *sc, const void *p, size_t n, struct seen *out, const char *want)
{
	struct kof_scan_option opt;

	memset(&opt, 0, sizeof opt);
	memset(out, 0, sizeof *out);
	out->want = want;
	(void)kof_scan_set_explain(sc, 1);
	kscan_bytes(sc, p, n, "sample", &opt, on_object, out);
}


/* ---- the engine: ksigbuilder, the loader, a scan; and a module's kof_meta() --------------------------------------------------- */

struct ecase {
	const char *name;
	const char *body;
	int on_elf, on_pe;
};

static uint64_t note_meta[8];
static int note_seen;

static void note_cb(uint32_t f, const char *what, uint64_t v, void *u)
{
	unsigned k;

	(void)f;
	(void)u;
	if (what && !strncmp(what, "meta_q", 6) && (k = (unsigned)(what[6] - '0')) < 8u) {
		note_meta[k] = v + 1u;
		note_seen = 1;
	}
}

static void engine(void)
{
	static const struct ecase c[] = {
		{ "m_text", "KOF_META(F1, elf_section, name, is, \".text\");\n", 1, 0 },           /* a PE has no ELF section */
		{ "m_flags", "KOF_META(F1, elf_section, flags, has, SHF_ALLOC, SHF_EXECINSTR);\n", 1, 0 },
		{ "m_flags_wx", "KOF_META(F1, elf_section, flags, has, SHF_WRITE, SHF_EXECINSTR);\n", 0, 0 },
		{ "m_entropy", "KOF_META(F1, elf_section, entropy, >=, 7.99);\n", 1, 0 },
		{ "m_static", "KOF_META(F1, file, linking, is, static);\n", 1, 0 },
		{ "m_sect_none", "KOF_META(F1, elf_section, type, is, none);\n", 0, 1 },          /* a PE has no ELF section: none */
		{ "m_invalid", "KOF_META(F1, elf_segment, type, is, invalid);\n", 1, 0 },
		{ "m_imp", "KOF_META(F1, pe_imports, function, is, \"GetProcAddress\");\n", 0, 1 },
		/* a count reads the scanner's symbol block (a fact's carrier): three imports */
		{ "m_imp_count", "KOF_META(F1, pe_imports, number_of_imports, ==, 3);\n", 0, 1 },
		/* two leaves joined by the condition, and negation by the condition's Not only */
		{ "m_two", "KOF_META(F1, file, machine, is, EM_X86_64);\nKOF_META(F2, elf_segment, memory_size, >, 4096);\nKOF_DIAG_EXPR(F1 && F2);\n",
		  1, 0 },
		{ "m_not", "KOF_META(F1, elf_section, name, is, \".rdata\");\nKOF_DIAG_EXPR(!F1);\n", 1, 1 },
		{ "m_mixed", "KOF_TARGET_RANGE(whole, KOF_SCAN_ALL);\nKOF_DEFINE_STR(s1, \"VirtualAlloc\", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);\n"
			     "KOF_DIAG_FIND(M1, KOF_FIND_ANY, whole, s1);\nKOF_DIAG_FACT(F1, KOF_FACT_FORMAT, KOF_FMT_PE);\n"
			     "KOF_META(F2, pe_exports, name, is, \"beta\");\nKOF_DIAG_EXPR(M1 && F1 && F2);\n", 0, 1 },
	};
	char base[400], art[400], db[400], err[400], d[500], p[700], cmd[3000], cwd[200];
	kof_engine *eng;
	kof_scanner *sc;
	struct seen s;
	size_t i;
	int rc;

	snprintf(base, sizeof base, "%s/eng_base", root);
	snprintf(art, sizeof art, "%s/eng_art", root);
	snprintf(db, sizeof db, "%s/eng_db", root);
	snprintf(err, sizeof err, "%s/eng_err.txt", root);
	kof_mkdir(base, 0700);
	kof_mkdir(art, 0700);
	kof_mkdir(db, 0700);
	snprintf(d, sizeof d, "%s/diagnoses", base);
	kof_mkdir(d, 0700);
	(void)copy_pack(dbdir, "sigs-any.ksig", db);
	for (i = 0; i < sizeof c / sizeof c[0]; i++) {
		char text[2048];

		snprintf(text, sizeof text, "KOF_DIAG_NAME(%s);\n%s", c[i].name, c[i].body);
		snprintf(p, sizeof p, "%s/%s.c", d, c[i].name);
		(void)write_file(p, text, strlen(text));
	}
	snprintf(cmd, sizeof cmd, "%s --tree '%s' '%s' '%s' --basedir '%s' >/dev/null 2>'%s'", builder, base, art, db, base, err);
	rc = system(cmd);
	OKF(rc == 0, "the metadata sources build (see %s)", err);
	eng = keng_open(db);
	sc = eng ? kscan_new(eng) : NULL;
	OKF(sc != NULL, "the database opens");
	if (!sc) {
		keng_close(eng);
		return;
	}
	OKF(kdb_diag_refused(eng) == 0 && kdb_diagnoses(eng) >= sizeof c / sizeof c[0], "every record loads (%u refused, %u loaded)",
	    kdb_diag_refused(eng), kdb_diagnoses(eng));
	scan(sc, elf, sizeof elf, &s, "m_text");
	for (i = 0; i < sizeof c / sizeof c[0]; i++)
		OKF(has(&s, c[i].name) == c[i].on_elf, "on the ELF, %s answered %d", c[i].name, has(&s, c[i].name));
	OKF(s.want_seen && s.kind0 == KDET_M_FACT && s.result0 == KDET_M_YES && s.found0 == 1u, "the report row of a query (%d %u %u %u)",
	    s.want_seen, s.kind0, s.result0, s.found0);
	scan(sc, pe, sizeof pe, &s, "m_flags");
	for (i = 0; i < sizeof c / sizeof c[0]; i++)
		OKF(has(&s, c[i].name) == c[i].on_pe, "on the PE, %s answered %d", c[i].name, has(&s, c[i].name));
	kscan_free(sc);
	keng_close(eng);

	/* A MODULE'S kof_meta(): the same words, the same query (the meta_query slot) */
	{
		static const char mod[] =
			"#include <kofmod/kofsig.h>\n"
			"KOF_TARGET_FORMAT(KOF_FMT_ELF);\nKOF_TARGET_NAME(KOF_MALTYPE_TROJAN, \"MetaProbe\");\n"
			"void kof_scan(const struct kof_obj_ctx *ctx)\n{\n"
			"\tkof_debug(\"meta_q0\", (uint64_t)kof_meta(\"elf_section\", \"name\", \"is\", \".text\"));\n"
			"\tkof_debug(\"meta_q1\", (uint64_t)kof_meta(\"elf_section\", \"name\", \"is\", \".rdata\"));\n"
			"\tkof_debug(\"meta_q2\", (uint64_t)kof_meta(\"file\", \"linking\", \"is\", \"static\"));\n"
			"\tkof_debug(\"meta_q3\", (uint64_t)kof_meta(\"elf_section\", \"entropy\", \">\", \"7.5\"));\n"
			"\tkof_debug(\"meta_q4\", (uint64_t)kof_meta(\"elf_section\", \"name\", \"contains\", \"tex\"));\n"
			"}\n";
		char mbase[400], mart[400], mdb[400], merr[400];

		if (!getcwd(cwd, sizeof cwd))
			return;
		snprintf(mbase, sizeof mbase, "%s/mod_base", root);
		snprintf(mart, sizeof mart, "%s/mod_art", root);
		snprintf(mdb, sizeof mdb, "%s/mod_db", root);
		snprintf(merr, sizeof merr, "%s/mod_err.txt", root);
		kof_mkdir(mbase, 0700);
		kof_mkdir(mart, 0700);
		kof_mkdir(mdb, 0700);
		(void)copy_pack("build/release/databases", "unpack-raw.ksig", mdb);
		snprintf(p, sizeof p, "%s/meta_probe.c", mbase);
		(void)write_file(p, mod, sizeof mod - 1u);
		snprintf(cmd, sizeof cmd, "%s --tree '%s' '%s' '%s' --basedir '%s' --include '%s/build/release/include' "
			 "--ldscript '%s/ksigbuilder/module.ld' --cc cc --ld ld >/dev/null 2>'%s'", builder, mbase, mart, mdb, mbase, cwd, cwd, merr);
		OKF(system(cmd) == 0, "the module using kof_meta() builds (see %s)", merr);
		eng = keng_open(mdb);
		sc = eng ? kscan_new(eng) : NULL;
		OKF(sc != NULL, "the module database opens");
		if (!sc) {
			keng_close(eng);
			return;
		}
		kscan_on_debug(sc, note_cb, NULL);
		memset(note_meta, 0, sizeof note_meta);
		scan(sc, elf, sizeof elf, &s, NULL);
		OKF(note_seen && note_meta[0] == 2u && note_meta[1] == 1u && note_meta[2] == 2u && note_meta[3] == 2u && note_meta[4] == 1u,
		    "a module's kof_meta(): .text yes, .rdata no, static yes, entropy > 7.5 yes, a removed operator no (%llu %llu %llu %llu %llu)",
		    (unsigned long long)note_meta[0], (unsigned long long)note_meta[1], (unsigned long long)note_meta[2],
		    (unsigned long long)note_meta[3], (unsigned long long)note_meta[4]);
		kscan_free(sc);
		keng_close(eng);
	}
}

int main(void)
{
	char cwd[200];

	if (!getcwd(cwd, sizeof cwd))
		return 1;
	snprintf(root, sizeof root, "%s/build/kof_metablock_XXXXXX", cwd);
	if (!mkdtemp(root)) {
		printf("diag_metablock: no scratch directory\n");
		return 1;
	}
	make_elf();
	make_pe();
	OKF(parse(&E, KOF_FMT_ELF, elf, sizeof elf) && parse(&P, KOF_FMT_PE, pe, sizeof pe), "the constructed files parse");
	vtags();
	every_operator();
	groups();
	tables();
	wire();
	real_round_trip();
	source();
	engine();
	if (!failures) {
		char cmd[400];

		snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
		(void)system(cmd);
	}
	view_drop(&E.ctx, E.view);
	view_drop(&P.ctx, P.view);
	printf("diag_metablock: %d failure(s)\n", failures);
	return failures != 0;
}
