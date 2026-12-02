/*
 * diag_metaid - OBJECT IDS ON METADATA LEAVES (metaid, owner 2026-11-29: "id là được xử lý trong metadata. Cái condition không liên quan";
 * "ở backend ... cần có cơ chế phân biệt ở backend khi cmp ... so sánh optimize nhanh nhất có thể"), the YARA names, flags' has_any, and
 * the entropy computed once per scanned object.
 *
 *   the vocabulary  every attribute's name is YARA's (an oracle written from the elf / pe module pages, not read from the engine); which
 *                   attributes take an ID (an oracle by name); the query refuses an ID elsewhere
 *   the query       kof_meta_query object by object (bits) on constructed ELF bytes; kof_meta_count; the entropy cache counts one histogram
 *                   per object however many queries ask
 *   the wire        the ID byte round-trips for every value 0..255; a record of rule 10 (the query before the ID byte) is refused, never read
 *   the engine      ksigbuilder builds the leaves, the loader takes them, a scan answers them: one object per (group, ID) in a form,
 *                   different objects for different IDs, Not and Or under the assignment, groups independent, a group with no object,
 *                   more than 64 objects (the bound object in the report), and the tree's work allowance spent and SAID (limit_hits)
 *
 * RED on the tree before metaid: none of it existed (no ID, no has_any, no YARA words, no cache: this file does not compile there).
 * Why the old tests could not catch the entropy recomputation: (c) they checked the value, never how often it was made.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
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
#include "meta_files.h"

static int failures;
static char root[300];
static const char *dbdir = "build/test/databases-sigs";
static const char *builder = "build/release/bin/ksigbuilder";

#define OKF(cond, ...) do { if (!(cond)) { printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)


/* ---- the constructed files ------------------------------------------------------------------------------------------------ */

/* ---- the object the query is asked about: the engine's own parse ------------------------------------------------------------ */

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

static int parse(struct obj *o, const uint8_t *b, size_t n)
{
	const struct kof_parser *p = kof_parser_of(KOF_FMT_ELF);

	memset(o, 0, sizeof *o);
	if (!p || !(o->view = calloc(1, p->view_size)))
		return 0;
	if (!p->parse(kof_buf_make(b, n), o->view, &o->ctx))
		return 0;
	o->ctx.format = KOF_FMT_ELF;
	o->ctx.file_header = o->view;
	o->ctx.obj_size = n;
	return 1;
}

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

static uint16_t attr_of(unsigned group, const char *name)
{
	unsigned n = 0, i;
	const struct kof_meta_attr *a = kof_meta_attrs(group, &n);

	for (i = 0; a && i < n; i++)
		if (!strcmp(a[i].name, name))
			return a[i].id;
	return 0;
}

/* ---- the vocabulary --------------------------------------------------------------------------------------------------------- */

/* Every group's attributes, in the engine's order, as YARA spells them (elf.html, pe.html, 2026-11-29) or, where YARA has no field, the
 * engine's own word (entropy, class, linking, the entry's offset and permissions, a directory's name, the signature). */
static void vocabulary(void)
{
	static const struct { unsigned g; const char *names; } want[] = {
		{ KOF_MG_FILE, "filesize|format|type|machine|class|linking" },
		{ KOF_MG_ENTRY, "offset|permissions" },
		{ KOF_MG_ELF_SECTION, "number_of_sections|name|type|flags|size|offset|address|entropy" },
		{ KOF_MG_ELF_SEGMENT, "number_of_segments|type|flags|file_size|memory_size|offset|virtual_address|entropy" },
		{ KOF_MG_PE_HEADER, "machine|characteristics|subsystem|dll_characteristics|timestamp|number_of_sections|size_of_image|"
				    "linker_version.major" },
		{ KOF_MG_PE_SECTION, "name|characteristics|raw_data_size|virtual_size|raw_data_offset|virtual_address|entropy" },
		{ KOF_MG_PE_DIR, "name|virtual_address|size" },
		{ KOF_MG_PE_IMPORT, "number_of_imports|library|function" },
		{ KOF_MG_PE_EXPORT, "number_of_exports|name" },
		{ KOF_MG_PE_RESOURCE, "length|offset" },
		{ KOF_MG_PE_SIGNATURE, "size|offset" },
	};
	/* the attributes that take an ID: one object of a group of several (oracle by name) */
	static const char *const ided[] = {
		"elf_section.name", "elf_section.type", "elf_section.flags", "elf_section.size", "elf_section.offset", "elf_section.address",
		"elf_section.entropy", "elf_segment.type", "elf_segment.flags", "elf_segment.file_size", "elf_segment.memory_size",
		"elf_segment.offset", "elf_segment.virtual_address", "elf_segment.entropy", "pe_section.name", "pe_section.characteristics",
		"pe_section.raw_data_size", "pe_section.virtual_size", "pe_section.raw_data_offset", "pe_section.virtual_address",
		"pe_section.entropy", "pe_dir.name", "pe_dir.virtual_address", "pe_dir.size", "pe_imports.library", "pe_imports.function",
		"pe_exports.name",
	};
	/* YARA's constants for the words a test is likely to meet */
	static const struct { unsigned g; const char *attr, *word; uint64_t val; } words[] = {
		{ KOF_MG_ELF_SECTION, "type", "SHT_PROGBITS", 1 }, { KOF_MG_ELF_SECTION, "type", "SHT_NOBITS", 8 },
		{ KOF_MG_ELF_SECTION, "flags", "SHF_WRITE", 1 }, { KOF_MG_ELF_SECTION, "flags", "SHF_ALLOC", 2 },
		{ KOF_MG_ELF_SECTION, "flags", "SHF_EXECINSTR", 4 }, { KOF_MG_ELF_SEGMENT, "flags", "PF_R", 4 },
		{ KOF_MG_ELF_SEGMENT, "flags", "PF_W", 2 }, { KOF_MG_ELF_SEGMENT, "flags", "PF_X", 1 },
		{ KOF_MG_ELF_SEGMENT, "type", "PT_GNU_STACK", 0x6474e551u }, { KOF_MG_FILE, "type", "ET_DYN", 3 },
		{ KOF_MG_FILE, "machine", "EM_X86_64", 62 }, { KOF_MG_FILE, "machine", "EM_AARCH64", 183 },
		{ KOF_MG_PE_HEADER, "machine", "MACHINE_AMD64", 0x8664 }, { KOF_MG_PE_HEADER, "characteristics", "MACHINE_32BIT", 0x100 },
		{ KOF_MG_PE_HEADER, "subsystem", "SUBSYSTEM_WINDOWS_GUI", 2 }, { KOF_MG_PE_HEADER, "dll_characteristics", "NX_COMPAT", 0x100 },
		{ KOF_MG_PE_SECTION, "characteristics", "SECTION_MEM_WRITE", 0x80000000u },
		{ KOF_MG_PE_DIR, "name", "IMAGE_DIRECTORY_ENTRY_SECURITY", 4 },
	};
	unsigned i, k, n, nid = 0;
	char got[400], w[64];

	for (i = 0; i < sizeof want / sizeof want[0]; i++) {
		const struct kof_meta_attr *a = kof_meta_attrs(want[i].g, &n);
		size_t at = 0;

		got[0] = 0;
		for (k = 0; a && k < n; k++)
			at += (size_t)snprintf(got + at, sizeof got - at, "%s%s", k ? "|" : "", a[k].name);
		OKF(!strcmp(got, want[i].names), "group %u: %s", want[i].g, got);
		for (k = 0; a && k < n; k++) {
			char full[96];
			unsigned j;
			int is = 0;

			(void)kof_meta_attr_word(a[k].id, w, sizeof w);
			snprintf(full, sizeof full, "%s.%s", kof_meta_group_word(want[i].g), w);
			for (j = 0; j < sizeof ided / sizeof ided[0]; j++)
				is |= !strcmp(ided[j], full);
			OKF(kof_meta_attr_takes_id(a[k].id) == is, "%s takes an ID: %d", full, kof_meta_attr_takes_id(a[k].id));
			nid += (unsigned)is;
		}
	}
	OKF(nid == sizeof ided / sizeof ided[0], "every attribute of the ID oracle exists (%u)", nid);
	OKF(!kof_meta_attr_takes_id(0xffffu), "no such attribute");
	for (i = 0; i < sizeof words / sizeof words[0]; i++) {
		uint16_t id = attr_of(words[i].g, words[i].attr);
		const char *wo = kof_meta_word_of(id, words[i].val);

		OKF(wo && !strcmp(wo, words[i].word), "%s is %s", words[i].word, wo ? wo : "-");
	}
	/* linker_version.major is spelled linker_version_major in a source */
	OKF(kof_meta_attr_word(attr_of(KOF_MG_PE_HEADER, "linker_version.major"), w, sizeof w) && !strcmp(w, "linker_version_major"), "%s", w);
}

/* ---- the query object by object, the count, the entropy cache --------------------------------------------------------------- */

static uint8_t A[0x2000], B[0x4000];
static const struct mf_seg a_segs[] = { { 1, 6 }, { 0x6474e551u, 7 } };    /* PT_LOAD R+W, PT_GNU_STACK R+W+X */

static void query(void)
{
	struct obj o;
	struct kof_meta_desc d;
	struct kof_meta_query_req rq;
	struct kof_meta_query_res res;
	struct kof_meta_cache cache;
	struct kof_form_query *q;
	uint64_t bits[4];
	const char *why;
	size_t n = mf_make_elf(A, sizeof A, 5, NULL, NULL, a_segs, 2);
	unsigned id;

	OKF(n && parse(&o, A, n), "the ELF of two segments parses");
	memset(&d, 0, sizeof d);
	d.ctx = &o.ctx;
	d.bytes = kof_buf_make(A, n);
	OKF(kof_meta_count(&d, attr_of(KOF_MG_ELF_SEGMENT, "type"), NULL, NULL) == 2u, "two segments");
	OKF(kof_meta_count(&d, attr_of(KOF_MG_ELF_SECTION, "name"), NULL, NULL) == 5u, "five sections");
	OKF(kof_meta_count(&d, attr_of(KOF_MG_ELF_SEGMENT, "number_of_segments"), NULL, NULL) == 0u, "a count is no object's");
	OKF(kof_meta_count(&d, attr_of(KOF_MG_PE_SECTION, "name"), NULL, NULL) == 0u, "an ELF has no PE section");
	/* a group's count is the OBJECT'S, made once (META-RECOUNT, 2026-12-02): with a cache the second ask is read, not walked. Proved by asking the same
	 * cache about ANOTHER object: it answers the first one's count, which a walk could not (RED: with no cache in the call it answers 1). */
	{
		struct obj o2;
		struct kof_meta_desc d2;
		struct kof_meta_cache cc;
		const size_t n2 = mf_make_elf(B, sizeof B, 3, NULL, NULL, a_segs, 1);

		memset(&cc, 0, sizeof cc);
		OKF(n2 && parse(&o2, B, n2), "a second ELF of one segment parses");
		memset(&d2, 0, sizeof d2);
		d2.ctx = &o2.ctx;
		d2.bytes = kof_buf_make(B, n2);
		OKF(kof_meta_count(&d, attr_of(KOF_MG_ELF_SEGMENT, "type"), NULL, &cc) == 2u, "first ask walks: two");
		OKF(kof_meta_count(&d2, attr_of(KOF_MG_ELF_SEGMENT, "type"), NULL, &cc) == 2u, "second ask reads the cache: two, not one");
		OKF(kof_meta_count(&d2, attr_of(KOF_MG_ELF_SEGMENT, "type"), NULL, NULL) == 1u, "with no cache it walks: one");
		OKF(kof_meta_count(&d2, attr_of(KOF_MG_ELF_SECTION, "name"), NULL, &cc) == 3u, "another group is its own entry: three sections");
		view_drop(&o2.ctx, o2.view);
	}
	/* bits: the answer of each object, every object asked */
	q = query_of("elf_segment, id 1, flags, has, PF_X", &why);
	OKF(q && q->id == 1u, "an ID leaf reads (%s)", q ? "" : why);
	memset(&rq, 0, sizeof rq);
	rq.desc = d;
	rq.q = q;
	bits[0] = ~0ull;
	rq.bits = bits;
	rq.bits_n = 2;
	OKF(q && kof_meta_query(&rq, &res) && bits[0] == 2u && res.objects == 2u, "only the stack is X (%llx, %u)", (unsigned long long)bits[0],
	    res.objects);
	rq.bits = NULL;
	OKF(q && kof_meta_query(&rq, &res) && res.objects == 2u, "any: the walk stops at the first yes (%u)", res.objects);
	kof_form_query_free(q);
	q = query_of("elf_segment, flags, has_any, PF_X, PF_W", &why);
	rq.q = q;
	rq.bits = bits;
	OKF(q && kof_meta_query(&rq, &res) && bits[0] == 3u, "has_any: both (%llx)", (unsigned long long)bits[0]);
	kof_form_query_free(q);
	q = query_of("elf_segment, type, is, none", &why);
	rq.q = q;
	OKF(q && !kof_meta_query(&rq, &res) && bits[0] == 0u, "none of an object that has a type: no");
	kof_form_query_free(q);
	/* the entropy, once per object: two queries, one cache, a histogram per section that has bytes. RED: no cache, every query made them */
	memset(&cache, 0, sizeof cache);
	/* the cache is as big as the object's tables (2026-12-02: it was 192 slots whatever the file): five sections and two segments */
	OKF(kof_meta_slots(&d) == 7u, "seven slots: five sections, two segments (%u)", kof_meta_slots(&d));
	OKF(kof_meta_cache_make(&cache, kof_meta_slots(&d)) && cache.n == 7u, "the cache is made to that size");
	OKF(kof_meta_cache_bytes(7u) == (1u + 7u) * 8u, "one word of bits and seven entropies (%llu)", (unsigned long long)kof_meta_cache_bytes(7u));
	q = query_of("elf_section, entropy, >, 3.5", &why);
	rq.q = q;
	rq.bits = bits;
	rq.bits_n = 5;
	rq.cache = &cache;
	OKF(q && kof_meta_query(&rq, &res) && bits[0] == 2u, "section 1 holds 0..15: 4.00 (%llx)", (unsigned long long)bits[0]);
	{
		uint32_t first = cache.passes;

		OKF(first == 4u, "four sections with bytes, four histograms (%u)", first);
		OKF(q && kof_meta_query(&rq, &res) && cache.passes == first, "asked again: none (%u)", cache.passes);
		kof_form_query_free(q);
		q = query_of("elf_section, entropy, <, 1", &why);
		rq.q = q;
		rq.bits = NULL;
		OKF(q && kof_meta_query(&rq, &res) && cache.passes == first, "another leaf, any: none (%u)", cache.passes);
		kof_form_query_free(q);
	}
	kof_meta_cache_free(&cache);
	OKF(cache.n == 0u && cache.have == NULL, "freed");
	/* THE TREE'S ALLOWANCE: a range it does not hold is not counted, the value is absent and the miss says cut (RED before: no allowance, every
	 * range counted whatever the sum) */
	{
		uint64_t work = 8u;                      /* section 1 holds 16 bytes (0..15) */

		memset(&cache, 0, sizeof cache);
		cache.work = &work;
		q = query_of("elf_section, entropy, >, 0.5", &why);
		rq.q = q;
		rq.bits = NULL;
		rq.cache = &cache;
		OKF(q && !kof_meta_query(&rq, &res), "no answer under a spent allowance");
		OKF(cache.cut == 1u && res.miss == KOF_MM_CUT && work == 0u, "said cut, not a missing field (cut %u, miss %u, left %llu)", cache.cut,
		    res.miss, (unsigned long long)work);
		kof_form_query_free(q);
		/* a tool's call has none: computed for the call, no cache */
		memset(&cache, 0, sizeof cache);
		q = query_of("elf_section, entropy, >, 3.5", &why);
		rq.q = q;
		OKF(q && kof_meta_query(&rq, &res) && cache.passes > 0u && cache.cut == 0u, "with no allowance and no slots: counted for the call");
		kof_form_query_free(q);
	}
	/* an ID where none is taken: refused by the query's check */
	q = query_of("elf_segment, flags, has, PF_X", &why);
	OKF(q != NULL, "a leaf");
	if (q) {
		q->attr = attr_of(KOF_MG_ELF_SEGMENT, "number_of_segments");
		q->op = KOF_MO_EQ;
		q->n_val = 0;
		q->id = 1;
		OKF(kof_meta_query_why(q) != NULL, "an ID on a count is refused");
		q->id = 0;
		OKF(kof_meta_query_why(q) == NULL, "and the same count without one is not");
		kof_form_query_free(q);
	}
	/* THE WIRE: the ID byte for every value; rule 10 refused */
	q = query_of("elf_section, name, is, \".s1\"", &why);
	if (q) {
		struct kof_form *f = kof_form_new();
		uint8_t b[512], w[512];
		size_t bn, wn;
		unsigned bad = 0;
		struct kof_form *g;

		for (id = 0; id < 256u; id++) {
			struct kof_form_query *x;

			q->id = (uint8_t)id;
			bn = kof_form_query_size(q);
			if (!bn || kof_form_query_write(q, b) != bn || !(x = kof_form_query_read(b, bn, &why))) {
				bad++;
				continue;
			}
			bad += x->id != id;
			kof_form_query_free(x);
		}
		OKF(!bad, "the ID byte round-trips for 0..255 (%u bad)", bad);
		q->id = 3;
		OKF(f && kof_form_add_query(f, q) && kof_form_add_node(f, KOF_FORM_OP_LEAF, 0, 0) == 0, "a form of one ID leaf");
		wn = f ? kof_form_wire_size(f) : 0;
		OKF(wn && wn <= sizeof w && kof_form_wire_write(f, w) == wn && w[3] == KOF_FORM_R_QUERY, "its wire");
		w[3] = KOF_FORM_R_QUERY_RETIRED;
		g = kof_form_decode(w, wn, &why);
		OKF(!g && why && strstr(why, "rule 10"), "a query of rule 10 refused: %s", why ? why : "-");
		kof_form_free(g);
		kof_form_free(f);
	}
	view_drop(&o.ctx, o.view);
}

/* ---- the engine ------------------------------------------------------------------------------------------------------------- */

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
	char     matched[64][64];
	unsigned n;
	const char *want;
	uint32_t obj[4];
	uint32_t broken;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;
	uint32_t i, k;

	(void)name; (void)bytes; (void)len;
	if (res && res->broken)
		s->broken = res->broken;        /* the object that says it (a view of it may follow, unbroken) */
	for (i = 0; res && i < res->n_diag; i++) {
		if (res->diag[i].state == KOF_DIAG_ST_MATCH && s->n < 64u)
			snprintf(s->matched[s->n++], sizeof s->matched[0], "%s", res->diag[i].name);
		if (s->want && !strcmp(res->diag[i].name, s->want) && res->diag[i].form)
			for (k = 0; k < 4u; k++)
				s->obj[k] = res->diag[i].match[k].obj;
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

struct ecase {
	const char *name;
	const char *body;
	int on_a, on_b;
};

static const struct ecase cases[] = {
	/* ONE segment of type PT_LOAD with R, W and X: none (the stack is RWX, the PT_LOAD RW); with no ID, any segment each: yes */
	{ "id_same", "KOF_META(F1, elf_segment, id 1, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 1, flags, has, PF_R, PF_W, PF_X);\n"
		     "KOF_DIAG_EXPR(F1 && F2);\n", 0, 0 },
	{ "id_none", "KOF_META(F1, elf_segment, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, flags, has, PF_R, PF_W, PF_X);\n"
		     "KOF_DIAG_EXPR(F1 && F2);\n", 1, 0 },
	/* different IDs are different segments: two PT_LOADs there are not; a PT_LOAD and a stack there are */
	{ "id_distinct", "KOF_META(F1, elf_segment, id 1, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 2, type, is, PT_LOAD);\n"
			 "KOF_DIAG_EXPR(F1 && F2);\n", 0, 0 },
	{ "id_two", "KOF_META(F1, elf_segment, id 1, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 2, type, is, PT_GNU_STACK);\n"
		    "KOF_DIAG_EXPR(F1 && F2);\n", 1, 0 },
	/* Not under the assignment: the PT_LOAD is not X (yes); without an ID, "some segment is X" holds, so its Not is no */
	{ "id_not", "KOF_META(F1, elf_segment, id 1, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 1, flags, has, PF_X);\n"
		    "KOF_DIAG_EXPR(F1 && !F2);\n", 1, 1 },
	{ "id_not_any", "KOF_META(F1, elf_segment, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, flags, has, PF_X);\n"
			"KOF_DIAG_EXPR(F1 && !F2);\n", 0, 1 },     /* B's one segment is the R+W PT_LOAD */
	/* Or under the assignment: (PT_NOTE or PT_GNU_STACK) and X, one segment: the stack; (PT_NOTE or PT_LOAD) and X: none */
	{ "id_or", "KOF_META(F1, elf_segment, id 1, type, is, PT_NOTE);\nKOF_META(F2, elf_segment, id 1, type, is, PT_GNU_STACK);\n"
		   "KOF_META(F3, elf_segment, id 1, flags, has, PF_X);\nKOF_DIAG_EXPR((F1 || F2) && F3);\n", 1, 0 },
	{ "id_or_no", "KOF_META(F1, elf_segment, id 1, type, is, PT_NOTE);\nKOF_META(F2, elf_segment, id 1, type, is, PT_LOAD);\n"
		      "KOF_META(F3, elf_segment, id 1, flags, has, PF_X);\nKOF_DIAG_EXPR((F1 || F2) && F3);\n", 0, 0 },
	/* the numbers are the author's: ids with gaps (5, 9) are two objects as 1 and 2 are */
	{ "id_gaps", "KOF_META(F1, elf_segment, id 5, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 9, type, is, PT_GNU_STACK);\n"
		     "KOF_DIAG_EXPR(F1 && F2);\n", 1, 0 },
	{ "id_gaps_no", "KOF_META(F1, elf_segment, id 2, type, is, PT_LOAD);\nKOF_META(F2, elf_segment, id 9, type, is, PT_LOAD);\n"
			"KOF_DIAG_EXPR(F1 && F2);\n", 0, 0 },
	/* groups are independent: section ID 1 and segment ID 1 are two objects of two groups */
	{ "id_groups", "KOF_META(F1, elf_section, id 1, name, is, \".s1\");\nKOF_META(F2, elf_segment, id 1, type, is, PT_LOAD);\n"
		       "KOF_DIAG_EXPR(F1 && F2);\n", 1, 1 },
	/* a group with no object in the file: no assignment, no (Not included: there is no object to say it of) */
	{ "id_empty", "KOF_META(F1, pe_section, id 1, name, is, \".text\");\nKOF_DIAG_EXPR(!F1);\n", 0, 0 },
	/* MORE THAN 64 OBJECTS (file B): the name and the flag of one far section */
	{ "id_far", "KOF_META(F1, elf_section, id 1, name, is, \".x\");\nKOF_META(F2, elf_section, id 1, flags, has, SHF_WRITE);\n"
		    "KOF_DIAG_EXPR(F1 && F2);\n", 0, 1 },
	{ "id_far_no", "KOF_META(F1, elf_section, id 1, name, is, \".x\");\nKOF_META(F2, elf_section, id 1, flags, has, SHF_EXECINSTR);\n"
		       "KOF_DIAG_EXPR(F1 && F2);\n", 0, 0 },
	{ "id_far_two", "KOF_META(F1, elf_section, id 1, name, is, \".x\");\nKOF_META(F2, elf_section, id 2, name, is, \".y\");\n"
			"KOF_META(F3, elf_section, id 2, flags, has, SHF_EXECINSTR);\nKOF_DIAG_EXPR(F1 && F2 && F3);\n", 0, 1 },
	/* three IDs, two of them ".x": no - the two IDs walked over the objects are different objects too (the vector's ID is ".y") */
	{ "id_far_three", "KOF_META(F1, elf_section, id 1, name, is, \".y\");\nKOF_META(F2, elf_section, id 2, name, is, \".x\");\n"
			  "KOF_META(F3, elf_section, id 3, name, is, \".x\");\nKOF_DIAG_EXPR(F1 && F2 && F3);\n", 0, 0 },
	/* the same section twice under two IDs: no (".x" is one section) */
	{ "id_far_same", "KOF_META(F1, elf_section, id 1, name, is, \".x\");\nKOF_META(F2, elf_section, id 2, name, is, \".x\");\n"
			 "KOF_DIAG_EXPR(F1 && F2);\n", 0, 0 },
};

/* THE WORK ALLOWANCE (file B, 100 sections), each in a database of its own (a tree's allowance spent by one form is spent for every form
 * after it in the object, which is the bound): four IDs over sections and an expression no assignment makes true - 100^3 assignments of
 * 10 nodes x 2 words, past KOF_SCAN_META_WORK - answer no and say so; three IDs (10^4 assignments) answer no and say nothing. */
static const struct ecase work4[] = {
	{ "id_work", "KOF_META(F1, elf_section, id 1, flags, has, SHF_TLS);\nKOF_META(F2, elf_section, id 2, flags, has, SHF_TLS);\n"
		     "KOF_META(F3, elf_section, id 3, flags, has, SHF_TLS);\nKOF_META(F4, elf_section, id 4, flags, has, SHF_TLS);\n"
		     "KOF_DIAG_EXPR(!(F1 || F2 || F3 || F4) && F1);\n", 0, 0 },
};
static const struct ecase work3[] = {
	{ "id_work3", "KOF_META(F1, elf_section, id 1, flags, has, SHF_TLS);\nKOF_META(F2, elf_section, id 2, flags, has, SHF_TLS);\n"
		      "KOF_META(F3, elf_section, id 3, flags, has, SHF_TLS);\nKOF_DIAG_EXPR(!(F1 || F2 || F3) && F1);\n", 0, 0 },
};

static void engine(void)
{
	char base[400], art[400], db[400], err[400], d[500], p[700], cmd[3000];
	uint64_t fl[100];
	const char *names[100];
	kof_engine *eng;
	kof_scanner *sc;
	struct seen s;
	size_t i, an, bn;
	int rc, pass;
	uint64_t hits;

	an = mf_make_elf(A, sizeof A, 5, NULL, NULL, a_segs, 2);
	for (i = 0; i < 100u; i++) {
		fl[i] = 2u;
		names[i] = NULL;
	}
	fl[90] = 3u;                 /* .x: W+A */
	names[90] = ".x";
	fl[70] = 6u;                 /* .y: A+X */
	names[70] = ".y";
	bn = mf_make_elf(B, sizeof B, 100, fl, names, a_segs, 1);
	OKF(an && bn, "the files are made (%zu, %zu)", an, bn);
	for (pass = 0; pass < 3; pass++) {
		const struct ecase *c = pass == 0 ? cases : pass == 1 ? work4 : work3;
		size_t nc = pass == 0 ? sizeof cases / sizeof cases[0] : 1u;

		snprintf(base, sizeof base, "%s/eng_base%d", root, pass);
		snprintf(art, sizeof art, "%s/eng_art%d", root, pass);
		snprintf(db, sizeof db, "%s/eng_db%d", root, pass);
		snprintf(err, sizeof err, "%s/eng_err%d.txt", root, pass);
		kof_mkdir(base, 0700);
		kof_mkdir(art, 0700);
		kof_mkdir(db, 0700);
		snprintf(d, sizeof d, "%s/diagnoses", base);
		kof_mkdir(d, 0700);
		(void)copy_pack(dbdir, "sigs-any.ksig", db);
		for (i = 0; i < nc; i++) {
			char text[2048];

			snprintf(text, sizeof text, "KOF_DIAG_NAME(%s);\n%s", c[i].name, c[i].body);
			snprintf(p, sizeof p, "%s/%s.c", d, c[i].name);
			(void)write_file(p, text, strlen(text));
		}
		snprintf(cmd, sizeof cmd, "%s --tree '%s' '%s' '%s' --basedir '%s' >/dev/null 2>'%s'", builder, base, art, db, base, err);
		rc = system(cmd);
		OKF(rc == 0, "the sources build (see %s)", err);
		eng = keng_open(db);
		sc = eng ? kscan_new(eng) : NULL;
		OKF(sc != NULL, "the database opens");
		if (!sc) {
			keng_close(eng);
			return;
		}
		OKF(kdb_diag_refused(eng) == 0 && kdb_diagnoses(eng) >= nc, "every record loads (%u refused)", kdb_diag_refused(eng));
		hits = kscan_stats(sc)->limit_hits;
		if (pass == 0) {
			scan(sc, A, an, &s, NULL);
			for (i = 0; i < nc; i++)
				OKF(has(&s, c[i].name) == c[i].on_a, "on A, %s answered %d", c[i].name, has(&s, c[i].name));
			scan(sc, B, bn, &s, "id_far_two");
			for (i = 0; i < nc; i++)
				OKF(has(&s, c[i].name) == c[i].on_b, "on B, %s answered %d", c[i].name, has(&s, c[i].name));
			/* the report: ID 1 bound to section 90 (".x", the 91st object), ID 2 to section 70 */
			OKF(s.obj[0] == 91u && s.obj[1] == 71u && s.obj[2] == 71u, "the bound objects (%u %u %u)", s.obj[0], s.obj[1], s.obj[2]);
			OKF(kscan_stats(sc)->limit_hits == hits, "nothing said");
		} else {
			struct timespec t0, t1;

			clock_gettime(CLOCK_MONOTONIC, &t0);
			scan(sc, B, bn, &s, NULL);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			OKF(!has(&s, c[0].name), "%s answered no", c[0].name);
			if (pass == 1) {
				OKF(kscan_stats(sc)->limit_hits > hits, "the spent allowance is said (%llu -> %llu)", (unsigned long long)hits,
				    (unsigned long long)kscan_stats(sc)->limit_hits);
				/* KNOWN DEFECT METAID-D1 (2026-11-29, M): pinned here; flips to KOF_BROKEN_LIMIT when st_verdict reads the cut after
				 * the report stage (this form is asked only for the report: no rule reads it). */
				OKF(s.broken == 0u, "METAID-D1: the result does not read Limit (broken %u)", s.broken);
				printf("diag_metaid: the allowance spent in %.1f ms (agent-reported)\n",
				       (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6);
			} else {
				OKF(kscan_stats(sc)->limit_hits == hits && s.broken != KOF_BROKEN_LIMIT,
				    "three IDs: within the allowance, not said (broken %u)", s.broken);
			}
		}
		kscan_free(sc);
		keng_close(eng);
	}
}

int main(void)
{
	char cwd[200];

	if (!getcwd(cwd, sizeof cwd))
		return 1;
	snprintf(root, sizeof root, "%s/build/kof_metaid_XXXXXX", cwd);
	if (!mkdtemp(root)) {
		printf("diag_metaid: no scratch directory\n");
		return 1;
	}
	vocabulary();
	query();
	engine();
	if (!failures) {
		char cmd[400];

		snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
		(void)system(cmd);
	}
	printf("diag_metaid: %d failure(s)\n", failures);
	return failures != 0;
}
