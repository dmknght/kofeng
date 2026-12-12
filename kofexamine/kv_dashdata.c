#define _GNU_SOURCE

/*
 * kv_dashdata.c - the dashboard's content as data. See kv_dashdata.h for the contract: nothing here draws, takes a
 * terminal's geometry or writes an escape sequence; a row is text and a tone, a table is columns, a count and a
 * cell function. Where the facts come from is the engine's parse of the object (kgenome_elf_info, kgenome_pe_info on
 * ob->info, the region partition on the view's tree, the SYM block) and the two
 * accessors of libgenome for the header fields the parse does not keep.
 */

#include "kv.h"
#include <phenotype/diag_scan.h>
#include <celllysis/nucleo.h>
#include "../libkofeng/analyzers/parsers/scripts/script_route.h"

/* ---- row builders ----------------------------------------------------------------------------------------- */

static struct dash_row *row_new(struct dash_block *b, const char *label, enum dash_tone lt)
{
	struct dash_row *r;

	if (b->n >= DASH_ROWS) {
		b->not_shown++;
		return NULL;
	}
	r = &b->row[b->n++];
	memset(r, 0, sizeof *r);
	snprintf(r->label, sizeof r->label, "%s", label);
	r->label_tone = lt;
	return r;
}

static void span(struct dash_row *r, enum dash_tone t, const char *fmt, ...)
{
	va_list ap;

	if (!r || r->n >= DASH_SPANS)
		return;
	r->s[r->n].tone = t;
	va_start(ap, fmt);
	vsnprintf(r->s[r->n].text, sizeof r->s[r->n].text, fmt, ap);
	va_end(ap);
	r->n++;
}

static void block_begin(struct dash_block *b, const char *head)
{
	memset(&b->n, 0, sizeof *b - offsetof(struct dash_block, n));
	snprintf(b->head, sizeof b->head, "%s", head);
}

/* A header whose count matches what was kept says nothing: the table and its corner count are the answer. A count
 * that did not add up is said (warn tone), because a bound cut evidence and that must be reported. */
static void claimed(struct dash_block *b, const char *label, uint32_t have, uint32_t claim)
{
	struct dash_row *r;

	if (have == claim)
		return;
	r = row_new(b, label, DT_DIM);
	span(r, DT_WARN, "%u kept, the header declares %u", have, claim);
}

/* ---- the overview's format block ------------------------------------------------------------------------- */

/* The words come from the engine's libraries (kgenome_arch_title, kgenome_elf_shape, kgenome_elf_entry_sec; the
 * type is kof_inspect_subtype_name's one spelling): nothing here decides what a
 * number means, it only places the answer in a row. A value the library does not name is shown as its number. */

/* A word that came out of a file, safe to put on a terminal: a byte below a space is not text. */
static void clean_into(char *out, size_t cap, const char *s, size_t max)
{
	size_t i = 0;

	for (; i + 1u < cap && i < max && s[i]; i++)
		out[i] = ((unsigned char)s[i] < 0x20u || (unsigned char)s[i] == 0x7fu) ? '?' : s[i];
	out[i] = 0;
}

/* 127723 as "127,723". */
/* A size as the bytes, then the rounded figure in brackets: "127723 bytes (124.7 KiB)". One function for every row
 * that prints a size, the Object block's included. The rounding truncates (1048575 is 1023.9 KiB, never 1024.0). */
void dash_size_text(char *out, size_t cap, uint64_t n)
{
	static const char *const unit[] = { "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
	uint64_t u = 1024u;
	unsigned k = 0;

	if (n < 1024u) {
		snprintf(out, cap, "%llu byte%s", (unsigned long long)n, n == 1u ? "" : "s");
		return;
	}
	while (k < 5u && n / u >= 1024u) {
		u <<= 10;
		k++;
	}
	snprintf(out, cap, "%llu bytes (%llu.%llu %s)", (unsigned long long)n, (unsigned long long)(n / u),
		 (unsigned long long)((n % u) * 10u / u), unit[k]);
}

/*
 * ONE FACT PER LINE (owner, 2026-11-19: separate facts go on separate lines, not into one). A row
 * whose value is several facts says what it is on its own line, and each fact sits under it in the value column, on a
 * row of its own with a blank label - the layout the entry point already had. The sub-labels are padded to one width
 * so the values line up. A fact is never joined to the next by a separator.
 */
static struct dash_row *sub_row(struct dash_block *b, const char *label)
{
	struct dash_row *r = row_new(b, " ", DT_DIM);        /* a blank label: the value column, under the row above */

	span(r, DT_DIM, "%-15s ", label);
	return r;
}

/* The entry point, as the owner laid it out: one row that says what it is - the permission of the memory it runs from
 * and where that is (the section's name) - and under it, in the value column, the same point as numbers: its address,
 * its place in the file and its distance from the start of that section. `kind` names the address ("virtual address"
 * for ELF, "RVA" for PE). `perm` is the containing segment's or section's. */
static void entry_num(struct dash_block *b, const char *label, const char *fmt, uint64_t v)
{
	span(sub_row(b, label), DT_LOC, fmt, (unsigned long long)v);
}

static void entry_rows(struct dash_block *b, uint64_t addr, const char *kind, const char *name, int named,
		       uint64_t delta, uint64_t file_off, unsigned perm)
{
	struct dash_row *r = row_new(b, "entry", DT_DIM);
	char fo[24], pm[4];

	if (perm) {
		prop_perm(pm, sizeof pm, perm);
		span(r, DT_ID, "%s", pm);
	} else {
		span(r, DT_WARN, "none");
	}
	span(r, DT_DIM, " at ");
	if (named)
		span(r, DT_NAME, "%s", name);
	else
		span(r, DT_WARN, "no section");
	entry_num(b, kind, "0x%llx", addr);
	prop_off(fo, sizeof fo, file_off);
	if (strcmp(fo, "-") != 0)
		entry_num(b, "file offset", "0x%llx", file_off);
	if (named)
		entry_num(b, "section offset", "0x%llx", delta);
}

/* A size under its sub-label, in the one spelling every size row uses (dash_size_text). */
static void size_row(struct dash_block *b, const char *label, uint64_t n)
{
	char sz[80];

	dash_size_text(sz, sizeof sz, n);
	span(sub_row(b, label), DT_SIZE, "%s", sz);
}

/* The architecture as the library names it, with its width; the header's own number when the list has no name for
 * it (never an invented one). */
static void arch_clause(struct dash_row *r, uint8_t arch, unsigned machine, const char *fallback)
{
	const char *t = kgenome_arch_title(arch);

	if (t)
		span(r, DT_ID, "%s", t);
	else
		span(r, DT_SIZE, fallback, machine);
}

/*
 * THE ELF BLOCK. Retired 2026-11-19 (owner: clean the Overview up, PE and ELF both): the "layout" row (loadable segments and
 * sections counted), which the Segments and Sections tabs already show; a count the header declares and the parse did
 * not keep is still said ("segments" / "sections", claimed()).
 */
static void header_elf(const struct object *ob, struct dash_block *b)
{
	const struct kgenome_elf_info *e = ob->info;
	const char *tn = e->e_type < KGENOME_ELF_TYPE_COUNT ? kof_inspect_subtype_name(KOF_FMT_ELF, (uint8_t)e->e_type) : NULL;
	struct kgenome_elf_shape sh;
	struct dash_row *r;
	uint32_t si = 0;
	uint64_t delta = 0;
	int named;

	block_begin(b, "ELF");
	r = row_new(b, "format", DT_DIM);
	span(r, DT_ID, "ELF");
	r = sub_row(b, "type");
	if (tn)
		span(r, DT_ID, "%s", tn);
	else
		span(r, DT_SIZE, "type %u", e->e_type);

	r = row_new(b, "arch", DT_DIM);
	arch_clause(r, ob->ctx.arch, e->e_machine, "machine %u");
	span(sub_row(b, "byte order"), DT_ID, "%s", e->elf_data == KGENOME_ELFDATA_BE ? "big-endian" : "little-endian");

	kgenome_elf_shape(e, &sh);
	r = row_new(b, "symbols", DT_DIM);
	if (!e->sec_count)
		span(r, DT_WARN, "no section table");
	else if (sh.has_symtab)
		span(r, DT_ID, "not stripped");
	else if (sh.has_debug)
		span(r, DT_ID, "debug info only");
	else
		span(r, DT_ID, "stripped");

	/* An ET_REL has no entry in the file: no row, not an empty one. */
	if (ob->ctx.entry_off != KGENOME_NA || e->entry_addr) {
		named = kgenome_elf_entry_sec(e, &si, &delta) == 0;
		{
			char nm[KGENOME_ELF_SECNAME_MAX + 1];

			if (named)
				clean_into(nm, sizeof nm, e->sec[si].name, sizeof e->sec[si].name);
			else
				nm[0] = 0;
			entry_rows(b, e->entry_addr, "virtual address", nm, named, delta, ob->ctx.entry_off, e->entry_perm);
		}
	}
	claimed(b, "segments", e->phnum, e->phnum_claimed);
	claimed(b, "sections", e->shnum, e->shnum_claimed);
}

/*
 * THE PE BLOCK. Retired 2026-11-19 (owner: the PE Overview carried too much - the stub, summary and overlay rows):
 * the "stub" row (NT headers offset, DOS stub size, end and declared size of the
 * headers), the "summary" row (the optional header's code / initialised / uninitialised sizes) and the "overlay" row
 * (data after the last section; the Regions block lists the OVERLAY region).
 */
static void header_pe(const struct object *ob, struct dash_block *b)
{
	const struct kgenome_pe_info *p = ob->info;
	const char *tn = kof_inspect_subtype_name(KOF_FMT_PE, ob->ctx.subtype);
	struct dash_row *r;

	block_begin(b, "PE");
	r = row_new(b, "format", DT_DIM);
	span(r, DT_ID, "%s", p->pe32_plus ? "PE32+" : "PE32");
	if (tn)
		span(sub_row(b, "type"), DT_ID, "%s", tn);
	r = row_new(b, "arch", DT_DIM);
	arch_clause(r, ob->ctx.arch, p->machine, "machine 0x%04x");
	{
		int named = p->entry_sec < p->sec_count && p->entry_sec < KGENOME_PE_MAX_SECTIONS;
		char nm[KGENOME_PE_SECNAME_MAX + 1];

		if (named)
			clean_into(nm, sizeof nm, p->sec[p->entry_sec].name, sizeof p->sec[p->entry_sec].name);
		else
			nm[0] = 0;
		entry_rows(b, p->entry_rva, "RVA", nm, named,
			   named ? p->entry_rva - p->sec[p->entry_sec].mem_rva : 0u, ob->ctx.entry_off, p->entry_perm);
	}
	if (p->clr_len) {
		r = row_new(b, "CLI header", DT_DIM);
		span(r, DT_ID, "managed (.NET)");
		entry_num(b, "file offset", "0x%llx", p->clr_off);
		size_row(b, "size", p->clr_len);
		span(sub_row(b, "entry token"), DT_LOC, "0x%08x", p->clr_entry_token);
	}
	if (p->cert_len) {
		r = row_new(b, "signature", DT_DIM);
		span(r, DT_ID, "certificate table");
		entry_num(b, "file offset", "0x%llx", p->cert_off);
		size_row(b, "size", p->cert_len);
	}
	claimed(b, "sections", p->nsec, p->nsec_claimed);
}

/* Does this object get a format block - the test the overview applies, spelled once. The block carries the file size,
 * so the identity rows leave it out for these and keep it for everything else. */
int dash_has_header(const struct object *ob)
{
	return ob->fmt && ob->info && ob->level != KOF_LEVEL_NORMALIZE &&
	       (ob->ctx.format == KOF_FMT_ELF || ob->ctx.format == KOF_FMT_PE);
}

/* The format block, for an object that has one: the parse is the engine's, and a normalised view's header is its
 * parent's over bytes that moved, so it has none. An empty block (n == 0, no heading) otherwise. */
/* KNOWN DEFECT GOLDEN-1 (2026-12-01, R) [sev L]: three golden screens fail on main before every merge (make gate): page_syndromes (38 lines),
 * hex_context_menu (14 lines), and golden_required_rows_are_present finds the forbidden row 'Detection' in run1_norm_dash_overview.txt, which no
 * string of kofexamine draws any more: that golden file is stale (not re-made when the row was dropped); the other two: cause not read. Trigger:
 * make gate / tests/tui/t_golden.py. Effect: three known fails every gate carries, a real regression there would hide among them. Reproducer: make
 * gate on main. Fix: re-make the three files from the current viewer with `allow golden <name>`, after the owner reads the diff. */
void dash_header(const struct object *ob, struct dash_block *b)
{
	memset(b, 0, sizeof *b);
	if (!dash_has_header(ob))
		return;
	if (ob->ctx.format == KOF_FMT_ELF)
		header_elf(ob, b);
	else
		header_pe(ob, b);
}

/* ---- regions, anomalies, heuristic ---------------------------------------------------------------------- */

/*
 * The regions, which is the engine's own division of the file and the thing every range in every signature is
 * written against. The share is there because that is how a packed file announces itself: one region holding
 * nearly all of it. The symbol halves are left out of the sum on purpose: it is a PARTITION CHECK - the regions
 * are extents of the file and must add up to it - and the halves are built, so their bytes are not the file's.
 */
void dash_regions(const struct view *v, const struct object *ob, struct dash_block *b)
{
	uint32_t i, n = 0, cur = v->node[v->sel_node].obj;
	uint64_t total = 0;

	block_begin(b, "Regions");
	for (i = 0; i < v->n_node; i++)
		if (v->node[i].obj == cur && v->node[i].mask && !v->node[i].sym) {
			n++;
			total += v->node[i].bytes;
		}
	/* No parser claimed the bytes, so nothing divided them: a file with no regions, not one whose regions fail to
	 * add up. */
	if (!n) {
		struct dash_row *r = row_new(b, "whole", DT_DIM);

		span(r, DT_DIM, "no parser divides this object");
		return;
	}
	for (i = 0; i < v->n_node; i++) {
		const struct node *nd = &v->node[i];
		struct dash_row *r;

		if (nd->obj != cur || !nd->mask || nd->sym)
			continue;
		/* "H 4.8" meant nothing to a reader: the unit is bits per byte, 0 to 8, and is said. */
		r = row_new(b, nd->label, DT_ID);
		span(r, DT_SIZE, "%-10llu", (unsigned long long)nd->bytes);
		span(r, DT_LOC, "%5.1f%%", total ? 100.0 * (double)nd->bytes / (double)total : 0.0);
		span(r, DT_DIM, "  %.1f/8 bits",
		     (double)kof_inspect_region_entropy(&ob->ctx, ob->buf, nd->mask) / 8.0);
	}
	/* The sum only means something where the format claims to partition: a process record's head and descriptor
	 * links are deliberately not scan regions (KOF_SCAN_PROC_CLAIMED). */
	if (total != ob->buf.n && ob->ctx.format != KOF_EVT_PROC) {
		struct dash_row *r = row_new(b, "MISMATCH", DT_BAD);

		span(r, DT_BAD, "regions sum to %llu of %llu", (unsigned long long)total, (unsigned long long)ob->buf.n);
	}
}

/* ---- a script's obfuscation score: the file and its islands ---------------------------------------------- */

int dash_is_script(const struct object *ob)
{
	return ob && ob->ctx.format == KOF_FMT_SCRIPT;
}

struct object *dash_scored(struct view *v, struct object *ob)
{
	uint32_t i;

	if (!v || !ob || !dash_is_script(ob) || ob->level != KOF_LEVEL_NORMALIZE || ob < v->obj || ob >= v->obj + v->n_obj)
		return ob;
	/* the parent is the nearest object above it that is shallower: the list is in walk order, parent before child */
	for (i = (uint32_t)(ob - v->obj); i-- > 0;)
		if (v->obj[i].depth < ob->depth)
			return dash_is_script(&v->obj[i]) ? &v->obj[i] : ob;
	return ob;
}

/*
 * THE COLOUR OF A SCORE IS THE INTERFACE'S (owner 2026-11-22: "Engine chỉ trả điểm. tô màu là việc của interface"): green below the first cut,
 * yellow up to the second, red from it. The cuts are about the NORMAL group's 90th and 99th percentiles of each algorithm (owner: "không cần chính
 * xác 100%"), read from the engine's own scores of the experiment's corpus (obf_model_gen --dump, 2026-11-22; normal = the clean files of split 0's
 * test projects, gen minify_only and pretty_only, msfvenom's minified php, and for javascript the minified and terser files; 4299 files):
 *   MaLeWo           (DA, 2026-11-23) pooled p90 9.17, p99 16.17 (php 5.37 / 12.11, js 10.40 / 25.19, py 5.10 / 10.81, sh 4.72 / 8.15)
 *   Jen-Shannon      pooled p90 1.30, p99 2.21 (php 1.06 / 2.53, js 1.46 / 2.20, py 0.94 / 1.88, sh 1.23 / 1.79)
 * One pair per algorithm, as the owner asked ("với thuật toán riêng thì cần range value riêng"), not per language.
 */
/*
 * AND WHAT A PRESS ON A NAME SHOWS (owner 2026-11-23: "khi click lên thì hiện 1 dialog nhỏ ... hiển thị full tên thuật toán, các kiểu obfuscate mà
 * thuật toán hiệu quả, và đoạn dưới Giải thích thuật toán cũng như input"): the full name, what it works well and badly against, how it works, and its
 * input. Every claim is a measurement of the experiment that chose the algorithm (AUC of the normal group against each case, mean of 5 splits).
 * MaLeWo, DA (obfus_eval5/out/tables5.md, 2026-11-23): >= 0.95 on dead code (0.999-1.000), code built as a string and run (0.991-1.000), encoded
 * payloads (0.989-1.000), weevely (0.985, 0.987), flattening in php (0.993; js 0.922), one obfuscated piece in a clean python file (0.962-0.968; php
 * 0.873-0.914 and js 0.941-0.945 are neither); <= ~0.55-0.85 on arithmetic (0.29-0.50), split strings in php and js (0.804, 0.571; py 0.893), lookup
 * tables (0.37-0.82), renaming (php 0.879, sh 0.696), jsobfu (0.764), a piece in a clean shell script (0.70-0.80); the obfuscator.io-style js sample
 * sits at the normal group's 82nd percentile. 3-g Jen-Shannon (obfus_eval3/out/summary_cases_*.md, 2026-11-22) >= 0.98 on code built as a string and run, >= 0.95 encoded payloads, 0.92
 * jsobfu, real obfuscated js 0.95 / php 0.91; ~0.4-0.7 on dead code, flattening, arithmetic, split strings, lookup tables, renaming, a small piece in
 * a large file. Plain text, wrapped to the dialog by dash_obf_info.
 */
static const struct {
	const char *name;
	double      yellow, red;
	const char *full, *strong, *weak, *how, *input;
} obf_alg[DASH_OBF_ALGS] = {
	{ "MaLeWo", 9.0, 16.0,
	  "Mahalanobis distance with a Ledoit-Wolf covariance",
	  "Dead code; code built as a string and then run with eval or exec; an encoded payload that is decoded and then run; weevely agents; "
	  "control-flow flattening in PHP; one obfuscated piece inside an otherwise clean Python file.",
	  "Arithmetic on constants; strings split into pieces and joined again, in PHP and JavaScript; lookup tables; renaming alone; jsobfu; "
	  "obfuscator.io-style output with short names. A small obfuscated piece inside a clean shell script is found less reliably.",
	  "It measures 18 properties of the code. Each property first goes through a fixed formula for its kind: lengths are put on a log scale and "
	  "shares through an arcsine square root. Then the distance from clean scripts of the same language is taken over all of them at once, "
	  "allowing for the properties that usually go together. The higher the number, the less the code looks like clean code.",
	  "The script's tokens as the engine reads them for its language, exactly as written: after basic normalisation, before any decoding or "
	  "deobfuscation. An island is measured on its own tokens. The 18 properties cover length; strings (how much of the code they are, how long, "
	  "how they are encoded); names (short or hex-like); operators, brackets and branches; eval-like calls, table lookups, dispatcher loops and "
	  "dead branches." },
	{ "Jen-Shannon", 1.3, 2.2,
	  "Jensen-Shannon divergence of character 3-grams",
	  "Code built as a string and then run; an encoded payload that is decoded and then run; jsobfu; real obfuscated scripts in JavaScript and "
	  "PHP.",
	  "Dead code; control-flow flattening; arithmetic on constants; strings split into pieces and joined again; lookup tables; renaming; a small "
	  "obfuscated piece inside a large file.",
	  "It counts every run of three characters in the code and compares that mix with the mix of clean scripts of the same language. The "
	  "difference is then ranked against clean scripts of a similar size: 2 means that about 1 clean script in 100 differs as much.",
	  "The script's text as the engine reads it for its language, exactly as written: its tokens with comments and markup left out, before any "
	  "decoding or deobfuscation. Only the first 64 KiB is read. An island is measured on its own text." },
};

int dash_obf_alg_at(const char *line, size_t at)
{
	uint32_t k;

	for (k = 0; line && k < DASH_OBF_ALGS; k++) {
		size_t n = strlen(obf_alg[k].name);
		const char *p = line;

		while ((p = strstr(p, obf_alg[k].name)) != NULL) {
			size_t o = (size_t)(p - line);

			if (at >= o && at < o + n)
				return (int)k;
			p += n;
		}
	}
	return -1;
}

const char *dash_obf_alg_name(uint32_t alg)
{
	return alg < DASH_OBF_ALGS ? obf_alg[alg].name : "";
}

/* One row of the dialog: `t` of `n` bytes with its tone. */
static void info_put(struct dash_obf_info *o, const char *t, size_t n, enum dash_tone tone)
{
	if (o->n >= DASH_OBF_ROWS)
		return;
	if (n > DASH_OBF_W)
		n = DASH_OBF_W;
	memcpy(o->row[o->n], t, n);
	o->row[o->n][n] = 0;
	o->tone[o->n++] = tone;
}

/* `text` wrapped at spaces to `w` columns (the text is ASCII: a byte is a column). */
static void info_wrap(struct dash_obf_info *o, const char *text, uint32_t w)
{
	const char *p = text;

	while (*p) {
		size_t n = strlen(p), cut = n;

		if (n > w) {
			for (cut = w; cut > 0 && p[cut] != ' '; cut--)
				;
			if (!cut)
				cut = w;
		}
		info_put(o, p, cut, DT_NONE);
		p += cut;
		while (*p == ' ')
			p++;
	}
}

void dash_obf_info(uint32_t alg, uint32_t width, struct dash_obf_info *o)
{
	uint32_t w = width < 24u ? 24u : width > DASH_OBF_W ? DASH_OBF_W : width;

	memset(o, 0, sizeof *o);
	if (alg >= DASH_OBF_ALGS)
		return;
	o->alg = alg;
	info_put(o, obf_alg[alg].full, strlen(obf_alg[alg].full), DT_ID);
	info_put(o, "", 0, DT_NONE);
	info_put(o, "Works well against", 18, DT_NAME);
	info_wrap(o, obf_alg[alg].strong, w);
	info_put(o, "", 0, DT_NONE);
	info_put(o, "Weak against", 12, DT_NAME);
	info_wrap(o, obf_alg[alg].weak, w);
	info_put(o, "", 0, DT_NONE);
	info_wrap(o, obf_alg[alg].how, w);
	info_put(o, "", 0, DT_NONE);
	info_put(o, "Input", 5, DT_NAME);
	info_wrap(o, obf_alg[alg].input, w);
	for (w = 0; w < o->n; w++)
		if (strlen(o->row[w]) > o->width)
			o->width = (uint32_t)strlen(o->row[w]);
}

static enum dash_tone obf_tone(uint32_t alg, double v)
{
	return v >= obf_alg[alg].red ? DT_HIGH : v >= obf_alg[alg].yellow ? DT_MID : DT_LOW;
}

/* One score of a record as the reader sees it, two decimals, and its colour; "+" when the 3-grams read only the first part of the unit (the engine's
 * flag), and the state's word when there is no number. */
static enum dash_tone obf_cell(const struct kof_obf_score *r, uint32_t alg, char *out, size_t cap)
{
	double v = alg ? r->jsd3 : r->malewo;

	switch (r->state) {
	case KOF_OBF_SCORED:
		snprintf(out, cap, "%.2f%s", v, alg && (r->flags & KOF_OBF_F_JSD_CUT) ? "+" : "");
		return obf_tone(alg, v);
	case KOF_OBF_NO_MODEL:
		snprintf(out, cap, "no model");
		return DT_DIM;
	case KOF_OBF_NO_CODE:
		snprintf(out, cap, "no code");
		return DT_DIM;
	default:
		snprintf(out, cap, "limit");
		return DT_WARN;
	}
}

/*
 * WHAT THE VIEWER KEEPS OF THE ENGINE'S RESULT for one object, value by value (struct obj_say), and the engine's obfuscation records,
 * copied: both are lent for the callback and drawn long after. The ONE place it is done - the collector (kv_collect.c, on_object) and the
 * test that lays objects out as the collector does call this, so there is no second list of what is kept. A copy of the records the
 * allocator refused leaves o->obf NULL with say.obf_n kept, which the Overview says (dash_islands).
 */
void obj_keep_result(struct object *o, const struct kof_result *res)
{
	free(o->obf);
	o->obf = NULL;
	memset(&o->say, 0, sizeof o->say);
	if (!res)
		return;
	o->say.stands_for_parent = res->stands_for_parent;
	o->say.has_verdict = res->has_verdict;
	o->say.opened_by_packer = res->opened_by_packer;
	o->say.anomalies = res->anomalies;
	if (res->has_verdict)
		snprintf(o->say.verdict, sizeof o->say.verdict, "%s", res->verdict.name);
	o->say.obf_n = res->obf.n;
	o->say.obf_status = res->obf.status;
	if (res->obf.v && res->obf.n) {
		o->obf = malloc(res->obf.n * sizeof *o->obf);
		if (o->obf)
			memcpy(o->obf, res->obf.v, res->obf.n * sizeof *o->obf);
	}
}

/*
 * THE ISLAND CHILDREN OF `ob`: the objects right under it in the walk-ordered list whose own record the engine marked KOF_OBF_ISLAND (an island
 * its evaluator carved, scored in its own pipeline: kof_result.obf). Nothing is derived here: the list's order is the tree's, the kind is the
 * engine's. Calls `fn` for each (and counts them); `lost` counts the children whose records the copy could not keep (say.obf_n with no copy).
 */
static uint32_t isl_children(const struct view *v, const struct object *ob, uint32_t want, const struct object **hit, uint32_t *lost)
{
	uint32_t i, n = 0;

	if (lost)
		*lost = 0;
	if (!v || ob < v->obj || ob >= v->obj + v->n_obj)
		return 0;
	for (i = (uint32_t)(ob - v->obj) + 1u; i < v->n_obj && v->obj[i].depth > ob->depth; i++) {
		const struct object *c = &v->obj[i];

		if (c->depth != ob->depth + 1u || !c->say.obf_n)
			continue;
		if (!c->obf) {
			if (lost)
				(*lost)++;
			continue;
		}
		if (c->obf[0].kind != KOF_OBF_ISLAND)
			continue;
		if (hit && n == want) {
			*hit = c;
			return n + 1u;
		}
		n++;
	}
	return n;
}

/* The record of table row `row`: the object's own records first (its unit, then each place), then each island child's own unit. */
static const struct kof_obf_score *obf_row(const struct view *v, const struct object *ob, uint32_t row)
{
	const struct object *c = NULL;

	if (ob->obf && row < ob->say.obf_n)
		return &ob->obf[row];
	if (!ob->obf && ob->say.obf_n)
		return NULL;
	row -= ob->say.obf_n;
	(void)isl_children(v, ob, row, &c, NULL);
	return c ? &c->obf[0] : NULL;
}

void dash_islands(const struct view *v, const struct object *ob, struct dash_block *b)
{
	uint32_t lost = 0;

	block_begin(b, "Obfuscation score");
	b->head_alone = 1;              /* the scores are the table under the heading (dash_islands_table), the file's row first */
	(void)isl_children(v, ob, 0, NULL, &lost);
	if (!ob->say.obf_n)
		span(row_new(b, "", DT_NONE), DT_DIM, "the engine reported no score for this object");
	else if (!ob->obf || lost)
		span(row_new(b, "", DT_NONE), DT_BAD, "not enough memory");
	else if (ob->say.obf_status != KGENOME_OK)
		span(row_new(b, "", DT_NONE), DT_WARN, "%s", kgenome_status_name((enum kgenome_status)ob->say.obf_status));
}

void dash_islands_table(const struct view *v, const struct object *ob, struct dash_table *t)
{
	/* the two score heads are the algorithms' names from obf_alg[] (one carrier: they were written here a second time, and a rename had two places) */
	static const char *const head[DASH_ISL_COLS - DASH_OBF_ALGS] = { "offset", "bytes" };
	static const enum dash_tone tone[DASH_ISL_COLS] = { DT_LOC, DT_SIZE, DT_NONE, DT_NONE };
	uint32_t k;

	memset(t, 0, sizeof *t);
	if (!ob->obf || !ob->say.obf_n)
		return;                 /* no record: dash_islands' row says so */
	t->n_col = DASH_ISL_COLS;
	for (k = 0; k < DASH_ISL_COLS; k++) {
		t->head[k] = k < DASH_ISL_COLS - DASH_OBF_ALGS ? head[k] : obf_alg[k - (DASH_ISL_COLS - DASH_OBF_ALGS)].name;
		t->tone[k] = tone[k];
	}
	t->lead = 1;
	/* the object's records, then one row per island child: every row is a record the engine made */
	t->n_row = t->declared = ob->say.obf_n + isl_children(v, ob, 0, NULL, NULL);
}

void dash_islands_cell(const struct view *v, const struct object *ob, uint32_t row, char c[][DASH_CELL], enum dash_tone tone[DASH_ISL_COLS])
{
	const struct kof_obf_score *e = obf_row(v, ob, row);
	uint32_t k;

	for (k = 0; k < DASH_ISL_COLS; k++) {
		c[k][0] = 0;
		tone[k] = DT_NONE;
	}
	if (!e)
		return;
	/* the place as the engine counted it (owner 2026-11-23: L<line>-C<column>); the viewer only spells the two numbers. The record of the
	 * whole file (KOF_OBF_FILE) has no place: owner 2026-11-23, "L1-C1" there reads as an island, so its cell stays empty. */
	if (e->kind != KOF_OBF_FILE) {
		snprintf(c[0], DASH_CELL, "L%llu-C%llu", (unsigned long long)e->line, (unsigned long long)e->col);
		tone[0] = DT_LOC;
	}
	snprintf(c[1], DASH_CELL, "%llu", (unsigned long long)e->len);
	tone[1] = DT_SIZE;
	for (k = 0; k < DASH_OBF_ALGS; k++)
		tone[2u + k] = obf_cell(e, k, c[2u + k], DASH_CELL);
}

/* ---- a script's nucleo: the Nucleo tab ------------------------------------------------------------------- */

/*
 * THE NUCLEO OF A SCRIPT, AS THE ENGINE REPORTS THEM (owner 2026-11-23: "1 agent khác làm 1 tab cho dashboard của scripting language liệt kê các
 * nucleo theo bảng"): one row per record of the object's value-flow graph, kof_result.lineage of the explanation run (view_explain), which for a
 * script is every site the TEXT route made (tests/unit/script_nucleo_rows.c pins that, record for site). Nothing is walked, filtered or counted
 * here: the row is the record's offset and its nucleo as kgenome_nucleo_cap_name spells it. A site of a layer the program computes (an eval of a
 * joined text) is at the bracket of the call that runs it: the engine's place, shown as it is.
 *
 * TODO(owner) 2026-11-23: the columns are the agent's default until the owner says otherwise - offset | nucleo, one row per site; no island column
 * (the record does not know its island), no "as written" column (the record carries no name or length of the call: the engine would have to carry
 * one per site, a public struct change), no derived or aggregated column.
 */
void dash_nucleo_table(const struct kof_result *r, struct dash_table *t)
{
	static const char *const head[DASH_NUC_COLS] = { "offset", "nucleo" };
	static const enum dash_tone tone[DASH_NUC_COLS] = { DT_LOC, DT_NAME };
	uint32_t k;

	memset(t, 0, sizeof *t);
	if (!r) {
		t->none = "the engine did not explain this object";
		return;
	}
	if (!r->lineage || !r->n_lineage) {
		t->none = "the engine reports no nucleo for this object";
		return;
	}
	t->n_col = DASH_NUC_COLS;
	for (k = 0; k < DASH_NUC_COLS; k++) {
		t->head[k] = head[k];
		t->tone[k] = tone[k];
	}
	t->lead = 1;
	t->n_row = t->declared = r->n_lineage;
}

void dash_nucleo_cell(const struct kof_result *r, uint32_t row, char c[][DASH_CELL])
{
	c[0][0] = c[1][0] = 0;
	if (!r || !r->lineage || row >= r->n_lineage)
		return;
	snprintf(c[0], DASH_CELL, "0x%llx", (unsigned long long)r->lineage[row].at);
	snprintf(c[1], DASH_CELL, "%s", kgenome_nucleo_cap_name(r->lineage[row].cap));
}

/* The one status line (owner Q2 default, 2026-11-23): what the engine said cut the answer, in its own words - the object's broken reason
 * (kverdict_broken_name), the result's node-table counters and analysis_moot by their field names. 0 and "" when nothing was cut. */
int dash_nucleo_status(const struct kof_result *r, char *out, size_t cap)
{
	size_t n = 0;

	if (!cap)
		return 0;
	out[0] = 0;
	if (!r)
		return 0;
	if (r->broken)
		n += (size_t)snprintf(out + n, cap - n, "%s", kverdict_broken_name(r->broken));
	if (n < cap && (r->nodes_refused || r->nodes_dropped_unlinked || r->nodes_dropped_nocap))
		n += (size_t)snprintf(out + n, cap - n, "%snodes_refused %u, nodes_dropped_unlinked %u, nodes_dropped_nocap %u", n ? "; " : "",
				      r->nodes_refused, r->nodes_dropped_unlinked, r->nodes_dropped_nocap);
	if (n < cap && r->analysis_moot)
		(void)snprintf(out + n, cap - n, "%sanalysis_moot", n ? "; " : "");
	return out[0] != 0;
}

/*
 * What the parser thought was wrong with it. Said even when there is nothing, because "no anomalies" is a finding
 * and an absent section reads as a section that was not checked. A reconstructed payload says what it is in place
 * of the parser's list (display only: no anomaly bit is added).
 */
/*
 * PLAN dash-packer-1 (owner, 2026-11-01; PLAN ONLY, NOT DONE: written down to be done later).
 * The packer and the anomalies belong to the OBJECT they are about, not to the end of the page. Today `opened by <module>` is a row of the Object block
 * (kv_props_obj.c) and Anomalies is the LAST block (this function). Wanted: (1) where it now says `opened by <packer>` write `Packer: <packer info>` in that same
 * place; (2) an anomaly that belongs to an object is written with that object (or its enclosing one), not in a block at the bottom; (3) a NORMALISED view
 * INHERITS its parent's anomalies, so the info block of the view must NOT repeat them ("Normalize thừa hưởng anomalies thì không nhắc lại ở phía info object").
 * Sample: HEUR-Backdoor.Linux.Mirai.r-be0826d7 shows `packer ELF:UPX 3.94` and `anomalies SEG_PAST_EOF SECTAB_MISSING` in kofexaminer's list for the file itself.
 * Open: what "enclosing" is on screen (the stacked blocks: file, unpacked child, view); the owner's rule for a view is the only one given.
 */
/* KNOWN DEFECT SG-D1 (2026-11-17, R) [sev M]: dash_anomalies lists the viewer's own parse of the object's bytes (ob->fmt->anomalies(ob->info)), not the engine's word.
 * Trigger: a normalised view (run1's //0:norm). Effect: it shows SHOFF_PAST_EOF SEG_PAST_EOF SECTAB_MISSING, which the engine's view (the parent's description) does not hold.
 * Reproducer: tests/tui/golden/run1_norm_dash_overview.txt beside kof_result.anomalies of the view (tests/unit/diag_form_generate.c gate_draft).
 * Fix: list the bits of the kept result's word (ob->say.anomalies, anomaly_fmt), as the gate's offer does (draft_gate_offer). */
void dash_anomalies(const struct object *ob, struct dash_block *b)
{
	struct dash_row *r;
	uint32_t i;

	block_begin(b, "Anomalies");
	if (ob->payload_of) {
		r = row_new(b, "", DT_NONE);
		span(r, DT_WARN, "  RECONSTRUCTED_%s-%s_SHELLCODE", ob->fmt ? kof_format_name(ob->ctx.format) : "RAW",
		     ob->fmt ? kof_arch_name(ob->ctx.arch) : "?");
	} else if (ob->fmt && ob->info && ob->fmt->anomalies) {
		uint64_t anom = ob->fmt->anomalies(ob->info);

		if (!anom) {
			r = row_new(b, "", DT_NONE);
			span(r, DT_DIM, "  none");
		}
		for (i = 0; i < 64; i++) {
			const char *an;

			if (!(anom >> i & 1))
				continue;
			an = ob->fmt->anomaly_name(i);
			r = row_new(b, "", DT_NONE);
			if (an)
				span(r, DT_BAD, "  %s", an);
			else
				span(r, DT_BAD, "  bit%u", i);
		}
	} else {
		r = row_new(b, "", DT_NONE);
		span(r, DT_DIM, "  no parser claimed these bytes");
	}
}

/* ---- the layout tables ----------------------------------------------------------------------------------- */

/* The section flags as the letters a linker's tools use; bits with no letter are one '+'. */
static void shflags_cell(char *out, size_t cap, uint64_t f)
{
	static const struct { uint64_t bit; char ch; } map[] = {
		{ 0x1, 'W' }, { 0x2, 'A' }, { 0x4, 'X' }, { 0x10, 'M' }, { 0x20, 'S' }, { 0x40, 'I' },
		{ 0x80, 'L' }, { 0x100, 'O' }, { 0x200, 'G' }, { 0x400, 'T' }, { 0x800, 'C' }
	};
	size_t n = 0, i;
	uint64_t known = 0;

	for (i = 0; i < sizeof map / sizeof map[0]; i++) {
		known |= map[i].bit;
		if ((f & map[i].bit) && n + 1u < cap)
			out[n++] = map[i].ch;
	}
	if ((f & ~known) && n + 1u < cap)
		out[n++] = '+';
	if (!n && cap > 1u)
		out[n++] = '-';
	out[n] = 0;
}

/* A normalised view is an ELF or a PE here only when ob->info is the engine's description of it (struct object.img_declared):
 * a parse of the view's own bytes describes its parent. */
static int is_elf(const struct object *ob)
{
	return ob->fmt && ob->info && (ob->level != KOF_LEVEL_NORMALIZE || ob->img_declared) &&
	       ob->ctx.format == KOF_FMT_ELF;
}

static int is_pe(const struct object *ob)
{
	return ob->fmt && ob->info && (ob->level != KOF_LEVEL_NORMALIZE || ob->img_declared) &&
	       ob->ctx.format == KOF_FMT_PE;
}

/* The tone of each column of a layout table: which kind of fact it holds. The renderer maps a tone to a colour
 * (kv_props_table.c tone_sgr); the data says what a column IS, so a new column is declared here and nowhere else. */
static const enum dash_tone seg_tone[] = { DT_DIM, DT_TYPE, DT_FLAG, DT_LOC, DT_ALT, DT_SIZE, DT_BIND, DT_DIM, DT_HEUR };
static const enum dash_tone sec_tone[] = { DT_DIM, DT_NAME, DT_TYPE, DT_FLAG, DT_ALT, DT_LOC, DT_SIZE, DT_BIND, DT_ID,
					   DT_SIZE, DT_DIM, DT_HEUR };
static const enum dash_tone pe_tone[] = { DT_DIM, DT_NAME, DT_ALT, DT_BIND, DT_LOC, DT_SIZE, DT_FLAG, DT_TYPE, DT_HEUR };

void dash_layout(const struct object *ob, enum dash_lay which, struct dash_table *t)
{
	static const char *const sh[] = { "#", "type", "flags", "offset", "vaddr", "filesz", "memsz", "align", "entropy" };
	static const char *const nh[] = { "#", "name", "type", "flags", "addr", "offset", "size", "link", "info",
					  "entsize", "align", "entropy" };
	static const char *const ph[] = { "#", "name", "rva", "vsize", "offset", "rawsize", "perm", "flags", "entropy" };
	const char *const *h = NULL;
	const enum dash_tone *tone = NULL;
	uint32_t k;

	memset(t, 0, sizeof *t);
	if (is_elf(ob)) {
		const struct kgenome_elf_info *e = ob->info;

		h = which == DASH_LAY_SEG ? sh : nh;
		tone = which == DASH_LAY_SEG ? seg_tone : sec_tone;
		t->n_col = which == DASH_LAY_SEG ? 9u : 12u;
		t->lead = 2;
		t->n_row = which == DASH_LAY_SEG ? e->seg_count : e->sec_count;
		t->declared = which == DASH_LAY_SEG ? e->phnum_claimed : e->shnum_claimed;
		if (!t->n_row) {
			t->n_col = 0;
			t->none = which == DASH_LAY_SEG ? "no program headers" : "no section headers";
		}
	} else if (is_pe(ob)) {
		const struct kgenome_pe_info *p = ob->info;

		if (which == DASH_LAY_SEG) {
			/* A PE has sections and no segments: the loader maps by section, and there is no second table to hold
			 * a different answer. Said, so that an empty half is not mistaken for a missing one. */
			t->none = "none - a PE is mapped by its sections";
			return;
		}
		h = ph;
		tone = pe_tone;
		t->n_col = 9;
		t->lead = 2;
		t->n_row = p->sec_count;
		t->declared = p->nsec_claimed;
		if (!t->n_row) {
			t->n_col = 0;
			t->none = "no section headers";
		}
	} else {
		t->none = ob->level == KOF_LEVEL_NORMALIZE && (ob->ctx.format == KOF_FMT_ELF || ob->ctx.format == KOF_FMT_PE)
			  ? "no segments or sections: the engine carried no image description for this normalised view"
			  : "no segments or sections: this object is not a parsed ELF or PE";
		return;
	}
	for (k = 0; k < t->n_col; k++) {
		t->head[k] = h[k];
		t->tone[k] = tone[k];
	}
	t->not_shown = t->declared > t->n_row ? t->declared - t->n_row : 0u;
}

static void layout_cell_plain(const struct object *ob, enum dash_lay which, uint32_t i, char c[][DASH_CELL])
{
	uint32_t k;

	for (k = 0; k < DASH_COLS; k++)
		c[k][0] = 0;
	if (is_elf(ob)) {
		const struct kgenome_elf_info *e = ob->info;

		if (which == DASH_LAY_SEG && i < e->seg_count) {
			const struct kgenome_elf_seg *g = &e->seg[i];
			const char *w = kof_inspect_ptype_name(g->type);
			uint64_t al = 0;

			snprintf(c[0], DASH_CELL, "%u", i);
			if (w)
				snprintf(c[1], DASH_CELL, "%s", w);
			else
				snprintf(c[1], DASH_CELL, "0x%x", g->type);
			prop_perm(c[2], DASH_CELL, g->perm);
			snprintf(c[3], DASH_CELL, "0x%llx", (unsigned long long)g->file_off);
			snprintf(c[4], DASH_CELL, "0x%llx", (unsigned long long)g->mem_addr);
			snprintf(c[5], DASH_CELL, "%llu", (unsigned long long)g->file_size);
			snprintf(c[6], DASH_CELL, "%llu", (unsigned long long)g->mem_size);
			if (kgenome_elf_seg_align(ob->buf, e, i, &al))
				snprintf(c[7], DASH_CELL, "0x%llx", (unsigned long long)al);
			else
				snprintf(c[7], DASH_CELL, "-");
		} else if (which == DASH_LAY_SEC && i < e->sec_count) {
			const struct kgenome_elf_sec *s = &e->sec[i];
			const char *w = kof_inspect_shtype_name(s->type);
			uint64_t al = 0, es = 0;
			int have = kgenome_elf_sec_layout(ob->buf, e, i, &al, &es);

			snprintf(c[0], DASH_CELL, "%u", i);
			clean_into(c[1], DASH_CELL, s->name, sizeof s->name);
			if (w)
				snprintf(c[2], DASH_CELL, "%s", w);
			else
				snprintf(c[2], DASH_CELL, "0x%x", s->type);
			shflags_cell(c[3], DASH_CELL, s->flags);
			snprintf(c[4], DASH_CELL, "0x%llx", (unsigned long long)s->mem_addr);
			snprintf(c[5], DASH_CELL, "0x%llx", (unsigned long long)s->file_off);
			snprintf(c[6], DASH_CELL, "%llu", (unsigned long long)s->file_size);
			snprintf(c[7], DASH_CELL, "%u", e->sec_link[i]);
			snprintf(c[8], DASH_CELL, "%u", e->sec_info[i]);
			if (have) {
				snprintf(c[9], DASH_CELL, "%llu", (unsigned long long)es);
				snprintf(c[10], DASH_CELL, "%llu", (unsigned long long)al);
			} else {
				snprintf(c[9], DASH_CELL, "-");
				snprintf(c[10], DASH_CELL, "-");
			}
		}
	} else if (is_pe(ob) && which == DASH_LAY_SEC) {
		const struct kgenome_pe_info *p = ob->info;

		if (i < p->sec_count) {
			const struct kgenome_pe_sec *s = &p->sec[i];

			snprintf(c[0], DASH_CELL, "%u", i);
			clean_into(c[1], DASH_CELL, s->name, sizeof s->name);
			snprintf(c[2], DASH_CELL, "0x%llx", (unsigned long long)s->mem_rva);
			snprintf(c[3], DASH_CELL, "0x%llx", (unsigned long long)s->mem_size);
			snprintf(c[4], DASH_CELL, "0x%llx", (unsigned long long)s->file_off);
			snprintf(c[5], DASH_CELL, "%llu", (unsigned long long)s->file_size);
			prop_perm(c[6], DASH_CELL, s->perm);
			snprintf(c[7], DASH_CELL, "0x%08x", s->characteristics);
		}
	}
}

/*
 * THE ENTROPY OF THE BYTES A SEGMENT OR SECTION OCCUPIES IN THE FILE, bits per byte, two decimals; "-" when it
 * occupies none (a NOBITS section, an empty or out-of-file range). The range is clipped to the file, so a hostile
 * offset or size reads nothing outside it. The number is the core's (kentropy_hist_centi), not computed here.
 *
 * BOUND: at most DASH_ENTROPY_MAX bytes of a range are counted, and a longer range says so with a trailing "+" (the
 * value is then the entropy of its first DASH_ENTROPY_MAX bytes). The number chose itself: the cell is made for each row
 * the page draws on every frame, a frame draws about 50 rows, and counting 1 MiB costs about a millisecond at the
 * byte-histogram's rate [Inference: not timed on this machine], which keeps a frame near 50 ms; the bound limits cost
 * and the "+" keeps it from hiding that the figure is for a prefix.
 */
#define DASH_ENTROPY_MAX (1u << 20)

static int layout_range(const struct object *ob, enum dash_lay which, uint32_t i, uint64_t *off, uint64_t *len)
{
	*off = *len = 0;
	if (is_elf(ob)) {
		const struct kgenome_elf_info *e = ob->info;

		if (which == DASH_LAY_SEG && i < e->seg_count) {
			*off = e->seg[i].file_off;
			*len = e->seg[i].file_size;
			return 1;
		}
		if (which == DASH_LAY_SEC && i < e->sec_count && e->sec[i].type != KGENOME_ELF_SHT_NOBITS) {
			*off = e->sec[i].file_off;
			*len = e->sec[i].file_size;
			return 1;
		}
	} else if (is_pe(ob) && which == DASH_LAY_SEC) {
		const struct kgenome_pe_info *p = ob->info;

		if (i < p->sec_count) {
			*off = p->sec[i].file_off;
			*len = p->sec[i].file_size;
			return 1;
		}
	}
	return 0;
}

void dash_layout_entropy(const struct object *ob, enum dash_lay which, uint32_t i, char *out, size_t cap)
{
	uint64_t off, len;
	uint32_t hist[256], centi;
	int cut = 0;

	if (!layout_range(ob, which, i, &off, &len) || off >= ob->buf.n || !len) {
		snprintf(out, cap, "-");
		return;
	}
	if (len > ob->buf.n - off)
		len = ob->buf.n - off;
	if (len > DASH_ENTROPY_MAX) {
		len = DASH_ENTROPY_MAX;
		cut = 1;
	}
	memset(hist, 0, sizeof hist);
	kentropy_count(hist, ob->buf.p + off, len);
	centi = kentropy_hist_centi(hist, len);
	snprintf(out, cap, "%u.%02u%s", centi / 100u, centi % 100u, cut ? "+" : "");
}

/* The text of one row, entropy included: the plain cells, and the last column from the range's bytes. */
void dash_layout_cell(const struct object *ob, enum dash_lay which, uint32_t i, char c[][DASH_CELL])
{
	struct dash_table t;

	layout_cell_plain(ob, which, i, c);
	dash_layout(ob, which, &t);
	if (t.n_col && i < t.n_row)
		dash_layout_entropy(ob, which, i, c[t.n_col - 1u], DASH_CELL);
}

/* The natural width of every column, from the heading and every row's text. The entropy column is NOT measured: asking
 * its cell for every row would count every range, and the page asks only for the rows it draws; its width is the
 * heading's (a value is at most "8.00+"). */
void dash_layout_widths(const struct object *ob, enum dash_lay which, uint16_t w[DASH_COLS])
{
	struct dash_table d;
	char row[DASH_COLS][DASH_CELL];
	uint32_t i, k;

	dash_layout(ob, which, &d);
	for (k = 0; k < DASH_COLS; k++)
		w[k] = k < d.n_col ? (uint16_t)strlen(d.head[k]) : 0u;
	for (i = 0; i < d.n_row; i++) {
		layout_cell_plain(ob, which, i, row);
		for (k = 0; k + 1u < d.n_col; k++) {
			size_t l = strlen(row[k]);

			if (l > w[k])
				w[k] = (uint16_t)l;
		}
	}
}

/* ---- the symbol tables ----------------------------------------------------------------------------------- */

const char *const dash_sym_head[DASH_SYM_COLS] = { "rec", "type", "bind", "vis", "flags", "name", "sec", "size", "value" };

/*
 * Does a name pass the filter. Three ways of asking one question, and the engine answers two of them: a regex is
 * compiled once when the text changes (by the caller) and walked here with kof_hex_walk_flags, which is what the
 * matcher itself walks, so a pattern that selects rows here selects the same bytes written into a rule; a plain
 * filter is a substring test, folded or not. An empty filter passes everything; a regex the engine refused matches
 * nothing (passing everything read as a search that found everything).
 */
int dash_filter_ok(const struct dash_filter *f, const char *name, uint32_t n)
{
	uint32_t i;

	if (!f->text || !f->text[0])
		return 1;
	if (f->rx) {
		kof_buf d;

		if (f->bad || !f->prog_n)
			return 0;
		d = kof_buf_make((const uint8_t *)name, n);
		for (i = 0; i <= n; i++)
			if (kof_hex_walk_flags(d, i, f->prog, f->icase ? (uint8_t)KOF_STR_ICASE : 0u))
				return 1;
		return 0;
	}
	{
		size_t fl = strlen(f->text);

		if (fl > n)
			return 0;
		for (i = 0; i + fl <= n; i++) {
			size_t k;

			for (k = 0; k < fl; k++) {
				char a = name[i + k], b = f->text[k];

				if (f->icase) {
					if (a >= 'A' && a <= 'Z')
						a = (char)(a + 32);
					if (b >= 'A' && b <= 'Z')
						b = (char)(b + 32);
				}
				if (a != b)
					break;
			}
			if (k == fl)
				return 1;
		}
	}
	return 0;
}

/*
 * The imports or the exports of `ob` after the filter: the records of the half in reading order (the engine's
 * extents say which records are an import and which an export), the filter removing rows in place and in order so
 * a reader who clears it finds the list where it was, the widths one table needs (decided by the whole table, or a
 * column cannot be read down), whether the block was cut, and - when there are no rows - which of four findings
 * that is.
 */
void dash_syms_load(const struct view *v, const struct dash_filter *f, const struct object *ob, uint8_t which,
		    struct dash_syms *S)
{
	uint32_t n, keep = 0, i;

	S->why = DASH_OK;
	S->n = S->got = 0;
	S->cut = 0;
	S->wd = 8;
	S->sw = 8;
	S->nw = 4;
	S->ob = ob;
	if (!kv_cap(ob->ctx.format, KV_CAP_SYMBOLS) || (v->log && !v->pe_of[v->node[v->sel_node].obj])) {
		S->why = DASH_NA;
		return;
	}
	n = v->probe ? sym_half_recs(ob, sym_row_mask(which), v->probe, KOF_SCAN_MAX_EXTENTS, S->idx,
				     KOF_SYM_MAX_RECS) : 0u;
	S->got = n;
	if (kof_sym_truncated(ob->sym, (uint32_t)ob->sym_n))
		S->cut = (ob->sym[KOF_SYM_H_TRUNC] & KOF_SYM_TRUNC_ROOM) ? 1 : 2;
	if (f->text && f->text[0]) {
		for (i = 0; i < n; i++) {
			const uint8_t *r = ob->sym ? kof_sym_rec(ob->sym, (uint32_t)ob->sym_n, S->idx[i]) : 0;
			uint32_t len = 0;
			const char *nm;

			if (!r)
				continue;
			nm = kof_sym_name(ob->sym, (uint32_t)ob->sym_n, r, &len);
			if (dash_filter_ok(f, nm, len))
				S->idx[keep++] = S->idx[i];
		}
		n = keep;
	}
	S->n = n;
	if (!n) {
		S->why = (f->rx && f->bad && f->err && f->err[0]) ? DASH_RX
			 : (f->text && f->text[0] && S->got) ? DASH_FILTER : DASH_NONE;
		return;
	}
	for (i = 0; i < n; i++) {
		const uint8_t *r = kof_sym_rec(ob->sym, (uint32_t)ob->sym_n, S->idx[i]);
		uint32_t len = 0;

		if (!r)
			continue;
		if (kof_sym_u64(r, KOF_SYM_R_VALUE) > 0xffffffffull || kof_sym_u64(r, KOF_SYM_R_SIZE) > 0xffffffffull)
			S->wd = 16;
		(void)kof_sym_name(ob->sym, (uint32_t)ob->sym_n, r, &len);
		if ((int)len > S->nw)
			S->nw = (int)len;
	}
	S->sw = S->wd == 16 ? 12 : 8;
}

/* One row. The record number is the position in the LIST (decimal: it is how many records in this one is, which the
 * reader counts rather than reads); the value is hex with its 0x because it IS an address out of the file. */
void dash_syms_cell(const struct dash_syms *S, uint32_t row, struct dash_symcell *out)
{
	const uint8_t *blk = S->ob->sym;
	uint32_t nb = (uint32_t)S->ob->sym_n, len = 0, k;
	const uint8_t *r = row < S->n ? kof_sym_rec(blk, nb, S->idx[row]) : 0;
	char fl[8], shn[8];
	const char *nm;

	for (k = 0; k < DASH_SYM_COLS; k++)
		out->cell[k] = "";
	if (!r)
		return;
	sym_flag_str(r[KOF_SYM_R_FLAGS], fl);
	sym_shn_str(r, shn, sizeof shn);
	snprintf(out->c[0], sizeof out->c[0], "%u", row);
	snprintf(out->c[1], sizeof out->c[1], "%s", kof_sym_type_name(r[KOF_SYM_R_TYPE]));
	snprintf(out->c[2], sizeof out->c[2], "%s", kof_sym_bind_name(r[KOF_SYM_R_BIND]));
	snprintf(out->c[3], sizeof out->c[3], "%s", kof_sym_vis_name(r[KOF_SYM_R_VIS]));
	snprintf(out->c[4], sizeof out->c[4], "%s", fl);
	nm = kof_sym_name(blk, nb, r, &len);
	clean_into(out->name, sizeof out->name, nm, len);
	snprintf(out->c[5], sizeof out->c[5], "%5s", shn);
	snprintf(out->c[6], sizeof out->c[6], "%*llu", S->sw, (unsigned long long)kof_sym_u64(r, KOF_SYM_R_SIZE));
	snprintf(out->c[7], sizeof out->c[7], "0x%0*llx", S->wd, (unsigned long long)kof_sym_u64(r, KOF_SYM_R_VALUE));
	for (k = 0; k < 5; k++)
		out->cell[k] = out->c[k];
	out->cell[5] = out->name;
	out->cell[6] = out->c[5];
	out->cell[7] = out->c[6];
	out->cell[8] = out->c[7];
}

/* Compared on the symbol's own VALUE against what the finder reported, which is why the finder reports a value and
 * not a record index. payload_at is guarded because zero IS a real symbol value (every undefined symbol has it), so
 * "no payload" must not be spelled as an address. */
int dash_syms_found(const struct dash_syms *S, uint32_t row)
{
	const uint8_t *r = row < S->n ? kof_sym_rec(S->ob->sym, (uint32_t)S->ob->sym_n, S->idx[row]) : 0;

	return r && S->ob->payload_at && kof_sym_u64(r, KOF_SYM_R_VALUE) == S->ob->payload_at;
}

/* ---- the Infection dialog ------------------------------------------------------------------------------- */

/* The engine's word for what an infected range is (KOF_INF_*): the malware's own bytes, or the host's that were overwritten. */
static const char *inf_kind_word(uint32_t kind)
{
	return kind == KOF_INF_BODY ? "body" : kind == KOF_INF_DAMAGE ? "damage" : "other";
}

static void off_cell(char *out, size_t cap, uint64_t v)
{
	if (v == KGENOME_NA || v == KGENOME_BROKEN)
		snprintf(out, cap, "-");
	else
		snprintf(out, cap, "0x%llx", (unsigned long long)v);
}

static void wide_clear(struct dash_widecell *w)
{
	uint32_t k;

	for (k = 0; k < DASH_WIDE_COLS; k++) {
		w->c[k][0] = 0;
		w->cell[k] = w->c[k];
	}
	w->value[0] = 0;
}

/* ---- the value text, one builder for both tables ---------------------------------------------------------- */

/* The bytes of the range that are shown: none for a range with no file bytes, else at most DASH_VALUE_BYTES and at most what
 * the file holds. */
static uint64_t value_bytes(kof_buf f, uint64_t off, uint64_t size)
{
	uint64_t n = size < DASH_VALUE_BYTES ? size : DASH_VALUE_BYTES;

	if (off == KGENOME_NA || off >= f.n || !n)
		return 0;
	return n > f.n - off ? f.n - off : n;
}

uint32_t dash_value_len(kof_buf f, uint64_t off, uint64_t size)
{
	uint64_t n = value_bytes(f, off, size);

	return n ? (uint32_t)(3u * n - 1u + (size > n ? 4u : 0u)) : 1u;
}

void dash_value_text(char *out, size_t cap, kof_buf f, uint64_t off, uint64_t size)
{
	static const char hex[] = "0123456789abcdef";
	uint64_t n = value_bytes(f, off, size), i;
	size_t o = 0;

	if (!cap)
		return;
	if (!n) {
		snprintf(out, cap, "-");
		return;
	}
	for (i = 0; i < n && o + 4u < cap; i++) {
		uint8_t b = f.p[off + i];

		if (i)
			out[o++] = ' ';
		out[o++] = hex[b >> 4];
		out[o++] = hex[b & 15u];
	}
	if (size > n && o + 5u < cap) {
		memcpy(out + o, " ...", 4);
		o += 4;
	}
	out[o] = 0;
}

/* The object the library reads: the engine's own descriptor when it parsed an ELF or PE (over the view this object holds and
 * the bytes it holds), else a bare size. */
static void genome_of(const struct object *ob, struct kgenome_obj *g)
{
	if (is_elf(ob) || is_pe(ob)) {
		*g = ob->ctx.obj;      /* a local descriptor the tool edits (file_header below): a copy on purpose */
		g->file_header = ob->info;
	} else {
		memset(g, 0, sizeof *g);
	}
	g->obj_size = ob->buf.n;
}

/*
 * The tail both row loaders share: the library filled `n` rows of the maximum-size array; keep exactly those (shrink, or give the array
 * back when there are none). A listing that found nothing and one that could not be made are different answers: the caller says
 * DASH_NOMEM when the array could not be allocated at all, so the page never reads a failed allocation as "nothing found".
 */
static void *dash_rows_finish(void *rows, uint32_t n, size_t row_size)
{
	if (rows && n) {
		void *shrunk = realloc(rows, n * row_size);

		return shrunk ? shrunk : rows;
	}
	free(rows);
	return NULL;
}

void dash_infect_load(const struct object *ob, struct dash_infect *I)
{
	struct kgenome_infect_range in[KOF_MAX_INFECTED];
	struct kgenome_infect_row *rows;
	struct kgenome_infect_req rq;
	struct kgenome_infect_res rs;
	struct kgenome_obj g;
	enum kgenome_status st;
	uint32_t q, n = ob->n_infected < KOF_MAX_INFECTED ? ob->n_infected : KOF_MAX_INFECTED;

	for (q = 0; q < n; q++) {
		in[q].off = ob->infected[q].off;
		in[q].len = ob->infected[q].len;
		in[q].kind = ob->infected[q].kind;
		in[q]._pad = 0;
	}
	free(I->row);
	memset(I, 0, sizeof *I);
	rows = malloc(KGENOME_INFECT_MAX * sizeof *rows);
	if (!rows) {
		/* not "no infection": the listing was not made */
		I->why = DASH_NOMEM;
		I->file = ob->buf;
		return;
	}
	memset(&rq, 0, sizeof rq);
	genome_of(ob, &g);
	rq.obj = &g;
	rq.file = ob->buf;
	rq.inf = in;
	rq.n_inf = n;
	rq.out = rows;
	rq.cap = KGENOME_INFECT_MAX;
	st = kgenome_infect_regions(&rq, &rs);
	I->n = rs.n;
	I->total = rs.total;
	I->file = ob->buf;
	I->row = dash_rows_finish(rows, rs.n, sizeof *rows);
	I->why = rs.n ? DASH_OK : st == KGENOME_BAD_INPUT ? DASH_NA : DASH_NONE;
}

void dash_infect_table(const struct dash_infect *I, struct dash_table *t)
{
	static const char *const head[DASH_INF_COLS] = { "region", "file offset", "address", "size", "state", "value" };
	static const enum dash_tone tone[DASH_INF_COLS] = { DT_NAME, DT_LOC, DT_ALT, DT_SIZE, DT_TYPE, DT_ID };
	uint32_t k;

	memset(t, 0, sizeof *t);
	t->n_row = I->n;
	t->declared = I->total;
	t->not_shown = I->total > I->n ? I->total - I->n : 0u;
	if (!I->n) {
		t->none = I->why == DASH_NOMEM ? "not listed: out of memory"
			: I->why == DASH_NA ? "this object is not a parsed ELF or PE: there are no regions an infector uses to list"
					    : "no region an infector commonly uses was found in this object";
		return;
	}
	t->n_col = DASH_INF_COLS;
	t->lead = 1;
	for (k = 0; k < DASH_INF_COLS; k++) {
		t->head[k] = head[k];
		t->tone[k] = tone[k];
	}
}

void dash_infect_cell(const struct dash_infect *I, uint32_t row, struct dash_widecell *out)
{
	const struct kgenome_infect_row *r;

	wide_clear(out);
	if (row >= I->n)
		return;
	r = &I->row[row];
	snprintf(out->c[0], DASH_WIDE, "%s", r->name);
	off_cell(out->c[1], DASH_WIDE, r->off);
	off_cell(out->c[2], DASH_WIDE, r->addr);
	snprintf(out->c[3], DASH_WIDE, "%llu", (unsigned long long)r->len);
	if (r->flagged)
		snprintf(out->c[4], DASH_WIDE, "infected (%s)", inf_kind_word(r->inf_kind));
	else
		snprintf(out->c[4], DASH_WIDE, "-");
	if (!out->no_value)
		dash_value_text(out->value, sizeof out->value, I->file, r->off, r->len);
	out->cell[5] = out->value;
}

int dash_infect_flagged(const struct dash_infect *I, uint32_t row)
{
	return row < I->n && I->row[row].flagged;
}

uint32_t dash_infect_value_width(const struct dash_infect *I)
{
	uint32_t i, w = 1;

	for (i = 0; i < I->n; i++) {
		uint32_t l = dash_value_len(I->file, I->row[i].off, I->row[i].len);

		w = l > w ? l : w;
	}
	return w;
}

void dash_shell_load(const struct object *ob, struct dash_shell *S)
{
	struct kofscfind_list_in in;
	struct kofscfind_list_res rs;
	struct kgenome_obj g;
	enum kgenome_status st;
	struct kofscfind_row *rows;

	free(S->row);
	memset(S, 0, sizeof *S);
	rows = malloc(KOFSCFIND_ROWS_MAX * sizeof *rows);
	if (!rows) {
		S->why = DASH_NOMEM;
		S->file = ob->buf;
		return;
	}
	memset(&in, 0, sizeof in);
	genome_of(ob, &g);
	in.obj = &g;
	in.file = ob->buf;
	in.xmap = ob->xmap;
	in.payload_va = ob->payload_at;
	in.payload_len = ob->payload_len;
	in.payload_bits = ob->payload_bits;
	in.out = rows;
	in.cap = KOFSCFIND_ROWS_MAX;
	st = kofscfind_list(&in, &rs);
	S->n = rs.n;
	S->total = rs.total;
	S->file = ob->buf;
	S->row = dash_rows_finish(rows, rs.n, sizeof *rows);
	S->why = rs.n ? DASH_OK : st == KGENOME_UNSUPPORTED ? DASH_NA : DASH_NONE;
}

void dash_shell_table(const struct dash_shell *S, struct dash_table *t)
{
	static const char *const head[DASH_SHELL_COLS] = { "name", "address", "file offset", "size", "perm", "type", "refs",
							   "entropy", "value" };
	static const enum dash_tone tone[DASH_SHELL_COLS] = { DT_NAME, DT_LOC, DT_ALT, DT_SIZE, DT_BIND, DT_TYPE, DT_REFS,
							      DT_ENT, DT_ID };
	uint32_t k;

	memset(t, 0, sizeof *t);
	t->n_row = S->n;
	t->declared = S->total;
	t->not_shown = S->total > S->n ? S->total - S->n : 0u;
	if (!S->n) {
		t->none = S->why == DASH_NOMEM ? "not listed: out of memory"
			: S->why == DASH_NA ? "this object is not an executable image: no variable or range in it carries execute permission"
					    : "no variable or data range in this object carries execute permission";
		return;
	}
	t->n_col = DASH_SHELL_COLS;
	t->lead = 1;
	for (k = 0; k < DASH_SHELL_COLS; k++) {
		t->head[k] = head[k];
		t->tone[k] = tone[k];
	}
}

/* How the code reaches the range, by kind: "call 1 · read 3 · ptr 2". "?" when the reference map was not asked (an architecture
 * the sweep does not track) or was cut, and then a count is only what was seen ("call 1 ?"); "-" when it is complete and nothing
 * refers to the range. */
static void refs_cell(char *out, size_t cap, const struct kgenome_range_facts *f, int ok)
{
	static const char *const word[6] = { "call", "jump", "read", "write", "arg", "ptr" };
	const uint32_t n[6] = { f->refs.call, f->refs.jump, f->refs.read, f->refs.write, f->refs.arg, f->refs_ptr };
	size_t o = 0;
	uint32_t k;

	out[0] = 0;
	if (!ok) {
		snprintf(out, cap, "-");
		return;
	}
	for (k = 0; k < 6u; k++)
		if (n[k] && o + 24u < cap)
			o += (size_t)snprintf(out + o, cap - o, "%s%s %u", o ? " \xc2\xb7 " : "", word[k], n[k]);
	if (!o)
		snprintf(out, cap, "%s", f->refs_known && !f->refs_partial ? "-" : "?");
	else if (!f->refs_known || f->refs_partial)
		snprintf(out + o, cap - o, " ?");
}

void dash_shell_cell(const struct dash_shell *S, uint32_t row, struct dash_widecell *out)
{
	static const char *const what[] = { "", "finder", "symbol", "range" };
	const struct kofscfind_row *r;
	const struct kgenome_range_facts *f;
	const char *cut;

	wide_clear(out);
	if (row >= S->n)
		return;
	r = &S->row[row];
	f = &r->facts;
	cut = r->facts_ok && f->analysed < r->size ? "+" : "";       /* judged by the first bytes only */
	snprintf(out->c[0], DASH_WIDE, "%s", r->name);
	off_cell(out->c[1], DASH_WIDE, r->va);
	off_cell(out->c[2], DASH_WIDE, r->off);
	snprintf(out->c[3], DASH_WIDE, "%llu", (unsigned long long)r->size);
	prop_perm(out->c[4], DASH_WIDE, r->perm);
	snprintf(out->c[5], DASH_WIDE, "%s", r->what <= KOFSCFIND_W_RANGE ? what[r->what] : "");
	refs_cell(out->c[6], DASH_WIDE, f, (int)r->facts_ok);
	if (r->facts_ok)
		snprintf(out->c[7], DASH_WIDE, "%u.%u%s", f->entropy_centi / 100u, f->entropy_centi / 10u % 10u, cut);
	else
		snprintf(out->c[7], DASH_WIDE, "-");
	if (!out->no_value)
		dash_value_text(out->value, sizeof out->value, S->file, r->off, r->size);
	out->cell[8] = out->value;
}

int dash_shell_flagged(const struct dash_shell *S, uint32_t row)
{
	return row < S->n && S->row[row].flagged;
}

uint32_t dash_shell_value_width(const struct dash_shell *S)
{
	uint32_t i, w = 1;

	for (i = 0; i < S->n; i++) {
		uint32_t l = dash_value_len(S->file, S->row[i].off, S->row[i].size);

		w = l > w ? l : w;
	}
	return w;
}

/* ---- the kept result ---------------------------------------------------------------------------------------- */

/* THE ANALYSIS RUNS ONCE PER OBJECT, for both tabs together, the first time either is shown (never at open or in the scan):
 * the regions an infector uses and the candidates with their facts. A tab switch, a redraw, a scroll, a resize and a reopen of the
 * dialog read what is kept on the object. Memory short: what could not be made stays NULL and the page says so. */
/* TODO(owner) 2026-11-19 (Infected data tab, prototype): (1) the engine's own infected ranges get no row of their own - the
 * table lists the REGIONS a range overlaps (kgenome_infect_regions, libgenome/genotype/image/infect.c) and adds a range's row only
 * when no region holds it, so on filedata_2 the worm range (0, 2992665) shows as 7 region rows and the 25-byte trailer as the
 * overlay row, which is the ORIGINAL program, not the worm. Default proposal: one "reported by the engine" row per range, above
 * the region rows. (2) This loads BOTH tabs, so opening the dialog still runs the shellcode finder for the hidden Shellcode tab. */
static void infection_once(struct object *ob)
{
	if (!ob->inf_data) {
		ob->inf_data = calloc(1, sizeof *ob->inf_data);
		if (ob->inf_data)
			dash_infect_load(ob, ob->inf_data);
	}
	if (!ob->shell_data) {
		ob->shell_data = calloc(1, sizeof *ob->shell_data);
		if (ob->shell_data)
			dash_shell_load(ob, ob->shell_data);
	}
}

struct dash_infect *dash_infect_get(struct object *ob)
{
	infection_once(ob);
	return ob->inf_data;
}

struct dash_shell *dash_shell_get(struct object *ob)
{
	infection_once(ob);
	return ob->shell_data;
}

void dash_drop(struct object *ob)
{
	if (ob->inf_data)
		free(ob->inf_data->row);
	free(ob->inf_data);
	ob->inf_data = NULL;
	if (ob->shell_data)
		free(ob->shell_data->row);
	free(ob->shell_data);
	ob->shell_data = NULL;
}

/* ---- the strip --------------------------------------------------------------------------------------------- */

/* The strip names the pages and carries no count. An empty page keeps its tab, so "this object imports nothing" stays
 * distinguishable from "no imports tab". An object read as text (KV_CAP_TEXT: a script, a text) has the Overview alone: the
 * four tables are a binary's layout and symbol tables and mean nothing for a script (owner, 2026-11-14); a script's strip is Overview and
 * Nucleo (owner, 2026-11-23; dash_tab_page says which page a tab is). A text's strip draws one label, so a click reaches no other page, and the dialog opens on the Overview (prop_show) and is modal, so the object cannot
 * change under a table page. */
uint32_t dash_tabs(const struct view *v, const struct object *ob, char lab[][32])
{
	static const char *const name[DASH_TABS] = { "Overview", "Segments", "Sections", "Imports", "Exports" };
	static const char *const inf[2] = { "Infected data", "Shellcode" };
	static const char *const script[DASH_SCRIPT_TABS] = { "Overview", "Nucleo" };
	const char *const *w = v->prop_inf ? inf : name;
	/* The Infection book shows its first tab alone: Shellcode is switched off (owner, 2026-11-19; bar_enabled BI_INFECTION). */
	uint32_t i, n = v->prop_inf ? 1u : DASH_TABS;

	if (!v->prop_inf && dash_is_script(ob)) {
		w = script;
		n = DASH_SCRIPT_TABS;
	} else if (!v->prop_inf && ob && kv_cap(ob->ctx.format, KV_CAP_TEXT))
		n = 1u;
	for (i = 0; i < n; i++)
		snprintf(lab[i], 32, "%s", w[i]);
	return n;
}

/* WHICH PAGE EACH TAB OF THE STRIP IS, the one table for both directions: a script's book is Overview and Nucleo (owner 2026-11-23); every other
 * book's tab k is the k-th page of its range (the Infection book from PROP_PG_INF_DATA). */
static const uint8_t script_page[DASH_SCRIPT_TABS] = { PROP_PG_OVERVIEW, PROP_PG_NUCLEO };

unsigned dash_tab_page(const struct view *v, const struct object *ob, unsigned tab)
{
	if (v->prop_inf)
		return tab + (unsigned)PROP_PG_INF_DATA;
	if (dash_is_script(ob))
		return tab < DASH_SCRIPT_TABS ? script_page[tab] : (unsigned)PROP_PG_COUNT;
	return tab;
}

int dash_page_tab(const struct view *v, const struct object *ob)
{
	unsigned k;

	if (v->prop_inf)
		return (int)v->prop_pg - (int)PROP_PG_INF_DATA;
	if (dash_is_script(ob)) {
		for (k = 0; k < DASH_SCRIPT_TABS; k++)
			if (script_page[k] == v->prop_pg)
				return (int)k;
		return -1;
	}
	return (int)v->prop_pg;
}

/* THE ONE COUNT TEXT of a dialog: the rows now visible out of all of them - "a-b of N lines" on the overview (the lines of
 * the page), "a-b of N items" on a table page (the rows of the table, after the filter), a bare "a-b of N" for a page that
 * names no unit. `first` is the 0-based first visible row and `shown` how many; nothing is cut mid-number (the dialog drops the
 * whole text when it does not fit). */
void dash_count_text(char *out, size_t cap, const char *unit, uint32_t first, uint32_t shown, uint32_t total)
{
	const char *sp = unit && unit[0] ? " " : "";

	if (!unit)
		unit = "";
	if (!total || !shown)
		snprintf(out, cap, "0 of %u%s%s", total, sp, unit);
	else
		snprintf(out, cap, "%u-%u of %u%s%s", first + 1u, first + shown, total, sp, unit);
}
