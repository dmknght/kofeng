/*
 * pe_export_dir - the two walks of a PE's export directory read its header through ONE reader (pe_private.h, kgenome_pe_expdir_read; PIPE-4b,
 * 2026-12-06), and neither walk's answer moved.
 *
 * DIFFERENTIAL. old_fntab_pe_export and old_pe_exports below are the two walks AS THEY WERE before the reader (snap_pipe28: offsets 20/28 written in
 * fntab_pe_export.c, 24/28/32/36 as names in pe_image.c), kept verbatim as the oracle. Every fixture is read by the old and the new walk and the whole
 * answer is compared: the table strategy's entries (off, value, shndx, source), n, n_bad, partial and status; the name walk's (name offset, RVA)
 * sequence, its count and its status. The fixtures are built in memory (fntab_pe_kit.h) and attack the header: cut at every length from 0 to 48
 * bytes past its start, AddressOfFunctions outside the file or resolving nowhere, NumberOfFunctions 0 / 1 / near 2^32, NumberOfNames past the cap,
 * forwarders, RVA 0 entries, a directory RVA that resolves nowhere or is 0, a name or ordinal table outside the file, and 20000 seeded mutations of
 * the header's 40 bytes. A mutant of the reader (an offset moved by 4) fails rows here: shown when the test was written.
 *
 * Why the old tests missed nothing here: this is a refactor with no defect; the old rows (fntab_pe.c t_exports, pe_export_sym_flags) pin each walk
 * on one well-formed table, (b) without a cut header or a hostile count.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kgenome.h>
#include <genotype/image/fntab.h>
#include <genotype/image/fntab_private.h>
#include <genotype/image/pe_image.h>
#include "fntab_pe_kit.h"

/* ---- the oracle: the two walks before the shared reader, verbatim but for their names ---- */

static void old_fntab_pe_export(kof_buf file, const struct kgenome_pe_info *p, struct kgenome_fntab_list *out)
{
	const struct kgenome_pe_dir *d;
	uint64_t dir, eat, i, n;
	uint32_t nfun, aof;

	if (!file.p || !p || !p->valid)
		return;
	d = &p->dir[KGENOME_PE_DIR_EXPORT];
	if (!d->rva || !d->size)
		return;
	dir = kgenome_pe_rva_to_off(p, d->rva);
	if (dir == KGENOME_BROKEN || dir >= file.n || file.n - dir < 40u)
		return;
	if (!kof_rd_u32(file, dir + 20u, 0, &nfun) || !kof_rd_u32(file, dir + 28u, 0, &aof) || !nfun || !aof)
		return;
	eat = kgenome_pe_rva_to_off(p, aof);
	if (eat == KGENOME_BROKEN || eat >= file.n)
		return;
	n = nfun;
	if (n > (file.n - eat) / 4u)
		n = (file.n - eat) / 4u;
	for (i = 0; i < n; i++) {
		uint32_t rva;
		uint64_t off, end;
		struct kgenome_func f;

		if (!kof_rd_u32(file, eat + i * 4u, 0, &rva))
			break;
		if (!rva)
			continue;
		if (kgenome_pe_export_is_forwarder(p, rva)) {
			out->n_bad++;
			continue;
		}
		if (!kgenome_fntab_pe_code_rva(p, file, rva, &off, &end)) {
			out->n_bad++;
			continue;
		}
		memset(&f, 0, sizeof f);
		f.off = off;
		f.value = rva;
		f.shndx = 0xffffu;
		f.source = KGENOME_FN_S_EXPORT;
		if (!kgenome_fntab_list_add(out, &f))
			return;
	}
}

#define EXP_N_NAMES      24u
#define EXP_FUNCS        28u
#define EXP_NAMES        32u
#define EXP_ORDS         36u

static uint32_t old_pe_exports(kof_buf f, const struct kgenome_pe_info *p, kgenome_pe_export_fn fn, void *user, enum kgenome_status *status)
{
	uint64_t d, t_names, t_ords, t_funcs;
	uint32_t n_names = 0, a_names = 0, a_ords = 0, a_funcs = 0, i, n = 0;

	if (status)
		*status = KGENOME_OK;
	if (!f.p || !p || !p->valid || !fn)
		return 0;
	d = kgenome_pe_rva_to_off(p, p->dir[KGENOME_PE_DIR_EXPORT].rva);
	if (!p->dir[KGENOME_PE_DIR_EXPORT].rva || !d || d >= f.n)
		return 0;
	if (!kof_rd_u32(f, d + EXP_N_NAMES, 0, &n_names) ||
	    !kof_rd_u32(f, d + EXP_NAMES,   0, &a_names) ||
	    !kof_rd_u32(f, d + EXP_ORDS,    0, &a_ords)  ||
	    !kof_rd_u32(f, d + EXP_FUNCS,   0, &a_funcs))
		return 0;
	if (n_names > KGENOME_PE_IMPEXP_CAP) {
		n_names = KGENOME_PE_IMPEXP_CAP;
		if (status)
			*status = KGENOME_TRUNCATED;
	}
	t_names = a_names ? kgenome_pe_rva_to_off(p, a_names) : KGENOME_BROKEN;
	t_ords = a_ords ? kgenome_pe_rva_to_off(p, a_ords) : KGENOME_BROKEN;
	t_funcs = a_funcs ? kgenome_pe_rva_to_off(p, a_funcs) : KGENOME_BROKEN;
	if (t_names >= f.n)
		return 0;
	for (i = 0; i < n_names; i++) {
		uint64_t no = t_names + (uint64_t)i * 4u, name_off;
		uint32_t nrva = 0, frva = 0;
		uint16_t ord = 0;

		if (!kof_rd_u32(f, no, 0, &nrva))
			break;
		if (t_ords < f.n && t_funcs < f.n &&
		    kof_rd_u16(f, t_ords + (uint64_t)i * 2u, 0, &ord))
			(void)kof_rd_u32(f, t_funcs + (uint64_t)ord * 4u, 0, &frva);
		name_off = kgenome_pe_rva_to_off(p, nrva);
		if (name_off == KGENOME_BROKEN)
			continue;
		n++;
		if (!fn(user, name_off, frva))
			break;
	}
	return n;
}

/* ---- the comparison ---- */

struct seq { uint64_t h; uint32_t n; };

static int on_name(void *user, uint64_t nameoff, uint32_t rva)
{
	struct seq *s = user;

	s->h = (s->h ^ nameoff) * 1099511628211ull;
	s->h = (s->h ^ rva) * 1099511628211ull;
	s->n++;
	return 1;
}

static unsigned rows, diffs;

static void same(const char *what, const uint8_t *b, uint64_t n, const struct kgenome_pe_info *info)
{
	const kof_buf f = kof_buf_make(b, n);
	struct kgenome_fntab_list lo, ln;
	struct seq so = { 1469598103934665603ull, 0 }, sn = { 1469598103934665603ull, 0 };
	enum kgenome_status sto = KGENOME_OK, stn = KGENOME_OK;
	uint32_t ro, rn, i;
	int ok;

	memset(&lo, 0, sizeof lo);
	memset(&ln, 0, sizeof ln);
	old_fntab_pe_export(f, info, &lo);
	kgenome_fntab_pe_export(f, info, &ln);
	ok = lo.n == ln.n && lo.n_bad == ln.n_bad && lo.partial == ln.partial && lo.status == ln.status;
	for (i = 0; ok && i < lo.n; i++)
		ok = lo.v[i].off == ln.v[i].off && lo.v[i].value == ln.v[i].value && lo.v[i].shndx == ln.v[i].shndx && lo.v[i].source == ln.v[i].source;
	ro = old_pe_exports(f, info, on_name, &so, &sto);
	rn = kgenome_pe_exports(f, info, on_name, &sn, &stn);
	ok = ok && ro == rn && sto == stn && so.n == sn.n && so.h == sn.h;
	rows++;
	if (!ok) {
		diffs++;
		if (diffs <= 20)
			printf("  DIFF %s (file %llu bytes): table n %u/%u bad %u/%u; names %u/%u st %d/%d\n", what, (unsigned long long)n,
			       lo.n, ln.n, lo.n_bad, ln.n_bad, ro, rn, (int)sto, (int)stn);
	}
	kgenome_fntab_list_free(&lo);
	kgenome_fntab_list_free(&ln);
}

/* A DLL with .text and .edata: four EAT entries (code, code by ordinal, a forwarder, data), one RVA 0, three names. The directory at .edata's start. */
struct img { struct pb p; struct kgenome_pe_info info; struct kgenome_obj obj; uint32_t x; int ok; };

static void img_make(struct img *m)
{
	uint8_t *c;
	uint32_t t0;

	memset(m, 0, sizeof *m);
	pb_init(&m->p, 0x4000, 0, 0x14c);
	t0 = pb_sec(&m->p, ".text", 0x1000, 0x200, 0x200, CH_CODE);
	pb_sec(&m->p, ".edata", 0x2000, 0x200, 0x200, CH_RDATA);
	pb_entry(&m->p, 0);
	c = m->p.b + t0;
	memset(c, 0xcc, 0x60);
	memcpy(c, "\x55\x8b\xec\x5d\xc3", 5);
	memcpy(c + 0x20, "\x33\xc0\xc3", 3);
	m->x = off_of(&m->p, 0x2000);
	w(m->p.b + m->x + 20, 5, 4);                    /* NumberOfFunctions */
	w(m->p.b + m->x + 24, 3, 4);                    /* NumberOfNames */
	w(m->p.b + m->x + 28, 0x2040, 4);               /* AddressOfFunctions */
	w(m->p.b + m->x + 32, 0x2080, 4);               /* AddressOfNames */
	w(m->p.b + m->x + 36, 0x20a0, 4);               /* AddressOfNameOrdinals */
	w(m->p.b + m->x + 0x40, 0x1000, 4);
	w(m->p.b + m->x + 0x44, 0x1020, 4);
	w(m->p.b + m->x + 0x48, 0x2010, 4);             /* forwarder: inside the directory */
	w(m->p.b + m->x + 0x4c, 0x2100, 4);             /* data */
	w(m->p.b + m->x + 0x50, 0, 4);                  /* unused ordinal */
	w(m->p.b + m->x + 0x80, 0x20c0, 4);
	w(m->p.b + m->x + 0x84, 0x20c8, 4);
	w(m->p.b + m->x + 0x88, 0x20d0, 4);
	w(m->p.b + m->x + 0xa0, 0, 2);
	w(m->p.b + m->x + 0xa2, 2, 2);
	w(m->p.b + m->x + 0xa4, 3, 2);
	memcpy(m->p.b + m->x + 0xc0, "one\0two\0three", 14);
	pb_dir(&m->p, KGENOME_PE_DIR_EXPORT, 0x2000, 0x60);
	pb_done(&m->p);
	m->ok = kgenome_pe_image_parse(kof_buf_make(m->p.b, m->p.n), itab_pe(&m->info), &m->obj);
}

static void reparse(struct img *m)
{
	m->ok = kgenome_pe_image_parse(kof_buf_make(m->p.b, m->p.n), itab_pe(&m->info), &m->obj);
}

static void img_free(struct img *m)
{
	free(m->p.b);           /* (the info's tables are the test kit's, held per address for the process: info_itab.h) */
}

static void t_cuts(void)
{
	struct img m;
	uint32_t k;

	img_make(&m);
	CK(m.ok);
	same("base", m.p.b, m.p.n, &m.info);
	for (k = 0; k <= 48u; k++) {
		char nm[48];

		snprintf(nm, sizeof nm, "header cut at %u", k);
		same(nm, m.p.b, m.x + k, &m.info);
	}
	img_free(&m);
}

static void t_fields(void)
{
	static const struct { unsigned at; uint32_t v; const char *what; } row[] = {
		{ 28, 0x7ff000, "AddressOfFunctions resolves nowhere" },
		{ 28, 0x21fc, "AddressOfFunctions at .edata's last word" },
		{ 28, 0, "AddressOfFunctions 0" },
		{ 20, 0, "NumberOfFunctions 0" },
		{ 20, 1, "NumberOfFunctions 1" },
		{ 20, 0xffffffffu, "NumberOfFunctions 2^32-1" },
		{ 20, 0xfffffffeu, "NumberOfFunctions 2^32-2" },
		{ 20, 0x80000000u, "NumberOfFunctions 2^31" },
		{ 20, 0x40000001u, "NumberOfFunctions 2^30+1" },
		{ 24, 0xffffffffu, "NumberOfNames 2^32-1" },
		{ 24, KGENOME_PE_IMPEXP_CAP + 1u, "NumberOfNames cap+1" },
		{ 24, 0, "NumberOfNames 0" },
		{ 32, 0x7ff000, "AddressOfNames resolves nowhere" },
		{ 32, 0, "AddressOfNames 0" },
		{ 36, 0x7ff000, "AddressOfNameOrdinals resolves nowhere" },
		{ 36, 0, "AddressOfNameOrdinals 0" },
		{ 0xa2, 0xffff, "an ordinal past the address table" },
		{ 0x40, 0x2000, "an entry at the directory itself (forwarder)" },
		{ 0x40, 0x1fff, "an entry one byte before the code" },
	};
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		struct img m;

		img_make(&m);
		w(m.p.b + m.x + row[i].at, row[i].v, row[i].at == 0xa2 ? 2u : 4u);
		same(row[i].what, m.p.b, m.p.n, &m.info);
		same(row[i].what, m.p.b, m.x + 40u, &m.info);           /* and with nothing after the header */
		img_free(&m);
	}
}

static void t_dir(void)
{
	static const struct { uint32_t rva, size; const char *what; } row[] = {
		{ 0, 0x60, "directory RVA 0" },
		{ 0x2000, 0, "directory size 0" },
		{ 0x7ff000, 0x60, "directory resolves nowhere" },
		{ 0x21e0, 0x60, "directory at .edata's last 32 bytes" },
		{ 0x21d8, 0x60, "directory at .edata's last 40 bytes" },
		{ 0x1000, 0x60, "directory over the code" },
	};
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		struct img m;

		img_make(&m);
		pb_dir(&m.p, KGENOME_PE_DIR_EXPORT, row[i].rva, row[i].size);
		reparse(&m);
		same(row[i].what, m.p.b, m.p.n, &m.info);
		img_free(&m);
	}
}

/* 20000 seeded mutations of the header's 40 bytes (and the first EAT words), each read whole and cut. */
static void t_mutants(void)
{
	struct img m;
	uint8_t keep[0x60];
	uint64_t r = 0x9e3779b97f4a7c15ull;
	unsigned it;

	img_make(&m);
	memcpy(keep, m.p.b + m.x, sizeof keep);
	for (it = 0; it < 20000u; it++) {
		unsigned k, nmut;

		memcpy(m.p.b + m.x, keep, sizeof keep);
		r = r * 6364136223846793005ull + 1442695040888963407ull;
		nmut = 1u + (unsigned)(r >> 60);
		for (k = 0; k < nmut; k++) {
			r = r * 6364136223846793005ull + 1442695040888963407ull;
			if (r >> 63)
				m.p.b[m.x + (r >> 32) % sizeof keep] = (uint8_t)(r >> 8);
			else
				w(m.p.b + m.x + 20u + 4u * (unsigned)((r >> 32) % 5u), (r >> 40) & 1u ? (uint32_t)(r >> 8) : (uint32_t)((r >> 8) & 0x3fff), 4);
		}
		same("mutant", m.p.b, m.p.n, &m.info);
		same("mutant cut", m.p.b, m.x + (unsigned)((r >> 16) % 49u), &m.info);
	}
	img_free(&m);
}

int main(void)
{
	t_cuts();
	t_fields();
	t_dir();
	t_mutants();
	CK(diffs == 0);
	printf("pe_export_dir: %u rows, %u differ, %d failures\n", rows, diffs, fails);
	return fails ? 1 : 0;
}
