/*
 * pesec_view_image.c - the engine publishes the image description it holds for a PE or an ELF, a normalised
 * view's included (kof_result.image, PESEC-D1 / NV-1B).
 *
 * THE DEFECT. The viewer's Layout and Infection tables said of a normalised view of a PE or an ELF "this object is
 * not a parsed ELF or PE": the engine read the view with its parent's description moved through the view's offmap
 * (scan_norm.c, kgenome_pe_info_remap / kgenome_elf_info_remap) and published none of it, and a parse of the view's
 * own bytes describes the PARENT (the header is kept byte for byte). Measured on filedata_1 (Delphi PE32, 11 sections):
 * the view //0:norm, 2962084 bytes, showed no section. The fix publishes the engine's description on the result and
 * the viewer reads it (kv_collect.c); this test holds the engine's half, kx_dashdata the viewer's, tests/tui the screen.
 *
 * Built bytes, an x86 PE32 and an x86-64 ELF each with a run of UTF-16 text (in .idata's bytes; between .text and .symtab),
 * which the normaliser narrows to half, so every section after it moves:
 *   R  the root's result carries its description: format, length (sizeof the lib's struct), the entry.
 *   V  the view's result carries one too, of the parent's format and length.
 *   E  the oracle is the bytes, not the description: the view's bytes at its published entry offset are the parent's
 *      bytes at the parent's entry, and a code section (whose bytes the normaliser keeps) starts in the view at an offset
 *      holding the parent section's first bytes; every section stays in the view and in order, and one at least moved.
 *      A copy of the parent's description (no remap) fails E: the header's zero runs are collapsed, so even .text moves.
 *   P  the published description is not a parse of the view's bytes: that parse places a moved section where the
 *      parent had it, and the published one does not.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include <kofmod/kofsig.h>             /* KOF_FMT_* */
#include "../lib/genome/hk.h"
#include <genotype/image/pe_image.h>
#include <genotype/image/elf_image.h>
#include "../info_itab.h"

#define GROW  0x1400u           /* bytes of UTF-16 text (a view is made of an object of 4 KB and more) */

struct seen {
	uint8_t  root_fmt, view_fmt;
	uint32_t root_len, view_len_img;
	const void *root_img;
	/* the engine's view is valid for the callback and so are its tables: what is kept is a PACK of it (the view and its tables in one block) */
	uint64_t view_img[(sizeof(struct kgenome_elf_info) + KGENOME_ELF_TABS_MAX_BYTES) / sizeof(uint64_t) + 1u];
	uint64_t view_pack;
	uint64_t view_entry, root_entry;
	uint8_t *view;
	uint64_t view_n;
	unsigned views;
	int      root_has;
};

static struct seen S;

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *r, void *user)
{
	(void)user;
	if (!strchr(name, '/')) {
		S.root_has = r->image != NULL;
		S.root_fmt = r->image_fmt;
		S.root_len = r->image_len;
		S.root_entry = r->image_entry_off;
	} else if (r->level == KOF_LEVEL_NORMALIZE) {
		S.views++;
		S.view_fmt = r->image_fmt;
		S.view_len_img = r->image_len;
		S.view_entry = r->image_entry_off;
		S.view_pack = !r->image ? 0u : r->image_fmt == KOF_FMT_PE ? kgenome_pe_info_pack(r->image, S.view_img, sizeof S.view_img)
							       : kgenome_elf_info_pack(r->image, S.view_img, sizeof S.view_img);
		free(S.view);
		S.view = malloc(len);
		if (S.view)
			memcpy(S.view, bytes, len);
		S.view_n = len;
	}
	return 0;
}

static void scan(struct kof_engine *eng, const uint8_t *b, uint32_t n)
{
	struct kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option opt;

	free(S.view);
	memset(&S, 0, sizeof S);
	CK(sc != NULL);
	if (!sc)
		return;
	memset(&opt, 0, sizeof opt);
	opt.max_object_depth = 4;
	opt.heur_level = KOF_HEUR_LEVEL_MAX;
	opt.emu_use = KOF_EMU_NEVER;
	opt.reader = 1;                 /* a caller that looks at the objects: the view is made whatever the pack reads */
	kscan_bytes(sc, b, n, "x", &opt, on_object, NULL);
	kscan_free(sc);
}

/* Does the view hold, at `at`, the parent's first `k` bytes from `from`? */
static int same_start(const uint8_t *parent, uint64_t from, uint64_t at, uint32_t k)
{
	return S.view && at + k <= S.view_n && memcmp(S.view + at, parent + from, k) == 0;
}

/* ---- PE32: .idata carries GROW bytes of UTF-16 text after its imports; .reloc after it moves ----------------------------- */
static uint8_t PEB[0x4000];

/* GROW bytes of UTF-16LE text: what the normaliser narrows to half, so every byte after it moves. */
static void wide_text(uint8_t *at, uint32_t grow)
{
	static const char t[] = "a normalised view keeps its parent's header ";
	uint32_t i;

	for (i = 0; i + 1u < grow; i += 2u) {
		at[i] = (uint8_t)t[(i / 2u) % (sizeof t - 1u)];
		at[i + 1u] = 0;
	}
}

static uint32_t make_pe(void)
{
	static struct hk_pe p;
	uint32_t n, sec, cut;

	hk_pe(&p, 0);
	cut = p.idata_off + 0x200u;             /* the end of .idata's bytes */
	n = p.n + GROW;
	memset(PEB, 0, sizeof PEB);
	memcpy(PEB, p.b, cut);
	wide_text(PEB + cut, GROW);
	memcpy(PEB + cut + GROW, p.b + cut, p.n - cut);
	sec = p.sec;
	hk_w(PEB + sec + 40u + 16u, 0x200u + GROW, 4, 0);       /* .idata SizeOfRawData (its VirtualSize stays) */
	hk_w(PEB + sec + 80u + 20u, p.reloc_off + GROW, 4, 0);  /* .reloc PointerToRawData */
	return n;
}

static void pe_case(struct kof_engine *eng)
{
	uint32_t n = make_pe(), i;
	struct kgenome_pe_info parent, viewparse;
	itab_pe(&parent);
	itab_pe(&viewparse);
	struct kgenome_pe_info pubv;
	const struct kgenome_pe_info *pub = &pubv;
	struct kgenome_obj o;
	int moved = 0;

	memset(&parent, 0, sizeof parent); itab_pe(&parent);
	memset(&o, 0, sizeof o);
	CK(kgenome_pe_image_parse(kof_buf_make(PEB, n), itab_pe(&parent), &o));
	scan(eng, PEB, n);
	CK(kgenome_pe_info_unpack(&pubv, S.view_img, S.view_pack));      /* read in place: the tables are the pack's */
	printf("  PE: root image %d fmt %u len %u; views %u, view %llu of %u bytes, image fmt %u len %u entry 0x%llx\n", S.root_has,
	       S.root_fmt, S.root_len, S.views, (unsigned long long)S.view_n, n, S.view_fmt, S.view_len_img,
	       (unsigned long long)S.view_entry);
	/* R */
	CK(S.root_has && S.root_fmt == KOF_FMT_PE && S.root_len == sizeof(struct kgenome_pe_info) && S.root_entry == o.entry_off);
	/* V */
	CK(S.views == 1u && S.view_n < n);
	CK(S.view_fmt == KOF_FMT_PE && S.view_len_img == sizeof(struct kgenome_pe_info));
	if (S.view_len_img != sizeof(struct kgenome_pe_info))
		return;
	/* E */
	CK(S.view_entry != KGENOME_NA && same_start(PEB, o.entry_off, S.view_entry, 4));
	CK(pub->sec_count == parent.sec_count);
	for (i = 0; i < parent.sec_count && i < pub->sec_count; i++) {
		if (!parent.sec[i].file_size)
			continue;
		if (parent.sec[i].characteristics & 0x20000020u)        /* code: the normaliser keeps its bytes */
			CK(same_start(PEB, parent.sec[i].file_off, pub->sec[i].file_off, 8));
		CK(!i || pub->sec[i].file_off >= pub->sec[i - 1u].file_off);
		CK(pub->sec[i].file_off + pub->sec[i].file_size <= S.view_n);
		moved += pub->sec[i].file_off != parent.sec[i].file_off;
	}
	CK(moved >= 1);
	/* P */
	memset(&viewparse, 0, sizeof viewparse); itab_pe(&viewparse);
	memset(&o, 0, sizeof o);
	if (S.view && kgenome_pe_image_parse(kof_buf_make(S.view, S.view_n), itab_pe(&viewparse), &o))
		CK(viewparse.sec[parent.sec_count - 1u].file_off != pub->sec[parent.sec_count - 1u].file_off);
}

/* ---- ELF64: GROW bytes of UTF-16 text between .text and .symtab, everything after them moved -------------------------- */
static uint8_t ELB[HK_ELF_MAX + GROW];

static uint32_t make_elf(void)
{
	static struct hk_elf e;
	uint32_t n, i, cut;

	hk_elf(&e, 1, 0, 0);
	cut = e.text + 32u;
	n = e.n + GROW;
	memset(ELB, 0, sizeof ELB);
	memcpy(ELB, e.b, cut);
	wide_text(ELB + cut, GROW);
	memcpy(ELB + cut + GROW, e.b + cut, e.n - cut);
	/* e_shoff, the PT_LOAD's sizes, and every section header's offset past the text */
	hk_w(ELB + 40, e.sh + GROW, 8, 0);
	hk_w(ELB + e.ph + 32, n, 8, 0);
	hk_w(ELB + e.ph + 40, n + 0x100u, 8, 0);
	for (i = 1; i < 6; i++) {
		uint8_t *s = ELB + e.sh + GROW + i * e.sh_ent;
		uint64_t off = hk_r(s + 24, 8, 0);

		if (off > e.text)
			hk_w(s + 24, off + GROW, 8, 0);
	}
	return n;
}

static void elf_case(struct kof_engine *eng)
{
	uint32_t n = make_elf(), i;
	struct kgenome_elf_info parent, viewparse;
	itab_elf(&parent);
	itab_elf(&viewparse);
	struct kgenome_elf_info pube;
	const struct kgenome_elf_info *pub;
	struct kgenome_obj o;
	int moved = 0;

	memset(&parent, 0, sizeof parent); itab_elf(&parent);
	memset(&o, 0, sizeof o);
	CK(kgenome_elf_image_parse(kof_buf_make(ELB, n), itab_elf(&parent), &o));
	scan(eng, ELB, n);
	CK(kgenome_elf_info_unpack(&pube, S.view_img, S.view_pack));
	pub = &pube;
	printf("  ELF: root image %d fmt %u len %u; views %u, view %llu of %u bytes, image fmt %u len %u entry 0x%llx\n", S.root_has,
	       S.root_fmt, S.root_len, S.views, (unsigned long long)S.view_n, n, S.view_fmt, S.view_len_img,
	       (unsigned long long)S.view_entry);
	CK(S.root_has && S.root_fmt == KOF_FMT_ELF && S.root_len == sizeof(struct kgenome_elf_info) && S.root_entry == o.entry_off);
	CK(S.views == 1u && S.view_n < n);
	CK(S.view_fmt == KOF_FMT_ELF && S.view_len_img == sizeof(struct kgenome_elf_info));
	if (S.view_len_img != sizeof(struct kgenome_elf_info))
		return;
	CK(S.view_entry != KGENOME_NA && same_start(ELB, o.entry_off, S.view_entry, 4));
	CK(pub->sec_count == parent.sec_count && pub->seg_count == parent.seg_count);
	for (i = 0; i < parent.sec_count && i < pub->sec_count; i++) {
		if (!parent.sec[i].file_size || parent.sec[i].type == 8u /* NOBITS */)
			continue;
		if (parent.sec[i].flags & 4u)                           /* SHF_EXECINSTR: the normaliser keeps its bytes */
			CK(same_start(ELB, parent.sec[i].file_off, pub->sec[i].file_off, 4));
		CK(i < 2u || pub->sec[i].file_off >= pub->sec[i - 1u].file_off);
		CK(pub->sec[i].file_off + pub->sec[i].file_size <= S.view_n);
		moved += pub->sec[i].file_off != parent.sec[i].file_off;
	}
	CK(moved >= 1);
	memset(&viewparse, 0, sizeof viewparse); itab_elf(&viewparse);
	memset(&o, 0, sizeof o);
	if (S.view && kgenome_elf_image_parse(kof_buf_make(S.view, S.view_n), itab_elf(&viewparse), &o))
		CK(viewparse.sec[parent.sec_count - 1u].file_off != pub->sec[parent.sec_count - 1u].file_off);
}

int main(int argc, char **argv)
{
	struct kof_engine *eng = keng_open("build/release/databases");

	hk_args(argc, argv);
	CK(eng != NULL);
	if (!eng) {
		printf("pesec_view_image: no release database (build it with make)\n");
		return 1;
	}
	pe_case(eng);
	elf_case(eng);
	free(S.view);
	keng_close(eng);
	printf("pesec_view_image: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
