/*
 * thm_cipher - what is still ciphertext is said on the object that holds it, and an object whose
 * ciphertext an emulated run decrypted into a child is not reported Encrypted (THM-10).
 *
 * Owner, 2026-11-23: "da giai ma duoc thi con ghi encrypt cai gi?" Measured on two Themida samples
 * (fis_0D43BB34, vdr): the module recovered the loader into //0 and said "Encrypted" on the ROOT,
 * the interpreter then decrypted the program into //0//0, and the file still read "Encrypted
 * content". The module declares the program sections KOF_SECF_CIPHERTEXT on the child it makes; the
 * engine dropped that flag (objctx_child_sink.c, the region masks have no word for it), so the only
 * carrier was the module's word on the parent, which the walk reports before the child runs.
 *
 *   declared   a PE child whose second section is declared CIPHERTEXT, nothing run on it: the
 *              CHILD reads Encrypted and the root does not (RED on base: the flag was dropped,
 *              the child read clean).
 *   decrypted  the same child, emulated: its code rewrites every byte of the ciphertext section and
 *              returns. The child is not Encrypted (its content went into a child decrypted) and
 *              the image the run left is not either.
 *   partial    the run rewrites the first of the two pages only: the child is not Encrypted, the
 *              image the run left IS - the second page is still the same bytes, and it is the
 *              image that holds them (RED on base: the image read clean).
 *
 * Constructed bytes only (a 3-section PE64 with a filler "ciphertext"), the real kof_scan_walk over a
 * real file, the modules are C functions in a kof_module as in themida_limits.c.
 *
 * Why the old tests missed it: (a) no test declared KOF_SECF_CIPHERTEXT on a child - the sink line that
 * should have carried it was never executed with the flag set; the Themida module is the only producer
 * and its packs are not in the unit database.
 *
 * MUTATION CHECK (measured): dropping kid_declare_cipher fails declared and partial; dropping the
 * cipher_decrypted count (obj_encrypted reads the ranges alone) fails decrypted and partial; comparing
 * without skipping all-zero pages leaves decrypted green (the tail page here is not zero) - that rule is
 * pinned by `zero_tail`, a ciphertext section whose last page is zero fill and whose run rewrites only
 * the non-zero pages: nothing reads Encrypted.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/emu_harvest.h>
#include <kofmod/pe_reassemble.h>
#include <phenotype/emu_unpack.h>

static int failures;
static char root[256];
static char obj_path[512];

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

#define MAXOBJ 8u

struct seen {
	unsigned n;
	uint32_t broken[MAXOBJ];
	uint8_t  level[MAXOBJ];
};

static int on_object(const char *name, const void *bytes, uint64_t len,
		     const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)name; (void)bytes; (void)len;
	if (s->n < MAXOBJ) {
		s->broken[s->n] = res->broken;
		s->level[s->n] = res->level;
	}
	s->n++;
	return 0;
}

/* ---- the constructed PE: .text (code), .data (the "ciphertext", two pages), .rsrc (plain) ---- */

#define PE_BASE 0x0000000140000000ull
#define PE_HDR  0x400u
#define RVA_TXT 0x1000u
#define RVA_CT  0x2000u
#define CT_LEN  0x2000u
#define RVA_RS  0x4000u
#define SEC_LEN 0x1000u
#define F_TXT   PE_HDR
#define F_CT    (PE_HDR + SEC_LEN)
#define F_RS    (F_CT + CT_LEN)
#define F_LEN   (F_RS + SEC_LEN)

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }

static void sec(uint8_t *s, const char *name, uint32_t rva, uint32_t len, uint32_t off, uint32_t ch)
{
	memcpy(s, name, strlen(name));
	w32(s + 8, len); w32(s + 12, rva); w32(s + 16, len); w32(s + 20, off); w32(s + 36, ch);
}

/* `rewrite` bytes of the ciphertext section from its start are written by the code, then it returns;
 * the last `zero_tail` bytes of the section are zero fill in the file. */
static void pe_build(uint8_t *f, uint32_t rewrite, uint32_t zero_tail)
{
	uint8_t *nt, *o, *c;
	unsigned i = 0, k;

	memset(f, 0, F_LEN);
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x8664); w16(nt + 6, 3); w16(nt + 20, 0xF0); w16(nt + 22, 0x0022);
	o = nt + 24;
	w16(o, 0x20b); w32(o + 16, RVA_TXT); w64(o + 24, PE_BASE); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, RVA_RS + SEC_LEN); w32(o + 60, PE_HDR); w16(o + 68, 3); w32(o + 108, 16);
	sec(o + 0xF0,      ".text", RVA_TXT, SEC_LEN, F_TXT, 0xE0000020u);
	sec(o + 0xF0 + 40, ".data", RVA_CT,  CT_LEN,  F_CT,  0xC0000040u);
	sec(o + 0xF0 + 80, ".rsrc", RVA_RS,  SEC_LEN, F_RS,  0x40000040u);
	c = f + F_TXT;
	if (rewrite) {
		c[i++] = 0x48; c[i++] = 0xBF; w64(c + i, PE_BASE + RVA_CT); i += 8;   /* mov rdi, ct */
		c[i++] = 0xB9; w32(c + i, rewrite); i += 4;                       /* mov ecx, n */
		c[i++] = 0xB0; c[i++] = 0x5A;                                     /* mov al, 0x5a */
		c[i++] = 0xF3; c[i++] = 0xAA;                                     /* rep stosb */
	}
	c[i++] = 0xC3;                                                            /* ret */
	/* the "ciphertext": every byte non-zero and none 0x5a, so a rewrite always changes a page */
	for (k = 0; k < CT_LEN - zero_tail; k++)
		f[F_CT + k] = (uint8_t)(0x80u | ((k * 37u + 11u) & 0x7fu));
	for (k = 0; k < SEC_LEN; k++)
		f[F_RS + k] = (uint8_t)"resource "[k % 9u];
}

/* ---- the modules ---- */

static unsigned calls;
static int want_run, made_child, emu_made;

/*
 * The root: an image child of the same layout, the way bases/unp/themida_pe.c makes one - lay the
 * sections out, copy each, then say again what each is, the second section CIPHERTEXT. The child:
 * emulated when the case asks for it. Anything deeper: nothing.
 */
static void mod_cipher(const struct kof_obj_ctx *ctx)
{
	static const struct { const char *name; uint32_t rva, len, off, flags; } t[3] = {
		{ ".text", RVA_TXT, SEC_LEN, F_TXT, KOF_SECF_CODE },
		{ ".data", RVA_CT,  CT_LEN,  F_CT,  KOF_SECF_DATA | KOF_SECF_CIPHERTEXT },
		{ ".rsrc", RVA_RS,  SEC_LEN, F_RS,  KOF_SECF_DATA },
	};
	unsigned k;

	calls++;
	if (calls == 2u && want_run) {
		emu_made = (int)eh_fold(ctx, kgenome_emu_ask_run(1));
		return;
	}
	if (calls != 1u)
		return;
	for (k = 0; k < 3u; k++)
		if (kof_rebuild_section(&(struct kof_rebuild_section_req){ t[k].name, t[k].rva, t[k].len,
				KOF_REBUILD_PERM_R | KOF_REBUILD_PERM_W | KOF_REBUILD_PERM_X, KOF_SECF_DATA | KOF_SECF_READ }) < 0)
			return;
	if (!kof_rebuild_image())
		return;
	kof_rebuild_entry_point(RVA_TXT);
	for (k = 0; k < 3u; k++)
		if (!kof_rebuild_at(t[k].rva) || !pei_copy(ctx, t[k].off, t[k].len))
			return;
	for (k = 0; k < 3u; k++)
		if (kof_rebuild_section(&(struct kof_rebuild_section_req){ t[k].name, t[k].rva, t[k].len,
				KOF_REBUILD_PERM_R | KOF_REBUILD_PERM_W | KOF_REBUILD_PERM_X, t[k].flags | KOF_SECF_READ }) < 0)
			return;
	made_child = kof_rebuild_done() != 0;
}

static void run_case(uint32_t rewrite, uint32_t zero_tail, int run, struct seen *out)
{
	static uint8_t pe[F_LEN];
	struct kof_engine eng;
	struct kof_module m[1];
	struct kof_scan_option opt;
	struct kof_scanner *sc;
	FILE *f;

	pe_build(pe, rewrite, zero_tail);
	f = fopen(obj_path, "wb");
	if (!f) {
		ck(0, "fixture written");
		return;
	}
	fwrite(pe, 1, sizeof pe, f);
	fclose(f);
	memset(&eng, 0, sizeof eng);
	memset(m, 0, sizeof m);
	memset(out, 0, sizeof *out);
	memset(&opt, 0, sizeof opt);
	opt.heur_level = 2;
	m[0].fn = mod_cipher;
	m[0].step = KOF_ANALYZE_UNPACK;
	eng.unp = m;
	eng.n_unp = 1;
	calls = 0;
	made_child = emu_made = 0;
	want_run = run;
	sc = kof_scan_new(&eng);
	if (!sc) {
		ck(0, "scanner made");
		return;
	}
	kof_scan_walk(sc, obj_path, &opt, on_object, out);
	kof_scan_free(sc);
}

int main(void);
int main(void)
{
	struct seen s;

	snprintf(root, sizeof root, "build/kof_thmcipher_XXXXXX");
	if (!mkdtemp(root)) {
		printf("thm_cipher: cannot make a work directory\n");
		return 1;
	}
	snprintf(obj_path, sizeof obj_path, "%s/obj", root);

	run_case(0, 0, 0, &s);
	ck(made_child && s.n == 2u, "declared: fixture: the module made the image child (2 objects)");
	ck(s.n >= 1u && s.broken[0] == 0u, "declared: the root, opened into the child, is not Encrypted");
	ck(s.n >= 2u && s.broken[1] == KOF_BROKEN_ENCRYPTED, "declared: the child that holds the ciphertext reads Encrypted");

	run_case(CT_LEN, 0, 1, &s);
	ck(made_child && emu_made >= 1 && s.n >= 3u, "decrypted: fixture: the run's image is a child (3 objects)");
	ck(s.n >= 2u && s.broken[1] != KOF_BROKEN_ENCRYPTED, "decrypted: the child whose ciphertext the run rewrote is not Encrypted");
	ck(s.n >= 3u && s.broken[2] != KOF_BROKEN_ENCRYPTED, "decrypted: the run's image holds no ciphertext and is not Encrypted");
	ck(s.n >= 1u && s.broken[0] == 0u, "decrypted: the root is not Encrypted");

	run_case(0x1000u, 0, 1, &s);
	ck(made_child && emu_made >= 1 && s.n >= 3u, "partial: fixture: the run's image is a child (3 objects)");
	ck(s.n >= 2u && s.broken[1] != KOF_BROKEN_ENCRYPTED, "partial: the child, decrypted in part into its child, is not Encrypted");
	ck(s.n >= 3u && s.broken[2] == KOF_BROKEN_ENCRYPTED, "partial: the image still holding the unchanged page reads Encrypted");

	run_case(0x1000u, 0x1000u, 1, &s);
	ck(made_child && emu_made >= 1 && s.n >= 3u, "zero_tail: fixture: the run's image is a child (3 objects)");
	ck(s.n >= 3u && s.broken[2] != KOF_BROKEN_ENCRYPTED, "zero_tail: a page that is zero fill was never ciphertext");

	unlink(obj_path);
	rmdir(root);
	printf("thm cipher: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
