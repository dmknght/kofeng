/*
 * kx_unppin.c - the defects of the viewer's Unpack button and of what it produces (unpbug, 2026-11-29), PINNED: every row
 * asserts today's WRONG behaviour, carries the id of the defect comment above the sink, and says the right behaviour
 * beside it, so the patch that fixes a sink flips its row in the same change. Constructed bytes only (no sample).
 *
 * The viewer's own functions (emu_here, view_explain, the Blocks row drawing) need the whole viewer state and are not linked
 * here; each row drives the engine calls those functions make, with the options they pass, and asserts on the answers the
 * viewer then acts on. The viewer-side decision each row depends on is quoted from the sink.
 *
 *   UNP-1  a normalised view's bytes rescanned as a new file (emu_here on a NORMALIZE row): the parse of those bytes places
 *          CODE where the PARENT had it (the header is the parent's), not where the view declares it.
 *   UNP-2  a call into a written stub that RETURNS is a HANDOFF: the forced run stops there, never at the later handover
 *          into the program built in memory.
 *   UNP-4  that capture is the parent plus the stub's bytes as a SECTION, with e_entry in it and no PT_LOAD over it.
 *   UNP-3  the button's mode (KOF_EMU_ONLY) skips a static unpack module that opens the object under AUTO.
 *   UNP-5  (also LGE-2) the static child and the emulator child are both root//0, and the by-name lookup in the root's
 *          explain run (view_explain's kdet_run_find) answers with the STATIC child for the emulator one.
 *   FNC-1  a code piece inside a function (no `first`) is NAMED after the function by kof_unit_name, and the Blocks table
 *          gives a press target only to a row whose fn_len (first->len) is not 0: the name does nothing when pressed.
 *   LGE-1  an emulator child with no verdict: the root's run does not hold it and view_explain's fallback needs a verdict,
 *          so the viewer gets no lineage - while kscan_explain of its own bytes has links.
 *
 * Why the old tests missed them: UNP-1 (a) no test rescanned a view's bytes as a file (normalizer_engine.c scans parents);
 * UNP-2 (b) emu_routine_v2.c's handovers never returned (C1a, C1b jump once); UNP-4 (c) C1a checks the section and the
 * entry value, not that a segment covers the entry; UNP-3 (a) no test compared the button's mode with AUTO on an object a
 * static module opens; UNP-5 (a) no test put a static and an emulator child of one object side by side; LGE-1 (a) the
 * lineage tests explain files, never an emulator child through the viewer's lookup; FNC-1 (c) MTN-NAME-1's test checks the
 * piece's name, not that the row it names can be pressed.
 *
 * UNP-6 is not pinned: its cause is not known (a uclibc read of an address nothing explained), so no constructed bytes
 * reproduce it yet - see its comment in emu_run_private.h.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>

#include <kofeng.h>
#include "../../kofexamine/kofinspect.h"
#include <genotype/image/elf_types.h>
#include "normalizer_fx.h"
#include "analyzers/parsers/binaries/funcs.h"
#include <phenotype/diag_scan.h>
#include <phenotype/diag_walk_sig.h>

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }
static uint16_t ld16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t ld32(const uint8_t *p) { return (uint32_t)ld16(p) | (uint32_t)ld16(p + 2) << 16; }
static uint64_t ld64(const uint8_t *p) { return (uint64_t)ld32(p) | (uint64_t)ld32(p + 4) << 32; }

#define BASE 0x400000u
#define CODE 0x78u
#define MAPA 0x10000000ull
#define MAPB 0x10100000ull

/* ---- a small x86-64 emitter ---- */
struct asm_ { uint8_t *f; uint32_t p; };
static void B(struct asm_ *a, int n, ...)
{
	va_list ap;
	int i;

	va_start(ap, n);
	for (i = 0; i < n; i++)
		a->f[a->p++] = (uint8_t)va_arg(ap, int);
	va_end(ap);
}
static void I32(struct asm_ *a, uint32_t v) { put32(a->f + a->p, v); a->p += 4; }
static void I64(struct asm_ *a, uint64_t v) { put64(a->f + a->p, v); a->p += 8; }
static void mov_rdi(struct asm_ *a, uint64_t v) { B(a, 2, 0x48, 0xbf); I64(a, v); }
static void mov_rax(struct asm_ *a, uint64_t v) { B(a, 2, 0x48, 0xb8); I64(a, v); }
static void mov_esi(struct asm_ *a, uint32_t v) { B(a, 1, 0xbe); I32(a, v); }
static void mov_ecx(struct asm_ *a, uint32_t v) { B(a, 1, 0xb9); I32(a, v); }
static void lea_rsi(struct asm_ *a, uint32_t to) { B(a, 3, 0x48, 0x8d, 0x35); I32(a, to - (a->p + 4u)); }
/* mmap(addr, len, RW, PRIVATE|ANON|FIXED, -1, 0) */
static void mmap_fixed(struct asm_ *a, uint64_t at, uint32_t len)
{
	mov_rdi(a, at);
	mov_esi(a, len);
	B(a, 1, 0xba); I32(a, 3);
	B(a, 2, 0x41, 0xba); I32(a, 0x32);
	B(a, 7, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff);
	B(a, 3, 0x45, 0x31, 0xc9);
	B(a, 1, 0xb8); I32(a, 9);
	B(a, 2, 0x0f, 0x05);
}
static void exit_(struct asm_ *a) { B(a, 9, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05); }
/* rep movsb of n bytes from the image offset `src` to address `to` */
static void copy_to(struct asm_ *a, uint32_t src, uint64_t to, uint32_t n)
{
	lea_rsi(a, src);
	mov_rdi(a, to);
	mov_ecx(a, n);
	B(a, 2, 0xf3, 0xa4);
}
/* an in-place XOR layer over the bytes after it up to `close` (the emu_routine_v2.c shape) */
static uint32_t layer(struct asm_ *a, uint8_t key)
{
	static const uint8_t t[20] = { 0x48, 0x8d, 0x35, 0x0d, 0, 0, 0,  0xb9, 0, 0, 0, 0,
				       0x80, 0x36, 0,  0x48, 0xff, 0xc6,  0xe2, 0xf8 };
	const uint32_t at = a->p;

	memcpy(a->f + at, t, sizeof t);
	a->f[at + 14] = key;
	a->p += 20u;
	return at;
}
static void layer_close(struct asm_ *a, uint32_t at, uint8_t key)
{
	uint32_t i;

	put32(a->f + at + 8, a->p - (at + 20u));
	for (i = at + 20u; i < a->p; i++)
		a->f[i] ^= key;
}
/* ELF64 x86-64, one RWX PT_LOAD at BASE over the whole file, entry at CODE */
static void elf_head(uint8_t *f, uint32_t n)
{
	memset(f, 0, 0x78);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, 2); put16(f + 18, 62); put32(f + 20, 1);
	put64(f + 24, BASE + CODE); put64(f + 32, 64);
	put16(f + 52, 64); put16(f + 54, 56); put16(f + 56, 1);
	put32(f + 64, 1); put32(f + 68, 7);
	put64(f + 80, BASE); put64(f + 88, BASE); put64(f + 96, n); put64(f + 104, n); put64(f + 112, 0x1000);
}

/* ---- the scans: every child, with what the viewer keeps of it ---- */
struct kid { char name[64]; uint8_t *b; uint64_t n; unsigned level, xf, verdict; struct kof_scan_region rg[KOF_MAX_REGIONS];
	     uint32_t n_rg; };
struct got { struct kid k[8]; int n; };

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	struct got *g = u;
	struct kid *k;

	if (!strstr(name, "//") || g->n >= 8)
		return 0;
	k = &g->k[g->n++];
	snprintf(k->name, sizeof k->name, "%s", name);
	k->b = malloc(n ? (size_t)n : 1u);
	if (k->b)
		memcpy(k->b, b, (size_t)n);
	k->n = n;
	k->level = r->level;
	k->xf = r->xf;
	k->verdict = (unsigned)r->has_verdict;
	k->n_rg = r->n_region < KOF_MAX_REGIONS ? r->n_region : KOF_MAX_REGIONS;
	memcpy(k->rg, r->region, k->n_rg * sizeof k->rg[0]);
	return 0;
}

static void got_free(struct got *g)
{
	int i;

	for (i = 0; i < g->n; i++)
		free(g->k[i].b);
	g->n = 0;
}

/* the options of the viewer's two scans: the first pass (kv_collect.c scan_option: AUTO) and the Unpack button (kv_actions.c
 * emu_here: KOF_EMU_ONLY) */
static void opts(struct kof_scan_option *o, int button)
{
	memset(o, 0, sizeof *o);
	o->heur_level = KOF_HEUR_LEVEL_MAX;
	o->reader = 1;
	o->emu_use = button ? KOF_EMU_ONLY : KOF_EMU_AUTO;
}

static void scan(kof_engine *eng, const uint8_t *f, uint64_t n, int button, struct got *g)
{
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;

	memset(g, 0, sizeof *g);
	if (!sc)
		return;
	opts(&o, button);
	(void)kscan_bytes(sc, f, n, "root", &o, on_obj, g);
	kscan_free(sc);
}

static const struct kid *named(const struct got *g, const char *name)
{
	int i;

	for (i = 0; i < g->n; i++)
		if (!strcmp(g->k[i].name, name))
			return &g->k[i];
	return NULL;
}

/* ---- UNP-2, UNP-4: a stub that calls a written routine (which returns), then hands over to a program it built ---- */
static void unp2_unp4(kof_engine *eng)
{
	static uint8_t f[0x600];
	struct asm_ a = { f, CODE };
	uint8_t *img = f + 0x300;
	struct got g;
	const struct kid *k;
	uint64_t ent = 0, phoff, shoff;
	uint16_t i, phn = 0, shn = 0;
	int in_load = 0, in_sec = 0;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	/* the routine: mov eax,1; ret - written into MAPA, called, and it RETURNS */
	f[0x2f0] = 0xb8; f[0x2f1] = 1; f[0x2f5] = 0xc3;
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x2f0, MAPA, 8);
	mov_rax(&a, MAPA);
	B(&a, 2, 0xff, 0xd0);                                  /* call rax */
	/* the program: an ELF64 built in MAPB, entry MAPB + 0x78, handed over to by a jump */
	mmap_fixed(&a, MAPB, 0x1000);
	copy_to(&a, 0x300, MAPB, 0x100);
	mov_rax(&a, MAPB + 0x78u);
	B(&a, 2, 0xff, 0xe0);
	memcpy(img, "\x7f" "ELF", 4);
	img[4] = 2; img[5] = 1; img[6] = 1;
	put16(img + 16, 2); put16(img + 18, 62); put32(img + 20, 1);
	put64(img + 24, MAPB + 0x78u); put64(img + 32, 64);
	put16(img + 52, 64); put16(img + 54, 56); put16(img + 56, 1);
	put32(img + 64, 1); put32(img + 68, 5);
	put64(img + 80, MAPB); put64(img + 88, MAPB); put64(img + 96, 0x100); put64(img + 104, 0x100); put64(img + 112, 0x1000);
	memcpy(img + 0x78, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	scan(eng, f, sizeof f, 1, &g);
	k = named(&g, "root//0");
	printf("  UNP-2/4: kids=%d level=%u n=%llu entry=%#llx\n", g.n, k ? k->level : 0u, k ? (unsigned long long)k->n : 0ull,
	       k && k->n > 64 ? (unsigned long long)ld64(k->b + 24) : 0ull);
	/* UNP-2: the capture is at the returning call into MAPA. Right: the program's image at MAPB (KOF_LEVEL_EMBEDDED, entry
	 * MAPB + 0x78), the handover that does not come back. */
	/* KNOWN DEFECT UNP-2 (2026-11-29, M): this row pins it, green until fixed. */
	CK(g.n == 1 && k && k->level == KOF_LEVEL_UNPACK);
	if (k && k->n > 64)
		ent = ld64(k->b + 24);
	/* KNOWN DEFECT UNP-2 (2026-11-29, M): this row pins it, green until fixed. */
	CK(ent == MAPA);
	/* UNP-4: e_entry lies in a SECTION and in no PT_LOAD. Right: a segment covers the entry (or the entry is not moved). */
	if (k && k->n > 64) {
		phoff = ld64(k->b + 32);
		shoff = ld64(k->b + 40);
		phn = ld16(k->b + 56);
		shn = ld16(k->b + 60);
		for (i = 0; i < phn && phoff + 56u * (i + 1u) <= k->n; i++) {
			const uint8_t *ph = k->b + phoff + 56u * i;

			if (ld32(ph) == 1 && ent >= ld64(ph + 16) && ent < ld64(ph + 16) + ld64(ph + 40))
				in_load = 1;
		}
		for (i = 0; shoff && i < shn && shoff + 64u * (i + 1u) <= k->n; i++) {
			const uint8_t *sh = k->b + shoff + 64u * i;

			if (ent >= ld64(sh + 16) && ent < ld64(sh + 16) + ld64(sh + 32))
				in_sec = 1;
		}
	}
	/* KNOWN DEFECT UNP-4 (2026-11-29, M): this row pins it, green until fixed. */
	CK(!in_load && in_sec);
	got_free(&g);
}

/* ---- UNP-3, UNP-5, LGE-1: one object a static module opens (tests/sigs/custom_stub_demo.c: "KOFSTUB0") and whose own
 * code decrypts itself in place into a socket/connect pair ---- */
static uint32_t stub_object(uint8_t *f, uint32_t cap)
{
	struct asm_ a = { f, CODE };
	uint32_t l, i, n;
	static const uint8_t sa[16] = { 2, 0, 0x1f, 0x90, 127, 0, 0, 1 };

	memset(f, 0, cap);
	l = layer(&a, 0x3c);
	/* socket(AF_INET, SOCK_STREAM, 0); connect(fd, &sa, 16) - the fd is the link the lineage draws */
	B(&a, 5, 0xbf, 2, 0, 0, 0);
	B(&a, 5, 0xbe, 1, 0, 0, 0);
	B(&a, 2, 0x31, 0xd2);
	B(&a, 5, 0xb8, 41, 0, 0, 0);
	B(&a, 2, 0x0f, 0x05);
	B(&a, 3, 0x48, 0x89, 0xc7);
	lea_rsi(&a, 0x200);
	B(&a, 5, 0xba, 16, 0, 0, 0);
	B(&a, 5, 0xb8, 42, 0, 0, 0);
	B(&a, 2, 0x0f, 0x05);
	exit_(&a);
	layer_close(&a, l, 0x3c);
	memcpy(f + 0x200, sa, sizeof sa);
	memcpy(f + 0x220, "KOFSTUB0", 8);
	for (i = 0; i < 64; i++)
		f[0x228 + i] = (uint8_t)(0x41 + i);
	n = 0x268;
	elf_head(f, n);
	return n;
}

static void unp3_unp5_lge1(kof_engine *eng)
{
	static uint8_t f[0x400];
	const uint32_t n = stub_object(f, sizeof f);
	struct got au, bu;
	const struct kid *st, *em;
	kof_scanner *sc;
	struct kof_scan_option o;
	kdet_run *run;
	int i, same = 0;

	scan(eng, f, n, 0, &au);           /* the viewer's first pass */
	scan(eng, f, n, 1, &bu);           /* the Unpack button */
	st = named(&au, "root//0");
	em = named(&bu, "root//0");
	printf("  UNP-3/5: auto kids=%d (root//0 xf=%#x n=%llu), button kids=%d (root//0 xf=%#x n=%llu verdict=%u)\n", au.n,
	       st ? st->xf : 0u, st ? (unsigned long long)st->n : 0ull, bu.n, em ? em->xf : 0u,
	       em ? (unsigned long long)em->n : 0ull, em ? em->verdict : 0u);
	CK(st != NULL && em != NULL);
	/* UNP-3: the static module's child is not among the button's children. Right: the button applies the static unpacker
	 * first, so its child is there. */
	for (i = 0; st && i < bu.n; i++)
		same += bu.k[i].n == st->n && !memcmp(bu.k[i].b, st->b, (size_t)st->n);
	/* KNOWN DEFECT UNP-3 (2026-11-29, M): this row pins it, green until fixed. */
	CK(st && same == 0);
	/* UNP-5 (also LGE-2): the emulator child has the static child's name. Right: two objects, two names (or a lookup by
	 * identity). */
	CK(st && em && em->n != st->n);                                           /* two different objects ... */
	sc = kscan_new(eng);
	opts(&o, 0);
	run = sc ? kscan_explain(sc, f, n, "root", &o) : NULL;   /* view_explain: the ROOT, with the first pass's options */
	{
		const struct kdet_object *k = run ? kdet_run_find(run, "root//0") : NULL;

		/* ... and the lookup by the emulator child's name answers with the STATIC child. Right: the emulator child's own
		 * result, or none. */
		/* KNOWN DEFECT UNP-5 (2026-11-29, M): this row pins it (also LGE-2), green until fixed. */
		CK(em && k && k->res.xf == st->xf && k->res.xf != em->xf);
	}
	/* LGE-1: the button's child has no verdict, so view_explain's fallback (explain its own bytes) does not run and the
	 * viewer gets no lineage for it - while its own bytes, explained, have links. Right: the child's links reach the viewer. */
	/* KNOWN DEFECT LGE-1 (2026-11-29, M): this row pins it, green until fixed. */
	CK(em && !em->verdict);
	if (em && sc) {
		kdet_run *own = kscan_explain(sc, em->b, em->n, "root", &o);
		const struct kdet_object *k = own ? kdet_run_find(own, "root") : NULL;
		uint32_t j, links = 0;

		for (j = 0; k && k->res.lineage_in && j < k->res.n_lineage_in; j++)
			links += k->res.lineage_in[j].from < k->res.n_lineage;
		printf("  LGE-1: the child's own explain: %u record(s), %u link(s)\n", k ? k->res.n_lineage : 0u, links);
		CK(links > 0);                                                    /* the engine has the links (LGE-1) */
		kdet_run_free(own);
	}
	kdet_run_free(run);
	kscan_free(sc);
	got_free(&au);
	got_free(&bu);
}

/* ---- FNC-1: a piece inside a function, as the Blocks table names it (kv_mutation.c mtn_take_cb) ---- */
static void fnc1(void)
{
	static uint8_t code[0x400];
	static struct kgenome_func fv[1];
	struct kgenome_func_set fs;
	char name[80] = "";
	const struct kgenome_func *first = NULL;   /* a piece the cut made by bytes, not a function unit */
	uint64_t fn_len;

	struct kgenome_obj gobj;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();

	memset(&fs, 0, sizeof fs);
	fv[0].off = 0x100;
	fv[0].len = 0x200;
	fs.v = fv;
	fs.n = 1;
	/* (E29) the holder of a piece is the walk's function, as the Blocks table now hands it (kv_mutation.c keeps the walk mtn_funcs made): the zero bytes
	 * walk from offset 0 as one function, which holds 0x180 */
	memset(&gobj, 0, sizeof gobj);
	gobj.format = KGENOME_FMT_NONE;
	gobj.arch = KGENOME_ARCH_X86_64;
	gobj.obj_size = sizeof code;
	CK(wk && kgenome_diag_walk_ensure(wk, &gobj, code, sizeof code, 0) == 1);
	{
		const struct kof_unit_name_req nq = { &fs, first, 0x180, 0x40, KOF_FMT_ELF, NULL, 0, code, sizeof code, wk };

		(void)kof_unit_name(&nq, name, sizeof name);
	}
	kgenome_diag_walk_free(wk);
	fn_len = first ? first->len : 0u;          /* kv_mutation.c mtn_mark: b->fn_len = first->len */
	printf("  FNC-1: piece at 0x180 named \"%s\", fn_len=%llu\n", name, (unsigned long long)fn_len);
	/* Named like a function and with no press target (kv_decl_blocks.c adds the hit only when fn_len != 0 and the name is not
	 * empty). Right: a named piece opens its holder's dialog (fn_off/fn_len = the holder's extent), or its name is not drawn as
	 * a function's. */
	/* KNOWN DEFECT FNC-1 (2026-11-29, M): this row pins it, green until fixed. */
	CK(name[0] && fn_len == 0);
}

/* ---- UNP-1: the Unpack button pressed on a normalised view ---- */
static uint8_t fximg[1u << 18];

static void unp1(kof_engine *eng)
{
	struct fx fxd;
	struct fx_at at;
	uint64_t n;
	struct got g;
	const struct kid *v = NULL;
	int i;

	memset(&fxd, 0, sizeof fxd);
	fxd.sections = 1;
	fxd.code_extra = 3900;
	fxd.gap_text = 400; fxd.gap_code = 400; fxd.data_zeros = 400; fxd.gap_end = 900;
	{       /* a hex-encoded canary: something the view reveals, so the view is made (normalizer_engine.c's P_HEX tail) */
		static uint8_t tail[96];
		static const char can[] = "NormCanaryHEX-5e2b44", hx[] = "0123456789abcdef";
		size_t o = 0, q;

		tail[o++] = '\n';
		for (q = 0; can[q]; q++) {
			tail[o++] = (uint8_t)hx[(uint8_t)can[q] >> 4];
			tail[o++] = (uint8_t)hx[(uint8_t)can[q] & 15];
		}
		tail[o++] = '\n';
		fxd.tail = tail;
		fxd.tail_n = o;
	}
	n = fx_elf(fximg, &fxd, &at);
	scan(eng, fximg, n, 0, &g);
	for (i = 0; i < g.n; i++)
		if (g.k[i].level == KOF_LEVEL_NORMALIZE)
			v = &g.k[i];
	CK(v != NULL && v->n_rg);
	if (v && v->n_rg) {
		struct kof_obj_ctx ctx;
		void *view = NULL;
		const struct kof_parser *fp = kof_inspect_identify(kof_buf_make(v->b, v->n), &ctx, &view);
		static struct kof_range ext[64];
		uint64_t dec_off = 0, dec_len = 0;
		uint32_t q, ne = 0;

		for (q = 0; q < v->n_rg; q++)
			if (v->rg[q].mask == (uint32_t)KGENOME_SCAN_ELF_CODE) {
				dec_off = v->rg[q].off;
				dec_len = v->rg[q].len;
				break;
			}
		if (fp && ctx.resolve_scan)
			ne = ctx.resolve_scan(&ctx, (uint32_t)KGENOME_SCAN_ELF_CODE, ext, 64);
		printf("  UNP-1: view declares CODE off=%llu len=%llu; its bytes parsed as a file: CODE off=%llu len=%llu\n",
		       (unsigned long long)dec_off, (unsigned long long)dec_len, ne ? (unsigned long long)ext[0].off : 0ull,
		       ne ? (unsigned long long)ext[0].len : 0ull);
		/* The view's header is its parent's: parsed as a file, CODE is where the PARENT had it. Right: the button does not
		 * rescan a view as a file (or the scan is given the view's description), so the regions are the declared ones. */
		/* KNOWN DEFECT UNP-1 (2026-11-29, M): this row pins it, green until fixed. */
		CK(dec_len && ne && (ext[0].off != dec_off || ext[0].len != dec_len));
		kof_inspect_free(fp, view, &ctx);
		/* The view of the view the sample made (0afd9f...: SLIB_CODE 35148 -> 9836) needs a library span this fixture
		 * does not build: what is pinned is the cause, the parse of the view's bytes against the parent's header. */
	}
	got_free(&g);
}

/*
 * THE DATABASE: the shipped unpackers (the interpreter's receiver, bases/unp/emu_generic_00.c, is among them) and the one test
 * module a constructed object can make a static routine open (tests/sigs/custom_stub_demo.c), copied side by side into a
 * directory beside the build output - the loader reads every pack of one directory and follows no link.
 */
static int copy_file(const char *from, const char *to)
{
	FILE *a = fopen(from, "rb"), *b = a ? fopen(to, "wb") : NULL;
	char buf[8192];
	size_t k;
	int ok = a && b;

	while (ok && (k = fread(buf, 1, sizeof buf, a)) > 0)
		ok = fwrite(buf, 1, k, b) == k;
	if (a)
		fclose(a);
	if (b && fclose(b))
		ok = 0;
	return ok;
}

static int make_db(char *dir, const char *rel, const char *sigs)
{
	DIR *d;
	struct dirent *de;
	char a[1024], b[1024];
	int ok = 1;

	if (!mkdtemp(dir) || !(d = opendir(rel)))
		return 0;
	while (ok && (de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		snprintf(a, sizeof a, "%s/%s", rel, de->d_name);
		snprintf(b, sizeof b, "%s/%s", dir, de->d_name);
		ok = copy_file(a, b);
	}
	closedir(d);
	snprintf(a, sizeof a, "%s/unpack-custom-stub-demo.ksig", sigs);
	snprintf(b, sizeof b, "%s/unpack-custom-stub-demo.ksig", dir);
	return ok && copy_file(a, b);
}

static void drop_db(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	char a[1024];

	while (d && (de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.')
			continue;
		snprintf(a, sizeof a, "%s/%s", dir, de->d_name);
		unlink(a);
	}
	if (d)
		closedir(d);
	rmdir(dir);
}

int main(int argc, char **argv)
{
	const char *rel = argc > 1 ? argv[1] : "build/release/databases";
	const char *sigs = argc > 2 ? argv[2] : "build/test/databases-sigs";
	char dir[] = "build/kof_unppin_XXXXXX";
	kof_engine *eng;

	if (!make_db(dir, rel, sigs)) {
		printf("kx_unppin: cannot assemble a database from %s and %s\n", rel, sigs);
		return 2;
	}
	eng = keng_open(dir);
	if (!eng) {
		printf("kx_unppin: cannot open %s\n", dir);
		drop_db(dir);
		return 2;
	}
	unp2_unp4(eng);
	unp3_unp5_lge1(eng);
	unp1(eng);
	fnc1();
	keng_close(eng);
	drop_db(dir);
	printf(failures ? "kx_unppin: %d failure(s)\n" : "kx_unppin: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
