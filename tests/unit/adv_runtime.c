/*
 * adv_runtime.c - SECTION D OF THE OWNER'S LIST (2026-12-01, "D. Code thay đổi lúc chạy"), the rows that need the ENGINE: an object whose real code
 * exists only when it runs, scanned through the whole pipeline (kscan_bytes against the test database, the emulator allowed: KOF_EMU_AUTO), and every
 * object the engine reports collected with its bytes. Every row asserts the CORRECT outcome of the owner's "Kế tiếp"; a row today's engine does not
 * meet stays FAILING under its id (ADV-D<n>). Each object is an ELF written from bytes by the kit of the lib tests (tests/lib/genome/adv_kit.h, included,
 * not copied); i386 and x86-64.
 *
 * ROWS
 *   ADV-D1   a crypter: the stub XOR-decodes the body in place (RWX segment) and jumps to it: a child (level UNPACK) holds the plaintext body, and the
 *            walk of that child (the lib's, on the child's bytes) makes the body's callee a function
 *   ADV-D2   self-modifying code: the program overwrites a `jmp short` with two nops and so runs into code the static walk never reaches: a child holds
 *            the patched version, and its walk makes the hidden callee a function
 *   ADV-D3   code made at run time: mmap(RWX), copy-and-XOR a blob into it, call it: a child holds the decoded blob
 * (D4, the environment-dependent branch, needs no engine: tests/lib/genome/adv_envbranch.c.)
 * The database: build/test/databases-sigs, or argv[1].
 * Why the old tests missed these: (b) the emulator's unpack tests (tests/lib/genome/emu_unpack.c, tests/unit/emu_*.c) check the snapshot or one module's
 * routine; no row asked the pipeline for the child of a generic crypter, of self-modifying code or of an RWX allocation, and walked that child.
 */
#define _GNU_SOURCE
#include "../lib/genome/adv_kit.h"
#include "../../libkofeng/kofeng.h"

#define MAXO 16u
#define KEY  0x5au

struct obj { char name[128]; uint32_t level; uint64_t len; uint8_t *b; };
struct run { unsigned n; struct obj o[MAXO]; };

static int collect(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct run *r = user;
	struct obj *o;

	if (r->n >= MAXO)
		return 0;
	o = &r->o[r->n++];
	memset(o, 0, sizeof *o);
	snprintf(o->name, sizeof o->name, "%s", name ? name : "");
	o->level = res->level;
	o->len = len > (64u << 20) ? (64u << 20) : len;
	o->b = malloc(o->len ? o->len : 1u);
	if (o->b && bytes)
		memcpy(o->b, bytes, o->len);
	return 0;
}

static void run_free(struct run *r)
{
	unsigned i;

	for (i = 0; i < r->n; i++)
		free(r->o[i].b);
	r->n = 0;
}

static kof_engine *g_eng;
static kof_scanner *g_sc;

static void scan(const uint8_t *b, uint32_t n, struct run *r)
{
	struct kof_scan_option opt;

	memset(r, 0, sizeof *r);
	memset(&opt, 0, sizeof opt);
	opt.emu_use = KOF_EMU_AUTO;
	opt.heur_level = 2;
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	(void)kscan_bytes(g_sc, b, n, "adv", &opt, collect, r);
}

static int64_t find(const uint8_t *hay, uint64_t n, const uint8_t *nd, uint32_t m)
{
	uint64_t i;

	for (i = 0; m && i + m <= n; i++)
		if (!memcmp(hay + i, nd, m))
			return (int64_t)i;
	return -1;
}

/* The first child (not the root) that holds `nd`, its index or -1; `level` 0 accepts any child level. */
static int child_with(const struct run *r, const uint8_t *nd, uint32_t m, uint32_t level, int64_t *at)
{
	unsigned i;

	for (i = 0; i < r->n; i++) {
		int64_t k;

		if (r->o[i].level == KOF_LEVEL_NONE || (level && r->o[i].level != level) || !r->o[i].b)
			continue;
		if ((k = find(r->o[i].b, r->o[i].len, nd, m)) >= 0) {
			*at = k;
			return (int)i;
		}
	}
	return -1;
}

/* The lib's walk on a child's bytes: is there a function at the child offset `off` (the child is an ELF image) */
static int child_fn(const struct obj *o, uint64_t off)
{
	struct wres w;
	uint8_t *copy = malloc(o->len ? o->len : 1u);
	int yes;

	memcpy(copy, o->b, o->len);
	w_read(&w, copy, (uint32_t)o->len, 0);
	yes = w.parsed && fn_start(&w, off) != NULL;
	w_free(&w);
	return yes;
}

static void say(const struct run *r)
{
	unsigned i;

	for (i = 0; i < r->n; i++)
		printf("    object %u level %s len %llu %s\n", i, kof_child_level_name(r->o[i].level), (unsigned long long)r->o[i].len, r->o[i].name);
}

/* the payload: call F; exit; F: a recognisable body (mov eax,0x1BADC0DE ...); ret */
static void payload(struct as *a, int c64, unsigned F)
{
	CALL32(a, F);
	if (c64)
		E(a, 9, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05);
	else
		E(a, 9, 0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80);
	as_fill(a, 3, 0xcc);
	L(a, F);
	E(a, 3, 0x55, 0x89, 0xe5);
	E(a, 5, 0xb8, 0xde, 0xc0, 0xad, 0x1b);
	E(a, 5, 0x05, 0x11, 0x22, 0x33, 0x44);
	E(a, 2, 0x5d, 0xc3);
}
static const uint8_t F_SIG[] = { 0x55, 0x89, 0xe5, 0xb8, 0xde, 0xc0, 0xad, 0x1b, 0x05, 0x11, 0x22, 0x33, 0x44, 0x5d, 0xc3 };

/* ---- D1 ---- */
static void d1(int c64)
{
	struct as a;
	struct elf_spec s;
	struct run r;
	uint8_t *img;
	uint32_t n, i, pay, plen;
	int64_t at;
	int k;
	enum { PAY = 1, LOOP, F };

	ROW_BEGIN("ADV-D1", "crypter: a child (UNPACK) holds the plaintext body and its walk makes the body's callee a function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (c64) {
		E(&a, 3, 0x48, 0x8d, 0x35);                     /* lea rsi, [rip + PAY] */
		as_fix(&a, FX_REL32, PAY, 0);
	} else {
		MOVL(&a, 6, PAY);                               /* mov esi, PAY */
	}
	E(&a, 1, 0xb9);                                         /* mov ecx, len (patched) */
	as_u32(&a, 0);
	L(&a, LOOP);
	E(&a, 3, 0x80, 0x36, KEY);                              /* xor byte [esi], KEY */
	if (c64)
		E(&a, 3, 0x48, 0xff, 0xc6);                     /* inc rsi */
	else
		E(&a, 1, 0x46);                                 /* inc esi */
	J8(&a, 0xe2, LOOP);                                     /* loop */
	JMP32(&a, PAY);
	as_fill(&a, 3, 0xcc);
	L(&a, PAY);
	payload(&a, c64, F);
	CKR(as_done(&a), "%s assemble", mname(c64));
	pay = LOFF(&a, PAY);
	plen = a.n - pay;
	memcpy(a.b + (c64 ? 8u : 6u), &plen, 4);
	for (i = pay; i < a.n; i++)
		a.b[i] ^= KEY;
	{
		struct elf_spec z;

		x86_spec(&z, c64, &a);
		s = z;
	}
	s.seg0_flags = 7;                                       /* R W X */
	img = elf_write(&s, &n);
	scan(img, n, &r);
	k = child_with(&r, F_SIG, sizeof F_SIG, KOF_LEVEL_UNPACK, &at);
	CKR(k >= 0, "%s no UNPACK child holds the plaintext body", mname(c64));
	if (k >= 0)
		CKR(child_fn(&r.o[k], (uint64_t)at), "%s the child's walk does not make the body's callee (child offset %lld) a function", mname(c64),
		    (long long)at);
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	as_free(&a);
	ROW_END();
}

/* ---- D2 ---- */
static void d2(int c64)
{
	struct as a;
	struct elf_spec s;
	struct run r;
	uint8_t *img;
	uint32_t n;
	int64_t at;
	int k;
	uint8_t patched[2 + 5];
	enum { P = 1, SKIP, H };

	ROW_BEGIN("ADV-D2", "self-modifying code: a child holds the patched version and its walk makes the hidden callee a function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (c64) {
		E(&a, 2, 0xc6, 0x05);                           /* mov byte [rip + P], 0x90 */
		as_fix(&a, FX_REL32, P, -1);                    /* rip is the end of the instruction, one byte past the field: -1 names P */
		E(&a, 1, 0x90);
		E(&a, 2, 0xc6, 0x05);
		as_fix(&a, FX_REL32, P, 0);                     /* names P + 1 */
		E(&a, 1, 0x90);
	} else {
		E(&a, 2, 0xc6, 0x05);
		as_fix(&a, FX_ABS32, P, 0);
		E(&a, 1, 0x90);
		E(&a, 2, 0xc6, 0x05);
		as_fix(&a, FX_ABS32, P, 1);
		E(&a, 1, 0x90);
	}
	L(&a, P);
	J8(&a, 0xeb, SKIP);                                     /* jmp short SKIP: becomes nop nop */
	CALL32(&a, H);                                          /* hidden: the static walk never reaches it */
	L(&a, SKIP);
	if (c64)
		E(&a, 9, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05);
	else
		E(&a, 9, 0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80);
	as_fill(&a, 3, 0xcc);
	L(&a, H);
	E(&a, 3, 0x55, 0x89, 0xe5);
	E(&a, 5, 0xb8, 0xde, 0xc0, 0xad, 0x1b);
	E(&a, 5, 0x05, 0x11, 0x22, 0x33, 0x44);
	E(&a, 2, 0x5d, 0xc3);
	CKR(as_done(&a), "%s assemble", mname(c64));
	patched[0] = 0x90;
	patched[1] = 0x90;
	memcpy(patched + 2, a.b + LOFF(&a, P) + 2, 5);
	x86_spec(&s, c64, &a);
	s.seg0_flags = 7;
	img = elf_write(&s, &n);
	scan(img, n, &r);
	k = child_with(&r, patched, sizeof patched, 0, &at);
	CKR(k >= 0, "%s no child holds the patched code (90 90 call H)", mname(c64));
	if (k >= 0) {
		int64_t h = find(r.o[k].b, r.o[k].len, F_SIG, sizeof F_SIG);

		CKR(h >= 0 && child_fn(&r.o[k], (uint64_t)h), "%s the child's walk does not make the hidden callee a function", mname(c64));
	}
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	as_free(&a);
	ROW_END();
}

/* ---- D3 ---- */
static void d3(int c64)
{
	struct as a;
	struct elf_spec s;
	struct run r;
	uint8_t *img;
	uint32_t n, i, blob, blen;
	int64_t at;
	int k;
	uint8_t plain[32];
	enum { BLOB = 1, LOOP };

	ROW_BEGIN("ADV-D3", "mmap(RWX) + copy + call: a child holds the code made at run time");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (c64) {
		E(&a, 5, 0xb8, 9, 0, 0, 0);                     /* mmap */
		E(&a, 2, 0x31, 0xff);
		E(&a, 5, 0xbe, 0, 0x10, 0, 0);
		E(&a, 5, 0xba, 7, 0, 0, 0);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0);
		E(&a, 6, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff);
		E(&a, 3, 0x45, 0x31, 0xc9);
		E(&a, 2, 0x0f, 0x05);
		E(&a, 3, 0x48, 0x89, 0xc3);                     /* mov rbx, rax */
		E(&a, 3, 0x48, 0x89, 0xc7);                     /* mov rdi, rax */
		E(&a, 3, 0x48, 0x8d, 0x35);                     /* lea rsi, [rip + BLOB] */
		as_fix(&a, FX_REL32, BLOB, 0);
	} else {
		E(&a, 5, 0xb8, 192, 0, 0, 0);                   /* mmap2 */
		E(&a, 2, 0x31, 0xdb);
		E(&a, 5, 0xb9, 0, 0x10, 0, 0);
		E(&a, 5, 0xba, 7, 0, 0, 0);
		E(&a, 5, 0xbe, 0x22, 0, 0, 0);
		E(&a, 5, 0xbf, 0xff, 0xff, 0xff, 0xff);
		E(&a, 2, 0x31, 0xed);
		E(&a, 2, 0xcd, 0x80);
		E(&a, 2, 0x89, 0xc3);                           /* mov ebx, eax */
		E(&a, 2, 0x89, 0xc7);                           /* mov edi, eax */
		MOVL(&a, 6, BLOB);                              /* mov esi, BLOB */
	}
	E(&a, 1, 0xb9);                                         /* mov ecx, len (patched) */
	as_u32(&a, 0);
	L(&a, LOOP);
	E(&a, 1, 0xac);                                         /* lodsb */
	E(&a, 2, 0x34, KEY);                                    /* xor al, KEY */
	E(&a, 1, 0xaa);                                         /* stosb */
	J8(&a, 0xe2, LOOP);
	E(&a, 2, 0xff, 0xd3);                                   /* call ebx / rbx */
	if (c64)
		E(&a, 9, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05);
	else
		E(&a, 9, 0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80);
	as_fill(&a, 3, 0xcc);
	L(&a, BLOB);
	E(&a, 3, 0x55, 0x89, 0xe5);
	E(&a, 5, 0xb8, 0xde, 0xc0, 0xad, 0x1b);
	E(&a, 5, 0x05, 0x11, 0x22, 0x33, 0x44);
	E(&a, 2, 0x5d, 0xc3);
	CKR(as_done(&a), "%s assemble", mname(c64));
	blob = LOFF(&a, BLOB);
	blen = a.n - blob;
	memcpy(plain, a.b + blob, blen);
	{
		/* the length field: the 4 bytes behind the B9 that precedes LOOP */
		const uint32_t lf = LOFF(&a, LOOP) - 4u;

		memcpy(a.b + lf, &blen, 4);
	}
	for (i = blob; i < a.n; i++)
		a.b[i] ^= KEY;
	x86_spec(&s, c64, &a);
	img = elf_write(&s, &n);
	scan(img, n, &r);
	k = child_with(&r, plain, blen, 0, &at);
	CKR(k >= 0, "%s no child holds the code made at run time", mname(c64));
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-EMUGATE (2026-12-01, M): row ADV-D1 pins it */
	{ "ADV-D1", "ADV-EMUGATE" },
	/* KNOWN DEFECT ADV-EMUGATE (2026-12-01, M): row ADV-D2 pins it */
	{ "ADV-D2", "ADV-EMUGATE" },
	/* KNOWN DEFECT ADV-EMUGATE (2026-12-01, M): row ADV-D3 pins it */
	{ "ADV-D3", "ADV-EMUGATE" },
};

int main(int argc, char **argv)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	g_eng = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");
	if (!g_eng || !(g_sc = kscan_new(g_eng))) {
		printf("  FAIL cannot open the test database %s\n", argc > 1 ? argv[1] : "build/test/databases-sigs");
		return 1;
	}
	for (c64 = 0; c64 < 2; c64++) {
		d1(c64);
		d2(c64);
		d3(c64);
	}
	kscan_free(g_sc);
	keng_close(g_eng);
	return adv_summary("adv_runtime");
}
