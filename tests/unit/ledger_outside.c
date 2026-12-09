/*
 * ledger_outside - what the scan path holds while an object is in hand is held in the scanner's ledger (RP-L1, 2026-12-01).
 *
 * RP-L1: the PE import table (kgenome_pe_imptab_build, made in FACTS for every PE), the relocation table, the scanner's kept buffers (the symbol
 * block, the graph block, the lineage blocks, the view's declared symbols) were allocated with the C allocator and never charged, so a file chose
 * memory the ceiling did not see: a PE whose import directory lists one name 150000 times has a 3.6 MB table on a 2.4 MB file.
 *
 * The measure is the allocator's own: this test replaces malloc, and at the start of every allocation during the scan it reads the heap in use
 * and the engine's count (since MEM-3 every byte a tree charges is the engine's count too, and what the scanner keeps is counted there: MEM-2); the largest difference over the scan, less the one the scan began with (the heap before, less the kept buffers a
 * tree's ledger starts from), is what was held and not charged. A fixed slack covers the small per-object records no rule charges. An
 * allocation charged after it is made is outside only until the next one starts, which this does not count.
 *
 * Cases: the PE above; a relocatable ELF whose .rela.text repeats one record 100000 times (the relocation table, the relocated-call list and
 * the symbol route's sites); a PHP script of 200000 statements (the scoring scan's lex, the island table's working text and paren table).
 * The ledger also counts what the heap does not hold (the borrowed input, estimates), so the measure is conservative: a negative number is a
 * ledger that holds more than the heap.
 *
 * RED on base (measured): PE 22.5 MB, ELF and script further megabytes outside the ledger. Also found by it and fixed with it (RP-L-ORDER): the
 * last tree's products were given back after the next tree's ledger had started (scan_walk.c), so they were held unseen while the root began.
 * GREEN after: under the slack.
 *
 * WHY THE OLD TESTS MISSED IT: (c) the ledger tests read the ledger's own numbers and compared them with each other; none compared them with
 * what the allocator holds, and none used a file whose table is larger than itself.
 */
#define _GNU_SOURCE

#if defined(__SANITIZE_ADDRESS__)
/* The measure replaces malloc, which the sanitizer owns: not measured under it (the release build runs it). */
#include <stdio.h>
int main(void)
{
	printf("%s: not measured under the address sanitizer\n", "ledger outside");
	return 0;
}
#else

#include <malloc.h>
#include <stdlib.h>

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include <genotype/image/pe_image.h>

#define CKM(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define N_IMP   150000u
#define N_REL   100000u
#define SLACK   (1u << 20)
/* WHAT THE PE ROW TESTS NOW (fix_pipe P5): the row was written for the LEDGER (RP-L1: the import table is charged as it grows) on a table of
 * N_IMP = 150000 entries, 3.6 MB, which an uncharged table would have shown past SLACK. Under KGENOME_PE_IMPEXP_CAP the table is 2048 entries
 * (48 KiB) and this measure no longer resolves it: a mutant that never charges the table passed this row (M, 2026-12-06). The table's charge
 * is pinned on the table itself, below the cap (tests/unit/caps_pe.c, imptab_charged, which that mutant fails); this row keeps the rest of the
 * PE scan inside the ledger. */

static kof_scanner *sc;

static void w16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void w32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void w64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* A PE32+ with one section: a ret at the entry, one import descriptor naming kernel32.dll, and N_IMP thunks that all name Sleep. */
static uint64_t make_pe(uint8_t **out)
{
	const uint32_t tab = 0x1000u, thunks = (N_IMP + 1u) * 8u, sec_len = tab + 2u * thunks, raw = (sec_len + 0x1ffu) & ~0x1ffu;
	const uint64_t len = 0x400u + raw;
	uint8_t *b = calloc(1, len), *o, *s;
	uint32_t i;

	if (!b)
		return 0;
	b[0] = 'M'; b[1] = 'Z';
	w32(b + 0x3c, 0x40u);
	memcpy(b + 0x40, "PE\0\0", 4);
	w16(b + 0x44, 0x8664u);
	w16(b + 0x46, 1u);
	w16(b + 0x54, 0xf0u);
	w16(b + 0x56, 0x22u);
	o = b + 0x58;
	w16(o, 0x20bu);
	w32(o + 16, 0x1000u);
	w64(o + 24, 0x140000000ull);
	w32(o + 32, 0x1000u);
	w32(o + 36, 0x200u);
	w16(o + 48, 6u);
	w32(o + 56, 0x1000u + ((sec_len + 0xfffu) & ~0xfffu));
	w32(o + 60, 0x400u);
	w16(o + 68, 3u);
	w32(o + 108, 16u);
	w32(o + 120, 0x1100u);          /* the import directory */
	w32(o + 124, 40u);
	s = b + 0x148;
	memcpy(s, ".text", 5);
	w32(s + 8, sec_len);
	w32(s + 12, 0x1000u);
	w32(s + 16, raw);
	w32(s + 20, 0x400u);
	w32(s + 36, 0xe0000060u);
	s = b + 0x400;                  /* RVA 0x1000 */
	s[0] = 0xc3;
	w32(s + 0x100, 0x1000u + tab);                  /* OriginalFirstThunk */
	w32(s + 0x10c, 0x1200u);                        /* Name */
	w32(s + 0x110, 0x1000u + tab + thunks);         /* FirstThunk */
	memcpy(s + 0x200, "kernel32.dll", 12);
	memcpy(s + 0x222, "Sleep", 5);                  /* hint 0 at 0x220 */
	for (i = 0; i < N_IMP; i++) {
		w64(s + tab + (uint64_t)i * 8u, 0x1220u);
		w64(s + tab + thunks + (uint64_t)i * 8u, 0x1220u);
	}
	*out = b;
	return len;
}

/* The heap in use, kept by the allocator below; and the largest (heap - ledger) seen at the start of an allocation while `watch` is set. */
static uint64_t live;
static int64_t worst;
static int watch;

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static void look(void)
{
	if (watch && sc && (int64_t)(live - atomic_load(&sc->eng->budget->used)) > worst)
		worst = (int64_t)(live - atomic_load(&sc->eng->budget->used));
}

void *malloc(size_t n)
{
	void *p;

	look();
	p = __libc_malloc(n);
	if (p)
		live += malloc_usable_size(p);
	return p;
}

void *calloc(size_t a, size_t b)
{
	void *p;

	look();
	p = __libc_calloc(a, b);
	if (p)
		live += malloc_usable_size(p);
	return p;
}

void *realloc(void *o, size_t n)
{
	size_t was = o ? malloc_usable_size(o) : 0u;
	void *p;

	look();
	p = __libc_realloc(o, n);
	if (p) {
		live -= was;
		live += malloc_usable_size(p);
	} else if (!n && o) {
		live -= was;
	}
	return p;
}

extern void *__libc_memalign(size_t, size_t);

int posix_memalign(void **pp, size_t al, size_t n)
{
	void *p;

	look();
	p = __libc_memalign(al, n);
	if (!p)
		return 12;      /* ENOMEM */
	live += malloc_usable_size(p);
	*pp = p;
	return 0;
}

void free(void *p)
{
	if (p)
		live -= malloc_usable_size(p);
	__libc_free(p);
}

/* A relocatable ELF (the kernel-module fixture) whose .rela.text is moved to the end of the file and repeats its first record N_REL times:
 * the relocation table is 48 bytes a record on a file of 24. */
static uint64_t make_rel(uint8_t **out)
{
	static uint8_t small[1u << 12];
	const uint64_t n = cf_kmod(small, sizeof small, 0, 0), len = n + (uint64_t)N_REL * 24u;
	uint8_t *b = calloc(1, len), *sh;
	uint64_t rela_off, sh_off;
	uint32_t i;

	if (!b)
		return 0;
	memcpy(b, small, n);
	memcpy(&sh_off, b + 40, 8);
	sh = b + sh_off + 128u;                 /* .rela.text */
	memcpy(&rela_off, sh + 24, 8);
	for (i = 0; i < N_REL; i++)
		memcpy(b + n + (uint64_t)i * 24u, small + rela_off, 24);
	w64(sh + 24, n);
	w64(sh + 32, (uint64_t)N_REL * 24u);
	*out = b;
	return len;
}

static uint64_t heap_now(void)
{
	return live;
}


struct got {
	unsigned n;
	uint64_t heap, held, imp, rel;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct got *g = user;

	(void)name; (void)bytes; (void)len; (void)res;
	if (g->n++)
		return 0;
	g->heap = heap_now();
	g->held = sc->ledger.resident;
	g->imp = sc->obj.diag.pe_imp.n;
	g->rel = sc->obj.diag.relocs ? sc->obj.diag.relocs->n : 0u;
	return 0;
}

static int64_t outside_named(const uint8_t *b, uint64_t len, struct got *g, const char *name)
{
	struct kof_scan_option opt;
	uint64_t h0, u0;

	memset(&opt, 0, sizeof opt);
	memset(g, 0, sizeof *g);
	opt.max_produced_bytes = 256u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	{       /* a one-byte tree first: its start gives back what the last tree still had charged (MEM-3), so the count below is the held one */
		static const uint8_t one[1] = { 0 };

		kscan_bytes(sc, one, 1, "flush", &opt, NULL, NULL);
	}
	h0 = heap_now();
	u0 = atomic_load(&sc->eng->budget->used);
	worst = INT64_MIN;
	watch = 1;
	kscan_bytes(sc, b, len, name, &opt, on_object, g);
	watch = 0;
	/* What the scan began with: the heap before less what the engine counted then (MEM-3, 2026-12-02: a tree's bytes are the engine's count too,
	 * and what the scanner keeps across objects is counted there and not in the tree's ledger: MEM-2) */
	return worst - (int64_t)(h0 - u0);
}

static int64_t outside(const uint8_t *b, uint64_t len, struct got *g)
{
	return outside_named(b, len, g, "outside.bin");
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	kof_engine *eng = keng_open(db);
	uint8_t *pe = NULL;
	uint64_t len;
	int64_t out;
	struct got g;

	if (!eng) {
		printf("ledger outside: no database at %s - nothing tested\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	len = make_pe(&pe);
	CKM(sc && len, "fixture");
	if (!sc || !len)
		return 1;
	(void)outside(pe, len, &g);     /* the kept buffers grow to this object once: the measure is of the next scan */
	out = outside(pe, len, &g);
	/* the walk keeps KGENOME_PE_IMPEXP_CAP of the N_IMP thunks (the temporary cap, owner 2026-12-06): the table measured is that many */
	CKM(g.imp == KGENOME_PE_IMPEXP_CAP, "fixture: the import table holds %llu entries, not %u", (unsigned long long)g.imp, KGENOME_PE_IMPEXP_CAP);
	CKM(out < (int64_t)SLACK, "RP-L1: %lld bytes held outside the ledger while the PE is in hand (heap %llu, ledger %llu)", (long long)out,
	    (unsigned long long)g.heap, (unsigned long long)g.held);
	printf("ledger outside: pe imports %llu, outside the ledger %lld bytes\n", (unsigned long long)g.imp, (long long)out);
	free(pe);
	len = make_rel(&pe);
	CKM(len != 0, "fixture");
	if (len) {
		(void)outside(pe, len, &g);
		out = outside(pe, len, &g);
		CKM(out < (int64_t)SLACK, "RP-L1: %lld bytes held outside the ledger while the relocatable ELF is in hand (heap %llu, ledger %llu)",
		    (long long)out, (unsigned long long)g.heap, (unsigned long long)g.held);
		printf("ledger outside: relocations %llu, outside the ledger %lld bytes\n", (unsigned long long)g.rel, (long long)out);
		free(pe);
	}
	{       /* a script of many statements: the scoring scan, the island table's lex and its paren table */
		static const char head[] = "<?php\n", stmt[] = "$v = \"ab\"; echo($v);\n";
		const uint64_t n_stmt = 200000u, slen = sizeof head - 1u + n_stmt * (sizeof stmt - 1u);
		uint8_t *t = malloc(slen);
		uint64_t i, at;

		CKM(t != NULL, "fixture");
		if (t) {
			memcpy(t, head, sizeof head - 1u);
			for (i = 0, at = sizeof head - 1u; i < n_stmt; i++, at += sizeof stmt - 1u)
				memcpy(t + at, stmt, sizeof stmt - 1u);
			(void)outside_named(t, slen, &g, "outside.php");
			out = outside_named(t, slen, &g, "outside.php");
			CKM(out < (int64_t)SLACK, "RP-L1: %lld bytes held outside the ledger while the script is in hand (heap %llu, ledger %llu)",
			    (long long)out, (unsigned long long)g.heap, (unsigned long long)g.held);
			printf("ledger outside: script, outside the ledger %lld bytes\n", (long long)out);
			free(t);
		}
	}
	kscan_free(sc);
	keng_close(eng);
	if (fails) {
		printf("ledger outside: %d failure(s)\n", fails);
		return 1;
	}
	printf("ledger outside: ok\n");
	return 0;
}
#endif
