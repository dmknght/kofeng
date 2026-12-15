/*
 * emu_adv_tree.c - the rows of the owner's EMULATOR list (2026-12-01) that need the ENGINE: the tree's instruction budget (I1) and what an emulated run
 * hands back as children (J4-J6). Each object is written from bytes by the lib tests' kit (tests/lib/genome/emu_adv/emu_adv_kit.h, included, not
 * copied) and scanned through kscan_bytes against the release database (build/release/databases, or argv[1]: the test database has no container routine,
 * so the zip of EMU-I1 never opened there - the first run's test error, 2026-12-01; the object count is `seen`, not the MAXO kept) with the interpreter asked for
 * (KOF_EMU_ONLY: these rows test what a run produces, not the gate that decides whether to run - the gate's rows are tests/unit/adv_runtime.c).
 *
 * ROWS
 *   EMU-I1   a zip of 100 small PEs that spin for ever, max_emu_insn 5 000 000: the instructions spent on the whole tree stay within it; the runs refused
 *            or cut are said (emu_budget_denied, limit_hits)
 *   EMU-J1   each basic block scanned once when it first runs: NOT BUILDABLE - no carrier says when a block was scanned or how often
 *   EMU-J2   execution from the last section / a resource / back to the EP, each a fact: NOT BUILDABLE - no fact carrier for a run's transfers
 *   EMU-J3   the EP patched by the program, a fact: NOT BUILDABLE - the same
 *   EMU-J4   a valid PE decrypted into the heap by an ELF: a child of level UNPACK that starts "MZ"; the child is not unpacked again along the same path
 *            (the tree stays small)
 *   EMU-J5   the same payload decrypted into 10 regions: one child (deduplicated); 10 different payloads: what is over the cap is said (limit), never
 *            silently dropped
 *   EMU-J6   a UPX-shaped stub (decode in place, jmp OEP): one image, whose entry point is the OEP
 * Why the old tests missed these: tests/unit/emu_*.c run one module's routine or check the gate; no row scanned a tree of spinning children against the
 * tree's budget, nor counted the children of repeated payloads.
 */
#define _GNU_SOURCE
#include "../../lib/genome/emu_adv/emu_adv_kit.h"
#include "../../../libkofeng/kofeng.h"
#include "../../info_itab.h"

#define MAXO 64u

struct obj { uint32_t level, depth; uint64_t len; uint8_t *b; };
struct run { unsigned n, seen; struct obj o[MAXO]; struct kof_emu_trace decomp; };   /* n kept (at most MAXO), seen every object the host was given */

static unsigned depth_of(const char *name)
{
	unsigned d = 0;
	const char *p = name;

	while (p && (p = strstr(p, "//")) != NULL) {
		d++;
		p += 2;
	}
	return d;
}

static int collect(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct run *r = user;
	struct obj *o;

	if (!depth_of(name) && res->n_emu_profile) {
		const struct kof_emu_profile *p = res->emu_profile;
		for (uint32_t i = 0; i < p->n_trace; i++)
			if (p->trace[i].kind == KOF_EMU_OBS_MEMORY && p->trace[i].subkind == KOF_EMU_OBS_MEM_DECOMP)
				r->decomp = p->trace[i];
	}
	r->seen++;
	if (r->n >= MAXO)
		return 0;
	o = &r->o[r->n++];
	o->level = res->level;
	o->depth = depth_of(name);
	o->len = len > (16u << 20) ? (16u << 20) : len;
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

static void scan(const uint8_t *b, uint32_t n, struct run *r, uint64_t max_emu)
{
	struct kof_scan_option opt;

	memset(r, 0, sizeof *r);
	memset(&opt, 0, sizeof opt);
	opt.emu_use = KOF_EMU_ONLY;
	opt.heur_level = 2;
	opt.max_depth = 4;
	opt.max_object_depth = 4;
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	opt.max_emu_insn = max_emu;
	(void)kscan_bytes(g_sc, b, n, "emu-adv", &opt, collect, r);
}

static void say(const struct run *r)
{
	unsigned i;

	for (i = 0; i < r->n; i++)
		printf("    object %u level %s depth %u len %llu head %02x %02x\n", i, kof_child_level_name(r->o[i].level), r->o[i].depth,
		       (unsigned long long)r->o[i].len, r->o[i].len ? r->o[i].b[0] : 0, r->o[i].len > 1 ? r->o[i].b[1] : 0);
}

/* ---- a stored zip ---- */
static uint32_t crc32_of(const uint8_t *p, uint32_t n)
{
	uint32_t c = 0xffffffffu, i, k;

	for (i = 0; i < n; i++) {
		c ^= p[i];
		for (k = 0; k < 8; k++)
			c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
	}
	return ~c;
}

static uint8_t *zip_of(uint8_t *const *mem, const uint32_t *len, unsigned n, uint32_t *out_n)
{
	uint32_t total = 22, i, at = 0, cd, cdn = 0;
	uint8_t *z;
	uint32_t *off = calloc(n, sizeof *off);

	for (i = 0; i < n; i++)
		total += 30u + 8u + len[i] + 46u + 8u;
	z = calloc(1, total);
	for (i = 0; i < n; i++) {
		char name[9];

		snprintf(name, sizeof name, "p%03u.exe", i);
		off[i] = at;
		le(z + at, 0x04034b50u, 4); le(z + at + 4, 20, 2); le(z + at + 14, crc32_of(mem[i], len[i]), 4);
		le(z + at + 18, len[i], 4); le(z + at + 22, len[i], 4); le(z + at + 26, 8, 2);
		memcpy(z + at + 30, name, 8);
		memcpy(z + at + 38, mem[i], len[i]);
		at += 38u + len[i];
	}
	cd = at;
	for (i = 0; i < n; i++) {
		char name[9];

		snprintf(name, sizeof name, "p%03u.exe", i);
		le(z + at, 0x02014b50u, 4); le(z + at + 4, 20, 2); le(z + at + 6, 20, 2); le(z + at + 16, crc32_of(mem[i], len[i]), 4);
		le(z + at + 20, len[i], 4); le(z + at + 24, len[i], 4); le(z + at + 28, 8, 2); le(z + at + 42, off[i], 4);
		memcpy(z + at + 46, name, 8);
		at += 54u;
		cdn++;
	}
	le(z + at, 0x06054b50u, 4); le(z + at + 8, cdn, 2); le(z + at + 10, cdn, 2); le(z + at + 12, at - cd, 4); le(z + at + 16, cd, 4);
	at += 22u;
	free(off);
	*out_n = at;
	return z;
}

static void i1(void)
{
	uint8_t *pe[100];
	uint32_t len[100], i, zn;
	uint8_t *z;
	struct run r;
	struct kof_stats s0, s1;
	const uint64_t budget = 5000000u;

	ROW_BEGIN("EMU-I1", "100 spinning PEs in a zip: the tree's instructions stay within its budget; refusals are said");
	for (i = 0; i < 100; i++) {
		struct as a;
		struct pe_spec s;

		as_init(&a, 0x40, PE_IB32 + PE_TEXT_RVA);
		MOV_R32(&a, 0, i);                              /* (each a distinct file) */
		E(&a, 2, 0xeb, 0xfe);                           /* jmp $ */
		(void)as_done(&a);
		memset(&s, 0, sizeof s);
		s.text = a.b;
		s.text_n = a.n;
		s.entry_rva = PE_TEXT_RVA;
		pe[i] = pe_write(&s, &len[i]);
		as_free(&a);
	}
	z = zip_of(pe, len, 100, &zn);
	s0 = *kscan_stats(g_sc);
	scan(z, zn, &r, budget);
	s1 = *kscan_stats(g_sc);
	printf("  info EMU-I1: %u objects, emu_insn %llu, denied %llu, limit_hits %llu\n", r.seen, (unsigned long long)(s1.emu_insn - s0.emu_insn),
	       (unsigned long long)(s1.emu_budget_denied - s0.emu_budget_denied), (unsigned long long)(s1.limit_hits - s0.limit_hits));
	CKR(r.seen >= 101u, "the zip did not open into its 100 members (%u objects)", r.seen);
	CKR(s1.emu_insn - s0.emu_insn <= budget, "the tree spent %llu instructions, its budget is %llu", (unsigned long long)(s1.emu_insn - s0.emu_insn),
	    (unsigned long long)budget);
	CKR(s1.emu_budget_denied > s0.emu_budget_denied && s1.limit_hits > s0.limit_hits, "the refusals are not said: denied +%llu, limit_hits +%llu",
	    (unsigned long long)(s1.emu_budget_denied - s0.emu_budget_denied), (unsigned long long)(s1.limit_hits - s0.limit_hits));
	run_free(&r);
	free(z);
	for (i = 0; i < 100; i++)
		free(pe[i]);
	ROW_END();
}

/* an x86-64 ELF that decodes `nrep` copies of payloads into fresh mmap regions and exits. payloads[k] (k < npay) are XOR 0x5a'd into the data segment. */
static uint8_t *dropper(uint8_t *const *pay, const uint32_t *plen, unsigned npay, unsigned nrep, uint32_t *out_n)
{
	struct as a;
	struct elf_spec s;
	uint8_t *data, *img;
	uint32_t dn = 0, k, at[16];
	enum { LOOP = 1 };

	for (k = 0; k < npay; k++)
		dn += plen[k];
	data = calloc(1, dn ? dn : 1u);
	dn = 0;
	for (k = 0; k < npay; k++) {
		uint32_t i;

		at[k] = dn;
		for (i = 0; i < plen[k]; i++)
			data[dn + i] = pay[k][i] ^ 0x5a;
		dn += plen[k];
	}
	as_init(&a, 0x1000, ADV_BASE + ADV_TEXT);
	for (k = 0; k < nrep; k++) {
		const unsigned w = k % npay;
		const uint32_t src = (uint32_t)(ADV_BASE + 0x2000u + at[w]);
		enum { L0 = 10 };

		/* mmap(0, len, RW, PRIVATE|ANON, -1, 0) */
		MOV_R32(&a, 0, 9); E(&a, 2, 0x31, 0xff); MOV_R32(&a, 6, (plen[w] + 0xfffu) & ~0xfffu); MOV_R32(&a, 2, 3);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0); E(&a, 6, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff); E(&a, 3, 0x45, 0x31, 0xc9); E(&a, 2, 0x0f, 0x05);
		E(&a, 3, 0x48, 0x89, 0xc7);
		MOV_R32(&a, 6, src); MOV_R32(&a, 1, plen[w]);
		L(&a, L0 + k);
		E(&a, 1, 0xac); E(&a, 2, 0x34, 0x5a); E(&a, 1, 0xaa);
		J8(&a, 0xe2, L0 + k);
	}
	EXIT(&a, 1);
	(void)as_done(&a);
	x86_spec(&s, 1, &a);
	s.data = data;
	s.data_n = dn;
	img = elf_write(&s, out_n);
	free(data);
	as_free(&a);
	(void)LOOP;
	return img;
}

static uint8_t *small_pe(uint8_t tag, uint32_t *n)
{
	struct as a;
	struct pe_spec s;
	static uint8_t data[0x1000];
	uint8_t *p;

	as_init(&a, 0x40, PE_IB32 + PE_TEXT_RVA);
	E(&a, 3, 0x31, 0xc0, 0xc3);
	(void)as_done(&a);
	memset(data, tag, sizeof data);
	memset(&s, 0, sizeof s);
	s.text = a.b;
	s.text_n = a.n;
	s.data = data;
	s.data_n = sizeof data;
	s.entry_rva = PE_TEXT_RVA;
	p = pe_write(&s, n);
	as_free(&a);
	return p;
}

static void j4(void)
{
	uint32_t pn, en, i, unp = 0;
	uint8_t *pe = small_pe(0x77, &pn), *img = dropper(&pe, &pn, 1, 1, &en);
	struct run r;

	ROW_BEGIN("EMU-J4", "a PE decrypted into the heap: a child UNPACK starting MZ, not unpacked again (the tree stays small)");
	scan(img, en, &r, 0);
	for (i = 0; i < r.n; i++)
		unp += r.o[i].level == KOF_LEVEL_UNPACK && r.o[i].len >= 2 && r.o[i].b[0] == 'M' && r.o[i].b[1] == 'Z';
	CKR(unp >= 1u, "no UNPACK child starts MZ (%u objects)", r.n);
	CKR(r.n <= 4u, "the tree grew to %u objects (a child unpacked again along the same path?)", r.n);
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	free(pe);
	ROW_END();
}

static void j5(void)
{
	uint8_t *pe[10];
	uint32_t pn[10], en, i, k, holding = 0;
	uint8_t *img;
	struct run r;
	struct kof_stats s0, s1;

	ROW_BEGIN("EMU-J5", "one payload in 10 regions: one child; 10 payloads: what passes the cap is said");
	pe[0] = small_pe(0x31, &pn[0]);
	img = dropper(pe, pn, 1, 10, &en);
	scan(img, en, &r, 0);
	for (i = 0; i < r.n; i++)
		holding += r.o[i].level != KOF_LEVEL_NONE && r.o[i].len >= 2 && r.o[i].b[0] == 'M' && r.o[i].b[1] == 'Z';
	CKR(holding == 1u, "the same payload written 10 times came out as %u children (want 1)", holding);
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	free(pe[0]);
	for (k = 0; k < 10; k++)
		pe[k] = small_pe((uint8_t)(0x40 + k), &pn[k]);
	img = dropper(pe, pn, 10, 10, &en);
	s0 = *kscan_stats(g_sc);
	scan(img, en, &r, 0);
	s1 = *kscan_stats(g_sc);
	holding = 0;
	for (i = 0; i < r.n; i++)
		holding += r.o[i].level != KOF_LEVEL_NONE && r.o[i].len >= 2 && r.o[i].b[0] == 'M' && r.o[i].b[1] == 'Z';
	CKR(holding == 10u || s1.limit_hits > s0.limit_hits, "10 different payloads came out as %u children and no limit was said", holding);
	run_free(&r);
	free(img);
	for (k = 0; k < 10; k++)
		free(pe[k]);
	ROW_END();
}

static void j6(void)
{
	struct as a;
	struct elf_spec s;
	struct run r;
	uint8_t *img;
	uint32_t n, i, from, found = 0;
	enum { LOOP = 1, OEP };

	ROW_BEGIN("EMU-J6", "a UPX-shaped stub: one image whose entry is the OEP");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 1, 0xbe); as_fix(&a, FX_ABS32, OEP, 0);          /* mov esi, OEP */
	MOV_R32(&a, 1, 0);
	from = a.n - 4u;
	L(&a, LOOP);
	E(&a, 3, 0x80, 0x36, 0x5a); E(&a, 3, 0x48, 0xff, 0xc6); J8(&a, 0xe2, LOOP);
	JMP32(&a, OEP);
	as_fill(&a, 16 - (a.n % 16u), 0x90);
	L(&a, OEP);
	{
		struct as p;
		uint32_t len;

		as_init(&p, 0x80, 0);
		MOV_R32(&p, 3, 0x600d); E(&p, 2, 0x89, 0xd8); EXIT(&p, 1);
		len = p.n;
		for (i = 0; i < len; i++)
			as_byte(&a, (uint8_t)(p.b[i] ^ 0x5a));
		memcpy(a.b + from, &len, 4);
		as_free(&p);
	}
	CKR(as_done(&a), "assemble");
	x86_spec(&s, 1, &a);
	s.seg0_flags = 7;
	img = elf_write(&s, &n);
	scan(img, n, &r, 0);
	for (i = 0; i < r.n; i++) {
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;

		if (r.o[i].level != KOF_LEVEL_UNPACK || r.o[i].len < 64u || memcmp(r.o[i].b, "\177ELF", 4))
			continue;
		memset(&ei, 0, sizeof ei); itab_elf(&ei);
		memset(&o, 0, sizeof o);
		if (kgenome_elf_image_parse(kof_buf_make(r.o[i].b, r.o[i].len), itab_elf(&ei), &o)) {
			uint64_t ent;

			memcpy(&ent, r.o[i].b + 24, 8);
			found += ent == ADV_BASE + ADV_TEXT + LOFF(&a, OEP);
		}
	}
	CKR(found == 1u, "%u images with the OEP as entry (want 1); %u objects", found, r.n);
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	as_free(&a);
	ROW_END();
}

/* No row fails today. */

/* LZNT1 of `n` bytes as stored chunks (header: size less three, signature 3, bit 15 clear; up to 4096 bytes each): a valid stream with no token in it. */
static uint8_t *lznt1_stored(const uint8_t *in, uint32_t n, uint32_t *out_n)
{
	uint8_t *o = malloc((size_t)n + (n / 4096u + 1u) * 2u + 8u);
	uint32_t at = 0, i = 0;

	while (i < n) {
		const uint32_t take = n - i < 4096u ? n - i : 4096u;

		o[at++] = (uint8_t)((take - 1u) & 0xffu);
		o[at++] = (uint8_t)(0x30u | (((take - 1u) >> 8) & 0x0fu));
		memcpy(o + at, in + i, take);
		at += take;
		i += take;
	}
	*out_n = at;
	return o;
}

/* EMU-J7: a PE that asks RtlDecompressBuffer for a PE and never runs it: the engine decodes it (kuncoat) and the product comes back as a child. */
static void j7(void)
{
	struct as a;
	struct pe_spec s;
	struct run r;
	uint32_t pn, cn, n, i, mz = 0;
	uint8_t *pay = small_pe(0x5a, &pn), *comp = lznt1_stored(pay, pn, &cn), *img;
	const struct arg va[4] = { AV(0x10000000u), AV(0x4000), AV(0x3000), AV(4) };
	const struct arg rd[6] = { AV(2), AV(0x10000000u), AV(0x4000), AV(EIB + P_DATA_OFF + 0x100), AV(cn), AV(EIB + P_DATA_OFF) };
	uint8_t *data = calloc(1, 0x100u + cn);

	ROW_BEGIN("EMU-J7", "RtlDecompressBuffer on an LZNT1 stream: the engine decodes it into the guest, and the PE it holds comes back as a child");
	memcpy(data + 0x100, comp, cn);
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	api_call(&a, 0, "VirtualAlloc", 4, va);
	api_call(&a, 0, "RtlDecompressBuffer", 6, rd);
	PE_EXIT(&a, 0);
	(void)as_done(&a);
	memset(&s, 0, sizeof s);
	s.text = a.b;
	s.text_n = a.n;
	s.data = data;
	s.data_n = 0x100u + cn;
	s.entry_rva = PE_TEXT_RVA;
	img = pe_write(&s, &n);
	scan(img, n, &r, 0);
	for (i = 0; i < r.n; i++)
		mz += r.o[i].level != KOF_LEVEL_NONE && r.o[i].depth > 0 && r.o[i].len >= pn && !memcmp(r.o[i].b, pay, pn);
	CKR(r.decomp.call_id && r.decomp.buf == EIB + P_DATA_OFF + 0x100 && r.decomp.len == cn &&
	    r.decomp.va == 0x10000000u && r.decomp.span == pn, "missing decompression source or actual output range (call %u)", r.decomp.call_id);
	CKR(mz >= 1u, "no child holds the %u decompressed bytes (%u objects)", pn, r.n);
	if (g_row && g_row->fail)
		say(&r);
	run_free(&r);
	free(img);
	free(data);
	free(comp);
	free(pay);
	as_free(&a);
	ROW_END();
}

int main(int argc, char **argv)
{
	adv_known_set(NULL, 0u);
	g_eng = keng_open(argc > 1 ? argv[1] : "build/release/databases");
	if (!g_eng || !(g_sc = kscan_new(g_eng))) {
		printf("  FAIL cannot open the test database\n");
		return 1;
	}
	i1();
	SKIP("EMU-J1", "each basic block scanned once when it first runs", "NOT BUILDABLE: no carrier says when a block was scanned or how often");
	SKIP("EMU-J2", "execution from the last section / a resource / back to the EP, a fact each", "NOT BUILDABLE: no fact carrier for a run's transfers");
	SKIP("EMU-J3", "the EP patched by the program, a fact", "NOT BUILDABLE: no fact carrier");
	j4();
	j5();
	j6();
	j7();
	kscan_free(g_sc);
	keng_close(g_eng);
	return adv_summary("emu_adv_tree");
}
