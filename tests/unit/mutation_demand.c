/*
 * Exercise the first similarity request through the on-disk loader. A single
 * feed can still do an unnecessary walk. Count the work on a normal scan,
 * then ask for match details separately so reporting cannot trigger the walk
 * under test. No wall clock thresholds or installed signature corpus.
 */
#define _GNU_SOURCE
#include "form_pack.h"
#include "cfg_scene.h"
#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/analyzers/cfgsign.h"
#include "../../libkofeng/detectors/mutations/kofmutflt.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/kofdiagtree.h>
#include <kofmod/script.h>
#include <kofmod/elf.h>

static struct cs_obj elf;
static char db[] = "build/test/mutation_demand_XXXXXX";
static int failures;
static const char *row;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s line %d %s\n", row, __LINE__, #c); failures++; } } while (0)

struct work {
	unsigned insn, signs, bloom_keys, passed, before_sign;
};
static struct work work;
static struct kgenome_cfg_sign sketch;

static void instruction(const struct kgenome_cell_insn *in, int phase, unsigned arch, void *user)
{
	(void)in; (void)phase; (void)arch; (void)user;
	work.insn++;
}

enum kof_cfgsign_state __real_kof_cfgsign_function(const struct kof_cfgsign_req *, struct kof_cfgsign *);
enum kof_cfgsign_state __wrap_kof_cfgsign_function(const struct kof_cfgsign_req *, struct kof_cfgsign *);
enum kof_cfgsign_state __wrap_kof_cfgsign_function(const struct kof_cfgsign_req *rq, struct kof_cfgsign *out)
{
	enum kof_cfgsign_state result = __real_kof_cfgsign_function(rq, out);

	work.signs++;
	if (result == KOF_CFGSIGN_SIGNED && !sketch.n_key)
		sketch = out->sign;
	return result;
}

uint32_t __real_kof_fbank_pass_n(const struct kof_fbank *, const uint32_t *, const uint8_t *, uint32_t, uint32_t *);
uint32_t __wrap_kof_fbank_pass_n(const struct kof_fbank *, const uint32_t *, const uint8_t *, uint32_t, uint32_t *);
uint32_t __wrap_kof_fbank_pass_n(const struct kof_fbank *bank, const uint32_t *keys, const uint8_t *flat,
				uint32_t n, uint32_t *out)
{
	uint32_t passed = __real_kof_fbank_pass_n(bank, keys, flat, n, out);

	if (bank->filtered && bank->flt && n) {
		if (!work.signs)
			work.before_sign += n;
		work.bloom_keys += n;
		work.passed += passed;
	}
	return passed;
}

/* The fixture has a signable function and a separate writable PT_LOAD
 * whose bytes are exactly the block of the DATA form. */
static int fixture(void)
{
	struct cs_spec fn = { .nb = 16 };
	uint8_t *ph = elf.b + 64 + 56;
	unsigned i;

	for (i = 0; i + 2 < fn.nb; i++) {
		fn.kind[i] = CS_COND;
		fn.t[i] = i + 2;
	}
	if (!cs_build(&elf, &fn, 1, 0) || elf.n > 0x1000)
		return 0;
	cs_p16(elf.b + 56, 2);
	cs_p32(ph, 1);
	cs_p32(ph + 4, 6);
	cs_p64(ph + 8, 0x1000);
	cs_p64(ph + 16, CS_VA + 0x1000);
	cs_p64(ph + 24, CS_VA + 0x1000);
	cs_p64(ph + 32, BLK);
	cs_p64(ph + 40, BLK);
	cs_p64(ph + 48, 0x1000);
	make_bytes(elf.b + 0x1000, seed_of(1, 0));
	elf.n = 0x1000 + BLK;
	return 1;
}

/* ARM and FSET carry the exact CODE keys behind a WHEN this ELF fails (an architecture set, a format set): no reader here. */
enum rule { DATA, DATA2, PHP, LOW, MISS, CODE, ALL, ARM, FSET, COUNT };
static const char *const names[] = { "data", "other", "php", "low", "miss", "code", "all", "arm", "fset" };
#define INERT ((1u << PHP) | (1u << ARM) | (1u << FSET))
static uint8_t records[COUNT][KOF_FORM_MAX_WIRE + 1024];
static size_t lengths[COUNT];

/* The first CODE probe has unrelated keys. Replay the signed function as
 * an exact positive control so skipping all CODE readers cannot pass. */
static size_t code_record(uint8_t *out, enum rule r)
{
	struct kof_form *f = kof_form_new();
	struct kof_form_match *m = f ? kof_form_add_match(f, 1) : NULL;
	uint8_t wire[2048], sections[2100];
	struct kgenome_cfg_sign keys = sketch;
	size_t n = 0;

	/* LOW excludes the fixture keys at s->top. MISS admits them to the
	 * Bloom filter with a high upper bound and no common keys. */
	if (r != CODE && r != ARM && r != FSET) {
		keys.n_key = KGENOME_CFG_KEYS;
		for (uint32_t i = 0; i < keys.n_key; i++)
			keys.key[i] = (r == LOW ? 1u : UINT32_MAX - keys.n_key) + i;
	}
	if (m && kof_form_add_block(f, KOF_SCAN_ELF_CODE, 0, keys.key, keys.n_key) == 0) {
		m->kind = KOF_FORM_M_SIM;
		m->thresh = 100;
		m->n = 1;
		m->arg[0] = 0;
		f->n_sim++;
		if (kof_form_add_node(f, KOF_FORM_OP_LEAF, 0, 0) == 0 && !kof_form_check(f) &&
		    kof_form_wire_size(f) <= sizeof wire && kof_form_section_size(kof_form_wire_size(f)) <= sizeof sections) {
			size_t wn = kof_form_wire_write(f, wire);
			size_t sn = kof_form_section_write(wire, wn, sections);

			if (wn && sn)
				n = record(out, names[r], sections, sn);
		}
	}
	kof_form_free(f);
	return n;
}

static void add_rule(enum rule r, uint32_t mask)
{
	uint8_t *b = records[r];
	size_t n = mask == KOF_SCAN_ELF_CODE ? code_record(b, r) : form_record_in(b, names[r], r == DATA2 ? 2 : 1, 1, mask);

	CHECK(n);
	b[n++] = KDIG_SEC_WHEN;
	b[n++] = r == PHP || r == ARM ? 20 : 10;
	cs_p16(b + n, r == FSET ? KOF_FACT_FORMAT_SET : KOF_FACT_FORMAT);
	cs_p64(b + n + 2, r == FSET ? 1ull << KOF_FMT_SCRIPT : r == PHP ? KOF_FMT_SCRIPT : KOF_FMT_ELF);
	n += 10;
	if (r == ARM) {
		cs_p16(b + n, KOF_FACT_ARCH_SET);
		cs_p64(b + n + 2, 1ull << KOF_ARCH_ARM64);
		n += 10;
	}
	if (r == PHP) {
		cs_p16(b + n, KOF_FACT_OBJ_KIND);
		cs_p64(b + n + 2, KOF_SCRIPT_PHP);
		n += 10;
	}
	lengths[r] = n;
}

static int report(const char *name, const void *p, uint64_t len, const struct kof_result *res, void *user)
{
	(void)name; (void)p; (void)len;
	for (uint32_t i = 0; res && i < res->n_diag; i++)
		if (res->diag[i].state == KOF_DIAG_ST_MATCH)
			for (unsigned j = 0; j < COUNT; j++)
				if (!strcmp(res->diag[i].name, names[j]))
					*(unsigned *)user |= 1u << j;
	return 0;
}

static struct work scan(enum rule first, enum rule second)
{
	unsigned n = second == COUNT ? 1 : 2;
	uint8_t *rec[] = { records[first], n == 2 ? records[second] : NULL };
	size_t len[] = { lengths[first], n == 2 ? lengths[second] : 0 };
	unsigned active = ((1u << first) | (n == 2 ? 1u << second : 0)) & ~INERT;
	unsigned matches = 0;
	unsigned expected_asks = n - ((INERT >> first) & 1u) - (n == 2 && ((INERT >> second) & 1u));
	uint64_t asks;
	struct kof_scan_option opt = { .heur_level = KOF_HEUR_LEVEL_MAX, .emu_forbidden = 1, .on_insn = instruction };
	struct work observed = {0};
	kof_engine *eng;
	kof_scanner *sc;
	static char label[64];

	snprintf(label, sizeof label, "%s+%s", names[first], n == 2 ? names[second] : "none");
	row = label;
	write_kdig(db, "diag-demand.kdig", rec, len, n);
	eng = keng_open(db);
	sc = eng ? kscan_new(eng) : NULL;
	CHECK(sc && kdb_diagnoses(eng) == n && !kdb_diag_refused(eng));
	if (sc) {
		const struct kof_stats *st;
		work = (struct work){0};
		CHECK(kscan_bytes(sc, elf.b, elf.n, "fixture", &opt, NULL, NULL) > 0);
		observed = work;
		st = kscan_stats(sc);
		CHECK(st->objects == 1 && !st->limit_hits);
		CHECK(st->work_feeds == (active != 0));
		CHECK(st->work_form_asks == expected_asks);
		printf("  %-12s insn %u  CFG %u  Bloom %u/%u passed\n", row, work.insn, work.signs, work.passed, work.bloom_keys);
		/* Reuse the scanner across formats. PHP ALL must become active
		 * on a script and then be excluded again on the next ELF. */
		if (first == PHP || second == PHP) {
			static const char php[] = "<?php echo 'scanner fixture'; ?>";
			uint64_t feeds = st->work_feeds;

			CHECK(kscan_bytes(sc, php, sizeof php - 1, "fixture.php", &opt, NULL, NULL) > 0);
			st = kscan_stats(sc);
			CHECK(st->work_form_asks == expected_asks + 1 && st->work_feeds == feeds + 1);
		}
		asks = st->work_form_asks;
		kof_scan_set_explain(sc, 1);
		opt.on_insn = NULL;
		CHECK(kscan_bytes(sc, elf.b, elf.n, "fixture", &opt, report, &matches) > 0);
		CHECK(kscan_stats(sc)->work_form_asks == asks + expected_asks);
		CHECK(matches == (active & ((1u << DATA) | (1u << CODE) | (1u << ALL))));
		kscan_free(sc);
	}
	if (eng)
		keng_close(eng);
	return observed;
}

static void no_walk(enum rule first, enum rule second)
{
	struct work w = scan(first, second);

	CHECK(!w.insn && !w.signs);
}

int main(void)
{
	struct work probe, w;

	row = "setup";
	if (!fixture() || !mkdtemp(db))
		return 2;
	CHECK(copy_pack("build/test/databases-sigs", "sigs-amsi.ksig", db));
	CHECK(copy_pack("build/release/databases", "names.kdig", db));
	add_rule(DATA, KOF_SCAN_ELF_DATA);
	add_rule(DATA2, KOF_SCAN_ELF_DATA);
	add_rule(PHP, KOF_SCAN_ALL);
	add_rule(ALL, KOF_SCAN_ALL);
	add_rule(LOW, KOF_SCAN_ELF_CODE);
	add_rule(MISS, KOF_SCAN_ELF_CODE);
	no_walk(PHP, COUNT);
	no_walk(DATA, COUNT);
	no_walk(DATA, DATA2);
	w = scan(LOW, COUNT);
	CHECK(w.insn && w.signs && sketch.n_key && !w.bloom_keys);
	probe = scan(MISS, COUNT);
	CHECK(probe.insn == w.insn && probe.signs == w.signs);
	/* On CODE alone there are no DATA windows. The first nonempty
	 * Bloom batch must follow signing even when every key is rejected. */
	CHECK(probe.bloom_keys && !probe.before_sign && !probe.passed);
	if (sketch.n_key) {
		add_rule(CODE, KOF_SCAN_ELF_CODE);
		w = scan(CODE, COUNT);
		CHECK(w.insn && w.signs && !w.before_sign && w.passed);
		w = scan(DATA, CODE);
		CHECK(w.insn == probe.insn && w.signs == probe.signs);
		w = scan(CODE, DATA);
		CHECK(w.insn == probe.insn && w.signs == probe.signs);
		w = scan(MISS, CODE);
		CHECK(w.insn == probe.insn && w.signs == probe.signs);
		/* a CODE form ruled out by its architecture set or its format set asks no cut (oc_diag_ruled_out) */
		add_rule(ARM, KOF_SCAN_ELF_CODE);
		add_rule(FSET, KOF_SCAN_ELF_CODE);
		no_walk(ARM, COUNT);
		no_walk(FSET, COUNT);
		no_walk(DATA, ARM);
	}
	/* An eligible ALL reader still needs the function cut. Only the
	 * target predicate differs between the ALL and PHP blocks. */
	w = scan(ALL, COUNT);
	CHECK(w.insn == probe.insn && w.signs == probe.signs);
	w = scan(DATA, ALL);
	CHECK(w.insn == probe.insn && w.signs == probe.signs);
	w = scan(ALL, DATA);
	CHECK(w.insn == probe.insn && w.signs == probe.signs);
	probe = scan(DATA, COUNT);
	for (unsigned reverse = 0; reverse < 2; reverse++) {
		w = reverse ? scan(PHP, DATA) : scan(DATA, PHP);
		/* SCAN-DB-INACTIVE-ALL (fixed 2026-12-18): a PHP form is no reader of an ELF, so the DATA form's feed cuts no function */
		CHECK(!w.insn && !w.signs);
		/* and hashes no region the DATA form alone would not: the PHP form's ALL is not a reader here */
		CHECK(w.bloom_keys == probe.bloom_keys && w.passed == probe.passed);
	}
	rm_all(db);
	return failures != 0;
}
