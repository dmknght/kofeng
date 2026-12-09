/*
 * obj_store - the object's store (scanners/objctx_store.c, fix_pipe P4): what a module submits about the object is held in ONE
 * place, charged to the scanner's ceiling, and a submission the ceiling cannot pay for is refused AND SAID.
 *
 * The defect this pins RED (fix_pipe P4, 2026-12-06, M): an import a module reported (the `sym_import` slot) was strdup'd into a
 * table the scanner kept across objects and charged nothing, so an object whose ceiling was spent still kept every reported
 * import, silently, and the ledger never saw the bytes (CLAUDE.md 12: "a new allocation class is charged to the scanner's
 * ledger"). Why the old tests missed it: (b) every test that reports an import (api_engine_modabi.c) runs with a ceiling that has
 * room, and none read the ledger after the report.
 *
 * Also pinned, true before and after: a repeated (dll, fn) is kept once and answers 1 without a second charge; a declared
 * decrypted range (`norm_patch`) the ceiling cannot pay for is refused with a limit; the object's end gives every charged byte
 * back. Driven through the context the scanner hands a module (kof_mod_attach), as scan_modctx.c does.
 *
 * The capacity is the scanner's (fix_pipe P5, 2026-12-06; owner: "không free trong loop mà free tổng thể toàn bộ data"): the store
 * freed its buffers at every object's end and allocated them again for the next, and its charge went with them. RED on the old code
 * (M): t_reuse (the object's end gave the charge back, so the second object charged again) and t_trim (nothing left to give back).
 * Why the old tests missed it: (c) they checked that the charge came back at the object's end, which was the per-object free itself;
 * no test ran a second object on the same scanner. Also pinned: values read after the pool grew many times (t_grow_read: a value is
 * found by its offset, never by a pointer kept across a submission; run under ASAN by `make unit-asan`), and a scanner reused for
 * 1000 objects holds one capacity (t_many).
 *
 * The charge is read from the engine's count (kof_budget_room): a kept buffer is charged there (oc_kept_grew), not to the tree's
 * resident bytes.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_state.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkofeng/kofcore/kofbudget.h"

static int fails;

static void ok(int cond, const char *what)
{
	printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
	if (!cond)
		fails++;
}

/* a fresh object on `sc`, a PE context of 4096 bytes, and a ceiling with `room` bytes left */
static void object(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint64_t room)
{
	sx_obj_begin(sc);
	memset(ctx, 0, sizeof *ctx);
	kof_mod_attach(ctx, sc);
	ctx->format = KOF_FMT_PE;
	ctx->obj_size = 4096;
	sc->ledger.resident_max = sc->ledger.resident + room;
}

/* what the engine's count has left: a kept buffer's charge is taken from it */
static uint64_t room(const struct kof_scanner *sc)
{
	return kof_budget_room(sc->eng->budget);
}

static void t_import_charged(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t r1;

	object(sc, &ctx, 1u << 20);
	ok(oc_sym_import(&ctx, "kernel32.dll", "VirtualAlloc") == 1, "an import is kept");
	r1 = room(sc);
	ok(sc->store.charged > 0, "and what it holds is charged");
	ok(oc_sym_import(&ctx, "kernel32.dll", "VirtualAlloc") == 1, "the same (dll, fn) again answers kept");
	ok(room(sc) == r1, "and is not charged twice");
	sx_obj_begin(sc);
	ok(room(sc) == r1, "the object's end keeps the capacity and its charge");
}

/* A refusal is said: a store with no capacity kept and no room. */
static void t_refused(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t hits;

	oc_store_free(sc);
	object(sc, &ctx, 0);
	hits = sc->st.limit_hits;
	ok(oc_sym_import(&ctx, "kernel32.dll", "LoadLibraryA") == 0, "a ceiling with no room refuses a reported import");
	ok(sc->st.limit_hits == hits + 1u, "and the refusal is said (limit_hits)");
	sx_obj_begin(sc);
}

/* A second object on the same scanner reuses the capacity: no new charge, and the rows start from none. */
static void t_reuse(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t r1;
	char fn[32];
	int i, same = 1;

	object(sc, &ctx, 1u << 20);
	for (i = 0; i < 40; i++) {
		snprintf(fn, sizeof fn, "Fn%d", i);
		(void)oc_sym_import(&ctx, "a.dll", fn);
	}
	r1 = room(sc);
	sx_obj_begin(sc);
	ok(room(sc) == r1, "the object's end gives nothing back: the capacity is kept");
	object(sc, &ctx, 1u << 20);
	ok(oc_store_n(sc, KOF_STORE_IMPORT) == 0, "the next object starts with no rows");
	for (i = 0; i < 40; i++) {
		snprintf(fn, sizeof fn, "Fn%d", i);
		same &= oc_sym_import(&ctx, "a.dll", fn) == 1;
	}
	ok(same && oc_store_n(sc, KOF_STORE_IMPORT) == 40, "and keeps the same rows again");
	ok(room(sc) == r1, "into the capacity it had: no new charge");
	sx_obj_begin(sc);
}

/* Every value read back after the pool grew several times: each is found by its offset, so a grow moves nothing a reader holds. */
static void t_grow_read(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	char fn[32], want[48];
	uint32_t i, j, bad = 0;

	oc_store_free(sc);
	object(sc, &ctx, 1u << 24);
	for (i = 0; i < 600; i++) {
		snprintf(fn, sizeof fn, "Function_%u", i);
		if (!oc_sym_import(&ctx, "lib.dll", fn))
			bad++;
		for (j = 0; j <= i; j += 37) {          /* a read path between submissions, across every grow */
			const uint8_t *v = oc_store_value(sc, oc_store_row(sc, KOF_STORE_IMPORT, j));

			snprintf(want, sizeof want, "Function_%u", j);
			bad += strcmp((const char *)v, "lib.dll") || strcmp((const char *)v + 8, want);
		}
	}
	ok(!bad && oc_store_n(sc, KOF_STORE_IMPORT) == 600, "600 values read back right while the pool grew under them");
	sx_obj_begin(sc);
}

/* A scanner reused for 1000 objects holds one capacity: the charge after the first object is the charge after the last. */
static void t_many(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t r1 = 0;
	char fn[32];
	int o, i, drift = 0;

	for (o = 0; o < 1000; o++) {
		object(sc, &ctx, 1u << 20);
		for (i = 0; i < 20; i++) {
			snprintf(fn, sizeof fn, "F%d_%d", o & 3, i);
			(void)oc_sym_import(&ctx, "k.dll", fn);
		}
		(void)oc_norm_patch(&ctx, 16, 8, "12345678", 8);
		if (!o)
			r1 = room(sc);
		drift |= room(sc) != r1;
		sx_obj_begin(sc);
	}
	ok(!drift, "1000 objects on one scanner: one capacity, charged once");
}

/* A trim gives the capacity and its charge back. */
static void t_trim(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t r0, r1;

	oc_store_free(sc);
	r0 = room(sc);
	object(sc, &ctx, 1u << 20);
	(void)oc_sym_import(&ctx, "kernel32.dll", "Sleep");
	r1 = room(sc);
	ok(r1 < r0, "a kept capacity is charged to the engine");
	sx_obj_begin(sc);
	kof_scan_trim(sc, KOF_TRIM_CACHES);
	ok(sc->store.charged == 0 && !sc->store.pool, "a trim frees the store");
	ok(room(sc) >= r0, "and gives its charge back");
}

static void t_patch_charged(struct kof_scanner *sc)
{
	struct kof_obj_ctx ctx;
	uint64_t hits;
	static const uint8_t plain[8] = "secret!";

	object(sc, &ctx, 1u << 20);
	ok(oc_norm_patch(&ctx, 16, 8, plain, 8) == 1, "a declared decrypted range is kept");
	ok(oc_norm_patch(&ctx, 20, 8, plain, 8) == 0, "an overlapping one is the module's error, refused");
	ok(oc_norm_patch(&ctx, 32, 8, plain, 8) == 1, "the next one in order is kept");
	sx_obj_begin(sc);

	oc_store_free(sc);              /* no capacity kept: the next range must ask the room */
	object(sc, &ctx, 0);
	hits = sc->st.limit_hits;
	ok(oc_norm_patch(&ctx, 16, 8, plain, 8) == 0, "a ceiling with no room refuses a range");
	ok(sc->st.limit_hits == hits + 1u, "and the refusal is said");
	sx_obj_begin(sc);
}

int main(int argc, char **argv)
{
	kof_engine *eng = keng_open(argc > 1 ? argv[1] : "build/release/databases");
	struct kof_scanner *sc;

	printf("obj_store\n");
	if (!eng) {
		printf("FAIL no database\n");
		return 1;
	}
	sc = kof_scan_new(eng);
	if (!sc) {
		printf("FAIL no scanner\n");
		return 1;
	}
	t_import_charged(sc);
	t_refused(sc);
	t_patch_charged(sc);
	t_reuse(sc);
	t_grow_read(sc);
	t_many(sc);
	t_trim(sc);
	kof_scan_free(sc);
	keng_close(eng);
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
