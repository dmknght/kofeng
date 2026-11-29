/*
 * emu_so_noentry.c - a VALID shared object that declares no entry point (e_entry 0, as every library may) is never
 * "Damaged object" (DMG-1, owner 2026-11-23: "libcrypto damaged rõ ràng là scan thường bị").
 *
 * The object is constructed here (no sample bytes), the shape libcrypto.so.3 has: ELF64 x86-64 ET_DYN, e_entry 0,
 * one R+X PT_LOAD of ordinary code, one R PT_LOAD holding 32 KiB of high-entropy bytes (a library's constant
 * tables), and the name "mprotect" in its string bytes. That pair is the emulate gate's LOADER shape
 * (emu_unpack_gate.c: a 16 KiB ciphertext run in a non-code segment beside an import that can make memory
 * executable), so under --emu auto the gate opened, the run was refused because the object declares no entry
 * (emu_unpack_map.c), and the refusal was reported as KOF_BROKEN_DAMAGED (objctx_emu_gather.c) - a wrong result
 * for a valid file.
 *
 *   auto      the gate does not open on an object with nothing to start: no instruction, nothing broken
 *   only      a run asked for anyway is refused and says UNSUPPORTED (a library's initialisers are not run), not DAMAGED
 *   truncated an executable whose declared entry lies past the bytes the file holds still reads DAMAGED: that IS the
 *             file's statement about itself
 *
 * Why the old tests missed it: (b) every emulate test scanned an executable with an entry; no test scanned a library
 * whose data looks like a payload, and the corpus probe of 2026-11-23 ran heur max with the emulator off.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../../libkofeng/kofeng.h"

static int failures;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static void phdr(uint8_t *ph, uint32_t flags, uint64_t off, uint64_t va, uint64_t filesz, uint64_t memsz)
{
	put32(ph, 1);                           /* PT_LOAD */
	put32(ph + 4, flags);
	put64(ph + 8, off);
	put64(ph + 16, va);
	put64(ph + 24, va);
	put64(ph + 32, filesz);
	put64(ph + 40, memsz);
	put64(ph + 48, 0x1000);
}

#define DATA 0x8000u
#define SIZE (0x1000u + DATA)

/* `type` 3 (ET_DYN) with entry 0, or 2 (ET_EXEC) with an entry in the zero-filled tail of its code segment. */
static uint32_t build(uint8_t *f, int exec)
{
	uint64_t x = 0x9e3779b97f4a7c15ull;
	uint32_t i;

	memset(f, 0, SIZE);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, exec ? 2 : 3);
	put16(f + 18, 62);                      /* x86-64 */
	put32(f + 20, 1);
	put64(f + 24, exec ? 0x400000u + 0x1800u : 0);
	put64(f + 32, 64);                      /* phoff */
	put16(f + 52, 64);
	put16(f + 54, 56);
	put16(f + 56, 2);
	/* code: headers and plain instructions, memory size past the file size for the truncated case */
	phdr(f + 64, 5, 0, 0x400000u, 0x1000u, exec ? 0x2000u : 0x1000u);
	phdr(f + 120, 4, 0x1000u, 0x401000u + (exec ? 0x1000u : 0u), DATA, DATA);
	for (i = 0x200; i < 0xf00; i++)
		f[i] = (uint8_t)(i % 7 == 0 ? 0xc3 : 0x90);
	memcpy(f + 0xf00, "mprotect", 9);       /* with its NUL, as a dynamic string table holds it */
	/* a library's constant tables: high-entropy bytes, a xorshift stream */
	for (i = 0; i < DATA; i++) {
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		f[0x1000u + i] = (uint8_t)(x >> 24);
	}
	return SIZE;
}

struct seen {
	uint32_t top_broken;
	int      first;
};

static int on_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)bytes;
	(void)len;
	if (!s->first) {
		s->top_broken = res->broken;
		s->first = 1;
	}
	printf("  %s broken %s\n", name, res->broken ? kverdict_broken_name(res->broken) : "-");
	return 0;
}

static uint32_t run(kof_engine *eng, const uint8_t *f, uint32_t n, uint32_t emu_use, uint64_t *insn)
{
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;
	struct seen s;

	*insn = 0;
	if (!sc)
		return ~0u;
	memset(&o, 0, sizeof o);
	memset(&s, 0, sizeof s);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = emu_use;
	/* The first object reported is the one scanned (embed_var.c reads it the same way). */
	(void)kscan_bytes(sc, f, n, "lib.so", &o, on_obj, &s);
	*insn = kscan_stats(sc)->emu_insn;
	kscan_free(sc);
	return s.top_broken;
}

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("  FAIL %s\n", what);
		failures++;
	}
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	static uint8_t f[SIZE];
	uint32_t n, b;
	uint64_t insn;
	kof_engine *eng = keng_open(db);

	if (!eng) {
		printf("emu_so_noentry: cannot open %s\n", db);
		return 2;
	}
	n = build(f, 0);
	b = run(eng, f, n, KOF_EMU_AUTO, &insn);
	check(b != KOF_BROKEN_DAMAGED, "AUTO: a valid library with no entry point reads Damaged object");
	check(b == KOF_BROKEN_NONE && insn == 0, "AUTO: the gate opens on an object with nothing to start");
	b = run(eng, f, n, KOF_EMU_ONLY, &insn);
	check(b != KOF_BROKEN_DAMAGED, "ONLY: a run refused for no entry point reads Damaged object");
	check(b == KOF_BROKEN_UNSUPPORTED, "ONLY: the refusal is not said as UNSUPPORTED");
	n = build(f, 1);
	b = run(eng, f, n, KOF_EMU_ONLY, &insn);
	check(b == KOF_BROKEN_DAMAGED, "ONLY: an entry past the bytes the file holds no longer reads DAMAGED");
	keng_close(eng);
	printf(failures ? "emu_so_noentry: %d failure(s)\n" : "emu_so_noentry: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
