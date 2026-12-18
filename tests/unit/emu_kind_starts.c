/*
 * emu_kind_starts.c - the emulate route starts an object where its LOADER would, not where e_entry / AddressOfEntryPoint
 * says when that is 0 (owner 2026-11-23: "dispatch cho PE và ELF"; the DMG-1 fix had answered "nothing to start" from
 * `e_entry == 0`, a proxy, and the PE half from `entry_rva == 0`).
 *
 * Every object is constructed here (no sample bytes), each the shape the gate selects (--emu auto, heur max):
 *
 *   so_ctor     ELF64 ET_DYN, e_entry 0, a PT_DYNAMIC whose DT_INIT_ARRAY names one constructor, the LOADER shape
 *               (a 32 KiB high-entropy run in a non-code PT_LOAD beside "mprotect"). The loader runs the constructor
 *               when it maps the library (an LD_PRELOAD implant's shape). OLD: the gate answered NO and nothing ran.
 *               2026-12-17: the LOADER shape is retired (walk gate, step 1) and the row now pins that it does not run.
 *   dll_tls     PE32+ x64 DLL, AddressOfEntryPoint 0, a TLS callback, its code section dense (DENSE shape). The loader
 *               calls the callback. OLD: the gate answered NO and nothing ran.
 *   dll_res     the same DLL with no TLS directory: nothing starts. NEW and OLD: no instruction; NEW also counts it in
 *               kof_stats.emu_no_start (the route does not apply, said, rule 4) - asked only when the field exists.
 *
 * Why the old tests missed it: (b) the only no-entry test (emu_so_noentry.c) has no constructor and no TLS callback, so
 * "entry 0 means nothing to start" was never put against an object that does start; the PE half had no test (a).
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

static void xs_fill(uint8_t *p, uint32_t n, uint64_t seed)
{
	uint64_t x = seed;
	uint32_t i;

	for (i = 0; i < n; i++) {
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		p[i] = (uint8_t)(x >> 24);
	}
}

/* ---- the ELF library ---- */
#define SO_DATA 0x8000u
#define SO_SIZE (0x1000u + SO_DATA)

static void phdr(uint8_t *ph, uint32_t type, uint32_t flags, uint64_t off, uint64_t va, uint64_t filesz, uint64_t memsz)
{
	put32(ph, type);
	put32(ph + 4, flags);
	put64(ph + 8, off);
	put64(ph + 16, va);
	put64(ph + 24, va);
	put64(ph + 32, filesz);
	put64(ph + 40, memsz);
	put64(ph + 48, 0x1000);
}

static uint32_t build_so(uint8_t *f, int ctor)
{
	uint32_t i;

	memset(f, 0, SO_SIZE);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, 3);                       /* ET_DYN */
	put16(f + 18, 62);
	put32(f + 20, 1);
	put64(f + 24, 0);                       /* e_entry 0: a library */
	put64(f + 32, 64);
	put16(f + 52, 64);
	put16(f + 54, 56);
	put16(f + 56, ctor ? 3 : 2);
	phdr(f + 64, 1, 5, 0, 0x400000u, 0x1000u, 0x1000u);
	phdr(f + 120, 1, 4, 0x1000u, 0x401000u, SO_DATA, SO_DATA);
	for (i = 0x200; i < 0xd00; i++)
		f[i] = 0x90;
	f[0xcff] = 0xc3;
	if (ctor) {
		/* PT_DYNAMIC at 0xe00: DT_INIT_ARRAY -> 0x400e80, DT_INIT_ARRAYSZ 8, DT_NULL; the array names 0x400200 */
		phdr(f + 176, 2, 6, 0xe00u, 0x400e00u, 0x30u, 0x30u);
		put64(f + 0xe00, 25); put64(f + 0xe08, 0x400e80u);
		put64(f + 0xe10, 27); put64(f + 0xe18, 8);
		put64(f + 0xe80, 0x400200u);
	}
	memcpy(f + 0xf00, "mprotect", 9);
	xs_fill(f + 0x1000, SO_DATA, 0x9e3779b97f4a7c15ull);
	return SO_SIZE;
}

/* ---- the PE DLL ---- */
#define PE_TEXT 0x4000u
#define PE_SIZE (0x400u + PE_TEXT + 0x200u)

static uint32_t build_dll(uint8_t *f, int tls)
{
	const uint32_t opt = 0x80u + 4u + 20u, sec = opt + 240u;
	uint8_t *s;

	memset(f, 0, PE_SIZE);
	f[0] = 'M'; f[1] = 'Z';
	put32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	put16(f + 0x84, 0x8664);                /* x64 */
	put16(f + 0x86, 2);                     /* two sections */
	put16(f + 0x94, 240);                   /* SizeOfOptionalHeader */
	put16(f + 0x96, 0x2022);                /* EXECUTABLE | LARGE_ADDRESS_AWARE | DLL */
	put16(f + opt, 0x20b);                  /* PE32+ */
	put32(f + opt + 16, 0);                 /* AddressOfEntryPoint 0 */
	put64(f + opt + 24, 0x180000000ull);
	put32(f + opt + 32, 0x1000);
	put32(f + opt + 36, 0x200);
	put32(f + opt + 56, 0x1000u + PE_TEXT + 0x1000u);
	put32(f + opt + 60, 0x400);
	put16(f + opt + 68, 2);                 /* GUI */
	put32(f + opt + 108, 16);
	if (tls) {
		put32(f + opt + 112 + 9 * 8, 0x1000u + PE_TEXT);      /* TLS directory in .data */
		put32(f + opt + 112 + 9 * 8 + 4, 40);
	}
	s = f + sec;
	memcpy(s, ".text", 5);
	put32(s + 8, PE_TEXT); put32(s + 12, 0x1000); put32(s + 16, PE_TEXT); put32(s + 20, 0x400);
	put32(s + 36, 0x60000020u);             /* CODE | EXECUTE | READ */
	s += 40;
	memcpy(s, ".data", 5);
	put32(s + 8, 0x200); put32(s + 12, 0x1000u + PE_TEXT); put32(s + 16, 0x200); put32(s + 20, 0x400u + PE_TEXT);
	put32(s + 36, 0xc0000040u);
	/* .text: a stub that returns at its start, then ciphertext - the DENSE shape */
	xs_fill(f + 0x400, PE_TEXT, 0x2545f4914f6cdd1dull);
	f[0x400] = 0x90; f[0x401] = 0x90; f[0x402] = 0xc3;
	if (tls) {
		uint8_t *d = f + 0x400u + PE_TEXT;

		/* IMAGE_TLS_DIRECTORY64: AddressOfCallBacks (VA) at +24 -> an array at .data+0x40 naming .text's start, then null */
		put64(d + 24, 0x180000000ull + 0x1000u + PE_TEXT + 0x40u);
		put64(d + 0x40, 0x180000000ull + 0x1000u);
	}
	return PE_SIZE;
}

struct seen {
	uint32_t top_broken;
	int      first;
};

static int on_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)name;
	(void)bytes;
	(void)len;
	if (!s->first) {
		s->top_broken = res->broken;
		s->first = 1;
	}
	return 0;
}

static uint32_t run(kof_engine *eng, const uint8_t *f, uint32_t n, const char *nm, struct kof_stats *st)
{
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;
	struct seen s;

	memset(st, 0, sizeof *st);
	if (!sc)
		return ~0u;
	memset(&o, 0, sizeof o);
	memset(&s, 0, sizeof s);
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.emu_use = KOF_EMU_AUTO;
	(void)kscan_bytes(sc, f, n, nm, &o, on_obj, &s);
	*st = *kscan_stats(sc);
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
	static uint8_t f[SO_SIZE > PE_SIZE ? SO_SIZE : PE_SIZE];
	struct kof_stats st;
	uint32_t n, b;
	kof_engine *eng = keng_open(db);

	if (!eng) {
		printf("emu_kind_starts: cannot open %s\n", db);
		return 2;
	}
	n = build_so(f, 1);
	b = run(eng, f, n, "ctor.so", &st);
	printf("  so_ctor   insn %llu broken %u\n", (unsigned long long)st.emu_insn, b);
	/* REPLACED 2026-12-17 (gate step 1): the LOADER shape this row was opened by is retired. The walk gate seeds its entry
	 * phase from the entry and the PE TLS callbacks only, so a constructor is not read and nothing fires: no run. Limit, not
	 * a verdict on the library; next: seed the phase from the object's start points (kgenome_elf_info.starts). */
	check(st.emu_insn == 0, "so_ctor: the retired LOADER shape still opened a library");
	check(b != KOF_BROKEN_DAMAGED, "so_ctor: a valid library reads Damaged object");
	n = build_so(f, 0);
	b = run(eng, f, n, "noctor.so", &st);
	printf("  so_plain  insn %llu broken %u\n", (unsigned long long)st.emu_insn, b);
	check(st.emu_insn == 0 && b == KOF_BROKEN_NONE, "so_plain: a library with nothing to start was run or marked");
#ifndef KIND_RED_OLD   /* the run against the code before the change: the field did not exist */
	/* REPLACED 2026-12-17: no shape fires on it any more (LOADER retired), so the gate never reaches "nothing to start" */
	check(st.emu_no_start == 0, "so_plain: counted as a shape with nothing to start, but no shape fires on it");
#endif
	n = build_dll(f, 1);
	b = run(eng, f, n, "tls.dll", &st);
	printf("  dll_tls   insn %llu broken %u\n", (unsigned long long)st.emu_insn, b);
	check(st.emu_insn > 0, "dll_tls: a DLL whose loader calls a TLS callback was not emulated from it");
	n = build_dll(f, 0);
	b = run(eng, f, n, "res.dll", &st);
	printf("  dll_res   insn %llu broken %u\n", (unsigned long long)st.emu_insn, b);
	check(st.emu_insn == 0 && b == KOF_BROKEN_NONE, "dll_res: a DLL with nothing to start was run or marked");
#ifndef KIND_RED_OLD   /* the run against the code before the change: the field did not exist */
	check(st.emu_no_start == 1, "dll_res: the route not applying was not counted (emu_no_start)");
#endif
	keng_close(eng);
	printf(failures ? "emu_kind_starts: %d failure(s)\n" : "emu_kind_starts: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
