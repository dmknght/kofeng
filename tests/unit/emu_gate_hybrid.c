/*
 * emu_gate_hybrid.c - the gate's hybrid resolution through the engine (step 2b, 2026-12-17): a transfer the entry phase cannot
 * follow is resolved by a slice of the run, charged to the tree's interpreter allowance, and every way it ends short is said.
 *
 * The object is constructed here (no sample bytes): an ELF64 x86-64 executable, code at 0x401000 (R-X), data at 0x402000 (RW-):
 *
 *     entry: mov rax, [rip -> 0x402100] ; rol rax, 8 ; jmp rax
 *                                                       the slot holds the target rotated right by 8: the map reads the word (ep2a's opt-in
 *                                                       load) but drops it at the rol, an op it does not model - a computed address
 *     0x401080: mov byte [rip -> 0x402010], 1          a store into the image (E3) the jump reaches
 *               mov eax, 60 ; xor edi, edi ; syscall
 *
 * Rows: (1) the gate opens through the hybrid and the run is made, its slice charged to kof_stats.emu_insn; the same object whose
 * slot names nothing in the file is decided NO and runs only the slice, nothing said; (2) an allowance below the slice (max_emu_insn
 * 1000) is the allowance's refusal: emu_budget_denied and limit_hits move, nothing runs; (3) 100000 laps before the jump spend the
 * whole slice (65536) and end it unresolved with nothing found: the cut is reported (limit_hits), not a refusal.
 * Why the old tests missed it: (a) there was no hybrid; the gate's NO on an indirect jump was the answer (walk_ep.c t_hybrid is the RED row).
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../../libkofeng/kofeng.h"

#define FSZ   0x3000u
#define VA    0x400000ull
#define CODE  0x1000u
#define DATA  0x2000u
#define SLOT  (DATA + 0x100u)
#define HID   (CODE + 0x80u)

static int failures;

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static uint32_t rel(uint32_t off, uint32_t len, uint64_t to)
{
	return (uint32_t)(to - (VA + off + len));
}

static void phdr(uint8_t *ph, uint32_t flags, uint32_t off)
{
	put32(ph, 1);
	put32(ph + 4, flags);
	put64(ph + 8, off);
	put64(ph + 16, VA + off);
	put64(ph + 24, VA + off);
	put64(ph + 32, 0x1000);
	put64(ph + 40, 0x1000);
	put64(ph + 48, 0x1000);
}

/* `laps` > 0 puts `mov ecx, laps; L: add edx, 3; dec ecx; jnz L` before the load (two registers: not a delay loop emu_loop.c skips) */
static void build(uint8_t *f, uint64_t target, uint32_t laps)
{
	uint8_t *c = f + CODE;
	uint32_t o = 0;

	memset(f, 0, FSZ);
	memcpy(f, "\177ELF\2\1\1", 7);
	put16(f + 0x10, 2);
	put16(f + 0x12, 0x3e);
	put32(f + 0x14, 1);
	put64(f + 0x18, VA + CODE);
	put64(f + 0x20, 64);
	put16(f + 0x34, 64);
	put16(f + 0x36, 56);
	put16(f + 0x38, 2);
	put16(f + 0x3a, 64);
	phdr(f + 64, 4 | 1, CODE);
	phdr(f + 64 + 56, 4 | 2, DATA);
	if (laps) {
		c[0] = 0xb9;
		put32(c + 1, laps);
		memcpy(c + 5, "\x83\xc2\x03\xff\xc9\x75\xf9", 7);
		o = 12;
	}
	memcpy(c + o, "\x48\x8b\x05\0\0\0\0\x48\xc1\xc0\x08\xff\xe0", 13);
	put32(c + o + 3, rel(CODE + o, 7, VA + SLOT));
	put64(f + SLOT, target >> 8 | target << 56);
	memcpy(f + HID, "\xc6\x05\0\0\0\0\x01\xb8\x3c\0\0\0\x31\xff\x0f\x05", 16);
	put32(f + HID + 2, rel(HID, 7, VA + DATA + 0x10));
}

struct row {
	uint64_t insn, denied, limit;
};

static struct row run(kof_engine *eng, const uint8_t *f, uint64_t max_emu_insn)
{
	struct row r = { ~(uint64_t)0, 0, 0 };
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;

	if (!sc)
		return r;
	memset(&o, 0, sizeof o);
	o.emu_use = KOF_EMU_AUTO;
	o.max_emu_insn = max_emu_insn;
	(void)kscan_bytes(sc, f, FSZ, "emu_gate_hybrid", &o, NULL, NULL);
	r.insn = kscan_stats(sc)->emu_insn;
	r.denied = kscan_stats(sc)->emu_budget_denied;
	r.limit = kscan_stats(sc)->limit_hits;
	kscan_free(sc);
	return r;
}

static void ck(int ok, const char *what, const struct row *r)
{
	if (ok)
		return;
	printf("  FAIL %s (insn %llu denied %llu limit %llu)\n", what, (unsigned long long)r->insn, (unsigned long long)r->denied,
	       (unsigned long long)r->limit);
	failures++;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	static uint8_t f[FSZ];
	kof_engine *eng = keng_open(db);
	struct row a, b;

	if (!eng) {
		printf("emu_gate_hybrid: cannot open %s\n", db);
		return 2;
	}
	/* (1) the hybrid opens the gate: the slice (mov, rol, jmp) and the run (mov, rol, jmp, store, mov, xor, syscall) */
	build(f, VA + HID, 0);
	a = run(eng, f, 0);
	ck(a.insn >= 3u + 7u && a.denied == 0 && a.limit == 0, "the hybrid did not open the gate, or the run was not made", &a);
	/* the slot names nothing in the file: the slice runs (charged), the target is outside, the gate says NO, nothing is reported */
	build(f, 0x1234ull, 0);
	b = run(eng, f, 0);
	ck(b.insn >= 1u && b.insn <= 4u && b.denied == 0 && b.limit == 0, "an outside target: only the slice is charged, nothing said", &b);
	ck(a.insn > b.insn + 4u, "the opened object ran no more than the refused one", &a);
	/* (2) an allowance below the slice: the allowance's refusal, nothing run */
	build(f, VA + HID, 0);
	a = run(eng, f, 1000);
	ck(a.insn == 0 && a.denied == 1 && a.limit >= 1, "an allowance below the slice was not said as a refusal", &a);
	/* (3) the slice spent before the site: CUT_SLICE, nothing found, the cap reported on the object (no refusal) */
	build(f, VA + HID, 100000);
	a = run(eng, f, 0);
	ck(a.insn >= 65536u && a.insn <= 65536u + 2u && a.denied == 0 && a.limit >= 1, "the slice bound was not reported", &a);
	keng_close(eng);
	printf(failures ? "emu_gate_hybrid: %d failure(s)\n" : "emu_gate_hybrid: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
