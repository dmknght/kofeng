/*
 * walk_ep.c - THE WALK'S ENTRY PHASE AND ITS EVIDENCE (diag_walk_ep.c, diag_walk_pack.c), and the unpack gate that reads it (emu_unpack_gate.c), attacked
 * (owner 2026-12-17: the gate decides by what the code reached from the entry does; entropy is a supplement; the decode is reused, no second one).
 *
 *   classes    a positive and a negative per class: E3 (a store at a known address in another region: rip-relative, absolute, through a `lea`'d register),
 *              E4 (a store into an executable region, its own included), E7 (a loop transforming memory; the register-xor + store form), E8 (an ELF
 *              mprotect/mmap syscall; a PE import call to VirtualProtect); E5/E6 `unknown` only when the descent stopped or was cut (their rows: walk_ev_fd.c);
 *              the offsets reported are the instructions'
 *   tls        a PE whose entry is plain and whose TLS callback stores: the callback is a seed and its store is found
 *   imports    E8 of a PE with no import table, or one of other bytes: `unknown`, never "no"
 *   arch       a non-x86 object: UNSUPPORTED, every class unknown, nothing read
 *   bound      the bound function's floor, slope and ceiling; a descent cut by `max_insn` is OVER_BUDGET and a class it did not see is `unknown`
 *   stop       the first decisive class ends the descent (fewer instructions read than the closure has)
 *   reuse      the decodes: what the phase read is what the walk is handed - the walk's fresh decodes plus the phase's are the walk's reads (1.0 a place),
 *              the cache is given back when the walk is made, the walk continued the phase's descent (kgenome_diag_walk_ep_adopted; the layouts are
 *              counted in walk_ep_once.c), a phase asked after the walk reads the walk's decode and keeps nothing, the walk runs once
 *   ledger     the cache and the open descent are charged to the walk's holder: moved to a ledger with room it is charged, to one without it is given back and the walk decodes
 *              everything itself (the answer unchanged)
 *   gate       dense -> DENSE without the phase; a plain object -> NO, the phase's open descent kept and continued by the walk (R_OK, its instructions
 *              taken); evidence -> WALK, the open descent given back and the instructions kept; no walk holder -> NO for a plain object; NULL request
 *   hybrid     (step 2b) the only path from the entry is `mov rax, [slot]; jmp rax` (the map keeps no value read from memory): without the hybrid no class
 *              fires, with it the run's target is a seed and the hidden store fires E3 - each place decoded once (n_dec == kept == n_decoded); the
 *              same for push; ret and call rax and for a PE; a target the map holds is entered with no emulator (n_map); a fixed slot is no site;
 *              the slice bound (CUT_SLICE), the site table (CUT_SITES), the descent bound (CUT_ROUNDS), a refused slice (REFUSED, nothing run), no
 *              machine (NOMACH), the walk made first (NOCACHE), a target outside the code (n_outside); the emulator's address pause itself
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/diag_scan.h>
#include <phenotype/emu_unpack.h>
#include <phenotype/diag_private.h>              /* kgenome_diag_walk_ensure, kgenome_diag_walk_blocks (white box) */
#include <phenotype/diag_wrapper_private.h>      /* the walk's entry cache (white box) */
#include <genotype/image/pe_image.h>
#include "../../info_itab.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void w16(uint8_t *p, uint64_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint64_t v) { w16(p, v); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, v); w32(p + 4, v >> 32); }

#define E5E6 (KGENOME_DIAG_EV_E5 | KGENOME_DIAG_EV_E6)

/* EVERY DECODE, COUNTED (UNIT_LIBS_walk_ep wraps the one decoder entry the cursor calls, mk/tests.mk) */
static uint64_t n_dec;
uint32_t __real_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out)
{
	n_dec++;
	return __real_kgenome_cell_decode(arch, be, p, n, va, out);
}

/* ============================================================== ELF: code R+X at VA+0x1000, data R+W at VA+0x2000, no section table */
#define ESZ  0x3000u
#define VA   0x400000ull
#define CODE 0x1000u
#define DATA 0x2000u

static void build_elf(uint8_t *f, uint16_t mach, const uint8_t *code, uint32_t n)
{
	uint8_t *ph = f + 64;

	memset(f, 0, ESZ);
	memcpy(f, "\177ELF\2\1\1", 7);
	w16(f + 0x10, 2);
	w16(f + 0x12, mach);
	w32(f + 0x14, 1);
	w64(f + 0x18, VA + CODE);
	w64(f + 0x20, 64);
	w16(f + 0x34, 64);
	w16(f + 0x36, 56);
	w16(f + 0x38, 2);
	w16(f + 0x3a, 64);
	w32(ph, 1); w32(ph + 4, 4 | 1); w64(ph + 8, CODE); w64(ph + 16, VA + CODE); w64(ph + 24, VA + CODE);
	w64(ph + 32, 0x1000); w64(ph + 40, 0x1000); w64(ph + 48, 0x1000);
	ph += 56;
	w32(ph, 1); w32(ph + 4, 4 | 2); w64(ph + 8, DATA); w64(ph + 16, VA + DATA); w64(ph + 24, VA + DATA);
	w64(ph + 32, 0x1000); w64(ph + 40, 0x1000); w64(ph + 48, 0x1000);
	memcpy(f + CODE, code, n);
}

static int parse_elf(const uint8_t *f, uint32_t n, struct kgenome_elf_info *e, struct kgenome_obj *o)
{
	memset(e, 0, sizeof *e);
	memset(o, 0, sizeof *o);
	return kgenome_elf_image_parse(kof_buf_make(f, n), itab_elf(e), o);
}

/* rip-relative displacement of an instruction at code offset `off`, `len` bytes, naming VA `to` */
static uint32_t rel(uint32_t off, uint32_t len, uint64_t to)
{
	return (uint32_t)(to - (VA + CODE + off + len));
}

/* the phase over an ELF built from `code`, on a walk of its own */
static int ep_elf(const uint8_t *code, uint32_t n, uint64_t max_insn, struct kgenome_diag_walk_ep_res *res)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	int r;

	build_elf(f, 0x3e, code, n);
	if (!parse_elf(f, ESZ, &e, &ob))
		return -1;
	wk = kgenome_diag_walk_new();
	r = kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ, .max_insn = max_insn }, res);
	kgenome_diag_walk_free(wk);
	return r;
}

/* ============================================================== the classes */

static void t_e3(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[64];

	/* mov byte [rip+X], 1 into the data segment; ret */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + DATA + 0x10));
	CK(ep_elf(c, 8, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == CODE && r.ev.n[3] == 1u && r.stopped);
	CK(r.ev.unknown == E5E6 && r.n_seed == 1u && r.n_tls == 0u);
	/* the address through a `lea`'d register: lea rsi, [rip+X]; mov [rsi], al; ret (the map computes the `lea`) */
	memcpy(c, "\x48\x8d\x35\0\0\0\0\x88\x06\xc3", 10);
	w32(c + 3, rel(0, 7, VA + DATA + 0x20));
	CK(ep_elf(c, 10, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == CODE + 7u);
	/* absolute: mov esi, VA+DATA; mov [rsi+8], al; ret */
	memcpy(c, "\xbe\0\0\0\0\x88\x46\x08\xc3", 9);
	w32(c + 1, VA + DATA);
	CK(ep_elf(c, 9, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == CODE + 5u);
	/* negatives: a store outside every region, through an unknown register, through fs:, and a read of the data segment; ret */
	memcpy(c, "\xc6\x05\0\0\0\0\x01"          /* mov byte [rip+far], 1 */
		  "\x88\x07"                       /* mov [rdi], al         */
		  "\x64\x88\x04\x25\x10\0\0\0"     /* mov fs:[0x10], al     */
		  "\x8a\x05\0\0\0\0"               /* mov al, [rip+data]    */
		  "\xc3", 24);
	w32(c + 2, rel(0, 7, VA + 0x80000));
	w32(c + 19, rel(17, 6, VA + DATA));
	CK(ep_elf(c, 24, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.fired == 0u && r.ev.unknown == 0u && !r.stopped && r.n_insn == 5u);
	CK(r.ev.at[3] == KGENOME_BROKEN && r.ev.n[3] == 0u);
	/* the address of a `lea` is not a store: lea rsi, [rip+data]; ret */
	memcpy(c, "\x48\x8d\x35\0\0\0\0\xc3", 8);
	w32(c + 3, rel(0, 7, VA + DATA));
	CK(ep_elf(c, 8, 0, &r) == 1 && r.ev.fired == 0u);
}

static void t_e4(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[16];

	/* mov byte [rip+X], 0x90 into the code segment itself: E4, and not E3 (the same region) */
	memcpy(c, "\xc6\x05\0\0\0\0\x90\xc3", 8);
	w32(c + 2, rel(0, 7, VA + CODE + 0x100));
	CK(ep_elf(c, 8, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E4 && r.ev.at[4] == CODE && r.stopped);
	/* into the writable data: E3 and not E4 */
	w32(c + 2, rel(0, 7, VA + DATA + 0x100));
	CK(ep_elf(c, 8, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E3 && !(r.ev.unknown & KGENOME_DIAG_EV_E4));
}

static void t_e8_elf(void)
{
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[16];
	static const struct { uint32_t nr; int fires; } row[] = { { 10, 1 }, { 9, 1 }, { 1, 0 }, { 60, 0 }, { 125, 0 } };
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		memcpy(c, "\xb8\0\0\0\0\x0f\x05\xc3", 8);      /* mov eax, nr; syscall; ret */
		w32(c + 1, row[i].nr);
		CK(ep_elf(c, 8, 0, &r) == 1);
		CK(!!(r.ev.fired & KGENOME_DIAG_EV_E8) == row[i].fires);
		if (row[i].fires)
			CK(r.ev.at[8] == CODE + 5u && r.ev.fired == KGENOME_DIAG_EV_E8);
		else
			CK(r.ev.fired == 0u && !(r.ev.unknown & KGENOME_DIAG_EV_E8));
	}
	/* the number not known: syscall; ret */
	CK(ep_elf((const uint8_t *)"\x0f\x05\xc3", 3, 0, &r) == 1 && r.ev.fired == 0u);
}

static void t_e7(void)
{
	struct kgenome_diag_walk_ep_res r;

	/* mov rsi, rdi; mov ecx, 8; L: xor byte [rsi], 0x5a; inc rsi; dec ecx; jnz L; ret - the pointer is not known: no E3/E4, only the loop */
	static const uint8_t mem[] = { 0x48,0x89,0xfe, 0xb9,8,0,0,0, 0x80,0x36,0x5a, 0x48,0xff,0xc6, 0xff,0xc9, 0x75,0xf6, 0xc3 };
	/* L: mov al, [rsi]; xor al, 0x5a; mov [rsi], al; inc rsi; dec ecx; jnz L; ret */
	static const uint8_t reg[] = { 0x48,0x89,0xfe, 0xb9,8,0,0,0, 0x8a,0x06, 0x34,0x5a, 0x88,0x06, 0x48,0xff,0xc6, 0xff,0xc9, 0x75,0xf3, 0xc3 };
	/* L: inc rsi; dec ecx; jnz L; ret - a loop, no transform */
	static const uint8_t plain[] = { 0x48,0x89,0xfe, 0xb9,8,0,0,0, 0x48,0xff,0xc6, 0xff,0xc9, 0x75,0xf9, 0xc3 };
	/* L: xor al, 0x5a; dec ecx; jnz L; ret - a register xor and no store */
	static const uint8_t nostore[] = { 0x48,0x89,0xfe, 0xb9,8,0,0,0, 0x34,0x5a, 0xff,0xc9, 0x75,0xfa, 0xc3 };

	CK(ep_elf(mem, sizeof mem, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.ev.fired == KGENOME_DIAG_EV_E7 && r.ev.at[7] == CODE + 8u && !r.stopped && r.ev.unknown == 0u);
	CK(ep_elf(reg, sizeof reg, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E7 && r.ev.at[7] == CODE + 8u);
	CK(ep_elf(plain, sizeof plain, 0, &r) == 1);
	CK(r.ev.fired == 0u && r.ev.unknown == 0u);
	CK(ep_elf(nostore, sizeof nostore, 0, &r) == 1);
	CK(r.ev.fired == 0u && r.ev.unknown == 0u);
}

/* THE TWIN PATH: an ELF with a section table reads its regions from the sections (SHF_ALLOC), not the segments; a store into the code segment past the end of
 * .text is in no region (neither E3 nor E4: the sections said what is there) */
static void t_sections(void)
{
	static uint8_t f[ESZ + 0x200];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[8], *sh;
	static const struct { uint64_t to; uint32_t want; } row[] = {
		{ VA + CODE + 0x80, KGENOME_DIAG_EV_E4 },             /* inside .text (AX): E4, the same region */
		{ VA + DATA + 0x10, KGENOME_DIAG_EV_E3 },             /* inside .data (WA): E3 */
		{ VA + CODE + 0x800, 0 },                             /* the code SEGMENT, past .text: no section holds it */
	};
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
		w32(c + 2, rel(0, 7, row[i].to));
		build_elf(f, 0x3e, c, sizeof c);
		memset(f + ESZ, 0, 0x200);
		memcpy(f + ESZ + 0x100, "\0.text\0.data\0.shstrtab\0", 23);
		w64(f + 0x28, ESZ);                     /* e_shoff */
		w16(f + 0x3c, 4);                       /* e_shnum */
		w16(f + 0x3e, 3);                       /* e_shstrndx */
		sh = f + ESZ + 64;                      /* [1] .text: PROGBITS, ALLOC|EXEC, 0x100 bytes */
		w32(sh, 1); w32(sh + 4, 1); w64(sh + 8, 2 | 4); w64(sh + 16, VA + CODE); w64(sh + 24, CODE); w64(sh + 32, 0x100);
		sh += 64;                               /* [2] .data: PROGBITS, ALLOC|WRITE */
		w32(sh, 7); w32(sh + 4, 1); w64(sh + 8, 2 | 1); w64(sh + 16, VA + DATA); w64(sh + 24, DATA); w64(sh + 32, 0x100);
		sh += 64;                               /* [3] .shstrtab */
		w32(sh, 13); w32(sh + 4, 3); w64(sh + 24, ESZ + 0x100); w64(sh + 32, 23);
		CK(parse_elf(f, sizeof f, &e, &ob) && e.sec_count == 4u);
		wk = kgenome_diag_walk_new();
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = sizeof f }, &r) == 1);
		CK(r.status == KGENOME_OK && r.ev.fired == row[i].want && r.ev.unknown == (row[i].want ? E5E6 : 0u));
		kgenome_diag_walk_free(wk);
	}
}

/* the address forms the map can give: base + index * scale; and an object with no executable code has nothing to read */
static void t_forms(void)
{
	struct kgenome_diag_walk_ep_res r;
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	/* mov esi, VA+DATA; mov ecx, 4; mov [rsi+rcx*4], al; ret */
	uint8_t c[16];

	memcpy(c, "\xbe\0\0\0\0\xb9\x04\0\0\0\x88\x04\x8e\xc3", 14);
	w32(c + 1, VA + DATA);
	CK(ep_elf(c, 14, 0, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == CODE + 10u);
	/* the scale counts: base 8 bytes below .data, index 4 * 4 lands 8 bytes into it (E3; without the scale it would be the code segment, E4) */
	memcpy(c, "\xbe\0\0\0\0\xb9\x04\0\0\0\x88\x04\x8e\xc3", 14);
	w32(c + 1, VA + DATA - 8u);
	CK(ep_elf(c, 14, 0, &r) == 1 && r.ev.fired == KGENOME_DIAG_EV_E3);
	/* A VALUE IS NOT CARRIED INTO ANOTHER PATH (the map starts over where the descent starts a path: a place several paths may reach):
	 * mov esi, VA+DATA; test eax, eax; jz L; ret; L: mov [rsi], al; ret - the store's base is not known on L's path (a limit, pinned) */
	memcpy(c, "\xbe\0\0\0\0\x85\xc0\x74\x01\xc3\x88\x06\xc3", 13);
	w32(c + 1, VA + DATA);
	CK(ep_elf(c, 13, 0, &r) == 1 && r.status == KGENOME_OK && r.n_insn == 6u && r.ev.fired == 0u);
	/* the index not known: mov esi, VA+DATA; mov [rsi+rcx*4], al; ret */
	memcpy(c, "\xbe\0\0\0\0\x88\x04\x8e\xc3", 9);
	w32(c + 1, VA + DATA);
	CK(ep_elf(c, 9, 0, &r) == 1 && r.ev.fired == 0u);
	/* the code segment not executable: no span to read, BAD_INPUT, every class unknown; the gate answers NO */
	build_elf(f, 0x3e, (const uint8_t *)"\xc3", 1);
	w32(f + 64 + 4, 4);
	CK(parse_elf(f, ESZ, &e, &ob));
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 0);
	CK(r.status == KGENOME_BAD_INPUT && r.ev.unknown == KGENOME_DIAG_EV_ALL && r.n_seed == 1u);
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, NULL) == KGENOME_EMU_UNP_NO);
	/* a view the parse did not call valid: the gate refuses it before anything */
	build_elf(f, 0x3e, (const uint8_t *)"\xc3", 1);
	CK(parse_elf(f, ESZ, &e, &ob));
	e.valid = 0;
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, NULL) == KGENOME_EMU_UNP_NO);
	kgenome_diag_walk_free(wk);
}

static void t_arch(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	struct kgenome_diag_walk_ep_res r;

	build_elf(f, 0xb7, (const uint8_t *)"\xc0\x03\x5f\xd6", 4);   /* aarch64 ret */
	CK(parse_elf(f, ESZ, &e, &ob) && kgenome_diag_walkable(&ob));
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 0);
	CK(r.status == KGENOME_UNSUPPORTED && r.ev.unknown == KGENOME_DIAG_EV_ALL && r.ev.fired == 0u && r.n_insn == 0u);
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, NULL) == KGENOME_EMU_UNP_NO);
	/* the hostile requests: nothing read, BAD_INPUT, every class unknown */
	CK(kgenome_diag_walk_ep(NULL, &r) == 0 && r.status == KGENOME_BAD_INPUT && r.ev.unknown == KGENOME_DIAG_EV_ALL);
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .obj = &ob, .base = f, .size = ESZ }, &r) == 0 && r.status == KGENOME_BAD_INPUT);
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, NULL) == 0);
	kgenome_diag_walk_free(wk);
}

static void t_bound(void)
{
	struct kgenome_diag_walk_ep_res r;
	static uint8_t c[0x400];

	CK(kgenome_diag_walk_ep_bound(0) == KGENOME_DIAG_WALK_EP_INSN_MIN);
	CK(kgenome_diag_walk_ep_bound(16000) == KGENOME_DIAG_WALK_EP_INSN_MIN + 1000u);
	CK(kgenome_diag_walk_ep_bound(UINT64_MAX / 2u) == KGENOME_DIAG_WALK_EP_INSN_MAX);
	/* 0x3ff nops and a ret: under 8 instructions allowed the descent is cut and every class it could not see is unknown */
	memset(c, 0x90, sizeof c);
	c[sizeof c - 1u] = 0xc3;
	CK(ep_elf(c, sizeof c, 8, &r) == 1);
	CK(r.status == KGENOME_OVER_BUDGET && r.max_insn == 8u && r.n_insn <= 9u && r.ev.fired == 0u);
	CK((r.ev.unknown & (KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4 | KGENOME_DIAG_EV_E7 | KGENOME_DIAG_EV_E8)) ==
	   (KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4 | KGENOME_DIAG_EV_E7 | KGENOME_DIAG_EV_E8));
	/* the default bound reads it whole */
	CK(ep_elf(c, sizeof c, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.n_insn == sizeof c && r.max_insn == kgenome_diag_walk_ep_bound(0x1000) && r.ev.unknown == 0u);
	/* the gate, cut: NO, and the cut said in the result (the engine reports it, oc_scan_limit) */
	{
		static uint8_t f[ESZ];
		static struct kgenome_elf_info e;
		struct kgenome_obj ob;
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		struct kgenome_emu_unp_gate_res g;

		build_elf(f, 0x3e, c, sizeof c);
		CK(parse_elf(f, ESZ, &e, &ob));
		CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk, .max_insn = 8 }, &g) ==
		   KGENOME_EMU_UNP_NO);
		CK(g.ep.status == KGENOME_OVER_BUDGET && !g.dense);
		kgenome_diag_walk_free(wk);
	}
}

static void t_stop(void)
{
	struct kgenome_diag_walk_ep_res r;
	static uint8_t c[0x200];

	/* a store into data, then 0x1f0 nops: the store is decisive, the descent ends there */
	memset(c, 0x90, sizeof c);
	memcpy(c, "\xc6\x05\0\0\0\0\x01", 7);
	w32(c + 2, rel(0, 7, VA + DATA));
	c[sizeof c - 1u] = 0xc3;
	n_dec = 0;
	CK(ep_elf(c, sizeof c, 0, &r) == 1);
	CK(r.status == KGENOME_OK && r.stopped && r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.n[3] == 1u && r.n_insn == 1u && n_dec == 1u);
	/* the same with the store to an unknown place: read to the end */
	memcpy(c, "\xc6\x07\x01\x90\x90\x90\x90", 7);      /* mov byte [rdi], 1 */
	n_dec = 0;
	CK(ep_elf(c, sizeof c, 0, &r) == 1);
	CK(!r.stopped && r.ev.fired == 0u && r.n_insn == sizeof c - 2u && n_dec == r.n_insn);      /* (3 bytes, then 0x1fc nops and the ret) */
}

/* ============================================================== the decode, once */

static void t_reuse(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r, r2;
	const struct kgenome_cfg_obj *g;
	uint64_t d_ep, d_walk, d_base;
	static uint64_t blk[64][3];
	uint32_t nb = 0, k;
	/* call f; mov ecx, 3; L: dec ecx; jnz L; ret;  f (at +0x40): nop x4; ret */
	uint8_t c[0x48];

	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x3b\0\0\0\xb9\3\0\0\0\xff\xc9\x75\xfc\xc3", 15);
	memcpy(c + 0x40, "\x90\x90\x90\x90\xc3", 5);
	build_elf(f, 0x3e, c, sizeof c);
	CK(parse_elf(f, ESZ, &e, &ob));
	/* the walk alone: how many decodes it does (the base) */
	wk = kgenome_diag_walk_new();
	n_dec = 0;
	CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
	d_base = n_dec;
	g = kgenome_diag_walk_blocks(wk);
	for (k = 0; g && k < g->n_b && k < 64u; k++) {
		blk[k][0] = g->b[k].off;
		blk[k][1] = g->b[k].len;
		blk[k][2] = g->b[k].n_insn;
	}
	nb = k;
	kgenome_diag_walk_free(wk);
	/* the phase, then the walk: together no more decodes than the walk alone, each place once */
	wk = kgenome_diag_walk_new();
	n_dec = 0;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 1);
	d_ep = n_dec;
	CK(r.status == KGENOME_OK && r.n_insn == 10u && r.kept == r.n_insn && r.ev.fired == 0u && d_ep == r.n_insn);
	CK(wk->ep.v != NULL && wk->ep.n == r.kept && !wk->ep.refused);
	n_dec = 0;
	CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
	d_walk = n_dec;
	g = kgenome_diag_walk_blocks(wk);
	CK(g != NULL);
	if (g) {
		printf("  reuse: walk alone %llu decodes; entry phase %llu + walk %llu decodes for %llu places read (served %llu answers)\n",
		       (unsigned long long)d_base, (unsigned long long)d_ep, (unsigned long long)d_walk, (unsigned long long)g->n_insn,
		       (unsigned long long)kgenome_diag_walk_ep_served(wk));
		/* the phase moves decodes, it adds none: every place it read is not decoded by the walk */
		CK(d_ep + d_walk == d_base && d_walk == d_base - r.n_insn);
		CK(kgenome_diag_walk_ep_served(wk) >= r.kept);  /* (an answer a read: main's finder and the descent each ask) */
		/* the same graph as the walk alone: every block, its place, length and instruction count */
		CK(nb && g->n_b == nb);
		for (k = 0; k < nb && k < g->n_b; k++)
			CK(g->b[k].off == blk[k][0] && g->b[k].len == blk[k][1] && g->b[k].n_insn == blk[k][2]);
		/* KNOWN DEFECT WALK-FINDMAIN-1 (2026-12-17, M): this row pins it - main's finder reads past the callee's `ret` (91 decodes of unreached bytes) */
		CK(d_base > g->n_insn);
	}
	CK(wk->ep.v == NULL && wk->ep.n == 0u && wk->ep.g == NULL);     /* given back when the walk is made */
	CK(kgenome_diag_walk_runs(wk) == 1u);
	{
		uint64_t took = 0;

		/* a static executable (no interpreter) whose entry calls a start routine: the walk's library anchor reads that routine's closure first, which the
		 * phase's descent did not, so the walk builds from the start (named, R_LIBRARY) - from the phase's cache, nothing decoded again; a PE, or a static
		 * ELF with no start routine (t_gate), continues it (walk_ep_once.c counts the layouts) */
		CK(kgenome_diag_walk_ep_adopted(wk, &took) == KGENOME_CFG_OBJ_R_LIBRARY && took == 0u);
	}
	/* asked after a walk that kept no trace: decoded again, nothing kept, the walk not made again */
	n_dec = 0;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r2) == 1);
	CK(n_dec == r.n_insn);
	CK(r2.status == KGENOME_OK && r2.n_insn == r.n_insn && r2.kept == 0u && r2.ev.fired == 0u && wk->ep.v == NULL && wk->ep.g == NULL);
	CK(kgenome_diag_walk_runs(wk) == 1u);
	kgenome_diag_walk_free(wk);
	/* asked after a walk that kept its trace: the trace answers, no decode */
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 1));
	n_dec = 0;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r2) == 1);
	CK(n_dec == 0u && r2.n_insn == r.n_insn && r2.kept == 0u && kgenome_diag_walk_runs(wk) == 1u);
	kgenome_diag_walk_free(wk);
}

static void t_ledger(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r;
	struct kgenome_ledger roomy, tight;
	const struct kgenome_cfg_obj *g;
	uint64_t had, alone;
	static const uint8_t c[] = { 0x90, 0x90, 0x90, 0xc3 };

	build_elf(f, 0x3e, c, sizeof c);
	CK(parse_elf(f, ESZ, &e, &ob));
	wk = kgenome_diag_walk_new();           /* the decodes of the walk alone */
	n_dec = 0;
	CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
	alone = n_dec;
	kgenome_diag_walk_free(wk);
	/* charged to the holder it moves to, and given back when let go */
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 1 && r.kept == 4u);
	kgenome_ledger_init(&roomy, 64u << 20);
	kgenome_diag_walk_hold_ledger(wk, &roomy);
	/* (the cache is the instructions and their read order; the open descent the walk goes on from moves with them, charged on its own) */
	CK(wk->ep.v != NULL && wk->ep.charged == (uint64_t)wk->ep.cap * sizeof *wk->ep.v + (uint64_t)wk->ep.cap_ro * sizeof *wk->ep.ro &&
	   wk->ep.g != NULL && wk->ep.g_charged == wk->ep.g_bytes && wk->ep.g_bytes > 0u && roomy.used == wk->ep.charged + wk->ep.g_charged);
	had = roomy.used;
	kgenome_diag_walk_hold_ledger(wk, NULL);
	CK(wk->ep.v != NULL && wk->ep.charged == 0u && wk->ep.g != NULL && wk->ep.g_charged == 0u && roomy.used == 0u && had > 0u);
	/* asked again under the holder: the first cache is given back to the ledger before the second is charged */
	kgenome_diag_walk_hold_ledger(wk, &roomy);
	had = roomy.used;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 1 && r.kept == 4u);
	CK(roomy.used == had && wk->ep.charged != 0u);
	kgenome_diag_walk_hold_ledger(wk, NULL);
	/* asked again over OTHER bytes: what the first phase kept is of the first object and is not handed to the second's walk */
	{
		static uint8_t f2[ESZ];
		static struct kgenome_elf_info e2;
		struct kgenome_obj o2;
		struct kgenome_diag_walk_ep_res r2;
		static const uint8_t c2[] = { 0x48, 0x31, 0xc0, 0xc3 };    /* xor rax, rax; ret: other places than 4 nops */

		build_elf(f2, 0x3e, c2, sizeof c2);
		CK(parse_elf(f2, ESZ, &e2, &o2));
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &o2, .base = f2, .size = ESZ }, &r2) == 1);
		CK(r2.n_insn == 2u && r2.kept == 2u && wk->ep.n == 2u && wk->ep.base == f2 && wk->ep.v[0].len == 3u);
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 1 && r.kept == 4u);
		CK(wk->ep.n == 4u && wk->ep.base == f);
	}
	kgenome_diag_walk_ep_drop(NULL);
	{
		struct kgenome_diag_walk *w0 = kgenome_diag_walk_new();     /* a holder moved with no cache: nothing to charge */

		kgenome_diag_walk_hold_ledger(w0, &roomy);
		CK(w0->ep.v == NULL && w0->ep.charged == 0u);
		kgenome_diag_walk_hold_ledger(w0, NULL);
		kgenome_diag_walk_free(w0);
	}
	/* a holder with no room: the cache is given back, the walk decodes everything itself, the answer the same */
	kgenome_ledger_init(&tight, 1);
	kgenome_diag_walk_hold_ledger(wk, &tight);
	CK(wk->ep.v == NULL && wk->ep.charged == 0u);
	kgenome_diag_walk_hold_ledger(wk, NULL);
	n_dec = 0;
	CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
	g = kgenome_diag_walk_blocks(wk);
	CK(g && g->n_insn == 4u && n_dec == alone && kgenome_diag_walk_ep_served(wk) == 0u);
	kgenome_diag_walk_free(wk);
	/* a phase under a ledger with room for the descent and not for the cache (the smallest such limit, found by sweeping): the cache is refused (SOFT, said),
	 * nothing kept, the descent and its evidence the same */
	{
		uint8_t s[8];
		uint64_t lim, peak;
		int found = 0;

		memcpy(s, "\xc6\x05\0\0\0\0\x01\xc3", 8);
		w32(s + 2, rel(0, 7, VA + DATA));
		build_elf(f, 0x3e, s, sizeof s);
		CK(parse_elf(f, ESZ, &e, &ob));
		wk = kgenome_diag_walk_new();
		kgenome_ledger_init(&roomy, 64u << 20);
		kgenome_diag_walk_hold_ledger(wk, &roomy);
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r) == 1 && r.kept == 1u);
		peak = roomy.peak;
		kgenome_diag_walk_hold_ledger(wk, NULL);
		kgenome_diag_walk_free(wk);
		for (lim = 64; lim < peak && !found; lim += 64) {
			wk = kgenome_diag_walk_new();
			kgenome_ledger_init(&tight, lim);
			kgenome_diag_walk_hold_ledger(wk, &tight);
			(void)kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r);
			if (r.status == KGENOME_OK && wk->ep.refused) {
				found = 1;
				CK(r.kept == 0u && wk->ep.v == NULL && r.ev.fired == KGENOME_DIAG_EV_E3 && r.n_insn == 1u);
			} else if (r.status == KGENOME_OK) {
				CK(r.kept == 1u);       /* room for both: kept */
			}
			kgenome_diag_walk_hold_ledger(wk, NULL);
			CK(tight.used == 0u);   /* everything given back when let go */
			kgenome_diag_walk_free(wk);
		}
		printf("  ledger: the cache refused, the descent kept, at a limit of %llu bytes (peak %llu)\n", (unsigned long long)(lim - 64u), (unsigned long long)peak);
		CK(found);
		/* a loop under the same limit: its body is not in hand, so E7 is `unknown`, never a no */
		{
			static const uint8_t lp[] = { 0x48,0x89,0xfe, 0xb9,8,0,0,0, 0x80,0x36,0x5a, 0x48,0xff,0xc6, 0xff,0xc9, 0x75,0xf6, 0xc3 };
			uint64_t lim2;
			int seen = 0;

			build_elf(f, 0x3e, lp, sizeof lp);
			CK(parse_elf(f, ESZ, &e, &ob));
			for (lim2 = 64; lim2 < peak && !seen; lim2 += 64) {
				wk = kgenome_diag_walk_new();
				kgenome_ledger_init(&tight, lim2);
				kgenome_diag_walk_hold_ledger(wk, &tight);
				(void)kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ }, &r);
				if (r.status == KGENOME_OK && wk->ep.refused) {
					seen = 1;
					CK(r.ev.fired == 0u && (r.ev.unknown & KGENOME_DIAG_EV_E7));
				}
				kgenome_diag_walk_hold_ledger(wk, NULL);
				kgenome_diag_walk_free(wk);
			}
			CK(seen);
		}
	}
}

/* ============================================================== PE: .text RVA 0x1000 (raw 0x400), .data RVA 0x2000 (raw 0x1400) RW */
#define PSZ   0x2400u
#define PBASE 0x140000000ull

static void build_pe(uint8_t *f, const char *api, int tls)
{
	const uint32_t opt = 0x80u + 24u, sec = opt + 240u;
	uint8_t *s, *d = f + 0x1400;          /* RVA 0x2000 */

	memset(f, 0, PSZ);
	f[0] = 'M'; f[1] = 'Z';
	w32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	w16(f + 0x84, 0x8664);
	w16(f + 0x86, 2);
	w16(f + 0x94, 240);
	w16(f + 0x96, 0x0022);
	w16(f + opt, 0x20b);
	w32(f + opt + 16, 0x1000);
	w64(f + opt + 24, PBASE);
	w32(f + opt + 32, 0x1000);
	w32(f + opt + 36, 0x200);
	w32(f + opt + 56, 0x3000);
	w32(f + opt + 60, 0x400);
	w16(f + opt + 68, 2);
	w32(f + opt + 108, 16);
	w32(f + opt + 112 + 1 * 8, 0x2000);   /* imports */
	w32(f + opt + 112 + 1 * 8 + 4, 40);
	if (tls) {
		w32(f + opt + 112 + 9 * 8, 0x2400);
		w32(f + opt + 112 + 9 * 8 + 4, 40);
		w64(d + 0x400 + 24, PBASE + 0x2440);
		w64(d + 0x440, PBASE + 0x1100);
	}
	s = f + sec;
	memcpy(s, ".text", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x1000); w32(s + 16, 0x1000); w32(s + 20, 0x400); w32(s + 36, 0x60000020u);
	s += 40;
	memcpy(s, ".data", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x2000); w32(s + 16, 0x1000); w32(s + 20, 0x1400); w32(s + 36, 0xc0000040u);
	/* one descriptor: INT 0x2100, name 0x2200, IAT 0x2180; the hint/name at 0x2300 */
	w32(d + 0, 0x2100); w32(d + 12, 0x2200); w32(d + 16, 0x2180);
	w64(d + 0x100, 0x2300);
	w64(d + 0x180, 0x2300);
	memcpy(d + 0x200, "KERNEL32.dll", 13);
	memcpy(d + 0x302, api, strlen(api) + 1);
	/* the entry: call [rip -> IAT slot]; ret */
	memcpy(f + 0x400, "\xff\x15\0\0\0\0\xc3", 7);
	w32(f + 0x402, 0x2180u - (0x1000u + 6u));
}

static int parse_pe(const uint8_t *f, uint32_t n, struct kgenome_pe_info *p, struct kgenome_obj *o)
{
	memset(p, 0, sizeof *p);
	memset(o, 0, sizeof *o);
	return kgenome_pe_image_parse(kof_buf_make(f, n), itab_pe(p), o);
}

static void t_pe(void)
{
	static uint8_t f[PSZ], other[PSZ];
	static struct kgenome_pe_info p, p2;
	struct kgenome_obj ob, ob2;
	struct kgenome_pe_imptab imp, imp2;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r;
	static const struct { const char *api; int fires; } row[] = {
		{ "VirtualProtect", 1 }, { "NtProtectVirtualMemory", 1 }, { "VirtualAllocEx", 1 }, { "HeapCreate", 1 }, { "GetProcAddress", 1 },
		{ "LoadLibraryA", 1 }, { "GetModuleHandleW", 1 }, { "ExitProcess", 0 }, { "Sleep", 0 }
	};
	unsigned i;

	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		build_pe(f, row[i].api, 0);
		CK(parse_pe(f, PSZ, &p, &ob));
		memset(&imp, 0, sizeof imp);
		kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
		CK(imp.n == 1u);
		wk = kgenome_diag_walk_new();
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp }, &r) == 1);
		if (row[i].fires)
			CK(r.ev.fired == KGENOME_DIAG_EV_E8 && r.ev.at[8] == 0x400u && r.stopped);
		else
			CK(r.ev.fired == 0u && r.ev.unknown == 0u);
		kgenome_diag_walk_free(wk);
		kgenome_pe_imptab_free(&imp);
	}
	/* two imports, the call through the second; an import by ordinal (no name to read); a call through a slot that is no import */
	{
		static const struct { uint64_t int1; uint32_t slot; uint32_t want; } row2[] = {
			{ 0x2320, 0x2188, KGENOME_DIAG_EV_E8 },          /* [Sleep, VirtualProtect], call the second */
			{ 0x2320, 0x2180, 0 },                           /* the first: Sleep */
			{ 0x8000000000000001ull, 0x2188, 0 },            /* the second by ordinal 1: no name */
			{ 0x2320, 0x2400, 0 },                           /* a data word of .data, no import */
		};
		unsigned j;

		for (j = 0; j < sizeof row2 / sizeof row2[0]; j++) {
			build_pe(f, "Sleep", 0);
			w64(f + 0x1400 + 0x108, row2[j].int1);
			w64(f + 0x1400 + 0x188, row2[j].int1);
			memcpy(f + 0x1400 + 0x322, "VirtualProtect", 15);
			w32(f + 0x402, row2[j].slot - (0x1000u + 6u));
			CK(parse_pe(f, PSZ, &p, &ob));
			memset(&imp, 0, sizeof imp);
			kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
			CK(imp.n == 2u);
			wk = kgenome_diag_walk_new();
			CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp }, &r) == 1);
			CK(r.ev.fired == row2[j].want && !(r.ev.unknown & KGENOME_DIAG_EV_E8));
			kgenome_diag_walk_free(wk);
			kgenome_pe_imptab_free(&imp);
		}
	}
	/* D-W4: the slot loaded into a register and called through it (`mov rax, [slot]; call rax`) is the slot; a value changed after the load is not */
	{
		static const struct { const char *code; unsigned n; uint32_t want; } row3[] = {
			{ "\x48\x8b\x05\0\0\0\0\xff\xd0\xc3", 10, KGENOME_DIAG_EV_E8 },              /* mov rax, [slot]; call rax */
			{ "\x48\x8b\x05\0\0\0\0\xff\xe0", 9, KGENOME_DIAG_EV_E8 },                    /* mov rax, [slot]; jmp rax */
			{ "\x48\x8b\x05\0\0\0\0\x48\x83\xc0\x08\xff\xd0\xc3", 14, 0 },             /* mov rax, [slot]; add rax, 8; call rax */
		};
		unsigned j;

		for (j = 0; j < sizeof row3 / sizeof row3[0]; j++) {
			build_pe(f, "VirtualProtect", 0);
			memset(f + 0x400, 0xcc, 0x20);
			memcpy(f + 0x400, row3[j].code, row3[j].n);
			w32(f + 0x403, 0x2180u - (0x1000u + 7u));
			CK(parse_pe(f, PSZ, &p, &ob));
			memset(&imp, 0, sizeof imp);
			kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
			wk = kgenome_diag_walk_new();
			CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp }, &r) == 1);
			CK((r.ev.fired & KGENOME_DIAG_EV_E8) == row3[j].want);
			CK(!row3[j].want || r.ev.at[8] == 0x407u);
			kgenome_diag_walk_free(wk);
			kgenome_pe_imptab_free(&imp);
		}
	}
	/* no import table, or one of other bytes: E8 cannot be named, unknown */
	build_pe(f, "VirtualProtect", 0);
	CK(parse_pe(f, PSZ, &p, &ob));
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ }, &r) == 1);
	CK(r.ev.fired == 0u && (r.ev.unknown & KGENOME_DIAG_EV_E8));
	memcpy(other, f, PSZ);
	CK(parse_pe(other, PSZ, &p2, &ob2));
	memset(&imp2, 0, sizeof imp2);
	kgenome_pe_imptab_build_led(kof_buf_make(other, PSZ), &p2, &imp2, NULL);
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp2 }, &r) == 1);
	CK(r.ev.fired == 0u && (r.ev.unknown & KGENOME_DIAG_EV_E8));
	kgenome_pe_imptab_free(&imp2);
	kgenome_diag_walk_free(wk);

	/* TLS: the entry calls Sleep (nothing), the callback at RVA 0x1100 stores into .data: a seed of its own, its store found */
	build_pe(f, "Sleep", 1);
	memcpy(f + 0x500, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(f + 0x502, 0x2010u - (0x1100u + 7u));
	CK(parse_pe(f, PSZ, &p, &ob));
	memset(&imp, 0, sizeof imp);
	kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp }, &r) == 1);
	CK(r.n_seed == 2u && r.n_tls == 1u && r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == 0x500u);
	/* the gate: the same object opens for the walk's reason */
	{
		struct kgenome_emu_unp_gate_res g;

		CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = PSZ, .wk = wk, .imports = &imp }, &g) ==
		   KGENOME_EMU_UNP_WHY_WALK);
		CK(g.why == KGENOME_EMU_UNP_WHY_WALK && g.refused == KGENOME_EMU_UNP_RAN && !g.dense && g.ep.ev.fired == KGENOME_DIAG_EV_E3);
	}
	kgenome_diag_walk_free(wk);
	kgenome_pe_imptab_free(&imp);
}

/* ============================================================== the gate */

static void t_gate(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_emu_unp_gate_res g;
	uint64_t x = 0x9e3779b97f4a7c15ull;
	uint32_t i;
	uint8_t c[8];

	/* dense code: DENSE, the phase not run */
	build_elf(f, 0x3e, (const uint8_t *)"\xc3", 1);
	for (i = CODE + 1u; i < CODE + 0x1000u; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		f[i] = (uint8_t)(x >> 24);
	}
	CK(parse_elf(f, ESZ, &e, &ob));
	wk = kgenome_diag_walk_new();
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, &g) == KGENOME_EMU_UNP_WHY_DENSE);
	CK(g.dense && g.ep.n_insn == 0u && wk->ep.v == NULL);
	kgenome_diag_walk_free(wk);

	/* plain: NO; with no walk holder the phase cannot run: NO */
	build_elf(f, 0x3e, (const uint8_t *)"\x90\x90\xc3", 3);
	CK(parse_elf(f, ESZ, &e, &ob));
	wk = kgenome_diag_walk_new();
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, &g) == KGENOME_EMU_UNP_NO);
	CK(!g.dense && g.ep.status == KGENOME_OK && g.ep.n_insn == 3u && g.refused == KGENOME_EMU_UNP_RAN);
	/* not a packer: the phase's open descent is kept for the walk, which continues it (the graph laid out once) and takes its 3 instructions (a static ELF
	 * with no start routine: no library anchor, nothing to read first) */
	CK(wk->ep.g != NULL && wk->ep.v != NULL);
	{
		uint64_t took = 0;

		CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
		CK(kgenome_diag_walk_ep_adopted(wk, &took) == KGENOME_CFG_OBJ_R_OK && took == 3u && wk->ep.g == NULL && wk->ep.g_charged == 0u);
	}
	kgenome_diag_walk_free(wk);
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ }, &g) == KGENOME_EMU_UNP_NO);
	CK(g.ep.n_insn == 0u);

	/* evidence: WALK */
	memcpy(c, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(c + 2, rel(0, 7, VA + CODE + 0x80));
	build_elf(f, 0x3e, c, sizeof c);
	CK(parse_elf(f, ESZ, &e, &ob));
	wk = kgenome_diag_walk_new();
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, &g) == KGENOME_EMU_UNP_WHY_WALK);
	CK(g.ep.ev.fired == KGENOME_DIAG_EV_E4);
	/* a packer: the open descent is given back with its charge, the instructions are kept (the run reuses the decode) */
	CK(wk->ep.g == NULL && wk->ep.g_charged == 0u && wk->ep.v != NULL && wk->ep.n == g.ep.kept);
	{
		uint64_t took = 1;

		CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 0));
		CK(kgenome_diag_walk_ep_adopted(wk, &took) == KGENOME_CFG_OBJ_R_NONE && took == 0u);
	}
	kgenome_diag_walk_free(wk);

	/* hostile requests */
	CK(kgenome_emu_unp_gate(NULL, &g) == KGENOME_EMU_UNP_NO && g.why == KGENOME_EMU_UNP_NO);
	CK(kgenome_emu_unp_gate(NULL, NULL) == KGENOME_EMU_UNP_NO);
	CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = 0 }, &g) == KGENOME_EMU_UNP_NO);
}

/* ============================================================== the hybrid resolution (step 2b) */

#define HSLOT (DATA + 0x100u)           /* a data word: the target the code loads */

/* the phase with a hybrid of `slice` instructions (HY_ASK: the engine's slice; HY_NONE: no hybrid asked), on a walk of its own; n_dec counts its decodes */
#define HY_NONE UINT64_MAX
static int hy_elf(const uint8_t *f, uint64_t slice, struct kgenome_diag_walk_ep_res *res)
{
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_budget kb;
	uint64_t spent = 0;
	int r;

	if (!parse_elf(f, ESZ, &e, &ob))
		return -1;
	kgenome_budget_default(&kb, ESZ, ESZ);
	kb.max_insn = slice;
	kb.insn_spent = &spent;
	wk = kgenome_diag_walk_new();
	n_dec = 0;
	r = kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ,
				 .hybrid = slice == HY_NONE ? NULL : &kb }, res);
	/* what the machine executed is told to the caller's account, and is what the result says */
	if (slice != HY_NONE && res->hy.status == KGENOME_DIAG_WALK_EP_HY_RAN)
		CK(spent == res->hy.insn && spent > 0u);
	else
		CK(spent == 0u && res->hy.insn == 0u);
	kgenome_diag_walk_free(wk);
	return r;
}

/*
 * THE VALUE THE MAP CANNOT KNOW (since ep2a the evidence reader's map reads a load from an address it knows: `mov rax, [slot]` gives rax the word
 * the file holds, so `jmp rax` is entered by the descent and is no site). A slot holds its target rotated right by 8 and the code rotates it back
 * (`rol rax, 8`: an op the map does not model, so it drops the value) - what a packer's computed address is to the map.
 */
#define HY_ROL "\x48\xc1\xc0\x08"
static uint64_t hy_ror8(uint64_t v)
{
	return v >> 8 | v << 56;
}

/* the code at the entry, the slot holding `target` (rotated, HY_ROL), and the hidden code at CODE+0x80: mov byte [rip -> DATA+0x10], 1; ret (E3) */
static void hy_build(uint8_t *f, const uint8_t *code, uint32_t n, uint64_t target)
{
	uint8_t hid[8];

	build_elf(f, 0x3e, code, n);
	w64(f + HSLOT, hy_ror8(target));
	memcpy(hid, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(hid + 2, rel(0x80, 7, VA + DATA + 0x10));
	memcpy(f + CODE + 0x80, hid, 8);
}

static void t_hybrid(void)
{
	static uint8_t f[ESZ];
	struct kgenome_diag_walk_ep_res r;
	uint8_t c[0x80];

	/* THE OPT-IN MAP (ep2a): mov rax, [rip -> slot]; jmp rax - the map reads the slot's word, the descent enters it: no site, no emulator */
	memcpy(c, "\x48\x8b\x05\0\0\0\0\xff\xe0", 9);
	w32(c + 3, rel(0, 7, VA + HSLOT));
	hy_build(f, c, 9, VA + CODE + 0x80);
	w64(f + HSLOT, VA + CODE + 0x80);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_map == 1u && r.hy.n_site == 0u && r.hy.status == KGENOME_DIAG_WALK_EP_HY_NONE && r.ev.fired == KGENOME_DIAG_EV_E3 && n_dec == r.kept);

	/* mov rax, [rip -> slot]; rol rax, 8; jmp rax: the map drops the value, the descent ends at the jmp */
	memcpy(c, "\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 13);
	w32(c + 3, rel(0, 7, VA + HSLOT));
	hy_build(f, c, 13, VA + CODE + 0x80);
	/* RED before step 2b: nothing fires, the store the jump reaches is not read */
	CK(hy_elf(f, HY_NONE, &r) == 1);
	CK(r.ev.fired == 0u && r.hy.status == KGENOME_DIAG_WALK_EP_HY_NONE && r.hy.n_site == 1u && r.kept == 3u && n_dec == 3u);
	/* with the hybrid: one site reached, its target a seed, one descent more, E3 at the hidden store, every place decoded once */
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_RAN && r.hy.n_site == 1u && r.hy.n_hit == 1u && r.hy.n_resolved == 1u && r.hy.n_round == 1u);
	CK(r.hy.cut == 0u && r.hy.n_outside == 0u && r.hy.n_map == 0u && r.hy.insn >= 2u && r.hy.insn <= 16u);
	CK(r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == CODE + 0x80u && r.stopped);
	CK(r.kept == 4u && r.n_decoded == r.kept && n_dec == r.kept);   /* NO SECOND DECODE: the second descent read the first one's places from the cache */
	printf("  hybrid: sites %u hit %u resolved %u rounds %u, %llu emulated, %llu decodes for %u places\n", r.hy.n_site, r.hy.n_hit, r.hy.n_resolved,
	       r.hy.n_round, (unsigned long long)r.hy.insn, (unsigned long long)n_dec, r.kept);
	/* the slice refused (0): said, nothing run, nothing fires */
	CK(hy_elf(f, 0, &r) == 1);
	CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_REFUSED && r.hy.n_site == 1u && r.hy.n_hit == 0u && r.ev.fired == 0u);

	/* the slice bound: 100000 laps of `add edx, 3; dec ecx; jnz` before the jmp (two registers: not a delay loop the interpreter accounts without
	 * running, emu_loop.c); a slice of 1000 ends first - CUT_SLICE, the site not reached */
	memcpy(c, "\xb9\xa0\x86\x01\x00\x83\xc2\x03\xff\xc9\x75\xf9\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 25);
	w32(c + 15, rel(12, 7, VA + HSLOT));
	hy_build(f, c, 25, VA + CODE + 0x80);
	CK(hy_elf(f, 1000, &r) == 1);
	CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_RAN && (r.hy.cut & KGENOME_DIAG_WALK_EP_HY_CUT_SLICE) && r.hy.n_hit == 0u && r.ev.fired == 0u);
	CK(r.hy.insn >= 1000u && r.hy.insn <= 1001u && r.hy.stop == (uint32_t)KGENOME_EMU_STOP_BUDGET);
	/* a slice that pays for the loop reaches it */
	CK(hy_elf(f, 1u << 20, &r) == 1);
	CK(r.hy.cut == 0u && r.hy.n_hit == 1u && r.ev.fired == KGENOME_DIAG_EV_E3 && r.hy.insn > 200000u && n_dec == r.kept);

	/* a class fired already (E7: `xor [rdx], al; inc rdx; loop` before the jmp): the gate is open, a slice could change nothing - none is run */
	memcpy(c, "\x30\x02\x48\xff\xc2\xe2\xf9\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 20);
	w32(c + 10, rel(7, 7, VA + HSLOT));
	hy_build(f, c, 20, VA + CODE + 0x80);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.ev.fired == KGENOME_DIAG_EV_E7 && !r.stopped && r.hy.status == KGENOME_DIAG_WALK_EP_HY_NONE && r.hy.insn == 0u && r.hy.n_hit == 0u);
	CK(r.kept == 6u && n_dec == r.kept);

	/* push rax; ret (a jmp the map cannot name) */
	memcpy(c, "\x48\x8b\x05\0\0\0\0" HY_ROL "\x50\xc3", 13);
	w32(c + 3, rel(0, 7, VA + HSLOT));
	hy_build(f, c, 13, VA + CODE + 0x80);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_site == 1u && r.hy.n_resolved == 1u && r.ev.fired == KGENOME_DIAG_EV_E3 && n_dec == r.kept);
	/* call rax; ret: the callee */
	memcpy(c, "\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xd0\xc3", 14);
	w32(c + 3, rel(0, 7, VA + HSLOT));
	hy_build(f, c, 14, VA + CODE + 0x80);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_site == 1u && r.hy.n_resolved == 1u && r.ev.fired == KGENOME_DIAG_EV_E3 && n_dec == r.kept);

	/* a target the constant map holds is entered by the descent itself: mov eax, imm; jmp rax and push imm; ret - no site, no emulator */
	memcpy(c, "\xb8\0\0\0\0\xff\xe0", 7);
	w32(c + 1, VA + CODE + 0x80);
	hy_build(f, c, 7, 0);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_map == 1u && r.hy.n_site == 0u && r.hy.status == KGENOME_DIAG_WALK_EP_HY_NONE && r.ev.fired == KGENOME_DIAG_EV_E3);
	CK(hy_elf(f, HY_NONE, &r) == 1 && r.hy.n_map == 1u && r.ev.fired == KGENOME_DIAG_EV_E3);       /* (the map needs no hybrid asked) */
	memcpy(c, "\x68\0\0\0\0\xc3", 6);
	w32(c + 1, VA + CODE + 0x80);
	hy_build(f, c, 6, 0);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_map == 1u && r.hy.n_site == 0u && r.ev.fired == KGENOME_DIAG_EV_E3);
	/* a plain ret after something that is no push is no site; a jmp through a FIXED slot is no site (what a loader fills) */
	memcpy(c, "\x90\xc3", 2);
	hy_build(f, c, 2, 0);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1 && r.hy.n_site == 0u && r.hy.status == KGENOME_DIAG_WALK_EP_HY_NONE);
	memcpy(c, "\xff\x25\0\0\0\0", 6);
	w32(c + 2, rel(0, 6, VA + HSLOT));
	hy_build(f, c, 6, VA + CODE + 0x80);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1 && r.hy.n_site == 0u && r.ev.fired == 0u);

	/* a target outside the file's code: reached, said, nothing entered */
	memcpy(c, "\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 13);
	w32(c + 3, rel(0, 7, VA + HSLOT));
	hy_build(f, c, 13, 0x70000000ull);
	CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
	CK(r.hy.n_hit == 1u && r.hy.n_outside == 1u && r.hy.n_resolved == 0u && r.hy.n_round == 0u && r.ev.fired == 0u);

	/* THE SITE TABLE: 65 `call rax` (each a site; the callee a ret) - 64 watched, the 65th said (CUT_SITES); the callee is read once (n_known after) */
	{
		uint8_t big[0xa0];
		uint32_t k;

		memset(big, 0x90, sizeof big);
		memcpy(big, "\x48\x8b\x05\0\0\0\0" HY_ROL, 11);
		w32(big + 3, rel(0, 7, VA + HSLOT));
		for (k = 0; k < 65u; k++)
			memcpy(big + 11 + 2u * k, "\xff\xd0", 2);
		big[11 + 130] = 0xc3;
		build_elf(f, 0x3e, big, 11 + 131);
		w64(f + HSLOT, hy_ror8(VA + CODE + 0x300));             /* the callee: a ret */
		f[CODE + 0x300] = 0xc3;
		CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
		CK(r.hy.n_site == KGENOME_DIAG_WALK_EP_HY_SITES && (r.hy.cut & KGENOME_DIAG_WALK_EP_HY_CUT_SITES) && r.hy.n_resolved == 1u);
		CK(r.hy.n_known >= 1u && n_dec == r.kept);
	}
	/* THE DESCENT BOUND: lea rbx, [rip -> table + 64]; 17 x call [rbx + 8k - 64], each to a ret of its own - 16 descents, the 17th target said (CUT_ROUNDS) */
	{
		uint8_t t[0x40];
		uint32_t k;

		memset(t, 0x90, sizeof t);
		memcpy(t, "\x48\x8d\x1d\0\0\0\0", 7);
		w32(t + 3, rel(0, 7, VA + HSLOT + 64u));
		for (k = 0; k < 17u; k++) {
			t[7 + 3u * k] = 0xff;
			t[8 + 3u * k] = 0x53;
			t[9 + 3u * k] = (uint8_t)(8u * k - 64u);
		}
		t[7 + 51] = 0xc3;
		build_elf(f, 0x3e, t, 7 + 52);
		for (k = 0; k < 17u; k++) {
			w64(f + HSLOT + 8u * k, VA + CODE + 0x200 + k);
			f[CODE + 0x200 + k] = 0xc3;
		}
		CK(hy_elf(f, KGENOME_DIAG_WALK_EP_HY_INSN, &r) == 1);
		CK(r.hy.n_round == KGENOME_DIAG_WALK_EP_HY_ROUNDS && (r.hy.cut & KGENOME_DIAG_WALK_EP_HY_CUT_ROUNDS) && r.hy.n_hit == 17u);
		CK(n_dec == r.kept && r.kept == 19u + KGENOME_DIAG_WALK_EP_HY_ROUNDS);
	}

	/* the walk made first: the phase holds none of its instructions, no site is looked for (NOCACHE) */
	{
		static struct kgenome_elf_info e;
		struct kgenome_obj ob;
		struct kgenome_diag_walk *wk;
		struct kgenome_budget kb;

		memcpy(c, "\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 13);
		w32(c + 3, rel(0, 7, VA + HSLOT));
		hy_build(f, c, 13, VA + CODE + 0x80);
		CK(parse_elf(f, ESZ, &e, &ob));
		kgenome_budget_default(&kb, ESZ, ESZ);
		kb.max_insn = KGENOME_DIAG_WALK_EP_HY_INSN;
		wk = kgenome_diag_walk_new();
		CK(kgenome_diag_walk_ensure(wk, &ob, f, ESZ, 1));
		CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = ESZ, .hybrid = &kb }, &r) == 1);
		CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_NOCACHE && r.hy.insn == 0u);
		kgenome_diag_walk_free(wk);
	}
	/* the gate: the same object, NO without the hybrid and WALK with it */
	{
		static struct kgenome_elf_info e;
		struct kgenome_obj ob;
		struct kgenome_diag_walk *wk;
		struct kgenome_emu_unp_gate_res g;
		struct kgenome_budget kb;

		CK(parse_elf(f, ESZ, &e, &ob));
		kgenome_budget_default(&kb, ESZ, ESZ);
		kb.max_insn = KGENOME_DIAG_WALK_EP_HY_INSN;
		wk = kgenome_diag_walk_new();
		CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk }, &g) == KGENOME_EMU_UNP_NO);
		CK(kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = &ob, .file = f, .n = ESZ, .wk = wk, .hybrid = &kb }, &g) ==
		   KGENOME_EMU_UNP_WHY_WALK);
		CK(g.ep.hy.n_resolved == 1u && g.ep.ev.fired == KGENOME_DIAG_EV_E3);
		kgenome_diag_walk_free(wk);
	}
}

/* the PE twin: kgenome_emu_unp_build_pe drives it; no import table of these bytes: no machine (NOMACH) */
static void t_hybrid_pe(void)
{
	static uint8_t f[PSZ];
	static struct kgenome_pe_info p;
	struct kgenome_obj ob;
	struct kgenome_pe_imptab imp;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r;
	struct kgenome_budget kb;

	build_pe(f, "Sleep", 0);
	/* the entry: mov rax, [rip -> RVA 0x2800]; rol rax, 8; jmp rax; the slot holds RVA 0x1100 rotated (HY_ROL): mov byte [rip -> RVA 0x2010], 1; ret */
	memcpy(f + 0x400, "\x48\x8b\x05\0\0\0\0" HY_ROL "\xff\xe0", 13);
	w32(f + 0x403, 0x2800u - (0x1000u + 7u));
	w64(f + 0x1400 + 0x800, hy_ror8(PBASE + 0x1100));
	memcpy(f + 0x500, "\xc6\x05\0\0\0\0\x01\xc3", 8);
	w32(f + 0x502, 0x2010u - (0x1100u + 7u));
	CK(parse_pe(f, PSZ, &p, &ob));
	memset(&imp, 0, sizeof imp);
	kgenome_pe_imptab_build_led(kof_buf_make(f, PSZ), &p, &imp, NULL);
	kgenome_budget_default(&kb, PSZ, PSZ);
	kb.max_insn = KGENOME_DIAG_WALK_EP_HY_INSN;
	wk = kgenome_diag_walk_new();
	n_dec = 0;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .imports = &imp, .hybrid = &kb }, &r) == 1);
	CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_RAN && r.hy.n_hit == 1u && r.hy.n_resolved == 1u && r.ev.fired == KGENOME_DIAG_EV_E3 && r.ev.at[3] == 0x500u);
	CK(n_dec == r.kept && r.n_decoded == r.kept);
	kgenome_diag_walk_free(wk);
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .hybrid = &kb }, &r) == 1);
	CK(r.hy.status == KGENOME_DIAG_WALK_EP_HY_NOMACH && r.ev.fired == 0u);
	kgenome_diag_walk_free(wk);
	kgenome_pe_imptab_free(&imp);
}

/* the emulator's address pause (kgenome_emu_break_at): stops before the instruction, rip on it; the step runs it; the table's bound is said */
static void t_break(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_budget kb;
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *em;
	uint32_t k;

	/* nop; nop; mov eax, 7; nop; ... */
	build_elf(f, 0x3e, (const uint8_t *)"\x90\x90\xb8\x07\0\0\0\x90\x90\x90", 10);
	CK(parse_elf(f, ESZ, &e, &ob));
	kgenome_budget_default(&kb, ESZ, ESZ);
	kb.max_insn = 1000;
	em = kgenome_emu_unp_build(f, ESZ, &e, &kb, &rep);
	CK(em != NULL);
	if (!em)
		return;
	CK(kgenome_emu_break_at(em, rep.entry + 2u) == 1 && kgenome_emu_break_at(em, rep.entry + 2u) == 1);   /* (twice: one entry) */
	CK(kgenome_emu_run(em) == KGENOME_EMU_STOP_INSN && kgenome_emu_get_rip(em) == rep.entry + 2u && kgenome_emu_insn_count(em) == 2u);
	CK(kgenome_emu_run(em) == KGENOME_EMU_STOP_INSN && kgenome_emu_insn_count(em) == 2u);    /* resumable: it pauses there again */
	CK(kgenome_emu_step(em) == KGENOME_EMU_STOP_BUDGET && kgenome_emu_get_rip(em) == rep.entry + 7u &&
	   kgenome_emu_get_reg(em, KGENOME_EMU_RAX) == 7u);
	kgenome_emu_break_del(em, rep.entry + 2u);
	kgenome_emu_break_del(em, rep.entry + 99u);             /* (not armed: nothing) */
	for (k = 0; k < KGENOME_EMU_BREAK_MAX; k++)
		CK(kgenome_emu_break_at(em, 0x1000u + k) == 1);
	CK(kgenome_emu_break_at(em, 0x9000u) == 0 && (kgenome_emu_hit(em) & KGENOME_EMU_HIT_DECL));
	CK(kgenome_emu_break_at(NULL, 1) == 0);
	kgenome_emu_break_del(NULL, 1);
	kgenome_emu_free(em);
	CK(kgenome_emu_unp_build_pe(NULL) == NULL);
}

static void t_names(void)
{
	char b[64];

	CK(!strcmp(kgenome_diag_ev_names(0, b, sizeof b), "-"));
	CK(!strcmp(kgenome_diag_ev_names(KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E8, b, sizeof b), "E3,E8"));
	CK(!strcmp(kgenome_diag_ev_names(KGENOME_DIAG_EV_ALL, b, sizeof b), "E3,E4,E5,E6,E7,E8"));
	CK(!strcmp(kgenome_diag_ev_names(KGENOME_DIAG_EV_ALL, b, 6), "E3"));
	CK(!strcmp(kgenome_diag_ev_names(KGENOME_DIAG_EV_ALL, NULL, 0), ""));
}

int main(void)
{
	t_e3();
	t_e4();
	t_e8_elf();
	t_e7();
	t_sections();
	t_forms();
	t_arch();
	t_bound();
	t_stop();
	t_reuse();
	t_ledger();
	t_pe();
	t_gate();
	t_hybrid();
	t_hybrid_pe();
	t_break();
	t_names();
	printf("walk entry phase: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
