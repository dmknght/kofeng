/*
 * fntab_derive.c - PHASE 2 OF THE METADATA PARTITION (phenotype/fntab_derive.c): functions of trust DERIVED in code no metadata declares, by recursive descent
 * from the declared starts in it. Every object is BUILT here (audit_pmeta_kit.h) from bytes that reproduce one shape; no malware is embedded.
 *
 * WHAT IT PINS
 *   noret     x86-64 and i386: entry `call f; call g; <garbage>` with g unable to return: the garbage is in no derived function and no unit starts at the
 *             fake call target it would spell; entry, f and g are DERIVED (entry: ENTRY|DERIVED_SEED, f and g: DERIVED_CALL); the rest is NONE
 *   tail      a jump to another entry is a tail call (not body); a jump to a place no call names is body, a further range when only padding separates it;
 *             across another function or exact code it starts a function (DERIVED_JUMP, PM5-D1) unless a conditional branch of the body also reaches it
 *   epilogue  (2026-11-30, T1-D9/T1-D10) a jump across unread bytes to a block that frees a frame it did not build is the jumper's further range,
 *             not a function; a target that lowers the stack first or moves it not at all still starts one
 *   trap      (2026-11-17, PM5-D2) the trap behind a call that does not return (ud2, hlt, int3) is the caller's; a nop there is not
 *   hole      (2026-11-17, FU-PM5-3) a gap between two runs of one body that is one run of the walk's padding is the body's (one range); a jump across bytes
 *             nothing read that are not padding leaves its target NONE and the jumper INCOMPLETE
 *   flags     an indirect jump (a switch) makes INCOMPLETE; bytes that do not decode make BROKEN; a recursion cycle makes ASSUMED_RET on both functions;
 *             a block two entries reach makes SHARED on both
 *   high      a call into the middle of an exact (HIGH) body is dropped and counted (n_derive_into_high); the HIGH unit is unchanged; a call to its start is not
 *   arm       A32: the same shape as x86-64 with `b .` for g; a Thumb entry derives nothing and is counted (n_derive_skipped)
 *   cover     every byte of the code is in exactly one unit, every time (the table's invariant), and the units are sorted and apart
 *   decode    with the object's walk, every instruction the descent reads is the walk's (served == asked): one decode for every later reader
 *   cap       the derivation's bound of memory: over it nothing is derived and the table says so (P_DERIVE_CAP, OVER_BUDGET); under it the code is derived
 * Why the old tests missed it: (a) the derivation is new: before it, every case here was one NONE unit.
 * Why the old tests missed trap/hole (2026-11-17): (c) t_tail CHECKED the hole as a further range (it pinned the limit as the answer); no row had a trap
 * behind a dead call; the jump-across rows had either a read block or only padding in the gap, never unread code (b: no boundary input).
 */
#include "audit_pmeta_kit.h"

#include <phenotype/diag_private.h>
#include <genotype/image/fntab.h>
#include "../../info_itab.h"

#define VB64 0x400000u
#define VB32 0x10000u
#define TX   0x100u             /* the file offset of .text */

static uint8_t img[4096];

/* An ET_EXEC object: .text = `code` at TX (n bytes), the entry at TX + `entry` (+ `thumb`), optionally a .symtab with one FUNC `hsz` bytes at TX + `hoff`. */
static size_t build(int is64, uint16_t machine, const uint8_t *code, size_t n, uint64_t entry, unsigned thumb, uint64_t hoff, uint64_t hsz)
{
	const uint64_t base = is64 ? VB64 : VB32;
	struct ak_elf e;
	static const char str[] = "\0h";
	const uint64_t at = (TX + n + 15u) & ~15ull;
	unsigned k = 1;

	memset(&e, 0, sizeof e);
	e.is64 = is64;
	e.machine = machine;
	e.etype = 2;
	e.base = base;
	e.entry = base + TX + entry + thumb;
	memset(img, 0, sizeof img);
	memcpy(img + TX, code, n);
	e.sec[k++] = (struct ak_sec){ ".text", 1, 6, TX, n, 0, 0, 0 };
	if (hsz) {
		const unsigned es = is64 ? 24u : 16u;

		e.sec[k] = (struct ak_sec){ ".symtab", 2, 0, at, 2u * es, k + 1u, 1, es };
		k++;
		e.sec[k++] = (struct ak_sec){ ".strtab", 3, 0, at + 2u * es, sizeof str, 0, 0, 0 };
		ak_sym(img, at + es, is64, 1, base + TX + hoff, hsz, (1 << 4) | 2, 1);
		memcpy(img + at + 2u * es, str, sizeof str);
	}
	e.nsec = k;
	e.load = at;            /* the PT_LOAD maps the headers and .text, not .symtab and the section table (2026-11-30: loaded words seed the walk) */
	return ak_elf_finish(img, sizeof img, &e, at + 0x80u, at + 0x100u);
}

/* The unit that starts at `off` (a file offset of .text: TX added), or NULL. */
static const struct kgenome_func *unit(const struct kgenome_func_set *fs, uint64_t off)
{
	const uint32_t i = kgenome_funcs_start(fs, TX + off);

	return i == KGENOME_FUNCS_NONE ? NULL : &fs->v[i];
}

/* (2026-11-30: the POINTER bit is left out of the source compared here: the ELF header's own e_entry word seeds the entry as a code pointer too, T1-D3;
 * t_noret pins that row once) */
static int derived(const struct kgenome_func *f, uint64_t len, uint16_t src, uint16_t flags)
{
	return f && f->trust == KGENOME_FN_TRUST_DERIVED && f->len == len && (f->source & ~KGENOME_FN_S_POINTER) == src && f->flags == flags &&
	       f->end_source == KGENOME_FN_E_REACH;
}

/* Every byte of [TX, TX + n) in exactly one unit (every range of every unit), the units sorted and apart. */
static int covered_once(const struct kgenome_func_set *fs, size_t n)
{
	static uint8_t hit[1024];
	uint32_t i, k;
	uint64_t o;

	memset(hit, 0, sizeof hit);
	for (i = 0; i < fs->n; i++) {
		if (i && fs->v[i - 1u].off + fs->v[i - 1u].len > fs->v[i].off)
			return 0;
		for (k = 0; k < kgenome_funcs_n_ranges(fs, i); k++) {
			const struct kgenome_func_range r = kgenome_funcs_range(fs, i, k);

			for (o = r.off; o < r.off + r.len; o++)
				if (o < TX || o >= TX + n || hit[o - TX]++)
					return 0;
		}
	}
	for (o = 0; o < n; o++)
		if (hit[o] != 1u)
			return 0;
	return 1;
}

/* entry `call f; call g; <garbage: call 0x2c>`; f `xor eax,eax; ret`; g: x86-64 `mov eax,60; syscall; ud2`, i386 `jmp $` */
static void t_noret(void)
{
	unsigned w;

	for (w = 0; w < 2; w++) {
		uint8_t c[0x30];
		struct kgenome_func_set fs;
		size_t n;

		printf("noret %s\n", w ? "i386 (g: jmp $)" : "x86-64 (g: syscall; ud2)");
		memset(c, 0xcc, sizeof c);
		memcpy(c, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00\xe8\x1d\x00\x00\x00", 15);
		memcpy(c + 0x10, "\x31\xc0\xc3", 3);
		if (w)
			memcpy(c + 0x20, "\xeb\xfe", 2);
		else
			memcpy(c + 0x20, "\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b", 9);
		c[0x2c] = 0xc3;
		n = build(!w, w ? 3 : 62, c, sizeof c, 0, 0, 0, 0);
		CK(n && ak_table(img, n, &fs));
		CK(derived(unit(&fs, 0), 10, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
		CK(derived(unit(&fs, 0x10), 3, KGENOME_FN_S_DERIVED_CALL, 0));
		CK(derived(unit(&fs, 0x20), w ? 2 : 9, KGENOME_FN_S_DERIVED_CALL, 0));
		CK(unit(&fs, 0x0a) && unit(&fs, 0x0a)->trust == KGENOME_FN_TRUST_NONE && unit(&fs, 0x0a)->len == 6);    /* the garbage: undeclared, not read */
		/* FLIP 2026-11-30 (owner Q1: a call does not stop a path, noreturn is a label): the descent reads on behind `call g` into the garbage (its block is
		 * cut there and belongs to no function: the NONE unit above), so the call the garbage spells is read and 0x2c is a function of its own */
		CK(derived(unit(&fs, 0x2c), 1, KGENOME_FN_S_DERIVED_CALL, 0));
		CK(fs.n == 8 && fs.n_undeclared == 4);
		/* FLIP 2026-11-30 (owner: no metadata source; every ELF is ELF_WALK): no NO_META case */
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && fs.state == KGENOME_FNTAB_PARTIAL && fs.partial == KGENOME_FNTAB_P_UNDECLARED);
		/* T1-D3 (M): the entry is a seed, not a code pointer; today the ELF header's e_entry word, read as a loaded data word, adds POINTER */
		CK(unit(&fs, 0) && !(unit(&fs, 0)->source & KGENOME_FN_S_POINTER));
		CK(covered_once(&fs, sizeof c));
		kgenome_funcs_free(&fs);
	}
}

/* entry `call f; call g; call k; ret`; f `jmp g` (g is an entry: a tail call); g `ret`; k `jmp m` (m no call names: body, apart: a further range); m `ret` */
static void t_tail(void)
{
	uint8_t c[0x60];
	struct kgenome_func_set fs;
	const struct kgenome_func *k;
	struct kgenome_func_range r;
	size_t n;

	printf("tail jumps\n");
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00\xe8\x21\x00\x00\x00\xc3", 16);
	memcpy(c + 0x10, "\xe9\x0b\x00\x00\x00", 5);
	c[0x20] = 0xc3;
	memcpy(c + 0x30, "\xe9\x1b\x00\x00\x00", 5);
	c[0x50] = 0xc3;
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0), 16, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
	CK(derived(unit(&fs, 0x10), 5, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x10)) == 1);
	CK(derived(unit(&fs, 0x20), 1, KGENOME_FN_S_DERIVED_CALL, 0));
	/* FLIP 2026-11-30 (owner: "mấy cái padding bỏ" - no padding runs, no padding claimed): the int3 run 0x35..0x50 is no hole of k's body any more but
	 * bytes nothing read, so the jump across it starts a function (DERIVED_JUMP, as across unread code); k is its own 5 bytes (it was one range 0x30..0x51) */
	CK(derived(unit(&fs, 0x30), 5, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x30)) == 1);
	CK(derived(unit(&fs, 0x50), 1, KGENOME_FN_S_DERIVED_JUMP, 0));
	CK(covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
	/* a tail jump BACK to an entry below it is a tail call too (no SHARED: an entry is nobody's body); and a body block below its own entry is a further
	 * range, the first range starts at the entry: entry `call g; call k2; call q; ret`, g `ret`, k2 `jmp g`, q `jmp b` with b below q (`ret`) */
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x1b\x00\x00\x00\xe8\x26\x00\x00\x00\xe8\x31\x00\x00\x00\xc3", 16);   /* call 0x20; call 0x30; call 0x40 */
	c[0x20] = 0xc3;
	memcpy(c + 0x30, "\xeb\xee", 2);                                 /* k2 0x30: jmp 0x20 */
	c[0x38] = 0xc3;                                                     /* b 0x38 */
	memcpy(c + 0x40, "\xeb\xf6", 2);                                 /* q 0x40: jmp 0x38 */
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0x30), 2, KGENOME_FN_S_DERIVED_CALL, 0) && derived(unit(&fs, 0x20), 1, KGENOME_FN_S_DERIVED_CALL, 0));
	k = unit(&fs, 0x40);
	CK(derived(k, 2, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x40)) == 1);
	/* FLIP 2026-11-30 ("mấy cái padding bỏ"): b, below q across unread int3, is a function of its own (DERIVED_JUMP), not a range of q with a padding hole */
	CK(derived(unit(&fs, 0x38), 1, KGENOME_FN_S_DERIVED_JUMP, 0));
	(void)r;
	CK(covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
	/* PM5-D1: a tail jump ACROSS another function to a place no call names starts a function of its own (DERIVED_JUMP), it is not a range of the jumper:
	 * entry `call k3; call h; ret`, k3 `jmp m`, h `ret` (between k3 and m), m `ret`. RED before the fix: k3 held m as a second range. (The padding-only gap
	 * of k above stays a hole of one function.) */
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x2b\x00\x00\x00\xe8\x36\x00\x00\x00\xc3", 11);   /* call 0x30; call 0x40; ret */
	memcpy(c + 0x30, "\xe9\x1b\x00\x00\x00", 5);                       /* k3 0x30: jmp 0x50 */
	c[0x40] = 0xc3;                                                         /* h */
	c[0x50] = 0xc3;                                                         /* m */
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0x30), 5, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x30)) == 1);
	CK(derived(unit(&fs, 0x50), 1, KGENOME_FN_S_DERIVED_JUMP, 0) && derived(unit(&fs, 0x40), 1, KGENOME_FN_S_DERIVED_CALL, 0));
	CK(covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
	/* ... and with a .symtab h FUNC 1 at 0x40, the same code. FLIP 2026-11-30 (owner: no symbol is a function source): h is the DERIVED callee, not HIGH */
	n = build(1, 62, c, sizeof c, 0, 0, 0x40, 1);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0x50), 1, KGENOME_FN_S_DERIVED_JUMP, 0) && derived(unit(&fs, 0x40), 1, KGENOME_FN_S_DERIVED_CALL, 0));
	kgenome_funcs_free(&fs);
	/* the NEAREST other run decides: A `jmp T` with only padding between A and T (T stays A's, a hole), T `jmp U` across h (U starts a function) */
	{
		uint8_t c2[0x70];

		memset(c2, 0xcc, sizeof c2);
		memcpy(c2, "\xe8\x2b\x00\x00\x00\xe8\x46\x00\x00\x00\xc3", 11);   /* call 0x30; call 0x50; ret */
		memcpy(c2 + 0x30, "\xeb\x0e", 2);                                       /* A 0x30: jmp 0x40 */
		memcpy(c2 + 0x40, "\xe9\x1b\x00\x00\x00", 5);                        /* T 0x40: jmp 0x60 */
		c2[0x50] = 0xc3;                                                          /* h */
		c2[0x60] = 0xc3;                                                          /* U */
		n = build(1, 62, c2, sizeof c2, 0, 0, 0, 0);
		CK(n && ak_table(img, n, &fs));
		/* FLIP 2026-11-30 ("mấy cái padding bỏ"): the int3 between A and T is no padding hole: T starts a function (DERIVED_JUMP) like U */
		CK(derived(unit(&fs, 0x30), 2, KGENOME_FN_S_DERIVED_CALL, 0) && derived(unit(&fs, 0x40), 5, KGENOME_FN_S_DERIVED_JUMP, 0));
		CK(derived(unit(&fs, 0x60), 1, KGENOME_FN_S_DERIVED_JUMP, 0) && covered_once(&fs, sizeof c2));
		kgenome_funcs_free(&fs);
	}
	/* a target a conditional branch of the same body also reaches stays body even across another function: k4 `je m2; jmp m2` */
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x2b\x00\x00\x00\xe8\x36\x00\x00\x00\xc3", 11);
	memcpy(c + 0x30, "\x74\x1e\xeb\x1c", 4);                              /* k4 0x30: je 0x50; jmp 0x50 */
	c[0x40] = 0xc3;
	c[0x50] = 0xc3;
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0x30), 4, KGENOME_FN_S_DERIVED_CALL, 0) && unit(&fs, 0x50) == NULL && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x30)) == 2);
	kgenome_funcs_free(&fs);
	/* a jump across bytes nothing read that are NOT padding (a function nobody calls, or data of the jumper: not known): the target is neither body nor a
	 * start. k5 `jmp m3` over `mov rax,rdi; ret` that no path reads: m3's run is NONE and k5 is INCOMPLETE. RED before 2026-11-17: m3 was a range of k5. */
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x2b\x00\x00\x00\xc3", 6);                         /* call 0x30; ret */
	memcpy(c + 0x30, "\xeb\x1e", 2);                                       /* k5 0x30: jmp 0x50 */
	memcpy(c + 0x40, "\x48\x89\xf8\xc3", 4);                             /* unread code */
	c[0x50] = 0xc3;                                                         /* m3 */
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	/* FLIP 2026-11-30 ("mấy cái padding bỏ": with no padding runs, padding and unread code are alike - bytes nothing read - and a jump across them starts
	 * a function, fntab_derive.c promote_jumps): m3 is DERIVED_JUMP and k5 is complete (it was: m3 NONE, k5 INCOMPLETE) */
	CK(derived(unit(&fs, 0x30), 2, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, kgenome_funcs_start(&fs, TX + 0x30)) == 1);
	CK(derived(unit(&fs, 0x50), 1, KGENOME_FN_S_DERIVED_JUMP, 0));
	CK(covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
}

/* T1-D9 / T1-D10 (2026-11-30): a jump across bytes no path read to a block that FREES a frame it did not build (its first instruction that moves the stack
 * pointer raises it: `leave`, `pop`, `add sp, imm`, `mov sp, bp`) is the jumper's own epilogue, not a function: a tail call leaves with the stack as it was
 * entered, so the place a tail call reaches never starts by freeing stack. x86-64 entry `call k; ret`; k `push rbp; mov rbp,rsp; sub rsp,0x20; jmp L` over
 * `mov rax,rdi; ret` that no path reads; L = each epilogue below: k holds L as its second range and no function starts at L. RED before the fix: L was
 * DERIVED_JUMP (the stdcall body lost its `ret N`, the caller's tail jump returned what nothing solved). The contrast rows keep the tail-call rule: L that
 * lowers the stack first (`push rbx`) or moves it not at all (`ret`) still starts a function. i386 `add esp,8; ret 8` (stdcall) is an epilogue too.
 * Why the old tests missed it: (b) every jump-across row had a target that is a whole function (`ret`); none jumped to a frame's teardown. */
static void t_epilogue(void)
{
	static const struct { const char *b; unsigned n; int is64; int epi; } row[] = {
		{ "\xc9\xc3", 2, 1, 1 },                             /* leave; ret */
		{ "\x5d\xc3", 2, 1, 1 },                             /* pop rbp; ret */
		{ "\x48\x83\xc4\x20\x5d\xc3", 6, 1, 1 },         /* add rsp,0x20; pop rbp; ret */
		{ "\x48\x89\xec\x5d\xc3", 5, 1, 1 },             /* mov rsp,rbp; pop rbp; ret */
		{ "\x31\xc0\x48\x8d\x65\x00\x5d\xc3", 8, 1, 1 }, /* xor eax,eax; lea rsp,[rbp+0]; pop rbp; ret */
		{ "\x83\xc4\x08\xc2\x08\x00", 6, 0, 1 },         /* i386: add esp,8; ret 8 */
		{ "\x53\x5b\xc3", 3, 1, 0 },                        /* push rbx; pop rbx; ret: lowers first, a function */
		{ "\xc3", 1, 1, 0 },                                  /* ret: moves nothing, a function */
		{ "\x48\x83\xec\x08\x48\x83\xc4\x08\xc3", 9, 1, 0 }, /* sub rsp,8; add rsp,8; ret: a function */
	};
	uint8_t c[0x60];
	struct kgenome_func_set fs;
	unsigned i;

	printf("epilogue across unread bytes\n");
	for (i = 0; i < sizeof row / sizeof row[0]; i++) {
		const struct kgenome_func *k;
		struct kgenome_func_range r;
		size_t n;
		uint32_t ki;
		const int f0 = hk_fails;

		memset(c, 0xcc, sizeof c);
		memcpy(c, "\xe8\x2b\x00\x00\x00\xc3", 6);                         /* call 0x30; ret */
		if (row[i].is64)
			memcpy(c + 0x30, "\x55\x48\x89\xe5\x48\x83\xec\x20\xeb\x16", 10); /* k: push rbp; mov rbp,rsp; sub rsp,0x20; jmp 0x50 */
		else
			memcpy(c + 0x30, "\x55\x89\xe5\x83\xec\x20\x90\x90\xeb\x16", 10);   /* k: push ebp; mov ebp,esp; sub esp,0x20; nop; nop; jmp 0x50 */
		memcpy(c + 0x40, "\x48\x89\xf8\xc3", 4);                               /* unread */
		memcpy(c + 0x50, row[i].b, row[i].n);                                    /* L */
		n = build(row[i].is64, row[i].is64 ? 62 : 3, c, sizeof c, 0, 0, 0, 0);
		CK(n && ak_table(img, n, &fs));
		k = unit(&fs, 0x30);
		ki = kgenome_funcs_start(&fs, TX + 0x30);
		if (row[i].epi) {
			CK(derived(k, 10, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, ki) == 2);
			r = ki == KGENOME_FUNCS_NONE || kgenome_funcs_n_ranges(&fs, ki) < 2 ? (struct kgenome_func_range){ 0, 0, 0 } : kgenome_funcs_range(&fs, ki, 1);
			CK(r.off == TX + 0x50 && r.len == row[i].n);
			CK(unit(&fs, 0x50) == NULL);
		} else {
			CK(derived(k, 10, KGENOME_FN_S_DERIVED_CALL, 0) && kgenome_funcs_n_ranges(&fs, ki) == 1);
			CK(derived(unit(&fs, 0x50), row[i].n, KGENOME_FN_S_DERIVED_JUMP, 0));
		}
		CK(covered_once(&fs, sizeof c));
		if (hk_fails != f0)
			printf("  row %u\n", i);
		kgenome_funcs_free(&fs);
	}
}

/* PM5-D2 (2026-11-17): the trap behind a call that does not return is the caller's. entry `call g; <T>` with g `jmp $` (x86-64): T = ud2 (0f 0b), hlt (f4),
 * int3 (cc) is in the entry's function; T = nop (90) is not a trap and stays NONE (it may be another function's first byte). RED before cfg_obj.c traps():
 * the entry was 5 bytes and T a NONE unit. */
static void t_trap(void)
{
	static const struct { const char *t; unsigned n, keep; } k[] = { { "\x0f\x0b", 2, 1 }, { "\xf4", 1, 1 }, { "\xcc", 1, 1 }, { "\x90", 1, 0 } };
	unsigned w;

	printf("trap behind a call that does not return\n");
	for (w = 0; w < 4u; w++) {
		uint8_t c[0x20];
		struct kgenome_func_set fs;
		size_t n;

		memset(c, 0x00, sizeof c);                      /* zeros: `add [rax],al`, neither padding nor a trap */
		memcpy(c, "\xe8\x0b\x00\x00\x00", 5);          /* call 0x10 */
		memcpy(c + 5, k[w].t, k[w].n);
		memcpy(c + 0x10, "\xeb\xfe", 2);                 /* g: jmp $ */
		n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
		CK(n && ak_table(img, n, &fs));
		CK(derived(unit(&fs, 0), 5u + (k[w].keep ? k[w].n : 0u), KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
		CK(derived(unit(&fs, 0x10), 2, KGENOME_FN_S_DERIVED_CALL, 0));
		CK(k[w].keep ? kgenome_funcs_at(&fs, TX + 5) == kgenome_funcs_start(&fs, TX) : unit(&fs, 5) && unit(&fs, 5)->trust == KGENOME_FN_TRUST_NONE);
		CK(covered_once(&fs, sizeof c));
		kgenome_funcs_free(&fs);
	}
}

/* entry `call f; call g; call a; call b; ret`; f `jmp [rax*8+0x1000]` (a switch: INCOMPLETE); g `nop; <undecodable>` (BROKEN; a stop may return, so the entry
 * goes on); a `je x; ret`, b `je x; ret`, x `ret` (x reached by a conditional branch from two entries: SHARED on both, x is a's) */
static void t_flags(void)
{
	uint8_t c[0x60];
	struct kgenome_func_set fs;
	size_t n;

	printf("flags\n");
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x1b\x00\x00\x00\xe8\x26\x00\x00\x00\xe8\x2b\x00\x00\x00\xe8\x2c\x00\x00\x00\xc3", 21); /* f 0x20, g 0x30, a 0x3a, b 0x40 */
	memcpy(c + 0x20, "\xff\x24\xc5\x00\x10\x00\x00", 7);
	memcpy(c + 0x30, "\x90\x06", 2);
	memcpy(c + 0x3a, "\x74\x0a\xc3", 3);                                /* a 0x3a: je 0x46; ret */
	memcpy(c + 0x40, "\x74\x04\xc3", 3);                                /* b 0x40: je 0x46; ret */
	c[0x46] = 0xc3;
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0), 21, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
	CK(derived(unit(&fs, 0x20), 7, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_INCOMPLETE));
	CK(derived(unit(&fs, 0x30), 1, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_BROKEN));
	CK(derived(unit(&fs, 0x3a), 3, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_SHARED));
	CK(derived(unit(&fs, 0x40), 3, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_SHARED));
	CK(kgenome_funcs_at(&fs, TX + 0x46) == kgenome_funcs_start(&fs, TX + 0x3a));
	CK(covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
}

/* f `call g; ret`, g `call f; ret`: whether either returns depends on the other: both RESOLVED AS RETURNING, said on both (ASSUMED_RET); the entry is not */
static void t_recursion(void)
{
	uint8_t c[0x30];
	struct kgenome_func_set fs;
	size_t n;

	printf("recursion\n");
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x0b\x00\x00\x00\xc3", 6);
	memcpy(c + 0x10, "\xe8\x0b\x00\x00\x00\xc3", 6);
	memcpy(c + 0x20, "\xe8\xeb\xff\xff\xff\xc3", 6);
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0), 6, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
	/* T1-D7 (M, fixed 2026-11-30 in cfg_obj.c call_to): the library-anchor search of a static object read f and g without their calls waiting, so they
	 * came out returning with NO assumption said; a call read in the search now waits as after it (cfg_obj.c t_anchor_proof) */
	CK(derived(unit(&fs, 0x10), 6, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_ASSUMED_RET));
	CK(derived(unit(&fs, 0x20), 6, KGENOME_FN_S_DERIVED_CALL, KGENOME_FN_F_ASSUMED_RET));
	kgenome_funcs_free(&fs);
}

/* .symtab: h FUNC 8 at 0x40 (HIGH). The entry (in the gap before it): `call h+3; call h; ret`. The call into the middle of h is dropped and counted; the
 * call to h's start is not; h is untouched; both calls are assumed to return (h is not read by the descent) */
static void t_high(void)
{
	uint8_t c[0x50];
	struct kgenome_func_set fs;
	const struct kgenome_func *h;
	size_t n;

	printf("into a HIGH body\n");
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x3e\x00\x00\x00\xe8\x36\x00\x00\x00\xc3", 11);   /* 0: call 0x43; 5: call 0x40; 0xa: ret */
	memcpy(c + 0x40, "\x90\x90\x90\x90\x90\x90\x90\xc3", 8);
	n = build(1, 62, c, sizeof c, 0, 0, 0x40, 8);
	CK(n && ak_table(img, n, &fs));
	/* FLIP 2026-11-30 (owner: no symbol is a function source): h is no HIGH body; the call to h+3 and the call to h each start a DERIVED function (h is 3
	 * nops up to the start the other call names, then 5 bytes to the ret), nothing is dropped */
	h = unit(&fs, 0x40);
	CK(derived(h, 3, KGENOME_FN_S_DERIVED_CALL, 0) && derived(unit(&fs, 0x43), 5, KGENOME_FN_S_DERIVED_CALL, 0));
	CK(derived(unit(&fs, 0), 11, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
	CK(fs.n_derive_into_high == 0 && covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
}

/* A32 LE: entry `bl f; bl g; <garbage: bl 0x20>`; f `bx lr`; g `b g`. A Thumb entry (e_entry bit 0) derives nothing and is counted. */
static void t_arm(void)
{
	uint8_t c[0x28];
	struct kgenome_func_set fs;
	size_t n;

	printf("arm\n");
	memset(c, 0, sizeof c);
	memcpy(c, "\x02\x00\x00\xeb\x02\x00\x00\xeb\x04\x00\x00\xeb", 12);
	memcpy(c + 0x10, "\x1e\xff\x2f\xe1\xfe\xff\xff\xea", 8);
	memcpy(c + 0x20, "\x1e\xff\x2f\xe1", 4);
	n = build(0, 40, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &fs));
	CK(derived(unit(&fs, 0), 8, KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED, 0));
	CK(derived(unit(&fs, 0x10), 4, KGENOME_FN_S_DERIVED_CALL, 0) && derived(unit(&fs, 0x14), 4, KGENOME_FN_S_DERIVED_CALL, 0));
	/* FLIP 2026-11-30 (owner Q1: the path reads on behind `bl g`): the garbage `bl 0x20` is read, its block is no function's (NONE), 0x20 is a function */
	CK(unit(&fs, 8) && unit(&fs, 8)->trust == KGENOME_FN_TRUST_NONE && derived(unit(&fs, 0x20), 4, KGENOME_FN_S_DERIVED_CALL, 0) && covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
	n = build(0, 40, c, sizeof c, 0, 1, 0, 0);
	CK(n && ak_table(img, n, &fs));
	/* a Thumb entry: the walk reads one instruction set per space (its named limit), so nothing is derived from it, and never from the ODD offset.
	 * T1-D4 (M): today the walk seeds offset 1 and decodes it as A32 (a DERIVED function at 1) */
	CK(unit(&fs, 1) == NULL && fs.n == 1 && fs.v[0].trust == KGENOME_FN_TRUST_NONE && covered_once(&fs, sizeof c));
	kgenome_funcs_free(&fs);
}

/* With the object's walk: the same table, and every instruction the descent read was answered by the walk's trace (one decode for every later reader). */
static void t_walk(void)
{
	uint8_t c[0x30];
	static struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj obj;
	struct kgenome_func_set a, b;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	uint64_t asked = 0, served;
	size_t n;
	uint32_t i;
	int same;

	printf("one decode with the walk\n");
	memset(c, 0xcc, sizeof c);
	memcpy(c, "\xe8\x0b\x00\x00\x00\xe8\x16\x00\x00\x00\xe8\x1d\x00\x00\x00", 15);
	memcpy(c + 0x10, "\x31\xc0\xc3", 3);
	memcpy(c + 0x20, "\xb8\x3c\x00\x00\x00\x0f\x05\x0f\x0b", 9);
	c[0x2c] = 0xc3;
	n = build(1, 62, c, sizeof c, 0, 0, 0, 0);
	CK(n && ak_table(img, n, &a));
	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	memset(&obj, 0, sizeof obj);
	CK(wk && kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&ei), &obj));
	obj.file_header = &ei;
	kgenome_diag_funcs_with_walk(&obj, img, n, wk, &b);
	same = a.n == b.n;
	for (i = 0; same && i < a.n; i++)
		same = a.v[i].off == b.v[i].off && a.v[i].len == b.v[i].len && a.v[i].trust == b.v[i].trust && a.v[i].source == b.v[i].source &&
		       a.v[i].flags == b.v[i].flags;
	CK(same);
	served = kgenome_diag_walk_held_count(wk, &asked);
	/* FLIP 2026-11-30 (owner: the table IS the tier-1 walk's blocks): the table asks the trace nothing - it is made of what the one descent read */
	CK(asked == 0 && served == 0);
	kgenome_funcs_free(&a);
	kgenome_funcs_free(&b);
	kgenome_diag_walk_free(wk);
}

/* The bound of memory of the derivation (KGENOME_FNTAB_DERIVE_BYTES): an undeclared extent whose map would be over it (five bytes a byte) is read until the
 * bound fires and says so (P_DERIVE_CAP, state OVER_BUDGET), keeping the functions derived before it. FLIP 2026-12-01 (ADV-F3: the map is made a page at a
 * time as the descent reaches it): it derived nothing and the code stayed one NONE unit. Just under it: the derivation runs whole. */
static void t_cap(void)
{
	const size_t big = (size_t)(KGENOME_FNTAB_DERIVE_BYTES / 5u) + 0x1000u, small = 0x10000u;
	uint8_t *b = malloc(big + 0x1000u);
	unsigned w;

	printf("the derivation's bound of memory\n");
	CK(b != NULL);
	for (w = 0; b && w < 2; w++) {
		const size_t n_text = w ? small : big;
		struct ak_elf e;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj obj;
		struct kgenome_func_set fs;
		size_t n;

		memset(&e, 0, sizeof e);
		e.is64 = 1;
		e.machine = 62;
		e.etype = 2;
		e.base = VB64;
		e.entry = VB64 + TX;
		memset(b, 0, big + 0x1000u);
		memset(b + TX, 0x90, n_text);
		b[TX + n_text - 1u] = 0xc3;
		e.sec[1] = (struct ak_sec){ ".text", 1, 6, TX, n_text, 0, 0, 0 };
		e.nsec = 2;
		n = ak_elf_finish(b, big + 0x1000u, &e, TX + n_text + 0x10u, TX + n_text + 0x100u);
		memset(&ei, 0, sizeof ei); itab_elf(&ei);
		memset(&obj, 0, sizeof obj);
		CK(n && kgenome_elf_image_parse(kof_buf_make(b, n), itab_elf(&ei), &obj));
		obj.file_header = &ei;
		kgenome_diag_funcs_of(&obj, b, n, &fs);
		/* FLIP 2026-11-30 (no NO_META case): the small text is one DERIVED function over all of it, nothing undeclared: COMPLETE. The big one says
		 * the cut (P_DERIVE_CAP, OVER_BUDGET) and keeps what was derived before it (ADV-F3, 2026-12-01) */
		if (w)
			CK(fs.n == 1 && fs.v[0].trust == KGENOME_FN_TRUST_DERIVED && fs.v[0].len == n_text && !(fs.partial & KGENOME_FNTAB_P_DERIVE_CAP) &&
			   fs.state == KGENOME_FNTAB_COMPLETE);
		else
			CK(fs.n >= 1 && fs.v[0].trust == KGENOME_FN_TRUST_DERIVED && (fs.partial & KGENOME_FNTAB_P_DERIVE_CAP) && fs.state == KGENOME_FNTAB_OVER_BUDGET);
		kgenome_funcs_free(&fs);
	}
	free(b);
}

int main(void)
{
	t_trap();
	t_noret();
	t_tail();
	t_epilogue();
	t_flags();
	t_recursion();
	t_high();
	t_arm();
	t_walk();
	t_cap();
	printf("fntab_derive: %d failure(s)\n", hk_fails);
	return hk_fails != 0;
}
