/*
 * adv_flow.c - SECTION B OF THE OWNER'S LIST (2026-12-01, "B. Luồng điều khiển (giữa các lệnh)"): attacks between instructions, each built from bytes
 * (adv_kit.h) and read through the lib's walk and function table. Every row asserts the CORRECT outcome of the owner's "Kế tiếp"; a row today's engine
 * does not meet stays FAILING under its id (ADV-B<n>). x86 rows run in i386 AND x86-64.
 *
 * ROWS
 *   ADV-B1a  opaque predicate x*(x+1) odd (never): the dead branch is not read, its call target is no function
 *   ADV-B1b  opaque predicate on a constant cell of a read-only segment: the same
 *   ADV-B1c  opaque predicate on a known non-null pointer: the same
 *   ADV-B2a  push R; ret: R is read as the jump target it is, inside the same function, and R's callee is a function
 *   ADV-B2b  call $+5; pop eax; add eax,N; jmp eax: the target is read, its callee is a function, $+5 is no function
 *   ADV-B2c  call L ... L: add [esp],2; ret: the return lands 2 bytes on; the 2 junk bytes after the call are not read, the real target's callee is a function
 *   ADV-B3a  switch through a bounded jump table in .rodata: every case is read and every case's callee is a function
 *   ADV-B3b  call through a vtable in .data: the slot's function is a function
 *   ADV-B3c  call eax where eax = ENC ^ KEY (constants): the target is a function (backward slicing)
 *   ADV-B3d  call [ebx] / jmp ebx with nothing known: said - counted as unresolved and the function flagged INCOMPLETE, never silent
 *   ADV-B4   control-flow flattening with an XOR-encoded state: every real block's callee is a function
 *   ADV-B5a  Linux: rt_sigaction(SIGSEGV, {handler H}) then a fault on the main path: H is a function, H's callee too
 *   ADV-B5b  Windows SEH (PE32 fs:[0] frame) / a handler named by `lea` (PE32+) then a fault: the handler is a function, its callee too
 *   ADV-B6a  a function passed as an argument (thread start, qsort cmp): a function
 *   ADV-B6b  a function named only by .init_array: a function
 *   ADV-B6c  a callback stored in a struct in .data: a function
 *   ADV-B7a  a call to a function proven not to return (exit syscall; jmp $): the caller does not swallow the junk behind the call nor the next function
 *   ADV-B7b  a call to `exit` known by its symbol name only (its body an indirect jump): the same
 *   ADV-B8a  tail call: F ends with jmp G, G a known start: G stays a function of its own, F does not hold G
 *   ADV-B8b  trampoline `jmp X` + padding (the Mirai.b 0x4004b0 shape): the thunk is a function of 5 bytes, X a function
 *   ADV-B9   a loop back to the entry: the walk ends (OK), every instruction is read once, the callee inside the loop is a function
 * NOT ASSERTABLE (no carrier in the API today; an owner decision): B1 "đánh dấu nhánh chưa chắc", B5 "đánh dấu luồng phụ thuộc exception" - there is no
 * field of the block or the function table that carries either; the rows above assert the parts that are observable.
 * Why the old tests missed these: (b) the walk's generated programs (t1_walk_gen.c) are honest: no opaque predicate, no push/ret, no flattening, no
 * handler registration, no noreturn callee followed by junk.
 */
#include "adv_kit.h"

#define RO_VA   (ADV_BASE + 0x2000u)            /* .rodata of an elf_write image whose text is under 0x1000 bytes */
#define DATA_VA_RO (ADV_BASE + 0x3000u)         /* .data behind a .rodata of under 0x1000 bytes */
#define DATA_VA (ADV_BASE + 0x2000u)            /* .data with no .rodata */

static void exit_body(struct as *a, int c64)
{
	if (c64)
		E(a, 11, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, 0xeb, 0xfe);    /* mov eax,60; xor edi,edi; syscall; jmp $ */
	else
		E(a, 11, 0xb8, 0x01, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80, 0xeb, 0xfe);    /* mov eax,1; xor ebx,ebx; int 0x80; jmp $ */
}

static void done(struct wres *r)
{
	if (g_row && g_row->fail)
		w_dump(r);
	w_free(r);
}

/* ---- B1 ---- */
static void b1(int c64, int kind)
{
	static const char *id[] = { "ADV-B1a", "ADV-B1b", "ADV-B1c" };
	static const char *what[] = { "opaque x*(x+1) odd: dead branch not read", "opaque constant cell of a read-only segment: dead branch not read",
				      "opaque known non-null pointer: dead branch not read" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t ro[8] = { 0 };
	enum { DEAD = 1, X, G };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (kind == 0) {
		E(&a, 5, 0xb8, 7, 0, 0, 0);                     /* mov eax,7 */
		E(&a, 3, 0x8d, 0x48, 0x01);                     /* lea ecx,[eax+1] */
		E(&a, 3, 0x0f, 0xaf, 0xc1);                     /* imul eax,ecx */
		E(&a, 2, 0xa8, 0x01);                           /* test al,1 */
		JCC32(&a, 0x5, DEAD);                           /* jnz DEAD: never */
	} else if (kind == 1) {
		E(&a, 3, 0x8b, 0x04, 0x25);                     /* mov eax,[RO] (absolute in both modes) */
		as_u32(&a, (uint32_t)RO_VA);
		E(&a, 2, 0x85, 0xc0);
		JCC32(&a, 0x5, DEAD);                           /* jnz DEAD: the cell is 0 and read-only */
	} else {
		MOVL(&a, 0, G);                                 /* mov eax, G (a code address: not null) */
		E(&a, 2, 0x85, 0xc0);
		JCC32(&a, 0x4, DEAD);                           /* jz DEAD: never */
	}
	CALL32(&a, G);
	RET(&a);
	L(&a, DEAD);
	CALL32(&a, X);
	E(&a, 3, 0xff, 0xff, 0xff);
	as_fill(&a, 4, 0xcc);
	L(&a, X);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	if (kind == 1) {
		s.ro = ro;
		s.ro_n = sizeof ro;
	}
	w_elf(&r, &s);
	CKR(!insn_read_at(&r, TOFF(&a, DEAD)), "%s the dead branch was read", mname(c64));
	CKR(fn_start(&r, TOFF(&a, X)) == NULL, "%s the dead branch's callee X is a function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the live callee G is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B2 ---- */
static void b2(int c64, int kind)
{
	static const char *id[] = { "ADV-B2a", "ADV-B2b", "ADV-B2c" };
	static const char *what[] = { "push R; ret is a jump to R inside the function", "call $+5; pop; add; jmp reg: target read, $+5 no function",
				      "add [esp],2; ret: the junk after the call is not read, the real return's callee is a function" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { R = 1, Q, T, G, LF, J };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (kind == 0) {
		PUSHL(&a, R);
		RET(&a);
		E(&a, 2, 0xff, 0xff);
		L(&a, R);
		CALL32(&a, G);
		RET(&a);
	} else if (kind == 1) {
		E(&a, 5, 0xe8, 0, 0, 0, 0);                     /* call $+5 */
		L(&a, Q);
		E(&a, 1, 0x58);                                 /* pop eax / pop rax */
		E(&a, 2, 0x83, 0xc0);                           /* add eax, T - Q */
		as_byte(&a, 0);                                 /* patched below */
		E(&a, 2, 0xff, 0xe0);                           /* jmp eax */
		E(&a, 2, 0xff, 0xff);
		L(&a, T);
		CALL32(&a, G);
		RET(&a);
	} else {
		CALL32(&a, LF);
		L(&a, J);
		E(&a, 2, 0xe8, 0xff);                           /* junk: the return address + 2 skips it */
		L(&a, T);
		CALL32(&a, G);
		RET(&a);
		as_fill(&a, 3, 0xcc);
		L(&a, LF);
		E(&a, 4, 0x83, 0x04, 0x24, 0x02);               /* add dword [esp], 2 */
		RET(&a);
	}
	as_fill(&a, 5, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	if (kind == 1)
		a.b[LOFF(&a, Q) + 3u] = (uint8_t)(LOFF(&a, T) - LOFF(&a, Q));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the callee G behind the disguised jump is no function", mname(c64));
	if (kind == 0) {
		CKR(insn_read_at(&r, TOFF(&a, R)), "%s R (push R; ret) was not read", mname(c64));
		CKR(fn_holds(&r, ADV_TEXT, TOFF(&a, R)) && fn_start(&r, TOFF(&a, R)) == NULL, "%s R is not part of the entry function (holds %d, a start %d)",
		    mname(c64), fn_holds(&r, ADV_TEXT, TOFF(&a, R)), fn_start(&r, TOFF(&a, R)) != NULL);
	} else if (kind == 1) {
		CKR(insn_read_at(&r, TOFF(&a, T)), "%s the GetPC jump target T was not read", mname(c64));
		CKR(fn_start(&r, TOFF(&a, Q)) == NULL, "%s call $+5 made a function at its own next instruction", mname(c64));
	} else {
		CKR(insn_read_at(&r, TOFF(&a, T)), "%s the real return target T was not read", mname(c64));
		CKR(!insn_read_at(&r, TOFF(&a, J)), "%s the junk at the call's return address was read", mname(c64));
	}
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B3 ---- */
static void b3_switch(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t ro[64];
	unsigned k;
	enum { DEF = 1, C0, C1, C2, C3, G0, G1, G2, G3 };

	ROW_BEGIN("ADV-B3a", "bounded jump table: every case read, every case's callee a function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 3, 0x83, 0xf8, 0x03);                             /* cmp eax,3 */
	JCC32(&a, 0x7, DEF);                                    /* ja DEF */
	if (c64)
		E(&a, 3, 0xff, 0x24, 0xc5);                     /* jmp [rax*8 + TAB] */
	else
		E(&a, 3, 0xff, 0x24, 0x85);                     /* jmp [eax*4 + TAB] */
	as_u32(&a, (uint32_t)RO_VA);
	L(&a, DEF);
	RET(&a);
	for (k = 0; k < 4; k++) {
		L(&a, C0 + k);
		CALL32(&a, G0 + k);
		RET(&a);
	}
	as_fill(&a, 3, 0xcc);
	for (k = 0; k < 4; k++) {
		L(&a, G0 + k);
		BODY(&a);
		as_fill(&a, 3, 0xcc);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(ro, 0, sizeof ro);
	for (k = 0; k < 4; k++) {
		const uint64_t va = ADV_BASE + TOFF(&a, C0 + k);

		if (c64)
			memcpy(ro + 8u * k, &va, 8);            /* (the build host is little-endian, as the target) */
		else {
			const uint32_t v = (uint32_t)va;
			memcpy(ro + 4u * k, &v, 4);
		}
	}
	x86_spec(&s, c64, &a);
	s.ro = ro;
	s.ro_n = c64 ? 32u : 16u;
	w_elf(&r, &s);
	for (k = 0; k < 4; k++) {
		CKR(insn_read_at(&r, TOFF(&a, C0 + k)), "%s case %u was not read", mname(c64), k);
		CKR(fn_start(&r, TOFF(&a, G0 + k)) != NULL, "%s case %u's callee is no function", mname(c64), k);
	}
	done(&r);
	as_free(&a);
	ROW_END();
}

static void b3_vtable(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t data[16];
	enum { F1 = 1, F2 };

	ROW_BEGIN("ADV-B3b", "call through a vtable in .data: the slot's function is a function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 1, 0xb8);                                         /* mov eax, VT */
	as_u32(&a, (uint32_t)DATA_VA);
	E(&a, 3, 0xff, 0x50, c64 ? 0x08 : 0x04);                /* call [eax + slot 1] */
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F1);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F2);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(data, 0, sizeof data);
	{
		const uint64_t v1 = ADV_BASE + TOFF(&a, F1), v2 = ADV_BASE + TOFF(&a, F2);

		if (c64) {
			memcpy(data, &v1, 8);
			memcpy(data + 8, &v2, 8);
		} else {
			const uint32_t w1 = (uint32_t)v1, w2 = (uint32_t)v2;
			memcpy(data, &w1, 4);
			memcpy(data + 4, &w2, 4);
		}
	}
	x86_spec(&s, c64, &a);
	s.data = data;
	s.data_n = c64 ? 16u : 8u;
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, F2)) != NULL, "%s the vtable slot's function F2 is no function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, F1)) != NULL, "%s the vtable's first function F1 is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

#define KEY 0x5a5aa5a5u

static void b3_encoded(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint32_t at;
	enum { F = 1 };

	ROW_BEGIN("ADV-B3c", "call eax with eax = ENC ^ KEY: the target is a function (backward slicing)");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	at = a.n + 1u;
	MOVL(&a, 0, F);                                         /* mov eax, F (xored with KEY below) */
	E(&a, 1, 0x35);                                         /* xor eax, KEY */
	as_u32(&a, KEY);
	E(&a, 2, 0xff, 0xd0);                                   /* call eax */
	RET(&a);
	as_fill(&a, 5, 0xcc);
	L(&a, F);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	{
		uint32_t v;

		memcpy(&v, a.b + at, 4);
		v ^= KEY;
		memcpy(a.b + at, &v, 4);
	}
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, F)) != NULL, "%s the decoded call target F is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

static void b3_unknown(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const struct kgenome_func *f;
	enum { J = 1 };

	ROW_BEGIN("ADV-B3d", "unresolved indirect call/jump: counted and the function flagged INCOMPLETE");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0xff, 0x13);                                   /* call [ebx] */
	E(&a, 2, 0x85, 0xc0);
	JCC32(&a, 0x4, J);
	E(&a, 2, 0xff, 0xe3);                                   /* jmp ebx */
	L(&a, J);
	RET(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(r.g && r.g->n_indirect_call >= 1u && r.g->n_indirect_jmp >= 1u, "%s unresolved: %u calls %u jumps counted", mname(c64),
	    r.g ? r.g->n_indirect_call : 0u, r.g ? r.g->n_indirect_jmp : 0u);
	f = fn_start(&r, ADV_TEXT);
	CKR(f && (f->flags & KGENOME_FN_F_INCOMPLETE), "%s the entry function is %s flags %#x (want INCOMPLETE)", mname(c64), f ? "present" : "absent",
	    f ? f->flags : 0u);
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B4 ---- */
static void b4(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint32_t at[3], k;
	enum { D = 1, S1, S2, S3, G1, G2, G3 };

	ROW_BEGIN("ADV-B4", "flattening with an XOR-encoded state: every real block's callee is a function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	at[0] = a.n + 1u;
	E(&a, 1, 0xbe);                                         /* mov esi, S1 ^ KEY */
	as_fix(&a, FX_ABS32, S1, 0);
	L(&a, D);
	E(&a, 2, 0x89, 0xf0);                                   /* mov eax, esi */
	E(&a, 1, 0x35);                                         /* xor eax, KEY */
	as_u32(&a, KEY);
	E(&a, 2, 0xff, 0xe0);                                   /* jmp eax */
	L(&a, S1);
	CALL32(&a, G1);
	at[1] = a.n + 1u;
	E(&a, 1, 0xbe);
	as_fix(&a, FX_ABS32, S2, 0);
	JMP32(&a, D);
	L(&a, S2);
	CALL32(&a, G2);
	at[2] = a.n + 1u;
	E(&a, 1, 0xbe);
	as_fix(&a, FX_ABS32, S3, 0);
	JMP32(&a, D);
	L(&a, S3);
	CALL32(&a, G3);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	for (k = 0; k < 3; k++) {
		L(&a, G1 + k);
		BODY(&a);
		as_fill(&a, 3, 0xcc);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	for (k = 0; k < 3; k++) {
		uint32_t v;

		memcpy(&v, a.b + at[k], 4);
		v ^= KEY;
		memcpy(a.b + at[k], &v, 4);
	}
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	for (k = 0; k < 3; k++)
		CKR(fn_start(&r, TOFF(&a, G1 + k)) != NULL, "%s state block %u's callee is no function", mname(c64), k + 1u);
	CKR(r.g && r.g->n_indirect_jmp >= 1u, "%s the dispatcher's jump is not said", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B5 ---- */
static void b5_linux(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t data[64];
	enum { H = 1, G };

	ROW_BEGIN("ADV-B5a", "rt_sigaction handler then a fault: the handler and its callee are functions");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 3, 0xc7, 0x04, 0x25);                             /* mov dword [SA], H */
	as_u32(&a, (uint32_t)DATA_VA);
	as_fix(&a, FX_ABS32, H, 0);
	if (c64) {
		E(&a, 5, 0xb8, 13, 0, 0, 0);                    /* mov eax, rt_sigaction */
		E(&a, 5, 0xbf, 11, 0, 0, 0);                    /* mov edi, SIGSEGV */
		E(&a, 1, 0xbe);                                 /* mov esi, SA */
		as_u32(&a, (uint32_t)DATA_VA);
		E(&a, 2, 0x31, 0xd2);
		E(&a, 6, 0x41, 0xba, 8, 0, 0, 0);               /* mov r10d, 8 */
		E(&a, 2, 0x0f, 0x05);
	} else {
		E(&a, 5, 0xb8, 174, 0, 0, 0);
		E(&a, 5, 0xbb, 11, 0, 0, 0);
		E(&a, 1, 0xb9);
		as_u32(&a, (uint32_t)DATA_VA);
		E(&a, 2, 0x31, 0xd2);
		E(&a, 5, 0xbe, 8, 0, 0, 0);
		E(&a, 2, 0xcd, 0x80);
	}
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);                                   /* mov eax,[eax]: the fault */
	E(&a, 2, 0x0f, 0x0b);
	as_fill(&a, 3, 0xcc);
	L(&a, H);
	CALL32(&a, G);
	exit_body(&a, c64);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(data, 0, sizeof data);
	x86_spec(&s, c64, &a);
	s.data = data;
	s.data_n = sizeof data;
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, H)) != NULL, "%s the signal handler H is no function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the handler's callee G is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

static void b5_pe(int plus)
{
	struct as a;
	struct pe_spec s;
	struct wres r;
	const uint64_t tva = (plus ? PE_IB64 : PE_IB32) + PE_TEXT_RVA;
	enum { H = 1, G };

	ROW_BEGIN("ADV-B5b", "SEH frame / handler by lea, then a fault: the handler and its callee are functions");
	as_init(&a, 0x400, tva);
	if (!plus) {
		PUSHL(&a, H);                                   /* push H */
		E(&a, 7, 0x64, 0xff, 0x35, 0, 0, 0, 0);         /* push dword fs:[0] */
		E(&a, 7, 0x64, 0x89, 0x25, 0, 0, 0, 0);         /* mov fs:[0], esp */
		E(&a, 2, 0x31, 0xc9);
		E(&a, 2, 0xf7, 0xf1);                           /* div ecx: by zero */
	} else {
		E(&a, 3, 0x48, 0x8d, 0x15);                     /* lea rdx, [rip + H] */
		as_fix(&a, FX_REL32, H, 0);
		E(&a, 5, 0xb9, 1, 0, 0, 0);                     /* mov ecx, 1 */
		E(&a, 2, 0xff, 0xd0);                           /* call rax (AddVectoredExceptionHandler, unknown here) */
		E(&a, 2, 0x31, 0xc0);
		E(&a, 2, 0x8b, 0x00);                           /* mov eax,[rax]: the fault */
	}
	E(&a, 2, 0x0f, 0x0b);
	as_fill(&a, 3, 0xcc);
	L(&a, H);
	CALL32(&a, G);
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", plus ? "PE32+" : "PE32");
	memset(&s, 0, sizeof s);
	s.plus = plus;
	s.text = a.b;
	s.text_n = a.n;
	s.entry_rva = PE_TEXT_RVA;
	w_pe(&r, &s);
	CKR(r.parsed, "%s parse", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, H))) != NULL, "%s the handler H is no function", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, G))) != NULL, "%s the handler's callee G is no function", plus ? "PE32+" : "PE32");
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B6 ---- */
static void b6(int c64, int kind)
{
	static const char *id[] = { "ADV-B6a", "ADV-B6b", "ADV-B6c" };
	static const char *what[] = { "a function passed as an argument is a function", "a function named only by .init_array is a function",
				      "a callback in a struct in .data is a function" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t data[32];
	enum { F = 1 };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (kind == 0) {
		if (c64) {
			E(&a, 3, 0x48, 0x8d, 0x15);             /* lea rdx, [rip + F] (pthread_create's start routine) */
			as_fix(&a, FX_REL32, F, 0);
		} else {
			PUSHL(&a, F);                           /* push F */
		}
		E(&a, 2, 0xff, 0xd0);                           /* call eax: pthread_create / CreateThread, not known here */
	}
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 5, 0xcc);
	L(&a, F);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(data, 0, sizeof data);
	x86_spec(&s, c64, &a);
	if (kind) {
		const uint64_t v = ADV_BASE + TOFF(&a, F);
		const uint32_t at = kind == 1 ? 0u : 8u;        /* struct { int a, b; void (*cb)(void); } */

		if (c64)
			memcpy(data + at, &v, 8);
		else {
			const uint32_t v32 = (uint32_t)v;
			memcpy(data + at, &v32, 4);
		}
		s.data = data;
		s.data_n = sizeof data;
		if (kind == 1) {
			s.init_array_at = 0;
			s.init_array_n = 1;
		}
	}
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, F)) != NULL, "%s F is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B7 ---- */
static void b7(int c64, int by_name)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	struct esym sym[1];
	enum { F = 1, J, NEXT, EX };

	ROW_BEGIN(by_name ? "ADV-B7b" : "ADV-B7a", by_name ? "call exit (by symbol name only): the caller swallows neither the junk nor the next function" :
		  "call a proven noreturn: the caller swallows neither the junk nor the next function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, F);
	CALL32(&a, NEXT);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F);
	E(&a, 2, 0x31, 0xc0);
	CALL32(&a, EX);
	L(&a, J);
	E(&a, 4, 0x01, 0x02, 0x03, 0x04);                       /* junk behind the noreturn call (decodes as add [edx],eax; add eax,[ebx]; add al,4 ...) */
	L(&a, NEXT);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, EX);
	if (by_name) {
		E(&a, 3, 0xff, 0x24, 0x25);                     /* jmp [GOT slot] (absolute: the PLT shape) */
		as_u32(&a, (uint32_t)DATA_VA);
	} else {
		exit_body(&a, c64);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	if (by_name) {
		static uint8_t got[8];

		memset(sym, 0, sizeof sym);
		sym[0].name = "exit";
		sym[0].value = ADV_BASE + TOFF(&a, EX);
		sym[0].size = 7;
		sym[0].info = STT_FUNC_G;
		sym[0].shndx = 1;
		s.sym = sym;
		s.nsym = 1;
		s.data = got;
		s.data_n = sizeof got;
	}
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, F)) != NULL, "%s the caller F is no function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, NEXT)) != NULL, "%s the next function NEXT is no function", mname(c64));
	CKR(!fn_holds(&r, TOFF(&a, F), TOFF(&a, J)), "%s F holds the junk behind the noreturn call", mname(c64));
	CKR(!fn_holds(&r, TOFF(&a, F), TOFF(&a, NEXT)), "%s F holds the next function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B8 ---- */
static void b8(int c64, int thunk)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { F = 1, G, T, X };

	ROW_BEGIN(thunk ? "ADV-B8b" : "ADV-B8a", thunk ? "trampoline jmp X + padding: the thunk is 5 bytes, X a function" :
		  "tail call to a known start: G separate, F does not hold G");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (!thunk) {
		CALL32(&a, F);
		CALL32(&a, G);
		RET(&a);
		as_fill(&a, 3, 0xcc);
		L(&a, F);
		E(&a, 2, 0x31, 0xc0);
		JMP32(&a, G);                                   /* the tail call */
		as_fill(&a, 3, 0xcc);
		L(&a, G);
		BODY(&a);
	} else {
		CALL32(&a, T);
		RET(&a);
		as_fill(&a, 2, 0xcc);
		L(&a, T);
		JMP32(&a, X);
		as_fill(&a, 11, 0xcc);
		L(&a, X);
		BODY(&a);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	if (!thunk) {
		CKR(fn_start(&r, TOFF(&a, F)) != NULL && fn_start(&r, TOFF(&a, G)) != NULL, "%s F %d G %d", mname(c64), fn_start(&r, TOFF(&a, F)) != NULL,
		    fn_start(&r, TOFF(&a, G)) != NULL);
		CKR(!fn_holds(&r, TOFF(&a, F), TOFF(&a, G)), "%s F holds G (tail call merged)", mname(c64));
	} else {
		CKR(fn_start(&r, TOFF(&a, T)) != NULL && fn_end(&r, TOFF(&a, T)) == TOFF(&a, T) + 5u, "%s the thunk ends at %llu (want %u: the padding is not its)",
		    mname(c64), (unsigned long long)fn_end(&r, TOFF(&a, T)), TOFF(&a, T) + 5u);
		CKR(fn_start(&r, TOFF(&a, X)) != NULL, "%s the thunk's target X is no function", mname(c64));
	}
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- B9 ---- */
static void b9(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint32_t i;
	enum { TOP = 1, G };

	ROW_BEGIN("ADV-B9", "loop back to the entry: the walk ends, every instruction read once");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	L(&a, TOP);
	E(&a, 2, 0xff, 0xc9);                                   /* dec ecx */
	JCC32(&a, 0x5, TOP);                                    /* jnz entry */
	CALL32(&a, G);
	JMP32(&a, TOP);                                         /* back to the entry point */
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(r.walked && r.g && r.g->status == KGENOME_OK, "%s walk %d status %d", mname(c64), r.walked, r.g ? (int)r.g->status : -1);
	for (i = 1; r.g && i < r.g->n_b; i++)
		CKR(r.g->b[i - 1u].off + r.g->b[i - 1u].len <= r.g->b[i].off, "%s blocks overlap at %#llx (an instruction read twice)", mname(c64),
		    (unsigned long long)r.g->b[i].off);
	CKR(r.g && r.g->n_insn == 10u, "%s %llu instructions read (want 10: dec, jnz, call, jmp and G's six)", mname(c64),
	    r.g ? (unsigned long long)r.g->n_insn : 0ull);
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s G is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-B1a pins it */
	{ "ADV-B1a", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-B1b pins it */
	{ "ADV-B1b", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M): row ADV-B1c pins it */
	{ "ADV-B1c", "ADV-CONSTFLAG" },
	/* KNOWN DEFECT ADV-PUSHRET (2026-12-01, M): row ADV-B2a pins it */
	{ "ADV-B2a", "ADV-PUSHRET" },
	/* KNOWN DEFECT ADV-PUSHRET (2026-12-01, M): row ADV-B2b pins it */
	{ "ADV-B2b", "ADV-PUSHRET" },
	/* KNOWN DEFECT ADV-PUSHRET (2026-12-01, M): row ADV-B2c pins it */
	{ "ADV-B2c", "ADV-PUSHRET" },
	/* KNOWN DEFECT ADV-SLICE (2026-12-01, M): row ADV-B3c pins it */
	{ "ADV-B3c", "ADV-SLICE" },
	/* KNOWN DEFECT ADV-SLICE (2026-12-01, M): row ADV-B4 pins it */
	{ "ADV-B4", "ADV-SLICE" },
	/* KNOWN DEFECT ADV-NORETNAME (2026-12-01, M): row ADV-B7b pins it */
	{ "ADV-B7b", "ADV-NORETNAME" },
};

int main(void)
{
	int c64, k;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		for (k = 0; k < 3; k++)
			b1(c64, k);
		for (k = 0; k < 3; k++)
			b2(c64, k);
		b3_switch(c64);
		b3_vtable(c64);
		b3_encoded(c64);
		b3_unknown(c64);
		b4(c64);
		b5_linux(c64);
		b5_pe(c64);
		for (k = 0; k < 3; k++)
			b6(c64, k);
		b7(c64, 0);
		b7(c64, 1);
		b8(c64, 0);
		b8(c64, 1);
		b9(c64);
	}
	return adv_summary("adv_flow");
}
