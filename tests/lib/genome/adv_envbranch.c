/*
 * adv_envbranch.c - SECTION D OF THE OWNER'S LIST (2026-12-01, "D. Code thay đổi lúc chạy"), the row that needs no engine: "Nhánh phụ thuộc môi
 * trường" - "với walk tĩnh thì vô hại (vẫn tới cả hai nhánh) ... đây là chỗ walk tĩnh mạnh hơn emulate, nên giữ". The other D rows run the pipeline
 * (tests/unit/adv_runtime.c). Built from bytes (adv_kit.h), read through the lib's walk and function table; i386 and x86-64.
 *
 * ROWS
 *   ADV-D4   checks of the time (rdtsc), of a debugger (ptrace(TRACEME) < 0) and of a file name (a byte compare): the static walk reaches BOTH sides of
 *            every check - every side's callee is a function
 * Why the old tests missed it: (b) no walk row had a branch whose condition only the environment decides together with a callee on each side.
 */
#include "adv_kit.h"

static void d4(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	unsigned k;
	enum { SLOW = 1, DBG, NAME, B1, B2, B3, P1, P2, P3, C2, C3 };

	ROW_BEGIN("ADV-D4", "environment checks: the static walk reaches both sides of every check");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x0f, 0x31);                                   /* rdtsc */
	E(&a, 5, 0x3d, 0x00, 0x10, 0, 0);                       /* cmp eax, 0x1000 */
	JCC32(&a, 0x7, SLOW);                                   /* ja SLOW (single-stepped: a debugger) */
	CALL32(&a, B1);
	L(&a, C2);
	if (c64) {
		E(&a, 5, 0xb8, 101, 0, 0, 0);                   /* ptrace(PTRACE_TRACEME) */
		E(&a, 2, 0x31, 0xff);
		E(&a, 2, 0x0f, 0x05);
	} else {
		E(&a, 5, 0xb8, 26, 0, 0, 0);
		E(&a, 2, 0x31, 0xdb);
		E(&a, 2, 0xcd, 0x80);
	}
	E(&a, 2, 0x85, 0xc0);
	JCC32(&a, 0x8, DBG);                                    /* js DBG */
	CALL32(&a, B2);
	L(&a, C3);
	E(&a, 3, 0x80, 0x3e, 'x');                              /* cmp byte [esi], 'x' (argv[0]'s first letter) */
	JCC32(&a, 0x5, NAME);                                   /* jne NAME */
	CALL32(&a, B3);
	RET(&a);
	L(&a, SLOW);
	CALL32(&a, P1);
	JMP32(&a, C2);
	L(&a, DBG);
	CALL32(&a, P2);
	JMP32(&a, C3);
	L(&a, NAME);
	CALL32(&a, P3);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	for (k = 0; k < 6; k++) {
		L(&a, (unsigned)(k < 3 ? B1 + k : P1 + (k - 3)));
		BODY(&a);
		as_fill(&a, 3, 0xcc);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	for (k = 0; k < 3; k++) {
		CKR(fn_start(&r, TOFF(&a, B1 + k)) != NULL, "%s the benign side %u's callee is no function", mname(c64), k + 1u);
		CKR(fn_start(&r, TOFF(&a, P1 + k)) != NULL, "%s the environment-gated side %u's callee is no function", mname(c64), k + 1u);
	}
	if (g_row && g_row->fail)
		w_dump(&r);
	w_free(&r);
	as_free(&a);
	ROW_END();
}

int main(void)
{
	d4(0);
	d4(1);
	return adv_summary("adv_envbranch");
}
