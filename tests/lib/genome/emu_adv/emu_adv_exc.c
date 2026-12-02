/*
 * emu_adv_exc.c - SECTION F OF THE OWNER'S EMULATOR LIST (2026-12-01, "F. Ngoại lệ và handler"), PEs and bare Linux machines built from bytes and run in
 * the interpreter.
 *
 * ROWS
 *   EMU-F1   SEH (PE32): a handler registered through fs:[0] takes an access violation, sets CONTEXT.Eip and answers ExceptionContinueExecution: the run
 *            goes on at the new Eip
 *   EMU-F2   VEH before SEH (PE32: a vectored handler that continues the search, then the SEH handler; the order is V then S); x64: the handler named
 *            by the function's .pdata unwind record (UNW_FLAG_EHANDLER) takes the fault and resumes at its CONTEXT.Rip
 *   EMU-F3   Linux: rt_sigaction(SIGSEGV, h) then a read of NULL; h sets uc_mcontext's instruction pointer and returns (rt_sigreturn): the run goes on
 *   EMU-F4   a handler that answers ContinueExecution without moving Eip (the fault repeats for ever), and a handler that itself faults: bounded, and the
 *            stop says why (its detail names the exception)
 */
#include "emu_adv_kit.h"

#define D(off) ((uint32_t)(EIB + P_DATA_OFF + (off)))

static void go(struct prun *p, int c64, struct as *a, uint64_t max)
{
	struct pe_spec s;

	(void)as_done(a);
	pe_simple(&s, c64, a, 0x1000);
	pe_run(p, &s, max);
}

/* an SEH handler (i386 cdecl) that appends `tag` to the log at D(0x100) (count at D(0xfc)) and, when `resume` is a label, sets Eip to it */
static void seh_handler(struct as *a, uint8_t tag, unsigned resume, int fix)
{
	E(a, 2, 0x8b, 0x05); as_u32(a, D(0xfc));               /* mov eax, [count] */
	E(a, 3, 0xc6, 0x80); as_u32(a, D(0x100)); as_byte(a, tag);      /* mov byte [eax + log], tag (C6 80 disp32 imm8) */
	E(a, 2, 0xff, 0x05); as_u32(a, D(0xfc));               /* inc dword [count] */
	if (fix) {
		E(a, 4, 0x8b, 0x54, 0x24, 0x0c);                /* mov edx, [esp+12] */
		E(a, 2, 0xc7, 0x82); as_u32(a, 0xb8u); as_fix(a, FX_ABS32, resume, 0);  /* mov dword [edx+0xb8], resume */
	}
	E(a, 3, 0x31, 0xc0, 0xc3);                              /* return ExceptionContinueExecution (0) */
}

static void reg_seh(struct as *a, unsigned h)
{
	PUSHL(a, h);
	E(a, 7, 0x64, 0xff, 0x35, 0, 0, 0, 0);
	E(a, 7, 0x64, 0x89, 0x25, 0, 0, 0, 0);
}

static void f1(void)
{
	struct as a;
	struct prun p;
	enum { H = 1, RES };

	ROW_BEGIN("EMU-F1", "SEH x86: the handler sets Eip, ContinueExecution, the run goes on there");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	reg_seh(&a, H);
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);                                   /* mov eax, [eax]: access violation */
	MOV_R32(&a, 0, 0x0bad);
	ST_REG(&a, 0, 0, D(0));
	L(&a, RES);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(4));
	PE_EXIT(&a, 0);
	L(&a, H);
	seh_handler(&a, 'S', RES, 1);
	go(&p, 0, &a, 200000);
	CKR(p.e && rd32(p.e, D(4)) == 0x600d && rd32(p.e, D(0)) != 0x0bad, "the run did not go on at the Eip the handler set (marker %#x, stop %s, raised/taken see below)",
	    p.e ? rd32(p.e, D(4)) : 0u, p.e ? kgenome_emu_stop_name(p.stop) : "-");
	if (g_row && g_row->fail && p.e) {
		uint32_t r = 0, t = 0, v = 0;

		kgenome_emu_exc_counts(p.e, &r, &t, &v);
		printf("    exceptions raised %u taken %u veh %u\n", r, t, v);
		pe_say(&p);
	}
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void f2_x86(void)
{
	struct as a;
	struct prun p;
	char log[4] = { 0 };
	enum { H = 1, VEH, RES };

	ROW_BEGIN("EMU-F2", "VEH is called before SEH; x64 finds the handler through .pdata");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	{
		const struct arg v[2] = { AV(1), AL(VEH) };

		api_call(&a, 0, "AddVectoredExceptionHandler", 2, v);
	}
	reg_seh(&a, H);
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);
	L(&a, RES);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(4));
	PE_EXIT(&a, 0);
	L(&a, H);
	seh_handler(&a, 'S', RES, 1);
	L(&a, VEH);                                             /* LONG CALLBACK veh(EXCEPTION_POINTERS *): log 'V', EXCEPTION_CONTINUE_SEARCH */
	E(&a, 2, 0x8b, 0x05); as_u32(&a, D(0xfc));
	E(&a, 3, 0xc6, 0x80); as_u32(&a, D(0x100)); as_byte(&a, 'V');
	E(&a, 2, 0xff, 0x05); as_u32(&a, D(0xfc));
	E(&a, 2, 0x31, 0xc0);
	E(&a, 3, 0xc2, 0x04, 0x00);                             /* ret 4 */
	go(&p, 0, &a, 200000);
	if (p.e)
		kgenome_emu_read(p.e, D(0x100), log, 2);
	CKR(p.e && log[0] == 'V' && log[1] == 'S', "i386 handler order '%c%c' (want VS), resumed %d", log[0] ? log[0] : '-', log[1] ? log[1] : '-',
	    p.e ? rd32(p.e, D(4)) == 0x600d : 0);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void f2_x64(void)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	uint8_t rdata[0x40];
	enum { F = 1, FEND, H, RES };

	ROW_BEGIN("EMU-F2", "VEH is called before SEH; x64 finds the handler through .pdata");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	E(&a, 4, 0x48, 0x83, 0xec, 0x28);
	E(&a, 1, 0xe8); as_fix(&a, FX_REL32, F, 0);             /* call F */
	E(&a, 4, 0x48, 0x83, 0xc4, 0x28);
	PE_EXIT(&a, 1);
	as_align(&a, 16, 0xcc);
	L(&a, F);
	E(&a, 4, 0x48, 0x83, 0xec, 0x28);                       /* sub rsp,0x28 (no unwind codes: a leaf-like frame the record does not describe; the handler resumes in F) */
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);                                   /* mov eax, [rax] */
	L(&a, RES);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(4));
	E(&a, 4, 0x48, 0x83, 0xc4, 0x28);
	RET(&a);
	L(&a, FEND);
	as_align(&a, 16, 0xcc);
	L(&a, H);                                               /* handler(rec, frame, ctx = r8, disp): log 'S', ctx->Rip = RES, ContinueExecution */
	E(&a, 3, 0xc6, 0x04, 0x25); as_u32(&a, D(0x100)); as_byte(&a, 'S');
	E(&a, 2, 0x48, 0xb8); as_fix(&a, FX_ABS64, RES, 0);
	E(&a, 7, 0x49, 0x89, 0x80, 0xf8, 0, 0, 0);              /* mov [r8+0xf8], rax */
	E(&a, 3, 0x31, 0xc0, 0xc3);
	CKR(as_done(&a), "assemble");
	memset(rdata, 0, sizeof rdata);
	le(rdata + 0, PE_TEXT_RVA + LOFF(&a, F), 4);
	le(rdata + 4, PE_TEXT_RVA + LOFF(&a, FEND), 4);
	le(rdata + 8, PE_RDATA_RVA + 0x10u, 4);
	rdata[0x10] = 0x09;                                     /* version 1, UNW_FLAG_EHANDLER */
	le(rdata + 0x14, PE_TEXT_RVA + LOFF(&a, H), 4);         /* the handler (behind the 0 unwind codes) */
	pe_simple(&s, 1, &a, 0x1000);
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.dir_rva[3] = PE_RDATA_RVA;
	s.dir_size[3] = 12;
	pe_run(&p, &s, 200000);
	CKR(p.e && rd32(p.e, D(4)) == 0x600d && rd32(p.e, D(0x100)) == 'S', "x64: the .pdata handler did not resume the run (log %#x, marker %#x, stop %s)",
	    p.e ? rd32(p.e, D(0x100)) : 0u, p.e ? rd32(p.e, D(4)) : 0u, p.e ? kgenome_emu_stop_name(p.stop) : "-");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void f3(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 200000);
	struct as a;
	enum kgenome_emu_stop st;
	const uint32_t sa = (uint32_t)R_DATA + 0x100u;
	enum { H = 1, RESTORER, RES };

	ROW_BEGIN("EMU-F3", "SIGSEGV handler moves the instruction pointer and returns: the run goes on");
	as_init(&a, 0x400, R_CODE);
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa); as_fix(&a, FX_ABS32, H, 0);
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa + (c64 ? 8u : 4u)); as_u32(&a, 0x04000004u);        /* SA_SIGINFO | SA_RESTORER */
	E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, sa + (c64 ? 16u : 8u)); as_fix(&a, FX_ABS32, RESTORER, 0);
	if (c64) {
		MOV_R32(&a, 0, 13); MOV_R32(&a, 7, 11); MOV_R32(&a, 6, sa); E(&a, 2, 0x31, 0xd2); E(&a, 6, 0x41, 0xba, 8, 0, 0, 0);
	} else {
		MOV_R32(&a, 0, 174); MOV_R32(&a, 3, 11); MOV_R32(&a, 1, sa); E(&a, 2, 0x31, 0xd2); MOV_R32(&a, 6, 8);
	}
	SYSCALL(&a, c64);
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);                                   /* read NULL */
	MOV_R32(&a, 3, 0x0bad);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA);
	L(&a, RES);
	MOV_R32(&a, 3, 0x600d);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA + 4u);
	EXIT(&a, c64);
	L(&a, H);
	if (c64) {
		E(&a, 3, 0x48, 0xc7, 0x82); as_u32(&a, 0xa8u); as_fix(&a, FX_ABS32, RES, 0);  /* mov qword [rdx+0xa8] (uc_mcontext REG_RIP), RES */
	} else {
		E(&a, 4, 0x8b, 0x54, 0x24, 0x0c);               /* mov edx, [esp+12] (ucontext) */
		E(&a, 2, 0xc7, 0x42); as_byte(&a, 76); as_fix(&a, FX_ABS32, RES, 0);  /* mov dword [edx+76] (REG_EIP), RES */
	}
	RET(&a);
	L(&a, RESTORER);
	if (c64)
		E(&a, 7, 0xb8, 15, 0, 0, 0, 0x0f, 0x05);
	else
		E(&a, 7, 0xb8, 173, 0, 0, 0, 0xcd, 0x80);
	CKR(as_done(&a), "assemble");
	st = raw_go(e, &a);
	CKR(rd32(e, R_DATA + 4u) == 0x600d && rd32(e, R_DATA) != 0x0bad, "%s the run did not go on where the handler put it (stop %s '%s')", mname(c64),
	    kgenome_emu_stop_name(st), kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void f4(int nested)
{
	struct as a;
	struct prun p;
	uint32_t r = 0, t = 0, v = 0;
	const char *d;
	enum { H = 1 };

	ROW_BEGIN("EMU-F4", "an exception loop (a handler that does not move Eip; a handler that faults): bounded, the stop names it");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	reg_seh(&a, H);
	E(&a, 2, 0x31, 0xc0);
	E(&a, 2, 0x8b, 0x00);
	PE_EXIT(&a, 0);
	L(&a, H);
	if (nested) {
		E(&a, 2, 0x31, 0xc9);
		E(&a, 2, 0x8b, 0x09);                           /* the handler faults too */
	}
	E(&a, 3, 0x31, 0xc0, 0xc3);                             /* ContinueExecution, Eip unchanged */
	go(&p, 0, &a, 5000000);
	if (p.e)
		kgenome_emu_exc_counts(p.e, &r, &t, &v);
	d = p.e ? kgenome_emu_stop_detail(p.e) : NULL;
	CKR(p.e && p.stop != KGENOME_EMU_STOP_BUDGET && p.stop != KGENOME_EMU_STOP_EXIT, "%s: stop %s (want a stop that ends the loop, not the budget)",
	    nested ? "nested" : "loop", p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(d && (strstr(d, "exception") || strstr(d, "loop")), "%s: the stop detail '%s' does not name the exception loop (raised %u taken %u)",
	    nested ? "nested" : "loop", d ? d : "", r, t);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-WINEXC (2026-12-01, M): row EMU-F1 pins it */
	{ "EMU-F1", "EMU-WINEXC" },
	/* KNOWN DEFECT EMU-WINEXC (2026-12-01, M): row EMU-F2 pins it */
	{ "EMU-F2", "EMU-WINEXC" },
	/* KNOWN DEFECT EMU-SIGNAL (2026-12-01, M): row EMU-F3 pins it */
	{ "EMU-F3", "EMU-SIGNAL" },
	/* KNOWN DEFECT EMU-WINEXC (2026-12-01, M): row EMU-F4 pins it */
	{ "EMU-F4", "EMU-WINEXC" },
};

int main(void)
{
	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	f1();
	f2_x86();
	f2_x64();
	f3(0);
	f3(1);
	f4(0);
	f4(1);
	return adv_summary("emu_adv_exc");
}
