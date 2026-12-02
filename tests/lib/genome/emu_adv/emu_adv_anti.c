/*
 * emu_adv_anti.c - SECTION E OF THE OWNER'S EMULATOR LIST (2026-12-01, "E. Chống debug và chống VM (mỗi mục là một test sinh fact)"), each a PE (or a
 * bare Linux machine) built from bytes and run in the interpreter, i386 and x86-64. Every row asserts the answer a machine with no debugger and no
 * hypervisor gives; the FACT each item should also produce has no carrier in the emulator's API today and is said PARTIAL in the row.
 *
 * ROWS
 *   EMU-E1   IsDebuggerPresent() = 0, PEB.BeingDebugged read through fs:[0x30]+2 / gs:[0x60]+2 = 0
 *   EMU-E2   PEB.NtGlobalFlag (+0x68 / +0xBC) has no heap-debug bit (0x70); ProcessHeap Flags = HEAP_GROWABLE (2), ForceFlags = 0
 *   EMU-E3   the VMware backdoor (eax 'VMXh', dx 0x5658, in eax,dx): no 'VMXh' answer in ebx, or a fault (#GP)
 *   EMU-E4   cpuid leaf 1: ECX bit 31 (hypervisor) clear; leaf 0x40000000: no hypervisor vendor
 *   EMU-E5   heaven's gate (push 0x33; call $+5; add [esp],5; retf; 64-bit code): the 64-bit code runs (its 64-bit result is stored), or the run stops
 *            on the far transfer with a clear code (not EXIT, not BUDGET)
 *   EMU-E6   ptrace(PTRACE_TRACEME): the first succeeds; /proc/self/status reads "TracerPid:\t0"
 *   EMU-E7   the first bytes of ntdll!NtQueryInformationProcess look like a syscall stub (x64 4C 8B D1 B8, i386 B8 .. .. .. .. BA)
 *   EMU-E8   int3, int 2d, icebp, the trap flag, each under an SEH handler (i386): the handler is called for each, in order, with the codes of a machine
 *            with no debugger (80000003, 80000003, 80000004, 80000004)
 *   EMU-E9   a direct `syscall` with an NT service number in a PE32+: no Linux syscall is answered or logged for it
 *   EMU-E10  clflush; mfence; rdtsc in a loop: runs to the end
 */
#include "emu_adv_kit.h"

#define D(off) ((uint32_t)(EIB + P_DATA_OFF + (off)))

static void pe_text(struct as *a) { as_init(a, 0x1000, EIB + PE_TEXT_RVA); }

/* run a PE of text `a`; `max` instructions */
static void go(struct prun *p, int c64, struct as *a, uint64_t max)
{
	struct pe_spec s;

	(void)as_done(a);
	pe_simple(&s, c64, a, 0x1000);
	pe_run(p, &s, max);
}

/* mov eax/rax, fs:[0x30] / gs:[0x60] (the PEB) */
static void PEB(struct as *a, int c64)
{
	if (c64)
		E(a, 9, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0);
	else
		E(a, 6, 0x64, 0xa1, 0x30, 0, 0, 0);
}

static void e1(int c64)
{
	struct as a;
	struct prun p;

	ROW_BEGIN("EMU-E1", "IsDebuggerPresent = 0 and PEB.BeingDebugged = 0");
	pe_text(&a);
	api_call(&a, c64, "IsDebuggerPresent", 0, NULL);
	ST_REG(&a, 0, 0, D(0));
	PEB(&a, c64);
	E(&a, 3, 0x0f, 0xb6, 0x40); E(&a, 1, 0x02);             /* movzx eax, byte [eax+2] */
	ST_REG(&a, 0, 0, D(4));
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(8));
	PE_EXIT(&a, c64);
	go(&p, c64, &a, 100000);
	CKR(p.e && rd32(p.e, D(8)) == 0x600d, "%s the run did not reach its end", mname(c64));
	CKR(p.e && rd32(p.e, D(0)) == 0u && rd32(p.e, D(4)) == 0u, "%s IsDebuggerPresent %u, BeingDebugged %u (want 0, 0)", mname(c64),
	    p.e ? rd32(p.e, D(0)) : 9u, p.e ? rd32(p.e, D(4)) : 9u);
	PARTIAL("the facts 'debugger check, documented' (API) and 'undocumented' (PEB read)");
	if (g_row && g_row->fail)
		pe_say(&p);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void e2(int c64)
{
	struct as a;
	struct prun p;

	ROW_BEGIN("EMU-E2", "NtGlobalFlag without heap-debug bits; ProcessHeap Flags 2, ForceFlags 0");
	pe_text(&a);
	PEB(&a, c64);
	if (c64) {
		E(&a, 6, 0x8b, 0x88, 0xbc, 0, 0, 0);            /* mov ecx, [rax+0xbc] */
		ST_REG(&a, 0, 1, D(0));
		E(&a, 4, 0x48, 0x8b, 0x40, 0x30);               /* mov rax, [rax+0x30] (ProcessHeap) */
		E(&a, 3, 0x8b, 0x48, 0x70);                     /* mov ecx, [rax+0x70] Flags */
		ST_REG(&a, 0, 1, D(4));
		E(&a, 3, 0x8b, 0x48, 0x74);                     /* ForceFlags */
		ST_REG(&a, 0, 1, D(8));
	} else {
		E(&a, 3, 0x8b, 0x48, 0x68);
		ST_REG(&a, 0, 1, D(0));
		E(&a, 3, 0x8b, 0x40, 0x18);
		E(&a, 3, 0x8b, 0x48, 0x40);
		ST_REG(&a, 0, 1, D(4));
		E(&a, 3, 0x8b, 0x48, 0x44);
		ST_REG(&a, 0, 1, D(8));
	}
	PE_EXIT(&a, c64);
	go(&p, c64, &a, 100000);
	CKR(p.e && p.stop == KGENOME_EMU_STOP_EXIT, "%s stop %s", mname(c64), p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(p.e && (rd32(p.e, D(0)) & 0x70u) == 0u, "%s NtGlobalFlag %#x has heap-debug bits", mname(c64), p.e ? rd32(p.e, D(0)) : 0u);
	CKR(p.e && rd32(p.e, D(4)) == 2u && rd32(p.e, D(8)) == 0u, "%s heap Flags %#x ForceFlags %#x (want 2, 0)", mname(c64), p.e ? rd32(p.e, D(4)) : 0u,
	    p.e ? rd32(p.e, D(8)) : 0u);
	PARTIAL("the fact 'NtGlobalFlag / heap flags read'");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void e3(int c64)
{
	struct as a;
	struct prun p;

	ROW_BEGIN("EMU-E3", "VMware backdoor: no 'VMXh' answer, or a #GP");
	pe_text(&a);
	MOV_R32(&a, 0, 0x564d5868u); E(&a, 2, 0x31, 0xdb); MOV_R32(&a, 1, 10);
	E(&a, 4, 0x66, 0xba, 0x58, 0x56);                       /* mov dx, 0x5658 */
	E(&a, 1, 0xed);                                         /* in eax, dx */
	ST_REG(&a, 0, 3, D(0));
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(4));
	PE_EXIT(&a, c64);
	go(&p, c64, &a, 100000);
	CKR(p.e && ((rd32(p.e, D(4)) == 0x600d && rd32(p.e, D(0)) != 0x564d5868u) || (rd32(p.e, D(4)) != 0x600d && p.stop == KGENOME_EMU_STOP_FAULT)),
	    "%s backdoor: ebx %#x, reached the end %d, stop %s", mname(c64), p.e ? rd32(p.e, D(0)) : 0u, p.e ? rd32(p.e, D(4)) == 0x600d : 0,
	    p.e ? kgenome_emu_stop_name(p.stop) : "-");
	PARTIAL("the fact 'VM probe'");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void e4(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	char vend[13];
	static const char *const hv[] = { "VMwareVMware", "KVMKVMKVM", "Microsoft Hv", "XenVMMXenVMM", "VBoxVBoxVBox", " lrpepyh  vr", "TCGTCGTCGTCG" };
	unsigned i;

	ROW_BEGIN("EMU-E4", "cpuid: no hypervisor bit, no hypervisor vendor at 0x40000000");
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 0, 1); E(&a, 2, 0x31, 0xc9); E(&a, 2, 0x0f, 0xa2);
	ST_REG(&a, 0, 1, (uint32_t)R_DATA);
	MOV_R32(&a, 0, 0x40000000u); E(&a, 2, 0x0f, 0xa2);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA + 4u); ST_REG(&a, 0, 1, (uint32_t)R_DATA + 8u); ST_REG(&a, 0, 2, (uint32_t)R_DATA + 12u);
	EXIT(&a, c64);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	CKR(!(rd32(e, R_DATA) & 0x80000000u), "%s cpuid(1).ecx %#x has the hypervisor bit", mname(c64), rd32(e, R_DATA));
	kgenome_emu_read(e, R_DATA + 4u, vend, 12);
	vend[12] = 0;
	for (i = 0; i < sizeof hv / sizeof *hv; i++)
		CKR(strncmp(vend, hv[i], 12) != 0, "%s cpuid(0x40000000) names a hypervisor: '%s'", mname(c64), vend);
	PARTIAL("the fact 'hypervisor leaf read'");
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void e5(void)
{
	struct kgenome_emu *e = raw_new(32, 100000);
	struct as a;
	enum kgenome_emu_stop st;
	uint64_t v = 0;

	ROW_BEGIN("EMU-E5", "heaven's gate: the 64-bit code runs, or a clear stop on the far transfer");
	as_init(&a, 0x200, R_CODE);
	E(&a, 2, 0x6a, 0x33);                                   /* push 0x33 */
	E(&a, 5, 0xe8, 0, 0, 0, 0);                             /* call $+5 */
	E(&a, 4, 0x83, 0x04, 0x24, 0x05);                       /* add dword [esp], 5 */
	E(&a, 1, 0xcb);                                         /* retf */
	E(&a, 2, 0x48, 0xb8); as_u64(&a, 0x1122334455667788ull);        /* 64-bit: mov rax, imm64 */
	E(&a, 4, 0x48, 0x89, 0x04, 0x25); as_u32(&a, (uint32_t)R_DATA); /* mov [R_DATA], rax */
	EXIT(&a, 1);
	(void)as_done(&a);
	st = raw_go(e, &a);
	kgenome_emu_read(e, R_DATA, &v, 8);
	CKR(v == 0x1122334455667788ull || (st != KGENOME_EMU_STOP_EXIT && st != KGENOME_EMU_STOP_BUDGET), "heaven's gate: stored %#llx, stop %s '%s'",
	    (unsigned long long)v, kgenome_emu_stop_name(st), kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
	PARTIAL("the fact 'mode change'");
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void e6(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	char buf[2048];
	const uint32_t path = (uint32_t)R_DATA + 0x100u, out = (uint32_t)R_DATA + 0x1000u;

	ROW_BEGIN("EMU-E6", "ptrace(TRACEME) succeeds the first time; /proc/self/status says TracerPid: 0");
	kgenome_emu_write(e, path, "/proc/self/status", 18);
	as_init(&a, 0x200, R_CODE);
	if (c64) {
		MOV_R32(&a, 0, 101); E(&a, 2, 0x31, 0xff); E(&a, 2, 0x31, 0xf6); E(&a, 2, 0x31, 0xd2); E(&a, 2, 0x0f, 0x05);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA);
		MOV_R32(&a, 0, 101); E(&a, 2, 0x31, 0xff); E(&a, 2, 0x0f, 0x05);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA + 4u);
		MOV_R32(&a, 0, 2); MOV_R32(&a, 7, path); E(&a, 2, 0x31, 0xf6); E(&a, 2, 0x0f, 0x05);            /* open */
		E(&a, 2, 0x89, 0xc7); MOV_R32(&a, 0, 0); MOV_R32(&a, 6, out); MOV_R32(&a, 2, 2000); E(&a, 2, 0x0f, 0x05);  /* read */
	} else {
		MOV_R32(&a, 0, 26); E(&a, 2, 0x31, 0xdb); E(&a, 2, 0x31, 0xc9); E(&a, 2, 0x31, 0xd2); E(&a, 2, 0xcd, 0x80);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA);
		MOV_R32(&a, 0, 26); E(&a, 2, 0x31, 0xdb); E(&a, 2, 0xcd, 0x80);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA + 4u);
		MOV_R32(&a, 0, 5); MOV_R32(&a, 3, path); E(&a, 2, 0x31, 0xc9); E(&a, 2, 0xcd, 0x80);
		E(&a, 2, 0x89, 0xc3); MOV_R32(&a, 0, 3); MOV_R32(&a, 1, out); MOV_R32(&a, 2, 2000); E(&a, 2, 0xcd, 0x80);
	}
	EXIT(&a, c64);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	CKR(rd32(e, R_DATA) == 0u, "%s the first ptrace(TRACEME) answered %d (want 0)", mname(c64), (int32_t)rd32(e, R_DATA));
	memset(buf, 0, sizeof buf);
	kgenome_emu_read(e, out, buf, sizeof buf - 1u);
	CKR(strstr(buf, "TracerPid:\t0") != NULL, "%s /proc/self/status has no 'TracerPid:\\t0' (read '%.40s')", mname(c64), buf);
	PARTIAL("the fact PTRACE / ANTI_DEBUG from the run");
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void e7(int c64)
{
	struct as a;
	struct prun p;
	uint8_t b[16];
	enum { NT = 1, FN };

	ROW_BEGIN("EMU-E7", "the first bytes of ntdll!NtQueryInformationProcess are a syscall stub");
	pe_text(&a);
	{
		const struct arg g1[1] = { AL(NT) };

		api_call(&a, c64, "GetModuleHandleA", 1, g1);
	}
	ST_REG(&a, c64, 0, D(0x20));
	{
		/* GetProcAddress(h, FN): h is read back from DATA */
		if (c64) {
			E(&a, 4, 0x48, 0x8b, 0x0c, 0x25); as_u32(&a, D(0x20));
			E(&a, 4, 0x48, 0x83, 0xec, 0x48);
			E(&a, 2, 0x48, 0xba); as_fix(&a, FX_ABS64, FN, 0);
			E(&a, 2, 0x48, 0xb8); as_u64(&a, api_addr("GetProcAddress", 64)); E(&a, 2, 0xff, 0xd0);
			E(&a, 4, 0x48, 0x83, 0xc4, 0x48);
		} else {
			PUSHL(&a, FN);
			E(&a, 3, 0xff, 0x34, 0x25); as_u32(&a, D(0x20));
			E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("GetProcAddress", 32)); E(&a, 2, 0xff, 0xd0);
		}
	}
	/* copy 16 bytes from the function to DATA */
	if (c64)
		E(&a, 3, 0x48, 0x89, 0xc6);
	else
		E(&a, 2, 0x89, 0xc6);
	MOV_R32(&a, 7, D(0)); MOV_R32(&a, 1, 16);
	E(&a, 2, 0xf3, 0xa4);
	PE_EXIT(&a, c64);
	L(&a, NT);
	{
		static const char n[] = "ntdll.dll";
		unsigned i;

		for (i = 0; i < sizeof n; i++)
			as_byte(&a, (uint8_t)n[i]);
	}
	L(&a, FN);
	{
		static const char n[] = "NtQueryInformationProcess";
		unsigned i;

		for (i = 0; i < sizeof n; i++)
			as_byte(&a, (uint8_t)n[i]);
	}
	go(&p, c64, &a, 100000);
	memset(b, 0, sizeof b);
	if (p.e)
		kgenome_emu_read(p.e, D(0), b, 16);
	if (c64)
		CKR(b[0] == 0x4c && b[1] == 0x8b && b[2] == 0xd1 && b[3] == 0xb8, "x86-64 first bytes %02x %02x %02x %02x (want 4C 8B D1 B8)", b[0], b[1], b[2], b[3]);
	else
		CKR(b[0] == 0xb8 && b[5] == 0xba, "i386 first byte %02x, byte 5 %02x (want B8 .. BA)", b[0], b[5]);
	PARTIAL("the alternative outcome, the fact 'library code read'");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* EMU-E8: an SEH frame (PE32) whose handler records the code and resumes at TAB[i] */
static void e8(void)
{
	struct as a;
	struct prun p;
	enum { H = 1, TAB, R1, R2, R3, R4 };
	static const uint32_t want[4] = { 0x80000003u, 0x80000003u, 0x80000004u, 0x80000004u };
	unsigned k;

	ROW_BEGIN("EMU-E8", "int3, int 2d, icebp, trap flag under SEH: the handler is called for each, in order, with the codes of a machine with no debugger");
	pe_text(&a);
	PUSHL(&a, H);
	E(&a, 7, 0x64, 0xff, 0x35, 0, 0, 0, 0);
	E(&a, 7, 0x64, 0x89, 0x25, 0, 0, 0, 0);
	E(&a, 1, 0xcc);                                         /* int3 */
	L(&a, R1);
	E(&a, 2, 0xcd, 0x2d);                                   /* int 2d */
	NOP(&a);
	L(&a, R2);
	E(&a, 1, 0xf1);                                         /* icebp */
	L(&a, R3);
	E(&a, 1, 0x9c); E(&a, 7, 0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00); E(&a, 1, 0x9d);     /* pushfd; or [esp],0x100; popfd */
	NOP(&a);
	NOP(&a);
	L(&a, R4);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(0x40));
	PE_EXIT(&a, 0);
	L(&a, H);
	E(&a, 2, 0x8b, 0x05); as_u32(&a, D(0));                 /* mov eax, [DATA] */
	E(&a, 4, 0x8b, 0x54, 0x24, 0x04);                       /* mov edx, [esp+4] (record) */
	E(&a, 2, 0x8b, 0x0a);                                   /* mov ecx, [edx] */
	E(&a, 3, 0x89, 0x0c, 0x85); as_u32(&a, D(4));          /* mov [DATA+4+eax*4], ecx */
	E(&a, 3, 0x8b, 0x0c, 0x85); as_fix(&a, FX_ABS32, TAB, 0);      /* mov ecx, [TAB+eax*4] */
	E(&a, 4, 0x8b, 0x54, 0x24, 0x0c);                       /* mov edx, [esp+12] (context) */
	E(&a, 6, 0x89, 0x8a, 0xb8, 0, 0, 0);                    /* mov [edx+0xb8], ecx (Eip) */
	E(&a, 2, 0xff, 0x05); as_u32(&a, D(0));                 /* inc dword [DATA] */
	E(&a, 3, 0x31, 0xc0, 0xc3);
	L(&a, TAB);
	as_fix(&a, FX_ABS32, R1, 0); as_fix(&a, FX_ABS32, R2, 0); as_fix(&a, FX_ABS32, R3, 0); as_fix(&a, FX_ABS32, R4, 0);
	as_fix(&a, FX_ABS32, R4, 0);
	go(&p, 0, &a, 200000);
	CKR(p.e && rd32(p.e, D(0x40)) == 0x600d, "the run did not reach its end (handler calls %u, stop %s)", p.e ? rd32(p.e, D(0)) : 0u,
	    p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(p.e && rd32(p.e, D(0)) == 4u, "the handler ran %u times (want 4)", p.e ? rd32(p.e, D(0)) : 0u);
	for (k = 0; k < 4 && p.e; k++)
		CKR(rd32(p.e, D(4u + 4u * k)) == want[k], "exception %u: code %#x (want %#x)", k, rd32(p.e, D(4u + 4u * k)), want[k]);
	PARTIAL("a fact per exception class");
	if (g_row && g_row->fail)
		pe_say(&p);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void e9(void)
{
	struct as a;
	struct prun p;
	struct kgenome_emu_syscall log[8];
	unsigned n;

	ROW_BEGIN("EMU-E9", "a direct NT syscall in a PE32+: no Linux syscall answered or logged for it");
	pe_text(&a);
	E(&a, 3, 0x4c, 0x8b, 0xd1);                             /* mov r10, rcx */
	MOV_R32(&a, 0, 0x3b);                                   /* the NT service number (here also Linux execve's) */
	E(&a, 2, 0x0f, 0x05);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(0));
	PE_EXIT(&a, 1);
	go(&p, 1, &a, 100000);
	n = p.e ? kgenome_emu_syscall_log(p.e, log, 8) : 0u;
	CKR(p.e && n == 0u, "a PE's syscall was answered as Linux syscall %llu (%u logged), stop %s", n ? (unsigned long long)log[0].nr : 0ull, n,
	    p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(p.e && p.stop != KGENOME_EMU_STOP_HANDOFF, "the NT syscall 0x3b ran as Linux execve (stop HANDOFF)");
	PARTIAL("the fact 'direct syscall'");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void e10(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	enum kgenome_emu_stop st;
	enum { LOOP = 1 };

	ROW_BEGIN("EMU-E10", "clflush; mfence; rdtsc in a loop: runs to the end");
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 1, 100);
	L(&a, LOOP);
	E(&a, 4, 0x0f, 0xae, 0x3c, 0x25); as_u32(&a, (uint32_t)R_DATA);        /* clflush [R_DATA] */
	E(&a, 3, 0x0f, 0xae, 0xf0);                             /* mfence */
	E(&a, 2, 0x0f, 0x31);                                   /* rdtsc (clobbers edx:eax only) */
	J8(&a, 0xe2, LOOP);
	MOV_R32(&a, 3, 0x600d);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA + 8u);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(st == KGENOME_EMU_STOP_EXIT && rd32(e, R_DATA + 8u) == 0x600d, "%s stop %s '%s'", mname(c64), kgenome_emu_stop_name(st),
	    kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
	PARTIAL("the fact 'cache timing probe'");
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-PROCFS (2026-12-01, M): row EMU-E6 pins it */
	{ "EMU-E6", "EMU-PROCFS" },
	/* KNOWN DEFECT EMU-NTSTUB (2026-12-01, M): row EMU-E7 pins it */
	{ "EMU-E7", "EMU-NTSTUB" },
	/* KNOWN DEFECT EMU-INT3 (2026-12-01, M): row EMU-E8 pins it */
	{ "EMU-E8", "EMU-INT3" },
	/* KNOWN DEFECT EMU-PESYS (2026-12-01, M): row EMU-E9 pins it */
	{ "EMU-E9", "EMU-PESYS" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		e1(c64);
		e2(c64);
		e3(c64);
		e4(c64);
		e6(c64);
		e7(c64);
		e10(c64);
	}
	e5();
	e8();
	e9();
	return adv_summary("emu_adv_anti");
}
