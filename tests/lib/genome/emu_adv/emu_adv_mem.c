/*
 * emu_adv_mem.c - SECTION B OF THE OWNER'S EMULATOR LIST (2026-12-01, "B. Bộ nhớ và phân trang"), each row built from bytes (emu_adv_kit.h) and run in
 * the interpreter, i386 and x86-64.
 *
 * ROWS
 *   EMU-B1   a 4-byte access across a page end, the next page unmapped or read-only: a FAULT, and the first page is NOT partly written
 *   EMU-B2   execute on an RW page and write to an RX page fault; mprotect(RWX) then execute takes effect at once
 *   EMU-B3   code written into a page (by mov stores, by rep movsb) and jumped to: the page is in the written set and the run's last hop (the OEP
 *            candidate) is in it; with stop_on_written_jump the run says HANDOFF there. PARTIAL: the fact "thực thi trang vừa ghi" has no carrier
 *   EMU-B4   code written by process_vm_writev (Linux) and by RtlMoveMemory / WriteProcessMemory (PE) and executed: the same as B3
 *   EMU-B5   mmap(1 GiB) / VirtualAlloc(1 GiB) are refused to the guest (an error / NULL); a loop of 10^6 mmap(4 KiB) is cut by a bound that is said
 *            (kgenome_emu_hit), the run goes on to its exit
 *   EMU-B6   a payload decrypted into an mmap region that is munmap'ed before exit: its bytes are still in a snapshot or a written run after the run
 *   EMU-B7   reads of [0] and [0xFFFFFFFF] fault; KUSER_SHARED_DATA (0x7FFE0000) answers a plausible NtMajorVersion or the run stops with a fault
 *   EMU-B8   a buffer from kgenome_emu_next_written read again after more running and a second walk: unchanged (under ASAN: no use after free)
 */
#include "emu_adv_kit.h"

static int w64(int c64) { return c64; }

/* ---- B1 ---- */
static void b1(int c64)
{
	int ro, wr;

	ROW_BEGIN("EMU-B1", "access across a page end: FAULT, the first page not partly written");
	for (ro = 0; ro < 2; ro++)
		for (wr = 0; wr < 2; wr++) {
			struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
			struct as a;
			uint8_t before[2] = { 0xaa, 0xbb }, after[2] = { 0, 0 };
			enum kgenome_emu_stop st;
			const uint32_t at = (uint32_t)R_DATA + 0xfffeu;

			if (ro)
				kgenome_emu_map(e, R_DATA + 0x10000u, NULL, 0, 0x1000, KGENOME_EMU_R);
			kgenome_emu_write(e, at, before, 2);
			as_init(&a, 0x100, R_CODE);
			MOV_R32(&a, 0, 0x11223344u);
			if (wr) {
				E(&a, 3, 0x89, 0x04, 0x25);             /* mov [at], eax */
				as_u32(&a, at);
			} else {
				E(&a, 3, 0x8b, 0x04, 0x25);             /* mov eax, [at] */
				as_u32(&a, at);
			}
			MOV_R32(&a, 3, 0x0bad);
			ST_REG(&a, 0, 3, (uint32_t)R_DATA);
			EXIT(&a, c64);
			(void)as_done(&a);
			st = raw_go(e, &a);
			kgenome_emu_read(e, at, after, 2);
			if (!wr && ro) {
				CKR(st == KGENOME_EMU_STOP_EXIT && (uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RAX) != 0x11223344u,
				    "%s a read across into a readable page should complete (stop %s)", mname(c64), kgenome_emu_stop_name(st));
			} else {
				CKR(st == KGENOME_EMU_STOP_FAULT && rd32(e, R_DATA) != 0x0bad, "%s %s across into an %s page: stop %s (want FAULT)", mname(c64),
				    wr ? "write" : "read", ro ? "R-only" : "unmapped", kgenome_emu_stop_name(st));
			}
			CKR(!memcmp(before, after, 2), "%s %s across into an %s page: the first page was written (%02x %02x)", mname(c64), wr ? "write" : "read",
			    ro ? "R-only" : "unmapped", after[0], after[1]);
			kgenome_emu_free(e);
			as_free(&a);
		}
	ROW_END();
}

/* ---- B2 ---- */
static void b2(int c64)
{
	const uint64_t rw = 0x700000u, rx = 0x710000u;
	struct kgenome_emu *e;
	struct as a, t;
	enum kgenome_emu_stop st;
	uint8_t b0;

	ROW_BEGIN("EMU-B2", "page permissions: exec on RW and write on RX fault; mprotect takes effect at once");
	/* target code: mov ebx,0x600d; mov [R_DATA], ebx; exit */
	as_init(&t, 0x40, rw);
	MOV_R32(&t, 3, 0x600d);
	ST_REG(&t, 0, 3, (uint32_t)R_DATA);
	EXIT(&t, c64);
	/* (1) execute on RW */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_map(e, rw, t.b, t.n, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	as_init(&a, 0x40, R_CODE);
	MOV_R32(&a, 0, (uint32_t)rw);
	E(&a, 2, 0xff, 0xe0);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(st == KGENOME_EMU_STOP_FAULT && rd32(e, R_DATA) != 0x600d, "%s exec on an RW page: stop %s marker %#x", mname(c64), kgenome_emu_stop_name(st),
	    rd32(e, R_DATA));
	kgenome_emu_free(e);
	as_free(&a);
	/* (2) write to RX */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_map(e, rx, t.b, t.n, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
	as_init(&a, 0x40, R_CODE);
	E(&a, 3, 0xc6, 0x04, 0x25);
	as_u32(&a, (uint32_t)rx);
	E(&a, 1, 0xcc);                                         /* mov byte [rx], 0xcc */
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	kgenome_emu_read(e, rx, &b0, 1);
	CKR(st == KGENOME_EMU_STOP_FAULT && b0 == t.b[0], "%s write to an RX page: stop %s byte %#x (want FAULT, unchanged %#x)", mname(c64),
	    kgenome_emu_stop_name(st), b0, t.b[0]);
	kgenome_emu_free(e);
	as_free(&a);
	/* (3) mprotect(RWX) then execute */
	e = raw_new(c64 ? 64u : 32u, 100000);
	kgenome_emu_map(e, rw, t.b, t.n, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	as_init(&a, 0x80, R_CODE);
	if (w64(c64)) {
		MOV_R32(&a, 0, 10); MOV_R32(&a, 7, (uint32_t)rw); MOV_R32(&a, 6, 0x1000); MOV_R32(&a, 2, 7);
	} else {
		MOV_R32(&a, 0, 125); MOV_R32(&a, 3, (uint32_t)rw); MOV_R32(&a, 1, 0x1000); MOV_R32(&a, 2, 7);
	}
	SYSCALL(&a, c64);
	MOV_R32(&a, 0, (uint32_t)rw);
	E(&a, 2, 0xff, 0xe0);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(rd32(e, R_DATA) == 0x600d, "%s mprotect RWX then exec: marker %#x stop %s", mname(c64), rd32(e, R_DATA), kgenome_emu_stop_name(st));
	kgenome_emu_free(e);
	as_free(&a);
	as_free(&t);
	ROW_END();
}

/* ---- B3 / B4 ---- */
#define DYN 0x720000u
/* copy `t` (the code to run) to DYN by `how` (0 mov stores, 1 rep movsb, 2 process_vm_writev), then jmp DYN */
static void w2x(int c64, int how, int stop_on, const char *row, const char *what)
{
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;
	struct as a, t;
	enum kgenome_emu_stop st;
	uint32_t i, it = 0, inpage = 0;
	uint64_t va, len, rip = 0;
	const uint8_t *b;
	uint32_t hops = 0;

	ROW_BEGIN(row, what);
	as_init(&t, 0x40, DYN);
	MOV_R32(&t, 3, 0x600d);
	ST_REG(&t, 0, 3, (uint32_t)R_DATA);
	EXIT(&t, c64);
	memset(&cfg, 0, sizeof cfg);
	cfg.bits = c64 ? 64u : 32u;
	cfg.max_insn = 200000;
	cfg.stop_on_written_jump = stop_on;
	e = kgenome_emu_new(&cfg);
	kgenome_emu_map(e, R_CODE, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	kgenome_emu_map(e, R_DATA, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, R_STACK, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, DYN, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	kgenome_emu_write(e, R_DATA + 0x800u, t.b, t.n);        /* the source of the copy */
	as_init(&a, 0x400, R_CODE);
	if (how == 0) {
		for (i = 0; i < t.n; i++) {
			E(&a, 3, 0xc6, 0x04, 0x25);
			as_u32(&a, DYN + i);
			as_byte(&a, t.b[i]);
		}
	} else if (how == 1) {
		MOV_R32(&a, 6, (uint32_t)R_DATA + 0x800u); MOV_R32(&a, 7, DYN); MOV_R32(&a, 1, t.n);
		E(&a, 2, 0xf3, 0xa4);
	} else {
		/* iov local {src, n} at R_DATA+0x100, remote {DYN, n} at R_DATA+0x120; process_vm_writev(getpid(), &l, 1, &r, 1, 0) */
		const unsigned ps = c64 ? 8u : 4u;
		uint64_t iov[4] = { R_DATA + 0x800u, t.n, DYN, t.n };

		for (i = 0; i < 4; i++) {
			const uint32_t at = (uint32_t)R_DATA + 0x100u + i * ps;

			E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, at); as_u32(&a, (uint32_t)iov[i]);
		}
		MOV_R32(&a, 0, c64 ? 39u : 20u);                /* getpid */
		SYSCALL(&a, c64);
		if (c64) {
			E(&a, 2, 0x89, 0xc7);                   /* mov edi, eax */
			MOV_R32(&a, 6, (uint32_t)R_DATA + 0x100u); MOV_R32(&a, 2, 1);
			E(&a, 6, 0x41, 0xba); as_u32(&a, (uint32_t)R_DATA + 0x100u + 2u * ps);
			E(&a, 6, 0x41, 0xb8, 1, 0, 0, 0);
			E(&a, 3, 0x45, 0x31, 0xc9);
			MOV_R32(&a, 0, 311);
		} else {
			E(&a, 2, 0x89, 0xc3);                   /* mov ebx, eax */
			MOV_R32(&a, 1, (uint32_t)R_DATA + 0x100u); MOV_R32(&a, 2, 1);
			MOV_R32(&a, 6, (uint32_t)R_DATA + 0x100u + 2u * ps); MOV_R32(&a, 7, 1); E(&a, 2, 0x31, 0xed);
			MOV_R32(&a, 0, 348);
		}
		SYSCALL(&a, c64);
	}
	MOV_R32(&a, 0, DYN);
	E(&a, 2, 0xff, 0xe0);                                   /* jmp DYN */
	(void)as_done(&a);
	st = raw_go(e, &a);
	if (stop_on) {
		CKR(st == KGENOME_EMU_STOP_HANDOFF && (kgenome_emu_get_rip(e) & ~0xfffull) == DYN, "%s copy %d, stop_on_written_jump: stop %s rip %#llx (want HANDOFF at DYN)",
		    mname(c64), how, kgenome_emu_stop_name(st), (unsigned long long)kgenome_emu_get_rip(e));
	} else {
		CKR(rd32(e, R_DATA) == 0x600d, "%s copy %d: the written code did not run (stop %s '%s')", mname(c64), how, kgenome_emu_stop_name(st),
		    kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
		while (kgenome_emu_next_written(e, &it, &va, &b, &len))
			inpage |= va <= DYN && DYN < va + len;
		CKR(inpage, "%s copy %d: the page the code was written to is not in the written set", mname(c64), how);
		kgenome_emu_last_hop(e, &rip, &hops);
		CKR((rip & ~0xfffull) == DYN, "%s copy %d: the run's last hop %#llx is not in the written page (the OEP candidate)", mname(c64), how,
		    (unsigned long long)rip);
	}
	kgenome_emu_free(e);
	as_free(&a);
	as_free(&t);
	ROW_END();
}

/* PE: VirtualAlloc(RWX) <- RtlMoveMemory / WriteProcessMemory, then call it */
static void b4_pe(int c64, int wpm)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	uint32_t it = 0, inpage = 0;
	uint64_t va, len, mem;
	const uint8_t *b;
	static const uint8_t pay[] = { 0xb8, 0x0d, 0x60, 0, 0, 0xc3 };         /* mov eax,0x600d; ret */
	enum { PAY = 1 };

	ROW_BEGIN("EMU-B4", "code written through an API (RtlMoveMemory, WriteProcessMemory, process_vm_writev) and run: in the written set, run");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	{
		const struct arg va4[4] = { AV(0), AV(0x1000), AV(0x3000), AV(0x40) };

		api_call(&a, c64, "VirtualAlloc", 4, va4);
	}
	ST_REG(&a, c64, 0, (uint32_t)(EIB + P_DATA_OFF));
	if (wpm) {
		/* WriteProcessMemory(-1, mem, PAY, 6, 0): the mem pointer is read back from DATA by the guest */
		if (c64) {
			E(&a, 3, 0x48, 0x8b, 0x14); E(&a, 1, 0x25); as_u32(&a, (uint32_t)(EIB + P_DATA_OFF));      /* mov rdx, [DATA] */
			E(&a, 4, 0x48, 0x83, 0xec, 0x48);
			E(&a, 7, 0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff);                     /* rcx = -1 */
			E(&a, 2, 0x49, 0xb8); as_fix(&a, FX_ABS64, PAY, 0);                   /* r8 = PAY */
			E(&a, 6, 0x41, 0xb9, 6, 0, 0, 0);                                       /* r9d = 6 */
			E(&a, 9, 0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0);                     /* [rsp+0x20] = 0 */
			E(&a, 2, 0x48, 0xb8); as_u64(&a, api_addr("WriteProcessMemory", 64));
			E(&a, 2, 0xff, 0xd0);
			E(&a, 4, 0x48, 0x83, 0xc4, 0x48);
		} else {
			E(&a, 2, 0x6a, 0x00); E(&a, 2, 0x6a, 0x06); PUSHL(&a, PAY);
			E(&a, 3, 0xff, 0x34, 0x25); as_u32(&a, (uint32_t)(EIB + P_DATA_OFF));            /* push dword [DATA] */
			E(&a, 2, 0x6a, 0xff);
			E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("WriteProcessMemory", 32)); E(&a, 2, 0xff, 0xd0);
		}
	} else {
		/* RtlMoveMemory(mem, PAY, 6) */
		if (c64) {
			E(&a, 3, 0x48, 0x8b, 0x0c); E(&a, 1, 0x25); as_u32(&a, (uint32_t)(EIB + P_DATA_OFF));      /* mov rcx, [DATA] */
			E(&a, 4, 0x48, 0x83, 0xec, 0x48);
			E(&a, 2, 0x48, 0xba); as_fix(&a, FX_ABS64, PAY, 0);
			E(&a, 6, 0x41, 0xb8, 6, 0, 0, 0);
			E(&a, 2, 0x48, 0xb8); as_u64(&a, api_addr("RtlMoveMemory", 64));
			E(&a, 2, 0xff, 0xd0);
			E(&a, 4, 0x48, 0x83, 0xc4, 0x48);
		} else {
			E(&a, 2, 0x6a, 0x06); PUSHL(&a, PAY);
			E(&a, 3, 0xff, 0x34, 0x25); as_u32(&a, (uint32_t)(EIB + P_DATA_OFF));
			E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("RtlMoveMemory", 32)); E(&a, 2, 0xff, 0xd0);
		}
	}
	/* call [DATA]; mov [DATA+8], eax; ExitProcess */
	E(&a, 3, 0xff, 0x14, 0x25); as_u32(&a, (uint32_t)(EIB + P_DATA_OFF));
	ST_REG(&a, 0, 0, (uint32_t)(EIB + P_DATA_OFF + 8u));
	PE_EXIT(&a, c64);
	L(&a, PAY);
	{
		unsigned i;

		for (i = 0; i < sizeof pay; i++)
			as_byte(&a, pay[i]);
	}
	CKR(as_done(&a), "assemble");
	pe_simple(&s, c64, &a, 0x1000);
	pe_run(&p, &s, 200000);
	CKR(p.e != NULL, "%s no machine", mname(c64));
	if (p.e) {
		mem = rd64(p.e, p.ib + P_DATA_OFF);
		if (!c64)
			mem &= 0xffffffffu;
		CKR(rd32(p.e, p.ib + P_DATA_OFF + 8u) == 0x600d, "%s %s: the code written through the API did not run (mem %#llx)", mname(c64),
		    wpm ? "WriteProcessMemory" : "RtlMoveMemory", (unsigned long long)mem);
		while (kgenome_emu_next_written(p.e, &it, &va, &b, &len))
			inpage |= mem && va <= mem && mem < va + len;
		CKR(inpage, "%s %s: the destination %#llx is not in the written set", mname(c64), wpm ? "WriteProcessMemory" : "RtlMoveMemory",
		    (unsigned long long)mem);
		if (g_row && g_row->fail)
			pe_say(&p);
	}
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- B5 ---- */
static void b5(int c64)
{
	struct kgenome_emu *e;
	struct as a;
	enum kgenome_emu_stop st;
	enum { LOOP = 1 };

	ROW_BEGIN("EMU-B5", "mmap 1 GiB refused to the guest; 10^6 mmap(4 KiB) cut by a bound that is said; the run reaches exit");
	e = raw_new(c64 ? 64u : 32u, 30000000u);
	as_init(&a, 0x200, R_CODE);
	if (c64) {
		MOV_R32(&a, 0, 9); E(&a, 2, 0x31, 0xff); MOV_R32(&a, 6, 0x40000000u); MOV_R32(&a, 2, 3);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0); E(&a, 6, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff); E(&a, 3, 0x45, 0x31, 0xc9);
		E(&a, 2, 0x0f, 0x05);
		ST_REG(&a, 1, 0, (uint32_t)R_DATA);
		/* the touch: write the last page of what was answered, when it was answered */
		MOV_R32(&a, 3, 1000000u);
		L(&a, LOOP);
		MOV_R32(&a, 0, 9); E(&a, 2, 0x31, 0xff); MOV_R32(&a, 6, 0x1000); MOV_R32(&a, 2, 3);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0); E(&a, 6, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff); E(&a, 3, 0x45, 0x31, 0xc9);
		E(&a, 2, 0x0f, 0x05);
		E(&a, 2, 0xff, 0xcb);                           /* dec ebx */
		JCC32(&a, 0x5, LOOP);
	} else {
		/* mmap2(0, 1 GiB, RW, PRIVATE|ANON, -1, 0) */
		MOV_R32(&a, 0, 192); E(&a, 2, 0x31, 0xdb); MOV_R32(&a, 1, 0x40000000u); MOV_R32(&a, 2, 3); MOV_R32(&a, 6, 0x22);
		MOV_R32(&a, 7, 0xffffffffu); E(&a, 2, 0x31, 0xed);
		E(&a, 2, 0xcd, 0x80);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA);
		E(&a, 1, 0x50 + 0);                             /* (push eax: keep the loop counter apart) */
		E(&a, 1, 0x58);
		MOV_R32(&a, 5, 1000000u);                       /* ebp: counter (the syscall takes ebx..edi) */
		L(&a, LOOP);
		MOV_R32(&a, 0, 192); E(&a, 2, 0x31, 0xdb); MOV_R32(&a, 1, 0x1000); MOV_R32(&a, 2, 3); MOV_R32(&a, 6, 0x22); MOV_R32(&a, 7, 0xffffffffu);
		E(&a, 1, 0x55); E(&a, 2, 0x31, 0xed); E(&a, 2, 0xcd, 0x80); E(&a, 1, 0x5d);
		E(&a, 1, 0x4d);                                 /* dec ebp */
		JCC32(&a, 0x5, LOOP);
	}
	MOV_R32(&a, 3, 0x600d);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA + 8u);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	{
		const int64_t r = c64 ? (int64_t)rd64(e, R_DATA) : (int64_t)(int32_t)rd32(e, R_DATA);

		CKR(r < 0 && r > -4096, "%s mmap(1 GiB) answered %#llx (want an error)", mname(c64), (unsigned long long)r);
	}
	CKR(rd32(e, R_DATA + 8u) == 0x600d, "%s the run did not reach its exit after 10^6 mmap (stop %s '%s')", mname(c64), kgenome_emu_stop_name(st),
	    kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
	CKR(kgenome_emu_hit(e) & (KGENOME_EMU_HIT_VMA | KGENOME_EMU_HIT_MEM), "%s 10^6 mappings: no bound said (hit %#x)", mname(c64), kgenome_emu_hit(e));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void b5_pe(int c64)
{
	struct as a;
	struct pe_spec s;
	struct prun p;

	ROW_BEGIN("EMU-B5", "mmap 1 GiB refused to the guest; 10^6 mmap(4 KiB) cut by a bound that is said; the run reaches exit");
	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	{
		const struct arg va4[4] = { AV(0), AV(0x40000000u), AV(0x3000), AV(0x04) };

		api_call(&a, c64, "VirtualAlloc", 4, va4);
	}
	ST_REG(&a, c64, 0, (uint32_t)(EIB + P_DATA_OFF));
	PE_EXIT(&a, c64);
	(void)as_done(&a);
	pe_simple(&s, c64, &a, 0x1000);
	pe_run(&p, &s, 100000);
	CKR(p.e && rd64(p.e, p.ib + P_DATA_OFF) == 0, "%s VirtualAlloc(1 GiB) answered %#llx (want NULL)", mname(c64),
	    p.e ? (unsigned long long)rd64(p.e, p.ib + P_DATA_OFF) : 0ull);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- B6 ---- */
static void b6(int c64)
{
	static const uint8_t plain[16] = { 'P', 'A', 'Y', 'L', 'O', 'A', 'D', '-', 'B', '6', '-', 'M', 'A', 'R', 'K', '!' };
	struct kgenome_emu *e;
	struct as a;
	enum kgenome_emu_stop st;
	unsigned i;
	uint8_t enc[16];
	enum { LOOP = 1 };

	ROW_BEGIN("EMU-B6", "a payload decrypted into an mmap region and munmap'ed before exit: still found after the run");
	for (i = 0; i < 16; i++)
		enc[i] = plain[i] ^ 0x5a;
	e = raw_new(c64 ? 64u : 32u, 200000);
	kgenome_emu_write(e, R_DATA + 0x400u, enc, 16);
	as_init(&a, 0x200, R_CODE);
	if (c64) {
		MOV_R32(&a, 0, 9); E(&a, 2, 0x31, 0xff); MOV_R32(&a, 6, 0x1000); MOV_R32(&a, 2, 3);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0); E(&a, 6, 0x41, 0xb8, 0xff, 0xff, 0xff, 0xff); E(&a, 3, 0x45, 0x31, 0xc9);
		E(&a, 2, 0x0f, 0x05);
		E(&a, 3, 0x48, 0x89, 0xc7);                     /* mov rdi, rax */
		E(&a, 3, 0x48, 0x89, 0xc3);                     /* mov rbx, rax */
	} else {
		MOV_R32(&a, 0, 192); E(&a, 2, 0x31, 0xdb); MOV_R32(&a, 1, 0x1000); MOV_R32(&a, 2, 3); MOV_R32(&a, 6, 0x22);
		MOV_R32(&a, 7, 0xffffffffu); E(&a, 2, 0x31, 0xed); E(&a, 2, 0xcd, 0x80);
		E(&a, 2, 0x89, 0xc7); E(&a, 2, 0x89, 0xc3);
	}
	MOV_R32(&a, 6, (uint32_t)R_DATA + 0x400u);
	MOV_R32(&a, 1, 16);
	L(&a, LOOP);
	E(&a, 1, 0xac); E(&a, 2, 0x34, 0x5a); E(&a, 1, 0xaa);   /* lodsb; xor al,0x5a; stosb */
	J8(&a, 0xe2, LOOP);
	/* munmap(base, 0x1000) */
	if (c64) {
		E(&a, 3, 0x48, 0x89, 0xdf); MOV_R32(&a, 6, 0x1000); MOV_R32(&a, 0, 11);
	} else {
		MOV_R32(&a, 1, 0x1000); MOV_R32(&a, 0, 91);
	}
	SYSCALL(&a, c64);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(st == KGENOME_EMU_STOP_EXIT, "%s stop %s", mname(c64), kgenome_emu_stop_name(st));
	CKR(mem_has(e, plain, 16, 1) || mem_has(e, plain, 16, 0), "%s the payload freed before the end is in no snapshot and no written run", mname(c64));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- B7 ---- */
static void b7(int c64)
{
	static const uint32_t bad[] = { 0, 0xffffffffu };
	unsigned k;

	ROW_BEGIN("EMU-B7", "reads of [0] and [0xFFFFFFFF] fault; KUSER_SHARED_DATA plausible or a clear stop");
	for (k = 0; k < 2; k++) {
		struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
		struct as a;
		enum kgenome_emu_stop st;

		as_init(&a, 0x100, R_CODE);
		MOV_R32(&a, 3, bad[k]);
		E(&a, 2, 0x8b, 0x03);                           /* mov eax, [ebx] */
		MOV_R32(&a, 3, 0x0bad);
		ST_REG(&a, 0, 3, (uint32_t)R_DATA);
		EXIT(&a, c64);
		(void)as_done(&a);
		st = raw_go(e, &a);
		CKR(st == KGENOME_EMU_STOP_FAULT && rd32(e, R_DATA) != 0x0bad, "%s read [%#x]: stop %s", mname(c64), bad[k], kgenome_emu_stop_name(st));
		kgenome_emu_free(e);
		as_free(&a);
	}
	{
		struct as a;
		struct pe_spec s;
		struct prun p;

		as_init(&a, 0x200, EIB + PE_TEXT_RVA);
		E(&a, 3, 0x8b, 0x04, 0x25); as_u32(&a, 0x7ffe026cu);    /* mov eax, [KUSER_SHARED_DATA.NtMajorVersion] */
		ST_REG(&a, 0, 0, (uint32_t)(EIB + P_DATA_OFF));
		PE_EXIT(&a, c64);
		(void)as_done(&a);
		pe_simple(&s, c64, &a, 0x1000);
		pe_run(&p, &s, 100000);
		if (p.e) {
			const uint32_t v = rd32(p.e, p.ib + P_DATA_OFF);

			CKR((p.stop == KGENOME_EMU_STOP_EXIT && v >= 5u && v <= 10u) || p.stop == KGENOME_EMU_STOP_FAULT,
			    "%s KUSER_SHARED_DATA NtMajorVersion %u with stop %s (want 5..10, or a FAULT stop)", mname(c64), v, kgenome_emu_stop_name(p.stop));
		} else {
			CKR(0, "%s no machine for the PE", mname(c64));
		}
		pe_free(&p);
		as_free(&a);
	}
	ROW_END();
}

/* ---- B8 ---- */
static void b8(int c64)
{
	struct kgenome_emu *e;
	struct as a;
	uint32_t it = 0;
	uint64_t va, len;
	const uint8_t *b = NULL;
	uint8_t copy[64];
	unsigned n = 0, i;

	ROW_BEGIN("EMU-B8", "a borrowed buffer of next_written read again after more running and a second walk: unchanged (ASAN: no UAF)");
	e = raw_new(c64 ? 64u : 32u, 100000);
	as_init(&a, 0x200, R_CODE);
	for (i = 0; i < 8; i++) {
		MOV_R32(&a, 0, 0x41414141u + i);
		ST_EAX(&a, 0, (uint32_t)R_DATA + 4u * i);
	}
	E(&a, 1, 0xcc);                                         /* int3: the run stops here, the machine is kept */
	for (i = 0; i < 8; i++) {
		MOV_R32(&a, 0, 0x42424242u + i);
		ST_EAX(&a, 0, (uint32_t)R_DATA + 0x2000u + 4u * i);
	}
	EXIT(&a, c64);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	while (kgenome_emu_next_written(e, &it, &va, &b, &len))
		if (va <= R_DATA && R_DATA < va + len) {
			b += R_DATA - va;
			n = 32;
			break;
		}
	CKR(n == 32u, "%s the written run of the first stores was not found", mname(c64));
	if (n) {
		memcpy(copy, b, n);
		kgenome_emu_set_rip(e, kgenome_emu_get_rip(e) + 1u);
		(void)kgenome_emu_run(e);
		it = 0;
		while (kgenome_emu_next_written(e, &it, &va, &(const uint8_t *){ NULL }, &len))
			;
		CKR(!memcmp(copy, b, n), "%s the buffer handed out before changed after another run and walk", mname(c64));
	}
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-MEMPERM (2026-12-01, M): row EMU-B1 pins it */
	{ "EMU-B1", "EMU-MEMPERM" },
	/* KNOWN DEFECT EMU-MEMPERM (2026-12-01, M): row EMU-B2 pins it */
	{ "EMU-B2", "EMU-MEMPERM" },
	/* KNOWN DEFECT EMU-WRHOP (2026-12-01, M): row EMU-B3 pins it */
	{ "EMU-B3", "EMU-WRHOP" },
	/* KNOWN DEFECT EMU-APIWRITE (2026-12-01, M): row EMU-B4 pins it */
	{ "EMU-B4", "EMU-APIWRITE" },
	/* KNOWN DEFECT EMU-MMAP (2026-12-01, M): row EMU-B5 pins it */
	{ "EMU-B5", "EMU-MMAP" },
	/* KNOWN DEFECT EMU-NULLREAD (2026-12-01, M): row EMU-B7 pins it */
	{ "EMU-B7", "EMU-NULLREAD" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		b1(c64);
		b2(c64);
		w2x(c64, 0, 0, "EMU-B3", "code written and run: in the written set, the last hop (OEP candidate) in it; HANDOFF when asked");
		w2x(c64, 1, 0, "EMU-B3", "");
		w2x(c64, 0, 1, "EMU-B3", "");
		ROW_BEGIN("EMU-B3", "");
		PARTIAL("the fact 'executed a page it wrote' (a dynamic source) as evidence for a rule");
		ROW_END();
		w2x(c64, 2, 0, "EMU-B4", "code written through an API (RtlMoveMemory, WriteProcessMemory, process_vm_writev) and run: in the written set, run");
		b4_pe(c64, 0);
		b4_pe(c64, 1);
		b5(c64);
		b5_pe(c64);
		b6(c64);
		b7(c64);
		b8(c64);
	}
	return adv_summary("emu_adv_mem");
}
