/*
 * emu_adv_run.c - SECTIONS I, J AND K OF THE OWNER'S EMULATOR LIST (2026-12-01) that need only the interpreter: stop codes, determinism, the watch, and
 * the record of behaviour (events). The rows that need the engine (I1 the tree's budget, J4-J6 children) are tests/unit/emu_adv/emu_adv_tree.c.
 *
 * ROWS
 *   EMU-I2   one run per reason to stop - out of instructions, an unsupported instruction, an exception with no handler, a jump into unmapped memory,
 *            ExitProcess, exit_group, an exception loop: each answers ONE stop (code and detail) of its own; the seven are pairwise distinct
 *            (Inference on the owner's words "mỗi trường hợp ra đúng một stop code duy nhất": ExitProcess and exit_group are held distinct too)
 *   EMU-I3   escalation (a second run with a wider limit): SKIP - "chỉ làm nếu kofeng chọn cơ chế này"
 *   EMU-I4   the same object run twice, and two objects run in either order: the events, the stop and the instruction count are identical
 *   EMU-J7   a loader that runs INSIDE a watched range decodes its payload there and jumps to it: the watch does not end the run while the loader runs
 *   EMU-K1   socket, connect(1.2.3.4:4444), sendto, recvfrom, execve("/bin/sh"): logged in that order with those arguments
 *   EMU-K2   GetTickCount 10^6 times from one site, then Sleep: one event counted 10^6 (no flood), and the Sleep after it recorded
 *   EMU-K3   8000 distinct call sites then VirtualAlloc: the last call is in the record; a record that could not hold all says so (kgenome_emu_hit).
 *            8000, not the owner's 10 000 distinct APIs: the model has a few hundred names, and a site is what makes an event distinct here
 *   EMU-K4   a behaviour that a rule would match at its 5th event of 1000: the run is not stopped there (no first hit); all 1000 are recorded
 *   EMU-K5   CreateFileA with a 64 KiB string with no NUL that runs to the end of the mapping, a 1 MiB string, an unmapped pointer, CreateFileW at an odd
 *            address: the run goes on and each call is recorded. PARTIAL: "the string, cut and marked cut" - an event carries numbers, no string
 */
#include "emu_adv_kit.h"

#define D(off) ((uint32_t)(EIB + P_DATA_OFF + (off)))

static void go(struct prun *p, int c64, struct as *a, uint64_t max, uint32_t data_n)
{
	struct pe_spec s;

	(void)as_done(a);
	pe_simple(&s, c64, a, data_n);
	pe_run(p, &s, max);
}

/* ---- I2 ---- */
struct sc { const char *why; enum kgenome_emu_stop st; char detail[64]; };

static void raw_stop(struct sc *o, const char *why, const uint8_t *code, unsigned n, uint64_t max)
{
	struct kgenome_emu *e = raw_new(64, max);
	struct as a;
	unsigned i;

	as_init(&a, 0x100, R_CODE);
	for (i = 0; i < n; i++)
		as_byte(&a, code[i]);
	(void)as_done(&a);
	o->why = why;
	o->st = raw_go(e, &a);
	snprintf(o->detail, sizeof o->detail, "%s", kgenome_emu_stop_detail(e) ? kgenome_emu_stop_detail(e) : "");
	kgenome_emu_free(e);
	as_free(&a);
}

static void pe_stop(struct sc *o, const char *why, int kind)
{
	struct as a;
	struct prun p;
	enum { H = 1 };

	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	if (kind == 2) {
		PUSHL(&a, H);
		E(&a, 7, 0x64, 0xff, 0x35, 0, 0, 0, 0);
		E(&a, 7, 0x64, 0x89, 0x25, 0, 0, 0, 0);
	}
	if (kind) {
		E(&a, 2, 0x31, 0xc0);
		E(&a, 2, 0x8b, 0x00);
	}
	PE_EXIT(&a, 0);
	L(&a, H);
	E(&a, 3, 0x31, 0xc0, 0xc3);
	go(&p, 0, &a, 2000000, 0x1000);
	o->why = why;
	o->st = p.stop;
	snprintf(o->detail, sizeof o->detail, "%s", p.e && kgenome_emu_stop_detail(p.e) ? kgenome_emu_stop_detail(p.e) : "");
	pe_free(&p);
	as_free(&a);
}

static void i2(void)
{
	struct sc o[7];
	static const uint8_t spin[] = { 0xeb, 0xfe };
	static const uint8_t unsup[] = { 0x0f, 0x01, 0xc1 };                            /* vmcall */
	static const uint8_t wild[] = { 0xb8, 0x78, 0x56, 0x34, 0x12, 0xff, 0xe0 };     /* jmp 0x12345678 */
	static const uint8_t xg[] = { 0xb8, 231, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05 };     /* exit_group(0) */
	unsigned i, j;

	ROW_BEGIN("EMU-I2", "each reason to stop answers one stop of its own (code and detail), pairwise distinct");
	raw_stop(&o[0], "out of instructions", spin, sizeof spin, 1000);
	raw_stop(&o[1], "unsupported instruction", unsup, sizeof unsup, 1000);
	pe_stop(&o[2], "exception, no handler", 1);
	raw_stop(&o[3], "jump into unmapped memory", wild, sizeof wild, 1000);
	pe_stop(&o[4], "ExitProcess", 0);
	raw_stop(&o[5], "exit_group", xg, sizeof xg, 1000);
	pe_stop(&o[6], "exception loop", 2);
	for (i = 0; i < 7; i++)
		printf("  info EMU-I2 %-26s stop %-12s '%s'\n", o[i].why, kgenome_emu_stop_name(o[i].st), o[i].detail);
	for (i = 0; i < 7; i++)
		for (j = i + 1u; j < 7; j++)
			CKR(o[i].st != o[j].st || strcmp(o[i].detail, o[j].detail), "'%s' and '%s' end with the same stop (%s '%s')", o[i].why, o[j].why,
			    kgenome_emu_stop_name(o[i].st), o[i].detail);
	CKR(o[0].st == KGENOME_EMU_STOP_BUDGET && o[1].st == KGENOME_EMU_STOP_UNSUPPORTED && o[4].st == KGENOME_EMU_STOP_EXIT && o[5].st == KGENOME_EMU_STOP_EXIT,
	    "budget %s, unsupported %s, ExitProcess %s, exit_group %s", kgenome_emu_stop_name(o[0].st), kgenome_emu_stop_name(o[1].st),
	    kgenome_emu_stop_name(o[4].st), kgenome_emu_stop_name(o[5].st));
	PARTIAL("each stop read as a fact by a rule");
	ROW_END();
}

/* ---- I4 ---- */
struct snap { enum kgenome_emu_stop st; uint64_t insn; unsigned nev; struct kgenome_emu_win_event ev[16]; };

static void i4_run(int which, struct snap *o)
{
	struct as a;
	struct prun p;
	unsigned i;
	enum { LOOP = 1 };

	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	if (which == 0) {
		MOV_R32(&a, 6, 50);
		L(&a, LOOP);
		E(&a, 2, 0x0f, 0x31);
		api_call(&a, 0, "GetTickCount", 0, NULL);
		E(&a, 1, 0x4e);                                 /* dec esi */
		J8(&a, 0x75, LOOP);
	} else {
		const struct arg va4[4] = { AV(0), AV(0x2000), AV(0x3000), AV(0x04) };

		api_call(&a, 0, "VirtualAlloc", 4, va4);
		api_call(&a, 0, "GetCurrentProcessId", 0, NULL);
	}
	PE_EXIT(&a, 0);
	go(&p, 0, &a, 500000, 0x1000);
	memset(o, 0, sizeof *o);
	o->st = p.stop;
	o->insn = p.e ? kgenome_emu_insn_count(p.e) : 0;
	o->nev = p.e ? kgenome_emu_win_event_count(p.e) : 0;
	for (i = 0; i < o->nev && i < 16; i++)
		kgenome_emu_win_event_at(p.e, i, &o->ev[i]);
	pe_free(&p);
	as_free(&a);
}

static int same(const struct snap *a, const struct snap *b)
{
	return a->st == b->st && a->insn == b->insn && a->nev == b->nev && !memcmp(a->ev, b->ev, sizeof a->ev);
}

static void i4(void)
{
	struct snap a1, a2, b1, a3;

	ROW_BEGIN("EMU-I4", "determinism: the same object twice, and two objects in either order, give identical events, stop and count");
	i4_run(0, &a1);
	i4_run(0, &a2);
	i4_run(1, &b1);
	i4_run(0, &a3);
	CKR(same(&a1, &a2), "two runs of one object differ: insn %llu / %llu, events %u / %u", (unsigned long long)a1.insn, (unsigned long long)a2.insn, a1.nev, a2.nev);
	CKR(same(&a1, &a3), "the object run after another differs: insn %llu / %llu, events %u / %u", (unsigned long long)a1.insn, (unsigned long long)a3.insn,
	    a1.nev, a3.nev);
	(void)b1;
	ROW_END();
}

/* ---- J7 ---- */
static void j7(void)
{
	const uint64_t r = 0x720000u;
	struct kgenome_emu *e = raw_new(64, 200000);
	struct as a;
	enum kgenome_emu_stop st;
	enum { LOOP = 1, PAY };

	ROW_BEGIN("EMU-J7", "a loader running inside a watched range: the watch does not end the run while the loader runs");
	kgenome_emu_map(e, r, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	as_init(&a, 0x200, r);
	E(&a, 1, 0xbe); as_fix(&a, FX_ABS32, PAY, 0);          /* mov esi, PAY */
	MOV_R32(&a, 1, 16);
	L(&a, LOOP);
	E(&a, 3, 0x80, 0x36, 0x11); E(&a, 3, 0x48, 0xff, 0xc6); J8(&a, 0xe2, LOOP);
	JMP32(&a, PAY);
	L(&a, PAY);
	{
		struct as p;
		unsigned i;

		as_init(&p, 0x40, 0);
		MOV_R32(&p, 3, 0x600d);
		ST_REG(&p, 0, 3, (uint32_t)R_DATA);
		EXIT(&p, 1);
		for (i = 0; i < p.n && i < 16; i++)
			as_byte(&a, (uint8_t)(p.b[i] ^ 0x11));
		for (; i < p.n; i++)
			as_byte(&a, p.b[i]);
		as_free(&p);
	}
	CKR(as_done(&a), "assemble");
	kgenome_emu_write(e, r, a.b, a.n);
	kgenome_emu_watch_exec(e, r, r + 0x1000u);
	kgenome_emu_set_rip(e, r);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, R_TOP);
	st = kgenome_emu_run(e);
	CKR(rd32(e, R_DATA) == 0x600d, "the watch ended the run inside the range: stop %s at %#llx after %llu instructions", kgenome_emu_stop_name(st),
	    (unsigned long long)kgenome_emu_get_rip(e), (unsigned long long)kgenome_emu_insn_count(e));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- K1 ---- */
static void k1(void)
{
	struct kgenome_emu *e = raw_new(64, 200000);
	struct as a;
	struct kgenome_emu_syscall l[KGENOME_EMU_SYSLOG];
	static const uint64_t want[] = { 41, 42, 44, 45, 59 };
	unsigned n, i, k = 0;
	uint8_t sa[8];
	char path[16];
	const uint32_t SA = (uint32_t)R_DATA + 0x40u, BUF = (uint32_t)R_DATA + 0x80u, SH = (uint32_t)R_DATA + 0x100u;
	static const uint8_t sockaddr[16] = { 2, 0, 0x11, 0x5c, 1, 2, 3, 4 };

	ROW_BEGIN("EMU-K1", "socket, connect, sendto, recvfrom, execve: in order, with their arguments");
	kgenome_emu_write(e, SA, sockaddr, 16);
	kgenome_emu_write(e, BUF, "hello", 5);
	kgenome_emu_write(e, SH, "/bin/sh", 8);
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 0, 41); MOV_R32(&a, 7, 2); MOV_R32(&a, 6, 1); E(&a, 2, 0x31, 0xd2); E(&a, 2, 0x0f, 0x05);
	E(&a, 2, 0x89, 0xc3);                                   /* mov ebx, eax (fd) */
	MOV_R32(&a, 0, 42); E(&a, 2, 0x89, 0xdf); MOV_R32(&a, 6, SA); MOV_R32(&a, 2, 16); E(&a, 2, 0x0f, 0x05);
	MOV_R32(&a, 0, 44); E(&a, 2, 0x89, 0xdf); MOV_R32(&a, 6, BUF); MOV_R32(&a, 2, 5); E(&a, 3, 0x4d, 0x31, 0xd2); E(&a, 3, 0x4d, 0x31, 0xc0);
	E(&a, 3, 0x4d, 0x31, 0xc9); E(&a, 2, 0x0f, 0x05);
	MOV_R32(&a, 0, 45); E(&a, 2, 0x89, 0xdf); MOV_R32(&a, 6, BUF); MOV_R32(&a, 2, 16); E(&a, 2, 0x0f, 0x05);
	MOV_R32(&a, 0, 59); MOV_R32(&a, 7, SH); E(&a, 2, 0x31, 0xf6); E(&a, 2, 0x31, 0xd2); E(&a, 2, 0x0f, 0x05);
	EXIT(&a, 1);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	n = kgenome_emu_syscall_log(e, l, KGENOME_EMU_SYSLOG);
	for (i = 0; i < n && k < 5; i++)
		if (l[i].nr == want[k]) {
			if (k == 1) {
				kgenome_emu_read(e, l[i].arg[1], sa, 8);
				CKR(l[i].arg[2] == 16u && sa[2] == 0x11 && sa[3] == 0x5c && sa[4] == 1 && sa[7] == 4, "connect's sockaddr %u.%u.%u.%u:%u",
				    sa[4], sa[5], sa[6], sa[7], (unsigned)(sa[2] << 8 | sa[3]));
			}
			if (k == 4) {
				memset(path, 0, sizeof path);
				kgenome_emu_read(e, l[i].arg[0], path, 8);
				CKR(!strcmp(path, "/bin/sh"), "execve's path '%s'", path);
			}
			k++;
		}
	CKR(k == 5u, "only %u of socket, connect, sendto, recvfrom, execve logged in order (%u syscalls)", k, n);
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- K2 / K4 ---- */
static unsigned evs_of(struct prun *p, const char *name, uint32_t *count_sum)
{
	unsigned i, k = 0;
	const int idx = api_index(name);

	*count_sum = 0;
	for (i = 0; p->e && i < kgenome_emu_win_event_count(p->e); i++) {
		struct kgenome_emu_win_event ev;

		if (kgenome_emu_win_event_at(p->e, i, &ev) && (int)ev.api == idx) {
			k++;
			*count_sum += ev.count;
		}
	}
	return k;
}

static void k2(void)
{
	struct as a;
	struct prun p;
	uint32_t cnt = 0, c2 = 0;
	unsigned n;
	enum { LOOP = 1 };

	ROW_BEGIN("EMU-K2", "10^6 GetTickCount from one site: one event counted 10^6, the Sleep after it recorded");
	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	MOV_R32(&a, 6, 1000000u);
	L(&a, LOOP);
	api_call(&a, 0, "GetTickCount", 0, NULL);
	E(&a, 1, 0x4e);
	JCC32(&a, 0x5, LOOP);
	{
		const struct arg z[1] = { AV(0) };

		api_call(&a, 0, "Sleep", 1, z);
	}
	PE_EXIT(&a, 0);
	go(&p, 0, &a, 40000000u, 0x1000);
	n = evs_of(&p, "GetTickCount", &cnt);
	CKR(n == 1u && cnt == 1000000u, "%u GetTickCount events counting %u (want 1 counting 10^6), stop %s", n, cnt, p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(evs_of(&p, "Sleep", &c2) == 1u, "the Sleep after the flood is not recorded");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void sites(unsigned nsites, int k4)
{
	struct as a;
	struct prun p;
	uint32_t cnt = 0, c2 = 0;
	unsigned i, n;

	ROW_BEGIN(k4 ? "EMU-K4" : "EMU-K3", k4 ? "a rule matching at the 5th of 1000 events does not stop the run: all 1000 recorded" :
		  "8000 call sites then VirtualAlloc: the last call recorded; a record that could not hold all says so");
	as_init(&a, 8u * nsites + 0x200u, EIB + PE_TEXT_RVA);
	for (i = 0; i < nsites; i++)
		api_call(&a, 0, "GetTickCount", 0, NULL);
	{
		const struct arg va4[4] = { AV(0), AV(0x1000), AV(0x3000), AV(0x04) };

		api_call(&a, 0, "VirtualAlloc", 4, va4);
	}
	PE_EXIT(&a, 0);
	go(&p, 0, &a, 2000000u, 0x1000);
	n = evs_of(&p, "GetTickCount", &cnt);
	CKR(evs_of(&p, "VirtualAlloc", &c2) == 1u, "%u sites: the call after them (VirtualAlloc) is not recorded (events %u, hit %#x)", nsites,
	    p.e ? kgenome_emu_win_event_count(p.e) : 0u, p.e ? kgenome_emu_hit(p.e) : 0u);
	if (k4)
		CKR(n == nsites && p.stop == KGENOME_EMU_STOP_EXIT, "%u of %u events recorded, stop %s", n, nsites, p.e ? kgenome_emu_stop_name(p.stop) : "-");
	else
		CKR(n == nsites || (p.e && kgenome_emu_hit(p.e)), "%u of %u sites recorded and no bound said (hit %#x)", n, nsites, p.e ? kgenome_emu_hit(p.e) : 0u);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- K5 ---- */
static void k5(void)
{
	struct as a;
	struct prun p;
	uint32_t c = 0, w = 0, i, nw = 0;
	enum { LOOP = 1, K32, FNW };

	ROW_BEGIN("EMU-K5", "hostile string arguments: the run goes on, every call recorded");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	/* (1) 64 KiB of 'A' with no NUL to the end of .data (the data section is exactly 0x10000 bytes, nothing mapped after it) */
	MOV_R32(&a, 7, D(0)); MOV_R32(&a, 1, 0x10000); MOV_R32(&a, 0, 'A'); E(&a, 2, 0xf3, 0xaa);
	{
		const struct arg cf[7] = { AV(D(0)), AV(0x80000000u), AV(0), AV(0), AV(3), AV(0x80), AV(0) };

		api_call(&a, 0, "CreateFileA", 7, cf);
	}
	/* (2) 1 MiB of 'B' with no NUL in a VirtualAlloc'ed region */
	{
		const struct arg va4[4] = { AV(0), AV(0x100000), AV(0x3000), AV(0x04) };

		api_call(&a, 0, "VirtualAlloc", 4, va4);
	}
	E(&a, 2, 0x89, 0xc3); E(&a, 2, 0x89, 0xc7); MOV_R32(&a, 1, 0x100000); MOV_R32(&a, 0, 'B'); E(&a, 2, 0xf3, 0xaa);
	E(&a, 2, 0x6a, 0); E(&a, 5, 0x68, 0x80, 0, 0, 0); E(&a, 2, 0x6a, 3); E(&a, 2, 0x6a, 0); E(&a, 2, 0x6a, 0); E(&a, 5, 0x68, 0, 0, 0, 0x80);
	E(&a, 1, 0x53);
	E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("CreateFileA", 32)); E(&a, 2, 0xff, 0xd0);
	/* (3) an unmapped pointer */
	{
		const struct arg cf[7] = { AV(0x10), AV(0x80000000u), AV(0), AV(0), AV(3), AV(0x80), AV(0) };

		api_call(&a, 0, "CreateFileA", 7, cf);
	}
	/* (4) CreateFileW (an export the model lists) at an odd address, through GetProcAddress */
	{
		const struct arg m[1] = { AL(K32) };

		api_call(&a, 0, "GetModuleHandleA", 1, m);
	}
	PUSHL(&a, FNW);
	E(&a, 1, 0x50);
	E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("GetProcAddress", 32)); E(&a, 2, 0xff, 0xd0);
	E(&a, 2, 0x6a, 0); E(&a, 5, 0x68, 0x80, 0, 0, 0); E(&a, 2, 0x6a, 3); E(&a, 2, 0x6a, 0); E(&a, 2, 0x6a, 0); E(&a, 5, 0x68, 0, 0, 0, 0x80);
	E(&a, 1, 0x68); as_u32(&a, D(0x101));
	E(&a, 2, 0xff, 0xd0);
	PE_EXIT(&a, 0);
	L(&a, K32);
	{
		static const char k[] = "kernel32.dll";
		unsigned j;

		for (j = 0; j < sizeof k; j++)
			as_byte(&a, (uint8_t)k[j]);
	}
	L(&a, FNW);
	{
		static const char k[] = "CreateFileW";
		unsigned j;

		for (j = 0; j < sizeof k; j++)
			as_byte(&a, (uint8_t)k[j]);
	}
	go(&p, 0, &a, 5000000u, 0x10000);
	CKR(p.e && p.stop == KGENOME_EMU_STOP_EXIT, "the run did not reach ExitProcess (stop %s)", p.e ? kgenome_emu_stop_name(p.stop) : "-");
	for (i = 0; p.e && i < kgenome_emu_win_event_count(p.e); i++) {
		struct kgenome_emu_win_event ev;
		unsigned mod;

		if (kgenome_emu_win_event_at(p.e, i, &ev) && ev.api >= kgenome_emu_win_api_count()) {
			const struct kgenome_emu_win_name *nm = kgenome_emu_win_export_at(ev.api - kgenome_emu_win_api_count(), &mod);

			nw += nm && !strcmp(nm->name, "CreateFileW");
		}
	}
	(void)w;
	CKR(evs_of(&p, "CreateFileA", &c) == 3u && nw == 1u, "CreateFileA events %u (want 3), CreateFileW %u (want 1)", evs_of(&p, "CreateFileA", &c), nw);
	PARTIAL("the string of each call, cut and marked cut");
	pe_free(&p);
	as_free(&a);
	ROW_END();
	(void)LOOP;
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-STOPS (2026-12-01, M): row EMU-I2 pins it */
	{ "EMU-I2", "EMU-STOPS" },
	/* KNOWN DEFECT EMU-IDLE (2026-12-01, M): row EMU-K2 pins it */
	{ "EMU-K2", "EMU-IDLE" },
};

int main(void)
{
	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	i2();
	SKIP("EMU-I3", "escalation: a second run with a wider limit sees the payload", "does kofeng adopt a two-pass escalation? The owner's row: 'chỉ làm "
	     "nếu kofeng chọn cơ chế này. Test này khoá hành vi đã chọn'");
	i4();
	j7();
	k1();
	k2();
	sites(8000, 0);
	sites(1000, 1);
	k5();
	SKIP("EMU-L1", "mutation testing of the emulator (every flag computation, count mask, page check: each mutant caught by a row above)",
	     "NOT BUILT AS A ROW: it is a procedure that rebuilds the lib once per mutant and runs these files; it needs the run the owner has not ordered yet");
	SKIP("EMU-L2", "coverage by opcode: the decoder's opcodes minus the ones the rows execute, and the ones the emulator answers unsupported",
	     "NOT BUILT: needs a generator of one encoding per decoder leaf (a tool, tools/); EMU-A1's table is the executed side today");
	SKIP("EMU-L3", "the same small program on x86, x64, ARM and MIPS ends in the same syscalls and memory",
	     "NOT BUILDABLE: the interpreter runs x86 only");
	return adv_summary("emu_adv_run");
}
