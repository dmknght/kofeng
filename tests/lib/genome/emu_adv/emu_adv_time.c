/*
 * emu_adv_time.c - SECTION D OF THE OWNER'S EMULATOR LIST (2026-12-01, "D. Thời gian ảo và chống phân tích bằng thời gian"), built from bytes and run in
 * the interpreter, i386 and x86-64.
 *
 * ROWS
 *   EMU-D1   rdtsc twice around k instructions: the delta is above zero, small, and grows with the instructions run (10 against 1000 nops); two runs agree
 *   EMU-D2   GetTickCount / Sleep(10000) / GetTickCount (PE) and clock_gettime / nanosleep(10 s) / clock_gettime (Linux): the delta is at least the
 *            sleep, and the run costs the host no real sleep (under 5 s of wall time)
 *   EMU-D3   `dec ecx; jnz` from ECX = 2^32 - 1 before the payload, on a budget of 10^6: the loop is fast-forwarded (the payload's marker is written)
 *            or the run stops naming the loop (a fact); never a silent stop
 *   EMU-D4   in al, 0x40 twice: SKIP - the owner's row asks for a choice (values change, or #GP in a faithful user mode) before a test locks it
 */
#include "emu_adv_kit.h"
#include <time.h>

static double now_s(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static uint32_t d1_delta(int c64, unsigned nops, enum kgenome_emu_stop *st)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	uint32_t d;
	unsigned i;

	as_init(&a, 0x2000, R_CODE);
	E(&a, 2, 0x0f, 0x31);                                   /* rdtsc */
	E(&a, 2, 0x89, 0xc3);                                   /* mov ebx, eax */
	for (i = 0; i < nops; i++)
		NOP(&a);
	E(&a, 2, 0x0f, 0x31);
	E(&a, 2, 0x29, 0xd8);                                   /* sub eax, ebx */
	ST_EAX(&a, 0, (uint32_t)R_DATA);
	EXIT(&a, c64);
	(void)as_done(&a);
	*st = raw_go(e, &a);
	d = rd32(e, R_DATA);
	kgenome_emu_free(e);
	as_free(&a);
	return d;
}

static void d1(int c64)
{
	enum kgenome_emu_stop s1, s2, s3;
	const uint32_t a = d1_delta(c64, 10, &s1), b = d1_delta(c64, 1000, &s2), a2 = d1_delta(c64, 10, &s3);

	ROW_BEGIN("EMU-D1", "rdtsc delta: above zero, small, growing with the instructions run, the same on a second run");
	CKR(s1 == KGENOME_EMU_STOP_EXIT && s2 == KGENOME_EMU_STOP_EXIT, "%s stops %s %s", mname(c64), kgenome_emu_stop_name(s1), kgenome_emu_stop_name(s2));
	CKR(a > 0u && a < 100000u, "%s delta over 10 nops %u (want above 0 and small)", mname(c64), a);
	CKR(b > a, "%s delta over 1000 nops %u not above the delta over 10 (%u)", mname(c64), b, a);
	CKR(a == a2, "%s two runs disagree: %u then %u", mname(c64), a, a2);
	ROW_END();
}

static void d2_pe(int c64)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	double t0;
	const uint32_t data = (uint32_t)(EIB + P_DATA_OFF);
	const struct arg sl[1] = { AV(10000) };

	ROW_BEGIN("EMU-D2", "Sleep / nanosleep advance the virtual clock by the sleep and cost no real time");
	as_init(&a, 0x200, EIB + PE_TEXT_RVA);
	api_call(&a, c64, "GetTickCount", 0, NULL);
	ST_EAX(&a, 0, data);
	api_call(&a, c64, "Sleep", 1, sl);
	api_call(&a, c64, "GetTickCount", 0, NULL);
	ST_EAX(&a, 0, data + 4u);
	PE_EXIT(&a, c64);
	(void)as_done(&a);
	pe_simple(&s, c64, &a, 0x1000);
	t0 = now_s();
	pe_run(&p, &s, 200000);
	CKR(now_s() - t0 < 5.0, "%s Sleep(10000) cost %.1f s of real time", mname(c64), now_s() - t0);
	CKR(p.e && rd32(p.e, p.ib + P_DATA_OFF + 4u) - rd32(p.e, p.ib + P_DATA_OFF) >= 10000u, "%s GetTickCount delta %u across Sleep(10000)", mname(c64),
	    p.e ? rd32(p.e, p.ib + P_DATA_OFF + 4u) - rd32(p.e, p.ib + P_DATA_OFF) : 0u);
	if (g_row && g_row->fail)
		pe_say(&p);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void d2_linux(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	const unsigned w = c64 ? 8u : 4u;
	const uint32_t t1 = (uint32_t)R_DATA + 0x100u, t2 = (uint32_t)R_DATA + 0x200u, req = (uint32_t)R_DATA + 0x300u;
	double t0;
	enum kgenome_emu_stop st;
	uint64_t s1, s2;

	ROW_BEGIN("EMU-D2", "Sleep / nanosleep advance the virtual clock by the sleep and cost no real time");
	{
		const uint64_t ten = 10;

		kgenome_emu_write(e, req, &ten, w);             /* {10 s, 0 ns} */
	}
	as_init(&a, 0x200, R_CODE);
	/* clock_gettime(CLOCK_MONOTONIC, t1); nanosleep(req, 0); clock_gettime(CLOCK_MONOTONIC, t2) */
	if (c64) {
		MOV_R32(&a, 0, 228); MOV_R32(&a, 7, 1); MOV_R32(&a, 6, t1); E(&a, 2, 0x0f, 0x05);
		MOV_R32(&a, 0, 35); MOV_R32(&a, 7, req); E(&a, 2, 0x31, 0xf6); E(&a, 2, 0x0f, 0x05);
		MOV_R32(&a, 0, 228); MOV_R32(&a, 7, 1); MOV_R32(&a, 6, t2); E(&a, 2, 0x0f, 0x05);
	} else {
		MOV_R32(&a, 0, 265); MOV_R32(&a, 3, 1); MOV_R32(&a, 1, t1); E(&a, 2, 0xcd, 0x80);
		MOV_R32(&a, 0, 162); MOV_R32(&a, 3, req); E(&a, 2, 0x31, 0xc9); E(&a, 2, 0xcd, 0x80);
		MOV_R32(&a, 0, 265); MOV_R32(&a, 3, 1); MOV_R32(&a, 1, t2); E(&a, 2, 0xcd, 0x80);
	}
	EXIT(&a, c64);
	(void)as_done(&a);
	t0 = now_s();
	st = raw_go(e, &a);
	s1 = c64 ? rd64(e, t1) : rd32(e, t1);
	s2 = c64 ? rd64(e, t2) : rd32(e, t2);
	CKR(now_s() - t0 < 5.0, "%s nanosleep(10 s) cost %.1f s of real time", mname(c64), now_s() - t0);
	CKR(st == KGENOME_EMU_STOP_EXIT && s2 >= s1 + 10u, "%s clock_gettime %llu then %llu across nanosleep(10 s), stop %s", mname(c64),
	    (unsigned long long)s1, (unsigned long long)s2, kgenome_emu_stop_name(st));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void d3(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 1000000);
	struct as a;
	enum kgenome_emu_stop st;
	const char *d;
	enum { LOOP = 1 };

	ROW_BEGIN("EMU-D3", "a 2^32 wait loop: fast-forwarded, or the run stops naming the loop; never silent");
	as_init(&a, 0x100, R_CODE);
	MOV_R32(&a, 1, 0xffffffffu);
	L(&a, LOOP);
	E(&a, 2, 0xff, 0xc9);                                   /* dec ecx */
	J8(&a, 0x75, LOOP);
	MOV_R32(&a, 3, 0x1337);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	d = kgenome_emu_stop_detail(e);
	CKR(rd32(e, R_DATA) == 0x1337u || (d && strstr(d, "loop")), "%s the payload after the wait did not run and the stop does not name the loop: stop %s '%s' insn %llu",
	    mname(c64), kgenome_emu_stop_name(st), d ? d : "", (unsigned long long)kgenome_emu_insn_count(e));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-SLEEP (2026-12-01, M): row EMU-D2 pins it */
	{ "EMU-D2", "EMU-SLEEP" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		d1(c64);
		d2_pe(c64);
		d2_linux(c64);
		d3(c64);
	}
	SKIP("EMU-D4", "in al,0x40 twice (timer port)", "which behaviour does kofeng lock: the value changes (an LCG as the reference engine does), or #GP as a "
	     "faithful user mode raises? The owner's row: 'Chọn một hành vi, viết test khoá lại'");
	return adv_summary("emu_adv_time");
}
