/*
 * emu_adv_api.c - SECTION G OF THE OWNER'S EMULATOR LIST (2026-12-01, "G. API, syscall và môi trường giả lập"), PEs and bare Linux machines built from
 * bytes and run in the interpreter, i386 and x86-64.
 *
 * ROWS
 *   EMU-G1   GetTickCount reached four ways - the IAT, GetProcAddress, a hash walk of the loader list, a `jmp [iat]` thunk: four events of the SAME api
 *   EMU-G2   a named export with no model, called through GetProcAddress: the run goes on, the call is counted unmodelled and its event names it
 *   EMU-G3   stdcall (Sleep: the callee pops), cdecl (strlen: the caller pops), x64 (shadow space, a 7-argument call): the stack pointer after each is
 *            what the convention says
 *   EMU-G4   CreateFileA of a file that does not exist: INVALID_HANDLE_VALUE, then GetLastError = ERROR_FILE_NOT_FOUND (2)
 *   EMU-G5   LoadLibraryA("ws2_32.dll") + GetProcAddress("connect") + the call: a connect event. PARTIAL: the "dynamic import" source has no carrier
 *   EMU-G6   connect called from the image and from code copied to the heap: two events of the same api at two sites. PARTIAL: the static / dynamic
 *            source dimension has no carrier
 *   EMU-G7   a walk of PEB->Ldr->InMemoryOrderModuleList and of the export names finds GetTickCount at the address the environment answers for it
 *   EMU-G8   Linux ABIs: int 0x80 (i386) and syscall (x86-64) getpid are logged as getpid; socketcall(SYS_CONNECT) is logged with its call number.
 *            PARTIAL: the split of socketcall into connect is the diagnose's, not a carrier here. svc 0 / MIPS syscall: NOT BUILDABLE (x86 interpreter)
 *   EMU-G9   read(fd, an unmapped pointer, 1 GiB) answers -EFAULT; mmap of a length of -1 answers -EINVAL or -ENOMEM; nothing is read or written outside
 */
#include "emu_adv_kit.h"

#define D(off) ((uint32_t)(EIB + P_DATA_OFF + (off)))

static void bytes(struct as *a, const char *s) { while (*s) as_byte(a, (uint8_t)*s++); as_byte(a, 0); }

static void go_spec(struct prun *p, struct pe_spec *s, uint64_t max) { pe_run(p, s, max); }

static void go(struct prun *p, int c64, struct as *a, uint64_t max)
{
	struct pe_spec s;

	(void)as_done(a);
	pe_simple(&s, c64, a, 0x1000);
	go_spec(p, &s, max);
}

/* GetProcAddress(GetModuleHandleA(mod), fn): the address in eax / rax; uses D(0x3f0) */
static void resolve_by_name(struct as *a, int c64, unsigned mod, unsigned fn, int load)
{
	const struct arg m[1] = { AL(mod) };

	api_call(a, c64, load ? "LoadLibraryA" : "GetModuleHandleA", 1, m);
	ST_REG(a, c64, 0, D(0x3f0));
	if (c64) {
		E(a, 4, 0x48, 0x8b, 0x0c, 0x25); as_u32(a, D(0x3f0));
		E(a, 4, 0x48, 0x83, 0xec, 0x48);
		E(a, 2, 0x48, 0xba); as_fix(a, FX_ABS64, fn, 0);
		E(a, 2, 0x48, 0xb8); as_u64(a, api_addr("GetProcAddress", 64)); E(a, 2, 0xff, 0xd0);
		E(a, 4, 0x48, 0x83, 0xc4, 0x48);
	} else {
		PUSHL(a, fn);
		E(a, 3, 0xff, 0x34, 0x25); as_u32(a, D(0x3f0));
		E(a, 1, 0xb8); as_u32(a, (uint32_t)api_addr("GetProcAddress", 32)); E(a, 2, 0xff, 0xd0);
	}
}

/* call eax / rax with shadow space */
static void call_rax(struct as *a, int c64)
{
	if (c64) {
		E(a, 4, 0x48, 0x83, 0xec, 0x28); E(a, 2, 0xff, 0xd0); E(a, 4, 0x48, 0x83, 0xc4, 0x28);
	} else {
		E(a, 2, 0xff, 0xd0);
	}
}

/* the resolver over InMemoryOrderModuleList: resolve(hash) -> eax/rax (i386: [esp+4]; x64: ecx); hash h = rol(h,5) ^ c over the export name */
static uint32_t hash_of(const char *s) { uint32_t h = 0; for (; *s; s++) h = ((h << 5) | (h >> 27)) ^ (uint8_t)*s; return h; }

static void resolver(struct as *a, int c64, unsigned base)
{
	enum { MOD = 0, NEXTMOD, NAMEL, HASHL, HDONE, POPNEXT };

	if (!c64) {
		E(a, 4, 0x53, 0x56, 0x57, 0x55);
		E(a, 4, 0x8b, 0x6c, 0x24, 0x14);
		E(a, 6, 0x64, 0xa1, 0x30, 0, 0, 0);
		E(a, 3, 0x8b, 0x40, 0x0c);
		E(a, 3, 0x8b, 0x58, 0x14);                      /* InMemoryOrderModuleList.Flink */
		L(a, base + MOD);
		E(a, 3, 0x8b, 0x53, 0x10);                      /* DllBase (entry + 0x18, link at + 8) */
		E(a, 2, 0x85, 0xd2); J8(a, 0x74, base + NEXTMOD);
		E(a, 3, 0x8b, 0x42, 0x3c); E(a, 4, 0x8b, 0x44, 0x02, 0x78);
		E(a, 2, 0x85, 0xc0); J8(a, 0x74, base + NEXTMOD);
		E(a, 2, 0x01, 0xd0); E(a, 1, 0x50); E(a, 3, 0x8b, 0x48, 0x18);
		L(a, base + NAMEL);
		J8(a, 0xe3, base + POPNEXT);
		E(a, 1, 0x49); E(a, 3, 0x8b, 0x04, 0x24); E(a, 3, 0x8b, 0x40, 0x20); E(a, 2, 0x01, 0xd0);
		E(a, 3, 0x8b, 0x34, 0x88); E(a, 2, 0x01, 0xd6); E(a, 2, 0x31, 0xff);
		L(a, base + HASHL);
		E(a, 2, 0x31, 0xc0); E(a, 1, 0xac); E(a, 2, 0x84, 0xc0); J8(a, 0x74, base + HDONE);
		E(a, 3, 0xc1, 0xc7, 0x05); E(a, 2, 0x31, 0xc7); J8(a, 0xeb, base + HASHL);
		L(a, base + HDONE);
		E(a, 2, 0x39, 0xef); J8(a, 0x75, base + NAMEL);
		E(a, 1, 0x58); E(a, 3, 0x8b, 0x70, 0x24); E(a, 2, 0x01, 0xd6); E(a, 4, 0x0f, 0xb7, 0x0c, 0x4e);
		E(a, 3, 0x8b, 0x70, 0x1c); E(a, 2, 0x01, 0xd6); E(a, 3, 0x8b, 0x04, 0x8e); E(a, 2, 0x01, 0xd0);
		E(a, 4, 0x5d, 0x5f, 0x5e, 0x5b); RET(a);
		L(a, base + POPNEXT);
		E(a, 1, 0x58);
		L(a, base + NEXTMOD);
		E(a, 2, 0x8b, 0x1b); J8(a, 0xeb, base + MOD);
		return;
	}
	E(a, 3, 0x53, 0x56, 0x57);
	E(a, 3, 0x41, 0x89, 0xc8);
	E(a, 9, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0);
	E(a, 4, 0x48, 0x8b, 0x40, 0x18);
	E(a, 4, 0x48, 0x8b, 0x58, 0x20);                        /* InMemoryOrderModuleList.Flink */
	L(a, base + MOD);
	E(a, 4, 0x48, 0x8b, 0x53, 0x20);                        /* DllBase (entry + 0x30, link at + 0x10) */
	E(a, 3, 0x48, 0x85, 0xd2); J8(a, 0x74, base + NEXTMOD);
	E(a, 3, 0x8b, 0x42, 0x3c); E(a, 7, 0x8b, 0x84, 0x02, 0x88, 0, 0, 0);
	E(a, 2, 0x85, 0xc0); J8(a, 0x74, base + NEXTMOD);
	E(a, 3, 0x48, 0x01, 0xd0); E(a, 3, 0x49, 0x89, 0xc1); E(a, 4, 0x41, 0x8b, 0x49, 0x18);
	L(a, base + NAMEL);
	J8(a, 0xe3, base + NEXTMOD);
	E(a, 2, 0xff, 0xc9); E(a, 4, 0x41, 0x8b, 0x41, 0x20); E(a, 3, 0x48, 0x01, 0xd0);
	E(a, 3, 0x8b, 0x34, 0x88); E(a, 3, 0x48, 0x01, 0xd6); E(a, 2, 0x31, 0xff);
	L(a, base + HASHL);
	E(a, 2, 0x31, 0xc0); E(a, 1, 0xac); E(a, 2, 0x84, 0xc0); J8(a, 0x74, base + HDONE);
	E(a, 3, 0xc1, 0xc7, 0x05); E(a, 2, 0x31, 0xc7); J8(a, 0xeb, base + HASHL);
	L(a, base + HDONE);
	E(a, 3, 0x44, 0x39, 0xc7); J8(a, 0x75, base + NAMEL);
	E(a, 4, 0x41, 0x8b, 0x71, 0x24); E(a, 3, 0x48, 0x01, 0xd6); E(a, 4, 0x0f, 0xb7, 0x0c, 0x4e);
	E(a, 4, 0x41, 0x8b, 0x71, 0x1c); E(a, 3, 0x48, 0x01, 0xd6); E(a, 3, 0x8b, 0x04, 0x8e); E(a, 3, 0x48, 0x01, 0xd0);
	E(a, 3, 0x5f, 0x5e, 0x5b); RET(a);
	L(a, base + NEXTMOD);
	E(a, 3, 0x48, 0x8b, 0x1b); J8(a, 0xeb, base + MOD);
}

/* resolve(hash) -> eax/rax */
static void call_resolver(struct as *a, int c64, unsigned res, uint32_t h)
{
	if (c64) {
		E(a, 1, 0xb9); as_u32(a, h);
		E(a, 4, 0x48, 0x83, 0xec, 0x28); CALL32(a, res); E(a, 4, 0x48, 0x83, 0xc4, 0x28);
	} else {
		E(a, 1, 0x68); as_u32(a, h); CALL32(a, res); E(a, 3, 0x83, 0xc4, 0x04);
	}
}

/* ---- G1 / G7 ---- */
static void g1(int c64)
{
	struct as a;
	struct pe_spec s;
	struct prun p;
	uint8_t rdata[0x100];
	const unsigned ps = c64 ? 8u : 4u;
	const uint32_t iat = D(0x800);
	int gtc = api_index("GetTickCount");
	uint32_t i, n, same = 0, other = 0;
	enum { K32 = 1, FN, THUNK, RES, RBASE = 20 };

	ROW_BEGIN("EMU-G1", "GetTickCount through IAT, GetProcAddress, a hash walk, a jmp [iat] thunk: four events of the same api");
	as_init(&a, 0x800, EIB + PE_TEXT_RVA);
	E(&a, 3, 0xff, 0x14, 0x25); as_u32(&a, iat);            /* call [iat] */
	resolve_by_name(&a, c64, K32, FN, 0);
	call_rax(&a, c64);
	call_resolver(&a, c64, RES, hash_of("GetTickCount"));
	ST_REG(&a, c64, 0, D(0x10));                            /* (G7: what the walk found) */
	call_rax(&a, c64);
	CALL32(&a, THUNK);
	PE_EXIT(&a, c64);
	L(&a, THUNK);
	E(&a, 3, 0xff, 0x24, 0x25); as_u32(&a, iat);            /* jmp [iat] */
	L(&a, K32); bytes(&a, "kernel32.dll");
	L(&a, FN); bytes(&a, "GetTickCount");
	as_align(&a, 16, 0xcc);
	L(&a, RES);
	resolver(&a, c64, RBASE);
	CKR(as_done(&a), "assemble");
	/* the import directory: kernel32.dll!GetTickCount, its IAT in .data at D(0x800) */
	memset(rdata, 0, sizeof rdata);
	le(rdata + 0, PE_RDATA_RVA + 0x40u, 4);                 /* OriginalFirstThunk */
	le(rdata + 12, PE_RDATA_RVA + 0x80u, 4);                /* Name */
	le(rdata + 16, P_DATA_OFF + 0x800u, 4);                 /* FirstThunk */
	le(rdata + 0x40, PE_RDATA_RVA + 0x60u, ps);
	memcpy(rdata + 0x62, "GetTickCount", 13);
	memcpy(rdata + 0x80, "kernel32.dll", 13);
	pe_simple(&s, c64, &a, 0x1000);
	{
		static uint8_t data[0x1000];

		memset(data, 0, sizeof data);
		le(data + 0x800, PE_RDATA_RVA + 0x60u, ps);     /* the IAT as the file holds it */
		s.data = data;
	}
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.dir_rva[1] = PE_RDATA_RVA;
	s.dir_size[1] = 40;
	s.dir_rva[12] = P_DATA_OFF + 0x800u;
	s.dir_size[12] = 2u * ps;
	pe_run(&p, &s, 500000);
	n = p.e ? kgenome_emu_win_event_count(p.e) : 0u;
	for (i = 0; i < n; i++) {
		struct kgenome_emu_win_event ev;

		if (!kgenome_emu_win_event_at(p.e, i, &ev))
			continue;
		if ((int)ev.api == gtc)
			same++;
		else if (ev.api != (uint32_t)api_index("GetModuleHandleA") && ev.api != (uint32_t)api_index("GetProcAddress") &&
			 ev.api != (uint32_t)api_index("ExitProcess"))
			other++;
	}
	CKR(same == 4u && other == 0u, "%s %u GetTickCount events, %u of another api (want 4, 0); stop %s", mname(c64), same, other,
	    p.e ? kgenome_emu_stop_name(p.stop) : "-");
	if (g_row && g_row->fail)
		pe_say(&p);
	ROW_END();
	ROW_BEGIN("EMU-G7", "a walk of InMemoryOrderModuleList and the export names finds GetTickCount where the environment has it");
	CKR(p.e && (c64 ? rd64(p.e, D(0x10)) : rd32(p.e, D(0x10))) == api_addr("GetTickCount", c64 ? 64u : 32u),
	    "%s the walk found %#llx, the environment has %#llx", mname(c64), p.e ? (unsigned long long)(c64 ? rd64(p.e, D(0x10)) : rd32(p.e, D(0x10))) : 0ull,
	    (unsigned long long)api_addr("GetTickCount", c64 ? 64u : 32u));
	ROW_END();
	pe_free(&p);
	as_free(&a);
}

/* ---- G2 ---- */
static void g2(int c64)
{
	struct as a;
	struct prun p;
	const struct kgenome_emu_win_name *names = NULL;
	unsigned first = 0, nn = kgenome_emu_win_export_names(KGENOME_EMU_WIN_MOD_K32, &names, &first), i, k;
	const char *pick = NULL;
	int named = 0;
	enum { K32 = 1, FN };

	ROW_BEGIN("EMU-G2", "an export with no model: the run goes on, counted unmodelled, its event names it");
	for (k = 0; k < nn && !pick; k++)
		if (names[k].argc == 0 && api_index(names[k].name) < 0)
			pick = names[k].name;
	CKR(pick != NULL, "kernel32 lists no unmodelled export of 0 arguments to call");
	if (!pick) {
		ROW_END();
		return;
	}
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	resolve_by_name(&a, c64, K32, FN, 0);
	call_rax(&a, c64);
	MOV_R32(&a, 0, 0x600d);
	ST_REG(&a, 0, 0, D(0));
	PE_EXIT(&a, c64);
	L(&a, K32); bytes(&a, "kernel32.dll");
	L(&a, FN); bytes(&a, pick);
	go(&p, c64, &a, 200000);
	for (i = 0; p.e && i < kgenome_emu_win_event_count(p.e); i++) {
		struct kgenome_emu_win_event ev;
		unsigned mod;

		if (kgenome_emu_win_event_at(p.e, i, &ev) && ev.api >= kgenome_emu_win_api_count()) {
			const struct kgenome_emu_win_name *w = kgenome_emu_win_export_at(ev.api - kgenome_emu_win_api_count(), &mod);

			named |= w && !strcmp(w->name, pick);
		}
	}
	CKR(p.e && rd32(p.e, D(0)) == 0x600d, "%s %s: the run did not go on past the call (stop %s)", mname(c64), pick, p.e ? kgenome_emu_stop_name(p.stop) : "-");
	CKR(p.e && kgenome_emu_unmodelled_calls(p.e) >= 1u, "%s %s: not counted unmodelled (%u)", mname(c64), pick, p.e ? kgenome_emu_unmodelled_calls(p.e) : 0u);
	CKR(named, "%s %s: no event names it", mname(c64), pick);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- G3 ---- */
static void g3(int c64)
{
	struct as a;
	struct prun p;
	enum { S = 1, MSVCRT, STRLEN };

	ROW_BEGIN("EMU-G3", "the stack pointer after stdcall, cdecl and x64 calls is what the convention says");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	if (!c64) {
		resolve_by_name(&a, 0, MSVCRT, STRLEN, 1);      /* msvcrt!strlen (cdecl; an export the model lists) */
		E(&a, 2, 0x89, 0xc3);                           /* mov ebx, eax */
		ST_REG(&a, 0, 4, D(0));
		E(&a, 2, 0x6a, 0x00);
		E(&a, 1, 0xb8); as_u32(&a, (uint32_t)api_addr("Sleep", 32)); E(&a, 2, 0xff, 0xd0);       /* stdcall: the callee pops */
		ST_REG(&a, 0, 4, D(4));
		PUSHL(&a, S);
		E(&a, 2, 0xff, 0xd3);                           /* call ebx (strlen): cdecl, the caller pops */
		ST_REG(&a, 0, 4, D(8));
		E(&a, 3, 0x83, 0xc4, 0x04);
	} else {
		const struct arg cf[7] = { AL(S), AV(0x80000000u), AV(0), AV(0), AV(3), AV(0x80), AV(0) };

		ST_REG(&a, 1, 4, D(0));
		api_call(&a, 1, "CreateFileA", 7, cf);
		ST_REG(&a, 1, 4, D(8));
	}
	PE_EXIT(&a, c64);
	L(&a, S); bytes(&a, "abcde");
	L(&a, MSVCRT); bytes(&a, "msvcrt.dll");
	L(&a, STRLEN); bytes(&a, "strlen");
	go(&p, c64, &a, 200000);
	if (!c64) {
		CKR(p.e && rd32(p.e, D(4)) == rd32(p.e, D(0)), "i386 stdcall Sleep: esp %#x after, %#x before", p.e ? rd32(p.e, D(4)) : 0u, p.e ? rd32(p.e, D(0)) : 0u);
		CKR(p.e && rd32(p.e, D(8)) == rd32(p.e, D(0)) - 4u, "i386 cdecl strlen: esp %#x (want %#x: the callee leaves its argument)",
		    p.e ? rd32(p.e, D(8)) : 0u, p.e ? rd32(p.e, D(0)) - 4u : 0u);
	} else {
		CKR(p.e && rd64(p.e, D(8)) == rd64(p.e, D(0)), "x86-64 7-argument call: rsp %#llx after, %#llx before", p.e ? (unsigned long long)rd64(p.e, D(8)) : 0ull,
		    p.e ? (unsigned long long)rd64(p.e, D(0)) : 0ull);
	}
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- G4 ---- */
static void g4(int c64)
{
	struct as a;
	struct prun p;
	enum { PATH = 1 };
	const struct arg cf[7] = { AL(PATH), AV(0x80000000u), AV(0), AV(0), AV(3), AV(0x80), AV(0) };

	ROW_BEGIN("EMU-G4", "CreateFileA of a missing file: INVALID_HANDLE_VALUE, GetLastError = 2");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	api_call(&a, c64, "CreateFileA", 7, cf);
	ST_REG(&a, c64, 0, D(0));
	api_call(&a, c64, "GetLastError", 0, NULL);
	ST_REG(&a, 0, 0, D(8));
	PE_EXIT(&a, c64);
	L(&a, PATH); bytes(&a, "C:\\kofeng-adv\\no-such-file.bin");
	go(&p, c64, &a, 200000);
	CKR(p.e && (c64 ? rd64(p.e, D(0)) == ~0ull : rd32(p.e, D(0)) == 0xffffffffu), "%s CreateFileA answered %#llx (want -1)", mname(c64),
	    p.e ? (unsigned long long)rd64(p.e, D(0)) : 0ull);
	CKR(p.e && rd32(p.e, D(8)) == 2u, "%s GetLastError %u (want 2)", mname(c64), p.e ? rd32(p.e, D(8)) : 0u);
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- G5 / G6 ---- */
static unsigned count_api(struct prun *p, const char *name, uint64_t *sites, unsigned max)
{
	unsigned i, k = 0;
	const int idx = api_index(name);

	for (i = 0; p->e && i < kgenome_emu_win_event_count(p->e); i++) {
		struct kgenome_emu_win_event ev;

		if (kgenome_emu_win_event_at(p->e, i, &ev) && (int)ev.api == idx) {
			if (k < max)
				sites[k] = ev.site;
			k++;
		}
	}
	return k;
}

static void g5(int c64)
{
	struct as a;
	struct prun p;
	uint64_t site[4];
	enum { WS = 1, FN };

	ROW_BEGIN("EMU-G5", "LoadLibraryA + GetProcAddress + connect: a connect event");
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	resolve_by_name(&a, c64, WS, FN, 1);
	if (c64) {
		E(&a, 3, 0x48, 0x89, 0xc3);                     /* mov rbx, rax */
		E(&a, 2, 0x31, 0xc9); E(&a, 2, 0x31, 0xd2); E(&a, 3, 0x45, 0x31, 0xc0);
		E(&a, 2, 0x48, 0x89); E(&a, 1, 0xd8);           /* mov rax, rbx */
		call_rax(&a, 1);
	} else {
		E(&a, 2, 0x6a, 0x00); E(&a, 2, 0x6a, 0x00); E(&a, 2, 0x6a, 0x00);
		call_rax(&a, 0);
	}
	PE_EXIT(&a, c64);
	L(&a, WS); bytes(&a, "ws2_32.dll");
	L(&a, FN); bytes(&a, "connect");
	go(&p, c64, &a, 200000);
	CKR(count_api(&p, "connect", site, 4) >= 1u, "%s no connect event (stop %s)", mname(c64), p.e ? kgenome_emu_stop_name(p.stop) : "-");
	PARTIAL("the event's source 'API called through a dynamic import' (DLL + API + dynamic)");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

static void g6(int c64)
{
	struct as a;
	struct prun p;
	uint64_t site[4] = { 0, 0, 0, 0 };
	uint8_t stub[32];
	unsigned n = 0, k;
	const uint64_t conn = api_addr("connect", c64 ? 64u : 32u);
	enum { STUB = 1 };

	ROW_BEGIN("EMU-G6", "connect from the image and from heap code: two events of the same api at two sites");
	/* the heap copy: [x64: sub rsp,0x28] mov eax/rax, connect; call; [add rsp]; ret */
	if (c64) {
		memcpy(stub + n, "\x48\x83\xec\x28\x48\xb8", 6); n += 6; memcpy(stub + n, &conn, 8); n += 8;
		memcpy(stub + n, "\xff\xd0\x48\x83\xc4\x28\xc3", 7); n += 7;
	} else {
		const uint32_t c32 = (uint32_t)conn;

		memcpy(stub + n, "\x6a\x00\x6a\x00\x6a\x00\xb8", 7); n += 7; memcpy(stub + n, &c32, 4); n += 4;
		memcpy(stub + n, "\xff\xd0\xc3", 3); n += 3;
	}
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	{
		const struct arg z[3] = { AV(0), AV(0), AV(0) };

		api_call(&a, c64, "connect", 3, z);             /* from the image */
	}
	{
		const struct arg va4[4] = { AV(0), AV(0x1000), AV(0x3000), AV(0x40) };

		api_call(&a, c64, "VirtualAlloc", 4, va4);
	}
	if (c64) E(&a, 3, 0x48, 0x89, 0xc7); else E(&a, 2, 0x89, 0xc7);        /* mov edi/rdi, eax/rax */
	if (c64) E(&a, 3, 0x48, 0x89, 0xc3); else E(&a, 2, 0x89, 0xc3);        /* keep it in ebx/rbx */
	E(&a, 1, 0xbe); as_fix(&a, FX_ABS32, STUB, 0);          /* mov esi, STUB */
	MOV_R32(&a, 1, n);
	E(&a, 2, 0xf3, 0xa4);                                   /* rep movsb: the stub to the heap */
	if (c64) E(&a, 3, 0x48, 0x89, 0xd8); else E(&a, 2, 0x89, 0xd8);        /* mov eax, ebx */
	call_rax(&a, c64);
	PE_EXIT(&a, c64);
	L(&a, STUB);
	for (k = 0; k < n; k++)
		as_byte(&a, stub[k]);
	go(&p, c64, &a, 200000);
	k = count_api(&p, "connect", site, 4);
	CKR(k == 2u && site[0] != site[1], "%s %u connect events, sites %#llx %#llx (want 2 at two sites)", mname(c64), k, (unsigned long long)site[0],
	    (unsigned long long)site[1]);
	PARTIAL("the static / dynamic source of each event");
	pe_free(&p);
	as_free(&a);
	ROW_END();
}

/* ---- G8 / G9 ---- */
static int logged(struct kgenome_emu *e, uint64_t nr, int64_t a0)
{
	struct kgenome_emu_syscall l[KGENOME_EMU_SYSLOG];
	unsigned n = kgenome_emu_syscall_log(e, l, KGENOME_EMU_SYSLOG), i;

	for (i = 0; i < n; i++)
		if (l[i].nr == nr && (a0 < 0 || l[i].arg[0] == (uint64_t)a0))
			return 1;
	return 0;
}

static void g8(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;

	ROW_BEGIN("EMU-G8", "Linux ABIs: getpid by int 0x80 / syscall logged as getpid; socketcall(SYS_CONNECT) logged");
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 0, c64 ? 39u : 20u);
	SYSCALL(&a, c64);
	if (!c64) {
		/* socketcall(SYS_CONNECT, {fd 3, &sa, 16}) */
		E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, (uint32_t)R_DATA + 0x40u); as_u32(&a, 3);
		E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, (uint32_t)R_DATA + 0x44u); as_u32(&a, (uint32_t)R_DATA + 0x80u);
		E(&a, 3, 0xc7, 0x04, 0x25); as_u32(&a, (uint32_t)R_DATA + 0x48u); as_u32(&a, 16);
		MOV_R32(&a, 0, 102); MOV_R32(&a, 3, 3); MOV_R32(&a, 1, (uint32_t)R_DATA + 0x40u);
		E(&a, 2, 0xcd, 0x80);
	}
	EXIT(&a, c64);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	CKR(logged(e, c64 ? 39u : 20u, -1), "%s getpid not logged", mname(c64));
	if (!c64) {
		CKR(logged(e, 102u, 3), "i386 socketcall(SYS_CONNECT) not logged");
		PARTIAL("socketcall split into connect / bind / ... (the diagnose's word, no carrier here)");
	}
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

static void g9(int c64)
{
	struct kgenome_emu *e = raw_new(c64 ? 64u : 32u, 100000);
	struct as a;
	const uint32_t path = (uint32_t)R_DATA + 0x100u;
	int64_t r1, r2;

	ROW_BEGIN("EMU-G9", "read into an unmapped buffer answers -EFAULT; mmap of length -1 answers -EINVAL/-ENOMEM");
	kgenome_emu_write(e, path, "/proc/self/status", 18);
	as_init(&a, 0x200, R_CODE);
	if (c64) {
		MOV_R32(&a, 0, 2); MOV_R32(&a, 7, path); E(&a, 2, 0x31, 0xf6); E(&a, 2, 0x0f, 0x05);
		E(&a, 2, 0x89, 0xc7); MOV_R32(&a, 0, 0); MOV_R32(&a, 6, 0x10000000u); MOV_R32(&a, 2, 0x40000000u); E(&a, 2, 0x0f, 0x05);
		ST_REG(&a, 1, 0, (uint32_t)R_DATA);
		MOV_R32(&a, 0, 9); E(&a, 2, 0x31, 0xff); E(&a, 7, 0x48, 0xc7, 0xc6, 0xff, 0xff, 0xff, 0xff); MOV_R32(&a, 2, 3);
		E(&a, 6, 0x41, 0xba, 0x22, 0, 0, 0); E(&a, 7, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff); E(&a, 3, 0x45, 0x31, 0xc9); E(&a, 2, 0x0f, 0x05);
		ST_REG(&a, 1, 0, (uint32_t)R_DATA + 8u);
	} else {
		MOV_R32(&a, 0, 5); MOV_R32(&a, 3, path); E(&a, 2, 0x31, 0xc9); E(&a, 2, 0xcd, 0x80);
		E(&a, 2, 0x89, 0xc3); MOV_R32(&a, 0, 3); MOV_R32(&a, 1, 0x10000000u); MOV_R32(&a, 2, 0x40000000u); E(&a, 2, 0xcd, 0x80);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA);
		MOV_R32(&a, 0, 192); E(&a, 2, 0x31, 0xdb); MOV_R32(&a, 1, 0xffffffffu); MOV_R32(&a, 2, 3); MOV_R32(&a, 6, 0x22); MOV_R32(&a, 7, 0xffffffffu);
		E(&a, 2, 0x31, 0xed); E(&a, 2, 0xcd, 0x80);
		ST_REG(&a, 0, 0, (uint32_t)R_DATA + 8u);
	}
	EXIT(&a, c64);
	(void)as_done(&a);
	(void)raw_go(e, &a);
	r1 = c64 ? (int64_t)rd64(e, R_DATA) : (int64_t)(int32_t)rd32(e, R_DATA);
	r2 = c64 ? (int64_t)rd64(e, R_DATA + 8u) : (int64_t)(int32_t)rd32(e, R_DATA + 8u);
	CKR(r1 == -14, "%s read into an unmapped buffer answered %lld (want -14)", mname(c64), (long long)r1);
	CKR(r2 == -22 || r2 == -12, "%s mmap of length -1 answered %lld (want -22 or -12)", mname(c64), (long long)r2);
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- G10: RtlDecompressBuffer is the caller's to decode ---- */
static struct { unsigned calls; uint32_t format; uint64_t src_n, dst_cap; int answer; } gdec;

static uint32_t gdec_event(void *u, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev)
{
	(void)u; (void)e; (void)ev;
	return KGENOME_EMU_ACT_CONTINUE;
}

static int gdec_decomp(void *u, struct kgenome_emu *e, struct kgenome_emu_decomp_req *rq)
{
	static const uint8_t out[9] = { 'a', 'b', 'c', 'a', 'b', 'c', 'a', 'b', 'c' };

	(void)u;
	gdec.calls++;
	gdec.format = rq->format;
	gdec.src_n = rq->src_n;
	gdec.dst_cap = rq->dst_cap;
	if (gdec.answer == 1) {
		(void)kgenome_emu_write(e, rq->dst, out, sizeof out);
		rq->produced = sizeof out;
	}
	return gdec.answer;
}

static void gdec_one(int c64, int answer, uint64_t status, int want_final)
{
	struct as a;
	struct prun p;
	enum { IN = 1 };
	const struct arg c[6] = { AV(2), AV(D(32)), AV(16), AL(IN), AV(8), AV(D(64)) };
	const struct kgenome_emu_events ev = { gdec_event, gdec_decomp, NULL, NULL, 0, 0 };

	memset(&gdec, 0, sizeof gdec);
	gdec.answer = answer;
	adv_events = &ev;
	as_init(&a, 0x400, EIB + PE_TEXT_RVA);
	api_call(&a, c64, "RtlDecompressBuffer", 6, c);
	ST_REG(&a, c64, 0, D(0));
	PE_EXIT(&a, c64);
	L(&a, IN); bytes(&a, "stream");
	go(&p, c64, &a, 200000);
	adv_events = NULL;
	CKR(gdec.calls == 1u && gdec.format == 2u && gdec.src_n == 8u && gdec.dst_cap == 16u, "%s the caller was asked %u time(s): format %u, %llu in, %llu out", mname(c64),
	    gdec.calls, gdec.format, (unsigned long long)gdec.src_n, (unsigned long long)gdec.dst_cap);
	CKR(p.e && (uint32_t)rd32(p.e, D(0)) == (uint32_t)status, "%s status %#x (want %#llx)", mname(c64), p.e ? rd32(p.e, D(0)) : 0u, (unsigned long long)status);
	CKR(p.e && (rd32(p.e, D(64)) == 9u) == want_final, "%s FinalUncompressedSize %u", mname(c64), p.e ? rd32(p.e, D(64)) : 0u);
	CKR(!want_final || (p.e && rd32(p.e, D(32)) == 0x61636261u), "%s the output is in the guest", mname(c64));
	pe_free(&p);
	as_free(&a);
}

static void gdec_row(int c64)
{
	ROW_BEGIN("EMU-G10", "RtlDecompressBuffer is answered by the caller's decoder: its bytes, the final size and the status; no decoder or a bad stream is an NTSTATUS");
	gdec_one(c64, 1, 0, 1);
	gdec_one(c64, 0, 0xc000025full, 0);
	gdec_one(c64, -1, 0xc0000242ull, 0);
	ROW_END();
}

/* No row fails today. */

int main(void)
{
	int c64;

	adv_known_set(NULL, 0u);
	for (c64 = 0; c64 < 2; c64++) {
		g1(c64);
		g2(c64);
		g3(c64);
		g4(c64);
		g5(c64);
		g6(c64);
		g8(c64);
		g9(c64);
		gdec_row(c64);
	}
	return adv_summary("emu_adv_api");
}
