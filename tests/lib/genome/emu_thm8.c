/*
 * emu_thm8 - the machine's answers telvm's loader reads (THM7-D3, D4, D2), on hand-built PEs (constructed bytes only): a
 * loader section (.prot, where the run starts) and the program's two sections (.text, .data).
 *
 *   heap_32 / heap_64  THM7-D3, the process heap. The loader asks GetProcessHeap, reads PEB.ProcessHeap, allocates
 *                      0x1000 and 0x10 bytes, one block past the VirtualMemoryThreshold (0x80000 on i386, 0x100000 on
 *                      amd64), then 0x20 bytes. Expected: one handle both ways, 64 KB aligned, outside the 64 KB of
 *                      KUSER_SHARED_DATA, the _HEAP signatures, Flags 2, ForceFlags 0; the small blocks inside the
 *                      heap's region, ascending, on the granule, each after a busy entry header that says its size;
 *                      the big block outside it; HeapSize knows the small block made after the big one.
 *                      The i386 run also allocates one granule under and at the threshold (0x7eff8, 0x7f000).
 *                      RED on base: the heap was 0x7ffe4000 and every block a fresh page at 0x2000xxxx.
 *   heap_low           an image at 0x10000 leaves no room below it: the heap is still a 64 KB aligned region of its
 *                      own with the header. RED on base: as heap_32.
 *   cs                 THM7-D4, InitializeCriticalSection(+AndSpinCount, Ex) and RtlInitializeCriticalSection over a
 *                      structure filled with 0xCC: LockCount -1 and every other field 0, and the documented returns;
 *                      cs64: the amd64 layout (LockCount at +8, 40 bytes).
 *                      RED on base: nothing was written.
 *   attr_w             THM7-D2, GetFileAttributesW: the program's file has the attributes GetFileAttributesA gives it,
 *                      C:\Windows is a directory, a missing file is INVALID_FILE_ATTRIBUTES with ERROR_FILE_NOT_FOUND.
 *                      RED on base: 0 for every name.
 *
 * Why the old tests missed them: (a) no test read the heap's address, its header or where a block lies; the heap
 * tests (api_emu, diff_winapi) set an arbitrary handle by hand and checked only that a block came back; (c) the
 * critical section rows checked the return only; (a) GetFileAttributesW was never called (api_attr_a called the A
 * names).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kgenome.h>
#include "../../info_itab.h"

#define HDR     0x400u
#define TXT     0x1000u
#define DAT     0x3000u
#define PRT     0x5000u
#define SLEN    0x2000u
#define F_LEN   (HDR + 3u * SLEN)
#define BASE64  0x0000000140000000ull
#define BASE32  0x00400000u

static uint32_t base32 = BASE32;    /* the i386 image base; heap_low moves it */

static int failures;

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void sec(uint8_t *s, const char *name, uint32_t rva, uint32_t off, uint32_t ch)
{
	memcpy(s, name, strlen(name));
	w32(s + 8, SLEN); w32(s + 12, rva); w32(s + 16, SLEN); w32(s + 20, off); w32(s + 36, ch);
}

static uint8_t *opt_of(uint8_t *f) { return f + 0x40 + 24; }
static uint8_t *sec_of(uint8_t *f, unsigned bits, unsigned i) { return opt_of(f) + (bits == 64 ? 0xF0 : 0xE0) + 40u * i; }

/* .text, .data, .prot; the entry in .prot */
static uint8_t *pe_new(unsigned bits)
{
	uint8_t *f = calloc(1, F_LEN), *nt, *o;

	if (!f)
		return NULL;
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, bits == 64 ? 0x8664u : 0x14cu); w16(nt + 6, 3);
	w16(nt + 20, bits == 64 ? 0xF0u : 0xE0u);
	w16(nt + 22, bits == 64 ? 0x0022u : 0x0102u);
	o = nt + 24;
	if (bits == 64) {
		w16(o, 0x20b); w64(o + 24, BASE64); w32(o + 108, 16);
	} else {
		w16(o, 0x10b); w32(o + 28, base32); w32(o + 92, 16);
	}
	o[2] = 14;
	w32(o + 16, PRT); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, PRT + SLEN); w32(o + 60, HDR); w16(o + 68, 3);
	sec(sec_of(f, bits, 0), ".text", TXT, HDR,            0xE0000020u);
	sec(sec_of(f, bits, 1), ".data", DAT, HDR + SLEN,     0xC0000040u);
	sec(sec_of(f, bits, 2), ".prot", PRT, HDR + 2u * SLEN, 0xE0000020u);
	return f;
}

static uint8_t *at(uint8_t *f, uint32_t rva) { return f + HDR + (rva - TXT); }

static struct kgenome_emu *run(const uint8_t *f, struct kgenome_pe_info *pi, uint64_t insn)
{
	static const struct kgenome_emu_oep prog[2] = { { TXT, SLEN }, { DAT, SLEN } };
	struct kgenome_obj o;
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget bud;
	struct kgenome_pe_imptab it;
	struct kgenome_emu *e;

	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = insn;
	if (!kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(pi), &o) || !pi->valid)
		return NULL;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, F_LEN), pi, &it, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){
		.file = f, .n = F_LEN, .info = pi, .imports = &it, .bud = &bud, .rep = &rep, .oep = prog, .n_oep = 2 });
	kgenome_pe_imptab_free(&it);
	return e;
}

/* where the machine put an API's stub, asked of a machine of that width */
static uint64_t addr_of(unsigned bits, const char *name)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(bits);
	struct kgenome_emu *e;
	uint64_t a = 0;

	if (!f)
		return 0;
	at(f, PRT)[0] = 0xEB; at(f, PRT)[1] = 0xFE;
	e = run(f, &pi, 4);
	if (e) {
		a = kgenome_emu_win_addr_of(e, name);
		kgenome_emu_free(e);
	}
	free(f);
	return a;
}

static uint32_t rd32(struct kgenome_emu *e, uint64_t va)
{
	uint8_t b[4] = { 0 };

	(void)kgenome_emu_read(e, va, b, 4u);
	return r32(b);
}

static uint64_t rd64(struct kgenome_emu *e, uint64_t va)
{
	return (uint64_t)rd32(e, va) | (uint64_t)rd32(e, va + 4u) << 32;
}

/* ---- an i386 code writer ---- */

#define V(rva)   (base32 + (rva))
#define R(i)     (DAT + 0x40u + 4u * (i))     /* the results, in order */
#define Q(i)     (DAT + 0x40u + 8u * (i))     /* amd64's */
#define STR      (DAT + 0x200u)
#define CS(i)    (DAT + 0x600u + 0x40u * (i))

struct asm32 { uint8_t *c; unsigned k; };

static void a_b(struct asm32 *a, unsigned b) { a->c[a->k++] = (uint8_t)b; }
static void a_d(struct asm32 *a, uint32_t v) { w32(a->c + a->k, v); a->k += 4; }
static void a_q(struct asm32 *a, uint64_t v) { w64(a->c + a->k, v); a->k += 8; }
static void a_push(struct asm32 *a, uint32_t v) { a_b(a, 0x68); a_d(a, v); }
static void a_pushm(struct asm32 *a, uint32_t va) { a_b(a, 0xFF); a_b(a, 0x35); a_d(a, va); }   /* push dword [va] */
static void a_call(struct asm32 *a, uint64_t fn) { a_b(a, 0xB8); a_d(a, (uint32_t)fn); a_b(a, 0xFF); a_b(a, 0xD0); }
static void a_keep(struct asm32 *a, uint32_t va) { a_b(a, 0xA3); a_d(a, va); }   /* mov [va], eax */

static struct kgenome_emu *api_run(unsigned bits, uint8_t **fp, void (*fill)(uint8_t *f, struct asm32 *a))
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(bits);
	struct asm32 a;
	struct kgenome_emu *e;

	*fp = f;
	if (!f)
		return NULL;
	a.c = at(f, PRT);
	a.k = 0;
	fill(f, &a);
	a_b(&a, 0xEB); a_b(&a, 0xFE);
	e = run(f, &pi, 2000000);
	if (!e)
		ck(0, "api: the run was built");
	return e;
}

/* ---- THM7-D3: the process heap ---- */

static void fill_heap32(uint8_t *f, struct asm32 *a)
{
	(void)f;
	a_call(a, addr_of(32, "GetProcessHeap")); a_keep(a, V(R(0)));
	a_b(a, 0x64); a_b(a, 0xA1); a_d(a, 0x30u);            /* mov eax, fs:[0x30] */
	a_b(a, 0x8B); a_b(a, 0x40); a_b(a, 0x18);             /* mov eax, [eax + 0x18] */
	a_keep(a, V(R(1)));
	a_push(a, 0x1000u); a_push(a, 8u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "RtlAllocateHeap")); a_keep(a, V(R(2)));
	a_push(a, 0x10u); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapAlloc")); a_keep(a, V(R(3)));
	a_push(a, 0x80000u); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapAlloc")); a_keep(a, V(R(4)));
	a_push(a, 0x20u); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapAlloc")); a_keep(a, V(R(5)));
	a_pushm(a, V(R(5))); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapSize")); a_keep(a, V(R(6)));
	a_pushm(a, V(R(2))); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapSize")); a_keep(a, V(R(7)));
	/* the threshold's two sides: 0xfe00 granules of 8 */
	a_push(a, 0x7eff8u); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapAlloc")); a_keep(a, V(R(8)));
	a_push(a, 0x7f000u); a_push(a, 0u); a_pushm(a, V(R(0))); a_call(a, addr_of(32, "HeapAlloc")); a_keep(a, V(R(9)));
}

/* amd64: rcx, rdx, r8, r9 and the 0x20 bytes of shadow space; rax kept in a cell */
static void c64(struct asm32 *a, uint64_t fn)
{
	a_b(a, 0x48); a_b(a, 0xB8); a_q(a, fn);                                  /* mov rax, fn */
	a_b(a, 0x48); a_b(a, 0x83); a_b(a, 0xEC); a_b(a, 0x28);                  /* sub rsp, 0x28 */
	a_b(a, 0xFF); a_b(a, 0xD0);                                              /* call rax */
	a_b(a, 0x48); a_b(a, 0x83); a_b(a, 0xC4); a_b(a, 0x28);                  /* add rsp, 0x28 */
}
static void k64(struct asm32 *a, uint32_t rva)
{
	a_b(a, 0x48); a_b(a, 0xBB); a_q(a, BASE64 + rva);                        /* mov rbx, cell */
	a_b(a, 0x48); a_b(a, 0x89); a_b(a, 0x03);                                /* mov [rbx], rax */
}
static void heap_args64(struct asm32 *a, uint32_t fl, uint32_t sz)
{
	a_b(a, 0x48); a_b(a, 0xBB); a_q(a, BASE64 + Q(0));
	a_b(a, 0x48); a_b(a, 0x8B); a_b(a, 0x0B);                                /* mov rcx, [rbx] */
	a_b(a, 0xBA); a_d(a, fl);                                                /* mov edx, fl */
	a_b(a, 0x41); a_b(a, 0xB8); a_d(a, sz);                                  /* mov r8d, sz */
}
static void fill_heap64(uint8_t *f, struct asm32 *a)
{
	(void)f;
	c64(a, addr_of(64, "GetProcessHeap")); k64(a, Q(0));
	a_b(a, 0x65); a_b(a, 0x48); a_b(a, 0x8B); a_b(a, 0x04); a_b(a, 0x25); a_d(a, 0x60u);   /* mov rax, gs:[0x60] */
	a_b(a, 0x48); a_b(a, 0x8B); a_b(a, 0x40); a_b(a, 0x30);                                 /* mov rax, [rax + 0x30] */
	k64(a, Q(1));
	heap_args64(a, 8u, 0x1000u); c64(a, addr_of(64, "RtlAllocateHeap")); k64(a, Q(2));
	heap_args64(a, 0u, 0x10u); c64(a, addr_of(64, "HeapAlloc")); k64(a, Q(3));
	heap_args64(a, 0u, 0x100000u); c64(a, addr_of(64, "HeapAlloc")); k64(a, Q(4));
	heap_args64(a, 0u, 0x20u); c64(a, addr_of(64, "HeapAlloc")); k64(a, Q(5));
}

static void heap_case(unsigned bits)
{
	uint8_t *f = NULL;
	struct kgenome_emu *e = api_run(bits, &f, bits == 64 ? fill_heap64 : fill_heap32);
	const uint64_t base = bits == 64 ? BASE64 : base32;
	const unsigned g = bits == 64 ? 16u : 8u, so = bits == 64 ? 8u : 0u;
	uint64_t h, peb_h, b1, b2, big, b3;
	char w[160];

#define CKB(c, s) do { snprintf(w, sizeof w, "heap_%u: %s", bits, s); ck(c, w); } while (0)
	if (!e) {
		free(f);
		return;
	}
	if (bits == 64) {
		h = rd64(e, base + Q(0)); peb_h = rd64(e, base + Q(1)); b1 = rd64(e, base + Q(2));
		b2 = rd64(e, base + Q(3)); big = rd64(e, base + Q(4)); b3 = rd64(e, base + Q(5));
	} else {
		h = rd32(e, base + R(0)); peb_h = rd32(e, base + R(1)); b1 = rd32(e, base + R(2));
		b2 = rd32(e, base + R(3)); big = rd32(e, base + R(4)); b3 = rd32(e, base + R(5));
	}
	printf("  heap_%u: heap %#llx blocks %#llx %#llx big %#llx %#llx\n", bits, (unsigned long long)h,
	       (unsigned long long)b1, (unsigned long long)b2, (unsigned long long)big, (unsigned long long)b3);
	CKB(h && h == peb_h, "GetProcessHeap and PEB.ProcessHeap are one handle");
	CKB(h && !(h & 0xffffu), "the heap is on the 64 KB allocation granularity");
	CKB(!(h >= 0x7ffe0000u && h < 0x7fff0000u), "the heap is not inside KUSER_SHARED_DATA's 64 KB");
	CKB(rd32(e, h + (bits == 64 ? 0x10u : 0x08u)) == 0xffeeffeeu, "SegmentSignature 0xffeeffee");
	CKB(rd32(e, h + (bits == 64 ? 0x98u : 0x60u)) == 0xeeffeeffu, "Signature 0xeeffeeff");
	CKB(rd32(e, h + (bits == 64 ? 0x70u : 0x40u)) == 2u, "Flags 2 (HEAP_GROWABLE, no debugger)");
	CKB(rd32(e, h + (bits == 64 ? 0x74u : 0x44u)) == 0u, "ForceFlags 0");
	CKB(rd32(e, h + (bits == 64 ? 0x28u : 0x18u)) == (uint32_t)h, "the heap names itself (Heap)");
	CKB(b1 > h && b1 + 0x1000u <= h + KGENOME_EMU_WIN_HEAP_SPAN, "a 0x1000-byte block lies in the heap's region");
	CKB(b2 >= b1 + 0x1000u + g && b2 + 0x10u <= h + KGENOME_EMU_WIN_HEAP_SPAN, "the next block follows it, in the region");
	CKB(!(b1 % g) && !(b2 % g), "blocks are on the heap's granule");
	CKB((rd32(e, b2 - g + so) & 0xffffu) == (0x10u + g) / g && ((rd32(e, b2 - g + so) >> 16) & 0xffu) == 1u,
	    "the block's entry header: Size in granules (header included), Flags busy");
	CKB(((rd32(e, b2 - g + so + 4u)) & 0xffffu) == (0x1000u + g) / g, "PreviousSize is the block before");
	CKB(big && !(big >= h && big < h + KGENOME_EMU_WIN_HEAP_SPAN), "a block past VirtualMemoryThreshold is its own allocation");
	CKB(b3 > b2 && b3 < h + KGENOME_EMU_WIN_HEAP_SPAN, "a small block after it comes from the region again");
	{
		/* The program writes only its own cells, never into the heap: the _HEAP header and the entry headers are
		 * the environment's, so no written run the harvest reads overlaps the region. RED with them written through
		 * kgenome_emu_mem_wr: hunt_emu_tree's zip of 100 spinners gave 108 objects for 101. */
		uint32_t it = 0;
		uint64_t va, len;
		const uint8_t *by;
		int in_heap = 0;

		while (kgenome_emu_next_written(e, &it, &va, &by, &len))
			if (va < h + KGENOME_EMU_WIN_HEAP_SPAN && va + len > h)
				in_heap = 1;
		CKB(!in_heap, "the heap's header and block headers are not memory the program wrote");
	}
	if (bits == 32) {
		CKB(rd32(e, base + R(6)) == 0x20u, "HeapSize knows the small block made after the big one");
		CKB(rd32(e, base + R(7)) == 0x1000u, "HeapSize of the first block is its request");
		CKB(rd32(e, base + R(8)) > b3 && rd32(e, base + R(8)) < h + KGENOME_EMU_WIN_HEAP_SPAN,
		    "a block one granule under the threshold is carved from the region");
		CKB(rd32(e, base + R(9)) && !(rd32(e, base + R(9)) >= h && rd32(e, base + R(9)) < h + KGENOME_EMU_WIN_HEAP_SPAN),
		    "a block of the threshold is its own allocation");
	}
#undef CKB
	kgenome_emu_free(e);
	free(f);
}

/* an image too low for a heap below it: the heap is still a region of its own on the 64 KB granularity */
static void heap_low(void)
{
	uint8_t *f = NULL;
	struct kgenome_emu *e;
	uint32_t h;

	base32 = 0x00010000u;
	e = api_run(32, &f, fill_heap32);
	if (e) {
		h = rd32(e, V(R(0)));
		printf("  heap_low: image %#x heap %#x block %#x\n", base32, h, rd32(e, V(R(2))));
		ck(h && !(h & 0xffffu) && h == rd32(e, V(R(1))), "heap_low: one handle, on the 64 KB granularity");
		ck(!(h >= 0x7ffe0000u && h < 0x7fff0000u) && rd32(e, h + 8u) == 0xffeeffeeu && rd32(e, h + 0x60u) == 0xeeffeeffu,
		   "heap_low: outside KUSER_SHARED_DATA, with the _HEAP signatures");
		ck(rd32(e, V(R(2))) > h && rd32(e, V(R(2))) < h + KGENOME_EMU_WIN_HEAP_SPAN, "heap_low: a block lies in it");
		kgenome_emu_free(e);
	}
	free(f);
	base32 = BASE32;
}

/* ---- THM7-D4: an initialised critical section ---- */

static void fill_cs(uint8_t *f, struct asm32 *a)
{
	unsigned i;

	for (i = 0; i < 4u; i++)
		memset(at(f, CS(i)), 0xCC, 0x40u);
	a_push(a, V(CS(0))); a_call(a, addr_of(32, "InitializeCriticalSection"));
	a_push(a, 0x400u); a_push(a, V(CS(1))); a_call(a, addr_of(32, "InitializeCriticalSectionAndSpinCount")); a_keep(a, V(R(0)));
	a_push(a, V(CS(2))); a_call(a, addr_of(32, "RtlInitializeCriticalSection")); a_keep(a, V(R(1)));
	a_push(a, 0u); a_push(a, 0x400u); a_push(a, V(CS(3))); a_call(a, addr_of(32, "InitializeCriticalSectionEx"));
	a_keep(a, V(R(2)));
}

static void cs_case(void)
{
	static const char *const who[4] = { "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount",
					    "RtlInitializeCriticalSection", "InitializeCriticalSectionEx" };
	uint8_t *f = NULL;
	struct kgenome_emu *e = api_run(32, &f, fill_cs);
	unsigned i, k;
	char w[160];

	if (!e) {
		free(f);
		return;
	}
	for (i = 0; i < 4u; i++) {
		int rest = 1;

		for (k = 0; k < 6u; k++)
			if (k != 1u && rd32(e, V(CS(i)) + 4u * k))
				rest = 0;
		snprintf(w, sizeof w, "cs: %s writes LockCount -1", who[i]);
		ck(rd32(e, V(CS(i)) + 4u) == 0xffffffffu, w);
		snprintf(w, sizeof w, "cs: %s writes DebugInfo, RecursionCount, OwningThread, LockSemaphore, SpinCount 0", who[i]);
		ck(rest, w);
		snprintf(w, sizeof w, "cs: %s does not write past the structure", who[i]);
		ck(rd32(e, V(CS(i)) + 24u) == 0xccccccccu, w);
	}
	ck(rd32(e, V(R(0))) == 1u, "cs: InitializeCriticalSectionAndSpinCount is TRUE");
	ck(rd32(e, V(R(1))) == 0u, "cs: RtlInitializeCriticalSection is STATUS_SUCCESS");
	ck(rd32(e, V(R(2))) == 1u, "cs: InitializeCriticalSectionEx is TRUE");
	kgenome_emu_free(e);
	free(f);
}

/* amd64: the same six fields, pointer-aligned, 40 bytes */
static void fill_cs64(uint8_t *f, struct asm32 *a)
{
	memset(at(f, CS(0)), 0xCC, 0x40u);
	a_b(a, 0x48); a_b(a, 0xB9); a_q(a, BASE64 + CS(0));                     /* mov rcx, cs */
	c64(a, addr_of(64, "InitializeCriticalSection"));
}

static void cs64_case(void)
{
	uint8_t *f = NULL;
	struct kgenome_emu *e = api_run(64, &f, fill_cs64);
	const uint64_t c = BASE64 + CS(0);

	if (!e) {
		free(f);
		return;
	}
	ck(rd64(e, c) == 0 && rd32(e, c + 8u) == 0xffffffffu && rd32(e, c + 12u) == 0 && rd64(e, c + 16u) == 0 &&
	   rd64(e, c + 24u) == 0 && rd64(e, c + 32u) == 0,
	   "cs64: DebugInfo 0, LockCount -1 at +8, RecursionCount, OwningThread, LockSemaphore, SpinCount 0");
	ck(rd32(e, c + 40u) == 0xccccccccu, "cs64: nothing written past the 40 bytes");
	kgenome_emu_free(e);
	free(f);
}

/* ---- THM7-D2: GetFileAttributesW ---- */

static void wstr(uint8_t *p, const char *s)
{
	unsigned i;

	for (i = 0; s[i]; i++) {
		p[2u * i] = (uint8_t)s[i];
		p[2u * i + 1u] = 0;
	}
	p[2u * i] = p[2u * i + 1u] = 0;
}

static void fill_attr_w(uint8_t *f, struct asm32 *a)
{
	wstr(at(f, STR), "image.exe");
	wstr(at(f, STR + 0x40u), "C:\\nothere.dll");
	wstr(at(f, STR + 0x80u), "C:\\Windows");
	memcpy(at(f, STR + 0xc0u), "image.exe", 10);
	a_push(a, V(STR)); a_call(a, addr_of(32, "GetFileAttributesW")); a_keep(a, V(R(0)));
	a_push(a, V(STR + 0xc0u)); a_call(a, addr_of(32, "GetFileAttributesA")); a_keep(a, V(R(1)));
	a_push(a, V(STR + 0x80u)); a_call(a, addr_of(32, "GetFileAttributesW")); a_keep(a, V(R(2)));
	a_push(a, V(STR + 0x40u)); a_call(a, addr_of(32, "GetFileAttributesW")); a_keep(a, V(R(3)));
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(4)));
}

static void attr_w_case(void)
{
	uint8_t *f = NULL;
	struct kgenome_emu *e = api_run(32, &f, fill_attr_w);

	if (!e) {
		free(f);
		return;
	}
	ck(rd32(e, V(R(0))) == rd32(e, V(R(1))) && rd32(e, V(R(0))) != 0xffffffffu && rd32(e, V(R(0))),
	   "attr_w: GetFileAttributesW of the program's file is what GetFileAttributesA says, and not 0");
	ck(rd32(e, V(R(2))) != 0xffffffffu && (rd32(e, V(R(2))) & 0x10u), "attr_w: C:\\Windows is a directory");
	ck(rd32(e, V(R(3))) == 0xffffffffu && rd32(e, V(R(4))) == 2u,
	   "attr_w: a missing file is INVALID_FILE_ATTRIBUTES, ERROR_FILE_NOT_FOUND");
	kgenome_emu_free(e);
	free(f);
}

int main(void);
int main(void)
{
	heap_case(32u);
	heap_case(64u);
	heap_low();
	cs_case();
	cs64_case();
	attr_w_case();
	printf("emu thm8: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
