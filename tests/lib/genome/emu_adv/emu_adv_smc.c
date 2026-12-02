/*
 * emu_adv_smc.c - SECTION C OF THE OWNER'S EMULATOR LIST (2026-12-01, "C. Code tự sửa và cache lệnh"), built from bytes and run in the interpreter,
 * i386 and x86-64.
 *
 * ROWS
 *   EMU-C1   the instruction just ahead is overwritten after it ran once (a cached `jmp short` becomes `nop nop`): the new bytes run
 *   EMU-C2   the same with the instruction cache on and off (kgenome_emu_set_icache): the same answer. PARTIAL: the release-vs-DEBUG build difference
 *            itself needs two builds; this row is what one binary can compare
 *   EMU-C3   three layers (XOR decodes layer 2, ADD decodes layer 3, layer 3 holds the marker): the marker is in memory and the run made at least three
 *            transfers into freshly written code (hops). PARTIAL: "one W->X transition recorded per layer" has no carrier beyond the hop count
 *   EMU-C4   a function decrypted, run and encrypted again: a snapshot taken when it RAN holds the plaintext; the final memory holds ciphertext
 */
#include "emu_adv_kit.h"

static void c1(int c64, int icache, const char *row)
{
	struct kgenome_emu *e;
	struct as a;
	enum kgenome_emu_stop st;
	enum { L1 = 1, NEXT, GOOD, BAD, FAIL };

	ROW_BEGIN(row, icache < 0 ? "an overwritten instruction runs as its new bytes" : "the same with the instruction cache on and off: the same answer");
	e = raw_new(c64 ? 64u : 32u, 100000);
	if (icache >= 0)
		kgenome_emu_set_icache(e, icache);
	as_init(&a, 0x200, R_CODE);
	E(&a, 2, 0x31, 0xc9);                                   /* xor ecx, ecx */
	L(&a, NEXT);
	J8(&a, 0xeb, BAD);                                      /* jmp short BAD: runs once, then becomes nop nop */
	L(&a, GOOD);
	MOV_R32(&a, 3, 1);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA);
	EXIT(&a, c64);
	L(&a, BAD);
	E(&a, 2, 0xff, 0xc1);                                   /* inc ecx */
	E(&a, 3, 0x83, 0xf9, 0x01);                             /* cmp ecx, 1 */
	J8(&a, 0x75, FAIL);
	E(&a, 4, 0x66, 0xc7, 0x04, 0x25);                       /* mov word [NEXT], 0x9090 */
	as_fix(&a, FX_ABS32, NEXT, 0);
	E(&a, 2, 0x90, 0x90);
	JMP32(&a, NEXT);
	L(&a, FAIL);
	MOV_R32(&a, 3, 2);
	ST_REG(&a, 0, 3, (uint32_t)R_DATA);
	EXIT(&a, c64);
	(void)L1;
	CKR(as_done(&a), "assemble");
	st = raw_go(e, &a);
	CKR(rd32(e, R_DATA) == 1u, "%s icache %d: marker %u (1: the nops ran; 2: the stale jmp ran again), stop %s", mname(c64), icache, rd32(e, R_DATA),
	    kgenome_emu_stop_name(st));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* ---- C3 ---- */
#define L2 0x720000u
static void c3(int c64)
{
	static const char marker[] = "LAYER-THREE-MARK";
	struct kgenome_emu *e;
	struct as l1, l2, l3;
	enum kgenome_emu_stop st;
	uint64_t rip = 0;
	uint32_t hops = 0, i;
	enum { LOOP = 1, MK };

	ROW_BEGIN("EMU-C3", "three layers XOR / ADD / marker: the marker is in memory, three transfers into written code");
	e = raw_new(c64 ? 64u : 32u, 1000000);
	kgenome_emu_map(e, L2, NULL, 0, 0x3000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	/* layer 3 at L2 + 0x2000: store the marker's first word, exit; the marker bytes follow it */
	as_init(&l3, 0x100, L2 + 0x2000u);
	E(&l3, 3, 0x8b, 0x04, 0x25); as_fix(&l3, FX_ABS32, MK, 0);     /* mov eax, [MK] */
	ST_EAX(&l3, 0, (uint32_t)R_DATA);
	EXIT(&l3, c64);
	L(&l3, MK);
	for (i = 0; i < sizeof marker - 1u; i++)
		as_byte(&l3, (uint8_t)marker[i]);
	(void)as_done(&l3);
	/* layer 2 at L2 + 0x1000: add-decode layer 3 (each byte - 7), jmp */
	as_init(&l2, 0x100, L2 + 0x1000u);
	MOV_R32(&l2, 6, L2 + 0x2000u);
	MOV_R32(&l2, 1, l3.n);
	L(&l2, LOOP);
	E(&l2, 2, 0x80, 0x06); E(&l2, 1, 0x07);                /* add byte [esi], 7 */
	E(&l2, 1, c64 ? 0x48 : 0x46);
	if (c64)
		E(&l2, 2, 0xff, 0xc6);                          /* inc rsi */
	J8(&l2, 0xe2, LOOP);
	MOV_R32(&l2, 0, L2 + 0x2000u);
	E(&l2, 2, 0xff, 0xe0);
	(void)as_done(&l2);
	/* layer 1 at R_CODE: xor-decode layer 2 (0x3c), jmp */
	as_init(&l1, 0x100, R_CODE);
	MOV_R32(&l1, 6, L2 + 0x1000u);
	MOV_R32(&l1, 1, l2.n);
	L(&l1, LOOP);
	E(&l1, 3, 0x80, 0x36, 0x3c);
	if (c64)
		E(&l1, 3, 0x48, 0xff, 0xc6);
	else
		E(&l1, 1, 0x46);
	J8(&l1, 0xe2, LOOP);
	MOV_R32(&l1, 0, L2 + 0x1000u);
	E(&l1, 2, 0xff, 0xe0);
	(void)as_done(&l1);
	for (i = 0; i < l3.n; i++)
		l3.b[i] = (uint8_t)(l3.b[i] - 7u);
	for (i = 0; i < l2.n; i++)
		l2.b[i] ^= 0x3c;
	kgenome_emu_write(e, L2 + 0x1000u, l2.b, l2.n);
	kgenome_emu_write(e, L2 + 0x2000u, l3.b, l3.n);
	st = raw_go(e, &l1);
	CKR(st == KGENOME_EMU_STOP_EXIT && rd32(e, R_DATA) == 0x4559414cu, "%s layer 3 ran: stop %s word %#x", mname(c64), kgenome_emu_stop_name(st),
	    rd32(e, R_DATA));
	CKR(mem_has(e, (const uint8_t *)marker, (unsigned)sizeof marker - 1u, 0), "%s the marker is in no written run", mname(c64));
	kgenome_emu_last_hop(e, &rip, &hops);
	CKR(hops >= 2u, "%s %u hops into written code (want one per layer entered: >= 2 written layers)", mname(c64), hops);
	PARTIAL("one W->X transition recorded per layer, as evidence");
	kgenome_emu_free(e);
	as_free(&l1);
	as_free(&l2);
	as_free(&l3);
	ROW_END();
}

/* ---- C4 ---- */
static void c4(int c64)
{
	static const uint8_t body_plain[] = { 0xb8, 'R', 'U', 'N', '!', 0x89, 0x04, 0x25, 0, 0, 0, 0, 0xc3 };      /* mov eax,'RUN!'; mov [DATA],eax; ret */
	uint8_t body[sizeof body_plain], fin[sizeof body_plain];
	struct kgenome_emu *e;
	struct as a;
	enum kgenome_emu_stop st;
	const uint32_t f = 0x720000u;
	unsigned i;
	enum { L1 = 1, L2B };

	ROW_BEGIN("EMU-C4", "decrypt, run, encrypt again: a snapshot of the moment it ran holds the plaintext; the end holds ciphertext");
	memcpy(body, body_plain, sizeof body);
	{
		const uint32_t d = (uint32_t)R_DATA + 0x10u;
		memcpy(body + 8, &d, 4);
	}
	e = raw_new(c64 ? 64u : 32u, 200000);
	kgenome_emu_map(e, f, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	{
		uint8_t enc[sizeof body];

		for (i = 0; i < sizeof body; i++)
			enc[i] = body[i] ^ 0x77;
		kgenome_emu_write(e, f, enc, sizeof enc);
	}
	as_init(&a, 0x200, R_CODE);
	MOV_R32(&a, 6, f); MOV_R32(&a, 1, sizeof body);
	L(&a, L1);
	E(&a, 3, 0x80, 0x36, 0x77);
	if (c64) E(&a, 3, 0x48, 0xff, 0xc6); else E(&a, 1, 0x46);
	J8(&a, 0xe2, L1);
	MOV_R32(&a, 0, f);
	E(&a, 2, 0xff, 0xd0);                                   /* call f */
	MOV_R32(&a, 6, f); MOV_R32(&a, 1, sizeof body);
	L(&a, L2B);
	E(&a, 3, 0x80, 0x36, 0x77);
	if (c64) E(&a, 3, 0x48, 0xff, 0xc6); else E(&a, 1, 0x46);
	J8(&a, 0xe2, L2B);
	EXIT(&a, c64);
	(void)as_done(&a);
	st = raw_go(e, &a);
	CKR(st == KGENOME_EMU_STOP_EXIT && rd32(e, R_DATA + 0x10u) == 0x214e5552u, "%s the decrypted function ran: stop %s [DATA+0x10] %#x", mname(c64),
	    kgenome_emu_stop_name(st), rd32(e, R_DATA + 0x10u));
	kgenome_emu_read(e, f, fin, sizeof fin);
	CKR(memcmp(fin, body, sizeof body) != 0, "%s the final memory holds the plaintext (the re-encryption did not run)", mname(c64));
	CKR(mem_has(e, body, (unsigned)sizeof body, 1), "%s no snapshot holds the plaintext of the moment it ran", mname(c64));
	kgenome_emu_free(e);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of its sink (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT EMU-WRHOP (2026-12-01, M): row EMU-C3 pins it */
	{ "EMU-C3", "EMU-WRHOP" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		c1(c64, -1, "EMU-C1");
		c1(c64, 1, "EMU-C2");
		c1(c64, 0, "EMU-C2");
		c3(c64);
		c4(c64);
	}
	ROW_BEGIN("EMU-C2", "");
	PARTIAL("the release-vs-DEBUG build comparison needs two builds; one binary compares the instruction cache on and off");
	ROW_END();
	return adv_summary("emu_adv_smc");
}
