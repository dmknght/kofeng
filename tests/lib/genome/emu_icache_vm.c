/*
 * emu_icache_vm - the instruction cache on code bigger than it: a protector's virtual machine.
 *
 * WHAT WAS MEASURED (telvm //0, a Themida loader): 74,727 distinct instruction addresses in 3 M
 * executed instructions - mutated handlers spread over ~250 pages - and the 2048-slot
 * direct-mapped cache missed 92.3% of them, so nearly every instruction was a decode (callgrind:
 * the decode and the operand build were 47% of the run). The cache now grows while it thrashes
 * (struct kgenome_emu_icache, emu_private.h). What this file pins is that the growth is only
 * speed: every fixture is run with the cache off and on and the two must be one run, and the
 * cache must actually serve a footprint past its first size (kgenome_emu_decodes).
 *
 * WHY THE OLD TESTS MISSED IT: (b) every cache fixture was a loop of a few dozen instructions,
 * which a 2048-slot cache holds whole, and (c) they checked the result only, never how many
 * decodes produced it - so a cache that served nothing on a large footprint passed them all.
 *
 * THE ROWS
 *  1. `loop`:     a straight body of 8,000 instructions (~26 KB, eight pages) run 40 laps.
 *                 Instruction count = the arithmetic count = the uncached count; the registers
 *                 match a model computed here in C; decodes are a fraction of the instructions.
 *  2. `smc`:      the same loop, and every lap the guest adds one to the immediate of an
 *                 `add eax, imm32` that starts on the first byte of a page (the instruction
 *                 before it ends on the last byte of the previous page). A cached decoding of the
 *                 old bytes would add the old immediate: the model and the uncached run say
 *                 what each lap must add.
 *  3. `dispatch`: a virtual machine's loop - `movzx eax, byte [rsi]; inc rsi; jmp [rbx+rax*8]`
 *                 over 64 handlers of 64 instructions each, a bytecode of 3,000 operations. The
 *                 handlers' total is twice the first cache size, the dispatch is one indirect
 *                 jump; cache off and on must agree on everything and decodes must be few.
 *  4. `tail`:     white box (emu_private.h). A hit hands the execute step the run's scratch
 *                 instruction, set from the record; its operands past `n` must be zero exactly as a
 *                 decode leaves them, also after an instruction that had more: `add eax, imm32` (3
 *                 operands) then a cached `nop` (none), stopped by the budget on the nop.
 *  5. `refused`:  the `loop` fixture with an account that refuses the cache its first doubling: the
 *                 cache, full, is emptied and filled again (kgenome_emu_icache_full) - more decodes,
 *                 the same run, and no KGENOME_EMU_HIT_MEM (a cache is speed, not evidence).
 *  6. `gives_way`: the `loop` fixture, then a store to each of 512 fresh pages, under an account whose total
 *                 is exactly what the run takes with the cache OFF. The grown cache must give its
 *                 memory back when the pages are asked for (kgenome_emu_acct): no KGENOME_EMU_HIT_MEM,
 *                 every page written, the same run as the cache off - it is never what evidence is
 *                 refused.
 *  7. `mid_fetch`: white box. The cache gives way INSIDE a fetch: the instruction at the end of a page
 *                 has a record whose bytes changed, and reading the 16 bytes from it commits the next
 *                 page (a lazy mapping), whose memory the account grants only once the grown cache is
 *                 given back. The record found before is then gone (struct kgenome_emu_icache.gen):
 *                 the new decoding must go to the new arena, not into freed memory (ASAN: make
 *                 unit-asan), and the run must execute the NEW bytes.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

#include <phenotype/emu.h>
#include <phenotype/emu_private.h>

static int fails;

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

#define CODE_VA  0x400000ull
#define DATA_VA  0x600000ull
#define STACK_VA 0x7ff00000ull
#define CODE_MAX (1u << 17)

#define BODY  8000u
#define NPAGES 512u     /* row 6 */
#define LAPS  40u

static uint8_t code[CODE_MAX];
static uint8_t data[0x8000];

static void put32(uint8_t *c, unsigned at, uint32_t v)
{
	unsigned i;

	for (i = 0; i < 4u; i++)
		c[at + i] = (uint8_t)(v >> (8u * i));
}

static void put64(uint8_t *c, unsigned at, uint64_t v)
{
	unsigned i;

	for (i = 0; i < 8u; i++)
		c[at + i] = (uint8_t)(v >> (8u * i));
}

/* exit_group(0): ends the run as KGENOME_EMU_STOP_EXIT. */
static unsigned emit_exit(uint8_t *c, unsigned at)
{
	c[at++] = 0xb8; put32(c, at, 231); at += 4;       /* mov eax,231 */
	c[at++] = 0x31; c[at++] = 0xff;                    /* xor edi,edi */
	c[at++] = 0x0f; c[at++] = 0x05;                    /* syscall     */
	return at;
}

/* One body instruction, kind k: 0 add eax,imm32 / 1 xor edx,eax / 2 add r32,imm8 (`modrm` names
 * the register: 0xc3 ebx, 0xc7 edi). */
static unsigned emit_body_one(uint8_t *c, unsigned at, unsigned k, uint32_t imm, uint8_t modrm)
{
	if (k == 0) {
		c[at++] = 0x05; put32(c, at, imm); at += 4;
	} else if (k == 1) {
		c[at++] = 0x31; c[at++] = 0xc2;
	} else {
		c[at++] = 0x83; c[at++] = modrm; c[at++] = (uint8_t)(imm & 0x7fu);
	}
	return at;
}

struct model {
	uint32_t eax, ebx, edx;
};

/* The body's own effect on the three registers, as the model sees it. */
static void model_one(struct model *m, unsigned k, uint32_t imm)
{
	if (k == 0)
		m->eax += imm;
	else if (k == 1)
		m->edx ^= m->eax;
	else
		m->ebx += imm & 0x7fu;
}

struct built {
	unsigned len;
	unsigned smc_at;      /* offset of the patched `add eax, imm32` (0: none) */
	unsigned smc_pad;     /* the nops that end the page before it */
	uint32_t smc_imm0;    /* its immediate in the file */
	uint64_t insn;        /* the instruction count the layout implies */
	struct model m;       /* the registers at the exit, by the model */
};

static uint32_t body_imm(unsigned i)
{
	return 0x9e3779b9u * (i + 1u);
}

/*
 *     mov ecx, LAPS            (smc: mov rdi, &imm)
 * top: <BODY instructions>     (smc: the patched one at a page start, and `add dword [rdi],1`)
 *     dec ecx ; jnz top
 *     exit
 */
static struct built build_loop(int smc)
{
	struct built b;
	unsigned at = 0, top, i, n_body = 0, lap;
	unsigned kinds[BODY + 2];
	uint32_t imms[BODY + 2];
	unsigned smc_index = ~0u;

	memset(&b, 0, sizeof b);
	memset(code, 0x90, sizeof code);
	code[at++] = 0xb9; put32(code, at, LAPS); at += 4;            /* mov ecx,LAPS */
	if (smc) {
		code[at++] = 0x48; code[at++] = 0xbf; at += 8;         /* mov rdi,imm64 (patched below) */
	}
	top = at;
	for (i = 0; i < BODY; i++) {
		unsigned k = i % 3u;

		/* smc: from the third page on, pad the instruction before a page start to end exactly on
		 * it, and make the first instruction of that page the patched add. */
		if (smc && smc_index == ~0u && at > 0x2000u && (at & 0xfffu) > 0xff0u) {
			while ((at & 0xfffu) != 0u) {
				code[at++] = 0x90;      /* nop: counted, and inert */
				b.smc_pad++;
			}
			kinds[n_body] = 3u;         /* nops: the model's count only */
			imms[n_body] = 0;
			n_body++;
			smc_index = n_body;
			b.smc_at = at;
			k = 0;
		}
		kinds[n_body] = k;
		imms[n_body] = body_imm(i);
		if (n_body == smc_index)
			b.smc_imm0 = imms[n_body];
		at = emit_body_one(code, at, k, imms[n_body], 0xc3);
		n_body++;
	}
	b.insn = 1u + (smc ? 1u : 0u);
	if (smc) {
		code[at++] = 0x83; code[at++] = 0x07; code[at++] = 0x01;      /* add dword [rdi],1 */
		put64(code, 7u, CODE_VA + b.smc_at + 1u);
	}
	code[at++] = 0xff; code[at++] = 0xc9;                                   /* dec ecx */
	code[at++] = 0x0f; code[at++] = 0x85;                                   /* jnz top */
	put32(code, at, (uint32_t)((int32_t)top - (int32_t)(at + 4u))); at += 4;
	at = emit_exit(code, at);
	b.len = at;

	/* THE MODEL: what the registers hold, and how many instructions ran, without the emulator. */
	{
		unsigned per = 0;

		for (lap = 0; lap < LAPS; lap++) {
			for (i = 0; i < n_body; i++)
				if (kinds[i] != 3u)
					model_one(&b.m, kinds[i], imms[i]);
			if (smc)
				imms[smc_index]++;      /* the store after the body: the next lap adds one more */
		}
		for (i = 0; i < n_body; i++)
			per += kinds[i] == 3u ? 0u : 1u;
		per += b.smc_pad;                       /* the nops, one instruction each */
		per += smc ? 1u : 0u;                   /* add dword [rdi],1 */
		per += 2u;                              /* dec, jnz */
		b.insn += (uint64_t)per * LAPS + 3u;    /* and the exit */
	}
	return b;
}

/*
 * THE VIRTUAL MACHINE: 64 handlers of HANDLER instructions each, then `jmp dispatch`; a bytecode of
 * OPS operations ending in operation 64 (exit). rbx = the handler table, rsi = the bytecode.
 *
 *  dispatch: movzx eax, byte [rsi] ; inc rsi ; jmp [rbx+rax*8]
 */
#define NHAND   64u
#define HANDLER 64u
#define OPS     3000u

static unsigned build_vm(uint64_t *table_va, uint64_t *bc_va)
{
	unsigned at = 0, d, h, i, tbl = 0, bc = 0x1000;
	uint64_t hva[NHAND + 1];

	memset(code, 0x90, sizeof code);
	memset(data, 0, sizeof data);
	code[at++] = 0x48; code[at++] = 0xbb; put64(code, at, DATA_VA + tbl); at += 8;   /* mov rbx,table */
	code[at++] = 0x48; code[at++] = 0xbe; put64(code, at, DATA_VA + bc); at += 8;    /* mov rsi,bytecode */
	d = at;
	code[at++] = 0x0f; code[at++] = 0xb6; code[at++] = 0x06;                          /* movzx eax,byte [rsi] */
	code[at++] = 0x48; code[at++] = 0xff; code[at++] = 0xc6;                          /* inc rsi */
	code[at++] = 0xff; code[at++] = 0x24; code[at++] = 0xc3;                          /* jmp [rbx+rax*8] */
	for (h = 0; h < NHAND; h++) {
		hva[h] = CODE_VA + at;
		for (i = 0; i < HANDLER; i++) {
			uint32_t imm = body_imm(h * HANDLER + i);

			at = emit_body_one(code, at, (h + i) % 3u, imm, 0xc7);   /* rbx and rsi are the VM's */
		}
		code[at++] = 0xe9;                                                       /* jmp dispatch */
		put32(code, at, (uint32_t)((int32_t)d - (int32_t)(at + 4u))); at += 4;
	}
	hva[NHAND] = CODE_VA + at;
	at = emit_exit(code, at);
	for (h = 0; h <= NHAND; h++)
		put64(data, tbl + 8u * h, hva[h]);
	{
		uint32_t x = 12345u;

		for (i = 0; i < OPS; i++) {
			x = x * 1103515245u + 12345u;
			data[bc + i] = (uint8_t)((x >> 16) % NHAND);
		}
		data[bc + OPS] = NHAND;
	}
	*table_va = DATA_VA + tbl;
	*bc_va = DATA_VA + bc;
	return at;
}

struct outcome {
	enum kgenome_emu_stop st;
	uint64_t insn, rip, decodes, gpr[16];
	unsigned pages_written;
	uint8_t code_after[CODE_MAX];
};

static struct outcome out_a, out_b;

/* The account of row 5: everything but the instruction cache's first doubling. */
static unsigned refusals;

static int refuse_growth(void *user, int64_t bytes)
{
	(void)user;
	if (bytes == (int64_t)((uint64_t)KGENOME_EMU_ICACHE * (sizeof(struct kgenome_emu_icache_rec) + 2u * sizeof(uint32_t)))) {
		refusals++;
		return 0;
	}
	return 1;
}

static int use_refusing_account;
static unsigned last_hit;

/* The account of row 6: a pool. `pool_limit` 0 is unlimited; `pool_peak` is the most held at once. */
static int64_t pool_used, pool_peak, pool_limit;

static int pool_account(void *user, int64_t bytes)
{
	(void)user;
	if (bytes > 0 && pool_limit && pool_used + bytes > pool_limit)
		return 0;
	pool_used += bytes;
	if (pool_used > pool_peak)
		pool_peak = pool_used;
	return 1;
}

static void run(struct outcome *o, unsigned len, int with_data, int ic, uint64_t max_insn)
{
	struct kgenome_emu_cfg cfg = { 0 };
	struct kgenome_emu *e;
	unsigned r;

	memset(o, 0, sizeof *o);
	cfg.bits = 64;
	cfg.max_insn = max_insn;
	if (use_refusing_account == 1)
		cfg.account = refuse_growth;
	else if (use_refusing_account == 2)
		cfg.account = pool_account;
	e = kgenome_emu_new(&cfg);
	if (!e) {
		o->st = KGENOME_EMU_STOP_FAULT;
		return;
	}
	kgenome_emu_set_icache(e, ic);
	kgenome_emu_map(e, CODE_VA, code, len, (len + 0xfffu) & ~0xfffu,
			KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	if (with_data == 1)
		kgenome_emu_map(e, DATA_VA, data, sizeof data, sizeof data, KGENOME_EMU_R);
	else if (with_data == 2)
		kgenome_emu_map(e, DATA_VA, NULL, 0, NPAGES * 0x1000u, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_rip(e, CODE_VA);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
	o->st = kgenome_emu_run(e);
	o->insn = kgenome_emu_insn_count(e);
	o->rip = kgenome_emu_get_rip(e);
	o->decodes = kgenome_emu_decodes(e);
	for (r = 0; r < 16u; r++)
		o->gpr[r] = kgenome_emu_get_reg(e, r);
	(void)kgenome_emu_read(e, CODE_VA, o->code_after, len);
	last_hit = kgenome_emu_hit(e);
	if (with_data == 2) {
		unsigned pgi;

		for (pgi = 0; pgi < NPAGES; pgi++) {
			uint8_t v = 0;

			(void)kgenome_emu_read(e, DATA_VA + 0x1000u * pgi, &v, 1);
			o->pages_written += v == 0xa5u;
		}
	}
	kgenome_emu_free(e);
}

/* Cache off and on: one run. */
static void same(const struct outcome *off, const struct outcome *on, unsigned len)
{
	CK(off->st == on->st);
	CK(off->insn == on->insn);
	CK(off->rip == on->rip);
	CK(!memcmp(off->gpr, on->gpr, sizeof off->gpr));
	CK(!memcmp(off->code_after, on->code_after, len));
}

static void row_loop(int smc)
{
	struct built b = build_loop(smc);

	run(&out_a, b.len, 0, 0, 10000000u);
	run(&out_b, b.len, 0, 1, 10000000u);
	printf("    %s: %u bytes, insn %llu (layout %llu), decodes off %llu on %llu\n", smc ? "smc" : "loop",
	       b.len, (unsigned long long)out_b.insn, (unsigned long long)b.insn,
	       (unsigned long long)out_a.decodes, (unsigned long long)out_b.decodes);
	CK(out_b.st == KGENOME_EMU_STOP_EXIT);
	/* the count of the cached loop is the count of the layout and of the uncached run */
	CK(out_b.insn == b.insn);
	same(&out_a, &out_b, b.len);
	/* and the registers are what the program computes */
	CK((uint32_t)out_b.gpr[KGENOME_EMU_RAX] == 231u);   /* the exit's eax */
	CK((uint32_t)out_b.gpr[KGENOME_EMU_RBX] == b.m.ebx);
	CK((uint32_t)out_b.gpr[KGENOME_EMU_RDX] == b.m.edx);
	if (smc) {
		uint32_t imm;

		memcpy(&imm, out_b.code_after + b.smc_at + 1u, 4);
		CK(b.smc_at && (b.smc_at & 0xfffu) == 0u);
		CK(imm == b.smc_imm0 + LAPS);                /* every lap's store reached memory */
	}
	/* uncached: every instruction is a decode; cached: each instruction ONCE - the body, the loop's
	 * head and tail - whatever the cache's growth did, but for the few that straddle one of the
	 * body's page boundaries (never kept: one decode a lap each) and the patched add (once a lap) */
	CK(out_a.decodes == out_a.insn);
	CK(out_b.decodes <= BODY + 64u + (b.len / 0x1000u + 1u) * LAPS + (smc ? LAPS : 0u));
}

static void row_dispatch(void)
{
	uint64_t tv, bv;
	unsigned len = build_vm(&tv, &bv);

	run(&out_a, len, 1, 0, 10000000u);
	run(&out_b, len, 1, 1, 10000000u);
	printf("    dispatch: %u bytes, insn %llu, decodes off %llu on %llu\n", len,
	       (unsigned long long)out_b.insn, (unsigned long long)out_a.decodes,
	       (unsigned long long)out_b.decodes);
	CK(out_b.st == KGENOME_EMU_STOP_EXIT);
	CK(out_b.insn == 2u + (uint64_t)OPS * (3u + HANDLER + 1u) + 3u + 3u);
	same(&out_a, &out_b, len);
	CK(out_b.gpr[KGENOME_EMU_RSI] == bv + OPS + 1u);
	CK(out_b.decodes * 4u < out_b.insn);
}

static void row_tail(void)
{
	static const uint8_t c[] = {
		0x05, 0x01, 0x02, 0x03, 0x04,           /* top: add eax,0x04030201 */
		0x90,                                   /* nop                     */
		0xeb, 0xf8,                             /* jmp top                 */
	};
	struct kgenome_emu_cfg cfg = { 0 };
	struct kgenome_emu *e;
	static const struct kgenome_x86_op zero;
	unsigned k, dirty = 0;

	cfg.bits = 64;
	cfg.max_insn = 5;                       /* add nop jmp add nop: the last two are hits */
	e = kgenome_emu_new(&cfg);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_map(e, CODE_VA, c, sizeof c, 0x1000, KGENOME_EMU_R | KGENOME_EMU_X);
	kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_rip(e, CODE_VA);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_BUDGET);
	CK(kgenome_emu_insn_count(e) == 5u);
	CK(kgenome_emu_decodes(e) == 3u);
	CK(e->ic.x.h.id == KGENOME_X86_I_NOP && e->ic.x.n == 0u);
	for (k = e->ic.x.n; k < KGENOME_X86_MAX_OPS; k++)
		dirty += memcmp(&e->ic.x.op[k], &zero, sizeof zero) != 0;
	printf("    tail: scratch holds %s with %u operands, %u dirty past them\n",
	       e->ic.x.h.id == KGENOME_X86_I_NOP ? "nop" : "?", e->ic.x.n, dirty);
	CK(dirty == 0u);
	kgenome_emu_free(e);
}

static void row_refused(void)
{
	struct built b = build_loop(0);
	uint64_t free_decodes;

	run(&out_a, b.len, 0, 1, 10000000u);
	free_decodes = out_a.decodes;
	use_refusing_account = 1;
	run(&out_b, b.len, 0, 1, 10000000u);
	use_refusing_account = 0;
	printf("    refused: %u refusals, decodes %llu (granted: %llu)\n", refusals,
	       (unsigned long long)out_b.decodes, (unsigned long long)free_decodes);
	CK(refusals > 0u);
	CK(out_b.decodes > free_decodes);
	CK(!(last_hit & KGENOME_EMU_HIT_MEM));
	same(&out_a, &out_b, b.len);
	CK(out_b.insn == b.insn);
}

/* The `loop` fixture with, before its exit, a store to each of NPAGES fresh pages: eight of the page grants
 * (KGENOME_EMU_GRANT_PAGES), asked for after the cache has grown into the room they need. */
static unsigned build_loop_then_pages(void)
{
	struct built b = build_loop(0);
	unsigned at = b.len - 9u, top;          /* over the exit: mov eax / xor edi / syscall */

	code[at++] = 0x48; code[at++] = 0xbf; put64(code, at, DATA_VA); at += 8;   /* mov rdi,DATA      */
	code[at++] = 0xb9; put32(code, at, NPAGES); at += 4;                        /* mov ecx,NPAGES    */
	top = at;
	code[at++] = 0xc6; code[at++] = 0x07; code[at++] = 0xa5;                    /* mov byte [rdi],0xa5 */
	code[at++] = 0x48; code[at++] = 0x81; code[at++] = 0xc7; put32(code, at, 0x1000u); at += 4; /* add rdi,0x1000 */
	code[at++] = 0xff; code[at++] = 0xc9;                                       /* dec ecx           */
	code[at++] = 0x0f; code[at++] = 0x85;                                       /* jnz top           */
	put32(code, at, (uint32_t)((int32_t)top - (int32_t)(at + 4u))); at += 4;
	return emit_exit(code, at);
}

static void row_gives_way(void)
{
	unsigned len = build_loop_then_pages();
	int64_t off_peak;

	use_refusing_account = 2;
	pool_limit = 0;
	pool_used = pool_peak = 0;
	run(&out_a, len, 2, 0, 10000000u);              /* cache off: what the run takes */
	off_peak = pool_peak;
	pool_used = pool_peak = 0;
	run(&out_b, len, 2, 1, 10000000u);              /* cache on, unlimited: it grows */
	printf("    gives_way: peak off %lld, on %lld\n", (long long)off_peak, (long long)pool_peak);
	CK(pool_peak > off_peak);                       /* the cache took more than the run needs */
	pool_limit = off_peak;
	pool_used = pool_peak = 0;
	run(&out_b, len, 2, 1, 10000000u);              /* cache on, the cache-off total */
	use_refusing_account = 0;
	pool_limit = 0;
	printf("    gives_way: under %lld: hit %#x, %u of %u pages, decodes %llu\n", (long long)off_peak,
	       last_hit, out_b.pages_written, NPAGES, (unsigned long long)out_b.decodes);
	CK(!(last_hit & KGENOME_EMU_HIT_MEM));
	CK(out_b.pages_written == NPAGES);
	CK(out_a.pages_written == NPAGES);
	same(&out_a, &out_b, len);
}

static void row_mid_fetch(void)
{
	struct built b = build_loop(0);
	const uint64_t P = 0x500000ull, T = P + 0x1000u - 3u;
	uint8_t pg[0x1000];
	static const uint8_t dec_eax[2] = { 0xff, 0xc8 };
	struct kgenome_emu_cfg cfg = { 0 };
	struct kgenome_emu *e;
	uint32_t cap_grown, gen0;
	uint64_t eax0, n0;
	unsigned at = b.len - 9u;

	/* the loop, then `jmp T`: T is `inc eax` ending one byte before the page's end (a nop after it) */
	code[at++] = 0xe9;
	put32(code, at, (uint32_t)(T - (CODE_VA + at + 4u))); at += 4;
	memset(pg, 0x90, sizeof pg);
	pg[0xffd] = 0xff; pg[0xffe] = 0xc0;
	cfg.bits = 64;
	cfg.max_insn = b.insn - 3u + 1u + 1u;   /* the loop, the jmp, inc eax: stopped before the nop */
	cfg.account = pool_account;
	pool_limit = 0;
	pool_used = pool_peak = 0;
	e = kgenome_emu_new(&cfg);
	CK(e != NULL);
	if (!e)
		return;
	kgenome_emu_map(e, CODE_VA, code, at, (at + 0xfffu) & ~0xfffu, KGENOME_EMU_R | KGENOME_EMU_X);
	kgenome_emu_map(e, P, pg, sizeof pg, sizeof pg, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	kgenome_emu_map(e, STACK_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_rip(e, CODE_VA);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x800);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_BUDGET);
	CK(kgenome_emu_get_rip(e) == T + 2u);
	cap_grown = e->ic.cap;
	CK(cap_grown > KGENOME_EMU_ICACHE);
	/* the host: the next page becomes a lazy mapping, T now says `dec eax`, nothing is left to grant
	 * but what the cache gives back, and the run goes back to T */
	CK(kgenome_emu_vma_add(e, P + 0x1000u, 0x1000u, 0, KGENOME_EMU_R | KGENOME_EMU_X, 0) != 0);
	CK(kgenome_emu_mem_wr(e, T, dec_eax, 2u) != 0);
	pool_limit = pool_used;
	e->page_credit = 0;
	gen0 = e->ic.gen;
	eax0 = kgenome_emu_get_reg(e, KGENOME_EMU_RAX);
	n0 = kgenome_emu_insn_count(e);
	kgenome_emu_set_rip(e, T);
	kgenome_emu_limit_insn(e, n0 + 1u);
	CK(kgenome_emu_run(e) == KGENOME_EMU_STOP_BUDGET);
	printf("    mid_fetch: cap %u -> %u, gen %u -> %u, eax %#llx -> %#llx, hit %#x\n", cap_grown, e->ic.cap,
	       gen0, e->ic.gen, (unsigned long long)eax0, (unsigned long long)kgenome_emu_get_reg(e, KGENOME_EMU_RAX),
	       kgenome_emu_hit(e));
	CK(e->ic.gen != gen0);                                  /* the cache gave way during that fetch */
	CK(e->ic.cap == KGENOME_EMU_ICACHE);
	CK(!(kgenome_emu_hit(e) & KGENOME_EMU_HIT_MEM));
	CK((uint32_t)kgenome_emu_get_reg(e, KGENOME_EMU_RAX) == (uint32_t)(eax0 - 1u));   /* the new bytes ran */
	CK(e->ic.used >= 1u && e->ic.rec[e->ic.used - 1u].va == T && e->ic.rec[e->ic.used - 1u].h.code[1] == 0xc8);
	pool_limit = 0;
	kgenome_emu_free(e);
}

int main(void)
{
	row_loop(0);
	row_loop(1);
	row_dispatch();
	row_tail();
	row_refused();
	row_gives_way();
	row_mid_fetch();
	printf("emu icache vm: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
