/*
 * emu_layer.c - a forced run's regions and events (kgenome_emu_set_events, emu_layer.c; routine v2): the machine labels
 * what it writes, reports HANDOFF / EXEC_WRITTEN_SAME_REGION / EXPORT_CALL / RUN_END to the caller's callback, does
 * what the callback answers, and copies nothing. Off, none of it happens.
 *
 * The code is constructed here (no sample bytes). The self-tail decoder is the shape of an x86 encoder of the shikata
 * kind - a dword xor whose first pass decodes the instruction right after it, and whose second rewrites the `loop` -
 * written so that its key leaves the `loop` untouched (key 0xAABB0000):
 *
 *    0  lea rsi,[rip+11]         rsi = 7+11 = 18, the `add` below
 *    7  mov ecx,6                six dwords, 18..41
 *   12  L: xor dword [rsi],0xAABB0000
 *   18  add rsi,4                stored encrypted: decoded by the first pass, then run (the candidate let go)
 *   22  loop L
 *   24  mov eax,0x11223344 ; jmp $ ; nop x3      stored encrypted: the layer, entered when the loop ends
 *
 * Why the old tests missed it: (a) for the events - there were none; the machine copied every layer (EMUUNI-D2/D3) and
 * the engine appended the copies; (c) the copies were checked, not which moment the product was.
 */
#include <kgenome.h>

#include <stdio.h>
#include <string.h>

static int fails;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define CODE_VA  0x10000000ull
#define DATA_VA  0x20000000ull
#define STACK_VA 0x30000000ull

/* The layer's plaintext, at offset 24. */
static const uint8_t payload[16] = { 0xb8, 0x44, 0x33, 0x22, 0x11, 0xeb, 0xfe, 0x90, 0x90, 0x90,
				     0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* what the callback saw, and what it answers */
struct seen { uint32_t n[5]; uint64_t last_at, exp_buf, exp_len; int exp_written; uint32_t from, to, stop; uint32_t on_handoff; };

static uint32_t cb(void *user, struct kgenome_emu *e, const struct kgenome_emu_event_info *ev)
{
	struct seen *w = user;

	(void)e;
	if (ev->kind < 5)
		w->n[ev->kind]++;
	if (ev->kind == KGENOME_EMU_EV_EXPORT_CALL) {
		w->exp_buf = ev->buf;
		w->exp_len = ev->len;
		w->exp_written = ev->from_written;
	}
	if (ev->kind == KGENOME_EMU_EV_HANDOFF) {
		w->from = ev->from_label;
		w->to = ev->to_label;
		w->last_at = ev->at;
		return w->on_handoff;
	}
	if (ev->kind == KGENOME_EMU_EV_RUN_END)
		w->stop = ev->stop;
	return KGENOME_EMU_ACT_CONTINUE;
}

/* the regions: the code page (label 1) and the data page (label 2), at base 0 */
static const struct kgenome_emu_rng lay2[2] = { { 0x10000000ull, 0x10001000ull }, { 0x20000000ull, 0x20001000ull } };

static void on(struct kgenome_emu *e, struct seen *w)
{
	struct kgenome_emu_events ev;

	memset(&ev, 0, sizeof ev);
	ev.fn = cb;
	ev.user = w;
	ev.layout = lay2;
	ev.n_layout = 2;
	kgenome_emu_set_events(e, &ev);
}

static size_t build_selftail(uint8_t *c)
{
	static const uint8_t head[] = {
		0x48, 0x8d, 0x35, 0x0b, 0x00, 0x00, 0x00,       /* lea rsi,[rip+11] */
		0xb9, 0x06, 0x00, 0x00, 0x00,                   /* mov ecx,6: 18..41 */
		0x81, 0x36, 0x00, 0x00, 0xbb, 0xaa,             /* xor dword [rsi],0xaabb0000 */
		0x48, 0x83, 0xc6, 0x04,                         /* add rsi,4 */
		0xe2, 0xf4,                                     /* loop L */
	};
	const uint8_t k[4] = { 0x00, 0x00, 0xbb, 0xaa };
	size_t i;

	memset(c, 0x90, 64);
	memcpy(c, head, sizeof head);
	memcpy(c + 24, payload, sizeof payload);
	for (i = 18; i < 42; i++)                       /* what the six passes undo, dword by dword from 18 */
		c[i] ^= k[(i - 18) & 3u];
	return 64;
}

static struct kgenome_emu *mk(const uint8_t *code, size_t n, uint64_t budget)
{
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;

	memset(&cfg, 0, sizeof cfg);
	cfg.max_insn = budget;
	cfg.max_pages = 256;
	cfg.bits = 64;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return NULL;
	kgenome_emu_map(e, CODE_VA, code, n, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	kgenome_emu_map(e, DATA_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, STACK_VA, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_set_rip(e, CODE_VA);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x8000u);
	return e;
}

static void t_selftail(void)
{
	uint8_t code[64];
	size_t n = build_selftail(code);
	struct kgenome_emu *e;
	enum kgenome_emu_stop st;
	uint64_t insn;
	struct seen w;

	/* ON: one layer and its event, the self-tail candidates let go, QUIET after the spin, nothing copied */
	e = mk(code, n, 64ull << 20);
	CK(e != NULL);
	if (!e)
		return;
	memset(&w, 0, sizeof w);
	on(e, &w);
	st = kgenome_emu_run(e);
	insn = kgenome_emu_insn_count(e);
	printf("  selftail on: stop=%s insn=%llu layers=%u dropped=%u same=%u\n", kgenome_emu_stop_name(st),
	       (unsigned long long)insn, kgenome_emu_layer_count(e), kgenome_emu_layer_dropped(e),
	       w.n[KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION]);
	CK(st == KGENOME_EMU_STOP_QUIET);
	CK(insn > (1ull << 20) && insn < (1ull << 20) + 1000u);
	CK(kgenome_emu_layer_count(e) == 1);
	CK(kgenome_emu_layer_dropped(e) == 2);
	/* passes 1 and 2 (the loop's own tail) and the layer: three new writers' bytes ran in region 1 */
	CK(w.n[KGENOME_EMU_EV_EXEC_WRITTEN_SAME_REGION] == 3);
	CK(w.n[KGENOME_EMU_EV_HANDOFF] == 0);
	{
		uint32_t it = 0;
		uint64_t va, len;
		const uint8_t *b;

		CK(!kgenome_emu_next_snapshot(e, &it, &va, &b, &len));            /* no copy was taken */
	}
	kgenome_emu_free(e);

	/* OFF: the ordinary run - no event, no QUIET: it spins to the stall ceiling */
	e = mk(code, n, 64ull << 20);
	CK(e != NULL);
	if (!e)
		return;
	st = kgenome_emu_run(e);
	insn = kgenome_emu_insn_count(e);
	printf("  selftail off: stop=%s insn=%llu\n", kgenome_emu_stop_name(st), (unsigned long long)insn);
	CK(st == KGENOME_EMU_STOP_STALLED);
	CK(insn > 2u * (1ull << 20));
	CK(kgenome_emu_layer_count(e) == 0 && kgenome_emu_layer_dropped(e) == 0);
	kgenome_emu_free(e);
}

/*
 * A buffer decrypted, written out to descriptor 3 (a memfd is one), then wiped and the run exits: the DATA copy is
 * the only place the plaintext survives (the written set at the end holds zeroes).
 *
 *    lea rsi,[DATA] ; mov ecx,32 ; L: xor byte [rsi],0x5a ; inc rsi ; loop L
 *    mprotect(DATA, 0x1000, RWX)                                            an EXEC copy, the old data point
 *    mov edi,3 ; mov esi,DATA ; mov edx,32 ; mov eax,1 ; syscall          write(3, DATA, 32)
 *    mov edi,DATA ; mov ecx,32 ; xor eax,eax ; rep stosb                    wipe
 *    mov eax,60 ; xor edi,edi ; syscall                                     exit
 */
static void t_data(void)
{
	static const char plain[33] = "kof-layer-data-point-plaintext!!";
	uint8_t code[128], c = 0;
	size_t n = 0, i;
	struct kgenome_emu *e;
	int pass;

	memset(code, 0x90, sizeof code);
#define B(x) code[n++] = (uint8_t)(x)
	B(0xbe); put32(code + n, (uint32_t)DATA_VA); n += 4;          /* mov esi,DATA */
	B(0xb9); put32(code + n, 32); n += 4;                          /* mov ecx,32 */
	B(0x80); B(0x36); B(0x5a);                                     /* xor byte [rsi],0x5a */
	B(0x48); B(0xff); B(0xc6);                                     /* inc rsi */
	B(0xe2); B(0xf8);                                              /* loop -8 */
	B(0xbf); put32(code + n, (uint32_t)DATA_VA); n += 4;          /* mov edi,DATA */
	B(0xbe); put32(code + n, 0x1000); n += 4;                      /* mov esi,0x1000 */
	B(0xba); put32(code + n, 7); n += 4;                           /* mov edx,7 */
	B(0xb8); put32(code + n, 10); n += 4;                          /* mov eax,10 */
	B(0x0f); B(0x05);                                              /* syscall: mprotect RWX, an EXEC copy */
	B(0xbf); put32(code + n, 3); n += 4;                           /* mov edi,3 */
	B(0xbe); put32(code + n, (uint32_t)DATA_VA); n += 4;          /* mov esi,DATA */
	B(0xba); put32(code + n, 32); n += 4;                          /* mov edx,32 */
	B(0xb8); put32(code + n, 1); n += 4;                           /* mov eax,1 */
	B(0x0f); B(0x05);                                              /* syscall */
	B(0xbf); put32(code + n, (uint32_t)DATA_VA); n += 4;          /* mov edi,DATA */
	B(0xb9); put32(code + n, 32); n += 4;                          /* mov ecx,32 */
	B(0x31); B(0xc0);                                              /* xor eax,eax */
	B(0xf3); B(0xaa);                                              /* rep stosb */
	B(0xb8); put32(code + n, 60); n += 4;                          /* mov eax,60 */
	B(0x31); B(0xff);                                              /* xor edi,edi */
	B(0x0f); B(0x05);                                              /* syscall */
#undef B
	for (pass = 0; pass < 2; pass++) {
		enum kgenome_emu_stop st;
		uint8_t enc[32];
		struct seen w;

		e = mk(code, n, 1u << 20);
		CK(e != NULL);
		if (!e)
			return;
		for (i = 0; i < 32; i++)
			enc[i] = (uint8_t)(plain[i] ^ 0x5a);
		CK(kgenome_emu_write(e, DATA_VA, enc, 32) == 1);
		memset(&w, 0, sizeof w);
		if (pass)
			on(e, &w);
		st = kgenome_emu_run(e);
		CK(st == KGENOME_EMU_STOP_EXIT);
		/* the EXPORT_CALL: the buffer and its length, from code the run did not write */
		CK(w.n[KGENOME_EMU_EV_EXPORT_CALL] == (pass ? 1u : 0u));
		CK(!pass || (w.exp_buf == DATA_VA && w.exp_len == 32 && w.exp_written == 0));
		CK(kgenome_emu_read(e, DATA_VA, &c, 1) == 1 && c == 0);       /* wiped: nothing kept it */
		kgenome_emu_free(e);
	}
}

/*
 * The table grows, the refusals degrade, and the setter turns it off: a store into each of 80 pages before the
 * decoder (the mark table starts at 64 rows and doubles at half full: a growth with rows to move), then the same
 * self-tail decoder - its one layer is still found after the moves. Round 3: the layer state itself refused. Under an account that refuses past a budget the
 * layers turn off, nothing is copied, and the machine says HIT_MEM. Turned off by the caller, nothing is walked.
 */
static int64_t acct_left;
static int acct(void *u, int64_t b)
{
	(void)u;
	if (b > 0 && b > acct_left)
		return 0;
	acct_left -= b;
	return 1;
}

static void t_grow_refuse(void)
{
	static const uint8_t pre[] = {
		0x48, 0xbf, 0, 0, 0, 0x40, 0, 0, 0, 0,          /* mov rdi,0x40000000 */
		0xb9, 80, 0, 0, 0,                              /* mov ecx,80 */
		0xc6, 0x07, 0x01,                               /* L: mov byte [rdi],1 */
		0x48, 0x81, 0xc7, 0x00, 0x10, 0x00, 0x00,       /* add rdi,0x1000 */
		0xe2, 0xf4,                                     /* loop L */
	};
	uint8_t code[128];
	size_t n = sizeof pre + build_selftail(code + sizeof pre);
	struct kgenome_emu *e;
	struct kgenome_emu_cfg cfg;
	uint64_t it = 0, va, len;
	const uint8_t *b;
	uint32_t lab;
	struct seen w;
	int round;

	memcpy(code, pre, sizeof pre);
	for (round = 0; round < 4; round++) {
		memset(&cfg, 0, sizeof cfg);
		cfg.max_insn = 64ull << 20;
		cfg.max_pages = 512;
		cfg.bits = 64;
		/* round 1: the account takes the machine and a little more, so a mark table refuses; round 2: on, then off */
		acct_left = round == 1 || round == 3 ? (int64_t)1 << 62 : 0;
		if (round == 1 || round == 3) {
			cfg.account = acct;
			cfg.account_user = NULL;
		}
		e = kgenome_emu_new(&cfg);
		CK(e != NULL);
		if (!e)
			return;
		kgenome_emu_map(e, CODE_VA, code, n, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
		kgenome_emu_map(e, 0x40000000ull, NULL, 0, 0x60000, KGENOME_EMU_R | KGENOME_EMU_W);
		kgenome_emu_map(e, STACK_VA, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
		kgenome_emu_set_rip(e, CODE_VA);
		kgenome_emu_set_reg(e, KGENOME_EMU_RSP, STACK_VA + 0x8000u);
		if (round == 1)
			acct_left = 4096;               /* the layer state fits, a few mark pages, then refused */
		if (round == 3)
			acct_left = 0;                  /* the layer state itself is refused */
		memset(&w, 0, sizeof w);
		on(e, &w);
		if (round == 2)
			kgenome_emu_set_events(e, NULL);
		(void)kgenome_emu_run(e);
		it = 0;
		if (round == 0) {
			uint32_t k = 0, inpay = 0;

			CK(kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_QUIET);
			CK(kgenome_emu_layer_count(e) == 1);
			/* the 80 one-byte writes are 80 exact ranges (label 0: nobody's region), and the layer's decoded bytes
			 * are written ranges of region 1 holding the plaintext, end state */
			while (kgenome_emu_next_wrange(e, &it, &va, &b, &len, &lab)) {
				if (va >= 0x40000000ull && va < 0x40060000ull)
					k += len == 1 && lab == 0;
				if (lab == 1 && va <= CODE_VA + sizeof pre + 24u && va + len >= CODE_VA + sizeof pre + 24u + sizeof payload)
					inpay = !memcmp(b + (CODE_VA + sizeof pre + 24u - va), payload, sizeof payload);
			}
			CK(k == 80);
			CK(inpay);
		} else {
			/* refused (said: HIT_MEM; the same account refuses the guest's pages, so the run may end short) or
			 * turned off (the ordinary run: the stall): no copy either way */
			if (round == 2)
				CK(kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_STALLED);
			CK(!kgenome_emu_next_wrange(e, &it, &va, &b, &len, &lab));
			CK(kgenome_emu_layer_count(e) == 0);
			if (round == 1 || round == 3)
				CK((kgenome_emu_hit(e) & KGENOME_EMU_HIT_MEM) != 0);
		}
		kgenome_emu_free(e);
	}
	/* the walker refuses a missing argument; the setter takes a NULL machine */
	CK(!kgenome_emu_next_wrange(NULL, &it, &va, &b, &len, &lab));
	kgenome_emu_set_events(NULL, NULL);
	CK(kgenome_emu_layer_count(NULL) == 0 && kgenome_emu_layer_dropped(NULL) == 0);
}

/*
 * HANDOFF: code in region 1 writes `jmp $` into region 2 and jumps there. CAPTURE_STOP ends the run AT the target,
 * before it runs (stop HANDOFF, rip = the target); CONTINUE lets it run (it spins: the stall).
 */
static void t_handoff(void)
{
	static const uint8_t code[] = {
		0xbf, 0x00, 0x00, 0x00, 0x20,                   /* mov edi,0x20000000 */
		0x66, 0xc7, 0x07, 0xeb, 0xfe,                   /* mov word [rdi], 0xfeeb (jmp $) */
		0xff, 0xe7,                                     /* jmp rdi */
	};
	int pass;

	for (pass = 0; pass < 2; pass++) {
		struct kgenome_emu *e = mk(code, sizeof code, 16u << 20);
		struct seen w;
		enum kgenome_emu_stop st;

		CK(e != NULL);
		if (!e)
			return;
		kgenome_emu_map(e, DATA_VA, NULL, 0, 0x1000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
		memset(&w, 0, sizeof w);
		w.on_handoff = pass ? KGENOME_EMU_ACT_CONTINUE : KGENOME_EMU_ACT_CAPTURE_STOP;
		on(e, &w);
		st = kgenome_emu_run(e);
		printf("  handoff %s: stop=%s insn=%llu handoffs=%u\n", pass ? "continue" : "stop", kgenome_emu_stop_name(st),
		       (unsigned long long)kgenome_emu_insn_count(e), w.n[KGENOME_EMU_EV_HANDOFF]);
		CK(w.n[KGENOME_EMU_EV_HANDOFF] >= 1 && w.from == 1 && w.to == 2 && w.last_at == DATA_VA);
		if (!pass)
			CK(st == KGENOME_EMU_STOP_HANDOFF && kgenome_emu_get_rip(e) == DATA_VA && kgenome_emu_insn_count(e) == 3);
		else
			CK(st != KGENOME_EMU_STOP_HANDOFF);   /* not stopped at the handover (the page is not executable: it faults there) */
		kgenome_emu_free(e);
	}
}

int main(void)
{
	t_selftail();
	t_data();
	t_grow_refuse();
	t_handoff();
	printf(fails ? "emu_layer: %d failure(s)\n" : "emu_layer: ok%.0d\n", fails);
	return fails ? 1 : 0;
}
