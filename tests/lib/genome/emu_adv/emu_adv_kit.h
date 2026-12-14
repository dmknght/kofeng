/*
 * emu_adv_kit.h - the kit of the ADVERSARIAL EMULATOR tests (emu_adv_*.c, the owner's list of 2026-12-01, OWNER_EMU_LIST.md sections A-L). It adds to
 * adv_kit.h (rows, the known-failure list, the x86 assembler with labels, the ELF and PE writers) the three ways a row runs code in the interpreter:
 *
 *   RAW      a bare machine (kgenome_emu_new): CODE (RWX), DATA (RW), STACK (RW) mapped by hand, the Linux syscall surface; a case ends by
 *            exit(2) and leaves what it measured in DATA (raw_*)
 *   PE       a PE32 / PE32+ written by pe_write and loaded and run by kgenome_emu_unp_run_pe (the Windows model: PEB, TEB, Ldr, the module
 *            images, the exception dispatcher); a case calls the APIs through their stub addresses (api_call) and ends by ExitProcess (pe_*)
 *   ELF      an ELF written by elf_write and run by kgenome_emu_unp_run (the Linux loader: stack, auxv, init) (elf_run)
 *
 * Every byte is assembled here; nothing is a sample. The rows assert the owner's "Kỳ vọng"; a row whose expectation names a carrier the API does not have
 * (a "fact" of the run) asserts what is observable and says PARTIAL, and a row that waits for an owner's choice is a SKIP that prints the question.
 */
#ifndef KGENOME_TESTS_EMU_ADV_KIT_H
#define KGENOME_TESTS_EMU_ADV_KIT_H

#include "../adv_kit.h"
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>
#include <kgenome_budget.h>
#include "../../../info_itab.h"

/* ---- SKIP and PARTIAL rows ---- */
static ADV_UNUSED unsigned g_skips;
static ADV_UNUSED void SKIP(const char *id, const char *what, const char *question)
{
	printf("ROW %-10s SKIP  %s  -- open question for the owner: %s\n", id, what, question);
	g_skips++;
}
static ADV_UNUSED void PARTIAL(const char *missing)
{
	printf("  PARTIAL [%s] not asserted (no carrier in the API): %s\n", g_row ? g_row->id : "-", missing);
}

/* ---- RAW machines ---- */
#define R_CODE  0x400000ull
#define R_DATA  0x600000ull
#define R_STACK 0x7ff00000ull
#define R_TOP   (R_STACK + 0xf000ull)

static ADV_UNUSED struct kgenome_emu *raw_new(unsigned bits, uint64_t max_insn)
{
	struct kgenome_emu_cfg cfg;
	struct kgenome_emu *e;

	memset(&cfg, 0, sizeof cfg);
	cfg.bits = bits;
	cfg.max_insn = max_insn ? max_insn : 1000000u;
	e = kgenome_emu_new(&cfg);
	if (!e)
		return NULL;
	kgenome_emu_map(e, R_CODE, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W | KGENOME_EMU_X);
	kgenome_emu_map(e, R_DATA, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	kgenome_emu_map(e, R_STACK, NULL, 0, 0x10000, KGENOME_EMU_R | KGENOME_EMU_W);
	return e;
}

/* Write the assembled code at R_CODE and run it from there. */
static ADV_UNUSED enum kgenome_emu_stop raw_go(struct kgenome_emu *e, const struct as *a)
{
	kgenome_emu_write(e, R_CODE, a->b, a->n);
	kgenome_emu_set_rip(e, R_CODE);
	kgenome_emu_set_reg(e, KGENOME_EMU_RSP, R_TOP);
	return kgenome_emu_run(e);
}

static ADV_UNUSED uint64_t rd64(struct kgenome_emu *e, uint64_t va)
{
	uint64_t v = 0xdeadbeefdeadbeefull;

	if (!kgenome_emu_read(e, va, &v, 8))
		return 0xdeadbeefdeadbeefull;
	return v;
}
static ADV_UNUSED uint32_t rd32(struct kgenome_emu *e, uint64_t va) { return (uint32_t)rd64(e, va); }

/* exit(0) in the width's convention */
static ADV_UNUSED void EXIT(struct as *a, int c64)
{
	if (c64)
		E(a, 9, 0xb8, 60, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05);
	else
		E(a, 9, 0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80);
}
/* mov [abs32], eax / rax: absolute in both modes (SIB, no base) */
static ADV_UNUSED void ST_EAX(struct as *a, int c64, uint32_t va)
{
	if (c64)
		E(a, 1, 0x48);
	E(a, 3, 0x89, 0x04, 0x25);
	as_u32(a, va);
}
static ADV_UNUSED void ST_REG(struct as *a, int c64, unsigned reg, uint32_t va)        /* mov [va], r (reg 0..7) */
{
	if (c64)
		E(a, 1, 0x48);
	E(a, 3, 0x89, (int)(0x04 | (reg << 3)), 0x25);
	as_u32(a, va);
}
/* pushf; pop eax/rax; mov [va], eax/rax */
static ADV_UNUSED void ST_FLAGS(struct as *a, int c64, uint32_t va)
{
	E(a, 2, 0x9c, 0x58);
	ST_EAX(a, c64, va);
}
/* the Linux syscall instruction of the width */
static ADV_UNUSED void SYSCALL(struct as *a, int c64)
{
	if (c64)
		E(a, 2, 0x0f, 0x05);
	else
		E(a, 2, 0xcd, 0x80);
}
static ADV_UNUSED void MOV_R32(struct as *a, unsigned reg, uint32_t v) { E(a, 1, (int)(0xb8 + reg)); as_u32(a, v); }      /* mov r32, imm (eax..edi) */

#define FL_CF 0x001u
#define FL_PF 0x004u
#define FL_AF 0x010u
#define FL_ZF 0x040u
#define FL_SF 0x080u
#define FL_DF 0x400u
#define FL_OF 0x800u
#define FL_ARITH (FL_CF | FL_PF | FL_AF | FL_ZF | FL_SF | FL_OF)

/* ---- PE runs ---- */
#define P_DATA_OFF 0x20000u     /* PE_DATA_RVA */
/* THE IMAGE BASE OF EVERY PE RUN, both widths: 0x400000, so that an absolute disp32 names the image's data in x86-64 code too (pe_run writes it into a
 * PE32+'s header; a PE32+ based below 4 GiB is a valid image). */
#define EIB 0x400000ull

/* The stub address of a modelled API, as the module images lay them out (emu.h: KGENOME_EMU_WIN_STUB_RVA + slot * KGENOME_EMU_WIN_STUB), or of a name
 * a library only lists (emu_win_names.c: its stub follows the library's modelled ones, in the list's order), 0 when neither has it.
 * (The same arithmetic as tests/unit/caps_pe_fix.h's stub_of_bits, which an engine-free test cannot include.) */
static ADV_UNUSED uint64_t api_addr(const char *name, unsigned bits)
{
	unsigned i, n = kgenome_emu_win_api_count(), m;

	for (i = 0; i < n; i++)
		if (!strcmp(kgenome_emu_win_api_name(i), name))
			return kgenome_emu_win_mod_base(kgenome_emu_win_api_mod(i), bits) + KGENOME_EMU_WIN_STUB_RVA +
			       (uint64_t)kgenome_emu_win_api_slot(i) * KGENOME_EMU_WIN_STUB;
	for (m = 0; m < kgenome_emu_win_mod_count(); m++) {
		const struct kgenome_emu_win_name *w = NULL;
		unsigned first = 0, k, modelled = 0, cnt = kgenome_emu_win_export_names(m, &w, &first);

		for (k = 0; k < cnt; k++) {
			if (strcmp(w[k].name, name))
				continue;
			for (i = 0; i < n; i++)
				modelled += kgenome_emu_win_api_mod(i) == m;
			return kgenome_emu_win_mod_base(m, bits) + KGENOME_EMU_WIN_STUB_RVA + (uint64_t)(modelled + k) * KGENOME_EMU_WIN_STUB;
		}
	}
	return 0;
}
static ADV_UNUSED int api_index(const char *name)
{
	unsigned i, n = kgenome_emu_win_api_count();

	for (i = 0; i < n; i++)
		if (!strcmp(kgenome_emu_win_api_name(i), name))
			return (int)i;
	return -1;
}

/* an argument: a value, or the address of a label of the code (lab > 0) */
struct arg { unsigned lab; uint64_t v; };
#define AV(x) ((struct arg){ 0u, (uint64_t)(x) })
#define AL(l) ((struct arg){ (unsigned)(l), 0u })

/* call `name` through its stub with up to 6 arguments; i386 stdcall/cdecl pushes, x64 rcx rdx r8 r9 + stack + shadow space. The return value is
 * left in eax / rax. For a cdecl i386 callee the caller pops (`cdecl`). */
static ADV_UNUSED void api_call_x(struct as *a, int c64, uint64_t stub, unsigned n, const struct arg *v, int cdecl)
{
	unsigned k;

	if (!c64) {
		for (k = n; k > 0; k--) {
			if (v[k - 1u].lab)
				PUSHL(a, v[k - 1u].lab);
			else {
				E(a, 1, 0x68);
				as_u32(a, (uint32_t)v[k - 1u].v);
			}
		}
		E(a, 1, 0xb8);
		as_u32(a, (uint32_t)stub);
		E(a, 2, 0xff, 0xd0);
		if (cdecl && n)
			E(a, 3, 0x83, 0xc4, (int)(4u * n));
		return;
	}
	E(a, 4, 0x48, 0x83, 0xec, 0x48);                       /* sub rsp, 0x48 */
	for (k = 0; k < n; k++) {
		static const uint8_t mov[4][2] = { { 0x48, 0xb9 }, { 0x48, 0xba }, { 0x49, 0xb8 }, { 0x49, 0xb9 } };

		if (k < 4) {
			E(a, 2, mov[k][0], mov[k][1]);
		} else {
			E(a, 2, 0x48, 0xb8);                    /* mov rax, v; mov [rsp+0x20+8*(k-4)], rax */
		}
		if (v[k].lab)
			as_fix(a, FX_ABS64, v[k].lab, 0);
		else
			as_u64(a, v[k].v);
		if (k >= 4)
			E(a, 5, 0x48, 0x89, 0x44, 0x24, (int)(0x20u + 8u * (k - 4u)));
	}
	E(a, 2, 0x48, 0xb8);
	as_u64(a, stub);
	E(a, 2, 0xff, 0xd0);
	E(a, 4, 0x48, 0x83, 0xc4, 0x48);
}
static ADV_UNUSED void api_call(struct as *a, int c64, const char *name, unsigned n, const struct arg *v)
{
	api_call_x(a, c64, api_addr(name, c64 ? 64u : 32u), n, v, 0);
}
/* ExitProcess(0) */
static ADV_UNUSED void PE_EXIT(struct as *a, int c64)
{
	const struct arg z[1] = { AV(0) };

	api_call(a, c64, "ExitProcess", 1, z);
}

/* A forced run's events for the next pe_run (NULL: an ordinary run). */
static ADV_UNUSED const struct kgenome_emu_events *adv_events;

struct prun {
	uint8_t *img;
	uint32_t n;
	struct kgenome_pe_info info;
	struct kgenome_obj obj;
	struct kgenome_emu *e;
	struct kgenome_emu_unp_report rep;
	enum kgenome_emu_stop stop;
	uint64_t ib;
	int parsed;
};

static ADV_UNUSED void pe_run(struct prun *p, const struct pe_spec *s, uint64_t max_insn)
{
	struct kgenome_emu_unp_pe_req rq;
	struct kgenome_budget bud;

	memset(p, 0, sizeof *p);
	p->img = pe_write(s, &p->n);
	if (s->plus)
		le(p->img + 0x80u + 24u + 24u, EIB, 8);         /* OptionalHeader.ImageBase (PE32+) */
	p->ib = EIB;
	p->parsed = kgenome_pe_image_parse(kof_buf_make(p->img, p->n), itab_pe(&p->info), &p->obj);
	p->obj.file_header = &p->info;
	p->obj.obj_size = p->n;
	if (!p->parsed)
		return;
	memset(&bud, 0, sizeof bud);
	bud.obj_size = p->n;
	bud.max_insn = max_insn ? max_insn : 2000000u;
	memset(&rq, 0, sizeof rq);
	rq.file = p->img;
	rq.n = p->n;
	rq.info = &p->info;
	rq.bud = &bud;
	rq.rep = &p->rep;
	rq.events = adv_events;
	{
		struct kgenome_pe_imptab imp;

		/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
		kgenome_pe_imptab_build_led(kof_buf_make(rq.file, rq.n), rq.info, &imp, NULL);
		rq.imports = &imp;
		p->e = kgenome_emu_unp_run_pe(&rq);
		kgenome_pe_imptab_free(&imp);
	}
	p->stop = p->e ? kgenome_emu_last_stop(p->e) : p->rep.stop;
}

static ADV_UNUSED void pe_free(struct prun *p)
{
	if (p->e)
		kgenome_emu_free(p->e);
	free(p->img);
	memset(p, 0, sizeof *p);
}

/* a PE of one text and a data section of `data_n` zero bytes */
static ADV_UNUSED void pe_simple(struct pe_spec *s, int c64, const struct as *a, uint32_t data_n)
{
	/* As large as the largest .data a row asks for (EMU-K5: 0x10000). It was 0x4000, and pe_write copied data_n bytes out of it: a read past the
	 * array that crashed emu_adv_run under ASLR (SIGSEGV in memmove from k5, 2026-12-01) - a test error, not the engine's. A larger ask is cut. */
	static uint8_t zeros[0x10000];

	memset(s, 0, sizeof *s);
	s->plus = c64;
	s->text = a->b;
	s->text_n = a->n;
	s->entry_rva = PE_TEXT_RVA;
	s->data = zeros;
	s->data_n = data_n ? (data_n > sizeof zeros ? (uint32_t)sizeof zeros : data_n) : 0x1000u;
}

static ADV_UNUSED void pe_say(const struct prun *p)
{
	if (!p->e) {
		printf("    no machine (parsed %d, refused %u, why %d)\n", p->parsed, (unsigned)p->rep.refused, (int)p->rep.why);
		return;
	}
	printf("    stop %s detail '%s' insn %llu rip %#llx returned %d events %u\n", kgenome_emu_stop_name(p->stop),
	       kgenome_emu_stop_detail(p->e) ? kgenome_emu_stop_detail(p->e) : "", (unsigned long long)kgenome_emu_insn_count(p->e),
	       (unsigned long long)kgenome_emu_get_rip(p->e), p->rep.returned, kgenome_emu_win_event_count(p->e));
}

/* ---- ELF runs ---- */
struct erun {
	uint8_t *img;
	uint32_t n;
	struct kgenome_elf_info info;
	struct kgenome_obj obj;
	struct kgenome_emu *e;
	struct kgenome_emu_unp_report rep;
	enum kgenome_emu_stop stop;
};

static ADV_UNUSED void elf_run(struct erun *r, const struct elf_spec *s, uint64_t max_insn)
{
	struct kgenome_budget bud;

	memset(r, 0, sizeof *r);
	r->img = elf_write(s, &r->n);
	if (!kgenome_elf_image_parse(kof_buf_make(r->img, r->n), itab_elf(&r->info), &r->obj))
		return;
	r->obj.file_header = &r->info;
	r->obj.obj_size = r->n;
	memset(&bud, 0, sizeof bud);
	bud.obj_size = r->n;
	bud.max_insn = max_insn ? max_insn : 2000000u;
	r->e = kgenome_emu_unp_run(r->img, r->n, &r->info, &bud, &r->rep);
	r->stop = r->e ? kgenome_emu_last_stop(r->e) : r->rep.stop;
}

static ADV_UNUSED void elf_free(struct erun *r)
{
	if (r->e)
		kgenome_emu_free(r->e);
	free(r->img);
	memset(r, 0, sizeof *r);
}

/* does any written run or snapshot hold `nd` */
static ADV_UNUSED int mem_has(struct kgenome_emu *e, const uint8_t *nd, unsigned m, int snapshots)
{
	uint32_t it = 0;
	uint64_t va, len, i;
	const uint8_t *b;

	while (snapshots ? kgenome_emu_next_snapshot(e, &it, &va, &b, &len) : kgenome_emu_next_written(e, &it, &va, &b, &len))
		for (i = 0; i + m <= len; i++)
			if (!memcmp(b + i, nd, m))
				return 1;
	return 0;
}

#endif /* KGENOME_TESTS_EMU_ADV_KIT_H */
