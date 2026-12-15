/*
 * emu_libc - a dynamically linked ELF's imports are answered by the run (emu_lin_libc.c).
 *
 * The red case (owner, 2026-12-15, sample 513b2dbf..., a C shellcode loader): _start calls __libc_start_main through its
 * GOT slot, which nobody filled, so the run jumped to 0 and ended UNSUPPORTED before main. The writer below is a minimal
 * ELF64 x86-64 ET_EXEC with PT_INTERP: _start calls __libc_start_main(main, argc, argv); main calls puts (an import with
 * no model) and returns 7. The run must reach main, see puts said as unmodelled, and end at exit(7).
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <kgenome.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/elf_types.h>
#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>
#include "../../info_itab.h"

static int fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static void w16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { unsigned i; for (i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8u * i)); }
static void w64(uint8_t *p, uint64_t v) { unsigned i; for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8u * i)); }

#define BASE   0x400000u
#define O_INTERP 0xb0u
#define O_START  0xd0u
#define O_MAIN   0x100u
#define O_GOT    0x120u          /* three slots: __libc_start_main, puts, __gmon_start__ */
#define O_DSYM   0x138u          /* 4 Elf64_Sym */
#define O_DSTR   0x198u
#define O_RELA   0x1c0u          /* 3 Elf64_Rela */
#define O_SHSTR  0x208u
#define O_SH     0x240u
#define N_SH     6u
#define FILE_N   (O_SH + N_SH * 64u)

static uint8_t img[FILE_N];

static void build(int import_main)
{
	static const char interp[] = "/lib64/ld-linux-x86-64.so.2";
	static const char dynstr[] = "\0__libc_start_main\0puts\0__gmon_start__";
	static const char shstr[] = "\0.text\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab";
	/* _start: lea rdi,[main]; mov rsi,[rsp]; lea rdx,[rsp+8]; call [GOT0]; hlt */
	static const uint8_t start[] = { 0x48, 0x8d, 0x3d, 0x29, 0, 0, 0, 0x48, 0x8b, 0x34, 0x24, 0x48, 0x8d, 0x54, 0x24, 0x08,
					 0xff, 0x15, 0x3a, 0, 0, 0, 0xf4 };
	/* main: call [GOT1] (puts); mov eax, 7; ret */
	static const uint8_t mainc[] = { 0xff, 0x15, 0x22, 0, 0, 0, 0xb8, 7, 0, 0, 0, 0xc3 };
	struct { uint32_t name, type; uint64_t flags; uint32_t off, size, link, info, ent; } s[N_SH];
	uint8_t *b = img, *p;
	unsigned i;

	memset(img, 0, sizeof img);
	b[0] = 0x7f; b[1] = 'E'; b[2] = 'L'; b[3] = 'F'; b[4] = 2; b[5] = 1; b[6] = 1;
	w16(b + 16, 2);                       /* ET_EXEC */
	w16(b + 18, 62);
	w32(b + 20, 1);
	w64(b + 24, BASE + O_START);
	w64(b + 32, 0x40u);
	w64(b + 40, O_SH);
	w16(b + 52, 64); w16(b + 54, 56); w16(b + 56, 2);
	w16(b + 58, 64); w16(b + 60, N_SH); w16(b + 62, 5);
	p = b + 0x40;                         /* PT_INTERP */
	w32(p, 3); w32(p + 4, 4); w64(p + 8, O_INTERP); w64(p + 16, BASE + O_INTERP); w64(p + 24, BASE + O_INTERP);
	w64(p + 32, sizeof interp); w64(p + 40, sizeof interp); w64(p + 48, 1);
	p = b + 0x40 + 56;                    /* PT_LOAD, the whole file, RWX */
	w32(p, 1); w32(p + 4, 7); w64(p + 8, 0); w64(p + 16, BASE); w64(p + 24, BASE);
	w64(p + 32, FILE_N); w64(p + 40, FILE_N); w64(p + 48, 0x1000);
	memcpy(b + O_INTERP, interp, sizeof interp);
	memcpy(b + O_START, start, sizeof start);
	memcpy(b + O_MAIN, mainc, sizeof mainc);
	p = b + O_DSYM + 24u;                 /* 1: __libc_start_main, 2: puts; both undefined functions */
	w32(p, 1); p[4] = 0x12;
	p = b + O_DSYM + 48u;
	w32(p, 19); p[4] = 0x12;
	p = b + O_DSYM + 72u;                 /* 3: __gmon_start__, a weak hook glibc does not define */
	w32(p, 24); p[4] = 0x20;
	memcpy(b + O_DSTR, dynstr, sizeof dynstr);
	p = b + O_RELA;
	w64(p, BASE + O_GOT); w64(p + 8, ((uint64_t)1 << 32) | (import_main ? 7u : 0u));
	p = b + O_RELA + 24u;
	w64(p, BASE + O_GOT + 8u); w64(p + 8, ((uint64_t)2 << 32) | 7u);
	p = b + O_RELA + 48u;
	w64(p, BASE + O_GOT + 16u); w64(p + 8, ((uint64_t)3 << 32) | 6u);      /* GLOB_DAT */
	memcpy(b + O_SHSTR, shstr, sizeof shstr);
	memset(s, 0, sizeof s);
	s[1].name = 1;  s[1].type = 1;  s[1].flags = 6;    s[1].off = O_START; s[1].size = O_GOT - O_START;
	s[2].name = 7;  s[2].type = 11; s[2].flags = 2;    s[2].off = O_DSYM;  s[2].size = 4u * 24u; s[2].link = 3; s[2].info = 1; s[2].ent = 24;
	s[3].name = 15; s[3].type = 3;  s[3].flags = 2;    s[3].off = O_DSTR;  s[3].size = (uint32_t)sizeof dynstr;
	s[4].name = 23; s[4].type = 4;  s[4].flags = 0x42; s[4].off = O_RELA;  s[4].size = 3u * 24u; s[4].link = 2; s[4].ent = 24;
	s[5].name = 33; s[5].type = 3;                     s[5].off = O_SHSTR; s[5].size = (uint32_t)sizeof shstr;
	for (i = 0; i < N_SH; i++) {
		uint8_t *h = b + O_SH + i * 64u;

		w32(h, s[i].name); w32(h + 4, s[i].type); w64(h + 8, s[i].flags);
		w64(h + 16, s[i].off ? BASE + s[i].off : 0); w64(h + 24, s[i].off); w64(h + 32, s[i].size);
		w32(h + 40, s[i].link); w32(h + 44, s[i].info); w64(h + 48, 8); w64(h + 56, s[i].ent);
	}
}

struct seen {
	unsigned n_leave;
	char name[4][24];
	uint32_t abi[4], model[4];
	uint64_t arg0[4];
	int stopped[4];
	uint64_t got[3];                /* the slots after the run */
};

static void on_obs(void *user, const struct kgenome_emu_obs_ev *ev)
{
	struct seen *S = user;

	if (ev->kind != KGENOME_EMU_OBS_CALL || ev->phase != KGENOME_EMU_OBS_LEAVE || S->n_leave >= 4)
		return;
	/* a modelled import has a static name; any other is the record's text, said by C_CALLEE */
	snprintf(S->name[S->n_leave], sizeof S->name[0], "%s",
		 ev->name ? ev->name : (ev->flags & KGENOME_EMU_OBS_C_CALLEE) && ev->text ? ev->text : "");
	S->abi[S->n_leave] = ev->abi;
	S->model[S->n_leave] = ev->model;
	S->arg0[S->n_leave] = ev->arg[0];
	S->stopped[S->n_leave] = ev->stopped;
	S->n_leave++;
}

static enum kgenome_emu_stop run(struct seen *S)
{
	static struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_budget bud;
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu_observer ob;
	struct kgenome_emu *e;
	enum kgenome_emu_stop st;

	memset(S, 0, sizeof *S);
	memset(&o, 0, sizeof o);
	memset(&ei, 0, sizeof ei);
	CK(kgenome_elf_image_parse(kof_buf_make(img, FILE_N), itab_elf(&ei), &o));
	CK(kgenome_elf_kind_interp(ei.kind));
	kgenome_budget_default(&bud, FILE_N, FILE_N);
	e = kgenome_emu_unp_build(img, FILE_N, &ei, &bud, &rep);
	CK(e != NULL);
	if (!e)
		return KGENOME_EMU_STOP_FAULT;
	memset(&ob, 0, sizeof ob);
	ob.size = sizeof ob;
	ob.fn = on_obs;
	ob.user = S;
	kgenome_emu_set_observer(e, &ob);
	e = kgenome_emu_unp_go(e, &rep);
	st = rep.stop;
	CK(kgenome_emu_read(e, BASE + O_GOT, S->got, sizeof S->got));
	kgenome_emu_free(e);
	return st;
}

int main(void)
{
	struct seen S;
	enum kgenome_emu_stop st;

	/* the loader shape: __libc_start_main runs main, main's import answers, main's return is exit(7) */
	build(1);
	st = run(&S);
	CK(st == KGENOME_EMU_STOP_EXIT);
	CK(S.n_leave == 3);
	CK(!strcmp(S.name[0], "__libc_start_main") && S.abi[0] == KGENOME_EMU_OBS_ABI_LIBC && S.model[0] == KGENOME_EMU_OBS_MODELLED &&
	   S.arg0[0] == BASE + O_MAIN);
	CK(!strcmp(S.name[1], "puts") && S.abi[1] == KGENOME_EMU_OBS_ABI_LIBC && S.model[1] == KGENOME_EMU_OBS_UNMODELLED);
	CK(!strcmp(S.name[2], "exit") && S.arg0[2] == 7u && S.stopped[2]);
	/* the two imports point at two stubs; the weak hook stays 0, as on a system whose libc does not define it */
	CK(S.got[0] && S.got[1] && S.got[0] != S.got[1] && S.got[2] == 0);

	/* a slot with no GOT-filling relocation is not touched: __libc_start_main's slot stays 0, the call goes nowhere */
	build(0);
	st = run(&S);
	CK(st != KGENOME_EMU_STOP_EXIT && S.n_leave == 0);

	printf("emu_libc: %s\n", fails ? "FAIL" : "ok");
	return fails != 0;
}
