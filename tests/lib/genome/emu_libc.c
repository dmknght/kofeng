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

/*
 * THE MODELS (emu_lin_libc_model.c, owner 2026-12-15 "Cần bổ sung thêm stub"), one of each kind, in a second writer whose main
 * calls its imports in order: strlen("hello") 5 (MEM); malloc(16) a block, memcpy into it answers its destination (HEAP, MEM);
 * getpid the system call's answer (SYS); pthread_once twice runs its routine once (CODE: the flag is 1, not 2); printf answers
 * the length of the text it expands to (OUT, emu_lin_libc_fmt.c); mount, a system call's name (the SYS rule) the chain has
 * no answer for, is the emulator's lack: 0 and
 * unmodelled, not ENOSYS; read into an unmapped buffer is -1 and errno EFAULT, read through __errno_location (SYS, the libc
 * convention); std::string::_M_create gives a block (HEAP); write(1, "hello", 5) answers its count, the arguments carried (SYS); then main returns 7 and the run ends at exit(7).
 */
#define M_GOT   0x300u
#define M_DSYM  0x380u
#define M_DSTR  0x520u
#define M_RELA  0x620u
#define M_SHSTR 0x7a0u
#define M_SH    0x7e0u
#define M_DATA  0x980u          /* "hello", the once word, the flag, the routine */
#define M_N     (M_SH + N_SH * 64u)
#define M_FILE  0x1000u

static const char *const m_imp[] = { "__libc_start_main", "strlen", "malloc", "memcpy", "getpid", "pthread_once", "printf",
				     "mount", "__errno_location", "write", "read",
				     "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm" };
#define M_IMP ((unsigned)(sizeof m_imp / sizeof m_imp[0]))
static uint8_t mimg[M_FILE];

static unsigned m_call(uint8_t *c, unsigned at, unsigned slot)       /* call [rip + GOT slot] */
{
	c[at] = 0xff; c[at + 1u] = 0x15;
	w32(c + at + 2u, (uint32_t)(M_GOT + 8u * slot - (O_MAIN + at + 6u)));
	return at + 6u;
}

static unsigned m_imm(uint8_t *c, unsigned at, uint8_t op, uint32_t v)
{
	c[at] = op;
	w32(c + at + 1u, v);
	return at + 5u;
}

/* main of the models' writer, and its data */
static void models_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA, ONCE = S + 0x10u, FLAG = S + 0x14u, FN = S + 0x20u, FMT = S + 0x40u;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S); at = m_call(c, at, 1);                                  /* strlen("hello") */
	at = m_imm(c, at, 0xbf, 16); at = m_call(c, at, 2);                                 /* malloc(16) */
	c[at++] = 0x48; c[at++] = 0x89; c[at++] = 0xc7;                                     /* mov rdi, rax */
	at = m_imm(c, at, 0xbe, S); at = m_imm(c, at, 0xba, 6); at = m_call(c, at, 3);      /* memcpy(block, "hello", 6) */
	at = m_call(c, at, 4);                                                              /* getpid() */
	at = m_imm(c, at, 0xbf, ONCE); at = m_imm(c, at, 0xbe, FN); at = m_call(c, at, 5);  /* pthread_once(&once, fn) */
	at = m_imm(c, at, 0xbf, ONCE); at = m_imm(c, at, 0xbe, FN); at = m_call(c, at, 5);  /* again: fn does not run */
	at = m_imm(c, at, 0xbf, FMT); at = m_imm(c, at, 0xbe, 3); at = m_call(c, at, 6);    /* printf("%d items\n", 3) */
	at = m_imm(c, at, 0xbf, S); at = m_call(c, at, 7);                                  /* mount("hello"): no answer here */
	at = m_imm(c, at, 0xbf, 3); at = m_imm(c, at, 0xbe, 0x70000000u); at = m_imm(c, at, 0xba, 4);
	at = m_call(c, at, 10);                                                             /* read(3, unmapped, 4): -1, EFAULT */
	at = m_call(c, at, 8);                                                              /* __errno_location() */
	at = m_imm(c, at, 0xbf, 1); at = m_imm(c, at, 0xbe, S); at = m_imm(c, at, 0xba, 5); at = m_call(c, at, 9); /* write(1, "hello", 5) */
	at = m_imm(c, at, 0xbe, S + 0x18u); at = m_call(c, at, 11);                         /* std::string::_M_create(?, &cap=16, 0) */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;                                         /* return 7 */
	memcpy(b + M_DATA, "hello", 6);
	b[M_DATA + 0x18u] = 16;                                                             /* the capacity _M_create is asked for */
	b[M_DATA + 0x20u] = 0x83; b[M_DATA + 0x21u] = 0x04; b[M_DATA + 0x22u] = 0x25;       /* fn: add dword [FLAG], 1; ret */
	w32(b + M_DATA + 0x23u, FLAG); b[M_DATA + 0x27u] = 1; b[M_DATA + 0x28u] = 0xc3;
	memcpy(b + M_DATA + 0x40u, "%d items\n", 10);
}

/* An x86-64 dynamic ELF whose imports are `imp` (GOT slot k is imp[k]; a name written "=name" is a DATA import, .dynsym OBJECT) and
 * whose main and data `fill` writes. */
static int w_init;              /* build_writer: add a PT_DYNAMIC whose DT_INIT_ARRAY names one function (a ret), ld.so's init run */
#define M_DYN   0xe00u          /* the dynamic table, the init array, the init function, the moved program headers */
#define M_INITA 0xe40u
#define M_INITF 0xe50u
#define M_PHX   0xf00u

static void build_writer(const char *const *imp, unsigned n_imp, void (*fill)(uint8_t *b))
{
	static const char interp[] = "/lib64/ld-linux-x86-64.so.2";
	static const char shstr[] = "\0.text\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab";
	uint8_t *b = mimg, *p;
	unsigned i, so = 1;
	char *dstr = (char *)mimg + M_DSTR;
	struct { uint32_t name, type; uint64_t flags; uint32_t off, size, link, info, ent; } sh[N_SH];

	memset(mimg, 0, sizeof mimg);
	b[0] = 0x7f; b[1] = 'E'; b[2] = 'L'; b[3] = 'F'; b[4] = 2; b[5] = 1; b[6] = 1;
	w16(b + 16, 2); w16(b + 18, 62); w32(b + 20, 1);
	w64(b + 24, BASE + O_START); w64(b + 32, 0x40u); w64(b + 40, M_SH);
	w16(b + 52, 64); w16(b + 54, 56); w16(b + 56, 2); w16(b + 58, 64); w16(b + 60, N_SH); w16(b + 62, 5);
	p = b + 0x40;
	w32(p, 3); w32(p + 4, 4); w64(p + 8, O_INTERP); w64(p + 16, BASE + O_INTERP); w64(p + 24, BASE + O_INTERP);
	w64(p + 32, sizeof interp); w64(p + 40, sizeof interp); w64(p + 48, 1);
	p = b + 0x40 + 56;
	w32(p, 1); w32(p + 4, 7); w64(p + 8, 0); w64(p + 16, BASE); w64(p + 24, BASE);
	w64(p + 32, M_FILE); w64(p + 40, M_FILE); w64(p + 48, 0x1000);
	memcpy(b + O_INTERP, interp, sizeof interp);
	{       /* _start: lea rdi,[main]; mov rsi,[rsp]; lea rdx,[rsp+8]; call [GOT0]; hlt */
		static const uint8_t st[] = { 0x48, 0x8d, 0x3d, 0x29, 0, 0, 0, 0x48, 0x8b, 0x34, 0x24, 0x48, 0x8d, 0x54, 0x24, 0x08 };

		memcpy(b + O_START, st, sizeof st);
		b[O_START + 16u] = 0xff; b[O_START + 17u] = 0x15;
		w32(b + O_START + 18u, (uint32_t)(M_GOT - (O_START + 22u)));
		b[O_START + 22u] = 0xf4;
	}
	fill(b);
	if (w_init) {                   /* the headers move to M_PHX, a third is PT_DYNAMIC */
		memcpy(b + M_PHX, b + 0x40, 2u * 56u);
		p = b + M_PHX + 2u * 56u;
		w32(p, 2); w32(p + 4, 4); w64(p + 8, M_DYN); w64(p + 16, BASE + M_DYN); w64(p + 24, BASE + M_DYN);
		w64(p + 32, 48); w64(p + 40, 48); w64(p + 48, 8);
		w64(b + 32, M_PHX); w16(b + 56, 3);
		w64(b + M_DYN, 25); w64(b + M_DYN + 8, BASE + M_INITA);           /* DT_INIT_ARRAY */
		w64(b + M_DYN + 16, 27); w64(b + M_DYN + 24, 8);                  /* DT_INIT_ARRAYSZ */
		w64(b + M_INITA, BASE + M_INITF);
		b[M_INITF] = 0xc3;
	}
	for (i = 0; i < n_imp; i++) {   /* symbol i+1, its GOT slot i, a JUMP_SLOT */
		const int data = imp[i][0] == '=';
		const size_t n = strlen(imp[i] + data) + 1u;

		memcpy(dstr + so, imp[i] + data, n);
		p = b + M_DSYM + 24u * (i + 1u);
		w32(p, so); p[4] = data ? 0x11 : 0x12;
		so += (unsigned)n;
		p = b + M_RELA + 24u * i;
		w64(p, BASE + M_GOT + 8u * i); w64(p + 8, ((uint64_t)(i + 1u) << 32) | 7u);
	}
	memcpy(b + M_SHSTR, shstr, sizeof shstr);
	memset(sh, 0, sizeof sh);
	sh[1].name = 1;  sh[1].type = 1;  sh[1].flags = 6;    sh[1].off = O_START; sh[1].size = M_GOT - O_START;
	sh[2].name = 7;  sh[2].type = 11; sh[2].flags = 2;    sh[2].off = M_DSYM;  sh[2].size = (n_imp + 1u) * 24u; sh[2].link = 3; sh[2].info = 1; sh[2].ent = 24;
	sh[3].name = 15; sh[3].type = 3;  sh[3].flags = 2;    sh[3].off = M_DSTR;  sh[3].size = so;
	sh[4].name = 23; sh[4].type = 4;  sh[4].flags = 0x42; sh[4].off = M_RELA;  sh[4].size = n_imp * 24u; sh[4].link = 2; sh[4].ent = 24;
	sh[5].name = 33; sh[5].type = 3;                      sh[5].off = M_SHSTR; sh[5].size = (uint32_t)sizeof shstr;
	for (i = 0; i < N_SH; i++) {
		uint8_t *h = b + M_SH + i * 64u;

		w32(h, sh[i].name); w32(h + 4, sh[i].type); w64(h + 8, sh[i].flags);
		w64(h + 16, sh[i].off ? BASE + sh[i].off : 0); w64(h + 24, sh[i].off); w64(h + 32, sh[i].size);
		w32(h + 40, sh[i].link); w32(h + 44, sh[i].info); w64(h + 48, 8); w64(h + 56, sh[i].ent);
	}
}

/*
 * THE THREADS (owner, 2026-12-16 "bổ sung ... những cái liên quan pthread"): one thread, so what a call answers is what a lone
 * thread is told. pthread_key_create gives distinct keys, setspecific/getspecific keep a value per key (an unset key is NULL, a
 * key never made is EINVAL), pthread_attr_getstacksize is glibc's default 8 MiB, pthread_cond_timedwait times out (ETIMEDOUT:
 * nothing signals), pthread_self is a thread, an attribute object's init is 0, pthread_join gives the thread's value NULL.
 * And gettext (owner, 2026-12-16 "thêm gettext"): no catalog, so the text asked for is the text given - gettext answers its
 * msgid, ngettext the plural form for n != 1.
 */
static const char *const t_imp[] = { "__libc_start_main", "pthread_key_create", "pthread_setspecific", "pthread_getspecific",
				     "pthread_attr_getstacksize", "pthread_cond_timedwait", "pthread_self", "pthread_mutexattr_init",
				     "pthread_join", "gettext", "ngettext" };
#define T_IMP ((unsigned)(sizeof t_imp / sizeof t_imp[0]))

static unsigned m_mov_edi_mem(uint8_t *c, unsigned at, uint32_t va)  /* mov edi, [va] */
{
	c[at] = 0x8b; c[at + 1u] = 0x3c; c[at + 2u] = 0x25;
	w32(c + at + 3u, va);
	return at + 7u;
}

static void threads_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA, K1 = S, K2 = S + 4u, SZ = S + 8u, RV = S + 0x10u, OBJ = S + 0x40u;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, K1); at = m_imm(c, at, 0xbe, 0); at = m_call(c, at, 1);     /* pthread_key_create(&k1, 0) */
	at = m_imm(c, at, 0xbf, K2); at = m_imm(c, at, 0xbe, 0); at = m_call(c, at, 1);     /* pthread_key_create(&k2, 0) */
	at = m_mov_edi_mem(c, at, K1); at = m_imm(c, at, 0xbe, 0x1234); at = m_call(c, at, 2);   /* setspecific(k1, 0x1234) */
	at = m_mov_edi_mem(c, at, K1); at = m_call(c, at, 3);                               /* getspecific(k1) */
	at = m_mov_edi_mem(c, at, K2); at = m_call(c, at, 3);                               /* getspecific(k2): unset */
	at = m_imm(c, at, 0xbf, OBJ); at = m_imm(c, at, 0xbe, SZ); at = m_call(c, at, 4);   /* attr_getstacksize(attr, &sz) */
	at = m_imm(c, at, 0xbf, OBJ); at = m_imm(c, at, 0xbe, OBJ + 0x40u); at = m_imm(c, at, 0xba, OBJ + 0x80u);
	at = m_call(c, at, 5);                                                              /* cond_timedwait(c, m, ts) */
	at = m_call(c, at, 6);                                                              /* pthread_self() */
	at = m_imm(c, at, 0xbf, OBJ); at = m_call(c, at, 7);                                /* mutexattr_init(a) */
	at = m_imm(c, at, 0xbf, 1); at = m_imm(c, at, 0xbe, RV); at = m_call(c, at, 8);     /* pthread_join(1, &rv) */
	at = m_imm(c, at, 0xbf, 999999u); at = m_imm(c, at, 0xbe, 1); at = m_call(c, at, 2);     /* setspecific(no key, 1) */
	at = m_imm(c, at, 0xbf, S + 0x20u); at = m_call(c, at, 9);                          /* gettext("one") */
	at = m_imm(c, at, 0xbf, S + 0x20u); at = m_imm(c, at, 0xbe, S + 0x28u); at = m_imm(c, at, 0xba, 2);
	at = m_call(c, at, 10);                                                             /* ngettext("one", "many", 2) */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;                                         /* return 7 */
	memset(b + M_DATA, 0xee, 0x20u);                                                    /* the answers must be written */
	memcpy(b + M_DATA + 0x20u, "one", 4); memcpy(b + M_DATA + 0x28u, "many", 5);
}

/*
 * THE RULES and the state calls (owner, 2026-12-16 "hỗ trợ nhiều hàm hơn nhưng không phải bổ sung manually", then "bổ sung
 * thêm các stub kia"): pipe has no model and is answered as the system call of its name (SYS rule: the descriptors written);
 * __strcpy_chk is strcpy (AS rule); a C++ destructor answers nothing and is modelled (DTOR rule); mount is a system call's
 * name the chain cannot answer (unmodelled, 0); brk is a system call's name whose libc function differs (no rule: unmodelled);
 * setsid, unlink and umask are answered by the chain now (emu_sys_state.c: the session id 1, success, the mask before 022).
 */
static const char *const r_imp[] = { "__libc_start_main", "pipe", "__strcpy_chk", "_ZNSt9bad_allocD2Ev", "mount", "brk",
				     "setsid", "unlink", "umask" };
#define R_IMP ((unsigned)(sizeof r_imp / sizeof r_imp[0]))

static void rules_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_call(c, at, 1);                       /* pipe(fds) */
	at = m_imm(c, at, 0xbf, S + 0x40u); at = m_imm(c, at, 0xbe, S + 0x20u); at = m_imm(c, at, 0xba, 16);
	at = m_call(c, at, 2);                                                             /* __strcpy_chk(d, "abc", 16) */
	at = m_imm(c, at, 0xbf, S); at = m_call(c, at, 3);                                 /* ~bad_alloc(this) */
	at = m_imm(c, at, 0xbf, S + 0x20u); at = m_call(c, at, 4);                         /* mount(...) */
	at = m_imm(c, at, 0xbf, 0); at = m_call(c, at, 5);                                 /* brk(0) */
	at = m_call(c, at, 6);                                                             /* setsid() */
	at = m_imm(c, at, 0xbf, S + 0x20u); at = m_call(c, at, 7);                         /* unlink("abc") */
	at = m_imm(c, at, 0xbf, 0); at = m_call(c, at, 8);                                 /* umask(0) */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x200u);
	memcpy(b + M_DATA + 0x20u, "abc", 4);
}

/*
 * THE STRING AND NUMBER MODELS: stpcpy answers the end, strncpy pads with zeros to n, memcmp and strncmp compare, tolower,
 * strtoul with base 0 reads a 0x prefix and says where it stopped, atoi reads a sign, dirname and __xpg_basename cut the path
 * in place, sysconf says one CPU, getlogin_r writes "user", inet_addr and htons are the network helpers, getpagesize answers
 * sysconf's page size (4096). Then THE THREAD BLOCK ld.so gives an x86-64 process (EMU-TCB64, red first: the run had fs base 0
 * and libgcc's __stack_split_initialize, `mov %rax,%fs:0x70`, faulted at address 0x70 - sample 40c849f4): fs:0x10 is the
 * block's own address, fs:0x70 takes a write, fs:0x28 holds a stack guard whose low byte is 0, fs:-8 is static TLS room.
 * And A DATA IMPORT (EMU-DATA-IMPORT, red first, the same sample's next fault): gccgo's main does `movb $0,(GOT[runtime_isarchive])`;
 * the slot held a stub's address (read-only code) and the write faulted. A .dynsym OBJECT gets a zeroed writable cell: the
 * program reads its slot, writes 0x5c through it and reads it back.
 */
static const char *const x_imp[] = { "__libc_start_main", "stpcpy", "strncpy", "memcmp", "strncmp", "tolower", "strtoul", "atoi",
				     "dirname", "__xpg_basename", "sysconf", "getlogin_r", "inet_addr", "htons", "getpagesize", "=runtime_isarchive" };
#define X_IMP ((unsigned)(sizeof x_imp / sizeof x_imp[0]))

static void strs_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S); at = m_call(c, at, 1);               /* stpcpy */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, S); at = m_imm(c, at, 0xba, 8); at = m_call(c, at, 2);
	at = m_imm(c, at, 0xbf, S); at = m_imm(c, at, 0xbe, S + 0x10u); at = m_imm(c, at, 0xba, 4); at = m_call(c, at, 3);
	at = m_imm(c, at, 0xbf, S); at = m_imm(c, at, 0xbe, S + 0x10u); at = m_imm(c, at, 0xba, 3); at = m_call(c, at, 4);
	at = m_imm(c, at, 0xbf, 'Q'); at = m_call(c, at, 5);                                                  /* tolower */
	at = m_imm(c, at, 0xbf, S + 0x20u); at = m_imm(c, at, 0xbe, S + 0x140u); at = m_imm(c, at, 0xba, 0); at = m_call(c, at, 6);
	at = m_imm(c, at, 0xbf, S + 0x30u); at = m_call(c, at, 7);                                            /* atoi */
	at = m_imm(c, at, 0xbf, S + 0x50u); at = m_call(c, at, 8);                                            /* dirname */
	at = m_imm(c, at, 0xbf, S + 0x60u); at = m_call(c, at, 9);                                            /* __xpg_basename */
	at = m_imm(c, at, 0xbf, 84); at = m_call(c, at, 10);                                                  /* sysconf(NPROC_ONLN) */
	at = m_imm(c, at, 0xbf, S + 0x160u); at = m_imm(c, at, 0xbe, 32); at = m_call(c, at, 11);             /* getlogin_r */
	at = m_imm(c, at, 0xbf, S + 0x70u); at = m_call(c, at, 12);                                           /* inet_addr */
	at = m_imm(c, at, 0xbf, 0x1234); at = m_call(c, at, 13);                                              /* htons */
	at = m_call(c, at, 14);                                                                               /* getpagesize */
	{
		static const uint8_t ld_self[] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0x10, 0, 0, 0 },     /* mov rax, fs:[0x10] */
				     st_ss[] = { 0x64, 0x48, 0x89, 0x04, 0x25, 0x70, 0, 0, 0 },       /* mov fs:[0x70], rax */
				     ld_ss[] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0x70, 0, 0, 0 },
				     ld_guard[] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0 },
				     ld_tls[] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff }, /* mov rax, fs:[-8] */
				     st_rax[] = { 0x48, 0x89, 0x04, 0x25 };

		memcpy(c + at, ld_self, 9); at += 9; memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1a0u); at += 4;
		memcpy(c + at, st_ss, 9); at += 9; memcpy(c + at, ld_ss, 9); at += 9;
		memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1a8u); at += 4;
		memcpy(c + at, ld_guard, 9); at += 9; memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1b0u); at += 4;
		memcpy(c + at, ld_tls, 9); at += 9; memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1b8u); at += 4;
	}
	{
		static const uint8_t ld_got[] = { 0x48, 0x8b, 0x04, 0x25 }, st_rax[] = { 0x48, 0x89, 0x04, 0x25 },
				     wr[] = { 0xc6, 0x00, 0x5c }, rd[] = { 0x0f, 0xb6, 0x08 }, st_rcx[] = { 0x48, 0x89, 0x0c, 0x25 };

		memcpy(c + at, ld_got, 4); at += 4; w32(c + at, BASE + M_GOT + 8u * 15u); at += 4;   /* mov rax, [GOT 15] */
		memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1c0u); at += 4;
		memcpy(c + at, wr, 3); at += 3; memcpy(c + at, rd, 3); at += 3;                     /* mov byte [rax], 0x5c; movzx ecx, [rax] */
		memcpy(c + at, st_rcx, 4); at += 4; w32(c + at, S + 0x1c8u); at += 4;
	}
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x200u);
	memcpy(b + M_DATA, "hello", 6);
	memcpy(b + M_DATA + 0x10u, "help", 5);
	memcpy(b + M_DATA + 0x20u, "  0x1fZ", 8);
	memcpy(b + M_DATA + 0x30u, "-42abc", 7);
	memcpy(b + M_DATA + 0x50u, "/usr/lib/", 10);
	memcpy(b + M_DATA + 0x60u, "/a/bcd//", 9);
	memcpy(b + M_DATA + 0x70u, "10.1.2.3", 9);
}

/*
 * THE LAST ROUND OF NAMES (owner, 2026-12-16: the [unmodelled] rows of 255 runs, build/release/bin/logs): strcat appends,
 * strnlen stops at its bound, strchr and strrchr find the first and the last, strcasecmp ignores case, mkdtemp fills the six X,
 * getcwd(NULL, 0) allocates, setlocale answers a locale, __ctype_b_loc's table classes 'A' as glibc does (upper alpha xdigit
 * print graph alnum: 0xd508; '7' digit xdigit print graph alnum: 0xd808), rand after srand(7) is the POSIX generator's first
 * value, syscall(SYS_getcwd, buf, 64) passes its arguments on ("/tmp", 5), getopt_long
 * finds no option (-1), SSLeay is a version OpenSSL 1.0.2 says. Written after the code, so mutants stand for the red run.
 */
static const char *const z_imp[] = { "__libc_start_main", "strcat", "strnlen", "strchr", "strrchr", "strcasecmp", "mkdtemp",
				     "getcwd", "setlocale", "__ctype_b_loc", "srand", "rand", "syscall", "getopt_long", "SSLeay" };
#define Z_IMP ((unsigned)(sizeof z_imp / sizeof z_imp[0]))

static void last_fill(uint8_t *b)
{
	static const uint8_t deref[] = { 0x48, 0x8b, 0x00 }, cls[] = { 0x0f, 0xb7, 0x80 }, st_rax[] = { 0x48, 0x89, 0x04, 0x25 },
			     keep[] = { 0x48, 0x89, 0xc3 }, cls7[] = { 0x0f, 0xb7, 0x83 };
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S + 0x110u); at = m_call(c, at, 1);      /* strcat */
	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, 3); at = m_call(c, at, 2);                /* strnlen 3 */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, '/'); at = m_call(c, at, 3);              /* strchr */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, '/'); at = m_call(c, at, 4);              /* strrchr */
	at = m_imm(c, at, 0xbf, S + 0x130u); at = m_imm(c, at, 0xbe, S + 0x138u); at = m_call(c, at, 5);      /* strcasecmp */
	at = m_imm(c, at, 0xbf, S + 0x140u); at = m_call(c, at, 6);                                            /* mkdtemp */
	at = m_imm(c, at, 0xbf, 0); at = m_imm(c, at, 0xbe, 0); at = m_call(c, at, 7);                         /* getcwd(NULL, 0) */
	at = m_imm(c, at, 0xbf, 6); at = m_imm(c, at, 0xbe, S + 0x150u); at = m_call(c, at, 8);                /* setlocale(LC_ALL, "") */
	at = m_call(c, at, 9);                                                                                 /* __ctype_b_loc */
	memcpy(c + at, deref, 3); at += 3; memcpy(c + at, keep, 3); at += 3;                                    /* rbx = *p */
	memcpy(c + at, cls, 3); at += 3; w32(c + at, 2u * 'A'); at += 4;
	memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1d0u); at += 4;                                   /* (*p)['A'] */
	memcpy(c + at, cls7, 3); at += 3; w32(c + at, 2u * '7'); at += 4;
	memcpy(c + at, st_rax, 4); at += 4; w32(c + at, S + 0x1d8u); at += 4;                                   /* (*p)['7'] */
	at = m_imm(c, at, 0xbf, 7); at = m_call(c, at, 10);                                                    /* srand(7) */
	at = m_call(c, at, 11);                                                                                /* rand */
	at = m_imm(c, at, 0xbf, 79); at = m_imm(c, at, 0xbe, S + 0x160u); at = m_imm(c, at, 0xba, 64);
	at = m_call(c, at, 12);                                                                                /* syscall(SYS_getcwd, b, 64) */
	at = m_imm(c, at, 0xbf, 1); at = m_call(c, at, 13);                                                    /* getopt_long(1, ...) */
	at = m_call(c, at, 14);                                                                                /* SSLeay */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x200u);
	memcpy(b + M_DATA + 0x100u, "ab", 3);
	memcpy(b + M_DATA + 0x110u, "cd", 3);
	memcpy(b + M_DATA + 0x120u, "a/b/c", 6);
	memcpy(b + M_DATA + 0x130u, "HeLLo", 6);
	memcpy(b + M_DATA + 0x138u, "hello", 6);
	memcpy(b + M_DATA + 0x140u, "/tmp/xXXXXXX", 13);
	memcpy(b + M_DATA + 0x150u, "", 1);
}

/*
 * THE LAST NAMES OF THE LOGS (owner, 2026-12-16 "grep unmodelled ... bổ sung nốt", round 2): strtok cuts "a,b;;c" at "," and ";"
 * into a, b, c and then none; memchr finds 'z'; strstr finds "wor"; __xstat answers 0 and writes the scanned file's size at
 * st_size; localtime_r of 1700000000 is 2023-11-14 22:13:20 UTC, a Tuesday, day 317, zone "UTC"; gmtime answers the same in its
 * own struct; getpwuid_r is the one user (uid 1000, /home/user) and *result is the struct; wctob and btowc keep 7 bits and say
 * EOF/WEOF past them; __strtol_internal is strtol; fputs answers a count; getifaddrs lists nothing; strtok_r keeps its place in
 * *saveptr; gmtime_r of a leap year's 29 February and 1 March is day 59 and 60, of -1 the last second of 1969; getpwuid_r with one
 * byte too few is ERANGE and *result NULL; error(0, ...) goes on and error(1, ...) ends the run. Written after the code, so mutants stand for the red run.
 */
static const char *const e_imp[] = { "__libc_start_main", "strtok", "memchr", "strstr", "__xstat", "localtime_r", "gmtime",
				     "getpwuid_r", "wctob", "btowc", "__strtol_internal", "fputs", "getifaddrs", "strtok_r", "error",
				     "gmtime_r" };
#define E_IMP ((unsigned)(sizeof e_imp / sizeof e_imp[0]))

static void env_fill(uint8_t *b)
{
	static const uint8_t r8[] = { 0x41, 0xb8 };
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0, k;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S + 0x110u); at = m_call(c, at, 1);      /* strtok(s, ",;") */
	for (k = 0; k < 3u; k++) {
		at = m_imm(c, at, 0xbf, 0); at = m_imm(c, at, 0xbe, S + 0x110u); at = m_call(c, at, 1);        /* strtok(NULL, ",;") */
	}
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, 'z'); at = m_imm(c, at, 0xba, 4);
	at = m_call(c, at, 2);                                                                                 /* memchr */
	at = m_imm(c, at, 0xbf, S + 0x130u); at = m_imm(c, at, 0xbe, S + 0x140u); at = m_call(c, at, 3);      /* strstr */
	at = m_imm(c, at, 0xbf, 1); at = m_imm(c, at, 0xbe, S + 0x150u); at = m_imm(c, at, 0xba, S + 0x300u);
	at = m_call(c, at, 4);                                                                                 /* __xstat */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, S + 0x280u); at = m_call(c, at, 5);      /* localtime_r */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_call(c, at, 6);                                            /* gmtime */
	at = m_imm(c, at, 0xbf, 1000); at = m_imm(c, at, 0xbe, S + 0x2c0u); at = m_imm(c, at, 0xba, S + 0x3a0u);
	at = m_imm(c, at, 0xb9, 27); memcpy(c + at, r8, 2); at += 2; w32(c + at, S + 0x188u); at += 4;
	at = m_call(c, at, 7);                                                                                 /* getpwuid_r: 27 fits */
	at = m_imm(c, at, 0xbf, 127); at = m_call(c, at, 8);                                                   /* wctob(127) */
	at = m_imm(c, at, 0xbf, 128); at = m_call(c, at, 8);                                                   /* wctob(128) */
	at = m_imm(c, at, 0xbf, 128); at = m_call(c, at, 9);                                                   /* btowc(128) */
	at = m_imm(c, at, 0xbf, S + 0x190u); at = m_imm(c, at, 0xbe, 0); at = m_imm(c, at, 0xba, 16);
	at = m_imm(c, at, 0xb9, 0); at = m_call(c, at, 10);                                                    /* __strtol_internal */
	at = m_imm(c, at, 0xbf, S + 0x130u); at = m_imm(c, at, 0xbe, 0); at = m_call(c, at, 11);              /* fputs */
	at = m_imm(c, at, 0xbf, S + 0x198u); at = m_call(c, at, 12);                                           /* getifaddrs */
	at = m_imm(c, at, 0xbf, S + 0x1b0u); at = m_imm(c, at, 0xbe, S + 0x1b8u); at = m_imm(c, at, 0xba, S + 0x1a0u);
	at = m_call(c, at, 13);                                                                                /* strtok_r(s, " ", &p) */
	at = m_imm(c, at, 0xbf, 0); at = m_imm(c, at, 0xbe, S + 0x1b8u); at = m_imm(c, at, 0xba, S + 0x1a0u);
	at = m_call(c, at, 13);                                                                                /* strtok_r(NULL, " ", &p) */
	at = m_imm(c, at, 0xbf, S + 0x1c0u); at = m_imm(c, at, 0xbe, S + 0x200u); at = m_call(c, at, 15);    /* gmtime_r(leap day) */
	at = m_imm(c, at, 0xbf, S + 0x1c8u); at = m_imm(c, at, 0xbe, S + 0x240u); at = m_call(c, at, 15);    /* gmtime_r(-1) */
	at = m_imm(c, at, 0xbf, S + 0x1d0u); at = m_imm(c, at, 0xbe, S + 0x3c0u); at = m_call(c, at, 15);    /* gmtime_r(29 Feb) */
	at = m_imm(c, at, 0xbf, 1000); at = m_imm(c, at, 0xbe, S + 0x2c0u); at = m_imm(c, at, 0xba, S + 0x3a0u);
	at = m_imm(c, at, 0xb9, 26); memcpy(c + at, r8, 2); at += 2; w32(c + at, S + 0x1d8u); at += 4;
	at = m_call(c, at, 7);                                                                                 /* getpwuid_r: 26 short */
	at = m_imm(c, at, 0xbf, 0); at = m_imm(c, at, 0xbe, 0); at = m_imm(c, at, 0xba, S + 0x130u);
	at = m_call(c, at, 14);                                                                                /* error(0, ...) */
	at = m_imm(c, at, 0xbf, 1); at = m_imm(c, at, 0xbe, 0); at = m_imm(c, at, 0xba, S + 0x130u);
	at = m_call(c, at, 14);                                                                                /* error(1, ...) */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x400u);
	memcpy(b + M_DATA + 0x100u, "a,b;;c", 7);
	memcpy(b + M_DATA + 0x110u, ",;", 3);
	memcpy(b + M_DATA + 0x120u, "xyzq", 4);
	memcpy(b + M_DATA + 0x130u, "wow world", 10);
	memcpy(b + M_DATA + 0x140u, "wor", 4);
	memcpy(b + M_DATA + 0x150u, "/x", 3);
	w64(b + M_DATA + 0x180u, 1700000000u);
	memcpy(b + M_DATA + 0x190u, "1f", 3);
	memcpy(b + M_DATA + 0x1b0u, "p q", 4);
	memcpy(b + M_DATA + 0x1b8u, " ", 2);
	w64(b + M_DATA + 0x1c0u, 951868800u);                  /* 2000-03-01 00:00:00, a Wednesday, day 60 of a leap year */
	w64(b + M_DATA + 0x1c8u, ~(uint64_t)0);                /* -1: 1969-12-31 23:59:59, a Wednesday, day 364 */
	w64(b + M_DATA + 0x1d0u, 951782400u);                  /* 2000-02-29, a Tuesday, day 59 */
}

/*
 * WHAT ROUND 2 UNCOVERED (the same logs re-run): strpbrk finds the first of a set or none; sigfillset leaves out 32 and 33;
 * sigemptyset clears; sigaddset, sigismember, sigdelset work on bit sig-1, 64 is the last signal and 65 is EINVAL; sigaction
 * writes the default as the old action and refuses SIGKILL; posix_memalign gives an aligned block and refuses an alignment
 * that is not a power of two; strspn of "  ab,c" over " ab" is 4, strcspn up to "," 4 and with no member the whole 6. Written after the code, so mutants stand for the red run.
 */
static const char *const g_imp[] = { "__libc_start_main", "strpbrk", "sigfillset", "sigemptyset", "sigaddset", "sigismember",
				     "sigdelset", "sigaction", "posix_memalign", "strspn", "strcspn" };
#define G_IMP ((unsigned)(sizeof g_imp / sizeof g_imp[0]))

static void sig_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S + 0x110u); at = m_call(c, at, 1);      /* strpbrk: ',' */
	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S + 0x118u); at = m_call(c, at, 1);      /* strpbrk: none */
	at = m_imm(c, at, 0xbf, S + 0x200u); at = m_call(c, at, 2);                                            /* sigfillset */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_call(c, at, 3);                                            /* sigemptyset */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 10); at = m_call(c, at, 4);               /* sigaddset 10 */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 10); at = m_call(c, at, 5);               /* sigismember 10 */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 11); at = m_call(c, at, 5);               /* sigismember 11 */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 10); at = m_call(c, at, 6);               /* sigdelset 10 */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 65); at = m_call(c, at, 4);               /* sigaddset 65 */
	at = m_imm(c, at, 0xbf, S + 0x180u); at = m_imm(c, at, 0xbe, 64); at = m_call(c, at, 4);               /* sigaddset 64 */
	at = m_imm(c, at, 0xbf, 2); at = m_imm(c, at, 0xbe, 0); at = m_imm(c, at, 0xba, S + 0x300u);
	at = m_call(c, at, 7);                                                                                 /* sigaction(SIGINT) */
	at = m_imm(c, at, 0xbf, 9); at = m_imm(c, at, 0xbe, 0); at = m_imm(c, at, 0xba, 0); at = m_call(c, at, 7);   /* SIGKILL */
	at = m_imm(c, at, 0xbf, S + 0x3a0u); at = m_imm(c, at, 0xbe, 64); at = m_imm(c, at, 0xba, 100);
	at = m_call(c, at, 8);                                                                                 /* posix_memalign 64 */
	at = m_imm(c, at, 0xbf, S + 0x3a8u); at = m_imm(c, at, 0xbe, 24); at = m_imm(c, at, 0xba, 8);
	at = m_call(c, at, 8);                                                                                 /* posix_memalign 24 */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, S + 0x128u); at = m_call(c, at, 9);      /* strspn */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, S + 0x110u); at = m_call(c, at, 10);     /* strcspn */
	at = m_imm(c, at, 0xbf, S + 0x120u); at = m_imm(c, at, 0xbe, S + 0x118u); at = m_call(c, at, 10);     /* strcspn: none */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x400u);
	memcpy(b + M_DATA + 0x100u, "abc,d", 6);
	memcpy(b + M_DATA + 0x110u, ",;", 3);
	memcpy(b + M_DATA + 0x118u, "xyz", 4);
	memcpy(b + M_DATA + 0x120u, "  ab,c", 7);
	memcpy(b + M_DATA + 0x128u, " ab", 4);
}

/*
 * FORMAT, FILE, RESOLVER: sprintf expands %s %05d %x %c %.2f (the double in xmm0), snprintf cuts at its size and answers the
 * whole length, printf answers the length it would print; fopen gives a FILE over open's descriptor, fileno reads it back,
 * fgets reads a line of what that descriptor reads (the scanned file: this ELF) and the next fgets goes on from there,
 * fclose answers 0; __newlocale gives a locale object; gethostbyname answers glibc's hostent for the resolver's first
 * address 198.18.0.1 (the program copies h_addrtype, h_length and the address into its data).
 */
static const char *const f_imp[] = { "__libc_start_main", "sprintf", "snprintf", "printf", "fopen", "fileno", "fgets", "fclose",
				     "__newlocale", "gethostbyname" };
#define F_IMP ((unsigned)(sizeof f_imp / sizeof f_imp[0]))

static unsigned m_raw(uint8_t *c, unsigned at, const uint8_t *x, unsigned n)
{
	memcpy(c + at, x, n);
	return at + n;
}

static unsigned m_abs(uint8_t *c, unsigned at, const uint8_t *op, unsigned n, uint32_t va)     /* op [abs32] */
{
	at = m_raw(c, at, op, n);
	w32(c + at, va);
	return at + 4u;
}

static void fmts_fill(uint8_t *b)
{
	static const uint8_t movsd_xmm0[] = { 0xf2, 0x0f, 0x10, 0x04, 0x25 }, mov_al1[] = { 0xb0, 0x01 },
			     st_rax[] = { 0x48, 0x89, 0x04, 0x25 }, ld_rdi[] = { 0x48, 0x8b, 0x3c, 0x25 }, ld_rdx[] = { 0x48, 0x8b, 0x14, 0x25 },
			     st_eax[] = { 0x89, 0x04, 0x25 }, r8[] = { 0x41, 0xb8 }, r9[] = { 0x41, 0xb9 },
			     host[] = { 0x48, 0x89, 0xc6, 0x8b, 0x46, 0x10 }, len4[] = { 0x8b, 0x46, 0x14 },
			     addr[] = { 0x48, 0x8b, 0x76, 0x18, 0x48, 0x8b, 0x36, 0x8b, 0x06 };
	const uint32_t S = BASE + M_DATA;
	const double pi = 3.14159;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	/* sprintf(S+0x100, "%s-%05d|%x|%c|%.2f", "hello", 42, 255, 'Z', 3.14159) */
	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S + 0x20u); at = m_imm(c, at, 0xba, S);
	at = m_imm(c, at, 0xb9, 42); at = m_raw(c, at, r8, 2); w32(c + at, 255); at += 4; at = m_raw(c, at, r9, 2); w32(c + at, 'Z'); at += 4;
	at = m_abs(c, at, movsd_xmm0, 5, S + 0x80u); at = m_raw(c, at, mov_al1, 2); at = m_call(c, at, 1);
	/* snprintf(S+0x140, 6, "%d items", 12345) */
	at = m_imm(c, at, 0xbf, S + 0x140u); at = m_imm(c, at, 0xbe, 6); at = m_imm(c, at, 0xba, S + 0x40u); at = m_imm(c, at, 0xb9, 12345);
	at = m_call(c, at, 2);
	at = m_imm(c, at, 0xbf, S + 0x40u); at = m_imm(c, at, 0xbe, 3); at = m_call(c, at, 3);               /* printf("%d items", 3) */
	at = m_imm(c, at, 0xbf, S + 0x60u); at = m_imm(c, at, 0xbe, S + 0x70u); at = m_call(c, at, 4);        /* fopen(path, "r") */
	at = m_abs(c, at, st_rax, 4, S + 0x180u);
	at = m_abs(c, at, ld_rdi, 4, S + 0x180u); at = m_call(c, at, 5);                                     /* fileno(f) */
	at = m_imm(c, at, 0xbf, S + 0x200u); at = m_imm(c, at, 0xbe, 16); at = m_abs(c, at, ld_rdx, 4, S + 0x180u);
	at = m_call(c, at, 6);                                                                             /* fgets(b, 16, f) */
	at = m_imm(c, at, 0xbf, S + 0x220u); at = m_imm(c, at, 0xbe, 16); at = m_abs(c, at, ld_rdx, 4, S + 0x180u);
	at = m_call(c, at, 6);                                                                             /* fgets again */
	at = m_abs(c, at, ld_rdi, 4, S + 0x180u); at = m_call(c, at, 7);                                     /* fclose(f) */
	at = m_imm(c, at, 0xbf, 63); at = m_imm(c, at, 0xbe, S + 0x70u); at = m_imm(c, at, 0xba, 0); at = m_call(c, at, 8);
	at = m_imm(c, at, 0xbf, S + 0x90u); at = m_call(c, at, 9);                                          /* gethostbyname */
	at = m_raw(c, at, host, 6); at = m_abs(c, at, st_eax, 3, S + 0x1c0u);                               /* h_addrtype */
	at = m_raw(c, at, len4, 3); at = m_abs(c, at, st_eax, 3, S + 0x1c4u);                               /* h_length */
	at = m_raw(c, at, addr, 9); at = m_abs(c, at, st_eax, 3, S + 0x1c8u);                               /* h_addr_list[0][0..3] */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memset(b + M_DATA, 0xee, 0x300u);
	memcpy(b + M_DATA, "hello", 6);
	memcpy(b + M_DATA + 0x20u, "%s-%05d|%x|%c|%.2f", 19);
	memcpy(b + M_DATA + 0x40u, "%d items", 9);
	memcpy(b + M_DATA + 0x60u, "/etc/hosts", 11);
	memcpy(b + M_DATA + 0x70u, "r", 2);
	memcpy(b + M_DATA + 0x80u, &pi, 8);
	memcpy(b + M_DATA + 0x90u, "c2.example", 11);
	b[10] = '\n';                  /* EI_PAD: a newline the first fgets stops after, the second goes on from */
}

/*
 * WHAT A CALL SAID (owner, 2026-12-16 "format text, put ... lấy được chính xác ... lấy được đầy đủ"): the observer's record of
 * an output call carries the bytes the call produced, whole. printf with positional arguments, %m and a wide %ls; puts adds
 * its newline; "%2$d|%1$.1f" finds an integer and a double that x86-64 passes in different registers; a line longer than 64 bytes with a newline and a tab in it is the argument text whole (it was cut at 64 and at
 * the first control byte); a printf of a 300-byte string prints 300 bytes; a 4096-byte string is the text whole and one of
 * 4097 is cut at 4096 and says so (C_CUT), while what puts printed is whole either way; memmove(s+1, s, 4) over "abcde" copied
 * "abcd" (the source reads "aabc" after the call: what is shown is what was copied).
 */
static const char *const o_imp[] = { "__libc_start_main", "printf", "puts", "malloc", "memset", "memmove" };
#define O_IMP ((unsigned)(sizeof o_imp / sizeof o_imp[0]))

static void outs_fill(uint8_t *b)
{
	static const uint32_t wide[] = { 'h', 0xe9u, 0 };
	const double half = 1.5;
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S); at = m_imm(c, at, 0xbe, 5); at = m_imm(c, at, 0xba, S + 0x20u);
	c[at++] = 0x31; c[at++] = 0xc0; at = m_call(c, at, 1);                                 /* printf("%2$s|%1$d\n", 5, "ab") */
	at = m_imm(c, at, 0xbf, S + 0x30u); at = m_imm(c, at, 0xbe, S + 0x40u);
	c[at++] = 0x31; c[at++] = 0xc0; at = m_call(c, at, 1);                                 /* printf("%m|%ls", L"h\xe9") */
	at = m_imm(c, at, 0xbf, S + 0x60u); at = m_call(c, at, 2);                              /* puts(80 bytes with \n and \t) */
	at = m_imm(c, at, 0xbf, S + 0x24u); at = m_imm(c, at, 0xbe, S + 0x100u);
	c[at++] = 0x31; c[at++] = 0xc0; at = m_call(c, at, 1);                                 /* printf("%s", 300 bytes) */
	at = m_imm(c, at, 0xbf, S + 0x50u); at = m_imm(c, at, 0xbe, 7);
	c[at++] = 0xf2; c[at++] = 0x0f; c[at++] = 0x10; c[at++] = 0x04; c[at++] = 0x25; w32(c + at, S + 0x28u); at += 4;
	c[at++] = 0xb0; c[at++] = 1; at = m_call(c, at, 1);                                     /* printf("%2$d|%1$.1f", 1.5, 7) */
	{       /* p = malloc(8192); memset(p, 'A', 4096); p[4096] = 0; puts(p); p[4096] = 'A'; p[4097] = 0; puts(p) */
		static const uint8_t keep_p[] = { 0x48, 0x89, 0xc3 }, arg_p[] = { 0x48, 0x89, 0xdf },
				     end0[] = { 0xc6, 0x83, 0x00, 0x10, 0, 0, 0 }, endA[] = { 0xc6, 0x83, 0x00, 0x10, 0, 0, 'A' },
				     end1[] = { 0xc6, 0x83, 0x01, 0x10, 0, 0, 0 };

		at = m_imm(c, at, 0xbf, 8192); at = m_call(c, at, 3); at = m_raw(c, at, keep_p, 3);
		at = m_raw(c, at, arg_p, 3); at = m_imm(c, at, 0xbe, 'A'); at = m_imm(c, at, 0xba, 4096); at = m_call(c, at, 4);
		at = m_raw(c, at, end0, 7); at = m_raw(c, at, arg_p, 3); at = m_call(c, at, 2);
		at = m_raw(c, at, endA, 7); at = m_raw(c, at, end1, 7); at = m_raw(c, at, arg_p, 3); at = m_call(c, at, 2);
	}
	at = m_imm(c, at, 0xbf, S + 0x2a1u); at = m_imm(c, at, 0xbe, S + 0x2a0u); at = m_imm(c, at, 0xba, 4);
	at = m_call(c, at, 5);                                                                  /* memmove(s+1, s, 4) over "abcde" */
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memcpy(b + M_DATA, "%2$s|%1$d\n", 11);
	memcpy(b + M_DATA + 0x20u, "ab", 3);
	memcpy(b + M_DATA + 0x24u, "%s", 3);
	memcpy(b + M_DATA + 0x30u, "%m|%ls", 7);
	memcpy(b + M_DATA + 0x40u, wide, sizeof wide);
	memcpy(b + M_DATA + 0x50u, "%2$d|%1$.1f", 12);
	memcpy(b + M_DATA + 0x28u, &half, 8);
	memset(b + M_DATA + 0x60u, 'a', 80); b[M_DATA + 0x60u + 30u] = '\n'; b[M_DATA + 0x60u + 50u] = '\t'; b[M_DATA + 0xb0u] = 0;
	memset(b + M_DATA + 0x100u, 'q', 300); b[M_DATA + 0x100u + 300u] = 0;
	memcpy(b + M_DATA + 0x2a0u, "abcde", 6);
}

/*
 * A COPY THAT CANNOT BE MADE IS A FAULT (owner, 2026-12-16 "với lỗi thì fix"; review emu-memmove-callback-review.md): memcpy,
 * memmove, strcpy, stpcpy, strncpy and memset into an unmapped destination crash the program as glibc's would (SIGSEGV), and the
 * run ends FAULT at that call. The models answered the destination as if every byte had been written and the program went on.
 */
static const char *fault_name;

static void fault_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, 0x70000000u); at = m_imm(c, at, 0xbe, S); at = m_imm(c, at, 0xba, 6); at = m_call(c, at, 1);
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memcpy(b + M_DATA, "hello", 6);
}

/* mempcpy(D + 0x100, "hello", 3): the answer is the end of the copy (audit_emucrash, MalwareLab not-packed/ln: write at 0) */
static void mpc_fill(uint8_t *b)
{
	const uint32_t S = BASE + M_DATA;
	uint8_t *c = b + O_MAIN;
	unsigned at = 0;

	at = m_imm(c, at, 0xbf, S + 0x100u); at = m_imm(c, at, 0xbe, S); at = m_imm(c, at, 0xba, 3); at = m_call(c, at, 1);
	at = m_imm(c, at, 0xb8, 7); c[at++] = 0xc3;
	memcpy(b + M_DATA, "hello", 6);
}

#define SEEN 32
struct seen {
	unsigned n_leave;
	char name[SEEN][24];
	uint32_t abi[SEEN], model[SEEN];
	uint64_t arg0[SEEN], ret[SEEN];
	int stopped[SEEN];
	uint64_t got[3];                /* the slots after the run */
	uint32_t flag, err;             /* the models' writer: the routine's counter, errno */
	uint8_t data[0x400];            /* the other writers: their data after the run */
	uint32_t flags[SEEN], dkind[SEEN];
	unsigned n_exec;                /* EXEC records */
	uint64_t exec_pc;               /* where the first one ran */
	uint64_t dlen[SEEN], dtot[SEEN];
	char dtext[SEEN][400];          /* the call's data (what it printed, built or wrote), NUL-ended */
	char text[SEEN][400];           /* the record's text (a string argument), NUL-ended */
	size_t tlen[SEEN];              /* its whole length */
};

static void on_obs(void *user, const struct kgenome_emu_obs_ev *ev)
{
	struct seen *S = user;

	if (ev->kind == KGENOME_EMU_OBS_EXEC) {
		if (!S->n_exec++)
			S->exec_pc = ev->pc;
	}
	if (ev->kind != KGENOME_EMU_OBS_CALL || ev->phase != KGENOME_EMU_OBS_LEAVE || S->n_leave >= SEEN)
		return;
	/* a modelled import has a static name; any other is the record's text, said by C_CALLEE */
	snprintf(S->name[S->n_leave], sizeof S->name[0], "%s",
		 ev->name ? ev->name : (ev->flags & KGENOME_EMU_OBS_C_CALLEE) && ev->text ? ev->text : "");
	S->abi[S->n_leave] = ev->abi;
	S->model[S->n_leave] = ev->model;
	S->arg0[S->n_leave] = ev->arg[0];
	S->stopped[S->n_leave] = ev->stopped;
	S->ret[S->n_leave] = ev->ret;
	S->flags[S->n_leave] = ev->flags;
	S->dkind[S->n_leave] = ev->data_kind;
	S->dlen[S->n_leave] = ev->data_len;
	S->dtot[S->n_leave] = ev->data_total;
	if (ev->data && ev->data_len < sizeof S->dtext[0])
		memcpy(S->dtext[S->n_leave], ev->data, (size_t)ev->data_len);
	if (ev->text) {
		snprintf(S->text[S->n_leave], sizeof S->text[0], "%s", ev->text);
		S->tlen[S->n_leave] = strlen(ev->text);
	}
	S->n_leave++;
}

static enum kgenome_emu_stop run_img(struct seen *S, const uint8_t *im, uint32_t n)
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
	CK(kgenome_elf_image_parse(kof_buf_make(im, n), itab_elf(&ei), &o));
	CK(kgenome_elf_kind_interp(ei.kind));
	kgenome_budget_default(&bud, n, n);
	e = kgenome_emu_unp_build(im, n, &ei, &bud, &rep);
	CK(e != NULL);
	if (!e)
		return KGENOME_EMU_STOP_FAULT;
	memset(&ob, 0, sizeof ob);
	ob.size = sizeof ob;
	ob.fn = on_obs;
	ob.user = S;
	kgenome_emu_set_observer(e, &ob);
	kgenome_emu_set_image_range(e, BASE, BASE + n);        /* the image is the image (a forced run labels it so) */
	e = kgenome_emu_unp_go(e, &rep);
	st = rep.stop;
	if (im == img)
		CK(kgenome_emu_read(e, BASE + O_GOT, S->got, sizeof S->got));
	else
		CK(kgenome_emu_read(e, BASE + M_DATA + 0x14u, &S->flag, 4) && kgenome_emu_read(e, BASE + M_DATA, S->data, sizeof S->data));
	S->err = 0;
	if (S->n_leave >= 11u && S->ret[10])         /* the models' writer: __errno_location's answer */
		(void)kgenome_emu_read(e, S->ret[10], &S->err, 4);
	kgenome_emu_free(e);
	return st;
}

static enum kgenome_emu_stop run(struct seen *S)
{
	return run_img(S, img, FILE_N);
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
	/* puts has a model now: the length of its line and its newline */
	CK(!strcmp(S.name[1], "puts") && S.abi[1] == KGENOME_EMU_OBS_ABI_LIBC && S.model[1] == KGENOME_EMU_OBS_MODELLED);
	CK(!strcmp(S.name[2], "exit") && S.arg0[2] == 7u && S.stopped[2]);
	/* the two imports point at two stubs; the weak hook stays 0, as on a system whose libc does not define it */
	CK(S.got[0] && S.got[1] && S.got[0] != S.got[1] && S.got[2] == 0);

	/* a slot with no GOT-filling relocation is not touched: __libc_start_main's slot stays 0, the call goes nowhere */
	build(0);
	st = run(&S);
	CK(st != KGENOME_EMU_STOP_EXIT && S.n_leave == 0);

	build_writer(m_imp, M_IMP, models_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 14u);
	if (S.n_leave == 14u) {
		static const char *const want[14] = { "__libc_start_main", "strlen", "malloc", "memcpy", "getpid", "pthread_once",
						      "pthread_once", "printf", "mount", "read", "__errno_location", "write",
						      "_ZNSt7__cxx1112basic_stringIcSt11", "exit" };

		for (unsigned k = 0; k < 14u; k++)
			CK(!strncmp(S.name[k], want[k], sizeof S.name[0] - 1u) && (k == 8u || S.model[k] != KGENOME_EMU_OBS_UNMODELLED));
		CK(S.ret[1] == 5u);                                     /* strlen("hello") */
		CK(S.ret[2] != 0 && S.ret[3] == S.ret[2]);              /* a block; memcpy answers its destination */
		CK(S.ret[4] != 0 && S.ret[4] < 0x10000u);               /* getpid: the system call's pid */
		CK(S.flag == 1u);                                       /* the routine ran once of two pthread_once */
		CK(S.ret[7] == 8u && S.model[7] == KGENOME_EMU_OBS_MODELLED);     /* printf("%d items\n", 3): "3 items\n" */
		CK(S.ret[8] == 0u && S.model[8] == KGENOME_EMU_OBS_UNMODELLED);  /* mount: no answer here, said so */
		CK(S.ret[9] == ~(uint64_t)0 && S.err == 14u);           /* read: -1 and errno EFAULT */
		CK(S.ret[11] == 5u);                                    /* write: its count, from the arguments it was given */
		CK(S.dkind[7] == KGENOME_EMU_OBS_D_PRINTED && S.dlen[7] == 8u && S.dtot[7] == 8u && !strcmp(S.dtext[7], "3 items\n"));
		CK(S.dkind[11] == KGENOME_EMU_OBS_D_WRITTEN && S.dlen[11] == 5u && !strcmp(S.dtext[11], "hello"));   /* what write wrote */
		CK(S.dkind[3] == KGENOME_EMU_OBS_D_WRITTEN && S.dlen[3] == 6u && !memcmp(S.dtext[3], "hello", 6));   /* what memcpy copied */
		CK(S.dkind[1] == 0 && S.dlen[1] == 0 && S.dkind[9] == 0);                                      /* strlen, read: nothing said */
		CK(S.ret[12] != 0u && S.ret[12] != S.ret[2]);          /* _M_create: a block of its own (a null one was every C++ string's fault) */
		CK(S.arg0[13] == 7u);
		/* LOADER CODE IS NOT THE PROGRAM'S (owner, 2026-12-16): 13 import calls ran into libc's stubs and back; the CALL
		 * records say them, and the run's only EXEC is its entry (it said 2 more per call: into the stub region as code
		 * outside the image, back into the image: 27). */
		CK(S.n_exec == 1u && S.exec_pc == BASE + O_START);
	}
	w_init = 1;                     /* ld.so runs the init array first: the thunk that does is not the program either */
	build_writer(m_imp, M_IMP, models_fill);
	w_init = 0;
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 14u && S.n_exec == 1u && S.exec_pc == BASE + M_INITF);   /* the init function, then the entry: one region */

	build_writer(t_imp, T_IMP, threads_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 15u);
	if (S.n_leave == 15u) {
		uint32_t k1, k2;
		uint64_t sz, rv;

		memcpy(&k1, S.data, 4); memcpy(&k2, S.data + 4, 4); memcpy(&sz, S.data + 8, 8); memcpy(&rv, S.data + 0x10, 8);
		for (unsigned k = 1; k < 14u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[1] == 0 && S.ret[2] == 0 && k1 != k2 && k1 != 0xeeeeeeeeu && k2 != 0xeeeeeeeeu);   /* two keys */
		CK(S.ret[3] == 0 && S.ret[4] == 0x1234u && S.ret[5] == 0);   /* the value set, then an unset key's NULL */
		CK(S.ret[6] == 0 && sz == 8u << 20);                          /* glibc's default stack */
		CK(S.ret[7] == 110u);                                         /* ETIMEDOUT: nothing signals */
		CK(S.ret[8] != 0 && S.ret[9] == 0);                           /* a thread; an attribute object made */
		CK(S.ret[10] == 0 && rv == 0);                                /* join: the thread's value NULL */
		CK(S.ret[11] == 22u);                                         /* EINVAL: no such key */
		CK(S.ret[12] == BASE + M_DATA + 0x20u);                       /* gettext: its own msgid */
		CK(S.ret[13] == BASE + M_DATA + 0x28u);                       /* ngettext(.., 2): the plural */
		CK(S.arg0[14] == 7u);
	}

	build_writer(r_imp, R_IMP, rules_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 10u);
	if (S.n_leave == 10u) {
		int32_t fds[2];

		memcpy(fds, S.data + 0x100, 8);
		CK(S.ret[1] == 0 && S.model[1] == KGENOME_EMU_OBS_MODELLED && fds[0] == 3 && fds[1] == 3);   /* pipe: both ends the scanned file, as the chain answers (emu_sys.c) */
		CK(S.ret[2] == BASE + M_DATA + 0x40u && !memcmp(S.data + 0x40, "abc", 4) && S.model[2] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[3] == 0 && S.model[3] == KGENOME_EMU_OBS_MODELLED && !strcmp(S.name[3], "_ZNSt9bad_allocD2Ev"));
		CK(S.ret[4] == 0 && S.model[4] == KGENOME_EMU_OBS_UNMODELLED && !strcmp(S.name[4], "mount"));
		CK(S.model[5] == KGENOME_EMU_OBS_UNMODELLED && !strcmp(S.name[5], "brk"));
		CK(S.ret[6] == 1u && S.model[6] == KGENOME_EMU_OBS_MODELLED);          /* setsid: the session id, the pid */
		CK(S.ret[7] == 0u && S.model[7] == KGENOME_EMU_OBS_MODELLED);          /* unlink */
		CK(S.ret[8] == 022u && S.model[8] == KGENOME_EMU_OBS_MODELLED);        /* umask: the mask before */
	}

	build_writer(x_imp, X_IMP, strs_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 16u);
	if (S.n_leave == 16u) {
		const uint64_t D = BASE + M_DATA;
		uint64_t endp;

		for (unsigned k = 1; k < 15u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[1] == D + 0x105u && !memcmp(S.data + 0x100, "hello", 6));                         /* stpcpy: the end */
		CK(S.ret[2] == D + 0x120u && !memcmp(S.data + 0x120, "hello\0\0\0", 8) && S.data[0x128] == 0xee);   /* padded to 8 */
		CK((int64_t)S.ret[3] == 'l' - 'p' && S.ret[4] == 0);                                       /* memcmp, strncmp */
		CK(S.ret[5] == 'q');
		memcpy(&endp, S.data + 0x140, 8);
		CK(S.ret[6] == 0x1fu && endp == D + 0x26u);                                                /* strtoul: stopped at Z */
		CK((uint32_t)S.ret[7] == (uint32_t)-42);                                                  /* atoi */
		CK(S.ret[8] == D + 0x50u && !strcmp((const char *)S.data + 0x50, "/usr"));                  /* dirname */
		CK(S.ret[9] == D + 0x63u && !strcmp((const char *)S.data + 0x60, "/a/bcd"));                /* __xpg_basename */
		CK(S.ret[10] == 1u);                                                                       /* one CPU */
		CK(S.ret[11] == 0 && !strcmp((const char *)S.data + 0x160, "user"));
		CK(S.ret[12] == 0x0302010au && S.ret[13] == 0x3412u);
		CK(S.ret[14] == 4096u);                                                                    /* getpagesize */
		{
			uint64_t self, ss, guard, tls;

			memcpy(&self, S.data + 0x1a0, 8); memcpy(&ss, S.data + 0x1a8, 8);
			memcpy(&guard, S.data + 0x1b0, 8); memcpy(&tls, S.data + 0x1b8, 8);
			CK(self != 0 && self != 0xeeeeeeeeeeeeeeeeull && ss == self);                     /* EMU-TCB64: self, and the write held */
			CK(guard != 0 && (guard & 0xffu) == 0 && guard != 0xeeeeeeeeeeeeeeeeull);           /* the canary */
			CK(tls == 0);                                                                     /* zeroed static TLS */
		}
		{
			uint64_t cell, got;

			memcpy(&cell, S.data + 0x1c0, 8); memcpy(&got, S.data + 0x1c8, 8);
			CK(cell != 0 && cell != 0xeeeeeeeeeeeeeeeeull && got == 0x5cu);                  /* EMU-DATA-IMPORT: a writable cell */
		}
	}

	build_writer(f_imp, F_IMP, fmts_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 12u);
	if (S.n_leave == 12u) {
		static const char want_s[] = "hello-00042|ff|Z|3.14";
		uint32_t ht[3];

		for (unsigned k = 1; k < 11u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[1] == sizeof want_s - 1u && !strcmp((const char *)S.data + 0x100, want_s));     /* sprintf */
		CK(S.ret[2] == 11u && !strcmp((const char *)S.data + 0x140, "12345") && S.data[0x146] == 0xee);   /* snprintf: cut at its size */
		CK(S.ret[3] == 7u);                                                                        /* printf: "3 items" */
		CK(S.dkind[1] == KGENOME_EMU_OBS_D_BUILT && !strcmp(S.dtext[1], want_s));                   /* what sprintf built */
		CK(S.dkind[2] == KGENOME_EMU_OBS_D_BUILT && S.dlen[2] == 11u && !strcmp(S.dtext[2], "12345 items"));   /* whole, past its size */
		CK(S.dkind[3] == KGENOME_EMU_OBS_D_PRINTED && !strcmp(S.dtext[3], "3 items"));
		CK(S.ret[4] != 0 && S.ret[5] == 3u);                                                       /* fopen, fileno */
		CK(S.ret[6] == BASE + M_DATA + 0x200u && !memcmp(S.data + 0x200, mimg, 11) && S.data[0x20b] == 0);   /* fgets: to the newline */
		CK(S.ret[7] == BASE + M_DATA + 0x220u && !memcmp(S.data + 0x220, mimg + 11, 15) && S.data[0x22f] == 0);   /* then on from it */
		CK(S.ret[8] == 0 && S.ret[9] != 0);                                                        /* fclose, __newlocale */
		memcpy(ht, S.data + 0x1c0, sizeof ht);
		CK(S.ret[10] != 0 && ht[0] == 2u && ht[1] == 4u && ht[2] == 0x010012c6u);                   /* AF_INET, 4, 198.18.0.1 */
	}

	build_writer(z_imp, Z_IMP, last_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 16u);
	if (S.n_leave == 16u) {
		const uint64_t D = BASE + M_DATA;
		uint32_t seed = 7u * 1103515245u + 12345u;
		uint16_t cls;

		for (unsigned k = 1; k < 15u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[1] == D + 0x100u && !strcmp((const char *)S.data + 0x100, "abcd"));                /* strcat */
		CK(S.ret[2] == 3u);                                                                        /* strnlen: the bound */
		CK(S.ret[3] == D + 0x121u && S.ret[4] == D + 0x123u);                                      /* strchr, strrchr */
		CK(S.ret[5] == 0u);                                                                        /* strcasecmp */
		CK(S.ret[6] == D + 0x140u && !strcmp((const char *)S.data + 0x140, "/tmp/xk0feng"));        /* mkdtemp */
		CK(S.ret[7] != 0u && S.ret[8] != 0u);                                                      /* getcwd(NULL), setlocale */
		memcpy(&cls, S.data + 0x1d0, 2);
		CK(S.ret[9] != 0u && cls == 0xd508u);                                                      /* 'A' */
		memcpy(&cls, S.data + 0x1d8, 2);
		CK(cls == 0xd808u);                                                                        /* '7' */
		CK(S.ret[11] == (seed / 65536u) % 32768u);                                                 /* rand after srand(7) */
		CK(S.ret[12] == 5u && !strcmp((const char *)S.data + 0x160, "/tmp"));                       /* syscall(SYS_getcwd) */
		CK(S.ret[13] == ~(uint64_t)0 && S.ret[14] == 0x1000207fu);                                  /* getopt_long, SSLeay */
	}

	build_writer(e_imp, E_IMP, env_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 25u);
	if (S.n_leave == 25u) {
		const uint64_t D = BASE + M_DATA;
		int32_t tm[9];
		uint64_t zone, p, res;
		uint32_t ids[2];

		for (unsigned k = 1; k < 25u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[1] == D + 0x100u && S.ret[2] == D + 0x102u && S.ret[3] == D + 0x105u && S.ret[4] == 0u);   /* strtok */
		CK(!strcmp((const char *)S.data + 0x100, "a") && !strcmp((const char *)S.data + 0x102, "b"));
		CK(S.ret[5] == D + 0x122u && S.ret[6] == D + 0x134u);                                     /* memchr, strstr */
		memcpy(&p, S.data + 0x300 + 48, 8);
		CK(S.ret[7] == 0u && p == M_FILE);                                                         /* __xstat: st_size */
		memcpy(tm, S.data + 0x280, sizeof tm);
		memcpy(&zone, S.data + 0x280 + 48, 8);
		CK(S.ret[8] == D + 0x280u && tm[0] == 20 && tm[1] == 13 && tm[2] == 22 && tm[3] == 14 && tm[4] == 10 &&
		   tm[5] == 123 && tm[6] == 2 && tm[7] == 317 && tm[8] == 0 && zone != 0);                  /* localtime_r */
		CK(S.ret[9] != 0u && S.ret[9] != D + 0x280u);                                              /* gmtime: its own struct */
		memcpy(&res, S.data + 0x188, 8); memcpy(ids, S.data + 0x2c0 + 16, 8); memcpy(&p, S.data + 0x2c0 + 32, 8);
		CK(S.ret[10] == 0u && res == D + 0x2c0u && ids[0] == 1000u && ids[1] == 1000u && p >= D + 0x3a0u && p < D + 0x400u &&
		   !strcmp((const char *)S.data + (p - D), "/home/user"));                                 /* getpwuid_r: pw_dir */
		CK(S.ret[11] == 127u && S.ret[12] == ~(uint64_t)0 && S.ret[13] == 0xffffffffu);              /* wctob, btowc */
		CK(S.ret[14] == 0x1fu && S.ret[15] != 0u && (int64_t)S.ret[15] > 0);                         /* __strtol_internal, fputs */
		memcpy(&p, S.data + 0x198, 8);
		CK(S.ret[16] == 0u && p == 0u);                                                            /* getifaddrs: none */
		memcpy(&p, S.data + 0x1a0, 8);
		CK(S.ret[17] == D + 0x1b0u && S.ret[18] == D + 0x1b2u && p == 0u);                          /* strtok_r */
		memcpy(tm, S.data + 0x200, sizeof tm);
		CK(S.ret[19] == D + 0x200u && tm[0] == 0 && tm[1] == 0 && tm[2] == 0 && tm[3] == 1 && tm[4] == 2 && tm[5] == 100 &&
		   tm[6] == 3 && tm[7] == 60);                                                             /* gmtime_r: leap */
		memcpy(tm, S.data + 0x240, sizeof tm);
		CK(S.ret[20] == D + 0x240u && tm[0] == 59 && tm[1] == 59 && tm[2] == 23 && tm[3] == 31 && tm[4] == 11 && tm[5] == 69 &&
		   tm[6] == 3 && tm[7] == 364);                                                            /* gmtime_r: -1 */
		memcpy(tm, S.data + 0x3c0, sizeof tm);
		CK(S.ret[21] == D + 0x3c0u && tm[3] == 29 && tm[4] == 1 && tm[5] == 100 && tm[6] == 2 && tm[7] == 59);   /* gmtime_r: 29 Feb */
		memcpy(&res, S.data + 0x1d8, 8);
		CK(S.ret[22] == 34u && res == 0u);                                                         /* getpwuid_r: ERANGE */
		CK(S.ret[23] == 0u && !S.stopped[23] && S.stopped[24]);                                    /* error(0), error(1) */
	}

	build_writer(g_imp, G_IMP, sig_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 19u);
	if (S.n_leave == 19u) {
		const uint64_t D = BASE + M_DATA;
		uint64_t p;
		unsigned k, z = 1;

		for (k = 1; k < 18u; k++)
			CK(S.model[k] == KGENOME_EMU_OBS_MODELLED);
		CK(S.ret[15] == 4u && S.ret[16] == 4u && S.ret[17] == 6u);                                /* strspn, strcspn */
		CK(S.ret[1] == D + 0x103u && S.ret[2] == 0u);                                             /* strpbrk */
		CK(S.ret[3] == 0u && S.data[0x200] == 0xff && S.data[0x203] == 0x7f && S.data[0x204] == 0xfe &&
		   S.data[0x27f] == 0xff && S.data[0x280] == 0xee);                                        /* sigfillset */
		for (k = 0; k < 128u; k++)
			z &= k == 1u || k == 7u ? 1u : S.data[0x180 + k] == 0;
		CK(S.ret[4] == 0u && z);                                                                   /* sigemptyset */
		CK(S.ret[5] == 0u && S.ret[6] == 1u && S.ret[7] == 0u && S.ret[8] == 0u && S.data[0x181] == 0);   /* add, is, del */
		CK(S.ret[9] == ~(uint64_t)0 && S.ret[10] == 0u && S.data[0x187] == 0x80);                  /* 65 EINVAL, 64 the last */
		for (k = 0, z = 1; k < 152u; k++)
			z &= S.data[0x300 + k] == 0;
		CK(S.ret[11] == 0u && z && S.data[0x398] == 0xee);                                         /* sigaction: old = default */
		CK(S.ret[12] == ~(uint64_t)0);                                                             /* SIGKILL */
		memcpy(&p, S.data + 0x3a0, 8);
		CK(S.ret[13] == 0u && p != 0u && p % 64u == 0u);                                           /* posix_memalign */
		memcpy(&p, S.data + 0x3a8, 8);
		CK(S.ret[14] == 22u && p == 0xeeeeeeeeeeeeeeeeull);                                        /* align 24: EINVAL */
	}

	build_writer(o_imp, O_IMP, outs_fill);
	st = run_img(&S, mimg, M_FILE);
	CK(st == KGENOME_EMU_STOP_EXIT && S.n_leave == 12u);
	if (S.n_leave == 12u) {
		char line[82], q[301];

		memset(line, 'a', 80); line[30] = '\n'; line[50] = '\t'; line[80] = 0;
		memset(q, 'q', 300); q[300] = 0;
		CK(S.ret[1] == 5u && S.dkind[1] == KGENOME_EMU_OBS_D_PRINTED && !strcmp(S.dtext[1], "ab|5\n"));    /* positional */
		CK(S.ret[2] == 17u && !strcmp(S.dtext[2], "Unknown error|h\xc3\xa9"));                         /* %m, %ls as UTF-8 */
		CK(!strcmp(S.text[3], line) && !(S.flags[3] & KGENOME_EMU_OBS_C_CUT));                       /* the argument whole */
		line[80] = '\n'; line[81] = 0;
		CK(S.dkind[3] == KGENOME_EMU_OBS_D_PRINTED && S.dlen[3] == 81u && !strcmp(S.dtext[3], line));  /* puts: and its newline */
		CK(S.ret[4] == 300u && S.dlen[4] == 300u && S.dtot[4] == 300u && !strcmp(S.dtext[4], q));
		CK(S.ret[5] == 5u && !strcmp(S.dtext[5], "7|1.5"));                                         /* positions of two classes */
		CK(S.tlen[8] == 4096u && !(S.flags[8] & KGENOME_EMU_OBS_C_CUT) && S.dlen[8] == 4097u);       /* the bound: whole */
		CK(S.tlen[9] == 4096u && (S.flags[9] & KGENOME_EMU_OBS_C_CUT) && S.dlen[9] == 4098u);        /* one past it: cut, said */
		CK(S.dkind[10] == KGENOME_EMU_OBS_D_WRITTEN && S.dlen[10] == 4u && !memcmp(S.dtext[10], "abcd", 4) &&
		   !memcmp(S.data + 0x2a0, "aabcd", 5));                                                    /* what was copied, not the source after */
	}

	{
		static const char *const names[] = { "memcpy", "memmove", "strcpy", "stpcpy", "strncpy", "memset" };

		for (unsigned k = 0; k < sizeof names / sizeof names[0]; k++) {
			const char *imp[2] = { "__libc_start_main", names[k] };

			fault_name = names[k];
			build_writer(imp, 2, fault_fill);
			st = run_img(&S, mimg, M_FILE);
			CK(st == KGENOME_EMU_STOP_FAULT && S.n_leave == 2u && !strcmp(S.name[1], names[k]) && S.stopped[1]);
			if (st != KGENOME_EMU_STOP_FAULT)
				printf("    %s into an unmapped page: stop %d, %u calls\n", names[k], (int)st, S.n_leave);
		}
	}

	{
		/* mempcpy, its glibc-internal name and its _chk form (by the _chk rule): each copies and answers dst + n */
		static const char *const mp[3] = { "mempcpy", "__mempcpy", "__mempcpy_chk" };
		unsigned k;

		for (k = 0; k < 3u; k++) {
			const char *imp[2] = { "__libc_start_main", mp[k] };

			build_writer(imp, 2, mpc_fill);
			st = run_img(&S, mimg, M_FILE);
			printf("    %s: stop %d, %u calls, [1] %s ret %#llx\n", mp[k], (int)st, S.n_leave, S.n_leave > 1u ? S.name[1] : "-",
			       S.n_leave > 1u ? (unsigned long long)S.ret[1] : 0ull);
			CK(st == KGENOME_EMU_STOP_EXIT);
			CK(S.n_leave >= 2u && S.ret[1] == BASE + M_DATA + 0x103u && !memcmp(S.data + 0x100, "hel", 3));
		}
	}

	printf("emu_libc: %s\n", fails ? "FAIL" : "ok");
	return fails != 0;
}
