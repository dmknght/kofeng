#ifndef KGENOME_EMU_LIN_PRIVATE_H
#define KGENOME_EMU_LIN_PRIVATE_H
/*
 * emu_lin_private.h - the imports of a dynamically linked ELF guest, answered by the run (emu_lin_libc.c). Private to the emulator.
 */
#include "emu_private.h"

struct kgenome_elf_info;

/* The trap ids: 'L','I','B',0 + the stub's index, in eax when a stub executes its syscall (or int 0x80 on i386). The Windows
 * range is 'W','I','N',0 (KGENOME_EMU_WIN_API_BASE); neither is a Linux or NT system call number. */
#define KGENOME_EMU_LIN_BASE 0x4c494200u
/* Where the stubs are mapped: below the 64-bit mmap arena (0x7f0000000000) and below the i386 one (0xb7000000). */
#define KGENOME_EMU_LIN_STUBS_64 0x7e0000000000ull
#define KGENOME_EMU_LIN_STUBS_32 0xb6000000ull
#define KGENOME_EMU_LIN_KEYS 1024u      /* glibc's PTHREAD_KEYS_MAX: the next pthread_key_create is EAGAIN, as there */
#define KGENOME_EMU_LIN_CELL 256u      /* bytes of the zeroed, writable cell a DATA import's slot points at (emu_lin_libc.c) */
#define KGENOME_EMU_LIN_STUB 8u         /* bytes a stub: mov eax, id; syscall; ret (i386: int 0x80; ret) */

/* What a GOT slot is filled with: one stub per distinct import name (a modelled name keeps its fixed id), and the thunk main
 * returns to (exit(main's answer)). `name` is the import's own spelling, owned here; kgenome_emu_lin_name answers static text
 * for a modelled one only. */
struct kgenome_emu_lin {
	uint64_t stubs;                 /* address of stub 0 */
	uint64_t main_ret;              /* the thunk main returns to */
	uint32_t n, cap;                /* stubs, the modelled ones first */
	char   **name;                  /* NULL for a modelled id: its name is the table's */
	uint32_t *rule;                 /* per stub, as name: the rule that answers an import with no model of its own, 0 none */
	uint16_t *nr;                   /* per model: its system call's amd64 number + 1, 0xffff none, 0 not yet asked */
	uint64_t errno_va;              /* the page errno and strerror's text live in, 0 until asked */
	uint64_t *key;                  /* pthread_key_create's values, KGENOME_EMU_LIN_KEYS of them, made on the first key */
	uint32_t n_key;                 /* keys made */
	uint64_t ctype_va;              /* the page of glibc's character tables (__ctype_b_loc ...), 0 until asked */
	uint32_t rand_next;             /* rand's state; srand sets it, 0 is glibc's default seed 1 not yet set */
	uint8_t  rand_set;
	uint64_t tok;                   /* strtok's place: where the next call goes on, 0 none */
};

/* Fill the GOT of a dynamically linked x86 or x86-64 program (kgenome_elf_imports) with stubs, after its segments are mapped at
 * `bias`. Answers the slots filled; 0 for anything else (a static program fills its own GOT). */
uint32_t kgenome_emu_lin_imports(struct kgenome_emu *e, const uint8_t *file, uint64_t n, const struct kgenome_elf_info *info,
				 uint64_t bias);
/* 1 and the stub index when eax holds one of this run's trap ids. */
int kgenome_emu_lin_id(const struct kgenome_emu *e, unsigned *id);
/* The answer of stub `id` (the trap's dispatch, from syscall_do): a model, or 0 for an import with none (said unmodelled). */
uint64_t kgenome_emu_lin_do(struct kgenome_emu *e, unsigned id, int *stop_out);
/* For the observer: the static name of a modelled id (NULL for an import with no model of its own, whose spelling is
 * _import), its argument count (KGENOME_EMU_LIN_ARGC_UNKNOWN when not known: no model, or a rule that forwards a system call,
 * whose roles nucleo has), and argument `k` by the System V convention (rdi rsi rdx rcx r8 r9; i386 the stack above the
 * return address). */
#define KGENOME_EMU_LIN_ARGC_UNKNOWN 0xffu
const char *kgenome_emu_lin_name(const struct kgenome_emu *e, unsigned id);
const char *kgenome_emu_lin_import(const struct kgenome_emu *e, unsigned id);
unsigned    kgenome_emu_lin_argc(const struct kgenome_emu *e, unsigned id);
uint64_t    kgenome_emu_lin_arg(struct kgenome_emu *e, unsigned k);
void        kgenome_emu_lin_free(struct kgenome_emu *e);
/* The model table (emu_lin_libc_model.c): how many (their ids come first), exit's id, the id of a name (-1 none); the rule
 * that answers a name with no model (KGENOME_EMU_LIN_R_* << 24 | its value; 0 none), and whether a stub has an answer. */
#define KGENOME_EMU_LIN_R_SYS  1u       /* the system call of the same name; value: its amd64 number */
#define KGENOME_EMU_LIN_R_AS   2u       /* __X_chk answered as X; value: X's model id */
#define KGENOME_EMU_LIN_R_DTOR 3u       /* a C++ destructor: nothing to undo here */
unsigned    kgenome_emu_lin_n_models(void);
unsigned    kgenome_emu_lin_exit_id(void);
int         kgenome_emu_lin_model_of(const char *nm);
uint32_t    kgenome_emu_lin_rule_of(const struct kgenome_emu *e, const char *nm);
int         kgenome_emu_lin_modelled(const struct kgenome_emu *e, unsigned id);
/* The printf family's expansion (emu_lin_libc_fmt.c): the format is the call's argument `fmt_arg`, its values the arguments
 * after it or (va_arg) the va_list that is the argument after it; the text goes to `out` (0: counted only), at most `cap`
 * bytes with the NUL, and, when `keep` is a KGENOME_EMU_OBS_D_* kind, whole to the observer's record of the call. Answers the
 * length of the whole text, as snprintf does. */
/* The printf family's expansion (emu_lin_libc_fmt.c). out/cap: the buffer and the units it takes, NUL included (out 0: count
 * only); fmt_arg: the format's argument, va_arg: a va_list after it; keep: KGENOME_EMU_OBS_D_* or 0; win: a Windows call's
 * convention (wsprintf: its arguments, a 2-byte wchar_t); wide: the format and the text are UTF-16 (wsprintfW). */
struct kgenome_emu_lin_fmt_req { uint64_t out, cap; unsigned fmt_arg; uint8_t va_arg; uint8_t keep; uint8_t win; uint8_t wide; };
/* The output calls (emu_lin_libc_fmt.c): what they print goes nowhere and is handed to the observer whole (KGENOME_EMU_OBS_D_PRINTED);
 * the answer is libc's. STR puts (newline 1) and fputs; BYTES fwrite (size * nmemb, answers nmemb); CHAR fputc and putchar;
 * PERROR perror ("s: " errno's text, a newline); FORMAT the printf family (fmt_arg the format, va_arg a va_list after it). */
enum kgenome_emu_lin_out_kind {
	KGENOME_EMU_LIN_OUT_STR = 1, KGENOME_EMU_LIN_OUT_BYTES, KGENOME_EMU_LIN_OUT_CHAR, KGENOME_EMU_LIN_OUT_PERROR,
	KGENOME_EMU_LIN_OUT_FORMAT
};
struct kgenome_emu_lin_out_req { uint8_t kind, newline, fmt_arg, va_arg; };
uint64_t    kgenome_emu_lin_out(struct kgenome_emu *e, const struct kgenome_emu_lin_out_req *q);
/* What strerror answers for every errno here, and what %m and perror print: one spelling (emu_lin_libc_model.c, _fmt.c). */
#define KGENOME_EMU_LIN_STRERROR "Unknown error"
uint64_t    kgenome_emu_lin_format(struct kgenome_emu *e, const struct kgenome_emu_lin_fmt_req *q);
/* The process's surroundings (emu_lin_libc_env.c): struct tm of the UTC time `t` written at `out` (its tm_zone `zone`), and
 * the one user's struct passwd at `pwd`, its strings in `buf` of `len` bytes. tm: 1 written; passwd: 0 or the errno. */
int         kgenome_emu_lin_tm(struct kgenome_emu *e, int64_t t, uint64_t out, uint64_t zone);
int         kgenome_emu_lin_passwd(struct kgenome_emu *e, uint64_t pwd, uint64_t buf, uint64_t len);
/* The Linux calls' answers by amd64 number (emu_sys.c): what a `syscall` instruction reaches, and a wrapper with its arguments
 * put where the convention passes a system call's and every register put back after. */
uint64_t    kgenome_emu_sys_chain(struct kgenome_emu *e, uint64_t nr, uint64_t a0, uint64_t a1, int *stop_out);
uint64_t    kgenome_emu_sys_forward(struct kgenome_emu *e, uint64_t nr, const uint64_t a[6], int *stop_out);

#endif /* KGENOME_EMU_LIN_PRIVATE_H */
