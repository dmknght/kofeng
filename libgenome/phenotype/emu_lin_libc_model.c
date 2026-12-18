/*
 * emu_lin_libc_model.c - THE MODELS of a dynamic ELF's imports (the stubs and the GOT are emu_lin_libc.c's).
 *
 * WHICH. Chosen by what the guests asked for, not by a list of libc: 80 dynamically linked ELF of Linux-Malware-Samples run with
 * `kofexaminer --emu` (owner, 2026-12-15: "Cần bổ sung thêm stub"); the unmodelled imports by samples that reached them were
 * getenv 23, malloc 15, fwrite 15, pthread_once 13, __errno_location 13, calloc 13, fprintf 12, strlen 11, __vfprintf_chk 10,
 * read 9, open 9, err 9, errx 9, __cxa_atexit 9, abort 9, strerror 8, fputc 8, the iostream initialiser 7, vfprintf 7,
 * pthread_mutex_lock 6, __cxa_guard_acquire 6, then sprintf, puts, printf, perror, memset, getpid, operator new, time, strdup,
 * socket, memcpy, fork, close, unlink. That count is a floor: a run whose malloc answered 0 stopped there, so what follows the
 * first unmodelled call of a sample was not seen.
 *
 * RULES, for a name with no model of its own (owner, 2026-12-16: "hỗ trợ nhiều hàm hơn nhưng không phải bổ sung manually"),
 * decided once per import when the GOT is filled (kgenome_emu_lin_rule_of), one line per family and not per function:
 *   SYS   a name that IS a Linux system call's (nucleo's amd64 table) is that call, through the SYS kind below; its argument
 *         count is not known, so all six registers are passed and the record names the arguments by nucleo's roles. Not for
 *         the calls whose libc function differs from the system call: brk (0 and -1, not the new break), clone (fn and stack
 *         first), getcwd (the buffer, not a length), getpriority (unbiased), sched_getaffinity (0, not a size), reboot (one
 *         argument, not four), and on i386 stat, fstat, lstat (glibc's struct stat is not the kernel's old one there).
 *   AS    __X_chk (glibc's fortified X) is X when X has a model: its extra argument (the buffer's size) comes after X's own.
 *         Not the printf family, whose flag argument comes BEFORE the format: those are models of their own.
 *   DTOR  a C++ destructor (_ZN...D0Ev, D1Ev, D2Ev) answers nothing: there is nothing to undo in this run, and a deleting
 *         destructor's block is not reused (as free).
 *
 * HOW, one kind each, so no answer is written twice:
 *   SYS   a libc wrapper of a system call: answered by the same chain the `syscall` instruction reaches (kgenome_emu_sys_chain,
 *         through kgenome_emu_sys_forward), its number the kernel's own by name (kgenome_nucleo_sys_name_all, amd64: the
 *         dispatcher's numbering whatever the guest's width), the arguments past the function's own count zero (send is sendto
 *         with no address); a failure (-errno) is -1 and errno, as libc answers; a number the chain has no answer for is the
 *         emulator's lack, not the system's: said unmodelled and answered 0.
 *   HEAP  malloc, calloc, realloc, strdup, operator new, std::string's _M_create(this, &cap, old) (a block of cap + 1: its 0
 *         was a null buffer every std::string then copied into - dac55f4d, d1a95861, 20e4c489 faulted at memcpy(0, ...)): the
 *         emulator's one block allocator (kgenome_emu_win_heap_alloc, whose
 *         block sizes realloc reads back); free and delete answer nothing (a block is not reused).
 *   MEM   strlen, memset, memcpy, memmove, strcpy, stpcpy, strncpy, strcmp, strncmp, memcmp, isspace, tolower, toupper, the
 *         strto and ato families, dirname, basename, realpath (the path made absolute against getcwd's answer, not
 *         normalised), sysconf (one CPU, 8 GiB, 4 KiB pages: what sched_getaffinity and sysinfo answer), getlogin ("user", an
 *         ordinary user as getuid's 1000), __fdelt_chk (FD_SET's index; past FD_SETSIZE the fortify abort ends the run) on guest
 *         memory; the gettext family (owner, 2026-12-16;
 *         15 samples reached gettext): no catalog is installed, so a message is its own translation - gettext, dgettext,
 *         dcgettext answer their msgid, ngettext and its d/dc forms the singular for n == 1 and the plural otherwise (as with no
 *         catalog), textdomain, bindtextdomain and bind_textdomain_codeset answer the value they were given.
 *   VAL   a fixed answer that is the call's documented one for this environment: getenv NULL (nothing is set), atexit 0, a mutex 0,
 *         signal SIG_DFL, sleep 0; fork and vfork 0, the CHILD's half: the run has one path, and the child is where a daemon's
 *         work goes on (measured: 14a33415..., the parent's half or a failed fork exits after 107 instructions; the child reaches
 *         the network in 3107 events).
 *   OUT   printing: no terminal, the answer is what a successful print answers (puts a non-negative number, fwrite its count,
 *         fputc the character, the printf family the length of the text it expands to: emu_lin_libc_fmt.c).
 *   FMT   sprintf, snprintf and their va_list and _chk forms write the expanded text (emu_lin_libc_fmt.c), the program uses it.
 *   NET   htons, ntohs, htonl, ntohl, inet_addr, gethostbyname, getaddrinfo, freeaddrinfo: the Windows environment's resolver
 *         and helpers (kgenome_emu_net_do, emu_win_net.c) with glibc's layouts, so a name resolves to the same 198.18.0.0/15
 *         address and a connect to it is said with the name.
 *   CODE  a call that runs guest code: pthread_once runs its routine once, pthread_create (x86-64) runs the thread's routine NOW,
 *         in the caller's place, and comes back with its answer: the run has one thread, and the routine's activity is what is
 *         wanted (a bot's work is in the thread it starts). The routine is entered by the stub's own `ret`, which finds it on
 *         the stack, and returns to the caller.
 *   THR   the rest of pthread (owner, 2026-12-16; measured on the same 80: pthread_attr_* 8 samples, setcancelstate 6,
 *         rwlock_init 6, mutexattr_* 4, cond_init 3, key_create 2), answered as to the run's ONE thread: an attribute, a lock, a
 *         condition's init, signal and broadcast, detach, kill, cancel, affinity and scheduling are 0 (nothing to wait for,
 *         nobody to wake); pthread_self is 1, the id pthread_create writes (the thread running is the one asking); join gives
 *         the thread's value NULL; a getter writes the default (8 MiB stack - glibc's from the usual 8 MiB rlimit -, SCHED_OTHER,
 *         an enabled deferred cancel); keys keep one value each (an unset key NULL, a key never made EINVAL, the 1025th EAGAIN);
 *         pthread_cond_timedwait is ETIMEDOUT, which is what a lone thread is told.
 *   END   abort, err, errx, __stack_chk_fail end the run, as the process ends.
 *   FILE  fopen, fdopen, fclose, fileno, fgets, fgetc, getc, fread, fseek, ftell, rewind, feof, ferror (owner, 2026-12-16: fopen
 *         in 3 samples, fgets and fclose behind it): a FILE is a block with glibc's two fields a program or a macro reads,
 *         _flags (the 0xfbad magic) and _fileno (amd64 0x70, i386 0x38), over a descriptor the SYS kind's calls answer (open,
 *         read, lseek, close: so a FILE reads what open() gives here, the scanned file). There is no buffer: fgets reads a
 *         chunk and seeks back past its newline. fwrite, fputs and the printf family on a FILE answer as printing does (OUT).
 *   MORE  (owner, 2026-12-16, the [unmodelled] rows of 255 runs in build/release/bin/logs) strcat strncat strnlen strchr strrchr
 *         index rindex strcasecmp strncasecmp __strdup; mkdtemp and mkstemp fill the six X with a fixed name ("k0feng": a run
 *         repeats) and make the directory or open the file through the chain; getcwd (NULL allocates, as glibc); setlocale
 *         answers "C" whatever is asked; __ctype_b_loc, __ctype_tolower_loc, __ctype_toupper_loc point into one page of the C
 *         locale's tables (lin_ctype); rand and random are POSIX's sample generator from srand's seed (deterministic, not
 *         glibc's sequence); syscall(nr, ...) forwards the guest's own number (i386 translated); opendir and fdopendir give a
 *         DIR whose first word is the descriptor and readdir finds nothing (the file system has no names: getdents is the end);
 *         fexecve hands off as execve; getopt and getopt_long find no option (-1: argv is the program's name alone); setbuf and
 *         the buffering calls are 0; OpenSSL's init answers success and SSLeay 1.0.2g's number.
 *         Round 2 (the same logs after round 1, 5002 rows of 30 names): strtok (its place kept in the run, lin->tok) and
 *         strtok_r, memchr, strstr (a needle over 256 bytes is unmodelled); __xstat, __lxstat, __fxstat are the stat calls
 *         (i386's own struct stat is not the chain's, so only their *64 names answer there); localtime, gmtime and their _r
 *         are UTC and getpwuid, getpwnam and their _r the one user (emu_lin_libc_env.c); fputs prints; wctob and btowc keep 7
 *         bits; __strtol_internal and its kin are strtol's; error(status != 0) ends the run as exit; getifaddrs lists
 *         nothing; RAND_add, RAND_seed are 0 and RAND_status 1. Then (what the run reached after them) strpbrk, strspn, strcspn, the
 *         sigset calls on glibc's 128-byte set, sigaction (nothing is delivered: the number is checked, the old action is the
 *         default) and posix_memalign.
 * Not modelled, said unmodelled: zlib's inflate (the decoder is kuncoat's, and kgenome may not call kuncoat: CLAUDE.md, the one
 * forbidden edge; a made-up Z_DATA_ERROR would steer the program as surely as a made-up success), boost's and
 * Qt's objects, C++ streams and std::condition_variable (an object with a virtual table the program calls through; a block of zeros would
 * be called), dlopen and dlsym (no library to load), pthread_cond_wait (nothing wakes it: the run would spin; POSIX lets it wake for nothing, which
 * answers the same 0, so the label is the only difference and it says the truth), pthread_barrier_wait (whether this thread is
 * the serial one is a choice the run cannot make), pthread_exit (it would have to end the inline thread and go back to
 * the caller of pthread_create, which the stub's frame does not hold), __wctype_l (its answer is glibc's private class
 * table that iswctype reads), anything not below.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "emu_lin_private.h"
#include "emu_win_private.h"    /* kgenome_emu_win_heap_alloc, _heap_find, _alloc: the emulator's one block allocator */
#include <celllysis/nucleo.h>

enum lin_kind { K_START, K_EXIT, K_SYS, K_HEAP, K_MEM, K_VAL, K_OUT, K_FMT, K_NET, K_FILE, K_CODE, K_THR, K_END };
enum lin_op {
	O_NONE, O_MALLOC, O_STR_CREATE, O_CALLOC, O_REALLOC, O_FREE, O_STRDUP, O_STRLEN, O_MEMSET, O_MEMCPY, O_MEMPCPY, O_STRCPY, O_STRCMP, O_ISSPACE,
	O_ERRNO, O_STRERROR, O_PUTS, O_FWRITE, O_FPUTC, O_GUARD_ACQ, O_GUARD_REL, O_ONCE, O_THREAD,
	O_STPCPY, O_STRNCPY, O_STRNCMP, O_MEMCMP, O_TOLOWER, O_TOUPPER, O_STRTO, O_DIRNAME, O_BASENAME, O_XPG_BASENAME, O_REALPATH,
	O_SYSCONF, O_GETLOGIN, O_GETLOGIN_R, O_FDELT, O_PAGESIZE, O_ONE, O_ALL_ONES, O_NEWLOCALE, O_DUPLOCALE, O_VA, O_SN,
	O_FOPEN, O_FDOPEN, O_FCLOSE, O_FILENO, O_FGETS, O_FGETC, O_FREAD, O_FSEEK, O_FTELL, O_REWIND,
	O_ARG, O_NGETTEXT, O_KEY_NEW, O_KEY_SET, O_KEY_GET, O_SELF, O_PUT_I0, O_PUT_W0, O_STACKSIZE, O_SCHED, O_TIMEDOUT,
	O_STRCAT, O_STRNCAT, O_STRNLEN, O_STRCHR, O_STRRCHR, O_STRCASECMP, O_STRNCASECMP, O_MKDTEMP, O_MKSTEMP, O_GETCWD,
	O_SETLOCALE, O_CTYPE_B, O_CTYPE_LOWER, O_CTYPE_UPPER, O_RAND, O_SRAND, O_SYSCALL, O_OPENDIR, O_FDOPENDIR, O_CLOSEDIR,
	O_DIRFD, O_SSLEAY, O_FEXECVE, O_STRTOK, O_STRTOK_R, O_MEMCHR, O_STRSTR, O_XSTAT, O_TM_R, O_TM, O_PWUID_R, O_PWUID,
	O_WCTOB, O_BTOWC, O_ERROR, O_GETIFADDRS, O_STRPBRK, O_SIGSET, O_SIGBIT, O_SIGACTION, O_MEMALIGN, O_STRSPN, O_PERROR
};

struct lin_model {
	const char *name;
	uint8_t argc;           /* the function's own count (the fixed arguments of a variadic one) */
	uint8_t kind, op;
	uint8_t fmt;            /* OUT, FMT: the format's argument; THR O_PUT_*: the argument written through; MEM O_ARG: the
				 * argument answered; O_NGETTEXT: the singular's (the plural next, n after it); O_STRTO: STRTO_* */
	const char *sys;        /* SYS: the system call's name when it is not the function's (send: sendto) */
};

#define M(n, c, k, o) { n, c, k, o, 0, NULL }
#define STRTO_U   1u            /* unsigned */
#define STRTO_LL  2u            /* long long: 64 bits whatever the width */
#define STRTO_ATO 4u            /* ato*: base 10, no end pointer */
#define STRTO_INT 8u            /* int: 32 bits */
static const struct lin_model lin_model[] = {
	/* the first four keep their ids: the thunk main returns to calls exit (emu_lin_libc.c) */
	M("__cxa_finalize", 1, K_VAL, O_NONE), M("__libc_start_main", 7, K_START, O_NONE), M("_exit", 1, K_EXIT, O_NONE),
	M("exit", 1, K_EXIT, O_NONE),
	M("accept", 3, K_SYS, O_NONE), M("bind", 3, K_SYS, O_NONE), M("chdir", 1, K_SYS, O_NONE), M("chmod", 2, K_SYS, O_NONE),
	M("clock_gettime", 2, K_SYS, O_NONE), M("close", 1, K_SYS, O_NONE), M("connect", 3, K_SYS, O_NONE),
	M("dup", 1, K_SYS, O_NONE), M("dup2", 2, K_SYS, O_NONE), M("sendmsg", 3, K_SYS, O_NONE),
	{ "execl", 2, K_SYS, O_NONE, 0, "execve" }, { "execlp", 2, K_SYS, O_NONE, 0, "execve" },
	{ "execle", 2, K_SYS, O_NONE, 0, "execve" }, { "execv", 2, K_SYS, O_NONE, 0, "execve" },
	{ "execvp", 2, K_SYS, O_NONE, 0, "execve" }, { "execvpe", 3, K_SYS, O_NONE, 0, "execve" }, M("fcntl", 3, K_SYS, O_NONE), M("fork", 0, K_VAL, O_NONE),
	M("getsockname", 3, K_SYS, O_NONE), M("getsockopt", 5, K_SYS, O_NONE),
	M("vfork", 0, K_VAL, O_NONE),
	M("getegid", 0, K_SYS, O_NONE), M("geteuid", 0, K_SYS, O_NONE), M("getgid", 0, K_SYS, O_NONE),
	M("getpid", 0, K_SYS, O_NONE), M("getppid", 0, K_SYS, O_NONE), M("getuid", 0, K_SYS, O_NONE),
	M("ioctl", 3, K_SYS, O_NONE), M("kill", 2, K_SYS, O_NONE), M("listen", 2, K_SYS, O_NONE),
	M("nanosleep", 2, K_SYS, O_NONE), M("open", 3, K_SYS, O_NONE), M("prctl", 5, K_SYS, O_NONE), M("read", 3, K_SYS, O_NONE),
	{ "recv", 4, K_SYS, O_NONE, 0, "recvfrom" }, M("recvfrom", 6, K_SYS, O_NONE), { "send", 4, K_SYS, O_NONE, 0, "sendto" },
	M("sendto", 6, K_SYS, O_NONE), M("setsid", 0, K_SYS, O_NONE), M("setsockopt", 5, K_SYS, O_NONE),
	M("socket", 3, K_SYS, O_NONE), M("time", 1, K_SYS, O_NONE), M("umask", 1, K_SYS, O_NONE), M("uname", 1, K_SYS, O_NONE),
	M("unlink", 1, K_SYS, O_NONE), M("write", 3, K_SYS, O_NONE),
	M("malloc", 1, K_HEAP, O_MALLOC), M("calloc", 2, K_HEAP, O_CALLOC), M("realloc", 2, K_HEAP, O_REALLOC),
	M("free", 1, K_HEAP, O_FREE), M("strdup", 1, K_HEAP, O_STRDUP), M("_Znwm", 1, K_HEAP, O_MALLOC),
	M("_Znam", 1, K_HEAP, O_MALLOC), M("_Znwj", 1, K_HEAP, O_MALLOC), M("_Znaj", 1, K_HEAP, O_MALLOC),
	M("_ZdlPv", 1, K_HEAP, O_FREE), M("_ZdaPv", 1, K_HEAP, O_FREE),
	M("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm", 3, K_HEAP, O_STR_CREATE),
	M("_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERjj", 3, K_HEAP, O_STR_CREATE),
	M("strlen", 1, K_MEM, O_STRLEN), M("memset", 3, K_MEM, O_MEMSET), M("memcpy", 3, K_MEM, O_MEMCPY),
	M("memmove", 3, K_MEM, O_MEMCPY), M("strcpy", 2, K_MEM, O_STRCPY), M("strcmp", 2, K_MEM, O_STRCMP),
	/* mempcpy answers the end of the copy (__mempcpy_chk by the _chk rule); unmodelled, `write at 0` (coreutils ln) */
	M("mempcpy", 3, K_MEM, O_MEMPCPY), M("__mempcpy", 3, K_MEM, O_MEMPCPY),
	M("isspace", 1, K_MEM, O_ISSPACE),
	M("stpcpy", 2, K_MEM, O_STPCPY), M("strncpy", 3, K_MEM, O_STRNCPY), M("strncmp", 3, K_MEM, O_STRNCMP),
	M("memcmp", 3, K_MEM, O_MEMCMP), M("tolower", 1, K_MEM, O_TOLOWER), M("toupper", 1, K_MEM, O_TOUPPER),
	{ "atoi", 1, K_MEM, O_STRTO, STRTO_ATO | STRTO_INT, NULL }, { "atol", 1, K_MEM, O_STRTO, STRTO_ATO, NULL },
	{ "atoll", 1, K_MEM, O_STRTO, STRTO_ATO | STRTO_LL, NULL }, { "strtol", 3, K_MEM, O_STRTO, 0, NULL },
	{ "strtoul", 3, K_MEM, O_STRTO, STRTO_U, NULL }, { "strtoll", 3, K_MEM, O_STRTO, STRTO_LL, NULL },
	{ "strtoull", 3, K_MEM, O_STRTO, STRTO_LL | STRTO_U, NULL },
	M("dirname", 1, K_MEM, O_DIRNAME), M("basename", 1, K_MEM, O_BASENAME), M("__xpg_basename", 1, K_MEM, O_XPG_BASENAME),
	M("realpath", 2, K_MEM, O_REALPATH), M("sysconf", 1, K_MEM, O_SYSCONF), M("getpagesize", 0, K_MEM, O_PAGESIZE), M("getlogin", 0, K_MEM, O_GETLOGIN),
	M("getlogin_r", 2, K_MEM, O_GETLOGIN_R), M("__fdelt_chk", 1, K_MEM, O_FDELT),
	M("__newlocale", 3, K_HEAP, O_NEWLOCALE), M("newlocale", 3, K_HEAP, O_NEWLOCALE), M("__duplocale", 1, K_HEAP, O_DUPLOCALE),
	M("duplocale", 1, K_HEAP, O_DUPLOCALE), M("__uselocale", 1, K_MEM, O_ALL_ONES), M("uselocale", 1, K_MEM, O_ALL_ONES),
	M("__freelocale", 1, K_VAL, O_NONE), M("freelocale", 1, K_VAL, O_NONE),
	M("htons", 1, K_NET, O_NONE), M("ntohs", 1, K_NET, O_NONE), M("htonl", 1, K_NET, O_NONE), M("ntohl", 1, K_NET, O_NONE),
	M("inet_addr", 1, K_NET, O_NONE), M("gethostbyname", 1, K_NET, O_NONE), M("getaddrinfo", 4, K_NET, O_NONE),
	M("freeaddrinfo", 1, K_NET, O_NONE),
	M("fopen", 2, K_FILE, O_FOPEN), M("fopen64", 2, K_FILE, O_FOPEN), M("fdopen", 2, K_FILE, O_FDOPEN),
	M("fclose", 1, K_FILE, O_FCLOSE), M("fileno", 1, K_FILE, O_FILENO), M("fgets", 3, K_FILE, O_FGETS),
	M("fgetc", 1, K_FILE, O_FGETC), M("getc", 1, K_FILE, O_FGETC), M("_IO_getc", 1, K_FILE, O_FGETC),
	M("fread", 4, K_FILE, O_FREAD), M("fseek", 3, K_FILE, O_FSEEK), M("fseeko", 3, K_FILE, O_FSEEK),
	M("ftell", 1, K_FILE, O_FTELL), M("ftello", 1, K_FILE, O_FTELL), M("rewind", 1, K_FILE, O_REWIND),
	M("feof", 1, K_VAL, O_NONE), M("ferror", 1, K_VAL, O_NONE),
	M("putenv", 1, K_VAL, O_NONE), M("setenv", 3, K_VAL, O_NONE), M("unsetenv", 1, K_VAL, O_NONE), M("system", 1, K_VAL, O_NONE),
	M("strcat", 2, K_MEM, O_STRCAT), M("strncat", 3, K_MEM, O_STRNCAT), M("strnlen", 2, K_MEM, O_STRNLEN),
	M("strchr", 2, K_MEM, O_STRCHR), M("strrchr", 2, K_MEM, O_STRRCHR), M("index", 2, K_MEM, O_STRCHR),
	M("rindex", 2, K_MEM, O_STRRCHR), M("strcasecmp", 2, K_MEM, O_STRCASECMP), M("strncasecmp", 3, K_MEM, O_STRNCASECMP),
	M("__strdup", 1, K_HEAP, O_STRDUP), M("mkdtemp", 1, K_MEM, O_MKDTEMP), M("mkstemp", 1, K_MEM, O_MKSTEMP),
	M("mkstemp64", 1, K_MEM, O_MKSTEMP), M("getcwd", 2, K_MEM, O_GETCWD), M("setlocale", 2, K_MEM, O_SETLOCALE),
	M("__ctype_b_loc", 0, K_MEM, O_CTYPE_B), M("__ctype_tolower_loc", 0, K_MEM, O_CTYPE_LOWER),
	M("__ctype_toupper_loc", 0, K_MEM, O_CTYPE_UPPER), M("rand", 0, K_MEM, O_RAND), M("random", 0, K_MEM, O_RAND),
	M("srand", 1, K_MEM, O_SRAND), M("srandom", 1, K_MEM, O_SRAND), M("syscall", 7, K_MEM, O_SYSCALL),
	M("opendir", 1, K_MEM, O_OPENDIR), M("fdopendir", 1, K_MEM, O_FDOPENDIR), M("readdir", 1, K_VAL, O_NONE),
	M("readdir64", 1, K_VAL, O_NONE), M("closedir", 1, K_MEM, O_CLOSEDIR), M("dirfd", 1, K_MEM, O_DIRFD),
	M("fexecve", 3, K_MEM, O_FEXECVE), M("getopt", 3, K_MEM, O_ALL_ONES), M("getopt_long", 5, K_MEM, O_ALL_ONES),
	M("getopt_long_only", 5, K_MEM, O_ALL_ONES), M("setbuf", 2, K_VAL, O_NONE), M("setvbuf", 4, K_VAL, O_NONE),
	M("setbuffer", 3, K_VAL, O_NONE), M("setlinebuf", 1, K_VAL, O_NONE), { "uv_setup_args", 2, K_MEM, O_ARG, 1, NULL },
	M("OPENSSL_init_ssl", 2, K_MEM, O_ONE), M("OPENSSL_init_crypto", 2, K_MEM, O_ONE), M("SSLeay", 0, K_MEM, O_SSLEAY),
	M("OpenSSL_version_num", 0, K_MEM, O_SSLEAY), M("ERR_load_BIO_strings", 0, K_VAL, O_NONE),
	M("ERR_load_crypto_strings", 0, K_VAL, O_NONE), M("CRYPTO_malloc", 3, K_HEAP, O_MALLOC), M("CRYPTO_free", 3, K_HEAP, O_FREE),
	M("SSL_library_init", 0, K_MEM, O_ONE), M("CRYPTO_num_locks", 0, K_MEM, O_ONE), M("RAND_bytes", 2, K_MEM, O_ONE),
	M("strtok", 2, K_MEM, O_STRTOK), M("strtok_r", 3, K_MEM, O_STRTOK_R), M("__strtok_r", 3, K_MEM, O_STRTOK_R),
	M("memchr", 3, K_MEM, O_MEMCHR), M("strstr", 2, K_MEM, O_STRSTR), { "__xstat", 3, K_MEM, O_XSTAT, 4, NULL },
	{ "__lxstat", 3, K_MEM, O_XSTAT, 6, NULL }, { "__fxstat", 3, K_MEM, O_XSTAT, 5, NULL },
	{ "__xstat64", 3, K_MEM, O_XSTAT, 0x84, NULL }, { "__lxstat64", 3, K_MEM, O_XSTAT, 0x86, NULL },
	{ "__fxstat64", 3, K_MEM, O_XSTAT, 0x85, NULL }, M("localtime_r", 2, K_MEM, O_TM_R), M("gmtime_r", 2, K_MEM, O_TM_R),
	M("localtime", 1, K_MEM, O_TM), M("gmtime", 1, K_MEM, O_TM), M("getpwuid_r", 5, K_MEM, O_PWUID_R),
	M("getpwnam_r", 5, K_MEM, O_PWUID_R), M("getpwuid", 1, K_MEM, O_PWUID), M("getpwnam", 1, K_MEM, O_PWUID),
	M("wctob", 1, K_MEM, O_WCTOB), M("btowc", 1, K_MEM, O_BTOWC), M("error", 3, K_MEM, O_ERROR),
	M("getifaddrs", 1, K_MEM, O_GETIFADDRS), M("freeifaddrs", 1, K_VAL, O_NONE), M("RAND_add", 3, K_VAL, O_NONE),
	M("RAND_status", 0, K_MEM, O_ONE), M("RAND_seed", 2, K_VAL, O_NONE), M("strpbrk", 2, K_MEM, O_STRPBRK),
	{ "strspn", 2, K_MEM, O_STRSPN, 0, NULL }, { "strcspn", 2, K_MEM, O_STRSPN, 1, NULL },
	{ "sigemptyset", 1, K_MEM, O_SIGSET, 0, NULL }, { "sigfillset", 1, K_MEM, O_SIGSET, 1, NULL },
	{ "sigaddset", 2, K_MEM, O_SIGBIT, 0, NULL }, { "sigdelset", 2, K_MEM, O_SIGBIT, 1, NULL },
	{ "sigismember", 2, K_MEM, O_SIGBIT, 2, NULL }, M("sigaction", 3, K_MEM, O_SIGACTION),
	M("posix_memalign", 3, K_MEM, O_MEMALIGN),
	{ "__strtol_internal", 4, K_MEM, O_STRTO, 0, NULL }, { "__strtoul_internal", 4, K_MEM, O_STRTO, STRTO_U, NULL },
	{ "__strtoll_internal", 4, K_MEM, O_STRTO, STRTO_LL, NULL },
	{ "__strtoull_internal", 4, K_MEM, O_STRTO, STRTO_LL | STRTO_U, NULL },
	M("SSL_load_error_strings", 0, K_VAL, O_NONE), M("OPENSSL_add_all_algorithms_noconf", 0, K_VAL, O_NONE),
	M("CRYPTO_set_id_callback", 1, K_VAL, O_NONE), M("CRYPTO_set_locking_callback", 1, K_VAL, O_NONE),
	{ "gettext", 1, K_MEM, O_ARG, 0, NULL }, { "dgettext", 2, K_MEM, O_ARG, 1, NULL }, { "dcgettext", 3, K_MEM, O_ARG, 1, NULL },
	{ "ngettext", 3, K_MEM, O_NGETTEXT, 0, NULL }, { "dngettext", 4, K_MEM, O_NGETTEXT, 1, NULL },
	{ "dcngettext", 5, K_MEM, O_NGETTEXT, 1, NULL }, { "textdomain", 1, K_MEM, O_ARG, 0, NULL },
	{ "bindtextdomain", 2, K_MEM, O_ARG, 1, NULL }, { "bind_textdomain_codeset", 2, K_MEM, O_ARG, 1, NULL }, M("__errno_location", 0, K_MEM, O_ERRNO), M("strerror", 1, K_MEM, O_STRERROR),
	M("getenv", 1, K_VAL, O_NONE), M("__cxa_atexit", 3, K_VAL, O_NONE), M("atexit", 1, K_VAL, O_NONE),
	M("_ZNSt8ios_base4InitC1Ev", 1, K_VAL, O_NONE), M("pthread_mutex_lock", 1, K_VAL, O_NONE),
	M("pthread_mutex_unlock", 1, K_VAL, O_NONE), M("pthread_mutex_init", 2, K_VAL, O_NONE), M("signal", 2, K_VAL, O_NONE),
	M("__sysv_signal", 2, K_VAL, O_NONE), M("sleep", 1, K_VAL, O_NONE), M("usleep", 1, K_VAL, O_NONE),
	M("fflush", 1, K_VAL, O_NONE), M("perror", 1, K_OUT, O_PERROR), M("__cxa_guard_acquire", 1, K_MEM, O_GUARD_ACQ),
	M("__cxa_guard_release", 1, K_MEM, O_GUARD_REL), M("__cxa_guard_abort", 1, K_VAL, O_NONE),
	{ "puts", 1, K_OUT, O_PUTS, 1, NULL }, M("fputs", 2, K_OUT, O_PUTS), M("fwrite", 4, K_OUT, O_FWRITE), M("fputc", 2, K_OUT, O_FPUTC),
	M("putchar", 1, K_OUT, O_FPUTC),
	{ "printf", 1, K_OUT, O_NONE, 0, NULL }, { "fprintf", 2, K_OUT, O_NONE, 1, NULL },
	{ "vfprintf", 3, K_OUT, O_VA, 1, NULL }, { "vprintf", 2, K_OUT, O_VA, 0, NULL },
	{ "__printf_chk", 2, K_OUT, O_NONE, 1, NULL }, { "__fprintf_chk", 3, K_OUT, O_NONE, 2, NULL },
	{ "__vfprintf_chk", 4, K_OUT, O_VA, 2, NULL }, { "__vprintf_chk", 3, K_OUT, O_VA, 1, NULL },
	{ "dprintf", 2, K_OUT, O_NONE, 1, NULL }, { "vdprintf", 3, K_OUT, O_VA, 1, NULL },
	/* FMT: op says the va_list (O_VA) and the size argument (O_SN, argument 1); fmt the format's argument */
	{ "sprintf", 2, K_FMT, O_NONE, 1, NULL }, { "vsprintf", 3, K_FMT, O_VA, 1, NULL },
	{ "snprintf", 3, K_FMT, O_SN, 2, NULL }, { "vsnprintf", 4, K_FMT, O_SN | 0x80u, 2, NULL },
	{ "__sprintf_chk", 4, K_FMT, O_NONE, 3, NULL }, { "__vsprintf_chk", 5, K_FMT, O_VA, 3, NULL },
	{ "__snprintf_chk", 5, K_FMT, O_SN, 4, NULL }, { "__vsnprintf_chk", 6, K_FMT, O_SN | 0x80u, 4, NULL },
	M("pthread_once", 2, K_CODE, O_ONCE), M("pthread_create", 4, K_CODE, O_THREAD),
	/* THR: 0 */
	M("pthread_attr_init", 1, K_THR, O_NONE), M("pthread_attr_destroy", 1, K_THR, O_NONE),
	M("pthread_attr_setstacksize", 2, K_THR, O_NONE), M("pthread_attr_setdetachstate", 2, K_THR, O_NONE),
	M("pthread_attr_setscope", 2, K_THR, O_NONE), M("pthread_attr_setschedpolicy", 2, K_THR, O_NONE),
	M("pthread_mutexattr_init", 1, K_THR, O_NONE), M("pthread_mutexattr_destroy", 1, K_THR, O_NONE),
	M("pthread_mutexattr_settype", 2, K_THR, O_NONE), M("pthread_mutexattr_setpshared", 2, K_THR, O_NONE),
	M("pthread_mutexattr_setprotocol", 2, K_THR, O_NONE), M("pthread_condattr_init", 1, K_THR, O_NONE),
	M("pthread_condattr_destroy", 1, K_THR, O_NONE), M("pthread_condattr_setpshared", 2, K_THR, O_NONE),
	M("pthread_condattr_setclock", 2, K_THR, O_NONE), M("pthread_rwlockattr_init", 1, K_THR, O_NONE),
	M("pthread_rwlockattr_destroy", 1, K_THR, O_NONE), M("pthread_rwlockattr_setpshared", 2, K_THR, O_NONE),
	M("pthread_mutex_destroy", 1, K_THR, O_NONE), M("pthread_mutex_trylock", 1, K_THR, O_NONE),
	M("pthread_cond_init", 2, K_THR, O_NONE), M("pthread_cond_destroy", 1, K_THR, O_NONE),
	M("pthread_cond_signal", 1, K_THR, O_NONE), M("pthread_cond_broadcast", 1, K_THR, O_NONE),
	M("pthread_rwlock_init", 2, K_THR, O_NONE), M("pthread_rwlock_destroy", 1, K_THR, O_NONE),
	M("pthread_rwlock_rdlock", 1, K_THR, O_NONE), M("pthread_rwlock_wrlock", 1, K_THR, O_NONE),
	M("pthread_rwlock_tryrdlock", 1, K_THR, O_NONE), M("pthread_rwlock_trywrlock", 1, K_THR, O_NONE),
	M("pthread_rwlock_unlock", 1, K_THR, O_NONE), M("pthread_barrier_init", 3, K_THR, O_NONE),
	M("pthread_barrier_destroy", 1, K_THR, O_NONE), M("pthread_detach", 1, K_THR, O_NONE),
	M("pthread_kill", 2, K_THR, O_NONE), M("pthread_cancel", 1, K_THR, O_NONE), M("pthread_testcancel", 0, K_THR, O_NONE),
	M("pthread_yield", 0, K_THR, O_NONE), M("pthread_sigmask", 3, K_THR, O_NONE),
	M("pthread_setaffinity_np", 3, K_THR, O_NONE), M("pthread_setname_np", 2, K_THR, O_NONE),
	M("pthread_setschedparam", 3, K_THR, O_NONE), M("pthread_setschedprio", 2, K_THR, O_NONE),
	M("__pthread_register_cancel", 1, K_THR, O_NONE), M("__pthread_unregister_cancel", 1, K_THR, O_NONE),
	/* THR: an answer of its own */
	M("pthread_key_create", 2, K_THR, O_KEY_NEW), M("__pthread_key_create", 2, K_THR, O_KEY_NEW),
	M("pthread_setspecific", 2, K_THR, O_KEY_SET), M("pthread_getspecific", 1, K_THR, O_KEY_GET),
	M("pthread_self", 0, K_THR, O_SELF), M("pthread_attr_getstacksize", 2, K_THR, O_STACKSIZE),
	M("pthread_getschedparam", 3, K_THR, O_SCHED), M("pthread_cond_timedwait", 3, K_THR, O_TIMEDOUT),
	{ "pthread_setcancelstate", 2, K_THR, O_PUT_I0, 1, NULL }, { "pthread_setcanceltype", 2, K_THR, O_PUT_I0, 1, NULL },
	{ "pthread_attr_getschedpolicy", 2, K_THR, O_PUT_I0, 1, NULL }, { "pthread_attr_getdetachstate", 2, K_THR, O_PUT_I0, 1, NULL },
	{ "pthread_join", 2, K_THR, O_PUT_W0, 1, NULL },
	M("abort", 0, K_END, O_NONE), M("err", 2, K_END, O_NONE), M("errx", 2, K_END, O_NONE),
	M("__stack_chk_fail", 0, K_END, O_NONE),
};
#undef M
#define LIN_N ((unsigned)(sizeof lin_model / sizeof lin_model[0]))
#define LIN_EXIT_ID 3u
#define LIN_STR_MAX (1u << 20)  /* a string longer than this is cut there: a cost bound on a guest's unterminated bytes */

unsigned kgenome_emu_lin_n_models(void)
{
	return LIN_N;
}

unsigned kgenome_emu_lin_exit_id(void)
{
	return LIN_EXIT_ID;
}

int kgenome_emu_lin_model_of(const char *nm)
{
	unsigned i;

	for (i = 0; i < LIN_N; i++)     /* asked once per import when the GOT is filled */
		if (!strcmp(lin_model[i].name, nm))
			return (int)i;
	return -1;
}

/* The amd64 number of the system call called `want`, + 1; 0 when there is none. */
static uint32_t lin_sys_named(const char *want)
{
	uint32_t nr;

	for (nr = 0; nr < 1024u; nr++) {
		const char *s = kgenome_nucleo_sys_name_all(64u, nr);

		if (s && !strcmp(s, want))
			return nr + 1u;
	}
	return 0;
}

/* The header's RULES: which one answers `nm`, a name with no model of its own. */
uint32_t kgenome_emu_lin_rule_of(const struct kgenome_emu *e, const char *nm)
{
	static const char *const not_sys[] = { "brk", "clone", "clone3", "getcwd", "getpriority", "sched_getaffinity", "reboot" };
	static const char *const not_sys32[] = { "stat", "fstat", "lstat" };
	const size_t n = strlen(nm);
	uint32_t nr;
	unsigned i;

	if (n > 7u && !strncmp(nm, "_ZN", 3) && nm[n - 4u] == 'D' && nm[n - 3u] >= '0' && nm[n - 3u] <= '2' && nm[n - 2u] == 'E' &&
	    nm[n - 1u] == 'v')
		return KGENOME_EMU_LIN_R_DTOR << 24;
	if (n > 6u && n < 64u && nm[0] == '_' && nm[1] == '_' && !strcmp(nm + n - 4u, "_chk") && !strstr(nm, "printf")) {
		char x[64];
		int m;

		memcpy(x, nm + 2, n - 6u);
		x[n - 6u] = 0;
		if ((m = kgenome_emu_lin_model_of(x)) >= 0)
			return KGENOME_EMU_LIN_R_AS << 24 | (uint32_t)m;
	}
	for (i = 0; i < sizeof not_sys / sizeof not_sys[0]; i++)
		if (!strcmp(nm, not_sys[i]))
			return 0;
	for (i = 0; e->bits != 64 && i < sizeof not_sys32 / sizeof not_sys32[0]; i++)
		if (!strcmp(nm, not_sys32[i]))
			return 0;
	nr = lin_sys_named(nm);
	return nr ? KGENOME_EMU_LIN_R_SYS << 24 | (nr - 1u) : 0;
}

/* The rule word of stub `id`, 0 for a model or none. */
static uint32_t lin_rule(const struct kgenome_emu *e, unsigned id)
{
	return id >= LIN_N && e->lin && id < e->lin->n && e->lin->rule ? e->lin->rule[id] : 0u;
}

const char *kgenome_emu_lin_name(const struct kgenome_emu *e, unsigned id)
{
	(void)e;
	return id < LIN_N ? lin_model[id].name : NULL;
}

unsigned kgenome_emu_lin_argc(const struct kgenome_emu *e, unsigned id)
{
	const uint32_t r = lin_rule(e, id);

	if (id < LIN_N)
		return lin_model[id].argc;
	if (r >> 24 == KGENOME_EMU_LIN_R_AS)
		return lin_model[r & 0xffffffu].argc;
	return r >> 24 == KGENOME_EMU_LIN_R_DTOR ? 1u : KGENOME_EMU_LIN_ARGC_UNKNOWN;
}

int kgenome_emu_lin_modelled(const struct kgenome_emu *e, unsigned id)
{
	return id < LIN_N || lin_rule(e, id) != 0;
}

/* main(argc, argv, envp) entered from the stub's own `ret`, returning into main_ret: the frame is rebuilt below the caller's,
 * aligned as the ABI wants it at a function's first instruction (rsp+8, esp+4 a multiple of 16). _start's frame is not
 * returned to (__libc_start_main does not return). */
static uint64_t lin_start_main(struct kgenome_emu *e)
{
	const uint64_t main_va = kgenome_emu_lin_arg(e, 0), argc = kgenome_emu_lin_arg(e, 1), argv = kgenome_emu_lin_arg(e, 2);
	const uint64_t sp = e->gpr[KGENOME_EMU_RSP];

	if (e->bits == 64) {
		const uint64_t envp = argv + 8u * (argc + 1u), P = (sp - 64u) & ~(uint64_t)15u;

		if (!kgenome_emu_mem_wr(e, P, &main_va, 8u) || !kgenome_emu_mem_wr(e, P + 8u, &e->lin->main_ret, 8u))
			return 0;
		e->gpr[KGENOME_EMU_RSP] = P;
		e->gpr[KGENOME_EMU_RDI] = argc;
		e->gpr[KGENOME_EMU_RSI] = argv;
		e->gpr[KGENOME_EMU_RDX] = envp;
	} else {
		const uint32_t P = (uint32_t)(((sp - 64u) & ~(uint64_t)15u) + 8u);
		const uint32_t f[5] = { (uint32_t)main_va, (uint32_t)e->lin->main_ret, (uint32_t)argc, (uint32_t)argv,
					(uint32_t)(argv + 4u * (argc + 1u)) };

		if (!kgenome_emu_mem_wr(e, P, f, (unsigned)sizeof f))
			return 0;
		e->gpr[KGENOME_EMU_RSP] = P;
	}
	return 0;
}

#define LIN_PAGE_TM 512u
#define LIN_PAGE_PW 576u
#define LIN_PAGE_PW_STR 640u

/* The page errno and strerror's text live in, made on the first ask. */
static uint64_t lin_errno_page(struct kgenome_emu *e)
{
	static const char text[] = KGENOME_EMU_LIN_STRERROR, user[] = "user", dot[] = ".", c_locale[] = "C", utc[] = "UTC";

	if (!e->lin->errno_va) {
		const uint64_t at = e->bits == 64 ? kgenome_emu_win_alloc(e, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_W)
						  : kgenome_emu_win_alloc32(e, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_W);

		/* +0 errno, +64 strerror's text, +160 getlogin's name, +192 dirname's and basename's ".", +208 setlocale's "C",
		 * +224 tm_zone's "UTC"; LIN_PAGE_TM localtime's struct tm, LIN_PAGE_PW getpwuid's struct passwd and its strings */
		if (!at || !kgenome_emu_mem_wr_as(e, at + 64u, text, (unsigned)sizeof text, 0) ||
		    !kgenome_emu_mem_wr_as(e, at + 160u, user, (unsigned)sizeof user, 0) ||
		    !kgenome_emu_mem_wr_as(e, at + 192u, dot, (unsigned)sizeof dot, 0) ||
		    !kgenome_emu_mem_wr_as(e, at + 208u, c_locale, (unsigned)sizeof c_locale, 0) ||
		    !kgenome_emu_mem_wr_as(e, at + 224u, utc, (unsigned)sizeof utc, 0))
			return 0;
		e->lin->errno_va = at;
	}
	return e->lin->errno_va;
}

static uint64_t lin_strlen(struct kgenome_emu *e, uint64_t s)
{
	uint64_t n;
	uint8_t c = 1;

	for (n = 0; n < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + n, &c, 1u) && c; n++)
		;
	return n;
}

/*
 * A LIBC WRAPPER ANSWERED BY ITS SYSTEM CALL: the arguments are put where the convention in force passes a system call's, the
 * call is answered by the chain a `syscall` instruction reaches (kgenome_emu_sys_chain), and every register is put back - a
 * function may change only its answer register, and i386 keeps ebx, esi, edi across one. `nr` is the amd64 number.
 */
uint64_t kgenome_emu_sys_forward(struct kgenome_emu *e, uint64_t nr, const uint64_t a[6], int *stop_out)
{
	const struct kgenome_emu_sysabi *abi = kgenome_emu_sysabi_of(e);
	uint64_t keep[KGENOME_EMU_NGPR], r;
	unsigned k;

	memcpy(keep, e->gpr, sizeof keep);
	for (k = 0; k < 6u; k++)
		e->gpr[abi->arg[k]] = a[k] & abi->mask;
	e->gpr[abi->nr] = nr;
	r = kgenome_emu_sys_chain(e, nr, a[0] & abi->mask, a[1] & abi->mask, stop_out);
	memcpy(e->gpr, keep, sizeof keep);
	return r;
}

/* errno := `err` (a positive number), as glibc keeps it */
static void lin_set_errno(struct kgenome_emu *e, int32_t err)
{
	const uint64_t page = lin_errno_page(e);

	if (page)
		(void)kgenome_emu_mem_wr_as(e, page, &err, 4u, 0);
}

/* System call `nr` (amd64) with the arguments `a`, answered as libc answers it: -errno is -1 and errno. */
static uint64_t lin_sys_args(struct kgenome_emu *e, uint64_t nr, const uint64_t a[6], int *stop_out)
{
	const unsigned k = e->sys_refused;
	uint64_t r;

	r = kgenome_emu_sys_forward(e, nr, a, stop_out);
	if (e->sys_refused != k) {
		/* no answer of the chain: the emulator's lack, not the system's refusal - said unmodelled and answered 0, as an import
		 * with no model is (measured: setsid's ENOSYS made 14a33415... take its failure path and exit at 119 instructions) */
		e->unmodelled++;
		return 0;
	}
	if (e->bits == 64 ? r >= (uint64_t)-4095 : (uint32_t)r >= 0xfffff001u) {
		lin_set_errno(e, (int32_t)-(int64_t)(e->bits == 64 ? r : (uint64_t)(int64_t)(int32_t)r));
		return e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	}
	return r;
}

/* SYS: system call `nr` with the call's first `argc` arguments (all six when the count is not known). */
static uint64_t lin_sys_call(struct kgenome_emu *e, uint32_t nr, unsigned argc, int *stop_out)
{
	uint64_t a[6] = { 0 };
	unsigned k;

	for (k = 0; k < argc && k < 6u; k++)
		a[k] = kgenome_emu_lin_arg(e, k);
	return lin_sys_args(e, nr, a, stop_out);
}

/* SYS: the wrapper's system call, its number found once by name and kept (lin->nr: number + 1, 0 not yet asked). */
static uint64_t lin_sys(struct kgenome_emu *e, unsigned id, int *stop_out)
{
	const struct lin_model *m = &lin_model[id];

	if (!e->lin->nr[id]) {
		const uint32_t nr = lin_sys_named(m->sys ? m->sys : m->name);

		e->lin->nr[id] = nr ? (uint16_t)nr : 0xffffu;
	}
	if (e->lin->nr[id] == 0xffffu) {
		e->unmodelled++;
		return 0;
	}
	return lin_sys_call(e, (uint32_t)(e->lin->nr[id] - 1u), m->argc, stop_out);
}

/* amd64 numbers of the calls the FILE and directory models make */
#define LIN_NR_READ 0u
#define LIN_NR_OPEN 2u
#define LIN_NR_CLOSE 3u
#define LIN_NR_LSEEK 8u

static uint64_t lin_alloc(struct kgenome_emu *e, uint64_t n)
{
	return kgenome_emu_win_heap_alloc(e, n);
}

static uint64_t lin_heap(struct kgenome_emu *e, unsigned op)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1);

	switch (op) {
	case O_MALLOC:
		return lin_alloc(e, a0);
	case O_STR_CREATE: {
		uint64_t cap = 0;

		if (!kgenome_emu_mem_rd(e, a1, &cap, e->bits == 64 ? 8u : 4u) || cap == UINT64_MAX)
			return 0;
		return lin_alloc(e, cap + 1u);
	}
	case O_CALLOC:
		return a1 && a0 > UINT64_MAX / a1 ? 0 : lin_alloc(e, a0 * a1);   /* fresh pages and a fresh heap are zero */
	case O_REALLOC: {
		const struct kgenome_emu_hblk *b = a0 ? kgenome_emu_win_heap_find(e, a0) : NULL;
		const uint64_t old = b ? b->size : 0u, at = lin_alloc(e, a1);

		if (at && old)
			(void)kgenome_emu_mem_copy(e, at, a0, old < a1 ? old : a1);
		return at;
	}
	case O_NEWLOCALE:                       /* a locale object of glibc's size (232 on amd64), zero: nothing reads it here */
		return lin_alloc(e, 256u);
	case O_DUPLOCALE: {
		const uint64_t at = lin_alloc(e, 256u);

		if (at && a0 && a0 != (e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu))
			(void)kgenome_emu_mem_copy(e, at, a0, 256u);
		return at;
	}
	case O_STRDUP: {
		const uint64_t n = lin_strlen(e, a0), at = lin_alloc(e, n + 1u);

		if (at && n)
			(void)kgenome_emu_mem_copy(e, at, a0, n);
		return at;
	}
	default:
		return 0;                       /* free, delete: the block is not reused */
	}
}

/* strto* and ato*: glibc's parse - spaces, a sign, the base's prefix, the digits; a value out of range is the type's limit and
 * errno ERANGE (ato* wraps as it is the same strtol cut to its type). `how` is STRTO_*. */
static uint64_t lin_strto(struct kgenome_emu *e, unsigned how)
{
	const uint64_t s = kgenome_emu_lin_arg(e, 0), endp = how & STRTO_ATO ? 0u : kgenome_emu_lin_arg(e, 1);
	const unsigned bits = how & STRTO_LL ? 64u : (how & STRTO_INT) ? 32u : e->bits == 64 ? 64u : 32u;
	unsigned base = how & STRTO_ATO ? 10u : (unsigned)kgenome_emu_lin_arg(e, 2), dig;
	uint64_t i = 0, v = 0, digits = 0, lim;
	int neg = 0, over = 0;
	uint8_t c = 0, d = 0;

	while (i < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + i, &c, 1u) && (c == ' ' || (c >= '\t' && c <= '\r')))
		i++;
	if (c == '+' || c == '-') {
		neg = c == '-';
		i++;
		(void)kgenome_emu_mem_rd(e, s + i, &c, 1u);
	}
	(void)kgenome_emu_mem_rd(e, s + i + 1u, &d, 1u);
	if ((base == 0 || base == 16) && c == '0' && (d | 0x20u) == 'x') {
		base = 16;
		i += 2;
	} else if (base == 0) {
		base = c == '0' ? 8u : 10u;
	}
	if (base < 2u || base > 36u) {
		lin_set_errno(e, 22);                   /* EINVAL */
		return 0;
	}
	lim = bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	for (; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + i, &c, 1u); i++, digits++) {
		dig = c >= '0' && c <= '9' ? (unsigned)(c - '0') : (c | 0x20u) >= 'a' && (c | 0x20u) <= 'z' ? (unsigned)((c | 0x20u) - 'a' + 10) : 99u;
		if (dig >= base)
			break;
		if (v > (lim - dig) / base)
			over = 1;
		v = v * base + dig;
	}
	if (endp) {
		const uint64_t at = digits ? s + i : s;

		(void)kgenome_emu_mem_wr(e, endp, &at, e->bits == 64 ? 8u : 4u);
	}
	if (!(how & STRTO_ATO)) {
		const uint64_t smax = lim >> 1;

		if (how & STRTO_U) {
			if (over) {
				lin_set_errno(e, 34);   /* ERANGE */
				return lim;
			}
		} else if (over || v > smax + (uint64_t)neg) {
			lin_set_errno(e, 34);
			return (neg ? smax + 1u : smax) & lim;
		}
	}
	v = neg ? (0u - v) : v;
	return v & lim;
}

/* dirname, basename (GNU: what follows the last '/', not changing the path), __xpg_basename (POSIX: trailing slashes cut in
 * place first), realpath (made absolute against getcwd's answer; ".", ".." and "//" are not resolved). */
static uint64_t lin_path(struct kgenome_emu *e, unsigned op, int *stop_out)
{
	const uint64_t p = kgenome_emu_lin_arg(e, 0), dot = lin_errno_page(e) ? lin_errno_page(e) + 192u : 0u;
	char b[4096];
	uint64_t n = 0;
	uint8_t z = 0;

	if (p)
		for (n = 0; n < sizeof b - 1u && kgenome_emu_mem_rd(e, p + n, b + n, 1u) && b[n]; n++)
			;
	b[n] = 0;
	if (op == O_REALPATH) {
		uint64_t dst = kgenome_emu_lin_arg(e, 1), cwd[6] = { 0, 4096u, 0, 0, 0, 0 }, k;

		if (!p) {
			lin_set_errno(e, 22);
			return 0;
		}
		if (!dst && !(dst = lin_alloc(e, 4096u)))
			return 0;
		k = 0;
		if (b[0] != '/') {      /* getcwd's answer is the chain's (79), the length with its NUL */
			cwd[0] = dst;
			k = kgenome_emu_sys_forward(e, 79u, cwd, stop_out);
			k = k && k < 4096u ? k - 1u : 0u;
			(void)kgenome_emu_mem_wr(e, dst + k, "/", 1u);
			k++;
		}
		if (k + n + 1u > 4096u) {
			lin_set_errno(e, 36);           /* ENAMETOOLONG */
			return 0;
		}
		(void)kgenome_emu_mem_wr(e, dst + k, b, (unsigned)n + 1u);
		return dst;
	}
	if (op == O_XPG_BASENAME || op == O_DIRNAME)
		while (n > 1u && b[n - 1u] == '/') {
			b[--n] = 0;
			(void)kgenome_emu_mem_wr(e, p + n, &z, 1u);
		}
	{
		const char *sl = strrchr(b, '/');

		if (op != O_DIRNAME)
			return !n && op == O_XPG_BASENAME ? dot : sl ? p + (uint64_t)(sl - b) + 1u : p;
		if (!sl)
			return dot;                     /* no '/': "." */
		while (sl > b && sl[-1] == '/')
			sl--;
		n = sl == b ? 1u : (uint64_t)(sl - b);  /* "/x" and "/" keep the root */
		(void)kgenome_emu_mem_wr(e, p + n, &z, 1u);
		return p;
	}
}

/* sysconf: what this machine is - one CPU (sched_getaffinity), 8 GiB of which 3 free (sysinfo), 4 KiB pages; another name is -1
 * and EINVAL, as glibc answers a name it does not know. */
static uint64_t lin_sysconf(struct kgenome_emu *e, uint64_t name)
{
	switch (name) {
	case 0:  return 2097152;        /* _SC_ARG_MAX */
	case 2:  return 100;            /* _SC_CLK_TCK */
	case 3:  return 65536;          /* _SC_NGROUPS_MAX */
	case 4:  return 1024;           /* _SC_OPEN_MAX */
	case 30: return 4096;           /* _SC_PAGESIZE */
	case 83:                        /* _SC_NPROCESSORS_CONF */
	case 84: return 1;              /* _SC_NPROCESSORS_ONLN */
	case 85: return 2097152;        /* _SC_PHYS_PAGES: 8 GiB */
	case 86: return 786432;         /* _SC_AVPHYS_PAGES: 3 GiB */
	default:
		lin_set_errno(e, 22);
		return e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	}
}

/*
 * GLIBC'S CHARACTER TABLES, as the C locale has them: __ctype_b_loc answers the address of a pointer to 384 class words
 * (indexed -128..255, so the pointer is to entry 128), __ctype_tolower_loc and __ctype_toupper_loc to 384 ints. The class
 * bits are glibc's little-endian _ISbit values (upper 0x100, lower 0x200, alpha 0x400, digit 0x800, xdigit 0x1000, space 0x2000,
 * print 0x4000, graph 0x8000, blank 0x1, cntrl 0x2, punct 0x4, alnum 0x8); a byte past 127 has no class, as in the C locale.
 * One page, made on the first ask: +0, +8, +16 the three pointers, +32 the class words, +800 tolower, +2336 toupper.
 */
static uint64_t lin_ctype(struct kgenome_emu *e, unsigned which)
{
	if (!e->lin->ctype_va) {
		const unsigned w = e->bits == 64 ? 8u : 4u;
		const uint64_t at = e->bits == 64 ? kgenome_emu_win_alloc(e, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_W)
						  : kgenome_emu_win_alloc32(e, KGENOME_EMU_PAGE, KGENOME_EMU_R | KGENOME_EMU_W);
		uint8_t local[3872];
		int c;

		if (!at)
			return 0;
		memset(local, 0, sizeof local);
		for (c = -128; c < 256; c++) {
			const unsigned i = (unsigned)(c + 128);
			uint16_t b = 0;
			int32_t lo = c, up = c;

			if (c >= 0 && c < 128) {
				const int u = c >= 'A' && c <= 'Z', l = c >= 'a' && c <= 'z', d = c >= '0' && c <= '9';
				const int sp = c == ' ' || (c >= '\t' && c <= '\r'), pr = c >= ' ' && c < 127;

				b = (uint16_t)((u ? 0x100u : 0u) | (l ? 0x200u : 0u) | (u || l ? 0x400u : 0u) | (d ? 0x800u : 0u) |
					       (d || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ? 0x1000u : 0u) | (sp ? 0x2000u : 0u) |
					       (pr ? 0x4000u : 0u) | (pr && c != ' ' ? 0x8000u : 0u) | (c == ' ' || c == '\t' ? 0x1u : 0u) |
					       (c < ' ' || c == 127 ? 0x2u : 0u) | (pr && c != ' ' && !u && !l && !d ? 0x4u : 0u) |
					       (u || l || d ? 0x8u : 0u));
				lo = u ? c + 32 : c;
				up = l ? c - 32 : c;
			}
			memcpy(local + 32u + 2u * i, &b, 2u);
			memcpy(local + 800u + 4u * i, &lo, 4u);
			memcpy(local + 2336u + 4u * i, &up, 4u);
		}
		{
			const uint64_t p[3] = { at + 32u + 256u, at + 800u + 512u, at + 2336u + 512u };
			unsigned k;

			for (k = 0; k < 3u; k++)
				memcpy(local + 8u * k, &p[k], w);
		}
		if (!kgenome_emu_mem_wr_as(e, at, local, (unsigned)sizeof local, 0))
			return 0;
		e->lin->ctype_va = at;
	}
	return e->lin->ctype_va + 8u * which;
}

/* strchr (last 0) and strrchr (last 1): the first or the last `c`, the terminator included when c is 0 */
static uint64_t lin_strchr(struct kgenome_emu *e, uint64_t s, uint8_t c, int last)
{
	uint64_t i, hit = 0;
	uint8_t b = 0;

	for (i = 0; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + i, &b, 1u); i++) {
		if (b == c) {
			hit = s + i;
			if (!last)
				return hit;
		}
		if (!b)
			break;
	}
	return hit;
}

/* mkdtemp and mkstemp: the six X that end the template are replaced in place; 0 (EINVAL) when there are not six */
static int lin_tmpname(struct kgenome_emu *e, uint64_t t)
{
	static const char fill[6] = { 'k', '0', 'f', 'e', 'n', 'g' };
	const uint64_t n = lin_strlen(e, t);
	char x[6];

	if (n < 6u || !kgenome_emu_mem_rd(e, t + n - 6u, x, 6u) || memcmp(x, "XXXXXX", 6u)) {
		lin_set_errno(e, 22);
		return 0;
	}
	return kgenome_emu_mem_wr(e, t + n - 6u, fill, 6u) != 0;
}

/* strtok's walk: skip the delimiters, cut the token at the next one; *save is where the next call goes on (0: the end). */
static uint64_t lin_strtok(struct kgenome_emu *e, uint64_t s, uint64_t delim, uint64_t *save)
{
	uint8_t set[32] = { 0 }, c = 0;
	uint64_t i, tok;

	for (i = 0; i < 256u && kgenome_emu_mem_rd(e, delim + i, &c, 1u) && c; i++)
		set[c >> 3] = (uint8_t)(set[c >> 3] | (1u << (c & 7u)));
	if (!s)
		s = *save;
	*save = 0;
	if (!s)
		return 0;
	c = 0;
	for (i = 0; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + i, &c, 1u) && c && (set[c >> 3] >> (c & 7u)) & 1u; i++)
		;
	if (!c || i >= LIN_STR_MAX)
		return 0;
	tok = s + i;
	for (; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, s + i, &c, 1u) && c; i++) {
		if ((set[c >> 3] >> (c & 7u)) & 1u) {
			c = 0;
			(void)kgenome_emu_mem_wr(e, s + i, &c, 1u);
			*save = s + i + 1u;
			break;
		}
	}
	return tok;
}

/* strstr: the first place `n` occurs in `h`; a needle over 256 bytes is not searched (said unmodelled, answered none). */
static uint64_t lin_strstr(struct kgenome_emu *e, uint64_t h, uint64_t n)
{
	const uint64_t nl = lin_strlen(e, n), hl = lin_strlen(e, h);
	uint8_t need[256], have[256];
	uint64_t i;

	if (nl > sizeof need) {
		e->unmodelled++;
		return 0;
	}
	if (!kgenome_emu_mem_rd(e, n, need, (unsigned)nl))
		return 0;
	for (i = 0; i + nl <= hl; i++)
		if (kgenome_emu_mem_rd(e, h + i, have, (unsigned)nl) && !memcmp(have, need, nl))
			return h + i;
	return 0;
}

/* The signal-set calls, sigaction and posix_memalign. A sigset_t is glibc's 128 bytes; sigfillset leaves out 32 and 33, which
 * glibc keeps for its threads. Nothing is delivered in a run, so sigaction only checks the number and answers the old action
 * as the default (zeros: glibc's struct sigaction is 152 bytes on amd64, 140 on i386). */
static uint64_t lin_mem_sig(struct kgenome_emu *e, const struct lin_model *m)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), a2 = kgenome_emu_lin_arg(e, 2);
	const uint64_t fail = e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	uint8_t set[152];
	uint64_t at;
	uint8_t b = 0;

	switch (m->op) {
	case O_SIGSET:
		memset(set, m->fmt ? 0xff : 0, 128u);
		if (m->fmt) {
			set[3] = 0x7f;          /* signal 32 (bit 31) and 33 (bit 32) */
			set[4] = 0xfe;
		}
		return kgenome_emu_mem_wr(e, a0, set, 128u) ? 0u : fail;
	case O_SIGBIT:
	case O_SIGACTION:
		if ((uint32_t)(m->op == O_SIGBIT ? a1 : a0) - 1u >= 64u ||
		    (m->op == O_SIGACTION && ((uint32_t)a0 == 9u || (uint32_t)a0 == 19u))) {   /* SIGKILL, SIGSTOP */
			lin_set_errno(e, 22);   /* EINVAL */
			return fail;
		}
		if (m->op == O_SIGACTION) {
			memset(set, 0, sizeof set);
			return !a2 || kgenome_emu_mem_wr(e, a2, set, e->bits == 64 ? 152u : 140u) ? 0u : fail;
		}
		at = a0 + ((uint32_t)a1 - 1u) / 8u;
		if (!kgenome_emu_mem_rd(e, at, &b, 1u))
			return fail;
		if (m->fmt == 2u)
			return (b >> (((uint32_t)a1 - 1u) & 7u)) & 1u;
		b = (uint8_t)(m->fmt ? b & ~(1u << (((uint32_t)a1 - 1u) & 7u)) : b | (1u << (((uint32_t)a1 - 1u) & 7u)));
		return kgenome_emu_mem_wr(e, at, &b, 1u) ? 0u : fail;
	case O_MEMALIGN:                        /* posix_memalign(&p, align, size): a power of two, a multiple of a pointer */
		if (!a1 || (a1 & (a1 - 1u)) || a1 % (e->bits == 64 ? 8u : 4u))
			return 22;
		at = lin_alloc(e, a2 + a1);
		if (!at)
			return 12;              /* ENOMEM */
		at = (at + a1 - 1u) & ~(a1 - 1u);
		return kgenome_emu_mem_wr(e, a0, &at, e->bits == 64 ? 8u : 4u) ? 0u : 14u;
	default:
		return 0;
	}
}

/* The calendar, the user, the stat family and the last answers (emu_lin_libc_env.c fills the structs). */
static uint64_t lin_mem_env(struct kgenome_emu *e, const struct lin_model *m, int *stop_out)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), a2 = kgenome_emu_lin_arg(e, 2);
	const uint64_t fail = e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu, page = lin_errno_page(e);
	const unsigned w = e->bits == 64 ? 8u : 4u;
	uint64_t a[6] = { 0 }, t = 0, i;
	uint8_t c = 0;

	switch (m->op) {
	case O_STRTOK:
		return lin_strtok(e, a0, a1, &e->lin->tok);
	case O_STRTOK_R:
		if (!kgenome_emu_mem_rd(e, a2, &t, w))
			return 0;
		i = lin_strtok(e, a0, a1, &t);
		(void)kgenome_emu_mem_wr(e, a2, &t, w);
		return i;
	case O_MEMCHR:
		for (i = 0; i < a2 && i < LIN_STR_MAX * 64u && kgenome_emu_mem_rd(e, a0 + i, &c, 1u); i++)
			if (c == (uint8_t)a1)
				return a0 + i;
		return 0;
	case O_STRSTR:
		return lin_strstr(e, a0, a1);
	case O_XSTAT:                           /* __xstat(ver, path, buf): the call stat makes (fmt: its amd64 number, 0x80 the
						 * 64 name); the chain writes amd64's struct stat or i386's stat64, so i386's
						 * __xstat (the 88-byte struct stat) is not answered */
		if (e->bits != 64 && !(m->fmt & 0x80u)) {
			e->unmodelled++;
			return 0;
		}
		a[0] = a1;
		a[1] = a2;
		return lin_sys_args(e, m->fmt & 0x7fu, a, stop_out);
	case O_TM_R:                            /* localtime_r(timep, tm): UTC, the guest has no zone (emu_lin_libc_env.c) */
	case O_TM:
		i = m->op == O_TM ? (page ? page + LIN_PAGE_TM : 0u) : a1;
		if (!i || !kgenome_emu_mem_rd(e, a0, &t, w))
			return 0;
		return kgenome_emu_lin_tm(e, w == 8u ? (int64_t)t : (int64_t)(int32_t)t, i, page ? page + 224u : 0u) ? i : 0u;
	case O_PWUID_R:                         /* getpwuid_r(uid, pwd, buf, len, result): the one user, whatever is asked */
		t = (uint64_t)kgenome_emu_lin_passwd(e, a1, a2, kgenome_emu_lin_arg(e, 3));
		i = t ? 0u : a1;
		(void)kgenome_emu_mem_wr(e, kgenome_emu_lin_arg(e, 4), &i, w);
		return t;
	case O_PWUID:
		return page && !kgenome_emu_lin_passwd(e, page + LIN_PAGE_PW, page + LIN_PAGE_PW_STR, 64u) ? page + LIN_PAGE_PW : 0u;
	case O_WCTOB:                           /* the C locale: one byte is the 7-bit range, EOF past it */
		return (uint32_t)a0 < 128u ? (uint32_t)a0 : fail;
	case O_BTOWC:
		return (uint32_t)a0 < 128u ? (uint32_t)a0 : 0xffffffffu;   /* WEOF */
	case O_ERROR:                           /* error(status, errnum, fmt, ...): a status ends the program, as exit does */
		if (!(uint32_t)a0)
			return 0;
		snprintf(e->detail, sizeof e->detail, "error(%u)", (unsigned)(uint32_t)a0);
		*stop_out = KGENOME_EMU_STOP_EXIT + 1;
		return 0;
	case O_GETIFADDRS:                      /* no interface: the list is empty */
		t = 0;
		return kgenome_emu_mem_wr(e, a0, &t, w) ? 0u : fail;
	case O_STRPBRK:                         /* the first byte of s that is one of `accept` */
		for (i = 0; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, a0 + i, &c, 1u) && c; i++)
			if (lin_strchr(e, a1, c, 0))
				return a0 + i;
		return 0;
	case O_STRSPN:                          /* the length of the run of bytes in (strspn) or not in (strcspn) the set */
		for (i = 0; i < LIN_STR_MAX && kgenome_emu_mem_rd(e, a0 + i, &c, 1u) && c; i++)
			if (!lin_strchr(e, a1, c, 0) != !!m->fmt)
				break;
		return i;
	default:
		return lin_mem_sig(e, m);
	}
}

/* The string, character, random, directory and the remaining MEM answers (header: owner, 2026-12-16, the logs of 255 runs). */
static uint64_t lin_mem_more(struct kgenome_emu *e, const struct lin_model *m, int *stop_out)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), a2 = kgenome_emu_lin_arg(e, 2);
	const uint64_t fail = e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	uint64_t a[6] = { 0 }, i, r;
	uint8_t c = 0, d = 0;
	unsigned k;

	switch (m->op) {
	case O_STRCAT:
	case O_STRNCAT:
		i = lin_strlen(e, a1);
		if (m->op == O_STRNCAT && a2 < i)
			i = a2;
		r = a0 + lin_strlen(e, a0);
		(void)kgenome_emu_mem_copy(e, r, a1, i);
		(void)kgenome_emu_mem_wr(e, r + i, &c, 1u);
		return a0;
	case O_STRNLEN:
		for (i = 0; i < a1 && i < LIN_STR_MAX && kgenome_emu_mem_rd(e, a0 + i, &c, 1u) && c; i++)
			;
		return i;
	case O_STRCHR:
	case O_STRRCHR:
		return lin_strchr(e, a0, (uint8_t)a1, m->op == O_STRRCHR);
	case O_STRCASECMP:
	case O_STRNCASECMP:
		for (i = 0; i < LIN_STR_MAX && (m->op == O_STRCASECMP || i < a2); i++) {
			if (!kgenome_emu_mem_rd(e, a0 + i, &c, 1u) || !kgenome_emu_mem_rd(e, a1 + i, &d, 1u))
				break;
			c = (uint8_t)(c >= 'A' && c <= 'Z' ? c + 32 : c);
			d = (uint8_t)(d >= 'A' && d <= 'Z' ? d + 32 : d);
			if (c != d || !c)
				break;
		}
		return m->op == O_STRNCASECMP && i >= a2 ? 0u : (uint64_t)(int64_t)((int)c - (int)d);
	case O_MKDTEMP:                         /* the name, then mkdir as the call makes it (the chain answers it) */
		if (!lin_tmpname(e, a0))
			return 0;
		a[0] = a0;
		a[1] = 0700;
		return lin_sys_args(e, 83u, a, stop_out) == fail ? 0u : a0;
	case O_MKSTEMP:                         /* the name, then open(O_RDWR | O_CREAT | O_EXCL, 0600) */
		if (!lin_tmpname(e, a0))
			return fail;
		a[0] = a0;
		a[1] = 0xc2u;
		a[2] = 0600;
		return lin_sys_args(e, LIN_NR_OPEN, a, stop_out);
	case O_GETCWD:                          /* getcwd(NULL, size) allocates, as glibc does (size 0: what the path needs) */
		a[0] = a0 ? a0 : lin_alloc(e, a1 ? a1 : KGENOME_EMU_PAGE);
		a[1] = a0 || a1 ? a1 : KGENOME_EMU_PAGE;
		return a[0] && lin_sys_args(e, 79u, a, stop_out) != fail ? a[0] : 0u;
	case O_SETLOCALE:                       /* the C locale is the one there is, whatever is asked */
		return lin_errno_page(e) ? lin_errno_page(e) + 208u : 0u;
	case O_CTYPE_B:
		return lin_ctype(e, 0);
	case O_CTYPE_LOWER:
		return lin_ctype(e, 1);
	case O_CTYPE_UPPER:
		return lin_ctype(e, 2);
	case O_SRAND:
		e->lin->rand_next = (uint32_t)a0;
		e->lin->rand_set = 1;
		return 0;
	case O_RAND:                            /* POSIX's sample generator: deterministic, so a run repeats; not glibc's sequence */
		if (!e->lin->rand_set) {
			e->lin->rand_next = 1;
			e->lin->rand_set = 1;
		}
		e->lin->rand_next = e->lin->rand_next * 1103515245u + 12345u;
		return (e->lin->rand_next / 65536u) % 32768u;
	case O_SYSCALL:                         /* syscall(nr, ...): the guest's own number, its six arguments after it */
		for (k = 0; k < 6u; k++)
			a[k] = kgenome_emu_lin_arg(e, k + 1u);
		return lin_sys_args(e, e->bits == 64 ? a0 : kgenome_emu_sys_i386_nr(a0 & 0xffffffffu), a, stop_out);
	case O_OPENDIR:                         /* a DIR is a block whose first word is its descriptor; it lists nothing */
		a[0] = a0;
		a[1] = 0x10000u;                /* O_RDONLY | O_DIRECTORY */
		r = lin_sys_args(e, LIN_NR_OPEN, a, stop_out);
		if (r == fail)
			return 0;
		i = lin_alloc(e, 64u);
		if (i)
			(void)kgenome_emu_mem_wr(e, i, &r, 4u);
		return i;
	case O_FDOPENDIR:
		i = lin_alloc(e, 64u);
		if (i)
			(void)kgenome_emu_mem_wr(e, i, &a0, 4u);
		return i;
	case O_DIRFD:
	case O_CLOSEDIR:
		r = 0;
		if (!a0 || !kgenome_emu_mem_rd(e, a0, &r, 4u)) {
			lin_set_errno(e, 9);    /* EBADF */
			return fail;
		}
		if (m->op == O_DIRFD)
			return r;
		a[0] = r;
		return lin_sys_args(e, LIN_NR_CLOSE, a, stop_out);
	case O_SSLEAY:                          /* OpenSSL 1.0.2g's number: a program that checks the version finds one it knows */
		return 0x1000207fu;
	case O_FEXECVE:                         /* exec of an open file: the run hands off, as execve's does */
		snprintf(e->detail, sizeof e->detail, "fexecve(%llu)", (unsigned long long)a0);
		*stop_out = KGENOME_EMU_STOP_HANDOFF + 1;
		return 0;
	default:
		return lin_mem_env(e, m, stop_out);
	}
}

/* A copy or fill that could not write all it was asked to is the program's crash (glibc's would take SIGSEGV): the run ends FAULT
 * at the call, the failed write having said where (fault_va). It answered `ans` as if every byte were there, and the program went
 * on (owner, 2026-12-16; emu-memmove-callback-review.md). */
/* KNOWN DEFECT EMU-FAULT-DETAIL-EMPTY (2026-12-16, M) [sev L]: a FAULT ended here sets no detail, so kgenome_emu_stop_detail is "" where a fault in
 * guest code says "read at X from rip Y"; nor does it say a READ of the source failed (strcpy from an unmapped address), only the copy's short count.
 * Trigger: strcpy from an unrelocated pointer (varlab dyn plain, src 0xa34c, EMU-PIE-RELATIVE). Reproducer: /mnt/games/normtest/varlab/tools/vprobe /mnt/games/normtest/varlab/corpus/eragon.dyn.plain
 * 100000000. Fix: take e and the model's name, and write "<name> read|write at <va> from rip <call site>" into e->detail before the stop. */
static uint64_t lin_wrote(int all, uint64_t ans, int *stop_out)
{
	if (!all)
		*stop_out = KGENOME_EMU_STOP_FAULT + 1;
	return ans;
}

static uint64_t lin_mem(struct kgenome_emu *e, const struct lin_model *m, int *stop_out)
{
	const unsigned op = m->op;
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), a2 = kgenome_emu_lin_arg(e, 2);
	uint8_t c = 0, d = 0;
	uint64_t i;

	switch (op) {
	case O_STRLEN:
		return lin_strlen(e, a0);
	case O_ARG:
		return kgenome_emu_lin_arg(e, m->fmt);
	case O_NGETTEXT:
		return kgenome_emu_lin_arg(e, m->fmt + (kgenome_emu_lin_arg(e, m->fmt + 2u) == 1u ? 0u : 1u));
	case O_MEMSET:
		for (i = 0, c = (uint8_t)a1; i < a2 && kgenome_emu_mem_wr(e, a0 + i, &c, 1u); i++)
			;
		return lin_wrote(i == a2, a0, stop_out);
	case O_MEMCPY:
	case O_MEMPCPY:
		return lin_wrote(kgenome_emu_mem_copy(e, a0, a1, a2) == a2, op == O_MEMPCPY ? a0 + a2 : a0, stop_out);
	case O_STRCPY:
		i = lin_strlen(e, a1) + 1u;
		return lin_wrote(kgenome_emu_mem_copy(e, a0, a1, i) == i, a0, stop_out);
	case O_STRCMP:
		for (i = 0; i < LIN_STR_MAX; i++) {
			if (!kgenome_emu_mem_rd(e, a0 + i, &c, 1u) || !kgenome_emu_mem_rd(e, a1 + i, &d, 1u) || c != d || !c)
				break;
		}
		return (uint64_t)(int64_t)((int)c - (int)d);
	case O_ISSPACE:
		return a0 == ' ' || (a0 >= '\t' && a0 <= '\r');
	case O_ERRNO:
		return lin_errno_page(e);
	case O_STRERROR:
		return lin_errno_page(e) ? lin_errno_page(e) + 64u : 0u;
	case O_GUARD_ACQ:                       /* 1: the guarded static is not made yet, the caller makes it */
		return kgenome_emu_mem_rd(e, a0, &c, 1u) && !c;
	case O_GUARD_REL:
		c = 1;
		(void)kgenome_emu_mem_wr(e, a0, &c, 1u);
		return 0;
	case O_STPCPY:
		i = lin_strlen(e, a1);
		return lin_wrote(kgenome_emu_mem_copy(e, a0, a1, i + 1u) == i + 1u, a0 + i, stop_out);
	case O_STRNCPY:                         /* the string, then zeros to n, as strncpy pads */
		i = lin_strlen(e, a1);
		if (kgenome_emu_mem_copy(e, a0, a1, i < a2 ? i : a2) != (i < a2 ? i : a2))
			return lin_wrote(0, a0, stop_out);
		for (c = 0; i < a2 && kgenome_emu_mem_wr(e, a0 + i, &c, 1u); i++)
			;
		return lin_wrote(i >= a2, a0, stop_out);
	case O_STRNCMP:
	case O_MEMCMP:
		for (i = 0; i < a2 && i < LIN_STR_MAX * 64u; i++) {
			if (!kgenome_emu_mem_rd(e, a0 + i, &c, 1u) || !kgenome_emu_mem_rd(e, a1 + i, &d, 1u) || c != d ||
			    (op == O_STRNCMP && !c))
				break;
		}
		return i < a2 ? (uint64_t)(int64_t)((int)c - (int)d) : 0u;
	case O_TOLOWER:
		return a0 >= 'A' && a0 <= 'Z' ? a0 + 32u : a0;
	case O_TOUPPER:
		return a0 >= 'a' && a0 <= 'z' ? a0 - 32u : a0;
	case O_STRTO:
		return lin_strto(e, m->fmt);
	case O_DIRNAME:
	case O_BASENAME:
	case O_XPG_BASENAME:
	case O_REALPATH:
		return lin_path(e, op, stop_out);
	case O_SYSCONF:
		return lin_sysconf(e, a0);
	case O_PAGESIZE:
		return lin_sysconf(e, 30);      /* _SC_PAGESIZE: the one page size of the model */
	case O_GETLOGIN:
		return lin_errno_page(e) ? lin_errno_page(e) + 160u : 0u;
	case O_GETLOGIN_R:
		if (a1 < 5u)
			return 34;              /* ERANGE */
		return kgenome_emu_mem_wr(e, a0, "user", 5u) ? 0u : 14u;
	case O_FDELT:                           /* FD_SET's word index; past FD_SETSIZE glibc's fortify aborts */
		if (a0 >= 1024u) {
			snprintf(e->detail, sizeof e->detail, "__fdelt_chk");
			*stop_out = KGENOME_EMU_STOP_EXIT + 1;
			return 0;
		}
		return a0 / (e->bits == 64 ? 64u : 32u);
	case O_ONE:
		return 1;
	case O_ALL_ONES:                        /* uselocale: the locale before was the global one, LC_GLOBAL_LOCALE; getopt: no option */
		return e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;
	default:
		return lin_mem_more(e, m, stop_out);
	}
}

/* OUT: answered by the output half of emu_lin_libc_fmt.c, which keeps what is printed (kgenome_emu_lin_out). */
static uint64_t lin_out(struct kgenome_emu *e, const struct lin_model *m)
{
	struct kgenome_emu_lin_out_req q;

	memset(&q, 0, sizeof q);
	q.kind = m->op == O_PUTS ? KGENOME_EMU_LIN_OUT_STR : m->op == O_FWRITE ? KGENOME_EMU_LIN_OUT_BYTES :
		 m->op == O_FPUTC ? KGENOME_EMU_LIN_OUT_CHAR : m->op == O_PERROR ? KGENOME_EMU_LIN_OUT_PERROR : KGENOME_EMU_LIN_OUT_FORMAT;
	q.newline = (uint8_t)(m->op == O_PUTS && m->fmt);
	q.fmt_arg = m->fmt;
	q.va_arg = (uint8_t)(m->op == O_VA);
	return kgenome_emu_lin_out(e, &q);
}

/* FMT: sprintf and its kin write the text (snprintf at most its size, argument 1) and answer its length. */
static uint64_t lin_fmt(struct kgenome_emu *e, const struct lin_model *m)
{
	const unsigned op = m->op & 0x7fu;
	const struct kgenome_emu_lin_fmt_req q = { kgenome_emu_lin_arg(e, 0), op == O_SN ? kgenome_emu_lin_arg(e, 1) : UINT64_MAX,
						   m->fmt, (uint8_t)(op == O_VA || (m->op & 0x80u)), KGENOME_EMU_OBS_D_BUILT, 0, 0 };

	return kgenome_emu_lin_format(e, &q);
}

/* NET: the resolver and the byte-order helpers, the Windows environment's with glibc's layouts (emu_win_net.c). */
static uint64_t lin_net(struct kgenome_emu *e, const struct lin_model *m)
{
	struct kgenome_emu_net_req q = { m->name, { 0, 0, 0, 0 }, 1 };
	unsigned k;
	int mine = 0;
	uint64_t r;

	for (k = 0; k < 4u; k++)
		q.a[k] = kgenome_emu_lin_arg(e, k);
	r = kgenome_emu_net_do(e, &q, &mine);
	if (!mine)
		e->unmodelled++;
	return r;
}

/* CODE: `fn` is entered by the stub's `ret` (found on top of the stack) and returns where the caller's call returns to; at its
 * first instruction the stack is as at the stub's, so it is aligned as a function's. */
static uint64_t lin_code(struct kgenome_emu *e, unsigned op)
{
	const unsigned ws = e->bits == 64 ? 8u : 4u;
	const uint64_t sp = e->gpr[KGENOME_EMU_RSP] - ws;
	uint64_t fn;
	uint32_t once = 0;

	if (op == O_ONCE) {
		const uint64_t ctl = kgenome_emu_lin_arg(e, 0);

		fn = kgenome_emu_lin_arg(e, 1);
		if (!kgenome_emu_mem_rd(e, ctl, &once, 4u) || once)
			return 0;               /* done before, or no control word: nothing runs */
		once = 1;
		if (!kgenome_emu_mem_wr(e, ctl, &once, 4u))
			return 0;
	} else {
		const uint64_t t = kgenome_emu_lin_arg(e, 0), one = 1;

		if (e->bits != 64) {            /* i386: the routine's argument would have to be laid out below: not done */
			e->unmodelled++;
			return 11;              /* EAGAIN: the thread was not made */
		}
		fn = kgenome_emu_lin_arg(e, 2);
		if (t)
			(void)kgenome_emu_mem_wr(e, t, &one, 8u);
		e->gpr[KGENOME_EMU_RDI] = kgenome_emu_lin_arg(e, 3);
	}
	if (!fn || !kgenome_emu_mem_wr(e, sp, &fn, ws))
		return 0;
	e->gpr[KGENOME_EMU_RSP] = sp;
	return 0;
}

/* THR: what the run's one thread is told (the header's THR). */
static uint64_t lin_thr(struct kgenome_emu *e, const struct lin_model *m)
{
	struct kgenome_emu_lin *L = e->lin;
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), zero = 0;
	const uint32_t z32 = 0;

	switch (m->op) {
	case O_KEY_NEW:
		if (L->n_key >= KGENOME_EMU_LIN_KEYS)
			return 11;              /* EAGAIN */
		if (!L->key && !(L->key = calloc(KGENOME_EMU_LIN_KEYS, sizeof *L->key)))
			return 11;
		if (!kgenome_emu_mem_wr(e, a0, &L->n_key, 4u))
			return 22;              /* EINVAL: no place for the key */
		L->key[L->n_key++] = 0;
		return 0;
	case O_KEY_SET:
		if ((uint32_t)a0 >= L->n_key || a0 > UINT32_MAX)
			return 22;              /* EINVAL: no such key */
		L->key[a0] = a1;
		return 0;
	case O_KEY_GET:
		return (uint32_t)a0 < L->n_key && a0 <= UINT32_MAX ? L->key[a0] : 0u;
	case O_SELF:
		return 1;
	case O_STACKSIZE: {
		const uint64_t sz = 8u << 20;

		(void)kgenome_emu_mem_wr(e, a1, &sz, e->bits == 64 ? 8u : 4u);
		return 0;
	}
	case O_SCHED:
		(void)kgenome_emu_mem_wr(e, a1, &z32, 4u);
		(void)kgenome_emu_mem_wr(e, kgenome_emu_lin_arg(e, 2), &z32, 4u);
		return 0;
	case O_PUT_I0:
	case O_PUT_W0: {
		const uint64_t at = kgenome_emu_lin_arg(e, m->fmt);

		if (at)                         /* a NULL is "not wanted", as the library reads it */
			(void)kgenome_emu_mem_wr(e, at, m->op == O_PUT_I0 ? (const void *)&z32 : (const void *)&zero,
						 m->op == O_PUT_I0 || e->bits != 64 ? 4u : 8u);
		return 0;
	}
	case O_TIMEDOUT:
		return 110;                     /* ETIMEDOUT */
	default:
		return 0;
	}
}

/* FILE: glibc's FILE as far as a program reads it (the header's FILE). A failed call answers as libc: NULL or -1 and errno. */
#define FILE_SIZE  256u         /* glibc's struct is 216 bytes on amd64, 148 on i386 */
#define FILE_MAGIC 0xfbad2488u  /* _flags of an open stream */

static int lin_is_err(const struct kgenome_emu *e, uint64_t r)
{
	return e->bits == 64 ? r == ~(uint64_t)0 : r == 0xffffffffu;
}

/* The descriptor of the FILE at `f`, or ~0 when it cannot be read. */
static uint64_t lin_file_fd(struct kgenome_emu *e, uint64_t f)
{
	int32_t fd = -1;

	if (!f || !kgenome_emu_mem_rd(e, f + (e->bits == 64 ? 0x70u : 0x38u), &fd, 4u))
		return ~(uint64_t)0;
	return (uint64_t)(int64_t)fd;
}

/* A FILE over `fd`, 0 when no block. */
static uint64_t lin_file_new(struct kgenome_emu *e, uint64_t fd)
{
	const uint64_t f = lin_alloc(e, FILE_SIZE);
	const uint32_t magic = FILE_MAGIC, d = (uint32_t)fd;

	if (f && (!kgenome_emu_mem_wr(e, f, &magic, 4u) || !kgenome_emu_mem_wr(e, f + (e->bits == 64 ? 0x70u : 0x38u), &d, 4u)))
		return 0;
	return f;
}

static uint64_t lin_file(struct kgenome_emu *e, unsigned op, int *stop_out)
{
	const uint64_t a0 = kgenome_emu_lin_arg(e, 0), a1 = kgenome_emu_lin_arg(e, 1), a2 = kgenome_emu_lin_arg(e, 2);
	uint64_t a[6] = { 0, 0, 0, 0, 0, 0 }, r, fd;
	uint8_t c = 0;

	switch (op) {
	case O_FOPEN: {                         /* the mode's first letter and a '+' make open's flags */
		uint8_t m[4] = { 0, 0, 0, 0 };
		unsigned k;
		uint64_t fl;

		for (k = 0; k < 3u && kgenome_emu_mem_rd(e, a1 + k, &m[k], 1u) && m[k]; k++)
			;
		fl = m[0] == 'r' ? 0u : m[0] == 'w' ? 0x241u : m[0] == 'a' ? 0x441u : ~(uint64_t)0;   /* CREAT|TRUNC, CREAT|APPEND */
		if (fl == ~(uint64_t)0) {
			lin_set_errno(e, 22);
			return 0;
		}
		if (memchr(m, '+', sizeof m))
			fl = (fl & ~3u) | 2u;           /* O_RDWR */
		a[0] = a0;
		a[1] = fl;
		a[2] = 0666;
		r = lin_sys_args(e, LIN_NR_OPEN, a, stop_out);
		return lin_is_err(e, r) ? 0u : lin_file_new(e, r);
	}
	case O_FDOPEN:
		return lin_file_new(e, a0);
	case O_FILENO:
		fd = lin_file_fd(e, a0);
		return e->bits == 64 ? fd : fd & 0xffffffffu;
	case O_FCLOSE:
		a[0] = lin_file_fd(e, a0);
		r = lin_sys_args(e, LIN_NR_CLOSE, a, stop_out);
		return lin_is_err(e, r) ? r : 0u;
	case O_FGETC: {                         /* one byte through the errno page's scratch word */
		const uint64_t page = lin_errno_page(e);

		a[0] = lin_file_fd(e, a0);
		a[1] = page + 256u;
		a[2] = 1;
		if (!page || lin_sys_args(e, LIN_NR_READ, a, stop_out) != 1u || !kgenome_emu_mem_rd(e, page + 256u, &c, 1u))
			return e->bits == 64 ? ~(uint64_t)0 : 0xffffffffu;   /* EOF */
		return c;
	}
	case O_FGETS: {                         /* a chunk, cut after its first newline, the rest given back by a seek */
		const uint64_t want = a1 > 1u ? (a1 - 1u < 4096u ? a1 - 1u : 4096u) : 0u;
		uint64_t k;
		uint8_t z = 0;

		fd = lin_file_fd(e, a2);
		if (!want || fd == ~(uint64_t)0)
			return 0;
		a[0] = fd;
		a[1] = a0;
		a[2] = want;
		r = lin_sys_args(e, LIN_NR_READ, a, stop_out);
		if (lin_is_err(e, r) || !r || r > want)
			return 0;                       /* the end, or an error: NULL */
		for (k = 0; k < r && kgenome_emu_mem_rd(e, a0 + k, &c, 1u) && c != '\n'; k++)
			;
		if (k < r) {
			k++;                            /* the newline is kept */
			a[1] = (uint64_t)-(int64_t)(r - k);
			a[2] = 1;                       /* SEEK_CUR */
			(void)lin_sys_args(e, LIN_NR_LSEEK, a, stop_out);
		}
		(void)kgenome_emu_mem_wr(e, a0 + k, &z, 1u);
		return a0;
	}
	case O_FREAD:
		if (!a1 || (a2 && a1 > UINT64_MAX / a2))
			return 0;
		a[0] = lin_file_fd(e, kgenome_emu_lin_arg(e, 3));
		a[1] = a0;
		a[2] = a1 * a2;
		r = lin_sys_args(e, LIN_NR_READ, a, stop_out);
		return lin_is_err(e, r) ? 0u : r / a1;
	case O_FSEEK:
	case O_FTELL:
	case O_REWIND:
		a[0] = lin_file_fd(e, a0);
		a[1] = op == O_FSEEK ? a1 : 0u;
		a[2] = op == O_FSEEK ? a2 : op == O_FTELL ? 1u : 0u;
		r = lin_sys_args(e, LIN_NR_LSEEK, a, stop_out);
		return op == O_FTELL || lin_is_err(e, r) ? r : 0u;
	default:
		return 0;
	}
}

uint64_t kgenome_emu_lin_do(struct kgenome_emu *e, unsigned id, int *stop_out)
{
	const struct lin_model *m;

	*stop_out = 0;
	if (id >= LIN_N) {
		const uint32_t r = lin_rule(e, id);

		switch (r >> 24) {
		case KGENOME_EMU_LIN_R_SYS:
			return lin_sys_call(e, r & 0xffffffu, 6u, stop_out);
		case KGENOME_EMU_LIN_R_AS:
			if ((r & 0xffffffu) < LIN_N)
				return kgenome_emu_lin_do(e, r & 0xffffffu, stop_out);
			break;
		case KGENOME_EMU_LIN_R_DTOR:
			return 0;
		default:
			break;
		}
		e->unmodelled++;
		return 0;
	}
	m = &lin_model[id];
	switch (m->kind) {
	case K_START:
		return lin_start_main(e);
	case K_EXIT:
	case K_END:
		snprintf(e->detail, sizeof e->detail, "%s", m->name);
		*stop_out = KGENOME_EMU_STOP_EXIT + 1;
		return 0;
	case K_SYS:
		return lin_sys(e, id, stop_out);
	case K_HEAP:
		return lin_heap(e, m->op);
	case K_MEM:
		return lin_mem(e, m, stop_out);
	case K_OUT:
		return lin_out(e, m);
	case K_FMT:
		return lin_fmt(e, m);
	case K_NET:
		return lin_net(e, m);
	case K_FILE:
		return lin_file(e, m->op, stop_out);
	case K_CODE:
		return lin_code(e, m->op);
	case K_THR:
		return lin_thr(e, m);
	default:
		return 0;                       /* K_VAL */
	}
}
