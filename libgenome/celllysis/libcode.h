/*
 * libcode.h - THE STATIC LIBRARY'S CODE, where no symbol names it: found from the start routine, then widened by where the linker put the library.
 *
 * WHY IT EXISTS (measured 2026-12-13, aarch64 glibc static, stripped: 962 functions, 361 KB of library code, the author's one function 40 bytes). The finder
 * (trueline.h) has two sources of evidence and a stripped static file leaves neither a word about CODE: the symbol tier needs .symtab, and the marker tier reads
 * STRINGS, which are data. The walk then enters the whole library (15868 blocks against 35 with the symbols), and every consumer after it counts libc as the program.
 * KGENOME_REG_LIBGUESS is where this declares: it is evidence of the same rank as the marker span, never the exact STATICLIB the walk's gate honours.
 *
 * NO STRING IS COMPARED HERE, and none is an input (owner 2026-12-13: "không được sử dụng hardcoded string để so sánh vì nó có nhiều flaw khi scan"), and no function SHAPE
 * (no CFG signature) is matched (owner, repeatedly). The string seeds failed two ways, both measured: the linker merges identical string TAILS, so an author's literal "%d" lay
 * inside libc's "%s%d" and its code was declared library (11095 author bytes, x86-64 -O2: LIBCODE-TAILMERGE), and any program can carry a library's strings.
 *
 * WHAT IT READS, all of it the engine's already (rule 2: nothing is decoded or scanned beyond one straight run of the entry routine):
 *   - the walk's blocks (kgenome_cfg_obj): `fn` says which function owns a block (kgenome_fntab_blocks_own), `call[]` and `succ[]` say what it reaches;
 *   - the object's ENTRY (a file offset) and the object's cell space, to read the argument the entry routine gives each call (one cursor over its first block);
 *   - the alignment of the executable section the start function is in (`gap`);
 *   - the map (regions.h), which it declares into.
 *
 * THE RULE, in three steps, each a fact of how a program is linked and started.
 *
 *  1. THE START FUNCTION. The entry routine of a program linked with its C library loads the address of `main` into the first argument register and calls the library's start
 *     function (x86-64 `mov rdi, main; call __libc_start_main`; aarch64 `adrp x0, main; add x0, x0, #lo; bl __libc_start_main`). The library calls `main` through that pointer: no direct
 *     edge, which is why no call closure ever reaches the program from here. A callee of the entry routine is a SEED only when the entry routine hands it, in the first argument
 *     register at that call, a constant that is the entry of a function the walk made. An entry routine with no such call is not a C runtime's (a hand-written `_start`, a packed
 *     program): NOTHING is declared and the result says so (`c_runtime` 0). An architecture whose argument register is not known here (kgenome_libcode_arg0) is the same: nothing.
 *  2. THE CLOSURE. What a library function calls or jumps to directly is library code (a library does not call its program except through a pointer); so is what it falls into.
 *     The entry routine itself is never declared and never entered (on a BTI target it holds `bti c; b main`).
 *  3. THE LAYOUT. The linker puts the program's objects first, then the libraries, then the C library last (crt, the program's objects, the libraries it names, libgcc, libc), so the
 *     start function's object is the first of the C library and everything the walk found above it is library. The edge is found from the facts the file holds: from the start
 *     function walk DOWN over the blocks the closure declared, while the hole to the next lower one is no wider than the section's alignment (the most padding the linker puts
 *     between two objects of one section); where that stops is L0. Every function whose entry lies at or above L0 is library. L0 is the highest of the seeds' (short is the direction).
 *     It is not taken when `main`'s function lies at or above L0 or the entry routine does (the premise "program below library" is then false for this file), or when `gap` is not
 *     a power of two within a page (a section header that is not an alignment of code).
 *
 * MEASURED, and what the measurement is: THROUGH THE ENGINE (the map read back after the declaration), 23 builds of small programs, the program's code taken from the link map, `main` from the
 * unstripped twin's symbol table: 8 x86-64 and 8 aarch64 (gcc 15, glibc static, -O0/-O2, one to three translation units) and 4 aarch64 and 3 x86-64 variants (-O1/-Os/-O3, -lm, qsort,
 * atexit, a program constructor and destructor, one aarch64 static-PIE). In all 23: the `main` the entry routine's argument names is the symbol `main`; 0 program bytes declared; of the walked
 * library, 92.7..93.4 % declared on the 8 aarch64 builds and 87.8..89.9 % on the 8 x86-64 builds (91.0..92.0 % and 73.8..73.9 % on the variants). The callee closure alone was 40.1..45.4 %
 * and 82.2..85.7 %. COUNTER-EXAMPLES, built to see the failure (aarch64 and x86-64): a hand-written `_start` calling the program's own code with no pointer (nolibc): nothing declared; the same
 * `_start` loading a function pointer first (imitation): 80 (aarch64) and 94 (x86-64) program bytes declared, the imitating function and its callee; the program's object linked BETWEEN two uses of
 * libc (crt1 libc a.o libc): `main` lands above L0, the layout step is refused, 0 program bytes (the closure alone declared 132192 / 190222). The measurement is small programs, one toolchain, one
 * libc: it is NOT evidence about real binaries and nothing here was tuned on a corpus (G is the section's alignment, read, not chosen). Do not quote it as one.
 *
 * WHERE THIS IS WRONG (declared, each; "declares too much" is the one that hides a program's code, "too little" only costs analysis):
 *   - TOO MUCH: a program linked in an unusual order puts SOME of its code above L0 while `main` stays below it: that code is declared library. When `main` itself is above L0 the layout
 *     step is refused (measured: the libc-between-objects link). Nothing in a stripped file says the order.
 *   - TOO MUCH: an entry routine that imitates a C runtime (loads a function pointer into the first argument register and calls into the program's own code) is taken for one:
 *     the callee and everything it reaches are declared (measured: 80 and 94 bytes on hand-written starts). Imitating costs the author one instruction.
 *   - TOO MUCH: a section header that claims an alignment above the real padding (a power of two within a page, forged) widens the hole the chain crosses and lowers L0.
 *   - TOO MUCH: a weak symbol the author overrides (a program's own `malloc`) is reached by a library call and is declared too.
 *   - TOO MUCH: a linked static library of a third party placed AFTER the C library (not what gcc does) lies above L0.
 *   - TOO LITTLE: the chain stops early when a library hole wider than the alignment lies between the start function's object and the first object below it (L0 too high);
 *     an entry whose `main` is loaded through memory or a stack slot (not a constant: x86-32 pushes it), an architecture without a known argument register (everything but x86-64
 *     and aarch64: ARM 32-bit, MIPS, RISC-V, PowerPC, x86-32 are NOT measured), a walk cut short (the status says so), and a library function only the program calls when it lies
 *     below L0 (a third-party library the program names, which gcc links before libc: the program's side, analysed, by design).
 *   - NOT MEASURED AT ALL: musl, uClibc, dietlibc, static-PIE on x86-64, a binary of a language that is not C (Go, Rust: no C runtime start), a program built with -nostartfiles.
 */
#ifndef KGENOME_LIBCODE_H
#define KGENOME_LIBCODE_H

#include <stdint.h>

#include "../kgenome_status.h"
#include "../kgenome_budget.h"
#include "regions.h"
#include "cfg.h"
#include "celllysis.h"

/*
 * WHICH CASE THE OBJECT IS - decided once, from facts the engine already holds, by a pure function (kgenome_libcode_select; its decision table is below). Every
 * case but CODE does no work. A case is a VALUE: the engine keeps it on the object (one carrier) and reads it where it declares.
 */
enum kgenome_libcode_case {
	KGENOME_LIBCODE_NONE_FORMAT = 0,        /* no finder for the format (a PE: no CRT finder yet) */
	KGENOME_LIBCODE_NONE_DYNAMIC,           /* a loader brings the library: there is no static library in the file */
	KGENOME_LIBCODE_SYMBOLS,                /* the symbol tier named exact library bytes: nothing is left to guess */
	KGENOME_LIBCODE_NONE_NOENTRY,           /* the object has no entry point: no root */
	KGENOME_LIBCODE_NONE_ARCH,              /* no known argument register: the entry routine's call cannot be read, so it cannot be shown to be a C runtime's */
	KGENOME_LIBCODE_CODE                    /* a static ELF no symbol explains, with an entry and a readable argument: the code tier runs */
};

/* What the engine knows of the object, each a fact it carries already (the routine fills it; this reads nothing else). */
struct kgenome_libcode_probe {
	uint8_t has_finder;     /* the format has a library finder (ELF) */
	uint8_t is_static;      /* kgenome_elf_is_static */
	uint8_t symbols_named;  /* the map holds STATICLIB: the symbol tier found exact bytes */
	uint8_t entry_known;    /* the object's descriptor holds an entry point */
	uint8_t arch_known;     /* kgenome_libcode_arg0 names the first argument register of the object's architecture */
};

/*
 * DECISION TABLE (first row that holds):
 *   no finder for the format ......................... NONE_FORMAT
 *   a loader (PT_INTERP) ............................. NONE_DYNAMIC
 *   the symbols named library bytes (STATICLIB) ...... SYMBOLS      (exact: the guess is not asked)
 *   no entry point ................................... NONE_NOENTRY
 *   no known argument register ....................... NONE_ARCH
 *   otherwise ........................................ CODE
 */
enum kgenome_libcode_case kgenome_libcode_select(const struct kgenome_libcode_probe *p);
const char *kgenome_libcode_case_name(enum kgenome_libcode_case c);

/* The cell register that holds the first argument of a call in `arch` (enum kgenome_arch): 1 and *reg set, 0 when the architecture is not one this reads (x86-64 and aarch64). */
int kgenome_libcode_arg0(unsigned arch, uint8_t *reg);

struct kgenome_libcode_req {
	const struct kgenome_cfg_obj *g;        /* the walk's blocks, ownership made (g->fn_made) */
	uint64_t entry;                         /* the object's entry point, a file offset */
	struct kgenome_regions *map;            /* declared into: LIBGUESS, one range per block of a library function */
	struct kgenome_ledger *led;             /* its working arrays (NULL: none charged) */
	const struct kgenome_cell_space *sp;    /* the object's code: its arch, bytes and the map from an address to a file offset (NULL: nothing is shown, nothing is declared) */
	uint64_t gap;                           /* sh_addralign of the executable section the start function is in; 0 or not a power of two within a page: the layout step is not taken */
};

struct kgenome_libcode_res {
	uint32_t n_seed;        /* callees of the entry routine that were handed a function pointer: the start function(s) */
	uint32_t n_fn;          /* functions declared: the closure of the seeds, then the functions at or above L0 */
	uint32_t n_layout;      /* of them, the ones the layout step added (no library function called them) */
	uint8_t  entry_owned;   /* the entry lies in a block of a function: 0 and nothing is declared (said, not silent) */
	uint8_t  c_runtime;     /* the entry routine handed a function pointer to a callee (a C runtime's start): 0 and nothing is declared */
	uint8_t  layout;        /* the layout step was taken: l0 is set */
	uint64_t main_off;      /* the file offset of the function the first such pointer names (`main`), when c_runtime */
	uint64_t l0;            /* the lowest file offset of the library region, when layout */
	uint64_t bytes;         /* bytes of the blocks declared */
	uint64_t analysed;      /* of them, bytes the map held as decoded before: the walk read them already (unavoidable: the walk is what says which function this is) */
	enum kgenome_status status;     /* OK; TRUNCATED when the walk was cut; the map's or the ledger's refusal; UNSUPPORTED when the walk made no ownership */
};

/* Declare the library code. Returns res->status. Nothing is declared when the ownership was not made, the entry is not shown to be a C runtime's, or a working array was refused (the map is as it was). */
enum kgenome_status kgenome_libcode_declare(const struct kgenome_libcode_req *rq, struct kgenome_libcode_res *res);

#endif /* KGENOME_LIBCODE_H */
