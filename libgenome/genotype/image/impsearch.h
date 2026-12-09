#ifndef KGENOME_GENOTYPE_IMAGE_IMPSEARCH_H
#define KGENOME_GENOTYPE_IMAGE_IMPSEARCH_H

/*
 * impsearch.h - THE IMPORT SET OF AN OBJECT, and the two questions asked of two such sets (owner 2026-12-01: "1. chuẩn hóa tên import và input vào import
 * hash 2. tính import hash (imphash) và impsearch cho file"; "tạo 2 hàm so sánh, 1 hàm so sánh kiểu if subset A in B. một cái là if A == B").
 *
 * ONE PRODUCT, ONE NORMALISATION, TWO ANSWERS. An import's name is normalised once (kgenome_impsearch_name), hashed with the core's 64-bit hash
 * (kof_hash64_str), and the set is the sorted, deduplicated array of those hashes plus a fixed-size mask of them (a Bloom filter of
 * KGENOME_IMPSEARCH_MASK_BITS bits, KGENOME_IMPSEARCH_NAME_BITS bits a name). The same function makes an object's set (from the import tables the engine
 * already parsed: no second parse) and a rule's set (from names). Over two sets: kgenome_impsearch_in (A is a subset of B: the mask first, never a false
 * negative, then the exact check on the sorted arrays) and kgenome_impsearch_equal (A == B: the same count and the same hashes). A key to index many objects
 * by equality could be derived later from the same array; it is not made here (owner: "các vấn đề nối logic sẽ làm sau": no rule, gate, pack table or UI).
 *
 * AN OBJECT WHOSE IMPORT SET IS NOT COMPLETE ANSWERS UNKNOWN, NEVER "NOT CONTAINED" (owner 2026-12-01: "không về sau cái import search này lại mang tính
 * filter thì chết miss hết malware"). Not complete: a static or stripped ELF with no .dynsym imports, a packed object, a PE that resolves its APIs itself
 * (walking PEB.Ldr, API hashing), a table cut by a budget. A caller that uses impsearch as a gate MUST read it as three states:
 *
 *     import set complete, S contained      -> OPEN:    run the diagnose that verifies the behaviour (lineage)
 *     import set complete, S not contained  -> CLOSED:  skip (the saving)
 *     import set incomplete or absent       -> UNKNOWN: must NOT close; the engine takes another route (syscall / walk route; emulate / apihash in a
 *                                                       deep scan)
 *
 * "Complete" is what the engine can say is whole: a dynamic ELF with .dynsym imports, a PE with an import table that is not packed and does not walk PEB.Ldr.
 * TODO(owner): a packed PE and a PE that resolves its own APIs are COMPLETE today when their import table parsed whole - telling them apart needs the
 * apihash shape check and the packer verdict, which are later logic; until then such a table reads as whole although the program calls more than it lists.
 */

#include <stddef.h>
#include <stdint.h>
#include <kofcore.h>
#include "../../kgenome_budget.h"

struct kgenome_elf_tables;   /* the object's symbol records, genotype/image/elf_image.h */

struct kgenome_pe_info;
struct kgenome_pe_imptab;
struct kgenome_elf_info;

/* The mask: DEFAULTS (coordinator, 2026-12-01), not the owner's numbers. TODO(owner): m and k. 1024 bits and 3 a name keep a false pass of the mask below
 * 1% for a rule of 4 names in an object of 100 imports (the formula (1 - e^(-k n / m))^(k s)); the exact check after it is never wrong. */
#define KGENOME_IMPSEARCH_MASK_LOG2 10u
#define KGENOME_IMPSEARCH_MASK_BITS (1u << KGENOME_IMPSEARCH_MASK_LOG2)
#define KGENOME_IMPSEARCH_NAME_BITS 3u
/* The longest normalised name kept whole; a longer one is cut and the set says PARTIAL (a cut name is another name). */
#define KGENOME_IMPSEARCH_NAME_MAX  512u

/* What the set is: complete, absent, or not whole. A set that is not COMPLETE answers UNKNOWN to both questions. */
enum kgenome_impsearch_state {
	KGENOME_IMPSEARCH_COMPLETE = 0,         /* every import the object declares is in the set (the set may be empty: a dynamic object that imports nothing) */
	KGENOME_IMPSEARCH_NONE,                 /* the object declares no import table at all (a static ELF, a PE with no import directory): unknown, not empty */
	KGENOME_IMPSEARCH_PARTIAL,              /* the table was read in part (a thunk budget, a cut name, a delay-import directory not read) */
	KGENOME_IMPSEARCH_OVER_BUDGET           /* the caller's ledger refused the set: nothing is held */
};

/* The answer of a question: a set that is not complete answers UNKNOWN, which a caller must never read as NO. */
enum kgenome_impsearch_answer {
	KGENOME_IMPSEARCH_NO = 0,
	KGENOME_IMPSEARCH_YES,
	KGENOME_IMPSEARCH_UNKNOWN
};

/* THE SET. See the head of this file: read `state` before either question, and never treat UNKNOWN as NO. */
struct kgenome_impsearch {
	uint64_t *v;                            /* the name hashes, sorted, no two equal */
	uint32_t n;
	uint64_t mask[KGENOME_IMPSEARCH_MASK_BITS / 64u];
	enum kgenome_impsearch_state state;     /* (what `v` holds, n * 8 bytes, is charged to the ledger of the request: kgenome_impsearch_bytes) */
};

/* THE REQUEST: one of the three inputs - a PE (`pe`, `imp`), an ELF (`elf`), or, with neither, a rule's `names` (none: the empty set, complete). `lg` is the caller's ledger (NULL: none), charged for `v` while the set lives. */
struct kgenome_impsearch_req {
	kof_buf file;                           /* the object's bytes (an object input) */
	const struct kgenome_pe_info *pe;       /* a PE: its parsed header, and */
	const struct kgenome_pe_imptab *imp;    /* the import table the caller already walked (kgenome_pe_imptab_build): not walked again */
	const struct kgenome_elf_info *elf;     /* an ELF: its parsed header (the undefined FUNC / NOTYPE symbols of .dynsym) */
	const struct kgenome_elf_tables *tables; /* an ELF: the object's symbol records, parsed once (kgenome_elf_tables_make); NULL: KGENOME_BAD_INPUT, never parsed here */
	const char *const *names;               /* a rule's set: names already normalised by kgenome_impsearch_name */
	uint32_t n_names;
	struct kgenome_ledger *lg;
};

/*
 * THE ONE NORMALISATION OF AN IMPORT NAME into `out` (`cap` bytes, NUL-ended); its length, cut (and the set PARTIAL) past KGENOME_IMPSEARCH_NAME_MAX.
 * DEFAULTS (coordinator, 2026-12-01), TODO(owner) each:
 *   PE:  "dll!func", the library lowercased without its extension ("KERNEL32.dll" -> "kernel32"); an import by ordinal is "dll!<name>" when the engine's
 *        ordinal table knows it (kgenome_nucleo_ordinal_name), else "dll!#<n>"; the function's own case is kept (a literal name).
 *   ELF: "func" (`dll` NULL: an ELF does not bind a symbol to a library), a version suffix ("@GLIBC_2.2.5", "@@...") dropped.
 *   A/W: NOT merged ("CreateFileA" and "CreateFileW" are two names: the owner wants the set literal, strong for variants).
 */
uint32_t kgenome_impsearch_name(const char *dll, const char *func, uint32_t ordinal, char *out, uint32_t cap);

/* Make the set from the request. KGENOME_OK, KGENOME_TRUNCATED (a walk stopped at its cap, KGENOME_ELF_DYNSYM_CAP: the set is held, state PARTIAL),
 * KGENOME_OVER_BUDGET (the ledger refused: state OVER_BUDGET, nothing held) or KGENOME_NOMEM. */
enum kgenome_status kgenome_impsearch_make(const struct kgenome_impsearch_req *rq, struct kgenome_impsearch *out);
/* What `s` holds (n hashes of 8 bytes): the one place its size is said, read by whoever charged it. */
static inline uint64_t kgenome_impsearch_bytes(const struct kgenome_impsearch *s)
{
	return s ? (uint64_t)s->n * sizeof *s->v : 0u;
}
/* Give back what `s` holds (and its charge to `lg`, the ledger it was made with). */
void kgenome_impsearch_free(struct kgenome_impsearch *s, struct kgenome_ledger *lg);

/* Is every name of `a` in `b`? YES / NO only when both sets are COMPLETE; UNKNOWN otherwise (see the table at the head of this file). An empty `a` is
 * in every complete `b`. */
enum kgenome_impsearch_answer kgenome_impsearch_in(const struct kgenome_impsearch *a, const struct kgenome_impsearch *b);
/* Are `a` and `b` the same set? YES / NO only when both are COMPLETE; UNKNOWN otherwise. */
enum kgenome_impsearch_answer kgenome_impsearch_equal(const struct kgenome_impsearch *a, const struct kgenome_impsearch *b);

#endif /* KGENOME_GENOTYPE_IMAGE_IMPSEARCH_H */
