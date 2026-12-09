/*
 * pe_image.h - the structure of a PE, as libgenome reads it.
 *
 * The body of what pe_parse.h declared: the parse, the import walk and the
 * import table. The scan-region partition and the names for tools stay with
 * the engine (pe_parse.h), which includes this header, so every name below is
 * still reachable from there. The original notes follow, with the
 * declarations they describe.
 */

#ifndef KGENOME_IMAGE_PE_IMAGE_H
#define KGENOME_IMAGE_PE_IMAGE_H

#include <genotype/image/pe_types.h>
#include <genotype/image/image_tabs.h>   /* the table a parse fills: kgenome_pe_info_bind, _tabs_need, _copy, _pack */
#include <genotype/image/obj.h>
#include <kofcore.h>
#include "../../kgenome_status.h"

struct kgenome_ledger;

/*
 * The parse itself: the body of kof_pe_parse (pe_parse.h), which calls this
 * and then attaches the engine's region resolver. Same contract - see there.
 * It sets obj->obj_size, entry_off, arch, subtype, format and file_header,
 * and does not touch the engine's region resolver (the adapter owns it).
 */
int kgenome_pe_image_parse(kof_buf file, struct kgenome_pe_info *info,
		       struct kgenome_obj *obj);

/*
 * THE KIND AND THE START POINTS (pe_kind.c, whose header holds both decision tables). The parse calls
 * kgenome_pe_kind_decide once, at its end, and it fills info->kind and info->starts; obj->subtype is
 * kgenome_pe_kind_axis(info->kind). kgenome_pe_kind_select is the pure table over the probe, exposed so it can be
 * tested row by row.
 */
struct kgenome_pe_kind_probe {
	uint8_t valid;              /* MZ and PE\0\0 matched */
	uint8_t subsystem_native;   /* Subsystem == IMAGE_SUBSYSTEM_NATIVE */
	uint8_t dll;                /* IMAGE_FILE_DLL in Characteristics */
	uint8_t clr_ilonly;         /* a CLI header that resolved, with COMIMAGE_FLAGS_ILONLY */
};
enum kgenome_pe_kind kgenome_pe_kind_select(const struct kgenome_pe_kind_probe *p);
unsigned kgenome_pe_kind_axis(unsigned kind);
const char *kgenome_pe_kind_name(unsigned kind);
void kgenome_pe_kind_decide(kof_buf file, struct kgenome_pe_info *info);

/*
 * THE IMPORT DIRECTORY, walked on demand - see the note in elf_parse.h for
 * why this is pulled rather than carried in the view, why it reports to a
 * visitor rather than filling an array, and why it answers with names rather
 * than with meanings.
 *
 * `slot` is the address a call goes THROUGH, taken from FirstThunk, because
 * that is the one the loader writes and the one an indirect call names. The
 * NAME comes from OriginalFirstThunk where there is one: a file on disk has
 * both tables, a memory image dumped to disk has only the first, and the
 * original is the one that still holds names after the loader has written
 * addresses over the other.
 *
 * `nameoff` IS WHERE THE NAME IS IN THE FILE, and zero when there is none. The
 * `name` pointer is a copy - the walk reads it into a buffer of its own - so it
 * cannot be turned into a position, and a node that has to say which import it
 * stands for needs one. A position and not the string, as kgenome_elf_relocs
 * reports it, because the string is already in the buffer the caller handed in.
 *
 * AN IMPORT BY ORDINAL has no name. It is still reported, with `name` NULL
 * and `ordinal` set - the slot is real and a caller that only matches names
 * can ignore it, which is not the same as not being told.
 */
typedef void (*kgenome_pe_import_fn)(void *user, uint64_t slot, const char *dll,
				 const char *name, uint32_t ordinal,
				 uint64_t nameoff);

/*
 * THE CAP ON A PE's IMPORTS AND ON ITS NAMED EXPORTS, one number for both walks (kgenome_pe_imports, kgenome_pe_exports).
 * TEMPORARY CAP, owner 2026-12-06 ("oke 256 chỉ là recommend tạm thời. cái này không thể fix cứng được. nhất là tùy target PE cụ
 * thể. có thể tạm để trần là 2048"); not a fixed design value: the right bound depends on the target PE, and per-target sizing is
 * open (SPEC fix_pipe §1 round 2). A walk that reaches it stops and says KGENOME_TRUNCATED; the engine reports that as a limit
 * (pe_import_table: oc_status_said; the symbol block: KOF_SYM_TRUNC_SOURCE, oc_scan_limit). Measured before it was set (M,
 * 2026-12-06, fix_pipe work/impexp): PE imports max 741 (corp300 120 PE, pe 800 PE), named exports max 1112; no object of those
 * corpora reaches 2048. It replaced the export walk's own 4096 (EXP_NAMES_MAX), and the import walk had no count of its own (the
 * total thunk budget below is the DoS bound on its work and stays).
 * FIX LATER (owner 2026-12-06: "tạm thời là có và cả 2 cap đều comment lại cần fix sau này"): a temporary bound, it must become per-target;
 * the ELF twin is KGENOME_ELF_DYNSYM_CAP (elf_image.h), the same number under a name of its own.
 */
#define KGENOME_PE_IMPEXP_CAP 2048u

/*
 * Returns how many imports were reported. `status`, when not NULL, says whether
 * that is all of them: KGENOME_OK, or KGENOME_TRUNCATED when the TOTAL THUNK
 * BUDGET ran out, or when KGENOME_PE_IMPEXP_CAP imports were reported (the walk
 * stops there) - (file bytes / pointer width) thunks in all, which is what the
 * file can hold if no two descriptors share a table, so an honest import
 * directory never reaches it and a directory built to make the walk quadratic
 * (256 descriptors pointing at one 4096-entry table, say) does. It replaced two
 * per-library constants, 256 DLLs and 4096 thunks each, which dropped the 257th
 * library's imports and the 4097th import of one library - VirtualAlloc among
 * them - without a word.
 */
uint32_t kgenome_pe_imports(kof_buf f, const struct kgenome_pe_info *p,
			kgenome_pe_import_fn fn, void *user,
			enum kgenome_status *status);

/*
 * THE NAMED EXPORTS, one call of `fn` each, in directory order.
 *
 * `nameoff` is where the name is in the file (the caller reads it: its own bound
 * and its own sanitising) and `rva` the exported function's RVA, 0 when the
 * ordinal or function table is missing - a value of zero would read as "at the
 * image base", so it is left out rather than guessed. Exports BY ORDINAL with no
 * name are not reported: the record's identity is its name. `fn` returns 0 to
 * stop. Returns how many were handed over; `status`, when not NULL, is
 * KGENOME_TRUNCATED when NumberOfNames was cut at KGENOME_PE_IMPEXP_CAP.
 *
 * `rva` IS HANDED OVER AS THE DIRECTORY STORES IT, forwarder or not: when it
 * lies inside the export directory's own [rva, rva+size) range it is not a
 * function address at all, but the RVA of a forwarder string ("DLL.Name") -
 * this walk does not screen that out, because what a forwarder means differs
 * by consumer (the function-table side drops it; the symbol side still wants
 * the name, just not a code claim). A caller that treats `rva` as an address
 * tests it with kgenome_pe_export_is_forwarder first.
 */
typedef int (*kgenome_pe_export_fn)(void *user, uint64_t nameoff, uint32_t rva);
uint32_t kgenome_pe_exports(kof_buf f, const struct kgenome_pe_info *p,
			kgenome_pe_export_fn fn, void *user,
			enum kgenome_status *status);
/*
 * True when `rva` lies inside the export directory's own [rva, rva+size) range -
 * the address of a forwarder string, never code. One test, shared by
 * kgenome_fntab_pe_export (fntab_pe_export.c, the function-table side, which
 * drops a forwarder) and kof_pe_syms_with's export_put (pe_sym.c, the symbol
 * side, which keeps the name but must not claim the address is executable).
 */
int kgenome_pe_export_is_forwarder(const struct kgenome_pe_info *p, uint32_t rva);

/*
 * THE IMPORT DIRECTORY, WALKED ONCE AND KEPT - for the readers that share one
 * object. The symbol block spells the imports as records and the PE diagnose
 * matches call sites against their slots; two walks of one directory, because
 * the record carries no slot. This is the single product both read.
 *
 * One entry per import, in directory order. The NAME is not copied: `nameoff`
 * says where it is in the buffer the table was built from (zero for an import
 * by ordinal), and kgenome_pe_imp_name reads it back. A table that held 256 x 4096
 * names would be 130 MB of copies of bytes the caller already has. The
 * LIBRARY is kept, once per run of entries that share it, and `dll` indexes it.
 *
 * Bounded by the walk's own limit on the INPUT - the total thunk budget, see
 * kgenome_pe_imports. Nothing is dropped below that; `status` says so when it or memory ran
 * out, because "short for want of memory" is not "that is all there was".
 */
#define KGENOME_PE_IMP_DLLLEN 64u
struct kgenome_pe_imp {
	uint64_t slot;          /* the address a call goes through            */
	uint64_t nameoff;       /* the name in the buffer; 0 = by ordinal     */
	uint32_t ordinal;
	uint32_t dll;           /* index into kgenome_pe_imptab.dll               */
};
struct kgenome_pe_imptab {
	struct kgenome_pe_imp *v;
	uint32_t n, cap;
	char (*dll)[KGENOME_PE_IMP_DLLLEN];
	uint32_t n_dll, cap_dll;
	/* KGENOME_OK; KGENOME_TRUNCATED when the thunk budget ran out (the list is
	 * partial); KGENOME_NOMEM when memory did. */
	enum kgenome_status status;
	/* The buffer the walk read, which is also the one `nameoff` indexes. A
	 * reader holding a different buffer (the emulator is handed the object's
	 * bytes and a table separately) asks kgenome_pe_imptab_is_of before trusting
	 * an offset it would read from the wrong bytes. */
	kof_buf from;
	/* APPENDED. The ledger the table is charged to as it grows (kgenome_pe_imptab_build_led; NULL: none): a growth the
	 * ledger refuses ends the walk with status KGENOME_OVER_BUDGET (the list is partial, said); kgenome_pe_imptab_free gives `held` back
	 * (RP-L1, 2026-12-01). */
	struct kgenome_ledger *led;
	uint64_t held;
};
void kgenome_pe_imptab_build(kof_buf f, const struct kgenome_pe_info *p,
			 struct kgenome_pe_imptab *t);
/* The same, the table charged to `led` as it grows (kgenome_pe_imptab_free gives it back). */
void kgenome_pe_imptab_build_led(kof_buf f, const struct kgenome_pe_info *p, struct kgenome_pe_imptab *t,
				 struct kgenome_ledger *led);
void kgenome_pe_imptab_free(struct kgenome_pe_imptab *t);
/* Was `t` built from exactly this buffer? */
int  kgenome_pe_imptab_is_of(const struct kgenome_pe_imptab *t, kof_buf f);
/* The i-th entry's name, read from `f` (the buffer the table was built from)
 * into dst, truncated to dstn - 1. Returns its length, 0 for an ordinal. */
uint32_t kgenome_pe_imp_name(kof_buf f, const struct kgenome_pe_imp *e, char *dst,
			 uint32_t dstn);

/*
 * THE FILE'S OWN COFF LOCAL SYMBOL TABLE - see pe_coff_sym.c for the record
 * layout, the END rule and the hostile-input discipline. `fn` is called once
 * per PRIMARY record (auxiliary records are skipped, folded into their
 * owner's NumberOfAuxSymbols) that is a FUNCTION symbol (Type 0x20, storage
 * class EXTERNAL(2) or STATIC(3)) whose section is inside the table, is
 * code, and whose Value lies inside it; anything else that table holds is
 * counted in `*n_bad` (may be NULL) and not reported. `fn` returns 0 to
 * stop the walk, matching kgenome_pe_export_fn.
 *
 * `name`/`name_len` point INTO `file` and are NOT NUL-terminated - the
 * inline 8-byte form cannot promise one - and are valid only for the call;
 * a copy, if the caller wants one, is the caller's (pe_sym.c also sanitises
 * control bytes out of it, which is a policy this walk does not know about).
 *
 * The one walk of this table: the function-boundary strategy
 * (kgenome_fntab_pe_coff, fntab_pe_coff.c) and the engine's KSYM builder
 * (kof_pe_syms_with, pe_sym.c) both call it, so the record layout and its
 * bounds are not re-derived twice.
 */
struct kgenome_pe_coff_sym {
	uint64_t off;           /* the symbol's file offset: section's file offset + Value */
	uint32_t value;         /* COFF Value: offset within the section */
	uint16_t shndx;         /* the 1-based SectionNumber */
	uint8_t  cls;           /* StorageClass: 2 EXTERNAL, 3 STATIC */
	uint8_t  has_size;      /* an aux format-1 record gave a non-zero TotalSize */
	uint64_t size;          /* that TotalSize; 0 when has_size is 0 */
	const char *name;       /* NUL not guaranteed; NULL when name_len is 0 */
	uint32_t name_len;
};
typedef int (*kgenome_pe_coff_sym_fn)(void *user, const struct kgenome_pe_coff_sym *s);
void kgenome_pe_coff_syms(kof_buf file, const struct kgenome_pe_info *p,
			 kgenome_pe_coff_sym_fn fn, void *user, uint32_t *n_bad);
/* The table's declared record count (NumberOfSymbols), clamped to the file - for a
 * caller sizing a buffer, not walking records (kof_syms_declared, sym_any.c). 0 when
 * there is no such table. */
uint32_t kgenome_pe_coff_count(kof_buf file, const struct kgenome_pe_info *p);

/*
 * Does this object look like PE at all?
 *
 * MZ plus a PE signature where e_lfanew points, because MZ alone is a DOS
 * executable and claiming one would hand a module an empty view. Magic only, and
 * separate from the parse for the reason given in elf_parse.h: identifying must
 * not need the view buffer.
 */
int kgenome_pe_sniff(kof_buf file);

#endif /* KGENOME_IMAGE_PE_IMAGE_H */
