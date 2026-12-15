/*
 * elf_image.h - the structure of an ELF, as libgenome reads it.
 *
 * The body of what elf_parse.h declared: the parse, the symbol table reader,
 * the import / relocation walks and the address translation. The scan-region
 * partition and the names for tools stay with the engine (elf_parse.h), which
 * includes this header, so every name below is still reachable from there.
 * The original notes follow, with the declarations they describe.
 */

#ifndef KGENOME_IMAGE_ELF_IMAGE_H
#define KGENOME_IMAGE_ELF_IMAGE_H

#include <genotype/image/elf_types.h>
#include <genotype/image/image_tabs.h>   /* the tables a parse fills: kgenome_elf_info_bind, _tabs_need, _copy, _pack */
#include <genotype/image/obj.h>
#include <kofcore.h>
#include "../../kgenome_status.h"

struct kgenome_ledger;

/*
 * p_type of the segment that MAPS, which is the only kind an address can be
 * resolved through.
 *
 * Here rather than in elf_parse.c because a second reader appeared: the
 * disinfect stage turns a saved entry point back into a file offset and needs
 * the same test the parser makes - see kgenome_image_addr_to_off. The value is the
 * ELF standard's; what must not be duplicated is the DECISION that this is
 * the segment kind to walk.
 */
#define KGENOME_ELF_PT_LOAD 1u

/* A segment that maps file bytes: PT_LOAD with a file half. .bss-only and
 * non-loadable segments are not one. The ONE spelling of the test every
 * translation and every walk over the mapped file applies. */
/* IS THE ELF STATICALLY LINKED: no PT_INTERP (3), so no loader fills it in. The one answer: the library-span finder (trueline.c) and the
 * File group's "linking" (kofmeta.c) ask it. */
static inline int kgenome_elf_is_static(const struct kgenome_elf_info *e)
{
	uint32_t i;

	if (!e)
		return 0;
	for (i = 0; i < e->seg_count; i++)
		if (e->seg[i].type == 3u)
			return 0;
	return 1;
}

static inline int kgenome_elf_seg_is_load(const struct kgenome_elf_seg *g)
{
	return g->type == KGENOME_ELF_PT_LOAD && g->file_size != 0;
}

/* The section types and flags the engine side reads as well. The ELF
 * standard's values; here so that the partition and the parse test the same
 * constants. */
#define KGENOME_ELF_SHT_NULL	0
#define KGENOME_ELF_SHT_PROGBITS 1
/* SHT_DYNSYM is the linked object's symbol table, SHT_SYMTAB the one a
 * relocatable object keeps; the table walkers read both and the relocations
 * that name their entries. */
#define KGENOME_ELF_SHT_SYMTAB	2
#define KGENOME_ELF_SHT_STRTAB	3
#define KGENOME_ELF_SHT_RELA	4
#define KGENOME_ELF_SHT_NOBITS	8
#define KGENOME_ELF_SHT_REL	9
#define KGENOME_ELF_SHT_DYNSYM	11
#define KGENOME_ELF_SHF_WRITE	0x1
/* SHF_ALLOC is the one that decides whether a section becomes part of the
 * process image, which is what separates KGENOME_SCAN_ELF_NOLOAD from the rest:
 * .comment, .debug_* and .symtab are all kept in the file without it. */
#define KGENOME_ELF_SHF_ALLOC	0x2
#define KGENOME_ELF_SHF_EXEC	0x4
/* SHN_UNDEF as a section index: no section (as a shstrndx, no name table). */
#define KGENOME_ELF_SHN_UNDEF	0
/* p_flags bits */
#define KGENOME_ELF_PF_X	1
#define KGENOME_ELF_PF_W	2
#define KGENOME_ELF_PF_R	4

/*
 * The parse itself: the body of kof_elf_parse (elf_parse.h), which calls this
 * and then attaches the engine's region resolver. Same contract - see there.
 * It sets obj->obj_size, entry_off, arch, subtype, format and file_header,
 * and does not touch the engine's region resolver (the adapter owns it).
 */
int kgenome_elf_image_parse(kof_buf file, struct kgenome_elf_info *info,
			struct kgenome_obj *obj);

/*
 * THE KIND AND THE START POINTS (elf_kind.c, whose header holds both decision tables). The parse calls
 * kgenome_elf_kind_decide once, after the segments and sections are read, and it fills info->kind and
 * info->starts; a caller that built a view some other way calls it the same way. kgenome_elf_kind_select is the
 * pure table over the probe (what the header says, nothing derived), exposed so the table can be tested row by row.
 */
struct kgenome_elf_kind_probe {
	uint16_t e_type;
	uint8_t  has_interp;    /* a PT_INTERP program header */
	uint8_t  has_dynamic;   /* a PT_DYNAMIC program header */
	uint8_t  df1_pie;       /* DT_FLAGS_1 has DF_1_PIE */
	uint8_t  has_modinfo;   /* a section named .modinfo */
};
enum kgenome_elf_kind kgenome_elf_kind_select(const struct kgenome_elf_kind_probe *p);
const char *kgenome_elf_kind_name(unsigned kind);
void kgenome_elf_kind_decide(kof_buf file, struct kgenome_elf_info *info);

/*
 * ---- THE TABLES, WALKED ON DEMAND -----------------------------------------
 *
 * The parse fills a FIXED view: the facts every caller needs, that cost
 * nothing to carry. Imports, relocations and function symbols are none of
 * those - an object has hundreds of each and most objects are never asked -
 * so they are walked when somebody asks, and each entry is handed to a
 * visitor rather than written into an array the caller had to size.
 *
 * WHY THEY LIVE HERE AT ALL. They were in the chain detector for several
 * revisions: five hundred lines of directory walking, r_info unpacking and
 * string reading, sitting next to the vocabulary that interprets the result -
 * and calling back into this file for section bounds while it did. kofexamine
 * had grown a third reader of the same tables.
 *
 * THE LINE IS NAME AND ADDRESS versus MEANING. These answer "what is called,
 * and from where". What `commit_creds` MEANS is a vocabulary, and belongs to
 * whoever is detecting; a parser that knew about capabilities would be a
 * parser nobody else could call.
 *
 * WHY A VISITOR AND NOT AN OUT ARRAY. The caller filters - the sweep kept the
 * one import in fifty it has a word for - so an array would have to be sized
 * for every entry in the file to deliver the few that matter, and an array
 * that fills up drops entries by position in the file rather than by what the
 * caller wanted. The visitor has no size to get wrong.
 *
 * Each returns how many entries it reported.
 */

/*
 * ---- ONE READER FOR THE SYMBOL TABLE --------------------------------------
 *
 * Elf64_Sym is name,info,other,shndx,value,size and Elf32_Sym is
 * name,value,size,info,other,shndx: the same six fields in two orders, at two
 * widths, in either endianness. That is twelve ways to spell one record, and
 * it had been written out three times - once to build the KSYM block, once to
 * find function boundaries, once to read a relocation's symbol.
 *
 * This is the only place that knows the layout. What a caller does with a
 * symbol is its own business: the KSYM encoding, the printable-character
 * policy and the `_start` search all stayed in elf_sym.c, because none of
 * them is a fact about ELF.
 */
enum kgenome_elf_symtab_want {
	KGENOME_ELF_SYMTAB_BEST = 0,    /* .symtab, or .dynsym when stripped */
	KGENOME_ELF_SYMTAB_FULL = 1,    /* .symtab only                      */
	KGENOME_ELF_SYMTAB_DYN  = 2     /* .dynsym only                      */
};

/*
 * Where a table is, in the file's own numbers.
 *
 * `n` is how many records the FILE HOLDS and `n_decl` how many sh_size
 * CLAIMS. They differ on a truncated or hostile object, and both are
 * reported because they answer different questions: walk to `n`, and say the
 * block was cut short when `n_decl` is larger.
 *
 * `strn` IS ZERO WHEN THE STRING SECTION IS GONE, and the table is still
 * returned. A caller that wants names must test it; a caller that wants
 * addresses, sizes or types does not need to care.
 */
struct kgenome_elf_symtab {
	uint64_t off, n, n_decl;
	uint64_t str, strn;         /* the string table, unclipped       */
	uint32_t recsize;
	uint8_t  elf64, be;
	uint8_t  origin;            /* kof_sym_origin's numbering        */
	/*
	 * An ELF64 MIPS object, whose relocation record is not the class's: r_info is
	 * a 32-bit symbol index then FOUR BYTES (r_ssym, r_type3, r_type2, r_type),
	 * the same bytes in either byte order - so read as one 64-bit word it gives
	 * the right symbol in a big-endian object and the type where the symbol is
	 * in a little-endian one. APPENDED.
	 */
	uint8_t  mips64;
};

int kgenome_elf_symtab_of(kof_buf f, const struct kgenome_elf_info *p,
		      enum kgenome_elf_symtab_want want,
		      struct kgenome_elf_symtab *t);

/*
 * THE CAP ON THE .dynsym RECORDS THE ONE WALK READS (kgenome_elf_tables_make, the one site it is applied since fix_pipe package 8), and so
 * every reader that lists imports, exports, function seeds, OBJECT symbols or the symbol block from .dynsym: impsearch from_elf,
 * kgenome_fntab_symtab, kgenome_image_embed_starts, kof_elf_syms.
 * TEMPORARY CAP, owner 2026-12-06 ("tạm thời là có và cả 2 cap đều comment lại cần fix sau này ... value cap nhỏ chịu được"): the same
 * 2048 as the PE import/export cap (KGENOME_PE_IMPEXP_CAP, pe_image.h) and a name of its own, because one name for an ELF table and a
 * PE directory would say they are one bound; not a design value, FIX LATER: it must become per-target (SPEC fix_pipe §1 R2-2). A walk that
 * reaches it reads the first KGENOME_ELF_DYNSYM_CAP records and says so (each reader's own cut word: KGENOME_TRUNCATED, P_CAP,
 * KOF_SYM_TRUNC_SOURCE, and the engine reports it as a limit, oc_scan_limit) with a "[cap]" trace. A lookup BY INDEX (a relocation's
 * r_sym, kgenome_elf_symbol_at) is not bounded by it: its work follows the relocations, not the table. .symtab is not capped.
 * Measured before (M, SPEC R2-2): 33 ELF objects of the 5 corpora have more than 2048 .dynsym records (max 23396).
 */
#define KGENOME_ELF_DYNSYM_CAP 2048u


/* One record, in the order and width this file was built with. Zero when it
 * could not be read whole, which ends a walk. */
struct kgenome_elf_symbol {
	uint64_t value, size;
	uint32_t nameoff;
	uint16_t shndx;
	uint8_t  info, other;
};

int kgenome_elf_symbol_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t i,
		      struct kgenome_elf_symbol *s);

/*
 * THE OBJECT'S SYMBOL TABLES, EACH RECORD PARSED ONCE (fix_pipe package 8, PIPE-5; owner 2026-12-06: "các bước lấy các bảng gom lại 1 lần
 * ở đây", and earlier "scanner KHÔNG lưu byte tên; chỉ offset+size"). Five readers walked .symtab / .dynsym each on its own (trueline's
 * library spans twice, the symbol block, the import set, the embedded-object candidates, the function seeds): measured 2.0 to 4.95 record
 * parses per object (fix_pipe/one/WHY.md, PIPE-5). Now ONE walker (kgenome_elf_tables_make, elf_tables.c) parses every record of both tables
 * once, the engine keeps the product for the object (oc_tables, charged to its ledger) and hands it on the object's descriptor
 * (kgenome_obj.tables); every reader reads the records from it.
 * A RECORD IS kgenome_elf_symbol (24 bytes): the fields of Elf32/64_Sym in host order. No name byte is copied: a name stays in the file at
 * loc.str + nameoff. A lookup BY INDEX (a relocation's r_sym) is not a walk and keeps kgenome_elf_symbol_at.
 * THE .dynsym CAP (KGENOME_ELF_DYNSYM_CAP) IS APPLIED HERE ONCE, for every reader: a .dynsym that declares more is parsed to the cap
 * (`capped`) and each reader still says the cut in its own word (it was four cap sites, one per reader).
 * A table the ledger or memory refused is `refused` (nv 0) and the status says OVER_BUDGET / NOMEM: the readers then answer nothing for that
 * table and say so (rule 4); there is no second path that parses the file instead (rule 10).
 */
struct kgenome_elf_symrecs {
	struct kgenome_elf_symtab loc;      /* where the table is, as kgenome_elf_symtab_of answers it */
	struct kgenome_elf_symbol *v;       /* records 0 .. nv-1, in the table's order */
	uint64_t nv;                        /* loc.n, or KGENOME_ELF_DYNSYM_CAP of a .dynsym that holds more; 0 when refused */
	uint8_t  present;                   /* kgenome_elf_symtab_of answered 1 for this table */
	uint8_t  capped;                    /* a .dynsym that DECLARES more than the cap (loc.n_decl > KGENOME_ELF_DYNSYM_CAP) */
	uint8_t  refused;                   /* the records could not be held (ledger, memory): nv 0 */
};

struct kgenome_elf_tables {
	struct kgenome_elf_symrecs full;    /* .symtab (KGENOME_ELF_SYMTAB_FULL) */
	struct kgenome_elf_symrecs dyn;     /* .dynsym (KGENOME_ELF_SYMTAB_DYN) */
	uint8_t  best;                      /* KGENOME_ELF_SYMTAB_BEST's choice: 0 none, 1 full, 2 dyn */
	enum kgenome_status status;         /* KGENOME_OK, KGENOME_OVER_BUDGET, KGENOME_NOMEM */
};

/* The request: the object's bytes, its parsed header, the caller's ledger the records are charged to (NULL: none). */
struct kgenome_elf_tables_req {
	kof_buf file;
	const struct kgenome_elf_info *elf;
	struct kgenome_ledger *lg;
};

/* Make the product. KGENOME_BAD_INPUT (no request, no output), KGENOME_OK (also for an object with no table, or no valid header: an empty
 * product), KGENOME_OVER_BUDGET or KGENOME_NOMEM (a table refused: `refused`, the other table may be held). */
enum kgenome_status kgenome_elf_tables_make(const struct kgenome_elf_tables_req *rq, struct kgenome_elf_tables *out);
/* Give back the records (and their charge to `lg`, the ledger they were made with). */
void kgenome_elf_tables_free(struct kgenome_elf_tables *t, struct kgenome_ledger *lg);
/* The bytes the product holds: the one place its size is said, read by whoever charged it. */
static inline uint64_t kgenome_elf_tables_bytes(const struct kgenome_elf_tables *t)
{
	return t ? (t->full.nv + t->dyn.nv) * (uint64_t)sizeof(struct kgenome_elf_symbol) : 0u;
}
/* The table `want` names, as kgenome_elf_symtab_of would choose it; NULL when there is none (or no product). */
const struct kgenome_elf_symrecs *kgenome_elf_tables_of(const struct kgenome_elf_tables *t, enum kgenome_elf_symtab_want want);
/* Did a reader that walks the records the table HOLDS lose some: the .dynsym cap cut them, or they were refused (a table at offset 0 has no
 * record to read and loses none). */
static inline int kgenome_elf_symrecs_cut(const struct kgenome_elf_symrecs *r)
{
	return r->refused || (r->loc.off && r->nv < r->loc.n);
}
/* How many records a reader that counts what the table DECLARES walks to (the symbol block, the import set): n_decl, or the cap. */
static inline uint64_t kgenome_elf_symrecs_decl(const struct kgenome_elf_symrecs *r)
{
	return r->capped ? (uint64_t)KGENOME_ELF_DYNSYM_CAP : r->loc.n_decl;
}

/* How much of a symbol's name is reported. A name longer than this is cut, not skipped, and the
 * cut is REPORTED (kgenome_elf_relcalls' status): it was 64 and silent, which made a long
 * mangled import look like a different symbol. */
#define KGENOME_SYMNAME_MAX 4096u

/*
 * A CALL RELOCATION IN A RELOCATABLE OBJECT, which is what a loadable kernel
 * module is. A .ko has no dynamic section, no GOT and no PLT - what it has is
 * `.rela.text` against `.symtab`.
 *
 * `at` is the address a DECODER will compute for the branch. An unlinked call
 * has a hole where its displacement goes, so its target reads as the next
 * instruction - which is the only address the two sides can agree on without
 * the caller knowing the encoding.
 *
 * `target` is non-zero when the symbol is one this object DEFINES: the call is
 * internal, and that is where it goes. Zero when the symbol is undefined, and
 * then `name` is all that is known about it.
 */
typedef void (*kgenome_elf_relcall_fn)(void *user, uint64_t at, uint64_t target,
				   const char *name);


/*
 * EVERY RELOCATION OF A RELOCATABLE OBJECT, DERIVED ONCE AND KEPT.
 *
 * A relocation says which SYMBOL an instruction's operand really names, which
 * is the only way to know that `mov rdi, 0x0` is `&__this_module->list`: the
 * bytes in the file are a hole, and the name is in the relocation beside them.
 * It also says what to patch into an image that has to RUN. Three readers need
 * it - the gate that asks whether the code refers into a symbol, the walk that
 * gives a register the name its operand stood for, and the builder of an
 * emulated image - and they used to walk the relocation sections of the same
 * object one each, with a bound of their own in two of them. The table is the
 * one derivation; it is built once per object and read by all of them.
 *
 * SORTED BY `where`, so "the relocation inside this instruction" is a binary
 * search and not a scan of every record per decoded instruction.
 *
 * NOT CAPPED. The table is as long as the object's relocation sections are,
 * which the file's own size bounds; a limit on the RESULT is a limit on
 * evidence. (One of the consumers carried a 512-record limit and quietly
 * dropped every relocation after that - the clean corpus has modules with
 * hundreds of thousands.)
 *
 * `where` is the file offset of the bytes to patch, `sym` the file offset the
 * symbol resolves to and `defined` whether it resolves here at all. `nameoff`
 * is the file offset of the symbol's NAME, or zero when it has none - an
 * offset and not the string, because the string is already in the buffer the
 * caller handed in. `code` says whether the section patched holds code: a call
 * or a load of an address, as against a function pointer in a table or the name
 * a probe object carries. RELA only: a REL section carries no addend, and a
 * caller applying a relocation needs one.
 *
 * It used to be one filter, silently, and the filter was "the target is
 * executable". That made every pointer in .data and .rodata vanish from an
 * emulated image: a struct kprobe the object fills in statically read back as
 * zeros, and the name inside it with it. Both kinds are kept and say which
 * they are; a reader takes the kind it wants.
 */
struct kgenome_elf_reloc {
	uint64_t where;
	uint64_t sym;
	uint64_t nameoff;
	int64_t  addend;
	uint32_t type;
	uint8_t  defined;
	uint8_t  code;
	uint8_t  call;          /* the relocation a call compiles to - see
				 * kgenome_elf_relcalls */
};

struct kgenome_elf_relocs {
	struct kgenome_elf_reloc *v;
	uint32_t              n;
	/* APPENDED. KGENOME_OK, or KGENOME_NOMEM when the table could not be allocated:
	 * `n` is then zero and that is "could not build", not "no relocations". A
	 * caller that folds the answer into a scan notes it (kgenome_diag_note). */
	enum kgenome_status   status;
	/* APPENDED. The ledger the table is charged to (kgenome_elf_reloc_table_led; NULL: none): the records are charged before they are
	 * taken (refused: status KGENOME_OVER_BUDGET, no table) and given back by kgenome_elf_reloc_table_free (RP-L1, 2026-12-01). `held` is what
	 * the table holds on it. */
	struct kgenome_ledger *led;
	uint64_t              held;
};

/*
 * WHICH KINDS. A reader that wants the symbol an INSTRUCTION's operand names
 * wants the first and would be handed, and would sort, thousands of table
 * entries it cannot use by the second; a builder of a runnable image needs
 * both. MEASURED on 100 kernel modules, building both kinds for every object
 * put 9.6% on the whole scan, nearly all of it data relocations that the gate
 * and the symbol walk never read. So the kinds are asked for, and each is built
 * by the first reader that needs it and by no one else.
 */
#define KGENOME_ELF_RELOC_CODE 1u
#define KGENOME_ELF_RELOC_DATA 2u
/* (E18) With either kind: only the relocations that patch a LOADED section (SHF_ALLOC). A relocation of .debug_info names every function's start, and
 * `strip --strip-debug` deletes it: a reader whose answer must not change with strip (the walk's seeds) does not read them, and does not hold them. */
#define KGENOME_ELF_RELOC_LOADED 4u

/* Build the table for `p`, of the kinds in `want`. Returns the record count;
 * zero with `out` empty when the object has no RELA relocations of those kinds
 * or no symbol table to name them by. */
uint32_t kgenome_elf_reloc_table(kof_buf f, const struct kgenome_elf_info *p,
			     unsigned want, struct kgenome_elf_relocs *out);
/* The same, the records charged to `led` before they are taken (kgenome_elf_reloc_table_free gives them back). */
uint32_t kgenome_elf_reloc_table_led(kof_buf f, const struct kgenome_elf_info *p, unsigned want, struct kgenome_elf_relocs *out,
				     struct kgenome_ledger *led);
/* The relocations that patch section `sec` alone (both kinds; 0: none): a reader that wants one section's records (an LKM's struct module, elf_kind.c)
 * does not build every section's. */
uint32_t kgenome_elf_reloc_table_of(kof_buf f, const struct kgenome_elf_info *p, uint32_t sec, struct kgenome_elf_relocs *out,
				    struct kgenome_ledger *led);
void     kgenome_elf_reloc_table_free(struct kgenome_elf_relocs *t);

/*
 * THE CALL SITES of a relocatable object, read out of its CODE table and not
 * out of the file again: the sites are the records flagged `call`, which the
 * builder decided once, in order of `where`. None for a table built without
 * KGENOME_ELF_RELOC_CODE.
 *
 * `at` is kgenome_elf_reloc_call_at. `target` is non-zero when the symbol is one
 * this object DEFINES: the call is internal, and that is where it goes (a file
 * offset). Zero when the symbol is undefined, and then `name` is all that is
 * known about it. Returns how many it reported. `status`, when not NULL, is KGENOME_TRUNCATED
 * when a name was longer than KGENOME_SYMNAME_MAX and was handed over cut.
 *
 * RELA ONLY, like the table. It used to walk SHT_REL sections as well, which
 * is how an i386 or ARM module's relocations are written; its two callers both
 * return before this for anything but x86-64, whose psABI has no REL form.
 */
uint32_t kgenome_elf_relcalls(kof_buf f, const struct kgenome_elf_info *p,
			  const struct kgenome_elf_relocs *t,
			  kgenome_elf_relcall_fn fn, void *user,
			  enum kgenome_status *status);

/*
 * THE IMPORTS OF A LINKED OBJECT (a static-PIE and a dynamically linked program both have them): each
 * GOT slot the dynamic linker fills with the address of a named symbol. `slot` is the slot's ADDRESS
 * (r_offset), `nameoff` the file offset of the symbol's name, `type` GLOB_DAT (6) or JUMP_SLOT (7), `stt` the
 * symbol's type as .dynsym declares it (STT_*, the low nibble of st_info: an undefined data symbol is OBJECT, 1) and
 * `name` the name, cut at KGENOME_SYMNAME_MAX (reported through `status` as KGENOME_TRUNCATED, as in
 * kgenome_elf_relcalls). Zero when the object has no dynamic symbol table, is relocatable, or is not
 * x86; returns how many it reported.
 */
typedef void (*kgenome_elf_import_fn)(void *user, uint64_t slot, uint64_t nameoff,
				  uint32_t type, uint32_t stt, const char *name);
uint32_t kgenome_elf_imports(kof_buf f, const struct kgenome_elf_info *p,
			 kgenome_elf_import_fn fn, void *user,
			 enum kgenome_status *status);

/*
 * The CODE relocation, with a name, whose patched bytes lie inside the
 * instruction at [at, at+len) - or NULL. A call's own relocation patches the
 * displacement inside the branch and is found like any other; a caller that
 * does not want a branch target read as a loaded address looks at the operand.
 */
const struct kgenome_elf_reloc *kgenome_elf_reloc_in(const struct kgenome_elf_relocs *t,
					     uint64_t at, uint8_t len);

/*
 * An address a LINKED object is read at, as the file offset holding it.
 *
 * Through the loadable segments' FILE halves, so what the file does not hold
 * (.bss) is not placed, and an extent that runs past the half it starts in is
 * refused rather than clipped. One translation: the library finder and the
 * function list both place a symbol by it, and two copies of "which segment" are
 * two sets of rules that drift.
 */
int kgenome_elf_va_to_off(const struct kgenome_elf_info *e, uint64_t va, uint64_t sz,
		      uint64_t *off);

const struct kgenome_elf_seg *kgenome_elf_load_at_off(const struct kgenome_elf_info *e,
						  uint64_t off);

/* The bytes of the unwind table (.eh_frame) as file offsets [*off, *off + *n), up to its terminator; 1 when it was located (elf_eh.c). */
int kgenome_elf_eh_frame(kof_buf file, const struct kgenome_elf_info *e, uint64_t *off, uint64_t *n);

/*
 * THE HEADER FIELDS THE PARSE DOES NOT KEEP, read back from the header record.
 *
 * The view (struct kgenome_elf_info) holds what analysis needs. A person reading the
 * segment and section tables also wants p_align, sh_addralign and sh_entsize, and
 * adding them to the view would move the layout every module is built against, so
 * they are read on demand from the same record the parse read, at the same stride
 * (the one this class mandates, not the header's claim).
 *
 * `i` is an index into seg[] / sec[], which is also the index of the program or
 * section header: the parse stops at the first record it cannot read and keeps none
 * after it. Each answers 0 and writes nothing when `i` is not a kept record, when
 * the view is not valid, or when the record is not wholly inside `f` (a buffer that
 * is not the one the view was parsed from); the status of the table itself is the
 * parse's anomaly bits, which are not repeated here.
 */
int kgenome_elf_seg_align(kof_buf f, const struct kgenome_elf_info *e, uint32_t i,
			  uint64_t *align);
int kgenome_elf_sec_layout(kof_buf f, const struct kgenome_elf_info *e, uint32_t i,
			   uint64_t *addralign, uint64_t *entsize);

/*
 * ---- WHAT THE HEADERS MEAN, for a person reading the object -----------------
 *
 * The view holds numbers (e_type, e_machine, p_type, sh_type, e_flags). A tool that shows
 * them as words must not carry a table of its own: these answer the questions the numbers
 * pose, once, in the library. Every one is a pure function of the parse (or of one
 * number) and reads no file bytes, so a damaged object cannot make any of them read
 * outside the view; what the parse could not keep (a clamped table, a cut section header)
 * is simply not in the answer, and the anomaly bits say so.
 */

/* How the object is linked, decided by the segment TYPES alone (PT_INTERP, PT_DYNAMIC, PT_LOAD). */
enum kgenome_elf_linking {
	KGENOME_ELF_LINK_NONE = 0,         /* no loadable, dynamic or interpreter segment: relocatable, core, or no program headers */
	KGENOME_ELF_LINK_STATIC,           /* loads, no PT_DYNAMIC, no PT_INTERP */
	KGENOME_ELF_LINK_DYNAMIC,          /* PT_INTERP present: a dynamic linker is asked for */
	KGENOME_ELF_LINK_DYNAMIC_NOINTERP  /* PT_DYNAMIC without PT_INTERP: a library, or a static-PIE */
};

struct kgenome_elf_shape {
	enum kgenome_elf_linking linking;
	uint8_t has_symtab;   /* a SHT_SYMTAB section of non-zero size was kept */
	uint8_t has_debug;    /* a kept section whose name starts with ".debug_" */
};

/*
 * Fills `out`. A view that is not valid, or whose tables were clamped or cut, answers for
 * what was KEPT: a missing section table is "no symbol table, no debug", which the caller
 * tells apart from "stripped" by sec_count == 0. Bounded by the arrays' own capacity.
 */
void kgenome_elf_shape(const struct kgenome_elf_info *e, struct kgenome_elf_shape *out);

/*
 * The kept section whose address range holds the entry address: SHF_ALLOC, not SHT_NULL,
 * not SHT_NOBITS (nothing executes out of .bss), non-zero size; the first in section order
 * when several overlap. Returns 0 and sets `*index` and `*delta` (entry_addr minus the
 * section's address), or -1 and writes nothing. The test is `addr - start < size` in
 * unsigned arithmetic, so a size or address of UINT64_MAX cannot wrap. A view that is not
 * valid answers -1.
 */
int kgenome_elf_entry_sec(const struct kgenome_elf_info *e, uint32_t *index, uint64_t *delta);

/*
 * Does this object look like ELF at all?
 *
 * Magic only, and deliberately separate from the parse: identifying an object
 * must not need the view buffer, because the view is what gets allocated once the
 * format is known. Reading four bytes to decide is what keeps a scanner that only
 * ever sees one format from carrying every other format's view.
 */
/* The four bytes an ELF starts with. */
extern const uint8_t kgenome_elf_magic[4];
int kgenome_elf_sniff(kof_buf file);

#endif /* KGENOME_IMAGE_ELF_IMAGE_H */
