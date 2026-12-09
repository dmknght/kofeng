/*
 * kofmeta.c - the file metadata vocabulary and its read-only accessors (kofmeta.h): what the Metadata table of the diagnose panel is
 * built from. Every value here is read off the engine's own description of the object (struct kgenome_elf_info / kgenome_pe_info, the
 * parse kof_elf / kof_pe hand out, and kof_diag_fact_value for what is a fact); nothing is parsed again.
 */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "kofmeta.h"
#include "kofmeta_private.h"
#include "kofdiag.h"
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <kofentropy.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/pe_image.h>
#include "../../databases/pack/diagform.h"

/* ---- the vocabulary: groups, attributes, operators, the words of flags and enums -------------------------------------------- */

/* The group: its menu name, how its objects are walked, and the word a diagnose source spells it with (TODO(owner): the words, "TÊN
 * ĐỔI SAU"; see KOF_META in databases/diagsrc_form_meta.c). */
static const struct { const char *name; uint8_t sel; const char *word; } group_tab[KOF_MG_COUNT] = {
	[KOF_MG_FILE]         = { "File", KOF_MS_NONE, "file" },
	[KOF_MG_ENTRY]        = { "Entry point", KOF_MS_NONE, "entry" },
	[KOF_MG_ELF_HEADER]   = { "Header", KOF_MS_NONE, "elf_header" },
	[KOF_MG_ELF_SECTION]  = { "Sections", KOF_MS_NAME, "elf_section" },
	[KOF_MG_ELF_SEGMENT]  = { "Segments", KOF_MS_TYPE, "elf_segment" },
	[KOF_MG_PE_HEADER]    = { "Header", KOF_MS_NONE, "pe_header" },
	[KOF_MG_PE_SECTION]   = { "Sections", KOF_MS_NAME, "pe_section" },
	[KOF_MG_PE_DIR]       = { "Data directories", KOF_MS_DIR, "pe_dir" },
	[KOF_MG_PE_IMPORT]    = { "Imports", KOF_MS_NONE, "pe_imports" },
	[KOF_MG_PE_EXPORT]    = { "Exports", KOF_MS_NONE, "pe_exports" },
	[KOF_MG_PE_RESOURCE]  = { "Resources", KOF_MS_NONE, "pe_resources" },
	[KOF_MG_PE_SIGNATURE] = { "Signature", KOF_MS_NONE, "pe_signature" },
};

/* Attribute ids: the group in the high byte, the attribute's place in it in the low one. */
#define A(g, k) ((uint16_t)(((unsigned)(g) << 8) | (k)))
enum {
	A_FILE_SIZE = A(KOF_MG_FILE, 0), A_FILE_FORMAT, A_FILE_LINKING,
	A_ENTRY_POINT = A(KOF_MG_ENTRY, 0), A_ENTRY_PERM,
	A_EH_TYPE = A(KOF_MG_ELF_HEADER, 0), A_EH_MACHINE, A_EH_CLASS, A_EH_FLAGS, A_EH_SECTIONS, A_EH_SEGMENTS,
	A_ES_NAME = A(KOF_MG_ELF_SECTION, 0), A_ES_TYPE, A_ES_FLAGS, A_ES_SIZE, A_ES_OFFSET, A_ES_ADDR, A_ES_ENTROPY,
	A_EG_TYPE = A(KOF_MG_ELF_SEGMENT, 0), A_EG_FLAGS, A_EG_FSIZE, A_EG_MSIZE, A_EG_OFFSET, A_EG_ADDR, A_EG_ENTROPY,
	A_PH_MACHINE = A(KOF_MG_PE_HEADER, 0), A_PH_CHAR, A_PH_SUBSYS, A_PH_DLLCHAR, A_PH_TIME, A_PH_SECTIONS, A_PH_IMAGE, A_PH_LINKER,
	A_PS_NAME = A(KOF_MG_PE_SECTION, 0), A_PS_CHAR, A_PS_RSIZE, A_PS_VSIZE, A_PS_OFFSET, A_PS_RVA, A_PS_ENTROPY,
	A_PD_RVA = A(KOF_MG_PE_DIR, 0), A_PD_SIZE, A_PD_NAME,
	A_PI_COUNT = A(KOF_MG_PE_IMPORT, 0), A_PI_LIB, A_PI_FUNC,
	A_PX_COUNT = A(KOF_MG_PE_EXPORT, 0), A_PX_NAME,
	A_PR_SIZE = A(KOF_MG_PE_RESOURCE, 0), A_PR_OFFSET,
	A_PG_SIZE = A(KOF_MG_PE_SIGNATURE, 0), A_PG_OFFSET
};

#define NF KOF_MO_COUNT
#define ELF KOF_FMT_ELF
/*
 * THE ATTRIBUTES, a group's rows together in menu order: id, group, type, word, the fact it is (0: none) and the operator that fact means
 * by itself, the format that has it (0: every format of the group), whole (the group's own value), real (a real number: entropy).
 * An id is the group it was made in and its place there, and it does not move when a row moves (metafix 2026-11-29, owner: "bỏ menu header
 * ... type, machine, class trong header cho vào menu file ... số lượng section hay segment (count) thì tạm thời cho vào menu section hoặc
 * segment"; the ELF header's flags are gone: "flags có vẻ không phục vụ gì bỏ"; "Thêm vấn đề linking ... vào trong menu file"; "cái hold entry cũng bỏ luôn"; "entropy là
 * entropy và value phải là value của nó"). ONE ENTRY A FACT: the file's format (ELF, PE...) and an ELF's type (REL, EXEC, DYN, CORE) are
 * two facts and each is one row of File; the ELF header group, which held the type a second time beside the Gate's subtype option, is
 * no group a menu offers.
 */
/* What an enum's list may hold beyond its words (struct kof_meta_attr.vtags): VT_ABS - the value can be absent (a group with no object:
 * no section, no segment, no directory), so "any" and "none" can be either answer; VT_RAW - the value is read raw from the file, so a number
 * no word names ("invalid") can happen. A value the engine itself derives (the format, static or dynamic) has neither. */
#define VT_ABS ((1u << KOF_MV_ANY) | (1u << KOF_MV_NONE))
#define VT_RAW (1u << KOF_MV_INVALID)
/* KNOWN DEFECT METAENG-D3 (2026-11-29, R) [sev L]: attr_tab names the Entry point's attribute "offset" while its value is the fact
 * ENTRY_POINT, the entry ADDRESS (an ELF's e_entry, a PE's RVA), not a file offset. Trigger: an Entry point leaf. Effect: a researcher
 * types a file offset and the leaf compares it with an address. Reproducer: tests/unit/diag_metablock.c truths ("entry", "offset").
 * Fix: name it "address" (the source word follows: entry_address) - a rename the owner decides (TÊN ĐỔI SAU). Not YARA's entry_point
 * (metaid): that field is the entry's FILE OFFSET in both of YARA's modules, so the YARA name would make this defect worse. */
static const struct kof_meta_attr attr_tab[] = {
	{ A_FILE_SIZE,    KOF_MG_FILE, KOF_MT_NUM, "filesize", KOF_FACT_SIZE_MIN, NF, 0, 0, 0, 0 },
	{ A_FILE_FORMAT,  KOF_MG_FILE, KOF_MT_ENUM, "format", KOF_FACT_FORMAT, KOF_MO_IS, 0, 0, 0, 0 },
	{ A_EH_TYPE,      KOF_MG_FILE, KOF_MT_ENUM, "type", KOF_FACT_OBJ_KIND, KOF_MO_IS, ELF, 0, 0, VT_RAW },
	{ A_EH_MACHINE,   KOF_MG_FILE, KOF_MT_ENUM, "machine", 0, 0, ELF, 0, 0, VT_RAW },
	{ A_EH_CLASS,     KOF_MG_FILE, KOF_MT_ENUM, "class", 0, 0, ELF, 0, 0, VT_RAW },
	/* static or dynamic: the engine's one answer (kgenome_elf_is_static: a PT_INTERP makes it dynamic) */
	{ A_FILE_LINKING, KOF_MG_FILE, KOF_MT_ENUM, "linking", 0, 0, ELF, 0, 0, 0 },
	{ A_ENTRY_POINT,  KOF_MG_ENTRY, KOF_MT_NUM, "offset", KOF_FACT_ENTRY_POINT, KOF_MO_EQ, 0, 0, 0, 0 },
	{ A_ENTRY_PERM,   KOF_MG_ENTRY, KOF_MT_FLAGS, "permissions", KOF_FACT_ENTRY_PERM, KOF_MO_HAS, 0, 0, 0, 0 },
	{ A_EH_SECTIONS,  KOF_MG_ELF_SECTION, KOF_MT_NUM, "number_of_sections", KOF_FACT_SECTIONS, NF, 0, 1, 0, 0 },
	{ A_ES_NAME,      KOF_MG_ELF_SECTION, KOF_MT_NAME, "name", 0, 0, 0, 0, 0, 0 },
	{ A_ES_TYPE,      KOF_MG_ELF_SECTION, KOF_MT_ENUM, "type", 0, 0, 0, 0, 0, VT_ABS | VT_RAW },
	{ A_ES_FLAGS,     KOF_MG_ELF_SECTION, KOF_MT_FLAGS, "flags", 0, 0, 0, 0, 0, 0 },
	{ A_ES_SIZE,      KOF_MG_ELF_SECTION, KOF_MT_NUM, "size", 0, 0, 0, 0, 0, 0 },
	{ A_ES_OFFSET,    KOF_MG_ELF_SECTION, KOF_MT_NUM, "offset", 0, 0, 0, 0, 0, 0 },
	/* YARA's words (metaid, owner 2026-11-29: "xác nhận quay lại tên giống yara"): a section's sh_addr is elf.sections[i].address, a
	 * segment's p_vaddr elf.segments[i].virtual_address; the words they replaced are refused with these (diagsrc_form_meta.c) */
	{ A_ES_ADDR,      KOF_MG_ELF_SECTION, KOF_MT_NUM, "address", 0, 0, 0, 0, 0, 0 },
	{ A_ES_ENTROPY,   KOF_MG_ELF_SECTION, KOF_MT_NUM, "entropy", 0, 0, 0, 0, 1, 0 },
	{ A_EH_SEGMENTS,  KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "number_of_segments", KOF_FACT_SEGMENTS, NF, 0, 1, 0, 0 },
	{ A_EG_TYPE,      KOF_MG_ELF_SEGMENT, KOF_MT_ENUM, "type", 0, 0, 0, 0, 0, VT_ABS | VT_RAW },
	{ A_EG_FLAGS,     KOF_MG_ELF_SEGMENT, KOF_MT_FLAGS, "flags", 0, 0, 0, 0, 0, 0 },
	{ A_EG_FSIZE,     KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "file_size", 0, 0, 0, 0, 0, 0 },
	{ A_EG_MSIZE,     KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "memory_size", 0, 0, 0, 0, 0, 0 },
	{ A_EG_OFFSET,    KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "offset", 0, 0, 0, 0, 0, 0 },
	{ A_EG_ADDR,      KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "virtual_address", 0, 0, 0, 0, 0, 0 },
	{ A_EG_ENTROPY,   KOF_MG_ELF_SEGMENT, KOF_MT_NUM, "entropy", 0, 0, 0, 0, 1, 0 },
	{ A_PH_MACHINE,   KOF_MG_PE_HEADER, KOF_MT_ENUM, "machine", 0, 0, 0, 0, 0, VT_RAW },
	{ A_PH_CHAR,      KOF_MG_PE_HEADER, KOF_MT_FLAGS, "characteristics", 0, 0, 0, 0, 0, 0 },
	{ A_PH_SUBSYS,    KOF_MG_PE_HEADER, KOF_MT_ENUM, "subsystem", 0, 0, 0, 0, 0, VT_RAW },
	{ A_PH_DLLCHAR,   KOF_MG_PE_HEADER, KOF_MT_FLAGS, "dll_characteristics", 0, 0, 0, 0, 0, 0 },
	{ A_PH_TIME,      KOF_MG_PE_HEADER, KOF_MT_NUM, "timestamp", 0, 0, 0, 0, 0, 0 },
	{ A_PH_SECTIONS,  KOF_MG_PE_HEADER, KOF_MT_NUM, "number_of_sections", KOF_FACT_SECTIONS, NF, 0, 0, 0, 0 },
	{ A_PH_IMAGE,     KOF_MG_PE_HEADER, KOF_MT_NUM, "size_of_image", 0, 0, 0, 0, 0, 0 },
	/* pe.linker_version.major: YARA's object and member, so the source word is linker_version_major (kof_meta_attr_word) */
	{ A_PH_LINKER,    KOF_MG_PE_HEADER, KOF_MT_NUM, "linker_version.major", 0, 0, 0, 0, 0, 0 },
	{ A_PS_NAME,      KOF_MG_PE_SECTION, KOF_MT_NAME, "name", 0, 0, 0, 0, 0, 0 },
	{ A_PS_CHAR,      KOF_MG_PE_SECTION, KOF_MT_FLAGS, "characteristics", 0, 0, 0, 0, 0, 0 },
	{ A_PS_RSIZE,     KOF_MG_PE_SECTION, KOF_MT_NUM, "raw_data_size", 0, 0, 0, 0, 0, 0 },
	{ A_PS_VSIZE,     KOF_MG_PE_SECTION, KOF_MT_NUM, "virtual_size", 0, 0, 0, 0, 0, 0 },
	{ A_PS_OFFSET,    KOF_MG_PE_SECTION, KOF_MT_NUM, "raw_data_offset", 0, 0, 0, 0, 0, 0 },
	{ A_PS_RVA,       KOF_MG_PE_SECTION, KOF_MT_NUM, "virtual_address", 0, 0, 0, 0, 0, 0 },
	{ A_PS_ENTROPY,   KOF_MG_PE_SECTION, KOF_MT_NUM, "entropy", 0, 0, 0, 0, 1, 0 },
	{ A_PD_NAME,      KOF_MG_PE_DIR, KOF_MT_ENUM, "name", 0, 0, 0, 0, 0, VT_ABS },
	{ A_PD_RVA,       KOF_MG_PE_DIR, KOF_MT_NUM, "virtual_address", 0, 0, 0, 0, 0, 0 },
	{ A_PD_SIZE,      KOF_MG_PE_DIR, KOF_MT_NUM, "size", 0, 0, 0, 0, 0, 0 },
	{ A_PI_COUNT,     KOF_MG_PE_IMPORT, KOF_MT_NUM, "number_of_imports", KOF_FACT_IMPORTS, NF, 0, 1, 0, 0 },
	{ A_PI_LIB,       KOF_MG_PE_IMPORT, KOF_MT_NAME, "library", 0, 0, 0, 0, 0, 0 },
	{ A_PI_FUNC,      KOF_MG_PE_IMPORT, KOF_MT_NAME, "function", 0, 0, 0, 0, 0, 0 },
	{ A_PX_COUNT,     KOF_MG_PE_EXPORT, KOF_MT_NUM, "number_of_exports", KOF_FACT_EXPORTS, NF, 0, 1, 0, 0 },
	{ A_PX_NAME,      KOF_MG_PE_EXPORT, KOF_MT_NAME, "name", 0, 0, 0, 0, 0, 0 },
	{ A_PR_SIZE,      KOF_MG_PE_RESOURCE, KOF_MT_NUM, "length", 0, 0, 0, 0, 0, 0 },
	{ A_PR_OFFSET,    KOF_MG_PE_RESOURCE, KOF_MT_NUM, "offset", 0, 0, 0, 0, 0, 0 },
	{ A_PG_SIZE,      KOF_MG_PE_SIGNATURE, KOF_MT_NUM, "size", 0, 0, 0, 0, 0, 0 },
	{ A_PG_OFFSET,    KOF_MG_PE_SIGNATURE, KOF_MT_NUM, "offset", 0, 0, 0, 0, 0, 0 },
};
#undef ELF
#undef VT_ABS
#undef VT_RAW
#define N_ATTR (sizeof attr_tab / sizeof attr_tab[0])

struct word { uint16_t attr; const char *word; uint64_t val; };
static const struct word word_tab[] = {
	{ A_FILE_FORMAT, "ELF", 1 }, { A_FILE_FORMAT, "PE", 2 }, { A_FILE_FORMAT, "Mach-O", 3 }, { A_FILE_FORMAT, "Script", 4 },
	{ A_ENTRY_PERM, "R", 1u << 2 }, { A_ENTRY_PERM, "W", 1u << 1 }, { A_ENTRY_PERM, "X", 1u << 0 },
	{ A_EH_TYPE, "ET_REL", 1 }, { A_EH_TYPE, "ET_EXEC", 2 }, { A_EH_TYPE, "ET_DYN", 3 }, { A_EH_TYPE, "ET_CORE", 4 },
	{ A_EH_MACHINE, "EM_386", 3 }, { A_EH_MACHINE, "EM_MIPS", 8 }, { A_EH_MACHINE, "EM_PPC", 20 }, { A_EH_MACHINE, "EM_PPC64", 21 },
	{ A_EH_MACHINE, "EM_ARM", 40 }, { A_EH_MACHINE, "EM_SPARCV9", 43 }, { A_EH_MACHINE, "EM_X86_64", 62 },
	{ A_EH_MACHINE, "EM_AARCH64", 183 }, { A_EH_MACHINE, "EM_RISCV", 243 },
	{ A_EH_CLASS, "ELF32", 1 }, { A_EH_CLASS, "ELF64", 2 },
	{ A_FILE_LINKING, "static", 1 }, { A_FILE_LINKING, "dynamic", 2 },
	{ A_ES_TYPE, "SHT_NULL", 0 }, { A_ES_TYPE, "SHT_PROGBITS", 1 }, { A_ES_TYPE, "SHT_SYMTAB", 2 }, { A_ES_TYPE, "SHT_STRTAB", 3 },
	{ A_ES_TYPE, "SHT_RELA", 4 }, { A_ES_TYPE, "SHT_HASH", 5 }, { A_ES_TYPE, "SHT_DYNAMIC", 6 }, { A_ES_TYPE, "SHT_NOTE", 7 },
	{ A_ES_TYPE, "SHT_NOBITS", 8 }, { A_ES_TYPE, "SHT_REL", 9 }, { A_ES_TYPE, "SHT_DYNSYM", 11 }, { A_ES_TYPE, "SHT_INIT_ARRAY", 14 },
	{ A_ES_TYPE, "SHT_FINI_ARRAY", 15 },
	{ A_ES_FLAGS, "SHF_WRITE", 0x1 }, { A_ES_FLAGS, "SHF_ALLOC", 0x2 }, { A_ES_FLAGS, "SHF_EXECINSTR", 0x4 }, { A_ES_FLAGS, "SHF_MERGE", 0x10 },
	{ A_ES_FLAGS, "SHF_STRINGS", 0x20 }, { A_ES_FLAGS, "SHF_INFO_LINK", 0x40 }, { A_ES_FLAGS, "SHF_TLS", 0x400 },
	{ A_EG_TYPE, "PT_LOAD", 1 }, { A_EG_TYPE, "PT_DYNAMIC", 2 }, { A_EG_TYPE, "PT_INTERP", 3 }, { A_EG_TYPE, "PT_NOTE", 4 },
	{ A_EG_TYPE, "PT_PHDR", 6 }, { A_EG_TYPE, "PT_TLS", 7 }, { A_EG_TYPE, "PT_GNU_EH_FRAME", 0x6474e550u },
	{ A_EG_TYPE, "PT_GNU_STACK", 0x6474e551u }, { A_EG_TYPE, "PT_GNU_RELRO", 0x6474e552u },
	{ A_EG_FLAGS, "PF_R", 1u << 2 }, { A_EG_FLAGS, "PF_W", 1u << 1 }, { A_EG_FLAGS, "PF_X", 1u << 0 },
	/* the directory's index is its name's value: the walk names a directory by kof_meta_word_of(A_PD_NAME, index) */
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_EXPORT", 0 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_IMPORT", 1 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_RESOURCE", 2 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_EXCEPTION", 3 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_SECURITY", 4 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_BASERELOC", 5 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_DEBUG", 6 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE", 7 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_GLOBALPTR", 8 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_TLS", 9 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", 10 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT", 11 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_IAT", 12 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", 13 },
	{ A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 14 }, { A_PD_NAME, "IMAGE_DIRECTORY_ENTRY_RESERVED", 15 },
	{ A_PH_MACHINE, "MACHINE_I386", 0x14c }, { A_PH_MACHINE, "MACHINE_AMD64", 0x8664 }, { A_PH_MACHINE, "MACHINE_ARMNT", 0x1c4 },
	{ A_PH_MACHINE, "MACHINE_ARM64", 0xaa64 },
	{ A_PH_CHAR, "RELOCS_STRIPPED", 0x1 }, { A_PH_CHAR, "EXECUTABLE_IMAGE", 0x2 }, { A_PH_CHAR, "LARGE_ADDRESS_AWARE", 0x20 },
	{ A_PH_CHAR, "MACHINE_32BIT", 0x100 }, { A_PH_CHAR, "DEBUG_STRIPPED", 0x200 }, { A_PH_CHAR, "SYSTEM", 0x1000 },
	{ A_PH_CHAR, "DLL", 0x2000 },
	{ A_PH_SUBSYS, "SUBSYSTEM_NATIVE", 1 }, { A_PH_SUBSYS, "SUBSYSTEM_WINDOWS_GUI", 2 }, { A_PH_SUBSYS, "SUBSYSTEM_WINDOWS_CUI", 3 },
	{ A_PH_SUBSYS, "SUBSYSTEM_EFI_APPLICATION", 10 },
	{ A_PH_DLLCHAR, "HIGH_ENTROPY_VA", 0x20 }, { A_PH_DLLCHAR, "DYNAMIC_BASE", 0x40 }, { A_PH_DLLCHAR, "FORCE_INTEGRITY", 0x80 },
	{ A_PH_DLLCHAR, "NX_COMPAT", 0x100 }, { A_PH_DLLCHAR, "NO_SEH", 0x400 }, { A_PH_DLLCHAR, "GUARD_CF", 0x4000 },
	{ A_PS_CHAR, "SECTION_CNT_CODE", 0x20 }, { A_PS_CHAR, "SECTION_CNT_INITIALIZED_DATA", 0x40 },
	{ A_PS_CHAR, "SECTION_CNT_UNINITIALIZED_DATA", 0x80 }, { A_PS_CHAR, "SECTION_MEM_DISCARDABLE", 0x02000000u },
	{ A_PS_CHAR, "SECTION_MEM_SHARED", 0x10000000u }, { A_PS_CHAR, "SECTION_MEM_EXECUTE", 0x20000000u },
	{ A_PS_CHAR, "SECTION_MEM_READ", 0x40000000u }, { A_PS_CHAR, "SECTION_MEM_WRITE", 0x80000000u },
};
#define N_WORD (sizeof word_tab / sizeof word_tab[0])

static const char *const op_name[KOF_MO_COUNT] = { "==", "<", "<=", ">", ">=", "is", "has", "has_any" };

const char *kof_meta_group_name(unsigned group)
{
	return group < KOF_MG_COUNT ? group_tab[group].name : "?";
}

unsigned kof_meta_group_sel(unsigned group)
{
	return group < KOF_MG_COUNT ? group_tab[group].sel : KOF_MS_NONE;
}

unsigned kof_meta_groups(uint8_t format, uint8_t *out, unsigned cap)
{
	unsigned n = 0, g, lo = 0, hi = 0;

	if (format == KOF_FMT_ELF) {
		lo = KOF_MG_ELF_SECTION;        /* no Header group (metafix): its rows are File's and Sections' / Segments' */
		hi = KOF_MG_ELF_SEGMENT;
	} else if (format == KOF_FMT_PE) {
		lo = KOF_MG_PE_HEADER;
		hi = KOF_MG_PE_SIGNATURE;
	}
	/* File is every object's; Entry point is an executable's. */
	if (n < cap)
		out[n] = KOF_MG_FILE;
	n++;
	if (hi) {
		if (n < cap)
			out[n] = KOF_MG_ENTRY;
		n++;
		for (g = lo; g <= hi; g++) {
			if (n < cap)
				out[n] = (uint8_t)g;
			n++;
		}
	}
	return n < cap ? n : cap;
}

const struct kof_meta_attr *kof_meta_attrs(unsigned group, unsigned *n)
{
	unsigned i, first = N_ATTR, cnt = 0;

	for (i = 0; i < N_ATTR; i++)
		if (attr_tab[i].group == group) {
			if (first == N_ATTR)
				first = i;
			cnt++;
		}
	if (n)
		*n = cnt;
	return cnt ? &attr_tab[first] : NULL;
}

unsigned kof_meta_attrs_of(uint8_t format, unsigned group, uint16_t *out, unsigned cap)
{
	unsigned i, n = 0;

	for (i = 0; i < N_ATTR; i++)
		if (attr_tab[i].group == group && (!attr_tab[i].fmt || attr_tab[i].fmt == format)) {
			if (n < cap)
				out[n] = attr_tab[i].id;
			n++;
		}
	return n < cap ? n : cap;
}

const struct kof_meta_attr *kof_meta_attr(uint16_t id)
{
	unsigned i;

	for (i = 0; i < N_ATTR; i++)
		if (attr_tab[i].id == id)
			return &attr_tab[i];
	return NULL;
}

unsigned kof_meta_ops(unsigned type, uint8_t *out, unsigned cap)
{
	static const uint8_t num[] = { KOF_MO_EQ, KOF_MO_LT, KOF_MO_LE, KOF_MO_GT, KOF_MO_GE };
	static const uint8_t is[] = { KOF_MO_IS };
	static const uint8_t has[] = { KOF_MO_HAS, KOF_MO_HAS_ANY };
	const uint8_t *t;
	unsigned n, i;

	switch (type) {
	case KOF_MT_NUM:   t = num; n = sizeof num; break;
	case KOF_MT_NAME:
	case KOF_MT_ENUM:  t = is;  n = sizeof is;  break;
	case KOF_MT_FLAGS: t = has; n = sizeof has; break;
	default:           return 0;
	}
	for (i = 0; i < n && i < cap; i++)
		out[i] = t[i];
	return i;
}

const char *kof_meta_op_name(unsigned op)
{
	return op < KOF_MO_COUNT ? op_name[op] : "?";
}

const char *kof_meta_arith_name(unsigned arith)
{
	static const char *const a[KOF_MA_COUNT] = { "", "+", "-", "*", "/" };

	return arith < KOF_MA_COUNT ? a[arith] : "?";
}

int kof_meta_word(uint16_t attr, unsigned k, const char **word, uint64_t *val)
{
	unsigned i, n = 0;

	for (i = 0; i < N_WORD; i++)
		if (word_tab[i].attr == attr && n++ == k) {
			*word = word_tab[i].word;
			*val = word_tab[i].val;
			return 1;
		}
	return 0;
}

const char *kof_meta_word_of(uint16_t attr, uint64_t val)
{
	unsigned i;

	for (i = 0; i < N_WORD; i++)
		if (word_tab[i].attr == attr && word_tab[i].val == val)
			return word_tab[i].word;
	return NULL;
}

/* ---- the accessors: what the engine sees in one file ---------------------------------------------------------------------- */

/*
 * ONE WALK OVER THE OBJECTS OF A GROUP AND ONE READER OF AN ATTRIBUTE OF ONE OBJECT: every question below - the words a menu lists
 * (kof_meta_objects), the names a name attribute takes (kof_meta_names), one value (kof_meta_value) and a block's answer (kof_meta_eval)
 * - is these two, so the table the viewer offers and the answer the engine gives cannot read a field two ways.
 */
static const struct kgenome_elf_info *meta_elf(const struct kof_meta_desc *d)
{
	const struct kgenome_elf_info *ei;

	if (!d || !d->ctx || d->ctx->format != KOF_FMT_ELF || !d->ctx->file_header)
		return NULL;
	ei = (const struct kgenome_elf_info *)kof_elf(d->ctx);
	return ei->valid ? ei : NULL;
}

static const struct kgenome_pe_info *meta_pe(const struct kof_meta_desc *d)
{
	if (!d || !d->ctx || d->ctx->format != KOF_FMT_PE || !d->ctx->file_header)
		return NULL;
	return (const struct kgenome_pe_info *)kof_pe(d->ctx);
}

struct meta_src {
	const struct kof_meta_desc   *d;
	const struct kgenome_elf_info *ei;
	const struct kgenome_pe_info  *pi;
	const uint8_t                *sym;     /* the scanner's symbol block (a count of imports or exports), NULL: none */
	uint32_t                      sym_n;
	/* the scanner's import table of the object (walked once and kept: oc_pe_imports), NULL: the walk builds one of its own */
	const struct kgenome_pe_imptab *(*imports)(const struct kof_obj_ctx *ctx);
	struct kof_meta_cache        *cache;   /* the scanned object's entropies, NULL: none kept */
};

/* One object of a group, as the walk hands it. */
enum { MO_GROUP = 0, MO_INDEX, MO_IMPORT, MO_EXPORT };
struct meta_obj {
	uint8_t     kind;
	uint32_t    i;            /* MO_INDEX: the section, the segment or the directory */
	const char *s1, *s2;      /* MO_IMPORT: the library and the function (NULL: by ordinal); MO_EXPORT: s1 the name, in the file */
	size_t      n1, n2;
	uint8_t     cut1, cut2;   /* the name is the first n bytes of a longer one (the table's room, the read's bound) */
};

/*
 * A VALUE: a number, or a name (`s`, `n` bytes, not terminated). A name the engine's description CUT (an ELF section name past
 * KGENOME_ELF_SECNAME_MAX - 1, an export name past META_NAME_SCAN) is `partial`: `s` is its first `n` bytes and, for an ELF section,
 * `hash` the FNV-1a of the whole name the parse kept (kgenome_elf_sec.name_hash); name_holds answers only what that decides.
 */
struct meta_val {
	uint64_t    num;
	const char *s;
	size_t      n;
	uint8_t     partial;
	uint8_t     hashed;
	uint32_t    hash;
};

/* The longest export or imported function name read out of the file: a DoS bound on a name a hostile table points at (the import walk's
 * own, IMP_NAME_MAX in pe_image.c). A longer one is partial (said, KOF_MM_CUT), never cut into a shorter name. */
#define META_NAME_SCAN 4096u

/* The length of a name in a field of `cap` bytes (strnlen, which C11 does not have). */
static size_t name_len(const char *s, size_t cap)
{
	const char *z = memchr(s, 0, cap);

	return z ? (size_t)(z - s) : cap;
}

static uint32_t meta_fnv(const char *p, size_t n)
{
	uint32_t h = KOF_HASH_INIT;
	size_t i;

	for (i = 0; i < n; i++)
		h = kof_hash_step(h, (uint8_t)p[i]);
	return h;
}

static void elf_sec_name(const struct kgenome_elf_sec *s, struct meta_val *v)
{
	v->s = s->name;
	v->n = name_len(s->name, sizeof s->name);
	v->hashed = 1;
	v->hash = s->name_hash;
	/* a stored name that fills its room and whose hash is not the whole name's was cut by the parse */
	v->partial = v->n + 1u >= sizeof s->name && meta_fnv(s->name, v->n) != s->name_hash;
}

/*
 * IS THE NAME `t`: 1 / 0, and -1 when the name is partial and its known part does not decide it (then false and said: CUT). A cut ELF
 * section name is told by the hash of its whole name the parse kept.
 */
static int name_is(const struct meta_val *v, const char *t, size_t tn)
{
	if (!v->partial)
		return v->n == tn && !memcmp(v->s, t, tn);
	if (tn <= v->n || memcmp(v->s, t, v->n))
		return 0;
	return v->hashed ? meta_fnv(t, tn) == v->hash : -1;
}

/* Is the object's name the selector: a section is looked up by its whole name (a cut name by its hash). */
static int sel_is(const struct meta_val *v, const char *sel)
{
	return name_is(v, sel, strlen(sel)) == 1;
}

/* An export's name in the file: the printable run at `off`, at most META_NAME_SCAN bytes (longer: partial). */
static void export_name_at(const struct kof_meta_desc *d, uint64_t off, struct meta_obj *o, uint8_t *partial)
{
	size_t k = 0;

	o->s1 = NULL;
	o->n1 = 0;
	*partial = 0;
	if (!off || !d->bytes.p || off >= d->bytes.n)
		return;
	while (off + k < d->bytes.n && d->bytes.p[off + k] >= 0x20 && d->bytes.p[off + k] < 0x7f) {
		if (k == META_NAME_SCAN) {
			*partial = 1;
			break;
		}
		k++;
	}
	o->s1 = (const char *)d->bytes.p + off;
	o->n1 = k;
}

/* A real a query may hold: a number, not below 0 (no NaN, no infinity, no negative: none is a value the file has or a person types). */
static int real_ok(uint64_t bits)
{
	double d = kof_meta_real_of(bits);

	return d == d && d >= 0.0 && d - d == 0.0;
}

uint32_t kof_meta_slots(const struct kof_meta_desc *d)
{
	const struct kgenome_elf_info *ei = d && d->ctx && d->ctx->format == KOF_FMT_ELF ? kof_elf(d->ctx) : NULL;
	const struct kgenome_pe_info *pi = d && d->ctx && d->ctx->format == KOF_FMT_PE ? kof_pe(d->ctx) : NULL;

	if (ei && ei->valid)
		return ei->sec_count + ei->seg_count;
	return pi && pi->valid ? pi->sec_count : 0u;
}

uint64_t kof_meta_cache_bytes(uint32_t n)
{
	return n ? ((uint64_t)((n + 63u) / 64u) + n) * sizeof(uint64_t) : 0u;
}

/* Exactly `n` slots in one allocation, none made yet. 0 when memory is refused: the cache stays empty and a query computes for the call. */
int kof_meta_cache_make(struct kof_meta_cache *c, uint32_t n)
{
	uint64_t *p;

	if (!c || !n)
		return 0;
	p = calloc((size_t)(kof_meta_cache_bytes(n) / sizeof *p), sizeof *p);
	if (!p)
		return 0;
	c->have = p;
	c->ent = p + (n + 63u) / 64u;
	c->n = n;
	return 1;
}

void kof_meta_cache_free(struct kof_meta_cache *c)
{
	if (!c)
		return;
	free(c->have);
	c->have = c->ent = NULL;
	c->n = 0;
}

/* Entropy of [off, off+len) of the file, its real value in bits per byte (kentropy_hist_real), as a real attribute's bits: 0.0 for a range
 * outside the file. ONCE PER SCANNED OBJECT: `slot` (kof_meta_cache) is read when the cache has it and written when it is made.
 * THE TREE'S ALLOWANCE (cache->work) IS SPENT ON WHAT IS COUNTED: the ranges are the header's, clipped to the object and not disjoint, so the
 * sum over the objects of one file is not bounded by its size (a hostile table: every section naming the whole file). A range the allowance
 * does not hold is not counted: 0, the value is absent and `cut` says why (the query's miss is KOF_MM_CUT). */
static int meta_entropy(const struct meta_src *s, unsigned slot, uint64_t off, uint64_t len, uint64_t *out)
{
	const struct kof_meta_desc *d = s->d;
	struct kof_meta_cache *c = s->cache && slot < s->cache->n ? s->cache : NULL;
	uint32_t hist[256];
	uint64_t r;

	if (c && ((c->have[slot >> 6] >> (slot & 63u)) & 1u)) {
		*out = c->ent[slot];
		return 1;
	}
	if (!d->bytes.p || off >= d->bytes.n || !len) {
		r = kof_meta_bits_of(0.0);
	} else {
		if (len > d->bytes.n - off)
			len = d->bytes.n - off;
		if (s->cache && s->cache->work) {
			if (*s->cache->work < len) {
				*s->cache->work = 0;
				s->cache->cut = 1;
				return 0;
			}
			*s->cache->work -= len;
		}
		memset(hist, 0, sizeof hist);
		kentropy_count(hist, d->bytes.p + off, len);
		r = kof_meta_bits_of(kentropy_hist_real(hist, len));
		if (s->cache)
			s->cache->passes++;
	}
	if (c) {
		c->ent[slot] = r;
		c->have[slot >> 6] |= 1ull << (slot & 63u);
	}
	*out = r;
	return 1;
}

/*
 * THE VALUE OF `attr` OF OBJECT `o`: 1 with *v set, 0 when the engine has none (another group's attribute, a field this object does
 * not have, a fact with no answer). A fact attribute is read from the one carrier of facts (kof_diag_fact_value), with the symbol block
 * when the source has one. The ELF header's type is the header's e_type (the fact OBJ_KIND is a condition, not a value the carrier
 * publishes) and the format is the context's.
 */
static int meta_get(const struct meta_src *s, const struct meta_obj *o, uint16_t attr, struct meta_val *v)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	const struct kgenome_elf_info *ei = s->ei;
	const struct kgenome_pe_info *pi = s->pi;

	memset(v, 0, sizeof *v);
	if (!a)
		return 0;
	if (attr == A_FILE_FORMAT) {
		v->num = s->d->ctx->format;
		return 1;
	}
	if (attr == A_EH_TYPE) {
		if (!ei)
			return 0;
		v->num = ei->e_type;
		return 1;
	}
	if (attr == A_FILE_LINKING) {
		if (!ei)
			return 0;
		v->num = kgenome_elf_is_static(ei) ? 1u : 2u;
		return 1;
	}
	if (a->fact) {
		struct kof_diag_fact_req rq;

		memset(&rq, 0, sizeof rq);
		rq.ctx = s->d->ctx;
		rq.sym = s->sym;
		rq.sym_n = s->sym_n;
		return kof_diag_fact_value(&rq, a->fact, &v->num);
	}
	switch (attr) {
	case A_EH_MACHINE: if (!ei) return 0; v->num = ei->e_machine; return 1;
	case A_EH_CLASS:   if (!ei) return 0; v->num = ei->elf_class; return 1;
	case A_PH_MACHINE: if (!pi) return 0; v->num = pi->machine; return 1;
	case A_PH_CHAR:    if (!pi) return 0; v->num = pi->characteristics; return 1;
	case A_PH_SUBSYS:  if (!pi) return 0; v->num = pi->subsystem; return 1;
	case A_PH_DLLCHAR: if (!pi) return 0; v->num = pi->dll_characteristics; return 1;
	case A_PH_TIME:    if (!pi) return 0; v->num = pi->timestamp; return 1;
	case A_PH_IMAGE:   if (!pi) return 0; v->num = pi->size_of_image; return 1;
	case A_PH_LINKER:  if (!pi) return 0; v->num = pi->linker_major; return 1;
	case A_PR_SIZE:    if (!pi || !pi->res_len) return 0; v->num = pi->res_len; return 1;
	case A_PR_OFFSET:  if (!pi || !pi->res_len) return 0; v->num = pi->res_off; return 1;
	case A_PG_SIZE:    if (!pi || !pi->cert_len) return 0; v->num = pi->cert_len; return 1;
	case A_PG_OFFSET:  if (!pi || !pi->cert_len) return 0; v->num = pi->cert_off; return 1;
	default: break;
	}
	if (o->kind == MO_IMPORT || o->kind == MO_EXPORT) {
		int second = attr == A_PI_FUNC;

		if (o->kind == MO_IMPORT ? attr != A_PI_LIB && attr != A_PI_FUNC : attr != A_PX_NAME)
			return 0;
		v->s = second ? o->s2 : o->s1;
		v->n = second ? o->n2 : o->n1;
		v->partial = second ? o->cut2 : o->cut1;
		return v->s && v->n;
	}
	if (o->kind != MO_INDEX)
		return 0;
	if (a->group == KOF_MG_ELF_SECTION && ei && o->i < ei->sec_count) {
		const struct kgenome_elf_sec *x = &ei->sec[o->i];

		switch (attr) {
		case A_ES_NAME:    elf_sec_name(x, v); return 1;
		case A_ES_TYPE:    v->num = x->type; return 1;
		case A_ES_FLAGS:   v->num = x->flags; return 1;
		case A_ES_SIZE:    v->num = x->file_size; return 1;
		case A_ES_OFFSET:  v->num = x->file_off; return 1;
		case A_ES_ADDR:    v->num = x->mem_addr; return 1;
		default:
			if (x->type == 8u) {
				v->num = kof_meta_bits_of(0.0);
				return 1;
			}
			return meta_entropy(s, o->i, x->file_off, x->file_size, &v->num);
		}
	}
	if (a->group == KOF_MG_ELF_SEGMENT && ei && o->i < ei->seg_count) {
		const struct kgenome_elf_seg *x = &ei->seg[o->i];

		switch (attr) {
		case A_EG_TYPE:    v->num = x->type; return 1;
		case A_EG_FLAGS:   v->num = x->perm; return 1;
		case A_EG_FSIZE:   v->num = x->file_size; return 1;
		case A_EG_MSIZE:   v->num = x->mem_size; return 1;
		case A_EG_OFFSET:  v->num = x->file_off; return 1;
		case A_EG_ADDR:    v->num = x->mem_addr; return 1;
		default:           return meta_entropy(s, ei->sec_count + o->i, x->file_off, x->file_size, &v->num);
		}
	}
	if (a->group == KOF_MG_PE_SECTION && pi && o->i < pi->sec_count) {
		const struct kgenome_pe_sec *x = &pi->sec[o->i];

		switch (attr) {
		case A_PS_NAME:    v->s = x->name; v->n = name_len(x->name, sizeof x->name); return 1;
		case A_PS_CHAR:    v->num = x->characteristics; return 1;
		case A_PS_RSIZE:   v->num = x->file_size; return 1;
		case A_PS_VSIZE:   v->num = x->mem_size; return 1;
		case A_PS_OFFSET:  v->num = x->file_off; return 1;
		case A_PS_RVA:     v->num = x->mem_rva; return 1;
		default:           return meta_entropy(s, o->i, x->file_off, x->file_size, &v->num);
		}
	}
	if (a->group == KOF_MG_PE_DIR && pi && o->i < pi->n_dirs) {
		v->num = attr == A_PD_NAME ? o->i : attr == A_PD_RVA ? pi->dir[o->i].rva : pi->dir[o->i].size;
		return 1;
	}
	return 0;
}

/*
 * THE WALK: `fn` once per object of `group` that `sel` names (every object when `all`), until it answers 0. A group that is one object
 * (the file, the entry point, a header, the resources, the signature) is one MO_GROUP object when the object's format has it; imports
 * and exports are their ENTRIES when `entries` (a clause about a library, a function or a name), else the group. Returns 1 when the
 * engine's table was CUT (more sections or segments than the description keeps, an import or export walk that stopped at its bound):
 * an object the walk did not hand over may exist, and a "no" is then said as such (KOF_MM_CUT).
 */
typedef int (*meta_fn)(void *user, const struct meta_obj *o);

struct entry_walk {
	const struct kof_meta_desc *d;
	meta_fn fn;
	void   *user;
	int     stop;
};

static int walk_export(void *user, uint64_t nameoff, uint32_t rva)
{
	struct entry_walk *w = user;
	struct meta_obj o;

	(void)rva;
	memset(&o, 0, sizeof o);
	o.kind = MO_EXPORT;
	export_name_at(w->d, nameoff, &o, &o.cut1);
	w->stop = !w->fn(w->user, &o);
	return !w->stop;
}

/*
 * THE IMPORTS ARE THE ONE IMPORT TABLE OF THE OBJECT (kgenome_pe_imptab: in a scan the scanner's, walked once for the object and read by
 * the symbol block, the PE diagnose and the emulator too - oc_pe_imports; in a tool one built here and freed), an entry each: the
 * library's name as the table keeps it (KGENOME_PE_IMP_DLLLEN; a name that fills the room is partial) and the function's read from the
 * file (META_NAME_SCAN). Returns 1 when the table says it is short (a thunk budget, memory).
 */
static int walk_imports(const struct meta_src *s, meta_fn fn, void *user)
{
	static const size_t room = KGENOME_PE_IMP_DLLLEN - 1u;
	struct kgenome_pe_imptab own;
	const struct kgenome_pe_imptab *t = s->imports ? s->imports(s->d->ctx) : NULL;
	char name[META_NAME_SCAN + 1u];
	struct meta_obj o;
	uint32_t i;
	int cut, built = 0;

	if (!t || !kgenome_pe_imptab_is_of(t, s->d->bytes)) {
		memset(&own, 0, sizeof own);
		kgenome_pe_imptab_build(s->d->bytes, s->pi, &own);
		t = &own;
		built = 1;
	}
	cut = t->status != KGENOME_OK;
	for (i = 0; i < t->n; i++) {
		const struct kgenome_pe_imp *e = &t->v[i];

		memset(&o, 0, sizeof o);
		o.kind = MO_IMPORT;
		if (e->dll < t->n_dll) {
			o.s1 = t->dll[e->dll];
			o.n1 = name_len(o.s1, KGENOME_PE_IMP_DLLLEN);
			o.cut1 = o.n1 >= room;
		}
		o.n2 = kgenome_pe_imp_name(s->d->bytes, e, name, sizeof name);
		o.s2 = o.n2 ? name : NULL;
		o.cut2 = o.n2 >= META_NAME_SCAN;
		if (!fn(user, &o)) {
			cut = 0;
			break;
		}
	}
	if (built)
		kgenome_pe_imptab_free(&own);
	return cut;
}

/* KNOWN DEFECT PIPE-4 (2026-12-06, R) [sev L]: meta_walk walks the PE exports again through kgenome_pe_exports; do_exports (pe_sym.c) already walked them into the symbol block.
 * Trigger: a metadata leaf on exports. Effect: two walks of one table. Reproducer: none (read). Fix: read the object's one export carrier. */
static int meta_walk(const struct meta_src *s, unsigned group, const char *sel, int all, int entries, meta_fn fn, void *user)
{
	const struct kgenome_elf_info *ei = s->ei;
	const struct kgenome_pe_info *pi = s->pi;
	struct meta_obj o;
	struct meta_val v;
	uint32_t i;

	memset(&o, 0, sizeof o);
	o.kind = MO_INDEX;
	if (!all && kof_meta_group_sel(group) != KOF_MS_NONE && !sel)
		return 0;
	switch (group) {
	case KOF_MG_FILE:
		o.kind = MO_GROUP;
		(void)fn(user, &o);
		return 0;
	case KOF_MG_ENTRY:
	case KOF_MG_ELF_HEADER:
	case KOF_MG_PE_HEADER:
	case KOF_MG_PE_RESOURCE:
	case KOF_MG_PE_SIGNATURE:
		o.kind = MO_GROUP;
		if (group == KOF_MG_ENTRY ? (ei || pi) : group == KOF_MG_ELF_HEADER ? ei != NULL : pi != NULL)
			(void)fn(user, &o);
		return 0;
	case KOF_MG_ELF_SECTION:
		for (i = 0; ei && i < ei->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
			elf_sec_name(&ei->sec[i], &v);
			o.i = i;
			if ((all || sel_is(&v, sel)) && !fn(user, &o))
				return 0;
		}
		return ei && ei->shnum_claimed > ei->sec_count;
	case KOF_MG_ELF_SEGMENT:
		for (i = 0; ei && i < ei->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
			const char *w = kof_meta_word_of(A_EG_TYPE, ei->seg[i].type);

			o.i = i;
			if ((all || (w && !strcmp(w, sel))) && !fn(user, &o))
				return 0;
		}
		return ei && ei->phnum_claimed > ei->seg_count;
	case KOF_MG_PE_SECTION:
		for (i = 0; pi && i < pi->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++) {
			v.s = pi->sec[i].name;
			v.n = name_len(pi->sec[i].name, sizeof pi->sec[i].name);
			v.partial = 0;
			o.i = i;
			if ((all || sel_is(&v, sel)) && !fn(user, &o))
				return 0;
		}
		return pi && (pi->anomalies & KGENOME_PE_ANOM_NSEC_CLAMPED) != 0;
	case KOF_MG_PE_DIR:
		for (i = 0; pi && i < pi->n_dirs && i < KGENOME_PE_DIR_COUNT; i++) {
			const char *w = kof_meta_word_of(A_PD_NAME, i);

			o.i = i;
			if ((all || (w && !strcmp(w, sel))) && !fn(user, &o))
				return 0;
		}
		return 0;
	case KOF_MG_PE_IMPORT:
	case KOF_MG_PE_EXPORT:
		if (!pi)
			return 0;
		if (!entries) {
			o.kind = MO_GROUP;
			(void)fn(user, &o);
			return 0;
		}
		if (!s->d->bytes.p)
			return 0;
		if (group == KOF_MG_PE_IMPORT)
			return walk_imports(s, fn, user);
		{
			struct entry_walk w = { s->d, fn, user, 0 };
			enum kgenome_status st = KGENOME_OK;

			(void)kgenome_pe_exports(s->d->bytes, pi, walk_export, &w, &st);
			return !w.stop && st != KGENOME_OK;
		}
	default:
		return 0;
	}
}

/* Does this file have group `group` (its format's): what a whole attribute (a count) is the group's own value of. */
static int group_has(const struct meta_src *s, unsigned group)
{
	if (group == KOF_MG_FILE)
		return 1;
	if (group == KOF_MG_ENTRY)
		return s->ei || s->pi;
	if (group >= KOF_MG_ELF_HEADER && group <= KOF_MG_ELF_SEGMENT)
		return s->ei != NULL;
	return s->pi != NULL;
}

static void src_of(struct meta_src *s, const struct kof_meta_desc *d)
{
	memset(s, 0, sizeof *s);
	s->d = d;
	s->ei = meta_elf(d);
	s->pi = meta_pe(d);
}

/* Add `w` (n bytes, cut to 63) to out[] unless it is there: the list of a name's occurrences once each. */
static unsigned put_word(char (*out)[64], unsigned n, unsigned cap, const char *w, size_t wn)
{
	char t[64];
	unsigned i;

	if (!w || !wn)
		return n;
	snprintf(t, sizeof t, "%.*s", (int)(wn < 63u ? wn : 63u), w);
	for (i = 0; i < n && i < cap; i++)
		if (!strcmp(out[i], t))
			return n;
	if (n < cap)
		memcpy(out[n], t, sizeof t);
	return n + 1u;
}

/* What the listing walks fill: the words of the objects (kof_meta_objects) or the values of one name attribute (kof_meta_names). */
struct list_walk {
	const struct meta_src *s;
	unsigned group;
	uint16_t attr;            /* 0: the object's word */
	char (*out)[64];
	unsigned n, cap;
};

static int list_one(void *user, const struct meta_obj *o)
{
	struct list_walk *w = user;
	struct meta_val v;

	if (w->attr) {
		if (meta_get(w->s, o, w->attr, &v) && v.s)
			w->n = put_word(w->out, w->n, w->cap, v.s, v.n);
		return 1;
	}
	switch (w->group) {
	case KOF_MG_ELF_SECTION:
		w->n = put_word(w->out, w->n, w->cap, w->s->ei->sec[o->i].name, name_len(w->s->ei->sec[o->i].name, KGENOME_ELF_SECNAME_MAX));
		break;
	case KOF_MG_ELF_SEGMENT: {
		const char *t = kof_meta_word_of(A_EG_TYPE, w->s->ei->seg[o->i].type);

		w->n = put_word(w->out, w->n, w->cap, t, t ? strlen(t) : 0u);
		break;
	}
	case KOF_MG_PE_SECTION:
		w->n = put_word(w->out, w->n, w->cap, w->s->pi->sec[o->i].name, name_len(w->s->pi->sec[o->i].name, KGENOME_PE_SECNAME_MAX));
		break;
	case KOF_MG_PE_DIR:
		if (w->s->pi->dir[o->i].size) {
			const char *t = kof_meta_word_of(A_PD_NAME, o->i);

			w->n = put_word(w->out, w->n, w->cap, t, t ? strlen(t) : 0u);
		}
		break;
	default:
		break;
	}
	return 1;
}

unsigned kof_meta_objects(const struct kof_meta_desc *d, unsigned group, char (*out)[64], unsigned cap)
{
	struct meta_src s;
	struct list_walk w;

	src_of(&s, d);
	memset(&w, 0, sizeof w);
	w.s = &s;
	w.group = group;
	w.out = out;
	w.cap = cap;
	if (group == KOF_MG_ELF_SECTION || group == KOF_MG_ELF_SEGMENT || group == KOF_MG_PE_SECTION || group == KOF_MG_PE_DIR)
		(void)meta_walk(&s, group, NULL, 1, 0, list_one, &w);
	return w.n < cap ? w.n : cap;
}

/* The first object `sel` names: what kof_meta_value answers about. */
struct first_walk {
	struct meta_obj o;
	int found;
};

static int first_one(void *user, const struct meta_obj *o)
{
	struct first_walk *f = user;

	f->o = *o;
	f->found = 1;
	return 0;
}

int kof_meta_value(const struct kof_meta_desc *d, unsigned group, const char *sel, uint16_t attr, uint64_t *num,
		   char *text, size_t cap)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	struct meta_src s;
	struct first_walk f;
	struct meta_val v;

	if (!a || a->group != group || !num || !d || !d->ctx)
		return 0;
	if (text && cap)
		text[0] = 0;
	*num = 0;
	src_of(&s, d);
	memset(&f, 0, sizeof f);
	if (a->whole) {
		f.found = group_has(&s, group);
	} else if (!sel && kof_meta_group_sel(group) != KOF_MS_NONE) {
		/* no word: the first object the group lists (kof_meta_objects: a directory that holds data, a segment of a known type) */
		char first[1][64];

		if (kof_meta_objects(d, group, first, 1) == 1u)
			(void)meta_walk(&s, group, first[0], 0, 0, first_one, &f);
	} else {
		(void)meta_walk(&s, group, sel, 0, 0, first_one, &f);
	}
	if (!f.found || !meta_get(&s, &f.o, attr, &v))
		return 0;
	*num = v.num;
	if (v.s && text && cap)
		snprintf(text, cap, "%.*s", (int)(v.n < cap ? v.n : cap - 1u), v.s);
	return 1;
}

unsigned kof_meta_names(const struct kof_meta_desc *d, uint16_t attr, char (*out)[64], unsigned cap)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	struct meta_src s;
	struct list_walk w;

	if (!a || a->type != KOF_MT_NAME)
		return 0;
	if (attr == A_ES_NAME || attr == A_PS_NAME)
		return kof_meta_objects(d, a->group, out, cap);
	src_of(&s, d);
	memset(&w, 0, sizeof w);
	w.s = &s;
	w.group = a->group;
	w.attr = attr;
	w.out = out;
	w.cap = cap;
	(void)meta_walk(&s, a->group, NULL, 1, 1, list_one, &w);
	return w.n;
}

/* ---- the query: one leaf, one comparison ---------------------------------------------------------------------------------- */

/* An attribute that is one ENTRY of the imports or the exports (a library, a function, a name), not the group's (the count). */
static int entry_attr(uint16_t attr)
{
	return attr == A_PI_LIB || attr == A_PI_FUNC || attr == A_PX_NAME;
}

const char *kof_meta_query_why(const struct kof_form_query *q)
{
	const struct kof_meta_attr *a, *f;
	uint8_t ops[KOF_MO_COUNT];
	unsigned n, i;
	uint32_t k;
	const char *w;

	if ((w = kof_form_query_check(q)) != NULL)
		return w;
	if (q->group >= KOF_MG_COUNT || !(a = kof_meta_attr(q->attr)) || a->group != q->group)
		return "a metadata query names an attribute its group does not have";
	if (q->id && !kof_meta_attr_takes_id(q->attr))
		return "an object ID binds an attribute of one object of a group of several (a section, a segment, a directory, an import, an "
		       "export), not a whole group's value, the file, the entry point, a header, the resources or the signature";
	n = kof_meta_ops(a->type, ops, KOF_MO_COUNT);
	for (i = 0; i < n && ops[i] != q->op; i++)
		;
	if (i == n)
		return "a metadata query's operator is not one its attribute's data type takes";
	if (a->type == KOF_MT_NUM) {
		if (q->n_val)
			return "a number is compared with a number or a field, not a list";
		if (q->field_on) {
			f = kof_meta_attr(q->field);
			if (!f || f->group != q->group || f->type != KOF_MT_NUM)
				return "a number is compared with another number of the same group";
			if (q->arith >= KOF_MA_COUNT || (q->arith == KOF_MA_NONE && q->num))
				return "a field is compared through + - * / and an operand, or as it is";
			if (f->real && !real_ok(q->num))
				return "a real field's operand is a real number, 0 or more";
		} else if (a->real && !real_ok(q->num)) {
			return "a real attribute is compared with a real number, 0 or more";
		}
		return NULL;
	}
	if (q->field_on || q->num || !q->n_val)
		return "a name, an enum or flags are compared with a list of values";
	for (k = 0; k < q->n_val; k++) {
		const struct kof_form_qval *v = &q->val[k];

		if (a->type == KOF_MT_NAME ? v->tag != KOF_MV_TEXT
		    : a->type == KOF_MT_FLAGS ? v->tag != KOF_MV_NUM || !v->num
		    : v->tag == KOF_MV_TEXT)
			return "a list holds names for a name, flags for flags, words and any / none / invalid for an enum";
		if (a->type == KOF_MT_ENUM && v->tag >= KOF_MV_ANY && !kof_meta_vtag_allowed(a, v->tag))
			return "this attribute's value is never absent or never a number no word names: any / none / invalid cannot happen here";
	}
	return NULL;
}

struct qx {
	const struct meta_src *s;
	const struct kof_form_query *q;
	const struct kof_meta_attr *a;
	struct kof_meta_query_res *res;
	int hit, present;
	uint64_t *bits;          /* the answer object by object (kof_meta_query_req.bits), NULL: any */
	uint32_t bits_n;
	int none;                /* the list names "none" */
};

static void miss(struct qx *x, uint8_t why)
{
	if (!x->res->miss)
		x->res->miss = why;
}

/* `l` (op) `r` for a number. */
/* The one reading of an operator: does it hold of a comparison's sign (l < r: -1, l == r: 0, l > r: 1)? Whole and real numbers both ask. */
static int op_holds(int sign, unsigned op)
{
	switch (op) {
	case KOF_MO_EQ: return sign == 0;
	case KOF_MO_LT: return sign < 0;
	case KOF_MO_LE: return sign <= 0;
	case KOF_MO_GT: return sign > 0;
	default:        return sign >= 0;
	}
}

static int num_holds(uint64_t l, unsigned op, uint64_t r)
{
	return op_holds(l < r ? -1 : l > r, op);
}

static int real_holds(double l, unsigned op, double r)
{
	if (l != l || r != r)
		return 0;
	return op_holds(l < r ? -1 : l > r, op);
}

/* The value Field... compares with: the field's, through the arithmetic. 0 (said) when there is none, a division by zero, or a result
 * past 64 bits (above or below): true or false only, and no wrapped number is a value the file has. When the field or the attribute is
 * real the arithmetic is the double's (*rd, *real set; a whole field's value and operand taken as reals), with only / 0 said. */
static int field_value(struct qx *x, const struct meta_obj *o, uint64_t *r, double *rd, int *real)
{
	const struct kof_form_query *q = x->q;
	const struct kof_meta_attr *fa = kof_meta_attr(q->field);
	struct meta_val f;
	uint64_t v;

	if (!fa || !meta_get(x->s, o, q->field, &f)) {
		miss(x, x->s->cache && x->s->cache->cut ? KOF_MM_CUT : KOF_MM_NO_FIELD);   /* an entropy the tree's allowance did not hold is a cut, not a field the file lacks */
		return 0;
	}
	*real = fa->real || x->a->real;
	if (*real) {
		double fv = fa->real ? kof_meta_real_of(f.num) : (double)f.num, k = fa->real ? kof_meta_real_of(q->num) : (double)q->num;

		switch (q->arith) {
		case KOF_MA_ADD: fv += k; break;
		case KOF_MA_SUB: fv -= k; break;
		case KOF_MA_MUL: fv *= k; break;
		case KOF_MA_DIV:
			if (k == 0.0) {
				miss(x, KOF_MM_DIV_ZERO);
				return 0;
			}
			fv /= k;
			break;
		default:
			break;
		}
		*rd = fv;
		return 1;
	}
	v = f.num;
	switch (q->arith) {
	case KOF_MA_ADD:
		if (v > UINT64_MAX - q->num)
			goto over;
		v += q->num;
		break;
	case KOF_MA_SUB:
		if (v < q->num)
			goto over;
		v -= q->num;
		break;
	case KOF_MA_MUL:
		if (q->num && v > UINT64_MAX / q->num)
			goto over;
		v *= q->num;
		break;
	case KOF_MA_DIV:
		if (!q->num) {
			miss(x, KOF_MM_DIV_ZERO);
			return 0;
		}
		v /= q->num;
		break;
	default:
		break;
	}
	*r = v;
	return 1;
over:
	miss(x, KOF_MM_OVERFLOW);
	return 0;
}

/* The query on one object. */
static int query_one(struct qx *x, const struct meta_obj *o)
{
	const struct kof_form_query *q = x->q;
	struct meta_val v;
	uint64_t r, mask = 0;
	double rd = 0.0;
	uint32_t k;
	int h, real = x->a->real;

	if (!meta_get(x->s, o, q->attr, &v)) {
		miss(x, x->s->cache && x->s->cache->cut ? KOF_MM_CUT : KOF_MM_NO_FIELD);   /* an entropy the tree's allowance did not hold is a cut, not a field the file lacks */
		return 0;
	}
	x->present = 1;
	switch (x->a->type) {
	case KOF_MT_NUM:
		if (q->field_on) {
			if (!field_value(x, o, &r, &rd, &real))
				return 0;
		} else {
			r = q->num;
			rd = kof_meta_real_of(q->num);
		}
		if (real)
			return real_holds(x->a->real ? kof_meta_real_of(v.num) : (double)v.num, q->op, rd);
		return num_holds(v.num, q->op, r);
	case KOF_MT_NAME:
		for (k = 0; k < q->n_val; k++) {
			h = name_is(&v, q->val[k].text, q->val[k].text_n);
			if (h > 0)
				return 1;
			if (h < 0)
				miss(x, KOF_MM_CUT);
		}
		return 0;
	case KOF_MT_FLAGS:
		for (k = 0; k < q->n_val; k++)
			mask |= q->val[k].num;
		return q->op == KOF_MO_HAS_ANY ? (v.num & mask) != 0 : (v.num & mask) == mask;
	default:
		for (k = 0; k < q->n_val; k++)
			if ((q->val[k].tag == KOF_MV_NUM && v.num == q->val[k].num) || q->val[k].tag == KOF_MV_ANY ||
			    (q->val[k].tag == KOF_MV_INVALID && !kof_meta_word_of(q->attr, v.num)))
				return 1;
		return 0;
	}
}

/* Does the list name "none": the value absent answers yes. */
static int lists_none(const struct kof_form_query *q)
{
	uint32_t k;

	for (k = 0; k < q->n_val; k++)
		if (q->val[k].tag == KOF_MV_NONE)
			return 1;
	return 0;
}

static int query_obj(void *user, const struct meta_obj *o)
{
	struct qx *x = user;
	uint32_t j = x->res->objects++;
	int h;

	if (!x->bits) {
		x->hit = query_one(x, o);
		return !x->hit;              /* the first object that answers yes answers: any */
	}
	/* OBJECT BY OBJECT (an ID binds the leaf): the same comparison, every object asked; "none" holds of an object that has no value */
	x->present = 0;
	h = query_one(x, o);
	if (!h && !x->present && x->none)
		h = 1;
	if (h && j < x->bits_n) {
		x->bits[j >> 6] |= 1ull << (j & 63u);
		x->hit = 1;
	}
	return 1;
}

int kof_meta_query(const struct kof_meta_query_req *rq, struct kof_meta_query_res *res)
{
	const struct kof_form_query *q = rq ? rq->q : NULL;
	struct meta_src s;
	struct qx x;
	int cut = 0, entries;

	if (!res)
		return 0;
	memset(res, 0, sizeof *res);
	if (!q || !rq->desc.ctx || kof_meta_query_why(q)) {
		res->miss = KOF_MM_NO_OBJECT;
		return 0;
	}
	src_of(&s, &rq->desc);
	s.imports = rq->imports;
	s.cache = rq->cache;
	memset(&x, 0, sizeof x);
	x.s = &s;
	x.q = q;
	x.a = kof_meta_attr(q->attr);
	x.res = res;
	x.none = lists_none(q);
	if (rq->bits && kof_meta_attr_takes_id(q->attr)) {
		x.bits = rq->bits;
		x.bits_n = rq->bits_n;
		memset(x.bits, 0, ((size_t)x.bits_n + 63u) / 64u * sizeof *x.bits);
	}
	/* the symbol block, asked only for a count of imports or exports */
	if (rq->syms && (x.a->fact == KOF_FACT_IMPORTS || x.a->fact == KOF_FACT_EXPORTS ||
			 (q->field_on && (q->field == A_PI_COUNT || q->field == A_PX_COUNT))))
		s.sym = rq->syms(rq->desc.ctx, &s.sym_n);
	entries = entry_attr(q->attr) || (q->field_on && entry_attr(q->field));
	if (x.a->whole && !(q->field_on && entry_attr(q->field))) {
		struct meta_obj o;

		memset(&o, 0, sizeof o);
		o.kind = MO_GROUP;
		if (group_has(&s, q->group))
			(void)query_obj(&x, &o);
	} else {
		cut = meta_walk(&s, q->group, NULL, 1, entries, query_obj, &x);
	}
	/* NONE: no object of the group has the value (owner: "None là so sánh nếu như mà giá trị không có") - a no that a cut table may hide;
	 * object by object it was answered per object (query_obj) */
	if (!x.bits && !x.hit && !x.present && !cut && x.none)
		x.hit = 1;
	res->hit = (uint8_t)(x.hit != 0);
	if (res->hit)
		res->miss = KOF_MM_NONE;
	else if (!res->objects)
		res->miss = KOF_MM_NO_OBJECT;
	else if (cut)
		res->miss = KOF_MM_CUT;
	return res->hit;
}

int kof_meta_attr_takes_id(uint16_t attr)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);

	if (!a || a->whole)
		return 0;
	if (a->group == KOF_MG_PE_IMPORT || a->group == KOF_MG_PE_EXPORT)
		return entry_attr(attr);
	return kof_meta_group_sel(a->group) != KOF_MS_NONE;
}

static int count_one(void *user, const struct meta_obj *o)
{
	(void)o;
	(*(uint32_t *)user)++;
	return 1;
}

uint32_t kof_meta_count(const struct kof_meta_desc *d, uint16_t attr,
			const struct kgenome_pe_imptab *(*imports)(const struct kof_obj_ctx *ctx), struct kof_meta_cache *cache)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	struct meta_src s;
	uint32_t n = 0, k;

	if (!d || !d->ctx || !kof_meta_attr_takes_id(attr))
		return 0;
	k = (uint32_t)a->group * 2u + (entry_attr(attr) ? 1u : 0u);
	/* ONCE PER OBJECT: a group's count is a property of the object, asked for every ID of every diagnose (META-RECOUNT) */
	if (cache && k < KOF_MG_COUNT * 2u && (cache->counted >> k & 1u))
		return cache->count[k];
	src_of(&s, d);
	s.imports = imports;
	/* the query's own walk (kof_meta_query: every object, an import's or an export's entries for an entry attribute) */
	(void)meta_walk(&s, a->group, NULL, 1, entry_attr(attr), count_one, &n);
	if (cache && k < KOF_MG_COUNT * 2u) {
		cache->count[k] = n;
		cache->counted |= 1u << k;
	}
	return n;
}

/* ---- the words a source spells a leaf with --------------------------------------------------------------------------------- */

const char *kof_meta_group_word(unsigned group)
{
	return group < KOF_MG_COUNT ? group_tab[group].word : NULL;
}

int kof_meta_group_of_word(const char *w, size_t n, uint8_t *group)
{
	unsigned g;

	for (g = 0; g < KOF_MG_COUNT; g++)
		if (strlen(group_tab[g].word) == n && !memcmp(group_tab[g].word, w, n)) {
			*group = (uint8_t)g;
			return 1;
		}
	return 0;
}

size_t kof_meta_attr_word(uint16_t attr, char *out, size_t cap)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);
	const char *p;
	size_t n = 0;
	int gap = 0;

	if (!cap)
		return 0;
	out[0] = 0;
	if (!a)
		return 0;
	/* the attribute's name, lower case, every run of other characters one '_', none at either end: "entropy (x100)" is entropy_x100 */
	for (p = a->name; *p; p++) {
		if (!isalnum((unsigned char)*p)) {
			gap = n > 0;
			continue;
		}
		if (gap && n + 1u < cap)
			out[n++] = '_';
		gap = 0;
		if (n + 1u < cap)
			out[n++] = (char)tolower((unsigned char)*p);
	}
	out[n] = 0;
	return n;
}

const struct kof_meta_attr *kof_meta_attr_of_word(unsigned group, const char *w, size_t n)
{
	unsigned cnt = 0, i;
	const struct kof_meta_attr *a = kof_meta_attrs(group, &cnt);
	char t[64];

	for (i = 0; a && i < cnt; i++)
		if (kof_meta_attr_word(a[i].id, t, sizeof t) == n && !memcmp(t, w, n))
			return &a[i];
	return NULL;
}

/* A number's operator and the fact's comparison word, both ways: the one table (owner: "dùng chung API tạo toán tử"). */
static const uint8_t fop_of_op[] = {
	[KOF_MO_EQ] = KOF_FACT_OP_EQ, [KOF_MO_LT] = KOF_FACT_OP_LT, [KOF_MO_LE] = KOF_FACT_OP_LE, [KOF_MO_GT] = KOF_FACT_OP_GT,
	[KOF_MO_GE] = KOF_FACT_OP_GE,
};

unsigned kof_meta_fact_op(unsigned op)
{
	return op <= KOF_MO_GE ? fop_of_op[op] : (unsigned)KOF_FACT_OP_NATIVE;
}

unsigned kof_meta_op_of_fact(unsigned fop)
{
	unsigned op;

	for (op = 0; op <= KOF_MO_GE; op++)
		if (fop_of_op[op] == fop)
			return op;
	return KOF_MO_COUNT;
}

int kof_meta_fact(uint16_t attr, unsigned op, uint16_t *fact)
{
	const struct kof_meta_attr *a = kof_meta_attr(attr);

	if (!a || !a->fact || op >= KOF_MO_COUNT || !fact)
		return 0;
	/* the fact's own meaning, with no operator of its own: entry permissions "has", the entry point "==", the format and type "is" */
	if (a->fact_native != KOF_MO_COUNT) {
		if (op != a->fact_native)
			return 0;
		*fact = a->fact;
		return 1;
	}
	/* a numeric fact that takes an operator: ==, <, <=, >, >= */
	if (op > KOF_MO_GE)
		return 0;
	*fact = kof_diag_fact_canon((uint16_t)(a->fact | KOF_FACT_OP_WORD(fop_of_op[op])));
	return kof_diag_fact_op_ok(*fact);
}

int kof_meta_of_fact(uint16_t fact, uint16_t *attr, uint8_t *op)
{
	uint16_t base = kof_diag_fact_base(fact);
	unsigned fop = kof_diag_fact_op(fact), i;

	if (fop >= KOF_FACT_OP_COUNT || !attr || !op)
		return 0;
	for (i = 0; i < N_ATTR; i++) {
		if (!base || attr_tab[i].fact != base)
			continue;
		*attr = attr_tab[i].id;
		if (attr_tab[i].fact_native != KOF_MO_COUNT)
			*op = fop == KOF_FACT_OP_NATIVE ? attr_tab[i].fact_native : (uint8_t)KOF_MO_COUNT;
		else
			*op = (uint8_t)kof_meta_op_of_fact(fop == KOF_FACT_OP_NATIVE ? kof_diag_fact_native_op(base) : fop);
		return *op < KOF_MO_COUNT;
	}
	return 0;
}
