/*
 * pe_types.h - the structure of a PE object, as kgenome reads it.
 *
 * DEFINED BY libgenome: what the parser recovers from the headers (sections,
 * data directories, the anomaly bits, the scan-region partition) is the
 * analysis of the executable. The engine re-exports it as <kofmod/pe.h>, which
 * adds only what a module needs on top - the kof_pe() accessor over a context,
 * the subtype-name resolver and the declaration-vocabulary converter.
 *
 * Values are normalised: every field is 64 bit whether the image is PE32 or
 * PE32+, and in host byte order. All logic above this line is written once.
 * Parsing lives in libkofeng/analyzers/parsers/binaries.
 *
 * Layout rule: append only. New fields go at the end, existing fields never move
 * or change meaning.
 *
 *
 * HOW THIS DIFFERS FROM THE ELF VIEW, AND WHY IT MATTERS
 *
 * ELF has two independent descriptions of one file - program headers, which the
 * kernel maps, and section headers, which the linker wrote - and disagreement
 * between them is signal. PE has one: the section table is what the loader maps,
 * and there is no second description to check it against.
 *
 * The nearest substitute is in the optional header. BaseOfCode, SizeOfCode,
 * SizeOfInitializedData and SizeOfUninitializedData are the linker's summary of
 * what the section table spells out in detail, so they are published here for a
 * module to compare. A summary that disagrees with the detail is the PE analogue
 * of a section claiming to be executable with no PT_LOAD over it.
 *
 * The other difference is that almost everything in PE is an RVA - the entry
 * point, all sixteen data directories, imports, exports - and turning one into a
 * file offset needs the section table. kgenome_pe_rva_to_off below is that, and it
 * answers KGENOME_BROKEN rather than guessing when an RVA lands in no section, which
 * is a thing hostile files arrange on purpose.
 */

#ifndef KGENOME_PE_TYPES_H
#define KGENOME_PE_TYPES_H

#include <stdint.h>
/* KGENOME_BROKEN, for kgenome_pe_rva_to_off. */
#include <celllysis/arch.h>
/* For struct kgenome_clr_meta, appended to the view below. */
#include <genotype/image/clr_types.h>
/* struct kgenome_starts, carried by the view below. */
#include <genotype/image/image_starts.h>

#define KGENOME_PE_INFO_VERSION 2

/*
 * WHICH LAYOUT THE BYTES ARE IN, and it is the caller who says.
 *
 * A PE exists in two shapes and only one of them is a file. On disk a section
 * sits at PointerToRawData; once the loader has mapped it, the same section sits
 * at VirtualAddress, the gaps between sections are zero-filled to
 * SectionAlignment, and the certificate and the overlay are not there at all.
 * The section table still says both, so the header alone cannot tell you which
 * shape you are holding.
 *
 * That matters for exactly one thing and it matters completely: the scan
 * regions. Resolving CODE from PointerToRawData over a mapped image points it at
 * the wrong bytes - not at nothing, at OTHER SECTIONS' bytes - so every region
 * rule runs against the wrong input and matches nothing, with no error anywhere.
 * It is the quietest possible way for a memory scan to be useless.
 *
 * DECLARED, NOT SNIFFED, for the reason kof_amsi_view's extents are: the two
 * shapes are not distinguishable from the bytes in the general case - a file
 * whose FileAlignment equals its SectionAlignment is byte-identical in both -
 * and whoever produced the buffer never had to guess. It read a file, or it read
 * a process. See kof_scan_option.as_view for how it says so.
 *
 * FILE IS ZERO, so everything that does not know about this gets what it always
 * got.
 */
enum kgenome_pe_layout {
	KGENOME_PE_LAYOUT_FILE   = 0,  /* PointerToRawData/SizeOfRawData */
	KGENOME_PE_LAYOUT_MAPPED = 1   /* VirtualAddress/VirtualSize     */
};

/*
 * Scan regions.
 *
 * The five ELF regions plus one. The extra is OVERLAY, and it exists because the
 * same idea has a different value in the two formats: on ELF, the bytes no
 * structure claimed measured 100% zero fill across a real corpus, while on PE the
 * equivalent tail routinely carries real content and is where installers,
 * self-extractors and appended payloads live. A region that is always empty and a
 * region that is usually interesting should not share a name.
 *
 * What the ELF view calls NOLOAD is called SIGNATURE here, because in PE it holds
 * one thing. ELF's NOLOAD is symtab, strtab and debug - toolchain traces worth
 * searching. PE keeps those inside sections; the only thing genuinely in the file
 * and not mapped is the attribute certificate table. Borrowing the ELF name would
 * have described the shape and hidden the content.
 *
 * SIGNATURE is separate from OVERLAY for a reason that is not tidiness. The
 * Authenticode digest deliberately excludes the certificate block, so data
 * appended inside it does not break the signature - a real technique, and one
 * Microsoft shipped a fix for. Folding it into OVERLAY would mean every signed
 * binary appears to carry a large overlay, and the one region worth looking at
 * would be noise on exactly the files that are supposed to be trustworthy.
 *
 * Measured on the corpus in tests/PE_FILES: of two files with a non-empty tail,
 * one is a signed binary whose entire "overlay" is its certificate, and the other
 * has 26KB of real appended data and no signature at all. The split tells those
 * two apart; a single region cannot.
 *
 * No region is named after a section name. `.text` is a string whoever built the
 * file chose - UPX writes UPX0 and UPX1, and nothing stops a packer calling its
 * code section `.data`. CODE means IMAGE_SCN_MEM_EXECUTE, which is what the
 * loader acts on. Same choice ELF made in partitioning by PT_LOAD permission.
 *
 * The seven regions partition the object: every byte is in exactly one, so OR-ing
 * masks scans nothing twice. RESOURCE was appended after the first six and the
 * count moves with it - a partition that has lost track of how many parts it has
 * is one nobody can check.
 */
enum kgenome_scan_pe {
	KGENOME_SCAN_PE_HEADERS   = 1u << 1,  /* [0, e_lfanew) plus the PE signature,
					   * COFF header, optional header with its
					   * data directories, and section table */
	/*
	 * CODE and DATA keep the names a signature author already thinks in - the
	 * string is in the data, the call is in the code - while the definition
	 * below is what actually selects them. PE has no "code segment"; it has
	 * sections, and this is the set of them the loader will execute.
	 *
	 * Selected by IMAGE_SCN_MEM_EXECUTE, never by name. A section called .text
	 * with characteristics 0xc0000040 - writable, not executable - is in this
	 * corpus, so the distinction is not hypothetical. Tier 1.
	 */
	KGENOME_SCAN_PE_CODE      = 1u << 2,  /* sections with MEM_EXECUTE */
	KGENOME_SCAN_PE_DATA      = 1u << 3,  /* sections with file bytes, not executable,
					   * less whatever RESOURCE takes */
	KGENOME_SCAN_PE_SIGNATURE = 1u << 4,  /* the attribute certificate table */
	KGENOME_SCAN_PE_OVERLAY   = 1u << 5,  /* past the last claimed byte */
	KGENOME_SCAN_PE_UNCLAIMED = 1u << 6,  /* the complement: alignment slack, gaps,
					   * anything a directory points outside a
					   * section */

	/*
	 * What DataDirectory[RESOURCE] covers, carved out of the non-executable
	 * sections it normally sits inside.
	 *
	 * Appended rather than renumbered: a region bit ends up in the .meta
	 * record of every blob already built, so changing an existing value would
	 * silently repoint every signature that names one.
	 *
	 * This is the one region where narrowing changes the order of the cost
	 * rather than trimming it. Measured on the corpus: resources are 61.3% of
	 * a GUI binary's bytes and 0.5% of a console one's, and a single sample
	 * (radmin.exe) is 87.5% resource. Scoping a search to the code of such a
	 * file, or to the resources of it, is the difference between reading most
	 * of the file and reading almost none.
	 *
	 * Tier 2 (see the note on anchors below): nothing has to read this
	 * directory for the image to load, so a file can lie about it without
	 * failing to run. When the range does not resolve, the region is empty and
	 * the bytes stay with the section - never a guess.
	 */
	KGENOME_SCAN_PE_RESOURCE  = 1u << 7
};

/*
 * WHAT A REGION BOUNDARY IS ANCHORED ON
 *
 * A boundary is worth exactly as much as the field that defines it, and fields
 * differ enormously in how freely a file can lie about them. Three tiers, and
 * every region below says which one it stands on:
 *
 *   tier 1  the loader must read it correctly or the file does not run.
 *           e_lfanew, the COFF and optional headers, the section table with its
 *           Characteristics. A lie here changes what executes.
 *   tier 2  the system reads it later, or only for some feature. The data
 *           directories. A lie breaks a feature, not the load.
 *   tier 3  nothing is required to read it. Section names, and in ELF the
 *           entire section header table. A lie is free.
 *
 * Demonstrated rather than asserted: removing the section header table from a
 * working binary leaves it running, leaves CODE and DATA identical to the byte,
 * and makes every tier 3 region vanish.
 *
 * Regions are built from tier 1 wherever possible. Tier 2 is used when the payoff
 * is large and the structure unambiguous. Tier 3 is never a boundary - it is
 * evidence, and evidence belongs in the view and the anomaly bits.
 */

/*
 * Every region except the complement.
 *
 * Here rather than in the collector because this is where a region is added, and
 * a list of regions kept anywhere else is a list someone will forget to extend.
 * UNCLAIMED is what is left when all of these are taken, so it is defined by this
 * and cannot be in it.
 */
#define KGENOME_SCAN_PE_CLAIMED (KGENOME_SCAN_PE_HEADERS | KGENOME_SCAN_PE_CODE |	\
			     KGENOME_SCAN_PE_DATA | KGENOME_SCAN_PE_RESOURCE |	\
			     KGENOME_SCAN_PE_SIGNATURE | KGENOME_SCAN_PE_OVERLAY | \
			     KGENOME_SCAN_CLR_CLAIMED)

/* Section permissions, from IMAGE_SCN_MEM_*. Same bit meanings as the ELF view's
 * KOF_PERM_*, which is why they are spelled the same way. */
enum {
	KGENOME_PE_PERM_X = 1u << 0,
	KGENOME_PE_PERM_W = 1u << 1,
	KGENOME_PE_PERM_R = 1u << 2
};

/*
 * Array bound.
 *
 * NOT measured, unlike the ELF equivalents, and that is worth stating rather than
 * hiding: the corpus available here is eight files, where ELF's numbers came from
 * 556. Observed section counts run 3 to 7, which says nothing about the tail.
 *
 * 96 was used because it is the Windows loader's own limit on the number of
 * sections in an image, so a clamp there cannot truncate a file that would load.
 *
 * THE TABLE IS THE CALLER'S AND SIZED TO THE FILE (2026-12-02): `sec` and its capacity `sec_cap` are supplied before the parse
 * (kgenome_pe_info_bind) and kgenome_pe_tabs_need says how many the file can fill. 256 is a DENIAL-OF-SERVICE BOUND and nothing
 * else (owner, 2026-12-02): the loader refuses an image past 96, but a file the loader refuses is still a file to be scanned (an object file
 * keeps thousands), and what the bound limits is what every later reader of the table pays. A header states the count in 16 bits, so the
 * parse is bounded by min(65535, file size / 40) whatever this says. A table declared past it, or past the caller's capacity, is CUT and
 * KGENOME_PE_ANOM_NSEC_CLAMPED says so.
 */
#define KGENOME_PE_MAX_SECTIONS 256

/*
 * A section name is eight bytes in an image, and is not required to be NUL
 * terminated when it uses all eight. Nine bytes therefore holds every possible
 * name with room for a terminator we add, so unlike ELF there is no truncation
 * case and no anomaly for it.
 *
 * Object files may use a "/12" form pointing into a COFF string table. Images may
 * not, so seeing one means this is not an image, and that is an anomaly rather
 * than something to resolve.
 */
#define KGENOME_PE_SECNAME_MAX 9

/* The sixteen data directories, by their index in the optional header. */
enum {
	KGENOME_PE_DIR_EXPORT       = 0,
	KGENOME_PE_DIR_IMPORT       = 1,
	KGENOME_PE_DIR_RESOURCE     = 2,
	KGENOME_PE_DIR_EXCEPTION    = 3,
	KGENOME_PE_DIR_SECURITY     = 4,   /* file offset, not an RVA - see below */
	KGENOME_PE_DIR_BASERELOC    = 5,
	KGENOME_PE_DIR_DEBUG        = 6,
	KGENOME_PE_DIR_ARCHITECTURE = 7,
	KGENOME_PE_DIR_GLOBALPTR    = 8,
	KGENOME_PE_DIR_TLS          = 9,
	KGENOME_PE_DIR_LOAD_CONFIG  = 10,
	KGENOME_PE_DIR_BOUND_IMPORT = 11,
	KGENOME_PE_DIR_IAT          = 12,
	KGENOME_PE_DIR_DELAY_IMPORT = 13,
	KGENOME_PE_DIR_COM_DESCRIPTOR = 14,
	KGENOME_PE_DIR_RESERVED     = 15,
	KGENOME_PE_DIR_COUNT        = 16
};

/*
 * HOW MANY DIRECTORY ENTRIES THE OPTIONAL HEADER REALLY HOLDS, which is the one place this is decided.
 *
 * NumberOfRvaAndSizes is the file's claim and SizeOfOptionalHeader is where the header ends: past it the
 * "directories" are the section table, whose fields (PointerToRelocations, PointerToLinenumbers ...)
 * read as an RVA and a size. The unmapper read a relocation directory out of them (norm_defect_image
 * N10) and the parser, which has the same two fields, did the same (image_defect2 E1); both now ask
 * here. The answer is the claim, at most KGENOME_PE_DIR_COUNT, at most what fits in `optsz`, and 0 when
 * the optional header ends before the count field itself.
 */
static inline uint32_t kgenome_pe_dirs_in_header(uint32_t optsz, int pe32_plus, uint32_t claimed)
{
	const uint32_t cnt_off = pe32_plus ? 108u : 92u, dir_off = pe32_plus ? 112u : 96u;
	uint32_t room, n = claimed > (uint32_t)KGENOME_PE_DIR_COUNT ? (uint32_t)KGENOME_PE_DIR_COUNT : claimed;

	if (optsz <= cnt_off)
		return 0;
	room = optsz > dir_off ? (optsz - dir_off) / 8u : 0u;
	return n > room ? room : n;
}

/*
 * Anomalies.
 *
 * Facts, not failures. The parser never refuses to describe an object: it reports
 * what it recovered and what was wrong with it. Refusing would go blind on exactly
 * the inputs worth looking at, and a malformed header is itself evidence.
 *
 * Every bit here is unqualified for now, which is the thing to fix first once
 * there is a corpus to measure against. The ELF set learned this the expensive
 * way: two bits fired on 42% of clean binaries before being restricted, and an
 * anomaly that fires on half a clean corpus discriminates nothing.
 */
enum {
	KGENOME_PE_ANOM_BAD_MZ            = 1ull << 0,
	KGENOME_PE_ANOM_LFANEW_PAST_EOF   = 1ull << 1,
	KGENOME_PE_ANOM_BAD_PE_SIG        = 1ull << 2,
	KGENOME_PE_ANOM_TRUNCATED_HEADER  = 1ull << 3,
	KGENOME_PE_ANOM_BAD_OPT_MAGIC     = 1ull << 4,
	KGENOME_PE_ANOM_OPTSIZE_ODD       = 1ull << 5,  /* too small for its magic */
	KGENOME_PE_ANOM_NSEC_ZERO         = 1ull << 6,
	KGENOME_PE_ANOM_NSEC_CLAMPED      = 1ull << 7,
	KGENOME_PE_ANOM_SECTAB_PAST_EOF   = 1ull << 8,
	KGENOME_PE_ANOM_SEC_PAST_EOF      = 1ull << 9,
	KGENOME_PE_ANOM_SEC_OVERLAP       = 1ull << 10, /* two sections claim file bytes */
	KGENOME_PE_ANOM_SEC_RAW_GT_VIRT   = 1ull << 11,
	KGENOME_PE_ANOM_SEC_ZERO_RAW      = 1ull << 12, /* no file bytes, large virtual:
						     * what a packer leaves behind */
	KGENOME_PE_ANOM_SEC_WRITE_EXEC    = 1ull << 13,
	KGENOME_PE_ANOM_SECNAME_OBJFORM   = 1ull << 14, /* "/12": an object, not an image */
	KGENOME_PE_ANOM_SIZEOFHDR_ODD     = 1ull << 15, /* disagrees with the computed end */
	KGENOME_PE_ANOM_ENTRY_ZERO        = 1ull << 16,
	KGENOME_PE_ANOM_ENTRY_UNMAPPED    = 1ull << 17, /* RVA in no section */
	KGENOME_PE_ANOM_ENTRY_NOT_EXEC    = 1ull << 18,
	KGENOME_PE_ANOM_ENTRY_ZEROFILL    = 1ull << 19, /* mapped, absent from the file */
	KGENOME_PE_ANOM_CERT_PAST_EOF     = 1ull << 20,
	KGENOME_PE_ANOM_DIR_COUNT_ODD     = 1ull << 21, /* NumberOfRvaAndSizes not 16 */
	KGENOME_PE_ANOM_STUB_OVERSIZED    = 1ull << 22, /* the gap before the NT headers */
	KGENOME_PE_ANOM_STUB_NONSTANDARD  = 1ull << 23,
	KGENOME_PE_ANOM_SUMMARY_MISMATCH  = 1ull << 24, /* SizeOfCode against the sections */
	KGENOME_PE_ANOM_DEBUG_OUTSIDE_SEC = 1ull << 25,

	/*
	 * The resource directory does not begin where a section does.
	 *
	 * In every file measured it starts exactly at the front of its section,
	 * which is what lets the region be carved out by a front trim. One that
	 * starts mid-section is describing bytes a section already owns; the
	 * section keeps them, the region comes back empty, and this says why.
	 */
	KGENOME_PE_ANOM_RSRC_UNALIGNED    = 1ull << 26,

	/*
	 * E-CERT (fixed): the certificate directory points into bytes a section or
	 * header already claimed (co < last_end), which is a different fact from
	 * CERT_PAST_EOF (the directory runs past the file's own end) - the two used
	 * to share one bit and the overlap case was mislabelled "past the end of
	 * the file", which it is not.
	 */
	KGENOME_PE_ANOM_CERT_OVERLAP      = 1ull << 27
};

/* How many of the above there are, so the name table cannot fall behind
 * them - three of 7z's bits went unnamed until a checklist pass found it. */
#define KGENOME_PE_ANOM_COUNT 28


struct kgenome_pe_sec {
	uint64_t file_off, file_size;   /* PointerToRawData, SizeOfRawData */

	/*
	 * The bytes this section owns in the region partition, which is not always
	 * what it declared.
	 *
	 * A well formed image has these equal to file_off and file_size. A hostile
	 * one can point two sections at the same bytes, or point one into the
	 * headers, and then no assignment of bytes to regions can be both faithful
	 * to every declaration and disjoint. Ownership is settled once here, in
	 * offset order with the earlier claimant keeping the bytes, so the regions
	 * stay a partition and the disagreement is visible as an anomaly instead of
	 * as two regions returning the same offset.
	 *
	 * Modules reading what the file said want file_off and file_size. The scan
	 * regions use these.
	 */
	uint64_t claim_off, claim_len;
	uint64_t mem_rva, mem_size;     /* VirtualAddress, VirtualSize */
	uint32_t characteristics;
	uint32_t perm;                  /* KOF_PE_PERM_* */
	uint32_t name_hash;             /* of the eight name bytes as written */
	char     name[KGENOME_PE_SECNAME_MAX];
	uint8_t  _pad[3];
};

struct kgenome_pe_dir {
	uint64_t rva;   /* a file offset for KGENOME_PE_DIR_SECURITY - see the note */
	uint64_t size;
};

/*
 * The PE view.
 *
 * file_size and entry_off are not repeated here: they mean the same thing for
 * every object and live in the common tier. entry_rva does stay, because an RVA
 * is only meaningful against this format's load layout.
 */
/*
 * What kind of image this is, as the prefilter's subtype axis.
 *
 * Unlike ELF's, these are composed rather than copied: PE has no single field that
 * says what an image is for. The DLL characteristic separates a library from an
 * executable, and the SUBSYSTEM separates a kernel driver from both - a .sys is
 * flagged as a DLL and runs in the native subsystem, so the subsystem has to be
 * tested first or every driver reads as a library.
 *
 * Composed, but not guessed: both inputs are header fields a loader acts on, so
 * this says what Windows will do with the file rather than what the file is called.
 * Measured over 5143 PE images: 4635 executables, 492 libraries, 16 drivers.
 */
/* X(NAME, value), read the same way as KGENOME_ELF_TYPE_LIST next door: one list
 * feeding the enum, the build tool's parse and an editor's menu. */
/* The prefix is a parameter so the same list is read with two spellings: KGENOME_PE_IMAGE_LIST(X) below
 * hands the enumerators their own name, and the ABI list KGENOME_PE_IMAGE_LIST(X) in <kofmod/pe.h>
 * hands a consumer that STRINGIFIES the name the word a signature source writes. */
#define KGENOME_PE_IMAGE_LIST_(P, X)                                                 \
	X(P##PE_EXE, 0)                                                     \
	X(P##PE_DLL, 1)                                                     \
	X(P##PE_SYS, 2)   /* subsystem NATIVE: a kernel mode driver */
#define KGENOME_PE_IMAGE_LIST(X) KGENOME_PE_IMAGE_LIST_(KGENOME_, X)

enum kgenome_pe_image {
#define KGENOME_PE_IMAGE_X(name, val) name = val,
	KGENOME_PE_IMAGE_LIST(KGENOME_PE_IMAGE_X)
#undef KGENOME_PE_IMAGE_X
	KGENOME_PE_IMAGE_COUNT = 3
};



/* IMAGE_FILE_DLL, and the subsystem a driver runs in. */
/*
 * THE FIXED SIZES OF A PE'S HEADERS, and the magic that starts one - one
 * statement for the reader (pe_image.c), the rebuild (pe_rebuild.c) and the
 * unmapper (pe_unmap.c), which had each written them out.
 *
 * `hdr` at "PE\0\0": the COFF header begins KGENOME_PE_SIG_LEN after it, the
 * optional header KGENOME_PE_COFF_LEN after that, and the section table
 * follows the optional header (of the size the COFF header declares, at least
 * KGENOME_PE_MIN_OPT_LEN) in records of KGENOME_PE_SEC_LEN.
 */
#define KGENOME_PE_DOS_MAGIC    0x5a4du
#define KGENOME_PE_SIG_MAGIC    0x00004550u   /* "PE\0\0", little endian */
#define KGENOME_PE_SIG_LEN      4u
#define KGENOME_PE_COFF_LEN     20u
#define KGENOME_PE_SEC_LEN      40u
#define KGENOME_PE_MIN_OPT_LEN  96u

/* IMAGE_REL_BASED_*: the base-relocation entry types a pointer fix-up uses.
 * HIGH and LOW split one across two entries and appear on nothing met; ABSOLUTE
 * is the padding a block uses to stay four-byte aligned. */
#define KGENOME_PE_REL_ABSOLUTE 0u
#define KGENOME_PE_REL_HIGHLOW  3u
#define KGENOME_PE_REL_DIR64    10u

#define KGENOME_PE_CHAR_DLL      0x2000u
#define KGENOME_PE_SUBSYS_NATIVE 1u

struct kgenome_pe_info {
	uint32_t version;      /* KGENOME_PE_INFO_VERSION the parser filled */
	uint32_t valid;        /* non-zero if MZ and PE\0\0 both matched; facts may
				* still be partial, see anomalies */

	uint8_t  pe32_plus;    /* 1 for PE32+, 0 for PE32 */
	uint8_t  _pad0[3];

	uint16_t machine;
	uint16_t characteristics;
	uint32_t timestamp;

	uint64_t lfanew;       /* where the NT headers start */
	uint64_t stub_len;     /* lfanew - 0x40, the gap the loader ignores */

	uint16_t opt_magic;
	uint16_t opt_size;     /* SizeOfOptionalHeader, as declared */
	uint16_t nsec;         /* after clamping */
	uint16_t nsec_claimed; /* what the header said */

	uint64_t entry_rva;
	uint32_t entry_sec;    /* index into sec[], or nsec if none contains it */
	uint32_t entry_perm;   /* KOF_PE_PERM_* of that section, 0 if none */

	uint64_t image_base;
	uint64_t size_of_image;
	uint64_t size_of_headers;   /* as declared */
	uint64_t header_end;        /* as computed from lfanew and nsec */

	uint64_t section_align, file_align;

	uint16_t subsystem;
	uint16_t dll_characteristics;
	uint32_t n_dirs;            /* NumberOfRvaAndSizes, after clamping */

	/*
	 * The linker's summary. Published so a module can hold it against the
	 * section table, which is the only cross-check PE offers - see the note at
	 * the top of this file.
	 */
	uint64_t base_of_code, size_of_code;
	uint64_t size_of_init_data, size_of_uninit_data;

	/*
	 * The certificate table, already resolved. Its directory entry stores a
	 * file offset where every other directory stores an RVA, and that single
	 * exception is exactly the kind of thing every caller would otherwise have
	 * to remember.
	 */
	uint64_t cert_off, cert_len;

	/* Past the last byte any section, header or certificate claimed. */
	uint64_t overlay_off, overlay_len;

	/* The resource directory as a file range, already resolved from its RVA.
	 * Zero length when the directory is absent or does not resolve. */
	uint64_t res_off, res_len;

	/*
	 * THE LINKER'S OWN VERSION, as it wrote it.
	 *
	 * Two bytes at the top of the optional header that nothing else in this
	 * struct carries, and the most direct statement a PE makes about what
	 * BUILT it: 14.x is a Visual Studio 2015-or-later toolchain, 6.x is an
	 * old MSVC, 2.25 and its neighbours are the GNU linker, and .NET
	 * assemblies conventionally write 8.0 or 48.0.
	 *
	 * A CLAIM, NOT A MEASUREMENT. Nothing verifies these bytes and a packer
	 * may write anything into them, so they identify a toolchain about as
	 * well as a filename identifies a file - which is to say usefully and
	 * not conclusively. Whoever shows them should say so.
	 */
	uint8_t  linker_major, linker_minor;
	uint8_t  _pad2[2];

	/*
	 * THE CLI HEADER, when this image is managed code.
	 *
	 * A .NET assembly is an ordinary PE with one extra data directory - the
	 * COM descriptor - pointing at a CLI header. Everything else about it
	 * reads like a native image and is misleading if taken as one: its
	 * entry point is a token rather than code, its "machine" says i386 for
	 * assemblies that run on anything, and disassembling its text section
	 * yields nothing, because the section holds IL.
	 *
	 * `clr_len` zero means the directory was absent or did not resolve, and
	 * then this is a native image as far as anything here can tell.
	 */
	uint64_t clr_off, clr_len;      /* the CLI header, as a file range */
	uint16_t clr_major, clr_minor;  /* the runtime version it asks for */
	uint32_t clr_flags;             /* COMIMAGE_FLAGS_* */
	uint32_t clr_entry_token;

	/*
	 * The metadata version string - "v4.0.30319" and its kind.
	 *
	 * Taken from the metadata root, which the CLI header points at. It is
	 * the version of the FORMAT the compiler emitted, which is the closest
	 * thing a managed image has to a compiler stamp.
	 */
	char     clr_version[32];

	uint64_t anomalies;

	uint32_t sec_count;
	uint32_t _pad1;
	struct kgenome_pe_dir dir[KGENOME_PE_DIR_COUNT];
	/* THE SECTION TABLE, SUPPLIED BY THE CALLER (kgenome_pe_info_bind): sec_count entries of a capacity sec_cap, read-only to a reader. A caller-owned
	 * field like `layout` below: saved across the parse's wipe, never set by it. A struct assignment copies the POINTER, not the table: a copy of a
	 * view is kgenome_pe_info_copy, into storage of its own. */
	struct kgenome_pe_sec *sec;
	uint32_t sec_cap;
	uint32_t _pad_sec;
	/* kgenome_tab_tag(this view), set by bind: proof the pointer above was bound TO THIS VIEW (see kgenome_elf_info.tab_tag) */
	uint64_t tab_tag;

	/*
	 * enum kgenome_pe_layout. INPUT: set by the caller before the parse runs,
	 * never by the parse.
	 *
	 * Last in the struct rather than first, which is the opposite of where a
	 * declared input naturally goes. The reason is that a database is
	 * compiled against this header and a module reads this struct by offset:
	 * a field added at the front moves every field after it, and a database
	 * that was not rebuilt would read every one of them from the wrong
	 * place. Appended, a stale module reads what it always read and is
	 * merely blind to this. A caller sets it by passing the whole view - see
	 * kof_scan_option.as_view - which costs a memset of a struct once per
	 * object and buys not having to think about that again.
	 */
	uint32_t layout;

	/*
	 * THE .NET METADATA, when this image carries any.
	 *
	 * Appended for the reason `layout` was: a database is compiled against
	 * this header and a module reads the struct by offset, so a field added
	 * anywhere but the end moves every field after it.
	 *
	 * kgenome_clr_present(&info->clr) is the test for "this is a managed
	 * image". The clr_* fields above are the runtime HEADER - the version
	 * the image asks for, its entry token - and this is where its heaps
	 * are; the two are separate because the first is 72 bytes at a
	 * directory and the second is a structure somewhere else entirely.
	 */
	struct kgenome_clr_meta clr;

	/*
	 * WHY THESE BYTES HAVE NO FILE. INPUT, like `layout`, and appended for
	 * the same reason it is.
	 *
	 * `layout` says the bytes were read out of memory. It does not say
	 * WHICH of three very different things put them there, and a rule that
	 * cannot tell them apart has to treat the rarest and the most common
	 * as one:
	 *
	 *   KGENOME_PE_ORIGIN_MANUAL   a PE in executable memory that is not an
	 *                          image section and has no file behind it.
	 *                          Reflective loading. Measured across 83
	 *                          processes and 51573 regions on an ordinary
	 *                          desktop: ZERO.
	 *
	 *   KGENOME_PE_ORIGIN_DELETED  a module the loader lists whose file is
	 *                          gone. A classic dropper move - and also what
	 *                          Office ClickToRun does routinely: three on
	 *                          that same machine, all from AppVShNotify,
	 *                          their files POSIX-deleted into NTFS's
	 *                          \$Extend\$Deleted while still mapped.
	 *
	 *   KGENOME_PE_ORIGIN_UNNAMED  the loader has no path for it at all.
	 *
	 * The base rates differ by orders of magnitude, so the verdicts have to
	 * be allowed to differ too. Without this a rule written for the first
	 * fires on every machine with Office on it.
	 */
	uint32_t mem_origin;

	/*
	 * WHAT THIS IMAGE IS (enum kgenome_pe_kind) AND WHERE THE LOADER STARTS IT. APPENDED (2026-11-23), decided ONCE by the
	 * parse (kgenome_pe_kind_decide, pe_kind.c) after the sections and the CLI header are read. The one carrier of "what kind of
	 * image": the prefilter's subtype (EXE/DLL/SYS) is computed FROM it; a consumer that asks "is there anything to run, and
	 * where" reads `starts` (AddressOfEntryPoint and the TLS callbacks), never entry_rva, which stays as the header said it.
	 */
	uint8_t  kind;
	uint8_t  _kind_pad[7];
	struct kgenome_starts starts;
};

/*
 * WHAT PUT A MAPPED IMAGE IN MEMORY WITH NO FILE BEHIND IT - see
 * kgenome_pe_info.mem_origin. Zero is "the caller did not say", which is what an
 * ordinary file scan leaves and what a rule must read as "no claim".
 */
enum kgenome_pe_origin {
	KGENOME_PE_ORIGIN_NONE = 0,
	KGENOME_PE_ORIGIN_MANUAL,
	KGENOME_PE_ORIGIN_DELETED,
	KGENOME_PE_ORIGIN_UNNAMED,

	/*
	 * THE MAPPED FILE WAS UNLINKED AND A NEWER ONE IS AT ITS PATH: an
	 * update underneath a running process.
	 *
	 * Its own value rather than folded into DELETED, because only one of
	 * the two means anybody removed anything. Every in-place package
	 * upgrade on Linux produces this, and so does Office updating its own
	 * runtime on Windows - measured as three modules on an ordinary
	 * desktop, all of them VC++ runtimes inside ClickToRun. See
	 * KOFW_MDF_REPLACED.
	 */
	KGENOME_PE_ORIGIN_REPLACED
};

/*
 * THE KIND OF A PE IMAGE, one decision (kgenome_pe_kind_select, the table at the head of pe_kind.c). Composed from header
 * fields the loader acts on: the subsystem (NATIVE is a kernel driver, which is also flagged a DLL, so it is tested first),
 * IMAGE_FILE_DLL, and a CLI header that says COMIMAGE_FLAGS_ILONLY (managed code: the loader hands it to the runtime and does
 * not run AddressOfEntryPoint; a mixed-mode image holds native code and is the native kind).
 */
enum kgenome_pe_kind {
	KGENOME_PE_K_NONE        = 0,   /* not parsed */
	KGENOME_PE_K_EXE         = 1,
	KGENOME_PE_K_DLL         = 2,
	KGENOME_PE_K_SYS         = 3,   /* subsystem NATIVE: a kernel mode driver */
	KGENOME_PE_K_MANAGED_EXE = 4,   /* ILONLY CLI header, not a DLL */
	KGENOME_PE_K_MANAGED_DLL = 5,   /* ILONLY CLI header and IMAGE_FILE_DLL */
	KGENOME_PE_K_COUNT       = 6
};

/* Managed code (IL only): no native code to decode or run. */
static inline int kgenome_pe_kind_managed(unsigned k)
{
	return k == KGENOME_PE_K_MANAGED_EXE || k == KGENOME_PE_K_MANAGED_DLL;
}

/* Non-zero when this view describes an image the loader has already mapped. */
static inline int kgenome_pe_is_mapped(const struct kgenome_pe_info *p)
{
	return p && p->layout == KGENOME_PE_LAYOUT_MAPPED;
}



/*
 * WHAT IS CODE IN A PE SECTION, AND WHERE ITS BYTES ARE - ONE ANSWER EACH.
 *
 * Defined beside the parser (pe_parse.c) because the parser is where the
 * section table is read; every consumer asks here. Before this the CODE
 * region and the mutation feed asked for EXECUTE or CNT_CODE, while the
 * call-site walk, the API-hash walk, the dense-code check, the emulator gate
 * and the normaliser each tested the EXECUTE permission alone - so a section
 * the linker marked as code but the loader would not execute was CODE for
 * rules and invisible to every analysis.
 *
 *   kgenome_pe_sec_is_code    MEM_EXECUTE: what the loader will run. CNT_CODE is
 *                         not consulted - it was, for the region and the
 *                         mutation feed, and measured over 8798 PEs the
 *                         sections that have it WITHOUT execute (56, in 52
 *                         files) are mostly mislabelled .reloc data and
 *                         zero-fill; see pe_parse.c. This is a behaviour
 *                         change for those 0.6% of files (a .reloc leaves
 *                         CODE for DATA); none of the 100 PEs in the
 *                         300-file subset has such a section. The linker's
 *                         own count (SizeOfCode) is still compared by
 *                         CNT_CODE, which is a different question.
 *                         EXECUTE is necessary but not sufficient (PE-RSRC-
 *                         EXEC-CODE): a section whose declared bytes overlap
 *                         the resource directory or the certificate table is
 *                         excluded regardless of the bit, because both are
 *                         metadata a hostile file can flag EXECUTE to get
 *                         icon/version/signature bytes decoded and hashed as
 *                         a mutation gene. Needs the parsed `kgenome_pe_info`
 *                         now, not just the one section, to read those two
 *                         directories - see the function for why.
 *
 *   kgenome_pe_sec_extent     the bytes the section DECLARED (PointerToRawData,
 *                         SizeOfRawData) clipped to the object, or 0. Not the
 *                         claim: a region has to be a partition, so it takes
 *                         claim_off/claim_len; a walk decodes a section from
 *                         its raw start even where another section also owns
 *                         those bytes. Both are deliberate and the two differ
 *                         only on an image whose sections overlap.
 */
int kgenome_pe_sec_is_code(const struct kgenome_pe_info *p, const struct kgenome_pe_sec *s);
/* IMAGE_SCN_MEM_READ/WRITE/EXECUTE of a section's Characteristics, as
 * KGENOME_PE_PERM_*. The one translation: the parser and the rebuild's section
 * reader both used to spell it. */
uint32_t kgenome_pe_sec_perm(uint32_t characteristics);
/* THE (format, arch) ROW OF A PE: 1 when the whole-object walk reads an image of this Machine - an architecture celllysis has control-flow rules for and whose decode the
 * walk was measured on: x86, x64 and ARM64. The ONE answer: the function-table selector and kgenome_diag_walkable both ask it. A Thumb-2 PE (ARMNT, 0x1c4) is not a row:
 * the walk reads ARM as ARM state, a PE of that machine is Thumb, and it would cut blocks at the wrong places. */
int kgenome_pe_walk_machine(uint16_t machine);
uint64_t kgenome_pe_sec_extent(const struct kgenome_pe_sec *s, uint64_t obj_size,
			   uint64_t *off);
/* The section whose RAW bytes hold file offset `off` (the first in table
 * order), or NULL: the file-offset side of the translation kgenome_pe_rva_to_off
 * does for an RVA. The one walk celllysis/space.c and kgenome_image_off_to_addr share. */
const struct kgenome_pe_sec *kgenome_pe_sec_at_off(const struct kgenome_pe_info *p,
					       uint64_t off);

/*
 * Turn an RVA into a file offset.
 *
 * KGENOME_BROKEN when no section contains it, which is a thing hostile files arrange
 * deliberately: a directory pointing outside every section, or sections whose
 * virtual ranges leave holes. Answering with a guess would make every caller's
 * bounds check meaningless, so this answers that it does not know.
 *
 * An RVA inside a section's virtual range but past its raw size is also
 * KGENOME_BROKEN: those bytes exist at runtime and are absent from the file, so there
 * is no offset to give.
 */
static inline uint64_t kgenome_pe_rva_to_off(const struct kgenome_pe_info *p, uint64_t rva)
{
	uint32_t i;

	if (!p || !p->valid)
		return KGENOME_BROKEN;
	/*
	 * In a mapped image the translation is the identity - that is what
	 * mapping IS - and doing it through the section table would be wrong
	 * twice over: it would move the answer by (file_off - mem_rva), and it
	 * would refuse an RVA that lands in the part of a section the file does
	 * not store, which in memory is present and zero-filled.
	 *
	 * The bound is the object rather than the section table, because
	 * SizeOfImage covers the alignment slack between sections and a
	 * directory may legitimately point into a section's zero tail.
	 */
	if (p->layout == KGENOME_PE_LAYOUT_MAPPED)
		return rva < p->size_of_image ? rva : KGENOME_BROKEN;
	for (i = 0; i < p->sec_count; i++) {
		const struct kgenome_pe_sec *s = &p->sec[i];
		uint64_t span = s->mem_size > s->file_size ? s->mem_size
							   : s->file_size;
		if (rva < s->mem_rva || rva - s->mem_rva >= span)
			continue;
		if (rva - s->mem_rva >= s->file_size)
			return KGENOME_BROKEN;      /* mapped, not present in the file */
		return s->file_off + (rva - s->mem_rva);
	}
	return KGENOME_BROKEN;
}

#endif /* KGENOME_PE_TYPES_H */