/* The parser list. See kofformat.h for why there is only one of it. */

#include "scripts/script_route.h"
#include "kofformat.h"
#include "binaries/elf/elf_parse.h"
#include "binaries/pe/pe_parse.h"
#include "containers/gzip_parse.h"
#include "containers/docole_parse.h"
#include "containers/zip_parse.h"
#include "containers/tar_parse.h"
#include "containers/sevenzip_parse.h"
#include "containers/rar_parse.h"
#include "containers/xz_parse.h"
#include "containers/bz2_parse.h"
#include "containers/chm_parse.h"
#include "containers/cab_parse.h"
#include "containers/lha_parse.h"
#include "containers/arj_parse.h"
#include "containers/lnk_parse.h"
#include "containers/reg_parse.h"
#include "containers/rtf_parse.h"
#include "containers/pdf_parse.h"
#include "scripts/script_parse.h"
#include "events/amsi_parse.h"
#include "processes/proc_parse.h"
#include <genotype/image/image_embed.h>

static uint64_t kof_parser_no_anomalies(const void *view);

static const char *kof_parser_no_anomaly_name(unsigned index);

static int kof_parser_never_sniffs(kof_buf b);

/*
 * Each parser takes its own view type; the table takes one signature. The casts
 * live here, in one line each, rather than at every call site.
 */
static int elf_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_elf_view_parse(b, (struct kof_elf_view *)v, c);
}

static int pe_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_pe_view_parse(b, (struct kof_pe_view *)v, c);
}

/* The handles of the ELF and PE views (kof_view_ops): the account and the release of the table block; they have no rows to walk (`next` is NULL: oc_view_next answers none, as for any format without a table). */
static struct kof_view_mem *elf_view_mem(void *v) { return &((struct kof_elf_view *)v)->mem; }
static void elf_view_release(void *v) { kof_elf_view_release((struct kof_elf_view *)v); }
static struct kof_view_mem *pe_view_mem(void *v) { return &((struct kof_pe_view *)v)->mem; }
static void pe_view_release(void *v) { kof_pe_view_release((struct kof_pe_view *)v); }
static uint32_t elf_view_refused(const void *v) { return ((const struct kof_elf_view *)v)->refused; }
static uint32_t pe_view_refused(const void *v) { return ((const struct kof_pe_view *)v)->refused; }

static int gzip_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_gzip_parse(b, (struct kof_gzip_info *)v, c);
}

static int arj_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_arj_parse(b, (struct kof_arj_info *)v, c);
}

static int lnk_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_lnk_parse(b, (struct kof_lnk_info *)v, c);
}

static int reg_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_reg_parse(b, (struct kof_reg_info *)v, c);
}

static int lha_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_lha_parse(b, (struct kof_lha_info *)v, c);
}

static int cab_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_cab_parse(b, (struct kof_cab_info *)v, c);
}

static int chm_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_chm_parse(b, (struct kof_chm_info *)v, c);
}

static int bz2_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_bz2_parse(b, (struct kof_bz2_info *)v, c);
}

static int docole_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_docole_parse(b, (struct kof_docole_info *)v, c);
}

static int zip_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_zip_parse(b, (struct kof_zip_info *)v, c);
}

static int tar_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_tar_parse(b, (struct kof_tar_info *)v, c);
}

static int sevenzip_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_7z_parse(b, (struct kof_7z_info *)v, c);
}

static int rar_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_rar_parse(b, (struct kof_rar_info *)v, c);
}

static int xz_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_xz_parse(b, (struct kof_xz_info *)v, c);
}

static int script_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_script_parse(b, (struct kof_script_info *)v, c);
}

static int script_parse_keep_thunk(kof_buf b, void *v, struct kof_obj_ctx *c,
				   const void *keep)
{
	return kof_script_parse_keep(b, (struct kof_script_info *)v, c, keep);
}

_Static_assert(sizeof(struct kof_script_found) <= KOF_PARSER_KEEP,
	       "the script sniff's answer must fit what the host keeps for it");

const struct kof_parser_keep *kof_parser_keep_of(uint8_t format)
{
	static const struct kof_parser_keep script = {
		kof_script_sniff_keep, script_parse_keep_thunk
	};

	return format == KOF_FMT_SCRIPT ? &script : NULL;
}

static int rtf_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_rtf_parse(b, (struct kof_rtf_info *)v, c);
}

static int pdf_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_pdf_parse(b, (struct kof_pdf_info *)v, c);
}

static int proc_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_proc_parse(b, v, c);
}

static int amsi_parse_thunk(kof_buf b, void *v, struct kof_obj_ctx *c)
{
	return kof_amsi_parse(b, v, c);
}

/*
 * The anomaly word, read through the view's own type. One line each, all of
 * them here, so no caller ever casts a view it did not allocate.
 */
static uint64_t anom_elf(const void *v)
{
	return ((const struct kgenome_elf_info *)v)->anomalies;
}

static uint64_t anom_pe(const void *v)
{
	return ((const struct kgenome_pe_info *)v)->anomalies;
}

static void zip_release_thunk(void *v)
{
	kof_zip_release((struct kof_zip_info *)v);
}

static void pdf_release_thunk(void *v)
{
	kof_pdf_release((struct kof_pdf_info *)v);
}

static void tar_release_thunk(void *v)
{
	kof_tar_release((struct kof_tar_info *)v);
}

static void lha_release_thunk(void *v)
{
	kof_lha_release((struct kof_lha_info *)v);
}

static void arj_release_thunk(void *v)
{
	kof_arj_release((struct kof_arj_info *)v);
}

static void cab_release_thunk(void *v)
{
	kof_cab_release((struct kof_cab_info *)v);
}

static void chm_release_thunk(void *v)
{
	kof_chm_release((struct kof_chm_info *)v);
}

static void docole_release_thunk(void *v)
{
	kof_docole_release((struct kof_docole_info *)v);
}

static void rar_release_thunk(void *v)
{
	kof_rar_release((struct kof_rar_info *)v);
}

static void sevenzip_release_thunk(void *v)
{
	kof_7z_release((struct kof_7z_info *)v);
}

static uint64_t anom_gzip(const void *v)
{
	return ((const struct kof_gzip_info *)v)->anomalies;
}

static uint64_t anom_docole(const void *v)
{
	return ((const struct kof_docole_info *)v)->anomalies;
}

static uint64_t anom_zip(const void *v)
{
	return ((const struct kof_zip_info *)v)->anomalies;
}

static uint64_t anom_tar(const void *v)
{
	return ((const struct kof_tar_info *)v)->anomalies;
}

static uint64_t anom_7z(const void *v)
{
	return ((const struct kof_7z_info *)v)->anomalies;
}

static uint64_t anom_rar(const void *v)
{
	return ((const struct kof_rar_info *)v)->anomalies;
}

static uint64_t anom_xz(const void *v)
{
	return ((const struct kof_xz_info *)v)->anomalies;
}

static uint64_t anom_pdf(const void *v)
{
	return ((const struct kof_pdf_info *)v)->anomalies;
}

/* Required, not optional: both readers call it without a null check, so a row
 * that left it out segfaulted on the first object it claimed. None are defined
 * for a script yet; the word is there so the row can answer. */
static uint64_t anom_script(const void *v)
{
	return ((const struct kof_script_info *)v)->anomalies;
}

static uint64_t anom_arj(const void *v)
{
	return ((const struct kof_arj_info *)v)->anomalies;
}

static uint64_t anom_lnk(const void *v)
{
	return ((const struct kof_lnk_info *)v)->anomalies;
}

static uint64_t anom_reg(const void *v)
{
	return ((const struct kof_reg_info *)v)->anomalies;
}

static uint64_t anom_lha(const void *v)
{
	return ((const struct kof_lha_info *)v)->anomalies;
}

static uint64_t anom_cab(const void *v)
{
	return ((const struct kof_cab_info *)v)->anomalies;
}

static uint64_t anom_chm(const void *v)
{
	return ((const struct kof_chm_info *)v)->anomalies;
}

static uint64_t anom_bz2(const void *v)
{
	return ((const struct kof_bz2_info *)v)->anomalies;
}

static uint64_t anom_rtf(const void *v)
{
	return ((const struct kof_rtf_info *)v)->anomalies;
}

/*
 * THE ANOMALY BITS THAT MEAN "A TABLE OF THE PARSER WAS FULL, AND WHAT IS PAST IT
 * WAS NOT READ".
 *
 * A parse's table that cannot grow (the file's own bound, or the engine's ledger: see tabgrow.h)
 * records it as an anomaly. Reading that word is not the module's business: the engine reads it,
 * once, after the parse (view_say, scan_facts.c), and the object says it was cut (KOF_BROKEN_LIMIT) - one place,
 * so no module has to remember, and none does. Every "full" bit a parser sets is here, because a bit
 * nothing reads is a member that is gone with no word anywhere. (The 7z coded-header walk is listed
 * too: a header that cannot be decoded within the account is a folder list not read.)
 */
uint64_t kof_parser_cut_bits(const struct kof_parser *p)
{
	if (!p)
		return 0;
	switch (p->format) {
	case KOF_FMT_ARJ: return KOF_ARJ_ANOM_ENTRIES_FULL;
	case KOF_FMT_LHA: return KOF_LHA_ANOM_ENTRIES_FULL;
	case KOF_FMT_CAB: return KOF_CAB_ANOM_FILES_FULL;
	case KOF_FMT_CHM: return KOF_CHM_ANOM_ENTRIES_FULL;
	case KOF_FMT_PDF: return KOF_PDF_ANOM_OBJECTS_FULL | KOF_PDF_ANOM_EXTENTS_FULL;
	case KOF_FMT_REG: return KOF_REG_ANOM_EXTENTS_FULL;
	case KOF_FMT_RAR: return KOF_RAR_ANOM_ENTRIES_FULL | KOF_RAR_ANOM_EXTENTS_FULL;
	case KOF_FMT_DOCOLE:
		return KOF_DOCOLE_ANOM_ENT_RUNS_FULL | KOF_DOCOLE_ANOM_DIR_OVERFLOW |
		       KOF_DOCOLE_ANOM_EXTENTS_FULL | KOF_DOCOLE_ANOM_ENTRIES_FULL |
		       KOF_DOCOLE_ANOM_WORK_FULL;
	case KOF_FMT_ZIP: return KOF_ZIP_ANOM_ENTRIES_FULL | KOF_ZIP_ANOM_EXTENTS_FULL;
	case KOF_FMT_TAR: return KOF_TAR_ANOM_ENTRIES_FULL | KOF_TAR_ANOM_EXTENTS_FULL;
	case KOF_FMT_7Z:  return KOF_7Z_ANOM_FOLDERS_FULL;
	case KOF_FMT_SCRIPT: return KOF_SCRIPT_ANOM_ISLANDS_FULL;
	default:          return 0;
	}
}

/*
 * THE ANOMALY BITS THAT MEAN "THE FILE DECLARES MORE THAN IT HOLDS". A walk that ends on a
 * member whose size runs past the end, or a directory that starts past it, keeps what came
 * before and records a bit; nothing read the bit, so the archive read as clean with members
 * missing (WP2-D1..D4). Read here, once, after the parse (view_say, scan_facts.c). A bit that is a
 * convention of the format (a tar with no end blocks, a stored member with a gap) is not
 * listed: damage is a size or an offset that cannot be true.
 */
uint64_t kof_parser_damage_bits(const struct kof_parser *p)
{
	if (!p)
		return 0;
	switch (p->format) {
	case KOF_FMT_LHA: return KOF_LHA_ANOM_TRUNCATED;
	case KOF_FMT_ARJ: return KOF_ARJ_ANOM_TRUNCATED;
	case KOF_FMT_CAB: return KOF_CAB_ANOM_TRUNCATED | KOF_CAB_ANOM_ENTRY_PAST_EOF;
	case KOF_FMT_CHM: return KOF_CHM_ANOM_TRUNCATED | KOF_CHM_ANOM_ENTRY_PAST_EOF;
	/* A zip with no end record (cut, or its signature damaged) has no directory, so no member
	 * is read: that is a damage, said here, not a clean object. Reading its members anyway
	 * is the walk of the local headers (HD-2), not built: the next algorithm, not this one. */
	case KOF_FMT_ZIP: case KOF_FMT_DOCZIP:
		return KOF_ZIP_ANOM_NO_EOCD | KOF_ZIP_ANOM_CD_PAST_EOF | KOF_ZIP_ANOM_DATA_PAST_EOF |
		       KOF_ZIP_ANOM_BAD_LOCAL;
	case KOF_FMT_TAR: return KOF_TAR_ANOM_TRUNCATED;
	default:          return 0;
	}
}

/*
 * The handles of the views that own memory. DOCZIP is the same row as ZIP - the parse
 * chooses between them - so both name the one view; asked for a format without such a
 * view the answer is NULL and the caller has nothing to arm, charge or release.
 */
const struct kof_view_ops *kof_view_ops_of(uint8_t format)
{
	static const struct kof_view_ops zip = { kof_zip_mem, zip_release_thunk, kof_zip_row };
	static const struct kof_view_ops pdf = { kof_pdf_mem, pdf_release_thunk, kof_pdf_row };
	static const struct kof_view_ops tar = { kof_tar_mem, tar_release_thunk, kof_tar_row };
	static const struct kof_view_ops lha = { kof_lha_mem, lha_release_thunk, kof_lha_row };
	static const struct kof_view_ops arj = { kof_arj_mem, arj_release_thunk, kof_arj_row };
	static const struct kof_view_ops cab = { kof_cab_mem, cab_release_thunk, kof_cab_row };
	static const struct kof_view_ops chm = { kof_chm_mem, chm_release_thunk, kof_chm_row };
	static const struct kof_view_ops docole = { kof_docole_mem, docole_release_thunk,
						    kof_docole_row };
	static const struct kof_view_ops rar = { kof_rar_mem, rar_release_thunk, kof_rar_row };
	static const struct kof_view_ops sz = { kof_7z_mem, sevenzip_release_thunk, kof_7z_row };
	static const struct kof_view_ops elf = { elf_view_mem, elf_view_release, NULL, (uint32_t)sizeof(struct kgenome_elf_info), elf_view_refused };
	static const struct kof_view_ops pe = { pe_view_mem, pe_view_release, NULL, (uint32_t)sizeof(struct kgenome_pe_info), pe_view_refused };

	switch (format) {
	case KOF_FMT_ZIP: case KOF_FMT_DOCZIP: return &zip;
	case KOF_FMT_PDF:                      return &pdf;
	case KOF_FMT_TAR:                      return &tar;
	case KOF_FMT_LHA:                      return &lha;
	case KOF_FMT_ARJ:                      return &arj;
	case KOF_FMT_CAB:                      return &cab;
	case KOF_FMT_CHM:                      return &chm;
	case KOF_FMT_DOCOLE:                   return &docole;
	case KOF_FMT_RAR:                      return &rar;
	case KOF_FMT_7Z:                       return &sz;
	case KOF_FMT_ELF:                      return &elf;
	case KOF_FMT_PE:                       return &pe;
	default:                               return NULL;
	}
}

/* The header region of each format, by its own enumerator: the one place the
 * "a header is not offered" decision names a bit (kof_parser_region_unoffered). */
uint32_t kof_parser_region_unoffered(const struct kof_parser *p)
{
	uint32_t m = KOF_SCAN_SYM;      /* built by the host, not in the file */

	if (!p)
		return m;
	switch (p->format) {
	case KOF_FMT_ELF:    return m | KGENOME_SCAN_ELF_HEADERS | KGENOME_SCAN_ELF_SLIB_CODE |
				    KGENOME_SCAN_ELF_SLIB_DATA;
	case KOF_FMT_PE:     return m | KGENOME_SCAN_PE_HEADERS;
	case KOF_FMT_GZIP:   return m | KOF_SCAN_GZIP_HEADER;
	case KOF_FMT_DOCOLE: return m | KOF_SCAN_DOCOLE_HEADERS;
	case KOF_FMT_ZIP:    return m | KOF_SCAN_ZIP_HEADERS;
	case KOF_FMT_TAR:    return m | KOF_SCAN_TAR_HEADERS;
	case KOF_FMT_7Z:     return m | KOF_SCAN_7Z_HEADERS;
	case KOF_FMT_RAR:    return m | KOF_SCAN_RAR_HEADERS;
	case KOF_FMT_XZ:     return m | KOF_SCAN_XZ_HEADERS;
	case KOF_FMT_ARJ:    return m | KOF_SCAN_ARJ_HEADERS;
	case KOF_FMT_LHA:    return m | KOF_SCAN_LHA_HEADERS;
	case KOF_FMT_CAB:    return m | KOF_SCAN_CAB_HEADERS;
	case KOF_FMT_CHM:    return m | KOF_SCAN_CHM_HEADERS;
	case KOF_FMT_BZIP2:  return m | KOF_SCAN_BZ2_HEADER;
	case KOF_FMT_PDF:    return m | KOF_SCAN_PDF_HEADERS;
	case KOF_FMT_LNK:    return m | KOF_SCAN_LNK_HEADER;
	case KOF_FMT_REG:    return m | KOF_SCAN_REG_HEADER;
	case KOF_FMT_SCRIPT: return m | KOF_SCAN_SCRIPT_HEADER;
	default:             return m;
	}
}

/*
 * Whether the format's parse clears what it will read by itself - its header, and each array
 * slot as it claims it ("nothing reads past a count", pinned by tests/unit/view_reuse.c) - so the
 * host need not zero the whole view first. That memset was 819 KB per PDF, 623 KB per zip,
 * 311 KB per RAR, redundant, and it made every page of a view resident for the life of the
 * scanner. Not listed: a format whose parse keeps a field the CALLER fills, or does not clear
 * its own; the host clears those as it always did.
 *
 * ZIP AND PDF CLEAR THE WHOLE OF THEIR VIEW NOW (it is a few hundred bytes: the arrays are
 * tables the parse allocates) and let go of what the last parse held first, which is also why
 * the host must never memset such a view itself - the pointers in it are the only way to free
 * the tables. The caller's `mem.room` is the one field the parse reads before it clears.
 */
int kof_parser_self_clears(const struct kof_parser *p)
{
	if (!p)
		return 0;
	switch (p->format) {
	case KOF_FMT_ZIP: case KOF_FMT_TAR: case KOF_FMT_RAR:
	case KOF_FMT_XZ:  case KOF_FMT_RTF: case KOF_FMT_PDF:
	case KOF_FMT_LHA: case KOF_FMT_ARJ: case KOF_FMT_CAB: case KOF_FMT_CHM:
	case KOF_FMT_DOCOLE: case KOF_FMT_7Z:
		return 1;
	default:
		return 0;
	}
}


/*
 * THE ROWS OFFERED FOR A VARIABLE (see `embed` in struct kof_parser). Five of them are their sniff as it
 * is: a magic of 8 bytes or a header the sniff already checks accepted nothing false in the data of
 * 5855 hosts (7z, cab, ole, rtf, lnk). The rest have a check of their own
 * where the format lives (zip, gzip, script) or in kgenome (the ELF header, the PE extent).
 */
#define EMBED_AS_SNIFFED(name, sniff)                                             \
	static int name(kof_buf b, uint64_t *extent, uint64_t *work)             \
	{                                                                         \
		(void)work;                                                       \
		*extent = 0;                                                      \
		return sniff(b);                                                  \
	}
EMBED_AS_SNIFFED(embed_ole, kof_docole_sniff)
EMBED_AS_SNIFFED(embed_7z, kof_7z_sniff)
EMBED_AS_SNIFFED(embed_cab, kof_cab_sniff)
EMBED_AS_SNIFFED(embed_rtf, kof_rtf_sniff)
EMBED_AS_SNIFFED(embed_lnk, kof_lnk_sniff)

static int embed_elf(kof_buf b, uint64_t *extent, uint64_t *work)
{
	(void)work;
	*extent = 0;
	if (!kgenome_elf_hdr_valid(b))
		return 0;
	*extent = kgenome_image_embed_extent(KGENOME_FMT_ELF, b);
	return 1;
}

static int embed_pe(kof_buf b, uint64_t *extent, uint64_t *work)
{
	(void)work;
	*extent = 0;
	if (!kgenome_pe_sniff(b))
		return 0;
	*extent = kgenome_image_embed_extent(KGENOME_FMT_PE, b);
	return 1;
}

/* ---- formats this build recognises and does not read ---------------------------------------
 *
 * Owner, 2026-11-23: "tạo luôn sniff cho các dạng file py bytecode, dex ... chỉ tạo dummy tức là
 * routine đến đó rồi gọi báo unsupported và không làm gì". A sniff of the format's own magic and
 * header, as every row's sniff is (no extension, no search); a parse that takes the object and
 * reads nothing; and the row's `unsupported` mark, which st_verdict reads. What this is FOR: an
 * object nothing claimed is KOF_FMT_UNKNOWN, and that is the format the interpreter's receiver
 * (bases/unp/emu_generic_00.c) targets - measured 2026-11-23, 2566 members of 4 APKs read LIMIT
 * because PNG, binary XML and serialised Java spent the tree's 512 runs. A parser for one of these
 * replaces its parse and clears the mark; nothing else moves.
 */

/* The one view of a row that reads nothing: the object's length, so file_header is a real view
 * (a module reached for the format may cast it) and never NULL. */
struct kof_idonly_view {
	uint64_t len;
};

/*
 * A COMPILED PYTHON MODULE: a 16-bit version magic followed by "\r\n", the header the version
 * says (8 bytes before 3.3: magic and mtime; 12 from 3.3, which added the source size; 16 from
 * 3.7, PEP 552, whose flags word holds two bits), then the marshalled code object, type 'c' with
 * or without the FLAG_REF bit (0x80). The magic ranges are CPython's own: 3000-3999 for Python 3
 * (3.13 is 3571), 50823 (2.0) to 62211 (2.7) for Python 2 - a high byte of 0x0b-0x0f or 0xc6-0xf3,
 * neither of which a text file starts with, so a two-character CRLF line is not mistaken for one.
 */
static int pyc_sniff(kof_buf b)
{
	uint32_t magic, hdr;

	if (b.n < 4u || b.p[2] != 0x0du || b.p[3] != 0x0au)
		return 0;
	magic = (uint32_t)b.p[0] | (uint32_t)b.p[1] << 8;
	if (magic >= 3390u && magic < 4000u)
		hdr = 16u;
	else if (magic >= 3210u && magic < 3390u)
		hdr = 12u;
	else if ((magic >= 3000u && magic < 3210u) || (magic >= 50823u && magic <= 62211u))
		hdr = 8u;
	else
		return 0;
	if (b.n <= hdr)
		return 0;
	if (hdr == 16u && kof_rd32_or0(b, 4u) > 3u)
		return 0;
	return (b.p[hdr] & 0x7fu) == (uint8_t)'c';
}

/*
 * A DALVIK EXECUTABLE: "dex\n", three version digits and a NUL, then a header whose own size field
 * (0x24) is 0x70 and whose endian tag (0x28) is 0x12345678 or its reverse - the two fields the
 * format fixes, so the magic alone is not the claim.
 */
static int dex_sniff(kof_buf b)
{
	uint32_t tag;

	if (b.n < 0x70u || memcmp(b.p, "dex\n", 4u) != 0 || b.p[7] != 0u)
		return 0;
	if (b.p[4] < '0' || b.p[4] > '9' || b.p[5] < '0' || b.p[5] > '9' ||
	    b.p[6] < '0' || b.p[6] > '9')
		return 0;
	tag = kof_rd32_or0(b, 0x28u);
	return kof_rd32_or0(b, 0x24u) == 0x70u && (tag == 0x12345678u || tag == 0x78563412u);
}

/*
 * A PICTURE, as KOF_FMT_IMAGE already says of one a PDF declares: PNG (signature and the IHDR
 * chunk of 13 bytes that must come first), JPEG (SOI and a marker), GIF (87a/89a and the logical
 * screen), WebP (RIFF ... WEBP VP8) and BMP (BM, zero reserved word, a known DIB header size).
 * NOT `unsupported`: a picture is answered by being one - there is no program in it to read
 * later - and the row sits AFTER the script row, so "GIF89a;<?php" stays a script.
 */
static int image_sniff(kof_buf b)
{
	static const uint8_t png[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };

	if (b.n >= 16u && memcmp(b.p, png, 8u) == 0)
		return kof_rd32_or0(b, 8u) == 0x0d000000u && memcmp(b.p + 12, "IHDR", 4u) == 0;
	if (b.n >= 4u && b.p[0] == 0xffu && b.p[1] == 0xd8u && b.p[2] == 0xffu)
		return b.p[3] >= 0xc0u && b.p[3] != 0xffu;
	if (b.n >= 13u && (memcmp(b.p, "GIF87a", 6u) == 0 || memcmp(b.p, "GIF89a", 6u) == 0))
		return 1;
	if (b.n >= 16u && memcmp(b.p, "RIFF", 4u) == 0 && memcmp(b.p + 8, "WEBPVP8", 7u) == 0)
		return 1;
	if (b.n >= 26u && b.p[0] == 'B' && b.p[1] == 'M' && kof_rd32_or0(b, 6u) == 0u) {
		uint32_t dib = kof_rd32_or0(b, 14u);

		return (dib == 12u || dib == 40u || dib == 52u || dib == 56u || dib == 64u ||
			dib == 108u || dib == 124u) && kof_rd32_or0(b, 10u) >= 14u + dib;
	}
	return 0;
}

/* The parse of a row that reads nothing: the object is the format, and the view holds its length. */
#define KOF_IDONLY_TAKE(name, fmt)                                                      \
	static int name(kof_buf b, void *v, struct kof_obj_ctx *c)                      \
	{                                                                               \
		((struct kof_idonly_view *)v)->len = b.n;                               \
		c->format = (fmt);                                                      \
		c->obj_size = b.n;                                                      \
		c->file_header = v;                                                     \
		return 1;                                                               \
	}
KOF_IDONLY_TAKE(pyc_take, KOF_FMT_PYC)
KOF_IDONLY_TAKE(dex_take, KOF_FMT_DEX)
KOF_IDONLY_TAKE(image_take, KOF_FMT_IMAGE)
#undef KOF_IDONLY_TAKE

/* No region: the row reads nothing, so it names none (n_regions 0). A table and not NULL, so every
 * row of the list is complete in one shape (api_engine_parsers.c). */
static const uint32_t kof_idonly_regions[1] = { 0 };

static const char *kof_parser_no_region_name(uint32_t bit)
{
	(void)bit;
	return "?";
}

static const struct kof_parser formats[] = {
	{ KOF_FMT_ELF, (uint32_t)sizeof(struct kof_elf_view),
	  kgenome_elf_sniff, elf_parse_thunk,
	  kof_elf_region_bits, KOF_ELF_REGION_COUNT,
	  kof_elf_region_name, kof_elf_anomaly_name, anom_elf,
	  embed_elf, 0u },
	{ KOF_FMT_PE, (uint32_t)sizeof(struct kof_pe_view),
	  kgenome_pe_sniff, pe_parse_thunk,
	  kof_pe_region_bits, KOF_PE_REGION_COUNT,
	  kof_pe_region_name, kof_pe_anomaly_name, anom_pe,
	  embed_pe, 0u },
	{ KOF_FMT_GZIP, (uint32_t)sizeof(struct kof_gzip_info),
	  kof_gzip_sniff, gzip_parse_thunk,
	  kof_gzip_region_bits, KOF_GZIP_REGION_COUNT,
	  kof_gzip_region_name, kof_gzip_anomaly_name, anom_gzip,
	  kof_gzip_embedded, 0u },
	{ KOF_FMT_DOCOLE, (uint32_t)sizeof(struct kof_docole_info),
	  kof_docole_sniff, docole_parse_thunk,
	  kof_docole_region_bits, KOF_DOCOLE_REGION_COUNT,
	  kof_docole_region_name, kof_docole_anomaly_name, anom_docole,
	  embed_ole, 0u },
	/*
	 * One row, two formats. The parse decides between ZIP and DOCZIP from the
	 * entry names and sets ctx->format itself, so the format named here is only
	 * which VIEW to allocate - and both share one.
	 */
	{ KOF_FMT_ZIP, (uint32_t)sizeof(struct kof_zip_info),
	  kof_zip_sniff, zip_parse_thunk,
	  kof_zip_region_bits, KOF_ZIP_REGION_COUNT,
	  kof_zip_region_name, kof_zip_anomaly_name, anom_zip,
	  kof_zip_embedded, 0u },
	{ KOF_FMT_TAR, (uint32_t)sizeof(struct kof_tar_info),
	  kof_tar_sniff, tar_parse_thunk,
	  kof_tar_region_bits, KOF_TAR_REGION_COUNT,
	  kof_tar_region_name, kof_tar_anomaly_name, anom_tar,
	  NULL, 0u },
	{ KOF_FMT_7Z, (uint32_t)sizeof(struct kof_7z_info),
	  kof_7z_sniff, sevenzip_parse_thunk,
	  kof_7z_region_bits, KOF_7Z_REGION_COUNT,
	  kof_7z_region_name, kof_7z_anomaly_name, anom_7z,
	  embed_7z, 0u },
	{ KOF_FMT_RAR, (uint32_t)sizeof(struct kof_rar_info),
	  kof_rar_sniff, rar_parse_thunk,
	  kof_rar_region_bits, KOF_RAR_REGION_COUNT,
	  kof_rar_region_name, kof_rar_anomaly_name, anom_rar,
	  kof_rar_embedded, 0u },
	{ KOF_FMT_XZ, (uint32_t)sizeof(struct kof_xz_info),
	  kof_xz_sniff, xz_parse_thunk,
	  kof_xz_region_bits, KOF_XZ_REGION_COUNT,
	  kof_xz_region_name, kof_xz_anomaly_name, anom_xz,
	  kof_xz_embedded, 0u },
	{ KOF_FMT_ARJ, (uint32_t)sizeof(struct kof_arj_info),
	  kof_arj_sniff, arj_parse_thunk,
	  kof_arj_region_bits, KOF_ARJ_REGION_COUNT,
	  kof_arj_region_name, kof_arj_anomaly_name, anom_arj,
	  NULL, 0u },
	{ KOF_FMT_LHA, (uint32_t)sizeof(struct kof_lha_info),
	  kof_lha_sniff, lha_parse_thunk,
	  kof_lha_region_bits, KOF_LHA_REGION_COUNT,
	  kof_lha_region_name, kof_lha_anomaly_name, anom_lha,
	  NULL, 0u },
	{ KOF_FMT_CAB, (uint32_t)sizeof(struct kof_cab_info),
	  kof_cab_sniff, cab_parse_thunk,
	  kof_cab_region_bits, KOF_CAB_REGION_COUNT,
	  kof_cab_region_name, kof_cab_anomaly_name, anom_cab,
	  embed_cab, 0u },
	{ KOF_FMT_CHM, (uint32_t)sizeof(struct kof_chm_info),
	  kof_chm_sniff, chm_parse_thunk,
	  kof_chm_region_bits, KOF_CHM_REGION_COUNT,
	  kof_chm_region_name, kof_chm_anomaly_name, anom_chm,
	  NULL, 0u },
	{ KOF_FMT_BZIP2, (uint32_t)sizeof(struct kof_bz2_info),
	  kof_bz2_sniff, bz2_parse_thunk,
	  kof_bz2_region_bits, KOF_BZ2_REGION_COUNT,
	  kof_bz2_region_name, kof_bz2_anomaly_name, anom_bz2,
	  NULL, 0u },
	{ KOF_FMT_RTF, (uint32_t)sizeof(struct kof_rtf_info),
	  kof_rtf_sniff, rtf_parse_thunk,
	  kof_rtf_region_bits, KOF_RTF_REGION_COUNT,
	  kof_rtf_region_name, kof_rtf_anomaly_name, anom_rtf,
	  embed_rtf, 0u },
	{ KOF_FMT_PDF, (uint32_t)sizeof(struct kof_pdf_info),
	  kof_pdf_sniff, pdf_parse_thunk,
	  kof_pdf_region_bits, KOF_PDF_REGION_COUNT,
	  kof_pdf_region_name, kof_pdf_anomaly_name, anom_pdf,
	  NULL, 0u },

	/*
	 * RECOGNISED, NOT READ: a compiled Python module and a Dalvik executable (see pyc_sniff,
	 * dex_sniff). After every container, so an archive that happens to begin with one of these
	 * headers is still the archive it was; above the script row, because both prove what they
	 * are and a script's sniff reads words anywhere in the window (SNIFF-2).
	 */
	{ KOF_FMT_PYC, (uint32_t)sizeof(struct kof_idonly_view),
	  pyc_sniff, pyc_take,
	  kof_idonly_regions, 0u,
	  kof_parser_no_region_name, kof_parser_no_anomaly_name, kof_parser_no_anomalies,
	  NULL, 1u },
	{ KOF_FMT_DEX, (uint32_t)sizeof(struct kof_idonly_view),
	  dex_sniff, dex_take,
	  kof_idonly_regions, 0u,
	  kof_parser_no_region_name, kof_parser_no_anomaly_name, kof_parser_no_anomalies,
	  NULL, 1u },

	/*
	 * ABOVE THE SCRIPT ROW, because a shell link HAS a magic and the rule
	 * of this table is that the formats which can prove what they are go
	 * first. Its sniff is stricter than most: a fixed size field AND the
	 * one CLSID, which is twenty bytes that have to agree.
	 */
	{ KOF_FMT_LNK, (uint32_t)sizeof(struct kof_lnk_info),
	  kof_lnk_sniff, lnk_parse_thunk,
	  kof_lnk_region_bits, KOF_LNK_REGION_COUNT,
	  kof_lnk_region_name, kof_lnk_anomaly_name, anom_lnk,
	  embed_lnk, 0u },

	/*
	 * ALSO ABOVE THE SCRIPT ROW, and for a reason the script sniff makes
	 * necessary rather than merely tidy: a .reg is text, and the tagless
	 * rules below read text looking for a language. "Windows Registry
	 * Editor Version 5.00" is a whole line that only this format has, so
	 * asking for it first settles the file before anything has to guess.
	 */
	{ KOF_FMT_REG, (uint32_t)sizeof(struct kof_reg_info),
	  kof_reg_sniff, reg_parse_thunk,
	  kof_reg_region_bits, KOF_REG_REGION_COUNT,
	  kof_reg_region_name, kof_reg_anomaly_name, anom_reg,
	  NULL, 0u },

	/*
	 * AFTER EVERY FORMAT WITH A MAGIC NUMBER, which is what makes its sniff
	 * safe to write loosely. A script has no magic - "#!" is two bytes that
	 * occur in plenty of binaries - so it only gets to look at what nothing
	 * structured has claimed. Moving this row up would let a shebang beat a
	 * real header, which is the one mistake the order of this table exists
	 * to prevent. See script_parse.h.
	 */
	{ KOF_FMT_SCRIPT, (uint32_t)sizeof(struct kof_script_info),
	  kof_script_sniff, script_parse_thunk,
	  kof_script_region_bits, KOF_SCRIPT_REGION_COUNT,
	  kof_script_region_name, kof_script_anomaly_name, anom_script,
	  kof_script_embedded, 0u },

	/*
	 * A PICTURE (image_sniff), BELOW THE SCRIPT ROW: "GIF89a;<?php ..." is a webshell that
	 * wears an image header, and it must stay the script it is. Not `unsupported` - see
	 * image_sniff.
	 */
	{ KOF_FMT_IMAGE, (uint32_t)sizeof(struct kof_idonly_view),
	  image_sniff, image_take,
	  kof_idonly_regions, 0u,
	  kof_parser_no_region_name, kof_parser_no_anomaly_name, kof_parser_no_anomalies,
	  NULL, 0u },

	/*
	 * LAST, AND ITS SNIFF NEVER ACCEPTS.
	 *
	 * Order is part of this table's contract - the first sniff that accepts
	 * wins - and this row opts out of that race entirely: an event record
	 * has no magic, so any sniff would be a guess about whose bytes these
	 * are. It is reached only through kof_parser_of(KOF_EVT_AMSI), by a
	 * caller that already knows what it is holding. See amsi_parse.h.
	 */
	{ KOF_EVT_AMSI, (uint32_t)sizeof(struct kof_amsi_view),
	  kof_parser_never_sniffs, amsi_parse_thunk,
	  kof_amsi_regions, 2u,
	  kof_amsi_region_name, kof_parser_no_anomaly_name,
	  kof_parser_no_anomalies,
	  NULL, 0u },

	/*
	 * A PROCESS SNAPSHOT. Like the row above it this never sniffs and is
	 * reached only through kof_parser_of(KOF_EVT_PROC), by a caller that
	 * built the record. See processes/proc_parse.h.
	 */
	{ KOF_EVT_PROC, (uint32_t)sizeof(struct kof_proc_info),
	  kof_parser_never_sniffs, proc_parse_thunk,
	  kof_proc_regions, 3u,
	  kof_proc_region_name, kof_parser_no_anomaly_name,
	  kof_parser_no_anomalies,
	  NULL, 0u }
};


/*
 * The three entries of a parser row for a format that has nothing to say: an
 * event record (AMSI, a process snapshot) has no magic, so its sniff never
 * accepts - any test would be a guess about whose bytes these are - and it
 * keeps no anomaly word. Reached only through kof_parser_of(), by a caller that
 * already knows what it holds.
 */
static int kof_parser_never_sniffs(kof_buf b)
{
	(void)b;
	return 0;
}

static const char *kof_parser_no_anomaly_name(unsigned index)
{
	(void)index;
	return "?";
}

static uint64_t kof_parser_no_anomalies(const void *view)
{
	(void)view;
	return 0;
}

_Static_assert(sizeof formats / sizeof formats[0] == KOF_PARSER_COUNT,
	       "KOF_PARSER_COUNT no longer matches the table");


const struct kof_parser *kof_parser_list(uint32_t *n)
{
	/* NULL means "do not tell me how many", as for every other getter that fills an
	 * out parameter (keng_version, kdb_version, kmatch_tables). */
	if (n)
		*n = (uint32_t)(sizeof formats / sizeof formats[0]);
	return formats;
}

int kof_parser_embedded(kof_buf b, uint8_t *format, uint64_t *extent, uint64_t *work)
{
	uint32_t i;

	for (i = 0; i < sizeof formats / sizeof formats[0]; i++) {
		const struct kof_parser *p = &formats[i];

		if (!p->embed || *work == 0)
			continue;
		if (p->embed(b, extent, work)) {
			*format = p->format;
			return 1;
		}
	}
	return 0;
}

const struct kof_parser *kof_parser_of(uint8_t format)
{
	uint32_t i;

	for (i = 0; i < sizeof formats / sizeof formats[0]; i++)
		if (formats[i].format == format)
			return &formats[i];
	return NULL;
}

/* A name is a format's when its parser spells it at some bit: NULL past the table, "?" for a row that keeps no word (an
 * event record). 64 bits is the width of the anomaly word (kof_parser.anomalies). */
int kof_parser_anomaly_bit(const struct kof_parser *p, const char *name)
{
	unsigned i;

	if (!p || !p->anomaly_name || !name || !name[0] || !strcmp(name, "?"))
		return -1;
	for (i = 0; i < 64u; i++) {
		const char *an = p->anomaly_name(i);

		if (an && !strcmp(an, name))
			return (int)i;
	}
	return -1;
}

int kof_obj_regionless(const struct kof_obj_ctx *ctx)
{
	return ctx->format == KOF_FMT_SCRIPT && kof_script_textual_lang(ctx->subtype) != 0;
}

uint32_t kof_region_mask_of(const struct kof_parser *fp, const char *enum_name)
{
	uint32_t i;

	if (!enum_name || !enum_name[0] || !fp || !fp->regions ||
	    !fp->region_name)
		return (uint32_t)KOF_SCAN_ALL;
	for (i = 0; i < fp->n_regions; i++) {
		const char *rn = fp->region_name(fp->regions[i]);

		if (rn && !strcmp(rn, enum_name))
			return fp->regions[i];
	}
	/* Not a region of this format - see the note on the declaration. */
	return (uint32_t)KOF_SCAN_ALL;
}
