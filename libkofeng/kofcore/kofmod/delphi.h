/*
 * delphi.h - the records a Delphi program keeps its strings in, for a module that reads them.
 *
 * Module-side helper, like stub_pat.h and upx_method.h: what any module about a Delphi program needs, written once.
 * It holds no logic of a family. A family's cipher stays in that family's module.
 *
 * THE RECORD. A UnicodeString constant (Delphi 2009 and later) is stored as
 *
 *     u16 CodePage = 1200   u16 ElemSize = 2   i32 RefCnt = -1   u32 Length   Length UTF-16 units   a zero unit
 *
 * The first eight bytes are fixed, so they are a declared pattern the host searches for. The module declares it as
 * KOF_DEFINE_HEXSTR(<name>, "B0 04 02 00 FF FF FF FF") in its own source (the builder reads a declaration's literal from
 * the source text, so it cannot come from a macro here). Length counts UTF-16 units. A record is accepted when 0 < Length <= 0x4000
 * and its units lie inside the object; the trailing zero unit is not required. This is the rule of the reference
 * extractor these modules were checked against, so both give the same list of records on the same bytes.
 *
 * THE COMPILER GATE. A section named ".itext" (the Delphi linker's initialisation code). Measured 2026-11-19 over the
 * 10,367 PE files on this machine (virus_share incl. Bazaar.2026.08, MalwareLab, kofsurvey, samples, /usr, /opt,
 * ~/.wine) and the two samples of the family: 78 + 2 carry it; 76 of the 78 also carry the DVCLAL and PACKAGEINFO
 * resources the Delphi linker writes, and both samples carry all three (and .didata). Every one of them is malware;
 * there is no goodware Delphi on this machine, so whether EVERY Delphi build has .itext is not measured. A Delphi
 * program without one is a scope limit of this gate. The next marker is the DVCLAL / PACKAGEINFO pair, which needs
 * the resource directory.
 *
 * THE RECORD RULE IS NOT A FAMILY GATE. Over those 78 programs (48,002 records) the reference decryptor accepted 15
 * one-character records in 8 files: a cipher's own check is not enough on short records, and a module must gate on
 * something of its family.
 *
 *     KOF_DEFINE_HEXSTR(ustr_hdr, "B0 04 02 00 FF FF FF FF");
 *     KOF_DELPHI_DEFINE_IS(is_delphi)                     static int is_delphi(const struct kof_pe_info *pe)
 *     KOF_DELPHI_DEFINE_USTR_AT(ustr_at)                  static int ustr_at(ctx, uint64_t head, uint64_t *text,
 *                                                                        uint32_t *units)
 *
 * The module finds each head with the host's matcher, kof_find_str_where(from, size - from, ustr_hdr), and continues
 * past the head (KOF_DELPHI_USTR_HDR). The call stays in the module because the builder checks that a declared pattern
 * is searched for in that module's source. ustr_at answers 1 with the offset of the record's first unit and its
 * Length when the head at `head` starts a record by the rule above, 0 when it does not.
 *
 * A MACRO THAT DEFINES THE FUNCTION, invoked where the module wants it: a blob is linked with -ffunction-sections
 * and its bytes follow the order its functions were emitted in (see upx_method.h).
 *
 * TODO(owner) 2026-11-19, AN ENGINE API FOR DELPHI STRINGS. Today the record rule lives only here, for modules, and a
 * module's whole voice is a note and a mark: no tool can list a program's Delphi strings. The owner asked for the API to
 * be noted. Shape when it is built: one engine/lib function that walks an object's records (the rule above, read once,
 * bounded by the object's ledger) and returns (offset, length, encoding) rows, published like the other per-object products
 * (scanners/objprod.c) so the viewer and kofexaminer show them and compute nothing. This header then calls that API
 * instead of carrying the rule, so the rule stays in one place. Not built: no consumer asked for it yet.
 *
 * TODO(owner) 2026-11-19, RECOGNISING A DELPHI BINARY BY ITS COMPILER VERSION (recommended next gate; nothing below is
 * measured here, each is a candidate fact to measure on goodware Delphi before use):
 *   - the string record itself: CodePage/ElemSize in the head exist only from Delphi 2009 (Unicode RTL); older builds
 *     keep AnsiString heads without them, so this rule says "2009 or later", not "Delphi";
 *   - the PACKAGEINFO resource: lists the units the program was linked with (System, SysInit, ...) and a flags word that
 *     carries the producer; DVCLAL is the licence resource the same linker writes;
 *   - the VMT layout of a class (vmtSelfPtr and the negative offsets before it) differs between compiler generations and
 *     between 32 and 64 bits, so a VMT walk can name the generation;
 *   - .didata (delay-load imports) and .itext are written by later linkers only;
 *   - the optional header's linker version and any "Embarcadero"/"Borland" copyright text are weak: they can be edited.
 * Needs a resource-directory accessor in the PE parser (none exists) for the first two. The gate should answer a version
 * range, and a family module should gate on the range its family was built with.
 */

#ifndef KOF_DELPHI_H
#define KOF_DELPHI_H

#define KOF_DELPHI_USTR_HDR     8u          /* the fixed head, before Length */
#define KOF_DELPHI_USTR_MAX     0x4000u     /* units: a longer Length is not a record */

#define KOF_DELPHI_DEFINE_IS(fn)                                                   \
static int fn(const struct kof_pe_info *pe)                                      \
{                                                                                  \
	static const char it[] = ".itext";                                         \
	uint32_t i, k;                                                             \
                                                                                   \
	if (!pe->valid)                                                            \
		return 0;                                                          \
	for (i = 0; i < pe->sec_count && i < KOF_PE_MAX_SECTIONS; i++) {           \
		for (k = 0; k < sizeof it; k++)    /* the name and its NUL */     \
			if (pe->sec[i].name[k] != it[k])                           \
				break;                                             \
		if (k == sizeof it)                                                \
			return 1;                                                  \
	}                                                                          \
	return 0;                                                                  \
}

#define KOF_DELPHI_DEFINE_USTR_AT(fn)                                              \
static int fn(const struct kof_obj_ctx *ctx, uint64_t head, uint64_t *text,        \
	      uint32_t *units)                                                     \
{                                                                                  \
	uint32_t n;                                                                \
                                                                                   \
	if (!kof_in_obj(head + KOF_DELPHI_USTR_HDR, 4u))                           \
		return 0;                                                          \
	n = kof_u32(head + KOF_DELPHI_USTR_HDR);                                   \
	if (!n || n > KOF_DELPHI_USTR_MAX ||                                       \
	    !kof_in_obj(head + KOF_DELPHI_USTR_HDR + 4u, 2u * (uint64_t)n))        \
		return 0;                                                          \
	*text = head + KOF_DELPHI_USTR_HDR + 4u;                                   \
	*units = n;                                                                \
	return 1;                                                                  \
}

#endif /* KOF_DELPHI_H */
