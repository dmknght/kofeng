/*
 * objctx_child_sink.c - the pending set a module declares a child in, the claims a pushed child spends, the sink its bytes land in, and the quota. Split from objctx_child.c; the text is unchanged.
 */

#define _GNU_SOURCE

#include "../kofcore/kofplatform.h"
#include <genotype/image/elf_rebuild.h>

#include "../kofcore/kofdebug.h"
#include "objctx_int.h"
#include "../databases/pack/dbcrc.h"
#include "../kofcore/kofmod/zip.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---- producing child objects ------------------------------------------------ */

/*
 * Where memory stops being the cheaper place to keep the answer.
 *
 * Below this a child is a malloc and a memcpy; above it the bytes go to an unnamed
 * temporary file and are mapped back, so a scan faults in only the pages it reads.
 * It is not a limit - the limits are the two budgets - only a change of storage.
 */
#define SINK_SPILL (1u << 20)

/*
 * EVERY PENDING DECLARATION, DROPPED.
 *
 * A producer names its next child before it makes it - the label, the kind,
 * the entry index, the format, the region table, the symbol block - and each of
 * those is a claim about ONE child. oc_kid_push spends them as it attaches them,
 * and clears them even when the child is then refused, because the whole
 * failure mode here is a claim outliving the thing it was about and being worn
 * by whatever comes next: a label from another entry, or worse a region table
 * whose offsets are offsets into different bytes.
 *
 * Here rather than written out twice. kof_mod_unpack_mode already spelled the
 * same list for the end of a module, and the two had already drifted - that
 * copy leaves pend_rgn_fmt standing, which is harmless only for as long as
 * nothing reads it without n_pend_rgn.
 */
void oc_pend_clear(struct kof_scanner *sc)
{
	sc->pend.label[0] = 0;
	sc->pend.label_len = 0;
	sc->pend.name_bad = 0;
	sc->pend.kind = 0;
	sc->pend.stands_for_parent = 0;
	sc->pend.place_set = 0;
	sc->pend.place_at = sc->pend.place_line = sc->pend.place_col = 0;
	sc->pend.level = 0;
	sc->pend.state = sc->pend.reason = 0;
	sc->pend.patch = 0;
	sc->pend.patch_at = 0;
	sc->pend.xf = sc->pend.xf_method = 0;
	sc->pend.cipher_emu = 0;
	sc->pend.from = 0;
	sc->pend.from_set = 0;
	sc->pend.entry = KOF_ENTRY_NONE;
	sc->pend.want = 0;
	sc->pend.want_level = 0;
	memset(&sc->pend.xw, 0, sizeof sc->pend.xw);
	sc->pend.fmt = 0;
	sc->pend.lang = 0;
	sc->pend.subtype = sc->pend.subfam = 0;
	sc->pend.n_rgn = 0;
	sc->pend.rgn_fmt = 0;
	sc->pend.raw_entry_va = 0;
	sc->pend.n_syms = 0;
	kgenome_funcs_free(&sc->pend.funcs);
	sc->pend.n_fixed = 0;
	if (sc->pend.desc_set)
		free(sc->pend.desc.info);       /* a description no child took */
	sc->pend.desc.info = NULL;
	sc->pend.desc_set = 0;
	sc->pend.derived_by = NULL;
	sc->pend.superseded = 0;
	sc->pend.as_fmt = sc->pend.as_arch = sc->pend.as_os = 0;
	sc->pend.as_base = 0;
	sc->pend.img_fmt = 0;
	sc->pend.n_sec = 0;
	sc->pend.entry_set = 0;
	sc->pend.entry_rva = 0;
	memset(sc->pend.dir, 0, sizeof sc->pend.dir);
	sc->pend.image = 0;
	sc->pend.n_imp = 0;
	sc->pend.imp_pool_n = 0;
	/* Declared per object, like everything else here: a watch one module
	 * named must not still be armed for the next one's run. */
	memset(&sc->pend.decl, 0, sizeof sc->pend.decl);
	sc->pend.imp_at = 0;
	sc->pend.imp_set = 0;
	sc->pend.crc_set = 0;
}

/*
 * The declared sections, as a region partition.
 *
 * ONE MASK PER SECTION, COALESCED WHERE NEIGHBOURS AGREE. A split image easily declares
 * many sections - mp_split draws up to twelve and a real PE may have ninety-six - and runs
 * of the same kind are joined: one region is one extent, and what a rule scoped to CODE
 * reads is fewer, longer ranges. They are adjacent by construction: oc_rebuild_section refuses a
 * section that starts before the previous one ends.
 *
 * PAD AND HOLLOW BECOME UNCLAIMED, which is the whole point of having them.
 * Alignment fill is not DATA - it was being counted as 3972 bytes of it on one
 * sample - and a section with no bytes behind it owns nothing to partition.
 */
/*
 * THE VOCABULARY IS THE FORMAT'S, AND THE TWO DO NOT AGREE PAST THE THIRD BIT.
 *
 * HEADERS, CODE and DATA happen to share their bit numbers between PE and ELF -
 * 1u<<1, 1u<<2, 1u<<3 - and that is a coincidence of two independent choices,
 * not a rule. UNCLAIMED does not: it is 1u<<6 in a PE and 1u<<5 in an ELF,
 * where 1u<<6 is SLIB_CODE and 1u<<5 is OVERLAY. So a table written in one
 * format's words and hung on an object of the other is not slightly wrong, it
 * names a different region - and a module that declared its padding would have
 * had it reported as a static library's code.
 *
 * Which is why this takes the format rather than assuming PE, and why
 * pend_rgn_fmt is set from the same answer.
 */
/*
 * ROOM FOR `need` REGIONS in the pending table: grown to what the producer declares and kept for the
 * next child. There is no count it may not pass - the table was sixteen entries, a producer's own was
 * clipped to them and a PE with more disjoint code extents lost the later ones (norm_defect_engine N3).
 * 0 is a failed allocation, and the caller says so.
 */
int oc_pend_regions(struct kof_scanner *sc, uint32_t need)
{
	struct kof_src_region *g;

	if (need <= sc->pend.rgn_cap)
		return 1;
	g = realloc(sc->pend.rgn, (size_t)need * sizeof *g);
	if (!g)
		return 0;
	sc->pend.rgn = g;
	sc->pend.rgn_cap = need;
	return 1;
}

static void decl_sec_to_regions(struct kof_scanner *sc, uint8_t fmt)
{
	uint32_t i, n = 0;
	uint64_t hdr_end;
	uint32_t m_hdr, m_code, m_data, m_unclaimed;

	if (!sc->pend.sec || !sc->pend.n_sec)
		return;
	/* One region for the header and at most one a section: the room is known before the loop. */
	if (!oc_pend_regions(sc, sc->pend.n_sec + 1u)) {
		oc_scan_limit(sc);      /* the partition is not declared, and a rule scoped to a region cannot see */
		return;
	}
	if (fmt == KOF_FMT_ELF) {
		m_hdr = KGENOME_SCAN_ELF_HEADERS;
		m_code = KGENOME_SCAN_ELF_CODE;
		m_data = KGENOME_SCAN_ELF_DATA;
		m_unclaimed = KGENOME_SCAN_ELF_UNCLAIMED;
	} else {
		m_hdr = KGENOME_SCAN_PE_HEADERS;
		m_code = KGENOME_SCAN_PE_CODE;
		m_data = KGENOME_SCAN_PE_DATA;
		m_unclaimed = KGENOME_SCAN_PE_UNCLAIMED;
	}
	/* Everything before the first section is the header, which no module
	 * declares and every consumer expects. */
	hdr_end = sc->pend.sec[0].rva;
	if (hdr_end) {
		sc->pend.rgn[n].mask = m_hdr;
		sc->pend.rgn[n].off = 0;
		sc->pend.rgn[n].len = hdr_end;
		n++;
	}
	for (i = 0; i < sc->pend.n_sec; i++) {
		const struct kgenome_sec_decl *d = &sc->pend.sec[i];
		uint64_t from = d->rva, to = d->rva + d->vsize;
		uint32_t mask;

		/*
		 * A PARTITION, whatever the table says. The sections a module declares one by one are ordered
		 * and disjoint (oc_rebuild_section refuses anything else), but the ones recovered from a decoded
		 * payload's own header (oc_rebuild_layout_of_image) are the payload's claim, sorted, and may
		 * overlap: declared as they stood, two regions held the same bytes and a rule scoped to CODE
		 * and one scoped to DATA both read them (engine_defect2 E6). The earlier claimant keeps the
		 * bytes, as everywhere else the engine settles ownership (kof_rl_settle); a section with nothing
		 * left owns no region.
		 */
		if (n && from < sc->pend.rgn[n - 1u].off + sc->pend.rgn[n - 1u].len)
			from = sc->pend.rgn[n - 1u].off + sc->pend.rgn[n - 1u].len;
		if (to <= from)
			continue;
		if (d->flags & (KGENOME_SECF_PAD | KGENOME_SECF_HOLLOW))
			mask = m_unclaimed;
		else if (d->flags & KGENOME_SECF_CODE)
			mask = m_code;
		else
			mask = m_data;
		if (n && sc->pend.rgn[n - 1u].mask == mask &&
		    sc->pend.rgn[n - 1u].off + sc->pend.rgn[n - 1u].len == from) {
			sc->pend.rgn[n - 1u].len += to - from;
			continue;
		}
		sc->pend.rgn[n].mask = mask;
		sc->pend.rgn[n].off = from;
		sc->pend.rgn[n].len = to - from;
		n++;
	}
	sc->pend.n_rgn = n;
	sc->pend.rgn_fmt = fmt;
}

/*
 * HOW WIDE THE CHILD IS, which decides the size of a lookup entry and of a
 * thunk - see kgenome_pe_write_imports.
 *
 * What the module said with kof_rebuild_as beats what the parent is, for the
 * reason the header writer gives: a 64-bit payload is routinely carried by a
 * 32-bit container, and nothing else in the child would say so.
 */
int oc_child_is64(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct kgenome_pe_info *tmpl;

	if (sc && sc->pend.as_fmt == KOF_FMT_PE) {
		if (sc->pend.as_arch == KGENOME_ARCH_X86_64)
			return 1;
		if (sc->pend.as_arch == KGENOME_ARCH_X86)
			return 0;
	}
	tmpl = (const struct kgenome_pe_info *)ctx->file_header;
	return tmpl && tmpl->valid && tmpl->pe32_plus;
}

/*
 * ROOM FOR ONE MORE CHILD in the arrays that are indexed by the child counter.
 * Returns 0 when any of them could not grow, and then nothing is committed - the
 * caller says the child was lost, see the note inside.
 */
static int kid_grow(struct kof_scanner *sc)
{
	/*
	 * THREE ARRAYS INDEXED BY ONE COUNTER, so they grow together
	 * or not at all - and a growth that fails is a CHILD LOST,
	 * which is the same thing the cap above refuses and has to be
	 * said the same way.
	 *
	 * It was three blocks with a failure path each, and all three
	 * dropped the child without a word: a container whose last
	 * entry could not be recorded reported as fully examined. The
	 * refusal one line up, for a child over the caller's cap, has
	 * the note explaining why that is the difference between
	 * "nothing else here" and "stopped looking" - these are the
	 * same event and were silent.
	 *
	 * cap_kids is committed only once all three have grown. A
	 * partial growth is safe to leave: the arrays are larger than
	 * cap_kids claims, so the next call simply asks for the same
	 * size again.
	 */
	uint32_t nc = sc->child.cap ? sc->child.cap * 2 : 8;
	struct kof_objsrc **nv = realloc(sc->child.list, nc * sizeof *nv);
	uint64_t *np = NULL;
	const char **nf = NULL;
	uint32_t *nw = NULL, *nl = NULL;
	struct kof_scan_xw *nr = NULL;
	const struct kof_module **nd = NULL;

	if (nv)
		sc->child.list = nv;
	if (nv)
		np = realloc(sc->child.key, nc * sizeof *np);
	if (np)
		sc->child.key = np;
	if (np)
		nf = realloc(sc->child.family, nc * sizeof *nf);
	if (nf)
		sc->child.family = nf;
	if (nf)
		nd = realloc(sc->child.derived_by, nc * sizeof *nd);
	if (nd)
		sc->child.derived_by = nd;
	if (nd)
		nw = realloc(sc->child.want, nc * sizeof *nw);
	if (nw)
		sc->child.want = nw;
	if (nw)
		nl = realloc(sc->child.want_level, nc * sizeof *nl);
	/* EACH POINTER IS TAKEN THE MOMENT ITS realloc SUCCEEDS, like the
	 * ones above. This one and kid_xw were taken only after every
	 * allocation had worked, so a failure part way returned with
	 * `kid_want_level` still holding a block realloc had already freed. */
	if (nl) {
		sc->child.want_level = nl;
		nr = realloc(sc->child.xw, nc * sizeof *nr);
	}
	if (nr)
		sc->child.xw = nr;
	if (!nl || !nr)
		return 0;
	if (!oc_kid_index_grow(sc, nc))
		return 0;
	sc->child.cap = nc;
	return 1;
}

/*
 * EVERYTHING THE PRODUCER DECLARED FOR THIS CHILD, attached to it and spent: the
 * label, kind, entry, language, format, regions, symbols, functions and description.
 * Each is cleared as it is attached, refusal or not - see the notes below.
 */
/*
 * WHAT OF THE CHILD IS STILL CIPHERTEXT (THM-10), on the child's own object (kof_src_declare_cipher) and
 * nowhere else: the comment on kof_rebuild_state said a KOF_SECF_CIPHERTEXT section was "kept on the
 * child's region table as such", and it was dropped here - the region masks have no word for it, the
 * module said it on the PARENT instead (kof_rebuild_broken), and the root read "Encrypted content" after
 * the engine had decrypted it (fis, vdr). Two producers, one carrier:
 *
 *   - a declared image (pend.image, the same rule as its regions): every section marked
 *     KOF_SECF_CIPHERTEXT, at its declared place, which IS the child's offset in an image the engine laid
 *     out (oc_rebuild_image puts a section at its RVA);
 *   - the image an emulated run assembled (pend.cipher_emu): what the run left the same bytes
 *     (sc->emu.cipher, the image's offsets), and what it changed is counted on THIS object as decrypted
 *     into a child (sc->obj.emu.cipher_decrypted), which is what keeps it from reading Encrypted.
 *
 * A table that could not be allocated is said (oc_scan_limit), never dropped.
 */
static void kid_declare_cipher(struct kof_scanner *sc, struct kof_objsrc *kid)
{
	const uint64_t n = kof_src_buf(kid).n;

	if (sc->pend.cipher_emu) {
		if (sc->emu.n_cipher) {
			kof_src_declare_cipher(kid, &sc->emu.cipher, sc->emu.n_cipher);
			sc->emu.n_cipher = 0;
		}
		sc->obj.emu.cipher_decrypted += sc->emu.cipher_done;
		sc->pend.cipher_emu = 0;
		return;
	}
	if (sc->pend.image && sc->pend.n_sec) {
		uint32_t i, k = 0;
		struct kof_range *v;

		for (i = 0; i < sc->pend.n_sec; i++)
			if ((sc->pend.sec[i].flags & KGENOME_SECF_CIPHERTEXT) && sc->pend.sec[i].rva < n)
				k++;
		if (!k)
			return;
		v = malloc((size_t)k * sizeof *v);
		if (!v) {
			oc_scan_limit(sc);      /* a table not made is said, never dropped */
			return;
		}
		for (i = 0, k = 0; i < sc->pend.n_sec; i++) {
			const struct kgenome_sec_decl *d = &sc->pend.sec[i];

			if (!(d->flags & KGENOME_SECF_CIPHERTEXT) || d->rva >= n)
				continue;
			v[k].off = d->rva;
			v[k].len = d->vsize < n - d->rva ? d->vsize : n - d->rva;
			k++;
		}
		kof_src_declare_cipher(kid, &v, k);
		free(v);        /* NULL when the child took it */
	}
}

static void kid_spend_claims(struct kof_scanner *sc, struct kof_objsrc *kid)
{
/*
 * The pending name belongs to this child and to no other. Consumed whatever
 * happens next - even if the child is then refused for a limit - because a
 * name that survived a refusal would be attached to the following child,
 * which is the one way this could report the wrong entry.
 */
if (sc->pend.label_len) {
	/*
	 * THE KIND AND THEN THE NAME, because they answer different
	 * questions and a reader wants both.
	 *
	 * WHAT IT IS comes first and is always there: CONTENT, FONT,
	 * SCRIPT. WHAT IT IS CALLED is an addition - a typeface, a
	 * trigger, a /Type - and it is an addition rather than a
	 * replacement. Using the name alone read "Calibri-Bold" where
	 * the row above it read "CONTENT", so a column that had been
	 * one question became two and the kind of the named rows was
	 * gone.
	 *
	 * Composed HERE so every host spells it the same way. A viewer
	 * that builds this from an entry table and a dump that builds
	 * it from a child were two renderings of one label, and they
	 * had already drifted: one said "FONT Calibri-Bold" and the
	 * other "Calibri-Bold".
	 */
	/*
	 * THE PRODUCER'S NAME, AND ONLY THAT.
	 *
	 * The kind word used to be glued in front of it - "FONT
	 * Calibri-Bold" - so an entry table and a dump would read
	 * alike. They should, and this was the wrong place: the kind
	 * already travels on the object as entry_kind, so writing it
	 * into the NAME makes a second copy that can disagree with
	 * the first. It did - norm_emit labels its view "norm" and
	 * declares the kind NORMALIZED, and the two together came
	 * out as `//0:NORMALIZED norm`.
	 */
	/*
	 * THE LABEL IS ALLOCATED TO ITS REAL LENGTH AND CHARGED, not cut to a fixed
	 * room: it is memory the scan holds for as long as the child lives, taken from
	 * the names quota (KOF_SCAN_NAMES) and given back by the child wherever it
	 * dies. The quota is asked for the length it could be at most - the
	 * pending bytes and a NUL; the label is never longer - and the unused part
	 * goes straight back.
	 *
	 * A quota that is full does not cut a name: the child is opened without one
	 * (its index still tells it apart) and the object that held it is said to have
	 * hit a limit.
	 */
	if (oc_names_take(sc, (uint64_t)sc->pend.label_len + 1u)) {
		kof_src_label(kid, (const uint8_t *)sc->pend.label,
			      sc->pend.label_len);
		oc_names_give(sc, (uint64_t)sc->pend.label_len + 1u -
				  kof_src_label_cost(kid));
		if (kof_src_label_cost(kid))
			kof_src_label_account(kid, oc_names_give_cb, sc);
	} else {
		oc_scan_limit(sc);
	}
	sc->pend.label[0] = 0;
	sc->pend.label_len = 0;
}
/* A name past its format's standard: said on the child, consumed like the label. */
if (sc->pend.name_bad) {
	kof_src_declare_name_bad(kid);
	sc->pend.name_bad = 0;
}
/*
 * AND THE KIND TRAVELS ON ITS OWN - the only carrier of that fact,
 * so a row with no name of its own is drawn from it rather than
 * having it copied into the name.
 */
kof_src_declare_kind(kid, sc->pend.kind);
sc->pend.kind = 0;
kof_src_declare_stands_for_parent(kid, sc->pend.stands_for_parent);
sc->pend.stands_for_parent = 0;
{
	const struct kof_src_place pos = { sc->pend.place_at, sc->pend.place_line, sc->pend.place_col };

	kof_src_declare_place(kid, sc->pend.place_set ? &pos : NULL);
}
sc->pend.place_set = 0;
sc->pend.place_at = sc->pend.place_line = sc->pend.place_col = 0;
/* Spent whatever happened to the child, and reset to the sentinel
 * rather than to zero - zero is entry 0 and is a real answer. */
kof_src_declare_entry(kid, sc->pend.entry);
sc->pend.entry = KOF_ENTRY_NONE;
/* The declared format goes the same way and is cleared the same way,
 * even on a refusal - a claim left pending would be worn by the next
 * child, which is a claim about the wrong bytes. */
if (sc->pend.lang) {
	kof_src_declare_lang(kid, sc->pend.subtype, sc->pend.subfam);
	sc->pend.lang = 0;
	sc->pend.subtype = sc->pend.subfam = 0;
}
if (sc->pend.fmt == KOF_FMT_DECLARED_RAW) {
	/* KNOWN DEFECT RAWDUMP-ARCH (2026-12-14, R) [sev M]: the raw child's architecture is whatever the producing module declared, and the emulator harvest declares the PARENT's (emu_harvest.h passes ctx->arch); nothing checks it against the guest that produced the bytes.
	 * Trigger: an emulator run whose memory holds code of another instruction set or width than the file (a 32-bit stage in a 64-bit process, a payload of another machine dropped by the file). Effect: the walk decodes that code with the wrong decoder, so its blocks, strings and CFG are wrong and look normal; the string observer is gated on the same arch.
	 * Reproducer: none yet. Fix: carry the arch (and width / mode) each region ran in, or detect it from the bytes, in the declared view (RAWDUMP-VIEW); an arch that cannot be confirmed is said as unknown, not copied from the parent. */
	struct kof_src_desc raw = { .fmt = KOF_FMT_DECLARED_RAW, .arch = sc->pend.as_arch, .os = sc->pend.as_os, .entry_off = KOF_NA };

	/* A declared native payload is one range unless the producer
	 * supplied finer boundaries (e.g. separate emulator pages). */
	if (!sc->pend.n_rgn) {
		if (oc_pend_regions(sc, 1u)) {
			sc->pend.rgn[0] = (struct kof_src_region){ raw.arch ? KOF_SCAN_CODE : KOF_SCAN_UNKNOWN, 0, kof_src_buf(kid).n };
			sc->pend.n_rgn = 1;
			sc->pend.rgn_fmt = KOF_FMT_UNKNOWN;
		} else {
			OC_LIMIT(sc, "no room for raw payload region");
		}
	}
	/* The guest addresses of the child's bytes: each region's va, or the one declared base (RAWDUMP-EMU-LOSS, RAWDUMP-BASE-DROPPED). */
	raw.info = kof_src_vsegs(sc->pend.rgn, sc->pend.n_rgn, sc->pend.as_base, kof_src_buf(kid).n, &raw.info_len);
	/* The entry: where the guest ran THESE bytes (a snapshot's own start, EMU-DUMP-ENTRY), else the run's last exec_at (RAWDUMP-WALK-SEED), in a run; else none. */
	{
		const uint64_t at = sc->pend.raw_entry_va ? sc->pend.raw_entry_va : sc->emu.v2.exec_at;
		uint32_t i;

		for (i = 0; at && i < sc->pend.n_rgn; i++) {
			const struct kof_src_region *g = &sc->pend.rgn[i];

			if (g->va && at >= g->va && at - g->va < g->len) {
				raw.entry_off = g->off + (at - g->va);
				break;
			}
		}
	}
	kof_src_declare_desc(kid, &raw);
}
if (sc->pend.fmt) {
	kof_src_declare_fmt(kid, sc->pend.fmt);
	sc->pend.fmt = 0;
}
/* Explicit producer ranges take precedence. Derive a partition from
 * sections only for an image whose format gives those sections meaning. */
if (!sc->pend.n_rgn && sc->pend.n_sec && sc->pend.image)
	decl_sec_to_regions(sc, sc->pend.as_fmt ? sc->pend.as_fmt
						: sc->pend.img_fmt);
/* THE CHILD TAKES THE TABLES (kof_src_declare_*): the pending buffer is the child's from here, so what the scanner kept for it is
 * given up with it (cap 0, the kept charge back) and the next producer grows a new one. */
if (sc->pend.n_rgn) {
	kof_src_declare_regions(kid, sc->pend.rgn_fmt, &sc->pend.rgn, sc->pend.n_rgn);
	sc->pend.rgn_cap = 0;
	sc->pend.n_rgn = 0;
	sc->pend.rgn_fmt = 0;
}
kid_declare_cipher(sc, kid);
if (sc->pend.n_syms) {
	kof_src_declare_syms(kid, &sc->pend.syms, sc->pend.n_syms);
	if (!sc->pend.syms) {
		/* the buffer left the scanner (the child owns it now, charged with its record in kid_charge): the scanner's kept charge goes back */
		oc_kept_give(sc, sc->pend.syms_cap);
		sc->pend.syms_cap = 0;
	}
	sc->pend.n_syms = 0;
}
if (sc->pend.funcs.n) {
	kof_src_declare_funcs(kid, &sc->pend.funcs);
	kgenome_funcs_free(&sc->pend.funcs);
}
if (sc->pend.n_fixed) {
	kof_src_declare_fixed(kid, &sc->pend.fixed, sc->pend.n_fixed);
	sc->pend.fixed_cap = 0;
	sc->pend.n_fixed = 0;
}
if (sc->pend.desc_set) {
	kof_src_declare_desc(kid, &sc->pend.desc);      /* the child takes the block: pend.desc.info is NULL after */
	sc->pend.desc_set = 0;
}
/*
 * THE CHECKSUM THE CONTAINER STATED, against the bytes the child holds (oc_pend_crc). A
 * mismatch is evidence about the member and stops nothing: the child is scanned as it is
 * and its own object reads DAMAGED. Compared only when the child is whole: a child that met
 * its own bound carries LIMIT already, and one shorter than the stated size is a prefix
 * whose cause was said where it happened (a tree bound at oc_rebuild_write, a cut or corrupt stream
 * at oc_stream_note), so a checksum over it says nothing more.
 */
if (sc->pend.crc_set) {
	kof_buf b = kof_src_buf(kid);

	if (!kof_src_cut(kid) && b.n >= sc->pend.crc_len &&
	    kof_crc32_fast_cont(0, b.p, b.n) != sc->pend.crc) {
		KOF_TRACE("[child] crc: stated %08x, the %llu byte(s) held disagree: damaged\n",
			  (unsigned)sc->pend.crc, (unsigned long long)b.n);
		kof_src_mark_cut(kid, KOF_BROKEN_DAMAGED);
	}
	sc->pend.crc_set = 0;
}
}

/*
 * WHAT A ZIP STATES ABOUT THE CHILD A MODULE IS ABOUT TO MAKE: the CRC-32 of the member's
 * bytes and their size, from the central record of the entry the module's walk is on
 * (kof_zip_next hands it out, oc_view_next keeps it). The module asks for a range and a
 * coding and names no entry; the pair (the row its walk is on, that row's data_off and
 * csize) is what says "this child is that member", as (format, data_off) says it for a
 * gzip's first stream (oc_is_gzip_first). Called by every producer that opens a range of
 * the object - oc_rebuild_window (`coded` 0) and oc_unpack (1) - and always sets or clears: a
 * range that is not exactly the walked member's data, a coding that is not the member's,
 * an encrypted member, or a sink that already holds bytes (the child would be more than
 * this member) states nothing. A module that walks no table states nothing either.
 */
void oc_pend_crc(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, int coded)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct kof_zip_info *z = (const struct kof_zip_info *)ctx->file_header;
	const struct kof_zip_entry *e = (const struct kof_zip_entry *)sc->obj.open.view_row;

	sc->pend.crc_set = 0;
	if ((ctx->format != KOF_FMT_ZIP && ctx->format != KOF_FMT_DOCZIP) || !z || !z->valid || !e ||
	    !z->entry || e < z->entry || e >= z->entry + z->n_entries)
		return;
	if (e->data_off != off || e->csize != len || (e->method != KOF_ZIP_M_STORE) != !!coded ||
	    (e->suspicious & KOF_ZIP_ENT_ENCRYPTED) || sc->sink.len + sc->sink.spilled)
		return;
	sc->pend.crc = e->crc32;
	sc->pend.crc_len = e->usize;
	sc->pend.crc_set = 1;
}

/*
 * WHAT THE PRODUCING MODULE SAID ABOUT THE CHILD, recorded as it is made: the ask
 * (want, the watch), whether a packer made it, and the family it decodes.
 */
static void kid_note_producer(struct kof_scanner *sc, uint32_t at)
{
/*
 * Which sort of module made this child, recorded as it is made.
 *
 * A container's entry and a packer's payload are the same kind of object
 * to everything downstream, and they are not the same kind of evidence -
 * see kof_step_hides_program.
 */
/*
 * And what the producing module said has to be done to it, spent here
 * the same way every other pending claim is - see oc_pend_clear on why a
 * claim may not outlive the one child it was about.
 */
sc->child.want[at] = sc->pend.want;
sc->child.want_level[at] = sc->pend.want_level;
if (sc->child.xw)
	sc->child.xw[at] = sc->pend.xw;
if (kof_src_level_of(sc->child.list[at]) == KOF_LEVEL_UNPACK)
	sc->obj.open.packed_here = 1;
/*
 * The family the producer decodes, so the child can be routed to that
 * family's decoder first - see the push loop in the walk. NULL when no
 * module produced it (an emulator image) or the producer declared no
 * family; empty counts as none, since an unpacker without KOF_TARGET_NAME
 * interns "".
 */
{
	const char *fam = sc->mod.cur
			  ? kof_db_family(sc->eng, sc->mod.cur) : NULL;

	sc->child.family[at] = (fam && fam[0]) ? fam : NULL;
}
}

/*
 * WHICH MODULE OPENED THE OBJECT THE CHILD CAME OUT OF, and the version of the packer it
 * read: the two values a reader of the result is given (kof_result.opened_by, the module's
 * declared content name, and kof_result.packer_build), settled where the engine knows both at
 * once. Producing a child is what "opened it" means, so the first module to produce one is
 * the opener; `sc->mod.cur` is that module and the object it runs ON is the one being scanned
 * (see kof_result.opened_by for why the parent carries the name and not the child).
 *
 * NO TEXT IS COMPOSED HERE. The name is the module's own declaration, read through the module;
 * the version is what the module read from the file, or nothing. Words for a screen are
 * kof_packer_label's (verdictor/verdict.h), in the tool that shows them.
 */
static void kid_note_opened_by(struct kof_scanner *sc)
{
	if (!sc->mod.cur || sc->obj.open.opened_by)
		return;
	sc->obj.open.opened_by = sc->mod.cur;
	/* Both buffers are the same size and pend_build is always terminated (oc_rebuild_build). */
	memcpy(sc->obj.open.packer_build, sc->obj.open.pend_build, sizeof sc->obj.open.packer_build);
}

/*
 * WHETHER THE INTERPRETER PRODUCED THE CHILD, and the consequence for who may be
 * offered it again (a child built from a run's regions is derived by that module).
 */
static void kid_note_run(struct kof_scanner *sc)
{
/*
 * AND WHETHER THE INTERPRETER IS WHAT PRODUCED IT.
 *
 * `emu_produced` is read in three places - the producer's ask, the
 * fallback run's gate, and kof_result.emu_unpacked, which is what a
 * tool uses to know a tree already came from a run - and NOTHING SET
 * IT. It was cleared per object and read as zero for the life of the
 * object, every time.
 *
 * It dates from when the interpreter made children itself. Under the
 * object pipeline it does not: a module asks for a run, reads the
 * regions and declares what it makes of them - see `emu_run` in
 * kofsig.h - so the only thing that knows a child came out of a run is
 * the push, while the machine is still live.
 *
 * What it cost, measured: kofviewer's "dump with emulator" re-ran the
 * whole thing on a tree that had already come from a run, because
 * emu_unpacked said it had not - 17 seconds and 207 million
 * instructions on a PECompact2 sample, for bytes it already had. And
 * the two gates that read it were no-ops, so an object whose payload a
 * run had already recovered could still be handed to a second one.
 */
if (sc->obj.emu.run_by && sc->obj.emu.run_by == sc->mod.cur)
	sc->obj.emu.produced = 1;

/*
 * AND A CHILD BUILT OUT OF A RUN'S REGIONS IS DERIVED, exactly as one
 * built with `derive` is - see scan.c, which skips a module for an
 * object that module produced.
 *
 * Only `derive` used to say so, and every emulator-driven unpacker
 * builds its child the other way: declare sections, take the regions,
 * close. So the engine handed each of them its own output back and the
 * module ran the interpreter on it AGAIN. Measured on a Sality sample:
 * a second invocation, seventeen slices, sixty-eight million
 * instructions, a duplicate child, and no finding - roughly half the
 * file's scan time spent proving what the first run had proved.
 *
 * THE EXISTING ARGUMENT FOR OFFERING A REBUILT IMAGE TO EVERYONE STILL
 * HOLDS AND IS NOT TOUCHED. Every OTHER module still sees this child;
 * MPRESS under MPRESS is still unpacked twice, because that is a
 * different layer and the second pass is a different call. What stops
 * is a module meeting its own output, which for an interpreter is
 * never a second layer - the run already went through as many as it
 * was going to.
 */
if (sc->obj.emu.run_by && sc->obj.emu.run_by == sc->mod.cur &&
    !sc->pend.derived_by)
	sc->pend.derived_by = sc->mod.cur;
}

/*
 * WHAT ONE COLLECTED CHILD COSTS, taken from the resident ceiling and given back when the
 * child dies (kof_src_charge_record, on every path). Its record, and its row in the parallel
 * tables of sc->child: the list slot, the producer byte, the family and `derived_by`
 * pointers, want and level, and the emulator watch (KGENOME_EMU_EXEC_WATCH pairs). The
 * tables' doubling headroom is not counted - they are one set per scanner and kept between
 * objects - so this is the live rows, not the allocation.
 *
 * It was charged nowhere. A child that is a window holds no produced byte and no label of
 * any size, so a cabinet of 5-byte entries opened a million of them for 5 MB of file and
 * held 723 MB, past the engine's 512 MiB, with every ledger saying there was room. A child
 * the ceiling cannot take is refused and the parent says Limit (the caller): reported, never
 * a table that grows past what the tree may hold.
 */
static uint64_t kid_row_bytes(void)
{
	const struct kof_scan_child *c = NULL;

	return sizeof *c->list + sizeof *c->key + 2u * sizeof *c->hix + sizeof *c->want + sizeof *c->want_level +
	       sizeof *c->xw +
	       sizeof *c->family + sizeof *c->derived_by;
}

/* What one collected child costs besides its bytes: the one number kof_scan_budget needs to keep
 * "the object in hand and the object being built both fit" true once the record is charged. */
uint64_t oc_kid_cost(void)
{
	return kof_src_record_cost() + kid_row_bytes();
}

static int kid_charge(struct kof_scanner *sc, struct kof_objsrc *kid)
{
	uint64_t cost = oc_kid_cost();
	const uint64_t tables = kof_src_tables_cost(kid);

	/* THE TABLES THE CHILD OWNS ARE CHARGED WITH ITS RECORD (UNCHARGED-TABLES, 2026-12-02): a ledger that cannot hold them
	 * drops them, said (Limit), and the child still arrives - the one a record that does not fit is refused for. */
	if (tables && cost + tables > oc_scan_room(sc)) {
		kof_src_drop_tables(kid);
		OC_LIMIT(sc, "the child's tables over the ledger, it arrives without them");
	} else {
		cost += tables;
	}
	if (cost > oc_scan_room(sc))
		return 0;
	scan_charge(sc, cost);
	kof_src_charge_record(kid, cost, oc_scan_release_cb, sc);
	return 1;
}

int oc_kid_push(struct kof_scanner *sc, struct kof_objsrc *kid)
{
	uint32_t level, xf, at;
	uint64_t key;

	if (!kid) {
		/*
		 * NO CHILD, AND THE CLAIMS STILL HAVE TO GO.
		 *
		 * This returned without touching them, which is the one path
		 * through this function that let a declaration survive. A
		 * window whose range the object does not hold, or a heap
		 * source that could not be allocated, left the label, the
		 * entry index, the declared format and the region table
		 * standing - and the NEXT child produced, a different entry
		 * entirely, wore all of them.
		 *
		 * Not reported as a limit: a NULL arrives both from an
		 * allocation that failed and from kof_src_window refusing a
		 * range the object does not contain, and the second is an
		 * ordinary answer. Whoever can tell the two apart reports;
		 * see oc_rebuild_done, which can.
		 */
		KOF_TRACE("[child] push: no child (a window refused the range, or an allocation failed)\n");
		oc_pend_clear(sc);
		return 0;
	}
	level = oc_kid_level(sc);
	if (level == KOF_LEVEL_NONE) {
		/* NO LEVEL WAS DECLARED: refused, counted and traced - an engine defect, never a silent child. */
		KOF_TRACE("[child] push: refused, no level declared (module step %d, host level %u)\n",
			  sc->mod.cur ? (int)sc->mod.cur->step : -1, (unsigned)sc->pend.level);
		sc->st.child_undeclared++;
		oc_pend_clear(sc);
		kof_src_unref(kid);
		return 0;
	}
	key = oc_kid_key(sc, level);
	xf = sc->pend.xf;
	kof_src_declare_level(kid, level, xf, sc->pend.xf_method);
	kof_src_declare_made_by(kid, sc->mod.cur ? kof_db_content(sc->eng, sc->mod.cur) : NULL);
	/* AND WHETHER IT IS WHOLE, on the child's own object (kof_rebuild_state): a child that met its own bound already says so. */
	if (sc->pend.state == KOF_REBUILD_PARTIAL && !kof_src_cut(kid))
		kof_src_mark_cut(kid, sc->pend.reason ? sc->pend.reason : (uint32_t)KOF_BROKEN_LIMIT);
	kid_spend_claims(sc, kid);
	at = oc_kid_same(sc, level, key);
	if (at == sc->child.n && sc->ledger.kids_left == 0) {
		/* Refused, and recorded: a container that yields more children than
		 * the caller allows has not been fully examined, and saying so is
		 * the difference between "nothing else here" and "stopped looking". */
		KOF_TRACE("[child] push: refused, the tree's child quota is spent\n");
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		kof_src_unref(kid);
		return 0;
	}
	if (!kid_charge(sc, kid)) {
		KOF_TRACE("[child] push: refused, the ledger would not charge it\n");
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		kof_src_unref(kid);
		return 0;
	}
	if (at == sc->child.n && sc->child.n == sc->child.cap && !kid_grow(sc)) {
		KOF_TRACE("[child] push: refused, the child list could not grow past %u\n", (unsigned)sc->child.cap);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		kof_src_unref(kid);
		return 0;
	}
	if (at < sc->child.n) {
		/*
		 * REUSED, NOT A SECOND OBJECT: the later production goes INTO the layer's child (oc_kid_merge),
		 * or - the earlier one partial, the later whole - takes its place, with the bits of both.
		 */
		struct kof_objsrc *old = sc->child.list[at];
		uint32_t m0 = 0;
		uint32_t x0 = kof_src_xf_of(old, &m0);

		if (oc_kid_merge(sc, at, kid, level, xf) == OC_MERGE_INTO) {
			oc_pend_clear(sc);
			kof_src_unref(kid);
			return 1;
		}
		kof_src_declare_level(kid, level, xf | x0, sc->pend.xf_method ? sc->pend.xf_method : m0);
		KOF_TRACE("[child] push: child %u replaced (level %s), the same %s: the earlier was partial, this is whole\n",
			  (unsigned)at, kof_child_level_name(level),
			  (key >> 62) == 3u ? "layer" : (key >> 62) == 1u ? "entry" : "place");
		kof_src_unref(old);
	}
	sc->child.list[at] = kid;
	sc->child.key[at] = key;
	kid_note_producer(sc, at);
	kid_note_opened_by(sc);
	kid_note_run(sc);
	if (sc->child.derived_by)
		sc->child.derived_by[at] = sc->pend.derived_by;
	if (at == sc->child.n) {
		if (key)
			oc_kid_index_put(sc, at);
		sc->child.n_lvl[level]++;
		sc->child.n++;
		sc->ledger.kids_left--;
	}
	/*
	 * EVERYTHING DECLARED FOR THIS CHILD IS SPENT WITH IT. The label, kind,
	 * entry, language, format, regions and symbols were cleared one by one
	 * above, and the rest - what to do to it (want, xw), who derived it, the
	 * image it becomes (as_*, sections, directories, imports), the watch an
	 * interpreter was armed with - were copied and left standing, against what
	 * the comment on the copy says ("spent here the same way every other pending
	 * claim is"). A second module producing a child in the same turn inherited
	 * the first's emulator request and its `derived_by`, and so was hidden from
	 * the module that should have been offered it. oc_pend_clear is the one list of
	 * what a pending claim is.
	 */
	if (sc->pend.superseded)
		sc->obj.open.superseded = 1;
	oc_pend_clear(sc);
	KOF_TRACE("[child] push: child %u accepted (level %s, xf %x), %u left in the tree's quota\n", (unsigned)at,
		  kof_child_level_name(level), (unsigned)xf, (unsigned)sc->ledger.kids_left);
	return 1;
}

/*
 * Give produced bytes back to the memory ceiling.
 *
 * Hooked to the destruction of every produced source rather than called from the
 * scan loop, so the count falls on every path a child can die on - scanned and
 * released, refused by the child cap, abandoned by an aborted walk - and not only
 * on the one that was remembered.
 *
 * Two spellings because kof_src_on_free takes a void *. Casting this function to
 * that signature and calling through the cast is a call through an incompatible
 * pointer type, which is undefined however reliably it works; a wrapper costs
 * nothing and is simply correct.
 */
void oc_scan_release(struct kof_scanner *sc, uint64_t produced)
{
	const uint64_t back = produced < sc->ledger.resident ? produced : sc->ledger.resident;

	sc->ledger.resident -= back;
	if (sc->eng->budget && back)
		kof_budget_release(sc->eng->budget, back);      /* and to the engine's count it was taken from (MEM-3) */
}

void oc_scan_release_cb(void *sc, uint64_t produced)
{
	oc_scan_release(sc, produced);
}

/*
 * The other two thirds of the residency account, which every allocating path
 * below was spelling out for itself.
 *
 * There were nine copies of the charge and eight of the headroom question, and
 * they had already drifted: one charge forgot the peak entirely, so the figure
 * a caller reads back as "the most this scan ever held" was short by whatever
 * the RAR filter's scratch was. That is the ordinary fate of an invariant
 * written out by hand in nine places - it is not that any copy is hard, it is
 * that nothing makes the ninth one match the other eight.
 *
 * oc_scan_release is the third and already existed; it also SATURATES, which a
 * bare `sc->resident -= n` does not, so routing the uncharges through it means
 * a mispaired release cannot wrap the count to near 2^64 and refuse every
 * allocation for the rest of the scan.
 */
/*
 * THE ROOM IS THE TREE'S CEILING AND THE ENGINE'S CAP, WHICHEVER IS LESS (MEM-3, 2026-12-02; owner: "memory đang fix cứng lượng dùng"). A tree took a
 * fixed share of the engine when it began (128 MiB and its presence table, whatever the file) and its ceiling was divided by the scanners of a
 * parallel walk, so four scanners had 32 MiB each with the engine's cap three quarters unused. Now nothing is reserved: every byte a tree charges
 * is taken from the engine's count at the same moment (oc_scan_charge_) and given back with it (oc_scan_release), and what a tree may take is the
 * smaller of its own ceiling (the host's allowance or 128 MiB: a bound of one tree) and what the engine has left. The cap still bounds the total.
 * A refusal is the ordinary one: Limit, said by the caller.
 */
uint64_t oc_scan_room(const struct kof_scanner *sc)
{
	const uint64_t tree = sc->ledger.resident < sc->ledger.resident_max ? sc->ledger.resident_max - sc->ledger.resident : 0;
	const uint64_t eng = sc->eng->budget ? kof_budget_room(sc->eng->budget) : UINT64_MAX;

	return tree < eng ? tree : eng;
}

int oc_names_take(struct kof_scanner *sc, uint64_t n)
{
	if (sc->ledger.names > sc->ledger.names_max ||
	    n > sc->ledger.names_max - sc->ledger.names)
		return 0;
	sc->ledger.names += n;
	return 1;
}

void oc_names_give(struct kof_scanner *sc, uint64_t n)
{
	sc->ledger.names = n < sc->ledger.names ? sc->ledger.names - n : 0;
}

void oc_names_give_cb(void *sc, uint64_t n)
{
	oc_names_give(sc, n);
}

void oc_scan_charge_(struct kof_scanner *sc, uint64_t n)
{
	/* taken from the engine's count too (MEM-3): the caller asked oc_scan_room first, so a race between scanners passes the cap by one
	 * allocation at most, and the next room question of every scanner answers less */
	if (sc->eng->budget && n && !kof_budget_charge(sc->eng->budget, n)) {
		/* another scanner took the room between this one's question (oc_scan_room) and its charge: the bytes are held, so they are
		 * counted (the engine's count passes the cap by them until they are given back) and the object says a bound fired */
		kof_budget_charge_held(sc->eng->budget, n);
		oc_scan_limit(sc);
	}
	sc->ledger.resident += n;
	if (sc->ledger.resident > sc->st.peak_resident)
		sc->st.peak_resident = sc->ledger.resident;
}

/*
 * WHETHER A MODULE'S BUILD STRING IS A VERSION AND NOTHING ELSE.
 *
 * The packer's NAME is the module's declared content (kof_db_content) and the format is the
 * object's, so a build that carries either one is a second carrier of a fact that already has
 * its own: "ELF:UPX 3.95" was one, and it is how one packer came to have two names ("UPX.ELF"
 * and "Unpack:ELF?UPX"). Refused, whole, when it holds ':' or '?' (the separators of a composed
 * name), a word that is a format's name (kof_format_name over KOF_TARGET_LIST) or the module's
 * own content word. Words are runs between spaces. An empty string is a version of nothing: the
 * object carries none, as it does when the module says nothing.
 */
static int build_is_version(const char *b, const char *content)
{
	const char *w = b;

	if (strpbrk(b, ":?"))
		return 0;
	while (*w) {
		size_t n;

		while (*w == ' ')
			w++;
		n = strcspn(w, " ");
		if (content && strlen(content) == n && !memcmp(w, content, n))
			return 0;
#define BUILD_FMT_WORD(name, val, word, grp) \
		if (sizeof(word) - 1u == n && !memcmp(w, word, n)) \
			return 0;
		KOF_TARGET_LIST(BUILD_FMT_WORD)
#undef BUILD_FMT_WORD
		w += n;
	}
	return 1;
}

/*
 * THE VERSION OF THE PACKER, read from the binary by the module that recognised it - see
 * `packer_build` in kofcontent.h. Held until this module produces something (pend_build), and
 * refused when it is not a version alone (build_is_version): the refusal is traced and the
 * object then carries no version, which is what a module with no version says too.
 */
void oc_rebuild_build(const struct kof_obj_ctx *ctx, const char *build)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	size_t i;

	if (!sc || !build)
		return;
	if (!build_is_version(build, kof_db_content(sc->eng, sc->mod.cur))) {
		KOF_TRACE("[child] build \"%.48s\": refused, a build is the version alone (no ':', '?', format word or the module's name)\n",
			  build);
		sc->obj.open.pend_build[0] = 0;
		return;
	}
	for (i = 0; i + 1u < sizeof sc->obj.open.pend_build && build[i]; i++)
		sc->obj.open.pend_build[i] = build[i];
	sc->obj.open.pend_build[i] = 0;
}

/* What the declared image becomes - see `as_format` in kofsig.h. For KOF_FMT_DECLARED_RAW `base` is the guest address of the child's byte 0 (RAWDUMP-BASE-DROPPED, closed 2026-12-15: it travels in the raw descriptor to ctx->base). The entry is still KOF_NA (RAWDUMP-WALK-SEED). */
void oc_rebuild_as(const struct kof_obj_ctx *ctx, uint8_t fmt,
			uint8_t arch, uint64_t base)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc)
		return;
	if (fmt == KOF_FMT_DECLARED_RAW)
		sc->pend.fmt = fmt;
	sc->pend.as_os = (uint8_t)oc_emu_os_of(ctx);       /* the producer's system is the bytes' (read for a raw child) */
	sc->pend.as_fmt = fmt;
	sc->pend.as_arch = arch;
	sc->pend.as_base = base;
}

void oc_rebuild_supersedes(const struct kof_obj_ctx *ctx)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (sc)
		sc->pend.superseded = 1;        /* committed by oc_kid_push */
}

void oc_rebuild_want(const struct kof_obj_ctx *ctx, uint32_t want,
			 uint32_t level)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!sc)
		return;
	sc->pend.want = want;
	sc->pend.want_level = level;
}

int oc_rebuild_window(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	struct kof_objsrc *kid;
	uint64_t span;

	if (!oc_can_produce(sc))
		return 0;
	/*
	 * THE TREE'S ALLOWANCE OF WINDOWS, charged by the part of the range the object holds
	 * (a size the container states for itself is not a reason to be stopped) - see
	 * kof_scan_ledger.window_left. It is the tree's, not the entry's: past it every later
	 * window is the same bomb, so the walk ends, sticky, and says Limit.
	 */
	span = sc->cur.src ? kof_clip_len(kof_src_buf(sc->cur.src).n, off, len) : 0;
	if (span > sc->ledger.window_left) {
		KOF_TRACE("[child] window off=%llu len=%llu: refused, %llu byte(s) over the tree's window allowance\n",
			  (unsigned long long)off, (unsigned long long)len, (unsigned long long)span);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		oc_pend_clear(sc);
		return 0;
	}
	oc_pend_crc(ctx, off, len, 0);
	sc->pend.xf = sc->pend.xf_method = 0;   /* a window is the parent's own bytes */
	sc->pend.from = off;
	sc->pend.from_set = 1;
	kid = kof_src_window(sc->cur.src, off, len);
	/*
	 * A NULL FOR A RANGE THE OBJECT HOLDS IS THE ALLOCATOR REFUSING, and it is a limit.
	 *
	 * oc_kid_push cannot tell that from kof_src_window turning down a range that is not
	 * in the object - an ordinary answer for a parser's hostile offsets - and says so in
	 * its own note: whoever can tell the two apart reports. This is the one that can, and
	 * it did not: the module's walk ended at the first window the allocator refused (a zip
	 * loop breaks on a window that is not made) and the archive's remaining members were
	 * gone with no word anywhere - found by refusing each allocation of a scan in turn
	 * (tests/unit/view_tables.c).
	 */
	if (!kid && sc->cur.src && kof_clip_len(kof_src_buf(sc->cur.src).n, off, len))
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
	if (kid)
		sc->ledger.window_left -= span;
	return oc_kid_push(sc, kid);
}

/* Move whatever is in memory out to the descriptor, and keep writing there. A failed
 * write drops the object whole (oc_spill_write): the answer is 0 and the sink is empty. */
int oc_sink_spill(struct kof_scanner *sc)
{
	if (sc->sink.fd < 0)
		return 0;
	if (sc->sink.len) {
		if (!oc_spill_write(sc, sc->sink.mem, sc->sink.len))
			return 0;
		sc->sink.spilled += sc->sink.len;
		oc_spill_charge(sc, sc->sink.len);  /* (counted as spilled bytes are: the buffer's capacity goes back below) */
		sc->sink.len = 0;
	}
	if (sc->sink.mem && !sc->sink.fixed) {
		/* the bytes are in the file: the buffer is not held any more (MEM-0: it stayed allocated and charged to the object's end) */
		oc_scan_release(sc, sc->sink.cap);
		free(sc->sink.mem);
		sc->sink.mem = NULL;
		sc->sink.cap = 0;
	}
	return 1;
}

/*
 * The object has outgrown the heap's comfortable size: start spilling it if a file is
 * an option (objctx_spill.c has the flow). 1 = now in a file, 0 = stays in memory under
 * the ceilings, -1 = the attempt failed and the object is gone.
 */
static int sink_begin_spill(struct kof_scanner *sc)
{
	int fd;

	if (!oc_spill_usable(sc))
		return 0;
	fd = oc_spill_open(sc);
	if (fd < 0) {
		KOF_TRACE("[child] spill: could not open a scratch file, staying in memory\n");
		return 0;
	}
	sc->sink.fd = fd;
	if (!oc_sink_spill(sc)) {
		/* oc_spill_write discarded the sink, which closed the descriptor */
		KOF_TRACE("[child] spill: the write failed, the object is gone\n");
		return -1;
	}
	KOF_TRACE("[child] spill: now spilling to a scratch file\n");
	return 1;
}

/*
 * ROOM FOR AN OBJECT WHOSE SIZE IS KNOWN, taken once. The sink grows by doubling, which for
 * a 20 MB view is a 32 MB buffer and a copy at every step; when the object is going to stay
 * in memory (no file is an option) and its size is known, the exact size is taken first.
 * Only for a fresh, growing sink; the ceilings are asked by the emit that follows, as always.
 */
void oc_sink_reserve(struct kof_scanner *sc, uint64_t n)
{
	uint8_t *m;

	if (sc->sink.fixed || sc->sink.fd >= 0 || sc->sink.mem || sc->sink.len ||
	    n <= SINK_SPILL || n > sc->ledger.obj_cap || oc_spill_peek(sc) || n > oc_scan_room(sc))
		return;
	m = malloc((size_t)n);
	if (m) {
		/* THE CAPACITY IS WHAT IS HELD, so it is what is charged (MEM-0, 2026-12-02: the reservation was charged nothing until the bytes
		 * were written into it, 64 MB held unseen while a view was copied in): the writes into it charge nothing more (oc_rebuild_write) */
		sc->sink.mem = m;
		sc->sink.cap = (size_t)n;
		scan_charge(sc, n);
	}
}

/*
 * AN ENTRY MET ITS OWN BOUND - see the note at OC_REFUSE_CUT in objctx_int.h for the rule.
 *
 * Said once per entry: the emit that refuses, the decoder that is told so and the
 * ratio clamp may all arrive here for the same entry. What the sink holds becomes the
 * child (stamped LIMIT when it closes) and is counted in limit_hits; with nothing held
 * there is no child to say it, and the parent reports it as a cut (`cut`, no stop).
 */
void oc_entry_cut(struct kof_scanner *sc)
{
	/* The tree already said it (sticky): nothing more to add about this entry. */
	if (!oc_can_produce(sc) || sc->sink.cut || sc->sink.refuse)
		return;
	if (sc->sink.len + sc->sink.spilled) {
		sc->sink.cut = KOF_BROKEN_LIMIT;
		sc->st.limit_hits++;
	} else {
		oc_scan_limit(sc);
	}
}

/* THE NEXT ENTRY BEGINS: what the last one's cut decided is over. */
void oc_entry_begin(struct kof_scanner *sc)
{
	sc->sink.cut = 0;
	sc->sink.refuse = 0;
}

/*
 * A BUFFER THE ENGINE HAS JUST BUILT, TAKEN AS THE OBJECT INSTEAD OF COPIED INTO IT.
 *
 * The normaliser's view is already one flat buffer of the right size, and emitting it was a copy
 * of it into the sink: the view twice for as long as the copy took, and the memcpy besides.
 * When the object will stay in memory (a file is not an option, or it is small) and the same
 * ceilings oc_rebuild_write applies allow it, the sink takes the buffer itself. 1 when taken - the caller
 * no longer owns `mem` and must not free it, and what it had charged for it is its to give back;
 * 0 when not, and then nothing has changed: the caller emits as before.
 */
int oc_sink_adopt(struct kof_scanner *sc, uint8_t *mem, size_t cap, size_t n, uint64_t held)
{
	/* `held`: what the caller has charged for `mem` already. It moves with the buffer, so the room asked for is the capacity less that (MEM-1,
	 * 2026-12-02: the buffer's own charge was counted against it, so a view over half the room was refused and copied, twice its size held) */
	const uint64_t more = cap > held ? cap - held : 0u;

	if (!oc_can_produce(sc) || sc->sink.fixed || sc->sink.fd >= 0 || sc->sink.mem ||
	    sc->sink.len || sc->sink.spilled || !n || n > cap)
		return 0;
	if (n > sc->ledger.budget || n > sc->ledger.obj_cap || more > oc_scan_room(sc))
		return 0;
	/* past the spill point a file, where one may be made, holds it (the emit path spills it); where none may, it stays here and the
	 * reason is counted as the emit path counts it (oc_spill_usable: spill_unavailable / small / ram - suite_decomp_faults pins it) */
	if (n > SINK_SPILL && oc_spill_usable(sc))
		return 0;
	sc->sink.mem = mem;
	sc->sink.cap = cap;
	sc->sink.len = n;
	sc->ledger.budget -= n;
	scan_charge(sc, more);          /* the sink holds the capacity: the caller's charge and this are it (the caller gives its own back to the sink) */
	return 1;
}

/*
 * Bytes that did not exist before.
 *
 * The budget is charged HERE, at the write, and that placement is the whole point.
 * Checking a size after decompressing means the memory has already been spent, and
 * a declared size cannot be checked instead because the file declares it. A module
 * has no way to produce output except through this call, so it has no way to
 * produce output without spending budget - the same reason the bounds check on
 * find_str_at lives in the host.
 */
void oc_rebuild_mark(struct kof_scanner *sc, uint32_t xf, uint32_t method, const uint64_t *from)
{
	sc->sink.xf |= xf;
	if (method)
		sc->sink.xf_method = method;
	if (from && !sc->sink.from_set) {
		sc->sink.from = *from;
		sc->sink.from_set = 1;
	}
}

int oc_rebuild_write_slot(const struct kof_obj_ctx *ctx, const void *bytes, uint32_t n)
{
	oc_rebuild_mark(kof_scan_of(ctx), KOF_XF_WRITTEN, 0, NULL);
	return oc_rebuild_write(ctx, bytes, n);
}

int oc_rebuild_write(const struct kof_obj_ctx *ctx, const void *bytes, uint32_t n)
{
	struct kof_scanner *sc = kof_scan_of(ctx);

	if (!oc_can_produce(sc) || sc->sink.refuse)
		return 0;
	if (n == 0)
		return 1;
	/*
	 * A FIXED SINK IS WRITTEN AT A CURSOR, NOT APPENDED TO.
	 *
	 * The extent is already the right size - it is a copy of the parent, or
	 * an image laid out from declared sections - so an emit places bytes
	 * rather than growing anything, and running past the end is a refusal
	 * and not a reallocation.
	 *
	 * This is what lets a decompressor write into a section. oc_unpack and
	 * every decoder behind it hand their output to oc_rebuild_write; moving the
	 * cursor with kof_rebuild_at is the whole of "decompress to this address",
	 * and no decoder has to know it happened.
	 */
	if (sc->sink.fixed) {
		/*
		 * BOUNDED BY WHAT WAS ALLOCATED, NOT BY WHAT IS CURRENTLY IN
		 * USE, and the two stopped being the same when
		 * layout_of_produced started cutting.
		 *
		 * The extent is the span the module declared and it does not
		 * move. `sink_len` is how much of it counts as the child, and
		 * layout_of_produced lowers it to where the image's own header
		 * says the image ends. A module that then folds something in
		 * BEHIND the image - emu_harvest.h does, with the pages a run
		 * wrote outside it - is writing inside the extent it paid for
		 * and must not be refused for it. Measured: bounded by
		 * sink_len, every surplus page of 007 Spy.exe was refused at
		 * the first byte and the child came out with the image alone.
		 */
		if (sc->sink.at > sc->sink.cap ||
		    n > sc->sink.cap - sc->sink.at)
			return 0;
		memcpy(sc->sink.mem + sc->sink.at, bytes, n);
		sc->sink.at += n;
		if (sc->sink.at > sc->sink.len)
			sc->sink.len = sc->sink.at;
		return 1;
	}
	/* A length out of a file, refused before it is used to read anything. */
	if (n > EMIT_MAX) {
		KOF_TRACE("[child] emit: refused, %u byte(s) over EMIT_MAX\n", (unsigned)n);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	/* Total work over the whole tree: the bomb defence. Cuts rather than
	 * discards, for the same reason the memory ceiling does - what has already
	 * been decompressed is a real prefix and is worth scanning. */
	if (n > sc->ledger.budget) {
		KOF_TRACE("[child] emit: cut, %u byte(s) over the tree's produced-bytes budget (%llu left)\n",
			  (unsigned)n, (unsigned long long)sc->ledger.budget);
		oc_rebuild_done(ctx);
		oc_scan_broken(sc, KOF_BROKEN_LIMIT);
		return 0;
	}
	/*
	 * Memory right now: the hard one. Everything produced and still alive,
	 * including what has been written to a temporary file, because that file is
	 * very often on tmpfs and is memory there.
	 *
	 * Hitting it CUTS rather than discards. What has been decompressed so far is
	 * a real prefix of a real object and is worth scanning; throwing it away to
	 * refuse the next byte would mean a container slightly over the ceiling
	 * yielded nothing at all, which is the worst of both - the work was done and
	 * the answer was dropped. So the part in hand is closed as a child, and the
	 * object is marked as not fully examined.
	 *
	 * Residency does not fall here. These children are still pending, and only
	 * come off the count once the walk has scanned and released each of them -
	 * by which time this module has returned. That is the whole reason a cut is
	 * the right answer and "wait for room" is not.
	 */
	/*
	 * Two ceilings, one action. The object cap says this object has enough of
	 * the entry to be worth scanning; the resident ceiling says there is no
	 * memory to hold more of it. Either way what is in hand is closed as a
	 * child and the module is told no.
	 *
	 * Telling it matters: a decompressor that gets a zero stops working on this
	 * entry and moves to the next one, which is what should happen. A module
	 * that ignores the answer and emits again simply gets another zero - the
	 * sink is empty by then, and oc_rebuild_done makes no child out of nothing.
	 */
	/*
	 * BY SUBTRACTION, because `n` crosses the module ABI.
	 *
	 * sink_len and sink_spilled are the host's own and stay under obj_cap,
	 * but `n` is a length a module passed in, and the sum of three size_t
	 * is the one part of this test that a single bogus length can turn
	 * from a refusal into a pass.
	 */
	{
		int over_obj = sc->sink.len + sc->sink.spilled > sc->ledger.obj_cap ||
			       n > sc->ledger.obj_cap - (sc->sink.len + sc->sink.spilled);
		/* in the host's file the bound is its disk account, not memory (FIX-MEM 4) */
		int over_res = sc->sink.fd >= 0 && sc->spill.hosted ? n > oc_spill_room(sc) : n > oc_scan_room(sc);

		if (over_obj || over_res) {
			/* In memory because no file was an option: the ceiling is the answer
			 * (the object cap too: tests/unit/mem_spill.c pins the count for it). */
			if (sc->sink.fd < 0 && sc->sink.len + n > SINK_SPILL && !oc_spill_peek(sc)) {
				sc->st.spill_ceiling++;
				/* counted in limit_hits too: an entry was refused. The object cap's
				 * entry is counted by oc_entry_cut and says so on its own child. */
				if (over_res)
					oc_scan_limit(sc);
			}
			/*
			 * THE OBJECT CAP IS THIS ENTRY'S BOUND; THE RESIDENT CEILING IS THE
			 * TREE'S. Memory that is full is full for the entry after this one
			 * too (its siblings are still pending), so that one ends the walk -
			 * sticky, as before. The object cap says only that this entry is
			 * bigger than one object may be: it is cut, carries LIMIT itself, and
			 * the module is told no for the REST OF THIS ENTRY (the latch in
			 * oc_entry_cut_close), not for the next one. It was one sticky stop
			 * for both, and the 91 MB member of an 84 MB archive ended the walk
			 * with the 700 entries after it unopened.
			 */
			if (over_res) {
				KOF_TRACE("[child] emit: cut, over the tree's resident ceiling - the walk stops\n");
				oc_rebuild_done(ctx);
				oc_scan_broken(sc, KOF_BROKEN_LIMIT);
			} else {
				KOF_TRACE("[child] emit: cut, over this entry's object cap - the rest of this entry is refused\n");
				oc_entry_cut_close(ctx);
			}
			return 0;
		}
	}
	if (sc->sink.fd < 0 && sc->sink.len + n > SINK_SPILL &&
	    sink_begin_spill(sc) < 0)
		return 0;       /* dropped, and said (broken, spill_full) */
	if (sc->sink.fd >= 0) {
		/* A short write is almost always a full disk. The object is dropped, not
		 * kept as a prefix that would read as the file: oc_spill_write says so. */
		if (!oc_spill_write(sc, bytes, n))
			return 0;
		sc->sink.spilled += n;
	} else {
		if (sc->sink.len > sc->sink.cap ||
		    n > sc->sink.cap - sc->sink.len) {
			size_t nc = sc->sink.cap ? sc->sink.cap : 4096;
			uint8_t *nb;

			while (nc < sc->sink.len + n) {
				if (nc > (size_t)-1 / 2u) {
					oc_scan_broken(sc, KOF_BROKEN_LIMIT);
					return 0;
				}
				nc *= 2;
			}
			/* the capacity is what is held, asked before it is taken (MEM-0) */
			if (nc - sc->sink.cap > oc_scan_room(sc)) {
				oc_scan_broken(sc, KOF_BROKEN_LIMIT);
				return 0;
			}
			nb = realloc(sc->sink.mem, nc);
			if (!nb) {
				oc_scan_broken(sc, KOF_BROKEN_LIMIT);
				return 0;
			}
			scan_charge(sc, nc - sc->sink.cap);
			sc->sink.mem = nb;
			sc->sink.cap = nc;
		}
		memcpy(sc->sink.mem + sc->sink.len, bytes, n);
		sc->sink.len += n;
		sc->ledger.budget -= n;
		return 1;       /* (charged as capacity, above) */
	}

	/*
	 * Charged only now, with the bytes actually stored.
	 *
	 * Charging before the write left the count standing when the write failed,
	 * and the ceiling shrank a little for every failure - a limit that tightens
	 * itself over a long scan is a limit nobody can predict.
	 */
	sc->ledger.budget -= n;
	oc_spill_charge(sc, n);

	return 1;
}

/*
 * A whole buffer through oc_rebuild_write, which takes a uint32 and refuses more than
 * EMIT_MAX at a time.
 *
 * This loop was written out five times - after a buffered decode, after a text
 * coding, after a BCJ2 folder, after a STORED join, and for an emulator image -
 * and three of the five spelled the chunk as a bare `1u << 20` rather than as
 * EMIT_MAX. They are the same number today; nothing made them stay that way,
 * and a change to EMIT_MAX would have moved two of the five.
 *
 * Answers HOW MUCH the sink took, because that is what every caller went on to
 * report: a short count is the sink refusing, which is a real and expected
 * answer here - the budget, the object cap and the resident ceiling all arrive
 * as one.
 */
uint64_t oc_rebuild_write_all(const struct kof_obj_ctx *ctx, const uint8_t *p,
			 uint64_t n)
{
	uint64_t at = 0;

	while (at < n) {
		uint64_t chunk = n - at;

		if (chunk > EMIT_MAX)
			chunk = EMIT_MAX;
		if (!oc_rebuild_write(ctx, p + at, (uint32_t)chunk))
			break;
		at += chunk;
	}
	return at;
}
