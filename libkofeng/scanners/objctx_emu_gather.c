/*
 * objctx_emu_gather.c - what a run produced, gathered into one image and the regions beside it: the
 * image builders, the written-memory pass and oc_emu_gather. Split from objctx_emu.c;
 * the text is unchanged.
 */

#define _GNU_SOURCE

#include "../kofcore/kofdebug.h"
#include "objctx_int.h"
#include <kofmod/elf.h>
#include <kofmod/pe.h>
#include <genotype/image/elf_rebuild.h>
#include "../analyzers/genome_obj.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * IS THIS IMAGE ANYTHING THE RUN ACTUALLY MADE?
 *
 * A stub copies itself before it unpacks - UPX maps its own file, relocates
 * into the copy and mprotects it executable - and that copy trips the same
 * "memory made executable" test the payload does. Measured over the malware
 * corpus: of 15 objects that reached the instruction ceiling, every single one
 * handed back exactly one image, and every one of those was the UPX stub,
 * recognisable by the strings it carries about /proc/self/exe. Those bytes are
 * already in the object, which is already being scanned, so a child made of
 * them can find nothing that was not going to be found anyway - and it puts a
 * node in the tree that a person then has to work out is not the payload.
 *
 * Decided by asking whether the content is ALREADY IN THE FILE, which is the
 * general form of the question and holds for any self-copying stub rather than
 * for UPX in particular. Three probes rather than one because a decompressed
 * payload can easily repeat one short run of the file it came from; all three
 * matching means this is a copy. Zero-filled probes are skipped - they say
 * nothing about origin - and an image with nothing but those is not worth
 * emitting either.
 *
 * The search is the engine's own, over the object's own match context, so this
 * costs what a signature costs and behaves the same way.
 */
#define NOVEL_PROBE  32u
#define NOVEL_TRIES  16u

/* An assembled image is worth a scan of its own when the run changed more than
 * one part in this many of what it started from. See where it is used. */
#define IMG_DIFF_DEN 64u
/* The import trace's own allowance on one image: 64 redirected slots at the dumper's 500,000 a slot. */
#define EMU_TRACE_OWN (32ull << 20)

static int emu_novel(const struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	unsigned k, tried = 0, found = 0;

	if (n < NOVEL_PROBE)
		return 0;
	for (k = 1; k <= NOVEL_TRIES; k++) {
		uint64_t at = (n - NOVEL_PROBE) * k / (NOVEL_TRIES + 1u);
		unsigned j;

		for (j = 0; j < NOVEL_PROBE; j++)
			if (p[at + j])
				break;
		if (j == NOVEL_PROBE)
			continue;               /* all zeroes: says nothing */
		tried++;
		if (kof_match_in(&sc->match.m, 0, ctx->obj_size, p + at, NOVEL_PROBE,
				 KOF_CASE_EXACT, KOF_WORD_SUBSTRING))
			found++;
	}
	/*
	 * Nothing but zeroes is not a payload either.
	 *
	 * A MAJORITY rather than all of them, and that is the whole reason this
	 * is a proportion instead of a search. The stub's copy of itself is not
	 * byte-identical to the file - it relocates into the copy before it
	 * runs there - so asking whether any one run of bytes is present
	 * answered "new" for most probes and let all fifteen through. What
	 * separates the two cases is how MUCH of the image the file already
	 * contains: a relocated stub is nearly all of it, a decompressed
	 * payload is almost none.
	 */
	return tried && found * 2u < tried;
}

/* Read the emulated address space for the rebuilder, which knows nothing about
 * emulators and asks only for bytes at an address. */
static int emu_rd(void *user, uint64_t va, void *dst, uint32_t n)
{
	return kgenome_emu_read(user, va, dst, n);
}


/*
 * THE SAME PAGES, GATHERED TWICE.
 *
 * A guest may make one range executable more than once - PECompact's stub
 * mprotects its scratch area on every pass - and each call leaves a snapshot.
 * Two snapshots of the same address whose bytes are also the same are one fact
 * reported twice, and handing both over produced two sections with the same
 * name and the same content in the child: `.e020000` twice, 8192 bytes each,
 * on 007 Spy.exe.
 *
 * ONLY WHEN THE BYTES MATCH TOO. The same address with DIFFERENT content is two
 * facts - the page before a decode and after it - and dropping the second would
 * be dropping the result.
 *
 * Here and not in emu_harvest.h: this is the gathering saying the same thing
 * twice, not a module deciding what a page means.
 */
static int emu_dup(const struct emu_extra *ex, uint32_t n_ex, uint64_t va,
		   const uint8_t *p, uint64_t n)
{
	uint32_t i;

	for (i = 0; i < n_ex; i++)
		if (ex[i].va == va && ex[i].n == n &&
		    memcmp(ex[i].p, p, (size_t)n) == 0)
			return 1;
	return 0;
}

/*
 * What the gathering of one run holds from step to step: the one image the run
 * produced (if it did), the range of addresses that image accounts for, and the
 * extra regions collected beside it. Each step reads what the one before left.
 */
struct emu_gather {
	const uint8_t *img_p;
	uint64_t img_n, img_va;
	uint64_t built_lo, built_hi;
	struct emu_extra ex[EMU_EXTRA_MAX];
	uint32_t n_ex;
	int built, any;
};

/* The diagnostics of a stopped run, for a build that asked for them. */
static void emu_trace_stop(struct kgenome_emu *e,
			   const struct kgenome_emu_unp_report *rep)
{
	/*
	 * WHERE THE RUN STOPPED, ON REQUEST.
	 *
	 * emu.h says of the stop reasons that they "are the map of what to
	 * implement next", and until this existed there was no way to read the
	 * map: every one of them arrived in a struct that nothing printed, so a
	 * run that got nowhere and a run that got 48 million instructions in
	 * and stopped on one missing instruction looked identical from outside
	 * - both were "emu recovered nothing".
	 *
	 * Two of this engine's gaps were found with exactly this in one
	 * sitting: PUSHFQ, which four protected samples reached after 22 to 48
	 * million instructions of real work, and the thread block, which they
	 * reached immediately after.
	 *
	 * Off unless the build asked for it - see kofdebug.h.
	 */
	if (KOF_TRACING && e) {
		uint32_t xr = 0, xt = 0, xv = 0;

		uint64_t tr[256];
		unsigned nt, ti;

		kgenome_emu_exc_counts(e, &xr, &xt, &xv);
		if (KOF_TRACING) {
			unsigned mi;

			fprintf(stderr, "[emu] module reads:");
			for (mi = 0; mi < kgenome_emu_win_mod_count(); mi++)
				fprintf(stderr, " %s=%llu",
					kgenome_emu_win_mod_name(mi),
					(unsigned long long)
						kgenome_emu_mod_reads(e, mi));
			fprintf(stderr, "\n");
		}
		/*
		 * The registers at the stop. A VM's context pointer is a
		 * register, and "it read zero from [rbp+0x170]" means nothing
		 * until rbp is known - it decides whether the guest is reading
		 * a structure this environment failed to build or one it was
		 * pointed at by mistake.
		 */
		{
			static const char *const rn[16] = {
				"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
				"r8","r9","r10","r11","r12","r13","r14","r15"
			};
			unsigned ri;

			fprintf(stderr, "[emu] regs:");
			for (ri = 0; ri < 16u; ri++)
				fprintf(stderr, "%s %s=%#llx",
					(ri % 4u) ? "" : "\n     ", rn[ri],
					(unsigned long long)
						kgenome_emu_get_reg(e, ri));
			fprintf(stderr, "\n");
		}
		{
			uint64_t hi2 = 0, hr = 0;

			kgenome_emu_first_hop(e, &hi2, &hr);
			fprintf(stderr, "[emu] first hop at insn=%llu rip=%#llx\n",
				(unsigned long long)hi2,
				(unsigned long long)hr);
		}
		nt = kgenome_emu_trace(e, tr, 256u);
		fprintf(stderr, "[emu] last rips:");
		for (ti = 0; ti < nt; ti++)
			fprintf(stderr, " %#llx", (unsigned long long)tr[ti]);
		fprintf(stderr, "\n");
		fprintf(stderr, "[emu] exc raised=%u taken=%u veh=%u "
			"null-calls=%u unhandled=%u\n", xr, xt, xv,
			kgenome_emu_null_calls(e), kgenome_emu_unhandled(e));
		fprintf(stderr, "[emu] null-reads=%u idle-max=%llu decrypt=%d\n",
			kgenome_emu_null_reads(e),
			(unsigned long long)kgenome_emu_idle_max(e),
			kgenome_emu_write_seen(e));
	}
	/* A diagnostic: a build choice, like the block above - see CLAUDE.md 1. */
	if (KOF_TRACING && e && kgenome_emu_itrace_count(e)) {
		static const char *const rn[16] = {
			"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
			"r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
		};
		unsigned have = kgenome_emu_itrace_count(e), k, g;

		for (k = 0; k < have; k++) {
			uint64_t at = 0;
			const char *tx = NULL;
			const uint64_t *gp = NULL;

			if (!kgenome_emu_itrace_get(e, k, &at, &tx, &gp))
				break;
			fprintf(stderr, "[ins] %#018llx  %-40s",
				(unsigned long long)at, tx ? tx : "");
			for (g = 0; g < 16u; g++)
				fprintf(stderr, " %s=%llx", rn[g],
					(unsigned long long)(gp ? gp[g] : 0));
			fprintf(stderr, "\n");
		}
	}
	if (KOF_TRACING) {
		/* what counted delay loops would have run: not in insn, not charged (emu_loop.c) */
		uint32_t dl = 0;
		uint64_t ff = kgenome_emu_skipped_insn(e, &dl);

		KOF_TRACE("[emu] why=%d stop=%d insn=%llu skipped=%llu in %u loop(s) entry=%#llx "
				"images=%u written=%u returned=%d improvised=%d "
				"detail=%s refused=%s unmodelled=%u\n",
				(int)rep->why, (int)rep->stop,
				(unsigned long long)rep->insn, (unsigned long long)ff, dl,
				(unsigned long long)rep->entry, rep->images, rep->written,
				rep->returned, rep->improvised,
				rep->detail ? rep->detail : "-",
				kgenome_emu_unp_refused_name(rep->refused), rep->unmodelled);
	}
}

/*
 * WHAT THE RUN DID TO THE OBJECT'S CIPHERTEXT (THM-10), compared once, here, where the object's bytes,
 * its section table and the assembled image are all at hand.
 *
 * The object carries the ranges that are still ciphertext (kof_src_cipher_of: a module's
 * KOF_SECF_CIPHERTEXT sections, or what an earlier run left). Each is walked a page at a time through the
 * object's own section table to the RVA the image holds it at: a page whose bytes the run CHANGED was
 * decrypted (counted in sc->emu.cipher_done), a page that is still the same bytes is still ciphertext
 * (kept in sc->emu.cipher, image offsets, coalesced), and a page that is all zero in the object was never
 * ciphertext (the tail of a section past its file bytes). Measured on the Themida samples (base build,
 * dumps of //0 against //0//0): fis 528 of 528 non-zero pages changed, vdr 177 of 177, kiskis 978 of 978,
 * none unchanged. Identity and not entropy, because a decrypted .NET assembly with a packed resource is
 * still 8.00 bits a byte (kiskis .text) and is not ciphertext any more.
 *
 * A page the image does not hold (past its end) is neither: it stays the object's and is not counted. A
 * table that cannot grow ends the walk with what it has, said (oc_scan_limit): the child then holds more
 * ciphertext than it is told, and the cut says the answer is not whole.
 */
static void emu_cipher_left(struct kof_scanner *sc, const struct kgenome_pe_info *pi, kof_buf b,
			    const uint8_t *img, uint64_t img_n)
{
	uint32_t nr = 0, r, cap = 0;
	const struct kof_range *cr = kof_src_cipher_of(sc->cur.src, &nr);
	struct kof_range *out = NULL;
	uint32_t n_out = 0;
	uint64_t done = 0;

	free(sc->emu.cipher);
	sc->emu.cipher = NULL;
	sc->emu.n_cipher = 0;
	sc->emu.cipher_done = 0;
	if (!cr || !nr || !img)
		return;
	for (r = 0; r < nr; r++) {
		uint64_t o, end = cr[r].off + cr[r].len;

		if (end < cr[r].off || end > b.n)
			end = b.n;
		for (o = cr[r].off; o < end; o += KGENOME_EMU_PAGE) {
			const uint64_t k = end - o < KGENOME_EMU_PAGE ? end - o : KGENOME_EMU_PAGE;
			uint64_t rva = 0, q;
			uint32_t si;
			int found = 0, zero = 1;

			for (si = 0; si < pi->sec_count && si < KGENOME_PE_MAX_SECTIONS; si++) {
				const struct kgenome_pe_sec *ps = &pi->sec[si];

				if (o >= ps->file_off && o - ps->file_off < ps->file_size) {
					rva = ps->mem_rva + (o - ps->file_off);
					found = 1;
					break;
				}
			}
			if (!found || rva >= img_n || k > img_n - rva)
				continue;
			for (q = 0; q < k && zero; q++)
				zero = b.p[o + q] == 0;
			if (zero)
				continue;
			if (memcmp(b.p + o, img + rva, (size_t)k)) {
				done += k;
				continue;
			}
			if (n_out && out[n_out - 1u].off + out[n_out - 1u].len == rva) {
				out[n_out - 1u].len += k;
				continue;
			}
			if (n_out == cap) {
				uint32_t m = cap ? cap * 2u : 8u;
				struct kof_range *t = realloc(out, (size_t)m * sizeof *t);

				if (!t) {
					oc_scan_limit(sc);
					goto stop;
				}
				out = t;
				cap = m;
			}
			out[n_out].off = rva;
			out[n_out].len = k;
			n_out++;
		}
	}
stop:
	sc->emu.cipher = out;
	sc->emu.n_cipher = n_out;
	sc->emu.cipher_done = done;
	KOF_TRACE("[img] ciphertext: %u range(s) of the object, %llu byte(s) changed by the run, %u range(s) still the same bytes\n",
		  (unsigned)nr, (unsigned long long)done, (unsigned)n_out);
}

/*
 * The whole PE image, when the run put the sections back where they belong and
 * changed enough of them to be worth handing over.
 */
static void emu_gather_pe_image(const struct kof_obj_ctx *ctx,
				struct kof_scanner *sc, struct kgenome_emu *e,
				kof_buf b, struct emu_gather *g)
{
	uint8_t *whole = NULL;
	uint64_t wlen = 0;
	const struct kgenome_pe_info *pi = kof_pe(ctx);

	/*
	 * THE IMPORT TRACE'S INSTRUCTIONS ARE THE TREE'S (rule 4): the rebuild runs each slot a protector
	 * redirected to its library on this machine (emu_unpack_pe_dump.c, iat_trace), inside the ceiling set
	 * here - EMU_TRACE_OWN or what the tree has left, the smaller - and what it ran is charged back after.
	 * Nothing left: no slot is traced, and the rebuild counts the slots it could not take (its [iat] line).
	 */
	const uint64_t at0 = kgenome_emu_insn_count(e);
	const uint64_t grant = sc->ledger.emu_insn_left < EMU_TRACE_OWN ? sc->ledger.emu_insn_left : EMU_TRACE_OWN;
	int ok;

	kgenome_emu_limit_insn(e, at0 + grant);
	ok = pi && pi->valid &&
	     kgenome_emu_unp_pe_image(e, pi, pi->image_base, sc->ledger.obj_cap, &whole, &wlen);
	{
		const uint64_t ran = kgenome_emu_insn_count(e) - at0;

		oc_emu_charge(sc, ran);
		sc->obj.emu.spent += ran;
	}

	if (ok) {
		/*
		 * THE TEST FOR THIS PRODUCT IS "DID THE RUN CHANGE IT",
		 * NOT "IS IT NEW".
		 *
		 * emu_novel asks whether a majority of an image is
		 * already in the parent, which is the right question
		 * about a region a stub mapped - a relocated copy of
		 * itself is nearly all parent, a decompressed payload
		 * is almost none. It is the WRONG question about this
		 * one: an image decrypted in place IS the parent
		 * everywhere the packer left alone. Measured on an
		 * MPRESS sample, 1.2 MB of ciphertext inside 8 MB of
		 * ordinary code - so fourteen of fifteen probes hit and
		 * the decrypted image was thrown away.
		 *
		 * What separates a run that produced something from one
		 * that did not is whether it WROTE inside the image.
		 * The stack and the host's exception scratch are not
		 * the image and are excluded by range, exactly as the
		 * written-memory harvest below excludes them.
		 */
		uint64_t diff = 0, seen = 0;
		uint32_t si;
		int changed;

		/*
		 * HOW MUCH, counted against the file this run started
		 * from, section by section - raw offset in the file
		 * against virtual address in the image, which is the
		 * only pairing that means anything.
		 *
		 * Measured, the threshold is the whole point. An MPRESS
		 * run changes 2112 bytes of an 8245248 byte image and a
		 * Themida one 2565 of 5910528 - import thunks and a few
		 * patched sites - so handing the image over costs eight
		 * megabytes of scan for two kilobytes of new content,
		 * and the same rules run over the same bytes twice. A
		 * loader that actually decrypted its sections changes
		 * them by percent, not by thousandths.
		 */
		for (si = 0; si < pi->sec_count &&
			     si < KGENOME_PE_MAX_SECTIONS; si++) {
			const struct kgenome_pe_sec *ps = &pi->sec[si];
			uint64_t n = ps->file_size, q;

			if (!n || ps->file_off >= b.n ||
			    ps->mem_rva >= wlen)
				continue;
			if (n > b.n - ps->file_off)
				n = b.n - ps->file_off;
			if (n > wlen - ps->mem_rva)
				n = wlen - ps->mem_rva;
			seen += n;
			for (q = 0; q < n; q++)
				if (b.p[ps->file_off + q] !=
				    whole[ps->mem_rva + q])
					diff++;
		}
		changed = seen && diff * IMG_DIFF_DEN > seen;
		/*
		 * ROUTINE V2 (a forced PE that handed over into its own layout): any byte it wrote in the image - also where the file
		 * has none (a section of raw size 0, which the comparison above cannot see) - and each such byte is the END
		 * state: an older copy laid at a section start by the dump must not stand (F5, test case 7).
		 */
		if (kof_emu_stance_only(sc->obj.emu.stance)) {
			uint64_t wit = 0, rva, rn;
			const uint8_t *rb;
			uint32_t lab;

			changed = diff > 0;
			while (kgenome_emu_next_wrange(e, &wit, &rva, &rb, &rn, &lab)) {
				if (!lab || lab > sc->emu.v2.n_layout || rva < pi->image_base || rva - pi->image_base >= wlen)
					continue;
				rva -= pi->image_base;
				if (rn > wlen - rva)
					rn = wlen - rva;
				if (memcmp(whole + rva, rb, (size_t)rn)) {
					memcpy(whole + rva, rb, (size_t)rn);   /* the end state, over an older copy */
					sc->st.emu_rebuild_copied += rn;
				}
				changed = 1;
			}
		}
		KOF_TRACE("[img] len=%llu diff=%llu/%llu "
				"changed=%d\n",
				(unsigned long long)wlen,
				(unsigned long long)diff,
				(unsigned long long)seen, changed);
		if (changed) {
			/* Recorded, not handed over: what this is, is
			 * the unpack module's to say. The buffer is
			 * the engine's and is held until the module
			 * that asked for the run returns. */
			free(sc->emu.own);
			sc->emu.own = whole;
			g->img_p = whole;
			g->img_n = wlen;
			g->img_va = pi->image_base;
			whole = NULL;
			g->built = 1;
			/*
			 * AND THE REGIONS IT ACCOUNTS FOR ARE SPENT.
			 * Every section of the assembled file lies in
			 * [base, base + SizeOfImage), so that range is
			 * what the snapshot loop below must skip -
			 * otherwise the same bytes are handed over
			 * twice, once as a file with a section table
			 * and once as a formatless region. Measured on
			 * a PECompact2 sample: 14.81 MB against 8.66,
			 * the difference being its .text a second
			 * time. Allocations the run made elsewhere are
			 * outside the range and still come back.
			 */
			g->built_lo = pi->image_base;
			g->built_hi = pi->image_base + g->img_n;
			emu_cipher_left(sc, pi, b, g->img_p, g->img_n);
			/*
			 * TODO(owner): the loader's own sections are scanned twice. The image is every section of the
			 * object, and a protector's loader sections come back byte for byte the object's: measured
			 * (base dumps, //0 against //0//0), .boot 0 of 1069 pages changed on fis, 0 of 341 on vdr;
			 * .themida 199 of 1650 and 18 of 850. Every stage of the child (and of its normalised view)
			 * reads them again; on fis with the release database the whole child costs 0.45 s of 14.6
			 * (the run on //0 is 14.1). Default (built): KEEP them - the image is the image, and dropping
			 * a section is the owner's decision. Making it once without dropping needs a per-object
			 * carrier "these ranges are the parent's bytes, already read" that every byte-reading stage
			 * honours (the sweep, the module searches, the diagnose walk, the view): not built.
			 */
		}
		free(whole);
	}
}

/*
 * The first snapshot that is a program: an ELF rebuilt into a file, or a PE the
 * run built in one region. One per run.
 */
static void emu_gather_header_image(const struct kof_obj_ctx *ctx,
				    struct kof_scanner *sc, struct kgenome_emu *e,
				    int is_pe, struct emu_gather *g)
{
	uint32_t it;
	uint64_t va, len;
	const uint8_t *bytes;

	for (it = 0; kgenome_emu_next_snapshot(e, &it, &va, &bytes, &len); ) {
		uint8_t *file = NULL;
		uint64_t flen = 0;

		if (is_pe) {
			/*
			 * THE PE HALF REBUILDS FROM THE REGION, not through a
			 * reader, and the difference is not a shortcut.
			 *
			 * kgenome_elf_rebuild walks a guest's segments by
			 * ADDRESS because an ELF image is several mappings
			 * that a stub placed itself - it has to be able to
			 * reach across them. A PE that a stub built is one
			 * contiguous image at one base, because that is the
			 * only shape the Windows loader takes and a packer
			 * reproducing it has no reason to scatter it. So the
			 * region IS the image, and kof_pe_rebuild - which
			 * already serves the in-memory path above - takes it
			 * as it stands.
			 *
			 * An image genuinely spread over several regions is
			 * not rebuilt and falls through to being handed over
			 * as raw bytes, which is what happened to every
			 * snapshot before any of this existed.
			 */
			if (len < 2 || bytes[0] != 'M' || bytes[1] != 'Z')
				continue;
			/*
			 * DECLARED, NOT REBUILT INTO A SECOND BUFFER.
			 *
			 * kof_pe_rebuild used to be called here: it hunted for
			 * the header, allocated an image-sized buffer and
			 * copied every section into it so the engine could
			 * parse the result back. The run already put those
			 * bytes at their addresses - the region IS the image -
			 * so the copy recovered nothing that was not already
			 * there.
			 *
			 * Now the region is taken as the child and the layout
			 * is read out of the header inside it. Same source,
			 * one buffer, and the sections arrive with an origin
			 * that says a run recovered them.
			 */
			if (!emu_novel(ctx, bytes, len))
				continue;
			g->img_p = bytes;
			g->img_n = len;
			g->img_va = va;
			g->built = 1;
			g->built_lo = va;
			g->built_hi = va + len;
			break;
		} else {
			if (len < 4 || memcmp(bytes, "\177ELF", 4))
				continue;
			/* KNOWN DEFECT AUD-REBUILD-LEDGER (2026-12-10, R) [sev M]: the rebuilt ELF is allocated by the lib (up to sc->ledger.obj_cap, the object's cap and not what the ledger has left) and charged only afterwards, in emu_gather_charge.
			 * Trigger: an emulated ELF whose segments describe a file larger than the room. Effect: the allocation happens before the ledger is asked (peak above the cap until the charge, or a refusal after the memory is taken).
			 * Reproducer: none. Fix: ask kof_budget_ask first and pass the smaller of the two as `cap`, or give the lib the engine's allocator (see AUD-REBUILD-STATUS2). */
			if (!kgenome_elf_rebuild(va, emu_rd, e, sc->ledger.obj_cap,
					     &file, &flen, &g->built_lo,
					     &g->built_hi))
				continue;
		}
		/*
		 * `built` MEANS A CHILD WAS PRODUCED, not that a header was
		 * found.
		 *
		 * It is what `any` starts from, and `any` is what decides
		 * whether the written-memory fallback runs at all. Set here
		 * unconditionally, a rebuild whose image emu_novel then
		 * recognised as the stub's own copy of itself produced NOTHING
		 * and still turned the fallback off - so a stub that maps a
		 * copy of its own file, decrypts its payload into ordinary
		 * written memory and never calls mprotect on it came back with
		 * no children at all, and the reason was the copy.
		 *
		 * built_lo/built_hi are still set either way, and must be:
		 * they keep the snapshot loop below from handing those same
		 * bytes over raw. That is a different question from whether
		 * anything was produced.
		 */
		if (emu_novel(ctx, file, flen)) {
			free(sc->emu.own);
			sc->emu.own = file;
			g->img_p = file;
			g->img_n = flen;
			g->img_va = va;
			file = NULL;
			g->built = 1;
		}
		free(file);
		break;                  /* one program per run is what a stub
					 * produces; a second header found in
					 * its data is not a second program */
	}
}

/* The memory the run made executable, collected beside the image. */
static void emu_gather_exec_snapshots(const struct kof_obj_ctx *ctx,
				      struct kof_scanner *sc,
				      struct kgenome_emu *e, struct emu_gather *g)
{
	uint32_t it;
	uint64_t va, len;
	const uint8_t *bytes;

	/*
	 * Snapshots first, and the written pages only if there were none.
	 *
	 * A snapshot is memory a program made executable, which is a payload
	 * saying so about itself; written memory is everything else it touched,
	 * stack and scratch included. When both exist the snapshots ARE the
	 * result and the rest is noise - measured on a UPX-packed PyInstaller
	 * binary, the written set held the payload plus twelve kilobytes of
	 * stub and stack, and the payload had since been overwritten in place.
	 * When a packer never calls mprotect there are no snapshots, and then
	 * the written pages are all there is.
	 */
	for (g->any = g->built, it = 0;
	     kgenome_emu_next_snapshot(e, &it, &va, &bytes, &len); ) {
		if (va >= g->built_lo && va < g->built_hi)
			continue;               /* already in the rebuilt file */
		if (!emu_novel(ctx, bytes, len))
			continue;               /* the stub's own copy of itself */
		g->any = 1;
		/* Memory the run made executable, or wrote and then ran - see
		 * the write-then-execute snapshot in emu_run_private.h. Collected rather
		 * than handed over: it belongs to the same program as the
		 * image, and emu_one_child puts them together. */
		if (g->n_ex < EMU_EXTRA_MAX && !emu_dup(g->ex, g->n_ex, va, bytes, len)) {
			g->ex[g->n_ex].p = bytes;
			/* a snapshot lives in the machine, which outlives the module - see emu_rgn */
			g->ex[g->n_ex].n = len;
			g->ex[g->n_ex].va = va;
			g->ex[g->n_ex].code = 1;
			g->n_ex++;
		} else if (g->n_ex >= EMU_EXTRA_MAX &&
			   !emu_dup(g->ex, g->n_ex, va, bytes, len)) {
			/* A bound on what one run may hand over. It stays a bound,
			 * and it SAYS it was reached: dropped without a word, a
			 * region past the thirty-second was evidence that simply
			 * was not there. */
			oc_scan_capped(sc, KOF_BROKEN_LIMIT);
		}
	}
}

/*
 * The written-memory fallback: what a finished run wrote, when nothing was
 * made executable.
 */
/* KNOWN DEFECT PIPE-19 (2026-12-06, R) [sev L]: emu_gather_written copies every written emulator region (malloc + memcpy, not charged) because kgenome_emu_next_written
 * lends a buffer that its next call replaces. Trigger: an emulated unpack that writes. Effect: each region exists twice while gathered.
 * Reproducer: none (read). Fix: a lending API that keeps the page until the reader ends, and charge the copy until then. */
static void emu_gather_written(const struct kof_obj_ctx *ctx,
			       struct kof_scanner *sc, struct kgenome_emu *e,
			       const struct kgenome_emu_unp_report *rep,
			       struct emu_gather *g)
{
	uint32_t it;
	uint64_t va, len;
	const uint8_t *bytes;

	/*
	 * The written-memory fallback needs the run to have FINISHED.
	 *
	 * A snapshot is a packer saying "this is code now" about its own
	 * output, so it is a payload whenever it exists. Written memory is not:
	 * it is everything the guest touched, stack and scratch included, and
	 * it is only the whole of what was produced once the guest has stopped
	 * on its own terms. Measured over the malware corpus - of 17 objects no
	 * static unpacker opened, 2 ran to their own exit and yielded an 86 KB
	 * ELF each, and the other 15 hit the instruction ceiling and yielded
	 * four to twelve kilobytes of stub and stack. Handing those back cost a
	 * scan 15 child objects that were not payloads and could not be.
	 *
	 * A STALL COUNTS AS FINISHED, and that is not the same concession.
	 *
	 * Hitting the ceiling says the budget ran out, which says nothing about
	 * whether the guest was still producing. A stall is the opposite
	 * statement: no page has been written for four million instructions, so
	 * whatever this run was going to write, it already has. The case that
	 * needs it is self-decrypting shellcode, which decrypts a buffer and
	 * then enters a loop that never returns - a listener, a connect retry -
	 * so it never exits and never hands off. Measured on a stub that
	 * decrypts two kilobytes and then spins: without this the plaintext sits
	 * in the emulator's written set and is thrown away, with it the payload
	 * comes back. Measured over the malware corpus the two settings are
	 * indistinguishable - 308 objects, 60 infected, 19 suspected either way
	 * - so nothing in that collection stalls with unharvested memory, and
	 * the clean corpus gains no findings.
	 */
	/*
	 * AND A PE STUB THAT RETURNED, which is the fourth way to finish and
	 * the only one that had no entry in this list.
	 *
	 * The three stops above are how an ELF stub ends: it exits, it hands
	 * off, or it stalls. A PE entry point is CALLED by the loader, so the
	 * ordinary ending for one is `ret` - and that arrives here as a fault,
	 * because the return address the run was given points at nothing on
	 * purpose. Without this the most normal successful PE run in existence
	 * was classified with "ran off into nothing" and had its output thrown
	 * away; measured on a stub that decodes a buffer and returns, the
	 * plaintext was in the written set and never handed over.
	 *
	 * It is `rep.returned` and not `stop == FAULT`, so this stays a
	 * statement about one specific address rather than an amnesty for
	 * every run that went somewhere it should not have.
	 */
	/*
	 * AND A RUN THAT SPENT ITS BUDGET, which this used to refuse.
	 *
	 * The reasoning above is that hitting the ceiling "says the budget ran
	 * out, which says nothing about whether the guest was still producing",
	 * and that a short run's written set is stub and stack rather than
	 * payload. Both halves were measured on runs that reached the ceiling
	 * in a few thousand instructions.
	 *
	 * A run that reaches it after a HUNDRED AND SIXTY MILLION is a
	 * different object. Measured on a PECompact2 sample: 168,558,592
	 * instructions, eight regions of written memory, and every one of them
	 * discarded - thirteen seconds spent to throw away whatever eight
	 * megabytes of decompression had got to. Nothing about "the budget ran
	 * out" makes those bytes less real.
	 *
	 * emu_novel is what keeps this honest, and it is the same filter the
	 * other three reasons rely on: a region that is the stub's own copy of
	 * itself is dropped, and so is the stack, by range. What survives is
	 * memory this run built.
	 */
	/*
	 * STILL ONLY WHEN THERE WERE NO SNAPSHOTS, and an experiment says so.
	 *
	 * Relaxing this to "or the run reached ExitProcess" looked right - a
	 * program that ran to its own exit has its memory in the written set,
	 * not in two pages of scratch - and measured it reproduced exactly the
	 * failure this rule exists to prevent: a 329 KB PECompact2 sample came
	 * back as 30 objects and 140.40 MB, against 6 and 8.62 MB. What that
	 * sample needed was never the written set; it was the write-then-
	 * execute snapshot, which goes through the loop above and is not
	 * gated here at all.
	 */
	if (!g->any && (rep->stop == KGENOME_EMU_STOP_EXIT ||
		     rep->stop == KGENOME_EMU_STOP_HANDOFF ||
		     rep->stop == KGENOME_EMU_STOP_STALLED ||
		     rep->stop == KGENOME_EMU_STOP_BUDGET ||
		     rep->returned))
		for (it = 0; kgenome_emu_next_written(e, &it, &va, &bytes, &len); ) {
			if (va >= g->built_lo && va < g->built_hi)
				continue;
			/* What the stub pushed is not what it unpacked. See
			 * kgenome_emu_unp_report.stack_lo. */
			if (rep->stack_hi && va >= rep->stack_lo &&
			    va < rep->stack_hi)
				continue;
			/* Nor the exception records, which the HOST wrote. */
			if (rep->exc_hi && va >= rep->exc_lo && va < rep->exc_hi)
				continue;
			if (!emu_novel(ctx, bytes, len))
				continue;
			if (g->n_ex < EMU_EXTRA_MAX &&
			    !emu_dup(g->ex, g->n_ex, va, bytes, len)) {
				/*
				 * BORROWED, LIKE A SNAPSHOT. The run buffer is the emulator's (emu.h:
				 * kept until it is freed, one buffer per distinct run, its bytes already
				 * charged to the run's page budget), and the machine outlives the module
				 * that asked for the run (kof_scan_emu_release). It was copied here under
				 * "replaced on the next call", which stopped being true when run_buffer
				 * began keeping every run: the copy held each region twice, charged the
				 * second to no ledger, and leaked if the gather stopped before
				 * emu_gather_regions took it (COPY-EMUREGION, EMUUNI-D1: both gone with it).
				 */
				g->ex[g->n_ex].p = bytes;
				g->ex[g->n_ex].n = len;
				g->ex[g->n_ex].va = va;
				g->ex[g->n_ex].code = 0;
				g->n_ex++;
			} else if (g->n_ex >= EMU_EXTRA_MAX &&
				   !emu_dup(g->ex, g->n_ex, va, bytes, len)) {
				oc_scan_capped(sc, KOF_BROKEN_LIMIT);     /* said, not dropped */
			}
		}
}


/* What the engine now holds for this run: the assembled image and the copies
 * of the written regions. Charged here, once, and given back when freed or
 * handed to the child (oc_rebuild_take). */
static void emu_gather_charge(struct kof_scanner *sc, uint64_t img_n)
{
	uint64_t held = img_n;
	uint32_t q;

	for (q = 0; q < sc->emu.n_rgn; q++)
		if (sc->emu.rgn[q].own)
			held += sc->emu.rgn[q].n;
	oc_scan_release(sc, sc->emu.held);
	sc->emu.held = held;
	scan_charge(sc, held);
}

/* The scanner's region table, from the image and the extras. */
/* KNOWN DEFECT EMU-STRING-BUILD (2026-12-14, R) [sev M]: the emulator hands over memory only (the regions gathered here); it has no mechanism to recognise that the guest is BUILDING a string, so the strings of a run are whatever the dump holds when it is taken. Requirement from the owner: detect string handling in the emulator beside the dump, and detect the LOOP that builds a value (h -> he -> hel -> hello) so the scan reads the final result once, not once per change.
 * Trigger: a guest that concatenates or decodes a string one character at a time. Effect: a scan after each write costs one pass per character (measured: not yet), or the intermediate values are scanned as strings; a dump taken early holds only a prefix.
 * A value may be clear only between its decode and its use: Mirai unlocks a table string in place, passes it to opendir, locks it again (Beastmode.d bot/killer.c:173-178, R), so a scan at function end or at "no further use" reads ciphertext.
 * Reproducer: none yet (varlab Mirai variants, pending). Fix: (owner 2026-12-16, design later) collect the strings ONE FUNCTION builds or decodes (written ranges, deduplicated by content), recognise the string handling, and scan by context: at the call that consumes the buffer, frame pop, free/unmap, run end (oc_scan_limit when cut); a text already scanned is not scanned again. Needs EMU-OBS-STORE fixed and a call/ret frame signal from kgenome_emu (not verified to exist). */
static void emu_gather_regions(struct kof_scanner *sc,
			       const struct emu_gather *g)
{
	/*
	 * AND THAT IS ALL A RUN DOES: it says what it found.
	 *
	 * No child is made here and none ever should be. The interpreter is
	 * the one component that executes hostile bytes, and giving it the
	 * power to create objects as well made the widest surface in the engine
	 * wider still. It gathers; a module reads the gathering and decides
	 * what any of it is; the engine builds what the module declares. See
	 * kof_scan_emu_region and oc_rebuild_take.
	 *
	 * The regions point into the machine's own memory, so the machine stays
	 * alive until the module that asked for the run has returned - see
	 * kof_scan_emu_release.
	 */
	sc->emu.n_rgn = 0;
	if (g->img_p && sc->emu.n_rgn < KOF_EMU_RGN_MAX) {
		sc->emu.rgn[sc->emu.n_rgn].p = g->img_p;
		/* img_p is sc->emu.own, freed with it. */
		sc->emu.rgn[sc->emu.n_rgn].own = NULL;
		sc->emu.rgn[sc->emu.n_rgn].va = g->img_va;
		sc->emu.rgn[sc->emu.n_rgn].n = g->img_n;
		sc->emu.rgn[sc->emu.n_rgn].kind = KOF_EMU_RGN_IMAGE;
		sc->emu.n_rgn++;
	}
	{
		uint32_t q;

		for (q = 0; q < g->n_ex && sc->emu.n_rgn < KOF_EMU_RGN_MAX; q++) {
			sc->emu.rgn[sc->emu.n_rgn].p = g->ex[q].p;
			sc->emu.rgn[sc->emu.n_rgn].own = NULL;     /* the emulator's (snapshot or run buffer) */
			sc->emu.rgn[sc->emu.n_rgn].va = g->ex[q].va;
			sc->emu.rgn[sc->emu.n_rgn].n = g->ex[q].n;
			sc->emu.rgn[sc->emu.n_rgn].kind = g->ex[q].code
				? KOF_EMU_RGN_EXEC : KOF_EMU_RGN_WRITTEN;
			sc->emu.n_rgn++;
		}
	}
	emu_gather_charge(sc, sc->emu.own && g->img_p == sc->emu.own ? g->img_n : 0u);
	if (KOF_TRACING) {
		uint32_t q;

		for (q = 0; q < sc->emu.n_rgn; q++)
			fprintf(stderr,
				"[emu] rgn %u va=0x%llx len=%llu kind=%u\n", q,
				(unsigned long long)sc->emu.rgn[q].va,
				(unsigned long long)sc->emu.rgn[q].n,
				sc->emu.rgn[q].kind);
	}
}

/*
 * WHAT A RUN LEFT, TURNED INTO REGIONS - the half of kof_scan_emu_unpack that
 * happens AFTER the machine stops.
 *
 * Split out so that a PAUSED run can be resumed and gathered by the same code.
 * A module that named an instruction to stop on - see kgenome_emu_watch_insn - gets
 * control back with the machine intact, reads what it wanted, and asks for the
 * run to continue; when it finally stops for good, what it left is gathered
 * here exactly as it would have been without the pause. Two copies of this
 * would be two answers to "what did the run produce".
 */
uint32_t oc_emu_gather(const struct kof_obj_ctx *ctx,
			   struct kof_scanner *sc, struct kgenome_emu *e,
			   struct kgenome_emu_unp_report rep)
{
	struct emu_gather g;
	kof_buf b;
	int is_pe;

	g.img_p = NULL;
	g.img_n = 0;
	g.img_va = 0;
	g.built_lo = ~0ull;
	g.built_hi = 0;
	g.n_ex = 0;
	g.built = 0;
	g.any = 0;

	is_pe = ctx->format == KOF_FMT_PE;
	b = kof_src_buf(sc->cur.src);
	emu_trace_stop(e, &rep);
	if (!e) {
		/*
		 * No image could be built, and the reasons are all statements
		 * about the object: its entry point is past the bytes it
		 * actually holds, or it declares none. Recorded on the same
		 * channel a container uses for a truncated entry, so the object
		 * reads as "not fully examined, and here is why" rather than as
		 * one nothing happened to. A truncated UPX sample looks exactly
		 * like this - the stub sits past the compressed data, so the
		 * part that is missing is the part that would have run.
		 */
		/* Only an entry past the file's bytes is the file's damage. An object with no start point - no entry, no
		 * constructor, no TLS callback (kgenome_elf_info.starts / kgenome_pe_info.starts): a resource DLL, an IL-only
		 * image - reaches here only when a run was asked for over the gate (the gate does not open on it, and counts
		 * it: kof_stats.emu_no_start); there is nothing the route can start, said as UNSUPPORTED (DMG-1). */
		if (rep.refused == KGENOME_EMU_UNP_REFUSED_PAST_BYTES)
			oc_scan_broken(sc, KOF_BROKEN_DAMAGED);
		else if (rep.refused == KGENOME_EMU_UNP_REFUSED_NO_ENTRY)
			oc_scan_broken(sc, KOF_BROKEN_UNSUPPORTED);
		return 1;               /* tried, and said why it could not */
	}

	/*
	 * AN IMAGE IS NOT A FILE, AND A SCANNER WANTS THE FILE.
	 *
	 * What a run leaves is segments at their virtual addresses, spread over
	 * however many regions the guest mapped. Handed over as they are, the
	 * one holding the ELF header identifies as ELF with no sections - they
	 * are in a different region - and the rest identify as nothing, so no
	 * region partition exists and no signature scoped to CODE or DATA can
	 * run on any of it. Measured on a sample this unpacks correctly: six
	 * regions, five of them formatless, against a static unpacker's single
	 * 2.8 MB file that partitions into HEADERS, CODE, DATA and NOLOAD.
	 *
	 * So a region that starts with an ELF header is rebuilt into a file
	 * first, and the addresses that file accounts for are then skipped -
	 * emitting them again would hand the same bytes over twice, once with
	 * structure and once without.
	 */
	/*
	 * THE WHOLE IMAGE FIRST, when the run put sections back where they
	 * belong. See kgenome_emu_unp_pe_image: a region that starts exactly at a
	 * section's address is that section, and the allocations, the thread
	 * block, the stack and the host's own scratch are not. Assembled into
	 * one file with the parent's header, so what comes out identifies as a
	 * PE and gets regions, imports and every rule scoped to them.
	 *
	 * Before the loop below and not instead of it: a run that put nothing
	 * at a section address falls through to the old behaviour unchanged.
	 */
	/*
	 * A FORCED RUN (KOF_EMU_ONLY) IS ROUTINE V2: its case was decided by the dispatch while it ran
	 * (objctx_emu_dispatch.c) and it is captured once, at its done point. A PE that handed over into its own layout
	 * is the image the dump assembles (memory layout, the handover's entry); everything else is built by
	 * oc_emu_rebuild. The steps below are the ordinary run's.
	 */
	/* KNOWN DEFECT EMU-AUTO-INPLACE (2026-12-17, M) [sev M]: the ordinary (AUTO) run makes no child of layers decrypted in place in one page.
	 * Trigger: a stub the walk gate opens whose layers are all in its own page (tests/unit/emu_layers.c THREE). Effect: 459 insns run, 0
	 * children; KOF_EMU_ONLY on the same bytes gives 1. Reached since the gate opens such stubs (before: AUTO never ran them).
	 * Reproducer: build/test/unit_emu_layers ("three auto"). Fix: route a gate-opened run through the dispatch's capture (routine v2)
	 * instead of the ordinary run's page-change snapshot below. */
	if (kof_emu_stance_only(sc->obj.emu.stance)) {
		sc->emu.n_rgn = 0;
		if (is_pe && sc->emu.v2.state == OC_EMU_CASE_UNPACK && sc->emu.v2.handoff_to &&
		    sc->emu.v2.handoff_to <= sc->emu.v2.n_layout) {
			emu_gather_pe_image(ctx, sc, e, b, &g);
			/* The image the dispatch decided on was not made (over the object cap: KeyLogger.gen 93af5b62, an
			 * x64 image of 47 MB against 16 MiB): the run is not silent about it (rule 4). Next algorithm: the
			 * image cut at the cap as the object's bytes so far, KOF_BROKEN_LIMIT on the child. */
			if (!g.built)
				OC_LIMIT(sc, "v2 image not made");
			emu_gather_regions(sc, &g);
			if (g.built && sc->emu.n_rgn && sc->emu.rgn[0].p == sc->emu.own) {
				/* what the run wrote outside the layout, each a section of its exact length: the image
				 * becomes a FILE-layout PE (emu_harvest.h hands it over as it is) */
				uint64_t xn = 0;
				uint8_t *x = oc_emu_image_extras(ctx, sc, e, rep.base,
								 (kof_buf){ sc->emu.own, sc->emu.rgn[0].n }, &xn);

				if (x) {
					free(sc->emu.own);
					sc->emu.own = x;
					sc->emu.rgn[0].p = x;
					sc->emu.rgn[0].n = xn;
					sc->emu.rgn[0].kind = KOF_EMU_RGN_FILE;
				}
			}
		} else {
			(void)oc_emu_rebuild(ctx, sc, e, &rep);
		}
		emu_gather_charge(sc, sc->emu.own && sc->emu.n_rgn && sc->emu.rgn[0].p == sc->emu.own ? sc->emu.rgn[0].n : 0u);
		KOF_TRACE("[emu] v2 case=%u decided_by=%u insn=%llu stop=%s regions=%u\n", sc->emu.v2.state,
			  sc->emu.v2.decided_by, (unsigned long long)sc->emu.v2.decided_insn, kgenome_emu_stop_name(rep.stop),
			  sc->emu.n_rgn);
		goto reported;
	}
	if (is_pe)
		emu_gather_pe_image(ctx, sc, e, b, &g);
	emu_gather_header_image(ctx, sc, e, is_pe, &g);

	emu_gather_exec_snapshots(ctx, sc, e, &g);
	emu_gather_written(ctx, sc, e, &rep, &g);

	emu_gather_regions(sc, &g);

	/*
	 * A RUN THAT ENDED AT A BOUND OF THE MACHINE SAYS SO (owner, 2026-11-23: every way a run
	 * ends short is reported). The instruction budget and the idle ceiling are caps; a run stopped
	 * by one did not reach an end of its own - the program's entry, an exit, a fault - whatever it
	 * had written by then. This used to be silent for the budget on the evidence that 21 of 200 UPX
	 * runs that reached it had already recovered their payload; it was silent for the stall too,
	 * and measured on a Themida sample (telvm) that stall IS the whole answer: 297,411,099
	 * instructions in the loader's own code, the program untouched, the object read "Encrypted
	 * content" and nothing said the run was cut. The harvest above is kept either way; this is a
	 * report (a cut on this object), not control flow.
	 */
reported:
	if (rep.stop == KGENOME_EMU_STOP_BUDGET || rep.stop == KGENOME_EMU_STOP_STALLED ||
	    rep.stop == KGENOME_EMU_STOP_QUIET) {
		KOF_TRACE("[emu] ended short: %s at insn=%llu (a bound of the machine, not an end of the program)\n",
			  kgenome_emu_stop_name(rep.stop), (unsigned long long)rep.insn);
		oc_scan_limit(sc);
	}
	/*
	 * WHICH BOUND OF THE MACHINE REFUSED SOMETHING, said to the object.
	 *
	 * kgenome_emu_hit is the set of bounds that cut the run's answer: a declared
	 * range or pattern it would not take, a snapshot the byte budget would not
	 * hold, a mapping past the live ceiling, a written run it had no buffer for.
	 * Each is a run that is not the whole answer, and none of them was visible to
	 * the object - only the budget STOP was, and that is the one that is not a
	 * loss (see above). `decl_cut` is the same for what the declaration held
	 * past its arrays.
	 */
	/* The import trace ran out of the tree's allowance or a slot's bound (KGENOME_EMU_HIT_INSN): a redirected
	 * slot stayed unnamed - said through the carrier of an emulation budget refusal, once (rule 4). */
	if (kgenome_emu_hit(e) & KGENOME_EMU_HIT_INSN)
		oc_emu_denied(sc);
	if ((kgenome_emu_hit(e) & ~(unsigned)KGENOME_EMU_HIT_INSN) || rep.decl_cut)
		oc_scan_limit(sc);
	/* KEPT, not freed: the regions above point into it. */
	sc->emu.live = e;
	sc->emu.paused = 0;
	return sc->emu.n_rgn;
}
