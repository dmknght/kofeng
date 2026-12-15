/*
 * diag/emu_raw - bytes that are not a PE or an ELF, run (kgenome_emu_unp_build_raw, emu_unpack_raw.c; owner 2026-12-15: the emulator's
 * PE-or-ELF gate was removed so that shellcode and a decoder's raw child are run).
 *
 * The input is [flags][entry][nseg][nseg x (off, len, page)][code]: flags bit 0 the width (32 / 64), bits 1-2 the system (unknown,
 * Windows, Linux, and 3 an out-of-range value), bit 3 "no entry" (KGENOME_NA); `entry` a file offset of the code; each table run is
 * (off, len) in the code and a guest page (0x00400000 + page * 0x1000), overlapping or outside the code as the bytes say. Held:
 *   - a refusal is a NULL machine, and an entry outside every run is said (rep.refused PAST_BYTES); a machine is built only with something mapped
 *   - rep.base is what kgenome_emu_unp_raw_base answered before the build, rep.entry is the entry offset's guest address
 *   - before the run, every byte of the run that holds the entry reads back as the input's (the guest sees the object's bytes)
 *   - the instructions executed never pass the budget, and the stop has a name
 */
#include "diag_seed.h"

#include <phenotype/emu.h>
#include <phenotype/emu_unpack.h>

#define RAW_MAX 512u

static const char *const dict[] = { "\x0f\x05", "\xcd\x80", "\x65\x48\x8b\x04\x25\x60\0\0\0", "\x64\xa1\x30\0\0\0", "\xc3", "\xeb\xfe", NULL };

static void seeds(struct fz_corpus *c)
{
	static const uint8_t lin[] = { 0x05, 0, 0,  0xb8, 0x3c, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0x0f, 0x05 };          /* x64 Linux exit(7) */
	static const uint8_t win[] = { 0x03, 0, 0,  0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0, 0x48, 0x8b, 0x58, 0x18, 0xc3 }; /* PEB walk; ret */
	static const uint8_t seg[] = { 0x04, 0x04, 2,  0x00, 0x04, 0x10,  0x04, 0x0c, 0x02,
				       0xcc, 0xcc, 0xcc, 0xcc,  0xb8, 0x01, 0, 0, 0, 0xbb, 0, 0, 0, 0, 0xcd, 0x80 };   /* i386 exit via int 0x80, two runs */

	fz_corpus_add(c, "linux", lin, sizeof lin);
	fz_corpus_add(c, "windows", win, sizeof win);
	fz_corpus_add(c, "segs", seg, sizeof seg);
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	struct kgenome_vseg seg[8];
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu_unp_raw_req rq;
	struct kgenome_budget kb;
	struct kgenome_emu *e;
	const uint8_t *code;
	uint64_t cn, base, want_entry = 0;
	uint32_t nseg, i, holder = ~0u;
	size_t hdr;

	if (n < 4)
		return 1;
	nseg = in[2] % 9u;
	hdr = 3u + 3u * (size_t)nseg;
	if (n <= hdr)
		return 1;
	code = in + hdr;
	cn = n - hdr > RAW_MAX ? RAW_MAX : n - hdr;
	for (i = 0; i < nseg; i++) {
		seg[i].off = in[3u + 3u * i];
		seg[i].len = in[4u + 3u * i];
		seg[i].va = 0x00400000u + (uint64_t)in[5u + 3u * i] * 0x1000u;
	}
	memset(&rq, 0, sizeof rq);
	memset(&kb, 0, sizeof kb);
	kb.max_insn = 200u + fz_below(c->rng, 4000);
	kb.max_bytes = 64u << 20;
	rq.file = code;
	rq.n = cn;
	rq.bits = in[0] & 1u ? 64u : 32u;
	rq.os = (enum kgenome_emu_unp_os)((in[0] >> 1) & 3u);
	rq.seg = nseg ? seg : NULL;
	rq.n_seg = nseg;
	rq.entry_off = in[0] & 8u ? KGENOME_NA : in[1];
	rq.bud = &kb;
	rq.rep = &rep;
	base = kgenome_emu_unp_raw_base(&rq);
	{
		const uint64_t eo = rq.entry_off == KGENOME_NA ? 0u : rq.entry_off;

		if (!nseg) {
			if (eo < cn) {
				want_entry = base + eo;
				holder = 0;
			}
		} else {
			for (i = 0; i < nseg; i++)
				if (eo >= seg[i].off && eo - seg[i].off < seg[i].len) {
					want_entry = seg[i].va + (eo - seg[i].off);
					holder = i;
					break;
				}
		}
	}
	e = kgenome_emu_unp_build_raw(&rq);
	if (!e) {
		if (!want_entry && !c->failk)
			FZ_CHECK(c, rep.refused == KGENOME_EMU_UNP_REFUSED_PAST_BYTES, "an entry outside the bytes was refused without saying so");
		fz_digest(c, 0xe0e0u ^ want_entry);
		return 0;
	}
	FZ_CHECK(c, want_entry != 0, "a machine was built for an entry outside every run");
	FZ_CHECK(c, rep.base == base, "the reported base is not the one kgenome_emu_unp_raw_base answered");
	FZ_CHECK(c, rep.entry == want_entry, "the entry is not the entry offset's guest address");
	if (holder != ~0u) {
		/* a later run that overlaps the holder's pages was mapped over it: compare only when no other run touches those pages */
		const uint64_t lo = nseg ? seg[holder].va : base, len = nseg ? seg[holder].len : cn, off = nseg ? seg[holder].off : 0u;
		int alone = !nseg || (seg[holder].off + seg[holder].len <= cn);
		uint8_t got[256];

		for (i = 0; nseg && i < nseg; i++)
			if (i != holder && seg[i].len && seg[i].va / 0x1000u <= (lo + len) / 0x1000u &&
			    (seg[i].va + seg[i].len) / 0x1000u >= lo / 0x1000u)
				alone = 0;
		if (alone && len <= sizeof got && kgenome_emu_read(e, lo, got, (unsigned)len))
			FZ_CHECK(c, !memcmp(got, code + off, len), "the guest does not see the object's bytes at their address");
	}
	e = kgenome_emu_unp_go(e, &rep);
	fz_step(&c->steps, rep.insn);
	FZ_CHECK(c, rep.insn <= kb.max_insn + 1u, "more instructions executed than the budget");
	FZ_CHECK(c, kgenome_emu_stop_name(rep.stop) != NULL, "a stop with no name");
	fz_digest(c, rep.insn ^ ((uint64_t)rep.stop << 56) ^ rep.entry);
	kgenome_emu_free(e);
	return 0;
}

FZ_ADAPTER(emu_raw, .name = "kgenome/emu_raw", .covers = "kgenome_emu_unp_build_raw kgenome_emu_unp_raw_base", .flags = FZ_MAY_HIT_CAP,
	   .backstop_s = 3000, .steps_base = 200000u, .steps_per_byte = 64, .shape = FZ_REQ, .seeds = seeds, .dict = dict, .run = run);
