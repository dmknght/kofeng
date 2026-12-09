/*
 * diag/frame - the one lookup in the function table (funcs.h) and the object's cut, over code the bytes spell. (The frame of a function, phenotype/frame.h, was deleted
 * by E17: what it held is the walk's - its blocks and the blocks' facts - held by the adapter kgenome/diag_walk_sig.)
 *
 * The first byte picks the architecture (x86-64, i386, ARM, AArch64, MIPS LE, MIPS BE), the second the number of functions the bytes are cut into; the rest is code.
 * The object is described to the lib at run time (an ELF header record of the byte order), nothing is parsed.
 *
 * Held:
 *   AT        kgenome_funcs_at and kgenome_funcs_start against a linear scan of the table, at every function's start, end and one byte on each side
 *   RANGES    the further ranges of a function (kgenome_funcs_set_ranges / _n_ranges / _range): each part answered by its function, in offset order, by kgenome_funcs_at too
 */
#include "diag_seed.h"

#include <phenotype/diag_scan.h>
#include <phenotype/fntab_build_private.h>
#include <celllysis/space.h>
#include <genotype/image/funcs.h>
#include <genotype/image/offmap.h>
#include "../../info_itab.h"

static void seeds(struct fz_corpus *c)
{
	static const uint8_t x64[] = { 0, 3, 0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xf8, 0x85, 0xff, 0x74, 0x07, 0x89, 0x38, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3, 0x90, 0xc3, 0x90, 0xc3 };
	static const uint8_t mips[] = { 5, 2, 0x10, 0, 0, 3, 0, 0, 0, 0, 0x24, 2, 0, 1, 0, 0, 0, 0, 0x03, 0xe0, 0, 8, 0, 0, 0, 0 };
	static const uint8_t arm[] = { 2, 2, 0x00, 0x00, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1, 0x00, 0x00, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };

	fz_corpus_add(c, "frame_x64", x64, sizeof x64);
	fz_corpus_add(c, "frame_mips", mips, sizeof mips);
	fz_corpus_add(c, "frame_arm", arm, sizeof arm);
}

static uint32_t def_at(const struct kgenome_func_set *fs, uint64_t off)
{
	uint32_t i, best = KGENOME_FUNCS_NONE;
	uint64_t be = 0;

	for (i = 0; i < fs->n; i++) {
		const uint64_t e = fs->v[i].off + fs->v[i].len;

		if (fs->v[i].off <= off && off < e && (best == KGENOME_FUNCS_NONE || e < be)) {
			best = i;
			be = e;
		}
	}
	return best;
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	static const struct { unsigned arch; int be; } isa[6] = { { KGENOME_ARCH_X86_64, 0 }, { KGENOME_ARCH_X86, 0 }, { KGENOME_ARCH_ARM, 0 },
		{ KGENOME_ARCH_ARM64, 0 }, { KGENOME_ARCH_MIPS, 0 }, { KGENOME_ARCH_MIPS, 1 } };
	struct kgenome_elf_info ei;
	itab_elf_fz(&ei);
	struct kgenome_obj obj;
	struct kgenome_func v[16];
	struct kgenome_func_set fs;
	struct kgenome_cfg_obj g;
	struct kgenome_cfg_obj_seed sd[16];
	struct kgenome_cell_space sp;
	const uint8_t *code;
	uint64_t len, cut;
	uint32_t nf, i;
	unsigned a;

	if (n < 10)
		return 0;
	a = in[0] % 6u;
	nf = 1u + in[1] % 15u;
	code = in + 2;
	len = n - 2u;
	memset(&ei, 0, sizeof ei); itab_elf_fz(&ei);
	ei.elf_data = isa[a].be ? KGENOME_ELFDATA_BE : 1;
	memset(&obj, 0, sizeof obj);
	obj.format = KGENOME_FMT_ELF;
	obj.arch = (uint8_t)isa[a].arch;
	obj.obj_size = len;
	obj.file_header = &ei;
	/* a table: the code cut into nf functions, rising by construction */
	memset(&fs, 0, sizeof fs);
	cut = len / nf ? len / nf : 1u;
	for (i = 0; i < nf && (uint64_t)i * cut < len; i++) {
		v[i].off = (uint64_t)i * cut;
		v[i].len = (i + 1u == nf || (uint64_t)(i + 1u) * cut > len) ? len - v[i].off : cut;
		fs.n = i + 1u;
	}
	for (i = 0; i < fs.n; i++) {
		v[i].value = 0; v[i].shndx = 0; v[i].kind = 0; v[i].end_source = 0; v[i].isa_mode = 0; v[i].source = 0; v[i].flags = 0;
	}
	fs.v = v;
	/* THE CUT: the object's blocks from the table's starts, with their owners (what a walk holds); the frames below are made of them */
	{
		const struct kgenome_cfg_obj_ext ext = { 0, len };
		struct kgenome_cfg_obj_req rq;

		for (i = 0; i < fs.n; i++) {
			sd[i].off = v[i].off;
			sd[i].src = 1u;
		}
		kgenome_cell_space_init(&sp, &obj, code, len);
		memset(&rq, 0, sizeof rq);
		rq.sp = &sp;
		rq.ext = &ext;
		rq.n_ext = 1;
		rq.seed = sd;
		rq.n_seed = fs.n;
		rq.anchor.root = KGENOME_BROKEN;
		(void)kgenome_cfg_obj_build(&rq, &g);
		kgenome_fntab_blocks_own(&g, NULL);
	}
	/* (E17: the frame is gone - FRAME, FROM_PRE, ONE_CUT and COUNT went with it; the walk's facts are held by kgenome/diag_walk_sig, FACTS) */
	{
		struct kgenome_cfg cg;
		void *blk = kgenome_cfg_alloc(NULL, 24u);

		FZ_CHECK(c, kgenome_cfg_of_obj(NULL, &cg) == KGENOME_BAD_INPUT && !cg.b && !cg.n_all, "a request of nothing");
		kgenome_cfg_release(NULL, blk, 24u);              /* the one allocation through the caller's allocator (NULL: malloc and free) */
		kgenome_cfg_release(NULL, NULL, 0u);
		FZ_CHECK(c, !kgenome_diag_walk_is_of(NULL, code, len), "no walk is a walk of these bytes");
	}
	/* AT */
	for (i = 0; i < fs.n; i++) {
		uint64_t p[4];
		unsigned q;

		p[0] = v[i].off; p[1] = v[i].off + v[i].len - 1u; p[2] = v[i].off + v[i].len; p[3] = v[i].off ? v[i].off - 1u : 0u;
		for (q = 0; q < 4u; q++) {
			FZ_CHECK(c, kgenome_funcs_at(&fs, p[q]) == def_at(&fs, p[q]), "kgenome_funcs_at is not the definition");
			FZ_CHECK(c, kgenome_funcs_start(&fs, p[q]) == (p[q] == v[i].off ? i : kgenome_funcs_start(&fs, p[q])), "kgenome_funcs_start missed a start");
		}
	}
	/* RANGES: parts past the code, given to functions the bytes pick, in reverse order (the set sorts them): every part is answered by its function's ranges in offset order,
	 * kgenome_funcs_at answers a part's function, a range that does not exist is {0,0,NONE}, the total over the functions is the table plus the parts */
	{
		struct kgenome_func_range pr[8];
		uint32_t np = n > 12 ? (uint32_t)(in[2] % 8u) + 1u : 1u, k, tot = 0;

		for (k = 0; k < np; k++) {
			pr[np - 1u - k].off = len + 16u * (uint64_t)k;
			pr[np - 1u - k].len = 8u;
			pr[np - 1u - k].fn = (uint32_t)(in[3u + k % 7u]) % fs.n;
		}
		FZ_CHECK(c, kgenome_funcs_set_ranges(&fs, pr, np) || fs.status == KGENOME_NOMEM, "set_ranges refused with memory to spare");
		if (fs.n_rng == np) {
			for (i = 0; i < fs.n; i++) {
				const uint32_t nr = kgenome_funcs_n_ranges(&fs, i);
				uint64_t last = 0;

				tot += nr;
				for (k = 1; k < nr; k++) {
					const struct kgenome_func_range r = kgenome_funcs_range(&fs, i, k);

					FZ_CHECK(c, r.fn == i && r.len == 8u && r.off >= len && r.off > last, "a part is not its function's, or out of order");
					FZ_CHECK(c, kgenome_funcs_at(&fs, r.off + 7u) == i && kgenome_funcs_at(&fs, r.off + 8u) != i, "kgenome_funcs_at does not answer a part's function");
					last = r.off;
				}
				FZ_CHECK(c, kgenome_funcs_range(&fs, i, nr).fn == KGENOME_FUNCS_NONE, "a range past the last exists");
			}
			FZ_CHECK(c, tot == fs.n + np, "the ranges do not add up to the table and its parts");
			/* THE FUNCTIONS THROUGH A BOUNDARY TABLE (kgenome_funcs_remap_offmap): a table whose marks are every function's and part's ends and whose answers
			 * shrink a gap the bytes pick (a monotone collapse, as the normaliser's): every function kept is at its two answers, in order, none of length 0,
			 * and every part kept is its function's at its two answers */
			{
				uint64_t mk[2u * 40u + 16u], to[2u * 40u + 16u], drop = 0;
				uint32_t nm = 0, a2, b2;
				struct kgenome_offmap om;
				struct kgenome_func_set vo;

				for (i = 0; i < fs.n && nm + 2u <= 80u; i++) {
					mk[nm++] = v[i].off;
					mk[nm++] = v[i].off + v[i].len;
				}
				for (k = 0; k < fs.n_rng && nm + 2u <= sizeof mk / sizeof mk[0]; k++) {
					mk[nm++] = fs.rng[k].off;
					mk[nm++] = fs.rng[k].off + fs.rng[k].len;
				}
				for (a2 = 1; a2 < nm; a2++)             /* sorted, unique */
					for (b2 = a2; b2 && mk[b2 - 1u] > mk[b2]; b2--) {
						const uint64_t t = mk[b2]; mk[b2] = mk[b2 - 1u]; mk[b2 - 1u] = t;
					}
				for (a2 = b2 = 0; a2 < nm; a2++)
					if (!b2 || mk[a2] != mk[b2 - 1u])
						mk[b2++] = mk[a2];
				nm = b2;
				for (a2 = 0; a2 < nm; a2++) {           /* the gap before each mark loses up to what the bytes say */
					const uint64_t gap = a2 ? mk[a2] - mk[a2 - 1u] : mk[0];

					drop += gap ? in[(a2 + 5u) % n] % (gap + 1u) : 0u;
					to[a2] = mk[a2] - drop;
				}
				om = (struct kgenome_offmap){ .from = mk, .to = to, .n = nm, .from_end = nm ? mk[nm - 1u] : 0u, .to_end = nm ? to[nm - 1u] : 0u };
				kgenome_funcs_remap_offmap(&fs, &om, &vo);
				FZ_CHECK(c, vo.n <= fs.n && (vo.status == KGENOME_OK || vo.status == KGENOME_NOMEM), "the remap made functions or said a status of its own");
				for (i = 0, a2 = 0; vo.status == KGENOME_OK && i < fs.n; i++) {        /* (a refused allocation, the driver's k-th: NOMEM, nothing to compare) each function kept is the next of the parent's whose answers are apart, at them */
					const uint64_t o0 = kgenome_offmap_at(&om, v[i].off), o1 = kgenome_offmap_at(&om, v[i].off + v[i].len);

					if (o1 <= o0)
						continue;
					FZ_CHECK(c, a2 < vo.n && vo.v[a2].off == o0 && vo.v[a2].len == o1 - o0, "a function is not at its two answers");
					a2++;
				}
				FZ_CHECK(c, vo.status != KGENOME_OK || (a2 == vo.n && vo.n_rng <= fs.n_rng), "the remap kept a function no answer gives, or more parts than the parent has");
				for (k = 0; k < vo.n_rng; k++)
					FZ_CHECK(c, vo.rng[k].fn < vo.n && vo.rng[k].len > 0u, "a remapped part is no function's or empty");
				kgenome_funcs_free(&vo);
			}
			/* (the frame's reader of a function's ranges went with the frame, E17: a function is the walk's blocks, read block by block) */
		}
		(void)kgenome_funcs_set_ranges(&fs, NULL, 0);   /* frees the parts; v[] is the stack's */
		kgenome_cfg_obj_free(&g, NULL);
		/* STARTS: declared starts at every function's start and middle (sorted): each function holds exactly its own, the total is every start */
		{
			struct kgenome_func_start st[32];
			uint32_t m = 0, tot2 = 0, fst;

			memset(st, 0, sizeof st);
			for (i = 0; i < fs.n && m + 2u <= 32u; i++) {
				st[m++].off = v[i].off;
				if (v[i].len > 2u)
					st[m++].off = v[i].off + v[i].len / 2u;
			}
			fs.st = st;
			fs.n_st = m;
			for (i = 0; i < fs.n; i++) {
				const uint32_t c2 = kgenome_funcs_starts_in(&fs, i, &fst);

				tot2 += c2;
				FZ_CHECK(c, !c2 || (st[fst].off >= v[i].off && st[fst + c2 - 1u].off < v[i].off + v[i].len), "a start counted in a function that does not hold it");
			}
			FZ_CHECK(c, tot2 == m && kgenome_funcs_starts_in(&fs, fs.n, NULL) == 0u, "the starts do not add up");
			fs.st = NULL;
			fs.n_st = 0;
		}
		/* (E17: the oracle stopped at HIGH and called DERIVED, 4, unknown; every run met the frame's mask defect FZ-FRAME-MASK first, which hid it) */
		FZ_CHECK(c, kgenome_fn_trust_name((uint8_t)in[2])[0] == (in[2] < 5u ? "-n?hd"[in[2]] : '?'), "a trust name that is not the enum's");
	}
	return 0;
}

FZ_ADAPTER(frame, .name = "kgenome/diag_frame",
	   .covers = "kgenome_cfg_of_obj kgenome_diag_walk_is_of kgenome_cfg_alloc kgenome_cfg_release kgenome_funcs_at kgenome_funcs_start "
		     "kgenome_funcs_n_ranges kgenome_funcs_range kgenome_funcs_set_ranges kgenome_fn_trust_name kgenome_funcs_starts_in kgenome_funcs_remap_offmap",
	   .flags = 0, .backstop_s = 300, .steps_base = 100000u, .steps_per_byte = 64,
	   .shape = FZ_REQ, .seeds = seeds, .run = run);
