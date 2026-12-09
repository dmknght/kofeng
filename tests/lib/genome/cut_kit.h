/*
 * cut_kit.h - THE CUT of a test object described at run time (fix_pipe BLOCK step 2, 2026-12-07: a frame is a layout of the object's blocks, never a cut of its
 * own). The one cutter (kgenome_cfg_obj_build) over a table's entries and further ranges from the entries' starts - or over the whole buffer [0, n) from
 * offset 0 when there is no table - with the owners made (kgenome_fntab_blocks_own), as an object's walk holds them; a test reads it as an object's blocks. Header-only,
 * one function; the caller gives the blocks back with kgenome_cfg_obj_free.
 */
#ifndef CUT_KIT_H
#define CUT_KIT_H

#include <stdlib.h>
#include <string.h>

#include <celllysis/cfg.h>
#include <celllysis/space.h>
#include <genotype/image/funcs.h>
#include <phenotype/fntab_build_private.h>

static int cut_ext_cmp(const void *a, const void *b)
{
	const struct kgenome_cfg_obj_ext *x = a, *y = b;

	return x->off < y->off ? -1 : x->off > y->off;
}

static inline void cut_of(const struct kgenome_obj *obj, const uint8_t *b, uint64_t n, const struct kgenome_func_set *fs, struct kgenome_cfg_obj *g)
{
	struct kgenome_cell_space sp;
	const uint32_t cap = (fs ? fs->n + fs->n_rng : 0u) + 1u;
	struct kgenome_cfg_obj_ext *ext = calloc(cap, sizeof *ext);
	struct kgenome_cfg_obj_seed *sd = calloc(cap, sizeof *sd);
	struct kgenome_cfg_obj_req rq;
	uint32_t i, ns = 0, ne = 0, m = 0;

	/* where code may be: the table's entries and further ranges (merged; a function's bytes are its extent, as the walk's owners make it), the whole buffer with no table */
	for (i = 0; fs && ext && i < fs->n; i++)
		if (fs->v[i].off < n && fs->v[i].len) {
			ext[ne].off = fs->v[i].off;
			ext[ne++].len = fs->v[i].len < n - fs->v[i].off ? fs->v[i].len : n - fs->v[i].off;
			sd[ns].off = fs->v[i].off;
			sd[ns++].src = 1u;
		}
	for (i = 0; fs && ext && i < fs->n_rng; i++)
		if (fs->rng[i].off < n && fs->rng[i].len) {
			ext[ne].off = fs->rng[i].off;
			ext[ne++].len = fs->rng[i].len < n - fs->rng[i].off ? fs->rng[i].len : n - fs->rng[i].off;
		}
	if (ext && !fs) {
		ext[ne].off = 0;
		ext[ne++].len = n;
		sd[0].off = 0;
		sd[ns++].src = 1u;
	}
	if (ext && ne) {
		qsort(ext, ne, sizeof *ext, cut_ext_cmp);
		for (i = 1; i < ne; i++) {
			if (ext[i].off <= ext[m].off + ext[m].len) {
				const uint64_t e = ext[i].off + ext[i].len;

				if (e > ext[m].off + ext[m].len)
					ext[m].len = e - ext[m].off;
			} else {
				ext[++m] = ext[i];
			}
		}
		ne = m + 1u;
	}
	kgenome_cell_space_init(&sp, obj, b, n);
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = ext;
	rq.n_ext = ne;
	rq.seed = sd;
	rq.n_seed = ns;
	rq.anchor.root = KGENOME_BROKEN;
	(void)kgenome_cfg_obj_build(&rq, g);
	kgenome_fntab_blocks_own(g, NULL);
	free(sd);
	free(ext);
}

#endif /* CUT_KIT_H */
