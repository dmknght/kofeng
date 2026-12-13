/*
 * regions_lib.h - for a test that builds the static library's spans by hand (a `struct kgenome_true_all`, the finder's list) and hands them to something that now
 * asks the object's MAP (regions.h): t_lib_map declares the spans into one map and returns it. A map made by an earlier call is given back first, so the pointer is
 * good until the next call; the last one stays reachable through the static (no leak report). Test-only.
 */
#ifndef KOF_TEST_REGIONS_LIB_H
#define KOF_TEST_REGIONS_LIB_H

#include <string.h>
#include <kgenome.h>

static inline const struct kgenome_regions *t_lib_map(const struct kgenome_true_all *l)
{
	static struct kgenome_regions m;
	struct kgenome_regions_cfg cfg;

	memset(&cfg, 0, sizeof cfg);
	cfg.size = UINT64_C(1) << 40;
	kgenome_regions_free(&m);
	if (kgenome_regions_init(&m, &cfg) != KGENOME_OK)
		return NULL;
	(void)kgenome_true_declare(l, &m, NULL);
	return &m;
}

/* The two questions the finder's span list used to answer by itself (kgenome_true_touches, kgenome_true_has_addr, removed: the object's map is the one carrier), asked of a
 * list a test built: any byte of [off, off + len) a library; the same for an address range. */
static inline int t_true_touches(const struct kgenome_true_all *l, uint64_t off, uint64_t len)
{
	return l && kgenome_regions_has_lib(t_lib_map(l), off, len);
}

static inline int t_true_has_addr(const struct kgenome_elf_info *e, const struct kgenome_true_all *l, uint64_t va, uint64_t size)
{
	return e && l && kgenome_true_in_regions(e, t_lib_map(l), va, size);
}

#endif /* KOF_TEST_REGIONS_LIB_H */
