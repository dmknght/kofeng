/*
 * draft_cat.h - a Pathogens catalog for the draft tests (owner, 2026-11-27: a unit chooses a family and a variant, its type is the
 * variant's: kof_famcat_variant_type). Family Mirai, one variant per malware type of the catalog's list, each declaring that one type -
 * Mirai_A is Botnet - so a test names a unit's type by giving it the variant that carries it (dc_unit). dc_init lends the catalog to the
 * editor (kof_editor.cat). A test's own state, not the engine's.
 */
#ifndef KOF_TEST_DRAFT_CAT_H
#define KOF_TEST_DRAFT_CAT_H

#include "../../libkofeng/verdictor/famcat.h"
#include "../../libkofeng/verdictor/catstore.h"

static struct kof_famcat_fam dc_fam[4];
static struct kof_famcat_var dc_var[64];
static struct kof_famcat     dc_cat;

static __attribute__((unused)) void dc_init(struct kof_editor *e)
{
	uint32_t f = 0, v, i;

	kof_famcat_init(&dc_cat, dc_fam, 4u, dc_var, 64u);
	(void)kof_famcat_add_family(&dc_cat, "Mirai", NULL, 1u << KOF_MALTYPE_BOTNET, &f);
	for (i = 0; i < kof_famcat_type_count(); i++) {
		uint32_t t = kof_famcat_type_value(i);

		if (t != (uint32_t)KOF_MALTYPE_BOTNET && t < 32u)
			(void)kof_famcat_add_variant(&dc_cat, f, NULL, 1u << t, 0u, &v);
	}
	e->cat = &dc_cat;
}

/* The variant of Mirai whose one type is `type`, or "Mirai_none" (a name the catalog does not have: no type). */
static __attribute__((unused)) const char *dc_variant(uint32_t type)
{
	uint32_t i;

	for (i = 0; i < dc_cat.n_var; i++)
		if (type < 32u && dc_cat.var[i].types == 1u << type)
			return dc_cat.var[i].name;
	return "Mirai_none";
}

/* A unit's family and variant for a unit of `type` (64-byte fields, struct cond / struct group). */
static __attribute__((unused)) void dc_unit(char *fam, char *var, uint32_t type)
{
	snprintf(fam, 64, "%s", "Mirai");
	snprintf(var, 64, "%s", dc_variant(type));
}

/* The catalog of a directory of Pathogens sources (the tree's bases/pathogens) lent to the editor instead: what a test that regenerates the
 * tree's own diagnoses needs, so the type a unit is written with is the one the real variant gives. 1 when it loaded. */
static __attribute__((unused)) int dc_load(struct kof_editor *e, const char *dir)
{
	static struct kof_catstore st;

	kof_famcat_init(&dc_cat, dc_fam, 4u, dc_var, 64u);
	kof_catstore_init(&st);
	e->cat = &dc_cat;
	return kof_famcat_load(&dc_cat, &st, dir) == KOF_CATSTORE_IO_OK;
}

#endif
