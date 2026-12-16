/* kv_emu.c - materialize the forced run while its profile is still borrowed: the rows are the shared report's
 * (kof_inspect_emu_report, kofinspect_emu.c), kept on the object for the Dashboard.
 */
#include "kv_props_private.h"

#define REPORT_ROWS 128u
#define REPORT_WIDTH 176u
struct kv_emu_report {
	unsigned n, cut;
	char row[REPORT_ROWS][REPORT_WIDTH];
};

/* One line of the shared report into the object's rows; 0 when the rows are full. */
static int keep_line(void *u, const struct kof_inspect_line *ln)
{
	struct kv_emu_report *r = u;
	const char *text = ln->text;
	const int cut = ln->cut;

	if (r->n == REPORT_ROWS) {
		r->cut = 1;
		return 0;
	}
	snprintf(r->row[r->n++], REPORT_WIDTH, "%s", text);
	if (cut || strlen(text) >= REPORT_WIDTH)        /* the line is whole (kofinspect.h): a row holds what fits */
		r->cut = 1;
	return 1;
}

void kv_emu_keep(struct object *o, const struct kof_result *res)
{
	struct kv_emu_report *r;
	uint32_t i;
	uint8_t caps[8192];  /* a bit for each 16-bit Nucleo capability */

	if (!res->n_emu_profile || !res->emu_profile)
		return;
	/* Compare only positive evidence in the selected row's existing lineage.
	 * Empty or partial static results cannot establish a dynamic-only claim. */
	memset(caps, 0, sizeof caps);
	for (i = 0; o->lineage && i < o->n_lineage; i++) {
		const uint16_t cap = o->lineage[i].cap;

		caps[cap >> 3] |= (uint8_t)(1u << (cap & 7u));
	}
	r = calloc(1, sizeof *r);
	if (!r)
		return;
	free(o->emu_report);
	o->emu_report = r;
	kof_inspect_emu_report(res, caps, keep_line, r);
}

void kv_emu_rows(const struct object *o)
{
	const struct kv_emu_report *r = o->emu_report;
	unsigned i;

	if (!r)
		return;
	prop_head("Emulator behaviour");
	for (i = 0; i < r->n; i++)
		prop_add("  %s", r->row[i]);
	if (r->cut)
		prop_say(A_WARN, "Display limit reached");
}
