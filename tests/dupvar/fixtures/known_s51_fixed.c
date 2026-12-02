/* Known case S5-1 AFTER the fix (main 2026-12-01: objctx_diag_form.c oc_diag_forms, scan_facts.c sx_prefilter):
 * `considered` is the sum of the outcome counters; both are counted now; the sum is still a counter of its own. */
#include <stdint.h>

struct kof_stats { uint64_t considered, ran, by_target, by_size, by_arch, by_subtype, by_region; };
struct kof_result { uint64_t examined; };
struct kof_module { uint32_t scan_mask; };
struct kof_scanner { struct kof_stats st; };
enum { KOF_PRECOND_OK, KOF_PRECOND_TARGET, KOF_PRECOND_SIZE, KOF_PRECOND_ARCH, KOF_PRECOND_SUBTYPE };
int kof_module_precond(const struct kof_module *m);

/* EXPECT SUMCTR report struct kof_stats.considered struct kof_stats.by_arch + struct kof_stats.by_region + struct kof_stats.by_size + struct kof_stats.by_subtype + struct kof_stats.by_target + struct kof_stats.ran */
int sx_prefilter(const struct kof_module *m, uint32_t present, struct kof_stats *st, struct kof_result *out)
{
	st->considered++;
	switch (kof_module_precond(m)) {
	case KOF_PRECOND_TARGET:  st->by_target++;  return 0;
	case KOF_PRECOND_SIZE:    st->by_size++;    return 0;
	case KOF_PRECOND_ARCH:    st->by_arch++;    return 0;
	case KOF_PRECOND_SUBTYPE: st->by_subtype++; return 0;
	case KOF_PRECOND_OK:      break;
	}
	if (m->scan_mask && !(m->scan_mask & present)) {
		st->by_region++;
		return 0;
	}
	st->ran++;
	if (out)
		out->examined++;
	return 1;
}
int pipeline(struct kof_scanner *sc, const struct kof_module *m, struct kof_result *out)
{
	return sx_prefilter(m, 1u, &sc->st, out);
}
void oc_diag_forms(struct kof_scanner *sc, int asked)
{
	if (asked)
		sc->st.considered++, sc->st.ran++;
}
/* EXPECT-NOT SUMCTR report * * note~apart= */
