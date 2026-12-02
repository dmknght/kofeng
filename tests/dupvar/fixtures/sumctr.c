/* SUMCTR: a counter whose block dominates the exclusive blocks of other counters: it is their sum kept twice. */
#include <stdint.h>

struct stats { uint64_t considered, by_size, by_kind, ran; };

/* EXPECT SUMCTR report struct stats.considered struct stats.by_kind + struct stats.by_size + struct stats.ran note~exact */
int filter(struct stats *st, int size_ok, int kind_ok)
{
	st->considered++;
	if (!size_ok) { st->by_size++; return 0; }
	if (!kind_ok) { st->by_kind++; return 0; }
	st->ran++;
	return 1;
}
/* a counter in a loop is not a sum of its branches */
struct lp { uint64_t seen, odd, even; };
/* EXPECT-NOT SUMCTR * struct lp.seen * */
void loop(struct lp *l, int n) { for (int i = 0; i < n; i++) { l->seen++; if (i & 1) l->odd++; else l->even++; } }
