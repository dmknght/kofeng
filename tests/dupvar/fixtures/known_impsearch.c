/* Known case impsearch `bytes` (removed by the agent of merge G, 2026-12-01): the table's byte size was stored beside
 * its count, always n * 8. */
#include <stdint.h>

struct kgenome_impsearch { uint64_t *h; uint32_t n, cap; uint64_t bytes; };

/* EXPECT DERIVED report struct kgenome_impsearch.bytes struct kgenome_impsearch.n */
int imp_add(struct kgenome_impsearch *s, uint64_t hash)
{
	if (s->n == s->cap)
		return 0;
	s->h[s->n++] = hash;
	s->bytes = (uint64_t)s->n * sizeof *s->h;
	return 1;
}
