/* STALE: a named local holds a copy of a field, the field moves, the local is read after (item 4, long-lived locals). */
#include <stdint.h>

struct w { uint64_t used, cap; };
void grow(struct w *x, uint64_t n);
void report(uint64_t v);

/* EXPECT STALE report local stale_read@stale.c:have struct w.used */
void stale_read(struct w *x, uint64_t n)
{
	uint64_t have = x->used;
	x->used = have + n;
	report(have);
}
/* a saved value compared with the fresh one is a deliberate snapshot */
/* EXPECT STALE snapshot local snap@stale.c:old struct w.cap */
int snap(struct w *x, uint64_t n)
{
	uint64_t old = x->cap;
	x->cap = n;
	return old != x->cap;
}
/* read before the write only: not stale */
/* EXPECT-NOT STALE * local fresh@stale.c:v struct w.used */
void fresh(struct w *x)
{
	uint64_t v = x->used;
	report(v);
	x->used = 0;
}

/* MUTANT "	report(have);" "	report(x->used);" GONE STALE report local stale_read@stale.c:have struct w.used */
