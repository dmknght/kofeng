/* DERIVED: a field assigned an expression of ONE other field and constants (item 1). */
#include <stdint.h>

struct imp { uint32_t n; uint64_t bytes; uint64_t end, last, words, lim; uint64_t off, base, va; uint32_t cnt; };

/* the impsearch shape: bytes kept beside n, always n * 8 */
/* EXPECT DERIVED report struct imp.bytes struct imp.n */
void grow(struct imp *s) { s->n++; s->bytes = (uint64_t)s->n * 8u; }
/* EXPECT DERIVED report struct imp.last struct imp.end */
void last(struct imp *s) { s->last = s->end - 1; }
/* EXPECT DERIVED report struct imp.words struct imp.bytes */
void words(struct imp *s) { s->words = s->bytes >> 3; }
/* EXPECT DERIVED report struct imp.lim struct imp.end */
void lim(struct imp *s) { s->lim = s->end < 64 ? s->end : 64; }
/* two fields are not one: not DERIVED */
/* EXPECT-NOT DERIVED * struct imp.va struct imp.off */
void va(struct imp *s) { s->va = s->off + s->base; }
/* a counter is not a copy of itself */
/* EXPECT-NOT DERIVED * struct imp.cnt struct imp.cnt */
void count(struct imp *s) { s->cnt += 2; }

/* MUTANT "s->bytes = (uint64_t)s->n * 8u;" "s->bytes += 8u;" GONE DERIVED report struct imp.bytes struct imp.n */
