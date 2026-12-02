/* SAMEFN: two fields each assigned the same function of the same fields, with no copy between them (item 2). */
#include <stdint.h>

struct src { uint64_t p, q; };
struct dst { uint64_t total, sum, other; };
uint64_t pick(uint64_t a);

/* EXPECT SAMEFN report struct dst.sum struct dst.total */
void one(struct dst *d, const struct src *s) { d->total = s->p * 4 + s->q; }
void two(struct dst *d, const struct src *s) { d->sum = s->q + s->p * 4; }
/* a call on the same field is the same computation too */
/* EXPECT SAMEFN report struct dst.other struct dst.total */
void three(struct dst *d, const struct src *s) { d->other = pick(s->p); }
void four(struct dst *d, const struct src *s) { d->total = pick(s->p); }
/* EXPECT-NOT SAMEFN * struct dst.other struct dst.sum */

/* MUTANT "d->sum = s->q + s->p * 4;" "d->sum = s->q + s->p * 5;" GONE SAMEFN report struct dst.sum struct dst.total */

/* two elements of one table are two values: not the same computation */
struct tab { uint32_t at[8]; uint64_t base; };
struct walk { uint64_t a, a_end; };
/* EXPECT-NOT SAMEFN * struct walk.a struct walk.a_end */
void begin(struct walk *w, const struct tab *t, uint32_t k) { w->a = t->base + t->at[k]; w->a_end = t->base + t->at[k + 1]; }
