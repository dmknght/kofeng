/* SAMEVAL: one value (not a field) stored into two fields of one struct, in two functions. */
#include <stdint.h>

struct st { uint64_t a, b, c; };
uint64_t now(void);

/* EXPECT SAMEVAL report struct st.a struct st.b */
void f1(struct st *s, uint64_t v) { s->a = v; s->b = v; }
void f2(struct st *s) { uint64_t t = now(); s->a = t; s->b = t; }
/* one function only: class single */
/* EXPECT SAMEVAL single struct st.b struct st.c */
void f3(struct st *s, uint64_t v) { s->c = s->b = v; }

/* MUTANT "s->a = t; s->b = t;" "s->a = t; s->b = 1;" GONE SAMEVAL report struct st.a struct st.b */
