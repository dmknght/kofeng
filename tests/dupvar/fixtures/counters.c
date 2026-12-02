/* COUPLED: two counters moved in the same blocks; the apart site is where they disagree. */
#include <stdint.h>

struct ctr { uint64_t objects, files, other; };

/* EXPECT COUPLED report struct ctr.files struct ctr.objects note~solo@counters.c */
void a(struct ctr *c, int k) { if (k) { c->objects++; c->files++; } }
void b(struct ctr *c) { c->objects++; c->files++; }
void d(struct ctr *c) { c->objects++; c->files++; }
void e(struct ctr *c) { c->objects++; c->files++; }
void solo(struct ctr *c) { c->files++; }
/* moved in different blocks: not coupled */
/* EXPECT-NOT COUPLED * struct ctr.objects struct ctr.other */
void g(struct ctr *c, int k) { c->objects++; if (k) c->other++; }

/* MUTANT "void e(struct ctr *c) { c->objects++; c->files++; }" "void e(struct ctr *c) { c->objects++; }" GONE COUPLED report struct ctr.files struct ctr.objects */
