/* COTEST: an enum value and a bool of one struct tested together, in two functions (item 3). */
struct entry { int kind; int is_view; int n; };

/* EXPECT COTEST report struct entry.is_view struct entry.kind */
int is_norm(const struct entry *e) { return e->kind == 3 && e->is_view; }
int count_norm(const struct entry *e, int c) { if (e->kind == 3 && e->is_view) c++; return c; }
/* one function: not reported */
/* EXPECT-NOT COTEST * struct entry.kind struct entry.n */
int once(const struct entry *e) { return e->kind == 2 && e->n > 4; }
