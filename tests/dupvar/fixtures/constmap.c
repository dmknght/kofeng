/* CONSTMAP: two fields written together with constants, one always determined by the other (item 3: an enum and a bool). */
#include <stdint.h>

enum ent_kind { ENT_RAW = 1, ENT_UNPACKED = 2, ENT_NORMALIZED = 3 };
struct entry { enum ent_kind kind; int is_view; int flags; uint64_t at; };

/* EXPECT CONSTMAP report struct entry.is_view struct entry.kind note~bijective */
void as_view(struct entry *e) { e->kind = ENT_NORMALIZED; e->is_view = 1; }
void as_raw(struct entry *e) { e->kind = ENT_RAW; e->is_view = 0; }
void as_view2(struct entry *e, uint64_t at) { e->at = at; e->kind = ENT_NORMALIZED; e->is_view = 1; }
/* all zero is a reset, not a mapping */
/* EXPECT-NOT CONSTMAP * struct entry.at struct entry.flags */
void clear(struct entry *e) { e->flags = 0; e->at = 0; }
void clear2(struct entry *e) { e->flags = 0; e->at = 0; }

/* MUTANT "void as_raw(struct entry *e) { e->kind = ENT_RAW; e->is_view = 0; }" "void as_raw(struct entry *e) { e->kind = ENT_RAW; e->is_view = 1; }" GONE CONSTMAP report struct entry.is_view struct entry.kind */
