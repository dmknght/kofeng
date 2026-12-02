/* Known case OBF-ISL-2 (scan_forms.c): an island reaches the host as a child object (evaluator) or as a PLACE record
 * (island table). The two carriers are filled from different inputs and no value flows between them, so value flow
 * cannot join them: a stated limit of the tool, pinned here so a change that starts to report it is noticed. */
#include <stdint.h>

struct place { uint64_t at, len; };
struct child { uint64_t off, size; };
struct isl { uint64_t off, len; };
void declare_child(struct child *c);

void as_place(struct place *p, const struct isl *i) { p->at = i->off; p->len = i->len; }
void as_child(const uint8_t *text, uint64_t from, uint64_t to)
{
	struct child c;

	c.off = from;
	c.size = to - from;
	declare_child(&c);
	(void)text;
}
/* What the tool does see is one side alone: the island table copied into the PLACE record (a MIRROR_X of the table). */
/* EXPECT MIRROR_X report struct place.at struct isl.off */
/* EXPECT-NOT SAMEFN * * * */
/* EXPECT-NOT MIRROR_X report struct child.off * */
