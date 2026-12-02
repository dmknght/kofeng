/* The method does not read names: known_d1bn2.c with every name replaced must give the same row. */
#include <stdint.h>

struct q1 { uint64_t x3, x4, x5; };
struct q2 { struct q1 zz; uint64_t m9; };
struct q3 { struct q2 kk; };
struct q4 { struct q3 pp; };
void r1(struct q4 *a, uint64_t n);

/* EXPECT MIRROR_X report struct q4.pp.kk.m9 struct q1.x3 */
void w0(struct q4 *a)
{
	struct q1 *b = &a->pp.kk.zz;
	const uint64_t c = b->x4 > b->x3 ? b->x4 : b->x3;

	if (c > a->pp.kk.m9)
		r1(a, c - a->pp.kk.m9);
	a->pp.kk.m9 = b->x3;
	b->x4 = b->x3;
}
