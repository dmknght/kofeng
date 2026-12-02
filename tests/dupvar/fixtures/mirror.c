/* MIRROR: a field assigned a plain copy of another field, by every route the tool follows. */
#include <stdint.h>
#include <string.h>

struct led { uint64_t used, peak; };
struct box { struct led led; };
struct obj {
	uint64_t held, qz, mk, wn, size, last;
	uint32_t small;
	char tag[16], tag2[16];
	uint64_t big[4], big2[4];
};
struct req { uint64_t size; };
uint64_t g_seen;

/* EXPECT MIRROR_SAME report struct obj.held struct obj.mk */
void plain(struct obj *o) { o->held = o->mk; }
/* EXPECT MIRROR_SAME report struct obj.small struct obj.wn */
void cast(struct obj *o) { o->small = (uint32_t)o->wn; }
/* EXPECT MIRROR_X report struct obj.size struct led.used */
void through_local(struct obj *o, struct led *l) { uint64_t t = l->used; o->size = t; }
/* EXPECT MIRROR_SAME report struct obj.tag2 struct obj.tag note~memcpy */
void copy_call(struct obj *o, size_t n) { memcpy(o->tag2, o->tag, n); }
/* EXPECT MIRROR_SAME report struct obj.big2 struct obj.big */
void copy_fixed(struct obj *o) { memcpy(o->big2, o->big, sizeof o->big); }
uint64_t box_used(const struct box *b) { return b ? b->led.used : 0; }
/* EXPECT MIRROR_X report struct obj.last struct box.led.used note~getter box_used */
void via_getter(struct obj *o, const struct box *b) { o->last = box_used(b); }
static void set_qz(struct obj *o, uint64_t v) { o->qz = v; }
/* EXPECT MIRROR_SAME report struct obj.qz struct obj.size note~setter set_qz */
void via_setter(struct obj *o) { set_qz(o, o->size); }
/* EXPECT MIRROR_X report global g_seen struct obj.held */
void to_global(const struct obj *o) { g_seen = o->held; }

/* a high-water mark is history, not a copy: class hwm, and so is its reset */
/* EXPECT MIRROR_SAME hwm struct led.peak struct led.used */
/* EXPECT-NOT MIRROR_SAME report struct led.peak struct led.used */
void charge(struct led *l, uint64_t n) { l->used += n; if (l->used > l->peak) l->peak = l->used; }
void reset(struct led *l) { l->peak = l->used; }

/* a = b = 0 is one constant written twice: class chain */
/* EXPECT MIRROR_SAME chain struct obj.wn struct obj.mk */
void zero(struct obj *o) { o->wn = o->mk = 0; }

/* a request on the stack is filled from fields: class transient */
uint64_t consume(const struct req *r);
/* EXPECT MIRROR_X transient local consume_req@mirror.c:rq.size struct obj.size */
uint64_t consume_req(const struct obj *o) { struct req rq; rq.size = o->size; return consume(&rq); }

/* MUTANT "o->held = o->mk;" "o->held = 7;" GONE MIRROR_SAME report struct obj.held struct obj.mk */
/* MUTANT "o->last = box_used(b);" "o->last = 3;" GONE MIRROR_X report struct obj.last struct box.led.used */
