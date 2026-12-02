/* TEXTFACT: a field written from, or under a condition on, a string search or compare (item 3). */
#include <stdint.h>
#include <string.h>

struct ent { char name[32]; int is_view; int kind; };
struct verdict { char packer[24]; uint64_t version; };

/* the norm-in-a-name shape of rule 3: the flag re-derived from a stored name */
/* EXPECT TEXTFACT field-text struct ent.is_view strstr */
void mark(struct ent *e) { if (strstr(e->name, "norm")) e->is_view = 1; }

/* the PN-2 shape: a packer name cut out of a note's text */
/* EXPECT TEXTFACT text struct verdict.packer strrchr */
void on_note(const char *what, uint64_t value, struct verdict *v)
{
	if (!v->packer[0]) {
		const char *dot = strrchr(what, '.');
		size_t n = dot ? (size_t)(dot - what) : strlen(what);

		if (n >= sizeof v->packer)
			n = sizeof v->packer - 1u;
		memcpy(v->packer, what, n);
		v->packer[n] = '\0';
	}
	if (!v->version)
		v->version = value;
}
/* EXPECT-NOT TEXTFACT * struct verdict.version * */

/* MUTANT "if (strstr(e->name, \"norm\")) e->is_view = 1;" "if (e->kind == 4) e->is_view = 1;" GONE TEXTFACT field-text struct ent.is_view strstr */
