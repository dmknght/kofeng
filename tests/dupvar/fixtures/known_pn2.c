/* Known case PN-2 (kofwatcher/kofmontrace_scan.c on_note): the report's packer name is cut out of the first note's text. */
#include <stdint.h>
#include <string.h>

struct kof_fp_verdict { char packer[32]; uint64_t packer_version; };
struct scan_sink { struct kof_fp_verdict *v; uint32_t f_version; };
uint32_t kverdict_fact_id(const char *name);

/* EXPECT TEXTFACT text struct kof_fp_verdict.packer strrchr */
void on_note(uint32_t fact, const char *what, uint64_t value, void *user)
{
	struct scan_sink *s = (struct scan_sink *)user;

	if (!s || !s->v || !what)
		return;
	if (!s->v->packer[0]) {
		const char *dot = strrchr(what, '.');
		size_t      n   = dot ? (size_t)(dot - what) : strlen(what);

		if (n >= sizeof s->v->packer)
			n = sizeof s->v->packer - 1u;
		memcpy(s->v->packer, what, n);
		s->v->packer[n] = '\0';
	}
	if (!s->f_version)
		s->f_version = kverdict_fact_id("version");
	if (fact == s->f_version && !s->v->packer_version)
		s->v->packer_version = value;
}
