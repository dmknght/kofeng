/*
 * kofexamine/emurep - the forced run's report as lines (kof_inspect_emu_report, kofinspect_emu.c) over hostile profiles.
 *
 *   kofexamine/emurep   byte 0 the number of groups (0..7), byte 1 the number of trace records (0..7), byte 2 after how many
 *                       lines the reader answers "no more" (0: never), then the raw bytes of the profile, the groups and the
 *                       trace records in that order (missing bytes are zero); kinds and subkinds are folded into what the
 *                       report draws and the trace's numbers into a small space so producers and uses meet. What the engine guarantees is kept: the text of a
 *                       group ends inside its array, and a name or module is NULL or static text; every number is the input's.
 *                       Held: every line is printable ASCII and shorter than a line; once the reader said no more, it is not
 *                       called again; the call reads nothing outside the profile (the sanitiser).
 */
#include <stdlib.h>
#include <string.h>

#include "../../../kofexamine/kofinspect.h"
#include "../../lib/fuzz_drv.h"

struct rd {
	struct fz_ctx *c;
	unsigned lines, stop_after, after_stop;
	int stopped;
};

static int line(void *u, const struct kof_inspect_line *ln)
{
	struct rd *r = u;
	const char *s, *text = ln->text;
	unsigned i, end = 0;

	FZ_CHECK(r->c, (unsigned)ln->role <= KOF_INSPECT_EMU_SEGMENT, "a line carries a role that is not one");
	if (r->stopped)
		r->after_stop++;
	for (s = text; *s; s++)
		FZ_CHECK(r->c, (unsigned char)*s >= 32 && (unsigned char)*s <= 126, "a line carries a byte that is not printable");
	FZ_CHECK(r->c, (size_t)(s - text) < 176u, "a line is longer than a line");
	FZ_CHECK(r->c, ln->n_span <= KOF_INSPECT_SPANS, "more fields than a line holds");
	for (i = 0; i < ln->n_span && i < KOF_INSPECT_SPANS; i++) {
		const struct kof_inspect_span *f = &ln->span[i];

		FZ_CHECK(r->c, f->field >= KOF_INSPECT_F_SEQ && f->field <= KOF_INSPECT_F_MINOR, "a field of no kind");
		FZ_CHECK(r->c, f->len && f->off >= end && (size_t)f->off + f->len <= (size_t)(s - text),
			 "a field is empty, out of order or past the text");
		end = (unsigned)f->off + f->len;
	}
	r->lines++;
	if (r->stop_after && r->lines >= r->stop_after) {
		r->stopped = 1;
		return 0;
	}
	return 1;
}

static void take(void *dst, size_t sz, const uint8_t **in, size_t *n)
{
	const size_t k = *n < sz ? *n : sz;

	memset(dst, 0, sz);
	memcpy(dst, *in, k);
	*in += k;
	*n -= k;
}

static void seeds(struct fz_corpus *c)
{
	static uint8_t s[2048];
	unsigned i;

	memset(s, 0, sizeof s);
	s[0] = 3;
	s[1] = 2;
	for (i = 3; i < sizeof s; i++)
		s[i] = (uint8_t)(i * 37u);
	fz_corpus_add(c, "emurep", s, sizeof s);
	s[2] = 2;
	fz_corpus_add(c, "emurep", s, 600);
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	static struct kof_emu_obs_group g[8];
	static struct kof_emu_trace t[8];
	struct kof_emu_profile p;
	struct kof_result res;
	struct rd r;
	unsigned ng, nt, i;

	if (n < 3)
		return 0;
	ng = in[0] % 8u;
	nt = in[1] % 8u;
	memset(&r, 0, sizeof r);
	r.c = c;
	r.stop_after = in[2] % 16u;
	in += 3;
	n -= 3;
	take(&p, sizeof p, &in, &n);
	for (i = 0; i < ng; i++) {
		take(&g[i], sizeof g[i], &in, &n);
		g[i].kind = 1u + g[i].kind % 7u;               /* a kind the report draws (CALL..EXCEPTION), else no row is reached */
		g[i].subkind %= 8u;
		g[i].name = (g[i].kind & 1u) ? "name" : NULL;   /* the engine's static text, or none */
		g[i].module = (g[i].kind & 2u) ? "module.dll" : NULL;
		g[i].text[sizeof g[i].text - 1u] = 0;          /* the engine always ends it */
	}
	for (i = 0; i < nt; i++) {
		take(&t[i], sizeof t[i], &in, &n);
		t[i].kind = 1u + t[i].kind % 7u;
		t[i].subkind %= 8u;
		t[i].phase %= 3u;
		t[i].seq %= 64u;                               /* small sequence numbers, so a use can find a producer before it */
		t[i].va %= 0x400u;
		t[i].buf %= 0x400u;
		t[i].len %= 0x40u;
		t[i].span %= 0x80u;
	}
	p.n_group = ng;
	p.group = g;
	p.n_trace = nt;
	p.trace = t;
	memset(&res, 0, sizeof res);
	res.n_emu_profile = 1;
	res.emu_profile = &p;
	for (i = 0; i < ng; i++)
		kof_inspect_emu_event(&g[i], line, &(struct rd){ .c = c });
	kof_inspect_emu_report(&res, NULL, line, &r);
	FZ_CHECK(c, r.after_stop == 0, "the reader was called after it said no more");
	return 0;
}

FZ_ADAPTER(kx_emurep, .name = "kofexamine/emurep", .covers = "kof_inspect_emu_report kof_inspect_emu_event", .shape = FZ_REQ, .seeds = seeds, .run = run);
