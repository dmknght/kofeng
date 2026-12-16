/*
 * kofexamine/emurep - the forced run's report as lines (kof_inspect_emu_report, kofinspect_emu.c) over hostile profiles.
 *
 *   kofexamine/emurep   byte 0 the number of groups (0..7), byte 1 the number of trace records (0..7), byte 2 after how many
 *                       lines the reader answers "no more" (0: never), then the raw bytes of the profile, the groups and the
 *                       trace records in that order (missing bytes are zero); kinds and subkinds are folded into what the
 *                       report draws and the trace's numbers into a small space so producers and uses meet. What the engine guarantees is kept: the text of a
 *                       group ends inside its array, and a name or module is NULL or static text; every number is the input's.
 *                       A live event also carries what the engine appends for the stream (kofemuprof.h): text_full (printable
 *                       bytes, tab, newline, carriage return, NUL-ended) and data (any byte) from the input's next bytes, at
 *                       most 300 each, data_total any number; the profile's groups leave them NULL, as the engine does.
 *                       Held: every line is printable ASCII (a guest byte escaped, at most 4 columns a byte) and no longer than
 *                       the row's fixed part plus its payload's escaped length, the text counted three times (lines are whole since 2026-12-16: the cut is
 *                       the front end's); once the reader said no more, it is not called again; the call reads nothing outside
 *                       the profile or the payload (the sanitiser).
 */
#include <stdlib.h>
#include <string.h>

#include "../../../kofexamine/kofinspect.h"
#include "../../lib/fuzz_drv.h"

struct rd {
	struct fz_ctx *c;
	unsigned lines, stop_after, after_stop;
	int stopped;
	size_t most;            /* the longest a line may be */
};

#define ROW_FIXED 512u          /* a row less its text and payload: columns, a call with eight arguments, flags */
#define ROW_TEXTS 3u            /* a row says its text at most three times: the peer, query=, the argument */

static int line(void *u, const struct kof_inspect_line *ln)
{
	struct rd *r = u;
	const char *s, *text = ln->text;
	unsigned i, end = 0;

	FZ_CHECK(r->c, (unsigned)ln->role <= KOF_INSPECT_EMU_EXCEPTION, "a line carries a role that is not one");
	if (r->stopped)
		r->after_stop++;
	for (s = text; *s; s++)
		FZ_CHECK(r->c, (unsigned char)*s >= 32 && (unsigned char)*s <= 126, "a line carries a byte that is not printable");
	FZ_CHECK(r->c, (size_t)(s - text) < (r->most ? r->most : ROW_FIXED + ROW_TEXTS * 4u * KOF_EMU_PROF_TEXT),
		 "a line is longer than its row and payload");
	FZ_CHECK(r->c, ln->n_span <= KOF_INSPECT_SPANS, "more fields than a line holds");
	for (i = 0; i < ln->n_span && i < KOF_INSPECT_SPANS; i++) {
		const struct kof_inspect_span *f = &ln->span[i];

		FZ_CHECK(r->c, f->field >= KOF_INSPECT_F_SEQ && f->field <= KOF_INSPECT_F_KIND, "a field of no kind");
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
	static char tf[8][301];
	static uint8_t dt[8][300];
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
	for (i = 0; i < ng; i++) {
		uint8_t ln[2] = { 0, 0 };
		uint64_t tot;
		size_t k;

		take(ln, sizeof ln, &in, &n);
		take(&tot, sizeof tot, &in, &n);
		g[i].text_full_len = (uint32_t)(ln[0] % 2u ? (ln[0] * 3u) % 301u : 0u);
		take(tf[i], g[i].text_full_len, &in, &n);
		for (k = 0; k < g[i].text_full_len; k++)        /* the emulator's text: printable, tab, newline, return */
			if (tf[i][k] != '\t' && tf[i][k] != '\n' && tf[i][k] != '\r' && ((unsigned char)tf[i][k] < 32u || (unsigned char)tf[i][k] > 126u))
				tf[i][k] = (char)(32 + (unsigned char)tf[i][k] % 95u);
		tf[i][g[i].text_full_len] = 0;
		g[i].text_full = g[i].text_full_len ? tf[i] : NULL;
		g[i].data_len = ln[1] % 2u ? (ln[1] * 3u) % 301u : 0u;
		take(dt[i], (size_t)g[i].data_len, &in, &n);
		g[i].data = g[i].data_len ? dt[i] : NULL;
		g[i].data_total = tot;
		kof_inspect_emu_event(&g[i], line, &(struct rd){ .c = c, .most = ROW_FIXED + 4u * g[i].data_len +
								       ROW_TEXTS * 4u * (g[i].text_full_len + sizeof g[i].text) });
		g[i].text_full = NULL;                          /* a profile's group: none */
		g[i].text_full_len = 0;
		g[i].data = NULL;
		g[i].data_len = g[i].data_total = 0;
		g[i].data_kind = 0;
	}
	kof_inspect_emu_report(&res, NULL, line, &r);
	FZ_CHECK(c, r.after_stop == 0, "the reader was called after it said no more");
	return 0;
}

FZ_ADAPTER(kx_emurep, .name = "kofexamine/emurep", .covers = "kof_inspect_emu_report kof_inspect_emu_event", .shape = FZ_REQ, .seeds = seeds, .run = run);
