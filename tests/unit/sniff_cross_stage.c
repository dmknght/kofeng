/*
 * sniff_cross_stage - the sniff, then the script lexer, then the TEXT route's graph, through the public scan (kscan_explain): what a script with no
 * shebang, or with a foreign marker inside a string, comes out as. Constructed bytes only.
 *
 * THE ORACLE IS THE SAME TEXT WITH A SHEBANG. `#!/usr/bin/env python3` names the language outright (a shebang outranks every guess, script_parse.c),
 * so the shebang twin of a row is typed Python by the sniff, lexed by the Python lexer and read by the TEXT route; its graph (the distinct nucleo
 * of its nodes, kdet_nucleo_seen) is what the row should give. The row without the shebang must give the same set: the Python a person reads does not
 * stop being Python because its first line is missing.
 *
 *   SNIFF-1  a Python script with no shebang and no tag: the tagless inference has no Python row, the file is "unrecognised" (anomaly_fmt UNKNOWN),
 *            no lexer runs and the graph is empty. Pinned: it reads as its twin the day tagless_kind types it.
 *   SNIFF-2  the same script with "<% ... %>" inside a string: the server-page tag is found anywhere in the window, the file is typed a server
 *            page and lexed as one, and the graph is empty. Pinned: it reads as its twin the day the marker inside a string stops deciding.
 *   control  the shebang twins, with and without the marker, give one non-empty graph (the marker inside a string changes nothing once the
 *            language is named): green today, and the oracle of the two rows above.
 *
 * Why the old tests missed them: (d) each stage had its own tests (script_parse's tag finders, the lexers, the TEXT route on a language the
 * caller names) and none ran a file whose language the SNIFF has to infer through to the graph.
 *
 * usage: sniff_cross_stage
 */
#define _GNU_SOURCE
#include "hostile_engine.h"
#include "known_miss.h"
#include <kofmod/kofsig.h>

#define NCAP 32u

struct seen {
	int      ok;
	uint8_t  afmt;
	uint32_t n;
	uint16_t cap[NCAP];
};

static kof_engine *eng;
static kof_scanner *scr;

static struct seen seen_of(const char *src)
{
	struct seen s;
	struct kof_scan_option o = he_opt();
	kdet_run *r = kscan_explain(scr, src, strlen(src), "s.py", &o);
	const struct kdet_object *root;

	memset(&s, 0, sizeof s);
	if (!r)
		return s;
	root = kdet_run_count(r) ? kdet_run_at(r, 0) : NULL;
	if (root && !kdet_run_status(r)) {
		s.ok = 1;
		s.afmt = root->res.anomaly_fmt;
		s.n = kdet_nucleo_seen(&root->res, s.cap, NCAP);
	}
	kdet_run_free(r);
	return s;
}

static int same(const struct seen *a, const struct seen *b)
{
	return a->n == b->n && a->n <= NCAP && !memcmp(a->cap, b->cap, a->n * sizeof a->cap[0]);
}

#define SHEBANG "#!/usr/bin/env python3\n"
#define BODY    "import os\nimport sys\n\ndef main():\n    os.system('id')\n\nif __name__ == '__main__':\n    main()\n"
#define MARKED  "import os\nbanner = \"<% not a page %>\"\n\ndef main():\n    os.system('id')\n\nmain()\n"

int main(void)
{
	struct seen twin, bare, mtwin, marked;
	char what[200];

	eng = keng_open(HE_DB);
	scr = eng ? kscan_new(eng) : NULL;
	CK(scr != NULL, "the engine opened");
	if (!scr)
		return 1;
	twin = seen_of(SHEBANG BODY);
	bare = seen_of(BODY);
	mtwin = seen_of(SHEBANG MARKED);
	marked = seen_of(MARKED);
	CK(twin.ok && bare.ok && mtwin.ok && marked.ok, "every scan answered");

	/* the oracle: the twins are scripts, read, and agree */
	CK(twin.afmt == KOF_FMT_SCRIPT && twin.n >= 1u, "control: the shebang twin is a script with a graph (fmt %u, %u nucleo)", twin.afmt, twin.n);
	CK(mtwin.afmt == KOF_FMT_SCRIPT && same(&mtwin, &twin), "control: a marker inside a string changes nothing once the language is named (%u vs %u nucleo)",
	   mtwin.n, twin.n);

	snprintf(what, sizeof what, "SNIFF-1: a Python script with no shebang reads fmt %u and %u nucleo (its twin: fmt %u, %u)", bare.afmt, bare.n, twin.afmt, twin.n);
	/* KNOWN DEFECT SNIFF-1 (2026-11-22, M): pinned here, end to end; flips to a CK when tagless_kind has a Python row. */
	KM_CHECK(bare.afmt == KOF_FMT_SCRIPT && same(&bare, &twin), what, "SNIFF-1");

	snprintf(what, sizeof what, "SNIFF-2: a Python script with \"<%%\" in a string reads fmt %u and %u nucleo (its twin: fmt %u, %u)", marked.afmt, marked.n,
		 mtwin.afmt, mtwin.n);
	/* KNOWN DEFECT SNIFF-2 (2026-11-22, M): pinned here, end to end; flips to a CK when a marker inside another language's string no longer types the file. */
	KM_CHECK(marked.afmt == KOF_FMT_SCRIPT && same(&marked, &mtwin), what, "SNIFF-2");

	kscan_free(scr);
	keng_close(eng);
	printf("sniff_cross_stage: %s\n", he_fails || km_failed() ? "FAIL" : "ok");
	return he_fails || km_failed() ? 1 : 0;
}
