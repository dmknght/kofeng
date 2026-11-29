/*
 * orbit/ca - the byte-drivable surface of compromise assessment (libkoforbit/ca, the host-pure part of grille's CA):
 * the text readers every collector parses configuration with, the name predicates of the anomaly rules, the command
 * line reader of resolve, and the Windows helpers (UTF-16, XML, the service failure actions blob).
 *
 *   ca_text   one input, every function: lines and words stay inside the input, a copy never passes its cap and is
 *             terminated, a join and a path2 either fit whole or answer 0, the name predicates agree with each other
 *             (a visible name has nothing hidden left in it), the distance is symmetric and bounded, the command
 *             reader's program is a prefix of the line, UTF-16 conversion stays inside its cap.
 *
 * The collectors and the anomaly APIs themselves read a ROOT or rows, not bytes: tests/fuzz/exempt/ca1.txt names them
 * with the unit test that drives them.
 */
#include "orbit_fx.h"

#include "ca.h"
#include "ca_anom.h"
#include "cautil.h"
#include "wca.h"

static void seeds_ca(struct fz_corpus *c)
{
	static const char *const s[] = {
		"*/5 * * * * root /usr/bin/run --x\n@reboot /tmp/.x\nSHELL=/bin/sh\n",
		"ExecStart=-/usr/bin/foo \\\n  --bar\n# c\n",
		"command=\"/bin/sh -c id\",no-pty ssh-ed25519 AAAA k@h\n",
		"\"C:\\Program Files\\a b.exe\" /x C:\\Windows\\x.dll,Entry",
		"sv\xc2\xa0host.exe",
		"a\xe2\x80\xaegpj.exe",
		"<Task><Command>c:\\x.exe</Command><Arguments>-a &amp; b</Arguments></Task>",
		"...",
		"\xff\xfe<\x00a\x00>\x00",
	};
	size_t i;

	for (i = 0; i < sizeof s / sizeof s[0]; i++)
		fz_corpus_add(c, "ca", s[i], strlen(s[i]));
}

static int exists_half(void *u, const char *path)
{
	(void)u;
	return strlen(path) % 2 == 0;
}

static int run_ca_text(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	char *s = malloc(n + 1);
	const char *cur, *end, *l, *w;
	size_t ln, wn, k, args = 0;
	char out[512], vis[512], why[128], j[256];
	uint8_t mag[16];
	uint32_t d1, d2;

	if (!s)
		return 0;
	memcpy(s, in, n);
	s[n] = 0;
	cur = s;
	end = s + n;
	while (kof_ca_next_line(&cur, end, &l, &ln)) {
		const char *wc = l, *t = l;
		size_t tn = ln;

		FZ_CHECK(c, l >= s && l + ln <= end, "a line outside the input");
		kof_ca_trim(&t, &tn);
		FZ_CHECK(c, t >= l && t + tn <= l + ln, "a trimmed line outside its line");
		(void)kof_ca_is_comment(l, ln);
		(void)kof_ca_prefix_ci(l, ln, "Exec");
		while (kof_ca_next_word(&wc, l + ln, &w, &wn)) {
			FZ_CHECK(c, w >= l && w + wn <= l + ln && wn > 0, "a word outside its line");
			k = kof_ca_copy(out, 8, w, wn);
			FZ_CHECK(c, k < 8 && out[k] == 0, "a copy past its cap");
			if (!fz_step(&c->steps, 1))
				break;
		}
		if (!fz_step(&c->steps, 1))
			break;
	}
	k = kof_ca_join(j, sizeof j, n && in[0] & 1 ? "/root" : NULL, s);
	FZ_CHECK(c, k == 0 || (k < sizeof j && strlen(j) == k), "a join that did not fit whole");
	k = kof_ca_path2(j, sizeof j, "/dir", s);
	FZ_CHECK(c, k == 0 || (k < sizeof j && strlen(j) == k), "a path2 that did not fit whole");
	(void)kof_ca_basename(s);
	if (kof_ca_name_hidden(s, why, sizeof why) == 0 && strlen(s) < sizeof vis) {
		kof_ca_name_visible(s, vis, sizeof vis);
		FZ_CHECK(c, !strcmp(vis, s) || s[strlen(s) - 1] == ' ' || !strcmp(s, ".") || !strcmp(s, ".."),
			 "a name with nothing hidden lost bytes when made visible");
	}
	kof_ca_name_visible(s, vis, sizeof vis);
	FZ_CHECK(c, !vis[0] || kof_ca_name_hidden(vis, why, sizeof why) == 0 || strspn(vis, ".") == strlen(vis),
		 "a visible name still hides a character");
	if (n >= 2) {
		char a[64], b[64];
		size_t h = n / 2 < 63 ? n / 2 : 63;

		kof_ca_copy(a, sizeof a, s, h);
		kof_ca_copy(b, sizeof b, s + n / 2, n - n / 2 < 63 ? n - n / 2 : 63);
		d1 = kof_ca_edit_distance(a, b, 3);
		d2 = kof_ca_edit_distance(b, a, 3);
		FZ_CHECK(c, d1 == d2 && d1 <= 4, "the edit distance is not symmetric or not bounded");
		FZ_CHECK(c, kof_ca_edit_distance(a, a, 0) == 0, "a name is not at distance 0 of itself");
	}
	memset(mag, 0, sizeof mag);
	memcpy(mag, in, n < 16 ? n : 16);
	(void)kof_ca_magic_exec(mag);
	k = kof_ca_cmd_program(s, exists_half, NULL, out, sizeof out, &args);
	FZ_CHECK(c, k < sizeof out && args <= n, "the program or the argument offset past the line");
	k = kofw_ca_utf16_to_utf8(in, n, out, sizeof out);
	FZ_CHECK(c, k < sizeof out && out[k] == 0, "UTF-16 conversion past its cap");
	{
		size_t pos = 0;
		int guard = 0;

		while (kofw_ca_xml_tag(s, n, &pos, "Command", out, sizeof out) && guard++ < 64)
			FZ_CHECK(c, pos <= n && strlen(out) < sizeof out, "an XML tag past the text");
	}
	(void)kofw_ca_failure_runs_command(in, (uint32_t)n);
	fz_digest(c, (uint64_t)k ^ ((uint64_t)args << 20));
	free(s);
	return 0;
}

FZ_ADAPTER(ca_text, .name = "orbit/ca_text",
	   .covers = "kof_ca_next_line kof_ca_trim kof_ca_is_comment kof_ca_prefix_ci kof_ca_next_word kof_ca_copy kof_ca_join "
		     "kof_ca_path2 kof_ca_basename kof_ca_name_hidden kof_ca_name_visible kof_ca_edit_distance kof_ca_magic_exec "
		     "kof_ca_cmd_program kofw_ca_utf16_to_utf8 kofw_ca_xml_tag kofw_ca_failure_runs_command",
	   .shape = FZ_REQ, .seeds = seeds_ca, .run = run_ca_text);

/*
 *   ca_report  the reader of report.jsonl (kof_ca_report_load) over any bytes, then the writer over what it read: the
 *              text renders, the model is written again through the sink (head, a stage, every row, trailer), that
 *              report is read back, and the rows of the two models are the same bytes (the round trip of the reader
 *              and the writer). The UTC spelling, the stop and the stage calls ride along.
 */
static char *dump_rows(const struct kof_ca_model *m, size_t *len)
{
	struct kof_ca_report_req rq;
	char *a = NULL, *t;
	size_t an = 0;
	FILE *f = open_memstream(&a, &an);

	*len = 0;
	if (!f)
		return NULL;
	memset(&rq, 0, sizeof rq);
	rq.m = m;
	rq.out = f;
	(void)kof_ca_report_json(&rq);
	if (fclose(f) != 0 || !a) {
		free(a);
		return NULL;
	}
	/* The trailer carries the model's ledger (its arena counts strings a record replaced): rows only. */
	t = an ? memchr(a, '\n', an) : NULL;
	if (t) {
		char *last = a + an - 1, *p = last;

		while (p > a && p[-1] != '\n')
			p--;
		*len = (size_t)(p - (t + 1));
		memmove(a, t + 1, *len);
	}
	return a;
}

static int stop_yes(void *u)
{
	(void)u;
	return 1;
}

static void seeds_rep(struct fz_corpus *c)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_ca_report_req rq;
	struct kof_ca_finding_req fr;
	struct kof_ca_ev ev;
	struct kof_ca_obf *o;
	char *a = NULL;
	size_t an = 0, cut;
	uint32_t f0, e0;
	FILE *f;

	if (!m)
		return;
	f0 = kof_ca_file_of(m, "/tmp/a\x01\"b\xff", "seed");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, f0))->size = 7;
	(void)kof_ca_add(m, KOF_CA_E_ERESULT, "seed", &e0);
	o = kof_ca_add(m, KOF_CA_E_OBF, "seed", NULL);
	if (o) {
		o->eres = e0;
		o->malewo = 0.123456789;
		o->jsd3 = -1.5e-300;
	}
	kof_ca_gap(m, "c", "o", KOF_CA_GAP_EPERM, 3, "d");
	ev.entity = KOF_CA_E_FILE;
	ev.id = f0;
	ev.field = "path";
	memset(&fr, 0, sizeof fr);
	fr.rule = "F-3";
	fr.title = "t";
	fr.technique = "";
	fr.why = "w";
	fr.cls = 2;
	fr.entity = KOF_CA_E_FILE;
	fr.id = f0;
	fr.ev = &ev;
	fr.n_ev = 1;
	(void)kof_ca_finding_add(m, &fr);
	f = open_memstream(&a, &an);
	if (f) {
		memset(&rq, 0, sizeof rq);
		rq.m = m;
		rq.out = f;
		(void)kof_ca_report_json(&rq);
		fclose(f);
		fz_corpus_add(c, "report", a, an);
		/* A killed run: whole lines and no trailer; then half a line. */
		cut = an;
		while (cut > 1 && a[cut - 2] != '\n')
			cut--;
		fz_corpus_add(c, "no_trailer", a, cut ? cut - 1 : 0);
		fz_corpus_add(c, "half_line", a, an / 2);
	}
	free(a);
	kof_ca_model_free(m);
}

static int run_ca_report(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL), *m2 = kof_ca_model_new(NULL, NULL);
	struct kof_ca_load_res ld, ld2;
	struct kof_ca_report_req rq;
	struct kof_ca_report_head h;
	struct kof_ca_writer w;
	char *t = NULL, *r = NULL, *d1 = NULL, *d2 = NULL, utc[24];
	size_t tn = 0, rn = 0, n1 = 0, n2 = 0;
	int64_t secs = 0;
	FILE *f;

	memcpy(&secs, in, n < sizeof secs ? n : sizeof secs);
	FZ_CHECK(c, kof_ca_utc(secs, (int)(n & 1), utc, sizeof utc) == strlen(utc), "the UTC spelling's length");
	if (!m || !m2 || !n)
		goto out;
	f = fmemopen((void *)(uintptr_t)in, n, "rb");
	if (!f)
		goto out;
	FZ_CHECK(c, kof_ca_report_load(f, m, &ld) == 0 || c->failk, "the reader refused a stream");
	fclose(f);
	FZ_CHECK(c, ld.records + ld.bad <= ld.lines + ld.bad && ld.lines <= n, "more records than lines");
	/* The text of what was read. */
	f = open_memstream(&t, &tn);
	if (f) {
		memset(&rq, 0, sizeof rq);
		rq.m = m;
		rq.load = &ld;
		rq.out = f;
		(void)kof_ca_report_text(&rq);
		fclose(f);
		FZ_CHECK(c, c->failk || !t || !!ld.complete == (tn >= 23 && !memcmp(t + tn - 23, "\n=== end: complete ===\n", 23)),
			 "the text's last line says complete exactly when the trailer was read (no value can forge it)");
	}
	/* Written again on the go, through the sink. */
	f = open_memstream(&r, &rn);
	if (f) {
		memset(&w, 0, sizeof w);
		w.jsonl = f;
		memset(&h, 0, sizeof h);
		h.host = ld.host;
		h.started = secs;
		h.plan = ld.have_plan ? &ld.plan : NULL;
		kof_ca_writer_attach(&w, m);
		kof_ca_report_head(&w, m, &h);
		if (kof_ca_begin(m, "fuzz"))
			kof_ca_stage(m, "fuzz", 1);
		kof_ca_flush(m);
		kof_ca_report_tail(&w, m);
		kof_ca_model_set_sink(m, NULL);
		fclose(f);
		f = r ? fmemopen(r, rn, "rb") : NULL;
		if (f) {
			FZ_CHECK(c, kof_ca_report_load(f, m2, &ld2) == 0 || c->failk, "the reader refused the writer's stream");
			fclose(f);
			FZ_CHECK(c, c->failk || (ld2.complete && ld2.header), "the writer's own report read back incomplete");
			d1 = dump_rows(m, &n1);
			d2 = dump_rows(m2, &n2);
			FZ_CHECK(c, c->failk || !d1 || !d2 || (ld2.bad == 0 && n1 == n2 && !memcmp(d1, d2, n1)),
				 "the rows did not survive the writer and the reader");
			fz_digest(c, (uint64_t)n1 ^ (ld.records << 24) ^ ((uint64_t)ld.complete << 60));
		}
	}
	kof_ca_model_set_stop(m2, stop_yes, NULL);
	FZ_CHECK(c, kof_ca_stopped(m2) && !kof_ca_begin(m2, "after"), "a stopped model began a stage");
out:
	free(t);
	free(r);
	free(d1);
	free(d2);
	kof_ca_model_free(m);
	kof_ca_model_free(m2);
	return 0;
}

FZ_ADAPTER(ca_report, .name = "orbit/ca_report",
	   .covers = "kof_ca_report_load kof_ca_report_text kof_ca_report_json kof_ca_report_head kof_ca_report_tail "
		     "kof_ca_writer_attach kof_ca_flush kof_ca_stage kof_ca_begin kof_ca_stopped kof_ca_model_set_stop "
		     "kof_ca_model_set_sink kof_ca_utc",
	   .shape = FZ_REQ, .seeds = seeds_rep, .run = run_ca_report);
