/*
 * ca_self - THE SCANNER ITSELF is not scanned (owner 2026-11-23: "libfridge sẽ tự cache self process của scanner và path
 * của scanner. Luồng scanner CA cũng có cơ chế ignore scan self process và self file").
 *
 *   fridge     kof_self_from / kof_self_running / kof_self_is_proc / kof_self_is_file: self by identity (volume, node,
 *              size, times) and content, never by name; the same bytes at another path are NOT self; the self path
 *              holding another file (replaced) is NOT self and says REPLACED; a pid with another start time is not self
 *   walk       kof_procscan_run with req.self: the self process is not scanned, a mapping of the self image is not
 *              scanned, each skip reaches on_skip and the counts; another process and another file are scanned
 *   ca         the CA sweep and the CA file scan: each skip is a gap row "self" carrying the identity; a target at the
 *              self path that is not the running image is scanned and raises SELF-1
 *
 * Built from constructed files and a fake walk. Red on the main before ca2: kofself.h and req.self do not exist.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ca.h"
#include "ca_anom.h"
#include "aproc.h"
#include "kofprocscan.h"
#include "kofproc.h"
#include "kofself.h"
#include "kofevt.h"

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

static char dir[] = "build/kof_ca_self_XXXXXX";
static char img[256], other[256], twin[256];

static void write_file(const char *p, const char *text)
{
	FILE *f = fopen(p, "w");

	if (f) {
		fputs(text, f);
		fclose(f);
	}
}

/* ---- a fake walk: the self process (4242, 99), a second process mapping the self image and another file -------- */

struct fw {
	struct kof_walk_api api;
	int proc, item;
	struct kofa_proc ap;
};

static int fw_next_proc(void *self, struct kof_proc_build *b)
{
	struct fw *w = self;

	if (w->proc >= 2)
		return 0;
	memset(b, 0, sizeof *b);
	memset(&w->ap, 0, sizeof w->ap);
	b->os = KOF_PLAT_LINUX;
	b->pid = w->proc == 0 ? 4242 : 4243;
	b->start_time = 99;
	b->exe = w->proc == 0 ? img : "/usr/bin/cat";
	b->comm = w->proc == 0 ? "kofscanner" : "cat";
	b->cmdline = b->comm;
	b->plat = &w->ap;
	w->proc++;
	w->item = 0;
	return 1;
}

static int fw_next_item(void *self, struct kof_walk_item *it)
{
	struct fw *w = self;

	memset(it, 0, sizeof *it);
	if (w->item >= 2)
		return 0;
	it->kind = KOF_WALK_FILE;
	it->path = w->item == 0 ? img : other;
	w->item++;
	return 1;
}

static void fw_close(void *self)
{
	free(self);
}

static struct kof_walk_api *fw_open(const struct kof_walk_option *o, int *err)
{
	struct fw *w = calloc(1, sizeof *w);

	(void)o;
	w->api.self = w;
	w->api.next_proc = fw_next_proc;
	w->api.next_item = fw_next_item;
	w->api.close = fw_close;
	*err = 0;
	return &w->api;
}

struct cnt {
	int procs, skips_proc, skips_file, objects;
	int saw_img, saw_other;
};

static int c_proc(void *u, const struct kof_proc_build *b)
{
	struct cnt *c = u;

	(void)b;
	c->procs++;
	return 1;
}

static void c_skip(void *u, const struct kof_proc_build *b, const struct kof_walk_item *it)
{
	struct cnt *c = u;

	(void)b;
	if (it)
		c->skips_file++;
	else
		c->skips_proc++;
}

static int c_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *u)
{
	struct cnt *c = u;

	(void)bytes;
	(void)len;
	(void)res;
	c->objects++;
	if (!strcmp(name, img))
		c->saw_img++;
	if (!strcmp(name, other))
		c->saw_other++;
	return 0;
}

static void case_fridge(void)
{
	struct kof_self s, run;
	char d[700], exe[4096];
	ssize_t n;

	printf("\nthe fridge's self:\n");
	ok(kof_self_from(img, 4242, 99, &s) == 1 && s.valid, "self from an image path and a key");
	ok(kof_self_is_file(&s, img) == KOF_SELF_YES, "the image is self");
	ok(kof_self_is_file(&s, twin) == KOF_SELF_NO, "the same bytes at another path are NOT self (another identity)");
	ok(kof_self_is_file(&s, other) == KOF_SELF_NO, "another file is not self");
	ok(kof_self_is_file(&s, "build/no/such") == KOF_SELF_NO, "a missing file is not self");
	ok(kof_self_is_proc(&s, 4242, 99) && !kof_self_is_proc(&s, 4242, 100) && !kof_self_is_proc(&s, 4243, 99),
	   "the process key: pid AND start time");
	ok(kof_self_describe(&s, d, sizeof d) > 0 && strstr(d, "pid 4242 start 99") && strstr(d, img), "the identity, described");
	ok(kof_self_from("build/no/such", 1, 1, &run) == 0 && !run.valid && kof_self_is_file(&run, img) == KOF_SELF_NO,
	   "an unidentified self answers nothing");
	ok(kof_self_running(&run) == 1 && run.pid == (uint32_t)getpid() && run.start_time > 0, "the running scanner: pid and start time");
	n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	exe[n > 0 ? n : 0] = 0;
	ok(!strcmp(run.path, exe) && kof_self_is_file(&run, exe) == KOF_SELF_YES, "the running image's path is self");
	ok(kof_self_is_file(&run, img) == KOF_SELF_NO, "and a constructed file is not");
}

static void case_walk(kof_scanner *sc, const struct kof_self *s, int replaced)
{
	struct kof_scan_option opt;
	struct kof_procscan_req rq;
	struct kof_procscan_res res;
	struct cnt c;

	memset(&opt, 0, sizeof opt);
	memset(&rq, 0, sizeof rq);
	memset(&c, 0, sizeof c);
	rq.sc = sc;
	rq.opt = &opt;
	rq.open = fw_open;
	rq.self = s;
	rq.cb.user = &c;
	rq.cb.on_proc = c_proc;
	rq.cb.on_skip = c_skip;
	rq.cb.on_object = c_obj;
	ok(kof_procscan_run(&rq, &res) == 0, "the walk runs");
	ok(c.procs == 1 && c.skips_proc == 1 && res.self_procs == 1, "the self process is not scanned, and said");
	if (!replaced) {
		ok(c.skips_file == 1 && res.self_files == 1 && c.saw_img == 0, "the self image behind a mapping is not scanned, and said");
	} else {
		ok(c.skips_file == 0 && res.self_files == 0 && c.saw_img >= 1, "a replaced self path is NOT self: scanned");
	}
	ok(c.saw_other >= 1, "another file is scanned");
	rq.self = NULL;
	memset(&c, 0, sizeof c);
	ok(kof_procscan_run(&rq, &res) == 0 && c.procs == 2 && c.skips_proc == 0 && res.self_procs == 0,
	   "without self nothing is skipped");
}

static uint32_t gaps_self(const struct kof_ca_model *m)
{
	uint32_t i, c = 0;

	for (i = 0; i < kof_ca_count(m, KOF_CA_E_GAP); i++) {
		const struct kof_ca_gap *g = kof_ca_row(m, KOF_CA_E_GAP, i);

		if (g->reason == KOF_CA_GAP_SELF && strstr(g->detail, "pid 4242"))
			c++;
	}
	return c;
}

static void case_ca(kof_scanner *sc, const struct kof_self *s)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kof_scan_option opt;
	struct kof_ca_plan plan;
	struct kof_ca_collect_req cq;
	struct kof_ca_collect_res cres;
	struct kof_ca_scan_req sq;
	struct kof_ca_scan_res sres;
	struct kof_ca_persist_in in;
	uint32_t p, i, self1 = 0;
	struct kof_ca_persist *pr;

	printf("\nthe CA flow:\n");
	memset(&opt, 0, sizeof opt);
	memset(&plan, 0, sizeof plan);
	plan.strategies = KOF_CA_S_PROC;
	memset(&cq, 0, sizeof cq);
	cq.plan = &plan;
	cq.roots.fs = "";
	cq.roots.proc = dir;
	cq.roots.sys = dir;
	cq.m = m;
	cq.plat = kof_ca_platform_native();
	cq.eng.sc = sc;
	cq.eng.opt = &opt;
	cq.walk_open = fw_open;
	cq.self = s;
	ok(kof_ca_collect(&cq, &cres) == 0, "collect with self");
	ok(kof_ca_count(m, KOF_CA_E_PROCESS) == 1, "the self process has no row");
	ok(gaps_self(m) == 2, "two gap rows 'self' (the process, the mapped image), each naming the identity");
	memset(&in, 0, sizeof in);
	in.mech = "m";
	in.location = "/etc/x";
	in.cfg_file = KOF_CA_NONE;
	p = kof_ca_persist_add(m, &in);
	pr = kof_ca_row_mut(m, KOF_CA_E_PERSIST, p);
	pr->target_file = kof_ca_file_of(m, img, "t");
	((struct kof_ca_file *)kof_ca_row_mut(m, KOF_CA_E_FILE, pr->target_file))->flags |= KOF_CA_FF_EXISTS;
	memset(&sq, 0, sizeof sq);
	sq.m = m;
	sq.eng = cq.eng;
	sq.roots.fs = "";
	sq.self = s;
	ok(kof_ca_scan_files(&sq, &sres) == 0 && sres.self_skipped == 1 && sres.self_replaced == 0, "the file scan skips the self image");
	ok(((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, pr->target_file))->eres == KOF_CA_NONE, "and does not scan it");
	/* The self path now holds another file: it is scanned and raises SELF-1. */
	unlink(img);
	write_file(img, "a different program at the scanner's path");
	ok(kof_ca_scan_files(&sq, &sres) == 0 && sres.self_skipped == 0 && sres.self_replaced == 1, "a replaced self path is scanned");
	ok(((const struct kof_ca_file *)kof_ca_row(m, KOF_CA_E_FILE, pr->target_file))->eres != KOF_CA_NONE, "it has its scan");
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++)
		self1 += !strcmp(((const struct kof_ca_finding *)kof_ca_row(m, KOF_CA_E_FINDING, i))->rule, "SELF-1");
	ok(self1 == 1, "SELF-1 says the self path holds another file");
	kof_ca_model_free(m);
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/test/databases-sigs";
	kof_engine *eng;
	kof_scanner *sc;
	struct kof_self s;

	if (!mkdtemp(dir))
		return 2;
	snprintf(img, sizeof img, "%s/scanner", dir);
	snprintf(other, sizeof other, "%s/libother.so", dir);
	snprintf(twin, sizeof twin, "%s/scanner-copy", dir);
	write_file(img, "the scanner's own image");
	write_file(twin, "the scanner's own image");
	write_file(other, "another library");
	eng = keng_open(db);
	if (!eng) {
		printf("ca_self: cannot open %s\n", db);
		return 2;
	}
	sc = kscan_new(eng);
	case_fridge();
	(void)kof_self_from(img, 4242, 99, &s);
	printf("\nthe walk:\n");
	case_walk(sc, &s, 0);
	case_ca(sc, &s);
	/* After case_ca the image at `img` was replaced: the walk must now scan it. */
	printf("\nthe walk after the self path was replaced:\n");
	case_walk(sc, &s, 1);
	unlink(img);
	unlink(twin);
	unlink(other);
	rmdir(dir);
	kscan_free(sc);
	keng_close(eng);
	printf("\nca_self: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
