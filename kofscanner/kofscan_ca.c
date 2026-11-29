/*
 * kofscan_ca.c - `kofscanner --ca`: the compromise assessment of the machine this runs on.
 *
 * WHAT THIS FILE DOES: it hands the arguments to the stages of libkoforbit/ca/ca.h in order; the report prints. It decides nothing (CLAUDE.md rule 11): the plan is kof_ca_select's, the rows the collectors',
 * the findings the anomaly APIs', the text and the JSON the report's. The live sweep is the same walk
 * --scan-procs runs (kof_procscan_run), with the same verdict cache (ksn_cache_begin).
 *
 * EVERY RUN WRITES A REPORT, ON THE GO, AND --ca IS ITS ONLY FLAG (owner, 2026-11-23): a new directory
 * ./kofca-<host>-<UTC>/ holding report.jsonl and report.txt; every record is written to both as it is made (the writer
 * is the model's sink). A run stopped by SIGINT or SIGTERM, or killed, leaves both files whole up to the last record
 * and without the trailer. stdout gets the stage lines and the summary: the same text as report.txt.
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include "kofscanner_int.h"
#include "ca.h"

#ifdef _WIN32
#include <windows.h>
#endif

/* The machine's name, for the default directory and the header record (the report reduces it to safe bytes). */
static void host_name(char *out, size_t cap)
{
	out[0] = 0;
#ifdef _WIN32
	{
		DWORD n = (DWORD)cap;

		if (!GetComputerNameA(out, &n))
			out[0] = 0;
	}
#else
	if (gethostname(out, cap) != 0)
		out[0] = 0;
	out[cap - 1] = 0;
#endif
}

static int ca_stop(void *user)
{
	return ksn_scan_should_stop(user);
}

/* Returns the exit code: 0 no finding, 1 findings, 2 could not run or stopped before the end with no finding (a
 * finding outranks the stop, as it does for every scan of this tool). */
int ksn_ca_run(const struct ksn_ca_req *rq)
{
	const struct kof_ca_platform *plat = kof_ca_platform_native();
	struct kof_ca_probe probe;
	struct kof_ca_probe_req pq;
	struct kof_ca_plan plan;
	struct kof_ca_model *m;
	struct kof_ca_collect_req cq;
	struct kof_ca_collect_res cres;
	struct kof_ca_resolve_req rr;
	struct kof_ca_resolve_res rres;
	struct kof_ca_scan_req sq;
	struct kof_ca_scan_res sres;
	struct kof_ca_assess_req aq;
	struct kof_ca_assess_res ares;
	struct kof_ca_writer w;
	struct kof_ca_report_head head;
	struct ksn_cache cache;
	struct kof_scan_option copt;
	struct kof_ca_report_files rf;
	char host[256], abs_dir[4096];
	int stopped;
	int64_t started = (int64_t)time(NULL);

	memset(&pq, 0, sizeof pq);
	pq.roots = rq->roots;
	pq.plat = plat;
	if (kof_ca_probe(&pq, &probe) != 0) {
		fprintf(stderr, "ca: the probe failed\n");
		return 2;
	}
	(void)kof_ca_select(&probe, &plan);
	host_name(host, sizeof host);
	if (kof_ca_report_open(host, started, &rf, &w) != 0) {
		fprintf(stderr, "ca: cannot make the report %s: %s%s\n", rf.dir[0] ? rf.dir : "directory", strerror(errno),
			errno == EEXIST ? " (a report is never written into an existing directory)" : "");
		return 2;
	}
	w.progress = stdout;
	m = kof_ca_model_new(NULL, NULL);
	if (!m) {
		fprintf(stderr, "ca: out of memory\n");
		(void)kof_ca_report_close(&w);
		return 2;
	}
	fprintf(stderr, "ca: report in %s\n", rf.dir);
	kof_ca_writer_attach(&w, m);
	kof_ca_model_set_stop(m, ca_stop, NULL);
	memset(&head, 0, sizeof head);
	head.host = host;
	head.tool = rq->tool_text;
	head.db = rq->db_text;
	head.started = started;
	head.plan = &plan;
	kof_ca_report_head(&w, m, &head);
	ksn_cache_begin(&cache, rq->r, rq->opt, &rq->cache);
	/* stdout carries only the report's own text (its stage lines and summary): the engine's answers are rows of the
	 * report, not lines of this tool, so the per-object printer and the verdict printer are not handed to the scan. */
	copt = *rq->opt;
	copt.on_event_detected = NULL;

	memset(&cq, 0, sizeof cq);
	cq.plan = &plan;
	cq.roots = rq->roots;
	cq.m = m;
	cq.plat = plat;
	cq.eng.sc = rq->sc;
	cq.eng.opt = &copt;
	cq.eng.on_object = NULL;
	cq.eng.user = NULL;
	cq.pids = rq->pids;
	cq.n_pids = rq->n_pids;
	cq.self = rq->self;
	/* The inventory does not walk this run's own report (it grows while the walk runs). */
	cq.skip = kof_abs_path(rf.dir, abs_dir, sizeof abs_dir) ? abs_dir : NULL;
	(void)kof_ca_collect(&cq, &cres);

	memset(&rr, 0, sizeof rr);
	rr.m = m;
	rr.plat = plat;
	rr.roots = rq->roots;
	(void)kof_ca_resolve(&rr, &rres);

	memset(&sq, 0, sizeof sq);
	sq.m = m;
	sq.eng = cq.eng;
	sq.roots = rq->roots;
	sq.self = rq->self;
	if (plan.strategies & KOF_CA_S_SCAN_FILES)
		(void)kof_ca_scan_files(&sq, &sres);

	aq.m = m;
	(void)kof_ca_assess(&aq, &ares);
	ksn_cache_save(&cache);
	ksn_cache_end(&cache, rq->opt);

	/* The trailer only for a run that ran to its end: a stopped run's report must read as incomplete. */
	kof_ca_flush(m);
	stopped = kof_ca_stopped(m);
	if (!stopped)
		kof_ca_report_tail(&w, m);
	if (kof_ca_report_close(&w) != 0)
		fprintf(stderr, "ca: a write to the report failed: %s or %s is short\n", rf.jsonl, rf.txt);
	kof_ca_model_free(m);
	fprintf(stderr, "ca: %s%s and %s\n", stopped ? "stopped before the end; the report has no trailer: " : "report ",
		rf.jsonl, rf.txt);
	if (ares.findings)
		return 1;
	return stopped ? 2 : 0;
}
