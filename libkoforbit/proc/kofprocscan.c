/* See kofprocscan.h. The comments on why each scan is shaped as it is moved here from kofscanner's
 * kofscan_procs.c with the loop; that file now only counts and prints. */

#include <stdio.h>
#include <string.h>

#include "kofprocscan.h"

/*
 * ONE FILE BEHIND A MAPPING: the engine's own path with the cache hooks the caller put in the option, and
 * the answer "was this served from the cache" read back from kof_stats.cached, which is the engine's count.
 */
static int scan_file(const struct kof_procscan_req *rq, const char *path)
{
	uint64_t before = 0;
	const struct kof_stats *st = kscan_stats(rq->sc);

	if (st)
		before = st->cached;
	(void)kscan_path(rq->sc, path, rq->opt, rq->cb.on_object, rq->cb.user);
	st = kscan_stats(rq->sc);
	return st && st->cached != before;
}

/*
 * BYTES OF ONE PROCESS. The word AS WELL AS the address: "powershell.exe//00007ffdbf644690" says where and
 * never what; the address stays because it is what a finding is reported against. What the walk knows and
 * the bytes do not (as_format and its view) is copied straight across, never interpreted here - on Windows
 * it is what stops every region of a loader-mapped PE resolving to another section's bytes.
 */
static void bytes_name(const char *who, const struct kof_walk_item *it, char *nm, size_t cap)
{
	if (it->label && it->label[0])
		snprintf(nm, cap, "%s//%s@%016llx", who, it->label, (unsigned long long)it->addr);
	else
		snprintf(nm, cap, "%s//%016llx", who, (unsigned long long)it->addr);
}

static void scan_bytes(const struct kof_procscan_req *rq, const struct kof_walk_item *it, const char *nm)
{
	struct kof_scan_option bo = *rq->opt;

	if (it->as_format) {
		bo.as_format   = it->as_format;
		bo.as_view     = it->as_view;
		bo.as_view_len = it->as_view_len;
	}
	(void)kscan_bytes(rq->sc, it->p, it->len, nm, &bo, rq->cb.on_object, rq->cb.user);
}

static void one_process(const struct kof_procscan_req *rq, struct kof_walk_api *w,
			const struct kof_proc_build *b, struct kof_procscan_res *res)
{
	unsigned char rec[KOF_PROC_REC_MAX];
	struct kof_walk_item it;
	char who[256], nm[320];
	uint32_t n;

	snprintf(who, sizeof who, "pid:%u/%s", b->pid, b->comm && b->comm[0] ? b->comm : "?");
	/*
	 * THE PROCESS ITSELF IS AN OBJECT, and the rules about one live in the database like every other rule
	 * (kofmod/proc.h): "a shell holding one socket on both ends of its stdio" is a rule somebody adds without
	 * rebuilding the scanner.
	 */
	n = kof_proc_build_rec(b, rec, sizeof rec);
	if (n) {
		struct kof_scan_option po = *rq->opt;

		po.as_format = KOF_EVT_PROC;
		(void)kscan_bytes(rq->sc, rec, n, who, &po, rq->cb.on_object, rq->cb.user);
	}
	while (w->next_item(w->self, &it)) {
		int cached = 0;

		nm[0] = 0;
		/* The scanner's own image behind a mapping (another instance of it, a child): not scanned, said. */
		if (it.kind == KOF_WALK_FILE && it.path && rq->self &&
		    kof_self_is_file(rq->self, it.path) == KOF_SELF_YES) {
			res->self_files++;
			if (rq->cb.on_skip)
				rq->cb.on_skip(rq->cb.user, b, &it);
			continue;
		}
		if (it.kind == KOF_WALK_BYTES)
			bytes_name(who, &it, nm, sizeof nm);
		if (rq->cb.on_item && !rq->cb.on_item(rq->cb.user, &it, nm)) {
			res->items_skipped++;
			continue;
		}
		if (it.kind == KOF_WALK_FILE && it.path && it.path[0])
			cached = scan_file(rq, it.path);
		else if (it.kind == KOF_WALK_BYTES)
			scan_bytes(rq, &it, nm);
		else
			continue;
		if (rq->cb.after_item)
			rq->cb.after_item(rq->cb.user, &it, cached);
	}
}

int kof_procscan_run(const struct kof_procscan_req *rq, struct kof_procscan_res *res)
{
	struct kof_walk_api *(*open)(const struct kof_walk_option *, int *) = rq->open ? rq->open : kof_walk_open;
	struct kof_walk_api *w;
	struct kof_proc_build b;
	int err = 0;

	memset(res, 0, sizeof *res);
	w = open(&rq->walk, &err);
	if (!w) {
		res->err = err;
		return -1;
	}
	while (w->next_proc(w->self, &b)) {
		/* The scanner itself: by its key (pid, start_time), never by name. */
		if (rq->self && kof_self_is_proc(rq->self, b.pid, b.start_time)) {
			res->self_procs++;
			if (rq->cb.on_skip)
				rq->cb.on_skip(rq->cb.user, &b, NULL);
			continue;
		}
		if (rq->cb.on_proc && !rq->cb.on_proc(rq->cb.user, &b))
			continue;
		one_process(rq, w, &b, res);
	}
	if (w->stats)
		w->stats(w->self, &res->procs, &res->refused, &res->regions, &res->bytes);
	/*
	 * TAKEN BEFORE close, like the stats above it. This was once read after the walk had been freed - a
	 * use-after-free that printed nothing, because the freed struct read back as a walk with the comparison
	 * turned off.
	 */
	if (w->describe)
		(void)w->describe(w->self, res->note, sizeof res->note);
	w->close(w->self);
	return 0;
}
