/*
 * kofprocscan.h - THE ONE WALK THAT SCANS WHAT IS RUNNING, with callbacks for whoever drives it.
 *
 * WHY IT IS A ROUTINE AND NOT A LOOP IN A TOOL. `kofscanner --scan-procs` walked the process table, built
 * each process's record, scanned it, then scanned every file behind a mapping and every run of bytes no
 * file holds. `kofscanner --ca` needs the same walk and the same scans, and wants to see every process,
 * every region and every engine answer on the way, to judge them (collect_spec.md C1-C5). Two loops would
 * be two places that decide what a process is made of (CLAUDE.md rule 10), so the loop lives here once and
 * the callers say what they want to know through the callbacks.
 *
 * WHAT THE ROUTINE DOES FOR EVERY CALLER: open the walk, and for each process build the engine record and
 * scan it (as KOF_EVT_PROC), scan each file behind a mapping through kscan_path (the engine's cache hook
 * decides whether it is read again), and scan each run of bytes under the name "pid:N/comm//LABEL@addr".
 * WHAT IT DOES NOT DO: count, print or judge. Those are the callers'.
 *
 * Orbit: it uses the engine's public API (kofeng.h) and the walk contract (kofwalk.h); the engine never
 * includes it.
 */
#ifndef KOFORBIT_KOFPROCSCAN_H
#define KOFORBIT_KOFPROCSCAN_H

#include <stdint.h>

#include <kofeng.h>

#include "kofwalk.h"
#include "kofself.h"

struct kof_procscan_cb {
	void *user;

	/*
	 * A process, before its record is scanned. `b->plat` is the collector's own row. Return 0 to skip the
	 * process (its record and its items are not scanned and the walk moves on). NULL: every process.
	 */
	int (*on_proc)(void *user, const struct kof_proc_build *b);

	/*
	 * An item, before anything is done with it, with the name its bytes are scanned under ("" for a file
	 * and a region). Return 0 to skip its scan. A KOF_WALK_REGION item is never scanned. NULL: every item.
	 */
	int (*on_item)(void *user, const struct kof_walk_item *it, const char *name);

	/* A FILE or BYTES item after its scan. `cached` is 1 when the engine answered a file from the cache. */
	void (*after_item)(void *user, const struct kof_walk_item *it, int cached);

	/* Every object the engine reports, for the records, the files and the bytes alike. May be NULL. */
	kof_on_object on_object;

	/*
	 * Something was NOT scanned because it is the scanner itself (kof_procscan_req.self): the process (`it` NULL, `b`
	 * the process) or a file behind a mapping (`it` the item). A skip is never silent: this is how the caller reports
	 * it. NULL: the skip is still made and counted in kof_procscan_res.
	 */
	void (*on_skip)(void *user, const struct kof_proc_build *b, const struct kof_walk_item *it);
};

struct kof_procscan_req {
	kof_scanner                  *sc;
	const struct kof_scan_option *opt;
	struct kof_walk_option        walk;
	/* NULL: kof_walk_open, the platform's walk. A test hands a fake one here. */
	struct kof_walk_api *(*open)(const struct kof_walk_option *, int *err);
	struct kof_procscan_cb        cb;
	/*
	 * THE SCANNER ITSELF (kofself.h, the fridge's answer), or NULL. Its process is not scanned (the pattern tables
	 * are in it) and neither is its image behind any mapping. Decided here, once, for every caller: --scan-procs,
	 * --ca and the viewer pass the same field and none of them checks again.
	 */
	const struct kof_self        *self;
};

struct kof_procscan_res {
	int      err;                  /* the collector's error when the walk could not be opened, else 0 */
	uint64_t procs, refused, regions, bytes;   /* the walk's own stats */
	uint64_t items_skipped;        /* items a callback declined */
	uint64_t self_procs, self_files;   /* not scanned because they are the scanner itself */
	char     note[256];            /* the walk's describe() line, "" when it has none */
};

/* Returns 0, or -1 when the walk could not be opened (res->err says why). */
int kof_procscan_run(const struct kof_procscan_req *rq, struct kof_procscan_res *res);

#endif /* KOFORBIT_KOFPROCSCAN_H */
