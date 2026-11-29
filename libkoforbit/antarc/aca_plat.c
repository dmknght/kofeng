/*
 * aca_plat.c - the Linux platform table of CA (kof_ca_platform_native) and its collect stage.
 *
 * Defined here and in libkoforbit/grille/wca_plat.c, one per host, the way kof_walk_open is: a host links
 * one of them. The order of the collectors is the order of volatility (collect_spec.md 0.1): the host row
 * and the sockets before the process sweep (kof_ca_collect runs it between the two calls), the rest after.
 */
#include <string.h>

#include "aca.h"
#include "kofevt.h"

static int stat_file(struct kof_ca_model *m, const struct kof_ca_roots *roots, uint32_t file)
{
	struct kofa_ca_req rq;

	rq.m = m;
	rq.roots = *roots;
	return kofa_ca_stat_file(&rq, file);
}

int kofa_ca_collect(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res)
{
	struct kofa_ca_req r;
	uint32_t want = rq->plan ? rq->plan->strategies : 0, only = rq->only ? rq->only : 0xffffffffu, i;

	want &= only;
	r.m = rq->m;
	r.roots = rq->roots;
	if ((want & KOF_CA_S_INVENTORY) && kof_ca_begin(rq->m, "host")) {
		kofa_ca_host(&r);
		res->ran |= KOF_CA_S_INVENTORY;
		kof_ca_stage(rq->m, "host", 1);
	}
	if ((want & KOF_CA_S_NET) && kof_ca_begin(rq->m, "sockets")) {
		kofa_ca_sockets(&r);
		res->ran |= KOF_CA_S_NET;
		kof_ca_stage(rq->m, "sockets", 1);
	}
	if ((want & KOF_CA_S_USERS) && kof_ca_begin(rq->m, "users")) {
		kofa_ca_users(&r);
		res->ran |= KOF_CA_S_USERS;
		kof_ca_stage(rq->m, "users", 1);
	}
	if ((want & KOF_CA_S_PACKAGES) && kof_ca_begin(rq->m, "packages")) {
		kofa_ca_packages(&r);
		res->ran |= KOF_CA_S_PACKAGES;
		kof_ca_stage(rq->m, "packages", 1);
	}
	if ((want & KOF_CA_S_KMOD) && kof_ca_begin(rq->m, "kmods")) {
		kofa_ca_kmods(&r);
		res->ran |= KOF_CA_S_KMOD;
		kof_ca_stage(rq->m, "kmods", 1);
	}
	if ((want & KOF_CA_S_PID_PROBE) && kof_ca_begin(rq->m, "pid_probe")) {
		struct kofa_ca_pid_req pq;

		pq.base = r;
		pq.listed = NULL;
		pq.n_listed = 0;
		kofa_ca_pid_probe(&pq);
		res->ran |= KOF_CA_S_PID_PROBE;
		kof_ca_stage(rq->m, "pid_probe", 1);
	}
	/* The threads of the processes the sweep listed (the sweep ran between the two calls). */
	if ((want & KOF_CA_S_PROC) && kof_ca_begin(rq->m, "threads")) {
		uint32_t np = kof_ca_count(rq->m, KOF_CA_E_PROCESS);

		for (i = 0; i < np && !kof_ca_stopped(rq->m); i++) {
			const struct kof_ca_process *p = kof_ca_row(rq->m, KOF_CA_E_PROCESS, i);

			if (p->source == KOF_CA_SRC_PROCFS)
				kofa_ca_threads(&r, i);
			kof_ca_flush(rq->m);
		}
		kof_ca_stage(rq->m, "threads", 1);
	}
	if ((want & KOF_CA_S_STARTUP) && kof_ca_begin(rq->m, "startup")) {
		kofa_ca_startup(&r);
		res->ran |= KOF_CA_S_STARTUP;
		kof_ca_stage(rq->m, "startup", 1);
	}
	if ((want & KOF_CA_S_FILES) && kof_ca_begin(rq->m, "files")) {
		struct kofa_ca_files_req fr;

		fr.base = r;
		fr.paths = rq->file_roots;
		fr.n_paths = rq->n_file_roots;
		fr.skip = rq->skip;
		kofa_ca_files(&fr);
		res->ran |= KOF_CA_S_FILES;
		kof_ca_stage(rq->m, "files", 1);
	}
	return 0;
}

static const struct kof_ca_platform linux_plat = {
	KOF_PLAT_LINUX, kofa_ca_probe, kofa_ca_collect, kofa_ca_proc_row, kofa_ca_region_row, stat_file,
};

const struct kof_ca_platform *kof_ca_platform_native(void)
{
	return &linux_plat;
}
