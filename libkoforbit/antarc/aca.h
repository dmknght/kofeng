/*
 * aca.h - the Linux collectors of CA (the LX_ENDPOINT profile), one function per item, each reading only
 * under the roots it is given (struct kof_ca_roots: the filesystem, procfs and sysfs), so a test runs every
 * one of them on a fake tree.
 *
 * WHAT IS NOT HERE: the process list, the regions and their flags. Those are antarc's own (kofa_plist,
 * kofa_pmem, KOFA_PF_*, KOFA_RGF_*) and reach CA through the one process walk (kof_procscan_run); the two
 * functions below only READ those words into the neutral rows (collect_spec.md C0: never reimplement them).
 *
 * Every collector returns the number of rows it added, and records what it could not read as a gap row.
 */
#ifndef KOFANTARC_ACA_H
#define KOFANTARC_ACA_H

#include <stdint.h>

#include "ca.h"

struct kofa_ca_req {
	struct kof_ca_model *m;
	struct kof_ca_roots  roots;
};

/* ---- P0 ---------------------------------------------------------------------------------------------- */
int kofa_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out);

/* ---- inventory, accounts, packages, kernel, network (C8, C9, C10) ---------------------------------- */
uint32_t kofa_ca_host(const struct kofa_ca_req *rq);
uint32_t kofa_ca_users(const struct kofa_ca_req *rq);
/* dpkg: one package row per installed package, one file row per path it owns (package set). */
uint32_t kofa_ca_packages(const struct kofa_ca_req *rq);
/* /proc/modules and /sys/module, both kept (seen bits): the cross-view of T1014. */
uint32_t kofa_ca_kmods(const struct kofa_ca_req *rq);
/* /proc/net/{tcp,tcp6,udp,udp6,raw,raw6,packet,unix}. */
uint32_t kofa_ca_sockets(const struct kofa_ca_req *rq);

/* ---- processes (C1, C3) -------------------------------------------------------------------------------- */
/* The row of a process the walk handed over (b->plat is a struct kofa_proc), with what /proc/<pid>/status,
 * ns/ and cwd add. Its socket inodes (kofa_proc.sock_ino) set the owner of the socket rows. */
uint32_t kofa_ca_proc_row(const struct kof_ca_proc_req *rq);
/* A region row from a KOF_WALK_REGION item (it->plat is a struct kofa_region). */
uint32_t kofa_ca_region_row(const struct kof_ca_region_req *rq);
/* The threads of one process row, from /proc/<pid>/task. */
uint32_t kofa_ca_threads(const struct kofa_ca_req *rq, uint32_t proc);
/* P-12: /proc/<n> opened by number for every n up to pid_max; a process found so and not listed by
 * readdir is a row with source KOF_CA_SRC_PROC_PROBE. `listed` is the first view when given (a test hands the
 * listing a hiding kernel would give; a real run leaves it NULL and readdir answers). */
struct kofa_ca_pid_req {
	struct kofa_ca_req base;
	const uint32_t    *listed;
	uint32_t           n_listed;
};
uint32_t kofa_ca_pid_probe(const struct kofa_ca_pid_req *rq);

/* ---- files (C6, sec. 11) ------------------------------------------------------------------------------ */
struct kofa_ca_files_req {
	struct kofa_ca_req base;
	const char *const *paths;     /* host paths to walk; NULL takes "/" */
	uint32_t           n_paths;
	const char        *skip;      /* a host directory not walked (kof_ca_collect_req.skip), NULL none */
};
uint32_t kofa_ca_files(const struct kofa_ca_files_req *rq);
/* Metadata of one file row (statx, inode flags, the first 16 bytes when the selection rule takes it).
 * Returns 1 when the file exists. */
int kofa_ca_stat_file(const struct kofa_ca_req *rq, uint32_t file);

/* ---- startup (one function per mechanism; rows are persistence rows) -------------------------------- */
uint32_t kofa_ca_st_systemd_units(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_systemd_dropins(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_systemd_timers(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_systemd_generators(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_sysv(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_rc_local(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_cron(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_at(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_shell_rc(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_ld_preload(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_ld_conf(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_pam(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_sshd(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_authorized_keys(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_udev(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_modules_load(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_modprobe(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_xdg_autostart(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_motd(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_nm_dispatcher(const struct kofa_ca_req *rq);
uint32_t kofa_ca_st_pkg_hooks(const struct kofa_ca_req *rq);
/* Not in the owner's list, added (said in the report): X session start files. */
uint32_t kofa_ca_st_x11_session(const struct kofa_ca_req *rq);

/* Every startup function above, in order. Returns the rows added. */
uint32_t kofa_ca_startup(const struct kofa_ca_req *rq);

/* The collect stage of the Linux platform table (kof_ca_platform.collect). */
int kofa_ca_collect(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res);

#endif /* KOFANTARC_ACA_H */
