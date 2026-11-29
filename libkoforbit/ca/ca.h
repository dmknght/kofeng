/*
 * ca.h - compromise assessment: the pipeline (design.md sec. 4), one request and one result per stage.
 *
 *   P0 probe    kof_ca_probe     cheap metadata: platform, rights, init system, package manager, listeners
 *   P1 select   kof_ca_select    a PURE decision table (ca_select.c, read top-down): probe -> plan
 *   P2 collect  kof_ca_collect   the plan's collectors fill the model; the live process sweep runs here,
 *                                through kof_procscan_run, the one walk --scan-procs uses (P4 for memory)
 *   P3 resolve  kof_ca_resolve   joins by index: process -> parent, exe; socket -> owner; persistence ->
 *                                target file; file -> package
 *   P4 scan     kof_ca_scan_files the engine scans the files the model points at (kscan_path, result callback)
 *   P5 assess   kof_ca_assess    the anomaly APIs (ca_anom.h) over the rows
 *   P6 report   kof_ca_report_json / kof_ca_report_text
 *
 * THE PLATFORM IS A TABLE, NOT AN #ifdef. kof_ca_platform_native() is defined once per host, by
 * libkoforbit/antarc (aca_plat.c) on Linux and libkoforbit/grille (wca_plat.c) on Windows, exactly as
 * kof_walk_open is: a host links one of them and everything in this directory is the same code on both.
 *
 * Every root a collector reads is a parameter (struct kof_ca_roots), so the tests run the same collectors
 * on a fake tree. No getenv, no writable global state.
 */
#ifndef KOFORBIT_CA_CA_H
#define KOFORBIT_CA_CA_H

#include <stdint.h>
#include <stdio.h>

#include <kofeng.h>

#include "camodel.h"
#include "kofself.h"
#include "kofwalk.h"

/* Where the machine is. Linux: "/", "/proc", "/sys"; a test hands a fake tree. Windows ignores them. */
struct kof_ca_roots {
	const char *fs;
	const char *proc;
	const char *sys;
};

/* ---- P0 probe ----------------------------------------------------------------------------------------- */

enum {
	KOF_CA_PKG_DPKG = 1u << 0,
	KOF_CA_PKG_RPM  = 1u << 1,
	KOF_CA_PKG_PACMAN = 1u << 2,
	KOF_CA_PKG_WIN_UNINSTALL = 1u << 3
};

enum {
	KOF_CA_INIT_SYSTEMD = 1u << 0,
	KOF_CA_INIT_SYSV    = 1u << 1
};

/* A listening TCP port and the service name the HOST's own table (/etc/services) gives it. */
struct kof_ca_listen {
	uint16_t port;
	char     service[32];
};

#define KOF_CA_PROBE_LISTEN 64

struct kof_ca_probe {
	uint8_t  platform;            /* enum kof_evt_platform */
	uint32_t euid;
	uint32_t pkg;                 /* KOF_CA_PKG_* found */
	uint32_t init;                /* KOF_CA_INIT_* */
	int      elevated;            /* root / an elevated token */
	char     os_id[64];
	struct kof_ca_listen listen[KOF_CA_PROBE_LISTEN];
	uint32_t n_listen;
	uint32_t listen_lost;         /* listeners past the array, counted */
	int      iis;                 /* Windows: inetsrv\config\applicationHost.config exists */
};

struct kof_ca_platform;

struct kof_ca_probe_req {
	struct kof_ca_roots           roots;
	const struct kof_ca_platform *plat;
	void                         *wsrc;   /* Windows: the source (wca.h); NULL on Linux */
};

int kof_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out);

/* ---- P1 select ---------------------------------------------------------------------------------------- */

enum {
	KOF_CA_P_LX_ENDPOINT = 1u << 0,
	KOF_CA_P_W_ENDPOINT  = 1u << 1,
	KOF_CA_P_SV_WEB      = 1u << 2,
	KOF_CA_P_SV_FILE     = 1u << 3,
	KOF_CA_P_SV_DB       = 1u << 4,
	KOF_CA_P_SV_SSH      = 1u << 5,
	KOF_CA_P_SV_MAIL     = 1u << 6
};

/* The strategies a plan runs. Each is one collector function with its own test. */
enum {
	KOF_CA_S_INVENTORY = 1u << 0,   /* host row */
	KOF_CA_S_USERS     = 1u << 1,
	KOF_CA_S_PACKAGES  = 1u << 2,
	KOF_CA_S_NET       = 1u << 3,
	KOF_CA_S_KMOD      = 1u << 4,
	KOF_CA_S_PROC      = 1u << 5,   /* the live sweep: rows, memory, engine scan of records and regions */
	KOF_CA_S_PID_PROBE = 1u << 6,   /* P-12: /proc/<n> by number */
	KOF_CA_S_STARTUP   = 1u << 7,
	KOF_CA_S_FILES     = 1u << 8,   /* metadata inventory of the profile's roots */
	KOF_CA_S_SCAN_FILES = 1u << 9   /* engine scan of the files the model points at */
};

#define KOF_CA_PLAN_ROWS 16

struct kof_ca_plan {
	uint32_t profiles;      /* KOF_CA_P_* */
	uint32_t strategies;    /* KOF_CA_S_* */
	/* Which rows of the decision table matched, in order: the report prints them. */
	const char *why[KOF_CA_PLAN_ROWS];
	uint32_t n_why;
};

/* Pure: the same probe gives the same plan, nothing is read. Returns 0. */
int kof_ca_select(const struct kof_ca_probe *probe, struct kof_ca_plan *plan);
/* The profile's name, "" for an unknown bit. */
const char *kof_ca_profile_name(uint32_t bit);
const char *kof_ca_strategy_name(uint32_t bit);

/* ---- P2 collect --------------------------------------------------------------------------------------- */

/* The engine, for the live sweep and for P4. `on_object` is the host's own callback, called after CA has
 * recorded the result (the tool prints from it). */
struct kof_ca_engine {
	kof_scanner                  *sc;
	const struct kof_scan_option *opt;
	kof_on_object                 on_object;
	void                         *user;
};

struct kof_ca_collect_req {
	const struct kof_ca_plan     *plan;
	struct kof_ca_roots           roots;
	struct kof_ca_model          *m;
	const struct kof_ca_platform *plat;
	void                         *wsrc;
	/* The roots of the metadata inventory; NULL/0 takes the platform's default (Linux: fs root). */
	const char *const            *file_roots;
	uint32_t                      n_file_roots;
	struct kof_ca_engine          eng;
	/* The live sweep: which processes (NULL every one), and a fake walk for a test. */
	const uint32_t               *pids;
	uint32_t                      n_pids;
	struct kof_walk_api        *(*walk_open)(const struct kof_walk_option *, int *err);
	/* The scanner itself (kofself.h): its process and image are not scanned, and each skip is a gap row with reason
	 * "self". NULL: nothing is skipped. */
	const struct kof_self        *self;
	/* A host directory the inventory does not walk: this run's own report (it grows while the walk runs). One
	 * gap row "self" says it was left out. NULL: none. */
	const char                   *skip;
	/* For the platform's collect only: the KOF_CA_S_* of this call (kof_ca_collect runs the volatile ones,
	 * then the sweep, then the rest - collect_spec.md 0.1). */
	uint32_t                      only;
};

struct kof_ca_collect_res {
	uint32_t ran;                 /* KOF_CA_S_* that ran */
	uint64_t procs, refused, regions;
	uint64_t mem_findings;        /* memory anomalies the sweep's callback raised */
	char     walk_note[256];
};

int kof_ca_collect(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res);

/* ---- the platform table ------------------------------------------------------------------------------- */

struct kof_proc_build;

struct kof_ca_proc_req {
	struct kof_ca_model          *m;
	struct kof_ca_roots           roots;
	const struct kof_proc_build  *b;
};

struct kof_ca_region_req {
	struct kof_ca_model          *m;
	uint32_t                      proc;
	const struct kof_walk_item   *it;
};

struct kof_ca_platform {
	uint8_t os;    /* enum kof_evt_platform */
	int (*probe)(const struct kof_ca_probe_req *, struct kof_ca_probe *);
	/* The plan's collectors other than the live sweep, in the order of volatility (collect_spec.md 0.1). */
	int (*collect)(const struct kof_ca_collect_req *, struct kof_ca_collect_res *);
	/* The live sweep's row makers: a process row from the walk's record (b->plat is the collector's own),
	 * a region row from a KOF_WALK_REGION item. KOF_CA_NONE when refused. */
	uint32_t (*proc_row)(const struct kof_ca_proc_req *);
	uint32_t (*region_row)(const struct kof_ca_region_req *);
	/* The metadata of one file row the inventory did not reach (a target outside its roots). 1 when it
	 * exists. */
	int (*stat_file)(struct kof_ca_model *, const struct kof_ca_roots *, uint32_t file);
};

const struct kof_ca_platform *kof_ca_platform_native(void);

/* ---- P3 resolve --------------------------------------------------------------------------------------- */

struct kof_ca_resolve_req {
	struct kof_ca_model *m;
	/* Reads the metadata of a row nothing has read yet (a target outside the inventory). NULL: none. */
	const struct kof_ca_platform *plat;
	struct kof_ca_roots           roots;
	/* Does a path exist? Used to resolve an unquoted command line the way the OS does (the longest prefix
	 * that names a file). NULL: the model's own file rows decide. */
	int  (*exists)(void *user, const char *path);
	void  *user;
};

struct kof_ca_resolve_res {
	uint32_t proc_parent, proc_exe, sock_owner, persist_target, persist_twin, file_pkg;
	uint32_t sock_orphan;       /* sockets with an inode no listed process holds */
	uint32_t stated;            /* rows whose metadata resolve read (named by a row, not reached by the walk) */
};

int kof_ca_resolve(const struct kof_ca_resolve_req *rq, struct kof_ca_resolve_res *res);

/*
 * The program a command line runs, written into `out`: a quoted first token as it stands; an unquoted one
 * as the LONGEST space-separated prefix `exists` accepts (how CreateProcess reads "C:\Program Files\a b.exe
 * x"), else the first token. Returns the length, 0 when the line is empty. `args` (may be NULL) receives the
 * offset where the arguments start.
 */
size_t kof_ca_cmd_program(const char *cmd, int (*exists)(void *, const char *), void *user,
			  char *out, size_t cap, size_t *args);

/* ---- P4 scan ------------------------------------------------------------------------------------------ */

struct kof_ca_scan_req {
	struct kof_ca_model *m;
	struct kof_ca_engine eng;
	/* A path the model holds is scanned at roots.fs + path (a fake tree in a test). */
	struct kof_ca_roots  roots;
	/* The scanner itself: its image is not scanned (a gap row "self"); a file at its path that is NOT the running
	 * image is scanned and raises SELF-1. NULL: nothing is skipped. */
	const struct kof_self *self;
};

struct kof_ca_scan_res {
	uint64_t files, objects, refused;
	uint64_t self_skipped, self_replaced;
};

/* Scans every file the persistence rows, the processes and the modules point at once, and every inventory
 * file whose first bytes are an executable header and that no package owns. */
int kof_ca_scan_files(const struct kof_ca_scan_req *rq, struct kof_ca_scan_res *res);

/* ---- P5 assess ---------------------------------------------------------------------------------------- */

struct kof_ca_assess_req {
	struct kof_ca_model *m;
};

struct kof_ca_assess_res {
	uint32_t findings;
	uint32_t by_family[8];   /* P, M, T, F/A, TS, S, N/K, E */
};

int kof_ca_assess(const struct kof_ca_assess_req *rq, struct kof_ca_assess_res *res);

/* ---- P6 report ---------------------------------------------------------------------------------------- */

/*
 * THE REPORT IS WRITTEN ON THE GO (owner, 2026-11-23). Every record goes to one sink as it is made: its JSON line to
 * report.jsonl and its text to report.txt, both flushed. The records, in order: one "header" (format, host, start
 * time, tool and database, the plan, the thresholds), then rows ("t" is the entity, "id" is "<entity>:<n>") and
 * "stage" records (begin, and end with the row counts) as they come, then one "trailer" ("complete": true, the
 * counts) when the run ended normally. A killed run leaves both files whole up to the last record and no trailer;
 * report.txt is whole only when its last line is "=== end: complete ===". A row changed after it was written is
 * written again with the same id: a reader keeps the LAST record of an id.
 */
#define KOF_CA_REPORT_FORMAT "kofca/1"

struct kof_ca_writer {
	FILE    *jsonl, *txt;     /* report.jsonl and report.txt: every record to both (NULL: that one is not written) */
	FILE    *progress;        /* NULL, or where the text of the stage records and the trailer also goes */
	uint64_t records;         /* records written */
	uint32_t seen[KOF_CA_E_COUNT];   /* rows written per table: a lower id is a row written again */
	int      err;             /* a write failed: the report is short, and the tool says so */
};

struct kof_ca_report_head {
	const char               *host, *tool, *db;    /* NULL: "" */
	int64_t                   started;             /* UTC seconds since 1970 */
	const struct kof_ca_plan *plan;                /* NULL: none */
};

/* The writer becomes the model's sink: every row and stage of `m` is written from now on. */
void kof_ca_writer_attach(struct kof_ca_writer *w, struct kof_ca_model *m);
void kof_ca_report_head(struct kof_ca_writer *w, const struct kof_ca_model *m, const struct kof_ca_report_head *h);
/* The trailer, after kof_ca_flush. Called only when the run ended normally (an interrupted run has none). */
void kof_ca_report_tail(struct kof_ca_writer *w, const struct kof_ca_model *m);

/* The report's files: a NEW directory (never one that exists, so two runs never mix their records). */
struct kof_ca_report_files {
	char dir[4096], jsonl[4224], txt[4224];
};

/*
 * Makes "kofca-<host>-<UTC yyyymmddThhmmssZ>" in the current directory (`host` reduced to letters, digits, '-', '.',
 * '_') and opens report.jsonl and report.txt in it as the writer's two files. 0, or -1 with errno (EEXIST: the
 * directory exists). TODO(owner): the place (the current directory).
 */
int kof_ca_report_open(const char *host, int64_t started, struct kof_ca_report_files *out, struct kof_ca_writer *w);
/* Closes both files. 0, or -1 when a write or the close failed (w->err). */
int kof_ca_report_close(struct kof_ca_writer *w);

/* What reading report.jsonl back found. */
struct kof_ca_load_res {
	uint64_t lines, records;
	uint64_t bad;          /* a line that is not one JSON object, or a row this reader cannot place */
	uint64_t unknown;      /* a record of a kind this reader does not know (a newer writer) */
	int      header, complete;   /* the header was read; the trailer was read */
	char     host[256], tool[128], db[128], started[24];
	struct kof_ca_plan plan;     /* the why[] strings live in the model */
	int      have_plan;
	char     stage[32];          /* the last stage record, and whether it was its end */
	int      stage_end;
};

/* Reads records into an empty model (made with the run's budget). Returns 0, -1 when `in` or `m` is NULL. */
int kof_ca_report_load(FILE *in, struct kof_ca_model *m, struct kof_ca_load_res *res);

struct kof_ca_report_req {
	const struct kof_ca_model    *m;
	const struct kof_ca_plan     *plan;
	FILE                         *out;
	/* A report read back: its header, and whether it had its trailer (none is replayed when it had not). NULL: the
	 * model in hand, whole. */
	const struct kof_ca_load_res *load;
};

/* A whole model through the same record functions the sink uses: header, every row of every table, trailer. The
 * JSON lines, or the text. Stable: the same model gives the same bytes. Returns the number of records. */
uint64_t kof_ca_report_json(const struct kof_ca_report_req *rq);
uint64_t kof_ca_report_text(const struct kof_ca_report_req *rq);

#endif /* KOFORBIT_CA_CA_H */
