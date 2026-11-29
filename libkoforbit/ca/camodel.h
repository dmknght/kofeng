/*
 * camodel.h - the compromise-assessment model: one table per entity, rows joined by index.
 *
 * WHAT IT IS. Everything `kofscanner --ca` collects about a machine is a row of one of the tables below, and
 * everything it concludes is a FINDING row whose evidence is a list of (entity, row, field) pointers back into
 * them. Nothing is copied between tables: a process names its executable by the index of a file row, a
 * persistence entry names its target the same way, and the report follows the index (design.md sec. 3, "one
 * fact, one carrier").
 *
 * TWO SOURCES ARE TWO ROWS. A process found by reading /proc and the same pid found by probing /proc/<n>
 * directly are different observations, and a rule compares them; the row's `source` says which one it is
 * (collect_spec.md 0.3). They are never merged into one value.
 *
 * WHAT COULD NOT BE COLLECTED IS A ROW TOO. A collector that is refused (EPERM), finds nothing to read, is
 * not built for this platform, or runs out of budget adds a GAP row with the number of items it could not
 * take (collect_spec.md 0.4, 0.5). A cap bounds cost and is reported; it never makes a table look complete.
 *
 * THE PROCESS KEY IS (pid, start_time). A pid is reused; every row that points at a process points at the
 * row, and the row carries both halves (collect_spec.md 0.2).
 *
 * Strings live in the model's arena and are borrowed by every row; they stay valid until kof_ca_model_free.
 * No writable global state: a model is a value the caller owns.
 */
#ifndef KOFORBIT_CA_CAMODEL_H
#define KOFORBIT_CA_CAMODEL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* No row. Every index field that may be absent holds this. */
#define KOF_CA_NONE 0xffffffffu

enum kof_ca_entity {
	KOF_CA_E_HOST = 0,
	KOF_CA_E_USER,
	KOF_CA_E_PACKAGE,
	KOF_CA_E_FILE,
	KOF_CA_E_PROCESS,
	KOF_CA_E_THREAD,
	KOF_CA_E_REGION,
	KOF_CA_E_MODULE,
	KOF_CA_E_SOCKET,
	KOF_CA_E_KMOD,
	KOF_CA_E_PERSIST,
	KOF_CA_E_ERESULT,
	KOF_CA_E_NOTE,
	KOF_CA_E_OBF,
	KOF_CA_E_GAP,
	KOF_CA_E_FINDING,
	KOF_CA_E_COUNT
};

/* Where a row came from, and so how far it can be trusted (collect_spec.md 0.3). */
enum kof_ca_source {
	KOF_CA_SRC_NONE = 0,
	KOF_CA_SRC_USER_API,   /* a user-mode API: a user-mode rootkit can hide from it */
	KOF_CA_SRC_PROCFS,     /* /proc read by directory listing: a kernel rootkit can hide from it */
	KOF_CA_SRC_PROC_PROBE, /* /proc/<n> opened by number without listing: the second view of P-12 */
	KOF_CA_SRC_SYSFS,      /* /sys */
	KOF_CA_SRC_FS,         /* the filesystem through the OS (stat, readdir) */
	KOF_CA_SRC_REGISTRY,   /* the registry through the OS */
	KOF_CA_SRC_WMI,
	KOF_CA_SRC_PKGDB,      /* the package manager's own database */
	KOF_CA_SRC_ENGINE,     /* a kofeng scan */
	KOF_CA_SRC_RAW,        /* raw disk / raw NTFS (later phase) */
	KOF_CA_SRC_COUNT
};

/* Why a gap row exists. */
enum kof_ca_gap_reason {
	KOF_CA_GAP_EPERM = 1,      /* refused by the OS */
	KOF_CA_GAP_ABSENT,         /* the source does not exist on this machine */
	KOF_CA_GAP_UNSUPPORTED,    /* not built for this platform, or a later phase */
	KOF_CA_GAP_BUDGET,         /* the run's budget ended; `count` items not taken */
	KOF_CA_GAP_ERROR,          /* the source answered something unreadable */
	KOF_CA_GAP_SELF,           /* the scanner itself (its process, its image): not scanned; detail = the identity */
	KOF_CA_GAP_STOPPED,        /* the run was asked to stop (a signal) before this was collected */
	KOF_CA_GAP_COUNT
};

/*
 * THE RUN'S BOUNDS. Every field is a COST bound and every refusal it causes is a gap row with a count
 * (CLAUDE.md rule 4). Zero takes the default stated beside it (kof_ca_budget_default).
 */
struct kof_ca_budget {
	uint64_t max_rows;       /* rows over every table: 4,000,000 */
	uint64_t max_arena;      /* bytes of strings and evidence copies: 512 MiB */
	uint64_t max_files;      /* file inventory rows: 2,000,000 */
	uint64_t max_magic;      /* files whose first 16 bytes are read: 2,000,000 */
	uint64_t max_pid;        /* pids probed by number for P-12: /proc/sys/kernel/pid_max, at most 4,194,304 */
	uint64_t max_cfg_bytes;  /* bytes read of one configuration file: 4 MiB */
	uint32_t max_depth;      /* directory depth of the inventory: 64 */
};

/* What the budget has spent. In the model, so every collector charges the same ledger. */
struct kof_ca_ledger {
	uint64_t rows, arena, files, magic;
};

/*
 * THE HEURISTIC THRESHOLDS (design.md sec. 9: parameters with defaults; the report prints the values used).
 * Every default is a TODO(owner): none was measured on a corpus yet.
 */
struct kof_ca_params {
	uint32_t rare_max;           /* a value seen at most this many times on the host is rare: 1 */
	uint32_t ts_slack_s;         /* clock tolerance between two timestamps of one file: 2 s */
	uint32_t future_slack_s;     /* a timestamp this far past the collection time is in the future: 300 s */
	uint32_t sib_min;            /* siblings a host-relative rule needs before it speaks: 5 */
	uint32_t sib_share_pct;      /* "the siblings agree" means at least this share of them: 80 % */
	uint32_t ext_min;            /* files of one extension an extension rule needs: 5 */
	uint32_t ext_exec_pct_max;   /* an extension is "not an executable's" below this share: 20 % */
	uint32_t edit_max;           /* two names this many edits apart "look alike" (names of 5+ bytes): 1 */
};

/* ---- the rows ------------------------------------------------------------------------------------------ */

struct kof_ca_host {
	uint8_t     platform;      /* enum kof_evt_platform */
	uint8_t     source;
	const char *os_id, *os_version, *os_name;
	const char *hostname, *machine_id, *kernel;
	int64_t     boot_ns;       /* wall clock of boot, ns since the epoch; 0 unknown */
	int64_t     collected_ns;  /* when the collection started */
	int64_t     install_ns;    /* earliest system-written time of the root filesystem; 0 unknown */
	uint32_t    euid;
	uint64_t    taint;         /* Linux /proc/sys/kernel/tainted; Windows: 0 */
};

struct kof_ca_user {
	uint8_t     source;
	uint32_t    uid, gid;
	const char *name, *home, *shell, *sid;
	uint32_t    hive;          /* Windows: which hive of the source; KOF_CA_NONE elsewhere */
};

struct kof_ca_package {
	uint8_t     source;
	const char *name, *version, *manager;
	uint32_t    n_files;
};

/* File attribute vocabulary: which word `attr` holds. */
enum { KOF_CA_ATTR_NONE = 0, KOF_CA_ATTR_LINUX_IFLAGS, KOF_CA_ATTR_WIN };

/* kof_ca_file.flags */
enum {
	KOF_CA_FF_EXISTS   = 1u << 0,
	KOF_CA_FF_BTIME    = 1u << 1,   /* btime is a real birth time */
	KOF_CA_FF_MAGIC    = 1u << 2,   /* magic[] was read */
	KOF_CA_FF_ATTR     = 1u << 3,   /* attr was read */
	KOF_CA_FF_DIR      = 1u << 4,
	KOF_CA_FF_LINK     = 1u << 5,
	KOF_CA_FF_INVENTORY = 1u << 6,  /* reached by the inventory walk, not only named by another row */
	KOF_CA_FF_CAPS     = 1u << 7,   /* has a security.capability xattr */
	KOF_CA_FF_TRIED    = 1u << 8    /* its metadata was asked for (whether or not it exists) */
};

struct kof_ca_file {
	uint8_t     source;
	uint8_t     attr_kind;     /* KOF_CA_ATTR_* */
	uint32_t    flags;         /* KOF_CA_FF_* */
	const char *path;
	uint64_t    size, ino, dev;
	uint32_t    mode, uid, gid, nlink;
	int64_t     atime_ns, mtime_ns, ctime_ns, btime_ns;
	uint32_t    attr;          /* Linux FS_IOC_GETFLAGS word, or Windows FILE_ATTRIBUTE_* */
	uint8_t     magic[16];
	uint32_t    parent;        /* the directory's row, when it was collected */
	uint32_t    package;       /* the owning package row, or KOF_CA_NONE */
	uint32_t    eres;          /* the engine result row of its scan */
	const char *owner_sid;     /* Windows owner, when the source gives one */
};

/* kof_ca_process.flags: read from the collector's own words, never re-derived (collect_spec.md C0). */
enum {
	KOF_CA_PF_EXE_GONE    = 1u << 0,   /* KOFA_PF_EXE_GONE / KOF_PROC_F_EXE_GONE */
	KOF_CA_PF_EXE_MEMFD   = 1u << 1,   /* KOFA_PF_EXE_MEMFD */
	KOF_CA_PF_EXE_ON_DISK = 1u << 2,   /* kofa_proc.exe_on_disk: a file with that name exists now */
	KOF_CA_PF_KTHREAD     = 1u << 3,
	KOF_CA_PF_ELEVATED    = 1u << 4,   /* KOFW_PF_ELEVATED */
	KOF_CA_PF_WOW64       = 1u << 5,
	KOF_CA_PF_EXTRA       = 1u << 6    /* the status/ns fields below were read */
};

struct kof_ca_process {
	uint8_t     source;
	uint8_t     platform;
	uint32_t    pid, ppid;
	uint64_t    start_time;    /* the platform's own unit: Linux ticks since boot, Windows FILETIME */
	uint32_t    uid, gid;
	uint32_t    flags;         /* KOF_CA_PF_* */
	const char *exe, *comm, *cmdline, *env;   /* env: the collector's text form */
	uint32_t    tracer_pid;
	uint64_t    cap_eff;
	uint64_t    ns_pid, ns_mnt, ns_net;       /* namespace inodes; 0 unread */
	const char *cwd;
	uint32_t    exe_file;      /* file row of the executable */
	uint32_t    parent;        /* process row of the parent, after resolve */
	uint32_t    eres;          /* the engine result of the process record */
	uint32_t    plat_flags;    /* the collector's own word as it gave it (KOFA_PF_* / KOFW_PF_*): kept whole, so a flag no
	                            * rule reads yet is still evidence (the table in the report says which are read) */
};

/* kof_ca_thread.flags */
enum { KOF_CA_TF_UNBACKED_START = 1u << 0 };

struct kof_ca_thread {
	uint8_t     source;
	uint32_t    proc, tid;
	const char *comm;
	uint64_t    start;
	uint32_t    flags;
};

/* kof_ca_region.flags: a neutral reading of KOFA_RGF_* / KOFW_RGF_* made by the platform's mapping function. */
enum {
	KOF_CA_RG_READ        = 1u << 0,
	KOF_CA_RG_WRITE       = 1u << 1,
	KOF_CA_RG_EXEC        = 1u << 2,
	KOF_CA_RG_WX          = 1u << 3,   /* KOFA_RGF_WX, KOFW_RGF_RWX */
	KOF_CA_RG_UNBACKED    = 1u << 4,   /* executable with no file behind it */
	KOF_CA_RG_DELETED     = 1u << 5,
	KOF_CA_RG_MEMFD       = 1u << 6,
	KOF_CA_RG_DIRTY_CODE  = 1u << 7,   /* KOFA_RGF_DIRTY_CODE, KOFW_RGF_DIRTY_IMAGE */
	KOF_CA_RG_PE          = 1u << 8,   /* KOFW_RGF_PE */
	KOF_CA_RG_DATA_EXEC   = 1u << 9,
	KOF_CA_RG_UNLINKED    = 1u << 10,
	KOF_CA_RG_THREAD      = 1u << 11,  /* a thread starts in it */
	KOF_CA_RG_IMAGE       = 1u << 12,  /* the platform calls it an image of a file */
	KOF_CA_RG_HDR_EXEC    = 1u << 13   /* its first bytes, read by the scan, are an ELF or MZ/PE header */
};

struct kof_ca_region {
	uint8_t     source;
	uint32_t    proc;
	uint64_t    base, size;
	uint32_t    flags;         /* KOF_CA_RG_* */
	const char *path;
	const char *label;         /* the walk's word (MEM_HEAP ...) */
	uint32_t    file;
	uint32_t    eres;
	uint32_t    plat_flags;    /* the collector's own word (KOFA_RGF_* / KOFW_RGF_*), kept whole */
};

struct kof_ca_module {
	uint8_t     source;
	uint32_t    proc;
	const char *path;
	uint32_t    file;
	uint8_t     cached;        /* the scan answered from the verdict cache */
};

enum { KOF_CA_SK_TCP = 1, KOF_CA_SK_UDP, KOF_CA_SK_RAW, KOF_CA_SK_PACKET, KOF_CA_SK_UNIX };

struct kof_ca_socket {
	uint8_t     source;
	uint8_t     proto;         /* KOF_CA_SK_* */
	uint8_t     v6;
	uint8_t     state;         /* the kernel's TCP state number; 10 is LISTEN */
	uint8_t     laddr[16], raddr[16];
	uint16_t    lport, rport;
	uint64_t    inode;
	uint32_t    uid;
	const char *path;          /* unix socket path */
	uint32_t    proc;          /* owner process row, after resolve */
};

/* kof_ca_kmod.seen: which view lists it (the cross-view of T1014). */
enum { KOF_CA_KM_PROCFS = 1u << 0, KOF_CA_KM_SYSFS = 1u << 1, KOF_CA_KM_DRIVER = 1u << 2 };

struct kof_ca_kmod {
	uint8_t     source;
	const char *name, *taint, *state, *path;
	uint64_t    size;
	uint32_t    seen;          /* KOF_CA_KM_* */
	uint32_t    file;
};

/* kof_ca_persist.flags */
enum {
	KOF_CA_PER_DISABLED   = 1u << 0,  /* StartupApproved or the unit's own switch says it does not run */
	KOF_CA_PER_APPROVAL   = 1u << 1,  /* a row that only switches others (StartupApproved) */
	KOF_CA_PER_NO_TWIN    = 1u << 2,  /* the second source of the same entry is missing (task XML vs TaskCache) */
	KOF_CA_PER_NO_SD      = 1u << 3,  /* TaskCache tree entry without a security descriptor (hidden task) */
	KOF_CA_PER_SHADOW     = 1u << 4,  /* a per-user class shadows the machine one (COM hijack) */
	KOF_CA_PER_WOW64      = 1u << 5,  /* the Wow6432Node twin */
	KOF_CA_PER_USER_SCOPE = 1u << 6,  /* belongs to one user, not to the machine */
	KOF_CA_PER_INLINE     = 1u << 7   /* the value is a command or script, not a path */
};

struct kof_ca_persist {
	uint8_t     source;
	uint16_t    att;           /* enum kof_attack */
	uint32_t    flags;         /* KOF_CA_PER_* */
	const char *mech;          /* the collector that found it: its function's name */
	const char *location;      /* the file, or hive\key */
	const char *name;          /* the value name, the unit name, the line number */
	const char *raw;           /* the value exactly as stored */
	const char *cmdline;       /* the command it runs, expanded when the source expands */
	const char *target;        /* the program path the command resolves to */
	const char *payload;       /* the first argument that names an existing file (a script, a DLL) */
	const char *user;          /* the account it belongs to, "" for the machine */
	int64_t     changed_ns;    /* registry key LastWriteTime or file mtime of the carrier; 0 unknown */
	uint32_t    cfg_file;      /* file row of the carrier (Linux file, Windows task XML) */
	uint32_t    target_file;   /* file row of the target, after resolve */
	uint32_t    payload_file;  /* file row of the payload, after resolve */
	uint32_t    twin;          /* the matching row of the other source, after resolve */
};

struct kof_ca_eres {
	uint8_t     entity;        /* the row this scan was about */
	uint32_t    id;
	const char *object;        /* the engine's object name */
	const char *verdict;       /* kof_result.verdict.name, "" when none */
	uint64_t    anomalies;     /* kof_result.anomalies */
	uint8_t     anomaly_fmt;
	uint32_t    broken;
	uint32_t    marks;         /* kof_result.n_infected: regions a database module marked */
	uint8_t     depth;         /* 0 the object itself, >0 a child */
	const char *anomaly_names; /* every set bit of `anomalies` by the engine's own name (kverdict_anomaly_name), "," separated */
	const char *broken_name;   /* kverdict_broken_name(broken), "" when the object was finished */
	uint32_t    entry_kind;    /* kof_result.entry_kind: how a child was produced (KOF_ENT_*; an embedded object, a member ...) */
	uint8_t     moot;          /* kof_result.analysis_moot: a route ran out on an object that opened into a child */
	uint32_t    obf_n;         /* kof_result.obf.n: the obfuscation rows of this object */
	uint8_t     obf_status;    /* kof_result.obf.status: 0 complete */
};

/* One note a database module left on an object (kof_debug, through kscan_on_debug): evidence, not a verdict. */
struct kof_ca_note {
	uint8_t     entity;        /* the row the scan was about */
	uint32_t    id;
	const char *object;        /* the scan's object name at the time */
	uint32_t    fact;          /* kverdict_fact_id of the field */
	const char *what;          /* the module's own text */
	uint64_t    value;
};

/* One obfuscation score of a script object (kof_result.obf): the engine's numbers, no threshold of CA's. */
struct kof_ca_obf {
	uint32_t    eres;
	uint8_t     kind, state, flags;   /* KOF_OBF_FILE..ISLAND; KOF_OBF_SCORED..LIMIT; KOF_OBF_F_* */
	uint64_t    at, len, line, col;
	double      malewo, jsd3;
};

struct kof_ca_gap {
	uint8_t     reason;        /* enum kof_ca_gap_reason */
	const char *collector, *object, *detail;
	uint64_t    count;
};

/* One evidence pointer (design.md 3, collect_spec.md 0.6). */
struct kof_ca_ev {
	uint8_t     entity;
	uint32_t    id;
	const char *field;
};

struct kof_ca_finding {
	const char *rule;          /* "P-1", "TS-2" ... */
	const char *title;
	uint16_t    att;           /* enum kof_attack, KOF_ATT_NONE when the rule has no row there */
	const char *technique;     /* the ATT&CK id when no KOF_ATT_* row names it */
	uint8_t     cls;           /* evidence class 1..4 (design.md sec. 9) */
	uint8_t     entity;        /* the row the finding is about */
	uint32_t    id;
	uint32_t    ev_first, ev_n;
	const char *why;           /* the values compared, as one line */
	uint32_t    prevalence;    /* how often the compared value occurs on the host, 0 when not counted */
	uint32_t    joint;         /* independent class 1-3 rules on the same row or its linked rows (sec. 9) */
};

/* ---- the model ----------------------------------------------------------------------------------------- */

struct kof_ca_tab {
	void    *v;
	uint32_t n, cap;
	uint32_t esz;
};

struct kof_ca_arena;

struct kof_ca_model {
	struct kof_ca_tab    t[KOF_CA_E_COUNT];
	struct kof_ca_tab    ev;
	struct kof_ca_arena *arena;
	struct kof_ca_budget budget;
	struct kof_ca_ledger ledger;
	struct kof_ca_params params;
	/* Refusals counted while the gap table itself could not grow: never silent. */
	uint64_t gap_lost;
	/* Path -> file row, for the resolve stage and the collectors (open addressing over arena strings). */
	uint32_t *path_ix;
	uint32_t  path_cap, path_n;
	/* Socket inode -> socket row, sorted; rebuilt when the socket table grew (kof_ca_socket_by_inode). */
	uint64_t *sock_key;
	uint32_t *sock_row;
	uint32_t  sock_ix_n;
	/* Processes whose socket list could not be read whole (unreadable fd table, or more sockets than the
	 * collector lists): while this is non-zero a socket with no owner is not evidence of a hidden one. */
	uint32_t  sock_owner_incomplete;
	/*
	 * ON THE GO (owner 2026-11-23: "report phải ghi on the go"): the rows go to the sink as they are made - kof_ca_flush
	 * emits every row not written yet and every written row changed since (kof_ca_row_mut marks it), and a finding is
	 * written the moment it is added. NULL sink: nothing is emitted.
	 */
	struct kof_ca_sink {
		void *user;
		void (*row)(void *user, const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id);
		void (*stage)(void *user, const struct kof_ca_model *m, const char *stage, int end);
	} sink;
	uint32_t  emitted[KOF_CA_E_COUNT];
	uint8_t  *dirty[KOF_CA_E_COUNT];
	uint32_t  dirty_cap[KOF_CA_E_COUNT];
	uint32_t  ndirty;
	/* Stop asked (the tool's SIGINT/SIGTERM flag): the stages check it between items and end cleanly. */
	int     (*stop)(void *user);
	void     *stop_user;
};

/* The sink of the rows (see struct kof_ca_model.sink). */
void kof_ca_model_set_sink(struct kof_ca_model *m, const struct kof_ca_sink *sink);
/* Emit the rows made or changed since the last flush. */
void kof_ca_flush(struct kof_ca_model *m);
/* A stage begins (end 0) or ends (end 1): the rows so far are flushed, then the sink is told. */
void kof_ca_stage(struct kof_ca_model *m, const char *stage, int end);
/* The stop flag the stages check between items. */
void kof_ca_model_set_stop(struct kof_ca_model *m, int (*stop)(void *), void *user);
int  kof_ca_stopped(const struct kof_ca_model *m);
/* The start of one collector or stage: 1 go (a "stage" begin record is written), 0 the run was asked to stop
 * (a gap row "stopped" names what was not run). Its end is kof_ca_stage(m, stage, 1). */
int  kof_ca_begin(struct kof_ca_model *m, const char *stage);

/* Defaults as stated at struct kof_ca_budget / kof_ca_params. */
void kof_ca_budget_default(struct kof_ca_budget *b);
void kof_ca_params_default(struct kof_ca_params *p);

/* A model with the given bounds (NULL: defaults). NULL on allocation failure. */
struct kof_ca_model *kof_ca_model_new(const struct kof_ca_budget *b, const struct kof_ca_params *p);
void kof_ca_model_free(struct kof_ca_model *m);

/* Row count and a row by index (NULL past the end). */
uint32_t kof_ca_count(const struct kof_ca_model *m, enum kof_ca_entity e);
const void *kof_ca_row(const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id);
/* Mutable form, for the collector that owns the row and for resolve. */
void *kof_ca_row_mut(struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id);

/*
 * Append a zeroed row; its index in *id. NULL when the budget refuses (counted as a BUDGET gap of `who`) or
 * memory runs out. Index fields are pre-set to KOF_CA_NONE.
 */
void *kof_ca_add(struct kof_ca_model *m, enum kof_ca_entity e, const char *who, uint32_t *id);

/* A copy of `s` (or of `n` bytes of it) in the arena, NUL-terminated. "" for NULL; NULL when refused. */
const char *kof_ca_str(struct kof_ca_model *m, const char *s);
const char *kof_ca_strn(struct kof_ca_model *m, const char *s, size_t n);

/* A persistence row: the strings are copied into the arena. KOF_CA_NONE when refused. */
struct kof_ca_persist_in {
	uint16_t    att;
	uint32_t    flags;
	uint8_t     source;
	const char *mech, *location, *name, *raw, *cmdline, *target, *user;
	int64_t     changed_ns;
	uint32_t    cfg_file;      /* KOF_CA_NONE when there is none (a memset gives row 0) */
};
uint32_t kof_ca_persist_add(struct kof_ca_model *m, const struct kof_ca_persist_in *in);

/* A gap row. Counted in gap_lost when the table cannot take it. */
void kof_ca_gap(struct kof_ca_model *m, const char *collector, const char *object,
		enum kof_ca_gap_reason why, uint64_t count, const char *detail);

/*
 * A finding with its evidence: `ev` holds `n_ev` pointers; a pointer naming a field the entity does not have,
 * or a row that does not exist, is refused (returns KOF_CA_NONE) so a rule cannot cite evidence the report
 * cannot show.
 */
struct kof_ca_finding_req {
	const char *rule, *title, *technique, *why;
	uint16_t    att;
	uint8_t     cls;
	uint8_t     entity;
	uint32_t    id;
	uint32_t    prevalence;
	const struct kof_ca_ev *ev;
	uint32_t    n_ev;
};
uint32_t kof_ca_finding_add(struct kof_ca_model *m, const struct kof_ca_finding_req *rq);
const struct kof_ca_ev *kof_ca_finding_ev(const struct kof_ca_model *m, const struct kof_ca_finding *f);

/* The file row for `path`: found, or added (exists=0) with the path only. KOF_CA_NONE when refused. */
uint32_t kof_ca_file_of(struct kof_ca_model *m, const char *path, const char *who);
/* Lookup only. */
uint32_t kof_ca_file_find(const struct kof_ca_model *m, const char *path);

/* The socket row holding `inode` (the first, when a table lists one inode twice). KOF_CA_NONE when none. */
uint32_t kof_ca_socket_by_inode(struct kof_ca_model *m, uint64_t inode);

/* ---- the field table: one description per entity, read by the JSON writer and the evidence printer ------ */

enum kof_ca_ftype { KOF_CA_F_F64 = 12, KOF_CA_F_STR = 1, KOF_CA_F_U8, KOF_CA_F_U16, KOF_CA_F_U32, KOF_CA_F_U64, KOF_CA_F_I64,
		    KOF_CA_F_HEX32, KOF_CA_F_HEX64, KOF_CA_F_REF, KOF_CA_F_BYTES16, KOF_CA_F_ADDR16 };

struct kof_ca_field {
	const char *name;
	uint8_t     type;          /* enum kof_ca_ftype */
	uint8_t     ref;           /* the entity a KOF_CA_F_REF points at */
	uint16_t    off;
};

const char *kof_ca_entity_name(enum kof_ca_entity e);
/* The fields of an entity, NULL-name terminated. */
const struct kof_ca_field *kof_ca_fields(enum kof_ca_entity e);
const struct kof_ca_field *kof_ca_field_find(enum kof_ca_entity e, const char *name);
/* One field's value as text (JSON-free). Returns bytes written excluding the NUL. */
size_t kof_ca_field_text(const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id,
			 const struct kof_ca_field *f, char *buf, size_t cap);

const char *kof_ca_source_name(uint8_t s);
const char *kof_ca_gap_name(uint8_t r);

#endif /* KOFORBIT_CA_CAMODEL_H */
