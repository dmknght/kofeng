/*
 * wca.h - the Windows collectors of CA (the W_ENDPOINT profile): STARTUP as one function per autostart
 * mechanism, and the row makers of the process sweep.
 *
 * THE SOURCE IS AN INTERFACE (struct kofw_ca_src). The collectors never call the registry, the filesystem or
 * WMI themselves; they ask the source. Two implementations exist: the real one (wca_src_win.c, built only for
 * Windows, the way the rest of grille is) and a fake one built from tables in tests/unit/ca_win.c, so every
 * collector here runs and is tested on Linux. Nothing in this header or in wca_st*.c includes windows.h.
 *
 * EVERY USER, NOT ONLY THE ONE LOGGED ON. The source lists the hives (kofw_ca_src.hives): the machine
 * (HKLM), and for every profile its NTUSER.DAT and UsrClass.dat. The real source opens a profile whose user
 * is logged on through HKEY_USERS\<sid> and loads the others' files privately (RegLoadAppKey), so no
 * offline hive parser is needed in this phase; a hive it cannot open is a gap row (wca_src_win.c says why).
 *
 * Registry text is UTF-8 here: the real source converts from UTF-16 once, at the boundary.
 */
#ifndef KOFGRILLE_WCA_H
#define KOFGRILLE_WCA_H

#include <stddef.h>
#include <stdint.h>

#include "ca.h"
#include "cautil.h"

enum { KOFW_CA_HIVE_MACHINE = 1, KOFW_CA_HIVE_USER, KOFW_CA_HIVE_CLASSES };

struct kofw_ca_hive {
	uint32_t    id;            /* the source's handle for the hive */
	uint8_t     kind;          /* KOFW_CA_HIVE_* */
	const char *sid;           /* "" for the machine */
	const char *user;          /* account name, "" for the machine */
	const char *profile;       /* the profile directory, "" for the machine */
	const char *how;           /* how the source reached it: "live", "loaded", ... (for the report) */
};

/* REG_* type numbers, as Windows defines them. */
enum { KOFW_CA_SZ = 1, KOFW_CA_EXPAND_SZ = 2, KOFW_CA_BINARY = 3, KOFW_CA_DWORD = 4, KOFW_CA_MULTI_SZ = 7,
       KOFW_CA_QWORD = 11 };

struct kofw_ca_val {
	const char    *name;       /* "" is the key's default value */
	uint32_t       type;
	const uint8_t *data;       /* strings: UTF-8 with NUL; MULTI_SZ: NUL-separated, ending in two NULs */
	uint32_t       len;
};

/* A file of a directory listing, or the answer of stat. Times in ns since the Unix epoch (0 unknown). */
struct kofw_ca_dirent {
	const char *name;
	uint32_t    attr;          /* FILE_ATTRIBUTE_* */
	uint64_t    size;
	int64_t     ctime_ns, atime_ns, mtime_ns;
	const char *owner_sid;     /* "" when the source does not read owners */
};

/* One WMI permanent subscription: a filter bound to a consumer. */
struct kofw_ca_wmi {
	const char *ns;            /* root\subscription ... */
	const char *filter, *query;
	const char *consumer, *consumer_class;   /* CommandLineEventConsumer, ActiveScriptEventConsumer ... */
	const char *command;       /* CommandLineTemplate, or ScriptFileName, or the script text */
};

/* Source status: 0, or one of these. */
enum { KOFW_CA_OK = 0, KOFW_CA_ENOENT = -2, KOFW_CA_EPERM = -1, KOFW_CA_EIO = -3 };

typedef int (*kofw_ca_val_fn)(void *u, const struct kofw_ca_val *v);   /* 0 stops */
typedef int (*kofw_ca_name_fn)(void *u, const char *name);             /* 0 stops */
typedef int (*kofw_ca_dirent_fn)(void *u, const struct kofw_ca_dirent *e);
typedef int (*kofw_ca_wmi_fn)(void *u, const struct kofw_ca_wmi *w);

struct kofw_ca_src {
	void *self;
	/* The hives, machine first. Returns how many were written (at most cap). */
	uint32_t (*hives)(void *self, struct kofw_ca_hive *out, uint32_t cap);
	/* The values of one key; *last_write (may be NULL) its LastWriteTime in ns. */
	int (*values)(void *self, uint32_t hive, const char *key, kofw_ca_val_fn fn, void *u, int64_t *last_write);
	int (*subkeys)(void *self, uint32_t hive, const char *key, kofw_ca_name_fn fn, void *u);
	int (*list_dir)(void *self, const char *dir, kofw_ca_dirent_fn fn, void *u);
	int (*read_file)(void *self, const char *path, uint64_t cap, struct kof_ca_text *out);
	int (*stat)(void *self, const char *path, struct kofw_ca_dirent *out);
	/* %VAR% expanded as the hive's user sees it. 0 and out filled, else out is a copy of in. */
	int (*expand)(void *self, uint32_t hive, const char *in, char *out, size_t cap);
	int (*wmi)(void *self, kofw_ca_wmi_fn fn, void *u);
};

struct kofw_ca_req {
	struct kof_ca_model      *m;
	const struct kofw_ca_src *src;
	const char               *skip;   /* a directory the inventory does not walk (kof_ca_collect_req.skip), NULL none */
};

/* ---- startup: one function per mechanism (owner's list, 2026-11-23, plus the ones marked "added") ---- */
uint32_t kofw_ca_st_run_keys(const struct kofw_ca_req *rq);          /* Run RunOnce RunServices(Once) Policies\Explorer\Run, Wow6432Node */
uint32_t kofw_ca_st_runonceex(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_startup_folders(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_startup_approved(const struct kofw_ca_req *rq);  /* run after the two above: it marks their rows */
uint32_t kofw_ca_st_services(const struct kofw_ca_req *rq);          /* ImagePath ServiceDll FailureCommand; drivers too */
uint32_t kofw_ca_st_tasks_xml(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_task_cache(const struct kofw_ca_req *rq);        /* run after tasks_xml: the two are compared */
uint32_t kofw_ca_st_wmi(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_winlogon(const struct kofw_ca_req *rq);          /* Shell Userinit Taskman AppSetup Notify GPExtensions */
uint32_t kofw_ca_st_appinit(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_appcert(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_ifeo(const struct kofw_ca_req *rq);              /* Debugger, VerifierDlls, GlobalFlag + SilentProcessExit */
uint32_t kofw_ca_st_lsa(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_print(const struct kofw_ca_req *rq);             /* monitors, processors, providers */
uint32_t kofw_ca_st_netsh(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_time_providers(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_winsock(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_known_dlls(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_session_manager(const struct kofw_ca_req *rq);   /* BootExecute SetupExecute Execute S0InitialCommand */
uint32_t kofw_ca_st_active_setup(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_shell_ext(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_bho(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_browser_ext(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_native_messaging(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_office(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_com_hijack(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_file_assoc(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_logon_scripts(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_screensaver(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_terminal_server(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_cmd_autorun(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_ps_profiles(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_accessibility(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_bcd(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_iis_modules(const struct kofw_ca_req *rq);
/* Added (not in the owner's list): Windows\Load and Windows\Run, SafeBoot AlternateShell, the DNS server
 * plugin DLL, App Paths. */
uint32_t kofw_ca_st_windows_load(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_safeboot(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_server_plugin(const struct kofw_ca_req *rq);
uint32_t kofw_ca_st_app_paths(const struct kofw_ca_req *rq);

/* Every startup function, in order. Returns rows added. */
uint32_t kofw_ca_startup(const struct kofw_ca_req *rq);

/* ---- the rest of the W_ENDPOINT collectors over the same source ---------------------------------------- */
uint32_t kofw_ca_users(const struct kofw_ca_req *rq);    /* one user row per user hive */
/* The metadata inventory under `roots` through the source's directory listing (the API view). */
uint32_t kofw_ca_files(const struct kofw_ca_req *rq, const char *const *roots, uint32_t n_roots);
/* The metadata of one file row through the source. 1 when it exists. */
int kofw_ca_stat_file(const struct kofw_ca_req *rq, uint32_t file);
/* The collect stage over a source (the real platform table passes the real one; a test passes a fake). */
int kofw_ca_collect_src(const struct kof_ca_collect_req *rq, const struct kofw_ca_src *src,
			struct kof_ca_collect_res *res);

/* ---- defined only in the Windows build (wca_src_win.c, wca_plat.c): the real source behind the table ---- */
int kofw_ca_collect_native(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res);
int kofw_ca_stat_native(struct kof_ca_model *m, const struct kof_ca_roots *roots, uint32_t file);
int kofw_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out);

/* ---- the sweep's row makers (read grille's own words: KOFW_PF_*, KOFW_RGF_*) ----------------------------- */
uint32_t kofw_ca_proc_row(const struct kof_ca_proc_req *rq);
uint32_t kofw_ca_region_row(const struct kof_ca_region_req *rq);

/* ---- helpers the collectors share, tested directly ----------------------------------------------------- */
/* UTF-16LE bytes (a BOM is skipped) to UTF-8 in out. Returns the bytes written. */
size_t kofw_ca_utf16_to_utf8(const uint8_t *p, size_t n, char *out, size_t cap);
/* The text of the first <tag>...</tag> at or after *pos in an XML text, entities &amp; &lt; &gt; &quot; &apos;
 * decoded. 1 and *pos moved past it, 0 when there is none. */
int kofw_ca_xml_tag(const char *xml, size_t n, size_t *pos, const char *tag, char *out, size_t cap);
/* SERVICE_FAILURE_ACTIONS as stored in the registry: 1 when an action is SC_ACTION_RUN_COMMAND (3). */
int kofw_ca_failure_runs_command(const uint8_t *p, uint32_t n);

#endif /* KOFGRILLE_WCA_H */
