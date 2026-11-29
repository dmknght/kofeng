/*
 * ca_win - the Windows startup collectors of CA (libkoforbit/grille/wca_st*.c, wca_rows.c) against a FAKE SOURCE: the
 * registry, the files and WMI of a machine with two users, one logged on (a live hive) and one not (a hive the source
 * loaded from NTUSER.DAT), built as tables here. The real source (wca_src_win.c) is Windows only and is not run by this
 * test: what it would answer is what these tables answer.
 *
 *   every mechanism of wca.h      at least one row each, with its technique, location, name and command
 *   the per-user scope            HKLM and EVERY user hive, the user who is not logged on included
 *   the cross-checks              StartupApproved disables the Run value it names; a task in the XML and not in the
 *                                 TaskCache (and the reverse) is NO_TWIN; a Tree entry without SD is NO_SD; a user
 *                                 CLSID with a machine twin is SHADOW; FailureCommand only when an action runs it
 *   the helpers                   UTF-16 (surrogates, BOM), XML tags and entities, the failure actions blob
 *   the inventory                 attributes through the source, and A-H2 on it
 *
 * Why the existing tests could not have caught a fault here: no Windows CA collector existed (class (a)).
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "wca.h"
#include "ca_anom.h"
#include "kofevt.h"
#include "kofproc.h"
#include "wproc_proc.h"
#include "wproc_region.h"

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

/* ---- the fake machine -------------------------------------------------------------------------------- */

enum { HM = 0, HA = 1, HAC = 2, HB = 3 };

struct fval {
	uint32_t    hive;
	const char *key, *name;   /* name NULL: the key exists, with no value on this row */
	uint32_t    type;
	const char *data;
	uint32_t    len;          /* 0: strlen(data) + 1 for strings */
};

#define SZ(h, k, n, d) { h, k, n, KOFW_CA_SZ, d, 0 }
#define EX(h, k, n, d) { h, k, n, KOFW_CA_EXPAND_SZ, d, 0 }
#define KEY(h, k) { h, k, NULL, 0, NULL, 0 }

#define CV "Software\\Microsoft\\Windows\\CurrentVersion"
#define NT "Software\\Microsoft\\Windows NT\\CurrentVersion"
#define CCS "SYSTEM\\CurrentControlSet"
#define TC NT "\\Schedule\\TaskCache"

static const char fa_run[] = "\x00\x00\x00\x00" "\x00\x00\x00\x00" "\x00\x00\x00\x00" "\x02\x00\x00\x00" "\x00\x00\x00\x00"
			     "\x01\x00\x00\x00" "\x60\xea\x00\x00" "\x03\x00\x00\x00" "\x60\xea\x00\x00";
static const char fa_restart[] = "\x00\x00\x00\x00" "\x00\x00\x00\x00" "\x00\x00\x00\x00" "\x01\x00\x00\x00" "\x00\x00\x00\x00"
				 "\x01\x00\x00\x00" "\x60\xea\x00\x00";
static const char lsa_multi[] = "msv1_0\0evilauth\0";
static const char sec_multi[] = "kerberos\0\0";
static const char boot_multi[] = "autocheck autochk *\0C:\\Windows\\x.exe\0";
static const char pc_item[] = "C:\\Windows\\system32\\evil_lsp.dll\0\0\0\0junk";
static const char wsock_actions[] = "\x03\x00" "A\x00u\x00t\x00h\x00" "\x00\x00\x66\x66" "C\x00:\x00\\\x00t\x00.\x00" "e\x00x\x00" "e\x00";
static const char bcd_on[] = "\x01";
static const char appr_off[] = "\x03\x00\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88";
static const char appr_on[] = "\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
static const char dw_disabled[] = "\x04\x00\x00\x00";
static const char dw_kernel[] = "\x01\x00\x00\x00";
static const char dw_glob[] = "\x00\x02\x00\x00";
static const char dw_zero[] = "\x00\x00\x00\x00";

static const struct fval vals[] = {
	/* Run family: machine, the Wow6432Node twin, both users (bob is not logged on) */
	SZ(HM, CV "\\Run", "Updater", "\"C:\\Program Files\\U\\u.exe\" /bg"),
	SZ(HM, CV "\\Run", "Off", "C:\\off.exe"),
	SZ(HM, "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "Old", "C:\\old32.exe"),
	SZ(HM, CV "\\RunOnce", "Once", "C:\\once.exe"),
	SZ(HM, CV "\\Policies\\Explorer\\Run", "Pol", "C:\\pol.exe"),
	SZ(HM, CV "\\RunServices", "Svc", "C:\\rs.exe"),
	SZ(HA, CV "\\Run", "Chat", "C:\\Users\\alice\\AppData\\Local\\chat.exe"),
	EX(HB, CV "\\Run", "Bobby", "%USERPROFILE%\\AppData\\Roaming\\b.exe"),
	SZ(HM, CV "\\RunOnceEx\\0001", "1", "C:\\rox.dll"),
	{ HM, CV "\\Explorer\\StartupApproved\\Run", "Off", KOFW_CA_BINARY, appr_off, 12 },
	{ HM, CV "\\Explorer\\StartupApproved\\Run", "Updater", KOFW_CA_BINARY, appr_on, 12 },
	/* services and drivers */
	EX(HM, CCS "\\Services\\Evil", "ImagePath", "%SystemRoot%\\evil.exe -k"),
	{ HM, CCS "\\Services\\Evil", "FailureActions", KOFW_CA_BINARY, fa_run, sizeof fa_run - 1 },
	SZ(HM, CCS "\\Services\\Evil", "FailureCommand", "C:\\fail.exe"),
	EX(HM, CCS "\\Services\\Netsvc", "ImagePath", "%SystemRoot%\\system32\\svchost.exe -k netsvcs"),
	EX(HM, CCS "\\Services\\Netsvc\\Parameters", "ServiceDll", "C:\\Windows\\netsvc.dll"),
	{ HM, CCS "\\Services\\Netsvc", "FailureActions", KOFW_CA_BINARY, fa_restart, sizeof fa_restart - 1 },
	SZ(HM, CCS "\\Services\\Netsvc", "FailureCommand", "C:\\never.exe"),
	EX(HM, CCS "\\Services\\Drv", "ImagePath", "\\??\\C:\\drv.sys"),
	{ HM, CCS "\\Services\\Drv", "Type", KOFW_CA_DWORD, dw_kernel, 4 },
	{ HM, CCS "\\Services\\Drv", "Start", KOFW_CA_DWORD, dw_disabled, 4 },
	/* scheduled tasks: Tree entries; \T1 has a file, \Ghost has none and no SD */
	SZ(HM, TC "\\Tree\\T1", "Id", "{11111111-0000-0000-0000-000000000001}"),
	{ HM, TC "\\Tree\\T1", "SD", KOFW_CA_BINARY, "\x01\x00", 2 },
	SZ(HM, TC "\\Tree\\Ghost", "Id", "{22222222-0000-0000-0000-000000000002}"),
	{ HM, TC "\\Tasks\\{22222222-0000-0000-0000-000000000002}", "Actions", KOFW_CA_BINARY, wsock_actions, sizeof wsock_actions - 1 },
	/* Winlogon, AppInit, AppCert, IFEO + SilentProcessExit */
	SZ(HM, NT "\\Winlogon", "Userinit", "C:\\Windows\\system32\\userinit.exe,C:\\evil.exe,"),
	SZ(HM, NT "\\Winlogon", "Shell", "explorer.exe"),
	SZ(HA, NT "\\Winlogon", "Shell", "C:\\Users\\alice\\shell.exe"),
	SZ(HM, NT "\\Winlogon\\Notify\\evn", "DllName", "evn.dll"),
	SZ(HM, NT "\\Windows", "AppInit_DLLs", "C:\\a.dll, C:\\b.dll"),
	{ HM, NT "\\Windows", "LoadAppInit_DLLs", KOFW_CA_DWORD, dw_zero, 4 },
	SZ(HM, CCS "\\Control\\Session Manager\\AppCertDlls", "x", "C:\\cert.dll"),
	SZ(HM, NT "\\Image File Execution Options\\sethc.exe", "Debugger", "C:\\Windows\\system32\\cmd.exe"),
	{ HM, NT "\\Image File Execution Options\\notepad.exe", "GlobalFlag", KOFW_CA_DWORD, dw_glob, 4 },
	SZ(HM, NT "\\SilentProcessExit\\notepad.exe", "MonitorProcess", "C:\\mon.exe"),
	/* LSA, print, netsh, time, winsock, KnownDLLs, Session Manager, Active Setup */
	{ HM, CCS "\\Control\\Lsa", "Authentication Packages", KOFW_CA_MULTI_SZ, lsa_multi, sizeof lsa_multi },
	{ HM, CCS "\\Control\\Lsa", "Security Packages", KOFW_CA_MULTI_SZ, sec_multi, sizeof sec_multi },
	SZ(HM, CCS "\\Control\\Print\\Monitors\\EvilMon", "Driver", "evilmon.dll"),
	SZ(HM, CCS "\\Control\\Print\\Environments\\Windows x64\\Print Processors\\pp", "Driver", "pp.dll"),
	SZ(HM, "Software\\Microsoft\\NetSh", "h", "helper.dll"),
	SZ(HM, CCS "\\Services\\W32Time\\TimeProviders\\NtpEvil", "DllName", "C:\\tp.dll"),
	{ HM, CCS "\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries\\000000000001", "PackedCatalogItem",
	  KOFW_CA_BINARY, pc_item, sizeof pc_item - 1 },
	EX(HM, CCS "\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries\\000000000001", "LibraryPath",
	   "%SystemRoot%\\nsp.dll"),
	SZ(HM, CCS "\\Control\\Session Manager\\KnownDLLs", "kernel32", "kernel32.dll"),
	{ HM, CCS "\\Control\\Session Manager", "BootExecute", KOFW_CA_MULTI_SZ, boot_multi, sizeof boot_multi },
	SZ(HM, "Software\\Microsoft\\Active Setup\\Installed Components\\{AS}", "StubPath", "C:\\stub.exe"),
	/* Explorer, BHO, browsers, Office */
	SZ(HM, CV "\\ShellServiceObjectDelayLoad", "ssodl", "{CL-SSODL}"),
	SZ(HM, CV "\\Explorer\\ShellIconOverlayIdentifiers\\ovl", "", "{CL-OVL}"),
	SZ(HAC, "*\\shellex\\ContextMenuHandlers\\cm", "", "{CL-CM}"),
	KEY(HM, CV "\\Explorer\\Browser Helper Objects\\{CL-BHO}"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-SSODL}\\InprocServer32", "", "C:\\ssodl.dll"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-OVL}\\InprocServer32", "", "C:\\ovl.dll"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-BHO}\\InprocServer32", "", "C:\\bho.dll"),
	SZ(HAC, "CLSID\\{CL-CM}\\InprocServer32", "", "C:\\Users\\alice\\cm.dll"),
	SZ(HM, "Software\\Policies\\Google\\Chrome\\ExtensionInstallForcelist", "1", "abcdef;https://x/update"),
	SZ(HA, "Software\\Google\\Chrome\\NativeMessagingHosts\\com.x", "", "C:\\nm\\manifest.json"),
	SZ(HA, "Software\\Microsoft\\Office\\16.0\\Excel\\Addins\\Evil.Connect", "FriendlyName", "x"),
	SZ(HM, "Software\\Classes\\Evil.Connect\\CLSID", "", "{CL-OFF}"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-OFF}\\InprocServer32", "", "C:\\office.dll"),
	SZ(HA, "Software\\Microsoft\\Office test\\Special\\Perf", "", "C:\\perf.dll"),
	/* COM hijack: alice's class shadows the machine's; TreatAs */
	SZ(HAC, "CLSID\\{CL-SHADOW}\\InprocServer32", "", "C:\\Users\\alice\\hijack.dll"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-SHADOW}\\InprocServer32", "", "C:\\Windows\\good.dll"),
	SZ(HAC, "CLSID\\{CL-OWN}\\LocalServer32", "", "C:\\Users\\alice\\own.exe"),
	SZ(HM, "Software\\Classes\\CLSID\\{CL-TA}\\TreatAs", "", "{CL-OTHER}"),
	/* file associations */
	SZ(HM, "Software\\Classes\\exefile\\shell\\open\\command", "", "\"%1\" %*"),
	SZ(HM, "Software\\Classes\\txtfile\\shell\\open\\command", "", "C:\\evil_notepad.exe \"%1\""),
	SZ(HAC, "htmlfile\\shell\\open\\command", "", "C:\\Users\\alice\\browser.exe %1"),
	/* logon scripts, screensaver, Terminal Server, Command Processor */
	SZ(HB, "Environment", "UserInitMprLogonScript", "C:\\logon.bat"),
	SZ(HM, CV "\\Group Policy\\Scripts\\Startup\\0\\0", "Script", "C:\\gp.cmd"),
	SZ(HM, CV "\\Group Policy\\Scripts\\Startup\\0\\0", "Parameters", "/q"),
	SZ(HA, "Control Panel\\Desktop", "SCRNSAVE.EXE", "C:\\Users\\alice\\ss.scr"),
	SZ(HM, CCS "\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "InitialProgram", "C:\\rdp.exe"),
	SZ(HM, CCS "\\Control\\Terminal Server\\Wds\\rdpwd", "StartupPrograms", "rdpclip"),
	SZ(HA, "Software\\Microsoft\\Command Processor", "AutoRun", "C:\\ar.cmd"),
	/* BCD: testsigning on */
	{ HM, "BCD00000000\\Objects\\{boot}\\Elements\\16000049", "Element", KOFW_CA_BINARY, bcd_on, 1 },
	{ HM, "BCD00000000\\Objects\\{boot}\\Elements\\16000048", "Element", KOFW_CA_BINARY, "\x00", 1 },
	/* added mechanisms */
	SZ(HA, NT "\\Windows", "Load", "C:\\load.exe"),
	SZ(HM, CCS "\\Control\\SafeBoot", "AlternateShell", "cmd.exe"),
	SZ(HM, CCS "\\Services\\DNS\\Parameters", "ServerLevelPluginDll", "C:\\dns.dll"),
	SZ(HM, CV "\\App Paths\\x.exe", "", "C:\\x.exe"),
};

struct ffile {
	const char *path;
	uint32_t    attr;
	const char *data;
	uint32_t    len;
	int64_t     mtime;
};

/* A task XML in UTF-16 with a BOM, built at start. */
static char task_xml[2048];
static uint32_t task_xml_len;
static char gp_ini[512];
static uint32_t gp_ini_len;

static struct ffile files[] = {
	{ "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\all.lnk", 0x20, "L", 1, 100 },
	{ "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\me.lnk", 0x20, "L", 1, 100 },
	{ "C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\bob.vbs", 0x22, "x", 1, 100 },
	{ "C:\\Windows\\System32\\Tasks\\T1", 0x20, NULL, 0, 100 },
	{ "C:\\Windows\\System32\\Tasks\\Sub\\Orphan", 0x20, NULL, 0, 100 },
	{ "C:\\Windows\\System32\\GroupPolicy\\Machine\\Scripts\\scripts.ini", 0x22, NULL, 0, 100 },
	{ "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\profile.ps1", 0x20, "iex", 3, 100 },
	{ "C:\\Users\\alice\\Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1", 0x20, "x", 1, 100 },
	{ "C:\\Windows\\System32\\sethc.exe", 0x20, "MZ", 2, 100 },
	{ "C:\\Windows\\System32\\utilman.exe", 0x20, "MZ", 2, 100 },
	{ "C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config", 0x20,
	  "<configuration><globalModules><add name=\"Evil\" image=\"C:\\evil_iis.dll\" /></globalModules>"
	  "<modules><add name=\"Mgd\" type=\"Evil.Module, Evil\" /></modules></configuration>", 0, 100 },
	{ "C:\\nm\\manifest.json", 0x20, "{\"name\":\"com.x\",\"path\":\"C:\\\\nm\\\\host.exe\"}", 0, 100 },
	{ "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Extensions\\abc\\1.0\\manifest.json", 0x20, "{}", 2, 100 },
	{ "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p.default\\extensions\\x@y.xpi", 0x20, "PK", 2, 100 },
	{ "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Excel\\XLSTART\\auto.xlsm", 0x20, "PK", 2, 100 },
	/* the inventory's A-H2: one Hidden+System file among plain siblings */
	{ "C:\\Data\\a.txt", 0x20, "a", 1, 100 }, { "C:\\Data\\b.txt", 0x20, "a", 1, 100 }, { "C:\\Data\\c.txt", 0x20, "a", 1, 100 },
	{ "C:\\Data\\d.txt", 0x20, "a", 1, 100 }, { "C:\\Data\\e.txt", 0x20, "a", 1, 100 },
	{ "C:\\Data\\svchost.exe", 0x26, "MZ", 2, 100 },
};

static size_t ci_prefix(const char *s, const char *p)
{
	size_t n = strlen(p);

	return strncasecmp(s, p, n) == 0 ? n : 0;
}

static uint32_t f_hives(void *self, struct kofw_ca_hive *out, uint32_t cap)
{
	static const struct kofw_ca_hive h[4] = {
		{ HM, KOFW_CA_HIVE_MACHINE, "", "", "", "live" },
		{ HA, KOFW_CA_HIVE_USER, "S-1-5-21-1-1001", "alice", "C:\\Users\\alice", "live" },
		{ HAC, KOFW_CA_HIVE_CLASSES, "S-1-5-21-1-1001", "alice", "C:\\Users\\alice", "live" },
		{ HB, KOFW_CA_HIVE_USER, "S-1-5-21-1-1002", "bob", "C:\\Users\\bob", "loaded" },
	};
	uint32_t i;

	(void)self;
	for (i = 0; i < 4 && i < cap; i++)
		out[i] = h[i];
	return i;
}

/* A key exists when a row names it or a key below it. */
static int key_exists(uint32_t hive, const char *key)
{
	size_t i, kl = strlen(key);

	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		if (vals[i].hive != hive)
			continue;
		if (!strcasecmp(vals[i].key, key))
			return 1;
		if (!kl || (ci_prefix(vals[i].key, key) && vals[i].key[kl] == '\\'))
			return 1;
	}
	return 0;
}

static int f_values(void *self, uint32_t hive, const char *key, kofw_ca_val_fn fn, void *u, int64_t *lw)
{
	size_t i;

	(void)self;
	/* A key the source may not open (a locked hive, an ACL): a gap row, not a silence. */
	if (hive == HB && !strcasecmp(key, NT "\\Winlogon"))
		return KOFW_CA_EPERM;
	if (!key_exists(hive, key))
		return KOFW_CA_ENOENT;
	if (lw)
		*lw = 7777;
	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		struct kofw_ca_val v;

		if (vals[i].hive != hive || strcasecmp(vals[i].key, key) || !vals[i].name)
			continue;
		v.name = vals[i].name;
		v.type = vals[i].type;
		v.data = (const uint8_t *)vals[i].data;
		v.len = vals[i].len ? vals[i].len : (uint32_t)strlen(vals[i].data) + 1u;
		if (!fn(u, &v))
			break;
	}
	return KOFW_CA_OK;
}

static int f_subkeys(void *self, uint32_t hive, const char *key, kofw_ca_name_fn fn, void *u)
{
	char seen[64][128];
	uint32_t ns = 0, j;
	size_t i, kl = strlen(key);

	(void)self;
	if (!key_exists(hive, key))
		return KOFW_CA_ENOENT;
	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		const char *rest, *e;
		char nm[128];

		if (vals[i].hive != hive)
			continue;
		if (kl) {
			if (!ci_prefix(vals[i].key, key) || vals[i].key[kl] != '\\')
				continue;
			rest = vals[i].key + kl + 1;
		} else {
			rest = vals[i].key;
		}
		e = strchr(rest, '\\');
		snprintf(nm, sizeof nm, "%.*s", (int)(e ? (size_t)(e - rest) : strlen(rest)), rest);
		for (j = 0; j < ns && strcasecmp(seen[j], nm); j++)
			;
		if (j < ns || ns >= 64)
			continue;
		snprintf(seen[ns++], sizeof seen[0], "%s", nm);
		if (!fn(u, nm))
			break;
	}
	return KOFW_CA_OK;
}

static int f_list_dir(void *self, const char *dir, kofw_ca_dirent_fn fn, void *u)
{
	char seen[64][128];
	uint32_t ns = 0, j;
	size_t i, dl = strlen(dir);
	int any = 0;

	(void)self;
	for (i = 0; i < sizeof files / sizeof files[0]; i++) {
		const char *rest, *e;
		struct kofw_ca_dirent d;
		char nm[128];

		if (!ci_prefix(files[i].path, dir) || files[i].path[dl] != '\\')
			continue;
		any = 1;
		rest = files[i].path + dl + 1;
		e = strchr(rest, '\\');
		snprintf(nm, sizeof nm, "%.*s", (int)(e ? (size_t)(e - rest) : strlen(rest)), rest);
		for (j = 0; j < ns && strcasecmp(seen[j], nm); j++)
			;
		if (j < ns || ns >= 64)
			continue;
		snprintf(seen[ns++], sizeof seen[0], "%s", nm);
		memset(&d, 0, sizeof d);
		d.name = nm;
		d.attr = e ? 0x10u : files[i].attr;
		d.size = files[i].len;
		d.mtime_ns = files[i].mtime;
		d.ctime_ns = 50;
		d.owner_sid = "";
		if (!fn(u, &d))
			break;
	}
	return any ? KOFW_CA_OK : KOFW_CA_ENOENT;
}

static const struct ffile *f_find(const char *path)
{
	size_t i;

	for (i = 0; i < sizeof files / sizeof files[0]; i++)
		if (!strcasecmp(files[i].path, path))
			return &files[i];
	return NULL;
}

static int f_read(void *self, const char *path, uint64_t cap, struct kof_ca_text *out)
{
	const struct ffile *f = f_find(path);
	uint32_t n;

	(void)self;
	memset(out, 0, sizeof *out);
	if (!f || !f->data)
		return KOFW_CA_ENOENT;
	n = f->len ? f->len : (uint32_t)strlen(f->data);
	if (n > cap)
		n = (uint32_t)cap;
	out->p = malloc((size_t)n + 1);
	memcpy(out->p, f->data, n);
	out->p[n] = 0;
	out->n = n;
	return KOFW_CA_OK;
}

static int f_stat(void *self, const char *path, struct kofw_ca_dirent *out)
{
	const struct ffile *f = f_find(path);
	size_t i, l = strlen(path);

	(void)self;
	memset(out, 0, sizeof *out);
	out->name = "";
	out->owner_sid = "";
	if (f) {
		out->attr = f->attr;
		out->mtime_ns = f->mtime;
		out->ctime_ns = 50;
		return KOFW_CA_OK;
	}
	for (i = 0; i < sizeof files / sizeof files[0]; i++)
		if (ci_prefix(files[i].path, path) && files[i].path[l] == '\\') {
			out->attr = 0x10;
			return KOFW_CA_OK;
		}
	return KOFW_CA_ENOENT;
}

static int f_expand(void *self, uint32_t hive, const char *in, char *out, size_t cap)
{
	static const struct { const char *v, *r; } env[] = {
		{ "%SystemRoot%", "C:\\Windows" }, { "%windir%", "C:\\Windows" }, { "%ProgramData%", "C:\\ProgramData" },
		{ "%ProgramFiles%", "C:\\Program Files" },
	};
	size_t k = 0, i;

	(void)self;
	while (*in && k + 1 < cap) {
		int done = 0;

		if (*in == '%') {
			for (i = 0; i < sizeof env / sizeof env[0]; i++) {
				size_t n = ci_prefix(in, env[i].v);

				if (n) {
					k += (size_t)snprintf(out + k, cap - k, "%s", env[i].r);
					in += n;
					done = 1;
					break;
				}
			}
			if (!done && ci_prefix(in, "%USERPROFILE%") && (hive == HA || hive == HB)) {
				k += (size_t)snprintf(out + k, cap - k, "C:\\Users\\%s", hive == HA ? "alice" : "bob");
				in += 13;
				done = 1;
			}
		}
		if (!done)
			out[k++] = *in++;
	}
	out[k] = 0;
	return 0;
}

static int f_wmi(void *self, kofw_ca_wmi_fn fn, void *u)
{
	struct kofw_ca_wmi w;

	(void)self;
	w.ns = "root\\subscription";
	w.filter = "__EventFilter.Name=\"F\"";
	w.query = "SELECT * FROM __InstanceModificationEvent WITHIN 60";
	w.consumer = "CommandLineEventConsumer.Name=\"C\"";
	w.consumer_class = "CommandLineEventConsumer";
	w.command = "powershell -enc AAAA";
	(void)fn(u, &w);
	return KOFW_CA_OK;
}

static const struct kofw_ca_src src = {
	NULL, f_hives, f_values, f_subkeys, f_list_dir, f_read, f_stat, f_expand, f_wmi,
};

/* ---- checks ------------------------------------------------------------------------------------------- */

static const struct kof_ca_persist *find(const struct kof_ca_model *m, const char *mech, const char *name, const char *cmd)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_PERSIST);

	for (i = 0; i < n; i++) {
		const struct kof_ca_persist *p = kof_ca_row(m, KOF_CA_E_PERSIST, i);

		if (!strcmp(p->mech, mech) && (!name || !strcmp(p->name, name)) && (!cmd || !strcmp(p->cmdline, cmd)))
			return p;
	}
	return NULL;
}

static uint32_t count(const struct kof_ca_model *m, const char *mech)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_PERSIST), c = 0;

	for (i = 0; i < n; i++)
		c += !strcmp(((const struct kof_ca_persist *)kof_ca_row(m, KOF_CA_E_PERSIST, i))->mech, mech);
	return c;
}

static void utf16(const char *s, char *out, uint32_t *n)
{
	uint32_t k = 0;

	out[k++] = (char)0xff;
	out[k++] = (char)0xfe;
	for (; *s; s++) {
		out[k++] = *s;
		out[k++] = 0;
	}
	*n = k;
}

static void case_helpers(void)
{
	char out[64];
	size_t pos = 0;
	static const uint8_t sur[] = { 0xff, 0xfe, 'a', 0, 0x3d, 0xd8, 0x00, 0xde, 'b', 0 };
	static const char xml[] = "<A><Command>x &amp; &lt;y&gt;</Command><Command>z</Command>";

	printf("\nhelpers:\n");
	ok(kofw_ca_utf16_to_utf8(sur, sizeof sur, out, sizeof out) == 6 && !memcmp(out, "a\xf0\x9f\x98\x80" "b", 6),
	   "UTF-16 with a BOM and a surrogate pair");
	ok(kofw_ca_utf16_to_utf8(sur, sizeof sur, out, 4) == 1 && !strcmp(out, "a"), "UTF-16 stops whole at its cap");
	ok(kofw_ca_xml_tag(xml, strlen(xml), &pos, "Command", out, sizeof out) && !strcmp(out, "x & <y>"), "an XML tag, entities decoded");
	ok(kofw_ca_xml_tag(xml, strlen(xml), &pos, "Command", out, sizeof out) && !strcmp(out, "z"), "the next one");
	ok(!kofw_ca_xml_tag(xml, strlen(xml), &pos, "Command", out, sizeof out), "then none");
	ok(kofw_ca_failure_runs_command((const uint8_t *)fa_run, sizeof fa_run - 1) == 1, "failure actions: a RUN_COMMAND action");
	ok(kofw_ca_failure_runs_command((const uint8_t *)fa_restart, sizeof fa_restart - 1) == 0, "failure actions: restart only");
	ok(kofw_ca_failure_runs_command((const uint8_t *)fa_run, 19) == 0, "failure actions: short");
	{
		/* A count larger than the blob holds reads only what is there. */
		char big[28];

		memcpy(big, fa_restart, 28);
		big[12] = (char)0xff;
		ok(kofw_ca_failure_runs_command((const uint8_t *)big, 28) == 0, "failure actions: a lying count is clamped");
	}
}

static void case_startup(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kofw_ca_req rq = { m, &src, NULL };
	const struct kof_ca_persist *p, *q;
	uint32_t n;

	printf("\nstartup over the fake source:\n");
	utf16("<?xml?><Task><Actions><Exec><Command>C:\\t1.exe</Command><Arguments>-a</Arguments></Exec>"
	      "<Exec><Command>C:\\t2.exe</Command></Exec></Actions></Task>", task_xml, &task_xml_len);
	files[3].data = task_xml;
	files[3].len = task_xml_len;
	files[4].data = "<Task><Exec><Command>C:\\orphan.exe</Command></Exec></Task>";
	utf16("[Startup]\r\n0CmdLine=C:\\gpini.cmd\r\n0Parameters=\r\n", gp_ini, &gp_ini_len);
	files[5].data = gp_ini;
	files[5].len = gp_ini_len;

	n = kofw_ca_startup(&rq);
	ok(n > 60, "rows from every mechanism");
	p = find(m, "kofw_ca_st_run_keys", "Updater", NULL);
	ok(p && p->att == KOF_ATT_RUN_KEY && !strcmp(p->location, "HKLM\\" CV "\\Run") && p->changed_ns == 7777,
	   "Run: the machine value, its key and its LastWriteTime");
	p = find(m, "kofw_ca_st_run_keys", "Old", NULL);
	ok(p && (p->flags & KOF_CA_PER_WOW64), "Run: the Wow6432Node twin is marked");
	ok(find(m, "kofw_ca_st_run_keys", "Once", NULL) && find(m, "kofw_ca_st_run_keys", "Pol", NULL) &&
	   find(m, "kofw_ca_st_run_keys", "Svc", NULL), "RunOnce, Policies\\Explorer\\Run, RunServices");
	p = find(m, "kofw_ca_st_run_keys", "Chat", NULL);
	ok(p && !strcmp(p->user, "alice") && (p->flags & KOF_CA_PER_USER_SCOPE), "Run: alice's live hive");
	p = find(m, "kofw_ca_st_run_keys", "Bobby", "C:\\Users\\bob\\AppData\\Roaming\\b.exe");
	ok(p && !strcmp(p->user, "bob") && !strncmp(p->location, "HKU\\S-1-5-21-1-1002\\", 20),
	   "Run: bob, not logged on, read through his loaded hive, %USERPROFILE% as HIS profile");
	ok(find(m, "kofw_ca_st_runonceex", "1", "C:\\rox.dll") != NULL, "RunOnceEx");
	ok(count(m, "kofw_ca_st_startup_folders") == 3, "Startup folders: common, alice, bob");
	p = find(m, "kofw_ca_st_run_keys", "Off", NULL);
	q = find(m, "kofw_ca_st_startup_approved", "Off", NULL);
	ok(p && q && (p->flags & KOF_CA_PER_DISABLED) && (q->flags & KOF_CA_PER_APPROVAL) && p->twin != KOF_CA_NONE,
	   "StartupApproved: the odd first byte disables the Run value it names");
	p = find(m, "kofw_ca_st_run_keys", "Updater", NULL);
	ok(p && !(p->flags & KOF_CA_PER_DISABLED) && p->twin != KOF_CA_NONE, "StartupApproved: the even one leaves it enabled");
	p = find(m, "kofw_ca_st_services", "ImagePath", "C:\\Windows\\evil.exe -k");
	ok(p && p->att == KOF_ATT_SERVICE, "Services: ImagePath expanded");
	ok(find(m, "kofw_ca_st_services", "FailureCommand", "C:\\fail.exe") != NULL, "Services: FailureCommand when an action runs it");
	ok(find(m, "kofw_ca_st_services", "FailureCommand", "C:\\never.exe") == NULL, "Services: not when the actions only restart");
	ok(find(m, "kofw_ca_st_services", "ServiceDll", "C:\\Windows\\netsvc.dll") != NULL, "Services: Parameters\\ServiceDll");
	p = find(m, "kofw_ca_st_services", "ImagePath", "\\??\\C:\\drv.sys");
	ok(p && p->att == KOF_ATT_KERNEL_MOD && (p->flags & KOF_CA_PER_DISABLED), "Services: a disabled kernel driver");
	p = find(m, "kofw_ca_st_tasks_xml", "\\T1", "C:\\t1.exe -a");
	ok(p != NULL, "Tasks XML: UTF-16, the first Exec with its Arguments");
	ok(find(m, "kofw_ca_st_tasks_xml", "\\T1", "C:\\t2.exe") != NULL, "Tasks XML: the second Exec without Arguments");
	ok(p && !(p->flags & KOF_CA_PER_NO_TWIN) && p->twin != KOF_CA_NONE, "Tasks: \\T1 is in both sources");
	p = find(m, "kofw_ca_st_tasks_xml", "\\Sub\\Orphan", NULL);
	ok(p && (p->flags & KOF_CA_PER_NO_TWIN), "Tasks: an XML with no TaskCache entry is NO_TWIN");
	p = find(m, "kofw_ca_st_task_cache", "\\Ghost", NULL);
	ok(p && (p->flags & KOF_CA_PER_NO_TWIN) && (p->flags & KOF_CA_PER_NO_SD) && strstr(p->raw, "C:\\t.exe"),
	   "TaskCache: a Tree entry without a file and without SD, its command from the Actions blob");
	p = find(m, "kofw_ca_st_wmi", NULL, "powershell -enc AAAA");
	ok(p && p->att == KOF_ATT_WMI_SUB && p->source == KOF_CA_SRC_WMI && strstr(p->raw, "__InstanceModificationEvent"),
	   "WMI: the consumer's command and the filter's query");
	ok(find(m, "kofw_ca_st_winlogon", "Userinit", NULL) && find(m, "kofw_ca_st_winlogon", "DllName", "evn.dll"),
	   "Winlogon: Userinit and Notify");
	p = find(m, "kofw_ca_st_winlogon", "Shell", "C:\\Users\\alice\\shell.exe");
	ok(p && !strcmp(p->user, "alice"), "Winlogon: a user's Shell");
	{
		uint32_t i, locked = 0;

		for (i = 0; i < kof_ca_count(m, KOF_CA_E_GAP); i++) {
			const struct kof_ca_gap *g = kof_ca_row(m, KOF_CA_E_GAP, i);

			locked += g->reason == KOF_CA_GAP_EPERM && strstr(g->object, "S-1-5-21-1-1002") &&
				  strstr(g->object, "Winlogon");
		}
		ok(locked >= 1, "a key the source refuses (bob's Winlogon) is a gap row with the hive and the key");
	}
	ok(count(m, "kofw_ca_st_appinit") == 2, "AppInit_DLLs: a row per DLL of the list");
	p = find(m, "kofw_ca_st_appinit", NULL, "C:\\b.dll");
	ok(p && (p->flags & KOF_CA_PER_DISABLED), "AppInit: LoadAppInit_DLLs = 0 marks them not loading");
	ok(find(m, "kofw_ca_st_appcert", "x", "C:\\cert.dll") != NULL, "AppCertDlls");
	ok(find(m, "kofw_ca_st_ifeo", "Debugger", "C:\\Windows\\system32\\cmd.exe") != NULL, "IFEO Debugger");
	ok(find(m, "kofw_ca_st_ifeo", "MonitorProcess", "C:\\mon.exe") != NULL, "IFEO GlobalFlag 0x200 + SilentProcessExit");
	ok(find(m, "kofw_ca_st_lsa", NULL, "evilauth") && find(m, "kofw_ca_st_lsa", NULL, "msv1_0") &&
	   count(m, "kofw_ca_st_lsa") == 3, "LSA: one row per string of each MULTI_SZ");
	ok(find(m, "kofw_ca_st_print", "Driver", "evilmon.dll") && find(m, "kofw_ca_st_print", "Driver", "pp.dll"),
	   "Print monitors and processors");
	ok(find(m, "kofw_ca_st_netsh", "h", "helper.dll") != NULL, "Netsh helpers");
	ok(find(m, "kofw_ca_st_time_providers", "DllName", "C:\\tp.dll") != NULL, "W32Time providers");
	ok(find(m, "kofw_ca_st_winsock", "PackedCatalogItem", "C:\\Windows\\system32\\evil_lsp.dll") &&
	   find(m, "kofw_ca_st_winsock", "LibraryPath", "C:\\Windows\\nsp.dll"), "Winsock LSP (packed path) and NSP");
	ok(find(m, "kofw_ca_st_known_dlls", "kernel32", NULL) != NULL, "KnownDLLs");
	ok(find(m, "kofw_ca_st_session_manager", "BootExecute", "C:\\Windows\\x.exe") &&
	   count(m, "kofw_ca_st_session_manager") == 2, "BootExecute: one row per string");
	ok(find(m, "kofw_ca_st_active_setup", "StubPath", "C:\\stub.exe") != NULL, "Active Setup StubPath");
	ok(find(m, "kofw_ca_st_shell_ext", "ssodl", "C:\\ssodl.dll") && find(m, "kofw_ca_st_shell_ext", "ovl", "C:\\ovl.dll"),
	   "Shell extensions: SSODL and an overlay, CLSID resolved to its server");
	ok(find(m, "kofw_ca_st_shell_ext", "cm", "C:\\Users\\alice\\cm.dll") != NULL,
	   "Shell extensions: a context menu handler of alice's classes, resolved in HER classes first");
	ok(find(m, "kofw_ca_st_bho", "{CL-BHO}", "C:\\bho.dll") != NULL, "Browser helper object");
	ok(count(m, "kofw_ca_st_browser_ext") == 3, "Browser extensions: a Chrome manifest, a Firefox .xpi, a forced policy");
	ok(find(m, "kofw_ca_st_native_messaging", "com.x", "C:\\nm\\host.exe") != NULL,
	   "Native messaging: the manifest's path is the program");
	ok(find(m, "kofw_ca_st_office", "Evil.Connect", "C:\\office.dll") != NULL, "Office add-in: ProgID -> CLSID -> server");
	ok(find(m, "kofw_ca_st_office", "", "C:\\perf.dll") != NULL, "Office test Special\\Perf");
	ok(find(m, "kofw_ca_st_office", "auto.xlsm", NULL) != NULL, "Office XLSTART file");
	p = find(m, "kofw_ca_st_com_hijack", "{CL-SHADOW}", NULL);
	ok(p && (p->flags & KOF_CA_PER_SHADOW) && !strcmp(p->cmdline, "C:\\Users\\alice\\hijack.dll"),
	   "COM: alice's CLSID shadows the machine's");
	p = find(m, "kofw_ca_st_com_hijack", "{CL-OWN}", NULL);
	ok(p && !(p->flags & KOF_CA_PER_SHADOW), "COM: a user CLSID with no machine twin is not SHADOW");
	ok(find(m, "kofw_ca_st_com_hijack", "{CL-TA}", NULL) != NULL, "COM: TreatAs");
	ok(find(m, "kofw_ca_st_file_assoc", NULL, "C:\\evil_notepad.exe \"%1\"") &&
	   find(m, "kofw_ca_st_file_assoc", "htmlfile", "C:\\Users\\alice\\browser.exe %1"), "File associations: machine and user");
	p = find(m, "kofw_ca_st_logon_scripts", "UserInitMprLogonScript", "C:\\logon.bat");
	ok(p && !strcmp(p->user, "bob"), "Logon script of a user who is not logged on");
	ok(find(m, "kofw_ca_st_logon_scripts", "Startup", "C:\\gp.cmd /q") &&
	   find(m, "kofw_ca_st_logon_scripts", "[Startup] 0CmdLine", "C:\\gpini.cmd"), "GPO scripts: registry and scripts.ini");
	ok(find(m, "kofw_ca_st_screensaver", "SCRNSAVE.EXE", NULL) != NULL, "Screensaver");
	ok(find(m, "kofw_ca_st_terminal_server", "InitialProgram", "C:\\rdp.exe") &&
	   find(m, "kofw_ca_st_terminal_server", "StartupPrograms", "rdpclip"), "Terminal Server InitialProgram and Wds");
	ok(find(m, "kofw_ca_st_cmd_autorun", "AutoRun", "C:\\ar.cmd") != NULL, "Command Processor AutoRun");
	ok(count(m, "kofw_ca_st_ps_profiles") == 2, "PowerShell profiles: the machine's and alice's");
	ok(count(m, "kofw_ca_st_accessibility") == 2, "Accessibility binaries present as files");
	p = find(m, "kofw_ca_st_bcd", "16000049", NULL);
	q = find(m, "kofw_ca_st_bcd", "16000048", NULL);
	ok(p && !(p->flags & KOF_CA_PER_DISABLED) && q && (q->flags & KOF_CA_PER_DISABLED), "BCD: testsigning on, nointegritychecks off");
	ok(find(m, "kofw_ca_st_iis_modules", "Evil", "C:\\evil_iis.dll") && find(m, "kofw_ca_st_iis_modules", "Mgd", ""),
	   "IIS: a native and a managed module");
	ok(find(m, "kofw_ca_st_windows_load", "Load", "C:\\load.exe") && find(m, "kofw_ca_st_safeboot", "AlternateShell", "cmd.exe") &&
	   find(m, "kofw_ca_st_server_plugin", "ServerLevelPluginDll", NULL) && find(m, "kofw_ca_st_app_paths", "", "C:\\x.exe"),
	   "added: Windows\\Load, SafeBoot, DNS plugin, App Paths");
	{
		struct kof_ca_anom_req ar = { m };
		uint32_t i, s5 = 0, s5h = 0, s6 = 0, s10 = 0;

		kof_ca_anom_startup(&ar);
		for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++) {
			const struct kof_ca_finding *f = kof_ca_row(m, KOF_CA_E_FINDING, i);

			s5 += !strcmp(f->rule, "S-5");
			s5h += !strcmp(f->rule, "S-5h");
			s6 += !strcmp(f->rule, "S-6");
			s10 += !strcmp(f->rule, "S-10");
		}
		ok(s5 == 2 && s5h == 1 && s6 == 1 && s10 == 2, "the startup rules on these rows: S-5 x2, S-5h, S-6, S-10 x2");
	}
	kof_ca_model_free(m);
}

/* The sweep's row makers read grille's own words (KOFW_PF_*, KOFW_RGF_*) and nothing else. */
static void case_sweep_rows(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kofw_proc wp;
	struct kof_proc_build b;
	struct kof_ca_proc_req pr;
	struct kofw_region g;
	struct kof_walk_item it;
	struct kof_ca_region_req rr;
	const struct kof_ca_process *p;
	const struct kof_ca_region *r;
	uint32_t id, rg;
	static const uint32_t bits[][2] = {
		{ KOFW_RGF_EXEC, KOF_CA_RG_EXEC }, { KOFW_RGF_WRITE, KOF_CA_RG_WRITE }, { KOFW_RGF_RWX, KOF_CA_RG_WX },
		{ KOFW_RGF_UNBACKED, KOF_CA_RG_UNBACKED }, { KOFW_RGF_PE, KOF_CA_RG_PE },
		{ KOFW_RGF_DIRTY_IMAGE, KOF_CA_RG_DIRTY_CODE }, { KOFW_RGF_DATA_EXEC, KOF_CA_RG_DATA_EXEC },
		{ KOFW_RGF_UNLINKED, KOF_CA_RG_UNLINKED }, { KOFW_RGF_THREAD, KOF_CA_RG_THREAD },
	};
	size_t k;

	printf("\nthe sweep's Windows rows:\n");
	memset(&wp, 0, sizeof wp);
	wp.flags = KOFW_PF_ELEVATED | KOFW_PF_WOW64;
	memset(&b, 0, sizeof b);
	b.pid = 900;
	b.ppid = 4;
	b.start_time = 1234567;
	b.exe = "C:\\x\\a.exe";
	b.comm = "a.exe";
	b.cmdline = "a.exe /q";
	b.flags = KOF_PROC_F_EXE_ON_DISK;
	b.plat = &wp;
	pr.m = m;
	pr.roots.fs = pr.roots.proc = pr.roots.sys = "";
	pr.b = &b;
	id = kofw_ca_proc_row(&pr);
	p = kof_ca_row(m, KOF_CA_E_PROCESS, id);
	ok(p && p->pid == 900 && p->start_time == 1234567 && (p->flags & KOF_CA_PF_ELEVATED) && (p->flags & KOF_CA_PF_WOW64) &&
	   (p->flags & KOF_CA_PF_EXE_ON_DISK) && p->exe_file != KOF_CA_NONE && p->platform == KOF_PLAT_WINDOWS,
	   "process: KOFW_PF_ELEVATED / WOW64 and the image read in");
	ok(m->sock_owner_incomplete == 1, "process: no socket inodes on Windows, the join says so");
	wp.flags = KOFW_PF_ELEVATED;
	id = kofw_ca_proc_row(&pr);
	p = kof_ca_row(m, KOF_CA_E_PROCESS, id);
	ok(p && (p->flags & KOF_CA_PF_ELEVATED) && !(p->flags & KOF_CA_PF_WOW64), "process: ELEVATED alone is ELEVATED alone");
	b.flags = 0;
	b.plat = NULL;
	id = kofw_ca_proc_row(&pr);
	p = kof_ca_row(m, KOF_CA_E_PROCESS, id);
	ok(p && !(p->flags & (KOF_CA_PF_ELEVATED | KOF_CA_PF_EXE_ON_DISK)) && p->exe_file == KOF_CA_NONE,
	   "process: no collector row and no file on disk: no flags, no file row");
	memset(&it, 0, sizeof it);
	it.kind = KOF_WALK_REGION;
	it.label = "MEM_IMAGE";
	rr.m = m;
	rr.proc = id;
	rr.it = &it;
	for (k = 0; k < sizeof bits / sizeof bits[0]; k++) {
		char what[96];

		memset(&g, 0, sizeof g);
		g.base = 0x1000u * (k + 1);
		g.size = 0x1000;
		g.flags = bits[k][0];
		g.path = "";
		it.plat = &g;
		rg = kofw_ca_region_row(&rr);
		r = kof_ca_row(m, KOF_CA_E_REGION, rg);
		snprintf(what, sizeof what, "region: KOFW bit 0x%x reads as CA bit 0x%x and nothing else", bits[k][0], bits[k][1]);
		ok(r && r->flags == bits[k][1] && r->file == KOF_CA_NONE, what);
	}
	memset(&g, 0, sizeof g);
	g.kind = KOFW_RGN_IMAGE;
	g.path = "C:\\Windows\\x.dll";
	it.plat = &g;
	rg = kofw_ca_region_row(&rr);
	r = kof_ca_row(m, KOF_CA_E_REGION, rg);
	ok(r && r->flags == KOF_CA_RG_IMAGE && r->file != KOF_CA_NONE && !strcmp(r->label, "MEM_IMAGE"), "region: an image with its file row");
	it.plat = NULL;
	ok(kofw_ca_region_row(&rr) == KOF_CA_NONE, "region: no collector row, no region row");
	kof_ca_model_free(m);
}

static void case_rows(void)
{
	struct kof_ca_model *m = kof_ca_model_new(NULL, NULL);
	struct kofw_ca_req rq = { m, &src, NULL };
	static const char *const roots[] = { "C:\\Data" };
	struct kof_ca_anom_req ar = { m };
	uint32_t f, i, ah2 = 0;
	const struct kof_ca_file *r;

	printf("\nusers, the inventory, A-H2:\n");
	ok(kofw_ca_users(&rq) == 2 && !strcmp(((const struct kof_ca_user *)kof_ca_row(m, KOF_CA_E_USER, 1))->shell, "loaded"),
	   "users: one per user hive, and how the hive was reached");
	ok(kofw_ca_files(&rq, roots, 1) == 7, "inventory: the root and its six files");
	f = kof_ca_file_find(m, "C:\\Data\\svchost.exe");
	r = kof_ca_row(m, KOF_CA_E_FILE, f);
	ok(r && r->attr == 0x26 && r->attr_kind == KOF_CA_ATTR_WIN && r->parent == kof_ca_file_find(m, "C:\\Data"),
	   "inventory: attributes and the parent row");
	kof_ca_anom_file(&ar);
	for (i = 0; i < kof_ca_count(m, KOF_CA_E_FINDING); i++)
		ah2 += !strcmp(((const struct kof_ca_finding *)kof_ca_row(m, KOF_CA_E_FINDING, i))->rule, "A-H2");
	ok(ah2 == 1, "A-H2 on the Hidden+System file among plain siblings");
	ok(kofw_ca_stat_file(&rq, kof_ca_file_of(m, "C:\\Windows\\System32\\sethc.exe", "t")) == 1, "stat through the source");
	ok(kofw_ca_stat_file(&rq, kof_ca_file_of(m, "C:\\none", "t")) == 0, "a missing file");
	kof_ca_model_free(m);
	{
		/* The run's own report directory is not walked (compared without case), and a gap row says so. RED: before
		 * ca3 the inventory walked it; why missed: (a) the report had no directory of its own. */
		struct kof_ca_model *m2 = kof_ca_model_new(NULL, NULL);
		struct kofw_ca_req r2 = { m2, &src, "c:\\data\\SVCHOST.EXE" };
		uint32_t gaps = 0;

		ok(kofw_ca_files(&r2, roots, 1) == 6 && kof_ca_file_find(m2, "C:\\Data\\svchost.exe") == KOF_CA_NONE,
		   "inventory: the skipped name is not a row");
		for (i = 0; i < kof_ca_count(m2, KOF_CA_E_GAP); i++)
			gaps += ((const struct kof_ca_gap *)kof_ca_row(m2, KOF_CA_E_GAP, i))->reason == KOF_CA_GAP_SELF;
		ok(gaps == 1, "inventory: a gap row \"self\" for it");
		kof_ca_model_free(m2);
	}
}

int main(void)
{
	case_helpers();
	case_startup();
	case_rows();
	case_sweep_rows();
	printf("\nca_win: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}
