/*
 * wca_st2.c - Windows startup collectors of CA, second half: Explorer and browser extensions, Office, COM,
 * file associations, logon scripts, screensaver, Terminal Server, Command Processor, PowerShell profiles,
 * accessibility binaries, boot configuration, IIS modules, and the mechanisms added beyond the owner's
 * list; then kofw_ca_startup, which runs every one. Host-pure (struct kofw_ca_src only).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wca.h"
#include "wca_int.h"
#include "kofevt.h"

#define CV  "Software\\Microsoft\\Windows\\CurrentVersion"
#define CVW "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion"
#define NT  "Software\\Microsoft\\Windows NT\\CurrentVersion"
#define CCS "SYSTEM\\CurrentControlSet"

/* The classes view of a hive: the machine's lives under SOFTWARE\Classes, a user's is its own hive. */
static const char *classes_prefix(const struct kofw_ca_hive *h)
{
	return h->kind == KOFW_CA_HIVE_MACHINE ? "Software\\Classes\\" : "";
}

/* The user hive whose classes hive this is (same sid), for a CLSID lookup in the user's order. */
static const struct kofw_ca_hive *user_of(const struct whives *hv, const struct kofw_ca_hive *h)
{
	uint32_t i;

	if (h->kind == KOFW_CA_HIVE_MACHINE)
		return NULL;
	for (i = 0; i < hv->n; i++)
		if (hv->h[i].kind == KOFW_CA_HIVE_CLASSES && !strcmp(hv->h[i].sid, h->sid))
			return &hv->h[i];
	return NULL;
}

/* A row for an entry that names a CLSID: the CLSID is the raw value, its server the command. */
static uint32_t clsid_row(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *h,
			  uint16_t att, const char *mech, const char *key, const char *name, const char *clsid,
			  int64_t lw)
{
	char srv[WCA_PATH];
	struct wca_row_in in;

	(void)wca_clsid_server(rq, hv, user_of(hv, h), clsid, srv, sizeof srv);
	memset(&in, 0, sizeof in);
	in.h = h;
	in.att = att;
	in.mech = mech;
	in.key = key;
	in.name = name;
	in.raw = clsid;
	in.cmd = srv;
	in.lw = lw;
	return wca_row(rq, &in) != KOF_CA_NONE;
}

/* Every value of a key whose NAME (or data, `by_data`) is a CLSID. */
static uint32_t clsid_values(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *h,
			     uint16_t att, const char *mech, const char *key, int by_data)
{
	struct wvals v;
	uint32_t n = 0, i;

	if (wca_values(rq, h, key, &v) == 0) {
		for (i = 0; i < v.n; i++) {
			char data[WCA_PATH];

			wca_val_text(&v.v[i], data, sizeof data);
			n += clsid_row(rq, hv, h, att, mech, key, v.v[i].name, by_data ? data : v.v[i].name, v.lw);
		}
	}
	wca_vals_free(&v);
	return n;
}

/* Every subkey of a key whose default value (or its own name, `by_name`) is a CLSID. */
static uint32_t clsid_subkeys(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *h,
			      uint16_t att, const char *mech, const char *key, int by_name)
{
	struct wnames sk;
	uint32_t n = 0, i;

	if (wca_subkeys(rq, h, key, &sk) == 0) {
		for (i = 0; i < sk.cnt; i++) {
			char k2[WCA_PATH], data[WCA_PATH] = "";
			struct wvals v;
			const struct wval *d;

			(void)wca_keycat(k2, sizeof k2, key, sk.n[i]);
			if (wca_values(rq, h, k2, &v) == 0 && (d = wca_find(&v, "")) != NULL)
				wca_val_text(d, data, sizeof data);
			n += clsid_row(rq, hv, h, att, mech, k2, sk.n[i], by_name ? sk.n[i] : data, v.lw);
			wca_vals_free(&v);
		}
	}
	wca_names_free(&sk);
	return n;
}

/* ---- Explorer shell extensions, BHO ------------------------------------------------------------------- */

uint32_t kofw_ca_st_shell_ext(const struct kofw_ca_req *rq)
{
	static const char *const cmh[] = { "*", "Directory", "Directory\\Background", "Folder", "Drive",
					   "AllFilesystemObjects" };
	static const char *const mech = "kofw_ca_st_shell_ext";
	struct whives hv;
	uint32_t n = 0, i;
	size_t k;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];

		if (h->kind == KOFW_CA_HIVE_CLASSES) {
			for (k = 0; k < sizeof cmh / sizeof cmh[0]; k++) {
				char key[WCA_PATH];

				snprintf(key, sizeof key, "%s\\shellex\\ContextMenuHandlers", cmh[k]);
				n += clsid_subkeys(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, key, 0);
			}
			continue;
		}
		n += clsid_values(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, CV "\\ShellServiceObjectDelayLoad", 1);
		n += clsid_values(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, CV "\\Explorer\\SharedTaskScheduler", 0);
		n += clsid_values(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, CV "\\Explorer\\ShellExecuteHooks", 0);
		n += clsid_subkeys(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, CV "\\Explorer\\ShellIconOverlayIdentifiers", 0);
		n += clsid_subkeys(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, CVW "\\Explorer\\ShellIconOverlayIdentifiers", 0);
		if (h->kind == KOFW_CA_HIVE_MACHINE) {
			for (k = 0; k < sizeof cmh / sizeof cmh[0]; k++) {
				char key[WCA_PATH];

				snprintf(key, sizeof key, "Software\\Classes\\%s\\shellex\\ContextMenuHandlers", cmh[k]);
				n += clsid_subkeys(rq, &hv, h, KOF_ATT_SHELL_EXT, mech, key, 0);
			}
		}
	}
	return n;
}

uint32_t kofw_ca_st_bho(const struct kofw_ca_req *rq)
{
	struct whives hv;
	const struct kofw_ca_hive *m;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	if (!m)
		return 0;
	return clsid_subkeys(rq, &hv, m, KOF_ATT_BROWSER_EXT, "kofw_ca_st_bho",
			     CV "\\Explorer\\Browser Helper Objects", 1) +
	       clsid_subkeys(rq, &hv, m, KOF_ATT_BROWSER_EXT, "kofw_ca_st_bho",
			     CVW "\\Explorer\\Browser Helper Objects", 1);
}

/* ---- browser extensions, native messaging ----------------------------------------------------------- */

struct dir_rows {
	const struct kofw_ca_hive *h;
	uint16_t att;
	const char *mech;
	uint32_t n;
};

static void file_row(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e)
{
	struct dir_rows *c = u;
	struct wca_row_in in;

	memset(&in, 0, sizeof in);
	in.h = c->h;
	in.att = c->att;
	in.mech = c->mech;
	in.location = path;
	in.name = e->name;
	in.target = path;
	in.cmd = "";
	in.source = KOF_CA_SRC_FS;
	in.lw = e->mtime_ns;
	c->n += wca_row(rq, &in) != KOF_CA_NONE;
}

/* The manifest of every extension a browser profile keeps: one row per manifest.json. */
static void ext_manifest(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e)
{
	size_t l = strlen(path);

	if (l >= 13 && !strcmp(path + l - 13, "manifest.json"))
		file_row(rq, u, path, e);
}

static void ext_xpi(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e)
{
	size_t l = strlen(path);

	if (l >= 4 && !strcmp(path + l - 4, ".xpi"))
		file_row(rq, u, path, e);
}

uint32_t kofw_ca_st_browser_ext(const struct kofw_ca_req *rq)
{
	static const char *const prof[] = { "AppData\\Local\\Google\\Chrome\\User Data",
					    "AppData\\Local\\Microsoft\\Edge\\User Data",
					    "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data",
					    "AppData\\Roaming\\Mozilla\\Firefox\\Profiles" };
	static const struct wspec s[] = {
		{ WH_M | WH_U, WS_ALL, KOF_ATT_BROWSER_EXT, "Software\\Policies\\Google\\Chrome\\ExtensionInstallForcelist", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_BROWSER_EXT, "Software\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist", NULL },
		{ WH_M, WS_SUB_ALL, KOF_ATT_BROWSER_EXT, "Software\\Google\\Chrome\\Extensions", NULL },
		{ WH_M, WS_SUB_ALL, KOF_ATT_BROWSER_EXT, "Software\\Wow6432Node\\Google\\Chrome\\Extensions", NULL },
	};
	struct whives hv;
	struct dir_rows c;
	uint32_t i;
	size_t k;

	wca_hives(rq, &hv);
	memset(&c, 0, sizeof c);
	c.att = KOF_ATT_BROWSER_EXT;
	c.mech = "kofw_ca_st_browser_ext";
	for (i = 0; i < hv.n; i++) {
		if (hv.h[i].kind != KOFW_CA_HIVE_USER || !hv.h[i].profile[0])
			continue;
		c.h = &hv.h[i];
		for (k = 0; k < 3; k++) {
			char dir[WCA_PATH];

			(void)wca_keycat(dir, sizeof dir, hv.h[i].profile, prof[k]);
			wca_files(rq, dir, 1, ext_manifest, &c);
		}
	}
	/* Firefox keeps its extensions as .xpi files, not manifests. */
	for (i = 0; i < hv.n; i++) {
		char dir[WCA_PATH];

		if (hv.h[i].kind != KOFW_CA_HIVE_USER || !hv.h[i].profile[0])
			continue;
		c.h = &hv.h[i];
		(void)wca_keycat(dir, sizeof dir, hv.h[i].profile, prof[3]);
		wca_files(rq, dir, 1, ext_xpi, &c);
	}
	return c.n + wca_spec(rq, "kofw_ca_st_browser_ext", s, sizeof s / sizeof s[0]);
}

/* A native messaging host: the key's default value is its manifest, and the manifest's "path" the program. */
uint32_t kofw_ca_st_native_messaging(const struct kofw_ca_req *rq)
{
	static const char *const keys[] = { "Software\\Google\\Chrome\\NativeMessagingHosts",
					    "Software\\Microsoft\\Edge\\NativeMessagingHosts",
					    "Software\\Mozilla\\NativeMessagingHosts",
					    "Software\\Wow6432Node\\Google\\Chrome\\NativeMessagingHosts" };
	struct whives hv;
	uint32_t n = 0, i, j;
	size_t k;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];

		if (h->kind == KOFW_CA_HIVE_CLASSES)
			continue;
		for (k = 0; k < sizeof keys / sizeof keys[0]; k++) {
			struct wnames sk;

			if (wca_subkeys(rq, h, keys[k], &sk) != 0) {
				wca_names_free(&sk);
				continue;
			}
			for (j = 0; j < sk.cnt; j++) {
				char key[WCA_PATH], man[WCA_PATH] = "", prog[WCA_PATH] = "";
				struct wvals v;
				const struct wval *d;
				struct wca_row_in in;
				struct kof_ca_text t;

				(void)wca_keycat(key, sizeof key, keys[k], sk.n[j]);
				if (wca_values(rq, h, key, &v) == 0 && (d = wca_find(&v, "")) != NULL)
					wca_val_text(d, man, sizeof man);
				if (man[0] && rq->src->read_file &&
				    rq->src->read_file(rq->src->self, man, 65536, &t) == 0) {
					const char *p = strstr(t.p, "\"path\"");

					/* The JSON string after "path": its escapes (\\ \" \/) undone. */
					if (p && (p = strchr(p + 6, '"')) != NULL) {
						size_t pk = 0;

						for (p++; *p && *p != '"' && pk + 1 < sizeof prog; p++) {
							if (*p == '\\' && p[1])
								p++;
							prog[pk++] = *p;
						}
						prog[pk] = 0;
					}
					kof_ca_text_free(&t);
				}
				memset(&in, 0, sizeof in);
				in.h = h;
				in.att = KOF_ATT_BROWSER_EXT;
				in.mech = "kofw_ca_st_native_messaging";
				in.key = key;
				in.name = sk.n[j];
				in.raw = man;
				in.cmd = prog;
				in.lw = v.lw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
				wca_vals_free(&v);
			}
			wca_names_free(&sk);
		}
	}
	return n;
}

/*
 * The add-ins of one Office application key: a subkey per add-in, named by its ProgID. A COM add-in runs the
 * server of the CLSID the ProgID names (Classes\<ProgID>\CLSID); a manifest add-in names its manifest.
 */
static uint32_t office_addins(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *h,
			      const char *key)
{
	const struct kofw_ca_hive *m = wca_machine(hv), *uc = user_of(hv, h);
	struct wnames ad;
	uint32_t n = 0, a;

	if (wca_subkeys(rq, h, key, &ad) != 0) {
		wca_names_free(&ad);
		return 0;
	}
	for (a = 0; a < ad.cnt; a++) {
		char k2[WCA_PATH], raw[WCA_PATH] = "", srv[WCA_PATH] = "", ck[WCA_PATH], clsid[128] = "";
		struct wvals v, pv;
		const struct wval *w;
		struct wca_row_in in;

		(void)wca_keycat(k2, sizeof k2, key, ad.n[a]);
		if (wca_values(rq, h, k2, &v) == 0 && (w = wca_find(&v, "Manifest")) != NULL)
			wca_val_text(w, raw, sizeof raw);
		/* ProgID -> CLSID: the user's classes first, then the machine's. */
		snprintf(ck, sizeof ck, "%s\\CLSID", ad.n[a]);
		if (uc && wca_values(rq, uc, ck, &pv) == 0 && (w = wca_find(&pv, "")) != NULL)
			wca_val_text(w, clsid, sizeof clsid);
		wca_vals_free(&pv);
		snprintf(ck, sizeof ck, "Software\\Classes\\%s\\CLSID", ad.n[a]);
		if (!clsid[0] && m && wca_values(rq, m, ck, &pv) == 0 && (w = wca_find(&pv, "")) != NULL)
			wca_val_text(w, clsid, sizeof clsid);
		wca_vals_free(&pv);
		if (clsid[0])
			(void)wca_clsid_server(rq, hv, uc, clsid, srv, sizeof srv);
		memset(&in, 0, sizeof in);
		in.h = h;
		in.att = KOF_ATT_OFFICE;
		in.mech = "kofw_ca_st_office";
		in.key = k2;
		in.name = ad.n[a];
		in.raw = raw[0] ? raw : clsid;
		in.cmd = srv[0] ? srv : (raw[0] ? NULL : "");
		in.lw = v.lw;
		n += wca_row(rq, &in) != KOF_CA_NONE;
		wca_vals_free(&v);
	}
	wca_names_free(&ad);
	return n;
}

/* ---- Office ---------------------------------------------------------------------------------------- */

uint32_t kofw_ca_st_office(const struct kofw_ca_req *rq)
{
	static const char *const apps[] = { "Word", "Excel", "PowerPoint", "Outlook", "Access", "Visio", "Project",
					    "Publisher", "OneNote" };
	static const char *const udirs[] = { "AppData\\Roaming\\Microsoft\\Word\\STARTUP",
					     "AppData\\Roaming\\Microsoft\\Excel\\XLSTART",
					     "AppData\\Roaming\\Microsoft\\Templates",
					     "AppData\\Roaming\\Microsoft\\AddIns" };
	static const struct wspec perf[] = {
		{ WH_M | WH_U, WS_VALUE, KOF_ATT_OFFICE, "Software\\Microsoft\\Office test\\Special\\Perf", "" },
	};
	struct whives hv;
	struct dir_rows c;
	uint32_t n = wca_spec(rq, "kofw_ca_st_office", perf, 1), i, j;
	size_t k;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];
		struct wnames ver;

		if (h->kind == KOFW_CA_HIVE_CLASSES)
			continue;
		/* Add-ins registered per application, with and without a version key. */
		for (k = 0; k < sizeof apps / sizeof apps[0]; k++) {
			char key[WCA_PATH];

			snprintf(key, sizeof key, "Software\\Microsoft\\Office\\%s\\Addins", apps[k]);
			n += office_addins(rq, &hv, h, key);
		}
		if (wca_subkeys(rq, h, "Software\\Microsoft\\Office", &ver) == 0) {
			for (j = 0; j < ver.cnt; j++) {
				if (ver.n[j][0] < '0' || ver.n[j][0] > '9')
					continue;
				for (k = 0; k < sizeof apps / sizeof apps[0]; k++) {
					char key[WCA_PATH];

					snprintf(key, sizeof key, "Software\\Microsoft\\Office\\%s\\%s\\Addins", ver.n[j],
						 apps[k]);
					n += office_addins(rq, &hv, h, key);
				}
			}
		}
		wca_names_free(&ver);
	}
	/* The per-user startup folders and templates (XLSTART, Word STARTUP, Normal.dotm). */
	memset(&c, 0, sizeof c);
	c.att = KOF_ATT_OFFICE;
	c.mech = "kofw_ca_st_office";
	for (i = 0; i < hv.n; i++) {
		if (hv.h[i].kind != KOFW_CA_HIVE_USER || !hv.h[i].profile[0])
			continue;
		c.h = &hv.h[i];
		for (k = 0; k < sizeof udirs / sizeof udirs[0]; k++) {
			char dir[WCA_PATH];

			(void)wca_keycat(dir, sizeof dir, hv.h[i].profile, udirs[k]);
			wca_files(rq, dir, 0, file_row, &c);
		}
	}
	return n + c.n;
}

/* ---- COM hijack, file associations ------------------------------------------------------------------- */

/*
 * A user's class that shadows the machine's: COM looks a CLSID up in the user's classes first, so a per-user
 * CLSID key with the same id as a machine one replaces it for that user (SHADOW). Every per-user CLSID with
 * a server is a row; TreatAs (one class standing in for another) is a row in both scopes.
 */
uint32_t kofw_ca_st_com_hijack(const struct kofw_ca_req *rq)
{
	static const char *const srv[] = { "InprocServer32", "LocalServer32" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = 0, i, j;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];
		struct wnames ids;
		const char *base = h->kind == KOFW_CA_HIVE_MACHINE ? "Software\\Classes\\CLSID" : "CLSID";

		if (h->kind == KOFW_CA_HIVE_USER)
			continue;
		if (wca_subkeys(rq, h, base, &ids) != 0) {
			wca_names_free(&ids);
			continue;
		}
		for (j = 0; j < ids.cnt; j++) {
			char key[WCA_PATH];
			struct wvals tv;
			const struct wval *ta;
			int shadow = 0;

			snprintf(key, sizeof key, "%s\\%s\\TreatAs", base, ids.n[j]);
			if (wca_values(rq, h, key, &tv) == 0 && (ta = wca_find(&tv, "")) != NULL) {
				char raw[WCA_PATH];
				struct wca_row_in in;

				wca_val_text(ta, raw, sizeof raw);
				memset(&in, 0, sizeof in);
				in.h = h;
				in.att = KOF_ATT_COM_HIJACK;
				in.mech = "kofw_ca_st_com_hijack";
				in.key = key;
				in.name = ids.n[j];
				in.raw = raw;
				in.cmd = "";
				in.lw = tv.lw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
			}
			wca_vals_free(&tv);
			if (h->kind == KOFW_CA_HIVE_MACHINE)
				continue;
			/* The machine's key of the same id, asked directly. */
			if (m) {
				char mk[WCA_PATH];
				struct wvals mv;

				snprintf(mk, sizeof mk, "Software\\Classes\\CLSID\\%s", ids.n[j]);
				shadow = wca_values(rq, m, mk, &mv) == 0;
				wca_vals_free(&mv);
			}
			for (k = 0; k < 2; k++) {
				struct wvals sv;
				const struct wval *d;

				snprintf(key, sizeof key, "%s\\%s\\%s", base, ids.n[j], srv[k]);
				if (wca_values(rq, h, key, &sv) == 0 && (d = wca_find(&sv, "")) != NULL) {
					char raw[WCA_PATH];
					struct wca_row_in in;

					wca_val_text(d, raw, sizeof raw);
					memset(&in, 0, sizeof in);
					in.h = h;
					in.att = KOF_ATT_COM_HIJACK;
					in.flags = shadow ? KOF_CA_PER_SHADOW : 0;
					in.mech = "kofw_ca_st_com_hijack";
					in.key = key;
					in.name = ids.n[j];
					in.raw = raw;
					in.lw = sv.lw;
					n += wca_row(rq, &in) != KOF_CA_NONE;
				}
				wca_vals_free(&sv);
			}
		}
		wca_names_free(&ids);
	}
	return n;
}

/*
 * shell\<verb>\command of the file types the shell EXECUTES (program, script and web types: what runs when
 * a file is opened), machine and user; and every user class with a command, since the per-user classes hive
 * is small and anything there overrides the machine.
 */
uint32_t kofw_ca_st_file_assoc(const struct kofw_ca_req *rq)
{
	static const char *const types[] = { "exefile", "comfile", "batfile", "cmdfile", "piffile", "scrfile",
					     "htafile", "htmlfile", "VBSFile", "JSFile", "WSFFile", "lnkfile",
					     "regfile", "txtfile", "http", "https", "Folder", "Directory",
					     "Microsoft.PowerShellScript.1" };
	struct whives hv;
	uint32_t n = 0, i, j;
	size_t k;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];
		struct wnames cls;

		if (h->kind == KOFW_CA_HIVE_USER)
			continue;
		if (h->kind == KOFW_CA_HIVE_MACHINE) {
			for (k = 0; k < sizeof types / sizeof types[0]; k++) {
				char key[WCA_PATH];

				snprintf(key, sizeof key, "%s%s\\shell", classes_prefix(h), types[k]);
				/* shell\<verb>\command: two levels, so the verb's subkey is walked here. */
				{
					struct wnames verbs;
					uint32_t v2;

					if (wca_subkeys(rq, h, key, &verbs) == 0) {
						for (v2 = 0; v2 < verbs.cnt; v2++) {
							char ck[WCA_PATH];
							struct wspec c1 = { WH_M, WS_VALUE, KOF_ATT_FILE_ASSOC, NULL, "" };

							if (!wca_keycat(ck, sizeof ck, key, verbs.n[v2]) || !wca_keycat(ck, sizeof ck, ck, "command"))
						continue;
							c1.key = ck;
							n += wca_spec(rq, "kofw_ca_st_file_assoc", &c1, 1);
						}
					}
					wca_names_free(&verbs);
				}
			}
			continue;
		}
		if (wca_subkeys(rq, h, "", &cls) != 0) {
			wca_names_free(&cls);
			continue;
		}
		for (j = 0; j < cls.cnt; j++) {
			char key[WCA_PATH];
			struct wnames verbs;
			uint32_t v2;

			snprintf(key, sizeof key, "%s\\shell", cls.n[j]);
			if (wca_subkeys(rq, h, key, &verbs) == 0) {
				for (v2 = 0; v2 < verbs.cnt; v2++) {
					char ck[WCA_PATH];
					struct wvals cv;
					const struct wval *d;

					if (!wca_keycat(ck, sizeof ck, key, verbs.n[v2]) || !wca_keycat(ck, sizeof ck, ck, "command"))
						continue;
					if (wca_values(rq, h, ck, &cv) == 0 && (d = wca_find(&cv, "")) != NULL) {
						char raw[WCA_PATH];
						struct wca_row_in in;

						wca_val_text(d, raw, sizeof raw);
						memset(&in, 0, sizeof in);
						in.h = h;
						in.att = KOF_ATT_FILE_ASSOC;
						in.mech = "kofw_ca_st_file_assoc";
						in.key = ck;
						in.name = cls.n[j];
						in.raw = raw;
						in.lw = cv.lw;
						n += wca_row(rq, &in) != KOF_CA_NONE;
					}
					wca_vals_free(&cv);
				}
			}
			wca_names_free(&verbs);
		}
		wca_names_free(&cls);
	}
	return n;
}

/* ---- logon scripts, screensaver, Terminal Server, Command Processor ---------------------------------------- */

/* scripts.ini / psscripts.ini: [Startup] [Shutdown] [Logon] [Logoff] with NCmdLine= and NParameters=. */
static uint32_t gp_ini(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *path)
{
	struct kof_ca_text t;
	char *txt;
	size_t tn;
	const char *cur, *s;
	size_t ln;
	uint32_t n = 0;
	char section[64] = "";

	if (!rq->src->read_file || rq->src->read_file(rq->src->self, path, rq->m->budget.max_cfg_bytes, &t) != 0)
		return 0;
	txt = malloc(t.n * 2 + 1);
	if (!txt) {
		kof_ca_text_free(&t);
		return 0;
	}
	if (t.n >= 2 && (uint8_t)t.p[0] == 0xff && (uint8_t)t.p[1] == 0xfe)
		tn = kofw_ca_utf16_to_utf8((const uint8_t *)t.p, t.n, txt, t.n * 2 + 1);
	else
		tn = kof_ca_copy(txt, t.n * 2 + 1, t.p, t.n);
	kof_ca_text_free(&t);
	cur = txt;
	while (kof_ca_next_line(&cur, txt + tn, &s, &ln)) {
		const char *eq;

		kof_ca_trim(&s, &ln);
		if (ln > 2 && s[0] == '[' && s[ln - 1] == ']') {
			kof_ca_copy(section, sizeof section, s + 1, ln - 2);
			continue;
		}
		eq = memchr(s, '=', ln);
		if (!eq || !strstr(s, "CmdLine") || (size_t)(eq - s) > 16) {
			continue;
		}
		{
			char nm[96], cmd[WCA_PATH];
			struct wca_row_in in;

			snprintf(nm, sizeof nm, "[%s] %.*s", section, (int)(eq - s), s);
			kof_ca_copy(cmd, sizeof cmd, eq + 1, (size_t)(s + ln - eq - 1));
			memset(&in, 0, sizeof in);
			in.h = h;
			in.att = KOF_ATT_LOGON_SCRIPT;
			in.mech = "kofw_ca_st_logon_scripts";
			in.location = path;
			in.name = nm;
			in.raw = cmd;
			in.source = KOF_CA_SRC_FS;
			n += wca_row(rq, &in) != KOF_CA_NONE;
		}
	}
	free(txt);
	return n;
}

uint32_t kofw_ca_st_logon_scripts(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_U, WS_VALUE, KOF_ATT_LOGON_SCRIPT, "Environment", "UserInitMprLogonScript" },
	};
	static const char *const gp[] = { "Startup", "Shutdown", "Logon", "Logoff" };
	static const char *const ini[] = { "%SystemRoot%\\System32\\GroupPolicy\\Machine\\Scripts\\scripts.ini",
					   "%SystemRoot%\\System32\\GroupPolicy\\Machine\\Scripts\\psscripts.ini",
					   "%SystemRoot%\\System32\\GroupPolicy\\User\\Scripts\\scripts.ini",
					   "%SystemRoot%\\System32\\GroupPolicy\\User\\Scripts\\psscripts.ini" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = wca_spec(rq, "kofw_ca_st_logon_scripts", s, 1), i, j, a;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < sizeof ini / sizeof ini[0]; k++) {
		char p[WCA_PATH];

		wca_expand(rq, m, ini[k], p, sizeof p);
		n += gp_ini(rq, m, p);
	}
	/* The registry copy Group Policy keeps: Scripts\<kind>\<gpo>\<n> Script + Parameters. */
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];

		if (h->kind == KOFW_CA_HIVE_CLASSES)
			continue;
		for (k = 0; k < sizeof gp / sizeof gp[0]; k++) {
			char key[WCA_PATH];
			struct wnames gpo;

			snprintf(key, sizeof key, CV "\\Group Policy\\Scripts\\%s", gp[k]);
			if (wca_subkeys(rq, h, key, &gpo) != 0) {
				wca_names_free(&gpo);
				continue;
			}
			for (j = 0; j < gpo.cnt; j++) {
				char k2[WCA_PATH];
				struct wnames items;

				(void)wca_keycat(k2, sizeof k2, key, gpo.n[j]);
				if (wca_subkeys(rq, h, k2, &items) == 0) {
					for (a = 0; a < items.cnt; a++) {
						char k3[WCA_PATH], sc[WCA_PATH] = "", pa[WCA_PATH] = "", full[WCA_PATH * 2 + 2];
						struct wvals v;
						const struct wval *w;
						struct wca_row_in in;

						(void)wca_keycat(k3, sizeof k3, k2, items.n[a]);
						if (wca_values(rq, h, k3, &v) == 0) {
							if ((w = wca_find(&v, "Script")) != NULL)
								wca_val_text(w, sc, sizeof sc);
							if ((w = wca_find(&v, "Parameters")) != NULL)
								wca_val_text(w, pa, sizeof pa);
							snprintf(full, sizeof full, "%s%s%s", sc, pa[0] ? " " : "", pa);
							memset(&in, 0, sizeof in);
							in.h = h;
							in.att = KOF_ATT_LOGON_SCRIPT;
							in.mech = "kofw_ca_st_logon_scripts";
							in.key = k3;
							in.name = gp[k];
							in.raw = full;
							in.lw = v.lw;
							n += wca_row(rq, &in) != KOF_CA_NONE;
						}
						wca_vals_free(&v);
					}
				}
				wca_names_free(&items);
			}
			wca_names_free(&gpo);
		}
	}
	return n;
}

uint32_t kofw_ca_st_screensaver(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_U, WS_VALUE, KOF_ATT_SCREENSAVER, "Control Panel\\Desktop", "SCRNSAVE.EXE" },
		{ WH_U, WS_VALUE, KOF_ATT_SCREENSAVER, "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop", "SCRNSAVE.EXE" },
	};

	return wca_spec(rq, "kofw_ca_st_screensaver", s, 2);
}

uint32_t kofw_ca_st_terminal_server(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_VALUE, KOF_ATT_TS_PROGRAM, CCS "\\Control\\Terminal Server\\WinStations\\RDP-Tcp", "InitialProgram" },
		{ WH_M, WS_VALUE, KOF_ATT_TS_PROGRAM, CCS "\\Control\\Terminal Server\\Wds\\rdpwd", "StartupPrograms" },
		{ WH_M, WS_ALL, KOF_ATT_TS_PROGRAM, NT "\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", NULL },
		{ WH_M, WS_ALL, KOF_ATT_TS_PROGRAM, NT "\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", NULL },
		{ WH_M, WS_SUB_ALL, KOF_ATT_TS_PROGRAM, NT "\\Terminal Server\\Install\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx", NULL },
		{ WH_M | WH_U, WS_VALUE, KOF_ATT_TS_PROGRAM, "Software\\Policies\\Microsoft\\Windows NT\\Terminal Services", "InitialProgram" },
	};

	return wca_spec(rq, "kofw_ca_st_terminal_server", s, sizeof s / sizeof s[0]);
}

uint32_t kofw_ca_st_cmd_autorun(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M | WH_U, WS_VALUE, KOF_ATT_CMD_AUTORUN, "Software\\Microsoft\\Command Processor", "AutoRun" },
		{ WH_M | WH_U, WS_VALUE, KOF_ATT_CMD_AUTORUN, "Software\\Wow6432Node\\Microsoft\\Command Processor", "AutoRun" },
	};

	return wca_spec(rq, "kofw_ca_st_cmd_autorun", s, 2);
}

/* ---- files that run: PowerShell profiles, accessibility binaries ------------------------------------------ */

static uint32_t file_if_there(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *path,
			      uint16_t att, const char *mech)
{
	struct kofw_ca_dirent e;
	struct wca_row_in in;

	memset(&e, 0, sizeof e);
	if (!rq->src->stat || rq->src->stat(rq->src->self, path, &e) != 0)
		return 0;
	memset(&in, 0, sizeof in);
	in.h = h;
	in.att = att;
	in.mech = mech;
	in.location = path;
	in.name = kof_ca_basename(path);
	in.target = path;
	in.cmd = "";
	in.source = KOF_CA_SRC_FS;
	in.lw = e.mtime_ns;
	return wca_row(rq, &in) != KOF_CA_NONE;
}

uint32_t kofw_ca_st_ps_profiles(const struct kofw_ca_req *rq)
{
	static const char *const sys[] = {
		"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\profile.ps1",
		"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1",
		"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\Microsoft.PowerShellISE_profile.ps1",
		"%SystemRoot%\\SysWOW64\\WindowsPowerShell\\v1.0\\profile.ps1",
		"%SystemRoot%\\SysWOW64\\WindowsPowerShell\\v1.0\\Microsoft.PowerShell_profile.ps1",
		"%ProgramFiles%\\PowerShell\\7\\profile.ps1",
		"%ProgramFiles%\\PowerShell\\7\\Microsoft.PowerShell_profile.ps1" };
	static const char *const usr[] = {
		"Documents\\WindowsPowerShell\\profile.ps1",
		"Documents\\WindowsPowerShell\\Microsoft.PowerShell_profile.ps1",
		"Documents\\WindowsPowerShell\\Microsoft.PowerShellISE_profile.ps1",
		"Documents\\PowerShell\\profile.ps1",
		"Documents\\PowerShell\\Microsoft.PowerShell_profile.ps1" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = 0, i;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < sizeof sys / sizeof sys[0]; k++) {
		char p[WCA_PATH];

		wca_expand(rq, m, sys[k], p, sizeof p);
		n += file_if_there(rq, m, p, KOF_ATT_PS_PROFILE, "kofw_ca_st_ps_profiles");
	}
	for (i = 0; i < hv.n; i++) {
		if (hv.h[i].kind != KOFW_CA_HIVE_USER || !hv.h[i].profile[0])
			continue;
		for (k = 0; k < sizeof usr / sizeof usr[0]; k++) {
			char p[WCA_PATH];

			(void)wca_keycat(p, sizeof p, hv.h[i].profile, usr[k]);
			n += file_if_there(rq, &hv.h[i], p, KOF_ATT_PS_PROFILE, "kofw_ca_st_ps_profiles");
		}
	}
	return n;
}

/*
 * The binaries Windows runs from the logon screen (sticky keys, ease of access, on-screen keyboard ...): the
 * mechanism is WHERE they are, so the place is named here; the rows are the files, and an IFEO Debugger on
 * any of them is kofw_ca_st_ifeo's row. Whether a file is the one the OS shipped is the anomaly API's
 * question (its metadata against its siblings').
 */
uint32_t kofw_ca_st_accessibility(const struct kofw_ca_req *rq)
{
	static const char *const bins[] = { "sethc.exe", "utilman.exe", "osk.exe", "Magnify.exe", "Narrator.exe",
					    "DisplaySwitch.exe", "AtBroker.exe" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = 0;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < sizeof bins / sizeof bins[0]; k++) {
		char raw[256], p[WCA_PATH];

		snprintf(raw, sizeof raw, "%%SystemRoot%%\\System32\\%s", bins[k]);
		wca_expand(rq, m, raw, p, sizeof p);
		n += file_if_there(rq, m, p, KOF_ATT_ACCESSIBILITY, "kofw_ca_st_accessibility");
	}
	return n;
}

/* ---- boot configuration, IIS --------------------------------------------------------------------------- */

/*
 * BCD elements that turn off code-signing checks, read from the BCD store mounted under HKLM\BCD00000000:
 * 16000049 AllowPrereleaseSignatures (testsigning), 16000048 DisableIntegrityChecks (nointegritychecks),
 * 260000a0 KernelDebuggerEnabled. A row only when the element exists; its value is the raw byte.
 */
uint32_t kofw_ca_st_bcd(const struct kofw_ca_req *rq)
{
	static const char *const el[] = { "16000049", "16000048", "260000a0" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	struct wnames obj;
	uint32_t n = 0, i;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	if (wca_subkeys(rq, m, "BCD00000000\\Objects", &obj) != 0) {
		wca_names_free(&obj);
		return 0;
	}
	for (i = 0; i < obj.cnt; i++) {
		for (k = 0; k < sizeof el / sizeof el[0]; k++) {
			char key[WCA_PATH];
			struct wvals v;
			const struct wval *w;

			snprintf(key, sizeof key, "BCD00000000\\Objects\\%s\\Elements\\%s", obj.n[i], el[k]);
			if (wca_values(rq, m, key, &v) == 0 && (w = wca_find(&v, "Element")) != NULL) {
				char raw[256];
				struct wca_row_in in;

				wca_val_text(w, raw, sizeof raw);
				memset(&in, 0, sizeof in);
				in.h = m;
				in.att = KOF_ATT_BOOT_CONFIG;
				in.mech = "kofw_ca_st_bcd";
				in.key = key;
				in.name = el[k];
				in.raw = raw;
				in.cmd = "";
				in.lw = v.lw;
				/* A boolean element of 0 is present and off. */
				if (w->len >= 1 && !w->data[0])
					in.flags = KOF_CA_PER_DISABLED;
				n += wca_row(rq, &in) != KOF_CA_NONE;
			}
			wca_vals_free(&v);
		}
	}
	wca_names_free(&obj);
	return n;
}

/* The value of attr="..." in one element's text. */
static int xml_attr(const char *el, size_t n, const char *attr, char *out, size_t cap)
{
	size_t al = strlen(attr), i;

	out[0] = 0;
	for (i = 0; i + al + 2 < n; i++) {
		if ((i == 0 || el[i - 1] == ' ' || el[i - 1] == '\t' || el[i - 1] == '\n') &&
		    !memcmp(el + i, attr, al) && el[i + al] == '=' && el[i + al + 1] == '"') {
			const char *a = el + i + al + 2, *b = memchr(a, '"', n - (i + al + 2));

			if (!b)
				return 0;
			kof_ca_copy(out, cap, a, (size_t)(b - a));
			return 1;
		}
	}
	return 0;
}

/* applicationHost.config: <globalModules> (native, image=) and <modules> (managed, type=). */
uint32_t kofw_ca_st_iis_modules(const struct kofw_ca_req *rq)
{
	struct whives hv;
	const struct kofw_ca_hive *m;
	char path[WCA_PATH];
	struct kof_ca_text t;
	const char *p, *end;
	uint32_t n = 0;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	wca_expand(rq, m, "%SystemRoot%\\System32\\inetsrv\\config\\applicationHost.config", path, sizeof path);
	if (!rq->src->read_file || rq->src->read_file(rq->src->self, path, rq->m->budget.max_cfg_bytes, &t) != 0)
		return 0;
	end = t.p + t.n;
	for (p = t.p; p < end && (p = strstr(p, "<add ")) != NULL; ) {
		const char *e = strchr(p, '>');
		char name[512], image[WCA_PATH], type[WCA_PATH];
		struct wca_row_in in;

		if (!e)
			break;
		xml_attr(p, (size_t)(e - p), "name", name, sizeof name);
		xml_attr(p, (size_t)(e - p), "image", image, sizeof image);
		xml_attr(p, (size_t)(e - p), "type", type, sizeof type);
		p = e + 1;
		if (!image[0] && !type[0])
			continue;
		memset(&in, 0, sizeof in);
		in.h = m;
		in.att = KOF_ATT_IIS_MODULE;
		in.mech = "kofw_ca_st_iis_modules";
		in.location = path;
		in.name = name;
		in.raw = image[0] ? image : type;
		in.cmd = image[0] ? NULL : "";
		in.source = KOF_CA_SRC_FS;
		n += wca_row(rq, &in) != KOF_CA_NONE;
	}
	kof_ca_text_free(&t);
	return n;
}

/* ---- added beyond the owner's list -------------------------------------------------------------------- */

uint32_t kofw_ca_st_windows_load(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_U, WS_VALUE, KOF_ATT_RUN_KEY, NT "\\Windows", "Load" },
		{ WH_U, WS_VALUE, KOF_ATT_RUN_KEY, NT "\\Windows", "Run" },
	};

	return wca_spec(rq, "kofw_ca_st_windows_load", s, 2);
}

uint32_t kofw_ca_st_safeboot(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_VALUE, KOF_ATT_SAFEBOOT, CCS "\\Control\\SafeBoot", "AlternateShell" },
	};

	return wca_spec(rq, "kofw_ca_st_safeboot", s, 1);
}

uint32_t kofw_ca_st_server_plugin(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_VALUE, KOF_ATT_SERVER_PLUGIN, CCS "\\Services\\DNS\\Parameters", "ServerLevelPluginDll" },
	};

	return wca_spec(rq, "kofw_ca_st_server_plugin", s, 1);
}

uint32_t kofw_ca_st_app_paths(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M | WH_U, WS_SUB_VALUE, KOF_ATT_RUN_KEY, CV "\\App Paths", "" },
	};

	return wca_spec(rq, "kofw_ca_st_app_paths", s, 1);
}

/* ---- all of them --------------------------------------------------------------------------------------- */

uint32_t kofw_ca_startup(const struct kofw_ca_req *rq)
{
	uint32_t (*const fns[])(const struct kofw_ca_req *) = {
		kofw_ca_st_run_keys, kofw_ca_st_runonceex, kofw_ca_st_startup_folders,
		kofw_ca_st_startup_approved,   /* after the two it switches */
		kofw_ca_st_services, kofw_ca_st_tasks_xml,
		kofw_ca_st_task_cache,         /* after the XML: the two sources are compared */
		kofw_ca_st_wmi, kofw_ca_st_winlogon, kofw_ca_st_appinit, kofw_ca_st_appcert, kofw_ca_st_ifeo,
		kofw_ca_st_lsa, kofw_ca_st_print, kofw_ca_st_netsh, kofw_ca_st_time_providers, kofw_ca_st_winsock,
		kofw_ca_st_known_dlls, kofw_ca_st_session_manager, kofw_ca_st_active_setup, kofw_ca_st_shell_ext,
		kofw_ca_st_bho, kofw_ca_st_browser_ext, kofw_ca_st_native_messaging, kofw_ca_st_office,
		kofw_ca_st_com_hijack, kofw_ca_st_file_assoc, kofw_ca_st_logon_scripts, kofw_ca_st_screensaver,
		kofw_ca_st_terminal_server, kofw_ca_st_cmd_autorun, kofw_ca_st_ps_profiles,
		kofw_ca_st_accessibility, kofw_ca_st_bcd, kofw_ca_st_iis_modules, kofw_ca_st_windows_load,
		kofw_ca_st_safeboot, kofw_ca_st_server_plugin, kofw_ca_st_app_paths,
	};
	uint32_t n = 0;
	size_t i;

	/* One mechanism is an item: its rows are written when it ends, and a stop is seen between two of them. */
	for (i = 0; i < sizeof fns / sizeof fns[0]; i++) {
		if (kof_ca_stopped(rq->m)) {
			kof_ca_gap(rq->m, "startup", "mechanism", KOF_CA_GAP_STOPPED, (uint64_t)(sizeof fns / sizeof fns[0] - i),
				   "mechanisms not read");
			break;
		}
		n += fns[i](rq);
		kof_ca_flush(rq->m);
	}
	return n;
}
