/*
 * wca_src_win.c - the REAL source of the Windows CA collectors (wca.h): the registry, the filesystem and WMI
 * through the Win32 API. Windows only, like the rest of grille's API code; the collectors themselves are
 * host-pure and are tested on Linux against a fake source (tests/unit/ca_win.c).
 *
 * THE USERS WHO ARE NOT LOGGED ON. Every profile listed under ProfileList is a hive: when HKEY_USERS\<sid>
 * is there (the user is logged on, or a service account), it is read live; when it is not, the profile's
 * NTUSER.DAT (and AppData\Local\Microsoft\Windows\UsrClass.dat) is loaded privately with RegLoadAppKey, which
 * needs no privilege beyond reading the file and does not show the hive to anyone else. A hive that neither
 * way opens (the file is locked by a session this API cannot see, or access is denied) is a gap row.
 * TODO(owner): an offline regf parser in the engine would read a locked or a copied hive; not needed while
 * RegLoadAppKey reads what is not locked.
 *
 * NOT RUN ON A WINDOWS HOST IN PHASE 1: compiled with the cross compiler only (report of CA phase 1).
 */
#ifdef _WIN32

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wca.h"

#define WSRC_HIVES 128

struct wsrc_hive {
	struct kofw_ca_hive pub;
	HKEY  root;
	int   loaded;           /* RegLoadAppKey: closed with RegCloseKey, unloaded with it */
	char  sid[192], user[192], profile[MAX_PATH * 3], how[16];
};

struct wsrc {
	struct kofw_ca_src api;
	struct wsrc_hive   h[WSRC_HIVES];
	uint32_t           n;
	struct kof_ca_model *m;
};

static int to_w(const char *s, WCHAR *out, int cap)
{
	return MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap) > 0;
}

static void to_u8(const WCHAR *w, int wn, char *out, size_t cap)
{
	int n = WideCharToMultiByte(CP_UTF8, 0, w, wn, out, (int)cap - 1, NULL, NULL);

	out[n > 0 ? (size_t)n < cap ? (size_t)n : cap - 1 : 0] = 0;
}

static int64_t ft_ns(const FILETIME *f)
{
	uint64_t v = ((uint64_t)f->dwHighDateTime << 32) | f->dwLowDateTime;

	if (!v)
		return 0;
	/* 100 ns ticks since 1601 to ns since 1970. */
	return (int64_t)(v - 116444736000000000ULL) * 100;
}

static struct wsrc_hive *hive_of(struct wsrc *s, uint32_t id)
{
	return id < s->n ? &s->h[id] : NULL;
}

static int open_key(struct wsrc *s, uint32_t hive, const char *key, HKEY *out)
{
	struct wsrc_hive *h = hive_of(s, hive);
	WCHAR wk[2048];
	LONG r;

	if (!h || !to_w(key, wk, 2048))
		return KOFW_CA_EIO;
	r = RegOpenKeyExW(h->root, wk, 0, KEY_READ | KEY_WOW64_64KEY, out);
	if (r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND)
		return KOFW_CA_ENOENT;
	if (r == ERROR_ACCESS_DENIED)
		return KOFW_CA_EPERM;
	return r == ERROR_SUCCESS ? KOFW_CA_OK : KOFW_CA_EIO;
}

static uint32_t w_hives(void *self, struct kofw_ca_hive *out, uint32_t cap)
{
	struct wsrc *s = self;
	uint32_t i;

	for (i = 0; i < s->n && i < cap; i++)
		out[i] = s->h[i].pub;
	return i;
}

static int w_values(void *self, uint32_t hive, const char *key, kofw_ca_val_fn fn, void *u, int64_t *lw)
{
	struct wsrc *s = self;
	HKEY k;
	DWORD i, nv = 0, maxn = 0, maxd = 0;
	FILETIME ft;
	WCHAR *name;
	BYTE *data;
	char *u8, *nm8;
	int st = open_key(s, hive, key, &k);

	if (st)
		return st;
	if (RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &nv, &maxn, &maxd, NULL, &ft) != ERROR_SUCCESS) {
		RegCloseKey(k);
		return KOFW_CA_EIO;
	}
	if (lw)
		*lw = ft_ns(&ft);
	name = malloc(((size_t)maxn + 2) * sizeof *name);
	data = malloc((size_t)maxd + 4);
	u8 = malloc((size_t)maxd * 2 + 8);
	nm8 = malloc((size_t)maxn * 4 + 8);
	if (!name || !data || !u8 || !nm8) {
		free(name); free(data); free(u8); free(nm8);
		RegCloseKey(k);
		return KOFW_CA_EIO;
	}
	for (i = 0; i < nv; i++) {
		DWORD nl = maxn + 1, dl = maxd, type = 0;
		struct kofw_ca_val v;

		if (RegEnumValueW(k, i, name, &nl, NULL, &type, data, &dl) != ERROR_SUCCESS)
			continue;
		to_u8(name, (int)nl, nm8, (size_t)maxn * 4 + 8);
		v.name = nm8;
		v.type = type;
		if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
			/* UTF-16 to UTF-8, the NULs between MULTI_SZ strings kept. */
			int n = WideCharToMultiByte(CP_UTF8, 0, (const WCHAR *)data, (int)(dl / 2), u8,
						    (int)maxd * 2 + 4, NULL, NULL);

			if (n < 0)
				n = 0;
			u8[n] = 0;
			u8[n + 1] = 0;
			v.data = (const uint8_t *)u8;
			v.len = (uint32_t)n;
		} else {
			v.data = data;
			v.len = dl;
		}
		if (!fn(u, &v))
			break;
	}
	free(name); free(data); free(u8); free(nm8);
	RegCloseKey(k);
	return KOFW_CA_OK;
}

static int w_subkeys(void *self, uint32_t hive, const char *key, kofw_ca_name_fn fn, void *u)
{
	struct wsrc *s = self;
	HKEY k;
	DWORD i;
	WCHAR name[256];
	char n8[1024];
	int st = open_key(s, hive, key, &k);

	if (st)
		return st;
	for (i = 0;; i++) {
		DWORD nl = 256;
		LONG r = RegEnumKeyExW(k, i, name, &nl, NULL, NULL, NULL, NULL);

		if (r != ERROR_SUCCESS)
			break;
		to_u8(name, (int)nl, n8, sizeof n8);
		if (!fn(u, n8))
			break;
	}
	RegCloseKey(k);
	return KOFW_CA_OK;
}

static int w_list_dir(void *self, const char *dir, kofw_ca_dirent_fn fn, void *u)
{
	WCHAR wd[MAX_PATH * 4];
	char pat[MAX_PATH * 4], n8[MAX_PATH * 4];
	WIN32_FIND_DATAW fd;
	HANDLE f;

	(void)self;
	snprintf(pat, sizeof pat, "%s\\*", dir);
	if (!to_w(pat, wd, MAX_PATH * 4))
		return KOFW_CA_EIO;
	f = FindFirstFileExW(wd, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
	if (f == INVALID_HANDLE_VALUE)
		return GetLastError() == ERROR_ACCESS_DENIED ? KOFW_CA_EPERM : KOFW_CA_ENOENT;
	do {
		struct kofw_ca_dirent e;

		to_u8(fd.cFileName, -1, n8, sizeof n8);
		memset(&e, 0, sizeof e);
		e.name = n8;
		e.attr = fd.dwFileAttributes;
		e.size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
		e.ctime_ns = ft_ns(&fd.ftCreationTime);
		e.atime_ns = ft_ns(&fd.ftLastAccessTime);
		e.mtime_ns = ft_ns(&fd.ftLastWriteTime);
		e.owner_sid = "";
		if (!fn(u, &e))
			break;
	} while (FindNextFileW(f, &fd));
	FindClose(f);
	return KOFW_CA_OK;
}

static int w_read_file(void *self, const char *path, uint64_t cap, struct kof_ca_text *out)
{
	WCHAR wp[MAX_PATH * 4];
	HANDLE f;
	DWORD got = 0;

	(void)self;
	memset(out, 0, sizeof *out);
	if (!to_w(path, wp, MAX_PATH * 4))
		return KOFW_CA_EIO;
	f = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
			OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
	if (f == INVALID_HANDLE_VALUE)
		return GetLastError() == ERROR_ACCESS_DENIED ? KOFW_CA_EPERM : KOFW_CA_ENOENT;
	if (cap > 64u * 1024u * 1024u)
		cap = 64u * 1024u * 1024u;
	out->p = malloc((size_t)cap + 1);
	if (!out->p) {
		CloseHandle(f);
		return KOFW_CA_EIO;
	}
	if (!ReadFile(f, out->p, (DWORD)cap, &got, NULL))
		got = 0;
	out->p[got] = 0;
	out->n = got;
	{
		LARGE_INTEGER sz;

		if (GetFileSizeEx(f, &sz) && (uint64_t)sz.QuadPart > cap)
			out->truncated = 1;
	}
	CloseHandle(f);
	return KOFW_CA_OK;
}

static int w_stat(void *self, const char *path, struct kofw_ca_dirent *out)
{
	WCHAR wp[MAX_PATH * 4];
	WIN32_FILE_ATTRIBUTE_DATA a;

	(void)self;
	memset(out, 0, sizeof *out);
	if (!to_w(path, wp, MAX_PATH * 4) || !GetFileAttributesExW(wp, GetFileExInfoStandard, &a))
		return GetLastError() == ERROR_ACCESS_DENIED ? KOFW_CA_EPERM : KOFW_CA_ENOENT;
	out->name = "";
	out->attr = a.dwFileAttributes;
	out->size = ((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
	out->ctime_ns = ft_ns(&a.ftCreationTime);
	out->atime_ns = ft_ns(&a.ftLastAccessTime);
	out->mtime_ns = ft_ns(&a.ftLastWriteTime);
	out->owner_sid = "";
	return KOFW_CA_OK;
}

/* The user's own folders first (their profile, not the collector's), then the process environment. */
static int w_expand(void *self, uint32_t hive, const char *in, char *out, size_t cap)
{
	struct wsrc *s = self;
	struct wsrc_hive *h = hive_of(s, hive);
	char tmp[4096];
	WCHAR wi[4096], wo[8192];
	const char *p;
	size_t k = 0;

	for (p = in; *p && k + 1 < sizeof tmp; ) {
		const char *rep = NULL;
		size_t skip = 0;

		if (h && h->pub.kind != KOFW_CA_HIVE_MACHINE && h->profile[0]) {
			if (!_strnicmp(p, "%USERPROFILE%", 13)) {
				rep = h->profile;
				skip = 13;
			} else if (!_strnicmp(p, "%APPDATA%", 9)) {
				snprintf(tmp + k, sizeof tmp - k, "%s\\AppData\\Roaming", h->profile);
				k += strlen(tmp + k);
				p += 9;
				continue;
			} else if (!_strnicmp(p, "%LOCALAPPDATA%", 14)) {
				snprintf(tmp + k, sizeof tmp - k, "%s\\AppData\\Local", h->profile);
				k += strlen(tmp + k);
				p += 14;
				continue;
			}
		}
		if (rep) {
			k += (size_t)snprintf(tmp + k, sizeof tmp - k, "%s", rep);
			p += skip;
			continue;
		}
		tmp[k++] = *p++;
	}
	tmp[k] = 0;
	if (!to_w(tmp, wi, 4096) || !ExpandEnvironmentStringsW(wi, wo, 8192))
		return -1;
	to_u8(wo, -1, out, cap);
	return 0;
}

/* ---- WMI: root\subscription bindings, each with its filter and consumer --------------------------------- */

static void bstr_prop(IWbemClassObject *o, const WCHAR *name, char *out, size_t cap)
{
	VARIANT v;

	out[0] = 0;
	VariantInit(&v);
	if (SUCCEEDED(IWbemClassObject_Get(o, name, 0, &v, NULL, NULL)) && v.vt == VT_BSTR && v.bstrVal)
		to_u8(v.bstrVal, -1, out, cap);
	VariantClear(&v);
}

static int w_wmi(void *self, kofw_ca_wmi_fn fn, void *u)
{
	IWbemLocator *loc = NULL;
	IWbemServices *svc = NULL;
	IEnumWbemClassObject *en = NULL;
	BSTR ns = NULL, lang = NULL, q = NULL;
	HRESULT hr;
	int inited;

	(void)self;
	hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
	inited = SUCCEEDED(hr);
	(void)CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL,
				   EOAC_NONE, NULL);
	hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
	if (FAILED(hr))
		goto fail;
	ns = SysAllocString(L"ROOT\\subscription");
	hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
	if (FAILED(hr))
		goto fail;
	(void)CoSetProxyBlanket((IUnknown *)svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL,
				RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
	lang = SysAllocString(L"WQL");
	q = SysAllocString(L"SELECT * FROM __FilterToConsumerBinding");
	hr = IWbemServices_ExecQuery(svc, lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
	if (FAILED(hr))
		goto fail;
	for (;;) {
		IWbemClassObject *b = NULL, *fo = NULL, *co = NULL;
		ULONG got = 0;
		char filter[1024], consumer[1024], query[2048] = "", cls[256] = "", cmd[4096] = "";
		WCHAR wp[1024];
		struct kofw_ca_wmi w;

		if (FAILED(IEnumWbemClassObject_Next(en, (LONG)WBEM_INFINITE, 1, &b, &got)) || !got)
			break;
		bstr_prop(b, L"Filter", filter, sizeof filter);
		bstr_prop(b, L"Consumer", consumer, sizeof consumer);
		if (to_w(filter, wp, 1024)) {
			BSTR p = SysAllocString(wp);

			if (SUCCEEDED(IWbemServices_GetObject(svc, p, 0, NULL, &fo, NULL)))
				bstr_prop(fo, L"Query", query, sizeof query);
			SysFreeString(p);
		}
		if (to_w(consumer, wp, 1024)) {
			BSTR p = SysAllocString(wp);

			if (SUCCEEDED(IWbemServices_GetObject(svc, p, 0, NULL, &co, NULL))) {
				bstr_prop(co, L"__CLASS", cls, sizeof cls);
				bstr_prop(co, L"CommandLineTemplate", cmd, sizeof cmd);
				if (!cmd[0])
					bstr_prop(co, L"ScriptFileName", cmd, sizeof cmd);
				if (!cmd[0])
					bstr_prop(co, L"ScriptText", cmd, sizeof cmd);
			}
			SysFreeString(p);
		}
		w.ns = "root\\subscription";
		w.filter = filter;
		w.query = query;
		w.consumer = consumer;
		w.consumer_class = cls;
		w.command = cmd;
		(void)fn(u, &w);
		if (fo)
			IWbemClassObject_Release(fo);
		if (co)
			IWbemClassObject_Release(co);
		IWbemClassObject_Release(b);
	}
	IEnumWbemClassObject_Release(en);
	IWbemServices_Release(svc);
	IWbemLocator_Release(loc);
	SysFreeString(ns);
	SysFreeString(lang);
	SysFreeString(q);
	if (inited)
		CoUninitialize();
	return KOFW_CA_OK;
fail:
	if (en)
		IEnumWbemClassObject_Release(en);
	if (svc)
		IWbemServices_Release(svc);
	if (loc)
		IWbemLocator_Release(loc);
	SysFreeString(ns);
	SysFreeString(lang);
	SysFreeString(q);
	if (inited)
		CoUninitialize();
	return hr == (HRESULT)WBEM_E_ACCESS_DENIED || hr == E_ACCESSDENIED ? KOFW_CA_EPERM : KOFW_CA_EIO;
}

/* ---- the hives: the machine, then every profile ---------------------------------------------------- */

static struct wsrc_hive *hive_add(struct wsrc *s, uint8_t kind)
{
	struct wsrc_hive *h;

	if (s->n >= WSRC_HIVES)
		return NULL;
	h = &s->h[s->n];
	memset(h, 0, sizeof *h);
	h->pub.id = s->n;
	h->pub.kind = kind;
	h->pub.sid = h->sid;
	h->pub.user = h->user;
	h->pub.profile = h->profile;
	h->pub.how = h->how;
	s->n++;
	return h;
}

static int open_user(const char *sid, const char *suffix, const char *file, HKEY *out, char *how)
{
	WCHAR w[1024];
	char path[1024];

	snprintf(path, sizeof path, "%s%s", sid, suffix);
	if (to_w(path, w, 1024) && RegOpenKeyExW(HKEY_USERS, w, 0, KEY_READ, out) == ERROR_SUCCESS) {
		strcpy(how, "live");
		return 1;
	}
	if (to_w(file, w, 1024) && RegLoadAppKeyW(w, out, KEY_READ, 0, 0) == ERROR_SUCCESS) {
		strcpy(how, "loaded");
		return 2;
	}
	return 0;
}

static void hives_build(struct wsrc *s)
{
	struct wsrc_hive *m = hive_add(s, KOFW_CA_HIVE_MACHINE);
	HKEY pl;
	DWORD i;

	if (m) {
		m->root = HKEY_LOCAL_MACHINE;
		strcpy(m->how, "live");
	}
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0,
			  KEY_READ, &pl) != ERROR_SUCCESS) {
		kof_ca_gap(s->m, "registry", "ProfileList", KOF_CA_GAP_EPERM, 1, "no user hive read");
		return;
	}
	for (i = 0;; i++) {
		WCHAR name[256], prof[MAX_PATH * 2];
		DWORD nl = 256, pl2 = sizeof prof, type = 0;
		HKEY pk;
		char sid[192], profile[MAX_PATH * 3], file[MAX_PATH * 4], how[16];
		struct wsrc_hive *h;
		HKEY root;
		int r;

		if (RegEnumKeyExW(pl, i, name, &nl, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
			break;
		to_u8(name, (int)nl, sid, sizeof sid);
		if (RegOpenKeyExW(pl, name, 0, KEY_READ, &pk) != ERROR_SUCCESS)
			continue;
		if (RegQueryValueExW(pk, L"ProfileImagePath", NULL, &type, (BYTE *)prof, &pl2) != ERROR_SUCCESS) {
			RegCloseKey(pk);
			continue;
		}
		RegCloseKey(pk);
		{
			WCHAR ex[MAX_PATH * 2];

			ExpandEnvironmentStringsW(prof, ex, MAX_PATH * 2);
			to_u8(ex, -1, profile, sizeof profile);
		}
		snprintf(file, sizeof file, "%s\\NTUSER.DAT", profile);
		r = open_user(sid, "", file, &root, how);
		if (!r) {
			kof_ca_gap(s->m, "registry", file, KOF_CA_GAP_EPERM, 1, "user hive not opened");
		} else if ((h = hive_add(s, KOFW_CA_HIVE_USER)) != NULL) {
			h->root = root;
			h->loaded = r == 2;
			snprintf(h->sid, sizeof h->sid, "%s", sid);
			snprintf(h->profile, sizeof h->profile, "%s", profile);
			snprintf(h->user, sizeof h->user, "%s", kof_ca_basename(profile));
			snprintf(h->how, sizeof h->how, "%s", how);
		}
		snprintf(file, sizeof file, "%s\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat", profile);
		r = open_user(sid, "_Classes", file, &root, how);
		if (r && (h = hive_add(s, KOFW_CA_HIVE_CLASSES)) != NULL) {
			h->root = root;
			h->loaded = r == 2;
			snprintf(h->sid, sizeof h->sid, "%s", sid);
			snprintf(h->profile, sizeof h->profile, "%s", profile);
			snprintf(h->user, sizeof h->user, "%s", kof_ca_basename(profile));
			snprintf(h->how, sizeof h->how, "%s", how);
		}
	}
	RegCloseKey(pl);
}

static void wsrc_close(struct wsrc *s)
{
	uint32_t i;

	for (i = 0; i < s->n; i++)
		if (s->h[i].root && s->h[i].root != HKEY_LOCAL_MACHINE)
			RegCloseKey(s->h[i].root);
	free(s);
}

/* The real source and the collect stage of the Windows platform table, in one call. */
int kofw_ca_collect_native(const struct kof_ca_collect_req *rq, struct kof_ca_collect_res *res)
{
	struct wsrc *s = calloc(1, sizeof *s);
	int r;

	if (!s)
		return -1;
	s->m = rq->m;
	s->api.self = s;
	s->api.hives = w_hives;
	s->api.values = w_values;
	s->api.subkeys = w_subkeys;
	s->api.list_dir = w_list_dir;
	s->api.read_file = w_read_file;
	s->api.stat = w_stat;
	s->api.expand = w_expand;
	s->api.wmi = w_wmi;
	hives_build(s);
	r = kofw_ca_collect_src(rq, &s->api, res);
	wsrc_close(s);
	return r;
}

/* One file's metadata through the real source (the platform table's stat_file). */
int kofw_ca_stat_native(struct kof_ca_model *m, const struct kof_ca_roots *roots, uint32_t file)
{
	struct kofw_ca_src api;
	struct kofw_ca_req rq;

	(void)roots;
	memset(&api, 0, sizeof api);
	api.stat = w_stat;
	rq.m = m;
	rq.src = &api;
	rq.skip = NULL;
	return kofw_ca_stat_file(&rq, file);
}

#endif /* _WIN32 */
