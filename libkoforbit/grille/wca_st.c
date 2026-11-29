/*
 * wca_st.c - Windows startup collectors of CA, first half, and the helpers they share (wca_int.h).
 *
 * WHERE TO LOOK IS THE MECHANISM'S DEFINITION: the keys and folders Windows reads at boot, at logon or when
 * a program starts. Every entry found there is a row; whether it is anomalous is decided later from
 * invariants and this host's own distribution (ca_anom.h), never from a list of names here.
 *
 * Host-pure: everything goes through struct kofw_ca_src, so these run on Linux against the fake source.
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wca.h"
#include "wca_int.h"
#include "kofevt.h"

/* ---- the source's answers as lists ----------------------------------------------------------------- */

void wca_hives(const struct kofw_ca_req *rq, struct whives *out)
{
	memset(out, 0, sizeof *out);
	if (rq->src && rq->src->hives)
		out->n = rq->src->hives(rq->src->self, out->h, WCA_MAX_HIVES);
	if (out->n > WCA_MAX_HIVES)
		out->n = WCA_MAX_HIVES;
}

const struct kofw_ca_hive *wca_machine(const struct whives *hv)
{
	uint32_t i;

	for (i = 0; i < hv->n; i++)
		if (hv->h[i].kind == KOFW_CA_HIVE_MACHINE)
			return &hv->h[i];
	return NULL;
}

static int ieq(const char *a, const char *b)
{
	for (; *a && *b; a++, b++) {
		char x = *a, y = *b;

		if (x >= 'A' && x <= 'Z')
			x = (char)(x - 'A' + 'a');
		if (y >= 'A' && y <= 'Z')
			y = (char)(y - 'A' + 'a');
		if (x != y)
			return 0;
	}
	return *a == *b;
}

static int val_cb(void *u, const struct kofw_ca_val *v)
{
	struct wvals *o = u;
	struct wval *w;

	if (o->n == o->cap) {
		uint32_t nc = o->cap ? o->cap * 2u : 16u;
		struct wval *nv = realloc(o->v, (size_t)nc * sizeof *nv);

		if (!nv)
			return 0;
		o->v = nv;
		o->cap = nc;
	}
	w = &o->v[o->n];
	w->name = strdup(v->name ? v->name : "");
	w->data = malloc((size_t)v->len + 2);
	if (!w->name || !w->data) {
		free(w->name);
		free(w->data);
		return 0;
	}
	if (v->len)
		memcpy(w->data, v->data, v->len);
	/* Two NULs past the end: a string that the source did not terminate still reads as one. */
	w->data[v->len] = 0;
	w->data[v->len + 1] = 0;
	w->type = v->type;
	w->len = v->len;
	o->n++;
	return 1;
}

int wca_values(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *key, struct wvals *out)
{
	memset(out, 0, sizeof *out);
	if (!h || !rq->src->values)
		return out->st = KOFW_CA_ENOENT;
	out->st = rq->src->values(rq->src->self, h->id, key, val_cb, out, &out->lw);
	if (out->st == KOFW_CA_EPERM || out->st == KOFW_CA_EIO) {
		char loc[WCA_PATH];

		wca_loc(h, key, loc, sizeof loc);
		kof_ca_gap(rq->m, "registry", loc, out->st == KOFW_CA_EPERM ? KOF_CA_GAP_EPERM : KOF_CA_GAP_ERROR, 1, "");
	}
	return out->st;
}

void wca_vals_free(struct wvals *v)
{
	uint32_t i;

	for (i = 0; i < v->n; i++) {
		free(v->v[i].name);
		free(v->v[i].data);
	}
	free(v->v);
	memset(v, 0, sizeof *v);
}

const struct wval *wca_find(const struct wvals *v, const char *name)
{
	uint32_t i;

	for (i = 0; i < v->n; i++)
		if (ieq(v->v[i].name, name))
			return &v->v[i];
	return NULL;
}

static int name_cb(void *u, const char *name)
{
	struct wnames *o = u;
	char *d;

	if (o->cnt == o->cap) {
		uint32_t nc = o->cap ? o->cap * 2u : 16u;
		char **nv = realloc(o->n, (size_t)nc * sizeof *nv);

		if (!nv)
			return 0;
		o->n = nv;
		o->cap = nc;
	}
	d = strdup(name ? name : "");
	if (!d)
		return 0;
	o->n[o->cnt++] = d;
	return 1;
}

int wca_subkeys(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *key, struct wnames *out)
{
	int st;

	memset(out, 0, sizeof *out);
	if (!h || !rq->src->subkeys)
		return KOFW_CA_ENOENT;
	st = rq->src->subkeys(rq->src->self, h->id, key, name_cb, out);
	if (st == KOFW_CA_EPERM || st == KOFW_CA_EIO) {
		char loc[WCA_PATH];

		wca_loc(h, key, loc, sizeof loc);
		kof_ca_gap(rq->m, "registry", loc, st == KOFW_CA_EPERM ? KOF_CA_GAP_EPERM : KOF_CA_GAP_ERROR, 1, "");
	}
	return st;
}

void wca_names_free(struct wnames *n)
{
	uint32_t i;

	for (i = 0; i < n->cnt; i++)
		free(n->n[i]);
	free(n->n);
	memset(n, 0, sizeof *n);
}

static uint32_t rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

size_t wca_val_text(const struct wval *v, char *out, size_t cap)
{
	size_t k = 0;
	uint32_t i;

	if (!cap)
		return 0;
	out[0] = 0;
	switch (v->type) {
	case KOFW_CA_SZ:
	case KOFW_CA_EXPAND_SZ:
		return kof_ca_copy(out, cap, (const char *)v->data, strnlen((const char *)v->data, v->len));
	case KOFW_CA_MULTI_SZ:
		for (i = 0; i < v->len && v->data[i]; ) {
			size_t sl = strnlen((const char *)v->data + i, v->len - i);

			if (k && k + 1 < cap)
				out[k++] = '|';
			k += kof_ca_copy(out + k, cap - k, (const char *)v->data + i, sl);
			i += (uint32_t)sl + 1u;
		}
		return k;
	case KOFW_CA_DWORD:
		if (v->len >= 4)
			return (size_t)snprintf(out, cap, "%u", (unsigned)rd32(v->data));
		return 0;
	case KOFW_CA_QWORD:
		if (v->len >= 8)
			return (size_t)snprintf(out, cap, "%llu",
						(unsigned long long)rd32(v->data) |
						((unsigned long long)rd32(v->data + 4) << 32));
		return 0;
	default:
		for (i = 0; i < v->len && i < 64 && k + 3 < cap; i++)
			k += (size_t)snprintf(out + k, cap - k, "%02x", v->data[i]);
		if (v->len > 64 && k + 4 < cap)
			k += (size_t)snprintf(out + k, cap - k, "...");
		return k;
	}
}

size_t wca_keycat(char *out, size_t cap, const char *a, const char *b)
{
	size_t an = strlen(a), bn = strlen(b);

	if (!cap)
		return 0;
	if (an + 1 + bn + 1 > cap) {
		out[0] = 0;
		return 0;
	}
	/* `out` may be `a` (a key grown in place): move, and write nothing before the move. */
	memmove(out, a, an);
	out[an] = '\\';
	memmove(out + an + 1, b, bn + 1);
	return an + 1 + bn;
}

size_t wca_loc(const struct kofw_ca_hive *h, const char *key, char *out, size_t cap)
{
	int n;

	if (!h)
		n = snprintf(out, cap, "%s", key);
	else if (h->kind == KOFW_CA_HIVE_MACHINE)
		n = snprintf(out, cap, "HKLM\\%s", key);
	else if (h->kind == KOFW_CA_HIVE_CLASSES)
		n = snprintf(out, cap, "HKU\\%s_Classes\\%s", h->sid, key);
	else
		n = snprintf(out, cap, "HKU\\%s\\%s", h->sid, key);
	return n < 0 ? 0 : (size_t)n;
}

void wca_expand(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *in, char *out, size_t cap)
{
	if (!rq->src->expand || rq->src->expand(rq->src->self, h ? h->id : 0, in, out, cap) != 0)
		kof_ca_copy(out, cap, in, strlen(in));
}

uint32_t wca_row(const struct kofw_ca_req *rq, const struct wca_row_in *in)
{
	struct kof_ca_persist_in p;
	char loc[WCA_PATH], cmd[WCA_PATH];
	uint32_t flags = in->flags;

	memset(&p, 0, sizeof p);
	if (in->location)
		kof_ca_copy(loc, sizeof loc, in->location, strlen(in->location));
	else
		wca_loc(in->h, in->key ? in->key : "", loc, sizeof loc);
	if (in->cmd)
		kof_ca_copy(cmd, sizeof cmd, in->cmd, strlen(in->cmd));
	else if (in->raw && in->raw[0])
		wca_expand(rq, in->h, in->raw, cmd, sizeof cmd);
	else
		cmd[0] = 0;
	if (in->h && in->h->kind != KOFW_CA_HIVE_MACHINE)
		flags |= KOF_CA_PER_USER_SCOPE;
	if (in->key && (strstr(in->key, "Wow6432Node") || strstr(in->key, "WOW6432Node")))
		flags |= KOF_CA_PER_WOW64;
	p.att = in->att;
	p.flags = flags;
	p.source = in->source ? in->source : KOF_CA_SRC_REGISTRY;
	p.mech = in->mech;
	p.location = loc;
	p.name = in->name ? in->name : "";
	p.raw = in->raw ? in->raw : "";
	p.cmdline = cmd;
	p.target = in->target ? in->target : "";
	p.user = in->h ? in->h->user : "";
	p.changed_ns = in->lw;
	p.cfg_file = in->location ? kof_ca_file_of(rq->m, in->location, in->mech) : KOF_CA_NONE;
	return kof_ca_persist_add(rq->m, &p);
}

static int hive_wanted(const struct kofw_ca_hive *h, uint8_t mask)
{
	return (h->kind == KOFW_CA_HIVE_MACHINE && (mask & WH_M)) ||
	       (h->kind == KOFW_CA_HIVE_USER && (mask & WH_U)) ||
	       (h->kind == KOFW_CA_HIVE_CLASSES && (mask & WH_C));
}

static uint32_t value_rows(const struct kofw_ca_req *rq, const struct kofw_ca_hive *h, const char *mech,
			   uint16_t att, const char *key, const struct wvals *v, const char *only, int multi)
{
	uint32_t i, n = 0;

	for (i = 0; i < v->n; i++) {
		const struct wval *w = &v->v[i];
		struct wca_row_in in;
		char raw[WCA_PATH];

		if (only && !ieq(w->name, only))
			continue;
		memset(&in, 0, sizeof in);
		in.h = h;
		in.att = att;
		in.mech = mech;
		in.key = key;
		in.name = w->name;
		in.lw = v->lw;
		if (multi && w->type == KOFW_CA_MULTI_SZ) {
			uint32_t k;

			for (k = 0; k < w->len && w->data[k]; ) {
				size_t sl = strnlen((const char *)w->data + k, w->len - k);

				kof_ca_copy(raw, sizeof raw, (const char *)w->data + k, sl);
				in.raw = raw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
				k += (uint32_t)sl + 1u;
			}
			continue;
		}
		wca_val_text(w, raw, sizeof raw);
		in.raw = raw;
		/* A value that is not text (a number, bytes) is a setting, not a command. */
		if (w->type != KOFW_CA_SZ && w->type != KOFW_CA_EXPAND_SZ && w->type != KOFW_CA_MULTI_SZ)
			in.cmd = "";
		n += wca_row(rq, &in) != KOF_CA_NONE;
	}
	return n;
}

uint32_t wca_spec(const struct kofw_ca_req *rq, const char *mech, const struct wspec *s, size_t ns)
{
	struct whives hv;
	uint32_t n = 0, i, k;
	size_t j;

	wca_hives(rq, &hv);
	for (j = 0; j < ns; j++) {
		for (i = 0; i < hv.n; i++) {
			const struct kofw_ca_hive *h = &hv.h[i];

			if (!hive_wanted(h, s[j].hives))
				continue;
			if (s[j].mode == WS_SUB_VALUE || s[j].mode == WS_SUB_ALL) {
				struct wnames sk;

				if (wca_subkeys(rq, h, s[j].key, &sk) != 0) {
					wca_names_free(&sk);
					continue;
				}
				for (k = 0; k < sk.cnt; k++) {
					char key[WCA_PATH];
					struct wvals v;

					(void)wca_keycat(key, sizeof key, s[j].key, sk.n[k]);
					if (wca_values(rq, h, key, &v) == 0)
						n += value_rows(rq, h, mech, s[j].att, key, &v,
								s[j].mode == WS_SUB_VALUE ? s[j].value : NULL, 0);
					wca_vals_free(&v);
				}
				wca_names_free(&sk);
			} else {
				struct wvals v;

				if (wca_values(rq, h, s[j].key, &v) == 0)
					n += value_rows(rq, h, mech, s[j].att, s[j].key, &v,
							s[j].mode == WS_ALL ? NULL : s[j].value, s[j].mode == WS_MULTI);
				wca_vals_free(&v);
			}
		}
	}
	return n;
}

int wca_clsid_server(const struct kofw_ca_req *rq, const struct whives *hv, const struct kofw_ca_hive *user,
		     const char *clsid, char *out, size_t cap)
{
	static const char *const srv[] = { "InprocServer32", "LocalServer32" };
	const struct kofw_ca_hive *m = wca_machine(hv);
	uint32_t i;
	size_t k;

	out[0] = 0;
	for (k = 0; k < 2; k++) {
		/* The user's classes hive, then the machine's: the order COM resolves a CLSID in. */
		for (i = 0; i < hv->n; i++) {
			const struct kofw_ca_hive *h = &hv->h[i];
			char key[WCA_PATH];
			struct wvals v;
			const struct wval *d;

			if (h->kind != KOFW_CA_HIVE_CLASSES || !user || strcmp(h->sid, user->sid))
				continue;
			snprintf(key, sizeof key, "CLSID\\%s\\%s", clsid, srv[k]);
			if (wca_values(rq, h, key, &v) == 0 && (d = wca_find(&v, "")) != NULL) {
				char raw[WCA_PATH];

				wca_val_text(d, raw, sizeof raw);
				wca_expand(rq, h, raw, out, cap);
				wca_vals_free(&v);
				return 1;
			}
			wca_vals_free(&v);
		}
		if (m) {
			char key[WCA_PATH];
			struct wvals v;
			const struct wval *d;

			snprintf(key, sizeof key, "SOFTWARE\\Classes\\CLSID\\%s\\%s", clsid, srv[k]);
			if (wca_values(rq, m, key, &v) == 0 && (d = wca_find(&v, "")) != NULL) {
				char raw[WCA_PATH];

				wca_val_text(d, raw, sizeof raw);
				wca_expand(rq, m, raw, out, cap);
				wca_vals_free(&v);
				return 1;
			}
			wca_vals_free(&v);
		}
	}
	return 0;
}

struct files_walk {
	const struct kofw_ca_req *rq;
	const char *dir;
	struct wnames sub;
	wca_file_fn fn;
	void *u;
	int deep;
};

static int dirent_cb(void *u, const struct kofw_ca_dirent *e)
{
	struct files_walk *w = u;
	char p[WCA_PATH];

	if (!e->name || !strcmp(e->name, ".") || !strcmp(e->name, ".."))
		return 1;
	if (snprintf(p, sizeof p, "%s\\%s", w->dir, e->name) >= (int)sizeof p)
		return 1;
	if (e->attr & 0x10u) {   /* FILE_ATTRIBUTE_DIRECTORY */
		if (w->deep && !(e->attr & 0x400u))   /* not a reparse point: no loop through a junction */
			(void)name_cb(&w->sub, p);
		return 1;
	}
	w->fn(w->rq, w->u, p, e);
	return 1;
}

void wca_files(const struct kofw_ca_req *rq, const char *dir, int deep, wca_file_fn fn, void *u)
{
	struct files_walk w;
	uint32_t i;
	int st;

	if (!rq->src->list_dir)
		return;
	memset(&w, 0, sizeof w);
	w.rq = rq;
	w.dir = dir;
	w.fn = fn;
	w.u = u;
	w.deep = deep;
	st = rq->src->list_dir(rq->src->self, dir, dirent_cb, &w);
	if (st == KOFW_CA_EPERM)
		kof_ca_gap(rq->m, "files", dir, KOF_CA_GAP_EPERM, 1, "");
	for (i = 0; i < w.sub.cnt; i++)
		wca_files(rq, w.sub.n[i], deep, fn, u);
	wca_names_free(&w.sub);
}

/* ---- Run keys ------------------------------------------------------------------------------------- */

#define CV  "Software\\Microsoft\\Windows\\CurrentVersion"
#define CVW "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion"
#define NT  "Software\\Microsoft\\Windows NT\\CurrentVersion"
#define NTW "Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion"
#define CCS "SYSTEM\\CurrentControlSet"

uint32_t kofw_ca_st_run_keys(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CV "\\Run", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CV "\\RunOnce", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CV "\\RunServices", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CV "\\RunServicesOnce", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CV "\\Policies\\Explorer\\Run", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CVW "\\Run", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CVW "\\RunOnce", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CVW "\\RunServices", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CVW "\\RunServicesOnce", NULL },
		{ WH_M | WH_U, WS_ALL, KOF_ATT_RUN_KEY, CVW "\\Policies\\Explorer\\Run", NULL },
	};

	return wca_spec(rq, "kofw_ca_st_run_keys", s, sizeof s / sizeof s[0]);
}

uint32_t kofw_ca_st_runonceex(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M | WH_U, WS_SUB_ALL, KOF_ATT_RUN_KEY, CV "\\RunOnceEx", NULL },
		{ WH_M | WH_U, WS_SUB_ALL, KOF_ATT_RUN_KEY, CVW "\\RunOnceEx", NULL },
	};

	return wca_spec(rq, "kofw_ca_st_runonceex", s, sizeof s / sizeof s[0]);
}

/* ---- Startup folders ------------------------------------------------------------------------------ */

struct sf_ctx {
	const struct kofw_ca_hive *h;
	const char *mech;
	uint16_t att;
	uint32_t n;
};

static void sf_file(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e)
{
	struct sf_ctx *c = u;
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
	if (wca_row(rq, &in) != KOF_CA_NONE)
		c->n++;
}

uint32_t kofw_ca_st_startup_folders(const struct kofw_ca_req *rq)
{
	struct whives hv;
	struct sf_ctx c;
	char dir[WCA_PATH];
	uint32_t i;

	wca_hives(rq, &hv);
	memset(&c, 0, sizeof c);
	c.mech = "kofw_ca_st_startup_folders";
	c.att = KOF_ATT_STARTUP_DIR;
	c.h = wca_machine(&hv);
	wca_expand(rq, c.h, "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", dir, sizeof dir);
	wca_files(rq, dir, 0, sf_file, &c);
	for (i = 0; i < hv.n; i++) {
		if (hv.h[i].kind != KOFW_CA_HIVE_USER || !hv.h[i].profile[0])
			continue;
		c.h = &hv.h[i];
		snprintf(dir, sizeof dir, "%s\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
			 hv.h[i].profile);
		wca_files(rq, dir, 0, sf_file, &c);
	}
	return c.n;
}

/*
 * StartupApproved: Explorer's own switch for a Run value or a Startup folder entry. The first byte of the
 * binary value is even when the entry runs and odd when the user (or anything acting as the user) turned it
 * off. Each value is a row of its own (APPROVAL), linked to the row it switches (twin) and setting DISABLED
 * on it: the entry stays visible as an entry, and the report shows that it does not run.
 */
uint32_t kofw_ca_st_startup_approved(const struct kofw_ca_req *rq)
{
	static const char *const sub[] = { "Run", "Run32", "StartupFolder" };
	struct whives hv;
	uint32_t i, n = 0, nr;
	size_t k;

	wca_hives(rq, &hv);
	for (i = 0; i < hv.n; i++) {
		const struct kofw_ca_hive *h = &hv.h[i];

		if (h->kind == KOFW_CA_HIVE_CLASSES)
			continue;
		for (k = 0; k < sizeof sub / sizeof sub[0]; k++) {
			char key[WCA_PATH];
			struct wvals v;
			uint32_t j;

			snprintf(key, sizeof key, CV "\\Explorer\\StartupApproved\\%s", sub[k]);
			if (wca_values(rq, h, key, &v) != 0) {
				wca_vals_free(&v);
				continue;
			}
			for (j = 0; j < v.n; j++) {
				struct wca_row_in in;
				char raw[256];
				uint32_t id, r;
				int off = v.v[j].type == KOFW_CA_BINARY && v.v[j].len && (v.v[j].data[0] & 1u);

				wca_val_text(&v.v[j], raw, sizeof raw);
				memset(&in, 0, sizeof in);
				in.h = h;
				in.att = k == 2 ? KOF_ATT_STARTUP_DIR : KOF_ATT_RUN_KEY;
				in.flags = KOF_CA_PER_APPROVAL | (off ? KOF_CA_PER_DISABLED : 0);
				in.mech = "kofw_ca_st_startup_approved";
				in.key = key;
				in.name = v.v[j].name;
				in.raw = raw;
				in.cmd = "";
				in.lw = v.lw;
				id = wca_row(rq, &in);
				if (id == KOF_CA_NONE)
					continue;
				n++;
				/* The row it switches: same scope, same name, a Run value or a Startup file. */
				nr = kof_ca_count(rq->m, KOF_CA_E_PERSIST);
				for (r = 0; r < nr; r++) {
					const struct kof_ca_persist *c0 = kof_ca_row(rq->m, KOF_CA_E_PERSIST, r);
					struct kof_ca_persist *p;

					/* Read first; asked for mutably only when changed (a written row is written again). */
					if (r == id || (c0->flags & KOF_CA_PER_APPROVAL) || !ieq(c0->name, v.v[j].name) ||
					    strcmp(c0->user, h->user) ||
					    (k == 2 ? strcmp(c0->mech, "kofw_ca_st_startup_folders")
						    : strcmp(c0->mech, "kofw_ca_st_run_keys")))
						continue;
					p = kof_ca_row_mut(rq->m, KOF_CA_E_PERSIST, r);
					if (r == id || (p->flags & KOF_CA_PER_APPROVAL) || !ieq(p->name, v.v[j].name) ||
					    strcmp(p->user, h->user) ||
					    (k == 2 ? strcmp(p->mech, "kofw_ca_st_startup_folders")
						    : strcmp(p->mech, "kofw_ca_st_run_keys")))
						continue;
					if (off)
						p->flags |= KOF_CA_PER_DISABLED;
					p->twin = id;
					((struct kof_ca_persist *)kof_ca_row_mut(rq->m, KOF_CA_E_PERSIST, id))->twin = r;
				}
			}
			wca_vals_free(&v);
		}
	}
	return n;
}

/* ---- services and drivers ------------------------------------------------------------------------- */

int kofw_ca_failure_runs_command(const uint8_t *p, uint32_t n)
{
	uint32_t c, i;

	/* dwResetPeriod, lpRebootMsg, lpCommand, cActions, lpsaActions (32-bit placeholders), then the actions. */
	if (!p || n < 20)
		return 0;
	c = rd32(p + 12);
	if (c > (n - 20) / 8)
		c = (n - 20) / 8;
	for (i = 0; i < c; i++)
		if (rd32(p + 20 + 8 * i) == 3)   /* SC_ACTION_RUN_COMMAND */
			return 1;
	return 0;
}

uint32_t kofw_ca_st_services(const struct kofw_ca_req *rq)
{
	struct whives hv;
	const struct kofw_ca_hive *m;
	struct wnames sk;
	uint32_t n = 0, i;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	if (wca_subkeys(rq, m, CCS "\\Services", &sk) != 0) {
		wca_names_free(&sk);
		return 0;
	}
	for (i = 0; i < sk.cnt; i++) {
		char key[WCA_PATH], key2[WCA_PATH + 16], raw[WCA_PATH];
		struct wvals v, pv;
		const struct wval *w, *st, *ty, *fa;
		uint32_t disabled = 0;
		struct wca_row_in in;

		snprintf(key, sizeof key, CCS "\\Services\\%s", sk.n[i]);
		if (wca_values(rq, m, key, &v) != 0) {
			wca_vals_free(&v);
			continue;
		}
		st = wca_find(&v, "Start");
		ty = wca_find(&v, "Type");
		if (st && st->type == KOFW_CA_DWORD && st->len >= 4 && rd32(st->data) == 4)
			disabled = KOF_CA_PER_DISABLED;
		memset(&in, 0, sizeof in);
		in.h = m;
		in.att = KOF_ATT_SERVICE;
		in.mech = "kofw_ca_st_services";
		in.key = key;
		in.lw = v.lw;
		in.flags = disabled;
		if ((w = wca_find(&v, "ImagePath")) != NULL) {
			wca_val_text(w, raw, sizeof raw);
			in.name = "ImagePath";
			in.raw = raw;
			/* A driver (type 1 kernel, 2 filesystem) is a kernel module's startup. */
			if (ty && ty->len >= 4 && (rd32(ty->data) & 3u))
				in.att = KOF_ATT_KERNEL_MOD;
			n += wca_row(rq, &in) != KOF_CA_NONE;
			in.att = KOF_ATT_SERVICE;
		}
		if ((w = wca_find(&v, "ServiceDll")) != NULL) {
			wca_val_text(w, raw, sizeof raw);
			in.name = "ServiceDll";
			in.raw = raw;
			n += wca_row(rq, &in) != KOF_CA_NONE;
		}
		snprintf(key2, sizeof key2, "%s\\Parameters", key);
		if (wca_values(rq, m, key2, &pv) == 0 && (w = wca_find(&pv, "ServiceDll")) != NULL) {
			wca_val_text(w, raw, sizeof raw);
			in.key = key2;
			in.name = "ServiceDll";
			in.raw = raw;
			in.lw = pv.lw;
			n += wca_row(rq, &in) != KOF_CA_NONE;
			in.key = key;
			in.lw = v.lw;
		}
		wca_vals_free(&pv);
		fa = wca_find(&v, "FailureActions");
		if ((w = wca_find(&v, "FailureCommand")) != NULL && fa &&
		    kofw_ca_failure_runs_command(fa->data, fa->len)) {
			wca_val_text(w, raw, sizeof raw);
			in.name = "FailureCommand";
			in.raw = raw;
			n += wca_row(rq, &in) != KOF_CA_NONE;
		}
		wca_vals_free(&v);
	}
	wca_names_free(&sk);
	return n;
}

/* ---- scheduled tasks: the XML files and the TaskCache, compared --------------------------------------- */

size_t kofw_ca_utf16_to_utf8(const uint8_t *p, size_t n, char *out, size_t cap)
{
	size_t i = 0, k = 0;

	if (!cap)
		return 0;
	if (n >= 2 && p[0] == 0xff && p[1] == 0xfe)
		i = 2;
	for (; i + 1 < n; i += 2) {
		uint32_t c = (uint32_t)p[i] | (uint32_t)p[i + 1] << 8;

		if (c >= 0xd800 && c <= 0xdbff && i + 3 < n) {
			uint32_t d = (uint32_t)p[i + 2] | (uint32_t)p[i + 3] << 8;

			if (d >= 0xdc00 && d <= 0xdfff) {
				c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
				i += 2;
			}
		}
		if (!c)
			break;
		if (c < 0x80) {
			if (k + 1 >= cap)
				break;
			out[k++] = (char)c;
		} else if (c < 0x800) {
			if (k + 2 >= cap)
				break;
			out[k++] = (char)(0xc0 | (c >> 6));
			out[k++] = (char)(0x80 | (c & 0x3f));
		} else if (c < 0x10000) {
			if (k + 3 >= cap)
				break;
			out[k++] = (char)(0xe0 | (c >> 12));
			out[k++] = (char)(0x80 | ((c >> 6) & 0x3f));
			out[k++] = (char)(0x80 | (c & 0x3f));
		} else {
			if (k + 4 >= cap)
				break;
			out[k++] = (char)(0xf0 | (c >> 18));
			out[k++] = (char)(0x80 | ((c >> 12) & 0x3f));
			out[k++] = (char)(0x80 | ((c >> 6) & 0x3f));
			out[k++] = (char)(0x80 | (c & 0x3f));
		}
	}
	out[k] = 0;
	return k;
}

static size_t xml_decode(const char *s, size_t n, char *out, size_t cap)
{
	static const struct { const char *e; char c; } ent[] = {
		{ "&amp;", '&' }, { "&lt;", '<' }, { "&gt;", '>' }, { "&quot;", '"' }, { "&apos;", '\'' },
	};
	size_t i = 0, k = 0, j;

	while (i < n && k + 1 < cap) {
		if (s[i] == '&') {
			for (j = 0; j < sizeof ent / sizeof ent[0]; j++) {
				size_t el = strlen(ent[j].e);

				if (n - i >= el && !memcmp(s + i, ent[j].e, el)) {
					out[k++] = ent[j].c;
					i += el;
					break;
				}
			}
			if (j < sizeof ent / sizeof ent[0])
				continue;
		}
		out[k++] = s[i++];
	}
	out[k] = 0;
	return k;
}

/* memmem, which the Windows C runtime does not have. */
static const char *find_bytes(const char *h, size_t hn, const char *n, size_t nn)
{
	size_t i;

	if (!nn || hn < nn)
		return NULL;
	for (i = 0; i + nn <= hn; i++)
		if (h[i] == n[0] && !memcmp(h + i, n, nn))
			return h + i;
	return NULL;
}

int kofw_ca_xml_tag(const char *xml, size_t n, size_t *pos, const char *tag, char *out, size_t cap)
{
	char open[64], close[64];
	const char *a, *b, *end = xml + n;
	size_t ol, cl;

	out[0] = 0;
	if (*pos >= n || snprintf(open, sizeof open, "<%s>", tag) >= (int)sizeof open ||
	    snprintf(close, sizeof close, "</%s>", tag) >= (int)sizeof close)
		return 0;
	ol = strlen(open);
	cl = strlen(close);
	a = find_bytes(xml + *pos, n - *pos, open, ol);
	if (!a)
		return 0;
	a += ol;
	b = find_bytes(a, (size_t)(end - a), close, cl);
	if (!b)
		return 0;
	xml_decode(a, (size_t)(b - a), out, cap);
	*pos = (size_t)(b - xml) + cl;
	return 1;
}

struct task_ctx {
	char     root[WCA_PATH];
	uint32_t n;
};

static void task_file(const struct kofw_ca_req *rq, void *u, const char *path, const struct kofw_ca_dirent *e)
{
	struct task_ctx *c = u;
	struct kof_ca_text t;
	char *xml;
	size_t xn, pos = 0;
	char name[WCA_PATH], cmd[WCA_PATH], args[WCA_PATH], full[WCA_PATH * 2];
	int any = 0;

	if (!rq->src->read_file || rq->src->read_file(rq->src->self, path, rq->m->budget.max_cfg_bytes, &t) != 0)
		return;
	xml = malloc(t.n * 2 + 1);
	if (!xml) {
		kof_ca_text_free(&t);
		return;
	}
	/* Task XML is UTF-16 with a BOM; a file written as UTF-8 is read as it is. */
	if (t.n >= 2 && (uint8_t)t.p[0] == 0xff && (uint8_t)t.p[1] == 0xfe)
		xn = kofw_ca_utf16_to_utf8((const uint8_t *)t.p, t.n, xml, t.n * 2 + 1);
	else
		xn = kof_ca_copy(xml, t.n * 2 + 1, t.p, t.n);
	kof_ca_text_free(&t);
	/* The task's path is its file's path under the Tasks folder, with a leading backslash. */
	snprintf(name, sizeof name, "%s", path + (strlen(path) > strlen(c->root) ? strlen(c->root) : 0));
	for (;;) {
		struct wca_row_in in;
		size_t p2;

		if (!kofw_ca_xml_tag(xml, xn, &pos, "Command", cmd, sizeof cmd))
			break;
		p2 = pos;
		args[0] = 0;
		/* The Arguments that belong to this Exec action, before the next Command. */
		{
			size_t nextc = pos;
			char tmp[8];

			if (!kofw_ca_xml_tag(xml, xn, &nextc, "Command", tmp, sizeof tmp))
				nextc = xn;
			if (kofw_ca_xml_tag(xml, xn, &p2, "Arguments", args, sizeof args) && p2 > nextc)
				args[0] = 0;
		}
		snprintf(full, sizeof full, "%s%s%s", cmd, args[0] ? " " : "", args);
		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_SCHED_TASK;
		in.mech = "kofw_ca_st_tasks_xml";
		in.location = path;
		in.name = name;
		in.raw = full;
		in.source = KOF_CA_SRC_FS;
		in.lw = e->mtime_ns;
		if (wca_row(rq, &in) != KOF_CA_NONE)
			c->n++;
		any = 1;
	}
	pos = 0;
	if (kofw_ca_xml_tag(xml, xn, &pos, "ClassId", cmd, sizeof cmd)) {
		struct wca_row_in in;

		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_SCHED_TASK;
		in.mech = "kofw_ca_st_tasks_xml";
		in.location = path;
		in.name = name;
		in.raw = cmd;
		in.cmd = "";
		in.source = KOF_CA_SRC_FS;
		in.lw = e->mtime_ns;
		if (wca_row(rq, &in) != KOF_CA_NONE)
			c->n++;
		any = 1;
	}
	if (!any) {
		struct wca_row_in in;

		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_SCHED_TASK;
		in.mech = "kofw_ca_st_tasks_xml";
		in.location = path;
		in.name = name;
		in.cmd = "";
		in.source = KOF_CA_SRC_FS;
		in.lw = e->mtime_ns;
		if (wca_row(rq, &in) != KOF_CA_NONE)
			c->n++;
	}
	free(xml);
}

uint32_t kofw_ca_st_tasks_xml(const struct kofw_ca_req *rq)
{
	struct whives hv;
	struct task_ctx c;

	wca_hives(rq, &hv);
	memset(&c, 0, sizeof c);
	wca_expand(rq, wca_machine(&hv), "%SystemRoot%\\System32\\Tasks", c.root, sizeof c.root);
	wca_files(rq, c.root, 1, task_file, &c);
	return c.n;
}

/* The printable UTF-16 strings of a TaskCache Actions blob, joined by " | ": the command is among them. */
static void actions_text(const struct wval *w, char *out, size_t cap)
{
	uint32_t i = 0;
	size_t k = 0;

	out[0] = 0;
	while (i + 1 < w->len) {
		uint32_t st = i;
		char tmp[1024];
		size_t tn;

		while (i + 1 < w->len && w->data[i] >= 0x20 && w->data[i] < 0x7f && w->data[i + 1] == 0)
			i += 2;
		if ((i - st) / 2 >= 3) {
			tn = kofw_ca_utf16_to_utf8(w->data + st, i - st, tmp, sizeof tmp);
			if (k && k + 3 < cap) {
				memcpy(out + k, " | ", 3);
				k += 3;
			}
			k += kof_ca_copy(out + k, cap - k, tmp, tn);
		}
		i = i == st ? i + 1 : i;
	}
}

struct tc_ctx {
	const struct kofw_ca_req *rq;
	const struct kofw_ca_hive *m;
	uint32_t n;
};

/* One Tree node and its children: a node with an Id value is a task. */
static void tc_tree(struct tc_ctx *c, const char *key, const char *tpath, int depth)
{
	struct wvals v;
	struct wnames sk;
	const struct wval *id;
	uint32_t i;

	if (depth > 32)
		return;
	if (wca_values(c->rq, c->m, key, &v) == 0 && (id = wca_find(&v, "Id")) != NULL) {
		char idt[128], tk[WCA_PATH], raw[WCA_PATH] = "";
		struct wvals tv;
		struct wca_row_in in;
		uint32_t flags = 0;
		const struct wval *a;

		wca_val_text(id, idt, sizeof idt);
		snprintf(tk, sizeof tk, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\%s",
			 idt);
		if (wca_values(c->rq, c->m, tk, &tv) == 0 && (a = wca_find(&tv, "Actions")) != NULL)
			actions_text(a, raw, sizeof raw);
		wca_vals_free(&tv);
		/* A Tree node with no security descriptor is the task a listing does not show (S-3). */
		if (!wca_find(&v, "SD"))
			flags |= KOF_CA_PER_NO_SD;
		memset(&in, 0, sizeof in);
		in.h = c->m;
		in.att = KOF_ATT_SCHED_TASK;
		in.flags = flags;
		in.mech = "kofw_ca_st_task_cache";
		in.key = key;
		in.name = tpath;
		in.raw = raw;
		in.cmd = "";
		in.lw = v.lw;
		c->n += wca_row(c->rq, &in) != KOF_CA_NONE;
	}
	wca_vals_free(&v);
	if (wca_subkeys(c->rq, c->m, key, &sk) == 0) {
		for (i = 0; i < sk.cnt; i++) {
			char k2[WCA_PATH], t2[WCA_PATH];

			(void)wca_keycat(k2, sizeof k2, key, sk.n[i]);
			(void)wca_keycat(t2, sizeof t2, tpath, sk.n[i]);
			tc_tree(c, k2, t2, depth + 1);
		}
	}
	wca_names_free(&sk);
}

uint32_t kofw_ca_st_task_cache(const struct kofw_ca_req *rq)
{
	struct whives hv;
	struct tc_ctx c;
	uint32_t i, j, n, first;

	wca_hives(rq, &hv);
	memset(&c, 0, sizeof c);
	c.rq = rq;
	c.m = wca_machine(&hv);
	if (!c.m)
		return 0;
	first = kof_ca_count(rq->m, KOF_CA_E_PERSIST);
	tc_tree(&c, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree", "", 0);
	/* THE TWO SOURCES COMPARED: a task is a file under System32\Tasks AND a TaskCache entry. Each row of
	 * one names its twin in the other; a row with none is NO_TWIN (deleted XML, or a planted cache entry). */
	n = kof_ca_count(rq->m, KOF_CA_E_PERSIST);
	for (i = first; i < n; i++) {
		for (j = 0; j < first; j++) {
			const struct kof_ca_persist *a = kof_ca_row(rq->m, KOF_CA_E_PERSIST, i);
			const struct kof_ca_persist *b = kof_ca_row(rq->m, KOF_CA_E_PERSIST, j);

			if (strcmp(b->mech, "kofw_ca_st_tasks_xml") || !ieq(a->name, b->name))
				continue;
			((struct kof_ca_persist *)kof_ca_row_mut(rq->m, KOF_CA_E_PERSIST, i))->twin = j;
			((struct kof_ca_persist *)kof_ca_row_mut(rq->m, KOF_CA_E_PERSIST, j))->twin = i;
		}
	}
	for (j = 0; j < n; j++) {
		const struct kof_ca_persist *b = kof_ca_row(rq->m, KOF_CA_E_PERSIST, j);

		if ((!strcmp(b->mech, "kofw_ca_st_tasks_xml") || !strcmp(b->mech, "kofw_ca_st_task_cache")) &&
		    b->twin == KOF_CA_NONE)
			((struct kof_ca_persist *)kof_ca_row_mut(rq->m, KOF_CA_E_PERSIST, j))->flags |= KOF_CA_PER_NO_TWIN;
	}
	return c.n;
}

/* ---- WMI ------------------------------------------------------------------------------------------- */

struct wmi_ctx {
	const struct kofw_ca_req *rq;
	uint32_t n;
};

static int wmi_cb(void *u, const struct kofw_ca_wmi *w)
{
	struct wmi_ctx *c = u;
	struct wca_row_in in;
	char loc[WCA_PATH], raw[WCA_PATH];

	snprintf(loc, sizeof loc, "WMI %s %s", w->ns ? w->ns : "", w->consumer_class ? w->consumer_class : "");
	snprintf(raw, sizeof raw, "filter=%s query=%s consumer=%s", w->filter ? w->filter : "",
		 w->query ? w->query : "", w->consumer ? w->consumer : "");
	memset(&in, 0, sizeof in);
	in.att = KOF_ATT_WMI_SUB;
	in.flags = KOF_CA_PER_INLINE;
	in.source = KOF_CA_SRC_WMI;
	in.mech = "kofw_ca_st_wmi";
	in.key = loc;
	in.name = w->consumer ? w->consumer : "";
	in.raw = raw;
	in.cmd = w->command ? w->command : "";
	c->n += wca_row(c->rq, &in) != KOF_CA_NONE;
	return 1;
}

uint32_t kofw_ca_st_wmi(const struct kofw_ca_req *rq)
{
	struct wmi_ctx c;
	int st;

	c.rq = rq;
	c.n = 0;
	if (!rq->src->wmi) {
		kof_ca_gap(rq->m, "kofw_ca_st_wmi", "root\\subscription", KOF_CA_GAP_UNSUPPORTED, 1, "source has no WMI");
		return 0;
	}
	st = rq->src->wmi(rq->src->self, wmi_cb, &c);
	if (st != 0)
		kof_ca_gap(rq->m, "kofw_ca_st_wmi", "root\\subscription", st == KOFW_CA_EPERM ? KOF_CA_GAP_EPERM :
			   KOF_CA_GAP_ERROR, 1, "");
	return c.n;
}

/* ---- Winlogon, AppInit, AppCert, IFEO, LSA -------------------------------------------------------------- */

uint32_t kofw_ca_st_winlogon(const struct kofw_ca_req *rq)
{
	static const char *const names[] = { "Shell", "Userinit", "Taskman", "AppSetup", "VMApplet", "GinaDLL" };
	struct wspec s[2 * 6 + 4];
	size_t k, ns = 0;

	for (k = 0; k < sizeof names / sizeof names[0]; k++) {
		s[ns++] = (struct wspec){ WH_M | WH_U, WS_VALUE, KOF_ATT_WINLOGON, NT "\\Winlogon", names[k] };
		s[ns++] = (struct wspec){ WH_M | WH_U, WS_VALUE, KOF_ATT_WINLOGON, NTW "\\Winlogon", names[k] };
	}
	s[ns++] = (struct wspec){ WH_M, WS_SUB_VALUE, KOF_ATT_WINLOGON, NT "\\Winlogon\\Notify", "DllName" };
	s[ns++] = (struct wspec){ WH_M, WS_SUB_VALUE, KOF_ATT_WINLOGON, NTW "\\Winlogon\\Notify", "DllName" };
	s[ns++] = (struct wspec){ WH_M, WS_SUB_VALUE, KOF_ATT_WINLOGON, NT "\\Winlogon\\GPExtensions", "DllName" };
	s[ns++] = (struct wspec){ WH_M, WS_SUB_VALUE, KOF_ATT_WINLOGON, NTW "\\Winlogon\\GPExtensions", "DllName" };
	return wca_spec(rq, "kofw_ca_st_winlogon", s, ns);
}

/* AppInit_DLLs is one string of names separated by commas or blanks: a row per name. */
uint32_t kofw_ca_st_appinit(const struct kofw_ca_req *rq)
{
	static const char *const keys[] = { NT "\\Windows", NTW "\\Windows" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = 0;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < 2; k++) {
		struct wvals v;
		const struct wval *w, *load;
		char raw[WCA_PATH];
		const char *p;

		if (wca_values(rq, m, keys[k], &v) != 0 || (w = wca_find(&v, "AppInit_DLLs")) == NULL) {
			wca_vals_free(&v);
			continue;
		}
		load = wca_find(&v, "LoadAppInit_DLLs");
		wca_val_text(w, raw, sizeof raw);
		for (p = raw; *p; ) {
			char one[WCA_PATH];
			size_t l = 0;
			struct wca_row_in in;

			while (*p == ',' || *p == ' ')
				p++;
			while (p[l] && p[l] != ',' && p[l] != ' ')
				l++;
			if (!l)
				break;
			kof_ca_copy(one, sizeof one, p, l);
			p += l;
			memset(&in, 0, sizeof in);
			in.h = m;
			in.att = KOF_ATT_APPINIT;
			in.mech = "kofw_ca_st_appinit";
			in.key = keys[k];
			in.name = "AppInit_DLLs";
			in.raw = one;
			in.lw = v.lw;
			/* LoadAppInit_DLLs = 0 turns the list off: kept as an entry, marked as not loading. */
			if (load && load->len >= 4 && !rd32(load->data))
				in.flags = KOF_CA_PER_DISABLED;
			n += wca_row(rq, &in) != KOF_CA_NONE;
		}
		wca_vals_free(&v);
	}
	return n;
}

uint32_t kofw_ca_st_appcert(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_ALL, KOF_ATT_APPCERT, CCS "\\Control\\Session Manager\\AppCertDlls", NULL },
	};

	return wca_spec(rq, "kofw_ca_st_appcert", s, 1);
}

uint32_t kofw_ca_st_ifeo(const struct kofw_ca_req *rq)
{
	static const char *const bases[] = { NT "\\Image File Execution Options", NTW "\\Image File Execution Options" };
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = 0, i;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < 2; k++) {
		struct wnames sk;

		if (wca_subkeys(rq, m, bases[k], &sk) != 0) {
			wca_names_free(&sk);
			continue;
		}
		for (i = 0; i < sk.cnt; i++) {
			char key[WCA_PATH], raw[WCA_PATH];
			struct wvals v;
			const struct wval *w;
			struct wca_row_in in;

			(void)wca_keycat(key, sizeof key, bases[k], sk.n[i]);
			if (wca_values(rq, m, key, &v) != 0) {
				wca_vals_free(&v);
				continue;
			}
			memset(&in, 0, sizeof in);
			in.h = m;
			in.att = KOF_ATT_IFEO;
			in.mech = "kofw_ca_st_ifeo";
			in.key = key;
			in.lw = v.lw;
			if ((w = wca_find(&v, "Debugger")) != NULL) {
				wca_val_text(w, raw, sizeof raw);
				in.name = "Debugger";
				in.raw = raw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
			}
			if ((w = wca_find(&v, "VerifierDlls")) != NULL) {
				wca_val_text(w, raw, sizeof raw);
				in.name = "VerifierDlls";
				in.raw = raw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
			}
			/* FLG_MONITOR_SILENT_PROCESS_EXIT (0x200) arms SilentProcessExit\<image>\MonitorProcess. */
			if ((w = wca_find(&v, "GlobalFlag")) != NULL && w->len >= 4 && (rd32(w->data) & 0x200u)) {
				char sk2[WCA_PATH];
				struct wvals sv;
				const struct wval *mp;

				snprintf(sk2, sizeof sk2, NT "\\SilentProcessExit\\%s", sk.n[i]);
				if (wca_values(rq, m, sk2, &sv) == 0 && (mp = wca_find(&sv, "MonitorProcess")) != NULL) {
					wca_val_text(mp, raw, sizeof raw);
					in.key = sk2;
					in.name = "MonitorProcess";
					in.raw = raw;
					in.lw = sv.lw;
					n += wca_row(rq, &in) != KOF_CA_NONE;
				}
				wca_vals_free(&sv);
			}
			wca_vals_free(&v);
		}
		wca_names_free(&sk);
	}
	return n;
}

uint32_t kofw_ca_st_lsa(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_MULTI, KOF_ATT_LSA_AUTH, CCS "\\Control\\Lsa", "Authentication Packages" },
		{ WH_M, WS_MULTI, KOF_ATT_LSA_SSP, CCS "\\Control\\Lsa", "Security Packages" },
		{ WH_M, WS_MULTI, KOF_ATT_LSA_NOTIFY, CCS "\\Control\\Lsa", "Notification Packages" },
		{ WH_M, WS_MULTI, KOF_ATT_LSA_SSP, CCS "\\Control\\Lsa\\OSConfig", "Security Packages" },
	};

	return wca_spec(rq, "kofw_ca_st_lsa", s, sizeof s / sizeof s[0]);
}

/* ---- print, netsh, time, winsock, KnownDLLs, Session Manager, Active Setup ----------------------------- */

uint32_t kofw_ca_st_print(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_SUB_VALUE, KOF_ATT_PRINT_MONITOR, CCS "\\Control\\Print\\Monitors", "Driver" },
		{ WH_M, WS_SUB_VALUE, KOF_ATT_PRINT_MONITOR, CCS "\\Control\\Print\\Providers", "Name" },
	};
	struct whives hv;
	const struct kofw_ca_hive *m;
	struct wnames env;
	uint32_t n = wca_spec(rq, "kofw_ca_st_print", s, sizeof s / sizeof s[0]), i;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	if (wca_subkeys(rq, m, CCS "\\Control\\Print\\Environments", &env) == 0) {
		for (i = 0; i < env.cnt; i++) {
			char key[WCA_PATH];
			struct wspec one;

			snprintf(key, sizeof key, CCS "\\Control\\Print\\Environments\\%s\\Print Processors", env.n[i]);
			one.hives = WH_M;
			one.mode = WS_SUB_VALUE;
			one.att = KOF_ATT_PRINT_PROC;
			one.key = key;
			one.value = "Driver";
			n += wca_spec(rq, "kofw_ca_st_print", &one, 1);
		}
	}
	wca_names_free(&env);
	return n;
}

uint32_t kofw_ca_st_netsh(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_ALL, KOF_ATT_NETSH, "Software\\Microsoft\\NetSh", NULL },
		{ WH_M, WS_ALL, KOF_ATT_NETSH, "Software\\Wow6432Node\\Microsoft\\NetSh", NULL },
	};

	return wca_spec(rq, "kofw_ca_st_netsh", s, sizeof s / sizeof s[0]);
}

uint32_t kofw_ca_st_time_providers(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_SUB_VALUE, KOF_ATT_TIME_PROVIDER, CCS "\\Services\\W32Time\\TimeProviders", "DllName" },
	};

	return wca_spec(rq, "kofw_ca_st_time_providers", s, 1);
}

/* A Winsock protocol provider's DLL path is the ANSI string at the start of PackedCatalogItem. */
uint32_t kofw_ca_st_winsock(const struct kofw_ca_req *rq)
{
	static const char *const prot[] = {
		CCS "\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries",
		CCS "\\Services\\WinSock2\\Parameters\\Protocol_Catalog9\\Catalog_Entries64" };
	static const struct wspec ns[] = {
		{ WH_M, WS_SUB_VALUE, KOF_ATT_WINSOCK, CCS "\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries", "LibraryPath" },
		{ WH_M, WS_SUB_VALUE, KOF_ATT_WINSOCK, CCS "\\Services\\WinSock2\\Parameters\\NameSpace_Catalog5\\Catalog_Entries64", "LibraryPath" },
	};
	struct whives hv;
	const struct kofw_ca_hive *m;
	uint32_t n = wca_spec(rq, "kofw_ca_st_winsock", ns, 2), i;
	size_t k;

	wca_hives(rq, &hv);
	m = wca_machine(&hv);
	for (k = 0; k < 2; k++) {
		struct wnames sk;

		if (wca_subkeys(rq, m, prot[k], &sk) != 0) {
			wca_names_free(&sk);
			continue;
		}
		for (i = 0; i < sk.cnt; i++) {
			char key[WCA_PATH], path[WCA_PATH];
			struct wvals v;
			const struct wval *w;
			struct wca_row_in in;

			(void)wca_keycat(key, sizeof key, prot[k], sk.n[i]);
			if (wca_values(rq, m, key, &v) == 0 && (w = wca_find(&v, "PackedCatalogItem")) != NULL &&
			    w->type == KOFW_CA_BINARY) {
				kof_ca_copy(path, sizeof path, (const char *)w->data, strnlen((const char *)w->data, w->len));
				memset(&in, 0, sizeof in);
				in.h = m;
				in.att = KOF_ATT_WINSOCK;
				in.mech = "kofw_ca_st_winsock";
				in.key = key;
				in.name = "PackedCatalogItem";
				in.raw = path;
				in.lw = v.lw;
				n += wca_row(rq, &in) != KOF_CA_NONE;
			}
			wca_vals_free(&v);
		}
		wca_names_free(&sk);
	}
	return n;
}

uint32_t kofw_ca_st_known_dlls(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_ALL, KOF_ATT_KNOWN_DLLS, CCS "\\Control\\Session Manager\\KnownDLLs", NULL },
	};

	return wca_spec(rq, "kofw_ca_st_known_dlls", s, 1);
}

uint32_t kofw_ca_st_session_manager(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_MULTI, KOF_ATT_BOOT_EXECUTE, CCS "\\Control\\Session Manager", "BootExecute" },
		{ WH_M, WS_MULTI, KOF_ATT_BOOT_EXECUTE, CCS "\\Control\\Session Manager", "SetupExecute" },
		{ WH_M, WS_MULTI, KOF_ATT_BOOT_EXECUTE, CCS "\\Control\\Session Manager", "Execute" },
		{ WH_M, WS_MULTI, KOF_ATT_BOOT_EXECUTE, CCS "\\Control\\Session Manager", "S0InitialCommand" },
		{ WH_M, WS_MULTI, KOF_ATT_BOOT_EXECUTE, CCS "\\Control\\Session Manager", "PendingFileRenameOperations" },
	};

	return wca_spec(rq, "kofw_ca_st_session_manager", s, sizeof s / sizeof s[0]);
}

uint32_t kofw_ca_st_active_setup(const struct kofw_ca_req *rq)
{
	static const struct wspec s[] = {
		{ WH_M, WS_SUB_VALUE, KOF_ATT_ACTIVE_SETUP, "Software\\Microsoft\\Active Setup\\Installed Components", "StubPath" },
		{ WH_M, WS_SUB_VALUE, KOF_ATT_ACTIVE_SETUP, "Software\\Wow6432Node\\Microsoft\\Active Setup\\Installed Components", "StubPath" },
	};

	return wca_spec(rq, "kofw_ca_st_active_setup", s, 2);
}
