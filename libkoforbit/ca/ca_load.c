/*
 * ca_load.c - report.jsonl read back into a model, so the text report is rendered from the records that were
 * written (on the go, possibly cut short by a kill) and not from a second copy of the data.
 *
 * It reads what ca_report.c writes and nothing more general: one flat JSON object per line, whose values are
 * strings, numbers, true/false/null, and the two arrays the writer makes (a finding's evidence, the plan's
 * decision rows). A row is placed by its id; a row written again (it changed after it was first written)
 * replaces the earlier record. Every field is set through the model's field table, the one description the
 * writer used, so a field added to the table is read back without a line here.
 */
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca.h"
#include "cautil.h"

/* A line longer than this is not one the writer made (its strings are bounded by the model's arena). */
#define CA_LOAD_LINE_MAX (16u << 20)
#define CA_LOAD_KEYS     160u
#define CA_LOAD_EV_MAX   64u

struct jkv {
	const char *k, *v;
	size_t      kn, vn;
	char        kind;      /* 's' string (v: between the quotes, still escaped), 'n' a literal, '[' / '{' raw */
};

static const char *ws(const char *p, const char *e)
{
	while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
		p++;
	return p;
}

/* The closing quote of a string whose opening quote is at p[-1]; NULL when the line ends first. */
static const char *str_end(const char *p, const char *e)
{
	while (p < e && *p != '"') {
		if (*p == '\\')
			p++;
		p++;
	}
	return p < e ? p : NULL;
}

/* The end (one past the closing bracket) of the array or object that starts at p. */
static const char *nest_end(const char *p, const char *e)
{
	uint32_t depth = 0;

	while (p < e) {
		if (*p == '"') {
			p = str_end(p + 1, e);
			if (!p)
				return NULL;
		} else if (*p == '[' || *p == '{') {
			depth++;
		} else if (*p == ']' || *p == '}') {
			if (!depth || !--depth)
				return p + 1;
		}
		p++;
	}
	return NULL;
}

/* One object's members, top level only. Returns their count, -1 when [s, e) is not one object. */
static int jparse(const char *s, const char *e, struct jkv *kv, uint32_t max)
{
	const char *p = ws(s, e);
	uint32_t n = 0;

	if (p >= e || *p != '{')
		return -1;
	p = ws(p + 1, e);
	if (p < e && *p == '}')
		return ws(p + 1, e) == e ? 0 : -1;
	for (;;) {
		const char *q;

		if (p >= e || *p != '"' || n >= max)
			return -1;
		kv[n].k = p + 1;
		q = str_end(p + 1, e);
		if (!q)
			return -1;
		kv[n].kn = (size_t)(q - kv[n].k);
		p = ws(q + 1, e);
		if (p >= e || *p != ':')
			return -1;
		p = ws(p + 1, e);
		if (p >= e)
			return -1;
		if (*p == '"') {
			q = str_end(p + 1, e);
			if (!q)
				return -1;
			kv[n].kind = 's';
			kv[n].v = p + 1;
			kv[n].vn = (size_t)(q - p - 1);
			p = q + 1;
		} else if (*p == '[' || *p == '{') {
			q = nest_end(p, e);
			if (!q)
				return -1;
			kv[n].kind = *p;
			kv[n].v = p;
			kv[n].vn = (size_t)(q - p);
			p = q;
		} else {
			q = p;
			while (q < e && *q != ',' && *q != '}' && *q != ' ' && *q != '\t')
				q++;
			if (q == p)
				return -1;
			kv[n].kind = 'n';
			kv[n].v = p;
			kv[n].vn = (size_t)(q - p);
			p = q;
		}
		n++;
		p = ws(p, e);
		if (p < e && *p == ',') {
			p = ws(p + 1, e);
			continue;
		}
		if (p < e && *p == '}')
			return ws(p + 1, e) == e ? (int)n : -1;
		return -1;
	}
}

static const struct jkv *jget(const struct jkv *kv, int n, const char *key)
{
	size_t kl = strlen(key);
	int i;

	for (i = 0; i < n; i++)
		if (kv[i].kn == kl && !memcmp(kv[i].k, key, kl))
			return &kv[i];
	return NULL;
}

static int hexv(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* A string value decoded into out (at least vn + 1 bytes). 0 on a malformed escape or an embedded NUL. */
static int jdec(const struct jkv *v, char *out)
{
	const char *p = v->v, *e = v->v + v->vn;
	char *o = out;

	if (v->kind != 's')
		return 0;
	while (p < e) {
		if (*p != '\\') {
			*o++ = *p++;
			continue;
		}
		if (++p >= e)
			return 0;
		switch (*p++) {
		case '"':  *o++ = '"'; break;
		case '\\': *o++ = '\\'; break;
		case '/':  *o++ = '/'; break;
		case 'b':  *o++ = '\b'; break;
		case 'f':  *o++ = '\f'; break;
		case 'n':  *o++ = '\n'; break;
		case 'r':  *o++ = '\r'; break;
		case 't':  *o++ = '\t'; break;
		case 'u': {
			uint32_t c = 0;
			int i;

			if (e - p < 4)
				return 0;
			for (i = 0; i < 4; i++) {
				int h = hexv(p[i]);

				if (h < 0)
					return 0;
				c = c << 4 | (uint32_t)h;
			}
			p += 4;
			if (!c)
				return 0;
			/* The writer's \u00XX is one byte (a control, or a byte that is not UTF-8): the byte comes back. */
			if (c < 0x100) {
				*o++ = (char)c;
			} else if (c < 0x800) {
				*o++ = (char)(0xc0 | c >> 6);
				*o++ = (char)(0x80 | (c & 0x3f));
			} else {
				*o++ = (char)(0xe0 | c >> 12);
				*o++ = (char)(0x80 | (c >> 6 & 0x3f));
				*o++ = (char)(0x80 | (c & 0x3f));
			}
			break;
		}
		default:
			return 0;
		}
	}
	*o = 0;
	return 1;
}

/* The exact bytes of a <field>_hex twin. 0 when it is not an even run of hex digits. */
static int hexdec(const struct jkv *v, char *out)
{
	size_t i;

	if (v->kind != 's' || v->vn % 2)
		return 0;
	for (i = 0; i < v->vn; i += 2) {
		int a = hexv(v->v[i]), b = hexv(v->v[i + 1]);

		if (a < 0 || b < 0 || (!a && !b))
			return 0;
		*out++ = (char)(a << 4 | b);
	}
	*out = 0;
	return 1;
}

/* The decoded string of member `key`: its _hex twin when the writer wrote one. NULL when absent or malformed. */
static const char *jstring(const struct jkv *kv, int n, const char *key, char *buf)
{
	const struct jkv *v;
	char hk[96];

	snprintf(hk, sizeof hk, "%s_hex", key);
	v = jget(kv, n, hk);
	if (v)
		return hexdec(v, buf) ? buf : NULL;
	v = jget(kv, n, key);
	return v && jdec(v, buf) ? buf : NULL;
}

static int jnum(const struct jkv *v, uint64_t *u)
{
	char t[32], *end;

	if (!v || v->kind != 'n' || v->vn >= sizeof t)
		return 0;
	memcpy(t, v->v, v->vn);
	t[v->vn] = 0;
	if (!strcmp(t, "true") || !strcmp(t, "false")) {
		*u = t[0] == 't';
		return 1;
	}
	*u = strtoull(t, &end, 10);
	return *end == 0 && end != t;
}

static int entity_of(const char *name, size_t n, enum kof_ca_entity *e)
{
	uint32_t i;

	for (i = 0; i < KOF_CA_E_COUNT; i++) {
		const char *en = kof_ca_entity_name((enum kof_ca_entity)i);

		if (strlen(en) == n && !memcmp(en, name, n)) {
			*e = (enum kof_ca_entity)i;
			return 1;
		}
	}
	return 0;
}

/* "<entity>:<n>" of the given entity (any entity when want is KOF_CA_E_COUNT). */
static int ref_of(const char *s, enum kof_ca_entity want, enum kof_ca_entity *got, uint32_t *id)
{
	const char *c = strchr(s, ':');
	char *end;
	unsigned long long v;

	if (!c || !entity_of(s, (size_t)(c - s), got) || (want != KOF_CA_E_COUNT && *got != want))
		return 0;
	v = strtoull(c + 1, &end, 10);
	if (*end || end == c + 1 || v >= KOF_CA_NONE)
		return 0;
	*id = (uint32_t)v;
	return 1;
}

/* One field of a row from its member. 0 when the member is there and cannot be read. */
static int set_field(struct kof_ca_model *m, char *row, const struct kof_ca_field *f, const struct jkv *kv, int n,
		     char *buf)
{
	const struct jkv *v = jget(kv, n, f->name);
	void *p = row + f->off;
	uint64_t u;

	if (!v)
		return 1;          /* a field a newer table has and this record lacks: left at its default */
	switch (f->type) {
	case KOF_CA_F_STR: {
		const char *s = jstring(kv, n, f->name, buf), *in;

		if (!s)
			return 0;
		in = kof_ca_str(m, s);
		if (!in)
			return 0;
		*(const char **)p = in;
		return 1;
	}
	case KOF_CA_F_U8:
		if (!jnum(v, &u) || u > 0xff)
			return 0;
		*(uint8_t *)p = (uint8_t)u;
		return 1;
	case KOF_CA_F_U16:
		if (!jnum(v, &u) || u > 0xffff)
			return 0;
		*(uint16_t *)p = (uint16_t)u;
		return 1;
	case KOF_CA_F_U32:
		if (!jnum(v, &u) || u > 0xffffffffu)
			return 0;
		*(uint32_t *)p = (uint32_t)u;
		return 1;
	case KOF_CA_F_U64:
		if (!jnum(v, &u))
			return 0;
		*(uint64_t *)p = u;
		return 1;
	case KOF_CA_F_I64:
	case KOF_CA_F_F64: {
		char t[48], *end;

		if (v->kind != 'n' || v->vn >= sizeof t)
			return 0;
		memcpy(t, v->v, v->vn);
		t[v->vn] = 0;
		if (f->type == KOF_CA_F_I64)
			*(int64_t *)p = strtoll(t, &end, 10);
		else
			*(double *)p = strtod(t, &end);
		return *end == 0 && end != t;
	}
	case KOF_CA_F_REF: {
		enum kof_ca_entity got;
		uint32_t id;

		if (v->kind == 'n' && v->vn == 4 && !memcmp(v->v, "null", 4)) {
			*(uint32_t *)p = KOF_CA_NONE;
			return 1;
		}
		if (!jdec(v, buf) || !ref_of(buf, (enum kof_ca_entity)f->ref, &got, &id))
			return 0;
		*(uint32_t *)p = id;
		return 1;
	}
	case KOF_CA_F_HEX32:
	case KOF_CA_F_HEX64: {
		char *end;

		if (!jdec(v, buf) || buf[0] != '0' || buf[1] != 'x')
			return 0;
		u = strtoull(buf + 2, &end, 16);
		if (*end || end == buf + 2 || (f->type == KOF_CA_F_HEX32 && u > 0xffffffffu))
			return 0;
		if (f->type == KOF_CA_F_HEX32)
			*(uint32_t *)p = (uint32_t)u;
		else
			*(uint64_t *)p = u;
		return 1;
	}
	case KOF_CA_F_BYTES16:
	case KOF_CA_F_ADDR16: {
		uint8_t *b = p;
		int i;

		if (!jdec(v, buf) || strlen(buf) != 32)
			return 0;
		for (i = 0; i < 16; i++) {
			int hi = hexv(buf[2 * i]), lo = hexv(buf[2 * i + 1]);

			if (hi < 0 || lo < 0)
				return 0;
			b[i] = (uint8_t)(hi << 4 | lo);
		}
		return 1;
	}
	default:
		return 0;
	}
}

/* A new finding: added through the model's own call, with the evidence its record lists. */
static void *new_finding(struct kof_ca_model *m, const struct jkv *kv, int n, char *buf)
{
	const struct jkv *ev = jget(kv, n, "evidence");
	struct kof_ca_ev evs[CA_LOAD_EV_MAX];
	struct kof_ca_finding_req rq;
	uint32_t nev = 0, id;
	uint64_t cls = 0;
	const char *p, *e;

	if (!ev || ev->kind != '[' || !jnum(jget(kv, n, "cls"), &cls) || cls < 1 || cls > 4)
		return NULL;
	/* The evidence: [{"row":"<entity>:<n>","field":"<name>"},...]. */
	p = ev->v + 1;
	e = ev->v + ev->vn - 1;
	for (;;) {
		struct jkv o[4];
		const char *q;
		int on;
		enum kof_ca_entity got;
		const struct kof_ca_field *fd;
		const struct jkv *r, *fl;

		p = ws(p, e);
		if (p >= e)
			break;
		q = nest_end(p, e);
		if (!q || nev >= CA_LOAD_EV_MAX)
			return NULL;
		on = jparse(p, q, o, 4);
		r = on > 0 ? jget(o, on, "row") : NULL;
		fl = on > 0 ? jget(o, on, "field") : NULL;
		if (!r || !fl || !jdec(r, buf) || !ref_of(buf, KOF_CA_E_COUNT, &got, &evs[nev].id) || !jdec(fl, buf))
			return NULL;
		fd = kof_ca_field_find(got, buf);
		if (!fd)
			return NULL;
		evs[nev].entity = (uint8_t)got;
		evs[nev].field = fd->name;
		nev++;
		p = ws(q, e);
		if (p < e && *p == ',')
			p++;
	}
	memset(&rq, 0, sizeof rq);
	rq.rule = "?";      /* every member is set from the record next, through the field table */
	rq.title = rq.technique = rq.why = "";
	rq.cls = (uint8_t)cls;
	rq.ev = evs;
	rq.n_ev = nev;
	id = kof_ca_finding_add(m, &rq);
	return id == KOF_CA_NONE ? NULL : kof_ca_row_mut(m, KOF_CA_E_FINDING, id);
}

static int place_row(struct kof_ca_model *m, enum kof_ca_entity e, const struct jkv *kv, int n, char *buf)
{
	const struct jkv *idv = jget(kv, n, "id");
	const struct kof_ca_field *f;
	enum kof_ca_entity got;
	uint32_t id, have = kof_ca_count(m, e);
	char *row;

	if (!idv || !jdec(idv, buf) || !ref_of(buf, e, &got, &id))
		return 0;
	/* What the model's own call refuses for a new finding is refused for a finding written again too. */
	if (e == KOF_CA_E_FINDING) {
		uint64_t cls = 0;

		if (!jnum(jget(kv, n, "cls"), &cls) || cls < 1 || cls > 4)
			return 0;
	}
	/* The writer emits a table's rows in id order: the next id is new, a lower one is written again. */
	if (id > have)
		return 0;
	if (id < have)
		row = kof_ca_row_mut(m, e, id);
	else if (e == KOF_CA_E_FINDING)
		row = new_finding(m, kv, n, buf);
	else
		row = kof_ca_add(m, e, "load", NULL);
	if (!row)
		return 0;
	for (f = kof_ca_fields(e); f && f->name; f++)
		if (!set_field(m, row, f, kv, n, buf))
			return 0;
	return 1;
}

static void read_header(struct kof_ca_model *m, const struct jkv *kv, int n, char *buf, struct kof_ca_load_res *res)
{
	static const struct { const char *k; size_t off; } par[] = {
		{ "rare_max", offsetof(struct kof_ca_params, rare_max) },
		{ "ts_slack_s", offsetof(struct kof_ca_params, ts_slack_s) },
		{ "future_slack_s", offsetof(struct kof_ca_params, future_slack_s) },
		{ "sib_min", offsetof(struct kof_ca_params, sib_min) },
		{ "sib_share_pct", offsetof(struct kof_ca_params, sib_share_pct) },
		{ "ext_min", offsetof(struct kof_ca_params, ext_min) },
		{ "ext_exec_pct_max", offsetof(struct kof_ca_params, ext_exec_pct_max) },
		{ "edit_max", offsetof(struct kof_ca_params, edit_max) },
	};
	const struct jkv *why = jget(kv, n, "why");
	const char *s;
	uint64_t u;
	size_t i;

	res->header = 1;
	if ((s = jstring(kv, n, "host", buf)) != NULL)
		kof_ca_copy(res->host, sizeof res->host, s, strlen(s));
	if ((s = jstring(kv, n, "started", buf)) != NULL)
		kof_ca_copy(res->started, sizeof res->started, s, strlen(s));
	if ((s = jstring(kv, n, "tool", buf)) != NULL)
		kof_ca_copy(res->tool, sizeof res->tool, s, strlen(s));
	if ((s = jstring(kv, n, "db", buf)) != NULL)
		kof_ca_copy(res->db, sizeof res->db, s, strlen(s));
	for (i = 0; i < sizeof par / sizeof par[0]; i++)
		if (jnum(jget(kv, n, par[i].k), &u) && u <= 0xffffffffu)
			*(uint32_t *)((char *)&m->params + par[i].off) = (uint32_t)u;
	if ((s = jstring(kv, n, "profiles", buf)) != NULL) {
		res->plan.profiles = (uint32_t)strtoul(s, NULL, 16);
		res->have_plan = 1;
	}
	if ((s = jstring(kv, n, "strategies", buf)) != NULL)
		res->plan.strategies = (uint32_t)strtoul(s, NULL, 16);
	if (why && why->kind == '[') {
		const char *p = why->v + 1, *e = why->v + why->vn - 1;

		while (res->plan.n_why < KOF_CA_PLAN_ROWS) {
			struct jkv w;
			const char *q;

			p = ws(p, e);
			if (p >= e || *p != '"' || !(q = str_end(p + 1, e)))
				break;
			w.kind = 's';
			w.v = p + 1;
			w.vn = (size_t)(q - p - 1);
			if (!jdec(&w, buf) || !(s = kof_ca_str(m, buf)))
				break;
			res->plan.why[res->plan.n_why++] = s;
			p = ws(q + 1, e);
			if (p < e && *p == ',')
				p++;
		}
	}
}

/* The next line into *buf (grown), without its newline. 1 a line, 0 the end, -1 a line over the bound. A last
 * line without its newline (a kill in the middle of a write) is returned like any other: the parse refuses it. */
static int next_line(FILE *in, char **buf, size_t *cap, size_t *len)
{
	int c;

	*len = 0;
	while ((c = fgetc(in)) != EOF) {
		if (c == '\n')
			return 1;
		if (*len + 2 > *cap) {
			size_t nc = *cap ? *cap * 2 : 4096;
			char *nb;

			if (nc > CA_LOAD_LINE_MAX)
				return -1;
			nb = realloc(*buf, nc);
			if (!nb)
				return -1;
			*buf = nb;
			*cap = nc;
		}
		(*buf)[(*len)++] = (char)c;
	}
	return *len ? 1 : 0;
}

int kof_ca_report_load(FILE *in, struct kof_ca_model *m, struct kof_ca_load_res *res)
{
	struct jkv *kv = malloc(CA_LOAD_KEYS * sizeof *kv);
	char *line = NULL, *buf = NULL;
	size_t cap = 0, len, bcap = 0;
	int rc;

	memset(res, 0, sizeof *res);
	if (!in || !m || !kv) {
		free(kv);
		return -1;
	}
	while ((rc = next_line(in, &line, &cap, &len)) != 0) {
		const struct jkv *t;
		enum kof_ca_entity e;
		int n;

		res->lines++;
		if (rc < 0) {
			int c;

			/* Over the bound: the rest of that line is skipped, the line is one bad line. */
			while ((c = fgetc(in)) != EOF && c != '\n')
				;
			res->bad++;
			continue;
		}
		if (len + 1 > bcap) {
			char *nb = realloc(buf, len + 1);

			if (!nb) {
				res->bad++;
				continue;
			}
			buf = nb;
			bcap = len + 1;
		}
		n = jparse(line, line + len, kv, CA_LOAD_KEYS);
		t = n > 0 ? jget(kv, n, "t") : NULL;
		if (!t || t->kind != 's') {
			res->bad++;
			continue;
		}
		if (t->vn == 6 && !memcmp(t->v, "header", 6)) {
			read_header(m, kv, n, buf, res);
		} else if (t->vn == 5 && !memcmp(t->v, "stage", 5)) {
			const char *s = jstring(kv, n, "stage", buf);
			uint64_t end = 0;

			kof_ca_copy(res->stage, sizeof res->stage, s ? s : "", s ? strlen(s) : 0);
			res->stage_end = jnum(jget(kv, n, "end"), &end) && end;
		} else if (t->vn == 7 && !memcmp(t->v, "trailer", 7)) {
			uint64_t u;

			/* The trailer says how many records came before it; a different count is lines lost. */
			if (jnum(jget(kv, n, "records"), &u) && u != res->records)
				res->bad += u > res->records ? u - res->records : res->records - u;
			if (jnum(jget(kv, n, "gap_lost"), &u))
				m->gap_lost = u;
			if (jnum(jget(kv, n, "sock_owner_incomplete"), &u) && u <= 0xffffffffu)
				m->sock_owner_incomplete = (uint32_t)u;
			res->complete = 1;
		} else if (entity_of(t->v, t->vn, &e)) {
			if (!place_row(m, e, kv, n, buf)) {
				res->bad++;
				continue;
			}
		} else {
			res->unknown++;
		}
		res->records++;
	}
	free(line);
	free(buf);
	free(kv);
	return 0;
}
