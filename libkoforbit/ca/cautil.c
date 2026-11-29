/* See cautil.h. */

#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#endif

#include "cautil.h"

int kof_ca_read_file(const char *path, uint64_t cap, struct kof_ca_text *out)
{
	FILE *f;
	size_t want, got = 0;

	memset(out, 0, sizeof *out);
	if (!path || !path[0]) {
		out->err = EINVAL;
		return -1;
	}
	f = fopen(path, "rb");
	if (!f) {
		out->err = errno ? errno : EIO;
		return -1;
	}
	if (cap > (uint64_t)((size_t)-1 / 2))
		cap = (uint64_t)((size_t)-1 / 2);
	want = (size_t)cap;
	/* Grown as it reads: a pseudo file in /proc reports size 0, so the size cannot be asked first. */
	{
		size_t room = want < 4096 ? want : 4096;

		out->p = malloc(room + 1);
		if (!out->p) {
			fclose(f);
			out->err = ENOMEM;
			return -1;
		}
		for (;;) {
			size_t r;

			if (got == room) {
				size_t nr;
				char *np;

				if (room >= want) {
					int c = fgetc(f);

					if (c != EOF)
						out->truncated = 1;
					break;
				}
				nr = room * 2 > want ? want : room * 2;
				np = realloc(out->p, nr + 1);
				if (!np) {
					free(out->p);
					out->p = NULL;
					fclose(f);
					out->err = ENOMEM;
					return -1;
				}
				out->p = np;
				room = nr;
			}
			r = fread(out->p + got, 1, room - got, f);
			got += r;
			if (r == 0)
				break;
		}
	}
	if (ferror(f)) {
		out->err = EIO;
		free(out->p);
		out->p = NULL;
		fclose(f);
		return -1;
	}
	fclose(f);
	out->p[got] = 0;
	out->n = got;
	return 0;
}

void kof_ca_text_free(struct kof_ca_text *t)
{
	if (!t)
		return;
	free(t->p);
	t->p = NULL;
	t->n = 0;
}

#ifndef _WIN32
static int cmp_name(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}
#endif

int kof_ca_list_dir(const char *path, struct kof_ca_dir *out)
{
	memset(out, 0, sizeof *out);
#ifdef _WIN32
	(void)path;
	out->err = ENOSYS;
	return -1;
#else
	{
		DIR *d = opendir(path);
		struct dirent *de;
		uint32_t cap = 0;

		if (!d) {
			out->err = errno ? errno : EIO;
			return -1;
		}
		while ((de = readdir(d)) != NULL) {
			char *nm;

			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
				continue;
			if (out->n == cap) {
				uint32_t nc = cap ? cap * 2u : 32u;
				char **nv;

				if (nc < cap) {
					out->err = ENOMEM;
					break;
				}
				nv = realloc(out->names, (size_t)nc * sizeof *nv);
				if (!nv) {
					out->err = ENOMEM;
					break;
				}
				out->names = nv;
				cap = nc;
			}
			nm = strdup(de->d_name);
			if (!nm) {
				out->err = ENOMEM;
				break;
			}
			out->names[out->n++] = nm;
		}
		closedir(d);
		if (out->n > 1)
			qsort(out->names, out->n, sizeof *out->names, cmp_name);
		return out->err ? -1 : 0;
	}
#endif
}

void kof_ca_dir_free(struct kof_ca_dir *d)
{
	uint32_t i;

	if (!d)
		return;
	for (i = 0; i < d->n; i++)
		free(d->names[i]);
	free(d->names);
	d->names = NULL;
	d->n = 0;
}

size_t kof_ca_join(char *out, size_t cap, const char *root, const char *path)
{
	size_t rn, pn;

	if (!cap)
		return 0;
	if (!path)
		path = "";
	if (!root || !root[0] || (root[0] == '/' && !root[1]))
		root = "";
	rn = strlen(root);
	while (rn && (root[rn - 1] == '/' || root[rn - 1] == '\\'))
		rn--;
	pn = strlen(path);
	if (rn && pn && path[0] != '/' && path[0] != '\\') {
		if (rn + 1 + pn + 1 > cap) {
			out[0] = 0;
			return 0;
		}
		memmove(out, root, rn);
		out[rn] = '/';
		memmove(out + rn + 1, path, pn + 1);
		return rn + 1 + pn;
	}
	if (rn + pn + 1 > cap) {
		out[0] = 0;
		return 0;
	}
	/* Aliasing: when `out` is `path` with no root, the move keeps it; with a root, path moves first. */
	memmove(out + rn, path, pn + 1);
	memmove(out, root, rn);
	return rn + pn;
}

size_t kof_ca_path2(char *out, size_t cap, const char *dir, const char *name)
{
	size_t dn = strlen(dir), nn = strlen(name), sep;

	if (!cap)
		return 0;
	sep = dn && (dir[dn - 1] == '/' || dir[dn - 1] == '\\') ? 0 : 1;
	if (dn + sep + nn + 1 > cap) {
		out[0] = 0;
		return 0;
	}
	/* `out` may be `dir`: move, and write nothing before the move. */
	memmove(out, dir, dn);
	if (sep)
		out[dn] = '/';
	memmove(out + dn + sep, name, nn + 1);
	return dn + sep + nn;
}

int kof_ca_next_line(const char **cur, const char *end, const char **s, size_t *n)
{
	const char *p = *cur, *e;

	if (!p || p >= end)
		return 0;
	e = memchr(p, '\n', (size_t)(end - p));
	if (!e)
		e = end;
	*s = p;
	*n = (size_t)(e - p);
	if (*n && p[*n - 1] == '\r')
		(*n)--;
	*cur = e < end ? e + 1 : end;
	return 1;
}

static int blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

void kof_ca_trim(const char **s, size_t *n)
{
	while (*n && blank(**s)) {
		(*s)++;
		(*n)--;
	}
	while (*n && blank((*s)[*n - 1]))
		(*n)--;
}

int kof_ca_is_comment(const char *s, size_t n)
{
	kof_ca_trim(&s, &n);
	return !n || s[0] == '#';
}

int kof_ca_next_word(const char **cur, const char *end, const char **w, size_t *n)
{
	const char *p = *cur;

	while (p < end && blank(*p))
		p++;
	if (p >= end) {
		*cur = end;
		return 0;
	}
	*w = p;
	if (*p == '"') {
		const char *q = memchr(p + 1, '"', (size_t)(end - p - 1));

		p = q ? q + 1 : end;
	} else {
		while (p < end && !blank(*p))
			p++;
	}
	*n = (size_t)(p - *w);
	*cur = p;
	return 1;
}

size_t kof_ca_copy(char *out, size_t cap, const char *s, size_t n)
{
	if (!cap)
		return 0;
	if (n > cap - 1)
		n = cap - 1;
	if (n)
		memcpy(out, s, n);
	out[n] = 0;
	return n;
}

int kof_ca_prefix_ci(const char *s, size_t n, const char *pre)
{
	size_t i;

	for (i = 0; pre[i]; i++) {
		char a, b;

		if (i >= n)
			return 0;
		a = s[i];
		b = pre[i];
		if (a >= 'A' && a <= 'Z')
			a = (char)(a - 'A' + 'a');
		if (b >= 'A' && b <= 'Z')
			b = (char)(b - 'A' + 'a');
		if (a != b)
			return 0;
	}
	return 1;
}

const char *kof_ca_basename(const char *path)
{
	const char *b = path ? path : "", *p;

	for (p = b; *p; p++)
		if (*p == '/' || *p == '\\')
			b = p + 1;
	return b;
}

size_t kof_ca_utc(int64_t secs, int compact, char *out, size_t cap)
{
	/* Days to a civil date in the proleptic Gregorian calendar (era arithmetic, exact for every int64 day
	 * count this can see): no gmtime, so one spelling on every platform and no shared static buffer. */
	int64_t days = secs / 86400, rem = secs % 86400, z, era, doe, yoe, y, doy, mp, d, mo;
	int n;

	if (rem < 0) {
		rem += 86400;
		days--;
	}
	z = days + 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = z - era * 146097;
	yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	y = yoe + era * 400;
	doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	mp = (5 * doy + 2) / 153;
	d = doy - (153 * mp + 2) / 5 + 1;
	mo = mp < 10 ? mp + 3 : mp - 9;
	if (mo <= 2)
		y++;
	n = snprintf(out, cap, compact ? "%04lld%02lld%02lldT%02lld%02lld%02lldZ" : "%04lld-%02lld-%02lldT%02lld:%02lld:%02lldZ",
		     (long long)y, (long long)mo, (long long)d, (long long)(rem / 3600), (long long)(rem / 60 % 60),
		     (long long)(rem % 60));
	if (n < 0 || (size_t)n >= cap) {
		if (cap)
			out[0] = 0;
		return 0;
	}
	return (size_t)n;
}
