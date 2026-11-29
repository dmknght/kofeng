/* ca_anom_util.c - the predicates the anomaly rules share (ca_anom.h, ca_int.h). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ca_int.h"
#include "cautil.h"
#include "kofevt.h"

void ca_fd_ev(struct ca_fd *f, uint8_t ent, uint32_t id, const char *field)
{
	if (f->n_ev >= sizeof f->ev / sizeof f->ev[0] || id == KOF_CA_NONE)
		return;
	f->ev[f->n_ev].entity = ent;
	f->ev[f->n_ev].id = id;
	f->ev[f->n_ev].field = field;
	f->n_ev++;
}

uint32_t ca_fd_add(struct kof_ca_model *m, const struct ca_fd *f)
{
	struct kof_ca_finding_req rq;

	memset(&rq, 0, sizeof rq);
	rq.rule = f->rule;
	rq.title = f->title;
	rq.technique = f->technique ? f->technique : "";
	rq.why = f->why;
	rq.att = f->att;
	rq.cls = f->cls;
	rq.entity = f->ent;
	rq.id = f->id;
	rq.prevalence = f->prevalence;
	rq.ev = f->ev;
	rq.n_ev = f->n_ev;
	return kof_ca_finding_add(m, &rq) == KOF_CA_NONE ? 0 : 1;
}

const struct kof_ca_file *ca_file(const struct kof_ca_model *m, uint32_t id)
{
	return id == KOF_CA_NONE ? NULL : kof_ca_row(m, KOF_CA_E_FILE, id);
}

uint32_t ca_dir_of(const struct kof_ca_model *m, uint32_t file)
{
	const struct kof_ca_file *f = ca_file(m, file);
	char d[4096];
	const char *b;
	size_t n;

	if (!f)
		return KOF_CA_NONE;
	if (f->parent != KOF_CA_NONE)
		return f->parent;
	b = kof_ca_basename(f->path);
	n = (size_t)(b - f->path);
	if (!n || n >= sizeof d)
		return KOF_CA_NONE;
	memcpy(d, f->path, n);
	/* "/x" is in "/", "C:\x" in "C:" (the inventory's root row), "/a/x" in "/a". */
	if (n > 1)
		n--;
	d[n] = 0;
	return kof_ca_file_find(m, d);
}

int ca_have_packages(const struct kof_ca_model *m)
{
	return kof_ca_count(m, KOF_CA_E_PACKAGE) > 0;
}

uint8_t ca_platform(const struct kof_ca_model *m)
{
	const struct kof_ca_host *h = kof_ca_row(m, KOF_CA_E_HOST, 0);

	return h ? h->platform : 0;
}

int ca_other_writes_file(const struct kof_ca_file *f)
{
	if (!f || f->attr_kind == KOF_CA_ATTR_WIN || !(f->flags & KOF_CA_FF_EXISTS))
		return 0;
	return (f->uid != 0 && (f->mode & 0200)) || ((f->mode & 0020) && f->gid != 0) || (f->mode & 0002);
}

int ca_other_writes_dir(const struct kof_ca_file *d)
{
	int sticky;

	if (!d || d->attr_kind == KOF_CA_ATTR_WIN || !(d->flags & KOF_CA_FF_EXISTS))
		return 0;
	sticky = (d->mode & 01000) != 0;
	/* With the sticky bit only a file's owner (root, here) may remove or rename it in the directory. */
	return (d->uid != 0 && (d->mode & 0200)) || (!sticky && (d->mode & 0020) && d->gid != 0) ||
	       (!sticky && (d->mode & 0002));
}

void ca_ext(const char *base, char *out, size_t cap)
{
	const char *dot = strrchr(base, '.');
	size_t i = 0;

	out[0] = 0;
	if (!dot || dot == base || !dot[1] || !cap)
		return;
	for (dot++; *dot && i + 1 < cap; dot++)
		out[i++] = (char)(*dot >= 'A' && *dot <= 'Z' ? *dot - 'A' + 'a' : *dot);
	out[i] = 0;
}

/* ---- names ----------------------------------------------------------------------------------------- */

/* The next code point of UTF-8 at s (len bytes): its value and length; length 0 for a malformed sequence. */
static uint32_t u8_next(const unsigned char *s, size_t len, size_t *used)
{
	uint32_t c;
	size_t n, i;

	*used = 0;
	if (!len)
		return 0;
	if (s[0] < 0x80) {
		*used = 1;
		return s[0];
	}
	if ((s[0] & 0xe0) == 0xc0) {
		n = 2;
		c = s[0] & 0x1fu;
	} else if ((s[0] & 0xf0) == 0xe0) {
		n = 3;
		c = s[0] & 0x0fu;
	} else if ((s[0] & 0xf8) == 0xf0) {
		n = 4;
		c = s[0] & 0x07u;
	} else {
		return 0;
	}
	if (len < n)
		return 0;
	for (i = 1; i < n; i++) {
		if ((s[i] & 0xc0) != 0x80)
			return 0;
		c = (c << 6) | (s[i] & 0x3fu);
	}
	/* Overlong forms are malformed. */
	if ((n == 2 && c < 0x80) || (n == 3 && c < 0x800) || (n == 4 && c < 0x10000))
		return 0;
	*used = n;
	return c;
}

/*
 * The code points a listing does not show as themselves: C0/C1 controls, DEL, the Unicode format characters
 * (Cf: soft hyphen, zero-width space/joiners, the bidirectional controls U+200E..U+200F, U+202A..U+202E,
 * U+2066..U+2069, U+2060..U+2064, U+FEFF) and the space separators other than U+0020 (Zs: U+00A0, U+1680,
 * U+2000..U+200A, U+202F, U+205F, U+3000) and the line/paragraph separators. These are categories of the
 * Unicode standard, not a list of bad names.
 */
static int hidden_cp(uint32_t c)
{
	if (c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0))
		return 1;
	if (c == 0xa0 || c == 0xad || c == 0x1680 || c == 0x180e)
		return 1;
	if ((c >= 0x2000 && c <= 0x200f) || (c >= 0x2028 && c <= 0x202f) || (c >= 0x205f && c <= 0x2064) ||
	    (c >= 0x2066 && c <= 0x206f))
		return 1;
	return c == 0x3000 || c == 0xfeff;
}

int kof_ca_name_hidden(const char *name, char *why, size_t cap)
{
	const unsigned char *s = (const unsigned char *)name;
	size_t len = strlen(name), i = 0, used;
	int dots_only = len > 0;

	if (cap)
		why[0] = 0;
	while (i < len) {
		uint32_t c = u8_next(s + i, len - i, &used);

		if (!used) {
			snprintf(why, cap, "byte 0x%02x at %zu is not UTF-8", s[i], i);
			return 1;
		}
		if (hidden_cp(c)) {
			snprintf(why, cap, "U+%04X at byte %zu", (unsigned)c, i);
			return 1;
		}
		if (c != '.')
			dots_only = 0;
		i += used;
	}
	if (dots_only && strcmp(name, ".") && strcmp(name, "..")) {
		snprintf(why, cap, "a name of dots only");
		return 1;
	}
	if (len && (name[len - 1] == ' ')) {
		snprintf(why, cap, "a trailing space");
		return 1;
	}
	return 0;
}

size_t kof_ca_name_visible(const char *name, char *out, size_t cap)
{
	const unsigned char *s = (const unsigned char *)name;
	size_t len = strlen(name), i = 0, k = 0, used;

	if (!cap)
		return 0;
	while (i < len) {
		uint32_t c = u8_next(s + i, len - i, &used);

		if (!used) {
			i++;
			continue;
		}
		if (!hidden_cp(c)) {
			if (k + used >= cap)
				break;
			memcpy(out + k, s + i, used);
			k += used;
		}
		i += used;
	}
	while (k && out[k - 1] == ' ')
		k--;
	out[k] = 0;
	return k;
}

uint32_t kof_ca_edit_distance(const char *a, const char *b, uint32_t max)
{
	size_t la = strlen(a), lb = strlen(b), i, j;
	uint32_t row[256], best;

	if (la > 255 || lb > 255)
		return max + 1;
	if ((la > lb ? la - lb : lb - la) > max)
		return max + 1;
	for (j = 0; j <= lb; j++)
		row[j] = (uint32_t)j;
	for (i = 1; i <= la; i++) {
		uint32_t prev = row[0], cur;

		row[0] = (uint32_t)i;
		best = row[0];
		for (j = 1; j <= lb; j++) {
			uint32_t del = row[j] + 1, ins = row[j - 1] + 1, sub = prev + (a[i - 1] != b[j - 1]);

			cur = del < ins ? del : ins;
			if (sub < cur)
				cur = sub;
			prev = row[j];
			row[j] = cur;
			if (cur < best)
				best = cur;
		}
		if (best > max)
			return max + 1;
	}
	return row[lb] > max ? max + 1 : row[lb];
}

int kof_ca_magic_exec(const uint8_t magic[16])
{
	return (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') ||
	       (magic[0] == 'M' && magic[1] == 'Z') || (magic[0] == '#' && magic[1] == '!');
}
