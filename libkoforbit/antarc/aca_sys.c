/*
 * aca_sys.c - the Linux probe and the host, account, package, kernel-module and socket collectors of CA.
 * Every path is read under the roots of the request (aca.h).
 */
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "aca.h"
#include "cautil.h"
#include "kofevt.h"

#define ACA_PATH 4096

/* A file under a root, whole up to the budget's cap. Records a gap for anything but "not there". */
static int read_under(const struct kofa_ca_req *rq, const char *root, const char *path, const char *who,
		      struct kof_ca_text *t)
{
	char full[ACA_PATH];

	memset(t, 0, sizeof *t);
	if (!kof_ca_join(full, sizeof full, root, path)) {
		kof_ca_gap(rq->m, who, path, KOF_CA_GAP_ERROR, 1, "path too long");
		return -1;
	}
	if (kof_ca_read_file(full, rq->m->budget.max_cfg_bytes, t) != 0) {
		if (t->err != ENOENT && t->err != ENOTDIR)
			kof_ca_gap(rq->m, who, path, t->err == EACCES || t->err == EPERM ? KOF_CA_GAP_EPERM :
				   KOF_CA_GAP_ERROR, 1, strerror(t->err));
		return -1;
	}
	if (t->truncated)
		kof_ca_gap(rq->m, who, path, KOF_CA_GAP_BUDGET, 1, "max_cfg_bytes");
	return 0;
}

/* KEY=value or KEY="value" of an os-release style file. */
static int kv_get(const struct kof_ca_text *t, const char *key, char *out, size_t cap)
{
	const char *cur = t->p, *end = t->p + t->n, *s;
	size_t n, kl = strlen(key);

	out[0] = 0;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		kof_ca_trim(&s, &n);
		if (n > kl && !memcmp(s, key, kl) && s[kl] == '=') {
			s += kl + 1;
			n -= kl + 1;
			if (n >= 2 && (s[0] == '"' || s[0] == '\'') && s[n - 1] == s[0]) {
				s++;
				n -= 2;
			}
			kof_ca_copy(out, cap, s, n);
			return 1;
		}
	}
	return 0;
}

static int exists_under(const char *root, const char *path)
{
	char full[ACA_PATH];
	struct stat st;

	return kof_ca_join(full, sizeof full, root, path) && lstat(full, &st) == 0;
}

/* /etc/services: the host's own name for a port. */
static void service_name(const struct kof_ca_text *svc, uint16_t port, char *out, size_t cap)
{
	const char *cur, *end, *s;
	size_t n;

	out[0] = 0;
	if (!svc || !svc->p)
		return;
	cur = svc->p;
	end = svc->p + svc->n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		const char *w, *c = s;
		size_t wn;
		char name[32], pp[32];
		unsigned long v;
		char *e;

		if (kof_ca_is_comment(s, n))
			continue;
		if (!kof_ca_next_word(&c, s + n, &w, &wn))
			continue;
		kof_ca_copy(name, sizeof name, w, wn);
		if (!kof_ca_next_word(&c, s + n, &w, &wn))
			continue;
		kof_ca_copy(pp, sizeof pp, w, wn);
		v = strtoul(pp, &e, 10);
		if (e == pp || strcmp(e, "/tcp") || v != port)
			continue;
		snprintf(out, cap, "%s", name);
		return;
	}
}

/* The LISTEN rows (state 0A) of one /proc/net/tcp-shaped table: their local ports. */
static void listen_ports(const struct kof_ca_text *t, struct kof_ca_probe *out, const struct kof_ca_text *svc)
{
	const char *cur = t->p, *end = t->p + t->n, *s;
	size_t n;
	int first = 1;

	while (kof_ca_next_line(&cur, end, &s, &n)) {
		char line[512], la[64];
		unsigned lp = 0, st = 0;
		uint32_t i;

		if (first) {
			first = 0;
			continue;
		}
		kof_ca_copy(line, sizeof line, s, n);
		if (sscanf(line, "%*s %63[0-9A-Fa-f]:%x %*s %x", la, &lp, &st) != 3 || st != 0x0a || lp > 0xffff)
			continue;
		for (i = 0; i < out->n_listen; i++)
			if (out->listen[i].port == lp)
				break;
		if (i < out->n_listen)
			continue;
		if (out->n_listen >= KOF_CA_PROBE_LISTEN) {
			out->listen_lost++;
			continue;
		}
		out->listen[out->n_listen].port = (uint16_t)lp;
		service_name(svc, (uint16_t)lp, out->listen[out->n_listen].service,
			     sizeof out->listen[out->n_listen].service);
		out->n_listen++;
	}
}

int kofa_ca_probe(const struct kof_ca_probe_req *rq, struct kof_ca_probe *out)
{
	struct kof_ca_model *scratch = kof_ca_model_new(NULL, NULL);
	struct kofa_ca_req r;
	struct kof_ca_text t, svc;
	static const char *const nets[] = { "net/tcp", "net/tcp6" };
	size_t i;

	memset(out, 0, sizeof *out);
	out->platform = KOF_PLAT_LINUX;
	out->euid = (uint32_t)geteuid();
	out->elevated = out->euid == 0;
	if (!scratch)
		return -1;
	r.m = scratch;
	r.roots = rq->roots;
	if (read_under(&r, rq->roots.fs, "/etc/os-release", "probe", &t) == 0 ||
	    read_under(&r, rq->roots.fs, "/usr/lib/os-release", "probe", &t) == 0) {
		kv_get(&t, "ID", out->os_id, sizeof out->os_id);
		kof_ca_text_free(&t);
	}
	if (exists_under(rq->roots.fs, "/var/lib/dpkg/status"))
		out->pkg |= KOF_CA_PKG_DPKG;
	if (exists_under(rq->roots.fs, "/var/lib/rpm") || exists_under(rq->roots.fs, "/usr/lib/sysimage/rpm"))
		out->pkg |= KOF_CA_PKG_RPM;
	if (exists_under(rq->roots.fs, "/var/lib/pacman/local"))
		out->pkg |= KOF_CA_PKG_PACMAN;
	if (exists_under(rq->roots.fs, "/run/systemd/system"))
		out->init |= KOF_CA_INIT_SYSTEMD;
	if (exists_under(rq->roots.fs, "/etc/init.d"))
		out->init |= KOF_CA_INIT_SYSV;
	memset(&svc, 0, sizeof svc);
	(void)read_under(&r, rq->roots.fs, "/etc/services", "probe", &svc);
	for (i = 0; i < sizeof nets / sizeof nets[0]; i++) {
		if (read_under(&r, rq->roots.proc, nets[i], "probe", &t) == 0) {
			listen_ports(&t, out, &svc);
			kof_ca_text_free(&t);
		}
	}
	kof_ca_text_free(&svc);
	kof_ca_model_free(scratch);
	return 0;
}

/* ---- host -------------------------------------------------------------------------------------------- */

static const char *first_line(struct kof_ca_model *m, const struct kof_ca_text *t)
{
	const char *cur = t->p, *end = t->p + t->n, *s;
	size_t n;

	if (!kof_ca_next_line(&cur, end, &s, &n))
		return kof_ca_str(m, "");
	kof_ca_trim(&s, &n);
	return kof_ca_strn(m, s, n);
}

static int64_t birth_ns(const char *root, const char *path)
{
	char full[ACA_PATH];
	struct statx sx;

	if (!kof_ca_join(full, sizeof full, root, path))
		return 0;
	if (statx(AT_FDCWD, full, AT_SYMLINK_NOFOLLOW, STATX_BTIME, &sx) != 0 || !(sx.stx_mask & STATX_BTIME))
		return 0;
	return (int64_t)sx.stx_btime.tv_sec * 1000000000LL + (int64_t)sx.stx_btime.tv_nsec;
}

uint32_t kofa_ca_host(const struct kofa_ca_req *rq)
{
	struct kof_ca_host *h;
	struct kof_ca_text t;
	struct timespec now;
	char v[256];
	int64_t b1, b2;

	h = kof_ca_add(rq->m, KOF_CA_E_HOST, "host", NULL);
	if (!h)
		return 0;
	h->platform = KOF_PLAT_LINUX;
	h->source = KOF_CA_SRC_FS;
	h->euid = (uint32_t)geteuid();
	if (clock_gettime(CLOCK_REALTIME, &now) == 0)
		h->collected_ns = (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
	if (read_under(rq, rq->roots.fs, "/etc/os-release", "host", &t) == 0) {
		if (kv_get(&t, "ID", v, sizeof v))
			h->os_id = kof_ca_str(rq->m, v);
		if (kv_get(&t, "VERSION_ID", v, sizeof v))
			h->os_version = kof_ca_str(rq->m, v);
		if (kv_get(&t, "PRETTY_NAME", v, sizeof v))
			h->os_name = kof_ca_str(rq->m, v);
		kof_ca_text_free(&t);
	}
	if (read_under(rq, rq->roots.proc, "sys/kernel/hostname", "host", &t) == 0 ||
	    read_under(rq, rq->roots.fs, "/etc/hostname", "host", &t) == 0) {
		h->hostname = first_line(rq->m, &t);
		kof_ca_text_free(&t);
	}
	if (read_under(rq, rq->roots.fs, "/etc/machine-id", "host", &t) == 0) {
		h->machine_id = first_line(rq->m, &t);
		kof_ca_text_free(&t);
	}
	if (read_under(rq, rq->roots.proc, "sys/kernel/osrelease", "host", &t) == 0) {
		h->kernel = first_line(rq->m, &t);
		kof_ca_text_free(&t);
	}
	if (read_under(rq, rq->roots.proc, "sys/kernel/tainted", "host", &t) == 0) {
		h->taint = strtoull(t.p, NULL, 10);
		kof_ca_text_free(&t);
	}
	if (read_under(rq, rq->roots.proc, "stat", "host", &t) == 0) {
		const char *p = strstr(t.p, "\nbtime ");

		if (p)
			h->boot_ns = (int64_t)strtoll(p + 7, NULL, 10) * 1000000000LL;
		kof_ca_text_free(&t);
	}
	/* The install time is the root directory's and the installer log's birth: times the system wrote and a
	 * user-mode tool cannot set (design.md P5b "before the install"). The earlier of the two. */
	b1 = birth_ns(rq->roots.fs, "/");
	b2 = birth_ns(rq->roots.fs, "/var/log/installer");
	h->install_ns = b1 && (!b2 || b1 < b2) ? b1 : b2;
	if (!h->os_id || !h->os_version || !h->os_name || !h->hostname || !h->machine_id || !h->kernel)
		kof_ca_gap(rq->m, "host", "host", KOF_CA_GAP_BUDGET, 1, "max_arena");
	return 1;
}

/* ---- accounts ---------------------------------------------------------------------------------------- */

uint32_t kofa_ca_users(const struct kofa_ca_req *rq)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t added = 0;

	if (read_under(rq, rq->roots.fs, "/etc/passwd", "users", &t) != 0) {
		kof_ca_gap(rq->m, "users", "/etc/passwd", KOF_CA_GAP_ABSENT, 1, "");
		return 0;
	}
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		const char *f[7];
		size_t fl[7];
		size_t k = 0;
		const char *p = s, *e = s + n;
		struct kof_ca_user *u;

		if (kof_ca_is_comment(s, n))
			continue;
		while (k < 7) {
			const char *c = memchr(p, ':', (size_t)(e - p));

			f[k] = p;
			fl[k] = c ? (size_t)(c - p) : (size_t)(e - p);
			k++;
			if (!c)
				break;
			p = c + 1;
		}
		if (k < 7) {
			kof_ca_gap(rq->m, "users", "/etc/passwd", KOF_CA_GAP_ERROR, 1, "short line");
			continue;
		}
		u = kof_ca_add(rq->m, KOF_CA_E_USER, "users", NULL);
		if (!u)
			break;
		{
			char num[16];

			u->source = KOF_CA_SRC_FS;
			kof_ca_copy(num, sizeof num, f[2], fl[2]);
			u->uid = (uint32_t)strtoul(num, NULL, 10);
			kof_ca_copy(num, sizeof num, f[3], fl[3]);
			u->gid = (uint32_t)strtoul(num, NULL, 10);
			u->name = kof_ca_strn(rq->m, f[0], fl[0]);
			u->home = kof_ca_strn(rq->m, f[5], fl[5]);
			u->shell = kof_ca_strn(rq->m, f[6], fl[6]);
			if (!u->name || !u->home || !u->shell) {
				u->name = u->name ? u->name : "";
				u->home = u->home ? u->home : "";
				u->shell = u->shell ? u->shell : "";
				kof_ca_gap(rq->m, "users", "user", KOF_CA_GAP_BUDGET, 1, "max_arena");
			}
		}
		added++;
	}
	kof_ca_text_free(&t);
	return added;
}

/* ---- packages (dpkg) --------------------------------------------------------------------------------- */

/* One installed package's .list: every path it owns becomes (or names) a file row with this package. */
static void dpkg_list(const struct kofa_ca_req *rq, const char *pkg, const char *arch, uint32_t prow)
{
	char rel[600];
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t owned = 0;

	snprintf(rel, sizeof rel, "/var/lib/dpkg/info/%s%s%s.list", pkg, arch[0] ? ":" : "", arch);
	if (read_under(rq, rq->roots.fs, rel, "packages", &t) != 0) {
		if (arch[0]) {
			snprintf(rel, sizeof rel, "/var/lib/dpkg/info/%s.list", pkg);
			if (read_under(rq, rq->roots.fs, rel, "packages", &t) != 0)
				return;
		} else {
			return;
		}
	}
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		char path[ACA_PATH];
		uint32_t f;
		struct kof_ca_file *fr;

		kof_ca_trim(&s, &n);
		if (!n || n >= sizeof path || s[0] != '/' || (n == 2 && s[1] == '.'))
			continue;
		kof_ca_copy(path, sizeof path, s, n);
		f = kof_ca_file_of(rq->m, path, "packages");
		if (f == KOF_CA_NONE)
			break;
		fr = kof_ca_row_mut(rq->m, KOF_CA_E_FILE, f);
		/* Two packages may list one directory; the first keeps it (a directory is not what a rule asks). */
		if (fr->package == KOF_CA_NONE)
			fr->package = prow;
		owned++;
	}
	kof_ca_text_free(&t);
	((struct kof_ca_package *)kof_ca_row_mut(rq->m, KOF_CA_E_PACKAGE, prow))->n_files = owned;
}

uint32_t kofa_ca_packages(const struct kofa_ca_req *rq)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	char pkg[256] = "", ver[256] = "", arch[64] = "";
	int installed = 0;
	uint32_t added = 0;

	if (read_under(rq, rq->roots.fs, "/var/lib/dpkg/status", "packages", &t) != 0) {
		/* TODO(owner): rpm (a database file, not text) and pacman are the next readers. */
		kof_ca_gap(rq->m, "packages", "/var/lib/dpkg/status", KOF_CA_GAP_ABSENT, 1, "no dpkg database");
		if (exists_under(rq->roots.fs, "/var/lib/rpm") || exists_under(rq->roots.fs, "/var/lib/pacman/local"))
			kof_ca_gap(rq->m, "packages", "rpm/pacman", KOF_CA_GAP_UNSUPPORTED, 1, "later phase");
		return 0;
	}
	cur = t.p;
	end = t.p + t.n;
	for (;;) {
		int more = kof_ca_next_line(&cur, end, &s, &n);

		if (!more || n == 0) {
			if (pkg[0] && installed) {
				uint32_t id;
				struct kof_ca_package *p = kof_ca_add(rq->m, KOF_CA_E_PACKAGE, "packages", &id);

				if (!p)
					break;
				p->source = KOF_CA_SRC_PKGDB;
				p->name = kof_ca_str(rq->m, pkg);
				p->version = kof_ca_str(rq->m, ver);
				p->manager = kof_ca_str(rq->m, "dpkg");
				if (!p->name || !p->version || !p->manager) {
					p->name = p->name ? p->name : "";
					p->version = p->version ? p->version : "";
					p->manager = p->manager ? p->manager : "";
				}
				dpkg_list(rq, pkg, arch, id);
				added++;
			}
			pkg[0] = ver[0] = arch[0] = 0;
			installed = 0;
			if (!more)
				break;
			continue;
		}
		if (n > 9 && !memcmp(s, "Package: ", 9))
			kof_ca_copy(pkg, sizeof pkg, s + 9, n - 9);
		else if (n > 9 && !memcmp(s, "Version: ", 9))
			kof_ca_copy(ver, sizeof ver, s + 9, n - 9);
		else if (n > 14 && !memcmp(s, "Architecture: ", 14))
			kof_ca_copy(arch, sizeof arch, s + 14, n - 14);
		else if (n > 8 && !memcmp(s, "Status: ", 8))
			/* The last word of "want flag status" is the state: "installed", and not "half-installed",
			 * "not-installed" or "config-files". */
			installed = n >= 8 + 10 && !memcmp(s + n - 10, " installed", 10);
	}
	kof_ca_text_free(&t);
	return added;
}

/* ---- kernel modules ---------------------------------------------------------------------------------- */

static uint32_t kmod_find(struct kof_ca_model *m, const char *name)
{
	uint32_t i, n = kof_ca_count(m, KOF_CA_E_KMOD);

	for (i = 0; i < n; i++)
		if (!strcmp(((const struct kof_ca_kmod *)kof_ca_row(m, KOF_CA_E_KMOD, i))->name, name))
			return i;
	return KOF_CA_NONE;
}

/* "a-b" and "a_b" name one module: the kernel stores '_'. */
static void kmod_norm(char *s)
{
	for (; *s; s++)
		if (*s == '-')
			*s = '_';
}

/* modules.dep of the running release: module name -> its file. */
static void kmod_paths(const struct kofa_ca_req *rq, const char *release)
{
	char rel[600];
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;

	snprintf(rel, sizeof rel, "/lib/modules/%s/modules.dep", release);
	if (read_under(rq, rq->roots.fs, rel, "kmods", &t) != 0)
		return;
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		const char *colon = memchr(s, ':', n), *b, *dot;
		char name[256], file[ACA_PATH];
		uint32_t k;
		struct kof_ca_kmod *km;

		if (!colon)
			continue;
		b = s;
		{
			const char *q;

			for (q = s; q < colon; q++)
				if (*q == '/')
					b = q + 1;
		}
		dot = memchr(b, '.', (size_t)(colon - b));
		kof_ca_copy(name, sizeof name, b, dot ? (size_t)(dot - b) : (size_t)(colon - b));
		kmod_norm(name);
		k = kmod_find(rq->m, name);
		if (k == KOF_CA_NONE)
			continue;
		km = kof_ca_row_mut(rq->m, KOF_CA_E_KMOD, k);
		snprintf(file, sizeof file, "/lib/modules/%s/%.*s", release, (int)(colon - s), s);
		km->path = kof_ca_str(rq->m, file);
		if (!km->path)
			km->path = "";
		km->file = kof_ca_file_of(rq->m, file, "kmods");
	}
	kof_ca_text_free(&t);
}

uint32_t kofa_ca_kmods(const struct kofa_ca_req *rq)
{
	struct kof_ca_text t;
	struct kof_ca_dir d;
	char full[ACA_PATH], release[128] = "";
	uint32_t added = 0, i;

	if (read_under(rq, rq->roots.proc, "modules", "kmods", &t) == 0) {
		const char *cur = t.p, *end = t.p + t.n, *s;
		size_t n;

		while (kof_ca_next_line(&cur, end, &s, &n)) {
			char line[1024], name[256], state[32] = "", taint[32] = "";
			unsigned long long size = 0;
			struct kof_ca_kmod *km;
			const char *par;

			kof_ca_copy(line, sizeof line, s, n);
			if (sscanf(line, "%255s %llu %*s %*s %31s", name, &size, state) < 2)
				continue;
			par = strrchr(line, '(');
			if (par && strchr(par, ')'))
				kof_ca_copy(taint, sizeof taint, par + 1, (size_t)(strchr(par, ')') - par - 1));
			kmod_norm(name);
			km = kof_ca_add(rq->m, KOF_CA_E_KMOD, "kmods", NULL);
			if (!km)
				break;
			km->source = KOF_CA_SRC_PROCFS;
			km->seen = KOF_CA_KM_PROCFS;
			km->name = kof_ca_str(rq->m, name);
			km->state = kof_ca_str(rq->m, state);
			km->taint = kof_ca_str(rq->m, taint);
			km->size = size;
			if (!km->name || !km->state || !km->taint) {
				km->name = km->name ? km->name : "";
				km->state = km->state ? km->state : "";
				km->taint = km->taint ? km->taint : "";
			}
			added++;
		}
		kof_ca_text_free(&t);
	} else {
		kof_ca_gap(rq->m, "kmods", "/proc/modules", KOF_CA_GAP_ABSENT, 1, "");
	}
	/*
	 * THE SECOND VIEW: a loadable module that is loaded has /sys/module/<name>/initstate (a built-in one has
	 * a directory and no initstate). A module in one view and not the other is the cross-view of T1014.
	 */
	if (!kof_ca_join(full, sizeof full, rq->roots.sys, "module") || kof_ca_list_dir(full, &d) != 0) {
		kof_ca_gap(rq->m, "kmods", "/sys/module", KOF_CA_GAP_ABSENT, 1, "");
		kof_ca_dir_free(&d);
	} else {
		for (i = 0; i < d.n; i++) {
			char rel[600];
			uint32_t k;
			struct kof_ca_kmod *km;

			snprintf(rel, sizeof rel, "module/%s/initstate", d.names[i]);
			if (!exists_under(rq->roots.sys, rel))
				continue;
			k = kmod_find(rq->m, d.names[i]);
			if (k != KOF_CA_NONE) {
				((struct kof_ca_kmod *)kof_ca_row_mut(rq->m, KOF_CA_E_KMOD, k))->seen |= KOF_CA_KM_SYSFS;
				continue;
			}
			km = kof_ca_add(rq->m, KOF_CA_E_KMOD, "kmods", NULL);
			if (!km)
				break;
			km->source = KOF_CA_SRC_SYSFS;
			km->seen = KOF_CA_KM_SYSFS;
			km->name = kof_ca_str(rq->m, d.names[i]);
			if (!km->name)
				km->name = "";
			added++;
		}
		kof_ca_dir_free(&d);
	}
	if (read_under(rq, rq->roots.proc, "sys/kernel/osrelease", "kmods", &t) == 0) {
		const char *cur = t.p, *s;
		size_t n;

		if (kof_ca_next_line(&cur, t.p + t.n, &s, &n)) {
			kof_ca_trim(&s, &n);
			kof_ca_copy(release, sizeof release, s, n);
		}
		kof_ca_text_free(&t);
	}
	if (release[0])
		kmod_paths(rq, release);
	return added;
}

/* ---- sockets ----------------------------------------------------------------------------------------- */

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/*
 * One address of /proc/net/tcp*: the kernel prints each 32-bit word of the address with %08X of its value
 * in HOST order, so on the little-endian hosts this collector runs on the bytes of a word come reversed.
 * Returns the number of address bytes (4 or 16), 0 on a malformed field.
 */
static int net_addr(const char *s, size_t n, uint8_t out[16])
{
	size_t w, k;

	if (n != 8 && n != 32)
		return 0;
	memset(out, 0, 16);
	for (w = 0; w < n / 8; w++) {
		uint32_t v = 0;

		for (k = 0; k < 8; k++) {
			int h = hexval(s[w * 8 + k]);

			if (h < 0)
				return 0;
			v = (v << 4) | (uint32_t)h;
		}
		out[w * 4 + 0] = (uint8_t)v;
		out[w * 4 + 1] = (uint8_t)(v >> 8);
		out[w * 4 + 2] = (uint8_t)(v >> 16);
		out[w * 4 + 3] = (uint8_t)(v >> 24);
	}
	return (int)(n / 2);
}

static uint32_t inet_table(const struct kofa_ca_req *rq, const char *rel, uint8_t proto, uint8_t v6)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t added = 0;
	int first = 1;

	if (read_under(rq, rq->roots.proc, rel, "sockets", &t) != 0)
		return 0;
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		char line[512], la[40], ra[40];
		unsigned lp, rp, st, uid;
		unsigned long long inode;
		struct kof_ca_socket *k;

		if (first) {
			first = 0;
			continue;
		}
		kof_ca_copy(line, sizeof line, s, n);
		if (sscanf(line, "%*s %39[0-9A-Fa-f]:%x %39[0-9A-Fa-f]:%x %x %*s %*s %*s %u %*s %llu",
			   la, &lp, ra, &rp, &st, &uid, &inode) != 7) {
			kof_ca_gap(rq->m, "sockets", rel, KOF_CA_GAP_ERROR, 1, "unreadable row");
			continue;
		}
		k = kof_ca_add(rq->m, KOF_CA_E_SOCKET, "sockets", NULL);
		if (!k)
			break;
		k->source = KOF_CA_SRC_PROCFS;
		k->proto = proto;
		k->v6 = v6;
		k->state = (uint8_t)st;
		(void)net_addr(la, strlen(la), k->laddr);
		(void)net_addr(ra, strlen(ra), k->raddr);
		k->lport = (uint16_t)lp;
		k->rport = (uint16_t)rp;
		k->uid = uid;
		k->inode = inode;
		added++;
	}
	kof_ca_text_free(&t);
	return added;
}

static uint32_t packet_table(const struct kofa_ca_req *rq)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t added = 0;
	int first = 1;

	if (read_under(rq, rq->roots.proc, "net/packet", "sockets", &t) != 0)
		return 0;
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		char line[512];
		unsigned uid;
		unsigned long long inode;
		struct kof_ca_socket *k;

		if (first) {
			first = 0;
			continue;
		}
		kof_ca_copy(line, sizeof line, s, n);
		if (sscanf(line, "%*s %*s %*s %*s %*s %*s %*s %u %llu", &uid, &inode) != 2)
			continue;
		k = kof_ca_add(rq->m, KOF_CA_E_SOCKET, "sockets", NULL);
		if (!k)
			break;
		k->source = KOF_CA_SRC_PROCFS;
		k->proto = KOF_CA_SK_PACKET;
		k->uid = uid;
		k->inode = inode;
		added++;
	}
	kof_ca_text_free(&t);
	return added;
}

static uint32_t unix_table(const struct kofa_ca_req *rq)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t added = 0;
	int first = 1;

	if (read_under(rq, rq->roots.proc, "net/unix", "sockets", &t) != 0)
		return 0;
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		char line[1200], path[1024] = "";
		unsigned st = 0;
		unsigned long long inode;
		struct kof_ca_socket *k;

		if (first) {
			first = 0;
			continue;
		}
		kof_ca_copy(line, sizeof line, s, n);
		if (sscanf(line, "%*s %*s %*s %*s %*s %x %llu %1023s", &st, &inode, path) < 2)
			continue;
		/* Only the named ones: a socket with no path and no listener is a process's private pipe. */
		if (!path[0])
			continue;
		k = kof_ca_add(rq->m, KOF_CA_E_SOCKET, "sockets", NULL);
		if (!k)
			break;
		k->source = KOF_CA_SRC_PROCFS;
		k->proto = KOF_CA_SK_UNIX;
		k->state = (uint8_t)st;
		k->inode = inode;
		k->path = kof_ca_str(rq->m, path);
		if (!k->path)
			k->path = "";
		added++;
	}
	kof_ca_text_free(&t);
	return added;
}

uint32_t kofa_ca_sockets(const struct kofa_ca_req *rq)
{
	uint32_t n = 0;

	n += inet_table(rq, "net/tcp", KOF_CA_SK_TCP, 0);
	n += inet_table(rq, "net/tcp6", KOF_CA_SK_TCP, 1);
	n += inet_table(rq, "net/udp", KOF_CA_SK_UDP, 0);
	n += inet_table(rq, "net/udp6", KOF_CA_SK_UDP, 1);
	n += inet_table(rq, "net/raw", KOF_CA_SK_RAW, 0);
	n += inet_table(rq, "net/raw6", KOF_CA_SK_RAW, 1);
	n += packet_table(rq);
	n += unix_table(rq);
	/* TODO(owner): the netlink sock_diag view (the second source of N-1) is the next collector. */
	kof_ca_gap(rq->m, "sockets", "sock_diag", KOF_CA_GAP_UNSUPPORTED, 1, "later phase: second view of N-1");
	return n;
}
