/*
 * aca_startup.c - Linux startup, one function per mechanism (the owner's list, 2026-11-23), each returning
 * persistence rows: the technique (KOF_ATT_*), the carrier (`location`: the file), the entry's name, the raw
 * line, the command it runs and, when the entry IS a file that runs (an init script, a cron.daily script, a
 * shell rc file), that file as the target.
 *
 * WHERE TO LOOK IS THE MECHANISM'S OWN DEFINITION (the directories systemd, cron, PAM ... read), not a list
 * of suspicious names: every entry found is a row, and whether it is anomalous is the anomaly API's question
 * (ca_anom.h), answered from invariants and from this host's own distribution.
 *
 * Per-user locations are read under every home directory of the user rows (kofa_ca_users runs first).
 */
#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "aca.h"
#include "aca_int.h"
#include "cautil.h"
#include "kofevt.h"

/* ---- shared ----------------------------------------------------------------------------------------- */

int aca_read(const struct kofa_ca_req *rq, const char *path, const char *who, struct kof_ca_text *t)
{
	char full[ACA_PATH];

	memset(t, 0, sizeof *t);
	if (!kof_ca_join(full, sizeof full, rq->roots.fs, path)) {
		kof_ca_gap(rq->m, who, path, KOF_CA_GAP_ERROR, 1, "path too long");
		return -1;
	}
	if (kof_ca_read_file(full, rq->m->budget.max_cfg_bytes, t) != 0) {
		if (t->err != ENOENT && t->err != ENOTDIR && t->err != EISDIR)
			kof_ca_gap(rq->m, who, path, t->err == EACCES || t->err == EPERM ? KOF_CA_GAP_EPERM :
				   KOF_CA_GAP_ERROR, 1, strerror(t->err));
		return -1;
	}
	if (t->truncated)
		kof_ca_gap(rq->m, who, path, KOF_CA_GAP_BUDGET, 1, "max_cfg_bytes");
	return 0;
}

int aca_kind(const struct kofa_ca_req *rq, const char *path)
{
	char full[ACA_PATH];
	struct stat st;

	if (!kof_ca_join(full, sizeof full, rq->roots.fs, path) || lstat(full, &st) != 0)
		return 0;
	if (S_ISDIR(st.st_mode))
		return 'd';
	if (S_ISLNK(st.st_mode))
		return 'l';
	if (S_ISREG(st.st_mode))
		return 'f';
	return 'o';
}

int aca_list(const struct kofa_ca_req *rq, const char *dir, const char *who, struct kof_ca_dir *d)
{
	char full[ACA_PATH];

	memset(d, 0, sizeof *d);
	if (!kof_ca_join(full, sizeof full, rq->roots.fs, dir))
		return -1;
	if (kof_ca_list_dir(full, d) != 0) {
		if (d->err != ENOENT && d->err != ENOTDIR)
			kof_ca_gap(rq->m, who, dir, d->err == EACCES || d->err == EPERM ? KOF_CA_GAP_EPERM :
				   KOF_CA_GAP_ERROR, 1, strerror(d->err));
		kof_ca_dir_free(d);
		return -1;
	}
	return 0;
}

uint32_t aca_row(const struct kofa_ca_req *rq, const struct aca_row_in *in)
{
	struct kof_ca_persist_in p;
	uint32_t id;

	memset(&p, 0, sizeof p);
	p.att = in->att;
	p.flags = in->flags;
	p.source = KOF_CA_SRC_FS;
	p.mech = in->mech;
	p.location = in->location;
	p.name = in->name;
	p.raw = in->raw;
	p.cmdline = in->cmdline;
	p.target = in->target;
	p.user = in->user;
	p.cfg_file = in->location && in->location[0] == '/' ? kof_ca_file_of(rq->m, in->location, in->mech)
							    : KOF_CA_NONE;
	id = kof_ca_persist_add(rq->m, &p);
	return id == KOF_CA_NONE ? 0 : 1;
}

/* Every file directly in `dir` (regular or a link; the entry kind is the caller's to judge) as one row whose
 * target is the file itself: a directory of scripts that run (cron.daily, update-motd.d, init.d ...). */
static uint32_t dir_of_scripts(const struct kofa_ca_req *rq, const char *dir, uint16_t att, const char *mech,
			       const char *user)
{
	struct kof_ca_dir d;
	uint32_t i, n = 0;

	if (aca_list(rq, dir, mech, &d) != 0)
		return 0;
	for (i = 0; i < d.n; i++) {
		char p[ACA_PATH];
		struct aca_row_in in;
		int k;

		if (!kof_ca_path2(p, sizeof p, dir, d.names[i]))
			continue;
		k = aca_kind(rq, p);
		if (k != 'f' && k != 'l')
			continue;
		memset(&in, 0, sizeof in);
		in.att = att;
		in.mech = mech;
		in.location = p;
		in.name = d.names[i];
		in.target = p;
		in.user = user;
		n += aca_row(rq, &in);
	}
	kof_ca_dir_free(&d);
	return n;
}

/* A file that runs as a whole when it exists (rc.local, a shell rc file). */
static uint32_t whole_file(const struct kofa_ca_req *rq, const char *path, uint16_t att, const char *mech,
			   const char *user)
{
	struct aca_row_in in;
	int k = aca_kind(rq, path);

	if (k != 'f' && k != 'l')
		return 0;
	memset(&in, 0, sizeof in);
	in.att = att;
	in.mech = mech;
	in.location = path;
	in.name = kof_ca_basename(path);
	in.target = path;
	in.user = user;
	return aca_row(rq, &in);
}

/* ---- systemd ---------------------------------------------------------------------------------------- */

static const char *const unit_dirs[] = {
	"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
	"/usr/lib/systemd/system", "/lib/systemd/system",
	"/etc/systemd/user", "/run/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user",
};
static const char *const unit_dirs_home[] = { ".config/systemd/user", ".local/share/systemd/user" };

static int has_suffix(const char *s, const char *suf)
{
	size_t a = strlen(s), b = strlen(suf);

	return a > b && !strcmp(s + a - b, suf);
}

/* The Exec* lines of one unit or drop-in file (continuation lines joined; the @-:+! prefixes kept in raw and
 * dropped from the command). */
static uint32_t unit_execs(const struct kofa_ca_req *rq, const char *path, const char *mech, const char *user)
{
	struct kof_ca_text t;
	const char *cur, *end, *s;
	size_t n;
	uint32_t added = 0;
	char *line;

	if (aca_read(rq, path, mech, &t) != 0)
		return 0;
	line = malloc(t.n + 1);
	if (!line) {
		kof_ca_text_free(&t);
		return 0;
	}
	cur = t.p;
	end = t.p + t.n;
	while (kof_ca_next_line(&cur, end, &s, &n)) {
		size_t ln = 0, k;
		const char *eq;

		kof_ca_trim(&s, &n);
		if (!n || s[0] == '#' || s[0] == ';')
			continue;
		memcpy(line, s, n);
		ln = n;
		/* A trailing backslash continues the line. */
		while (ln && line[ln - 1] == '\\' && kof_ca_next_line(&cur, end, &s, &n)) {
			ln--;
			line[ln++] = ' ';
			kof_ca_trim(&s, &n);
			memcpy(line + ln, s, n);
			ln += n;
		}
		line[ln] = 0;
		eq = strchr(line, '=');
		if (!eq || !kof_ca_prefix_ci(line, ln, "Exec") || !strncmp(line, "ExecSearchPath", 14))
			continue;
		{
			char key[64];
			const char *v = eq + 1;
			struct aca_row_in in;

			kof_ca_copy(key, sizeof key, line, (size_t)(eq - line));
			for (k = strlen(key); k && (key[k - 1] == ' ' || key[k - 1] == '\t'); k--)
				key[k - 1] = 0;
			while (*v == ' ' || *v == '\t')
				v++;
			memset(&in, 0, sizeof in);
			in.att = KOF_ATT_SYSTEMD;
			in.mech = mech;
			in.location = path;
			in.name = key;
			in.raw = line;
			while (*v == '@' || *v == '-' || *v == ':' || *v == '+' || *v == '!')
				v++;
			in.cmdline = v;
			in.user = user;
			if (*v)
				added += aca_row(rq, &in);
		}
	}
	free(line);
	kof_ca_text_free(&t);
	return added;
}

static uint32_t unit_dir(const struct kofa_ca_req *rq, const char *dir, const char *user, int dropins)
{
	struct kof_ca_dir d;
	uint32_t i, n = 0;

	if (aca_list(rq, dir, "systemd", &d) != 0)
		return 0;
	for (i = 0; i < d.n; i++) {
		char p[ACA_PATH];

		if (!kof_ca_path2(p, sizeof p, dir, d.names[i]))
			continue;
		if (!dropins && (has_suffix(d.names[i], ".service") || has_suffix(d.names[i], ".socket")) &&
		    aca_kind(rq, p) == 'f') {
			n += unit_execs(rq, p, "kofa_ca_st_systemd_units", user);
		} else if (dropins && has_suffix(d.names[i], ".d") && aca_kind(rq, p) == 'd') {
			struct kof_ca_dir dd;
			uint32_t j;

			if (aca_list(rq, p, "systemd", &dd) != 0)
				continue;
			for (j = 0; j < dd.n; j++) {
				char q[ACA_PATH];

				if (!has_suffix(dd.names[j], ".conf"))
					continue;
				if (!kof_ca_path2(q, sizeof q, p, dd.names[j]))
			continue;
				n += unit_execs(rq, q, "kofa_ca_st_systemd_dropins", user);
			}
			kof_ca_dir_free(&dd);
		}
	}
	kof_ca_dir_free(&d);
	return n;
}

static uint32_t each_unit_dir(const struct kofa_ca_req *rq, int dropins)
{
	uint32_t n = 0, i, u, nu = kof_ca_count(rq->m, KOF_CA_E_USER);
	size_t k;

	for (k = 0; k < sizeof unit_dirs / sizeof unit_dirs[0]; k++)
		n += unit_dir(rq, unit_dirs[k], "", dropins);
	for (u = 0; u < nu; u++) {
		const struct kof_ca_user *us = kof_ca_row(rq->m, KOF_CA_E_USER, u);

		if (!us->home[0] || !strcmp(us->home, "/"))
			continue;
		for (i = 0; i < sizeof unit_dirs_home / sizeof unit_dirs_home[0]; i++) {
			char p[ACA_PATH];

			if (!kof_ca_path2(p, sizeof p, us->home, unit_dirs_home[i]))
			continue;
			n += unit_dir(rq, p, us->name, dropins);
		}
	}
	return n;
}

uint32_t kofa_ca_st_systemd_units(const struct kofa_ca_req *rq)
{
	return each_unit_dir(rq, 0);
}

uint32_t kofa_ca_st_systemd_dropins(const struct kofa_ca_req *rq)
{
	return each_unit_dir(rq, 1);
}

/* A timer runs Unit= or, without one, the service of its own name. */
uint32_t kofa_ca_st_systemd_timers(const struct kofa_ca_req *rq)
{
	size_t k;
	uint32_t n = 0;

	for (k = 0; k < sizeof unit_dirs / sizeof unit_dirs[0]; k++) {
		struct kof_ca_dir d;
		uint32_t i;

		if (aca_list(rq, unit_dirs[k], "systemd", &d) != 0)
			continue;
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH], unit[256], when[256] = "";
			struct kof_ca_text t;
			const char *cur, *s;
			size_t ln;
			struct aca_row_in in;

			if (!has_suffix(d.names[i], ".timer"))
				continue;
			if (!kof_ca_path2(p, sizeof p, unit_dirs[k], d.names[i]))
			continue;
			if (aca_kind(rq, p) != 'f' || aca_read(rq, p, "systemd", &t) != 0)
				continue;
			snprintf(unit, sizeof unit, "%.*s.service", (int)(strlen(d.names[i]) - 6), d.names[i]);
			cur = t.p;
			while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
				kof_ca_trim(&s, &ln);
				if (ln > 5 && !memcmp(s, "Unit=", 5))
					kof_ca_copy(unit, sizeof unit, s + 5, ln - 5);
				else if (ln > 3 && s[0] == 'O' && s[1] == 'n' && memchr(s, '=', ln) && !when[0])
					kof_ca_copy(when, sizeof when, s, ln);
			}
			kof_ca_text_free(&t);
			memset(&in, 0, sizeof in);
			in.att = KOF_ATT_SYSTEMD_TIMER;
			in.mech = "kofa_ca_st_systemd_timers";
			in.location = p;
			in.name = unit;
			in.raw = when;
			in.user = "";
			n += aca_row(rq, &in);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

uint32_t kofa_ca_st_systemd_generators(const struct kofa_ca_req *rq)
{
	static const char *const dirs[] = {
		"/etc/systemd/system-generators", "/run/systemd/system-generators",
		"/usr/local/lib/systemd/system-generators", "/usr/lib/systemd/system-generators",
		"/lib/systemd/system-generators", "/etc/systemd/user-generators",
		"/usr/local/lib/systemd/user-generators", "/usr/lib/systemd/user-generators",
		"/usr/lib/systemd/system-environment-generators", "/etc/systemd/system-environment-generators",
	};
	size_t k;
	uint32_t n = 0;

	for (k = 0; k < sizeof dirs / sizeof dirs[0]; k++)
		n += dir_of_scripts(rq, dirs[k], KOF_ATT_SYSTEMD_GENERATOR, "kofa_ca_st_systemd_generators", "");
	return n;
}

/* ---- SysV, rc.local --------------------------------------------------------------------------------- */

uint32_t kofa_ca_st_sysv(const struct kofa_ca_req *rq)
{
	static const char *const rc[] = { "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d",
					  "/etc/rc5.d", "/etc/rc6.d", "/etc/rcS.d", "/etc/rc.d/init.d" };
	uint32_t n = dir_of_scripts(rq, "/etc/init.d", KOF_ATT_RC_SCRIPT, "kofa_ca_st_sysv", "");
	size_t k;

	for (k = 0; k < sizeof rc / sizeof rc[0]; k++)
		n += dir_of_scripts(rq, rc[k], KOF_ATT_RC_SCRIPT, "kofa_ca_st_sysv", "");
	/* Upstart jobs, the same mechanism's other carrier (said in the report: not in the owner's list). */
	n += dir_of_scripts(rq, "/etc/init", KOF_ATT_RC_SCRIPT, "kofa_ca_st_sysv", "");
	return n;
}

uint32_t kofa_ca_st_rc_local(const struct kofa_ca_req *rq)
{
	return whole_file(rq, "/etc/rc.local", KOF_ATT_RC_SCRIPT, "kofa_ca_st_rc_local", "") +
	       whole_file(rq, "/etc/rc.d/rc.local", KOF_ATT_RC_SCRIPT, "kofa_ca_st_rc_local", "");
}

/* ---- cron, at --------------------------------------------------------------------------------------- */

/*
 * One crontab line: "m h dom mon dow [user] command", or "@word [user] command". `sys` says the table has the
 * user column (/etc/crontab, /etc/cron.d). An assignment line (NAME=value before any blank) is not an entry.
 * Returns 1 and the parts, 0 for a line that is not an entry.
 */
int aca_cron_line(const char *s, size_t n, int sys, struct aca_cron *out)
{
	const char *cur = s, *end = s + n, *w;
	size_t wn, fields, i;

	memset(out, 0, sizeof *out);
	kof_ca_trim(&s, &n);
	if (!n || s[0] == '#')
		return 0;
	for (i = 0; i < n && s[i] != ' ' && s[i] != '\t'; i++)
		if (s[i] == '=')
			return 0;
	cur = s;
	end = s + n;
	fields = s[0] == '@' ? 1 : 5;
	for (i = 0; i < fields; i++) {
		if (!kof_ca_next_word(&cur, end, &w, &wn))
			return 0;
	}
	out->when = s;
	out->when_n = (size_t)(w + wn - s);
	if (sys) {
		if (!kof_ca_next_word(&cur, end, &w, &wn))
			return 0;
		out->user = w;
		out->user_n = wn;
	}
	while (cur < end && (*cur == ' ' || *cur == '\t'))
		cur++;
	if (cur >= end)
		return 0;
	out->cmd = cur;
	out->cmd_n = (size_t)(end - cur);
	return 1;
}

static uint32_t crontab(const struct kofa_ca_req *rq, const char *path, int sys, const char *owner)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t n;
	uint32_t added = 0, lineno = 0;

	if (aca_kind(rq, path) != 'f' || aca_read(rq, path, "cron", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &n)) {
		struct aca_cron c;
		struct aca_row_in in;
		char user[128], cmd[4096], raw[4096], nm[32];

		lineno++;
		if (!aca_cron_line(s, n, sys, &c))
			continue;
		kof_ca_copy(user, sizeof user, sys ? c.user : owner, sys ? c.user_n : strlen(owner));
		kof_ca_copy(cmd, sizeof cmd, c.cmd, c.cmd_n);
		kof_ca_copy(raw, sizeof raw, s, n);
		snprintf(nm, sizeof nm, "line %u", lineno);
		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_CRON;
		in.mech = "kofa_ca_st_cron";
		in.location = path;
		in.name = nm;
		in.raw = raw;
		in.cmdline = cmd;
		in.user = user;
		added += aca_row(rq, &in);
	}
	kof_ca_text_free(&t);
	return added;
}

uint32_t kofa_ca_st_cron(const struct kofa_ca_req *rq)
{
	static const char *const periodic[] = { "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
						"/etc/cron.monthly", "/etc/cron.yearly" };
	static const char *const spools[] = { "/var/spool/cron/crontabs", "/var/spool/cron" };
	uint32_t n = crontab(rq, "/etc/crontab", 1, "") + crontab(rq, "/etc/anacrontab", 0, "root");
	struct kof_ca_dir d;
	size_t k;
	uint32_t i;

	if (aca_list(rq, "/etc/cron.d", "cron", &d) == 0) {
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];

			snprintf(p, sizeof p, "/etc/cron.d/%s", d.names[i]);
			n += crontab(rq, p, 1, "");
		}
		kof_ca_dir_free(&d);
	}
	for (k = 0; k < sizeof periodic / sizeof periodic[0]; k++)
		n += dir_of_scripts(rq, periodic[k], KOF_ATT_CRON, "kofa_ca_st_cron", "root");
	/* A user's spool is named after the user and has no user column. */
	for (k = 0; k < sizeof spools / sizeof spools[0]; k++) {
		if (aca_list(rq, spools[k], "cron", &d) != 0)
			continue;
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];

			if (!kof_ca_path2(p, sizeof p, spools[k], d.names[i]))
			continue;
			n += crontab(rq, p, 0, d.names[i]);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

uint32_t kofa_ca_st_at(const struct kofa_ca_req *rq)
{
	return dir_of_scripts(rq, "/var/spool/cron/atjobs", KOF_ATT_AT_JOB, "kofa_ca_st_at", "") +
	       dir_of_scripts(rq, "/var/spool/at", KOF_ATT_AT_JOB, "kofa_ca_st_at", "");
}

/* ---- shell start files ------------------------------------------------------------------------------ */

uint32_t kofa_ca_st_shell_rc(const struct kofa_ca_req *rq)
{
	static const char *const sys[] = { "/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/environment",
					   "/etc/zsh/zshenv", "/etc/zsh/zprofile", "/etc/zsh/zshrc",
					   "/etc/zsh/zlogin", "/etc/zshenv", "/etc/zprofile", "/etc/zshrc",
					   "/etc/csh.cshrc", "/etc/csh.login", "/etc/fish/config.fish" };
	static const char *const home[] = { ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
					    ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".cshrc", ".tcshrc",
					    ".config/fish/config.fish" };
	uint32_t n = 0, u, nu = kof_ca_count(rq->m, KOF_CA_E_USER);
	size_t k;

	for (k = 0; k < sizeof sys / sizeof sys[0]; k++)
		n += whole_file(rq, sys[k], KOF_ATT_SHELL_PROFILE, "kofa_ca_st_shell_rc", "");
	n += dir_of_scripts(rq, "/etc/profile.d", KOF_ATT_SHELL_PROFILE, "kofa_ca_st_shell_rc", "");
	for (u = 0; u < nu; u++) {
		const struct kof_ca_user *us = kof_ca_row(rq->m, KOF_CA_E_USER, u);

		if (!us->home[0] || !strcmp(us->home, "/"))
			continue;
		for (k = 0; k < sizeof home / sizeof home[0]; k++) {
			char p[ACA_PATH];

			if (!kof_ca_path2(p, sizeof p, us->home, home[k]))
			continue;
			n += whole_file(rq, p, KOF_ATT_SHELL_PROFILE, "kofa_ca_st_shell_rc", us->name);
		}
	}
	return n;
}

/* ---- the dynamic loader ----------------------------------------------------------------------------- */

/* One row per whitespace-separated word of a file (ld.so.preload lists libraries, one or more per line). */
static uint32_t words_of(const struct kofa_ca_req *rq, const char *path, uint16_t att, const char *mech,
			 int as_target)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t n;
	uint32_t added = 0;

	if (aca_read(rq, path, mech, &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &n)) {
		const char *wc = s, *w;
		size_t wn;

		if (kof_ca_is_comment(s, n))
			continue;
		/* ld.so.conf's "include <glob>" names files this collector reads on their own. */
		{
			const char *ts = s;
			size_t tn = n;

			kof_ca_trim(&ts, &tn);
			if (tn > 8 && !memcmp(ts, "include", 7) && (ts[7] == ' ' || ts[7] == '\t'))
				continue;
		}
		while (kof_ca_next_word(&wc, s + n, &w, &wn)) {
			char word[ACA_PATH];
			struct aca_row_in in;

			if (w[0] == '#')
				break;
			kof_ca_copy(word, sizeof word, w, wn);
			memset(&in, 0, sizeof in);
			in.att = att;
			in.mech = mech;
			in.location = path;
			in.name = word;
			in.raw = word;
			in.target = as_target ? word : "";
			in.user = "";
			added += aca_row(rq, &in);
		}
	}
	kof_ca_text_free(&t);
	return added;
}

uint32_t kofa_ca_st_ld_preload(const struct kofa_ca_req *rq)
{
	return words_of(rq, "/etc/ld.so.preload", KOF_ATT_LD_PRELOAD, "kofa_ca_st_ld_preload", 1);
}

uint32_t kofa_ca_st_ld_conf(const struct kofa_ca_req *rq)
{
	struct kof_ca_dir d;
	uint32_t n = words_of(rq, "/etc/ld.so.conf", KOF_ATT_LD_PRELOAD, "kofa_ca_st_ld_conf", 0), i;

	if (aca_list(rq, "/etc/ld.so.conf.d", "kofa_ca_st_ld_conf", &d) == 0) {
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];

			if (!has_suffix(d.names[i], ".conf"))
				continue;
			snprintf(p, sizeof p, "/etc/ld.so.conf.d/%s", d.names[i]);
			n += words_of(rq, p, KOF_ATT_LD_PRELOAD, "kofa_ca_st_ld_conf", 0);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}
