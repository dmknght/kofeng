/*
 * aca_startup2.c - Linux startup, the second half (aca_startup.c has the first and the shared helpers):
 * PAM, sshd, authorized_keys, udev, module loading, XDG autostart, motd, NetworkManager dispatcher,
 * package manager hooks, X session files, and kofa_ca_startup which runs every mechanism.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aca.h"
#include "aca_int.h"
#include "cautil.h"
#include "kofevt.h"

static int has_suffix(const char *s, const char *suf)
{
	size_t a = strlen(s), b = strlen(suf);

	return a > b && !strcmp(s + a - b, suf);
}

static void row_simple(const struct kofa_ca_req *rq, uint32_t *n, const struct aca_row_in *in)
{
	*n += aca_row(rq, in);
}

/* ---- PAM ----------------------------------------------------------------------------------------- */

/* The directories PAM loads a relative module name from: the build's security dir, which is <libdir>/security
 * for every libdir the distribution has (lib, lib64, the multiarch triplets under /lib and /usr/lib). */
static uint32_t pam_dirs(const struct kofa_ca_req *rq, char dirs[][256], uint32_t cap)
{
	static const char *const fixed[] = { "/lib/security", "/lib64/security", "/usr/lib/security",
					     "/usr/lib64/security" };
	static const char *const bases[] = { "/lib", "/usr/lib" };
	uint32_t n = 0, i;
	size_t k;

	for (k = 0; k < sizeof fixed / sizeof fixed[0] && n < cap; k++)
		snprintf(dirs[n++], 256, "%s", fixed[k]);
	for (k = 0; k < sizeof bases / sizeof bases[0]; k++) {
		struct kof_ca_dir d;

		if (aca_list(rq, bases[k], "pam", &d) != 0)
			continue;
		for (i = 0; i < d.n && n < cap; i++) {
			char p[256];

			if (!strstr(d.names[i], "-linux-") || !kof_ca_path2(p, sizeof p, bases[k], d.names[i]) ||
			    !kof_ca_path2(dirs[n], 256, p, "security"))
				continue;
			n++;
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

uint32_t kofa_ca_st_pam(const struct kofa_ca_req *rq)
{
	char dirs[24][256];
	uint32_t nd = pam_dirs(rq, dirs, 24), n = 0, i;
	struct kof_ca_dir d;

	if (aca_list(rq, "/etc/pam.d", "pam", &d) != 0)
		return 0;
	for (i = 0; i < d.n; i++) {
		char p[ACA_PATH];
		struct kof_ca_text t;
		const char *cur, *s;
		size_t ln;

		if (!kof_ca_path2(p, sizeof p, "/etc/pam.d", d.names[i]) || aca_kind(rq, p) != 'f' ||
		    aca_read(rq, p, "pam", &t) != 0)
			continue;
		cur = t.p;
		while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
			const char *wc = s, *w, *e = s + ln;
			size_t wn;
			char type[32], mod[ACA_PATH], target[ACA_PATH] = "", raw[1024];
			struct aca_row_in in;
			uint32_t k;

			if (kof_ca_is_comment(s, ln) || !kof_ca_next_word(&wc, e, &w, &wn) || w[0] == '@')
				continue;
			kof_ca_copy(type, sizeof type, w[0] == '-' ? w + 1 : w, w[0] == '-' ? wn - 1 : wn);
			while (wc < e && (*wc == ' ' || *wc == '\t'))
				wc++;
			if (wc < e && *wc == '[') {
				const char *q = memchr(wc, ']', (size_t)(e - wc));

				wc = q ? q + 1 : e;
			} else if (!kof_ca_next_word(&wc, e, &w, &wn)) {
				continue;
			}
			if (!kof_ca_next_word(&wc, e, &w, &wn))
				continue;
			kof_ca_copy(mod, sizeof mod, w, wn);
			if (mod[0] == '/') {
				snprintf(target, sizeof target, "%s", mod);
			} else {
				for (k = 0; k < nd; k++) {
					char c[ACA_PATH];

					if (kof_ca_path2(c, sizeof c, dirs[k], mod) && aca_kind(rq, c) == 'f') {
						snprintf(target, sizeof target, "%s", c);
						break;
					}
				}
			}
			kof_ca_copy(raw, sizeof raw, s, ln);
			memset(&in, 0, sizeof in);
			in.att = KOF_ATT_PAM;
			in.mech = "kofa_ca_st_pam";
			in.location = p;
			in.name = mod;
			in.raw = raw;
			in.target = target;
			in.user = "";
			row_simple(rq, &n, &in);
			(void)type;
		}
		kof_ca_text_free(&t);
	}
	kof_ca_dir_free(&d);
	return n;
}

/* ---- sshd ---------------------------------------------------------------------------------------- */

static int keyword_is(const char *s, size_t n, const char *kw)
{
	size_t kl = strlen(kw);

	return n > kl && kof_ca_prefix_ci(s, n, kw) && (s[kl] == ' ' || s[kl] == '\t' || s[kl] == '=');
}

/* The keywords of sshd_config that make sshd run a program or read keys from somewhere else. */
static const char *const sshd_kw[] = { "AuthorizedKeysCommand", "AuthorizedPrincipalsCommand", "ForceCommand",
				       "Subsystem", "AuthorizedKeysFile", "AuthorizedPrincipalsFile" };

static uint32_t sshd_file(const struct kofa_ca_req *rq, const char *path)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln, k;
	uint32_t n = 0;

	if (aca_read(rq, path, "sshd", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		kof_ca_trim(&s, &ln);
		if (!ln || s[0] == '#')
			continue;
		for (k = 0; k < sizeof sshd_kw / sizeof sshd_kw[0]; k++) {
			size_t kl = strlen(sshd_kw[k]);
			const char *v;
			size_t vn;
			char raw[2048], val[2048];
			struct aca_row_in in;

			if (!keyword_is(s, ln, sshd_kw[k]))
				continue;
			v = s + kl + 1;
			vn = ln - kl - 1;
			kof_ca_trim(&v, &vn);
			kof_ca_copy(raw, sizeof raw, s, ln);
			kof_ca_copy(val, sizeof val, v, vn);
			memset(&in, 0, sizeof in);
			in.att = KOF_ATT_SSHD_CONFIG;
			in.mech = "kofa_ca_st_sshd";
			in.location = path;
			in.name = sshd_kw[k];
			in.raw = raw;
			/* A command is what runs; a file keyword names where keys are read from. */
			in.cmdline = k < 4 ? val : "";
			in.flags = k < 4 ? KOF_CA_PER_INLINE : 0;
			in.user = "";
			row_simple(rq, &n, &in);
		}
	}
	kof_ca_text_free(&t);
	return n;
}

uint32_t kofa_ca_st_sshd(const struct kofa_ca_req *rq)
{
	struct kof_ca_dir d;
	uint32_t n = sshd_file(rq, "/etc/ssh/sshd_config"), i;

	if (aca_list(rq, "/etc/ssh/sshd_config.d", "sshd", &d) == 0) {
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];

			if (!has_suffix(d.names[i], ".conf") ||
			    !kof_ca_path2(p, sizeof p, "/etc/ssh/sshd_config.d", d.names[i]))
				continue;
			n += sshd_file(rq, p);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

/* ---- authorized_keys ----------------------------------------------------------------------------- */

/* A key type word of the authorized_keys format: what is not one is the options field before it. */
static int key_type(const char *w, size_t n)
{
	return (n > 4 && !memcmp(w, "ssh-", 4)) || (n > 6 && !memcmp(w, "ecdsa-", 6)) ||
	       (n > 3 && !memcmp(w, "sk-", 3));
}

/* The options field: up to the first blank outside double quotes. */
static size_t options_len(const char *s, size_t n)
{
	size_t i;
	int q = 0;

	for (i = 0; i < n; i++) {
		if (s[i] == '"' && (!i || s[i - 1] != '\\'))
			q = !q;
		else if (!q && (s[i] == ' ' || s[i] == '\t'))
			break;
	}
	return i;
}

/* command="..." of an options field, unescaped \" kept as ". */
static int option_command(const char *o, size_t n, char *out, size_t cap)
{
	size_t i = 0, k = 0;

	out[0] = 0;
	while (i < n) {
		if ((i == 0 || o[i - 1] == ',') && n - i > 9 && kof_ca_prefix_ci(o + i, n - i, "command=\"")) {
			i += 9;
			while (i < n && o[i] != '"' && k + 1 < cap) {
				if (o[i] == '\\' && i + 1 < n && o[i + 1] == '"')
					i++;
				out[k++] = o[i++];
			}
			out[k] = 0;
			return 1;
		}
		/* Skip one option, quotes included. */
		{
			int q = 0;

			while (i < n && (q || o[i] != ',')) {
				if (o[i] == '"')
					q = !q;
				i++;
			}
			i++;
		}
	}
	return 0;
}

static uint32_t keys_file(const struct kofa_ca_req *rq, const char *path, const char *user)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln;
	uint32_t n = 0, lineno = 0;

	if (aca_kind(rq, path) != 'f' || aca_read(rq, path, "authorized_keys", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		const char *wc, *w;
		size_t wn, on = 0;
		char nm[64], raw[4096], cmd[2048] = "", opts[2048] = "";
		struct aca_row_in in;

		lineno++;
		kof_ca_trim(&s, &ln);
		if (!ln || s[0] == '#')
			continue;
		wc = s;
		if (!kof_ca_next_word(&wc, s + ln, &w, &wn))
			continue;
		if (!key_type(w, wn)) {
			on = options_len(s, ln);
			kof_ca_copy(opts, sizeof opts, s, on);
			(void)option_command(s, on, cmd, sizeof cmd);
		}
		snprintf(nm, sizeof nm, "line %u", lineno);
		kof_ca_copy(raw, sizeof raw, s, ln);
		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_SSH_KEY;
		in.mech = "kofa_ca_st_authorized_keys";
		in.location = path;
		in.name = nm;
		in.raw = raw;
		in.cmdline = cmd;
		in.flags = cmd[0] ? KOF_CA_PER_INLINE : 0;
		in.user = user;
		row_simple(rq, &n, &in);
	}
	kof_ca_text_free(&t);
	return n;
}

/* An AuthorizedKeysFile pattern for one user: %h home, %u name, %% a percent; relative to the home. */
static int keys_pattern(const char *pat, const struct kof_ca_user *u, char *out, size_t cap)
{
	size_t k = 0;
	const char *p;

	if (pat[0] != '/' && pat[0] != '%') {
		if (!kof_ca_path2(out, cap, u->home, ""))
			return 0;
		k = strlen(out);
	}
	for (p = pat; *p && k + 1 < cap; p++) {
		const char *ins = NULL;

		if (p[0] == '%' && p[1]) {
			p++;
			if (*p == 'h')
				ins = u->home;
			else if (*p == 'u')
				ins = u->name;
			else if (*p == '%')
				ins = "%";
			else
				return 0;
			while (*ins && k + 1 < cap)
				out[k++] = *ins++;
			continue;
		}
		out[k++] = *p;
	}
	out[k] = 0;
	return 1;
}

uint32_t kofa_ca_st_authorized_keys(const struct kofa_ca_req *rq)
{
	uint32_t n = 0, u, nu = kof_ca_count(rq->m, KOF_CA_E_USER), r, nr = kof_ca_count(rq->m, KOF_CA_E_PERSIST);

	for (u = 0; u < nu; u++) {
		const struct kof_ca_user *us = kof_ca_row(rq->m, KOF_CA_E_USER, u);
		char p[ACA_PATH];
		int custom = 0;

		if (!us->home[0])
			continue;
		/* The files sshd_config names (kofa_ca_st_sshd ran first), else the two defaults. */
		for (r = 0; r < nr; r++) {
			const struct kof_ca_persist *pr = kof_ca_row(rq->m, KOF_CA_E_PERSIST, r);
			const char *cur, *end, *w;
			size_t wn;

			if (pr->att != KOF_ATT_SSHD_CONFIG || strcmp(pr->name, "AuthorizedKeysFile"))
				continue;
			custom = 1;
			cur = pr->raw + strlen("AuthorizedKeysFile");
			end = pr->raw + strlen(pr->raw);
			while (kof_ca_next_word(&cur, end, &w, &wn)) {
				char pat[1024];

				kof_ca_copy(pat, sizeof pat, w, wn);
				if (strcmp(pat, "none") && keys_pattern(pat, us, p, sizeof p))
					n += keys_file(rq, p, us->name);
			}
		}
		if (custom)
			continue;
		if (kof_ca_path2(p, sizeof p, us->home, ".ssh/authorized_keys"))
			n += keys_file(rq, p, us->name);
		if (kof_ca_path2(p, sizeof p, us->home, ".ssh/authorized_keys2"))
			n += keys_file(rq, p, us->name);
	}
	return n;
}

/* ---- udev ---------------------------------------------------------------------------------------- */

/* RUN, PROGRAM and IMPORT{program} assignments of one rule line: what udev executes. */
static uint32_t udev_line(const struct kofa_ca_req *rq, const char *path, const char *s, size_t n)
{
	static const char *const keys[] = { "RUN", "PROGRAM", "IMPORT{program}" };
	uint32_t added = 0;
	size_t i = 0;

	while (i < n) {
		size_t st, k;

		while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == ','))
			i++;
		st = i;
		for (k = 0; k < sizeof keys / sizeof keys[0]; k++) {
			size_t kl = strlen(keys[k]);
			const char *q;

			if (n - st <= kl || memcmp(s + st, keys[k], kl))
				continue;
			q = s + st + kl;
			/* RUN{program}, RUN{builtin}: the builtin runs nothing outside udev. */
			if (k == 0 && *q == '{') {
				if (n - (size_t)(q - s) > 9 && !memcmp(q, "{builtin}", 9))
					break;
				q = memchr(q, '}', n - (size_t)(q - s));
				if (!q)
					break;
				q++;
			}
			while (q < s + n && *q != '"')
				q++;
			if (q < s + n) {
				const char *e = memchr(q + 1, '"', (size_t)(s + n - q - 1));
				char cmd[2048], raw[2048];
				struct aca_row_in in;

				if (!e)
					break;
				kof_ca_copy(cmd, sizeof cmd, q + 1, (size_t)(e - q - 1));
				kof_ca_copy(raw, sizeof raw, s, n);
				memset(&in, 0, sizeof in);
				in.att = KOF_ATT_UDEV;
				in.mech = "kofa_ca_st_udev";
				in.location = path;
				in.name = keys[k];
				in.raw = raw;
				in.cmdline = cmd;
				in.user = "";
				added += aca_row(rq, &in);
			}
			break;
		}
		/* To the next comma outside quotes. */
		{
			int q = 0;

			while (i < n && (q || s[i] != ',')) {
				if (s[i] == '"')
					q = !q;
				i++;
			}
		}
	}
	return added;
}

uint32_t kofa_ca_st_udev(const struct kofa_ca_req *rq)
{
	static const char *const dirs[] = { "/etc/udev/rules.d", "/run/udev/rules.d", "/usr/lib/udev/rules.d",
					    "/lib/udev/rules.d", "/usr/local/lib/udev/rules.d" };
	uint32_t n = 0, i;
	size_t k;

	for (k = 0; k < sizeof dirs / sizeof dirs[0]; k++) {
		struct kof_ca_dir d;

		if (aca_list(rq, dirs[k], "udev", &d) != 0)
			continue;
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];
			struct kof_ca_text t;
			const char *cur, *s;
			size_t ln;

			if (!has_suffix(d.names[i], ".rules") || !kof_ca_path2(p, sizeof p, dirs[k], d.names[i]) ||
			    aca_read(rq, p, "udev", &t) != 0)
				continue;
			cur = t.p;
			while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln))
				if (!kof_ca_is_comment(s, ln))
					n += udev_line(rq, p, s, ln);
			kof_ca_text_free(&t);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

/* ---- kernel module loading ------------------------------------------------------------------------ */

static uint32_t module_names(const struct kofa_ca_req *rq, const char *path)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln;
	uint32_t n = 0;

	if (aca_read(rq, path, "modules_load", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		char name[256];
		struct aca_row_in in;
		const char *wc = s, *w;
		size_t wn;

		if (kof_ca_is_comment(s, ln) || s[0] == ';' || !kof_ca_next_word(&wc, s + ln, &w, &wn))
			continue;
		kof_ca_copy(name, sizeof name, w, wn);
		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_MODULE_LOAD;
		in.mech = "kofa_ca_st_modules_load";
		in.location = path;
		in.name = name;
		in.raw = name;
		in.user = "";
		row_simple(rq, &n, &in);
	}
	kof_ca_text_free(&t);
	return n;
}

static uint32_t conf_dirs(const struct kofa_ca_req *rq, const char *const *dirs, size_t nd, const char *suf,
			  uint32_t (*fn)(const struct kofa_ca_req *, const char *))
{
	uint32_t n = 0, i;
	size_t k;

	for (k = 0; k < nd; k++) {
		struct kof_ca_dir d;

		if (aca_list(rq, dirs[k], "conf", &d) != 0)
			continue;
		for (i = 0; i < d.n; i++) {
			char p[ACA_PATH];

			if ((suf && !has_suffix(d.names[i], suf)) || !kof_ca_path2(p, sizeof p, dirs[k], d.names[i]))
				continue;
			n += fn(rq, p);
		}
		kof_ca_dir_free(&d);
	}
	return n;
}

uint32_t kofa_ca_st_modules_load(const struct kofa_ca_req *rq)
{
	static const char *const dirs[] = { "/etc/modules-load.d", "/run/modules-load.d",
					    "/usr/local/lib/modules-load.d", "/usr/lib/modules-load.d",
					    "/lib/modules-load.d" };

	return module_names(rq, "/etc/modules") + conf_dirs(rq, dirs, sizeof dirs / sizeof dirs[0], ".conf",
							     module_names);
}

/* "install <module> <command>" and "remove <module> <command>": modprobe runs the command instead. */
static uint32_t modprobe_file(const struct kofa_ca_req *rq, const char *path)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln;
	uint32_t n = 0;

	if (aca_read(rq, path, "modprobe", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		const char *wc = s, *w, *e = s + ln;
		size_t wn;
		char verb[16], mod[256], cmd[2048], raw[2048];
		struct aca_row_in in;

		if (kof_ca_is_comment(s, ln) || !kof_ca_next_word(&wc, e, &w, &wn))
			continue;
		kof_ca_copy(verb, sizeof verb, w, wn);
		if (strcmp(verb, "install") && strcmp(verb, "remove"))
			continue;
		if (!kof_ca_next_word(&wc, e, &w, &wn))
			continue;
		kof_ca_copy(mod, sizeof mod, w, wn);
		while (wc < e && (*wc == ' ' || *wc == '\t'))
			wc++;
		kof_ca_copy(cmd, sizeof cmd, wc, (size_t)(e - wc));
		kof_ca_copy(raw, sizeof raw, s, ln);
		memset(&in, 0, sizeof in);
		in.att = KOF_ATT_MODULE_LOAD;
		in.mech = "kofa_ca_st_modprobe";
		in.location = path;
		in.name = mod;
		in.raw = raw;
		in.cmdline = cmd;
		in.flags = KOF_CA_PER_INLINE;
		in.user = "";
		row_simple(rq, &n, &in);
	}
	kof_ca_text_free(&t);
	return n;
}

uint32_t kofa_ca_st_modprobe(const struct kofa_ca_req *rq)
{
	static const char *const dirs[] = { "/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d",
					    "/usr/lib/modprobe.d", "/lib/modprobe.d" };

	return modprobe_file(rq, "/etc/modprobe.conf") +
	       conf_dirs(rq, dirs, sizeof dirs / sizeof dirs[0], ".conf", modprobe_file);
}

/* ---- XDG autostart ------------------------------------------------------------------------------- */

static uint32_t desktop_file(const struct kofa_ca_req *rq, const char *path, const char *user)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln;
	char exec[2048] = "", raw[2048] = "";
	uint32_t flags = 0;
	struct aca_row_in in;

	if (aca_read(rq, path, "xdg", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		kof_ca_trim(&s, &ln);
		if (ln > 5 && !memcmp(s, "Exec=", 5) && !exec[0]) {
			kof_ca_copy(exec, sizeof exec, s + 5, ln - 5);
			kof_ca_copy(raw, sizeof raw, s, ln);
		} else if (ln >= 11 && kof_ca_prefix_ci(s, ln, "Hidden=true")) {
			flags |= KOF_CA_PER_DISABLED;
		} else if (ln >= 31 && kof_ca_prefix_ci(s, ln, "X-GNOME-Autostart-enabled=false")) {
			flags |= KOF_CA_PER_DISABLED;
		}
	}
	kof_ca_text_free(&t);
	memset(&in, 0, sizeof in);
	in.att = KOF_ATT_XDG_AUTOSTART;
	in.mech = "kofa_ca_st_xdg_autostart";
	in.location = path;
	in.name = kof_ca_basename(path);
	in.raw = raw;
	in.cmdline = exec;
	in.flags = flags;
	in.user = user;
	return aca_row(rq, &in);
}

static uint32_t desktop_dir(const struct kofa_ca_req *rq, const char *dir, const char *user)
{
	struct kof_ca_dir d;
	uint32_t i, n = 0;

	if (aca_list(rq, dir, "xdg", &d) != 0)
		return 0;
	for (i = 0; i < d.n; i++) {
		char p[ACA_PATH];

		if (has_suffix(d.names[i], ".desktop") && kof_ca_path2(p, sizeof p, dir, d.names[i]))
			n += desktop_file(rq, p, user);
	}
	kof_ca_dir_free(&d);
	return n;
}

uint32_t kofa_ca_st_xdg_autostart(const struct kofa_ca_req *rq)
{
	uint32_t n = desktop_dir(rq, "/etc/xdg/autostart", ""), u, nu = kof_ca_count(rq->m, KOF_CA_E_USER);

	for (u = 0; u < nu; u++) {
		const struct kof_ca_user *us = kof_ca_row(rq->m, KOF_CA_E_USER, u);
		char p[ACA_PATH];

		if (us->home[0] && strcmp(us->home, "/") && kof_ca_path2(p, sizeof p, us->home, ".config/autostart"))
			n += desktop_dir(rq, p, us->name);
	}
	return n;
}

/* ---- directories of scripts that run --------------------------------------------------------------- */

static uint32_t scripts(const struct kofa_ca_req *rq, const char *dir, uint16_t att, const char *mech,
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

uint32_t kofa_ca_st_motd(const struct kofa_ca_req *rq)
{
	return scripts(rq, "/etc/update-motd.d", KOF_ATT_MOTD, "kofa_ca_st_motd", "");
}

uint32_t kofa_ca_st_nm_dispatcher(const struct kofa_ca_req *rq)
{
	static const char *const dirs[] = { "/etc/NetworkManager/dispatcher.d",
					    "/etc/NetworkManager/dispatcher.d/pre-up.d",
					    "/etc/NetworkManager/dispatcher.d/pre-down.d",
					    "/etc/NetworkManager/dispatcher.d/no-wait.d",
					    "/usr/lib/NetworkManager/dispatcher.d" };
	uint32_t n = 0;
	size_t k;

	for (k = 0; k < sizeof dirs / sizeof dirs[0]; k++)
		n += scripts(rq, dirs[k], KOF_ATT_NM_DISPATCHER, "kofa_ca_st_nm_dispatcher", "");
	return n;
}

/* ---- package manager hooks -------------------------------------------------------------------------- */

static void hook_row(const struct kofa_ca_req *rq, uint32_t *n, const char *path, const char *key,
		     const char *cmd)
{
	struct aca_row_in in;

	memset(&in, 0, sizeof in);
	in.att = KOF_ATT_PKG_HOOK;
	in.mech = "kofa_ca_st_pkg_hooks";
	in.location = path;
	in.name = key;
	in.raw = cmd;
	in.cmdline = cmd;
	in.flags = KOF_CA_PER_INLINE;
	in.user = "";
	row_simple(rq, n, &in);
}

/* apt.conf: Pre-Invoke / Post-Invoke / Pre-Install-Pkgs / Post-Invoke-Success { "cmd"; "cmd"; }; or "cmd";. */
static uint32_t apt_file(const struct kofa_ca_req *rq, const char *path)
{
	static const char *const keys[] = { "Pre-Invoke", "Post-Invoke-Success", "Post-Invoke", "Pre-Install-Pkgs" };
	struct kof_ca_text t;
	uint32_t n = 0;
	size_t k;

	if (aca_read(rq, path, "pkg_hooks", &t) != 0)
		return 0;
	for (k = 0; k < sizeof keys / sizeof keys[0]; k++) {
		const char *p = t.p, *end = t.p + t.n;

		while ((p = strstr(p, keys[k])) != NULL) {
			const char *q = p + strlen(keys[k]), *stop;

			p = q;
			/* "Post-Invoke" also matches the start of "Post-Invoke-Success": skip it here. */
			if (*q == '-')
				continue;
			while (q < end && (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r'))
				q++;
			stop = q < end && *q == '{' ? memchr(q, '}', (size_t)(end - q)) : NULL;
			if (q < end && *q == '{' && !stop)
				break;
			if (!stop)
				stop = q < end ? memchr(q, ';', (size_t)(end - q)) : NULL;
			if (!stop)
				break;
			while (q < stop) {
				const char *a = memchr(q, '"', (size_t)(stop - q)), *b;
				char cmd[2048];

				if (!a)
					break;
				b = memchr(a + 1, '"', (size_t)(stop - a - 1));
				if (!b)
					break;
				kof_ca_copy(cmd, sizeof cmd, a + 1, (size_t)(b - a - 1));
				hook_row(rq, &n, path, keys[k], cmd);
				q = b + 1;
			}
			p = stop;
		}
	}
	kof_ca_text_free(&t);
	return n;
}

/* dpkg.cfg: pre-invoke=cmd / post-invoke=cmd. */
static uint32_t dpkg_cfg(const struct kofa_ca_req *rq, const char *path)
{
	struct kof_ca_text t;
	const char *cur, *s;
	size_t ln;
	uint32_t n = 0;

	if (aca_read(rq, path, "pkg_hooks", &t) != 0)
		return 0;
	cur = t.p;
	while (kof_ca_next_line(&cur, t.p + t.n, &s, &ln)) {
		char cmd[2048];

		kof_ca_trim(&s, &ln);
		if (ln > 11 && (!memcmp(s, "pre-invoke=", 11) || !memcmp(s, "post-invoke", 11))) {
			const char *eq = memchr(s, '=', ln);

			if (!eq)
				continue;
			kof_ca_copy(cmd, sizeof cmd, eq + 1, (size_t)(s + ln - eq - 1));
			hook_row(rq, &n, path, s[1] == 'r' ? "pre-invoke" : "post-invoke", cmd);
		}
	}
	kof_ca_text_free(&t);
	return n;
}

/* A plugin file of yum/dnf is the entry (it is code the manager loads). */
static uint32_t plugin_file(const struct kofa_ca_req *rq, const char *path)
{
	struct aca_row_in in;

	memset(&in, 0, sizeof in);
	in.att = KOF_ATT_PKG_HOOK;
	in.mech = "kofa_ca_st_pkg_hooks";
	in.location = path;
	in.name = kof_ca_basename(path);
	in.target = path;
	in.user = "";
	return aca_row(rq, &in);
}

uint32_t kofa_ca_st_pkg_hooks(const struct kofa_ca_req *rq)
{
	static const char *const apt[] = { "/etc/apt/apt.conf.d" };
	static const char *const dpkg[] = { "/etc/dpkg/dpkg.cfg.d" };
	static const char *const yum_conf[] = { "/etc/yum/pluginconf.d", "/etc/dnf/plugins" };
	static const char *const yum_py[] = { "/usr/lib/yum-plugins", "/usr/share/yum-plugins" };
	uint32_t n = apt_file(rq, "/etc/apt/apt.conf") + dpkg_cfg(rq, "/etc/dpkg/dpkg.cfg");

	n += conf_dirs(rq, apt, 1, NULL, apt_file);
	n += conf_dirs(rq, dpkg, 1, NULL, dpkg_cfg);
	n += conf_dirs(rq, yum_conf, 2, ".conf", plugin_file);
	n += conf_dirs(rq, yum_py, 2, ".py", plugin_file);
	return n;
}

/* ---- X session ------------------------------------------------------------------------------------- */

uint32_t kofa_ca_st_x11_session(const struct kofa_ca_req *rq)
{
	static const char *const home[] = { ".xinitrc", ".xsession", ".xsessionrc", ".xprofile" };
	uint32_t n = scripts(rq, "/etc/X11/Xsession.d", KOF_ATT_SHELL_PROFILE, "kofa_ca_st_x11_session", "") +
		     scripts(rq, "/etc/X11/xinit/xinitrc.d", KOF_ATT_SHELL_PROFILE, "kofa_ca_st_x11_session", "");
	uint32_t u, nu = kof_ca_count(rq->m, KOF_CA_E_USER);
	size_t k;

	for (u = 0; u < nu; u++) {
		const struct kof_ca_user *us = kof_ca_row(rq->m, KOF_CA_E_USER, u);

		if (!us->home[0] || !strcmp(us->home, "/"))
			continue;
		for (k = 0; k < sizeof home / sizeof home[0]; k++) {
			char p[ACA_PATH];
			struct aca_row_in in;
			int kd;

			if (!kof_ca_path2(p, sizeof p, us->home, home[k]))
				continue;
			kd = aca_kind(rq, p);
			if (kd != 'f' && kd != 'l')
				continue;
			memset(&in, 0, sizeof in);
			in.att = KOF_ATT_SHELL_PROFILE;
			in.mech = "kofa_ca_st_x11_session";
			in.location = p;
			in.name = home[k];
			in.target = p;
			in.user = us->name;
			n += aca_row(rq, &in);
		}
	}
	return n;
}

/* ---- all of them ------------------------------------------------------------------------------------- */

uint32_t kofa_ca_startup(const struct kofa_ca_req *rq)
{
	uint32_t (*const fns[])(const struct kofa_ca_req *) = {
		kofa_ca_st_systemd_units, kofa_ca_st_systemd_dropins, kofa_ca_st_systemd_timers,
		kofa_ca_st_systemd_generators, kofa_ca_st_sysv, kofa_ca_st_rc_local, kofa_ca_st_cron, kofa_ca_st_at,
		kofa_ca_st_shell_rc, kofa_ca_st_ld_preload, kofa_ca_st_ld_conf, kofa_ca_st_pam,
		/* sshd before the keys: AuthorizedKeysFile says where the keys are. */
		kofa_ca_st_sshd, kofa_ca_st_authorized_keys, kofa_ca_st_udev, kofa_ca_st_modules_load,
		kofa_ca_st_modprobe, kofa_ca_st_xdg_autostart, kofa_ca_st_motd, kofa_ca_st_nm_dispatcher,
		kofa_ca_st_pkg_hooks, kofa_ca_st_x11_session,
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
