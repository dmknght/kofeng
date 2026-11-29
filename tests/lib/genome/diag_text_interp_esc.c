/*
 * genome / diag_text_interp_esc - the NAME the TEXT route reads for a variable a double-quoted string interpolates, crossed with the byte that follows it (diag_text_interp.c).
 *
 * WHY THIS FILE: each part had a test of its own - the namespace backslash in a php name (ident_bs), interpolation in a string (diag_text_defects.c S2), the escapes of a lexer
 * (textual_php_strings.c and the other textual_* files) - and the COMBINATION "an escape right after an interpolated variable" had none, so `"$a\x65"` read the variable `a\x65`
 * (DTX-BS-1, why missed: (d) the case was never specified and had no oracle; the line ran, without a boundary input after the name).
 *
 * THE MATRIX IS GENERATED, not picked: for every row of the table whose strings interpolate (diag_text_lang_*.c with `interp`: php, perl, sh, powershell, ruby, cfml) every
 * interpolation FORM the language has is crossed with every NEXT byte sequence - each escape the language has, a plain backslash, a quote, the end of the string, a letter, a digit,
 * "_" and a non-ASCII letter (UTF-8 e-acute) - and, for the forms where it decides, the byte BEFORE the sigil (the escape that makes the sigil text). The string is put in a line
 * of the language, the line is lexed by the route's own sink (kgenome_dtx_sink, below), and the variable tokens ('V', and the names of an expression form) that lie inside the
 * string are compared with what the LANGUAGE'S OWN INTERPRETER reads there. The rules used are written next to each row (name_byte, the expectations of a form): they come from the
 * languages' documentation, not from the route.
 *
 *   php   (php.net, Strings, "Variable parsing"): `$` then [A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*, the longest; a backslash ends it. `${name}` with a name only, then `}`;
 *         anything else between the braces is an expression (no variable of that name). `{$name}`. The escapes: \n \t \\ \" \$ \xNN \NNN \u{NNNN}; any other backslash is text.
 *   perl  (perlop "Quote and Quote-like Operators", "Gory details of parsing quoted constructs"; perldata "Identifier parsing"): `$` then [A-Za-z_][A-Za-z0-9_]* (no `use utf8`:
 *         ASCII), the longest; `${name}`; `$a[...]` and `$h{...}` are an element (the key is code). A backslash ends the name. Escapes \n \t \\ \" \$ \x65 \x{41} \101 \N{U+41} \u.
 *   sh    (POSIX XCU 2.6.2, bash "Shell Parameter Expansion" and "Double Quotes"): `$` then [A-Za-z_][A-Za-z0-9_]* (portable names are ASCII), the longest; `${name}`; `$(cmd)`.
 *         In double quotes a backslash escapes only $ ` " \ and a newline, and is text before anything else; either way it ends the name.
 *   psh   (about_Variables, about_Quoting_Rules, about_Special_Characters): `$` then letters (any Unicode letter), digits and "_"; `${...}` is ANY name up to the `}` (`${a\b}` is
 *         the variable named `a\b`); `$(...)` a subexpression. The escape is the backtick (`n `t `0 `$ `" `` `u{41}) and "" is a quote; a backslash is an ordinary character.
 *   ruby  (doc/syntax/literals.rdoc, "Strings"): `#{expr}`, and `#@ivar`, `#@@cvar`, `#$gvar` without braces; a name is [A-Za-z0-9_] and non-ASCII. Escapes \n \t \\ \" \# \x65 \101
 *         A \u{41}.
 *   cfml  (Adobe ColdFusion "Using number signs"): `#expr#`; `##` is a "#" and `""` a quote inside a double-quoted string; a backslash is an ordinary character.
 *
 * A cell that reads what the interpreter reads is a CK. A cell that reads something else today is a PIN with the id of its defect (the defect comment above the sink names the
 * same id): it is counted as known while the engine reads it so, and goes RED the day it reads correctly, so the pin is turned into a CK in the patch that fixes the sink. A
 * cell that reads wrong and is pinned by no defect is a failure.
 *
 * ONE PLACE THIS FILE MIRRORS THE LIB: `lex()` lays out a struct kgenome_dtx the way kgenome_dtx_open (diag_text_route.c, static) does - the language, the scan (its ledger pays for
 * the tokens), the text, the prefilters - and runs the lexer into the route's own sink, kgenome_dtx_sink, so that the token table is read where the route made it, before the walk
 * consumes it. Nothing of the sink is written again here. The public route is asked too (black_box, at the end): `unlink("$f<next>")` links the request to the delete exactly when
 * the token harness says the variable is `f`, so the two cannot drift apart.
 *
 * Mutants this file catches (each run by hand on a scratch copy, see the report of the work package): ident_bs ignored inside a string (dollar() loops with a test that refuses
 * "\\"), ident_bs honoured for every row (kgenome_dtx_identc), the `${` branch of dollar() removed, the hash_key branch of dollar() removed, the `$(` branch removed, the sh backtick branch of scan() removed, scan()'s
 * escape skip (`k += 2u`) made `k++`, the interp==2 `#{` branch removed, the interp==4 `#..#` branch removed.
 *
 * usage: diag_text_interp_esc
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <kofcore.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_text_private.h>
#include <textual/textual.h>
#include <celllysis/nucleo.h>

#include "diag_text_graph.h"
#include "../../unit/known_miss.h"

static int fails;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- the token harness ------------------------------------------------------------------------------------------------------------------------------------------------------ */

#define MAXN 8u

struct names {
	char     v[MAXN][32];
	unsigned n;
	char     id[MAXN][32];  /* the name tokens ('I') inside the string: an element's key (`k`, `0`), the command of a `$(...)` (`echo`) */
	unsigned nid;
	int      ok;            /* the harness ran */
};

/* The text `src` in `lang`, lexed into the route's sink; the variable names (and for a bare-variable language the names of an expression) inside [from, to) of the text. */
static struct names lex(uint32_t lang, const char *src, uint32_t from, uint32_t to, int bare)
{
	struct names o;
	struct kgenome_diag_text_req rq = { .base = (const uint8_t *)"x", .size = 1u, .lang = lang };
	struct kgenome_diag_scan *s = kgenome_diag_scan_text(&rq);     /* an empty scan of the language: its ledger pays for the tokens, as the route's own does */
	struct kgenome_dtx x;
	uint32_t n = (uint32_t)strlen(src), i;
	struct kgenome_textual_lex_req q = { (const uint8_t *)src, n, lang, 0, kgenome_dtx_sink, &x };
	struct kgenome_textual_lex_res lr;

	memset(&o, 0, sizeof o);
	if (!s)
		return o;
	memset(&x, 0, sizeof x);
	x.lang = kgenome_dtx_lang_find(lang);
	if (!x.lang) {
		kgenome_diag_scan_free(s);
		return o;
	}
	x.stages = kgenome_dtx_stages(lang);
	x.s = s;
	x.in = (const uint8_t *)src;
	x.n_in = n;
	kgenome_dtx_prefilters(&x);
	(void)kgenome_textual_lex(&q, &lr);
	o.ok = !x.oom;
	for (i = 0; i < x.nt; i++) {
		const struct kgenome_dtx_tok *t = &x.t[i];

		if (t->off < from || t->off + t->len > to)
			continue;
		if (t->k == 'V' || (bare && t->k == 'I')) {
			if (o.n < MAXN && t->len < sizeof o.v[0]) {
				memcpy(o.v[o.n], src + t->off, t->len);
				o.v[o.n][t->len] = 0;
			}
			o.n++;
		}
		if (t->k == 'I' && o.nid < MAXN && t->len < sizeof o.id[0]) {
			memcpy(o.id[o.nid], src + t->off, t->len);
			o.id[o.nid++][t->len] = 0;
		}
	}
	free(x.t);
	free(x.dstk);
	free(x.capc);
	kgenome_diag_scan_free(s);
	return o;
}

/* ---- the languages, and their interpreters' rules ----------------------------------------------------------------------------------------------------------------------------- */

enum form {
	F_PLAIN,        /* $a<next> */
	F_BRACE,        /* ${a}<next> */
	F_BRACE_IN,     /* ${a<next>} : the next bytes inside the braces */
	F_CURLY,        /* {$a}<next> (php) */
	F_INDEX,        /* $a[0]<next> */
	F_HASH,         /* $h{k}<next> */
	F_CMD,          /* $(echo $v)<next> */
	F_RB_EXPR,      /* #{a}<next> (ruby) */
	F_RB_IVAR,      /* #@a<next> (ruby) */
	F_RB_GVAR,      /* #$a<next> (ruby) */
	F_CF_EXPR,      /* #a#<next> (cfml) */
	F_TICK,         /* `echo $v`<next> (sh: a command substitution inside a double-quoted string) */
	NFORM
};

static const char *const form_name[NFORM] = { "$a", "${a}", "${a..}", "{$a}", "$a[0]", "$h{k}", "$(cmd)", "#{a}", "#@a", "#$a", "#a#", "`cmd`" };

/* the byte before the sigil */
enum pre { P_NONE, P_BS, P_TICK, NPRE };

static const char *const pre_text[NPRE] = { "", "\\", "`" };

struct lrow {
	const char *name;
	uint32_t    id;
	const char *head, *tail;        /* the line around the string: head "BODY" tail */
	unsigned    forms;              /* bit per enum form */
	unsigned    pres;               /* bit per enum pre (P_NONE always) */
	const char *const *next;        /* the next byte sequences */
	int         hi_name;            /* the interpreter takes a byte >= 0x80 as a name byte */
	int         bare;               /* the names of an expression form are bare names (ruby, cfml): 'I' tokens are read too */
};

#define B(f) (1u << (f))

/* "" is the end of the string; "\xc3\xa9" a non-ASCII letter */
static const char *const nx_php[]  = { "\\n", "\\t", "\\\\", "\\\"", "\\$", "\\x65", "\\101", "\\u{41}", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };
static const char *const nx_perl[] = { "\\n", "\\t", "\\\\", "\\\"", "\\$", "\\x65", "\\x{41}", "\\101", "\\N{U+41}", "\\u", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };
static const char *const nx_sh[]   = { "\\n", "\\t", "\\\\", "\\\"", "\\$", "\\`", "\\x65", "\\101", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };
static const char *const nx_psh[]  = { "`n", "`t", "``", "`\"", "`$", "`0", "`u{41}", "\"\"", "\\x65", "\\n", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };
static const char *const nx_ruby[] = { "\\n", "\\t", "\\\\", "\\\"", "\\#", "\\x65", "\\101", "\\u0041", "\\u{41}", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };
static const char *const nx_cfm[]  = { "\"\"", "##", "\\n", "\\q", "'", "", "b", "7", "_", "\xc3\xa9", NULL };

static const struct lrow rows[] = {
	{ "php",  KGENOME_TEXTUAL_LANG_PHP,  "<?php echo \"", "\";\n",
	  B(F_PLAIN) | B(F_BRACE) | B(F_BRACE_IN) | B(F_CURLY) | B(F_INDEX) | B(F_HASH), B(P_BS) | B(P_TICK), nx_php, 1, 0 },
	{ "perl", KGENOME_TEXTUAL_LANG_PERL, "print \"", "\";\n",
	  B(F_PLAIN) | B(F_BRACE) | B(F_BRACE_IN) | B(F_INDEX) | B(F_HASH), B(P_BS) | B(P_TICK), nx_perl, 0, 0 },
	{ "sh",   KGENOME_TEXTUAL_LANG_SH,   "echo \"", "\"\n",
	  B(F_PLAIN) | B(F_BRACE) | B(F_BRACE_IN) | B(F_INDEX) | B(F_HASH) | B(F_CMD) | B(F_TICK), B(P_BS), nx_sh, 0, 0 },
	{ "psh",  KGENOME_TEXTUAL_LANG_PSH,  "Write-Output \"", "\"\n",
	  B(F_PLAIN) | B(F_BRACE) | B(F_BRACE_IN) | B(F_INDEX) | B(F_HASH) | B(F_CMD), B(P_BS) | B(P_TICK), nx_psh, 1, 0 },
	{ "ruby", KGENOME_TEXTUAL_LANG_RUBY, "puts \"", "\"\n",
	  B(F_RB_EXPR) | B(F_RB_IVAR) | B(F_RB_GVAR), B(P_BS), nx_ruby, 1, 1 },
	{ "cfml", KGENOME_TEXTUAL_LANG_CFM,  "<cfset z = \"", "\">\n",
	  B(F_CF_EXPR), 0, nx_cfm, 1, 1 },
};
#define NROWS (sizeof rows / sizeof rows[0])

/* Is `c` a byte of a name for this language's interpreter (the rules at the head of the file). */
static int name_byte(const struct lrow *r, uint8_t c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || (c >= 0x80u && r->hi_name);
}

/* The bytes of `nx` that continue a name: the longest prefix of name bytes. */
static size_t name_run(const struct lrow *r, const char *nx)
{
	size_t k = 0;

	while (nx[k] && name_byte(r, (uint8_t)nx[k]))
		k++;
	return k;
}

/* What the interpreter reads: the expected list of names (at most two), written into e[], and the count. -1: no oracle for this cell (said in the table). */
static int expect(const struct lrow *r, enum form f, enum pre p, const char *nx, char e[2][32], const char **key)
{
	size_t k = name_run(r, nx);

	*key = NULL;
	/* the byte before the sigil: an escape makes the sigil text (php, perl, sh: a backslash; psh: the backtick); a byte that is no escape there leaves it a sigil */
	if (p == P_BS && r->id != KGENOME_TEXTUAL_LANG_PSH)
		return 0;
	if (p == P_TICK && r->id == KGENOME_TEXTUAL_LANG_PSH)
		return 0;
	switch (f) {
	case F_PLAIN:
		snprintf(e[0], 32, "a%.*s", (int)k, nx);
		return 1;
	case F_BRACE:
	case F_CURLY:
		snprintf(e[0], 32, "a");
		return 1;
	case F_BRACE_IN:
		if (nx[k] == 0) {               /* only name bytes between the braces: the variable of that name, in every language */
			snprintf(e[0], 32, "a%s", nx);
			return 1;
		}
		if (r->id == KGENOME_TEXTUAL_LANG_PSH) {
			/* powershell: ANY bytes up to the `}` are the name; a backtick inside the braces escapes a brace, and what it (or the string's "" quote) does before another byte
			 * there is not stated: no oracle */
			if (nx[0] == '`' || nx[0] == '"')
				return -1;
			snprintf(e[0], 32, "a%s", nx);
			return 1;
		}
		return 0;                       /* php, perl, sh: an expression, a block or a bad substitution, and no variable named by those bytes */
	case F_INDEX:
		snprintf(e[0], 32, "a");
		*key = r->id == KGENOME_TEXTUAL_LANG_PERL ? "0" : NULL;      /* perl's element: the key is code (the route reads it as the row's hash_key says); php's `[0]` is no token of the route */
		return 1;
	case F_HASH:
		snprintf(e[0], 32, "h");
		*key = r->id == KGENOME_TEXTUAL_LANG_PERL ? "k" : NULL;
		return 1;
	case F_CMD:
	case F_TICK:
		snprintf(e[0], 32, "v");
		*key = "echo";                  /* the subexpression is code: its command is a name the route reads */
		return 1;
	case F_RB_EXPR:
		snprintf(e[0], 32, "a");
		return 1;
	case F_RB_IVAR:
		snprintf(e[0], 32, "@a%.*s", (int)k, nx);
		return 1;
	case F_RB_GVAR:
		snprintf(e[0], 32, "$a%.*s", (int)k, nx);
		return 1;
	case F_CF_EXPR:
		snprintf(e[0], 32, "a");
		return 1;
	default:
		return -1;
	}
}

static void body_of(enum form f, enum pre p, const char *nx, char *b, size_t cap)
{
	const char *pr = pre_text[p];

	switch (f) {
	case F_PLAIN:    snprintf(b, cap, "x%s$a%s", pr, nx); break;
	case F_BRACE:    snprintf(b, cap, "x%s${a}%s", pr, nx); break;
	case F_BRACE_IN: snprintf(b, cap, "x%s${a%s}", pr, nx); break;
	case F_CURLY:    snprintf(b, cap, "x%s{$a}%s", pr, nx); break;
	case F_INDEX:    snprintf(b, cap, "x%s$a[0]%s", pr, nx); break;
	case F_HASH:     snprintf(b, cap, "x%s$h{k}%s", pr, nx); break;
	case F_CMD:      snprintf(b, cap, "x%s$(echo $v)%s", pr, nx); break;
	case F_RB_EXPR:  snprintf(b, cap, "x%s#{a}%s", pr, nx); break;
	case F_RB_IVAR:  snprintf(b, cap, "x%s#@a%s", pr, nx); break;
	case F_RB_GVAR:  snprintf(b, cap, "x%s#$a%s", pr, nx); break;
	case F_CF_EXPR:  snprintf(b, cap, "x%s#a#%s", pr, nx); break;
	case F_TICK:     snprintf(b, cap, "x%s`echo $v`%s", pr, nx); break;
	default:         b[0] = 0; break;
	}
}

/* ---- the pins: what the route reads wrong today, each with the defect that explains it ---------------------------------------------------------------------------------------- */

static int starts_bs(const char *nx) { return nx[0] == '\\'; }

/* php's name loop (kgenome_dtx_identc with ident_bs) reads every byte of `nx`: name bytes and backslashes only */
static int php_reads_all(const char *nx)
{
	size_t k;

	for (k = 0; nx[k]; k++)
		if (!(nx[k] == '\\' || nx[k] == '_' || (nx[k] >= 'a' && nx[k] <= 'z') || (nx[k] >= 'A' && nx[k] <= 'Z') || (nx[k] >= '0' && nx[k] <= '9') || (uint8_t)nx[k] >= 0x80u))
			return 0;
	return 1;
}

/* Which defect explains a cell that reads wrong, or NULL. One predicate per defect: a wrong cell no predicate claims is a failure. */
static const char *pinned(const struct lrow *r, enum form f, enum pre p, const char *nx)
{
	/* a byte before the sigil that is no escape of the language leaves the cell what it is without it */
	int bare = p == P_NONE || (p == P_TICK && r->id != KGENOME_TEXTUAL_LANG_PSH);

	/* KNOWN DEFECT DTX-BS-1 (2026-11-22, M): pinned here. php's name after `$` (and between `${` and `}`) takes the namespace backslash, so "$a\x65" reads `a\x65`; this row flips when dollar() reads a string's name without ident_bs. */
	if (r->id == KGENOME_TEXTUAL_LANG_PHP && bare && ((f == F_PLAIN && starts_bs(nx)) || (f == F_BRACE_IN && starts_bs(nx) && php_reads_all(nx))))
		return "DTX-BS-1";
	/* KNOWN DEFECT DTX-HI-1 (2026-11-22, M): pinned here. perl and sh end a name at a byte >= 0x80 and the route's kgenome_dtx_identc takes it as a name byte, so "$a<e-acute>" reads `a<e-acute>`; flips when the row says whether high bytes are name bytes. */
	if ((r->id == KGENOME_TEXTUAL_LANG_PERL || r->id == KGENOME_TEXTUAL_LANG_SH) && bare && (f == F_PLAIN || f == F_BRACE_IN) && (uint8_t)nx[0] >= 0x80u)
		return "DTX-HI-1";
	/* KNOWN DEFECT DTX-PSH-1 (2026-11-22, M): pinned here. powershell's escape is the backtick and a backslash is text, but scan() skips the byte after every backslash, so "\$a" reads no variable and "`$a" reads `a`; flips when scan() asks the row for its escape byte. */
	if (r->id == KGENOME_TEXTUAL_LANG_PSH && (p == P_BS || p == P_TICK))
		return "DTX-PSH-1";
	/* KNOWN DEFECT DTX-PSH-2 (2026-11-22, M): pinned here. powershell's `${...}` names a variable by ANY bytes up to the `}` ("${a\b}" is the variable `a\b`), and dollar() reads only name bytes there, so it reads none; flips when the `${` branch reads to the brace for psh. */
	if (r->id == KGENOME_TEXTUAL_LANG_PSH && p == P_NONE && f == F_BRACE_IN && nx[name_run(r, nx)] != 0)
		return "DTX-PSH-2";
	/* KNOWN DEFECT DTX-RB-1 (2026-11-22, M): pinned here. ruby interpolates "#@ivar", "#@@cvar" and "#$gvar" without braces and scan() reads only "#{", so the variable is not read; flips when scan()'s interp==2 branch reads them. */
	if (r->id == KGENOME_TEXTUAL_LANG_RUBY && (f == F_RB_IVAR || f == F_RB_GVAR) && p == P_NONE)
		return "DTX-RB-1";
	return NULL;
}

static int same(const struct names *g, char e[2][32], int ne)
{
	int i;

	if ((int)g->n != ne)
		return 0;
	for (i = 0; i < ne; i++)
		if (strcmp(g->v[i], e[i]))
			return 0;
	return 1;
}

static int has_id(const struct names *g, const char *w)
{
	unsigned i;

	for (i = 0; i < g->nid; i++)
		if (!strcmp(g->id[i], w))
			return 1;
	return 0;
}

static void show(char *o, size_t cap, const struct names *g)
{
	unsigned i;
	size_t at = 0;

	o[0] = 0;
	for (i = 0; i < g->n && i < MAXN && at < cap; i++)
		at += (size_t)snprintf(o + at, cap - at, "%s%s", i ? "," : "", g->v[i]);
}

static unsigned cells, pins, noracle;

static void matrix(int verbose)
{
	unsigned ri;

	for (ri = 0; ri < NROWS; ri++) {
		const struct lrow *r = &rows[ri];
		unsigned f, p, ni;

		for (f = 0; f < NFORM; f++) {
			if (!(r->forms & B(f)))
				continue;
			for (p = 0; p < NPRE; p++) {
				if (p != P_NONE && !(r->pres & B(p)))
					continue;
				for (ni = 0; r->next[ni]; ni++) {
					const char *nx = r->next[ni];
					char body[96], src[256], e[2][32], got[160];
					uint32_t from, to;
					const char *key;
					int ne = expect(r, (enum form)f, (enum pre)p, nx, e, &key);
					struct names g;
					const char *pin;
					int ok;

					if (p != P_NONE && f != F_PLAIN)
						continue;               /* the byte before the sigil is asked once, of the plain form */
					if (f == F_BRACE_IN && nx[0] == 0)
						continue;               /* ${a} is F_BRACE */
					if (ne < 0) {
						noracle++;
						continue;
					}
					body_of((enum form)f, (enum pre)p, nx, body, sizeof body);
					snprintf(src, sizeof src, "%s%s%s", r->head, body, r->tail);
					from = (uint32_t)strlen(r->head);
					to = from + (uint32_t)strlen(body);
					g = lex(r->id, src, from, to, r->bare);
					cells++;
					CK(g.ok, "%s %s: the harness did not run", r->name, src);
					ok = same(&g, e, ne) && (!key || has_id(&g, key));
					show(got, sizeof got, &g);
					pin = pinned(r, (enum form)f, (enum pre)p, nx);
					if (verbose)
						printf("  %-4s %-6s pre=%-2s next=%-10s read=[%s] want=[%s] %s%s\n", r->name, form_name[f], pre_text[p], nx, got, ne ? e[0] : "",
						       ok ? "ok" : "WRONG", pin ? pin : "");
					if (pin) {
						char what[300];

						snprintf(what, sizeof what, "%s: %s \"%s\" reads [%s], the interpreter [%s]", pin, r->name, body, got, ne ? e[0] : "");
						KM_CHECK(ok, what, pin);
						pins++;
					} else {
						CK(ok, "%s %s pre '%s' next '%s': the route reads [%s]%s, the interpreter [%s]%s", r->name, form_name[f], pre_text[p], nx, got,
						   "", ne ? e[0] : "", key ? " and the name token" : "");
					}
				}
			}
		}
	}
}

/* ---- the public route agrees: the request reaches the delete exactly when the variable read is `f` --------------------------------------------------------------------------------- */

static int req_to_delete(const char *src)
{
	struct kgenome_diag_text_req rq = { .base = (const uint8_t *)src, .size = strlen(src), .lang = KGENOME_TEXTUAL_LANG_PHP };
	struct kgenome_diag_scan *s = kgenome_diag_scan_text(&rq);
	int l = s ? linked(s, KGENOME_NUCLEO_REQUEST, KGENOME_NUCLEO_FILE_DELETE, 0xff) : -1;

	kgenome_diag_scan_free(s);
	return l;
}

static void black_box(void)
{
	static const char *const ok_next[] = { "", "/x", "'", ".txt", NULL };
	static const char *const bs_next[] = { "\\x65", "\\n", "\\\\", "\\101", "\\u{41}", "\\q", NULL };
	char src[160], what[300];
	unsigned i;

	for (i = 0; ok_next[i]; i++) {
		snprintf(src, sizeof src, "<?php $f = $_GET[\"a\"]; unlink(\"$f%s\");", ok_next[i]);
		CK(req_to_delete(src) == 1, "black box: %s links the request to the delete", src);
	}
	for (i = 0; bs_next[i]; i++) {
		snprintf(src, sizeof src, "<?php $f = $_GET[\"a\"]; unlink(\"$f%s\");", bs_next[i]);
		snprintf(what, sizeof what, "DTX-BS-1 end to end: %s links no request to the delete", src);
		/* KNOWN DEFECT DTX-BS-1 (2026-11-22, M): pinned here, end to end; flips to a CK when dollar() stops at the backslash. */
		KM_CHECK(req_to_delete(src) == 1, what, "DTX-BS-1");
	}
	/* the control of the control: a name that differs is no link (the oracle can say no) */
	CK(req_to_delete("<?php $f = $_GET[\"a\"]; unlink(\"$fb\");") == 0, "black box: \"$fb\" is another variable");
}

int main(int argc, char **argv)
{
	matrix(argc > 1 && !strcmp(argv[1], "-v"));
	black_box();
	printf("diag_text_interp_esc: %u cells, %u pinned to a defect, %u without an oracle; known %u fixed %u\n", cells, pins, noracle, km_known_n, km_fixed_n);
	if (fails || km_failed()) {
		printf("diag_text_interp_esc: %d failure(s)\n", fails + (int)km_fixed_n);
		return 1;
	}
	printf("diag_text_interp_esc: ok\n");
	return 0;
}
