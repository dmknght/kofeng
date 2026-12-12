/*
 * diag_text_obf_feat.c - THE 18 FEATURES of one unit of a script (diag_text_obf_private.h), the experiment's definitions (obfus_eval/code/feats.py,
 * read on the engine's tokens by obfus_eval2/code/feats_eng.features) ported one to one; MaLeWo is the distance of these from the clean fit set.
 *
 *   0 log_bytes              log(1 + the unit's bytes)
 *   1 bytes_per_token        characters of the tokens / tokens
 *   2 bytes_per_structure    characters of the tokens / (";" tokens + lines of the normalised text that hold a non-blank)
 *   3 string_byte_ratio      characters of STR tokens / characters of the tokens
 *   4 long_string_ratio      STR tokens of >= 100 characters / STR tokens
 *   5 string_concat_density  concatenations touching a STR (php ".", js and py "+", sh a STR glued to a word) / tokens
 *   6 string_literal_density STR tokens / tokens
 *   7 encoded_string_ratio   STR tokens whose body (>= 20 characters) is hex, base64 with the three classes, or holds >= 4 escapes / STR tokens
 *   8 short_identifier_ratio names (ID, VAR without its sigil) of <= 2 characters / names
 *   9 hex_identifier_ratio   names like _0x1f2a, 6+ hex digits with a digit and a letter, or [_O0Il1]{4,} / names
 *  10 identifier_density     names / tokens
 *  11 operator_density       OP tokens / tokens
 *  12 paren_depth            log(1 + the deepest nesting of brackets)
 *  13 branch_density         branch words, "?", "&&", "||", and, or / tokens
 *  14 dynamic_exec_density   eval-like calls (the language's list), php "$f(", js setTimeout(string), sh eval, sh -c, "| sh" / tokens
 *  15 lookup_density         "[" after a value / tokens (python: and getattr)
 *  16 flatten_pattern        assignments and comparisons of state variables (assigned a literal >= 3 times and compared to one >= 3 times) / tokens
 *  17 dead_branch_pattern    conditions made of literals only / tokens
 *
 * ALL OF IT IS LINEAR IN THE UNIT. The experiment found the cases of a `switch` by walking from it to its closing bracket and the cases of a shell
 * `case` by walking to its `esac`, so a text of N unclosed switches cost N times its length (a hostile input chooses that); here both answers come from
 * one pass over the unit (switch_cases, sh_cases) and are the same numbers.
 */

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "diag_text_private.h"
#include "diag_text_obf_private.h"
#include <kofdebug.h>

#define K_STR   KGENOME_DIAG_TEXT_OBF_K_STR
#define K_NUM   KGENOME_DIAG_TEXT_OBF_K_NUM
#define K_KW    KGENOME_DIAG_TEXT_OBF_K_KW
#define K_ID    KGENOME_DIAG_TEXT_OBF_K_ID
#define K_VAR   KGENOME_DIAG_TEXT_OBF_K_VAR
#define K_OPEN  KGENOME_DIAG_TEXT_OBF_K_OPEN
#define K_CLOSE KGENOME_DIAG_TEXT_OBF_K_CLOSE
#define K_PUNCT KGENOME_DIAG_TEXT_OBF_K_PUNCT
#define K_OP    KGENOME_DIAG_TEXT_OBF_K_OP

#define L_PHP KGENOME_DIAG_TEXT_OBF_L_PHP
#define L_JS  KGENOME_DIAG_TEXT_OBF_L_JS
#define L_PY  KGENOME_DIAG_TEXT_OBF_L_PY
#define L_SH  KGENOME_DIAG_TEXT_OBF_L_SH

/* One unit being measured: its tokens c[0..n) and the text they read from. */
struct unit {
	const struct kgenome_diag_text_obf_text *x;
	const struct kgenome_diag_text_obf_tok *c;
	uint32_t n;
	int lang;
};

static const uint8_t *txt(const struct unit *U, uint32_t i)
{
	return U->x->u + U->c[i].u;
}

/* Is token i's text exactly `w`. */
static inline int is(const struct unit *U, uint32_t i, const char *w)
{
	size_t n = strlen(w);

	return i < U->n && U->c[i].un == n && !memcmp(txt(U, i), w, n);
}

static int in_list(const struct unit *U, uint32_t i, const char *const *list)
{
	return i < U->n && kgenome_dtx_word_in(list, txt(U, i), U->c[i].un, 0);
}

/* The text of token i in lower case (ASCII) is `w`. */
static int is_lower(const struct unit *U, uint32_t i, const char *w)
{
	return i < U->n && kgenome_dtx_word_in((const char *const[]){ w, NULL }, txt(U, i), U->c[i].un, 1);
}

/* ---- strings: the body of a literal and what makes it look encoded (feats.str_body, looks_encoded) ---- */

/* The byte length of the UTF-8 character at p[0] (the text is valid UTF-8). */
static uint32_t ch_len(uint8_t c)
{
	return c < 0x80u ? 1u : c < 0xe0u ? 2u : c < 0xf0u ? 3u : 4u;
}

static uint32_t chars_of(const uint8_t *p, uint32_t n)
{
	uint32_t i, c = 0;

	for (i = 0; i < n; i++)
		c += (p[i] & 0xc0u) != 0x80u;
	return c;
}

static int is_hexd(uint8_t c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int is_b64c(uint8_t c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '_' || c == '-';
}

/* Python's `$` matches at the end or before a newline that ends the text: the part a `^...$` pattern must match. */
static uint32_t dollar_end(const uint8_t *b, uint32_t n, uint32_t alt)
{
	return alt && n && b[n - 1u] == '\n' ? n - 1u : n;
}

/* ^(?:0x)?[0-9a-fA-F]{20,}$ */
static int hex_body(const uint8_t *b, uint32_t n)
{
	int alt;

	for (alt = 0; alt < 2; alt++) {
		uint32_t m = dollar_end(b, n, (uint32_t)alt), i = 0, j;

		if (alt && m == n)
			break;
		if (m >= 2u && b[0] == '0' && b[1] == 'x')
			i = 2u;
		for (j = i; j < m && is_hexd(b[j]); j++)
			;
		/* (the regex's other reading, "0x" not taken, cannot match: "x" is no hex digit) */
		if (j == m && m - i >= 20u)
			return 1;
	}
	return 0;
}

/* ^[A-Za-z0-9+/_-]{20,}={0,2}$ and an upper case letter, a lower case letter and a digit somewhere in the body */
static int b64_body(const uint8_t *b, uint32_t n)
{
	uint32_t i, m;
	int alt, up = 0, lo = 0, dg = 0, ok = 0;

	for (alt = 0; alt < 2 && !ok; alt++) {
		uint32_t e, k;

		m = dollar_end(b, n, (uint32_t)alt);
		if (alt && m == n)
			break;
		for (e = m, k = 0; k < 2u && e && b[e - 1u] == '='; k++)
			e--;
		for (i = 0; i < e && is_b64c(b[i]); i++)
			;
		ok = i == e && e >= 20u;
	}
	if (!ok)
		return 0;
	for (i = 0; i < n; i++) {
		up |= b[i] >= 'A' && b[i] <= 'Z';
		lo |= b[i] >= 'a' && b[i] <= 'z';
		dg |= b[i] >= '0' && b[i] <= '9';
	}
	return up && lo && dg;
}

/* re.findall(r'\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3}|%[0-9a-fA-F]{2}') counted: left to right, the first alternative that matches, no overlap. */
static uint32_t escapes(const uint8_t *b, uint32_t n)
{
	uint32_t i = 0, k = 0;

	while (i < n) {
		uint32_t m = 0;

		if (b[i] == '\\' && i + 3u < n + 0u && b[i + 1u] == 'x' && is_hexd(b[i + 2u]) && is_hexd(b[i + 3u]))
			m = 4u;
		else if (b[i] == '\\' && i + 5u < n && b[i + 1u] == 'u' && is_hexd(b[i + 2u]) && is_hexd(b[i + 3u]) && is_hexd(b[i + 4u]) && is_hexd(b[i + 5u]))
			m = 6u;
		else if (b[i] == '\\' && i + 3u < n && b[i + 1u] >= '0' && b[i + 1u] <= '7' && b[i + 2u] >= '0' && b[i + 2u] <= '7' && b[i + 3u] >= '0' &&
			 b[i + 3u] <= '7')
			m = 4u;
		else if (b[i] == '%' && i + 2u < n && is_hexd(b[i + 1u]) && is_hexd(b[i + 2u]))
			m = 3u;
		if (m) {
			k++;
			i += m;
		} else {
			i++;
		}
	}
	return k;
}

/* str_body: the prefix letters and "$" dropped, then a heredoc's first line, or three quotes at each end, or one character at each end. */
static void str_body(const uint8_t *t, uint32_t n, const uint8_t **b, uint32_t *bn)
{
	static const char pre[] = "rRbBuUfF$";
	uint32_t i = 0, c;

	while (i < n && memchr(pre, t[i], sizeof pre - 1u))
		i++;
	t += i;
	n -= i;
	if (n >= 3u && !memcmp(t, "<<<", 3)) {
		const uint8_t *nl = memchr(t, '\n', n);

		*b = nl ? nl + 1 : t + n;
		*bn = nl ? (uint32_t)(t + n - (nl + 1)) : 0u;
		return;
	}
	if (n >= 3u && (!memcmp(t, "\"\"\"", 3) || !memcmp(t, "'''", 3))) {
		/* t[3:-3]: empty when the text is shorter than six characters (the quotes are ASCII: bytes are characters here) */
		uint32_t ch = chars_of(t, n);

		if (ch <= 6u) {
			*b = t;
			*bn = 0;
			return;
		}
		{
			uint32_t e = n, k;

			for (k = 0; k < 3u; k++) {      /* back over three characters */
				e--;
				while (e && (t[e] & 0xc0u) == 0x80u)
					e--;
			}
			*b = t + 3;
			*bn = e - 3u;
		}
		return;
	}
	c = chars_of(t, n);
	if (c < 2u) {
		*b = t;
		*bn = n;
		return;
	}
	{
		uint32_t s = ch_len(t[0]), e = n - 1u;

		while (e && (t[e] & 0xc0u) == 0x80u)
			e--;
		*b = t + s;
		*bn = e - s;
	}
}

static int looks_encoded(const uint8_t *t, uint32_t n)
{
	const uint8_t *b;
	uint32_t bn;

	str_body(t, n, &b, &bn);
	if (chars_of(b, bn) < 20u)
		return 0;
	if (hex_body(b, bn))
		return 1;
	if (b64_body(b, bn))
		return 1;
	return escapes(b, bn) >= 4u;
}

/* ---- names (feats.ident_name, is_hex_ident) ---- */

/* A name's NAME: a variable without its leading "$"s and the braces at either end. */
static void name_of(const struct unit *U, uint32_t i, const uint8_t **p, uint32_t *n)
{
	const uint8_t *s = txt(U, i);
	uint32_t k = U->c[i].un;

	if (U->c[i].kind == K_VAR) {
		while (k && *s == '$') {
			s++;
			k--;
		}
		while (k && (*s == '{' || *s == '}')) {
			s++;
			k--;
		}
		while (k && (s[k - 1u] == '{' || s[k - 1u] == '}'))
			k--;
	}
	*p = s;
	*n = k;
}

/* ^_*0x[0-9a-fA-F]+$ | ^[_$]*(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{6,}$ | ^[_O0Il1]{4,}$ (a name holds no line break) */
static int hex_ident(const uint8_t *p, uint32_t n)
{
	uint32_t i, j;
	int dg = 0, al = 0;

	for (i = 0; i < n && p[i] == '_'; i++)
		;
	if (i + 2u < n && p[i] == '0' && p[i + 1u] == 'x') {
		for (j = i + 2u; j < n && is_hexd(p[j]); j++)
			;
		if (j == n)
			return 1;
	}
	for (i = 0; i < n && (p[i] == '_' || p[i] == '$'); i++)
		;
	for (j = i; j < n && is_hexd(p[j]); j++) {
		dg |= p[j] >= '0' && p[j] <= '9';
		al |= !(p[j] >= '0' && p[j] <= '9');
	}
	if (j == n && n - i >= 6u && dg && al)
		return 1;
	for (j = 0; j < n && (p[j] == '_' || p[j] == 'O' || p[j] == '0' || p[j] == 'I' || p[j] == 'l' || p[j] == '1'); j++)
		;
	return j == n && n >= 4u;
}

/* ---- operators: the engine's punctuation is one byte a token ---- */

/* The glued run of OP/PUNCT tokens from token i while it is shorter than 4 characters, into r (NUL-terminated). Token i is an OP: one byte of the
 * text, so at most two bytes of the normalised text, and so is each one after it - 4 characters are at most 8 bytes. */
#define RUN_MAX 16u
static uint32_t run(const struct unit *U, uint32_t i, char r[RUN_MAX])
{
	uint32_t j, k, ch = U->c[i].nch;

	k = U->c[i].un < RUN_MAX - 1u ? U->c[i].un : RUN_MAX - 1u;
	memcpy(r, txt(U, i), k);
	for (j = i + 1u; j < U->n && (U->c[j].kind == K_OP || U->c[j].kind == K_PUNCT) && U->c[j].glued && ch < 4u; j++) {
		uint32_t m = U->c[j].un;

		memcpy(r + k, txt(U, j), m);
		k += m;
		ch += U->c[j].nch;
	}
	r[k] = 0;
	return k;
}

/* Token i is an OP glued to an OP before it: the continuation of a longer operator. */
static int cont(const struct unit *U, uint32_t i)
{
	return i > 0 && U->c[i].glued && U->c[i].kind == K_OP && U->c[i - 1u].kind == K_OP;
}

/* ---- state variables: the assignments and comparisons of a name, counted by its text ---- */

struct nm_ent {
	uint32_t at, n;         /* the name's text in the normalised text; n == 0: empty */
	uint32_t assign, comp;
};
struct nm_tab {
	struct nm_ent *e;
	uint32_t cap, used;
};

static uint32_t nm_hash(const uint8_t *p, uint32_t n)
{
	uint32_t h = 2166136261u, i;

	for (i = 0; i < n; i++)
		h = (h ^ p[i]) * 16777619u;
	return h;
}

static struct nm_ent *nm_get(const struct unit *U, struct nm_tab *T, uint32_t i)
{
	const uint8_t *p = txt(U, i);
	uint32_t n = U->c[i].un, k = nm_hash(p, n) & (T->cap - 1u);

	for (;; k = (k + 1u) & (T->cap - 1u)) {
		struct nm_ent *e = &T->e[k];

		if (!e->n) {
			e->at = U->c[i].u;
			e->n = n ? n : 1u;      /* an empty name never happens (a token has bytes); kept non-zero so the slot reads as used */
			T->used++;
			return e;
		}
		if (e->n == n && !memcmp(U->x->u + e->at, p, n))
			return e;
	}
}

/* ---- the cases of a switch, in one pass (see the head) ---- */

/*
 * The experiment, for `switch ( name )` at token i: from s = i + 4 it walks with a depth d (an OPEN adds one, a CLOSE takes one and ends the walk when
 * d <= 0) and counts every `case` met at d == 1. With B[k] the brackets opened minus closed before token k, the walk ends at the first CLOSE c >= s whose
 * B[c] <= B[s] + 1 - and that one has B[c] = B[s] or B[s] + 1, since B moves by one at a bracket - and counts the `case` tokens of [s, c) with
 * B = B[s] + 1. So, walking the unit backwards once: the nearest CLOSE of each level ahead, and how many `case` of each level lie ahead (taken again at
 * each CLOSE, for the count past it).
 */
static int switch_cases(const struct unit *U, struct nm_tab *T, struct kgenome_ledger *led, uint64_t *charged)
{
	uint32_t n = U->n, i, any = 0;
	int64_t lev = 0;
	int32_t *B;
	uint32_t *near, *ahead, *snap0, *snap1;
	uint64_t need;

	for (i = 0; i + 3u < n; i++)
		if (U->c[i].kind == K_KW && is(U, i, "switch") && is(U, i + 1u, "(") &&
		    (U->c[i + 2u].kind == K_ID || U->c[i + 2u].kind == K_VAR) && is(U, i + 3u, ")"))
			any = 1;
	if (!any)
		return 1;
	/* levels run from -n to n: index level + n + 1 (a slot either side to spare) */
	need = ((uint64_t)n + 1u) * sizeof *B + 2u * (2ull * n + 3u) * sizeof *near + 2ull * n * sizeof *snap0;
	if (!kgenome_ledger_charge(led, need))
		return 0;
	*charged += need;
	B = malloc(((size_t)n + 1u) * sizeof *B);
	near = malloc((size_t)(2u * n + 3u) * sizeof *near);
	ahead = calloc((size_t)(2u * n + 3u), sizeof *ahead);
	snap0 = malloc((size_t)(n ? n : 1u) * sizeof *snap0);
	snap1 = malloc((size_t)(n ? n : 1u) * sizeof *snap1);
	if (!B || !near || !ahead || !snap0 || !snap1) {
		free(B);
		free(near);
		free(ahead);
		free(snap0);
		free(snap1);
		return -1;
	}
	for (i = 0; i <= n; i++) {
		B[i] = (int32_t)lev;
		if (i < n)
			lev += U->c[i].kind == K_OPEN ? 1 : U->c[i].kind == K_CLOSE ? -1 : 0;
	}
	for (i = 0; i < 2u * n + 3u; i++)
		near[i] = n;
	for (i = n; i-- > 0;) {
		uint32_t at = (uint32_t)(B[i] + (int32_t)n + 1);

		if (U->c[i].kind == K_CLOSE) {
			near[at] = i;
			snap0[i] = ahead[at];
			snap1[i] = ahead[at + 1u];
		} else if (U->c[i].kind == K_KW && is(U, i, "case")) {
			ahead[at]++;
		}
		/* a switch whose body starts here: s = i, the switch is at i - 4 */
		if (i >= 4u && U->c[i - 4u].kind == K_KW && is(U, i - 4u, "switch") && is(U, i - 3u, "(") &&
		    (U->c[i - 2u].kind == K_ID || U->c[i - 2u].kind == K_VAR) && is(U, i - 1u, ")")) {
			uint32_t t = at + 1u, c0 = near[at], c1 = near[at + 1u], c = c0 < c1 ? c0 : c1, past = 0;

			if (c < n)
				past = (uint32_t)(B[c] + (int32_t)n + 1) == t ? snap0[c] : snap1[c];
			nm_get(U, T, i - 2u)->comp += ahead[t] - past;
		}
	}
	/* a switch whose body would start at the end (s = n) counts nothing */
	free(B);
	free(near);
	free(ahead);
	free(snap0);
	free(snap1);
	return 1;
}

/* The cases of a shell `case $x in ... esac`: every ")" CLOSE after a NUM, ID or STR up to the first `esac` - a prefix count and the next `esac`. */
static int sh_cases(const struct unit *U, struct nm_tab *T, struct kgenome_ledger *led, uint64_t *charged)
{
	uint32_t n = U->n, i, any = 0, *Q, *esac;
	uint64_t need;

	for (i = 0; i + 2u < n; i++)
		if (U->c[i].kind == K_KW && is(U, i, "case") && U->c[i + 1u].kind == K_VAR && is(U, i + 2u, "in"))
			any = 1;
	if (!any)
		return 1;
	need = 2ull * ((uint64_t)n + 1u) * sizeof *Q;
	if (!kgenome_ledger_charge(led, need))
		return 0;
	*charged += need;
	Q = malloc(((size_t)n + 1u) * sizeof *Q);
	esac = malloc(((size_t)n + 1u) * sizeof *esac);
	if (!Q || !esac) {
		free(Q);
		free(esac);
		return -1;
	}
	Q[0] = 0;
	for (i = 0; i < n; i++)
		Q[i + 1u] = Q[i] + (i > 0 && is(U, i, ")") && U->c[i].kind == K_CLOSE &&
				    (U->c[i - 1u].kind == K_NUM || U->c[i - 1u].kind == K_ID || U->c[i - 1u].kind == K_STR));
	esac[n] = n;
	for (i = n; i-- > 0;)
		esac[i] = is(U, i, "esac") ? i : esac[i + 1u];
	for (i = 0; i + 2u < n; i++)
		if (U->c[i].kind == K_KW && is(U, i, "case") && U->c[i + 1u].kind == K_VAR && is(U, i + 2u, "in")) {
			uint32_t s = i + 3u, e = esac[s];

			nm_get(U, T, i + 1u)->comp += Q[e] - Q[s];
		}
	free(Q);
	free(esac);
	return 1;
}

/* ---- the counts ---- */

static const char *const dyn_php[] = { "eval", "assert", "create_function", "call_user_func", "call_user_func_array", NULL };
static const char *const dyn_js[] = { "eval", "Function", "execScript", NULL };
static const char *const dyn_py[] = { "exec", "eval", "compile", "__import__", NULL };
static const char *const dyn_sh[] = { "eval", NULL };
static const char *const branch_kw[] = { "if", "elif", "elseif", "else", "switch", "case", "while", "for", "foreach", "until", "match", "select", NULL };
static const char *const literal_kw[] = { "true", "false", "null", "True", "False", "None", "undefined", "!", "not", NULL };
static const char *const shells[] = { "sh", "bash", "dash", "zsh", "ksh", NULL };

/* The token before i makes it a member or a definition: ".", "function", "def", "->", "::". */
static int prv_member(const struct unit *U, uint32_t i)
{
	if (!i)
		return 0;
	return is(U, i - 1u, ".") || is(U, i - 1u, "function") || is(U, i - 1u, "def") ||
	       (is(U, i - 1u, ">") && i > 1u && U->c[i - 1u].glued && is(U, i - 2u, "-")) ||
	       (is(U, i - 1u, ":") && i > 1u && U->c[i - 1u].glued && is(U, i - 2u, ":"));
}

static uint32_t dynamic(const struct unit *U)
{
	static const char *const *const dyn[KGENOME_DIAG_TEXT_OBF_L_N] = { dyn_php, dyn_js, dyn_py, dyn_sh };
	uint32_t i, k = 0, n = U->n;

	for (i = 0; i < n; i++) {
		uint8_t kd = U->c[i].kind;
		int nxt_open = is(U, i + 1u, "(");

		/* the member test is asked only of a dynamic name followed by "(" (it was asked of every token: the same answer, the cost of one) */
		if ((kd == K_ID || kd == K_KW) && nxt_open && in_list(U, i, dyn[U->lang]) && !prv_member(U, i))
			k++;
		else if (U->lang == L_SH && kd == K_KW && is(U, i, "eval"))
			k++;
		else if (U->lang == L_PHP && kd == K_VAR && nxt_open)
			k++;
		else if (U->lang == L_JS && kd == K_ID && (is(U, i, "setTimeout") || is(U, i, "setInterval")) && nxt_open && i + 2u < n &&
			 U->c[i + 2u].kind == K_STR)
			k++;
		else if (U->lang == L_SH && kd == K_ID && in_list(U, i, shells) && ((i > 0 && is(U, i - 1u, "|")) || is(U, i + 1u, "-c")))
			k++;
	}
	return k;
}

/* ^-[a-z]{1,2}$ (the newline `$` would let through is in no token but a STR, which is asked before) */
static int sh_test_flag(const struct unit *U, uint32_t i)
{
	const uint8_t *p = txt(U, i);
	uint32_t n = U->c[i].un, j;

	if (n < 2u || n > 3u || p[0] != '-')
		return 0;
	for (j = 1; j < n; j++)
		if (p[j] < 'a' || p[j] > 'z')
			return 0;
	return 1;
}

/* A condition token that may stand in a dead branch, and one that makes it literal. */
static int dead_ok(const struct unit *U, uint32_t j)
{
	uint8_t kk = U->c[j].kind;

	if (kk == K_NUM || kk == K_STR || kk == K_OP || kk == K_OPEN || kk == K_CLOSE || in_list(U, j, literal_kw))
		return 1;
	return U->lang == L_SH && (is(U, j, "[") || is(U, j, "]") || is(U, j, "test") || is(U, j, "false") || is(U, j, "true") || sh_test_flag(U, j));
}

static int dead_lit(const struct unit *U, uint32_t j)
{
	uint8_t kk = U->c[j].kind;

	return kk == K_NUM || kk == K_STR || in_list(U, j, literal_kw) || is(U, j, "false") || is(U, j, "true");
}

static uint32_t dead_branches(const struct unit *U)
{
	uint32_t i, k = 0, n = U->n;

	for (i = 0; i < n; i++) {
		uint32_t j = i + 1u, jj, lim = j + 40u < n ? j + 40u : n;
		int ok = 1, lit = 0, any = 0;

		if (U->c[i].kind != K_KW || !(is_lower(U, i, "if") || is_lower(U, i, "elif") || is_lower(U, i, "elseif")))
			continue;
		if (U->lang == L_PHP || U->lang == L_JS) {
			int d = 0;

			if (j >= n || !is(U, j, "("))
				continue;
			for (jj = j; jj < lim; jj++) {
				uint8_t kk = U->c[jj].kind;

				if (kk == K_OPEN) {
					d++;
				} else if (kk == K_CLOSE) {
					if (--d == 0)
						break;
				}
				if (jj > j) {
					any = 1;
					ok &= dead_ok(U, jj);
					lit |= dead_lit(U, jj);
				}
			}
		} else {
			const char *stop = U->lang == L_PY ? ":" : "then";

			for (jj = j; jj < lim; jj++) {
				if (is(U, jj, stop) || is(U, jj, "do") || (U->lang == L_SH && is(U, jj, ";")))
					break;
				any = 1;
				ok &= dead_ok(U, jj);
				lit |= dead_lit(U, jj);
			}
		}
		if (any && ok && lit)
			k++;
	}
	return k;
}

/* Python's str.isspace, for a line of the normalised text that holds only blanks. */
static int py_space(uint32_t c)
{
	return (c >= 0x09u && c <= 0x0du) || (c >= 0x1cu && c <= 0x20u) || c == 0x85u || c == 0xa0u || c == 0x1680u || (c >= 0x2000u && c <= 0x200au) ||
	       c == 0x2028u || c == 0x2029u || c == 0x202fu || c == 0x205fu || c == 0x3000u;
}

static uint32_t decode1(const uint8_t *p, uint32_t *len)
{
	uint8_t c = p[0];

	*len = ch_len(c);
	switch (*len) {
	case 1u: return c;
	case 2u: return ((uint32_t)(c & 0x1fu) << 6) | (p[1] & 0x3fu);
	case 3u: return ((uint32_t)(c & 0x0fu) << 12) | ((uint32_t)(p[1] & 0x3fu) << 6) | (p[2] & 0x3fu);
	default: return ((uint32_t)(c & 0x07u) << 18) | ((uint32_t)(p[1] & 0x3fu) << 12) | ((uint32_t)(p[2] & 0x3fu) << 6) | (p[3] & 0x3fu);
	}
}

/* The lines of the unit's normalised text: how many hold a non-blank, and the longest (characters). */
static void lines(const struct unit *U, uint32_t *with_code, uint32_t *longest)
{
	const uint8_t *p = U->x->u + U->c[0].u;
	uint32_t n = U->c[U->n - 1u].u + U->c[U->n - 1u].un - U->c[0].u, i = 0, len = 0, wc = 0, mx = 0, code = 0;

	while (i <= n) {
		uint32_t k, c;

		if (i == n || p[i] == '\n') {
			wc += code;
			if (len > mx)
				mx = len;
			code = 0;
			len = 0;
			i++;
			continue;
		}
		c = decode1(p + i, &k);
		len++;
		if (!py_space(c))
			code = 1u;
		i += k;
	}
	*with_code = wc;
	*longest = mx;
}

static int name_kind(uint8_t k)
{
	return k == K_ID || k == K_VAR;
}

static uint32_t concats(const struct unit *U)
{
	static const char cop[KGENOME_DIAG_TEXT_OBF_L_N][2] = { ".", "+", "+", "" };
	uint32_t i, k = 0, n = U->n;
	char r[RUN_MAX];

	if (cop[U->lang][0]) {
		for (i = 0; i < n; i++)
			if (U->c[i].kind == K_OP && is(U, i, cop[U->lang]) && !cont(U, i) && run(U, i, r) && !strcmp(r, cop[U->lang]) &&
			    ((i > 0 && U->c[i - 1u].kind == K_STR) || (i + 1u < n && U->c[i + 1u].kind == K_STR)))
				k++;
		return k;
	}
	for (i = 1; i < n; i++) {
		uint8_t a = U->c[i - 1u].kind, b = U->c[i].kind;

		if (U->c[i].glued && (a == K_STR || name_kind(a)) && (b == K_STR || name_kind(b)) && (a == K_STR || b == K_STR))
			k++;
	}
	return k;
}

static uint32_t branches(const struct unit *U)
{
	uint32_t i, k = 0;
	char r[RUN_MAX];

	for (i = 0; i < U->n; i++) {
		if (U->c[i].kind == K_KW && kgenome_dtx_word_in(branch_kw, txt(U, i), U->c[i].un, 1)) {
			k++;
		} else if (U->c[i].kind == K_KW && (is(U, i, "and") || is(U, i, "or"))) {
			k++;
		} else if (U->c[i].kind == K_OP && !cont(U, i)) {
			run(U, i, r);
			if (!strncmp(r, "&&", 2) || !strncmp(r, "||", 2) ||
			    (r[0] == '?' && strncmp(r, "??", 2) && strncmp(r, "?.", 2) && strncmp(r, "?-", 2) && strncmp(r, "?>", 2)))
				k++;
		}
	}
	return k;
}

static uint32_t lookups(const struct unit *U)
{
	uint32_t i, k = 0;

	for (i = 1; i < U->n; i++)
		if (is(U, i, "[") && U->c[i].kind == K_OPEN &&
		    (name_kind(U->c[i - 1u].kind) || U->c[i - 1u].kind == K_STR || is(U, i - 1u, "]") || is(U, i - 1u, ")")))
			k++;
	if (U->lang == L_PY)
		for (i = 0; i < U->n; i++)
			k += U->c[i].kind == K_ID && is(U, i, "getattr");
	return k;
}

/* Assignments of a literal and comparisons with one, by the name's text (feats_eng.features: `assign`, `comp`), then the switch and shell cases. */
static int states(const struct unit *U, struct nm_tab *T)
{
	uint32_t i, n = U->n;
	char r[RUN_MAX];

	for (i = 0; i < n; i++) {
		const struct kgenome_diag_text_obf_tok *o;

		if (!name_kind(U->c[i].kind) || i + 2u >= n)
			continue;
		o = &U->c[i + 1u];
		if (o->kind == K_OP) {
			uint32_t rl = run(U, i + 1u, r), j;
			int eqs = !strcmp(r, "==") || !strcmp(r, "===");

			(void)rl;
			j = i + 1u + (eqs ? (uint32_t)strlen(r) : 1u);
			if (r[0] == '=' && strncmp(r, "==", 2) && strncmp(r, "=>", 2) &&
			    (U->c[i + 2u].kind == K_NUM || U->c[i + 2u].kind == K_STR) &&
			    (i + 3u >= n || is(U, i + 3u, ";") || is(U, i + 3u, ",") || is(U, i + 3u, ")") || is(U, i + 3u, "}") || is(U, i + 3u, "break") ||
			     U->c[i + 3u].kind == K_KW || name_kind(U->c[i + 3u].kind) || U->c[i + 3u].kind == K_PUNCT))
				nm_get(U, T, i)->assign++;
			if (eqs && j < n && (U->c[j].kind == K_NUM || U->c[j].kind == K_STR))
				nm_get(U, T, i)->comp++;
		} else if (o->kind == K_ID && is(U, i + 1u, "-eq") && (U->c[i + 2u].kind == K_NUM || U->c[i + 2u].kind == K_STR)) {
			nm_get(U, T, i)->comp++;
		}
	}
	return 1;
}

enum kgenome_status kgenome_diag_text_obf_features(const struct kgenome_diag_text_obf_text *x, uint32_t a, uint32_t e, uint64_t nbytes,
						    double f[KGENOME_DIAG_TEXT_OBF_NFEAT])
{
	struct unit U = { x, x->t + a, e - a, x->lang };
	struct nm_tab T = { NULL, 0, 0 };
	uint64_t charged = 0, cbytes = 0, sbytes = 0;
	uint32_t i, n = e - a, ntok = n ? n : 1u, nsemi = 0, wc = 0, mx = 0, nstr = 0, nlong = 0, nenc = 0, nid = 0, nshort = 0, nhex = 0, nop = 0;
	uint32_t depth = 0, maxd = 0, nflat = 0, nstruct;
	int r1, r2;
	enum kgenome_status st = KGENOME_OK;

	if (!n || e > x->n)
		return KGENOME_BAD_INPUT;
	for (i = 0; i < n; i++) {
		const struct kgenome_diag_text_obf_tok *t = &U.c[i];

		cbytes += t->nch;
		if (t->kind == K_PUNCT && is(&U, i, ";"))
			nsemi++;
		if (t->kind == K_STR) {
			nstr++;
			sbytes += t->nch;
			nlong += t->nch >= 100u;
			nenc += (uint32_t)looks_encoded(txt(&U, i), t->un);
		}
		if (name_kind(t->kind)) {
			const uint8_t *p;
			uint32_t pn;

			nid++;
			name_of(&U, i, &p, &pn);
			nshort += chars_of(p, pn) <= 2u;
			nhex += (uint32_t)hex_ident(p, pn);
		}
		if (t->kind == K_OP)
			nop++;
		if (t->kind == K_OPEN) {
			depth++;
			if (depth > maxd)
				maxd = depth;
		} else if (t->kind == K_CLOSE && depth) {
			depth--;
		}
	}
	lines(&U, &wc, &mx);
	nstruct = nsemi + wc ? nsemi + wc : 1u;
	/* the state variables: a table by name, sized to the names the unit holds (at most one entry each), charged */
	for (T.cap = 16u; T.cap < 2u * (nid + 1u); T.cap *= 2u)
		;
	if (!kgenome_ledger_charge(x->led, (uint64_t)T.cap * sizeof *T.e))
		return (KOF_TRACE("[cut] %s:%d obfuscation features: the state table of %u slots is refused by the ledger\n", __FILE__, __LINE__, (unsigned)T.cap), KGENOME_OVER_BUDGET);
	charged += (uint64_t)T.cap * sizeof *T.e;
	T.e = calloc(T.cap, sizeof *T.e);
	if (!T.e) {
		kgenome_ledger_release(x->led, charged);
		return KGENOME_NOMEM;
	}
	states(&U, &T);
	r1 = switch_cases(&U, &T, x->led, &charged);
	r2 = U.lang == L_SH ? sh_cases(&U, &T, x->led, &charged) : 1;
	if (r1 == 0 || r2 == 0)
		st = (KOF_TRACE("[cut] %s:%d obfuscation features: the switch/case tables were refused by the ledger (%d, %d)\n", __FILE__, __LINE__, r1, r2), KGENOME_OVER_BUDGET);
	else if (r1 < 0 || r2 < 0)
		st = KGENOME_NOMEM;
	for (i = 0; i < T.cap; i++)
		if (T.e[i].n && T.e[i].assign >= 3u && T.e[i].comp >= 3u)
			nflat += T.e[i].assign + T.e[i].comp;
	free(T.e);
	kgenome_ledger_release(x->led, charged);
	if (st != KGENOME_OK)
		return st;
	f[0] = log1p((double)nbytes);
	f[1] = (double)cbytes / ntok;
	f[2] = (double)cbytes / nstruct;
	f[3] = (double)sbytes / (double)(cbytes ? cbytes : 1u);
	f[4] = (double)nlong / (nstr ? nstr : 1u);
	f[5] = (double)concats(&U) / ntok;
	f[6] = (double)nstr / ntok;
	f[7] = (double)nenc / (nstr ? nstr : 1u);
	f[8] = (double)nshort / (nid ? nid : 1u);
	f[9] = (double)nhex / (nid ? nid : 1u);
	f[10] = (double)nid / ntok;
	f[11] = (double)nop / ntok;
	f[12] = log1p((double)maxd);
	f[13] = (double)branches(&U) / ntok;
	f[14] = (double)dynamic(&U) / ntok;
	f[15] = (double)lookups(&U) / ntok;
	f[16] = (double)nflat / ntok;
	f[17] = (double)dead_branches(&U) / ntok;
	return KGENOME_OK;
}
