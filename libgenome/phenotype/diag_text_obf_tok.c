/*
 * diag_text_obf_tok.c - THE TOKENS THE OBFUSCATION SCORES READ (diag_text_obf_private.h): the TEXT route's own tokens of the text as written
 * (kgenome_dtx_open: the language's lexer into kgenome_dtx_sink, nothing walked, nothing evaluated, nothing decoded), each read as one of the classes the
 * measured features were defined on (the experiment's feats_eng.map_tokens, obfus_eval2), and the normalised text they make.
 *
 * THE MAPPING, one line each (it is the experiment's, unchanged):
 *   'S' 'c' 'b'            STR, the raw bytes; a token that lies inside an earlier one of these (the variable an interpolating string names, the code of a
 *                          backtick) is NOT kept: the literal is the token.
 *   'T'                    not kept (a statement end with no byte is layout).
 *   'V'                    VAR in php and sh, with the "$" (and sh's "${ }") the sink read around it; ID in js and py (a bare name there).
 *   'I' 'g'                NUM when its first character is a digit, KW when the language's word list has it (php in lower case), ID otherwise.
 *   'P'                    OPEN ( [ {, CLOSE ) ] }, PUNCT ; and ",", OP any other byte.
 * A token's text is its bytes when they are valid UTF-8 and one character per byte otherwise (the experiment decoded UTF-8 and fell back to Latin-1);
 * lengths are counted in characters, as the experiment's were.
 *
 * TWO READINGS NARROWER THAN THE EXPERIMENT'S, said where the next reader would look (both left as they are: no token of the corpus reaches them; the
 * equivalence check, tools/obfmodel, counts any that would): a first character that is a digit is an ASCII digit (Python's str.isdigit also takes the
 * other scripts' digits and the superscripts), and php's lower case is ASCII (Python's str.lower also folds U+212A KELVIN SIGN to "k").
 */

#include <stdlib.h>
#include <string.h>

#include "diag_text_private.h"
#include "diag_text_obf_private.h"
#include <kofdebug.h>

int kgenome_diag_text_obf_lang_of(uint32_t textual_lang)
{
	switch (textual_lang) {
	case KGENOME_TEXTUAL_LANG_PHP: return KGENOME_DIAG_TEXT_OBF_L_PHP;
	case KGENOME_TEXTUAL_LANG_JS:  return KGENOME_DIAG_TEXT_OBF_L_JS;
	case KGENOME_TEXTUAL_LANG_PY:  return KGENOME_DIAG_TEXT_OBF_L_PY;
	case KGENOME_TEXTUAL_LANG_SH:  return KGENOME_DIAG_TEXT_OBF_L_SH;
	default:                       return -1;
	}
}

/* The word lists the features were defined with (the experiment's tok.py PHP_KW, JS_KW, PY_KW, SH_KW): what makes a name a KW. */
static const char *const kw_php[] = {
	"abstract", "and", "array", "as", "break", "callable", "case", "catch", "class", "clone", "const", "continue", "declare", "default", "die", "do",
	"echo", "else", "elseif", "empty", "enddeclare", "endfor", "endforeach", "endif", "endswitch", "endwhile", "enum", "eval", "exit", "extends", "false",
	"final", "finally", "fn", "for", "foreach", "function", "global", "goto", "if", "implements", "include", "include_once", "instanceof", "insteadof",
	"interface", "isset", "list", "match", "namespace", "new", "null", "or", "parent", "print", "private", "protected", "public", "readonly", "require",
	"require_once", "return", "self", "static", "switch", "throw", "trait", "true", "try", "unset", "use", "var", "while", "xor", "yield", NULL
};
static const char *const kw_js[] = {
	"async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "export", "extends", "false",
	"finally", "for", "function", "get", "if", "import", "in", "instanceof", "let", "new", "null", "of", "return", "set", "static", "super", "switch",
	"this", "throw", "true", "try", "typeof", "undefined", "var", "void", "while", "with", "yield", NULL
};
static const char *const kw_py[] = {
	"False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class", "continue", "def", "del", "elif", "else", "except", "exec",
	"finally", "for", "from", "global", "if", "import", "in", "is", "lambda", "match", "nonlocal", "not", "or", "pass", "print", "raise", "return", "try",
	"while", "with", "yield", NULL
};
static const char *const kw_sh[] = {
	"break", "case", "continue", "coproc", "declare", "do", "done", "elif", "else", "esac", "eval", "exec", "exit", "export", "fi", "for", "function", "if",
	"in", "local", "readonly", "return", "select", "set", "shift", "source", "then", "time", "trap", "typeset", "unset", "until", "while", NULL
};

int kgenome_diag_text_obf_kw(int lang, const uint8_t *p, uint32_t n)
{
	static const char *const *const lists[KGENOME_DIAG_TEXT_OBF_L_N] = { kw_php, kw_js, kw_py, kw_sh };

	if (lang < 0 || lang >= (int)KGENOME_DIAG_TEXT_OBF_L_N)
		return 0;
	return kgenome_dtx_word_in(lists[lang], p, n, lang == KGENOME_DIAG_TEXT_OBF_L_PHP);
}

/* How many bytes of a valid UTF-8 sequence begin at p[0..n) (Python's strict decoder: no overlong form, no surrogate, nothing past U+10FFFF), 0 when
 * none does. */
static uint32_t utf8_len(const uint8_t *p, uint32_t n)
{
	uint8_t c = p[0];

	if (c < 0x80u)
		return 1u;
	if (c >= 0xc2u && c <= 0xdfu)
		return n >= 2u && (p[1] & 0xc0u) == 0x80u ? 2u : 0u;
	if (c >= 0xe0u && c <= 0xefu) {
		uint8_t lo = c == 0xe0u ? 0xa0u : 0x80u, hi = c == 0xedu ? 0x9fu : 0xbfu;

		return n >= 3u && p[1] >= lo && p[1] <= hi && (p[2] & 0xc0u) == 0x80u ? 3u : 0u;
	}
	if (c >= 0xf0u && c <= 0xf4u) {
		uint8_t lo = c == 0xf0u ? 0x90u : 0x80u, hi = c == 0xf4u ? 0x8fu : 0xbfu;

		return n >= 4u && p[1] >= lo && p[1] <= hi && (p[2] & 0xc0u) == 0x80u && (p[3] & 0xc0u) == 0x80u ? 4u : 0u;
	}
	return 0u;
}

/* Is p[0..n) valid UTF-8 throughout; `chars` gets its length in characters. */
static int utf8_ok(const uint8_t *p, uint32_t n, uint32_t *chars)
{
	uint32_t i = 0, c = 0;

	while (i < n) {
		uint32_t k = utf8_len(p + i, n - i);

		if (!k)
			return 0;
		i += k;
		c++;
	}
	*chars = c;
	return 1;
}

/* The bytes the sink read for a variable: the token is the name; in php and sh the "$" in front of it is part of it, and in sh the braces of "${x}". */
static void var_extent(int lang, const uint8_t *in, uint32_t n, uint32_t *off, uint32_t *end)
{
	if ((lang != KGENOME_DIAG_TEXT_OBF_L_PHP && lang != KGENOME_DIAG_TEXT_OBF_L_SH) || *off < 1u)
		return;
	if (lang == KGENOME_DIAG_TEXT_OBF_L_SH && *off >= 2u && in[*off - 2u] == '$' && in[*off - 1u] == '{' && *end < n && in[*end] == '}') {
		*off -= 2u;
		*end += 1u;
		return;
	}
	if (in[*off - 1u] == '$')
		*off -= 1u;
}

static uint8_t kind_of(int lang, const struct kgenome_dtx_tok *t, const uint8_t *p, uint32_t n)
{
	switch (t->k) {
	case 'S':
	case 'c':
	case 'b':
		return KGENOME_DIAG_TEXT_OBF_K_STR;
	case 'V':
		return lang == KGENOME_DIAG_TEXT_OBF_L_PHP || lang == KGENOME_DIAG_TEXT_OBF_L_SH ? KGENOME_DIAG_TEXT_OBF_K_VAR : KGENOME_DIAG_TEXT_OBF_K_ID;
	case 'I':
	case 'g':
		if (n && p[0] >= '0' && p[0] <= '9')
			return KGENOME_DIAG_TEXT_OBF_K_NUM;
		return kgenome_diag_text_obf_kw(lang, p, n) ? KGENOME_DIAG_TEXT_OBF_K_KW : KGENOME_DIAG_TEXT_OBF_K_ID;
	case 'P':
		if (n == 1u && (p[0] == '(' || p[0] == '[' || p[0] == '{'))
			return KGENOME_DIAG_TEXT_OBF_K_OPEN;
		if (n == 1u && (p[0] == ')' || p[0] == ']' || p[0] == '}'))
			return KGENOME_DIAG_TEXT_OBF_K_CLOSE;
		if (n == 1u && (p[0] == ';' || p[0] == ','))
			return KGENOME_DIAG_TEXT_OBF_K_PUNCT;
		return KGENOME_DIAG_TEXT_OBF_K_OP;
	default:
		return KGENOME_DIAG_TEXT_OBF_K_ID;
	}
}

static int charge(struct kgenome_diag_text_obf_text *x, uint64_t n)
{
	if (!kgenome_ledger_charge(x->led, n))
		return 0;
	x->charged += n;
	return 1;
}

/* The route's tokens of the text, kept and read (pass 1: the classes, the extents, the flags, the length of the normalised text). */
static enum kgenome_status map_tokens(struct kgenome_diag_text_obf_text *x, const struct kgenome_dtx *d, uint64_t *u_len)
{
	uint32_t i, outer_end = 0, prev_end = 0, prev_tok_end = 0;
	uint64_t ul = 0;
	int have = 0;

	if (!charge(x, (uint64_t)d->nt * sizeof *x->t))
		return (KOF_TRACE("[cut] %s:%d obfuscation tokens: the table of %llu tokens is refused by the route's ledger\n", __FILE__, __LINE__, (unsigned long long)d->nt), KGENOME_OVER_BUDGET);
	x->t = malloc((size_t)(d->nt ? d->nt : 1u) * sizeof *x->t);
	if (!x->t)
		return KGENOME_NOMEM;
	for (i = 0; i < d->nt; i++) {
		const struct kgenome_dtx_tok *s = &d->t[i];
		struct kgenome_diag_text_obf_tok *o;
		uint32_t off = s->off, end = s->off + s->len, ch;
		int inner = s->off < outer_end;

		if (!inner && (s->k == 'S' || s->k == 'c' || s->k == 'b') && end > outer_end)
			outer_end = end;
		if (inner || s->k == 'T')
			continue;
		if (s->k == 'V')
			var_extent(x->lang, d->in, d->n_in, &off, &end);
		o = &x->t[x->n++];
		memset(o, 0, sizeof *o);
		o->off = off;
		o->end = end;
		o->kind = kind_of(x->lang, s, d->in + off, end - off);
		if (have) {
			o->glued = off == prev_end;
			if (off > prev_end) {
				uint32_t j;

				for (j = prev_end; j < off; j++)
					if (d->in[j] == '\n' || d->in[j] == '\r') {
						o->nl = 1;
						break;
					}
			}
			if (off > prev_tok_end)
				ul++;                   /* the blank before it in the normalised text */
		}
		if (utf8_ok(d->in + off, end - off, &ch)) {
			o->nch = ch;
			o->un = end - off;
		} else {
			uint32_t j;

			o->nch = end - off;
			o->un = 0;
			for (j = off; j < end; j++)
				o->un += d->in[j] < 0x80u ? 1u : 2u;
		}
		ul += o->un;
		if (!have || end > prev_end)
			prev_end = end;
		prev_tok_end = end;
		have = 1;
	}
	*u_len = ul;
	return KGENOME_OK;
}

/* Pass 2: the normalised text, each token's text placed in it. */
static void write_text(struct kgenome_diag_text_obf_text *x, const uint8_t *in)
{
	uint32_t i, w = 0, prev_tok_end = 0;

	for (i = 0; i < x->n; i++) {
		struct kgenome_diag_text_obf_tok *o = &x->t[i];
		uint32_t j;

		if (i && o->off > prev_tok_end)
			x->u[w++] = o->nl ? '\n' : ' ';
		o->u = w;
		if (o->un == o->end - o->off) {
			memcpy(x->u + w, in + o->off, o->un);
			w += o->un;
		} else {
			for (j = o->off; j < o->end; j++) {
				if (in[j] < 0x80u) {
					x->u[w++] = in[j];
				} else {
					x->u[w++] = (uint8_t)(0xc0u | (in[j] >> 6));
					x->u[w++] = (uint8_t)(0x80u | (in[j] & 0x3fu));
				}
			}
		}
		prev_tok_end = o->end;
	}
	x->un = w;
}

enum kgenome_status kgenome_diag_text_obf_text_make(struct kgenome_diag_text_obf_text *x, struct kgenome_diag_scan *s, const uint8_t *in, uint64_t n,
						     uint32_t lang, uint32_t flags)
{
	const struct kgenome_dtx_lang *row = kgenome_dtx_lang_find(lang);
	struct kgenome_dtx d;
	enum kgenome_status st;
	uint64_t ul = 0;

	memset(x, 0, sizeof *x);
	x->led = &s->led;
	x->lang = kgenome_diag_text_obf_lang_of(lang);
	if (x->lang < 0 || !row)
		return KGENOME_UNSUPPORTED;
	if (!in || !n)
		return KGENOME_OK;              /* no text: no token */
	if (n > 0xffffffffu)
		return (KOF_TRACE("[cut] %s:%d obfuscation tokens: a text of %llu bytes is past the route's 32-bit offsets\n", __FILE__, __LINE__, (unsigned long long)n), KGENOME_OVER_BUDGET);     /* the route's offsets are 32 bits (kgenome_dtx_open refuses it too) */
	(void)kgenome_dtx_open(&d, row, s, in, n, flags);
	if (d.oom) {
		st = s->status == KGENOME_NOMEM ? KGENOME_NOMEM : KGENOME_OVER_BUDGET;
		kgenome_dtx_close(&d);
		return st;
	}
	st = map_tokens(x, &d, &ul);
	if (st == KGENOME_OK && ul > 0xffffffffu)
		st = (KOF_TRACE("[cut] %s:%d obfuscation tokens: the unit text is %llu bytes, past 32-bit offsets\n", __FILE__, __LINE__, (unsigned long long)ul), KGENOME_OVER_BUDGET);
	if (st == KGENOME_OK && !charge(x, ul + 1u))
		st = (KOF_TRACE("[cut] %s:%d obfuscation tokens: the unit text of %llu bytes is refused by the route's ledger\n", __FILE__, __LINE__, (unsigned long long)ul), KGENOME_OVER_BUDGET);
	if (st == KGENOME_OK && !(x->u = malloc((size_t)ul + 1u)))
		st = KGENOME_NOMEM;
	if (st == KGENOME_OK)
		write_text(x, in);
	kgenome_dtx_close(&d);
	if (st != KGENOME_OK)
		kgenome_diag_text_obf_text_free(x);
	return st;
}

void kgenome_diag_text_obf_text_free(struct kgenome_diag_text_obf_text *x)
{
	struct kgenome_ledger *led = x->led;

	free(x->t);
	free(x->u);
	if (led)
		kgenome_ledger_release(led, x->charged);
	memset(x, 0, sizeof *x);
	x->led = led;
}

uint32_t kgenome_diag_text_obf_at(const struct kgenome_diag_text_obf_text *x, uint64_t off)
{
	uint32_t lo = 0, hi = x->n;

	while (lo < hi) {
		uint32_t m = lo + (hi - lo) / 2u;

		if (x->t[m].off < off)
			lo = m + 1u;
		else
			hi = m;
	}
	return lo;
}
