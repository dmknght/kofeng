/*
 * plan_uncoat_contract.c - the rows of the owner's test plan (2026-12-01, /mnt/games/kofeng-test-plan-pipeline-uncoat-script.txt, PHAN 3.1 and 3.3) that the
 * existing tests of libuncoat do not already assert, through <uncoat.h> alone, linked against libkuncoat.a and nothing else. The mapping of the other rows of
 * 3.1 / 3.3 to existing tests is in the package's MAPPING list (api_transform.c, transform_status.c, hostile_transform.c, b64_alphabet.c, hex_alphabet.c,
 * strfn.c, strfn_lists.c, strfn_shell.c, textcode_defect.c, hostile_text.c, plan_uncoat_ciphers.c).
 *
 * ROWS
 *   PLAN-3.1.2   SKIP: the plan asks for an append at out[*w]; the API always writes from out[0] (owner's question)
 *   PLAN-3.1.5   deterministic and no global state: every algorithm of a fixed step list run on two threads at once, 200 rounds each, gives the bytes and the
 *                status of a run on one thread
 *   PLAN-3.15a   base64: a text whose digit count is 1 mod 4 (one lone sextet, no padding) is not a complete answer (status other than OK), for every such
 *                length up to 41 and every digit of the alphabet as the lone one
 *   PLAN-3.15b   SKIP: URL-safe base64 (- _) is not an alphabet of the decoder (b64_alphabet.c pins the standard one) - owner's question
 *   PLAN-3.17    SKIP: %uXXXX is not an escape of the url decoder (only %XX, transform.h) - owner's question
 *   PLAN-3.22    SPLIT then JOIN with the same separator is the subject again: every subject over {a,b,,} up to length 7 and every separator of 1..2 bytes
 *                over {a,b,,}; a separator that does not occur gives one piece (the subject)
 *   PLAN-3.26    (the url half is SKIP PLAN-3.26b, the owner's question) the exhaustive small alphabet {A,=,%,\,x,0,f,+}, every string of length 0..4, through B64 / HEX / URL / ESCAPE decode: a status of the enum,
 *                produced <= the room, nothing written past it; HEX and URL answers equal a reference decoder written here from transform.h
 * Why the old tests missed what this adds: (b) the threads, the lone-sextet lengths, the split/join round trip and the plan's alphabet were not exercised.
 */
#include <uncoat.h>
#include <kofstrlist.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../../plan_kit.h"

static struct kuncoat_step mk(uint32_t algo, uint32_t dir, uint32_t flags, uint32_t k32, const uint8_t *key, uint32_t kl)
{
	struct kuncoat_step s;

	memset(&s, 0, sizeof s);
	s.algo = algo;
	s.dir = dir;
	s.flags = flags;
	s.k32 = k32;
	s.key = key;
	s.key_len = kl;
	s.max_out = 0;
	return s;
}

static int known_status(enum kuncoat_status st)
{
	return st == KUNCOAT_OK || st == KUNCOAT_OVER_BUDGET || st == KUNCOAT_TRUNCATED || st == KUNCOAT_CORRUPT || st == KUNCOAT_UNSUPPORTED ||
	       st == KUNCOAT_BAD_ARG;
}

/* ---- PLAN-3.1.5 ------------------------------------------------------------------------------------------- */

#define TH_STEPS 12u
#define TH_IN 700u
#define TH_OUT 4096u
static const uint8_t th_key[] = "k3y-of-the-thread-test";
static uint8_t th_in[TH_STEPS][TH_IN];
static uint64_t th_n[TH_STEPS];
static uint8_t th_ref[TH_STEPS][TH_OUT];
static uint64_t th_ref_p[TH_STEPS];
static enum kuncoat_status th_ref_st[TH_STEPS];

static struct kuncoat_step th_step(unsigned i)
{
	switch (i) {
	case 0: return mk(KUNCOAT_ALGO_XOR_KEY, KUNCOAT_DECODE, 0, 0, th_key, 7);
	case 1: return mk(KUNCOAT_ALGO_XOR_COUNTER, KUNCOAT_DECODE, 0, 77, NULL, 0);
	case 2: return mk(KUNCOAT_ALGO_RC4, KUNCOAT_DECODE, 0, 0, th_key, 16);
	case 3: return mk(KUNCOAT_ALGO_B64, KUNCOAT_ENCODE, 0, 0, NULL, 0);
	case 4: return mk(KUNCOAT_ALGO_B64, KUNCOAT_DECODE, KUNCOAT_F_LAX, 0, NULL, 0);
	case 5: return mk(KUNCOAT_ALGO_HEX, KUNCOAT_ENCODE, 0, 0, NULL, 0);
	case 6: return mk(KUNCOAT_ALGO_HEX, KUNCOAT_DECODE, 0, 0, NULL, 0);
	case 7: return mk(KUNCOAT_ALGO_URL, KUNCOAT_ENCODE, 0, 0, NULL, 0);
	case 8: return mk(KUNCOAT_ALGO_ADD, KUNCOAT_DECODE, 0, 13, NULL, 0);
	case 9: return mk(KUNCOAT_ALGO_CAESAR, KUNCOAT_DECODE, 0, 3, NULL, 0);
	case 10: return mk(KUNCOAT_ALGO_REVERSE, KUNCOAT_DECODE, 0, 0, NULL, 0);
	default: return mk(KUNCOAT_ALGO_REPEAT, KUNCOAT_DECODE, 0, 5, NULL, 0);
	}
}

struct th_arg { unsigned bad; };

static void *th_run(void *p)
{
	struct th_arg *a = p;
	uint8_t out[TH_OUT];
	unsigned r, i;

	for (r = 0; r < 200u; r++)
		for (i = 0; i < TH_STEPS; i++) {
			struct kuncoat_step s = th_step(i);
			uint64_t got = 0;
			enum kuncoat_status st = kuncoat_transform(&s, th_in[i], th_n[i], out, sizeof out, &got);

			if (st != th_ref_st[i] || got != th_ref_p[i] || memcmp(out, th_ref[i], (size_t)got))
				a->bad++;
		}
	return NULL;
}

static void threads(void)
{
	pthread_t t[2];
	struct th_arg a[2];
	uint64_t x = 0x9e3779b97f4a7c15ull;
	unsigned i, k;

	PK_ROW("PLAN-3.1.5", "kuncoat_transform on two threads at once = one thread (12 algorithms, 200 rounds)");
	for (i = 0; i < TH_STEPS; i++) {
		struct kuncoat_step s = th_step(i);

		for (k = 0; k < TH_IN; k++) {
			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			th_in[i][k] = (uint8_t)x;
		}
		th_n[i] = TH_IN;
		if (i == 4 || i == 6) {          /* decoders: feed them text they read */
			static const char b64[] = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
			static const char hex[] = "4142434445464748494a4b4c4d4e4f50";

			th_n[i] = i == 4 ? sizeof b64 - 1 : sizeof hex - 1;
			memcpy(th_in[i], i == 4 ? b64 : hex, (size_t)th_n[i]);
		}
		th_ref_st[i] = kuncoat_transform(&s, th_in[i], th_n[i], th_ref[i], TH_OUT, &th_ref_p[i]);
		PK(th_ref_st[i] == KUNCOAT_OK, "step %u: single-thread status %d", i, (int)th_ref_st[i]);
	}
	memset(a, 0, sizeof a);
	PK(pthread_create(&t[0], NULL, th_run, &a[0]) == 0, "thread 0 not started");
	PK(pthread_create(&t[1], NULL, th_run, &a[1]) == 0, "thread 1 not started");
	pthread_join(t[0], NULL);
	pthread_join(t[1], NULL);
	PK(a[0].bad == 0u && a[1].bad == 0u, "answers that differ from the one-thread answer: thread 0 %u, thread 1 %u", a[0].bad, a[1].bad);
	PK_END();
}

/* ---- PLAN-3.15a --------------------------------------------------------------------------------------------- */

static void b64_lone(void)
{
	static const char alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	struct kuncoat_step d = mk(KUNCOAT_ALGO_B64, KUNCOAT_DECODE, 0, 0, NULL, 0);
	uint8_t in[64], out[64];
	unsigned len, c, ok = 0, total = 0;
	int first_len = -1;
	enum kuncoat_status first_st = KUNCOAT_OK;

	PK_ROW("PLAN-3.15a", "base64 decode: a digit count of 1 mod 4 (a lone sextet) is not a complete answer");
	for (len = 1; len <= 41; len += 4)
		for (c = 0; c < 64; c++) {
			uint64_t p = 0;
			enum kuncoat_status st;

			memset(in, 'Q', sizeof in);
			in[len - 1] = (uint8_t)alpha[c];
			st = kuncoat_transform(&d, in, len, out, sizeof out, &p);
			total++;
			if (st == KUNCOAT_OK) {
				if (first_len < 0) {
					first_len = (int)len;
					first_st = st;
				}
				ok++;
			}
		}
	PK(ok == 0u, "%u of %u texts with a lone last digit decoded as OK (first: length %d, status %d)", ok, total, first_len, (int)first_st);
	PK_END();
}

/* ---- PLAN-3.22 ---------------------------------------------------------------------------------------------- */

static void split_join(void)
{
	static const uint8_t al[3] = { 'a', 'b', ',' };
	uint8_t sub[8], sep[2], list[256], back[64];
	unsigned len, sl, i, cnt, scnt, bad = 0, cases = 0, notfound_bad = 0;

	PK_ROW("PLAN-3.22", "JOIN(SPLIT(s, sep), sep) == s over {a,b,,} to length 7, separators of 1..2 bytes; absent separator = one piece");
	for (len = 0; len <= 7; len++) {
		cnt = 1;
		for (i = 0; i < len; i++)
			cnt *= 3u;
		for (unsigned v = 0; v < cnt; v++) {
			unsigned t = v;

			for (i = 0; i < len; i++) {
				sub[i] = al[t % 3u];
				t /= 3u;
			}
			for (sl = 1; sl <= 2; sl++) {
				scnt = sl == 1 ? 3u : 9u;
				for (unsigned w = 0; w < scnt; w++) {
					struct kuncoat_step sp, jn;
					uint64_t pl = 0, pb = 0;
					enum kuncoat_status s1, s2;
					int occurs = 0;

					sep[0] = al[w % 3u];
					sep[1] = al[(w / 3u) % 3u];
					sp = mk(KUNCOAT_ALGO_SPLIT, KUNCOAT_DECODE, 0, 0, sep, sl);
					jn = mk(KUNCOAT_ALGO_JOIN, KUNCOAT_DECODE, 0, 0, sep, sl);
					s1 = kuncoat_transform(&sp, sub, len, list, sizeof list, &pl);
					s2 = s1 == KUNCOAT_OK ? kuncoat_transform(&jn, list, pl, back, sizeof back, &pb) : KUNCOAT_BAD_ARG;
					cases++;
					if (s1 != KUNCOAT_OK || s2 != KUNCOAT_OK || pb != len || memcmp(back, sub, len)) {
						if (bad < 3u)
							printf("  case: subject [%.*s] sep [%.*s]: split %d join %d -> [%.*s]\n", (int)len, (char *)sub, (int)sl, (char *)sep,
							       (int)s1, (int)s2, (int)pb, (char *)back);
						bad++;
					}
					for (i = 0; i + sl <= len; i++)
						occurs |= !memcmp(sub + i, sep, sl);
					if (!occurs && s1 == KUNCOAT_OK) {
						uint64_t at = 0;
						const uint8_t *pp;
						uint32_t pn;
						int broken = 0;
						unsigned pieces = 0;

						while (kof_strlist_next(list, pl, &at, &pp, &pn, &broken))
							pieces++;
						if (pieces != 1u || broken)
							notfound_bad++;
					}
				}
			}
		}
	}
	PK(bad == 0u, "%u of %u split/join round trips differ", bad, cases);
	PK(notfound_bad == 0u, "%u subjects without the separator did not split into exactly one piece", notfound_bad);
	PK_END();
}

/* ---- PLAN-3.26 ---------------------------------------------------------------------------------------------- */

static int hexv(uint8_t c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* HEX decode as transform.h states it: pairs of digits, ' ' '\n' '\r' '\t' ':' ',' between pairs skipped, any other byte CORRUPT, an odd digit TRUNCATED. */
static enum kuncoat_status ref_hex(const uint8_t *in, unsigned n, uint8_t *out, uint64_t *p)
{
	unsigned i = 0;
	int hi = -1;

	*p = 0;
	for (i = 0; i < n; i++) {
		int v = hexv(in[i]);

		if (v < 0) {
			if (hi < 0 && (in[i] == ' ' || in[i] == '\n' || in[i] == '\r' || in[i] == '\t' || in[i] == ':' || in[i] == ','))
				continue;
			return KUNCOAT_CORRUPT;
		}
		if (hi < 0)
			hi = v;
		else {
			out[(*p)++] = (uint8_t)(hi * 16 + v);
			hi = -1;
		}
	}
	return hi < 0 ? KUNCOAT_OK : KUNCOAT_TRUNCATED;
}

/* URL decode (strict, '+' a space): %XX a byte, '+' a space, a '%' not followed by two digits CORRUPT (TRUNCATED when the text ends inside it), and a text with
 * no escape at all CORRUPT. */
static enum kuncoat_status ref_url(const uint8_t *in, unsigned n, uint8_t *out, uint64_t *p)
{
	unsigned i, esc = 0;

	*p = 0;
	for (i = 0; i < n; i++) {
		if (in[i] == '%') {
			if (i + 1 >= n)
				return KUNCOAT_TRUNCATED;
			if (hexv(in[i + 1]) < 0)
				return KUNCOAT_CORRUPT;
			if (i + 2 >= n)
				return KUNCOAT_TRUNCATED;
			if (hexv(in[i + 2]) < 0)
				return KUNCOAT_CORRUPT;
			out[(*p)++] = (uint8_t)(hexv(in[i + 1]) * 16 + hexv(in[i + 2]));
			i += 2;
			esc++;
		} else
			out[(*p)++] = in[i] == '+' ? ' ' : in[i];
	}
	return esc ? KUNCOAT_OK : KUNCOAT_CORRUPT;
}

static void alphabet(void)
{
	static const uint8_t al[8] = { 'A', '=', '%', '\\', 'x', '0', 'f', '+' };
	static const uint32_t algos[4] = { KUNCOAT_ALGO_B64, KUNCOAT_ALGO_HEX, KUNCOAT_ALGO_URL, KUNCOAT_ALGO_ESCAPE };
	uint8_t in[4], out[16], ref[16];
	unsigned len, a, i, cases = 0, contract_bad = 0, hex_bad = 0, url_bad = 0;

	PK_ROW("PLAN-3.26", "every string of {A,=,%,\\,x,0,f,+} up to length 4 via B64/HEX/URL/ESCAPE: contract kept; HEX = reference");
	for (len = 0; len <= 4; len++) {
		unsigned cnt = 1u << (3u * len);

		for (unsigned v = 0; v < cnt; v++) {
			for (i = 0; i < len; i++)
				in[i] = al[(v >> (3u * i)) & 7u];
			for (a = 0; a < 4; a++) {
				struct kuncoat_step s = mk(algos[a], KUNCOAT_DECODE, 0, 0, NULL, 0);
				unsigned room;

				for (room = 0; room <= 8; room += 8) {
					uint64_t p = 99;
					enum kuncoat_status st;

					memset(out, 0xEE, sizeof out);
					st = kuncoat_transform(&s, in, len, out, room, &p);
					cases++;
					if (!known_status(st) || p > room || out[room] != 0xEE)
						contract_bad++;
					if (room == 8 && algos[a] == KUNCOAT_ALGO_HEX) {
						uint64_t rp = 0;
						enum kuncoat_status rs = ref_hex(in, len, ref, &rp);

						if (rs != st || (rs == KUNCOAT_OK && (rp != p || memcmp(ref, out, (size_t)rp)))) {
							if (hex_bad < 3u)
								printf("  hex [%.*s]: ours %d/%llu, reference %d/%llu\n", (int)len, (char *)in, (int)st, (unsigned long long)p,
								       (int)rs, (unsigned long long)rp);
							hex_bad++;
						}
					}
					if (room == 8 && len > 0 && algos[a] == KUNCOAT_ALGO_URL) {
						uint64_t rp = 0;
						enum kuncoat_status rs = ref_url(in, len, ref, &rp);

						if (rs != st || (rs == KUNCOAT_OK && (rp != p || memcmp(ref, out, (size_t)rp)))) {
							if (url_bad < 3u)
								printf("  url [%.*s]: ours %d/%llu, reference %d/%llu\n", (int)len, (char *)in, (int)st, (unsigned long long)p,
								       (int)rs, (unsigned long long)rp);
							url_bad++;
						}
					}
				}
			}
		}
	}
	PK(contract_bad == 0u, "%u of %u calls broke the contract (unknown status, produced past the room, a byte written past it)", contract_bad, cases);
	PK(hex_bad == 0u, "%u HEX answers differ from the reference", hex_bad);
	PK_END();
	/* The url comparison is the owner's question (2026-12-01 run: 285 answers differ, '%=' and '%%' TRUNCATED here, CORRUPT by this reference): a '%'
	 * followed by a byte that is not a digit at the end of the text is both "not an escape" and "cut" in transform.h's words. */
	printf("  info PLAN-3.26b: %u URL answers differ from the reference (the reference reads a %%-non-digit at the end as CORRUPT)\n", url_bad);
	PK_SKIP("PLAN-3.26b", "url decode of a '%' followed by a non-digit at the end of the text ('%=', '%%'): TRUNCATED (the lib today) or CORRUPT?");
}

/* The rows that fail today, each with the known-defect id of its sink (plan_kit.h -> adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT PLAN-B64LONE (2026-12-01, M): row PLAN-3.15a pins it */
	{ "PLAN-3.15a", "PLAN-B64LONE" },
};

int main(void)
{
	pk_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	PK_SKIP("PLAN-3.1.2", "the plan asks for an append at out[*w] (*w = 5 kept); kuncoat_transform always writes from out[0] - should the API take a write offset?");
	threads();
	b64_lone();
	PK_SKIP("PLAN-3.15b", "URL-safe base64 (- and _ for + and /): the decoder has one alphabet (b64_alphabet.c pins it) - should it read the URL-safe one too?");
	PK_SKIP("PLAN-3.17", "%uXXXX (the javascript unescape form): the url coding reads only %XX (transform.h) - should %uXXXX be decoded, and by which algorithm?");
	split_join();
	alphabet();
	return pk_summary("plan_uncoat_contract");
}
