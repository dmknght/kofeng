/*
 * plan_match.c - PLAN-6.6 of the owner's test plan (2026-12-01, /mnt/games/kofeng-test-plan-pipeline-uncoat-script.txt, PHAN 6.1): the byte pattern matcher
 * against a naive oracle written here, over an EXHAUSTIVE small alphabet. hex_match.c holds hand cases and match_agree.c random haystacks; no test
 * enumerated every pattern and every haystack of an alphabet. The mapping of the other rows of PHAN 6 is in the package's MAPPING list.
 *
 * ROWS
 *   PLAN-6.6    every pattern of 1..4 tokens over {00, 01, FF, ??} (a pattern of wildcards alone left to the compiler: refused or not, it is counted) and
 *               every haystack of 0..8 bytes over {00, 01, FF}: kof_match_in over the whole haystack says "found" exactly when the oracle finds a start,
 *               and kof_match_at says yes at exactly the oracle's starts. A pattern with a concrete byte that the compiler refuses is listed (not a
 *               match failure; the plan's 6.1 asks the compiler to refuse bad syntax only)
 * Why the old tests missed it: (b) sampled patterns and haystacks, never all of an alphabet.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../../libkofeng/detectors/pattern/kofmatch.h"
#include "../../../libkofeng/databases/pack/dbcore.h"

#include "../../lib/plan_kit.h"

static const uint8_t al[3] = { 0x00, 0x01, 0xFF };
static const char *const tok[4] = { "00", "01", "FF", "??" };

int main(void)
{
	static uint8_t prog[KOF_HEX_MAX_PROG];
	struct kof_match_ctx m;
	unsigned plen_t, hl, i, j;
	unsigned long pats = 0, refused_concrete = 0, refused_wild = 0, in_bad = 0, at_bad = 0, pairs = 0;

	PK_ROW("PLAN-6.6", "all patterns of 1..4 tokens {00,01,FF,??} x all haystacks of 0..8 bytes {00,01,FF}: in / at = naive oracle");
	memset(&m, 0, sizeof m);
	if (!kof_match_state_init(&m, 0, 0)) {
		PK(0, "kof_match_state_init failed");
		PK_END();
		return pk_summary("plan_match");
	}
	for (plen_t = 1; plen_t <= 4; plen_t++) {
		unsigned np = 1u << (2u * plen_t);

		for (unsigned pv = 0; pv < np; pv++) {
			char text[32];
			int ptok[4], concrete = 0;
			struct kof_hex_stat st;
			uint32_t plen;

			text[0] = 0;
			for (i = 0; i < plen_t; i++) {
				ptok[i] = (int)((pv >> (2u * i)) & 3u);
				concrete |= ptok[i] != 3;
				strcat(text, tok[ptok[i]]);
				if (i + 1 < plen_t)
					strcat(text, " ");
			}
			memset(&st, 0, sizeof st);
			plen = kof_hex_compile(text, prog, sizeof prog, &st);
			pats++;
			if (!plen) {
				if (concrete) {
					if (refused_concrete < 5u)
						printf("  refused with a concrete byte: [%s] (%s)\n", text, kof_hex_error());
					refused_concrete++;
				} else
					refused_wild++;
				continue;
			}
			for (hl = 0; hl <= 8; hl++) {
				unsigned nh = 1;

				for (i = 0; i < hl; i++)
					nh *= 3u;
				for (unsigned hv = 0; hv < nh; hv++) {
					uint8_t hay[8];
					unsigned t = hv, any = 0;
					int got_in;

					for (i = 0; i < hl; i++) {
						hay[i] = al[t % 3u];
						t /= 3u;
					}
					kof_match_begin(&m, kof_buf_make(hay, hl));
					pairs++;
					for (i = 0; i + plen_t <= hl; i++) {
						int want = 1, got;

						for (j = 0; j < plen_t; j++)
							if (ptok[j] != 3 && hay[i + j] != al[ptok[j]])
								want = 0;
						any |= (unsigned)want;
						got = kof_match_at(&m, i, prog, (uint16_t)plen, KOF_STR_HEX, 0);
						if ((got != 0) != want) {
							if (at_bad < 5u)
								printf("  at: [%s] in %u bytes at %u: engine %d, oracle %d\n", text, hl, i, got, want);
							at_bad++;
						}
					}
					got_in = hl ? kof_match_in(&m, 0, hl, prog, (uint16_t)plen, KOF_STR_HEX, 0) : 0;
					if ((got_in != 0) != (any != 0)) {
						if (in_bad < 5u) {
							printf("  in: [%s] in", text);
							for (i = 0; i < hl; i++)
								printf(" %02X", hay[i]);
							printf(": engine %d, oracle %u\n", got_in, any);
						}
						in_bad++;
					}
				}
			}
		}
	}
	kof_match_state_free(&m);
	printf("  note: %lu patterns, %lu refused with a concrete byte, %lu all-wildcard refused, %lu pattern x haystack pairs\n", pats, refused_concrete,
	       refused_wild, pairs);
	PK(in_bad == 0u, "%lu kof_match_in answers differ from the oracle", in_bad);
	PK(at_bad == 0u, "%lu kof_match_at answers differ from the oracle", at_bad);
	PK_END();
	return pk_summary("plan_match");
}
