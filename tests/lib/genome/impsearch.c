/*
 * impsearch - the import set of an object (genotype/image/impsearch.h), built from bytes; no sample embedded.
 *
 *   name      the one normalisation: "dll!func", the library lowercased without its extension, an unknown ordinal "#<n>", an ELF version suffix dropped
 *   sets      order and duplicates do not move a set: equal YES, in YES both ways; an empty set is in every complete set
 *   subset    T of 100 names: every one of 2000 random subsets is in T (the mask never says NO to a subset), every set with one name outside T is not
 *             (the exact check); how often the mask alone let a non-subset through is printed against the formula
 *   PE        the hk.h image (kernel32!ExitProcess, kernel32!#5, user32!MessageBoxA): the set equals the one made from those names; a cut table and a
 *             delay-import directory make it PARTIAL, and then both questions answer UNKNOWN, never NO
 *   ELF       a dynamic object (.dynsym rand, puts, exit; PT_INTERP): COMPLETE and equal to {rand, puts, exit}; the same bytes without PT_INTERP are a
 *             static object: NONE, and UNKNOWN to both questions (not an empty set, not "not contained")
 *   ledger    a set is charged to the ledger and gives it back; a ledger that cannot hold it: OVER_BUDGET, nothing held, UNKNOWN
 */
#include <kgenome.h>

#include "hk.h"
#include "callnames_img.h"
#include "../../info_itab.h"
#include "../../tabs_hold.h"

static void rule(const char *const *names, uint32_t n, struct kgenome_impsearch *s)
{
	struct kgenome_impsearch_req rq;

	memset(&rq, 0, sizeof rq);
	rq.names = names;
	rq.n_names = n;
	CK(kgenome_impsearch_make(&rq, s) == KGENOME_OK && s->state == KGENOME_IMPSEARCH_COMPLETE);
}

static void t_name(void)
{
	char b[KGENOME_IMPSEARCH_NAME_MAX];

	CK(kgenome_impsearch_name("KERNEL32.dll", "CreateFileA", 0, b, sizeof b) == 20u && !strcmp(b, "kernel32!CreateFileA"));
	CK(kgenome_impsearch_name("Foo.Bar.DLL", "x", 0, b, sizeof b) && !strcmp(b, "foo.bar!x"));       /* the last extension only */
	CK(kgenome_impsearch_name("zzunknown.dll", NULL, 7, b, sizeof b) && !strcmp(b, "zzunknown!#7"));
	CK(kgenome_impsearch_name("zzunknown.dll", "", 4294967295u, b, sizeof b) && !strcmp(b, "zzunknown!#4294967295"));
	CK(kgenome_impsearch_name(NULL, "printf@GLIBC_2.2.5", 0, b, sizeof b) && !strcmp(b, "printf"));
	CK(kgenome_impsearch_name(NULL, "memcpy@@GLIBC_2.14", 0, b, sizeof b) && !strcmp(b, "memcpy"));
	CK(kgenome_impsearch_name("k32.dll", "CreateFileW", 0, b, sizeof b) && !strcmp(b, "k32!CreateFileW"));   /* A/W not merged (default) */
	CK(kgenome_impsearch_name("k32.dll", "f", 0, b, 4) == 3u && !strcmp(b, "k32"));                   /* cut to the buffer */
}

static void t_sets(void)
{
	static const char *const a[] = { "k!a", "k!b", "u!c" }, *const p[] = { "u!c", "k!a", "k!b", "k!a", "u!c" }, *const sub[] = { "k!b" };
	struct kgenome_impsearch A, P, S, E;

	rule(a, 3, &A);
	rule(p, 5, &P);
	rule(sub, 1, &S);
	rule(NULL, 0, &E);
	CK(A.n == 3 && P.n == 3);
	CK(kgenome_impsearch_equal(&A, &P) == KGENOME_IMPSEARCH_YES && kgenome_impsearch_equal(&P, &A) == KGENOME_IMPSEARCH_YES);
	CK(kgenome_impsearch_in(&A, &P) == KGENOME_IMPSEARCH_YES && kgenome_impsearch_in(&P, &A) == KGENOME_IMPSEARCH_YES);    /* A == B: in both ways */
	CK(kgenome_impsearch_in(&S, &A) == KGENOME_IMPSEARCH_YES && kgenome_impsearch_in(&A, &S) == KGENOME_IMPSEARCH_NO);
	CK(kgenome_impsearch_equal(&S, &A) == KGENOME_IMPSEARCH_NO);
	CK(kgenome_impsearch_in(&E, &A) == KGENOME_IMPSEARCH_YES && kgenome_impsearch_in(&E, &E) == KGENOME_IMPSEARCH_YES);
	CK(kgenome_impsearch_equal(&E, &E) == KGENOME_IMPSEARCH_YES && kgenome_impsearch_in(&A, &E) == KGENOME_IMPSEARCH_NO);
	CK(kgenome_impsearch_in(NULL, &A) == KGENOME_IMPSEARCH_UNKNOWN && kgenome_impsearch_equal(&A, NULL) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&A, NULL);
	kgenome_impsearch_free(&P, NULL);
	kgenome_impsearch_free(&S, NULL);
	kgenome_impsearch_free(&E, NULL);
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(uint32_t below)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (uint32_t)(rng % below);
}

static void t_subset(void)
{
	enum { N = 100, ROUNDS = 2000 };
	static char names[N + ROUNDS][24];
	const char *t[N], *s[N];
	struct kgenome_impsearch T;
	uint32_t i, r, fp = 0, nonsub = 0, fill = 0;
	double exp_fp = 0.0;

	for (i = 0; i < N + ROUNDS; i++)
		snprintf(names[i], sizeof names[i], "lib%u!f%u", i % 7u, i);
	for (i = 0; i < N; i++)
		t[i] = names[i];
	rule(t, N, &T);
	for (i = 0; i < KGENOME_IMPSEARCH_MASK_BITS / 64u; i++)
		fill += (uint32_t)__builtin_popcountll(T.mask[i]);
	for (r = 0; r < ROUNDS; r++) {
		const uint32_t k = 1u + rnd(8);
		struct kgenome_impsearch S;
		uint32_t m, j;
		int mask_pass = 1;

		for (j = 0; j < k; j++)
			s[j] = names[rnd(N)];
		rule(s, k, &S);
		CK(kgenome_impsearch_in(&S, &T) == KGENOME_IMPSEARCH_YES);              /* every subset passes: never a false NO */
		kgenome_impsearch_free(&S, NULL);
		/* one name outside T: always NO (the exact check), the mask alone measured */
		s[k - 1u] = names[N + r];
		rule(s, k, &S);
		CK(kgenome_impsearch_in(&S, &T) == KGENOME_IMPSEARCH_NO);
		for (m = 0; m < KGENOME_IMPSEARCH_MASK_BITS / 64u; m++)
			if (S.mask[m] & ~T.mask[m])
				mask_pass = 0;
		fp += (uint32_t)mask_pass;
		nonsub++;
		kgenome_impsearch_free(&S, NULL);
	}
	/* the formula for one name outside a set of N: (1 - e^(-k N / m))^k */
	{
		double f = 1.0, x = -(double)KGENOME_IMPSEARCH_NAME_BITS * N / KGENOME_IMPSEARCH_MASK_BITS, ex = 1.0, term = 1.0;
		unsigned q;

		for (q = 1; q < 30; q++) {      /* e^x by its series (no libm) */
			term *= x / q;
			ex += term;
		}
		for (q = 0; q < KGENOME_IMPSEARCH_NAME_BITS; q++)
			f *= 1.0 - ex;
		exp_fp = f;
	}
	printf("impsearch: mask fill %u of %u bits for %u names; non-subsets the mask let through %u of %u (%.4f, formula %.4f), all refused by the exact check\n",
	       fill, KGENOME_IMPSEARCH_MASK_BITS, N, fp, nonsub, (double)fp / nonsub, exp_fp);
	CK((double)fp / nonsub < 3.0 * exp_fp + 0.01);
	kgenome_impsearch_free(&T, NULL);
}

static void t_pe(int plus)
{
	static struct hk_pe P;
	struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_obj o;
	struct kgenome_pe_imptab t;
	struct kgenome_impsearch_req rq;
	struct kgenome_impsearch S, R;
	char n0[64], n1[64], n2[64];
	const char *names[3] = { n0, n1, n2 };

	hk_pe(&P, plus);
	CK(kgenome_pe_image_parse(kof_buf_make(P.b, P.n), itab_pe(&pi), &o));
	kgenome_pe_imptab_build(kof_buf_make(P.b, P.n), &pi, &t);
	memset(&rq, 0, sizeof rq);
	rq.file = kof_buf_make(P.b, P.n);
	rq.pe = &pi;
	rq.imp = &t;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_COMPLETE && S.n == 3);
	kgenome_impsearch_name("KERNEL32.dll", "ExitProcess", 0, n0, sizeof n0);
	kgenome_impsearch_name("KERNEL32.dll", NULL, 5, n1, sizeof n1);
	kgenome_impsearch_name("USER32.dll", "MessageBoxA", 0, n2, sizeof n2);
	rule(names, 3, &R);
	CK(kgenome_impsearch_equal(&R, &S) == KGENOME_IMPSEARCH_YES);
	kgenome_impsearch_free(&S, NULL);
	/* a cut table: PARTIAL, UNKNOWN to both questions (never NO) */
	t.status = KGENOME_TRUNCATED;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_PARTIAL);
	CK(kgenome_impsearch_in(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN && kgenome_impsearch_equal(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&S, NULL);
	t.status = KGENOME_OK;
	/* a delay-import directory the walk does not read: PARTIAL */
	pi.dir[KGENOME_PE_DIR_DELAY_IMPORT].size = 0x40;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_PARTIAL && kgenome_impsearch_in(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&S, NULL);
	pi.dir[KGENOME_PE_DIR_DELAY_IMPORT].size = 0;
	/* no import directory at all: NONE, UNKNOWN */
	pi.dir[KGENOME_PE_DIR_IMPORT].size = 0;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_NONE && kgenome_impsearch_in(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&S, NULL);
	kgenome_impsearch_free(&R, NULL);
	kgenome_pe_imptab_free(&t);
}

static void t_elf(void)
{
	static uint8_t b[CI_ELF_SIZE];
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kgenome_impsearch_req rq;
	struct kgenome_impsearch S, R, E;
	struct kgenome_ledger lg;
	static const char *const want[] = { "exit", "puts", "rand" };

	ci_elf(b);
	/* a second program header: PT_INTERP "/lib/ld.so" at 0x6e0, so the object is linked by the dynamic loader */
	ci_w(b + 56, 2, 2);
	ci_w(b + 120, 3, 4);
	ci_w(b + 128, 0x6e0, 8);
	ci_w(b + 136, 0x6e0, 8);
	ci_w(b + 144, 0x6e0, 8);
	ci_w(b + 152, 11, 8);
	ci_w(b + 160, 11, 8);
	memcpy(b + 0x6e0, "/lib/ld.so", 11);
	CK(kgenome_elf_image_parse(kof_buf_make(b, sizeof b), itab_elf(&ei), &o));
	memset(&rq, 0, sizeof rq);
	rq.file = kof_buf_make(b, sizeof b);
	rq.elf = &ei;
	/* NO PRODUCT HANDED (fix_pipe package 8, C1): the records are parsed once by their owner and never here, so a request without them is
	 * BAD_INPUT and the set NONE - said, not a parse of its own */
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_BAD_INPUT && S.state == KGENOME_IMPSEARCH_NONE && S.n == 0 && !S.v);
	rq.tables = tabs_hold(&ei, b, sizeof b);
	kgenome_ledger_init(&lg, 1u << 20);
	rq.lg = &lg;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_COMPLETE && S.n == 3 && lg.used == kgenome_impsearch_bytes(&S));
	rule(want, 3, &R);
	CK(kgenome_impsearch_equal(&R, &S) == KGENOME_IMPSEARCH_YES);
	kgenome_impsearch_free(&S, &lg);
	CK(lg.used == 0);
	/* a ledger that cannot hold the set: OVER_BUDGET, nothing held, UNKNOWN */
	kgenome_ledger_init(&lg, 8);
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OVER_BUDGET && S.state == KGENOME_IMPSEARCH_OVER_BUDGET && !S.v && lg.used == 0);
	CK(kgenome_impsearch_in(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&S, &lg);
	/* the same bytes with no PT_INTERP: a static object - NONE, not an empty set; UNKNOWN, not NO */
	ci_w(b + 56, 1, 2);
	CK(kgenome_elf_image_parse(kof_buf_make(b, sizeof b), itab_elf(&ei), &o));
	rq.tables = tabs_hold(&ei, b, sizeof b);
	rq.lg = NULL;
	CK(kgenome_impsearch_make(&rq, &S) == KGENOME_OK && S.state == KGENOME_IMPSEARCH_NONE && S.n == 0);
	rule(NULL, 0, &E);
	CK(kgenome_impsearch_in(&R, &S) == KGENOME_IMPSEARCH_UNKNOWN && kgenome_impsearch_in(&E, &S) == KGENOME_IMPSEARCH_UNKNOWN &&
	   kgenome_impsearch_equal(&E, &S) == KGENOME_IMPSEARCH_UNKNOWN);
	kgenome_impsearch_free(&S, NULL);
	kgenome_impsearch_free(&R, NULL);
	kgenome_impsearch_free(&E, NULL);
}

int main(int argc, char **argv)
{
	(void)ci_pe_code;
	hk_args(argc, argv);
	t_name();
	t_sets();
	t_subset();
	t_pe(1);
	t_pe(0);
	t_elf();
	if (hk_fails) {
		printf("impsearch: %d failure(s)\n", hk_fails);
		return 1;
	}
	printf("impsearch: ok\n");
	return 0;
}
