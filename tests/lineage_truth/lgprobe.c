/*
 * lgprobe - dump the value-flow graph of one ELF object as the diagnose scan builds it (lgcause, 2026-11-26).
 *
 * A measuring driver, not a test: it prints every node (site, capability, the call's name, bits) and every input of every node
 * (producer node, role, PROVEN/MAY, PRODUCED/SHARED, UNDRAWN, the parameter the engine derives for it), the lineage stage's
 * statistics and its unresolved set by reason, and the wall time of the scan. The routes are chosen on the command line so the
 * static stages and the emulate route can be compared on the same object.
 *
 *   lgprobe FILE [sym|emu|lin|sys|ah ...] [stages=N] [-q]  (no route word: symbol + emulate + lineage, as kscan_explain at heur MAX)
 *
 * -q prints one summary line instead of the graph: nodes, links by certainty and kind, the unresolved inputs by reason, and two invariants
 * the engine assumes and does not check - an input that is PROVEN while the same (node, role) has another producer (C1), and a node whose site is
 * in no function of the object's table, exactly at a function's end, or at the first byte of an UNDECLARED gap entry - where the call-end rule
 * puts a tail call of a relocatable object (C2); and a use-chain link (an UNDRAWN direct link) whose producer is in another function than its
 * consumer, where one site may be two values - a helper called twice (C3).
 *
 * Linked with libkgenome.a only:
 *   cc -O2 -Ilibkofeng/kofcore -Ilibgenome -Ilibuncoat tests/lineage_truth/lgprobe.c build/temp/libkgenome.a -o OUT/lgprobe -pthread -lm
 * Needs nothing outside this tree. It lives in tests/ because it reads the scan white-box (diag_private.h), which tools/ may not.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <kgenome.h>
#include <phenotype/diag_private.h>
#include <phenotype/diag_lineage.h>
#include <celllysis/nucleo.h>
#include "../info_itab.h"

static const char *role_word(unsigned r)
{
	static const char *w[] = { "none", "buffer", "target", "fd", "path", "source", "value", "number", "content" };

	if (r == KGENOME_DIAG_ROLE_SOURCE) return "source";
	if (r == KGENOME_DIAG_ROLE_VALUE) return "value";
	if (r == KGENOME_DIAG_ROLE_NUMBER) return "number";
	if (r == KGENOME_DIAG_ROLE_CONTENT) return "content";
	return r < 5u ? w[r] : "?";
}

static const char *why_word(unsigned bit)
{
	static const char *w[KGENOME_LINEAGE_W_N] = { "CONST", "ENTRY", "MEM", "CALL", "EXT", "STACK", "OPAQUE", "UNREACH", "RET", "SKIP",
						      "LIMIT", "ADDR", "COMPUTED", "CLOBBER", "NARROW", "SLOT", "CELL", "NOCALLER", "STATUS",
#ifdef KGENOME_LINEAGE_W_NOSITE
						      "NOSITE"
#endif
						    };

	return bit < KGENOME_LINEAGE_W_N ? w[bit] : "?";
}

int main(int argc, char **argv)
{
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_pe_info pi;
	itab_pe(&pi);
	int quiet = 0;
	struct kgenome_obj obj;
	struct kgenome_diag_inputs in;
	struct kgenome_pe_imptab imp;
	struct kgenome_elf_relocs rel;
	struct kgenome_diag_scan *s;
	struct kgenome_diag_lineage_stats st;
	struct timespec t0, t1;
	unsigned bits = 0, stages = 0;
	uint8_t *b;
	long n;
	FILE *f;
	uint32_t i, q;
	int a;

	if (argc < 2)
		return 2;
	for (a = 2; a < argc; a++) {
		if (!strcmp(argv[a], "sym")) bits |= KGENOME_DIAG_RUN_SYMBOL;
		else if (!strcmp(argv[a], "emu")) bits |= KGENOME_DIAG_RUN_EMULATE;
		else if (!strcmp(argv[a], "lin")) bits |= KGENOME_DIAG_RUN_LINEAGE;
		else if (!strcmp(argv[a], "sys")) bits |= KGENOME_DIAG_RUN_SYSCALL;
		else if (!strcmp(argv[a], "ah")) bits |= KGENOME_DIAG_RUN_APIHASH;
		else if (!strcmp(argv[a], "-q")) quiet = 1;
		else if (!strncmp(argv[a], "stages=", 7)) stages = (unsigned)strtoul(argv[a] + 7, NULL, 0);
	}
	if (!bits)
		bits = KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_EMULATE | KGENOME_DIAG_RUN_LINEAGE;
	f = fopen(argv[1], "rb");
	if (!f)
		return 2;
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	b = malloc((size_t)n);
	if (!b || fread(b, 1, (size_t)n, f) != (size_t)n)
		return 3;
	fclose(f);
	memset(&obj, 0, sizeof obj);
	if (kgenome_elf_image_parse(kof_buf_make(b, (uint64_t)n), itab_elf(&ei), &obj)) {
		obj.file_header = &ei;
	} else {
		memset(&obj, 0, sizeof obj);
		if (!kgenome_pe_image_parse(kof_buf_make(b, (uint64_t)n), itab_pe(&pi), &obj)) {
			printf("%s not parsed\n", argv[1]);
			return 4;
		}
		obj.file_header = &pi;
	}
	memset(&in, 0, sizeof in);
	in.lineage_stages = stages;
	/* a PE's one import table, made by its owner and handed over (PIPE-2: the scan builds none of its own) */
	memset(&imp, 0, sizeof imp);
	if (obj.format == KGENOME_FMT_PE) {
		kgenome_pe_imptab_build_led(kof_buf_make(b, (uint64_t)n), &pi, &imp, NULL);
		in.imports = &imp;
	}
	/* an ELF's one CODE relocation table, made by its owner and handed over (PIPE-6: the scan builds none of its own) */
	memset(&rel, 0, sizeof rel);
	if (obj.format == KGENOME_FMT_ELF) {
		(void)kgenome_elf_reloc_table_led(kof_buf_make(b, (uint64_t)n), &ei, KGENOME_ELF_RELOC_CODE, &rel, NULL);
		in.relocs = &rel;
	}
	clock_gettime(CLOCK_MONOTONIC, &t0);
	s = kgenome_diag_scan_with_inputs(&obj, b, (uint64_t)n, bits, &in);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	if (!s) {
		puts("no scan");
		return 5;
	}
	if (quiet) {
		const struct kgenome_func_set *fs = kgenome_diag_funcs(s, &obj);
		uint64_t links = 0, prov = 0, may = 0, shared = 0, undrawn = 0, c1 = 0, c2none = 0, c2end = 0, c2gap = 0, c3 = 0;
		struct kgenome_diag_lineage_stats q0;
		unsigned k;

		for (i = 0; i < kgenome_diag_scan_count(s); i++) {
			const struct kgenome_diag_hit *h = kgenome_diag_scan_at(s, i);
			uint32_t fi = fs ? kgenome_funcs_at(fs, h->at) : KGENOME_FUNCS_NONE;

			if (h->at != KGENOME_BROKEN && fs && fi != KGENOME_FUNCS_NONE && (fs->v[fi].source & KGENOME_FN_S_UNDECLARED) && fs->v[fi].off == h->at)
				c2gap++;
			if (h->at != KGENOME_BROKEN && fs && fi == KGENOME_FUNCS_NONE) {
				uint32_t fe = h->at ? kgenome_funcs_at(fs, h->at - 1u) : KGENOME_FUNCS_NONE;

				if (fe != KGENOME_FUNCS_NONE && fs->v[fe].off + fs->v[fe].len == h->at)
					c2end++;
				else
					c2none++;
			}
			for (q = 0; q < kgenome_diag_in_count(s, i); q++) {
				const struct kgenome_diag_in *x = kgenome_diag_in_at(s, i, q), *y;
				uint32_t r;

				if (!x || x->from >= kgenome_diag_scan_count(s))
					continue;
				links++;
				prov += x->how == KGENOME_DIAG_LINK_PROVEN;
				may += x->how == KGENOME_DIAG_LINK_MAY;
				shared += x->kind == KGENOME_DIAG_KIND_SHARED;
				undrawn += (x->flags & KGENOME_DIAG_IN_UNDRAWN) != 0;
				/* C3: a use-chain pair whose one value is a producer in ANOTHER function (reached through a summary): one site, possibly two values */
				if ((x->flags & KGENOME_DIAG_IN_UNDRAWN) && fs && kgenome_funcs_at(fs, kgenome_diag_scan_at(s, x->from)->at) != fi)
					c3++;
				if (x->how != KGENOME_DIAG_LINK_PROVEN || x->kind != KGENOME_DIAG_KIND_PRODUCED)
					continue;
				for (r = 0; r < kgenome_diag_in_count(s, i); r++)
					if (r != q && (y = kgenome_diag_in_at(s, i, r)) != NULL && y->role == x->role && y->kind == KGENOME_DIAG_KIND_PRODUCED &&
					    y->from != x->from && y->from < kgenome_diag_scan_count(s)) {
						c1++;
						break;
					}
			}
		}
		printf("%s nodes=%u links=%llu proven=%llu may=%llu shared=%llu undrawn=%llu C1_proven_with_other=%llu C2_site_at_fn_end=%llu C2_site_in_no_fn=%llu C2_site_starts_undeclared_gap=%llu C3_chain_through_other_fn=%llu",
		       argv[1], kgenome_diag_scan_count(s), (unsigned long long)links, (unsigned long long)prov, (unsigned long long)may,
		       (unsigned long long)shared, (unsigned long long)undrawn, (unsigned long long)c1, (unsigned long long)c2end, (unsigned long long)c2none, (unsigned long long)c2gap, (unsigned long long)c3);
		if (kgenome_diag_lineage_stats_of(s, &q0)) {
			printf(" inputs=%llu unresolved=%llu", (unsigned long long)q0.inputs, (unsigned long long)q0.unresolved);
			for (k = 0; k < KGENOME_LINEAGE_W_N; k++)
				if (q0.why[k])
					printf(" %s=%llu", why_word(k), (unsigned long long)q0.why[k]);
		}
		printf(" ms=%.3f\n", (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6);
		kgenome_diag_scan_free(s);
		kgenome_pe_imptab_free(&imp);
		kgenome_elf_reloc_table_free(&rel);
		free(b);
		return 0;
	}
	printf("scan bits=0x%x status=%d ms=%.3f nodes=%u\n", bits, (int)kgenome_diag_scan_status(s),
	       (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6, kgenome_diag_scan_count(s));
	for (i = 0; i < kgenome_diag_scan_count(s); i++) {
		const struct kgenome_diag_hit *h = kgenome_diag_scan_at(s, i);
		const char *cn = kgenome_diag_hit_call(h);

		printf("N%u at=0x%llx cap=%s call=%s bits=0x%x attr=0x%llx nr=%u\n", i, (unsigned long long)h->at,
		       kgenome_nucleo_cap_name(h->cap), cn ? cn : "-", h->bits, (unsigned long long)h->attr, h->nr);
		for (q = 0; q < kgenome_diag_in_count(s, i); q++) {
			const struct kgenome_diag_in *x = kgenome_diag_in_at(s, i, q);
			char fr[16];

			if (!x)
				continue;
			if (x->from == KGENOME_DIAG_FROM_STACK) snprintf(fr, sizeof fr, "STACK");
			else if (x->from >= kgenome_diag_scan_count(s)) snprintf(fr, sizeof fr, "NONE");
			else snprintf(fr, sizeof fr, "N%u", x->from);
			printf("   in %s -> N%u role=%s param=%u %s %s%s%s\n", fr, i, role_word(x->role), kgenome_diag_hit_param(h, x->role),
			       x->how == KGENOME_DIAG_LINK_PROVEN ? "PROVEN" : x->how == KGENOME_DIAG_LINK_MAY ? "MAY" : "OTHER",
			       x->kind == KGENOME_DIAG_KIND_SHARED ? "SHARED" : "PRODUCED", (x->flags & KGENOME_DIAG_IN_UNDRAWN) ? " UNDRAWN" : "",
			       (x->flags & 0x02u) ? " RETREAT" : "");
		}
	}
	if (kgenome_diag_lineage_stats_of(s, &st)) {
		unsigned k;

		printf("lineage fns=%llu runs=%llu inputs=%llu must=%llu may=%llu unresolved=%llu dropped=%llu\n",
		       (unsigned long long)st.fns, (unsigned long long)st.runs, (unsigned long long)st.inputs, (unsigned long long)st.must,
		       (unsigned long long)st.may, (unsigned long long)st.unresolved, (unsigned long long)st.dropped);
		printf("why:");
		for (k = 0; k < KGENOME_LINEAGE_W_N; k++)
			if (st.why[k])
				printf(" %s=%llu", why_word(k), (unsigned long long)st.why[k]);
		printf("\n");
	}
	for (i = 0; i < kgenome_diag_oblig_count(s); i++) {
		const struct kgenome_diag_oblig *o = kgenome_diag_oblig_at(s, i);
		unsigned k;

		printf("oblig N%u role=%s partial=%u why=", o->node, role_word(o->role), o->partial);
		for (k = 0; k < KGENOME_LINEAGE_W_N; k++)
			if (o->why & (1u << k))
				printf("%s,", why_word(k));
		printf("\n");
	}
	kgenome_diag_scan_free(s);
	kgenome_pe_imptab_free(&imp);
	kgenome_elf_reloc_table_free(&rel);
	free(b);
	return 0;
}
